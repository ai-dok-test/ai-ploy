package api

// Production as the fourth environment and the project extensions (phase D,
// spec 07 §4.2 and §4.3): stable tags, promote, rollback, backups, rights.
//
// The literal "production" path segments here win over the {env} wildcard
// of the generic environment routes in api.go; agents are kept out of
// production everywhere (spec 07 §4.3).

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"path"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// registerProductionRoutes registers the routes of spec 07 §4.2/§4.3.
func (s *Server) registerProductionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/projects/{p}/environments/production", s.auth(s.createProductionEnv, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/production/promote", s.auth(s.promoteProduction, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/production/rollback", s.auth(s.rollbackProduction, true))
	mux.HandleFunc("GET /v1/projects/{p}/releases", s.authRead("read.release.list", s.listReleases))
	mux.HandleFunc("PATCH /v1/projects/{p}", s.auth(s.updateProject, true))
	mux.HandleFunc("PATCH /v1/projects/{p}/environments/{env}", s.auth(s.updateEnv, true))
}

// genAccessPassword generates a random access password. It is returned to
// the caller exactly once and stored only as a bcrypt hash.
func genAccessPassword() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// checkAccessMode validates an explicitly requested access mode (spec 07
// §4.2): lan and token as before, public (no access protection) only for a
// production environment on a public instance. It writes the error itself.
func (s *Server) checkAccessMode(w http.ResponseWriter, kind, requested string) bool {
	if requested != "lan" && requested != "token" && requested != "public" {
		writeErr(w, 400, "invalid_request", "access_mode must be lan, token or public", "", nil)
		return false
	}
	if requested == "public" && (kind != "production" || s.Cfg().Exposure != "public") {
		writeErr(w, 400, "invalid_request",
			"access_mode public is only allowed for a production environment on a public instance", "", nil)
		return false
	}
	return true
}

// forceAccessMode applies the exposure rule the create of an environment
// always had: on a public instance access protection is mandatory unless
// public was requested for production.
func (s *Server) forceAccessMode(mode string) string {
	if s.Cfg().Exposure == "public" && mode != "public" {
		return "token"
	}
	return mode
}

// createProductionEnv creates the production environment of a project
// (operator only, spec 07 §4.3). No reconcile is started: production is
// never automatic.
func (s *Server) createProductionEnv(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	if !requireOperator(w, r) {
		return
	}
	if _, ok := s.st.ProjectByName(projName); !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	// A reserved project name gets no production environment: the URL of
	// production is https://<project>.<domain>, which would be a platform
	// host (spec 07 §4.3, design review "Production and names").
	if deploy.ReservedNames[projName] {
		writeErr(w, 409, "reserved_name", "The project name is reserved",
			"its production URL would collide with a platform host", nil)
		return
	}
	if _, exists := s.st.EnvironmentByKind(projName, "production"); exists {
		writeErr(w, 409, "conflict", "Environment already exists", "", nil)
		return
	}
	var body struct {
		AccessMode     string `json:"access_mode"`
		AccessPassword string `json:"access_password"`
	}
	_ = readJSON(w, r, &body)
	accessMode := "lan"
	if body.AccessMode != "" {
		if !s.checkAccessMode(w, "production", body.AccessMode) {
			return
		}
		accessMode = body.AccessMode
	}
	accessMode = s.forceAccessMode(accessMode)
	env, err := s.st.CreateEnvironment(projName, "production", "", accessMode)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	resp := map[string]any{}
	if accessMode == "token" {
		pw := body.AccessPassword
		if pw == "" {
			// Generated passwords are shown exactly once (spec 07 §1).
			gen, gerr := genAccessPassword()
			if gerr != nil {
				writeErr(w, 500, "internal", gerr.Error(), "", nil)
				return
			}
			pw = gen
			resp["access_password"] = pw
		}
		hash, herr := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if herr != nil {
			writeErr(w, 500, "internal", herr.Error(), "", nil)
			return
		}
		env.AccessHash = string(hash)
	}
	// The access data goes through the column-scoped setter: the mode and
	// the hash are written together, and no writer with an older snapshot
	// of the row can wipe the password afterwards.
	if err := s.st.SetEnvironmentAccess(env.ID, accessMode, env.AccessHash); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.reloadProxyAfterAccessChange(env)
	resp["environment"] = s.envJSON(env)
	s.audit(r, tok, "env.create", envResource(projName, "production", ""), 201)
	writeJSON(w, 201, resp)
}

// backupBeforePromote runs the backup before a promote (spec 07 §4.3): a
// production environment with named volumes is backed up first, a failed
// backup refuses the promote. The variable lets the tests inject a failing
// backup; volumes is empty when the environment has none.
var backupBeforePromote = func(s *Server, project string, volumes []string, requested bool) error {
	if !requested || len(volumes) == 0 {
		return nil
	}
	_, err := s.mgr.CreateBackupKind(project, "production")
	return err
}

// productionVolumes asks the manager for the named volumes of the
// production environment. A variable so the tests can inject a failure.
var productionVolumes = func(s *Server, project string) ([]string, error) {
	return s.mgr.EnvVolumes(project, "production")
}

// updatePromotedEnv persists the pin columns of a promote. A variable so
// the tests can inject a write failure: a failed pin write must not leave
// a queued deployment behind (restart recovery would run it).
//
// Only the desired state is written: the environment is a snapshot, and a
// full-row write would revert what the pipeline wrote in the meantime.
var updatePromotedEnv = func(s *Server, env store.Environment) error {
	return s.st.SetEnvironmentDesired(env.ID, env.DesiredRef, env.DesiredSHA, env.PinnedSHA)
}

// promoteProduction rolls a stable tag out to production (operator only,
// spec 07 §4.3): the tag must be a stable tag of the repository, a backup
// runs first when the environment has named volumes, and the deployment
// pins the environment to the tag.
func (s *Server) promoteProduction(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	if !requireOperator(w, r) {
		return
	}
	if _, ok := s.st.ProjectByName(projName); !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, "production")
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	var body struct {
		Tag    string `json:"tag"`
		Backup *bool  `json:"backup"`
	}
	if err := readJSON(w, r, &body); err != nil || strings.TrimSpace(body.Tag) == "" {
		writeErr(w, 400, "invalid_request", "tag is required", "", nil)
		return
	}
	tag := strings.TrimSpace(body.Tag)
	releases, err := s.mgr.ReleasesFor(projName)
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "The stable tags could not be determined", err.Error(), nil)
		return
	}
	sha := ""
	for _, rel := range releases {
		if rel.Tag == tag {
			sha = rel.SHA
			break
		}
	}
	if sha == "" {
		writeErr(w, 400, "invalid_request", "Unknown stable tag: "+tag,
			"list the tags with GET /v1/projects/{p}/releases", nil)
		return
	}
	// Fail closed: a docker or store hiccup must not skip the mandatory
	// pre-promote backup (spec 07 §4.3) — an undetermined volume list is
	// refused, not treated as "no volumes".
	vols, verr := productionVolumes(s, projName)
	if verr != nil {
		writeErr(w, 409, "backup_failed", "The volumes of the environment could not be determined", verr.Error(), nil)
		return
	}
	if err := backupBeforePromote(s, projName, vols, body.Backup == nil || *body.Backup); err != nil {
		writeErr(w, 409, "backup_failed", "The backup before the promote failed", err.Error(), nil)
		return
	}
	// Fresh read: the backup may have taken a while.
	env, ok = s.st.EnvironmentByKind(projName, "production")
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	// Already at that SHA (succeeded or in flight): nothing new is created
	// and the existing deployment is answered with 200 (spec 07 §4.3).
	if env.CurrentDeploymentID != "" {
		if cur, ok := s.st.DeploymentByID(env.CurrentDeploymentID); ok && cur.SHA == sha &&
			(cur.State == "succeeded" || cur.State == "running" || cur.State == "queued") {
			env.DesiredRef = tag
			env.DesiredSHA = sha
			env.PinnedSHA = sha
			// The pin write is part of the answer: an ignored failure would
			// leave the environment unpinned while the operator believes
			// the promote succeeded.
			if err := updatePromotedEnv(s, env); err != nil {
				writeErr(w, 500, "internal", err.Error(), "", nil)
				return
			}
			s.audit(r, tok, "production.promote", envResource(projName, "production", ""), 200)
			writeJSON(w, 200, map[string]any{"deployment": s.depJSON(cur)})
			return
		}
	}
	// The pin columns are written before the deployment exists: a failure
	// here must not leave an orphaned queued promote that restart recovery
	// would run — the environment stays as it is and the operator retries.
	env.DesiredRef = tag
	env.DesiredSHA = sha
	env.PinnedSHA = sha
	if err := updatePromotedEnv(s, env); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// Older active deployments of the environment are superseded (the new
	// deployment does not exist yet, nothing needs an exception).
	if err := s.mgr.SupersedeOlder(projName, "production", "", ""); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: "production", Ref: tag, SHA: sha,
		Source: "promote", State: "queued", Phase: "queued", TriggeredBy: tok.ID,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	go s.mgr.RunDeployment(dep.ID)
	s.audit(r, tok, "production.promote", envResource(projName, "production", ""), 202)
	stored, _ := s.st.DeploymentByID(dep.ID)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
}

// rollbackProduction rolls production back (operator only, spec 07 §4.3):
// the target must be a deployment that succeeded in this environment — a
// free SHA is accepted only when such a deployment exists, so the
// environment is never pinned to a SHA that never ran. The environment
// stays pinned at the target until the next promote.
func (s *Server) rollbackProduction(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	if !requireOperator(w, r) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, "production")
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	var body struct {
		To string `json:"to"`
	}
	_ = readJSON(w, r, &body)
	target := strings.TrimSpace(body.To)
	var prev store.Deployment
	if target == "" || target == "previous" {
		deps, _ := s.st.ListDeployments(projName, "production", "", 10)
		for _, d := range deps {
			if d.State == "succeeded" && d.ID != env.CurrentDeploymentID {
				prev = d
				break
			}
		}
		if prev.ID == "" {
			writeErr(w, 409, "conflict", "No earlier successful state exists", "", nil)
			return
		}
	} else if d, ok := s.st.DeploymentByID(target); ok {
		// A deployment id must belong to this production environment and
		// must have succeeded there (spec 07 §4.3).
		if d.Project != projName || d.Env != "production" || d.Branch != env.Branch {
			writeErr(w, 404, "not_found", "Deployment does not belong to this environment", "", nil)
			return
		}
		if d.State != "succeeded" {
			writeErr(w, 400, "invalid_request",
				"The rollback target must be a deployment that succeeded in production", "", nil)
			return
		}
		prev = d
	} else if rollbackSHARX.MatchString(target) {
		// A free SHA only names a deployment that already succeeded here.
		deps, _ := s.st.ListDeployments(projName, "production", "", 100)
		for _, d := range deps {
			if d.State == "succeeded" && (d.SHA == target || strings.HasPrefix(d.SHA, target)) {
				prev = d
				break
			}
		}
		if prev.ID == "" {
			writeErr(w, 400, "invalid_request", "No production deployment succeeded at this SHA", "", nil)
			return
		}
	} else {
		writeErr(w, 400, "invalid_sha", "Target must be a deployment ID or a hex SHA", "", nil)
		return
	}
	// The pin is written before the deployment exists (same rule as the
	// promote): a failure here must not leave an orphaned queued rollback.
	// The pin holds until the next promote; the desired state stays the
	// last promoted tag so the drift stays visible.
	env.PinnedSHA = prev.SHA
	if err := s.st.SetEnvironmentDesired(env.ID, env.DesiredRef, env.DesiredSHA, env.PinnedSHA); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if err := s.mgr.SupersedeOlder(projName, "production", env.Branch, ""); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: "production", Branch: env.Branch,
		Ref: prev.Ref, SHA: prev.SHA, Source: "rollback", State: "queued", Phase: "queued",
		TriggeredBy: tok.ID, ImageRefs: prev.ImageRefs,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	go s.mgr.RunDeployment(dep.ID)
	s.audit(r, tok, "deployment.rollback", dep.ID, 202)
	stored, _ := s.st.DeploymentByID(dep.ID)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
}

// listReleases lists the stable tags of a project, newest first (spec 07
// §4.2). Agents may read it: it is the source of truth a project's pipeline
// can refer to, not a production environment.
func (s *Server) listReleases(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	if _, ok := s.st.ProjectByName(projName); !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 100 {
		limit = 100
	}
	releases, err := s.mgr.ReleasesFor(projName)
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "The stable tags could not be determined", err.Error(), nil)
		return
	}
	if len(releases) > limit {
		releases = releases[:limit]
	}
	writeJSON(w, 200, map[string]any{"releases": releases})
}

// updateProject implements PATCH /v1/projects/{p} (spec 07 §4.2): the
// repository, the default branch and the compose path, validated exactly as
// on create. The name cannot change; a new repo_url puts the project back
// to pending_key unless a GitHub installation covers it.
func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	name := r.PathValue("p")
	// Permission as on create — with the exception of spec 02: the role
	// "agent (project)" is "like global, but only for one project", and the
	// global agent may PATCH a project (spec 02, the token table). The
	// project agent may therefore patch ITS OWN project — and no other
	// one (403 for every other project).
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != name {
		writeErr(w, 403, "forbidden", "Project-scoped tokens may only edit their own project", "", nil)
		return
	}
	p, ok := s.st.ProjectByName(name)
	if !ok || p.DeletedAt != "" {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	var body struct {
		Name          string `json:"name"`
		RepoURL       string `json:"repo_url"`
		DefaultBranch string `json:"default_branch"`
		ComposePath   string `json:"compose_path"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	// The name is part of the identity of the project (work directory,
	// compose project, routes): it cannot change.
	if body.Name != "" && body.Name != name {
		writeErr(w, 400, "invalid_request", "The name of a project cannot change", "", nil)
		return
	}
	// Validation exactly as on create.
	if body.RepoURL != "" {
		if strings.HasPrefix(body.RepoURL, "-") {
			writeErr(w, 400, "invalid_request", "repo_url must not start with -", "", nil)
			return
		}
		if !validRepoURL(body.RepoURL, s.Cfg().AllowLocalRepos) {
			writeErr(w, 400, "invalid_request", "repo_url is not allowed (ssh/https only, no local paths/IPs without explicit allowance)", "", nil)
			return
		}
	}
	if body.ComposePath != "" {
		clean := path.Clean(body.ComposePath)
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			writeErr(w, 400, "invalid_request", "compose_path must be relative and inside the repository", "", nil)
			return
		}
		body.ComposePath = clean
	}
	repoChanged := body.RepoURL != "" && body.RepoURL != p.RepoURL
	if body.RepoURL != "" {
		p.RepoURL = body.RepoURL
	}
	if body.DefaultBranch != "" {
		p.DefaultBranch = body.DefaultBranch
	}
	if body.ComposePath != "" {
		p.ComposePath = body.ComposePath
	}
	if err := s.st.UpdateProject(p); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if repoChanged {
		// A new repository is unverified: the deploy key of the old one
		// says nothing about the new one. A stored GitHub App installation
		// covers the repository, the project stays active.
		if _, installed, _ := s.st.GitHubInstallation(name); !installed {
			if err := s.st.UpdateProjectState(name, "pending_key"); err != nil {
				writeErr(w, 500, "internal", err.Error(), "", nil)
				return
			}
			p.State = "pending_key"
		}
	}
	s.audit(r, tok, "project.update", name, 200)
	writeJSON(w, 200, map[string]any{"project": s.projectJSONFor(p, tok)})
}

// updateEnv implements PATCH /v1/projects/{p}/environments/{env} (spec 07
// §4.2): the access mode and the access password, with the rules of the
// create. beta and production are operator only; the password is never
// returned — a generated one exactly once.
func (s *Server) updateEnv(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	if productionHidden(tok, env.Kind) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	if kindOperatorOnly(env.Kind) && tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may update "+env.Kind, "", nil)
		return
	}
	var body struct {
		AccessMode     string `json:"access_mode"`
		AccessPassword string `json:"access_password"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	mode := env.AccessMode
	if body.AccessMode != "" {
		if !s.checkAccessMode(w, env.Kind, body.AccessMode) {
			return
		}
		mode = s.forceAccessMode(body.AccessMode)
	}
	env.AccessMode = mode
	resp := map[string]any{}
	hash := ""
	if mode == "token" {
		if body.AccessPassword != "" {
			h, herr := bcrypt.GenerateFromPassword([]byte(body.AccessPassword), bcrypt.DefaultCost)
			if herr != nil {
				writeErr(w, 500, "internal", herr.Error(), "", nil)
				return
			}
			hash = string(h)
		} else {
			// An empty password generates one and returns it exactly once,
			// as on create.
			pw, gerr := genAccessPassword()
			if gerr != nil {
				writeErr(w, 500, "internal", gerr.Error(), "", nil)
				return
			}
			h, herr := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
			if herr != nil {
				writeErr(w, 500, "internal", herr.Error(), "", nil)
				return
			}
			hash = string(h)
			resp["access_password"] = pw
		}
	}
	// The mode and the hash go together: the column-scoped setter writes
	// both in one statement, and a writer with an older snapshot of the row
	// can no longer wipe the password.
	env.AccessHash = hash
	if err := s.st.SetEnvironmentAccess(env.ID, mode, hash); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The route of the environment must carry the new password right away:
	// the monitor pass would only pick it up at the next interval.
	s.reloadProxyAfterAccessChange(env)
	resp["environment"] = s.envJSON(env)
	s.audit(r, tok, "env.update", envResource(projName, env.Kind, env.Branch), 200)
	writeJSON(w, 200, resp)
}
