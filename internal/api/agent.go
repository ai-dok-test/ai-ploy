package api

// The agent cockpit (spec 08 "Agent-Cockpit", ADR 0005): the repository
// facts, the write credential of the agent, the project-scoped token and
// the state of the agent interface.
//
// The endpoints follow the conventions of spec 02: the base URL, the
// authentication, the error format and the audit log. The read endpoints
// are readable for an agent of the project (or the operator); the write
// endpoints are for the operator.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"aiploy/internal/agentcockpit"
	"aiploy/internal/github"
	"aiploy/internal/store"
)

// writeCredentialMargin is the margin with which a cached write credential
// is refreshed (five minutes — the margin of the installation token of the
// deployment path, spec 08 §5).
const writeCredentialMargin = 5 * time.Minute

// writeCredential is a minted write credential of the agent path. It lives
// in the memory of the platform only: it is never written to the database,
// never to a file and never to a log (spec 08 §4.2).
type writeCredential struct {
	Token   string
	Scopes  []string
	Expires time.Time
}

// registerAgentRoutes registers the endpoints of the agent cockpit.
func (s *Server) registerAgentRoutes(mux *http.ServeMux) {
	// The state of the repository (read-only): readable for an agent of
	// its own project and for the operator.
	mux.HandleFunc("GET /v1/projects/{p}/github/repo", s.authRead("read.github_repo.get", s.getProjectRepoState))
	// The write credential (the agent commits, pushes and tags with it).
	mux.HandleFunc("POST /v1/projects/{p}/github/credential", s.auth(s.mintGitHubCredential, true))
	// The project-scoped token of the agent and the configuration of the
	// directory of the project.
	mux.HandleFunc("POST /v1/projects/{p}/agent-token", s.auth(s.createAgentToken, true))
	// The state of the agent interface (the sidebar of the dashboard).
	mux.HandleFunc("GET /v1/projects/{p}/agent", s.authRead("read.agent_state.get", s.getAgentState))
	// A session in the directory of the project.
	mux.HandleFunc("POST /v1/projects/{p}/agent/session", s.auth(s.startAgentSession, true))
}

// agentProject checks the scope and the existence of the project of the
// path parameter. It answers the error itself and returns false.
func (s *Server) agentProject(w http.ResponseWriter, r *http.Request) (store.Project, string, bool) {
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return store.Project{}, "", false
	}
	p, ok := s.st.ProjectByName(name)
	if !ok || p.DeletedAt != "" {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return store.Project{}, "", false
	}
	return p, name, true
}

// getProjectRepoState answers the state of the repository of a project. The
// platform computes it with its own installation token — the answer stays
// valid when the write credential has expired.
func (s *Server) getProjectRepoState(w http.ResponseWriter, r *http.Request) {
	p, name, ok := s.agentProject(w, r)
	if !ok {
		return
	}
	owner, repo, isGH := githubOwnerRepo(p.RepoURL)
	if !isGH {
		writeErr(w, 404, "github_repo_not_supported",
			"The repository is not a GitHub repository",
			"only https://github.com/<owner>/<repo> is resolved through the App", nil)
		return
	}
	tok, _ := tokenFrom(r)
	inst, _, err := s.st.GitHubInstallation(name)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if inst == 0 {
		// The installation is resolved on demand ("configure once").
		inst, _ = s.autoResolveInstallation(r, tok, name)
	}
	if inst == 0 {
		writeErr(w, 404, "not_found",
			"The project has no GitHub installation",
			"connect the repository in the dashboard (the App must be installed on it)", nil)
		return
	}
	client, err := s.githubClient()
	if err != nil {
		writeErr(w, 409, "github_app_missing", "No GitHub App is configured",
			"register the App in the dashboard", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	facts, err := client.RepositoryFacts(ctx, inst, owner, repo)
	if err != nil {
		log.Printf("github repository state for %s: %v", name, err)
		writeErr(w, 502, "github_unavailable", "GitHub did not answer", err.Error(), nil)
		return
	}
	writeJSON(w, 200, map[string]any{
		"repository": map[string]any{
			"owner":          facts.Repository.Owner,
			"name":           facts.Repository.Name,
			"default_branch": facts.Repository.DefaultBranch,
			"clone_url":      facts.Repository.CloneURL,
			"branches":       facts.Branches,
			"tags":           facts.Tags,
			"commits":        facts.Commits,
			"pull_requests":  facts.PullRequests,
			"truncated":      facts.Truncated,
		},
		"installation_id": facts.InstallationID,
		"app_configured":  true,
		"fetched_at":      facts.FetchedAt,
	})
}

// mintGitHubCredential mints the write credential of the agent path: a
// short-lived installation token with `contents: write`, limited to the
// repository of the project.
//
// The credential is never persisted — it lives in the memory of the
// platform until it expires (about an hour) and is refreshed with a margin
// of five minutes.
func (s *Server) mintGitHubCredential(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	p, name, ok := s.agentProject(w, r)
	if !ok {
		return
	}
	// The operator and the agent of the project itself may mint it: the
	// agent needs it to push and to tag (the intent of the cockpit). The
	// credential reaches no other repository.
	if tok.Role != "operator" && !(tok.Role == "agent" && tok.ScopeProject == name) {
		writeErr(w, 403, "forbidden", "Only the operator may mint the write credential", "", nil)
		return
	}
	owner, repo, isGH := githubOwnerRepo(p.RepoURL)
	if !isGH {
		writeErr(w, 404, "github_repo_not_supported",
			"The repository is not a GitHub repository",
			"only https://github.com/<owner>/<repo> is resolved through the App", nil)
		return
	}
	inst, _, err := s.st.GitHubInstallation(name)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if inst == 0 {
		inst, _ = s.autoResolveInstallation(r, tok, name)
	}
	if inst == 0 {
		writeErr(w, 404, "not_found",
			"The project has no GitHub installation",
			"connect the repository in the dashboard (the App must be installed on it)", nil)
		return
	}
	if _, _, _, err := s.st.GitHubApp(); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	cred, err := s.writeCredentialFor(r.Context(), name, inst, owner, repo)
	if err != nil {
		status, code, msg := githubCredentialError(err)
		log.Printf("github write credential for %s: %v", name, err)
		s.audit(r, tok, "github_credential.mint", name, status)
		hint := ""
		if code == "github_write_scope_missing" {
			hint = "reinstall the App on the repository with contents: write"
		}
		writeErr(w, status, code, msg, hint, nil)
		return
	}
	s.audit(r, tok, "github_credential.mint", name, 200)
	writeJSON(w, 200, map[string]any{
		"credential": map[string]any{
			"token":      cred.Token,
			"scopes":     cred.Scopes,
			"expires_at": cred.Expires.UTC().Format(time.RFC3339),
		},
		"repository": map[string]any{
			"owner":     owner,
			"name":      repo,
			"clone_url": "https://github.com/" + owner + "/" + repo + ".git",
		},
	})
}

// writeCredentialFor returns the write credential of a project: the cached
// one while it stays valid, otherwise a new one.
func (s *Server) writeCredentialFor(ctx context.Context, project string, inst int64, owner, repo string) (writeCredential, error) {
	s.credMu.Lock()
	cached, ok := s.creds[project]
	s.credMu.Unlock()
	if ok && time.Now().Before(cached.Expires.Add(-writeCredentialMargin)) {
		return cached, nil
	}
	client, err := s.githubClient()
	if err != nil {
		return writeCredential{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	token, expires, err := client.ScopedToken(ctx, inst,
		map[string]string{"contents": "write"},
		[]string{owner + "/" + repo})
	if err != nil {
		return writeCredential{}, err
	}
	cred := writeCredential{Token: token, Scopes: []string{"contents:write"}, Expires: expires}
	s.credMu.Lock()
	s.creds[project] = cred
	s.credMu.Unlock()
	return cred, nil
}

// cachedWriteCredential returns the write credential of a project without
// minting a new one. The token itself never leaves this package.
func (s *Server) cachedWriteCredential(project string) (writeCredential, bool) {
	s.credMu.Lock()
	defer s.credMu.Unlock()
	c, ok := s.creds[project]
	return c, ok
}

// githubCredentialError maps an error of the token exchange to the error of
// the API: a refused write scope is `github_write_scope_missing`, every
// other failure is `github_unavailable`.
func githubCredentialError(err error) (int, string, string) {
	var gerr *github.Error
	if errors.As(err, &gerr) {
		switch gerr.Status {
		case 403, 422:
			return 409, "github_write_scope_missing",
				"The App is not installed with the write permission"
		}
	}
	return 502, "github_unavailable", "GitHub did not answer"
}

// agentTokenLookup returns the project-scoped token of the project, if one
// exists whose secret is stored. It never creates a token — a read must not
// change the state.
func (s *Server) agentTokenLookup(name string) (store.Token, string, bool) {
	tokens, err := s.st.AgentTokens(name)
	if err != nil {
		return store.Token{}, "", false
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, t := range tokens {
		if t.ExpiresAt != "" && t.ExpiresAt < now {
			continue
		}
		secret, ok, err := s.st.AgentTokenSecret(name, t.ID)
		if err != nil || !ok || secret == "" {
			continue
		}
		return t, secret, true
	}
	return store.Token{}, "", false
}

// agentTokenFor returns the project-scoped token of the project. An
// existing token is reused (the endpoint is idempotent); a new one is
// minted and its secret is stored encrypted, so that the platform can
// write the configuration of the directory again.
func (s *Server) agentTokenFor(name string) (store.Token, string, bool, error) {
	if tok, secret, ok := s.agentTokenLookup(name); ok {
		return tok, secret, false, nil
	}
	secret, tok, err := s.st.NewToken("agent-"+name, "agent", name)
	if err != nil {
		return store.Token{}, "", false, err
	}
	if err := s.st.SetAgentTokenSecret(name, tok.ID, secret); err != nil {
		return store.Token{}, "", false, err
	}
	return tok, secret, true, nil
}

// createAgentToken creates (or reuses) the project-scoped token of the
// agent and writes the configuration of the directory of the project into
// the container.
func (s *Server) createAgentToken(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	_, name, ok := s.agentProject(w, r)
	if !ok {
		return
	}
	cockpit := s.cockpit
	if cockpit == nil {
		writeErr(w, 409, "agent_not_configured",
			"The agent interface is not available",
			"the agent-UI is not installed on this host", nil)
		return
	}
	ctx := r.Context()
	if !cockpit.ContainerRunning(ctx) {
		writeErr(w, 409, "agent_not_configured",
			"The agent container does not run",
			"start the agent-UI (docker compose -f /etc/aiploy/agent-ui/compose.yaml up -d)", nil)
		return
	}
	token, secret, created, err := s.agentTokenFor(name)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	domain := s.Cfg().Domain
	cfg := agentcockpit.ProjectConfig{
		API:       "https://api." + domain,
		Token:     secret,
		CAFile:    agentcockpit.CAPath,
		EnrollURL: "https://enroll." + domain,
	}
	certificate := "off"
	// The configuration of the project comes first: the enrollment inside
	// the container needs it (the client reads the API, the CA and the
	// enrollment URL from it).
	if err := cockpit.WriteProject(ctx, name, cfg); err != nil {
		log.Printf("agent configuration for %s: %v", name, err)
		writeErr(w, 502, "agent_ui_unavailable",
			"The configuration of the project could not be written into the container", err.Error(), nil)
		return
	}
	if s.Cfg().MTLSEnabled() {
		// The client certificate of the project: the key is created inside
		// the container and never leaves it.
		enrollSecret, _, err := s.st.NewEnrollToken(token.ID, "agent-"+name, 10*time.Minute)
		if err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
			return
		}
		if err := cockpit.EnrollClientCert(ctx, name, enrollSecret, "agent-"+name); err != nil {
			log.Printf("agent client certificate for %s: the enrollment failed: %v", name, err)
			certificate = "failed"
		} else {
			certificate = "enrolled"
			cfg.ClientCert = cockpit.Directory(name) + "/aiploy.crt"
			cfg.ClientKey = cockpit.Directory(name) + "/aiploy.key"
			// The configuration of the project carries the paths of the
			// pair from now on.
			if err := cockpit.WriteProject(ctx, name, cfg); err != nil {
				log.Printf("agent configuration for %s: %v", name, err)
			}
		}
	}
	// The credential helper of the agent path and the reload of the
	// locations: a changed configuration takes effect without a restart of
	// the container.
	if err := cockpit.InstallGitCredential(ctx); err != nil {
		log.Printf("agent credential helper: %v", err)
	}
	if err := cockpit.ReloadLocation(ctx); err != nil {
		log.Printf("agent location reload: %v", err)
	}
	action := "agent_token.reuse"
	if created {
		action = "agent_token.create"
	}
	s.audit(r, tok, action, name, 200)
	answer := map[string]any{
		"agent_token": map[string]any{
			"id":            token.ID,
			"created":       created,
			"role":          token.Role,
			"scope_project": token.ScopeProject,
		},
		"directory":          cockpit.Directory(name),
		"client_certificate": certificate,
	}
	if created {
		// The secret of a fresh token is shown once — the operator sees it
		// in the moment of the creation (the platform keeps it in the
		// configuration of the directory). A reused token is not shown
		// again.
		answer["token"] = secret
	}
	writeJSON(w, 200, answer)
}

// getAgentState answers the state of the agent interface of a project: the
// sessions, the directory, the token state and the GitHub connection. It is
// what the sidebar of the dashboard shows.
func (s *Server) getAgentState(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	_, name, ok := s.agentProject(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	agent := map[string]any{
		"available": false,
		"directory": "",
		"sessions":  []any{},
		"token":     map[string]any{"configured": false},
		"github":    map[string]any{},
	}
	if cockpit := s.cockpit; cockpit != nil {
		directory := cockpit.Directory(name)
		agent["directory"] = directory
		if cockpit.ContainerRunning(ctx) {
			agent["available"] = true
			if sessions, err := cockpit.Sessions(ctx, directory); err == nil {
				agent["sessions"] = sessions
			} else {
				log.Printf("agent sessions for %s: %v", name, err)
			}
		}
	}
	if token, _, ok := s.agentTokenLookup(name); ok {
		agent["token"] = map[string]any{"configured": true, "id": token.ID}
	}
	inst, has, _ := s.st.GitHubInstallation(name)
	appConfigured, _ := s.st.GitHubAppConfigured()
	githubState := map[string]any{
		"installation_id": nil,
		"app_configured":  appConfigured,
	}
	if has {
		githubState["installation_id"] = inst
	}
	if cred, ok := s.cachedWriteCredential(name); ok {
		githubState["write_credential"] = map[string]any{
			"available":  true,
			"expires_at": cred.Expires.UTC().Format(time.RFC3339),
			"scopes":     cred.Scopes,
		}
	} else {
		githubState["write_credential"] = map[string]any{"available": false}
	}
	agent["github"] = githubState
	writeJSON(w, 200, map[string]any{"agent": agent})
}

// startAgentSession starts a session in the directory of the project. The
// directory is bound in the body of the request — the OpenCode server
// ignores the query parameter and the header at the creation.
func (s *Server) startAgentSession(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	_, name, ok := s.agentProject(w, r)
	if !ok {
		return
	}
	cockpit := s.cockpit
	if cockpit == nil {
		writeErr(w, 502, "agent_ui_unavailable",
			"The agent interface is not available",
			"the agent-UI is not installed on this host", nil)
		return
	}
	session, err := cockpit.CreateSession(r.Context(), cockpit.Directory(name))
	if err != nil {
		log.Printf("agent session for %s: %v", name, err)
		writeErr(w, 502, "agent_ui_unavailable",
			"The agent interface did not answer", err.Error(), nil)
		return
	}
	s.audit(r, tok, "agent_session.create", name, 201)
	writeJSON(w, 201, map[string]any{
		"session": map[string]any{
			"id":    session.ID,
			"title": session.Title,
			"url":   "/agent/?session=" + session.ID,
		},
	})
}
