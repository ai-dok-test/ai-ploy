// Package api implementiert die HTTP-API aus docs/spec/02-agenten-api.md (Phase-1-Umfang).
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

type Server struct {
	cfg     config.Config
	st      *store.Store
	mgr     *deploy.Manager
	mu      sync.Mutex
	rate    map[string]map[string]int // tokenID -> minute -> count
	lastMin string
}

func NewServer(cfg config.Config, st *store.Store, mgr *deploy.Manager) *Server {
	return &Server{cfg: cfg, st: st, mgr: mgr, rate: map[string]map[string]int{}}
}

type apiError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Hint    string         `json:"hint,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

func writeErr(w http.ResponseWriter, status int, code, msg, hint string, details map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": apiError{Code: code, Message: msg, Hint: hint, Details: details}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}

func clientIP(r *http.Request) string {
	host, _, _ := strings.Cut(r.RemoteAddr, ":")
	return host
}

func (s *Server) audit(r *http.Request, tok store.Token, action, resource string, status int) {
	s.st.Audit(tok.ID, action, resource, status, clientIP(r))
}

func (s *Server) rateOK(tok store.Token, write bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	min := time.Now().UTC().Format("2006-01-02T15:04")
	if s.lastMin != min {
		s.rate = map[string]map[string]int{}
		s.lastMin = min
	}
	m := s.rate[tok.ID]
	if m == nil {
		m = map[string]int{}
		s.rate[tok.ID] = m
	}
	key := "read"
	if write {
		key = "write"
	}
	m[key]++
	if write {
		return m[key] <= 20
	}
	return m[key] <= 120
}

type ctxKey struct{}

func reqWithToken(r *http.Request, tok store.Token) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, tok)
}

func tokenFrom(r *http.Request) (store.Token, bool) {
	t, _ := r.Context().Value(ctxKey{}).(store.Token)
	return t, t.ID != ""
}

func (s *Server) auth(next http.HandlerFunc, write bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			writeErr(w, 401, "unauthorized", "Token fehlt", " Authorization: Bearer <token> senden", nil)
			return
		}
		full := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		tok, ok := s.st.TokenByFull(full)
		if !ok {
			writeErr(w, 401, "unauthorized", "Token ungültig oder widerrufen", "", nil)
			return
		}
		if tok.Role == "agent" && tok.ScopeProject != "" {
			// Scope-Prüfung erfolgt in den Handlern über {p}.
		}
		if !s.rateOK(tok, write) {
			writeErr(w, 429, "rate_limited", "Rate-Limit erreicht", "kurz warten", nil)
			return
		}
		r = r.WithContext(reqWithToken(r, tok))
		next(w, r)
	}
}

// scopeOK prüft ein Projekt-Token gegen den Pfadparameter.
func scopeOK(w http.ResponseWriter, r *http.Request, project string) bool {
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != project {
		writeErr(w, 404, "not_found", "Projekt nicht gefunden", "", nil)
		return false
	}
	return true
}

func requireOperator(w http.ResponseWriter, r *http.Request) bool {
	tok, _ := tokenFrom(r)
	if tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "Nur operator darf das", "", nil)
		return false
	}
	return true
}

func envKindFromPath(r *http.Request) string { return r.PathValue("env") }

func (s *Server) projectJSON(p store.Project) map[string]any {
	m := map[string]any{
		"name": p.Name, "repo_url": p.RepoURL, "default_branch": p.DefaultBranch,
		"compose_path": p.ComposePath, "state": p.State, "created_at": p.CreatedAt,
	}
	if p.DeployKeyPub != "" {
		m["deploy_key"] = map[string]any{"public_key": p.DeployKeyPub}
	}
	envs, _ := s.st.ListEnvironments()
	list := []map[string]any{}
	for _, e := range envs {
		if e.Project == p.Name {
			list = append(list, s.envJSON(e))
		}
	}
	m["environments"] = list
	return m
}

func (s *Server) envJSON(e store.Environment) map[string]any {
	m := map[string]any{
		"project": e.Project, "env": e.Kind, "state": e.State,
		"url":    config.EnvURL(e.Project, e.Kind, s.cfg.Domain),
		"access": map[string]any{"mode": e.AccessMode},
		"pinned": e.PinnedSHA != "",
		"drift":  false,
	}
	if e.DesiredSHA != "" {
		m["desired"] = map[string]any{"sha": e.DesiredSHA, "ref": e.DesiredRef}
		if e.CurrentDeploymentID != "" {
			if d, ok := s.st.DeploymentByID(e.CurrentDeploymentID); ok {
				m["drift"] = d.SHA != e.DesiredSHA
			}
		}
	}
	if e.CurrentDeploymentID != "" {
		if d, ok := s.st.DeploymentByID(e.CurrentDeploymentID); ok {
			m["current"] = map[string]any{
				"deployment_id": d.ID, "sha": d.SHA, "ref": d.Ref,
				"finished_at": d.FinishedAt, "healthy": d.State == "succeeded",
				"state": d.State, "phase": d.Phase,
			}
			if d.ErrorCode != "" {
				m["current_error"] = map[string]any{"code": d.ErrorCode, "message": d.ErrorMessage, "details": d.ErrorDetails}
			}
		}
	}
	if e.LastErrorCode != "" {
		m["last_error"] = map[string]any{"code": e.LastErrorCode, "message": e.LastErrorMessage}
	}
	return m
}

func (s *Server) depJSON(d store.Deployment) map[string]any {
	m := map[string]any{
		"id": d.ID, "project": d.Project, "env": d.Env, "ref": d.Ref, "sha": d.SHA,
		"source": d.Source, "state": d.State, "phase": d.Phase,
		"started_at": d.StartedAt, "finished_at": d.FinishedAt,
	}
	if d.ErrorCode != "" {
		m["error"] = map[string]any{"code": d.ErrorCode, "message": d.ErrorMessage, "details": d.ErrorDetails}
	}
	return m
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /v1/whoami", s.auth(s.whoami, false))
	mux.HandleFunc("GET /v1/health", s.auth(s.health, false))
	mux.HandleFunc("POST /v1/projects", s.auth(s.createProject, true))
	mux.HandleFunc("GET /v1/projects", s.auth(s.listProjects, false))
	mux.HandleFunc("GET /v1/projects/{p}", s.auth(s.getProject, false))
	mux.HandleFunc("POST /v1/projects/{p}/verify", s.auth(s.verifyProject, true))
	mux.HandleFunc("DELETE /v1/projects/{p}", s.auth(s.deleteProject, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}", s.auth(s.createEnv, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}", s.auth(s.getEnv, false))
	mux.HandleFunc("DELETE /v1/projects/{p}/environments/{env}", s.auth(s.deleteEnv, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/deployments", s.auth(s.createDeployment, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/deployments", s.auth(s.listDeployments, false))
	mux.HandleFunc("GET /v1/deployments/{id}", s.auth(s.getDeployment, false))
	mux.HandleFunc("GET /v1/deployments/{id}/logs", s.auth(s.getLogs, false))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/rollback", s.auth(s.rollback, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/reconcile", s.auth(s.reconcile, true))
	mux.HandleFunc("PUT /v1/projects/{p}/environments/{env}/secrets", s.auth(s.putSecrets, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/secrets", s.auth(s.listSecrets, false))
	mux.HandleFunc("POST /v1/tokens", s.auth(s.createToken, true))
	mux.HandleFunc("GET /v1/tokens", s.auth(s.listTokens, false))
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.auth(s.deleteToken, true))
	mux.HandleFunc("GET /v1/overview", s.auth(s.overview, false))
	mux.HandleFunc("GET /v1/audit", s.auth(s.auditList, false))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/backups", s.auth(s.listBackups, false))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/backups", s.auth(s.createBackup, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/backups/{id}/restore", s.auth(s.restoreBackup, true))
	return mux
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	writeJSON(w, 200, map[string]any{"name": tok.Name, "role": tok.Role, "scope_project": tok.ScopeProject})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	checks := map[string]any{}
	if out, err := exec.Command("docker", "info").CombinedOutput(); err == nil {
		checks["docker"] = "ok"
	} else {
		checks["docker"] = string(out)
	}
	if _, err := os.Stat(s.cfg.CaddyAdminSock); err == nil {
		checks["caddy"] = "ok"
	} else {
		checks["caddy"] = "admin socket fehlt"
	}
	df, _ := exec.Command("df", "--output=pcent", s.cfg.StateDir).CombinedOutput()
	checks["disk"] = strings.TrimSpace(string(df))
	status := 200
	if checks["docker"] != "ok" {
		status = 503
	}
	writeJSON(w, status, map[string]any{"ok": status == 200, "checks": checks})
}

// validRepoURL begrenzt Repository-URLs: keine Option-Injection (führendes -),
// keine lokalen Pfade ohne Freigabe, keine Loopback-/privaten IP-Literale als Host.
func validRepoURL(raw string, allowLocal bool) bool {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return false
	}
	host := ""
	isScp := scpLikeRE.MatchString(raw)
	isLocal := !strings.Contains(raw, "://") && !isScp
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			host = u.Hostname()
		}
	} else if isScp {
		rest := raw[strings.LastIndex(raw, "@")+1:]
		if h, _, ok := strings.Cut(rest, ":"); ok {
			host = h
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			// SSH/HTTPS zu internen IP-Literalen ist ein SSRF-Vektor vom Host aus.
			return false
		}
	}
	if isLocal && !allowLocal {
		return false
	}
	return true
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" {
		writeErr(w, 403, "forbidden", "Projekt-Token darf keine Projekte anlegen", "", nil)
		return
	}
	var body struct {
		Name          string `json:"name"`
		RepoURL       string `json:"repo_url"`
		DefaultBranch string `json:"default_branch"`
		ComposePath   string `json:"compose_path"`
	}
	if err := readJSON(r, &body); err != nil || body.Name == "" || body.RepoURL == "" {
		writeErr(w, 400, "invalid_request", "name und repo_url sind Pflicht", "", nil)
		return
	}
	if strings.HasPrefix(body.RepoURL, "-") {
		writeErr(w, 400, "invalid_request", "repo_url darf nicht mit - beginnen", "", nil)
		return
	}
	if !validRepoURL(body.RepoURL, s.cfg.AllowLocalRepos) {
		writeErr(w, 400, "invalid_request", "repo_url ist nicht erlaubt (nur ssh/https, keine lokalen Pfade/IPs ohne Freigabe)", "", nil)
		return
	}
	if body.ComposePath != "" {
		clean := path.Clean(body.ComposePath)
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			writeErr(w, 400, "invalid_request", "compose_path muss relativ innerhalb des Repositorys liegen", "", nil)
			return
		}
		body.ComposePath = clean
	}
	if !deploy.ValidName(body.Name) {
		writeErr(w, 400, "invalid_name", "Name muss RFC1123 entsprechen (a-z,0-9,-)", "", nil)
		return
	}
	if deploy.ReservedNames[body.Name] {
		writeErr(w, 409, "reserved_name", "Name ist reserviert", "anderen Namen wählen", nil)
		return
	}
	if _, exists := s.st.ProjectByName(body.Name); exists {
		writeErr(w, 409, "project_exists", "Projekt existiert bereits", "", nil)
		return
	}
	p := store.Project{Name: body.Name, RepoURL: body.RepoURL, DefaultBranch: body.DefaultBranch, ComposePath: body.ComposePath}
	if err := s.st.CreateProject(p); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	pub, _ := s.mgr.EnsureDeployKey(body.Name)
	created, _ := s.st.ProjectByName(body.Name)
	resp := map[string]any{"project": s.projectJSON(created)}
	if pub != "" && (IsScpLikeURL(body.RepoURL) || strings.Contains(body.RepoURL, "ssh://")) {
		resp["deploy_key"] = map[string]any{
			"public_key": pub,
			"hint":       "Als (read-only) Deploy-Key im Repository hinterlegen, danach POST /verify aufrufen.",
		}
	}
	s.audit(r, tok, "project.create", body.Name, 201)
	writeJSON(w, 201, resp)
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projects, _ := s.st.ListProjects()
	var out []map[string]any
	for _, p := range projects {
		if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != p.Name {
			continue
		}
		out = append(out, s.projectJSON(p))
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"projects": out})
}

func (s *Server) getProject(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	p, ok := s.st.ProjectByName(name)
	if !ok || p.DeletedAt != "" {
		writeErr(w, 404, "not_found", "Projekt nicht gefunden", "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"project": s.projectJSON(p)})
}

func (s *Server) verifyProject(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	p, ok := s.st.ProjectByName(name)
	if !ok {
		writeErr(w, 404, "not_found", "Projekt nicht gefunden", "", nil)
		return
	}
	// ls-remote mit Deploy-Key (falls SSH) oder anonym (HTTPS).
	work := filepath.Join(s.cfg.WorkDir(), name)
	_ = os.MkdirAll(work, 0o750)
	args := []string{"ls-remote", p.RepoURL, "HEAD"}
	cmd := exec.Command("git", args...)
	cmd.Dir = work
	env := append([]string{}, os.Environ()...)
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	if IsScpLikeURL(p.RepoURL) || strings.Contains(p.RepoURL, "ssh://") {
		key := filepath.Join(s.cfg.KeysDir(), name, "id_ed25519")
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+key+" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15")
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "Repository ist nicht lesbar", "Deploy-Key hinterlegen oder URL prüfen", map[string]any{"details": strings.TrimSpace(string(out))})
		return
	}
	_ = s.st.UpdateProjectState(name, "active")
	created, _ := s.st.ProjectByName(name)
	writeJSON(w, 200, map[string]any{"ok": true, "project": s.projectJSON(created), "head": strings.TrimSpace(strings.Split(string(out), "\n")[0])})
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	// beta schützt vor Löschung durch Agenten
	envs, _ := s.st.ListEnvironments()
	for _, e := range envs {
		if e.Project == name && e.Kind == "beta" && e.DestroyedAt == "" && tok.Role != "operator" {
			writeErr(w, 403, "forbidden", "Projekt mit beta darf nur der operator löschen", "", nil)
			return
		}
	}
	if err := s.st.SoftDeleteProject(name); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "project.delete", name, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

var validEnvKinds = map[string]bool{"dev": true, "preview": true, "beta": true}

func (s *Server) createEnv(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	if !validEnvKinds[kind] {
		writeErr(w, 400, "invalid_env", "Umgebung muss dev, preview oder beta sein", "", nil)
		return
	}
	if _, ok := s.st.ProjectByName(projName); !ok {
		writeErr(w, 404, "not_found", "Projekt nicht gefunden", "", nil)
		return
	}
	if kind == "beta" && tok.Role != "operator" {
		// Agenten dürfen beta-Umgebung anlegen? Spec: beta nicht frei verwalten —
		// anlegen erlauben, zerstören/Secrets nur operator. Anlegen ist nur Setzen des Ziels.
	}
	if _, exists := s.st.EnvironmentByKind(projName, kind); exists {
		writeErr(w, 409, "conflict", "Umgebung existiert bereits", "", nil)
		return
	}
	var body struct {
		AccessMode     string `json:"access_mode"`
		AccessPassword string `json:"access_password"`
	}
	_ = readJSON(r, &body)
	accessMode := body.AccessMode
	if accessMode != "" && accessMode != "lan" && accessMode != "token" {
		writeErr(w, 400, "invalid_request", "access_mode muss lan oder token sein", "", nil)
		return
	}
	// Öffentliche Instanz: Zugangsschutz ist Pflicht und kann nicht per
	// access_mode:"lan" umgangen werden (Review-Befund).
	if s.cfg.Exposure == "public" {
		accessMode = "token"
		if body.AccessPassword == "" && false {
			// Passwort wird unten erzeugt.
		}
	} else if accessMode == "" {
		accessMode = "lan"
	}
	env, err := s.st.CreateEnvironment(projName, kind, accessMode)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if kind != "dev" {
		go func() { _, _, _ = s.mgr.ReconcileEnv(projName, kind) }()
	}
	if accessMode == "token" && body.AccessPassword != "" {
		hash, _ := bcrypt.GenerateFromPassword([]byte(body.AccessPassword), bcrypt.DefaultCost)
		env.AccessHash = string(hash)
		_ = s.st.UpdateEnvironment(env)
	}
	if accessMode == "token" && body.AccessPassword == "" {
		// Zufallspasswort erzeugen und einmalig zurückgeben
		pwBytes := make([]byte, 12)
		_, _ = rand.Read(pwBytes)
		pw := hex.EncodeToString(pwBytes)
		hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		env.AccessHash = string(hash)
		_ = s.st.UpdateEnvironment(env)
		resp := map[string]any{"environment": s.envJSON(env), "access_password": pw}
		s.audit(r, tok, "env.create", projName+"/"+kind, 201)
		writeJSON(w, 201, resp)
		return
	}
	s.audit(r, tok, "env.create", projName+"/"+kind, 201)
	writeJSON(w, 201, map[string]any{"environment": s.envJSON(env)})
}

func (s *Server) getEnv(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"environment": s.envJSON(env)})
}

func (s *Server) deleteEnv(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, kind)
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	if kind == "beta" && tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "beta darf nur der operator zerstören", "", nil)
		return
	}
	if err := s.mgr.DestroyEnvironment(projName, kind); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	_ = env
	s.audit(r, tok, "env.destroy", projName+"/"+kind, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// quotaOK prüft Platten- und Tageslimits (Spec 02). Gibt false zurück und hat
// bereits eine Fehlantwort geschrieben, wenn ein Limit erreicht ist.
func (s *Server) quotaOK(w http.ResponseWriter, project string) bool {
	if out, err := exec.Command("df", "--output=pcent", s.cfg.StateDir).CombinedOutput(); err == nil {
		fields := strings.Fields(string(out))
		if len(fields) >= 2 {
			pctStr := strings.TrimSuffix(fields[len(fields)-1], "%")
			var pct int
			if _, err := fmt.Sscanf(pctStr, "%d", &pct); err == nil && pct >= 92 {
				writeErr(w, 429, "quota_exceeded", "Platte ist zu über 92% voll", "alte Images/Logs aufräumen (cleanup läuft täglich)", nil)
				return false
			}
		}
	}
	if s.st.CountDeploymentsToday(project) >= 50 {
		writeErr(w, 429, "quota_exceeded", "Tageslimit von 50 Deployments erreicht", "morgen erneut versuchen", nil)
		return false
	}
	return true
}

func (s *Server) createDeployment(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, kind)
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	if !s.quotaOK(w, projName) {
		return
	}
	var body struct {
		Ref string `json:"ref"`
	}
	_ = readJSON(r, &body)
	if kind != "dev" {
		// preview/beta: Der Agent stößt nur an; der Ref kommt aus dem Reconciler.
		if body.Ref != "" {
			if desiredRef, _, derr := s.mgr.DesiredFor(projName, kind); derr == nil && body.Ref != desiredRef {
				writeErr(w, 409, "ref_not_allowed", "In dieser Umgebung darf der Agent den Ref nicht wählen", "Soll-Ref ist "+desiredRef, nil)
				return
			}
		}
		depID, created, rerr := s.mgr.ReconcileEnv(projName, kind)
		if rerr != nil {
			writeErr(w, 424, "repo_unreadable", "Soll-Stand konnte nicht ermittelt werden", rerr.Error(), nil)
			return
		}
		if !created {
			cur, _ := s.st.EnvironmentByKind(projName, kind)
			resp := map[string]any{"environment": s.envJSON(cur), "drift": false}
			if cur.CurrentDeploymentID != "" {
				if d, ok := s.st.DeploymentByID(cur.CurrentDeploymentID); ok {
					resp["deployment"] = s.depJSON(d)
				}
			}
			writeJSON(w, 200, resp)
			return
		}
		stored, _ := s.st.DeploymentByID(depID)
		s.audit(r, tok, "deployment.reconcile", depID, 202)
		writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
		return
	}
	proj, _ := s.st.ProjectByName(projName)
	ref := body.Ref
	if ref == "" {
		ref = proj.DefaultBranch
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: kind, Ref: ref,
		Source: "agent", State: "queued", Phase: "queued", TriggeredBy: tok.ID,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	env.DesiredRef = ref
	_ = s.st.UpdateEnvironment(env)
	go s.mgr.RunDeployment(dep.ID)
	s.audit(r, tok, "deployment.create", dep.ID, 202)
	writeErrStatus := 202
	_ = writeErrStatus
	stored, _ := s.st.DeploymentByID(dep.ID)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
}

func (s *Server) reconcile(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	if kind == "dev" {
		writeErr(w, 409, "ref_not_allowed", "dev wird nicht abgeglichen (Agent deployt explizit)", "", nil)
		return
	}
	if _, ok := s.st.EnvironmentByKind(projName, kind); !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	depID, created, err := s.mgr.ReconcileEnv(projName, kind)
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "Soll-Stand konnte nicht ermittelt werden", err.Error(), nil)
		return
	}
	cur, _ := s.st.EnvironmentByKind(projName, kind)
	resp := map[string]any{"environment": s.envJSON(cur), "created": created}
	if depID != "" {
		if d, ok := s.st.DeploymentByID(depID); ok {
			resp["deployment"] = s.depJSON(d)
		}
	}
	s.audit(r, tok, "env.reconcile", projName+"/"+kind, 200)
	writeJSON(w, 200, resp)
}

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	deps, _ := s.st.ListDeployments(projName, envKindFromPath(r), 20)
	var out []map[string]any
	for _, d := range deps {
		out = append(out, s.depJSON(d))
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"deployments": out})
}

func (s *Server) getDeployment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, ok := s.st.DeploymentByID(id)
	if !ok {
		writeErr(w, 404, "not_found", "Deployment nicht gefunden", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != d.Project {
		writeErr(w, 404, "not_found", "Deployment nicht gefunden", "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"deployment": s.depJSON(d)})
}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, ok := s.st.DeploymentByID(id)
	if !ok {
		writeErr(w, 404, "not_found", "Deployment nicht gefunden", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != d.Project {
		writeErr(w, 404, "not_found", "Deployment nicht gefunden", "", nil)
		return
	}
	stream := r.URL.Query().Get("stream")
	tail := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		fmt.Sscanf(v, "%d", &tail)
	}
	if tail <= 0 || tail > 5000 {
		tail = 200
	}
	service := r.URL.Query().Get("service")
	var text string
	if stream == "build" {
		data, _ := os.ReadFile(d.BuildLogPath)
		text = tailStr(string(data), tail)
	} else {
		svc := service
		out, err := s.mgr.Logs(d.Project, d.Env, svc, tail)
		if err != nil {
			writeErr(w, 404, "not_found", err.Error(), "", nil)
			return
		}
		text = out
	}
	// Secret-Werte in Logs maskieren (Defense-in-depth gegen versehentliche Ausgabe).
	if env2, ok2 := s.st.EnvironmentByKind(d.Project, d.Env); ok2 {
		if sm, err := s.st.SecretsMap(env2.ID); err == nil {
			for _, v := range sm {
				if len(v) >= 4 {
					text = strings.ReplaceAll(text, v, "***")
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"deployment_id": id, "stream": stream, "logs": text})
}

func tailStr(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, kind)
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	var body struct {
		To string `json:"to"`
	}
	_ = readJSON(r, &body)
	target := body.To
	var prev store.Deployment
	var found bool
	if target == "" || target == "previous" {
		deps, _ := s.st.ListDeployments(projName, kind, 10)
		for _, d := range deps {
			if d.State == "succeeded" && d.ID != env.CurrentDeploymentID {
				prev, found = d, true
				break
			}
		}
		if !found {
			writeErr(w, 409, "conflict", "Kein früherer erfolgreicher Stand vorhanden", "", nil)
			return
		}
	} else {
		d, ok2 := s.st.DeploymentByID(target)
		if ok2 && d.State == "succeeded" {
			// Ein fremdes Deployment darf nie als Rollback-Ziel dienen.
			if d.Project != projName || d.Env != kind {
				writeErr(w, 404, "not_found", "Deployment gehört nicht zu dieser Umgebung", "", nil)
				return
			}
			prev = d
			found = true
		} else {
			// Freies Ziel nur als hex-SHA (7–64 Zeichen), sonst Injection-Gefahr.
			if !rollbackSHARX.MatchString(target) {
				writeErr(w, 400, "invalid_sha", "Ziel muss eine Deployment-ID oder eine hex-SHA sein", "", nil)
				return
			}
			prev = store.Deployment{Project: projName, Env: kind, Ref: target, SHA: target, ImageRefs: envImageRefsFallback(s.st, projName, kind, target)}
			found = true
		}
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: kind, Ref: prev.Ref,
		SHA: prev.SHA, Source: "rollback", State: "queued", Phase: "queued",
		TriggeredBy: tok.ID, ImageRefs: prev.ImageRefs,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// Pinning: In preview/beta bleibt die Umgebung auf dem Zielstand, bis sich
	// der Soll-Stand ändert (Phase 2).
	if kind == "preview" || kind == "beta" {
		env.PinnedSHA = prev.SHA
		if dRef, dSHA, derr := s.mgr.DesiredFor(projName, kind); derr == nil {
			env.DesiredRef = dRef
			env.DesiredSHA = dSHA
		}
		_ = s.st.UpdateEnvironment(env)
	}
	go s.mgr.RunDeployment(dep.ID)
	s.audit(r, tok, "deployment.rollback", dep.ID, 202)
	stored, _ := s.st.DeploymentByID(dep.ID)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
}

func envImageRefsFallback(st *store.Store, project, env, sha string) string {
	deps, _ := st.ListDeployments(project, env, 50)
	for _, d := range deps {
		if d.SHA == sha && d.ImageRefs != "" {
			return d.ImageRefs
		}
	}
	return ""
}

var secretKeyRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

var rollbackSHARX = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// scpLikeRE erkennt SCP-URLs wie git@github.com:org/repo.git oder root@host:/srv/repo.git.
var scpLikeRE = regexp.MustCompile(`^[^/@\s]+@[^/:\s]+:.+$`)

// IsScpLikeURL ist für andere Pakete sichtbar (Deploy-Key-Nutzung in deploy).
func IsScpLikeURL(raw string) bool { return scpLikeRE.MatchString(raw) }

func (s *Server) putSecrets(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	if kind == "beta" && tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "beta-Secrets darf nur der operator setzen", "", nil)
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, kind)
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	var body struct {
		Secrets map[string]*string `json:"secrets"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Ungültiges JSON", "", nil)
		return
	}
	for k, v := range body.Secrets {
		if !secretKeyRE.MatchString(k) || strings.HasPrefix(k, "AIPLOY_") || strings.HasPrefix(k, "DOCKER_") || strings.HasPrefix(k, "COMPOSE_") || k == "PATH" || k == "HOME" || k == "USER" {
			writeErr(w, 400, "invalid_secret_key", "Schlüssel ungültig oder reserviert: "+k, "", nil)
			return
		}
		if v == nil {
			_ = s.st.DeleteSecret(env.ID, k)
		} else {
			if strings.Contains(*v, "\n") {
				writeErr(w, 400, "invalid_secret_value", "Werte dürfen keine Zeilenumbrüche enthalten", "", nil)
				return
			}
			if err := s.st.SetSecret(env.ID, k, *v); err != nil {
				writeErr(w, 500, "internal", err.Error(), "", nil)
				return
			}
		}
	}
	s.audit(r, tok, "secret.set", projName+"/"+kind, 200)
	names, _ := s.st.SecretNames(env.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "keys": names})
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.st.EnvironmentByKind(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return
	}
	names, _ := s.st.SecretNames(env.ID)
	if names == nil {
		names = []string{}
	}
	writeJSON(w, 200, map[string]any{"keys": names})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	var body struct {
		Name         string `json:"name"`
		Role         string `json:"role"`
		ScopeProject string `json:"scope_project"`
	}
	if err := readJSON(r, &body); err != nil || body.Name == "" {
		writeErr(w, 400, "invalid_request", "name ist Pflicht", "", nil)
		return
	}
	if body.Role == "" {
		body.Role = "agent"
	}
	full, tok, err := s.st.NewToken(body.Name, body.Role, body.ScopeProject)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	writeJSON(w, 201, map[string]any{"token": full, "id": tok.ID, "name": tok.Name, "role": tok.Role, "scope_project": tok.ScopeProject})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	toks, _ := s.st.ListTokens()
	var out []map[string]any
	for _, t := range toks {
		out = append(out, map[string]any{"id": t.ID, "name": t.Name, "role": t.Role, "scope_project": t.ScopeProject, "revoked_at": t.RevokedAt})
	}
	writeJSON(w, 200, map[string]any{"tokens": out})
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	id := r.PathValue("id")
	if err := s.st.RevokeToken(id); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	projects, _ := s.st.ListProjects()
	var out []map[string]any
	for _, p := range projects {
		out = append(out, s.projectJSON(p))
	}
	writeJSON(w, 200, map[string]any{"projects": out})
}

func (s *Server) backupProject(w http.ResponseWriter, r *http.Request) (string, bool) {
	projName := r.PathValue("p")
	kind := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return "", false
	}
	if kind != "beta" {
		writeErr(w, 404, "not_found", "Backups gibt es nur für beta", "", nil)
		return "", false
	}
	if _, ok := s.st.EnvironmentByKind(projName, kind); !ok {
		writeErr(w, 404, "not_found", "Umgebung nicht gefunden", "", nil)
		return "", false
	}
	return projName, true
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	projName, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	backups, err := s.mgr.ListBackups(projName)
	if err != nil {
		writeErr(w, 500, "internal", "Backups auflisten fehlgeschlagen", err.Error(), nil)
		return
	}
	writeJSON(w, 200, map[string]any{"backups": backups})
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	projName, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	backups, err := s.mgr.CreateBackup(projName)
	if err != nil {
		writeErr(w, 500, "backup_failed", "Backup fehlgeschlagen", err.Error(), nil)
		return
	}
	s.audit(r, tok, "backup.create", projName+"/beta", 201)
	writeJSON(w, 201, map[string]any{"backups": backups})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	projName, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	if err := s.mgr.RestoreBackup(projName, r.PathValue("id")); err != nil {
		writeErr(w, 500, "restore_failed", "Wiederherstellung fehlgeschlagen", err.Error(), nil)
		return
	}
	s.audit(r, tok, "backup.restore", projName+"/beta", 202)
	writeJSON(w, 202, map[string]any{"ok": true})
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	entries, _ := s.st.ListAudit(100)
	writeJSON(w, 200, map[string]any{"audit": entries})
}
