// Package api implementiert die HTTP-API aus docs/spec/02-agenten-api.md (Phase-1-Umfang).
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"aiploy/internal/agentcockpit"
	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/pki"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

type Server struct {
	cfg config.Config
	// set holds the live configuration (phase D); nil keeps the start-up
	// copy. Runtime settings are read through Cfg() so that a change over
	// PUT /v1/settings is effective for the next request.
	set     *settings.Manager
	st      *store.Store
	mgr     *deploy.Manager
	mu      sync.Mutex
	rate    map[string]map[string]int // tokenID -> minute -> count
	lastMin string
	// readAudit is the volume guard of the read events (readaudit.go):
	// tokenID -> minute -> {written, dropped, logged}.
	readAudit map[string]map[string]int
	// readAuditMin is the minute of the readAudit counters.
	readAuditMin string
	// lastReadPrune is the last run of the prune of the read events.
	lastReadPrune time.Time
	// The multiplexer is built once: the HTTP listeners and the in-process
	// dispatch of the dashboard (phase D) run their requests on the same one.
	handlerOnce sync.Once
	handler     http.Handler
	// accountExists reports whether the dashboard account exists (GET
	// /v1/health, spec 07 §4.9). The daemon start sets it: this package must
	// not import the dashboard package (which will import this one).
	accountExists func() (bool, error)
	// hosts is the manager of the attached hosts (phase D, spec 07 §4.7);
	// nil until the daemon start wires it (UseHosts).
	hosts *hosts.Manager
	// cockpit is the manager of the agent cockpit (spec 08); nil until the
	// daemon start wires it (UseAgentCockpit). Without it the agent
	// interface is not available — the endpoints of the cockpit answer
	// 409 agent_not_configured.
	cockpit *agentcockpit.Manager
	// credMu and creds hold the write credentials of the agent path in
	// the memory of the platform (spec 08 §5). They are never persisted:
	// a credential lives until it expires (about an hour).
	credMu sync.Mutex
	creds  map[string]writeCredential
}

func NewServer(cfg config.Config, st *store.Store, mgr *deploy.Manager) *Server {
	return &Server{cfg: cfg, st: st, mgr: mgr, rate: map[string]map[string]int{}, readAudit: map[string]map[string]int{}, creds: map[string]writeCredential{}}
}

// UseAgentCockpit wires the manager of the agent cockpit (spec 08). The
// daemon start calls it: the manager owns the OpenCode server of the agent
// container and the files of the project directories.
func (s *Server) UseAgentCockpit(m *agentcockpit.Manager) {
	s.cockpit = m
}

// Cfg returns the configuration the request handlers use: the current
// settings snapshot when a manager is attached, the start-up copy
// otherwise.
func (s *Server) Cfg() config.Config {
	if s.set != nil {
		return s.set.Get().Config()
	}
	return s.cfg
}

// UseSettings attaches the live configuration. Called once at daemon
// start; the server keeps no snapshot of its own afterwards.
func (s *Server) UseSettings(m *settings.Manager) { s.set = m }

// DashboardAccountStatus lets GET /v1/health report whether the operator
// account exists (spec 07 §4.9); the daemon start provides the lookup.
func (s *Server) DashboardAccountStatus(accountExists func() (bool, error)) {
	s.accountExists = accountExists
}

// dashboardHealth reports whether the dashboard is switched on
// (dashboard_listen set) and whether the operator account exists — the
// installer prints a setup code only while it does not.
func (s *Server) dashboardHealth() map[string]any {
	account := false
	if s.accountExists != nil {
		account, _ = s.accountExists()
	}
	return map[string]any{"enabled": s.Cfg().DashboardListen != "", "account": account}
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

// Body limits: authenticated endpoints may carry large values (a secret can
// be a key or a configuration blob), the unauthenticated enrollment endpoint
// must stay small — an unbounded body there would be a memory-exhaustion
// vector from any host that can reach it.
const (
	maxJSONBytes       = 1 << 20
	maxEnrollJSONBytes = 16 << 10
)

// The quotas of spec 02 ("Quotas and rate limits"):
//
//   - at most 50 projects per token;
//   - at most 3 environments of a kind per project.
//
// The daily limit of 50 deployments per project is checked in quotaOK (the
// disk limit lives there as well).
const (
	// maxProjectsPerToken is the number of projects a token may own. A
	// deleted project frees the quota again (the count skips the deleted
	// projects).
	maxProjectsPerToken = 50

	// maxEnvironmentsPerKind is the number of environments of one kind a
	// project may have. The branch environments of the kind are counted
	// with it (a branch environment IS an environment of that kind) — see
	// the comment at the check in createEnv.
	maxEnvironmentsPerKind = 3
)

// readJSON decodes a JSON body of at most maxJSONBytes. Larger bodies fail
// to decode (http.MaxBytesReader cuts the stream; it does not write a
// response itself) and the calling handler answers 400 invalid_request.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return readJSONLimit(w, r, v, maxJSONBytes)
}

// readJSONLimit is readJSON with an explicit limit.
func readJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return json.NewDecoder(r.Body).Decode(v)
}

func clientIP(r *http.Request) string {
	// The identity of the caller comes from the X-Real-IP header that Caddy
	// stamps (S-M-e: header_up overwrites a client-supplied header). Both
	// listeners are loopback-only, so a remote client cannot set the header
	// directly; a request without it comes from the host itself and uses
	// RemoteAddr.
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		return v
	}
	// SplitHostPort returns (host, port, err). The first release assigned
	// the port to "host" here, so the audit log recorded the source port of
	// a loopback request as its address (found in phase D).
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// audit writes the entry of a write action into the audit log.
//
// The insert error is logged, never swallowed silently: the store returns
// it (it used to drop it), and a lost audit entry must be visible in the
// journal. The answer of the call is not changed by a lost entry — some
// write paths audit after the body went out (the downloads), and a request
// must not fail because of its own audit row.
func (s *Server) audit(r *http.Request, tok store.Token, action, resource string, status int) {
	if err := s.st.Audit(tok.ID, action, resource, status, clientIP(r)); err != nil {
		log.Printf("api: the audit entry %q (%s) could not be written: %v", action, resource, err)
	}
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
		// One snapshot per request: the mTLS binding must judge the request
		// with the same configuration the dispatcher used for it.
		cfg := s.Cfg()
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			writeErr(w, 401, "unauthorized", "Token is missing", " Authorization: Bearer <token>", nil)
			return
		}
		full := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		tok, ok := s.st.TokenByFull(full)
		if !ok {
			writeErr(w, 401, "unauthorized", "Token invalid or revoked", "", nil)
			return
		}
		if tok.Role == "agent" && tok.ScopeProject != "" {
			// scope check happens in the handlers via {p}.
		}
		// The per-token limits of spec 02 do not apply to requests the
		// dashboard dispatched in-process (phase D): those requests carry a
		// marker in their context — never in a header a client could send —
		// and are limited per session by the dashboard itself.
		if !inProcessDispatched(r) && !s.rateOK(tok, write) {
			writeErr(w, 429, "rate_limited", "Rate limit reached", "wait briefly", nil)
			return
		}
		if !s.mtlsBindingOK(w, r, tok, cfg) {
			return
		}
		r = r.WithContext(reqWithToken(r, tok))
		next(w, r)
	}
}

// mtlsBindingOK enforces the client certificate binding (phase C2) after the
// bearer token is validated. Caddy stamps the decimal serial of the
// presented certificate into X-Aiploy-Client-Serial (S-M-e); "<nil>" or an
// empty value means that no certificate was presented.
//
//   - off: no check.
//   - header absent: a direct/loopback request (operator recovery path,
//     host-side e2e scripts) → allow.
//   - "<nil>"/empty: through Caddy without a certificate → required: 401
//     client_certificate_required; optional: allow, one audit row
//     mtls.absent for non-GET requests.
//   - a serial: looked up in client_certs; it must not be revoked or
//     expired, its token_id must equal the presented token and — when
//     X-Aiploy-Client-Fingerprint is present — the fingerprint must match.
//     Otherwise 401 client_certificate_invalid.
//
// A stale Caddyfile that proxies without stamping is indistinguishable from
// a direct loopback request here (no header = allow); the runbook check
// after enabling mtls_mode: required is therefore a request without a
// certificate from another machine, which Caddy's require_and_verify already
// fails at the TLS layer.
func (s *Server) mtlsBindingOK(w http.ResponseWriter, r *http.Request, tok store.Token, cfg config.Config) bool {
	// mtls_mode is a guarded setting (phase D): the snapshot of the request
	// decides — a confirmed switch is effective for the next request
	// without a restart.
	if !cfg.MTLSEnabled() {
		return true
	}
	// An in-process dispatch of the dashboard (phase E) is not bound to a
	// client certificate at all: the browser sign-in is password + TOTP,
	// the dashboard session (with CSRF and Origin checks) is the
	// authentication, and the dispatch marker lives in the request
	// context — no HTTP client can set it. External API callers stay
	// bound exactly as before.
	if inProcessDispatched(r) {
		return true
	}
	values, present := r.Header["X-Aiploy-Client-Serial"]
	if !present {
		return true
	}
	serialHdr := strings.TrimSpace(strings.Join(values, ","))
	if serialHdr == "" || serialHdr == "<nil>" {
		if cfg.MTLSMode == config.MTLSRequired {
			writeErr(w, 401, "client_certificate_required",
				"A client certificate is required",
				"enroll with aiploy mtls enroll, then present the certificate", nil)
			return false
		}
		if r.Method != http.MethodGet {
			s.st.Audit(tok.ID, "mtls.absent", r.URL.Path, 200, clientIP(r))
		}
		return true
	}
	cert, ok := s.lookupClientCert(serialHdr)
	if !ok {
		writeErr(w, 401, "client_certificate_invalid",
			"Client certificate is unknown, revoked or expired",
			"renew the certificate (aiploy mtls renew) or enroll again with a new enrollment token", nil)
		return false
	}
	// The binding (certificate belongs to exactly this token) does not
	// apply to a request the dashboard dispatched in-process (phase D, design
	// review): the operator's browser certificate is bound to an API token of
	// the operator, never to the dashboard's own token. Everything else stays
	// enforced here — Caddy has no revocation list, so a revoked or expired
	// browser certificate must not keep the dashboard open.
	if cert.TokenID != tok.ID && !inProcessDispatched(r) {
		writeErr(w, 401, "client_certificate_invalid",
			"Client certificate is not bound to this token", "", nil)
		return false
	}
	if fp := strings.TrimSpace(r.Header.Get("X-Aiploy-Client-Fingerprint")); fp != "" && pki.NormalizeFingerprint(fp) != pki.NormalizeFingerprint(cert.Fingerprint) {
		writeErr(w, 401, "client_certificate_invalid",
			"Client certificate fingerprint does not match", "", nil)
		return false
	}
	return true
}

// lookupClientCert resolves a stamped serial header to the stored row and
// checks revoked/expired. The Caddy placeholder delivers the serial in
// decimal; the store keeps lowercase hex without leading zeros.
func (s *Server) lookupClientCert(serialHdr string) (store.ClientCert, bool) {
	serial := canonicalSerial(serialHdr)
	if serial == "" {
		return store.ClientCert{}, false
	}
	cert, found := s.st.ClientCertBySerial(serial)
	if !found {
		return store.ClientCert{}, false
	}
	if cert.RevokedAt != "" {
		return store.ClientCert{}, false
	}
	if cert.NotAfter != "" && cert.NotAfter < time.Now().UTC().Format(time.RFC3339) {
		return store.ClientCert{}, false
	}
	return cert, true
}

// productionHidden reports whether the token must not see a production
// environment at all (spec 07 §4.3): agents get 403 and production is left
// out of every list.
func productionHidden(tok store.Token, kind string) bool {
	return kind == "production" && tok.Role != "operator"
}

// kindOperatorOnly reports the environments whose secrets, backups and
// destruction are reserved to the operator: beta (as today) and production.
func kindOperatorOnly(kind string) bool { return kind == "beta" || kind == "production" }

// scopeOK checks a project token against the path parameter.
func scopeOK(w http.ResponseWriter, r *http.Request, project string) bool {
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != project {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return false
	}
	return true
}

func requireOperator(w http.ResponseWriter, r *http.Request) bool {
	tok, _ := tokenFrom(r)
	if tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may do this", "", nil)
		return false
	}
	return true
}

func envKindFromPath(r *http.Request) string { return r.PathValue("env") }

// envName is the name of an environment in the API path: "dev", "preview",
// "beta" or "dev-<slug>" (a branch environment).
type envName struct {
	kind string
	slug string
}

// parseEnvName parses the {env} path segment.
func parseEnvName(name string) (envName, bool) {
	switch name {
	// production is the fourth kind (spec 07 §4.3); its write routes are
	// registered separately in production.go.
	case "dev", "preview", "beta", "production":
		return envName{kind: name}, true
	}
	if rest, ok := strings.CutPrefix(name, "dev-"); ok && rest != "" {
		return envName{kind: "dev", slug: rest}, true
	}
	return envName{}, false
}

// resolveEnv reads the environment of the path: the default environment of
// the kind or the branch environment with the slug.
func (s *Server) resolveEnv(project, name string) (store.Environment, bool) {
	en, ok := parseEnvName(name)
	if !ok {
		return store.Environment{}, false
	}
	if en.slug != "" {
		return s.st.EnvironmentBySlug(project, en.kind, en.slug)
	}
	return s.st.EnvironmentByKind(project, en.kind)
}

// slugOwner returns the environment of a project that uses a slug. The slug
// is the name of a branch environment in the URL, in the work directory and
// in the compose project: it must be unique in the project.
func (s *Server) slugOwner(project, slug string) (store.Environment, bool) {
	if slug == "" {
		return store.Environment{}, false
	}
	envs, _ := s.st.ListEnvironments()
	for _, e := range envs {
		if e.Project == project && e.Branch != "" && e.Slug() == slug {
			return e, true
		}
	}
	return store.Environment{}, false
}

// envResource is the name of an environment in the audit log: the branch is
// part of it.
func envResource(project, kind, branch string) string {
	if branch == "" {
		return project + "/" + kind
	}
	return project + "/" + kind + "@" + branch
}

func (s *Server) projectJSON(p store.Project) map[string]any {
	m := map[string]any{
		"name": p.Name, "repo_url": p.RepoURL, "default_branch": p.DefaultBranch,
		"compose_path": p.ComposePath, "state": p.State, "created_at": p.CreatedAt,
	}
	if p.DeployKeyPub != "" {
		m["deploy_key"] = map[string]any{"public_key": p.DeployKeyPub}
	}
	// Phase C6: the GitHub App installation of the project (number or null).
	if inst, ok, _ := s.st.GitHubInstallation(p.Name); ok {
		m["github_installation"] = inst
	} else {
		m["github_installation"] = nil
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

// projectJSONFor is projectJSON with the visibility rules of the token:
// agents do not see production environments at all (spec 07 §4.3). The
// unfiltered projectJSON stays for internal callers that already checked
// the role.
func (s *Server) projectJSONFor(p store.Project, tok store.Token) map[string]any {
	m := s.projectJSON(p)
	envs, _ := s.st.ListEnvironments()
	list := []map[string]any{}
	for _, e := range envs {
		if e.Project != p.Name || productionHidden(tok, e.Kind) {
			continue
		}
		list = append(list, s.envJSON(e))
	}
	m["environments"] = list
	return m
}

func (s *Server) envJSON(e store.Environment) map[string]any {
	m := map[string]any{
		"project": e.Project, "env": e.Kind, "state": e.State,
		"url":    e.URL(s.cfg.Domain),
		"access": map[string]any{"mode": e.AccessMode},
		"pinned": e.PinnedSHA != "",
		"drift":  false,
	}
	if e.Branch != "" {
		// A branch environment has its own URL and its own branch.
		m["branch"] = e.Branch
		m["slug"] = e.Slug()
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
	if e.ActiveSlot != "" {
		// The blue-green slot that serves the environment.
		m["slot"] = e.ActiveSlot
	}
	return m
}

func (s *Server) depJSON(d store.Deployment) map[string]any {
	m := map[string]any{
		"id": d.ID, "project": d.Project, "env": d.Env, "ref": d.Ref, "sha": d.SHA,
		"source": d.Source, "state": d.State, "phase": d.Phase,
		"started_at": d.StartedAt, "finished_at": d.FinishedAt,
	}
	if d.Branch != "" {
		m["branch"] = d.Branch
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
	mux.HandleFunc("GET /v1/whoami", s.authRead("read.whoami", s.whoami))
	mux.HandleFunc("GET /v1/health", s.authRead("read.health", s.health))
	mux.HandleFunc("POST /v1/projects", s.auth(s.createProject, true))
	mux.HandleFunc("GET /v1/projects", s.authRead("read.project.list", s.listProjects))
	mux.HandleFunc("GET /v1/projects/{p}", s.authRead("read.project.get", s.getProject))
	mux.HandleFunc("POST /v1/projects/{p}/verify", s.auth(s.verifyProject, true))
	mux.HandleFunc("DELETE /v1/projects/{p}", s.auth(s.deleteProject, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}", s.auth(s.createEnv, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}", s.authRead("read.env.get", s.getEnv))
	mux.HandleFunc("DELETE /v1/projects/{p}/environments/{env}", s.auth(s.deleteEnv, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/deployments", s.auth(s.createDeployment, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/deployments", s.authRead("read.deploy.list", s.listDeployments))
	mux.HandleFunc("GET /v1/deployments/{id}", s.authRead("read.deploy.get", s.getDeployment))
	mux.HandleFunc("GET /v1/deployments/{id}/logs", s.authRead("read.deploy.logs", s.getLogs))
	mux.HandleFunc("POST /v1/deployments/{id}/cancel", s.auth(s.cancelDeployment, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/rollback", s.auth(s.rollback, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/reconcile", s.auth(s.reconcile, true))
	mux.HandleFunc("PUT /v1/projects/{p}/environments/{env}/secrets", s.auth(s.putSecrets, true))
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/secrets", s.authRead("read.secret.list", s.listSecrets))
	mux.HandleFunc("POST /v1/tokens", s.auth(s.createToken, true))
	mux.HandleFunc("GET /v1/tokens", s.authRead("read.token.list", s.listTokens))
	mux.HandleFunc("DELETE /v1/tokens/{id}", s.auth(s.deleteToken, true))
	// mTLS as a second factor (phase C2). The enrollment itself lives on the
	// separate listener (EnrollHandler), the rest on the main listener.
	mux.HandleFunc("POST /v1/mtls/enroll-tokens", s.auth(s.createEnrollToken, true))
	mux.HandleFunc("POST /v1/mtls/renew", s.auth(s.renewClientCert, true))
	mux.HandleFunc("GET /v1/mtls/certs", s.authRead("read.mtls.cert.list", s.listClientCerts))
	mux.HandleFunc("DELETE /v1/mtls/certs/{serial}", s.auth(s.revokeClientCert, true))
	// Phase E: the browser PKCS#12 path is gone — the dashboard sign-in
	// is password + TOTP, this API keeps mTLS for agents and servers.
	mux.HandleFunc("GET /v1/overview", s.authRead("read.overview", s.overview))
	// GET /v1/audit is NOT audited: it would feed itself.
	mux.HandleFunc("GET /v1/audit", s.auth(s.auditList, false))
	// Live configuration (phase D, spec 07 §4.1): read the sources, change
	// the runtime settings. Operator only.
	mux.HandleFunc("GET /v1/settings", s.authRead("read.settings.list", s.listSettings))
	mux.HandleFunc("PUT /v1/settings", s.auth(s.putSettings, true))
	// The guarded switch of the reachability settings (phase D Pass 3,
	// spec 07 §4.1.2); registered in settings.go.
	s.registerGuardedSettingsRoutes(mux)
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/backups", s.authRead("read.backup.list", s.listBackups))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/backups", s.auth(s.createBackup, true))
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/backups/{id}/restore", s.auth(s.restoreBackup, true))
	// Phase C6/C7: GitHub App credentials, registry credentials and build
	// secrets (own files, same conventions: auth, operator rules, audit).
	s.registerGitHubRoutes(mux)
	s.registerRegistryRoutes(mux)
	// Phase F: the agent cockpit (spec 08) — the repository facts, the
	// write credential, the project-scoped token and the state of the
	// agent interface.
	s.registerAgentRoutes(mux)
	// Phase D: production and the project extensions, environment and
	// platform logs with the audit filters, metrics (own files).
	s.registerProductionRoutes(mux)
	s.registerLogsRoutes(mux)
	s.registerMetricsRoutes(mux)
	// Phase D, Pass 3: attached hosts.
	s.registerHostsRoutes(mux)
	s.handlerOnce.Do(func() { s.handler = mux })
	return s.handler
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
	writeJSON(w, status, map[string]any{"ok": status == 200, "checks": checks, "ca": s.caHealth(), "mtls": s.mtlsHealth(), "dashboard": s.dashboardHealth()})
}

// caHealth reports the CA mode and, in offline mode, the remaining lifetime
// of the intermediate (rotation planning, phase C1). It reports only the
// fields that apply — in managed mode Caddy owns the CA — and never any key
// material. An unreadable intermediate is reported as an error field.
func (s *Server) caHealth() map[string]any {
	out := map[string]any{"mode": s.cfg.CAMode}
	if s.cfg.CAMode != config.CAModeOffline {
		return out
	}
	cert, err := pki.ParseCertificateFile(filepath.Join(s.cfg.CADir, "intermediate.crt"))
	if err != nil {
		out["error"] = "intermediate certificate unreadable"
		return out
	}
	out["intermediate_not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
	out["intermediate_days_left"] = pki.DaysLeft(cert)
	return out
}

// mtlsHealth reports the mode and the fingerprint of the client CA (no key
// material). When the CA file is not readable the error is reported instead.
func (s *Server) mtlsHealth() map[string]any {
	out := map[string]any{"mode": s.Cfg().MTLSMode}
	cert, err := pki.ParseCertificateFile(filepath.Join(s.cfg.PKIDir, pki.ClientCACertFile))
	if err != nil {
		out["error"] = "client CA unreadable"
		return out
	}
	// Display format of the installers; the binding itself compares bare
	// hex (that is what Caddy stamps).
	out["client_ca_fingerprint"] = "sha256:" + pki.FingerprintCert(cert)
	return out
}

// validRepoURL restricts repository URLs: no option injection (leading -),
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
		writeErr(w, 403, "forbidden", "Project-scoped tokens must not create projects", "", nil)
		return
	}
	var body struct {
		Name          string `json:"name"`
		RepoURL       string `json:"repo_url"`
		DefaultBranch string `json:"default_branch"`
		ComposePath   string `json:"compose_path"`
	}
	if err := readJSON(w, r, &body); err != nil || body.Name == "" || body.RepoURL == "" {
		writeErr(w, 400, "invalid_request", "name and repo_url are required", "", nil)
		return
	}
	if strings.HasPrefix(body.RepoURL, "-") {
		writeErr(w, 400, "invalid_request", "repo_url must not start with -", "", nil)
		return
	}
	// allow_local_repos is a runtime setting: the snapshot decides per
	// request (phase D).
	if !validRepoURL(body.RepoURL, s.Cfg().AllowLocalRepos) {
		writeErr(w, 400, "invalid_request", "repo_url is not allowed (ssh/https only, no local paths/IPs without explicit allowance)", "", nil)
		return
	}
	if body.ComposePath != "" {
		clean := path.Clean(body.ComposePath)
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			writeErr(w, 400, "invalid_request", "compose_path must be relative and inside the repository", "", nil)
			return
		}
		body.ComposePath = clean
	}
	if !deploy.ValidName(body.Name) {
		writeErr(w, 400, "invalid_name", "Name must comply with RFC1123 (a-z,0-9,-)", "", nil)
		return
	}
	if deploy.ReservedNames[body.Name] {
		writeErr(w, 409, "reserved_name", "Name is reserved", "choose another name", nil)
		return
	}
	if _, exists := s.st.ProjectByName(body.Name); exists {
		writeErr(w, 409, "project_exists", "Project already exists", "", nil)
		return
	}
	// The quota of spec 02: at most 50 projects per token. The creator of
	// the project is the token of the call — the count is the projects the
	// token created and that are not deleted (a deleted project frees the
	// quota again).
	n, err := s.st.CountProjectsOfToken(tok.ID)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if n >= maxProjectsPerToken {
		writeErr(w, 429, "quota_exceeded", "A token may own at most 50 projects",
			"delete a project to free the quota", nil)
		return
	}
	p := store.Project{Name: body.Name, RepoURL: body.RepoURL, DefaultBranch: body.DefaultBranch, ComposePath: body.ComposePath, CreatedBy: tok.ID}
	if err := s.st.CreateProject(p); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	pub, _ := s.mgr.EnsureDeployKey(body.Name)
	// Phase D lane H1 ("configure once", spec 07 §4.8): resolve the GitHub
	// App installation already at creation, so the response carries it and
	// no further call is needed. Best effort: a failing resolution must not
	// fail the create — the project stays on the deploy-key path.
	s.autoResolveInstallation(r, tok, body.Name)
	created, _ := s.st.ProjectByName(body.Name)
	resp := map[string]any{"project": s.projectJSONFor(created, tok)}
	if pub != "" && (IsScpLikeURL(body.RepoURL) || strings.Contains(body.RepoURL, "ssh://")) {
		resp["deploy_key"] = map[string]any{
			"public_key": pub,
			"hint":       "Register it as a (read-only) deploy key in the repository, then call POST /verify.",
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
		out = append(out, s.projectJSONFor(p, tok))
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
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	writeJSON(w, 200, map[string]any{"project": s.projectJSONFor(p, tok)})
}

func (s *Server) verifyProject(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	p, ok := s.st.ProjectByName(name)
	if !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	// Phase D lane H1 (spec 07 §4.8): without a stored installation resolve
	// it now, so a private repository of the organization verifies without
	// any further call. Best effort: on failure the deploy-key path below
	// answers repo_unreadable as before.
	s.autoResolveInstallation(r, tok, name)
	// ls-remote with deploy key (for SSH) or anonymously (HTTPS).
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
	// Same credentials as the deployment pipeline (phase C6). A failure is
	// logged and falls back to the deploy key / anonymous HTTPS — a wrong or
	// rotated App key must not look exactly like a broken repository.
	extra, gerr := deploy.GitCredentialEnv(s.Cfg(), s.st, name, p.RepoURL)
	if gerr != nil {
		log.Printf("github app credentials for %s: %v (falling back to the deploy key / anonymous HTTPS)", name, gerr)
	} else {
		env = append(env, extra...)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "Repository is not readable", "Register the deploy key or check the URL", map[string]any{"details": strings.TrimSpace(string(out))})
		return
	}
	_ = s.st.UpdateProjectState(name, "active")
	created, _ := s.st.ProjectByName(name)
	// The visibility filter applies here as well: an agent verifying its
	// project must not learn the production environment or the deployment
	// id of it (the logs hole worked exactly through such an id).
	writeJSON(w, 200, map[string]any{"ok": true, "project": s.projectJSONFor(created, tok), "head": strings.TrimSpace(strings.Split(string(out), "\n")[0])})
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	// An unknown project does not exist: the answer is a 404 (spec 02, the
	// error table). The soft delete of the store updates zero rows without
	// an error, so the existence check has to happen here — otherwise the
	// deletion of an unknown project answered 200.
	p, ok := s.st.ProjectByName(name)
	if !ok || p.DeletedAt != "" {
		writeErr(w, 404, "not_found", "Project does not exist", "", nil)
		return
	}
	// beta and production protect against deletion by agents (spec 07 §4.3)
	envs, _ := s.st.ListEnvironments()
	for _, e := range envs {
		if e.Project == name && kindOperatorOnly(e.Kind) && e.DestroyedAt == "" && tok.Role != "operator" {
			writeErr(w, 403, "forbidden", "Only the operator may delete a project that has a beta or production environment", "", nil)
			return
		}
	}
	// The credentials of the project (registry, build secrets, GitHub App
	// installation) do not survive the project. They go first: a failure
	// here answers 500 while the project itself is still intact. A failure
	// after the soft delete could not be reported as 500 anymore — the
	// project would already be gone.
	if err := s.st.DeleteCredentialsOfProject(name); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The environments of the project go with it: their containers stop,
	// their routes disappear and their secrets are removed. Without this
	// the URLs of a deleted project would keep serving — the proxy renders
	// the routes of every environment that is not destroyed, and the
	// environment rows of a deleted project are not destroyed.
	for _, e := range envs {
		if e.Project != name || e.DestroyedAt != "" {
			continue
		}
		if err := s.mgr.DestroyEnvironment(name, e.Kind, e.Branch); err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
			return
		}
		// The secrets of the environment do not survive the project: a
		// re-created environment of the same name would inherit them.
		if err := s.st.DeleteSecretsOfEnvironment(e.ID); err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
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

func (s *Server) createEnv(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName := r.PathValue("p")
	name := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return
	}
	if strings.HasPrefix(name, "dev-") {
		// A branch environment is created through dev with the branch.
		writeErr(w, 400, "invalid_env", "A branch environment is created through dev with the branch parameter",
			"POST /v1/projects/{p}/environments/dev with {\"branch\": \"feature/x\"}", nil)
		return
	}
	en, ok := parseEnvName(name)
	if !ok {
		writeErr(w, 400, "invalid_env", "Environment must be dev, preview or beta", "", nil)
		return
	}
	kind := en.kind
	if kind == "production" {
		// Defense in depth behind the ServeMux precedence: the dedicated
		// route POST /v1/projects/{p}/environments/production is the only
		// way in (reserved-name check, access rules). Agents have no access
		// to production at all.
		if productionHidden(tok, kind) {
			writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
			return
		}
		writeErr(w, 409, "ref_not_allowed", "Production is created through its own route",
			"use POST /v1/projects/{p}/environments/production", nil)
		return
	}
	if _, ok := s.st.ProjectByName(projName); !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	var body struct {
		AccessMode     string `json:"access_mode"`
		AccessPassword string `json:"access_password"`
		Branch         string `json:"branch"`
	}
	_ = readJSON(w, r, &body)
	branch := strings.TrimSpace(body.Branch)
	if branch != "" {
		if kind != "dev" {
			writeErr(w, 400, "branch_not_allowed", "Only a dev environment can have a branch", "", nil)
			return
		}
		if err := store.ValidBranch(branch); err != nil {
			writeErr(w, 400, "invalid_branch", err.Error(), "", nil)
			return
		}
		// The slug of the branch is the name of the environment in the URL,
		// in the work directory and in the compose project: it must be free
		// in the project.
		if other, found := s.slugOwner(projName, store.BranchSlug(branch)); found && other.Branch != branch {
			writeErr(w, 409, "branch_conflict", "The slug of the branch is already used by another branch",
				"choose another branch", nil)
			return
		}
	}
	if _, exists := s.st.EnvironmentByBranch(projName, kind, branch); exists {
		writeErr(w, 409, "conflict", "Environment already exists", "", nil)
		return
	}
	// The quota of spec 02: at most 3 environments of a kind per project.
	//
	// The spec counts the environments "of a kind without a branch" and
	// counts the branch environments separately. The database has a UNIQUE
	// constraint on (project, kind, branch): there can be at most ONE
	// environment of a kind without a branch — the "3 without a branch" of
	// the spec can therefore never be reached (implementing it literally
	// would be dead code). The limit is applied to the environments of the
	// kind, the branch environments of that kind included (a branch
	// environment IS an environment of that kind): that is the form the
	// spec allows and it bounds the number of branch environments, which
	// the spec leaves open.
	n, err := s.st.CountEnvironmentsOfKind(projName, kind)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if n >= maxEnvironmentsPerKind {
		writeErr(w, 429, "quota_exceeded", "A project may have at most 3 environments of a kind",
			"destroy an environment of this kind first", nil)
		return
	}
	accessMode := body.AccessMode
	if accessMode != "" && accessMode != "lan" && accessMode != "token" {
		writeErr(w, 400, "invalid_request", "access_mode must be lan or token", "", nil)
		return
	}
	// Public instance: access protection is mandatory and cannot be bypassed via
	// access_mode:"lan" (review finding). The exposure is a guarded setting
	// (phase D): the snapshot decides per request.
	if s.Cfg().Exposure == "public" {
		accessMode = "token"
		if body.AccessPassword == "" && false {
			// Password is generated below.
		}
	} else if accessMode == "" {
		accessMode = "lan"
	}
	env, err := s.st.CreateEnvironment(projName, kind, branch, accessMode)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The access data is written BEFORE the reconciler starts: the
	// reconciler reads the environment and writes its desired state back —
	// it must never see an environment whose password is not stored yet.
	//
	// The write goes through the column-scoped setter: a full-row write
	// would put the access data of the snapshot (the empty hash of the
	// fresh row) into the row, and a writer with an older snapshot could
	// wipe the password afterwards.
	generated := ""
	if accessMode == "token" {
		pw := body.AccessPassword
		if pw == "" {
			// generate a random password and return it once
			pwBytes := make([]byte, 12)
			_, _ = rand.Read(pwBytes)
			pw = hex.EncodeToString(pwBytes)
			generated = pw
		}
		hash, herr := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if herr != nil {
			// A password that bcrypt cannot hash (too long) must not
			// leave the environment without one: the mode and the hash go
			// together.
			writeErr(w, 500, "internal", herr.Error(), "", nil)
			return
		}
		env.AccessHash = string(hash)
	}
	if err := s.st.SetEnvironmentAccess(env.ID, accessMode, env.AccessHash); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.reloadProxyAfterAccessChange(env)
	if kind != "dev" {
		go func() { _, _, _ = s.mgr.ReconcileEnv(projName, kind) }()
	}
	if generated != "" {
		resp := map[string]any{"environment": s.envJSON(env), "access_password": generated}
		s.audit(r, tok, "env.create", envResource(projName, kind, branch), 201)
		writeJSON(w, 201, resp)
		return
	}
	s.audit(r, tok, "env.create", envResource(projName, kind, branch), 201)
	writeJSON(w, 201, map[string]any{"environment": s.envJSON(env)})
}

// reloadProxyAfterAccessChange renders and loads the proxy configuration
// after an intentional change of the access data: the route of the
// environment must carry the new basic_auth right away and not only at the
// next monitor pass.
//
// A failed reload is logged, never fatal: the access change is stored, and
// the next monitor pass renders the route again.
//
// The reload only happens when the environment has a published port: without
// one there is no route that could carry the password.
func (s *Server) reloadProxyAfterAccessChange(env store.Environment) {
	if s.mgr == nil || env.Port <= 0 {
		return
	}
	if _, err := s.mgr.ReloadProxyCfg(s.Cfg()); err != nil {
		log.Printf("api: the proxy reload after the access change of %s/%s failed: %v", env.Project, env.Kind, err)
	}
}

func (s *Server) getEnv(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	// Agents have no access to production (spec 07 §4.3).
	if tok, _ := tokenFrom(r); productionHidden(tok, env.Kind) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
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
	env, ok := s.resolveEnv(projName, kind)
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	if kindOperatorOnly(env.Kind) && tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may destroy "+env.Kind, "", nil)
		return
	}
	if err := s.mgr.DestroyEnvironment(projName, env.Kind, env.Branch); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "env.destroy", envResource(projName, env.Kind, env.Branch), 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// quotaOK checks disk and daily limits (spec 02). Returns false and has
// already written an error response when a limit is reached.
func (s *Server) quotaOK(w http.ResponseWriter, project string) bool {
	if out, err := exec.Command("df", "--output=pcent", s.cfg.StateDir).CombinedOutput(); err == nil {
		fields := strings.Fields(string(out))
		if len(fields) >= 2 {
			pctStr := strings.TrimSuffix(fields[len(fields)-1], "%")
			var pct int
			if _, err := fmt.Sscanf(pctStr, "%d", &pct); err == nil && pct >= 92 {
				writeErr(w, 429, "quota_exceeded", "Disk is more than 92% full", "clean up old images/logs (cleanup runs daily)", nil)
				return false
			}
		}
	}
	if s.st.CountDeploymentsToday(project) >= 50 {
		writeErr(w, 429, "quota_exceeded", "Daily limit of 50 deployments reached", "try again tomorrow", nil)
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
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	if env.Kind == "production" {
		// Agents have no access to production at all (spec 07 §4.3): the
		// check runs first so the answer does not even confirm that the
		// environment exists.
		if productionHidden(tok, env.Kind) {
			writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
			return
		}
		// Production is rolled out only by promote (spec 07 §4.3): a ref
		// deployment is refused for the operator as well.
		writeErr(w, 409, "ref_not_allowed", "Production is not deployed by ref",
			"use POST /v1/projects/{p}/environments/production/promote", nil)
		return
	}
	if !s.quotaOK(w, projName) {
		return
	}
	var body struct {
		Ref string `json:"ref"`
	}
	_ = readJSON(w, r, &body)
	if env.Kind != "dev" {
		// preview/beta: the agent only triggers; the ref comes from the reconciler.
		if body.Ref != "" {
			if desiredRef, _, derr := s.mgr.DesiredFor(projName, kind); derr == nil && body.Ref != desiredRef {
				writeErr(w, 409, "ref_not_allowed", "In this environment the agent must not choose the ref", "Soll-Ref ist "+desiredRef, nil)
				return
			}
		}
		depID, created, rerr := s.mgr.ReconcileEnv(projName, env.Kind)
		if rerr != nil {
			writeErr(w, 424, "repo_unreadable", "Target state could not be determined", rerr.Error(), nil)
			return
		}
		if !created {
			cur, _ := s.st.EnvironmentByKind(projName, env.Kind)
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
		if env.Branch != "" {
			// A branch environment deploys its branch.
			ref = env.Branch
		}
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: env.Kind, Branch: env.Branch, Ref: ref,
		Source: "agent", State: "queued", Phase: "queued", TriggeredBy: tok.ID,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The new deployment replaces the deployment that is still running.
	_ = s.mgr.SupersedeOlder(projName, env.Kind, env.Branch, dep.ID)
	// Only the desired ref is written: the environment is a snapshot from
	// the beginning of the request, and a full-row write would revert what
	// the pipeline wrote in the meantime (the state, the blue-green slot,
	// the port) and the access data of the snapshot.
	env.DesiredRef = ref
	_ = s.st.SetEnvironmentDesired(env.ID, env.DesiredRef, env.DesiredSHA, env.PinnedSHA)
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
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	if env.Kind == "dev" {
		writeErr(w, 409, "ref_not_allowed", "dev is not reconciled (the agent deploys explicitly)", "", nil)
		return
	}
	if env.Kind == "production" {
		// Agents have no access to production (spec 07 §4.3); the operator
		// is refused as well: production is never reconciled, only a
		// promote or a rollback of the operator deploys there.
		if productionHidden(tok, env.Kind) {
			writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
			return
		}
		writeErr(w, 409, "ref_not_allowed", "Production is not reconciled",
			"use POST /v1/projects/{p}/environments/production/promote", nil)
		return
	}
	depID, created, err := s.mgr.ReconcileEnv(projName, env.Kind)
	if err != nil {
		writeErr(w, 424, "repo_unreadable", "Target state could not be determined", err.Error(), nil)
		return
	}
	cur, _ := s.st.EnvironmentByKind(projName, env.Kind)
	resp := map[string]any{"environment": s.envJSON(cur), "created": created}
	if depID != "" {
		if d, ok := s.st.DeploymentByID(depID); ok {
			resp["deployment"] = s.depJSON(d)
		}
	}
	s.audit(r, tok, "env.reconcile", envResource(projName, env.Kind, env.Branch), 200)
	writeJSON(w, 200, resp)
}

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	// Agents have no access to production deployments (spec 07 §4.3).
	if tok, _ := tokenFrom(r); productionHidden(tok, env.Kind) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	deps, _ := s.st.ListDeployments(projName, env.Kind, env.Branch, 20)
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
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != d.Project {
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	// A production deployment is invisible for agents (spec 07 §4.3), a
	// project-scoped one included.
	if productionHidden(tok, d.Env) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"deployment": s.depJSON(d)})
}

// cancelDeployment cancels a deployment that is queued or running.
//
// Unknown deployments and deployments of another project are not found
// (404), a deployment that cannot be canceled anymore is a conflict (409).
func (s *Server) cancelDeployment(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	id := r.PathValue("id")
	d, ok := s.st.DeploymentByID(id)
	if !ok {
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != d.Project {
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	// A production deployment is canceled by the operator only (spec 07 §4.3);
	// agents must not even learn that it exists.
	if productionHidden(tok, d.Env) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	updated, err := s.mgr.CancelDeployment(id)
	if err != nil {
		switch {
		case errors.Is(err, deploy.ErrDeploymentNotFound):
			writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		case errors.Is(err, deploy.ErrDeploymentNotCancelable):
			writeErr(w, 409, "conflict", "Deployment cannot be canceled", "the deployment is already finished", nil)
		default:
			writeErr(w, 500, "internal", err.Error(), "", nil)
		}
		return
	}
	s.audit(r, tok, "deployment.cancel", id, 202)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(updated)})
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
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
	if env.Kind == "production" {
		// Defense in depth behind the ServeMux precedence: the dedicated
		// production rollback route handles production, this generic one
		// must never — agents have no access to production at all, and the
		// operator is sent to the production rules (the target must have
		// succeeded in production).
		if productionHidden(tok, env.Kind) {
			writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
			return
		}
		writeErr(w, 409, "ref_not_allowed", "Production rolls back through its own route",
			"use POST /v1/projects/{p}/environments/production/rollback", nil)
		return
	}
	var body struct {
		To string `json:"to"`
	}
	_ = readJSON(w, r, &body)
	target := body.To
	var prev store.Deployment
	var found bool
	if target == "" || target == "previous" {
		deps, _ := s.st.ListDeployments(projName, env.Kind, env.Branch, 10)
		for _, d := range deps {
			if d.State == "succeeded" && d.ID != env.CurrentDeploymentID {
				prev, found = d, true
				break
			}
		}
		if !found {
			writeErr(w, 409, "conflict", "No earlier successful state exists", "", nil)
			return
		}
	} else {
		d, ok2 := s.st.DeploymentByID(target)
		if ok2 && d.State == "succeeded" {
			// Ein fremdes Deployment darf nie als Rollback-Ziel dienen.
			if d.Project != projName || d.Env != env.Kind || d.Branch != env.Branch {
				writeErr(w, 404, "not_found", "Deployment does not belong to this environment", "", nil)
				return
			}
			prev = d
			found = true
		} else {
			// Freies Ziel nur als hex-SHA (7–64 Zeichen), sonst Injection-Gefahr.
			if !rollbackSHARX.MatchString(target) {
				writeErr(w, 400, "invalid_sha", "Target must be a deployment ID or a hex SHA", "", nil)
				return
			}
			if env.Kind == "preview" || env.Kind == "beta" {
				// In preview and beta only a SHA that ALREADY ran
				// successfully in THIS environment is allowed (spec 02,
				// "Rollback"). A free SHA that never ran there would pin
				// the environment to a state that was never built — the
				// production path judges it the same way
				// (production.go, rollbackProduction).
				d2, ok3 := s.succeededDeploymentAtSHA(projName, env.Kind, env.Branch, target)
				if !ok3 {
					writeErr(w, 409, "conflict", "No deployment of this environment succeeded at this SHA",
						"roll back to a deployment id of "+env.Kind+" or to 'previous'", nil)
					return
				}
				prev = d2
			} else {
				// In dev every earlier SHA is allowed (spec 02): the agent
				// may roll back to a commit that is not in the history of
				// the environment.
				prev = store.Deployment{Project: projName, Env: env.Kind, Branch: env.Branch, Ref: target, SHA: target, ImageRefs: envImageRefsFallback(s.st, projName, env.Kind, env.Branch, target)}
			}
			found = true
		}
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: projName, Env: env.Kind, Branch: env.Branch, Ref: prev.Ref,
		SHA: prev.SHA, Source: "rollback", State: "queued", Phase: "queued",
		TriggeredBy: tok.ID, ImageRefs: prev.ImageRefs,
	}
	if err := s.st.CreateDeployment(dep); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The rollback replaces the deployment that is still running.
	_ = s.mgr.SupersedeOlder(projName, env.Kind, env.Branch, dep.ID)
	// Pinning: In preview/beta bleibt die Environment auf dem Zielstand, bis sich
	// the target state changes (phase 2).
	//
	// Only the desired state is written: the environment is a snapshot from
	// the beginning of the request, and a full-row write would revert what
	// the pipeline wrote in the meantime.
	if env.Kind == "preview" || env.Kind == "beta" {
		env.PinnedSHA = prev.SHA
		if dRef, dSHA, derr := s.mgr.DesiredFor(projName, env.Kind); derr == nil {
			env.DesiredRef = dRef
			env.DesiredSHA = dSHA
		}
		_ = s.st.SetEnvironmentDesired(env.ID, env.DesiredRef, env.DesiredSHA, env.PinnedSHA)
	}
	go s.mgr.RunDeployment(dep.ID)
	s.audit(r, tok, "deployment.rollback", dep.ID, 202)
	stored, _ := s.st.DeploymentByID(dep.ID)
	writeJSON(w, 202, map[string]any{"deployment": s.depJSON(stored)})
}

// succeededDeploymentAtSHA returns the deployment of an environment that
// succeeded at the given SHA. The target may be a prefix of the SHA of the
// deployment (the rollback accepts a short SHA, like the production path
// does).
//
// It is the rule of spec 02 for preview and beta: only a SHA that already
// ran successfully in THAT environment may be the target of a rollback.
func (s *Server) succeededDeploymentAtSHA(project, kind, branch, sha string) (store.Deployment, bool) {
	if sha == "" {
		return store.Deployment{}, false
	}
	deps, _ := s.st.ListDeployments(project, kind, branch, 100)
	for _, d := range deps {
		if d.State != "succeeded" || d.SHA == "" {
			continue
		}
		if d.SHA == sha || strings.HasPrefix(d.SHA, sha) {
			return d, true
		}
	}
	return store.Deployment{}, false
}

func envImageRefsFallback(st *store.Store, project, env, branch, sha string) string {
	deps, _ := st.ListDeployments(project, env, branch, 50)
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

// IsScpLikeURL is exported for other packages (deploy-key use in deploy).
func IsScpLikeURL(raw string) bool { return scpLikeRE.MatchString(raw) }

func (s *Server) putSecrets(w http.ResponseWriter, r *http.Request) {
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
	if kindOperatorOnly(env.Kind) && tok.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may set "+env.Kind+" secrets", "", nil)
		return
	}
	var body struct {
		Secrets map[string]*string `json:"secrets"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	// Two passes: first EVERY key and value is validated, then everything is
	// written. A body like {"A":"1","bad-key":"2"} must not store the "A"
	// of the same body — the state would be half-written and the caller
	// would not know which part of the body took effect.
	//
	// All problems of the body are collected, so that the caller sees every
	// one of them and does not have to find them one call at a time.
	keys := make([]string, 0, len(body.Secrets))
	for k := range body.Secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var problems []string
	keyProblem := false
	for _, k := range keys {
		if !secretKeyRE.MatchString(k) || strings.HasPrefix(k, "AIPLOY_") || strings.HasPrefix(k, "DOCKER_") || strings.HasPrefix(k, "COMPOSE_") || k == "PATH" || k == "HOME" || k == "USER" {
			problems = append(problems, "Key invalid or reserved: "+k)
			keyProblem = true
			continue
		}
		if v := body.Secrets[k]; v != nil && strings.Contains(*v, "\n") {
			problems = append(problems, "Values must not contain line breaks: "+k)
		}
	}
	if len(problems) > 0 {
		code := "invalid_secret_value"
		if keyProblem {
			code = "invalid_secret_key"
		}
		msg := problems[0]
		if len(problems) > 1 {
			msg = fmt.Sprintf("%d invalid secrets: %s", len(problems), strings.Join(problems, "; "))
		}
		writeErr(w, 400, code, msg, "", map[string]any{"errors": problems})
		return
	}
	// The write pass: the body is valid, everything is stored.
	for _, k := range keys {
		v := body.Secrets[k]
		if v == nil {
			// null deletes the secret.
			if err := s.st.DeleteSecret(env.ID, k); err != nil {
				writeErr(w, 500, "internal", err.Error(), "", nil)
				return
			}
			continue
		}
		if err := s.st.SetSecret(env.ID, k, *v); err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
			return
		}
	}
	s.audit(r, tok, "secret.set", envResource(projName, env.Kind, env.Branch), 200)
	names, _ := s.st.SecretNames(env.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "keys": names})
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return
	}
	env, ok := s.resolveEnv(projName, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	names, _ := s.st.SecretNames(env.ID)
	if names == nil {
		names = []string{}
	}
	// Agents have no access to production secrets (spec 07 §4.3).
	if tok, _ := tokenFrom(r); productionHidden(tok, env.Kind) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"keys": names})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	actor, _ := tokenFrom(r)
	if actor.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may create tokens", "", nil)
		return
	}
	var body struct {
		Name         string `json:"name"`
		Role         string `json:"role"`
		ScopeProject string `json:"scope_project"`
	}
	if err := readJSON(w, r, &body); err != nil || body.Name == "" {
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
	s.audit(r, actor, "token.create", tok.ID, 201)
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
	actor, _ := tokenFrom(r)
	if actor.Role != "operator" {
		writeErr(w, 403, "forbidden", "Only the operator may revoke tokens", "", nil)
		return
	}
	id := r.PathValue("id")
	if _, ok := s.st.TokenByID(id); !ok {
		writeErr(w, 404, "not_found", "Token not found", "", nil)
		return
	}
	if err := s.st.RevokeToken(id); err != nil {
		s.audit(r, actor, "token.revoke", id, 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, actor, "token.revoke", id, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	projects, _ := s.st.ListProjects()
	var out []map[string]any
	tok, _ := tokenFrom(r)
	for _, p := range projects {
		out = append(out, s.projectJSONFor(p, tok))
	}
	writeJSON(w, 200, map[string]any{"projects": out})
}

// backupProject resolves the project and the environment kind of a backup
// route: backups exist for beta (readable by agents as today) and for
// production (operator only, spec 07 §4.3).
func (s *Server) backupProject(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	projName := r.PathValue("p")
	name := envKindFromPath(r)
	if !scopeOK(w, r, projName) {
		return "", "", false
	}
	en, ok := parseEnvName(name)
	if !ok || (en.kind != "beta" && en.kind != "production") {
		writeErr(w, 404, "not_found", "Backups exist only for beta and production", "", nil)
		return "", "", false
	}
	if _, ok := s.st.EnvironmentByKind(projName, en.kind); !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return "", "", false
	}
	return projName, en.kind, true
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	// Agents have no access to production backups (spec 07 §4.3): the check
	// runs before the existence check, so the answer does not reveal
	// whether the environment exists.
	if tok, _ := tokenFrom(r); productionHidden(tok, envKindFromPath(r)) {
		writeErr(w, 403, "forbidden", "Agents have no access to production", "", nil)
		return
	}
	projName, kind, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	backups, err := s.mgr.ListBackupsKind(projName, kind)
	if err != nil {
		writeErr(w, 500, "internal", "Listing backups failed", err.Error(), nil)
		return
	}
	writeJSON(w, 200, map[string]any{"backups": backups})
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	projName, kind, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	backups, err := s.mgr.CreateBackupKind(projName, kind)
	if err != nil {
		writeErr(w, 500, "backup_failed", "Backup failed", err.Error(), nil)
		return
	}
	s.audit(r, tok, "backup.create", projName+"/"+kind, 201)
	writeJSON(w, 201, map[string]any{"backups": backups})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	projName, kind, ok := s.backupProject(w, r)
	if !ok {
		return
	}
	if err := s.mgr.RestoreBackupKind(projName, kind, r.PathValue("id")); err != nil {
		writeErr(w, 500, "restore_failed", "Restore failed", err.Error(), nil)
		return
	}
	s.audit(r, tok, "backup.restore", projName+"/"+kind, 202)
	writeJSON(w, 202, map[string]any{"ok": true})
}
