package api

// Tests of the GitHub App endpoints (phase C6): operator-only writes,
// scoped reads, validation, audit rows and the rule that no private key and
// no token ever reach a response.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

var (
	ghKeyOnce sync.Once
	ghKeyPEM  string
)

// ghTestKey returns a fixed RSA test key PEM (generated once).
func ghTestKey(t *testing.T) string {
	t.Helper()
	ghKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		ghKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	})
	return ghKeyPEM
}

// setupGitHubAPI is setup() with a GitHub API override (the mock URL for
// the installation resolution).
func setupGitHubAPI(t *testing.T, ghURL string) testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	if ghURL != "" {
		cfg.GitHubAPIURL = ghURL
	}
	startFakeCaddy(t, cfg.CaddyAdminSock)
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := deploy.NewManager(cfg, st)
	srv := NewServer(cfg, st, mgr)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	agent, _, _ := st.NewToken("agent", "agent", "")
	oper, _, _ := st.NewToken("operator", "operator", "")
	scoped, _, _ := st.NewToken("scoped", "agent", "shop")
	return testEnv{srv: ts, agent: agent, oper: oper, scoped: scoped, st: st, api: srv}
}

// ghAudit reports whether an audit action exists.
func ghAudit(t *testing.T, e testEnv, action string) bool {
	t.Helper()
	entries, err := e.st.ListAudit(200)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, entry := range entries {
		if entry["action"] == action {
			return true
		}
	}
	return false
}

// The App credential CRUD: operator-only, key never in a response, audit
// rows on set and delete.
func TestGitHubAppCRUDPermissionsAndAudit(t *testing.T) {
	e := setupGitHubAPI(t, "")
	key := ghTestKey(t)
	body := map[string]any{"app_id": "12345", "private_key": key}

	// Before the first set nothing is configured.
	code, m := e.do(t, "GET", "/v1/github-app", e.oper, nil)
	if code != 200 {
		t.Fatalf("get before set code=%d m=%v", code, m)
	}
	app, _ := m["github_app"].(map[string]any)
	if app["key_set"] != false || app["app_id"] != nil {
		t.Errorf("empty app state = %v", app)
	}

	// An agent may neither set, read nor delete.
	if code, _ := e.do(t, "PUT", "/v1/github-app", e.agent, body); code != 403 {
		t.Errorf("agent put code=%d, want 403", code)
	}
	if code, _ := e.do(t, "GET", "/v1/github-app", e.agent, nil); code != 403 {
		t.Errorf("agent get code=%d, want 403", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/github-app", e.agent, nil); code != 403 {
		t.Errorf("agent delete code=%d, want 403", code)
	}

	// The operator sets the App credentials.
	code, m = e.do(t, "PUT", "/v1/github-app", e.oper, body)
	if code != 200 {
		t.Fatalf("put code=%d m=%v", code, m)
	}
	if !ghAudit(t, e, "github_app.set") {
		t.Error("github_app.set is missing from the audit log")
	}

	// GET reports the app id, key_set and the fingerprint — never the key.
	code, m = e.do(t, "GET", "/v1/github-app", e.oper, nil)
	if code != 200 {
		t.Fatalf("get code=%d", code)
	}
	app, _ = m["github_app"].(map[string]any)
	if app["app_id"] != "12345" || app["key_set"] != true {
		t.Errorf("app state = %v", app)
	}
	fp, _ := app["key_fingerprint"].(string)
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("fingerprint = %q, want a SHA256: prefix", fp)
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Errorf("the response contains private key material: %s", raw)
	}

	// An update replaces the app id.
	code, m = e.do(t, "PUT", "/v1/github-app", e.oper, map[string]any{"app_id": "99", "private_key": key})
	if code != 200 {
		t.Fatalf("update code=%d m=%v", code, m)
	}
	code, m = e.do(t, "GET", "/v1/github-app", e.oper, nil)
	app, _ = m["github_app"].(map[string]any)
	if app["app_id"] != "99" {
		t.Errorf("update lost: %v", app)
	}

	// The operator deletes; afterwards nothing is configured.
	if code, _ := e.do(t, "DELETE", "/v1/github-app", e.oper, nil); code != 200 {
		t.Errorf("delete code=%d", code)
	}
	if !ghAudit(t, e, "github_app.delete") {
		t.Error("github_app.delete is missing from the audit log")
	}
	code, m = e.do(t, "GET", "/v1/github-app", e.oper, nil)
	app, _ = m["github_app"].(map[string]any)
	if app["key_set"] != false {
		t.Errorf("after delete: %v", app)
	}
}

// Validation: app_id digits only, the key must parse as RSA private key.
func TestGitHubAppValidation(t *testing.T) {
	e := setupGitHubAPI(t, "")
	key := ghTestKey(t)
	cases := []struct {
		name string
		body map[string]any
	}{
		{"app id not numeric", map[string]any{"app_id": "12a4", "private_key": key}},
		{"app id empty", map[string]any{"app_id": "", "private_key": key}},
		{"app id with space", map[string]any{"app_id": "12 4", "private_key": key}},
		{"key garbage", map[string]any{"app_id": "12345", "private_key": "definitely not a pem"}},
		{"key empty", map[string]any{"app_id": "12345", "private_key": ""}},
		{"both empty", map[string]any{}},
	}
	for _, tc := range cases {
		if code, _ := e.do(t, "PUT", "/v1/github-app", e.oper, tc.body); code != 400 {
			t.Errorf("%s: code=%d, want 400", tc.name, code)
		}
	}
	// A body that is not a JSON object at all.
	if code, _ := e.do(t, "PUT", "/v1/github-app", e.oper, "no-object"); code != 400 {
		t.Errorf("non-object body code=%d, want 400", code)
	}
}

// The per-project installation: operator writes, scoped read, audit rows,
// and the installation appears in the project JSON.
func TestProjectGitHubPermissionsAndAudit(t *testing.T) {
	e := setupGitHubAPI(t, "")
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("create shop code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"}); code != 201 {
		t.Fatalf("create blog code=%d", code)
	}

	// Agents may not write (operator only).
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/github", e.agent, map[string]any{"installation_id": 456}); code != 403 {
		t.Errorf("agent put code=%d, want 403", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/github", e.scoped, nil); code != 403 {
		t.Errorf("scoped delete code=%d, want 403", code)
	}

	code, m := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{"installation_id": 456})
	if code != 200 {
		t.Fatalf("put code=%d m=%v", code, m)
	}
	if m["installation_id"] != float64(456) {
		t.Errorf("installation_id = %v, want 456", m["installation_id"])
	}
	if !ghAudit(t, e, "github_installation.set") {
		t.Error("github_installation.set is missing from the audit log")
	}

	// GET: operator, unscoped agent and the scoped agent of its own project
	// may read; a foreign project is not found.
	code, m = e.do(t, "GET", "/v1/projects/shop/github", e.oper, nil)
	if code != 200 || m["installation_id"] != float64(456) {
		t.Errorf("oper get code=%d m=%v", code, m)
	}
	if m["app_configured"] != false {
		t.Errorf("app_configured = %v, want false (no App set)", m["app_configured"])
	}
	code, m = e.do(t, "GET", "/v1/projects/shop/github", e.scoped, nil)
	if code != 200 || m["installation_id"] != float64(456) {
		t.Errorf("scoped own get code=%d m=%v", code, m)
	}
	if code, _ = e.do(t, "GET", "/v1/projects/blog/github", e.scoped, nil); code != 404 {
		t.Errorf("scoped foreign get code=%d, want 404", code)
	}

	// The project JSON carries the installation (number or null).
	_, m = e.do(t, "GET", "/v1/projects/shop", e.agent, nil)
	proj, _ := m["project"].(map[string]any)
	if proj["github_installation"] != float64(456) {
		t.Errorf("project github_installation = %v, want 456", proj["github_installation"])
	}
	_, m = e.do(t, "GET", "/v1/projects/blog", e.agent, nil)
	proj, _ = m["project"].(map[string]any)
	if v, ok := proj["github_installation"]; !ok || v != nil {
		t.Errorf("project github_installation = %v (present=%v), want null", v, ok)
	}

	// No private key or token anywhere in the responses.
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), "ghs_") {
		t.Errorf("a secret leaked into a response: %s", raw)
	}

	// Delete is operator-only and audited; afterwards the installation is
	// null again.
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/github", e.scoped, nil); code != 403 {
		t.Errorf("scoped delete code=%d, want 403", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/github", e.oper, nil); code != 200 {
		t.Errorf("delete code=%d", code)
	}
	if !ghAudit(t, e, "github_installation.delete") {
		t.Error("github_installation.delete is missing from the audit log")
	}
	_, m = e.do(t, "GET", "/v1/projects/shop/github", e.oper, nil)
	if m["installation_id"] != nil {
		t.Errorf("after delete: %v", m)
	}

	// Unknown projects are not found.
	if code, _ := e.do(t, "PUT", "/v1/projects/unknown/github", e.oper, map[string]any{"installation_id": 1}); code != 404 {
		t.Errorf("put unknown code=%d, want 404", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/unknown/github", e.oper, nil); code != 404 {
		t.Errorf("delete unknown code=%d, want 404", code)
	}
}

// Validation of the installation id.
func TestProjectGitHubValidation(t *testing.T) {
	e := setupGitHubAPI(t, "")
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	for _, bad := range []any{0, -3, "456", 4.5} {
		if code, _ := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{"installation_id": bad}); code != 400 {
			t.Errorf("installation_id %v: code=%d, want 400", bad, code)
		}
	}
}

// mockGHAPI is the mock of the GitHub API for the resolution test.
type mockGHAPI struct {
	*httptest.Server
	mu         sync.Mutex
	requests   []string
	failStatus int // 0 answers normally; >0 fails every resolution
}

func newMockGHAPI(t *testing.T) *mockGHAPI {
	t.Helper()
	m := &mockGHAPI{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.requests = append(m.requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		m.mu.Unlock()
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/installation") {
			if status := m.failStatusNow(); status != 0 {
				// A failing resolution (404: the App is not installed on
				// the repository; 500: GitHub outage) must not be fatal.
				w.WriteHeader(status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id": 789}`)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":"ghs_resolve_token","expires_at":%q}`, time.Now().Add(10*time.Minute).UTC().Format(time.RFC3339))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(m.Close)
	return m
}

// failResolutions makes the mock answer every installation resolution with
// the given HTTP status (0 = answer normally) — the deploy-key fallback
// tests of lane H1.
func (m *mockGHAPI) failResolutions(status int) {
	m.mu.Lock()
	m.failStatus = status
	m.mu.Unlock()
}

func (m *mockGHAPI) failStatusNow() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.failStatus
}

// requestCount reports how many requests reached the mock.
func (m *mockGHAPI) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

// resolutionCount counts the installation resolution requests only (the
// token exchanges are separate calls and must not count as a resolution).
func (m *mockGHAPI) resolutionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, req := range m.requests {
		if strings.HasPrefix(req, "GET ") && strings.HasSuffix(req, "/installation") {
			n++
		}
	}
	return n
}

// ghAuditCount counts the audit rows with the action.
func ghAuditCount(t *testing.T, e testEnv, action string) int {
	t.Helper()
	entries, err := e.st.ListAudit(500)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	n := 0
	for _, entry := range entries {
		if entry["action"] == action {
			n++
		}
	}
	return n
}

// Without an installation_id the installation is resolved through the App
// JWT — but only for github.com URLs, and only with a configured App.
func TestProjectGitHubResolveInstallation(t *testing.T) {
	gh := newMockGHAPI(t)
	e := setupGitHubAPI(t, gh.URL)
	key := ghTestKey(t)
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"}); code != 201 {
		t.Fatalf("create shop code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"}); code != 201 {
		t.Fatalf("create blog code=%d", code)
	}

	// Without an App the resolution is refused (409), a non-github URL
	// always needs an explicit id.
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{}); code != 409 {
		t.Errorf("resolve without app code=%d, want 409", code)
	}
	if code, _ := e.do(t, "PUT", "/v1/projects/blog/github", e.oper, map[string]any{}); code != 400 {
		t.Errorf("resolve for a non-github URL code=%d, want 400", code)
	}

	// With the App configured the installation is resolved.
	if err := e.st.SetGitHubApp("12345", key); err != nil {
		t.Fatal(err)
	}
	code, m := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{})
	if code != 200 {
		t.Fatalf("resolve code=%d m=%v", code, m)
	}
	if m["installation_id"] != float64(789) {
		t.Errorf("installation_id = %v, want 789", m["installation_id"])
	}
	gh.mu.Lock()
	reqs := append([]string{}, gh.requests...)
	gh.mu.Unlock()
	if len(reqs) != 1 || !strings.HasPrefix(reqs[0], "GET /repos/org/repo/installation Bearer ") {
		t.Errorf("mock requests = %v, want one installation resolution with the bearer JWT", reqs)
	}
	if !strings.Contains(reqs[0], ".") {
		t.Errorf("the authorization header is not a JWT: %q", reqs[0])
	}
}

// --- Phase D lane H1: automatic resolution (spec 07 §4.8) ---

// A new project with a github.com URL carries its installation without any
// further call; SSH, non-GitHub https and local paths are never resolved.
func TestAutoResolveOnCreate(t *testing.T) {
	gh := newMockGHAPI(t)
	e := setupGitHubAPI(t, gh.URL)
	if err := e.st.SetGitHubApp("12345", ghTestKey(t)); err != nil {
		t.Fatal(err)
	}

	// The github.com project is resolved at creation: the answer already
	// carries the installation, one audit row, exactly one mock request.
	code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"})
	if code != 201 {
		t.Fatalf("create shop code=%d m=%v", code, m)
	}
	proj, _ := m["project"].(map[string]any)
	if proj["github_installation"] != float64(789) {
		t.Fatalf("github_installation = %v, want 789 (resolved at creation)", proj["github_installation"])
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 1 {
		t.Fatalf("github_installation.auto audit rows = %d, want 1", n)
	}
	if inst, ok, _ := e.st.GitHubInstallation("shop"); !ok || inst != 789 {
		t.Fatalf("stored installation = %d (ok=%v), want 789", inst, ok)
	}

	// No further call: plain reads answer from the store, the mock stays
	// quiet.
	e.do(t, "GET", "/v1/projects/shop", e.agent, nil)
	e.do(t, "GET", "/v1/projects/shop/github", e.agent, nil)
	if n := gh.requestCount(); n != 1 {
		t.Fatalf("mock requests after reads = %d, want 1 (the creation resolution)", n)
	}

	// Other URLs are never resolved and never audited.
	for _, tc := range []struct{ name, kind, repo string }{
		{"sshproj", "ssh", "git@github.com:org/other.git"},
		{"gitlabproj", "non-github https", "https://gitlab.example.com/org/repo.git"},
		{"localproj", "local path", "/tmp/localrepo"},
	} {
		code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": tc.name, "repo_url": tc.repo})
		if code != 201 {
			t.Fatalf("create %s (%s) code=%d m=%v", tc.name, tc.kind, code, m)
		}
		proj, _ := m["project"].(map[string]any)
		if v, ok := proj["github_installation"]; !ok || v != nil {
			t.Errorf("%s (%s): github_installation = %v (present=%v), want null", tc.name, tc.kind, v, ok)
		}
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 1 {
		t.Errorf("github_installation.auto audit rows = %d, want 1", n)
	}
	if gh.requestCount() != 1 {
		t.Errorf("mock requests = %d, want 1", gh.requestCount())
	}
}

// A project created while no App is configured gets no resolution and no
// error — the plain 201 answer as before.
func TestAutoResolveWithoutApp(t *testing.T) {
	gh := newMockGHAPI(t)
	e := setupGitHubAPI(t, gh.URL)
	code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"})
	if code != 201 {
		t.Fatalf("create code=%d m=%v", code, m)
	}
	if m["error"] != nil {
		t.Errorf("the create answered an error without a configured App: %v", m["error"])
	}
	proj, _ := m["project"].(map[string]any)
	if v, ok := proj["github_installation"]; !ok || v != nil {
		t.Errorf("github_installation = %v (present=%v), want null", v, ok)
	}
	if gh.requestCount() != 0 {
		t.Errorf("the mock was contacted without a configured App: %d requests", gh.requestCount())
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 0 {
		t.Errorf("github_installation.auto audit rows = %d, want 0", n)
	}
}

// A failing resolution (404: App not installed on the repository, 500:
// outage) is not fatal: the create stays 201 with a null installation and
// the verify answers repo_unreadable as today — the deploy-key path.
func TestAutoResolveFailureKeepsDeployKey(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			gh := newMockGHAPI(t)
			gh.failResolutions(status)
			e := setupGitHubAPI(t, gh.URL)
			if err := e.st.SetGitHubApp("12345", ghTestKey(t)); err != nil {
				t.Fatal(err)
			}
			// Hermetic: git's HTTPS traffic goes through a dead local
			// proxy, so ls-remote fails fast (the mock itself is loopback
			// and is never proxied).
			t.Setenv("https_proxy", "http://127.0.0.1:1")

			// The create stays 201 with a null installation and logs the
			// failed resolution — with the project name, never secrets.
			var logs string
			var code int
			var m map[string]any
			logs = captureLog(t, func() {
				code, m = e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"})
			})
			if code != 201 {
				t.Fatalf("create code=%d m=%v, want 201", code, m)
			}
			proj, _ := m["project"].(map[string]any)
			if v, ok := proj["github_installation"]; !ok || v != nil {
				t.Fatalf("github_installation = %v (present=%v), want null", v, ok)
			}
			if !strings.Contains(logs, "auto-resolve") || !strings.Contains(logs, "shop") {
				t.Errorf("the failed resolution was not logged with the project name: %s", logs)
			}
			if strings.Contains(logs, "PRIVATE KEY") || strings.Contains(logs, "ghs_") {
				t.Errorf("the log contains secret material: %s", logs)
			}
			if n := ghAuditCount(t, e, "github_installation.auto"); n != 0 {
				t.Fatalf("github_installation.auto audit rows = %d, want 0", n)
			}

			// Verify answers repo_unreadable as today.
			code, m = e.do(t, "POST", "/v1/projects/shop/verify", e.oper, nil)
			if code != 424 || errCode(t, m) != "repo_unreadable" {
				t.Fatalf("verify code=%d m=%v, want repo_unreadable", code, m)
			}

			// The deployment path returns no header (the store write of the
			// pipeline log line is proven in internal/deploy).
			ghCfg := config.Defaults()
			ghCfg.GitHubAPIURL = gh.URL
			env, gerr := deploy.GitCredentialEnv(ghCfg, e.st, "shop", "https://github.com/org/repo.git")
			if gerr != nil || env != nil {
				t.Fatalf("GitCredentialEnv = %v, %v, want nil, nil", env, gerr)
			}
			if _, ok, _ := e.st.GitHubInstallation("shop"); ok {
				t.Error("a failed resolution stored an installation")
			}
			if n := ghAuditCount(t, e, "github_installation.auto"); n != 0 {
				t.Errorf("github_installation.auto audit rows = %d, want 0", n)
			}
		})
	}
}

// The verification resolves a missing installation before ls-remote runs:
// a project created before the App was configured gets its installation at
// the first verify, audited under the caller's token.
func TestVerifyResolvesMissingInstallation(t *testing.T) {
	gh := newMockGHAPI(t)
	e := setupGitHubAPI(t, gh.URL)
	// Hermetic: git's HTTPS traffic goes through a dead local proxy, so the
	// ls-remote of the verify fails fast (the mock itself is loopback and
	// is never proxied).
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"}); code != 201 {
		t.Fatalf("create code=%d", code)
	}
	if gh.requestCount() != 0 {
		t.Fatalf("resolution at creation without an App: %d mock requests, want 0", gh.requestCount())
	}
	if err := e.st.SetGitHubApp("12345", ghTestKey(t)); err != nil {
		t.Fatal(err)
	}

	// The mock token cannot read the real repository, so ls-remote fails —
	// repo_unreadable as today. What matters here: the resolution ran
	// before it and was stored and audited.
	code, m := e.do(t, "POST", "/v1/projects/shop/verify", e.oper, nil)
	if code != 424 || errCode(t, m) != "repo_unreadable" {
		t.Fatalf("verify code=%d m=%v, want repo_unreadable", code, m)
	}
	if inst, ok, _ := e.st.GitHubInstallation("shop"); !ok || inst != 789 {
		t.Fatalf("stored installation after verify = %d (ok=%v), want 789", inst, ok)
	}
	rows, err := e.st.ListAudit(500)
	if err != nil {
		t.Fatal(err)
	}
	oper, ok := e.st.TokenByFull(e.oper)
	if !ok {
		t.Fatal("operator token not found")
	}
	found := 0
	for _, row := range rows {
		if row["action"] == "github_installation.auto" {
			found++
			if row["token_id"] != oper.ID {
				t.Errorf("audit token_id = %v, want the caller's token id %s", row["token_id"], oper.ID)
			}
			if row["resource"] != "shop" {
				t.Errorf("audit resource = %v, want shop", row["resource"])
			}
		}
	}
	if found != 1 {
		t.Errorf("github_installation.auto audit rows = %d, want 1", found)
	}
}

// The "check GitHub connection" endpoint of the project page: reports the
// stored installation, resolves on demand, answers the URL and App state —
// project scope as usual.
func TestProjectGitHubCheck(t *testing.T) {
	gh := newMockGHAPI(t)
	e := setupGitHubAPI(t, gh.URL)
	if code, _ := e.do(t, "POST", "/v1/projects", e.oper, map[string]any{"name": "blog", "repo_url": "https://gitlab.example.com/org/repo.git"}); code != 201 {
		t.Fatalf("create blog code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.oper, map[string]any{"name": "shop", "repo_url": "https://github.com/org/repo.git"}); code != 201 {
		t.Fatalf("create shop code=%d", code)
	}

	// Not GitHub: answered without any resolution attempt.
	code, m := e.do(t, "POST", "/v1/projects/blog/github/check", e.oper, nil)
	if code != 200 {
		t.Fatalf("check blog code=%d m=%v", code, m)
	}
	if m["installed"] != false || m["installation_id"] != nil || m["repo_url_is_github"] != false || m["app_configured"] != false || m["error"] != "" {
		t.Fatalf("check blog = %v", m)
	}

	// App missing: nothing stored, no resolution, no audit row.
	code, m = e.do(t, "POST", "/v1/projects/shop/github/check", e.oper, nil)
	if code != 200 {
		t.Fatalf("check shop without app code=%d m=%v", code, m)
	}
	if m["installed"] != false || m["installation_id"] != nil || m["repo_url_is_github"] != true || m["app_configured"] != false || m["error"] != "" {
		t.Fatalf("check shop without app = %v", m)
	}
	if gh.requestCount() != 0 {
		t.Fatalf("the mock was contacted without a configured App: %v", gh.requestCount())
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 0 {
		t.Fatalf("github_installation.auto audit rows = %d, want 0", n)
	}

	// Newly resolved: with the App configured the check resolves on demand
	// and audits github_installation.auto once.
	if err := e.st.SetGitHubApp("12345", ghTestKey(t)); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "POST", "/v1/projects/shop/github/check", e.oper, nil)
	if code != 200 {
		t.Fatalf("check shop code=%d m=%v", code, m)
	}
	if m["installed"] != true || m["installation_id"] != float64(789) || m["app_configured"] != true || m["repo_url_is_github"] != true || m["error"] != "" {
		t.Fatalf("check shop (newly resolved) = %v", m)
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 1 {
		t.Fatalf("github_installation.auto audit rows = %d, want 1", n)
	}

	// Stored: a second check reports it without contacting GitHub.
	code, m = e.do(t, "POST", "/v1/projects/shop/github/check", e.oper, nil)
	if m["installed"] != true || m["installation_id"] != float64(789) {
		t.Fatalf("check shop (stored) = %v", m)
	}
	if gh.requestCount() != 1 {
		t.Errorf("mock requests after the stored check = %d, want 1", gh.requestCount())
	}

	// A failed on-demand resolution is reported in "error", not fatal.
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/github", e.oper, nil); code != 200 {
		t.Fatalf("delete installation code=%d", code)
	}
	gh.failResolutions(http.StatusInternalServerError)
	code, m = e.do(t, "POST", "/v1/projects/shop/github/check", e.oper, nil)
	if code != 200 {
		t.Fatalf("check shop (failing) code=%d m=%v", code, m)
	}
	if m["installed"] != false || m["installation_id"] != nil {
		t.Fatalf("check shop (failing) = %v, want installed=false", m)
	}
	if msg, _ := m["error"].(string); msg == "" {
		t.Errorf("error is empty after a failed resolution: %v", m)
	}
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 1 {
		t.Errorf("github_installation.auto audit rows = %d, want 1 (failures audit nothing)", n)
	}

	// Operator only (spec 07 §4.1: new endpoints are operator only unless
	// stated otherwise): the check resolves and stores an installation and
	// reads its id — the same write the PUT/DELETE routes demand the
	// operator for. Agents (scoped and unscoped) get 403, a foreign
	// project of a scoped token is 404 as usual (checked behind the role).
	gh.failResolutions(0)
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/check", e.scoped, nil); code != 403 {
		t.Errorf("scoped agent check code=%d, want 403", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/blog/github/check", e.scoped, nil); code != 403 {
		t.Errorf("scoped foreign check code=%d, want 403 (role before scope)", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/check", e.agent, nil); code != 403 {
		t.Errorf("unscoped agent check code=%d, want 403", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/check", "", nil); code != 401 {
		t.Errorf("anonymous check code=%d, want 401", code)
	}
	// An agent's refused check must not have resolved or stored anything.
	if n := ghAuditCount(t, e, "github_installation.auto"); n != 1 {
		t.Errorf("github_installation.auto audit rows = %d, want 1 (a refused agent check writes nothing)", n)
	}
	if _, stored, _ := e.st.GitHubInstallation("shop"); stored {
		t.Error("a refused agent check stored an installation")
	}
}
