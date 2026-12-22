package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

type testEnv struct {
	srv    *httptest.Server
	agent  string
	oper   string
	scoped string
	st     *store.Store
	// api is the server itself (for tests that need the unexported
	// methods, e.g. the settings tests).
	api *Server
}

// startFakeCaddy starts the admin socket of a fake Caddy: it answers the
// "load" request of the proxy reload. Without it every reload fails.
func startFakeCaddy(t *testing.T, sockPath string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen on %s: %v", sockPath, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func setup(t *testing.T) testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true // Tests nutzen lokale Pfade als Repo-URLs
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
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

func (e testEnv) do(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rdr = bytes.NewReader(data)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// TestSecretBodyLimit: authenticated endpoints accept large values (a secret
// can be a key or a configuration blob) up to maxJSONBytes; beyond that the
// body is refused. The enrollment endpoint has its own, much smaller limit
// (TestMTLSEnrollBodyLimit).
func TestSecretBodyLimit(t *testing.T) {
	e := setup(t)
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("create project code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("env dev code=%d", code)
	}
	big := strings.Repeat("x", 64<<10)
	if code, m := e.do(t, "PUT", "/v1/projects/shop/environments/dev/secrets", e.agent, map[string]any{"secrets": map[string]any{"BIG": big}}); code != 200 {
		t.Fatalf("64 KiB secret code=%d m=%v", code, m)
	}
	huge := strings.Repeat("x", 2<<20)
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/environments/dev/secrets", e.agent, map[string]any{"secrets": map[string]any{"HUGE": huge}}); code != 413 && code != 400 {
		t.Fatalf("2 MiB secret code=%d, expected 413 or 400", code)
	}
}

func TestPingAndAuth(t *testing.T) {
	e := setup(t)
	code, _ := e.do(t, "GET", "/v1/ping", "", nil)
	if code != 200 {
		t.Fatalf("ping code=%d", code)
	}
	code, _ = e.do(t, "GET", "/v1/whoami", "", nil)
	if code != 401 {
		t.Fatalf("ohne Token code=%d, erwartet 401", code)
	}
	code, m := e.do(t, "GET", "/v1/whoami", e.agent, nil)
	if code != 200 || m["role"] != "agent" {
		t.Fatalf("whoami code=%d m=%v", code, m)
	}
}

func TestProjectValidation(t *testing.T) {
	e := setup(t)
	code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "CA", "repo_url": "https://x/y.git"})
	if code != 400 {
		t.Fatalf("invalid name code=%d, erwartet 400", code)
	}
	code, _ = e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "api", "repo_url": "https://x/y.git"})
	if code != 409 {
		t.Fatalf("reserved code=%d, erwartet 409", code)
	}
	code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	if code != 201 {
		t.Fatalf("create code=%d m=%v", code, m)
	}
	code, _ = e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	if code != 409 {
		t.Fatalf("dup code=%d, erwartet 409", code)
	}
}

func TestScopedTokenAndSecrets(t *testing.T) {
	e := setup(t)
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("create shop code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"}); code != 201 {
		t.Fatalf("create blog code=%d", code)
	}
	// Scope shop: blog ist unsichtbar (404), shop sichtbar
	if code, _ := e.do(t, "GET", "/v1/projects/blog", e.scoped, nil); code != 404 {
		t.Fatalf("scoped fremd code=%d, erwartet 404", code)
	}
	if code, _ := e.do(t, "GET", "/v1/projects/shop", e.scoped, nil); code != 200 {
		t.Fatalf("scoped eigen code=%d, erwartet 200", code)
	}
	// Environment + Secrets
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("env dev code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/beta", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("env beta code=%d", code)
	}
	code, m := e.do(t, "PUT", "/v1/projects/shop/environments/dev/secrets", e.agent, map[string]any{"secrets": map[string]any{"DB_PASS": "marker-wert"}})
	if code != 200 {
		t.Fatalf("secret set code=%d m=%v", code, m)
	}
	code, m = e.do(t, "GET", "/v1/projects/shop/environments/dev/secrets", e.agent, nil)
	if code != 200 {
		t.Fatalf("secret list code=%d", code)
	}
	keys, _ := m["keys"].([]any)
	if len(keys) != 1 || keys[0] != "DB_PASS" {
		t.Fatalf("keys=%v", m["keys"])
	}
	// beta-Secrets nur operator
	code, _ = e.do(t, "PUT", "/v1/projects/shop/environments/beta/secrets", e.agent, map[string]any{"secrets": map[string]any{"X": "y"}})
	if code != 403 {
		t.Fatalf("beta secret agent code=%d, erwartet 403", code)
	}
	// beta: destroy by operator only
	code, _ = e.do(t, "DELETE", "/v1/projects/shop/environments/beta", e.agent, nil)
	if code != 403 {
		t.Fatalf("beta destroy agent code=%d, erwartet 403", code)
	}
}

func TestValidRepoURL(t *testing.T) {
	cases := []struct {
		raw   string
		allow bool
		want  bool
	}{
		{"git@github.com:org/repo.git", false, true},
		{"root@test-04.lan:/srv/repo.git", false, true},
		{"ssh://git@gitlab.example.com/org/repo.git", false, true},
		{"https://github.com/org/repo.git", false, true},
		{"git@10.0.0.9:org/repo.git", false, false},
		{"https://192.168.1.5/repo.git", false, false},
		{"https://localhost/repo.git", false, false},
		{"/srv/lokales/repo", false, false},
		{"/srv/lokales/repo", true, true},
		{"--upload-pack=touch", true, false},
		{"", true, false},
	}
	for _, tc := range cases {
		if got := validRepoURL(tc.raw, tc.allow); got != tc.want {
			t.Errorf("validRepoURL(%q, allowLocal=%v)=%v, erwartet %v", tc.raw, tc.allow, got, tc.want)
		}
	}
}

func TestPublicExposureForcesToken(t *testing.T) {
	// Server with public exposure: access_mode lan must be forced to token.
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.Exposure = "public"
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := deploy.NewManager(cfg, st)
	ts := httptest.NewServer(NewServer(cfg, st, mgr).Handler())
	t.Cleanup(ts.Close)
	agent, _, _ := st.NewToken("agent", "agent", "")
	e := testEnv{srv: ts, agent: agent, st: st}
	e.do(t, "POST", "/v1/projects", agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/dev", agent, map[string]any{"access_mode": "lan"})
	if code != 201 {
		t.Fatalf("create env code=%d m=%v", code, m)
	}
	envObj, _ := m["environment"].(map[string]any)
	access, _ := envObj["access"].(map[string]any)
	if access == nil || access["mode"] != "token" {
		t.Fatalf("public muss token erzwingen, erhalten %v", access)
	}
	if _, hatPw := m["access_password"]; !hatPw {
		t.Fatal("public-Environment ohne erzeugtes Passwort in Antwort")
	}
}

func TestRollbackCrossProjectRejected(t *testing.T) {
	e := setup(t)
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"})
	e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{})
	e.do(t, "POST", "/v1/projects/blog/environments/dev", e.agent, map[string]any{})
	// Insert a successful deployment for shop directly into the store.
	foreign := store.Deployment{ID: "dep_fremd1", Project: "shop", Env: "dev", Ref: "main", SHA: "abc1234", Source: "agent", State: "succeeded", FinishedAt: "2026-12-19T00:00:00Z"}
	if err := e.st.CreateDeployment(foreign); err != nil {
		t.Fatal(err)
	}
	code, _ := e.do(t, "POST", "/v1/projects/blog/environments/dev/rollback", e.agent, map[string]any{"to": "dep_fremd1"})
	if code != 404 {
		t.Fatalf("cross-project rollback code=%d, erwartet 404", code)
	}
	code, _ = e.do(t, "POST", "/v1/projects/blog/environments/dev/rollback", e.agent, map[string]any{"to": "--upload-pack=touch"})
	if code != 400 {
		t.Fatalf("injection rollback code=%d, erwartet 400", code)
	}
}

// A deployment can be canceled while it is queued or running. Unknown
// deployments and deployments of another project are not found, a deployment
// that is finished is a conflict.
func TestCancelDeployment(t *testing.T) {
	e := setup(t)
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"})

	// Unknown deployment.
	code, _ := e.do(t, "POST", "/v1/deployments/dep_unknown1/cancel", e.agent, map[string]any{})
	if code != 404 {
		t.Fatalf("cancel of an unknown deployment code=%d, want 404", code)
	}

	// A finished deployment cannot be canceled.
	finished := store.Deployment{ID: "dep_fin001", Project: "shop", Env: "dev", Ref: "main",
		SHA: "abc1234", Source: "agent", State: "succeeded", FinishedAt: "2026-12-19T00:00:00Z"}
	if err := e.st.CreateDeployment(finished); err != nil {
		t.Fatal(err)
	}
	code, m := e.do(t, "POST", "/v1/deployments/dep_fin001/cancel", e.agent, map[string]any{})
	if code != 409 {
		t.Fatalf("cancel of a finished deployment code=%d, want 409", code)
	}
	if errObj, ok := m["error"].(map[string]any); ok && errObj["code"] != "conflict" {
		t.Errorf("error code = %v, want conflict", errObj["code"])
	}

	// A queued deployment is canceled.
	queued := store.Deployment{ID: "dep_queue01", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "queued", Phase: "queued"}
	if err := e.st.CreateDeployment(queued); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "POST", "/v1/deployments/dep_queue01/cancel", e.agent, map[string]any{})
	if code != 202 {
		t.Fatalf("cancel of a queued deployment code=%d, want 202 (m=%v)", code, m)
	}
	dep, _ := m["deployment"].(map[string]any)
	if dep == nil || dep["state"] != "canceled" {
		t.Fatalf("deployment = %v, want state canceled", m["deployment"])
	}
	stored, _ := e.st.DeploymentByID("dep_queue01")
	if stored.State != "canceled" {
		t.Errorf("stored state = %q, want canceled", stored.State)
	}

	// A project-scoped agent may not cancel a deployment of another project.
	foreign := store.Deployment{ID: "dep_foreign1", Project: "blog", Env: "dev", Ref: "main",
		Source: "agent", State: "queued", Phase: "queued"}
	if err := e.st.CreateDeployment(foreign); err != nil {
		t.Fatal(err)
	}
	code, _ = e.do(t, "POST", "/v1/deployments/dep_foreign1/cancel", e.scoped, map[string]any{})
	if code != 404 {
		t.Fatalf("cancel of a foreign deployment code=%d, want 404", code)
	}

	// A project-scoped agent may cancel a deployment of its own project.
	own := store.Deployment{ID: "dep_own0001", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "queued", Phase: "queued"}
	if err := e.st.CreateDeployment(own); err != nil {
		t.Fatal(err)
	}
	code, _ = e.do(t, "POST", "/v1/deployments/dep_own0001/cancel", e.scoped, map[string]any{})
	if code != 202 {
		t.Fatalf("cancel of an own deployment code=%d, want 202", code)
	}

	// The cancel is recorded in the audit log.
	entries, _ := e.st.ListAudit(50)
	found := false
	for _, entry := range entries {
		if entry["action"] == "deployment.cancel" {
			found = true
		}
	}
	if !found {
		t.Error("the cancel is not in the audit log")
	}
}

func TestPreviewDeployPhase2(t *testing.T) {
	e := setup(t)
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	e.do(t, "POST", "/v1/projects/shop/environments/preview", e.agent, map[string]any{})
	// Repo does not exist locally: target state cannot be determined -> 424 (no arbitrary ref).
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/preview/deployments", e.agent, map[string]any{"ref": "feature/x"})
	if code != 424 && code != 409 {
		t.Fatalf("preview deploy ohne Repo code=%d m=%v, erwartet 424 oder 409", code, m)
	}
	// there is no dev reconcile
	code, _ = e.do(t, "POST", "/v1/projects/shop/environments/preview/reconcile", e.agent, map[string]any{})
	if code != 200 && code != 424 {
		t.Fatalf("preview reconcile code=%d, erwartet 200 oder 424", code)
	}
}

// A branch environment has its own URL, its own slug and its own identity.
// The errors of a branch that cannot be created are reported.
func TestBranchEnvironmentCreate(t *testing.T) {
	e := setup(t)
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("create project code=%d", code)
	}
	// A branch environment is created through dev with the branch.
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"branch": "feature/x"})
	if code != 201 {
		t.Fatalf("create branch environment code=%d m=%v", code, m)
	}
	env, _ := m["environment"].(map[string]any)
	if env["branch"] != "feature/x" {
		t.Errorf("branch = %v, want feature/x", env["branch"])
	}
	if env["slug"] != "feature-x" {
		t.Errorf("slug = %v, want feature-x", env["slug"])
	}
	if env["url"] != "https://shop.dev-feature-x.test-03.lan" {
		t.Errorf("url = %v, want the branch URL", env["url"])
	}
	// The default environment has neither a branch nor a slug.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{})
	if code != 201 {
		t.Fatalf("create default environment code=%d m=%v", code, m)
	}
	env, _ = m["environment"].(map[string]any)
	if _, ok := env["branch"]; ok {
		t.Errorf("the default environment has a branch: %v", env)
	}
	if _, ok := env["slug"]; ok {
		t.Errorf("the default environment has a slug: %v", env)
	}
	// The same branch again is a conflict.
	code, _ = e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"branch": "feature/x"})
	if code != 409 {
		t.Fatalf("the same branch again code=%d, want 409", code)
	}
	// Another branch with the same slug is a conflict of the slug.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"branch": "feature-x"})
	if code != 409 {
		t.Fatalf("a colliding slug code=%d, want 409", code)
	}
	if errObj, ok := m["error"].(map[string]any); ok && errObj["code"] != "branch_conflict" {
		t.Errorf("error code = %v, want branch_conflict", errObj["code"])
	}
	// An invalid branch is refused.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"branch": "bad branch"})
	if code != 400 {
		t.Fatalf("an invalid branch code=%d, want 400", code)
	}
	if errObj, ok := m["error"].(map[string]any); ok && errObj["code"] != "invalid_branch" {
		t.Errorf("error code = %v, want invalid_branch", errObj["code"])
	}
	// A branch with preview or beta is refused.
	for _, kind := range []string{"preview", "beta"} {
		code, m = e.do(t, "POST", "/v1/projects/shop/environments/"+kind, e.agent, map[string]any{"branch": "feature/y"})
		if code != 400 {
			t.Fatalf("a branch with %s code=%d, want 400", kind, code)
		}
		if errObj, ok := m["error"].(map[string]any); ok && errObj["code"] != "branch_not_allowed" {
			t.Errorf("error code = %v, want branch_not_allowed", errObj["code"])
		}
	}
	// A branch environment is not created through its slug.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev-feature-x", e.agent, map[string]any{})
	if code != 400 {
		t.Fatalf("create through the slug code=%d, want 400", code)
	}
	if errObj, ok := m["error"].(map[string]any); ok && errObj["hint"] == "" {
		t.Error("the error has no hint to create through dev with the branch")
	}
	// Both dev environments are listed.
	code, m = e.do(t, "GET", "/v1/projects/shop", e.agent, nil)
	if code != 200 {
		t.Fatalf("get project code=%d", code)
	}
	proj, _ := m["project"].(map[string]any)
	envs, _ := proj["environments"].([]any)
	if len(envs) != 2 {
		t.Fatalf("the project has %d environments, want 2", len(envs))
	}
	branches := map[string]bool{}
	for _, x := range envs {
		obj, _ := x.(map[string]any)
		b, _ := obj["branch"].(string)
		branches[b] = true
	}
	if !branches[""] || !branches["feature/x"] {
		t.Errorf("the environments of the project = %v, want the default and the branch", branches)
	}
}

// The handlers of a branch environment address the branch environment and
// never the default one.
func TestBranchEnvironmentHandlers(t *testing.T) {
	e := setup(t)
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{})
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"branch": "feature/x"})
	if code != 201 {
		t.Fatalf("create branch environment code=%d m=%v", code, m)
	}
	// The status of the branch environment.
	code, m = e.do(t, "GET", "/v1/projects/shop/environments/dev-feature-x", e.agent, nil)
	if code != 200 {
		t.Fatalf("status of the branch environment code=%d", code)
	}
	env, _ := m["environment"].(map[string]any)
	if env["branch"] != "feature/x" {
		t.Errorf("branch = %v, want feature/x", env["branch"])
	}
	// An unknown slug is not found.
	code, _ = e.do(t, "GET", "/v1/projects/shop/environments/dev-unknown", e.agent, nil)
	if code != 404 {
		t.Fatalf("an unknown slug code=%d, want 404", code)
	}
	// The secrets of the branch environment are its own.
	code, _ = e.do(t, "PUT", "/v1/projects/shop/environments/dev-feature-x/secrets", e.agent, map[string]any{"secrets": map[string]any{"BRANCH_ONLY": "x"}})
	if code != 200 {
		t.Fatalf("set the secrets of the branch environment code=%d", code)
	}
	def, _ := e.st.EnvironmentByKind("shop", "dev")
	names, _ := e.st.SecretNames(def.ID)
	if len(names) != 0 {
		t.Errorf("the default environment has the secrets of the branch environment: %v", names)
	}
	br, ok := e.st.EnvironmentByBranch("shop", "dev", "feature/x")
	if !ok {
		t.Fatal("the branch environment is gone")
	}
	names, _ = e.st.SecretNames(br.ID)
	if len(names) != 1 || names[0] != "BRANCH_ONLY" {
		t.Errorf("the secrets of the branch environment = %v", names)
	}
	// A deployment of the branch environment without a ref uses the branch.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev-feature-x/deployments", e.agent, map[string]any{})
	if code != 202 && code != 200 {
		t.Fatalf("deploy the branch environment code=%d m=%v", code, m)
	}
	dep, _ := m["deployment"].(map[string]any)
	if dep == nil {
		t.Fatalf("the deployment is missing: %v", m)
	}
	if dep["ref"] != "feature/x" {
		t.Errorf("the ref of the deployment = %v, want feature/x", dep["ref"])
	}
	if dep["branch"] != "feature/x" {
		t.Errorf("the branch of the deployment = %v, want feature/x", dep["branch"])
	}
	// The destroy of the branch environment leaves the default one.
	code, _ = e.do(t, "DELETE", "/v1/projects/shop/environments/dev-feature-x", e.agent, nil)
	if code != 200 {
		t.Fatalf("destroy the branch environment code=%d", code)
	}
	if _, ok := e.st.EnvironmentByBranch("shop", "dev", "feature/x"); ok {
		t.Error("the branch environment still exists")
	}
	if _, ok := e.st.EnvironmentByKind("shop", "dev"); !ok {
		t.Error("the default environment is gone")
	}
}
