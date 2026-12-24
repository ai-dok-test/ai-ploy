package dashboard

// Tests of lane H-a (dashboard pages: hosts, overview, project, environment,
// production; spec 07 §3, §4.2, §4.3, §4.7). Two harnesses: the fake-API
// environment of server_test.go with a routing fake (actions, confirmations,
// badge logic, download) and a real *api.Server on a temp store (page
// renders for an empty and a full store, polling JSON, the one-time access
// password, the marker test). No test touches the network.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/api"
	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/store"
)

// --- routing fake API --------------------------------------------------------

type fakeAnswer struct {
	status int
	body   string
}

// routeAPI is the Config.API fake of the lane tests: "METHOD /v1/path" is
// mapped to an answer, everything else answers 404 (so an unintended call
// is visible). Every call is recorded.
type routeAPI struct {
	mu     sync.Mutex
	routes map[string]fakeAnswer
	calls  []recordedDispatch
}

func newRouteAPI() *routeAPI { return &routeAPI{routes: map[string]fakeAnswer{}} }

func (f *routeAPI) set(method, path string, status int, body string) *routeAPI {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[method+" "+path] = fakeAnswer{status, body}
	return f
}

func (f *routeAPI) Dispatch(w http.ResponseWriter, r *http.Request, token string) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, recordedDispatch{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Token: token, Body: string(raw),
	})
	ans, ok := f.routes[r.Method+" "+r.URL.Path]
	f.mu.Unlock()
	if !ok {
		ans = fakeAnswer{http.StatusNotFound, `{"error":{"code":"not_found","message":"no test answer registered","hint":""}}`}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(ans.status)
	_, _ = io.WriteString(w, ans.body)
}

func (f *routeAPI) recorded() []recordedDispatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedDispatch{}, f.calls...)
}

func (f *routeAPI) countCalls(method, path string) int {
	n := 0
	for _, c := range f.recorded() {
		if c.Method == method && c.Path == path {
			n++
		}
	}
	return n
}

// newFakeEnv builds the test server with the routing fake and registers the
// lane pages; seedAndLogin gives a session (the fake ignores the token).
func newFakeEnv(t *testing.T, prepare func(*routeAPI)) (*testEnv, *routeAPI) {
	t.Helper()
	fake := newRouteAPI()
	env := newTestEnv(t, func(cfg *Config) { cfg.API = fake })
	RegisterHostPages(env.srv)
	RegisterProjectPages(env.srv)
	RegisterProductionPages(env.srv)
	if prepare != nil {
		prepare(fake)
	}
	env.start()
	env.seedAndLogin()
	// The in-process dispatch fails closed without a dashboard token
	// (before any call reaches the fake): rotate one into the store, the
	// same way the real setup does.
	if _, err := env.st.RotateDashboardToken(); err != nil {
		t.Fatalf("dashboard token: %v", err)
	}
	return env, fake
}

// routeHosts is the hosts-manager fake for the host-scoped actions (an {id}
// other than "local" makes cx.API go through hosts.Do): the same routing
// table as routeAPI, plus a List for the detach lookup.
type routeHosts struct {
	mu     sync.Mutex
	routes map[string]fakeAnswer
	calls  []string
}

func newRouteHosts() *routeHosts { return &routeHosts{routes: map[string]fakeAnswer{}} }

func (f *routeHosts) set(method, path string, status int, body string) *routeHosts {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[method+" "+path] = fakeAnswer{status, body}
	return f
}

func (f *routeHosts) Do(hostID, method, path string, _ url.Values, _ []byte, _ int64) (int, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, method+" "+path)
	ans, ok := f.routes[method+" "+path]
	f.mu.Unlock()
	if !ok {
		ans = fakeAnswer{http.StatusNotFound, `{"error":{"code":"not_found","message":"no test answer registered","hint":""}}`}
	}
	return ans.status, []byte(ans.body), nil
}

func (f *routeHosts) List() ([]hosts.Entry, error) {
	return []hosts.Entry{{ID: "host_abc123def456", Name: "edge", Domain: "edge.example.net"}}, nil
}

func (f *routeHosts) count(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == method+" "+path {
			n++
		}
	}
	return n
}

// postAction posts one form with the session CSRF and the platform Origin
// (and a same-origin Referer, so the redirect target is the action's page).
func postAction(env *testEnv, target string, form url.Values) (int, http.Header, string) {
	hdr := map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + target}}
	return env.c.post(target, withCSRF(form, env.c.sessionCSRF()), hdr)
}

// --- real-API harness --------------------------------------------------------

// marker values of the full store (the marker test asserts none of them in
// any response).
const (
	markerEnvSecret    = "marker-env-secret-2468"
	markerRegistryPass = "marker-registry-pass-9753"
	markerBuildSecret  = "marker-build-secret-1357"
	markerHostToken    = "marker-host-token-4242"
	markerAccessHash   = "$2a$10$marker-access-hash-for-tests-only-aaaaaaaaaaaaaaaaaaa"
	shaRunning         = "1111111111111111111111111111111111111111"
	shaFailed          = "3333333333333333333333333333333333333333"
	shaNewTag          = "4444444444444444444444444444444444444444"
)

type realEnv struct {
	t      *testing.T
	dir    string
	st     *store.Store
	acc    *Accounts
	api    *api.Server
	hm     *hosts.Manager
	srv    *Server
	c      *testClient
	base   string
	edgeID string
}

// newRealAPIEnv builds the dashboard in front of a real *api.Server (temp
// store and state dir; Docker is not available here, so pipeline calls fail
// and the pages must degrade). The host manager is wired into the API, so
// GET /v1/hosts works for the hosts page.
func newRealAPIEnv(t *testing.T) *realEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test.local"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	acc := New(st)
	now := time.Now().UTC().Truncate(time.Second)
	acc.SetClock(func() time.Time { return now })
	hm, err := hosts.NewManager(hosts.Config{Store: st, Domain: func() string { return cfg.Domain }})
	if err != nil {
		t.Fatalf("hosts manager: %v", err)
	}
	apiSrv := api.NewServer(cfg, st, deploy.NewManager(cfg, st))
	apiSrv.UseHosts(hm)
	s, err := NewServer(Config{Domain: "test.local", Accounts: acc, API: apiSrv, Hosts: hm})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	RegisterHostPages(s)
	RegisterProjectPages(s)
	RegisterProductionPages(s)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &realEnv{
		t: t, dir: dir, st: st, acc: acc, api: apiSrv, hm: hm, srv: s,
		c: newTestClient(t, ts.URL), base: ts.URL,
	}
}

// setup runs the first setup over the form flow: the operator account and
// the dashboard token of the in-process dispatch come into being.
func (e *realEnv) setup() {
	e.t.Helper()
	code, _, err := e.acc.MintSetupCode(0)
	if err != nil {
		e.t.Fatal(err)
	}
	if st, _, _ := e.c.get("/setup", nil); st != http.StatusOK {
		e.t.Fatalf("GET /setup: %d", st)
	}
	form := url.Values{"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(e.c.cookies[csrfCookieSetup])}}
	st, hdr, body := e.c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		e.t.Fatalf("POST /setup: %d (%s)", st, body)
	}
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		if st, _, body = e.c.finishPending(loc); st != http.StatusSeeOther {
			e.t.Fatalf("TOTP step: %d (%s)", st, body)
		}
	}
}

func (e *realEnv) postForm(target string, form url.Values) (int, http.Header, string) {
	e.t.Helper()
	hdr := map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + target}}
	return e.c.post(target, withCSRF(form, e.c.sessionCSRF()), hdr)
}

func (e *realEnv) envOf(project, kind, branch string) store.Environment {
	e.t.Helper()
	env, ok := e.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		e.t.Fatalf("environment %s/%s/%s missing", project, kind, branch)
	}
	return env
}

// mkdep creates one deployment row and returns its id.
func (e *realEnv) mkdep(project, env, branch, ref, sha, state, phase, errCode string) string {
	e.t.Helper()
	d := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: env, Branch: branch,
		Ref: ref, SHA: sha, Source: "agent", State: state, Phase: phase,
		StartedAt: "2026-12-22T10:00:00Z", FinishedAt: "2026-12-22T10:01:00Z",
	}
	if errCode != "" {
		d.ErrorCode = errCode
		d.ErrorMessage = "the pipeline reported " + errCode
	}
	if err := e.st.CreateDeployment(d); err != nil {
		e.t.Fatal(err)
	}
	return d.ID
}

// seedFull fills the store: two projects, dev/preview/beta/production in
// different states, a branch environment, deployments, secrets, a registry
// credential, a build secret and an attached host row.
func (e *realEnv) seedFull() {
	t := e.t
	st := e.st
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// shop works from a local (missing) path: the releases call of the
	// production badge must fail fast and be skipped gracefully.
	must(st.CreateProject(store.Project{
		Name: "shop", RepoURL: "/tmp/lane-a-missing-repo.git", State: "active",
		DeployKeyPub: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestkey lane-a",
	}))
	must(st.CreateProject(store.Project{Name: "blog", RepoURL: "https://github.com/acme/blog.git", State: "pending_key"}))

	if _, err := st.CreateEnvironment("shop", "dev", "", "lan"); err != nil {
		t.Fatal(err)
	}
	dev := e.envOf("shop", "dev", "")
	dep := e.mkdep("shop", "dev", "", "main", shaRunning, "succeeded", "done", "")
	dev.State, dev.CurrentDeploymentID, dev.LastGoodDeploymentID = "active", dep, dep
	dev.DesiredRef, dev.DesiredSHA, dev.Port = "main", shaRunning, 8101
	must(st.UpdateEnvironment(dev))
	must(st.SetSecret(dev.ID, "API_KEY", markerEnvSecret))

	if _, err := st.CreateEnvironment("shop", "dev", "feature/one", "lan"); err != nil {
		t.Fatal(err)
	}
	br := e.envOf("shop", "dev", "feature/one")
	br.State = "running"
	must(st.UpdateEnvironment(br))

	if _, err := st.CreateEnvironment("shop", "preview", "", "lan"); err != nil {
		t.Fatal(err)
	}
	pv := e.envOf("shop", "preview", "")
	pv.State, pv.CurrentDeploymentID = "deploying", e.mkdep("shop", "preview", "", "main", shaFailed, "queued", "queued", "")
	must(st.UpdateEnvironment(pv))

	if _, err := st.CreateEnvironment("shop", "beta", "", "token"); err != nil {
		t.Fatal(err)
	}
	beta := e.envOf("shop", "beta", "")
	beta.State, beta.CurrentDeploymentID = "error", e.mkdep("shop", "beta", "", "v1.2.3", shaFailed, "failed", "build", "deploy_failed")
	beta.PinnedSHA, beta.DesiredRef, beta.DesiredSHA = shaFailed, "v1.2.3", shaFailed
	beta.LastErrorCode, beta.LastErrorMessage = "policy_violation", "Compose file violates the policy"
	// The access data is written with the column-scoped setter: the
	// full-row write of the snapshot must not carry the access data.
	must(st.SetEnvironmentAccess(beta.ID, beta.AccessMode, markerAccessHash))
	must(st.UpdateEnvironment(beta))

	if _, err := st.CreateEnvironment("shop", "production", "", "lan"); err != nil {
		t.Fatal(err)
	}
	prod := e.envOf("shop", "production", "")
	prdep := e.mkdep("shop", "production", "", "v1.2.3", shaRunning, "succeeded", "done", "")
	prod.State, prod.CurrentDeploymentID, prod.LastGoodDeploymentID = "active", prdep, prdep
	prod.PinnedSHA, prod.DesiredRef, prod.DesiredSHA, prod.ActiveSlot = shaRunning, "v1.2.3", shaRunning, "a"
	must(st.UpdateEnvironment(prod))

	if _, err := st.CreateEnvironment("blog", "dev", "", "lan"); err != nil {
		t.Fatal(err)
	}
	blogDev := e.envOf("blog", "dev", "")
	blogDev.State = "active"
	must(st.UpdateEnvironment(blogDev))

	must(st.SetRegistryCredential("shop", "registry.example.com", "deploy", markerRegistryPass))
	must(st.SetBuildSecret("shop", "NPM_TOKEN", markerBuildSecret))
	must(st.SetGitHubInstallation("shop", 42))

	h, err := st.CreateHost(store.Host{
		Name: "edge", Domain: "edge.example.net", CAPEM: selfSignedCAPEM(t),
		Token: markerHostToken, RemoteTokenID: "tok_remote_1", LastCheckAt: "2026-12-22T09:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.edgeID = h.ID
}

func selfSignedCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lane-a test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestPagesATemplatesRenderFully executes every lane view with a zero
// model: a template context mistake must not truncate a page silently
// (renderPage ignores execution errors by design).
func TestPagesATemplatesRenderFully(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	models := map[string]any{
		"hosts.html":       hostsPage{Warning: "Warnung"},
		"overview.html":    overviewPage{Base: "/hosts/local"},
		"project.html":     projectPage{Host: "local", Base: "/hosts/local", Path: "/hosts/local/projects/shop", Name: "shop"},
		"environment.html": envPage{Host: "local", Base: "/hosts/local", Path: "/hosts/local/projects/shop/environments/dev", PollPath: "/poll", Project: "shop", EnvPath: "dev", Label: "dev", Logs: envLogs{DownloadURL: "/logs"}},
		"production.html":  productionPage{Host: "local", Base: "/hosts/local/projects/shop", EnvPath: "/hosts/local/projects/shop/environments/production", Path: "/hosts/local/projects/shop/production", Project: "shop", AccessModes: []prodMode{{"lan", "lan"}}},
	}
	for view, model := range models {
		set := e.srv.templateSet(view)
		if set == nil {
			t.Fatalf("no template set for %s", view)
		}
		var buf bytes.Buffer
		err := set.ExecuteTemplate(&buf, "layout.html", PageData{HostID: "local", Username: "operator", CSRF: "x", Auth: true, Data: model})
		if err != nil {
			t.Errorf("%s: %v", view, err)
			continue
		}
		if !strings.Contains(buf.String(), "</html>") {
			t.Errorf("%s: the render was truncated", view)
		}
	}
}

// --- pages render with an empty store ---------------------------------------

func TestPagesARenderEmptyStore(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()

	// The hosts page (the host routes exist, no rows yet).
	if st, _, body := e.c.get("/hosts", nil); st != http.StatusOK || !strings.Contains(body, "Keine angebundenen Hosts") {
		t.Fatalf("GET /hosts: %d %s", st, body)
	}
	// The overview without projects.
	if st, _, body := e.c.get("/hosts/local", nil); st != http.StatusOK || !strings.Contains(body, "Keine Projekte") {
		t.Fatalf("GET /hosts/local: %d %s", st, body)
	}
	// Project and environment pages of a missing project: plain 404.
	for _, path := range []string{
		"/hosts/local/projects/shop",
		"/hosts/local/projects/shop/environments/dev",
		"/hosts/local/projects/shop/environments/dev/logs",
	} {
		st, _, body := e.c.get(path, nil)
		if st != http.StatusNotFound || !strings.Contains(body, "Nicht gefunden") {
			t.Fatalf("GET %s: %d %s", path, st, body)
		}
	}
	// The production page of a project without production: the create form.
	st, _, body := e.c.get("/hosts/local/projects/shop/production", nil)
	if st != http.StatusOK || !strings.Contains(body, "Produktion anlegen") {
		t.Fatalf("GET production create: %d %s", st, body)
	}
	// The polling endpoint answers the error as JSON.
	st, _, body = e.c.get("/hosts/local/json/projects/shop/environments/dev", nil)
	if st != http.StatusNotFound || !strings.Contains(body, `"code":"not_found"`) {
		t.Fatalf("json poll (empty): %d %s", st, body)
	}
}

// --- pages render with a full store -----------------------------------------

func TestPagesARenderFullStore(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	e.seedFull()
	e.srv.hosts = &fakeHosts{} // /hosts/<edgeID> answers through the fake

	type page struct {
		path  string
		wants []string
	}
	pages := []page{
		{"/hosts", []string{"edge", "edge.example.net", "erreicht", "sha256:"}},
		{"/hosts/local", []string{"shop", "blog", "dev-feature-one", "preview", "beta", "production",
			shortSHA(shaRunning), "policy_violation", "https://shop.dev.test.local"}},
		{"/hosts/local/projects/shop", []string{"shop", "/tmp/lane-a-missing-repo.git", "ssh-ed25519",
			"Installation 42", "registry.example.com", "NPM_TOKEN", "Umgebungen zerstört", "beta", "production"}},
		{"/hosts/local/projects/blog", []string{"blog", "github.com/acme/blog.git"}},
		{"/hosts/local/projects/shop/environments/dev", []string{"shop", "dev", "active", shortSHA(shaRunning), "API_KEY", "Herunterladen"}},
		{"/hosts/local/projects/shop/environments/dev-feature-one", []string{"feature/one", "running"}},
		{"/hosts/local/projects/shop/environments/beta", []string{"beta", "error", "policy_violation", "gepinnt", "Zugriffsschutz", "Backups"}},
		{"/hosts/local/projects/shop/environments/production", []string{"production", "active", "Produktion"}},
		{"/hosts/local/projects/shop/production", []string{"Promoten", "Zurücksetzen", "previous", "v1.2.3", shortSHA(shaRunning)}},
		{"/hosts/" + e.edgeID, []string{"Keine Projekte"}},
	}
	for _, p := range pages {
		st, _, body := e.c.get(p.path, nil)
		if st != http.StatusOK {
			t.Fatalf("GET %s: %d %s", p.path, st, body)
		}
		for _, want := range p.wants {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: %q missing", p.path, want)
			}
		}
	}
	// The releases call of the shop overview failed (local path): no update
	// badge anywhere, the skip was graceful.
	if st, _, body := e.c.get("/hosts/local", nil); st != http.StatusOK || strings.Contains(body, "Update verfügbar") {
		t.Fatalf("overview without releases: %d %s", st, body)
	}
	// The host switcher offers the attached host.
	if _, _, body := e.c.get("/hosts", nil); !strings.Contains(body, "/hosts/"+e.edgeID) {
		t.Error("the switcher misses the attached host")
	}
}

// --- polling JSON endpoint ---------------------------------------------------

func TestPagesAJSONEndpoint(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	e.seedFull()

	st, hdr, body := e.c.get("/hosts/local/json/projects/shop/environments/beta", nil)
	if st != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("json poll: %d %s", st, body)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("poll body: %v", err)
	}
	// The current deployment's error wins over the environment's last error.
	if m["state"] != "error" || m["error_code"] != "deploy_failed" {
		t.Fatalf("poll state/error: %v %v", m["state"], m["error_code"])
	}
	cur, _ := m["current"].(map[string]any)
	if cur["sha"] != shaFailed || cur["ref"] != "v1.2.3" {
		t.Fatalf("poll current: %v", cur)
	}
	deps, _ := m["deployments"].([]any)
	if len(deps) == 0 {
		t.Fatal("poll deployments empty")
	}
	d0, _ := deps[0].(map[string]any)
	if d0["state"] != "failed" || d0["sha"] != shaFailed {
		t.Fatalf("poll deployment: %v", d0)
	}
	// The dev poll carries the flat fields app.js writes via textContent.
	st, _, body = e.c.get("/hosts/local/json/projects/shop/environments/dev", nil)
	if st != http.StatusOK || !strings.Contains(body, `"state":"active"`) {
		t.Fatalf("dev poll: %d %s", st, body)
	}
}

// --- the generated access password appears exactly once ---------------------

// accessPWRE reads the generated access password out of the one-time block
// (the value lives on the server and is shown exactly once — never in a
// cookie).
var accessPWRE = regexp.MustCompile(`<pre class="oneshot">([0-9a-f]+)</pre>`)

// accessPWLabelRE reads the label of the one-time block.
var accessPWLabelRE = regexp.MustCompile(`Neues Zugriffs-Passwort für ([a-z0-9-]+)`)

func TestPagesAGeneratedAccessPasswordOnce(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	e.seedFull()

	// token without a password: the API generates one, the action stores it
	// server-side and the page of the redirect target shows it once.
	st, hdr, _ := e.postForm("/hosts/local/projects/shop/environments/dev/access", url.Values{"access_mode": {"token"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop/environments/dev" {
		t.Fatalf("access action: %d %q", st, hdr.Get("Location"))
	}
	st, _, body := e.c.get("/hosts/local/projects/shop/environments/dev", nil)
	if st != http.StatusOK {
		t.Fatalf("env page: %d %s", st, body)
	}
	m := accessPWRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the generated password is not shown: %s", body)
	}
	if l := accessPWLabelRE.FindStringSubmatch(body); l == nil || l[1] != "dev" {
		t.Errorf("the label of the one-time block is wrong: %s", body)
	}
	if strings.Count(body, m[1]) != 1 {
		t.Fatalf("the password appears %d times", strings.Count(body, m[1]))
	}
	// In no later response.
	st, _, body2 := e.c.get("/hosts/local/projects/shop/environments/dev", nil)
	if st != http.StatusOK {
		t.Fatalf("env page 2: %d %s", st, body2)
	}
	if strings.Contains(body2, m[1]) {
		t.Error("the password was rendered again")
	}
	if _, _, body3 := e.c.get("/hosts/local/projects/shop", nil); strings.Contains(body3, m[1]) {
		t.Error("the password leaked to another page")
	}

	// Production create with token mode behaves the same.
	st, _, _ = e.postForm("/hosts/local/projects/blog/production/create", url.Values{"access_mode": {"token"}})
	if st != http.StatusSeeOther {
		t.Fatalf("production create: %d", st)
	}
	st, _, body = e.c.get("/hosts/local/projects/blog/production", nil)
	m2 := accessPWRE.FindStringSubmatch(body)
	if m2 == nil {
		t.Fatalf("the production password is not shown: %s", body)
	}
	if l := accessPWLabelRE.FindStringSubmatch(body); l == nil || l[1] != "production" {
		t.Errorf("the label of the one-time block is wrong: %s", body)
	}
	if strings.Count(body, m2[1]) != 1 {
		t.Fatalf("the production password appears %d times", strings.Count(body, m2[1]))
	}
	if _, _, body := e.c.get("/hosts/local/projects/blog/production", nil); strings.Contains(body, m2[1]) {
		t.Error("the production password was rendered again")
	}
}

// --- marker test over all pages and JSON endpoints --------------------------

func TestPagesAMarkerFreeAllPages(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	e.seedFull()
	e.srv.hosts = &fakeHosts{}
	tokFull, _, err := e.st.NewToken("lane-a-marker-token", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	markers := []string{markerEnvSecret, markerRegistryPass, markerBuildSecret, markerHostToken, markerAccessHash, tokFull}
	paths := []string{
		"/hosts",
		"/hosts/local",
		"/hosts/local/projects/shop",
		"/hosts/local/projects/blog",
		"/hosts/local/projects/shop/environments/dev",
		"/hosts/local/projects/shop/environments/dev-feature-one",
		"/hosts/local/projects/shop/environments/beta",
		"/hosts/local/projects/shop/environments/production",
		"/hosts/local/projects/shop/environments/production/logs",
		"/hosts/local/projects/shop/production",
		"/hosts/local/json/projects/shop/environments/dev",
		"/hosts/local/json/projects/shop/environments/beta",
		"/hosts/local/projects/shop/environments/dev/logs",
		"/hosts/local/projects/shop/environments/dev/logs?service=web&tail=100",
		"/hosts/" + e.edgeID,
	}
	for _, path := range paths {
		st, hdr, body := e.c.get(path, nil)
		if st != http.StatusOK {
			t.Errorf("GET %s: %d", path, st)
			continue
		}
		checkMarkerFree(t, path, hdr, body, markers, "")
	}
	// One action response: the registry password goes into the API body,
	// the flash names only the host.
	st, hdr, body := e.postForm("/hosts/local/projects/shop/registry", url.Values{
		"host": {"registry.example.com"}, "username": {"deploy"}, "password": {markerRegistryPass},
	})
	if st != http.StatusSeeOther {
		t.Fatalf("registry action: %d %s", st, body)
	}
	checkMarkerFree(t, "registry-action", hdr, body, markers, "")
}

// --- CSRF/Origin enforcement per action route class -------------------------

func TestPagesACSRFAndOriginPerActionClass(t *testing.T) {
	env, fake := newFakeEnv(t, nil)
	csrf := env.c.sessionCSRF()
	actions := []struct {
		path string
		form url.Values
	}{
		{"/hosts/attach", url.Values{"name": {"alpha"}, "domain": {"alpha.example.net"}, "ca_fingerprint": {"sha256:" + strings.Repeat("a", 64)}, "operator_token": {"tok"}}},
		{"/hosts/local/projects", url.Values{"name": {"neu"}, "repo_url": {"https://github.com/acme/neu.git"}}},
		{"/hosts/local/projects/shop/environments/dev/deploy", url.Values{}},
		{"/hosts/local/projects/shop/production/promote", url.Values{"tag": {"v1.2.3"}}},
	}
	for _, a := range actions {
		// POST without a token → 403, nothing dispatched.
		st, _, _ := env.c.post(a.path, a.form, map[string][]string{"Origin": {testOrigin}})
		if st != http.StatusForbidden {
			t.Errorf("POST %s without token: %d, want 403", a.path, st)
		}
		if n := len(fake.recorded()); n != 0 {
			t.Fatalf("a 403 action dispatched %d call(s)", n)
		}
		// POST with a foreign Origin → 403 as well.
		st, _, _ = env.c.post(a.path, withCSRF(a.form, csrf), map[string][]string{"Origin": {"https://evil.example"}})
		if st != http.StatusForbidden {
			t.Errorf("POST %s with foreign Origin: %d, want 403", a.path, st)
		}
		// A GET never changes state.
		st, _, _ = env.c.get(a.path, nil)
		if st != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d, want 405", a.path, st)
		}
	}
}

// --- confirmations ----------------------------------------------------------

func TestPagesAConfirmationsRequireTypedName(t *testing.T) {
	env, fake := newFakeEnv(t, func(f *routeAPI) {
		f.set(http.MethodGet, "/v1/overview", 200, `{"projects":[]}`)
		f.set(http.MethodDelete, "/v1/projects/shop", 200, `{"ok":true}`)
		f.set(http.MethodDelete, "/v1/projects/shop/environments/beta", 200, `{"ok":true}`)
		f.set(http.MethodDelete, "/v1/projects/shop/environments/production", 200, `{"ok":true}`)
		f.set(http.MethodPost, "/v1/projects/shop/environments/beta/backups/bk-1/restore", 202, `{"ok":true}`)
	})

	// Destroy beta without the typed name: no API call, flash error (the
	// hosts page renders 200 and consumes the flash).
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/beta/destroy", url.Values{}); st != http.StatusSeeOther {
		t.Fatalf("destroy without confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/environments/beta"); n != 0 {
		t.Fatalf("destroy without confirm dispatched %d DELETE(s)", n)
	}
	if _, _, body := env.c.get("/hosts", nil); !strings.Contains(body, "Namen der Umgebung exakt eintippen") {
		t.Errorf("the confirmation flash is missing: %s", body)
	}
	// With the name the API was called.
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/beta/destroy", url.Values{"confirm": {"beta"}}); st != http.StatusSeeOther {
		t.Fatalf("destroy with confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/environments/beta"); n != 1 {
		t.Fatalf("destroy with confirm: %d DELETE(s)", n)
	}
	// Production likewise.
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/production/destroy", url.Values{}); st != http.StatusSeeOther {
		t.Fatalf("destroy production without confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/environments/production"); n != 0 {
		t.Fatalf("destroy production dispatched %d DELETE(s)", n)
	}
	if _, _, body := env.c.get("/hosts", nil); !strings.Contains(body, "Namen der Umgebung exakt eintippen") {
		t.Errorf("the production confirmation flash is missing: %s", body)
	}
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/production/destroy", url.Values{"confirm": {"production"}}); st != http.StatusSeeOther {
		t.Fatalf("destroy production with confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/environments/production"); n != 1 {
		t.Fatalf("destroy production with confirm: %d DELETE(s)", n)
	}

	// Delete project: same rule.
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/delete", url.Values{}); st != http.StatusSeeOther {
		t.Fatalf("delete without confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop"); n != 0 {
		t.Fatalf("delete without confirm dispatched %d DELETE(s)", n)
	}
	if _, _, body := env.c.get("/hosts/local", nil); !strings.Contains(body, "Projektnamen exakt eintippen") {
		t.Errorf("the delete confirmation flash is missing: %s", body)
	}
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/delete", url.Values{"confirm": {"shop"}}); st != http.StatusSeeOther {
		t.Fatalf("delete with confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop"); n != 1 {
		t.Fatalf("delete with confirm: %d DELETE(s)", n)
	}

	// Restore backup: the checkbox is the confirmation.
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/beta/backup/restore", url.Values{"id": {"bk-1"}}); st != http.StatusSeeOther {
		t.Fatalf("restore without confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/beta/backups/bk-1/restore"); n != 0 {
		t.Fatalf("restore without confirm dispatched %d call(s)", n)
	}
	if st, _, _ := postAction(env, "/hosts/local/projects/shop/environments/beta/backup/restore", url.Values{"id": {"bk-1"}, "confirm": {"on"}}); st != http.StatusSeeOther {
		t.Fatalf("restore with confirm: %d", st)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/beta/backups/bk-1/restore"); n != 1 {
		t.Fatalf("restore with confirm: %d call(s)", n)
	}
}

// --- logs download ----------------------------------------------------------

func TestPagesALogsDownloadStreamsDisposition(t *testing.T) {
	env, fake := newFakeEnv(t, func(f *routeAPI) {
		f.set(http.MethodGet, "/v1/projects/shop/environments/dev/logs", 200, "line one\nline two\n")
	})
	st, hdr, body := env.c.get("/hosts/local/projects/shop/environments/dev/logs?service=web&tail=10", nil)
	if st != http.StatusOK {
		t.Fatalf("download: %d %s", st, body)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type: %q", ct)
	}
	cd := hdr.Get("Content-Disposition")
	if !strings.Contains(cd, "attachment") || !strings.Contains(cd, `filename="shop-dev-logs-`) {
		t.Errorf("Content-Disposition: %q", cd)
	}
	if body != "line one\nline two\n" {
		t.Errorf("the body is not streamed through: %q", body)
	}
	var q url.Values
	for _, c := range fake.recorded() {
		if c.Method == http.MethodGet && c.Path == "/v1/projects/shop/environments/dev/logs" {
			q = c.query()
		}
	}
	if q == nil || q.Get("download") != "1" || q.Get("service") != "web" || q.Get("tail") != "10" {
		t.Fatalf("the API query is wrong: %v", q)
	}
	// An invalid service name is refused before any call.
	st, _, _ = env.c.get("/hosts/local/projects/shop/environments/dev/logs?service=-f", nil)
	if st != http.StatusBadRequest {
		t.Errorf("invalid service: %d, want 400", st)
	}
	if n := fake.countCalls(http.MethodGet, "/v1/projects/shop/environments/dev/logs"); n != 1 {
		t.Errorf("the invalid service reached the API (%d calls)", n)
	}
}

// query decodes the RawQuery of a recorded dispatch.
func (c recordedDispatch) query() url.Values {
	v, _ := url.ParseQuery(c.Query)
	return v
}

// --- update badge logic -----------------------------------------------------

const overviewBody = `{"projects":[{"name":"shop","repo_url":"/tmp/lane-a-missing-repo.git","default_branch":"main","compose_path":"compose.yaml","state":"active","github_installation":null,"environments":[
{"project":"shop","env":"dev","state":"active","url":"https://shop.dev.test.local","access":{"mode":"lan"},"pinned":false,"drift":false},
{"project":"shop","env":"production","state":"active","url":"https://shop.test.local","access":{"mode":"lan"},"pinned":true,"drift":false,"slot":"a","current":{"deployment_id":"dep_cur","sha":"` + shaRunning + `","ref":"v1.2.3","state":"succeeded","phase":"done"}}]}]}`

func releasesBody(sha string) string {
	return `{"releases":[{"tag":"v1.2.3","sha":"` + sha + `","created_at":"2026-12-01T00:00:00Z"},{"tag":"v1.1.0","sha":"9999999999999999999999999999999999999999","created_at":"2026-11-01T00:00:00Z"}]}`
}

func TestPagesAUpdateBadge(t *testing.T) {
	env, fake := newFakeEnv(t, func(f *routeAPI) {
		f.set(http.MethodGet, "/v1/overview", 200, overviewBody)
		f.set(http.MethodGet, "/v1/projects/shop/releases", 200, releasesBody(shaNewTag))
	})
	st, _, body := env.c.get("/hosts/local", nil)
	if st != http.StatusOK || !strings.Contains(body, "Update verfügbar") {
		t.Fatalf("overview with a newer tag: %d %s", st, body)
	}
	// The newest stable tag equal to the running SHA: no badge.
	fake.set(http.MethodGet, "/v1/projects/shop/releases", 200, releasesBody(shaRunning))
	st, _, body = env.c.get("/hosts/local", nil)
	if st != http.StatusOK || strings.Contains(body, "Update verfügbar") {
		t.Fatalf("overview with the running tag: %d %s", st, body)
	}
	// The releases endpoint failing (non-GitHub repository): no badge, the
	// page still renders.
	fake.set(http.MethodGet, "/v1/projects/shop/releases", 424, `{"error":{"code":"repo_unreadable","message":"no git","hint":""}}`)
	st, _, body = env.c.get("/hosts/local", nil)
	if st != http.StatusOK || strings.Contains(body, "Update verfügbar") {
		t.Fatalf("overview with failing releases: %d %s", st, body)
	}
	// The production page shows the same badge logic.
	fake.set(http.MethodGet, "/v1/projects/shop/releases", 200, releasesBody(shaNewTag))
	fake.set(http.MethodGet, "/v1/projects/shop/environments/production", 200, `{"environment":{"project":"shop","env":"production","state":"active","url":"https://shop.test.local","access":{"mode":"lan"},"pinned":true,"current":{"deployment_id":"dep_cur","sha":"`+shaRunning+`","ref":"v1.2.3","state":"succeeded","phase":"done","finished_at":"2026-12-22T10:01:00Z"}}}`)
	st, _, body = env.c.get("/hosts/local/projects/shop/production", nil)
	if st != http.StatusOK || !strings.Contains(body, "Update verfügbar") || !strings.Contains(body, "2026-12-22T10:01:00Z") {
		t.Fatalf("production page: %d %s", st, body)
	}
}

// --- invalid path parameters never reach the API ----------------------------

func TestPagesAInvalidParamsNeverCallAPI(t *testing.T) {
	env, fake := newFakeEnv(t, nil)
	cases := []struct {
		path  string
		check func(t *testing.T, st int)
	}{
		{"/hosts/local/projects/Shop", func(t *testing.T, st int) { // uppercase: wrong charset
			if st != http.StatusNotFound {
				t.Fatalf("invalid project: %d, want 404", st)
			}
		}},
		{"/hosts/local/projects/shop/environments/BETA", func(t *testing.T, st int) {
			if st != http.StatusNotFound {
				t.Fatalf("invalid env: %d, want 404", st)
			}
		}},
		{"/hosts/local/projects/%2e%2e", func(t *testing.T, st int) { // traversal attempt
			if st != http.StatusBadRequest && st != http.StatusNotFound {
				t.Fatalf("traversal: %d, want 400/404", st)
			}
		}},
		{"/hosts/local/json/projects/shop/environments/a%2Fb", func(t *testing.T, st int) {
			if st != http.StatusBadRequest {
				t.Fatalf("encoded slash: %d, want 400", st)
			}
		}},
	}
	for _, c := range cases {
		st, _, body := env.c.get(c.path, nil)
		c.check(t, st)
		if n := len(fake.recorded()); n != 0 {
			t.Fatalf("%s reached the API (%d call(s)): %s", c.path, n, body)
		}
	}
	// An invalid project on an action path: refused with a flash, no call.
	st, hdr, _ := postAction(env, "/hosts/local/projects/Shop/save", url.Values{"repo_url": {"https://github.com/acme/x.git"}})
	if st != http.StatusSeeOther {
		t.Fatalf("invalid action param: %d", st)
	}
	if n := len(fake.recorded()); n != 0 {
		t.Fatalf("the invalid action reached the API (%d call(s))", n)
	}
	if _, _, body := env.c.get("/hosts", nil); !strings.Contains(body, "nicht gefunden") && !strings.Contains(body, "Nicht gefunden") {
		t.Errorf("the refusal flash is missing: %s", body)
	}
	_ = hdr
}

// --- the actions call the API (one happy path per route class) --------------

func TestPagesAProjectAndEnvActions(t *testing.T) {
	env, fake := newFakeEnv(t, func(f *routeAPI) {
		f.set(http.MethodPost, "/v1/projects", 201, `{"project":{"name":"neu"}}`)
		f.set(http.MethodPatch, "/v1/projects/shop", 200, `{"project":{"name":"shop"}}`)
		f.set(http.MethodPost, "/v1/projects/shop/github/check", 200, `{"installed":true,"installation_id":7}`)
		f.set(http.MethodPut, "/v1/projects/shop/registry", 200, `{"ok":true}`)
		f.set(http.MethodDelete, "/v1/projects/shop/registry/registry.example.com", 200, `{"ok":true}`)
		f.set(http.MethodPut, "/v1/projects/shop/build-secrets", 200, `{"ok":true}`)
		f.set(http.MethodDelete, "/v1/projects/shop/build-secrets/NPM_TOKEN", 200, `{"ok":true}`)
		f.set(http.MethodPost, "/v1/projects/shop/environments/dev/deployments", 202, `{"deployment":{"id":"dep_new"}}`)
		f.set(http.MethodPost, "/v1/projects/shop/environments/beta/deployments", 202, `{"deployment":{"id":"dep_beta"}}`)
		f.set(http.MethodPost, "/v1/projects/shop/environments/dev/rollback", 202, `{"deployment":{"id":"dep_rb"}}`)
		f.set(http.MethodPost, "/v1/deployments/dep_run1/cancel", 202, `{"deployment":{"id":"dep_run1"}}`)
		f.set(http.MethodPost, "/v1/projects/shop/environments/dev", 201, `{"environment":{"project":"shop","env":"dev","branch":"feature/two","slug":"feature-two","state":"creating"}}`)
		f.set(http.MethodPut, "/v1/projects/shop/environments/dev/secrets", 200, `{"ok":true}`)
		f.set(http.MethodPatch, "/v1/projects/shop/environments/dev", 200, `{"environment":{"project":"shop","env":"dev","state":"active","access":{"mode":"lan"}}}`)
	})

	// Create project.
	st, hdr, _ := postAction(env, "/hosts/local/projects", url.Values{
		"name": {"neu"}, "repo_url": {"https://github.com/acme/neu.git"},
	})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/neu" {
		t.Fatalf("create project: %d %q", st, hdr.Get("Location"))
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects"); n != 1 {
		t.Fatalf("create project: %d call(s)", n)
	}
	// Save project (PATCH).
	st, _, _ = postAction(env, "/hosts/local/projects/shop/save", url.Values{"repo_url": {"git@github.com:acme/shop.git"}})
	if st != http.StatusSeeOther {
		t.Fatalf("save project: %d", st)
	}
	calls := fake.recorded()
	if last := calls[len(calls)-1]; last.Method != http.MethodPatch || last.Path != "/v1/projects/shop" || !strings.Contains(last.Body, "acme/shop.git") {
		t.Fatalf("save project sent %s %s %s", last.Method, last.Path, last.Body)
	}
	// GitHub check flashes the installation.
	st, _, _ = postAction(env, "/hosts/local/projects/shop/github/check", nil)
	if st != http.StatusSeeOther {
		t.Fatalf("github check: %d", st)
	}
	if _, _, body := env.c.get("/hosts", nil); !strings.Contains(body, "7 ist hinterlegt") {
		t.Errorf("the github check flash is missing: %s", body)
	}
	// Registry and build secrets.
	postAction(env, "/hosts/local/projects/shop/registry", url.Values{"host": {"registry.example.com"}, "username": {"deploy"}, "password": {"pw-marker"}})
	postAction(env, "/hosts/local/projects/shop/registry/delete", url.Values{"host": {"registry.example.com"}})
	postAction(env, "/hosts/local/projects/shop/build-secrets", url.Values{"name": {"NPM_TOKEN"}, "value": {"v"}})
	postAction(env, "/hosts/local/projects/shop/build-secrets/delete", url.Values{"name": {"NPM_TOKEN"}})
	if n := fake.countCalls(http.MethodPut, "/v1/projects/shop/registry"); n != 1 {
		t.Errorf("registry put: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/registry/registry.example.com"); n != 1 {
		t.Errorf("registry delete: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodPut, "/v1/projects/shop/build-secrets"); n != 1 {
		t.Errorf("build-secrets put: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/projects/shop/build-secrets/NPM_TOKEN"); n != 1 {
		t.Errorf("build-secrets delete: %d call(s)", n)
	}
	// Deploy dev with a ref, trigger beta, rollback, cancel.
	postAction(env, "/hosts/local/projects/shop/environments/dev/deploy", url.Values{"ref": {"main"}})
	postAction(env, "/hosts/local/projects/shop/environments/beta/deploy", nil)
	postAction(env, "/hosts/local/projects/shop/environments/dev/rollback", url.Values{"to": {""}})
	postAction(env, "/hosts/local/projects/shop/environments/dev/cancel", url.Values{"deployment": {"dep_run1"}})
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/dev/deployments"); n != 1 {
		t.Errorf("dev deploy: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/beta/deployments"); n != 1 {
		t.Errorf("beta trigger: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/dev/rollback"); n != 1 {
		t.Errorf("rollback: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/deployments/dep_run1/cancel"); n != 1 {
		t.Errorf("cancel: %d call(s)", n)
	}
	// Create dev environment with a branch: the redirect uses the slug.
	st, hdr, _ = postAction(env, "/hosts/local/projects/shop/environments", url.Values{"kind": {"dev"}, "branch": {"feature/two"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop/environments/dev-feature-two" {
		t.Fatalf("create env: %d %q", st, hdr.Get("Location"))
	}
	// Production is not created here.
	st, _, _ = postAction(env, "/hosts/local/projects/shop/environments", url.Values{"kind": {"production"}})
	if st != http.StatusSeeOther {
		t.Fatalf("create production via env route: %d", st)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/projects/shop/environments/production"); n != 0 {
		t.Errorf("production was created through the env route")
	}
	// Secrets and access mode.
	postAction(env, "/hosts/local/projects/shop/environments/dev/secrets", url.Values{"key": {"API_KEY"}, "value": {"v1"}})
	postAction(env, "/hosts/local/projects/shop/environments/dev/access", url.Values{"access_mode": {"lan"}})
	if n := fake.countCalls(http.MethodPut, "/v1/projects/shop/environments/dev/secrets"); n != 1 {
		t.Errorf("secrets put: %d call(s)", n)
	}
	if n := fake.countCalls(http.MethodPatch, "/v1/projects/shop/environments/dev"); n != 1 {
		t.Errorf("access patch: %d call(s)", n)
	}
}

// --- hosts page actions -----------------------------------------------------

const fakeHostsList = `{"hosts":[{"id":"host_abc123def456","name":"edge","domain":"edge.example.net","api_url":"https://api.edge.example.net","ca_fingerprint":"sha256:aa","mtls":false,"created_at":"2026-12-01T00:00:00Z","last_check_at":"2026-12-22T09:00:00Z","reachable":true,"error":""}]}`

func TestPagesAHostsActions(t *testing.T) {
	env, fake := newFakeEnv(t, func(f *routeAPI) {
		f.set(http.MethodGet, "/v1/hosts", 200, fakeHostsList)
		f.set(http.MethodPost, "/v1/hosts", 201, `{"host":{"id":"host_new1","name":"alpha"},"hint":"The pasted operator token was not stored."}`)
		// Check and detach belong to the LOCAL API (the subtree /v1/hosts
		// is local-only — the allowlist refuses it on an attached host).
		f.set(http.MethodPost, "/v1/hosts/host_abc123def456/check", 200, `{"ok":true}`)
		f.set(http.MethodDelete, "/v1/hosts/host_abc123def456", 200, `{"ok":true,"revoked_remote":true}`)
	})
	// The hosts manager of the test: the check/detach calls must NOT go
	// through it (they would be refused by the allowlist there).
	rh := newRouteHosts()
	env.srv.hosts = rh
	st, _, body := env.c.get("/hosts", nil)
	if st != http.StatusOK || !strings.Contains(body, "edge") || !strings.Contains(body, "erreicht") || !strings.Contains(body, "Operatortoken") {
		t.Fatalf("hosts page: %d %s", st, body)
	}
	// Attach with the single fields.
	st, _, _ = postAction(env, "/hosts/attach", url.Values{
		"name": {"alpha"}, "domain": {"alpha.example.net"},
		"ca_fingerprint": {"sha256:" + strings.Repeat("ab", 32)}, "operator_token": {"pastetoken1"},
	})
	if st != http.StatusSeeOther {
		t.Fatalf("attach: %d", st)
	}
	calls := fake.recorded()
	last := calls[len(calls)-1]
	if last.Method != http.MethodPost || last.Path != "/v1/hosts" || !strings.Contains(last.Body, "alpha.example.net") {
		t.Fatalf("attach body: %s %s %s", last.Method, last.Path, last.Body)
	}
	if strings.Contains(last.Body, `"line"`) {
		t.Errorf("the field attach must not send a line")
	}
	// Attach with the host line.
	line := "aiploy-host: domain=beta.example.net api=https://api.beta.example.net fingerprint=sha256:" + strings.Repeat("cd", 32) + " operator=linetok9"
	st, _, _ = postAction(env, "/hosts/attach", url.Values{"line": {line}})
	if st != http.StatusSeeOther {
		t.Fatalf("attach line: %d", st)
	}
	last = fake.recorded()[len(fake.recorded())-1]
	if !strings.Contains(last.Body, `"line"`) || strings.Contains(last.Body, `"operator_token"`) {
		t.Errorf("the line attach sent the wrong body: %s", last.Body)
	}
	// The flash names the one-time rule; the pasted token is not rendered.
	st, _, body = env.c.get("/hosts", nil)
	if !strings.Contains(body, "wurde nicht gespeichert") || strings.Contains(body, "pastetoken1") || strings.Contains(body, "linetok9") {
		t.Errorf("attach flash/token: %s", body)
	}
	// Check: the call goes to the LOCAL API, never to the attached host.
	if st, _, _ := postAction(env, "/hosts/host_abc123def456/check", nil); st != http.StatusSeeOther {
		t.Fatalf("check: %d", st)
	}
	if n := fake.countCalls(http.MethodPost, "/v1/hosts/host_abc123def456/check"); n != 1 {
		t.Errorf("check: %d call(s) to the local API", n)
	}
	if n := rh.count(http.MethodPost, "/v1/hosts/host_abc123def456/check"); n != 0 {
		t.Errorf("check: %d call(s) to the attached host", n)
	}
	// Detach: wrong name → no call; right name → DELETE with the result.
	if st, _, _ := postAction(env, "/hosts/host_abc123def456/detach", url.Values{"confirm": {"wrong"}}); st != http.StatusSeeOther {
		t.Fatalf("detach wrong: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/hosts/host_abc123def456"); n != 0 {
		t.Fatalf("detach without the name dispatched %d DELETE(s)", n)
	}
	if n := rh.count(http.MethodDelete, "/v1/hosts/host_abc123def456"); n != 0 {
		t.Fatalf("detach without the name reached the attached host (%d DELETE(s))", n)
	}
	st, _, body = env.c.get("/hosts", nil)
	if !strings.Contains(body, "exakt eintippen") {
		t.Errorf("the detach confirmation flash is missing: %s", body)
	}
	if st, _, _ := postAction(env, "/hosts/host_abc123def456/detach", url.Values{"confirm": {"edge"}}); st != http.StatusSeeOther {
		t.Fatalf("detach: %d", st)
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/hosts/host_abc123def456"); n != 1 {
		t.Fatalf("detach: %d DELETE(s) to the local API", n)
	}
	if n := rh.count(http.MethodDelete, "/v1/hosts/host_abc123def456"); n != 0 {
		t.Fatalf("detach: %d DELETE(s) to the attached host", n)
	}
	st, _, body = env.c.get("/hosts", nil)
	if !strings.Contains(body, "wurde auf dem Host widerrufen") {
		t.Errorf("the detach result flash is missing: %s", body)
	}
	// local cannot be detached.
	st, _, _ = postAction(env, "/hosts/local/detach", url.Values{"confirm": {"local"}})
	if st != http.StatusSeeOther {
		t.Fatalf("detach local: %d", st)
	}
	if n := rh.count(http.MethodDelete, "/v1/hosts/local"); n != 0 {
		t.Errorf("local was detached")
	}
	if n := fake.countCalls(http.MethodDelete, "/v1/hosts/local"); n != 0 {
		t.Errorf("local was detached through the local API")
	}
}
