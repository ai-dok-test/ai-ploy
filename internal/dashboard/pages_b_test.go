package dashboard

// Tests of lane H-b: tokens & mTLS, GitHub App form, settings with the
// pending guarded switch, logs, audit and metrics (phase D, spec 07 §3,
// §4.1, §4.4–§4.6, §4.8, §7.1).
//
// The pages are clients of the REST API: the tests answer through the real
// api.Server (temp store + settings manager + a fake Caddy admin socket)
// or, for the error shapes and downloads, through a recording canned API.
// Attached hosts are covered by a canned hosts.Manager fake (the interface
// the Config carries).

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/api"
	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

// --- canned API: a recording fake with per-route answers ---------------------

type cannedAnswer struct {
	status int
	body   string
	header http.Header
}

// cannedAPI answers fixed bodies per "METHOD /v1/path" (optionally with a
// query prefix) and records every inner request like fakeAPI does. It is a
// stand-in for Config.API in the tests that need error shapes, downloads
// and exact request bodies without running the real API.
type cannedAPI struct {
	mu     sync.Mutex
	calls  []recordedDispatch
	routes map[string]cannedAnswer
	fallbk cannedAnswer
}

func newCannedAPI() *cannedAPI {
	return &cannedAPI{
		routes: map[string]cannedAnswer{},
		fallbk: cannedAnswer{status: http.StatusOK, body: "{}\n"},
	}
}

func (f *cannedAPI) set(method, path string, a cannedAnswer) *cannedAPI {
	if a.header == nil {
		a.header = http.Header{}
	}
	f.routes[method+" "+path] = a
	return f
}

func (f *cannedAPI) setStatus(status int) *cannedAPI {
	f.fallbk = cannedAnswer{status: status, body: "{}\n"}
	return f
}

// lookup finds the most specific route: "METHOD path?query-fragment" (the
// fragment must appear in the request query, the longest fragment wins)
// before "METHOD path".
func (f *cannedAPI) lookup(method, path, query string) cannedAnswer {
	best, bestA := "", cannedAnswer{}
	for k, a := range f.routes {
		if !strings.Contains(k, "?") {
			continue
		}
		mp := strings.SplitN(k, "?", 2)
		if mp[0] != method+" "+path {
			continue
		}
		if strings.Contains(query, mp[1]) && len(mp[1]) > len(best) {
			best, bestA = mp[1], a
		}
	}
	if best != "" {
		return bestA
	}
	if a, ok := f.routes[method+" "+path]; ok {
		return a
	}
	return f.fallbk
}

func (f *cannedAPI) Dispatch(w http.ResponseWriter, r *http.Request, token string) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, recordedDispatch{
		Method:      r.Method,
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
		Header:      r.Header.Clone(),
		Token:       token,
		Body:        string(raw),
	})
	ans := f.lookup(r.Method, r.URL.Path, r.URL.RawQuery)
	f.mu.Unlock()
	for k, vs := range ans.header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if ans.header.Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(ans.status)
	_, _ = io.WriteString(w, ans.body)
}

func (f *cannedAPI) recorded() []recordedDispatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedDispatch{}, f.calls...)
}

// callsOf counts the recorded calls to a path.
func (f *cannedAPI) callsOf(method, path string) int {
	n := 0
	for _, c := range f.recorded() {
		if c.Method == method && c.Path == path {
			n++
		}
	}
	return n
}

// --- canned hosts manager: the attached-host path ----------------------------

type fakeHostAnswer struct {
	status int
	body   string
}

// fakeHostB records the requests of the remote path and answers per
// "METHOD /v1/path" (most specific query prefix first). hosts.Do transports
// no response headers — exactly what the download fallbacks have to cope
// with.
type fakeHostB struct {
	mu     sync.Mutex
	calls  []string // "hostID METHOD path?query body"
	routes map[string]fakeHostAnswer
	fallbk cannedAnswer
}

func newFakeHostB() *fakeHostB {
	return &fakeHostB{routes: map[string]fakeHostAnswer{}, fallbk: cannedAnswer{status: 200, body: "{}"}}
}

func (f *fakeHostB) set(method, path string, a fakeHostAnswer) *fakeHostB {
	f.routes[method+" "+path] = a
	return f
}

func (f *fakeHostB) lookup(method, path, query string) fakeHostAnswer {
	best, bestA := "", fakeHostAnswer{}
	for k, a := range f.routes {
		if !strings.Contains(k, "?") {
			continue
		}
		mp := strings.SplitN(k, "?", 2)
		if mp[0] != method+" "+path {
			continue
		}
		if strings.Contains(query, mp[1]) && len(mp[1]) > len(best) {
			best, bestA = mp[1], a
		}
	}
	if best != "" {
		return bestA
	}
	if a, ok := f.routes[method+" "+path]; ok {
		return a
	}
	return fakeHostAnswer{status: f.fallbk.status, body: f.fallbk.body}
}

func (f *fakeHostB) Do(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, hostID+" "+method+" "+path+"?"+query.Encode()+" "+string(body))
	a := f.lookup(method, path, query.Encode())
	f.mu.Unlock()
	return a.status, []byte(a.body), nil
}

func (f *fakeHostB) List() ([]hosts.Entry, error) {
	return []hosts.Entry{{ID: "edge-1", Name: "edge"}}, nil
}

func (f *fakeHostB) callsOf(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

// --- environments ------------------------------------------------------------

// realEnvB is the harness with the real api.Server: temp store, settings
// manager, a fake Caddy admin socket and the dashboard server in front.
type realEnvB struct {
	t   *testing.T
	st  *store.Store
	acc *Accounts
	set *settings.Manager
	api *api.Server
	srv *Server
	c   *testClient
}

// startFakeCaddyB answers the proxy load requests (mirror of the helper in
// package api — it is not exported there).
func startFakeCaddyB(t *testing.T, sockPath string) {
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

// registerAllB registers the routes of this lane on a fresh server.
func registerAllB(s *Server) {
	RegisterTokenPages(s)
	RegisterGitHubAppPages(s)
	RegisterSettingsPages(s)
	RegisterLogPages(s)
	RegisterAuditPages(s)
	RegisterMetricsPages(s)
}

// newRealEnvB builds the server with the real API in process. The store of
// the account service is shared with the API (as in production). mTLS runs
// in optional mode so the mtls endpoints are live (the dispatch always
// carries the "<nil>" serial stamp, which optional mode allows).
func newRealEnvB(t *testing.T) *realEnvB {
	t.Helper()
	a, st, _, dbPath := newAccountsWithPath(t)
	dir := filepath.Dir(dbPath)
	cfg := config.Defaults()
	cfg.Domain = "test.local"
	cfg.StateDir = dir
	cfg.MTLSMode = config.MTLSOptional
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	startFakeCaddyB(t, cfg.CaddyAdminSock)
	mgr := deploy.NewManager(cfg, st)
	apiSrv := api.NewServer(cfg, st, mgr)
	set, err := settings.New(config.File{Config: cfg}, st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	apiSrv.UseSettings(set)
	s, err := NewServer(Config{Domain: "test.local", Accounts: a, API: apiSrv})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	registerAllB(s)
	e := &realEnvB{t: t, st: st, acc: a, set: set, api: apiSrv, srv: s}
	return e
}

// cannedEnvB is the harness with the recording canned API.
type cannedEnvB struct {
	t     *testing.T
	st    *store.Store
	acc   *Accounts
	api   *cannedAPI
	srv   *Server
	c     *testClient
	hosts *fakeHostB
}

func newCannedEnvB(t *testing.T, cfgFn func(*Config)) *cannedEnvB {
	t.Helper()
	a, st, _, _ := newAccountsWithPath(t)
	ca := newCannedAPI()
	cfg := Config{Domain: "test.local", Accounts: a, API: ca}
	if cfgFn != nil {
		cfgFn(&cfg)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	registerAllB(s)
	return &cannedEnvB{t: t, st: st, acc: a, api: ca, srv: s}
}

func (e *cannedEnvB) start() *cannedEnvB {
	e.t.Helper()
	ts := httptest.NewServer(e.srv.Handler())
	e.t.Cleanup(ts.Close)
	e.c = newTestClient(e.t, ts.URL)
	return e
}

func (e *realEnvB) start() *realEnvB {
	e.t.Helper()
	ts := httptest.NewServer(e.srv.Handler())
	e.t.Cleanup(ts.Close)
	e.c = newTestClient(e.t, ts.URL)
	return e
}

// seedDashboardToken mints the operator token the dashboard dispatches
// with (seedAccount alone does not create it — the setup flow would).
func seedDashboardToken(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := st.RotateDashboardToken(); err != nil {
		t.Fatal(err)
	}
}

func (e *realEnvB) seedAndLogin() {
	e.t.Helper()
	seedAccount(e.t, e.st)
	seedDashboardToken(e.t, e.st)
	if st := e.c.login("operator", testPassword); st != http.StatusSeeOther {
		e.t.Fatalf("login: %d", st)
	}
}

func (e *cannedEnvB) seedAndLogin() {
	e.t.Helper()
	seedAccount(e.t, e.st)
	seedDashboardToken(e.t, e.st)
	if st := e.c.login("operator", testPassword); st != http.StatusSeeOther {
		e.t.Fatalf("login: %d", st)
	}
}

// stubJournal replaces the journal runner of deploy (the tests run without
// a platform journal).
func stubJournal(t *testing.T, text string, jerr error) {
	t.Helper()
	old := deploy.JournalRunner
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		return text, jerr
	}
	t.Cleanup(func() { deploy.JournalRunner = old })
}

// assertNoStyleOrScript greps a rendered page for inline code (the CSP
// forbids it; the security test pins the rule for the shared templates —
// this is the per-page variant).
func assertNoStyleOrScript(t *testing.T, label, body string) {
	t.Helper()
	if strings.Contains(body, ` style="`) || strings.Contains(body, "javascript:") {
		t.Errorf("%s: contains style= or a javascript URL", label)
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(body) {
		t.Errorf("%s: contains an event handler attribute", label)
	}
}

// rsaPrivateKeyPEM generates a parseable private key for the GitHub App
// form (the API validates it with the github package).
func rsaPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// --- rendering: empty and full store -----------------------------------------

// containsAll asserts that the body carries every expected substring.
func containsAll(t *testing.T, label, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("%s: the body misses %q", label, w)
		}
	}
}

// TestPagesBRenderEmptyAndFull runs every page of the lane against the real
// api.Server: first with an empty store, then with a seeded one. Both must
// answer 200 with the expected content and no inline code.
func TestPagesBRenderEmptyAndFull(t *testing.T) {
	stubJournal(t, "Dec 22 10:00:00 host aiployd[1]: line one\nDec 22 10:00:01 host aiployd[1]: line two\n", nil)
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	// Empty store: every page renders (tables empty, forms present).
	type page struct {
		label, path string
		want        []string
	}
	empty := []page{
		{"tokens", "/hosts/local/tokens", []string{"API-Tokens", "Token erstellen", "Erstellen", "Enrollment-Tokens"}},
		{"mtls", "/hosts/local/mtls", []string{"Client-Zertifikate", "optional", "aiploy mtls enroll"}},
		{"github-app", "/hosts/local/github-app", []string{"Noch nicht konfiguriert", "Manifest-Flow"}},
		{"settings", "/hosts/local/settings", []string{"Laufzeit", "Erreichbarkeit", "Wechsel starten", "Start", "monitor_interval_sec"}},
		{"logs", "/hosts/local/logs?source=aiployd&tail=500", []string{"Plattform-Logs", "<pre>", "line one"}},
		{"audit", "/hosts/local/audit", []string{"Audit-Log", "Filtern"}},
		{"metrics", "/hosts/local/metrics", []string{"Metriken", "Anzeigen", "Keine Daten"}},
	}
	for _, p := range empty {
		st, _, body := e.c.get(p.path, nil)
		if st != http.StatusOK {
			t.Fatalf("%s (empty): %d\n%s", p.label, st, body)
		}
		containsAll(t, p.label+" (empty)", body, p.want...)
		assertNoStyleOrScript(t, p.label+" (empty)", body)
	}

	// Full store: seed tokens, certificates, GitHub App, settings, audit
	// rows, metric samples and deployments through the store and the API.
	if _, _, err := e.st.NewToken("ci-bot", "agent", "shop"); err != nil {
		t.Fatal(err)
	}
	opsTok, _, err := e.st.NewToken("ops", "operator", "")
	if err != nil {
		t.Fatal(err)
	}
	// The project and environment rows make the metrics env series
	// resolvable (the samples below carry the key web/dev).
	if err := e.st.CreateProject(store.Project{Name: "web", RepoURL: "/tmp/web"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateEnvironment("web", "dev", "", "lan"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.NewEnrollToken(opsTok, "laptop", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.EnrollClientCert(store.ClientCert{
		Serial: "1a2b", TokenID: opsTok, Label: "operator-laptop",
		Fingerprint: "aa:bb:cc", IssuedAt: time.Now().UTC().Format(time.RFC3339),
		NotAfter: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	key := rsaPrivateKeyPEM(t)
	if err := e.st.SetGitHubApp("123456", key); err != nil {
		t.Fatal(err)
	}
	e.st.Audit(opsTok, "settings.set", "monitor_interval_sec", 200, "10.0.0.9")
	e.st.Audit("", "daemon.start", "", 200, "127.0.0.1")
	now := time.Now()
	if err := e.st.UpsertMetricSample(store.MetricSample{
		Resolution: store.MetricResolutionMinute, Scope: store.MetricScopeHost, Key: "local",
		Ts: now.UTC().Format(time.RFC3339), Disk: 1 << 30, DiskLimit: 20 << 30,
		MemAvg: 1 << 28, MemLimit: 8 << 30, Extra: `{"load1":0.42}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpsertMetricSample(store.MetricSample{
		Resolution: store.MetricResolutionMinute, Scope: store.MetricScopeEnv, Key: "web/dev",
		Ts: now.UTC().Format(time.RFC3339), CPUAvg: 12.5, MemAvg: 1 << 27, MemLimit: 1 << 30, Pids: 3, Disk: 1 << 26,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDeployment(store.Deployment{
		ID: "dep_b1", Project: "web", Env: "dev", Ref: "main", SHA: "abc1234def",
		Source: "agent", State: "succeeded", Phase: "done",
		StartedAt:  now.Add(-2 * time.Hour).UTC().Format(time.RFC3339),
		FinishedAt: now.Add(-time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	// The webhook URL reaches the snapshot through the API (the settings
	// manager swaps the snapshot on Set) — the settings page then shows ***.
	if st, loc, _ := e.c.post("/hosts/local/settings/save", url.Values{
		"_csrf":                    {csrf},
		"set_monitor_webhook_url":  {"https://hooks.example.com/full-hook"},
		"set_monitor_interval_sec": {"45"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}}); st != http.StatusSeeOther || loc.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("settings save: %d %q", st, loc.Get("Location"))
	}
	// Consume the save flash so it cannot interfere with later assertions.
	e.c.get("/hosts/local/settings", nil)

	full := []page{
		{"tokens", "/hosts/local/tokens", []string{"ci-bot", "agent", "shop", "dashboard", "operator", "Ausstellen"}},
		{"mtls", "/hosts/local/mtls", []string{"1a2b", "operator-laptop", "aa:bb:cc"}},
		{"github-app", "/hosts/local/github-app", []string{"123456"}},
		{"settings", "/hosts/local/settings", []string{"***", "45", "database", "internal"}},
		{"logs", "/hosts/local/logs?source=aiployd&tail=500", []string{"line two", "Herunterladen"}},
		{"audit", "/hosts/local/audit", []string{"settings.set", "daemon.start", "monitor_interval_sec"}},
		{"metrics", "/hosts/local/metrics", []string{"web/dev", "<svg", "<polyline", "Gesamt", "succeeded", "Pro Tag", "Pro Umgebung"}},
	}
	for _, p := range full {
		st, _, body := e.c.get(p.path, nil)
		if st != http.StatusOK {
			t.Fatalf("%s (full): %d\n%s", p.label, st, body)
		}
		containsAll(t, p.label+" (full)", body, p.want...)
		assertNoStyleOrScript(t, p.label+" (full)", body)
	}
	// The secret values of the full store never reach these pages (the
	// dedicated marker test below covers the raw values; here the redaction
	// of the webhook and of the GitHub key is asserted directly).
	st, _, body := e.c.get("/hosts/local/settings", nil)
	if st != http.StatusOK || strings.Contains(body, "https://hooks.example.com/full-hook") {
		t.Errorf("settings page leaks the webhook URL: %d", st)
	}
	st, _, body = e.c.get("/hosts/local/github-app", nil)
	if st != http.StatusOK || strings.Contains(body, key) || strings.Contains(body, "BEGIN") {
		t.Errorf("github page leaks key material")
	}
}

// --- pending switch: page, JSON poll, confirm/revert --------------------------

// pendingAnswer builds a canned GET /v1/settings/pending answer.
func pendingAnswer(gen string, inSeconds int) cannedAnswer {
	if gen == "" {
		return cannedAnswer{status: 200, body: `{"pending":null}` + "\n"}
	}
	until := time.Now().Add(time.Duration(inSeconds) * time.Second).UTC().Format(time.RFC3339)
	body, _ := json.Marshal(map[string]any{
		"pending": map[string]any{
			"generation": gen, "changes": map[string]string{"tls_mode": "acme"},
			"previous": map[string]any{}, "confirm_until": until,
			"created_at": time.Now().UTC().Format(time.RFC3339),
		},
	})
	return cannedAnswer{status: 200, body: string(body) + "\n"}
}

// TestPendingPageCountdownButtonsAndJSON checks the pending page (countdown
// with data-poll, both buttons) and the JSON poll endpoint; without a
// pending switch the page redirects to the settings page.
func TestPendingPageCountdownButtonsAndJSON(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()

	e.api.set("GET", "/v1/settings/pending", pendingAnswer("g1", 120))
	st, _, body := e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusOK {
		t.Fatalf("pending page: %d\n%s", st, body)
	}
	containsAll(t, "pending page", body,
		"Bestätigen", "Zurücksetzen", "/hosts/local/settings/pending/confirm",
		"/hosts/local/settings/pending/revert", "seconds_left", "data-poll",
		"tls_mode", "acme", "_csrf")
	assertNoStyleOrScript(t, "pending page", body)

	st, _, body = e.c.get("/hosts/local/json/settings/pending", nil)
	if st != http.StatusOK {
		t.Fatalf("pending json: %d %s", st, body)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("pending json: %v", err)
	}
	if m["pending"] == nil {
		t.Error("pending json: pending is null")
	}
	secs, _ := m["seconds_left"].(float64)
	if secs < 1 || secs > 120 {
		t.Errorf("seconds_left = %v, want within the window", secs)
	}

	// Nothing pending: the page redirects to the settings page (server
	// side; a link would do as well — never an auto-reload by script).
	e.api.set("GET", "/v1/settings/pending", pendingAnswer("", 0))
	st, hdr, _ := e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("pending without a switch: %d %q", st, hdr.Get("Location"))
	}
	st, _, body = e.c.get("/hosts/local/json/settings/pending", nil)
	if st != http.StatusOK || !strings.Contains(body, `"pending":null`) || !strings.Contains(body, `"seconds_left":0`) {
		t.Fatalf("pending json without a switch: %d %s", st, body)
	}
}

// TestPendingConfirmHasNoGeneration asserts the generation contract: the
// confirm action dispatches POST /v1/settings/pending/confirm without a
// body, and the generation appears in the inner request only when the
// browser request carried Caddy's stamp.
func TestPendingConfirmHasNoGeneration(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	e.api.set("GET", "/v1/settings/pending", pendingAnswer("g1", 120))
	e.api.set("POST", "/v1/settings/pending/confirm", cannedAnswer{status: 200, body: `{"settings":[],"pending":null}` + "\n"})

	// Confirm without a stamp: no generation anywhere in the inner request.
	st, hdr, _ := e.c.post("/hosts/local/settings/pending/confirm", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings/pending"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("confirm: %d %q", st, hdr.Get("Location"))
	}
	calls := e.api.recorded()
	var confirm *recordedDispatch
	for i := range calls {
		if calls[i].Path == "/v1/settings/pending/confirm" {
			confirm = &calls[i]
		}
	}
	if confirm == nil {
		t.Fatal("no confirm dispatch recorded")
	}
	if confirm.Body != "" {
		t.Errorf("the confirm request carries a body: %q", confirm.Body)
	}
	if v := confirm.Header.Get("X-Aiploy-Proxy-Generation"); v != "" {
		t.Errorf("the confirm request carries a generation without the browser stamp: %q", v)
	}

	// With Caddy's stamp on the browser request the inner request carries
	// it (the dispatch forwards the stamp; the page itself never sends one).
	st, _, _ = e.c.post("/hosts/local/settings/pending/confirm", url.Values{"_csrf": {csrf}},
		map[string][]string{
			"Origin":                    {testOrigin},
			"Referer":                   {testOrigin + "/hosts/local/settings/pending"},
			"X-Aiploy-Proxy-Generation": {"g1"},
		})
	if st != http.StatusSeeOther {
		t.Fatalf("confirm with stamp: %d", st)
	}
	calls = e.api.recorded()
	confirm = nil
	for i := range calls {
		if calls[i].Path == "/v1/settings/pending/confirm" {
			confirm = &calls[i]
		}
	}
	if confirm == nil || confirm.Header.Get("X-Aiploy-Proxy-Generation") != "g1" {
		t.Errorf("the stamp was not forwarded: %+v", confirm)
	}

	// 409 from the API (Caddy was restarted): the flash asks to confirm
	// again, the redirect goes back to the pending page.
	e.api.set("POST", "/v1/settings/pending/confirm", cannedAnswer{status: 409,
		body: `{"error":{"code":"pending_settings","message":"the generation does not match","hint":"the pending configuration was loaded again; confirm again"}}` + "\n"})
	st, hdr, _ = e.c.post("/hosts/local/settings/pending/confirm", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings/pending"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings/pending" {
		t.Fatalf("confirm 409: %d %q", st, hdr.Get("Location"))
	}
	st, _, body := e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusOK || !strings.Contains(body, "erneut bestätigen") {
		t.Errorf("the 409 hint is missing: %d\n%s", st, body)
	}

	// Revert: POST without a body, no generation, redirect to the settings.
	e.api.set("POST", "/v1/settings/pending/revert", cannedAnswer{status: 200, body: `{"pending":null}` + "\n"})
	st, hdr, _ = e.c.post("/hosts/local/settings/pending/revert", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings/pending"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("revert: %d %q", st, hdr.Get("Location"))
	}
	var revert *recordedDispatch
	for _, c := range e.api.recorded() {
		if c.Path == "/v1/settings/pending/revert" {
			revert = &c
		}
	}
	if revert == nil || revert.Body != "" || revert.Header.Get("X-Aiploy-Proxy-Generation") != "" {
		t.Errorf("revert request wrong: %+v", revert)
	}
}

// --- settings ----------------------------------------------------------------

// settingsListAnswer builds a canned GET /v1/settings answer.
func settingsListAnswer(runtime []string, reach map[string]string) cannedAnswer {
	type entry = map[string]any
	var list []entry
	for _, r := range runtime {
		parts := strings.SplitN(r, "=", 2)
		list = append(list, entry{
			"key": parts[0], "value": parts[1], "default": parts[1],
			"source": "default", "writable": true, "group": "monitoring",
		})
	}
	groups := map[string]string{
		"tls_mode": "reachability", "exposure": "reachability", "acme_email": "reachability",
		"mtls_mode": "reachability", "mtls_enroll_cidrs": "reachability",
	}
	for _, k := range []string{"tls_mode", "exposure", "acme_email", "mtls_mode", "mtls_enroll_cidrs"} {
		v, ok := reach[k]
		if !ok {
			continue
		}
		list = append(list, entry{
			"key": k, "value": v, "default": v,
			"source": "default", "writable": false, "group": groups[k],
		})
	}
	list = append(list, entry{"key": "domain", "value": "test.local", "default": "test.local",
		"source": "default", "writable": false, "group": "startup"})
	body, _ := json.Marshal(map[string]any{"settings": list, "pending": nil})
	return cannedAnswer{status: 200, body: string(body) + "\n"}
}

// TestSettingsRuntimeSaveSendsOnlyChanged checks the runtime form: only
// fields whose value differs from the shown one are sent, and a submitted
// redaction placeholder is forwarded exactly as shown.
func TestSettingsRuntimeSaveSendsOnlyChanged(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	// Shown values: webhook set (redacted to ***), the rest unchanged.
	e.api.set("GET", "/v1/settings", settingsListAnswer(
		[]string{"monitor_interval_sec=30", "monitor_webhook_url=***", "allow_local_repos=false"},
		map[string]string{"tls_mode": "internal", "exposure": "lan", "acme_email": "", "mtls_mode": "off", "mtls_enroll_cidrs": ""}))
	e.api.set("PUT", "/v1/settings", cannedAnswer{status: 200, body: `{"settings":[],"changed":["monitor_interval_sec"]}` + "\n"})

	st, hdr, _ := e.c.post("/hosts/local/settings/save", url.Values{
		"_csrf":                    {csrf},
		"set_monitor_interval_sec": {"45"},    // changed
		"set_monitor_webhook_url":  {"***"},   // unchanged (*** as shown)
		"set_allow_local_repos":    {"false"}, // unchanged
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("save: %d %q", st, hdr.Get("Location"))
	}
	var put *recordedDispatch
	for _, c := range e.api.recorded() {
		if c.Path == "/v1/settings" && c.Method == http.MethodPut {
			put = &c
		}
	}
	if put == nil {
		t.Fatal("no PUT /v1/settings recorded")
	}
	var body struct {
		Settings map[string]string `json:"settings"`
	}
	if err := json.Unmarshal([]byte(put.Body), &body); err != nil {
		t.Fatalf("put body: %v (%s)", err, put.Body)
	}
	if len(body.Settings) != 1 || body.Settings["monitor_interval_sec"] != "45" {
		t.Errorf("the save sent %v, want only the changed key", body.Settings)
	}

	// A placeholder that differs from the shown value is forwarded as is
	// (here: the webhook is not set, the form sends *** — the API keeps the
	// stored value).
	e.api.set("GET", "/v1/settings", settingsListAnswer(
		[]string{"monitor_interval_sec=30", "monitor_webhook_url=", "allow_local_repos=false"}, nil))
	st, _, _ = e.c.post("/hosts/local/settings/save", url.Values{
		"_csrf":                   {csrf},
		"set_monitor_webhook_url": {"***"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther {
		t.Fatalf("save placeholder: %d", st)
	}
	put = nil
	for _, c := range e.api.recorded() {
		if c.Path == "/v1/settings" && c.Method == http.MethodPut && strings.Contains(c.Body, "monitor_webhook_url") {
			put = &c
		}
	}
	if put == nil {
		t.Fatal("the placeholder was not forwarded")
	}
	if !strings.Contains(put.Body, `"monitor_webhook_url":"***"`) {
		t.Errorf("the placeholder was mangled: %s", put.Body)
	}

	// No changes at all: no API call.
	n := e.api.callsOf(http.MethodPut, "/v1/settings")
	st, _, _ = e.c.post("/hosts/local/settings/save", url.Values{
		"_csrf":                    {csrf},
		"set_monitor_interval_sec": {"30"},
		"set_monitor_webhook_url":  {""},
		"set_allow_local_repos":    {"false"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther {
		t.Fatalf("save without changes: %d", st)
	}
	if n2 := e.api.callsOf(http.MethodPut, "/v1/settings"); n2 != n {
		t.Errorf("an unchanged save called the API (%d → %d)", n, n2)
	}
}

// TestSettingsProxyActionStartsGuardedSwitch checks the "Wechsel starten"
// action: PUT /v1/settings/proxy with confirm_seconds and a redirect to the
// pending page; invalid values never reach the API.
func TestSettingsProxyActionStartsGuardedSwitch(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	e.api.set("GET", "/v1/settings", settingsListAnswer(nil,
		map[string]string{"tls_mode": "internal", "exposure": "lan", "acme_email": "", "mtls_mode": "off", "mtls_enroll_cidrs": ""}))
	pendingAnswerBody, _ := json.Marshal(map[string]any{"pending": map[string]any{
		"generation": "g1", "changes": map[string]string{"tls_mode": "acme"}, "previous": map[string]any{},
		"confirm_until": time.Now().Add(90 * time.Second).UTC().Format(time.RFC3339),
		"created_at":    time.Now().UTC().Format(time.RFC3339),
	}})
	e.api.set("PUT", "/v1/settings/proxy", cannedAnswer{status: 202, body: string(pendingAnswerBody) + "\n"})
	e.api.set("GET", "/v1/settings/pending", pendingAnswer("g1", 90))

	form := url.Values{
		"_csrf":             {csrf},
		"tls_mode":          {"acme"},
		"exposure":          {"lan"},
		"acme_email":        {"ops@example.com"},
		"mtls_mode":         {"off"},
		"mtls_enroll_cidrs": {""},
		"confirm_seconds":   {"90"},
	}
	st, hdr, _ := e.c.post("/hosts/local/settings/proxy", form,
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings/pending" {
		t.Fatalf("proxy switch: %d %q", st, hdr.Get("Location"))
	}
	var put *recordedDispatch
	for _, c := range e.api.recorded() {
		if c.Path == "/v1/settings/proxy" && c.Method == http.MethodPut {
			put = &c
		}
	}
	if put == nil {
		t.Fatal("no PUT /v1/settings/proxy recorded")
	}
	var body struct {
		Settings       map[string]string `json:"settings"`
		ConfirmSeconds int               `json:"confirm_seconds"`
	}
	if err := json.Unmarshal([]byte(put.Body), &body); err != nil {
		t.Fatalf("proxy body: %v (%s)", err, put.Body)
	}
	if body.ConfirmSeconds != 90 {
		t.Errorf("confirm_seconds = %d, want 90", body.ConfirmSeconds)
	}
	if len(body.Settings) != 2 || body.Settings["tls_mode"] != "acme" || body.Settings["acme_email"] != "ops@example.com" {
		t.Errorf("the switch sent %v, want only the changed keys", body.Settings)
	}
	// The pending page renders after the redirect (flash visible).
	st, _, pageBody := e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusOK || !strings.Contains(pageBody, "Ungesicherte Umstellung") {
		t.Errorf("the pending page misses the start flash: %d", st)
	}

	// Invalid confirm_seconds: form error, no API call.
	n := e.api.callsOf(http.MethodPut, "/v1/settings/proxy")
	form.Set("confirm_seconds", "10")
	st, _, pageBody = e.c.post("/hosts/local/settings/proxy", form,
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther {
		t.Fatalf("invalid confirm_seconds: %d", st)
	}
	st, _, pageBody = e.c.get("/hosts/local/settings", nil)
	if st != http.StatusOK || !strings.Contains(pageBody, "30 und 600") {
		t.Errorf("the confirm_seconds error is missing: %d\n%s", st, pageBody)
	}
	if n2 := e.api.callsOf(http.MethodPut, "/v1/settings/proxy"); n2 != n {
		t.Errorf("an invalid switch reached the API (%d → %d)", n, n2)
	}

	// An invalid enum value never reaches the API either.
	form.Set("confirm_seconds", "90")
	form.Set("mtls_mode", "sometimes")
	st, _, _ = e.c.post("/hosts/local/settings/proxy", form,
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther {
		t.Fatalf("invalid mtls_mode: %d", st)
	}
	if n2 := e.api.callsOf(http.MethodPut, "/v1/settings/proxy"); n2 != n {
		t.Errorf("an invalid enum reached the API (%d → %d)", n, n2)
	}
}

// TestSettingsGithubAppLocalOnly404: the settings pages and the GitHub App
// page exist for the local host only — another {id} answers 404.
func TestSettingsGithubAppLocalOnly404(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	for _, p := range []string{
		"/hosts/edge-1/settings",
		"/hosts/edge-1/settings/pending",
		"/hosts/edge-1/github-app",
		"/hosts/edge-1/json/settings/pending",
	} {
		if st, _, _ := e.c.get(p, nil); st != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", p, st)
		}
	}
}

// --- tokens: one-time display -------------------------------------------------

var tokenSecretRE = regexp.MustCompile(`aip_[0-9a-f]{12}_[0-9a-f]{40,}`)
var enrollSecretRE = regexp.MustCompile(`enr_[0-9a-f]{12}_[0-9a-f]{40,}`)

// TestTokenShownExactlyOnce creates a token and an enrollment token through
// the dashboard and asserts: the secret appears exactly once (flash of the
// redirect target) and never again.
func TestTokenShownExactlyOnce(t *testing.T) {
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	st, hdr, _ := e.c.post("/hosts/local/tokens/create", url.Values{
		"_csrf": {csrf}, "name": {"ci-bot"}, "role": {"agent"}, "scope_project": {"shop"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/tokens"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/tokens" {
		t.Fatalf("create token: %d %q", st, hdr.Get("Location"))
	}
	st, _, body := e.c.get("/hosts/local/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("tokens page: %d", st)
	}
	secret := tokenSecretRE.FindString(body)
	if secret == "" {
		t.Fatalf("the new token secret is not shown:\n%s", body)
	}
	if n := strings.Count(body, secret); n != 1 {
		t.Errorf("the token secret appears %d times, want exactly once", n)
	}
	containsAll(t, "tokens page", body, "ci-bot", "agent", "shop")
	// Never again: the flash is consumed, the table carries no secret.
	st, _, body = e.c.get("/hosts/local/tokens", nil)
	if st != http.StatusOK || strings.Contains(body, secret) {
		t.Errorf("the token secret survived a second render")
	}

	// Enrollment token: same rule, shown once with the enroll hint.
	toks, _ := e.st.ListTokens()
	var target string
	for _, tok := range toks {
		if tok.Name == "dashboard" {
			target = tok.ID
		}
	}
	if target == "" {
		t.Fatal("no dashboard token to enroll for")
	}
	st, _, _ = e.c.post("/hosts/local/tokens/enroll", url.Values{
		"_csrf": {csrf}, "token_id": {target}, "label": {"laptop"}, "ttl_minutes": {"30"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/tokens"}})
	if st != http.StatusSeeOther {
		t.Fatalf("enroll token: %d", st)
	}
	st, _, body = e.c.get("/hosts/local/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("tokens page (enroll): %d", st)
	}
	secret = enrollSecretRE.FindString(body)
	if secret == "" {
		t.Fatalf("the enrollment secret is not shown:\n%s", body)
	}
	if n := strings.Count(body, secret); n != 1 {
		t.Errorf("the enrollment secret appears %d times, want exactly once", n)
	}
	if !strings.Contains(body, "aiploy mtls enroll --enroll-token-file") {
		t.Error("the enroll command hint is missing")
	}
	st, _, body = e.c.get("/hosts/local/tokens", nil)
	if st != http.StatusOK || strings.Contains(body, secret) {
		t.Errorf("the enrollment secret survived a second render")
	}
}

// --- GitHub App: the key never comes back -------------------------------------

// TestGitHubAppPrivateKeyNeverRendered saves the App credentials through the
// form and asserts the key material appears nowhere afterwards.
func TestGitHubAppPrivateKeyNeverRendered(t *testing.T) {
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	key := rsaPrivateKeyPEM(t)
	fingerprint := key[len(key)-24:]

	st, hdr, _ := e.c.post("/hosts/local/github-app/save", url.Values{
		"_csrf": {csrf}, "app_id": {"123456"}, "private_key": {key},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/github-app"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/github-app" {
		t.Fatalf("save github app: %d %q", st, hdr.Get("Location"))
	}
	st, _, body := e.c.get("/hosts/local/github-app", nil)
	if st != http.StatusOK {
		t.Fatalf("github page: %d", st)
	}
	containsAll(t, "github page", body, "123456", "Konfiguriert")
	if strings.Contains(body, fingerprint) || strings.Contains(body, "MIIB") || strings.Contains(body, key[:40]) {
		t.Errorf("the github page renders key material")
	}
	assertNoStyleOrScript(t, "github page", body)
	st, _, body = e.c.get("/hosts/local/github-app", nil)
	if st != http.StatusOK || strings.Contains(body, fingerprint) {
		t.Errorf("key material survived a second render")
	}

	// Remove: confirmation form, the state is back to unconfigured.
	st, _, _ = e.c.post("/hosts/local/github-app/remove", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/github-app"}})
	if st != http.StatusSeeOther {
		t.Fatalf("remove github app: %d", st)
	}
	st, _, body = e.c.get("/hosts/local/github-app", nil)
	if st != http.StatusOK || !strings.Contains(body, "Noch nicht konfiguriert") {
		t.Errorf("the app is still configured after the removal: %d\n%s", st, body)
	}
}

// --- downloads -----------------------------------------------------------------

// TestDownloadsStreamAPIDisposition asserts that the download routes pass
// the API's Content-Type and Content-Disposition through (local dispatch)
// and answer attachment headers for attached hosts (no headers transported
// — the fallback of the route).
func TestDownloadsStreamAPIDisposition(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	stamp := "20260101-000000"
	logCD := `attachment; filename="aiploy-aiployd-` + stamp + `.log"`
	e.api.set("GET", "/v1/platform/logs?download=1", cannedAnswer{
		status: 200, body: "LOGTEXT",
		header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Disposition": {logCD}},
	})
	st, hdr, body := e.c.get("/hosts/local/logs/download?source=aiployd&tail=500", nil)
	if st != http.StatusOK || body != "LOGTEXT" {
		t.Fatalf("logs download: %d %q", st, body)
	}
	if hdr.Get("Content-Disposition") != logCD || hdr.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("logs download headers: %q %q", hdr.Get("Content-Type"), hdr.Get("Content-Disposition"))
	}

	csvCD := `attachment; filename="aiploy-audit-` + stamp + `.csv"`
	jsonCD := `attachment; filename="aiploy-audit-` + stamp + `.json"`
	e.api.set("GET", "/v1/audit?download=csv", cannedAnswer{
		status: 200, body: "id,ts\n",
		header: http.Header{"Content-Type": {"text/csv; charset=utf-8"}, "Content-Disposition": {csvCD}},
	})
	e.api.set("GET", "/v1/audit?download=json", cannedAnswer{
		status: 200, body: `{"audit":[]}`,
		header: http.Header{"Content-Type": {"application/json"}, "Content-Disposition": {jsonCD}},
	})
	st, hdr, body = e.c.get("/hosts/local/audit/download.csv?action=token.create", nil)
	if st != http.StatusOK || body != "id,ts\n" || hdr.Get("Content-Disposition") != csvCD {
		t.Fatalf("audit csv download: %d %q %q", st, hdr.Get("Content-Disposition"), body)
	}
	st, hdr, _ = e.c.get("/hosts/local/audit/download.json", nil)
	if st != http.StatusOK || hdr.Get("Content-Disposition") != jsonCD || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("audit json download: %d %q", st, hdr.Get("Content-Disposition"))
	}

	serCD := `attachment; filename="aiploy-metrics-series-` + stamp + `.csv"`
	depCD := `attachment; filename="aiploy-metrics-deployments-` + stamp + `.json"`
	e.api.set("GET", "/v1/metrics/export?kind=series", cannedAnswer{
		status: 200, body: "ts,key\n",
		header: http.Header{"Content-Type": {"text/csv; charset=utf-8"}, "Content-Disposition": {serCD}},
	})
	e.api.set("GET", "/v1/metrics/export?kind=deployments", cannedAnswer{
		status: 200, body: "{}",
		header: http.Header{"Content-Type": {"application/json"}, "Content-Disposition": {depCD}},
	})
	st, hdr, _ = e.c.get("/hosts/local/metrics/export/series.csv?range=24h&resolution=1m", nil)
	if st != http.StatusOK || hdr.Get("Content-Disposition") != serCD {
		t.Fatalf("metrics series download: %d %q", st, hdr.Get("Content-Disposition"))
	}
	st, hdr, _ = e.c.get("/hosts/local/metrics/export/deployments.json?range=24h&resolution=1m", nil)
	if st != http.StatusOK || hdr.Get("Content-Disposition") != depCD || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("metrics deployments download: %d %q", st, hdr.Get("Content-Disposition"))
	}

	// An attached host: hosts.Do transports no headers — the route answers
	// its own attachment headers (logs as text/plain, metrics as CSV).
	fh := newFakeHostB()
	fh.set("GET", "/v1/platform/logs", fakeHostAnswer{status: 200, body: "REMOTELOG"})
	fh.set("GET", "/v1/metrics/export", fakeHostAnswer{status: 200, body: "CSVTEXT"})
	e.srv.hosts = fh
	st, hdr, body = e.c.get("/hosts/edge-1/logs/download?source=caddy&tail=500", nil)
	if st != http.StatusOK || body != "REMOTELOG" {
		t.Fatalf("remote logs download: %d %q", st, body)
	}
	if !strings.HasPrefix(hdr.Get("Content-Disposition"), `attachment; filename="aiploy-caddy-`) ||
		!strings.HasSuffix(hdr.Get("Content-Disposition"), `.log"`) {
		t.Errorf("remote logs Content-Disposition: %q", hdr.Get("Content-Disposition"))
	}
	if hdr.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("remote logs Content-Type: %q", hdr.Get("Content-Type"))
	}
	st, hdr, _ = e.c.get("/hosts/edge-1/metrics/export/deployments.csv?range=24h&resolution=1m", nil)
	if st != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Disposition"), `attachment; filename="aiploy-metrics-deployments-`) {
		t.Fatalf("remote metrics download: %d %q", st, hdr.Get("Content-Disposition"))
	}
	if hdr.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Errorf("remote metrics Content-Type: %q", hdr.Get("Content-Type"))
	}
}

// --- metrics SVG ----------------------------------------------------------------

// TestMetricsPageSVGNoStyle renders the metrics page with canned series and
// asserts the server-rendered SVG: polylines with presentation attributes,
// no style=, no scripts. Resolution 1m is refused and disabled beyond 7
// days — without an API call.
func TestMetricsPageSVGNoStyle(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()

	envSeries := `{"resolution":"1m","series":[` +
		`{"ts":"2026-12-22T10:00:00Z","cpu_percent":12.5,"mem_bytes":1048576,"mem_limit_bytes":1073741824,"pids":3,"disk_bytes":2048},` +
		`{"ts":"2026-12-22T10:01:00Z","cpu_percent":44.25,"mem_bytes":2097152,"mem_limit_bytes":1073741824,"pids":4,"disk_bytes":4096}]}`
	hostSeries := `{"resolution":"1m","series":[` +
		`{"ts":"2026-12-22T10:00:00Z","disk_bytes":1073741824,"disk_limit_bytes":21474836480,"mem_bytes":268435456,"mem_limit_bytes":8589934592,"load1":0.5},` +
		`{"ts":"2026-12-22T10:01:00Z","disk_bytes":2147483648,"disk_limit_bytes":21474836480,"mem_bytes":536870912,"mem_limit_bytes":8589934592,"load1":1.5}]}`
	e.api.set("GET", "/v1/metrics/now", cannedAnswer{status: 200, body: `{"host":{"key":"local","ts":"2026-12-22T10:01:00Z","disk_bytes":2147483648,"disk_limit_bytes":21474836480,"mem_bytes":536870912,"mem_limit_bytes":8589934592,"load1":1.5,"images_bytes":1024,"build_cache_bytes":512},"environments":[{"key":"web/dev","project":"web","env":"dev","ts":"2026-12-22T10:01:00Z","cpu_percent":44.25,"mem_bytes":2097152,"mem_limit_bytes":1073741824,"pids":4,"disk_bytes":4096}]}`})
	e.api.set("GET", "/v1/metrics/series?scope=env", cannedAnswer{status: 200, body: envSeries})
	e.api.set("GET", "/v1/metrics/series?scope=host", cannedAnswer{status: 200, body: hostSeries})
	e.api.set("GET", "/v1/metrics/deployments", cannedAnswer{status: 200, body: `{"total":3,"by_state":{"succeeded":2,"failed":1},"p50_seconds":1.5,"p95_seconds":9.25,"failures":{"build_failed":1},"per_day":{"2026-12-21":3},"per_environment":{"web/dev":3}}`})

	st, _, body := e.c.get("/hosts/local/metrics?range=24h&resolution=1m", nil)
	if st != http.StatusOK {
		t.Fatalf("metrics page: %d\n%s", st, body)
	}
	containsAll(t, "metrics page", body, "<svg", "<polyline", "web/dev", "Gesamt",
		"Dauer p50", "Dauer p95", "build_failed", "2026-12-21",
		"Serie (Host) als CSV", "Deployments als JSON")
	if strings.Contains(body, ` style="`) || regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(body) {
		t.Errorf("the SVG or the page carries inline code")
	}
	// The only script is the shared app.js (the CSP allows no other).
	for _, rest := range strings.Split(body, "<script")[1:] {
		if !strings.Contains(rest[:minStr(len(rest), 40)], "/static/app.js") {
			t.Errorf("the metrics page carries an inline script: %.80s", rest)
		}
	}

	// Beyond 7 days the 1m option is disabled in the select …
	st, _, body = e.c.get("/hosts/local/metrics?range=30d&resolution=1h", nil)
	if st != http.StatusOK || !strings.Contains(body, `value="1m" disabled`) {
		t.Errorf("the 1m option is not disabled beyond 7 days")
	}
	// … and a 1m request over that range is a form error without an API call.
	n := e.api.callsOf(http.MethodGet, "/v1/metrics/series")
	st, _, body = e.c.get("/hosts/local/metrics?range=30d&resolution=1m", nil)
	if st != http.StatusOK || !strings.Contains(body, "nur für Zeiträume bis 7 Tage") {
		t.Errorf("the 1m refusal is missing: %d\n%s", st, body)
	}
	if n2 := e.api.callsOf(http.MethodGet, "/v1/metrics/series"); n2 != n {
		t.Errorf("a refused 1m request reached the API (%d → %d)", n, n2)
	}
}

// minStr is min for ints (the script scan above).
func minStr(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- validation: bad filters never reach the API ---------------------------------

// TestInvalidFiltersNeverReachAPI submits invalid since/from/to/resolution
// values and asserts: form error rendered, no API call.
func TestInvalidFiltersNeverReachAPI(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()

	for _, c := range []struct {
		label, path, errText string
	}{
		{"logs-source", "/hosts/local/logs?source=nosuch", "aiployd, caddy oder aiploy-firewall"},
		{"logs-since", "/hosts/local/logs?since=nonsense", "Dauer (z. B. 24h) oder eine RFC-3339-Zeit"},
		{"logs-since-negative", "/hosts/local/logs?since=-2h", "Dauer (z. B. 24h) oder eine RFC-3339-Zeit"},
		{"logs-tail", "/hosts/local/logs?tail=many", "tail muss eine positive Zahl sein"},
		{"audit-from", "/hosts/local/audit?from=december", "from muss eine RFC-3339-Zeit sein"},
		{"audit-to", "/hosts/local/audit?to=2026-13-40", "to muss eine RFC-3339-Zeit sein"},
		{"audit-after", "/hosts/local/audit?after=zero", "after muss eine Audit-Eintrags-ID sein"},
		{"metrics-from", "/hosts/local/metrics?from=yesterday", "from muss eine RFC-3339-Zeit sein"},
		{"metrics-resolution", "/hosts/local/metrics?range=24h&resolution=5m", "resolution muss 1m oder 1h sein"},
		{"metrics-range", "/hosts/local/metrics?range=180d", "range muss 24h, 7d, 30d oder 90d sein"},
	} {
		st, _, body := e.c.get(c.path, nil)
		if st != http.StatusOK {
			t.Fatalf("%s: %d", c.label, st)
		}
		if !strings.Contains(body, c.errText) {
			t.Errorf("%s: the form error is missing:\n%s", c.label, body)
		}
	}
	for _, p := range []string{"/v1/platform/logs", "/v1/audit", "/v1/metrics/series", "/v1/metrics/deployments", "/v1/metrics/now"} {
		if n := e.api.callsOf(http.MethodGet, p); n != 0 {
			t.Errorf("%s was called %d times despite invalid filters", p, n)
		}
	}
}

// --- marker test -----------------------------------------------------------------

// TestMarkerFreePagesB seeds every secret the lane can touch and asserts
// that no page, JSON endpoint or download carries a marker.
func TestMarkerFreePagesB(t *testing.T) {
	stubJournal(t, "line one\nline two\n", nil)
	e := newRealEnvB(t).start()
	e.seedAndLogin()

	code, _, err := e.acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	dashTok, err := e.acc.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	sessID := e.c.sessionID()
	apiTok, _, err := e.st.NewToken("marker-tok", "operator", "")
	if err != nil {
		t.Fatal(err)
	}
	toks, _ := e.st.ListTokens()
	var apiTokID string
	for _, tok := range toks {
		if tok.Name == "marker-tok" {
			apiTokID = tok.ID
		}
	}
	enrollSecret, _, err := e.st.NewEnrollToken(apiTokID, "marker", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ghKey := "marker-github-private-key-pem-6633-not-a-real-key"
	if err := e.st.SetGitHubApp("998877", ghKey); err != nil {
		t.Fatal(err)
	}
	// The webhook URL reaches the snapshot through the settings API (the
	// display path then shows ***).
	csrf := e.c.sessionCSRF()
	e.c.post("/hosts/local/settings/save", url.Values{
		"_csrf":                   {csrf},
		"set_monitor_webhook_url": {"https://hooks.example.com/marker-hook-path-5150"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	// Consume the flash so it cannot surface on a later checked page.
	e.c.get("/hosts/local/settings", nil)

	markers := []string{code, dashTok, sessID, apiTok, enrollSecret, ghKey,
		"marker-hook-path-5150"}
	hour := "24h"
	routes := []struct {
		label, path string
	}{
		{"tokens", "/hosts/local/tokens"},
		{"mtls", "/hosts/local/mtls"},
		{"github-app", "/hosts/local/github-app"},
		{"settings", "/hosts/local/settings"},
		{"settings-pending", "/hosts/local/settings/pending"},
		{"pending-json", "/hosts/local/json/settings/pending"},
		{"logs", "/hosts/local/logs?source=aiployd&tail=500"},
		{"logs-download", "/hosts/local/logs/download?source=aiployd&tail=500"},
		{"audit", "/hosts/local/audit"},
		{"audit-csv", "/hosts/local/audit/download.csv"},
		{"audit-json", "/hosts/local/audit/download.json"},
		{"metrics", "/hosts/local/metrics?range=" + hour + "&resolution=1m"},
		{"metrics-series-csv", "/hosts/local/metrics/export/series.csv?range=" + hour + "&resolution=1m"},
		{"metrics-series-json", "/hosts/local/metrics/export/series.json?range=" + hour + "&resolution=1m"},
		{"metrics-deployments-csv", "/hosts/local/metrics/export/deployments.csv?range=" + hour + "&resolution=1m"},
		{"metrics-deployments-json", "/hosts/local/metrics/export/deployments.json?range=" + hour + "&resolution=1m"},
	}
	for _, rt := range routes {
		st, hdr, body := e.c.get(rt.path, nil)
		if st != http.StatusOK && st != http.StatusSeeOther {
			t.Errorf("%s: %d", rt.label, st)
			continue
		}
		checkMarkerFree(t, rt.label, hdr, body, markers, "")
	}
}

// --- CSRF: one representative action per page --------------------------------------

// TestCSRFActionsB posts every action of the lane without the CSRF token:
// the pipeline refuses with 403 before any handler runs.
func TestCSRFActionsB(t *testing.T) {
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	actions := []string{
		"/hosts/local/tokens/create",
		"/hosts/local/tokens/revoke",
		"/hosts/local/tokens/enroll",
		"/hosts/local/mtls/revoke-cert",
		"/hosts/local/github-app/save",
		"/hosts/local/github-app/remove",
		"/hosts/local/settings/save",
		"/hosts/local/settings/proxy",
		"/hosts/local/settings/pending/confirm",
		"/hosts/local/settings/pending/revert",
	}
	for _, a := range actions {
		st, _, _ := e.c.post(a, url.Values{"name": {"x"}, "id": {"tok_x"}, "serial": {"ff"}, "app_id": {"1"}, "private_key": {"k"}},
			map[string][]string{"Origin": {testOrigin}})
		if st != http.StatusForbidden {
			t.Errorf("%s without CSRF: %d, want 403", a, st)
		}
	}
}

// --- the real guarded switch end to end -------------------------------------------

// TestPendingConfirmRealSwitch runs the drill against the real API: the
// action starts the switch, the page shows the countdown, a confirm without
// Caddy's stamp is refused (409 → confirm again), the confirm with the
// generation succeeds, the pending page then redirects to the settings.
func TestPendingConfirmRealSwitch(t *testing.T) {
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	form := url.Values{
		"_csrf":             {csrf},
		"tls_mode":          {"acme"},
		"exposure":          {"lan"},
		"acme_email":        {"ops@example.com"},
		"mtls_mode":         {"optional"},
		"mtls_enroll_cidrs": {""},
		"confirm_seconds":   {"120"},
	}
	st, hdr, body := e.c.post("/hosts/local/settings/proxy", form,
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings/pending" {
		t.Fatalf("start switch: %d %q\n%s", st, hdr.Get("Location"), body)
	}

	// The pending page shows the changes and the countdown.
	st, _, body = e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusOK {
		t.Fatalf("pending page: %d\n%s", st, body)
	}
	containsAll(t, "pending page", body, "tls_mode", "acme", "ops@example.com", "Bestätigen", "Zurücksetzen")

	// Confirm without the stamp: the generation cannot match → 409 and the
	// hint to confirm again.
	st, hdr, _ = e.c.post("/hosts/local/settings/pending/confirm", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/settings/pending"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings/pending" {
		t.Fatalf("confirm without stamp: %d %q", st, hdr.Get("Location"))
	}
	st, _, body = e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusOK || !strings.Contains(body, "erneut bestätigen") {
		t.Fatalf("the confirm-again hint is missing: %d\n%s", st, body)
	}

	// The generation comes from the pending JSON (as Caddy would stamp it).
	st, _, body = e.c.get("/hosts/local/json/settings/pending", nil)
	var poll struct {
		Pending map[string]any `json:"pending"`
	}
	if err := json.Unmarshal([]byte(body), &poll); err != nil || poll.Pending == nil {
		t.Fatalf("pending json: %d %s", st, body)
	}
	gen, _ := poll.Pending["generation"].(string)
	if gen == "" {
		t.Fatal("no generation in the pending answer")
	}
	st, hdr, _ = e.c.post("/hosts/local/settings/pending/confirm", url.Values{"_csrf": {csrf}},
		map[string][]string{
			"Origin":                    {testOrigin},
			"Referer":                   {testOrigin + "/hosts/local/settings/pending"},
			"X-Aiploy-Proxy-Generation": {gen},
		})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("confirm with stamp: %d %q\n%s", st, hdr.Get("Location"), body)
	}
	// The pending page redirects to the settings (nothing pending anymore).
	st, hdr, _ = e.c.get("/hosts/local/settings/pending", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/settings" {
		t.Fatalf("pending after the confirm: %d %q", st, hdr.Get("Location"))
	}
	// The settings show the switch as confirmed (source database) …
	st, _, body = e.c.get("/hosts/local/settings", nil)
	if st != http.StatusOK || !strings.Contains(body, "Konfiguration bestätigt") {
		t.Errorf("the confirm flash is missing: %d\n%s", st, body)
	}
	containsAll(t, "settings after confirm", body, "acme", "database")
	// … and the stored rows moved into the settings table.
	if rows, err := e.st.SettingsAll(); err != nil || rows["tls_mode"] != "acme" || rows["acme_email"] != "ops@example.com" {
		t.Errorf("the confirmed rows did not move into settings: %v (%v)", rows, err)
	}
}

// --- attached hosts, truncated logs, audit pagination -----------------------------

// TestPagesBRemoteHostTruncationAndOlderLink renders the per-host pages of
// an attached host through the canned manager (cx.API → hosts.Do), the
// truncated note of the logs page and the "Ältere" pagination of the audit.
func TestPagesBRemoteHostTruncationAndOlderLink(t *testing.T) {
	e := newCannedEnvB(t, nil).start()
	e.seedAndLogin()
	fh := newFakeHostB()
	e.srv.hosts = fh

	tokList := `{"tokens":[{"id":"tok_d1","name":"dashboard","role":"operator","scope_project":"","revoked_at":""},{"id":"tok_a1","name":"edge-agent","role":"agent","scope_project":"shop","revoked_at":""}]}` + "\n"
	health := `{"ok":true,"checks":{},"mtls":{"mode":"optional","client_ca_fingerprint":"sha256:cafe"}}` + "\n"
	certs := `{"certs":[{"serial":"2b","token_id":"tok_a1","label":"edge","fingerprint":"fp:12","issued_at":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z","revoked_at":""}]}` + "\n"
	fh.set("GET", "/v1/tokens", fakeHostAnswer{200, tokList})
	fh.set("GET", "/v1/health", fakeHostAnswer{200, health})
	fh.set("GET", "/v1/mtls/certs", fakeHostAnswer{200, certs})

	st, _, body := e.c.get("/hosts/edge-1/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("remote tokens page: %d\n%s", st, body)
	}
	containsAll(t, "remote tokens", body, "edge-agent", "shop", "Ausstellen")
	assertNoStyleOrScript(t, "remote tokens", body)
	st, _, body = e.c.get("/hosts/edge-1/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("remote mtls page: %d\n%s", st, body)
	}
	containsAll(t, "remote mtls", body, "2b", "sha256:cafe", "optional")

	// Logs with truncation: the note is rendered under the <pre>.
	fh.set("GET", "/v1/platform/logs", fakeHostAnswer{200,
		`{"source":"caddy","tail":500,"truncated":true,"logs":"remote line"}` + "\n"})
	st, _, body = e.c.get("/hosts/edge-1/logs?source=caddy&tail=500", nil)
	if st != http.StatusOK {
		t.Fatalf("remote logs page: %d", st)
	}
	containsAll(t, "remote logs", body, "remote line", "Ausgabe wurde gekürzt", "<pre>")

	// Audit: a full page renders the "Ältere" link with the filters and the
	// id of the oldest entry shown.
	var rows []string
	oldest := int64(0)
	for i := 0; i < auditLimit; i++ {
		id := int64(500 - i)
		if i == auditLimit-1 {
			oldest = id
		}
		rows = append(rows, fmt.Sprintf(`{"id":%d,"ts":"2026-12-21T10:%02d:00Z","token_id":"tok_a1","action":"deployment.create","resource":"web/dev","status":202,"ip":"10.0.0.5"}`, id, i%60))
	}
	fh.set("GET", "/v1/audit", fakeHostAnswer{200, `{"audit":[` + strings.Join(rows, ",") + `]}` + "\n"})
	st, _, body = e.c.get("/hosts/edge-1/audit?action=deployment.create", nil)
	if st != http.StatusOK {
		t.Fatalf("remote audit page: %d", st)
	}
	want := `/hosts/edge-1/audit?action=deployment.create&amp;after=` + strconv64(oldest)
	if !strings.Contains(body, `Ältere`) || !strings.Contains(body, want) {
		t.Errorf("the older link is missing or wrong (want %q):\n%s", want, body[:minInt(len(body), 1200)])
	}
	// The next hop with after= continues (the fake answers the same rows —
	// only the request shape is asserted).
	if n := fh.callsOf("after=" + strconv64(oldest)); n != 0 {
		t.Errorf("the page itself must not send after (it renders the link only): %d", n)
	}

	// The metrics page of the attached host renders with the host scope
	// series (the fake answers one row).
	fh.set("GET", "/v1/metrics/now", fakeHostAnswer{200,
		`{"host":{"key":"local","ts":"2026-12-21T10:00:00Z","disk_bytes":1,"disk_limit_bytes":2,"mem_bytes":3,"mem_limit_bytes":4,"load1":0.5},"environments":[]}` + "\n"})
	fh.set("GET", "/v1/metrics/series", fakeHostAnswer{200,
		`{"resolution":"1m","series":[{"ts":"2026-12-21T10:00:00Z","disk_bytes":1,"disk_limit_bytes":2,"mem_bytes":3,"mem_limit_bytes":4,"load1":0.5}]}` + "\n"})
	fh.set("GET", "/v1/metrics/deployments", fakeHostAnswer{200, `{"total":0}` + "\n"})
	st, _, body = e.c.get("/hosts/edge-1/metrics?range=24h&resolution=1m", nil)
	if st != http.StatusOK {
		t.Fatalf("remote metrics page: %d\n%s", st, body)
	}
	containsAll(t, "remote metrics", body, "<svg", "Gesamt")
}

// strconv64 formats an int64 id for the link.
func strconv64(v int64) string {
	return strconv.FormatInt(v, 10)
}

// min2 clamps a slice bound.
func min2(a int) int {
	if a < 0 {
		return 0
	}
	return a
}

// minInt returns the smaller of two ints.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
