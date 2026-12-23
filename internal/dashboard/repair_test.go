package dashboard

// Regression tests of the oracle gate (phase D, Pass 4, lane H-core):
//
//  1. The local-only host actions (Prüfen, Ablösen, Einschreiben) run over
//     the LOCAL API — checked against a real hosts.Manager and a real
//     api.Server.
//  2. One-time secrets (token, enrollment token, generated access password)
//     live on the server: they are shown exactly once, in the page of the
//     redirect target, and never in a cookie.
//  3. Only the code "unauthorized" of a 401 ends the session; the
//     certificate codes keep it and show their own page.
//  4. A path parameter with "?" or "#" is refused.
//  5. A download of an attached host allows 64 MiB and answers 413 when the
//     answer is too big.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/api"
	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// --- 1: the local-only host actions target the LOCAL API --------------------

// edgeHost is a fake attached host: a TLS server with its own root (pinned
// in the host row), a dialer that maps its platform name to the listener
// and a record of the requests it received.
type edgeHost struct {
	t       *testing.T
	domain  string
	rootPEM []byte
	srv     *httptest.Server

	mu       sync.Mutex
	requests []string // "METHOD path"
	dials    int
}

// newEdgeHost builds the fake host (its root is returned for the host row).
func newEdgeHost(t *testing.T, domain string) *edgeHost {
	t.Helper()
	rootPEM, rootKeyPEM, err := pki.GenerateSelfSignedCA("aiploy dashboard test root", 3650)
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := parseTestCA(t, rootPEM, rootKeyPEM)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "api." + domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"api." + domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	e := &edgeHost{t: t, domain: domain, rootPEM: rootPEM}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","dashboard":{"enabled":true}}`))
	})
	mux.HandleFunc("DELETE /v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	e.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.requests = append(e.requests, r.Method+" "+r.URL.Path)
		e.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	e.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

// parseTestCA parses the test root certificate and its key.
func parseTestCA(t *testing.T, certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("the test root is not a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		t.Fatal("the test root key is not PEM")
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the test root key is %T, want an ECDSA key", anyKey)
	}
	return cert, key
}

// dial maps the platform name of the fake host to its listener.
func (e *edgeHost) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	e.mu.Lock()
	e.dials++
	e.mu.Unlock()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host != "api."+e.domain {
		return nil, fmt.Errorf("no route to %s", host)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, e.srv.Listener.Addr().String())
}

// seen returns the requests the fake host received.
func (e *edgeHost) seen() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string{}, e.requests...)
}

// localHostAPICalls counts the requests the fake host received under the
// local-only subtree /v1/hosts — those must never reach an attached host.
func (e *edgeHost) localHostAPICalls() int {
	n := 0
	for _, r := range e.seen() {
		if strings.Contains(r, "/v1/hosts") {
			n++
		}
	}
	return n
}

// TestHostsActionsTargetLocalAPI: Prüfen and Ablösen run over the LOCAL API
// (the host rows live here; the subtree /v1/hosts is refused by the
// allowlist on an attached host). Against a real hosts.Manager and a real
// api.Server the attached host never sees the check/detach call, and the
// local row disappears after the detach.
func TestHostsActionsTargetLocalAPI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test.local"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.CaddyAdminSock = dir + "/caddy.sock"
	cfg.CaddyConfigPath = dir + "/caddy/Caddyfile"
	db, err := store.Open(dir+"/db.sqlite", dir+"/master.key")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	edge := newEdgeHost(t, "edge.example.net")
	hm, err := hosts.NewManager(hosts.Config{
		Store:       db,
		Domain:      func() string { return cfg.Domain },
		DialContext: edge.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := api.NewServer(cfg, db, deploy.NewManager(cfg, db))
	apiSrv.UseHosts(hm)

	acc := New(db)
	now := time.Now().UTC().Truncate(time.Second)
	acc.SetClock(func() time.Time { return now })
	srv, err := NewServer(Config{Domain: "test.local", Accounts: acc, API: apiSrv, Hosts: hm})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	c := newTestClient(t, ts.URL)

	// The account and the dashboard token (the in-process dispatch needs
	// the token).
	code, _, err := acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	c.get("/setup", nil)
	form := url.Values{"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(c.cookies[csrfCookieSetup])}}
	st, hdr, body := c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", st, body)
	}
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		c.nowFn = acc.clock
		if st, _, body = c.finishPending(loc); st != http.StatusSeeOther {
			t.Fatalf("TOTP step: %d %s", st, body)
		}
	}

	// The attached host row (as the attach stores it).
	if _, err := db.CreateHost(store.Host{
		ID: "host_edge1", Name: "edge", Domain: "edge.example.net",
		CAPEM: string(edge.rootPEM), Token: "aip_edge_token_for_the_test_000000000000",
		RemoteTokenID: "tok_remote1",
	}); err != nil {
		t.Fatal(err)
	}

	csrf := c.sessionCSRF()
	post := func(target string, f url.Values) (int, http.Header, string) {
		return c.post(target, withCSRF(f, csrf), map[string][]string{
			"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts"},
		})
	}

	// Prüfen: the LOCAL API handles it (the manager probes the health of
	// the host itself — that probe is the manager's business).
	status, hdr, body := post("/hosts/host_edge1/check", nil)
	if status != http.StatusSeeOther {
		t.Fatalf("check: %d %s", status, body)
	}
	if hdr.Get("Location") != "/hosts" {
		t.Errorf("check redirect: %q", hdr.Get("Location"))
	}
	status, _, body = c.get("/hosts", nil)
	if status != http.StatusOK || !strings.Contains(body, "Erreichbarkeit geprüft") {
		t.Fatalf("the check did not reach the local API: %d %s", status, body)
	}
	if n := edge.localHostAPICalls(); n != 0 {
		t.Errorf("%d call(s) of the local-only subtree reached the attached host: %v", n, edge.seen())
	}
	// The attached host saw exactly one request: the health probe of the
	// manager (the check call itself never went there).
	if seen := edge.seen(); len(seen) != 1 || seen[0] != "GET /v1/health" {
		t.Errorf("the attached host saw %v, want only the health probe of the manager", seen)
	}

	// Ablösen: the LOCAL API detaches, the local row disappears. The
	// manager revokes the dedicated token on the host (that request is the
	// manager's business — it never carries the local subtree).
	status, hdr, body = post("/hosts/host_edge1/detach", url.Values{"confirm": {"edge"}})
	if status != http.StatusSeeOther {
		t.Fatalf("detach: %d %s", status, body)
	}
	if _, exists := db.HostByID("host_edge1"); exists {
		t.Error("the host row survived the detach")
	}
	if n := edge.localHostAPICalls(); n != 0 {
		t.Errorf("%d call(s) of the local-only subtree reached the attached host: %v", n, edge.seen())
	}
	// The attached host saw the health probe and the revocation of its own
	// token — nothing else.
	seen := edge.seen()
	if len(seen) != 2 || seen[1] != "DELETE /v1/tokens/tok_remote1" {
		t.Errorf("the attached host saw %v, want the health probe and the token revocation", seen)
	}
	status, _, body = c.get("/hosts", nil)
	if status != http.StatusOK || !strings.Contains(body, "abgekoppelt") {
		t.Errorf("the detach flash is missing: %d %s", status, body)
	}
}

// --- 2: the one-time secrets live on the server -----------------------------

// TestOneTimeSecretIsServerSide: the new token secret is shown exactly
// once — in the first render of the redirect target — and never travels
// through a cookie. A second session never sees it, and the entry is gone
// when the session ends.
func TestOneTimeSecretIsServerSide(t *testing.T) {
	e := newRealAPIEnv(t)
	e.setup()
	csrf := e.c.sessionCSRF()

	post := func(target string, f url.Values) (int, http.Header, string) {
		return e.c.post(target, withCSRF(f, csrf), map[string][]string{
			"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/tokens"},
		})
	}

	status, hdr, _ := post("/hosts/local/tokens/create", url.Values{
		"name": {"ci-bot"}, "role": {"agent"}, "scope_project": {"shop"},
	})
	if status != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/tokens" {
		t.Fatalf("create token: %d %q", status, hdr.Get("Location"))
	}
	// The action's answer carries no secret in a cookie or a header.
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.Contains(sc, "aip_") {
			t.Errorf("the token secret is in a cookie: %s", sc)
		}
	}

	status, pageHdr, body := e.c.get("/hosts/local/tokens", nil)
	if status != http.StatusOK {
		t.Fatalf("tokens page: %d", status)
	}
	secret := tokenSecretRE.FindString(body)
	if secret == "" {
		t.Fatalf("the new token secret is not shown:\n%s", body)
	}
	if n := strings.Count(body, secret); n != 1 {
		t.Errorf("the token secret appears %d times, want exactly once", n)
	}
	if !strings.Contains(body, `<pre class="oneshot">`) {
		t.Errorf("the secret is not in the marked block:\n%s", body)
	}
	if !strings.Contains(body, "nur einmal angezeigt") {
		t.Errorf("the note about the one-time display is missing:\n%s", body)
	}
	// Not in a cookie of the page answer either.
	for _, sc := range pageHdr.Values("Set-Cookie") {
		if strings.Contains(sc, secret) {
			t.Errorf("the token secret is in a cookie: %s", sc)
		}
	}

	// The second render shows nothing.
	status, _, body = e.c.get("/hosts/local/tokens", nil)
	if status != http.StatusOK || strings.Contains(body, secret) {
		t.Errorf("the token secret survived a second render")
	}
	// Another page of the same session shows nothing either.
	if _, _, other := e.c.get("/hosts/local", nil); strings.Contains(other, secret) {
		t.Error("the token secret leaked to another page")
	}

	// A second session never sees it.
	other := newTestClient(t, e.base)
	other.nowFn = e.acc.clock
	if rec, ok, err := e.acc.loadTOTP(); err == nil && ok {
		other.totpSecret = rec.Secret
	}
	if st := other.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("second login: %d", st)
	}
	if _, _, body := other.get("/hosts/local/tokens", nil); strings.Contains(body, secret) {
		t.Error("another session saw the token secret")
	}

	// The entry is gone when the session ends: a second token is created,
	// then the session ends — the store holds nothing any more.
	status, _, _ = post("/hosts/local/tokens/create", url.Values{
		"name": {"ci-bot-2"}, "role": {"agent"}, "scope_project": {"shop"},
	})
	if status != http.StatusSeeOther {
		t.Fatalf("second token: %d", status)
	}
	sessID := e.c.sessionID()
	if len(e.srv.oneShots.items) == 0 {
		t.Fatal("the one-time value is not pending")
	}
	logoutCSRF := e.c.sessionCSRF()
	if st, _, _ := e.c.post("/logout", url.Values{"_csrf": {logoutCSRF}},
		map[string][]string{"Origin": {testOrigin}}); st != http.StatusSeeOther {
		t.Fatalf("logout: %d", st)
	}
	e.srv.oneShots.mu.Lock()
	_, pending := e.srv.oneShots.items[sessID]
	e.srv.oneShots.mu.Unlock()
	if pending {
		t.Error("the one-time value survived the session")
	}
}

// TestEnrollmentTokenIsServerSide: the enrollment secret behaves like the
// token — it is shown once, in the page of the redirect target, and never
// travels through a cookie.
func TestEnrollmentTokenIsServerSide(t *testing.T) {
	// The enrollment tokens need mtls_mode != off (the API refuses them
	// otherwise).
	e := newRealEnvB(t).start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	toks, err := e.st.ListTokens()
	if err != nil {
		t.Fatal(err)
	}
	target := ""
	for _, tok := range toks {
		if tok.Name == "dashboard" {
			target = tok.ID
		}
	}
	if target == "" {
		t.Fatal("no dashboard token to enroll for")
	}
	status, hdr, _ := e.c.post("/hosts/local/tokens/enroll", url.Values{
		"_csrf": {csrf}, "token_id": {target}, "label": {"laptop"}, "ttl_minutes": {"30"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/tokens"}})
	if status != http.StatusSeeOther {
		t.Fatalf("enroll token: %d", status)
	}
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.Contains(sc, "enr_") {
			t.Errorf("the enrollment secret is in a cookie: %s", sc)
		}
	}
	status, pageHdr, body := e.c.get("/hosts/local/tokens", nil)
	if status != http.StatusOK {
		t.Fatalf("tokens page: %d", status)
	}
	secret := enrollSecretRE.FindString(body)
	if secret == "" {
		t.Fatalf("the enrollment secret is not shown:\n%s", body)
	}
	if n := strings.Count(body, secret); n != 1 {
		t.Errorf("the enrollment secret appears %d times, want exactly once", n)
	}
	for _, sc := range pageHdr.Values("Set-Cookie") {
		if strings.Contains(sc, secret) {
			t.Errorf("the enrollment secret is in a cookie: %s", sc)
		}
	}
	// Not in a later response.
	if _, _, body := e.c.get("/hosts/local/tokens", nil); strings.Contains(body, secret) {
		t.Error("the enrollment secret was rendered again")
	}
	// The hint stays (it is no secret).
	if !strings.Contains(body, "aiploy mtls enroll --enroll-token-file") {
		t.Error("the enroll command hint is missing")
	}
}

// --- 3: only "unauthorized" ends the session --------------------------------

// TestUnauthorizedCodesEndTheSessionOnlyForUnauthorized: a 401 of the API
// ends the session only when the code is "unauthorized" (the dashboard
// token is gone). The certificate codes keep the session and show their
// own page.
func TestUnauthorizedCodesEndTheSessionOnlyForUnauthorized(t *testing.T) {
	cases := []struct {
		code    string
		ends    bool
		message string
	}{
		{"unauthorized", true, "aiployd operator setup-code"},
		{"client_certificate_required", false, "Client-Zertifikat erforderlich"},
		{"client_certificate_invalid", false, "Client-Zertifikat ungültig"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			body := `{"error":{"code":"` + tc.code + `","message":"m","hint":""}}`
			env, fake := newFakeEnv(t, func(f *routeAPI) {
				f.set(http.MethodGet, "/v1/tokens", 401, body)
			})
			status, _, page := env.c.get("/hosts/local/tokens", nil)
			if status != http.StatusOK && status != http.StatusUnauthorized {
				t.Fatalf("tokens page: %d", status)
			}
			if tc.ends {
				// The session ends: the cookie is deleted and the setup
				// instructions are shown.
				if !strings.Contains(page, "aiployd operator setup-code") {
					t.Errorf("the setup hint is missing: %s", page)
				}
				if _, ok := env.c.cookies[sessionCookie]; ok {
					t.Error("the session cookie survived a revoked token")
				}
				return
			}
			// The session stays, the dedicated page is shown with 401.
			if status != http.StatusUnauthorized {
				t.Fatalf("status: %d, want 401", status)
			}
			if !strings.Contains(page, tc.message) {
				t.Errorf("the certificate page is missing: %s", page)
			}
			if _, ok := env.c.cookies[sessionCookie]; !ok {
				t.Error("the session cookie was deleted by a certificate error")
			}
			if n := fake.countCalls(http.MethodGet, "/v1/tokens"); n != 1 {
				t.Errorf("the API was called %d time(s)", n)
			}
		})
	}
}

// --- 4: "?" and "#" in a path parameter are refused -------------------------

// TestParamsRejectQueryAndFragment: a path segment that carries "?" or "#"
// is refused (the local dispatch would treat them as path characters, the
// remote client as separators).
func TestParamsRejectQueryAndFragment(t *testing.T) {
	env := newTestEnv(t, nil)
	const tmpl = `{{define "page-title"}}P{{end}}
{{define "content"}}<p>{{.Data}}</p>{{end}}`
	if err := env.srv.setTemplate("paramtest.html", tmpl); err != nil {
		t.Fatal(err)
	}
	env.srv.Page("/param/{name}", "paramtest.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		return cx.Params["name"], nil
	})
	env.start()
	env.seedAndLogin()

	for _, target := range []string{"/param/a%3Fb", "/param/a%23b", "/param/a%3Fb%23c"} {
		status, _, _ := env.c.get(target, nil)
		if status != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", target, status)
		}
	}
	// A normal parameter still works.
	if status, _, body := env.c.get("/param/werkzeug", nil); status != http.StatusOK || !strings.Contains(body, "werkzeug") {
		t.Errorf("a normal parameter: %d %s", status, body)
	}
}

// --- 5: the download cap and the 413 ----------------------------------------

// oversizedHosts answers every call with hosts.ErrTooLarge and records the
// size cap of the request.
type oversizedHosts struct {
	mu       sync.Mutex
	maxBytes int64
	calls    int
}

func (f *oversizedHosts) Do(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.maxBytes = maxBytes
	return 0, nil, hosts.ErrTooLarge
}

func (f *oversizedHosts) List() ([]hosts.Entry, error) { return nil, nil }

// TestDownloadTooLargeAnswers413: a download of an attached host allows the
// 64 MiB of spec 07 §4.7 and answers 413 with a clear page when the answer
// of the host is too big.
func TestDownloadTooLargeAnswers413(t *testing.T) {
	env := newTestEnv(t, nil)
	oh := &oversizedHosts{}
	env.srv.hosts = oh
	env.start()
	env.seedAndLogin()

	status, _, body := env.c.get("/hosts/edge-1/logs/download?source=aiployd&tail=100", nil)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("download: %d, want 413 (%s)", status, body)
	}
	if !strings.Contains(body, "Die Antwort des Hosts ist zu groß") {
		t.Errorf("the 413 page does not explain the reason: %s", body)
	}
	if oh.calls != 1 {
		t.Errorf("the host was called %d time(s)", oh.calls)
	}
	if oh.maxBytes != hosts.DefaultMaxResponse {
		t.Errorf("the size cap is %d, want the %d of spec 07 §4.7", oh.maxBytes, hosts.DefaultMaxResponse)
	}
}
