package dashboard

// Test helpers and the tests of the HTTP skeleton (phase D, Pass 4):
// cookies, CSRF, rate limit, session timeouts, the marker test, the
// isolation of the in-process dispatch and the revoked dashboard token.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/store"
)

// testOrigin is the platform origin for Domain "test.local".
const testOrigin = "https://ai-ploy.test.local"

// fakeAPI records the inner requests of the in-process dispatch (Config.API).
type fakeAPI struct {
	mu     sync.Mutex
	calls  []recordedDispatch
	status int
	body   string
}

type recordedDispatch struct {
	Method        string
	Path          string
	Query         string
	Authorization string
	ContentType   string
	Header        http.Header
	Token         string
	Body          string
}

func (f *fakeAPI) Dispatch(w http.ResponseWriter, r *http.Request, token string) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, recordedDispatch{
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         r.URL.RawQuery,
		Authorization: r.Header.Get("Authorization"),
		ContentType:   r.Header.Get("Content-Type"),
		Header:        r.Header.Clone(),
		Token:         token,
		Body:          string(raw),
	})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, f.body)
}

func (f *fakeAPI) recorded() []recordedDispatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedDispatch{}, f.calls...)
}

// testClient is a minimal browser: it keeps cookies (ignoring the Secure
// flag — the transport is plain http in the tests) and never follows
// redirects, so every assertion sees the real status.
type testClient struct {
	t          *testing.T
	base       string
	cookies    map[string]string
	totpSecret string // learned from the enrollment page, for later logins
	nowFn      func() time.Time
}

func newTestClient(t *testing.T, base string) *testClient {
	return &testClient{t: t, base: base, cookies: map[string]string{}}
}

var noRedirectClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (c *testClient) do(method, target string, hdr map[string][]string, form url.Values) (int, http.Header, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, c.base+target, body)
	if err != nil {
		c.t.Fatalf("build request: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range hdr[k] {
			req.Header.Add(k, v)
		}
	}
	if len(c.cookies) > 0 {
		names := make([]string, 0, len(c.cookies))
		for k := range c.cookies {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, k+"="+c.cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	for _, sc := range resp.Header.Values("Set-Cookie") {
		segs := strings.Split(sc, ";")
		nv := strings.SplitN(strings.TrimSpace(segs[0]), "=", 2)
		name := nv[0]
		value := ""
		if len(nv) == 2 {
			value = nv[1]
		}
		deleted := value == ""
		for _, attr := range segs[1:] {
			if strings.EqualFold(strings.TrimSpace(attr), "Max-Age=0") {
				deleted = true
			}
		}
		if deleted {
			delete(c.cookies, name)
		} else {
			c.cookies[name] = value
		}
	}
	return resp.StatusCode, resp.Header, string(raw)
}

func (c *testClient) get(target string, hdr map[string][]string) (int, http.Header, string) {
	return c.do(http.MethodGet, target, hdr, nil)
}

func (c *testClient) post(target string, form url.Values, hdr map[string][]string) (int, http.Header, string) {
	return c.do(http.MethodPost, target, hdr, form)
}

// login performs the full form flow: GET /login rotates the pre-session
// token, the POST carries it as _csrf.
func (c *testClient) login(user, pass string) int {
	c.t.Helper()
	st, _ := c.login2(user, pass)
	return st
}

var totpSecretField = regexp.MustCompile(`<strong>([A-Z2-7]{16,})</strong>`)

// finishPending completes the phase-E second step after a 303 from
// /login or /setup: enrollment when no seed exists yet (the page shows
// the secret once), otherwise the code step with the remembered secret.
func (c *testClient) finishPending(loc string) (int, http.Header, string) {
	c.t.Helper()
	st, hdr, body := c.get(loc, nil)
	if st != http.StatusOK {
		return st, hdr, body
	}
	if loc == "/login/totp-setup" {
		if m := totpSecretField.FindStringSubmatch(body); m != nil {
			c.totpSecret = m[1]
		}
	}
	if c.totpSecret == "" {
		c.t.Fatalf("no TOTP secret known for %s", loc)
	}
	now := time.Now
	if c.nowFn != nil {
		now = c.nowFn
	}
	// A second login inside the same 30 s step replays the code the
	// first login just consumed; the next step's code is accepted.
	for _, off := range []int64{0, 1, -1} {
		code, ok := totpCode(c.totpSecret, totpStepAt(now())+off)
		if !ok {
			c.t.Fatal("test TOTP code")
		}
		name := csrfCookieTOTP
		if loc == "/login/totp-setup" {
			name = csrfCookieTOTPSetup
		}
		form := url.Values{"code": {code}, "_csrf": {csrfTokenOf(c.cookies[name])}}
		st2, hdr2, body2 := c.post(loc, form, map[string][]string{"Origin": {testOrigin}})
		if st2 == http.StatusSeeOther {
			return st2, hdr2, body2
		}
		st, hdr, body = st2, hdr2, body2
	}
	return st, hdr, body
}

// login2 is login with the POST's status and body returned (for the tests
// that inspect the generic failure message). Since phase E a successful
// password step is followed through the TOTP step, so the returned
// status is the login's final one.
func (c *testClient) login2(user, pass string) (int, string) {
	c.t.Helper()
	if st, _, _ := c.get("/login", nil); st != http.StatusOK {
		c.t.Fatalf("GET /login: %d", st)
	}
	form := url.Values{"username": {user}, "password": {pass}, "_csrf": {csrfTokenOf(c.cookies[csrfCookieLogin])}}
	st, hdr, body := c.post("/login", form, map[string][]string{"Origin": {testOrigin}})
	if st == http.StatusSeeOther {
		if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
			st, _, body = c.finishPending(loc)
		}
	}
	return st, body
}

var csrfField = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

// sessionCSRF reads the session's CSRF token out of a rendered page (the
// layout embeds it in every form).
func (c *testClient) sessionCSRF() string {
	c.t.Helper()
	_, _, body := c.get("/account", nil)
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		c.t.Fatal("no _csrf field on /account")
	}
	return m[1]
}

func (c *testClient) sessionID() string { return c.cookies[sessionCookie] }

// testEnv bundles one server under test with its store, account service,
// clock and fake API.
type testEnv struct {
	t     *testing.T
	st    *store.Store
	acc   *Accounts
	clock *time.Time
	api   *fakeAPI
	srv   *Server
	c     *testClient
	base  string
}

// newTestEnv builds the server (not started yet — register routes first).
func newTestEnv(t *testing.T, cfgFn func(*Config)) *testEnv {
	t.Helper()
	a, st, clock, _ := newAccountsWithPath(t)
	api := &fakeAPI{status: http.StatusOK, body: "{}\n"}
	cfg := Config{Domain: "test.local", Accounts: a, API: api}
	if cfgFn != nil {
		cfgFn(&cfg)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return &testEnv{t: t, st: st, acc: a, clock: clock, api: api, srv: s}
}

// start serves the handler (must come after all route registrations).
func (env *testEnv) start() *testEnv {
	env.t.Helper()
	ts := httptest.NewServer(env.srv.Handler())
	env.t.Cleanup(ts.Close)
	env.base = ts.URL
	env.c = newTestClient(env.t, ts.URL)
	env.c.nowFn = func() time.Time { return *env.clock }
	return env
}

// clientLike returns a fresh test client sharing this env's clock and
// (once enrolled) TOTP secret, so a second browser can log in.
func (env *testEnv) clientLike() *testClient {
	c := newTestClient(env.t, env.base)
	c.nowFn = func() time.Time { return *env.clock }
	c.totpSecret = env.c.totpSecret
	return c
}

// seedAndLogin seeds the account directly (fast hash) and logs in via HTTP.
func (env *testEnv) seedAndLogin() {
	env.t.Helper()
	seedAccount(env.t, env.st)
	if st := env.c.login("operator", testPassword); st != http.StatusSeeOther {
		env.t.Fatalf("login: %d", st)
	}
}

// setupViaHTTP runs the first setup over the form flow and returns the
// raw response of the POST (for the marker test) plus the session id.
func (env *testEnv) setupViaHTTP() (int, http.Header, string, string) {
	env.t.Helper()
	code, _, err := env.acc.MintSetupCode(0)
	if err != nil {
		env.t.Fatal(err)
	}
	if st, _, _ := env.c.get("/setup", nil); st != http.StatusOK {
		env.t.Fatalf("GET /setup: %d", st)
	}
	form := url.Values{"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieSetup])}}
	st, hdr, body := env.c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		env.t.Fatalf("POST /setup: %d (%s)", st, body)
	}
	// Phase E: the setup continues into TOTP enrollment; finish it so
	// callers see the session the setup used to issue directly.
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		st, hdr, body = env.c.finishPending(loc)
		if st != http.StatusSeeOther {
			env.t.Fatalf("POST %s: %d (%s)", loc, st, body)
		}
	}
	return st, hdr, body, env.c.cookies[sessionCookie]
}

// checkMarkerFree asserts that no marker appears in the body or in any
// header value. allowSessionCookie exempts exactly the Set-Cookie header
// that set this session (its own login).
func checkMarkerFree(t *testing.T, label string, hdr http.Header, body string, markers []string, allowSessionCookie string) {
	t.Helper()
	for _, m := range markers {
		if strings.Contains(body, m) {
			t.Errorf("%s: the body contains a secret marker (%d chars)", label, len(m))
		}
	}
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, v := range hdr[key] {
			for _, m := range markers {
				if allowSessionCookie != "" && key == "Set-Cookie" && m == allowSessionCookie && strings.Contains(v, m) {
					continue // the Set-Cookie of its own login
				}
				if strings.Contains(v, m) {
					t.Errorf("%s: header %s contains a secret marker (%d chars)", label, key, len(m))
				}
			}
		}
	}
}

// TestLoginPageLinksToTheSetup: the operator must find the way to the
// setup (first account or password reset) from the login page — the setup
// code comes from the host, the login page is where the operator starts.
func TestLoginPageLinksToTheSetup(t *testing.T) {
	env := newTestEnv(t, nil).start()
	st, _, body := env.c.get("/login", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /login: %d", st)
	}
	if !strings.Contains(body, `href="/setup"`) {
		t.Error("the login page does not link to the setup page")
	}
	if !strings.Contains(body, "Setup-Code") {
		t.Error("the login page does not mention the setup code")
	}
	// The setup page leads back to the login.
	st, _, body = env.c.get("/setup", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /setup: %d", st)
	}
	if !strings.Contains(body, `href="/login"`) {
		t.Error("the setup page does not link back to the login")
	}
}

// --- Test 1: cookie flags, names, rotation ----------------------------------

func setCookieOf(t *testing.T, hdr http.Header, name string) string {
	t.Helper()
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(sc, name+"=") {
			return sc
		}
	}
	return ""
}

func TestCookieFlagsNamesAndRotation(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)

	// GET /login sets the pre-session CSRF cookie with the full flag set.
	st, hdr, _ := env.c.get("/login", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /login: %d", st)
	}
	sc := setCookieOf(t, hdr, csrfCookieLogin)
	if sc == "" {
		t.Fatal("no pre-session CSRF cookie")
	}
	for _, want := range []string{"Secure", "HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Errorf("pre-session cookie lacks %s: %s", want, sc)
		}
	}
	if strings.Contains(sc, "Domain=") {
		t.Errorf("pre-session cookie carries a Domain: %s", sc)
	}

	// A successful login sets the session cookie and deletes the
	// pre-session cookie.
	form := url.Values{"username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieLogin])}}
	st, hdr, _ = env.c.post("/login", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST /login: %d", st)
	}
	// Phase E: the password step only opens the pending login (its cookie
	// is asserted here); the session cookie comes with the TOTP step.
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		if pc := setCookieOf(t, hdr, pendingCookie); pc == "" || !strings.Contains(pc, "__Host-") {
			t.Error("no pending cookie after the password step")
		}
		st, hdr, _ = env.c.finishPending(loc)
		if st != http.StatusSeeOther {
			t.Fatalf("TOTP step: %d", st)
		}
	}
	ssc := setCookieOf(t, hdr, sessionCookie)
	if ssc == "" {
		t.Fatal("no session cookie after login")
	}
	for _, want := range []string{"Secure", "HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(ssc, want) {
			t.Errorf("session cookie lacks %s: %s", want, ssc)
		}
	}
	if !strings.Contains(ssc, "Max-Age="+strconv.Itoa(int(SessionLifetime.Seconds()))) {
		t.Errorf("session cookie has no absolute Max-Age: %s", ssc)
	}
	if del := setCookieOf(t, hdr, csrfCookieLogin); del == "" || !strings.Contains(del, "Max-Age=0") {
		t.Errorf("pre-session cookie not deleted after login: %q", del)
	}
	sess1 := env.c.sessionID()
	if sess1 == "" {
		t.Fatal("no session id after login")
	}

	// A second login creates a NEW session id — never a reuse (a fresh
	// browser logs in again).
	c2 := env.clientLike()
	if st := c2.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("second login: %d", st)
	}
	if sess2 := c2.sessionID(); sess1 == sess2 {
		t.Fatal("login reused the session id")
	}

	// Logout deletes both cookies.
	csrf := env.c.sessionCSRF()
	st, hdr, _ = env.c.post("/logout", url.Values{"_csrf": {csrf}}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST /logout: %d", st)
	}
	if del := setCookieOf(t, hdr, sessionCookie); del == "" || !strings.Contains(del, "Max-Age=0") {
		t.Errorf("session cookie not deleted on logout: %q", del)
	}
	if del := setCookieOf(t, hdr, csrfCookie); del == "" || !strings.Contains(del, "Max-Age=0") {
		t.Errorf("pre-session cookie not deleted on logout: %q", del)
	}
	if _, ok := env.c.cookies[sessionCookie]; ok {
		t.Error("the client still holds the session cookie")
	}
}

func TestSetupAndResetRotateCookies(t *testing.T) {
	env := newTestEnv(t, nil).start()

	// First setup.
	code, _, err := env.acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := env.c.get("/setup", nil); st != http.StatusOK {
		t.Fatalf("GET /setup: %d", st)
	}
	if env.c.cookies[csrfCookieSetup] == "" {
		t.Fatal("no pre-session cookie after GET /setup")
	}
	form := url.Values{"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieSetup])}}
	st, hdr, _ := env.c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST /setup: %d", st)
	}
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		st, hdr, _ = env.c.finishPending(loc)
	}
	if setCookieOf(t, hdr, sessionCookie) == "" {
		t.Error("no session cookie after setup")
	}
	if del := setCookieOf(t, hdr, csrfCookie); del == "" || !strings.Contains(del, "Max-Age=0") {
		t.Errorf("pre-session cookie not deleted after setup: %q", del)
	}
	sess1 := env.c.sessionID()

	// Password reset (account exists): the form shows the reset variant and
	// keeps the username; a new session, the pre-session cookie is deleted.
	code2, _, err := env.acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	st, _, body := env.c.get("/setup", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /setup (reset): %d", st)
	}
	if !strings.Contains(body, "Passwort zurücksetzen") || !strings.Contains(body, "operator") {
		t.Errorf("reset form wrong: %s", body)
	}
	form = url.Values{"code": {code2}, "username": {"operator"}, "password": {"a new valid passphrase"}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieSetup])}}
	st, hdr, _ = env.c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST /setup (reset): %d", st)
	}
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		st, hdr, _ = env.c.finishPending(loc)
	}
	if env.c.sessionID() == sess1 || env.c.sessionID() == "" {
		t.Error("reset did not rotate the session id")
	}
	if del := setCookieOf(t, hdr, csrfCookie); del == "" || !strings.Contains(del, "Max-Age=0") {
		t.Errorf("pre-session cookie not deleted after reset: %q", del)
	}
}

// --- Test 2: CSRF and Origin ------------------------------------------------

func TestCSRFAndOriginRejections(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	csrf := env.c.sessionCSRF()
	form := url.Values{"old_password": {testPassword}, "new_password": {"a new valid passphrase"}}

	// No token → 403.
	st, _, _ := env.c.post("/account/password", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusForbidden {
		t.Fatalf("POST without token: %d", st)
	}
	// Foreign token → 403.
	st, _, _ = env.c.post("/account/password", withCSRF(form, "totally-wrong-token"), map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusForbidden {
		t.Fatalf("POST with foreign token: %d", st)
	}
	// Foreign Origin → 403.
	st, _, _ = env.c.post("/account/password", withCSRF(form, csrf), map[string][]string{"Origin": {"https://evil.example"}})
	if st != http.StatusForbidden {
		t.Fatalf("POST with foreign Origin: %d", st)
	}
	// Origin absent, foreign Referer → 403.
	st, _, _ = env.c.post("/account/password", withCSRF(form, csrf), map[string][]string{"Referer": {"https://evil.example/x"}})
	if st != http.StatusForbidden {
		t.Fatalf("POST with foreign Referer: %d", st)
	}
	// Origin absent, same-origin Referer — accepted on every endpoint
	// (2026-12-23: browsers that omit Origin still send the Referer; the
	// token is the primary defense). The password changes here, so the
	// check below uses the new one.
	st, _, _ = env.c.post("/account/password", withCSRF(form, csrf), map[string][]string{"Referer": {testOrigin + "/account"}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST with same-origin Referer fallback: %d, want 303", st)
	}

	// Nothing changed by the refusals; only the accepted Referer request
	// changed the password.
	if _, err := env.acc.VerifyCredentials("operator", "a new valid passphrase", ""); err != nil {
		t.Fatalf("the accepted same-origin request did not change the password: %v", err)
	}

	// The login endpoint accepts the Referer fallback (no Origin).
	c2 := newTestClient(t, env.base)
	if st, _, _ := c2.get("/login", nil); st != http.StatusOK {
		t.Fatalf("GET /login: %d", st)
	}
	lform := url.Values{"username": {"operator"}, "password": {"a new valid passphrase"}, "_csrf": {csrfTokenOf(c2.cookies[csrfCookieLogin])}}
	st, _, _ = c2.post("/login", lform, map[string][]string{"Referer": {testOrigin + "/login"}})
	if st != http.StatusSeeOther {
		t.Fatalf("login with same-origin Referer: %d", st)
	}
	// ... and rejects a foreign Referer.
	c3 := newTestClient(t, env.base)
	c3.get("/login", nil)
	lform = url.Values{"username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(c3.cookies[csrfCookieLogin])}}
	st, _, _ = c3.post("/login", lform, map[string][]string{"Referer": {"https://evil.example/login"}})
	if st != http.StatusForbidden {
		t.Fatalf("login with foreign Referer: %d", st)
	}
	// Neither Origin nor Referer → 403.
	c4 := newTestClient(t, env.base)
	c4.get("/login", nil)
	lform = url.Values{"username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(c4.cookies[csrfCookieLogin])}}
	st, _, _ = c4.post("/login", lform, nil)
	if st != http.StatusForbidden {
		t.Fatalf("login without Origin and Referer: %d", st)
	}

	// A GET never changes state: an action route answers 405.
	st, _, _ = env.c.get("/account/password", nil)
	if st != http.StatusMethodNotAllowed {
		t.Fatalf("GET on an action route: %d", st)
	}

	// The valid request passes (proof that the refusals were the checks).
	st, hdr, _ := env.c.post("/account/password", withCSRF(url.Values{"old_password": {"a new valid passphrase"}, "new_password": {testPassword}}, env.c.sessionCSRF()), map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("valid password change: %d", st)
	}
	if loc := hdr.Get("Location"); loc != "/account" {
		t.Errorf("redirect target: %q", loc)
	}
}

func withCSRF(form url.Values, token string) url.Values {
	out := url.Values{}
	for k, v := range form {
		out[k] = v
	}
	out.Set("_csrf", token)
	return out
}

// --- Test 5: per-session rate limit -----------------------------------------

func TestPerSessionRateLimit(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()

	for i := 0; i < perSessionLimit; i++ {
		st, _, _ := env.c.get("/account", nil)
		if st == http.StatusTooManyRequests {
			t.Fatalf("request %d already limited", i+1)
		}
	}
	st, _, _ := env.c.get("/account", nil)
	if st != http.StatusTooManyRequests {
		t.Fatalf("request %d: %d, want 429", perSessionLimit+1, st)
	}
	// A second session is unaffected.
	c2 := env.clientLike()
	seedAccount(env.t, env.st)
	if st := c2.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("second login: %d", st)
	}
	if st, _, _ := c2.get("/account", nil); st != http.StatusOK {
		t.Fatalf("second session limited as well: %d", st)
	}
}

// --- Test 6: idle and absolute session timeout ------------------------------

func TestSessionTimeoutsRedirect(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()

	// Idle timeout: 61 minutes without a request.
	*env.clock = env.clock.Add(61 * time.Minute)
	st, hdr, _ := env.c.get("/account", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("idle timeout: %d %q", st, hdr.Get("Location"))
	}
	if _, ok := env.c.cookies[sessionCookie]; ok {
		t.Error("the session cookie was not deleted after the idle timeout")
	}

	// Absolute timeout: a fresh session, active, but older than 12 h.
	c2 := env.clientLike()
	if st := c2.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("login: %d", st)
	}
	*env.clock = env.clock.Add(12*time.Hour + time.Minute)
	st, hdr, _ = c2.get("/account", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("absolute timeout: %d %q", st, hdr.Get("Location"))
	}
	if _, ok := c2.cookies[sessionCookie]; ok {
		t.Error("the session cookie was not deleted after the absolute timeout")
	}
}

// --- Test 7: the marker test ------------------------------------------------

func TestNoSecretMarkerInAnyResponse(t *testing.T) {
	env := newTestEnv(t, nil) // the fake API of the harness is present
	// Example routes of this test (registered before start, removed with
	// the test — nothing ships in the binary).
	const markerTmpl = `{{define "page-title"}}Markiseite{{end}}
{{define "content"}}<p>Nur ein Platzhalter für die Markiseite.</p>{{end}}`
	if err := env.srv.setTemplate("markerpage.html", markerTmpl); err != nil {
		t.Fatal(err)
	}
	env.srv.Page("/mark/page", "markerpage.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		return map[string]any{"Note": "ok"}, nil
	})
	env.srv.JSON("/mark/poll", func(cx *Context) (any, error) {
		return map[string]any{"state": "run"}, nil
	})
	env.srv.Action("/mark/touch", func(cx *Context) (string, error) {
		return "/mark/page", nil
	})
	env.start()

	// The account is created over the form flow: this consumes the setup
	// code (a marker), creates the dashboard token (a marker) and the
	// session whose id is a marker.
	code, _, err := env.acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := env.c.get("/setup", nil); st != http.StatusOK {
		t.Fatalf("GET /setup: %d", st)
	}
	form := url.Values{"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieSetup])}}
	st, hdr, body := env.c.post("/setup", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("POST /setup: %d (%s)", st, body)
	}
	if loc := hdr.Get("Location"); loc == "/login/totp" || loc == "/login/totp-setup" {
		st, hdr, body = env.c.finishPending(loc)
		if st != http.StatusSeeOther {
			t.Fatalf("POST %s: %d (%s)", loc, st, body)
		}
	}
	sessID := env.c.sessionID()

	dashTok, err := env.acc.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.CreateProject(store.Project{Name: "markproj", RepoURL: "/tmp/markproj"}); err != nil {
		t.Fatal(err)
	}
	e, err := env.st.CreateEnvironment("markproj", "dev", "", "lan")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetSecret(e.ID, "MARK_KEY", "marker-wert-geheim-7381"); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetRegistryCredential("markproj", "registry.example.com", "markuser", "marker-registry-pass-4512"); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetBuildSecret("markproj", "NPM_TOKEN", "marker-build-secret-9900"); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetGitHubApp("app-id-marker-111", "marker-github-private-key-pem-6633"); err != nil {
		t.Fatal(err)
	}
	tokFull, _, err := env.st.NewToken("marker-token", "agent", "")
	if err != nil {
		t.Fatal(err)
	}

	markers := []string{
		"marker-wert-geheim-7381",
		"marker-registry-pass-4512",
		"marker-build-secret-9900",
		"marker-github-private-key-pem-6633",
		"app-id-marker-111",
		tokFull,
		dashTok,
		code,
		sessID,
		env.c.totpSecret,
	}
	// The setup response: the session id may appear only in its Set-Cookie.
	checkMarkerFree(t, "setup", hdr, body, markers, sessID)

	requests := []struct {
		label string
		c     *testClient
		do    func() (int, http.Header, string)
	}{
		{"login-page", env.c, func() (int, http.Header, string) { return env.c.get("/login", nil) }},
		{"setup-page", env.c, func() (int, http.Header, string) { return env.c.get("/setup", nil) }},
		{"account-page", env.c, func() (int, http.Header, string) { return env.c.get("/account", nil) }},
		{"static-css", env.c, func() (int, http.Header, string) { return env.c.get("/static/static.css", nil) }},
		{"static-js", env.c, func() (int, http.Header, string) { return env.c.get("/static/app.js", nil) }},
		{"static-404", env.c, func() (int, http.Header, string) { return env.c.get("/static/nope.css", nil) }},
		{"example-page", env.c, func() (int, http.Header, string) { return env.c.get("/mark/page", nil) }},
		{"example-json", env.c, func() (int, http.Header, string) { return env.c.get("/mark/poll", nil) }},
		{"404-authenticated", env.c, func() (int, http.Header, string) { return env.c.get("/nowhere", nil) }},
		{"action-GET-405", env.c, func() (int, http.Header, string) { return env.c.get("/account/password", nil) }},
	}
	for _, rq := range requests {
		st, hdr, body := rq.do()
		checkMarkerFree(t, rq.label, hdr, body, markers, "")
		_ = st
	}
	// The action (303) with a valid CSRF token.
	csrf := env.c.sessionCSRF()
	st, hdr, body = env.c.post("/mark/touch", url.Values{"_csrf": {csrf}}, map[string][]string{"Origin": {testOrigin}})
	checkMarkerFree(t, "example-action", hdr, body, markers, "")
	if st != http.StatusSeeOther {
		t.Fatalf("action: %d", st)
	}

	// Unauthenticated: redirects and the public pages.
	c2 := newTestClient(t, env.base)
	for _, rq := range []struct {
		label string
		do    func() (int, http.Header, string)
	}{
		{"unauth-account-redirect", func() (int, http.Header, string) { return c2.get("/account", nil) }},
		{"unauth-login-page", func() (int, http.Header, string) { return c2.get("/login", nil) }},
		{"unauth-setup-page", func() (int, http.Header, string) { return c2.get("/setup", nil) }},
		{"unauth-404", func() (int, http.Header, string) { return c2.get("/nowhere", nil) }},
	} {
		_, hdr, body := rq.do()
		checkMarkerFree(t, rq.label, hdr, body, markers, "")
	}

	// The session id appears nowhere else (the loops above assert it; one
	// explicit check on a Set-Cookie carrying response: the login of a
	// second client must not echo the first session id).
	c3 := env.clientLike()
	if st := c3.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("login of the second client: %d", st)
	}
	_, hdr, body = c3.get("/account", nil)
	checkMarkerFree(t, "second-session-account", hdr, body, markers, "")
}

// --- Test 8: the in-process dispatch cannot be triggered from the browser ---

func TestDispatchIsolationFromBrowser(t *testing.T) {
	env := newTestEnv(t, nil)
	env.srv.JSON("/iso/poll", func(cx *Context) (any, error) {
		status, _, err := cx.API(http.MethodGet, "whoami", url.Values{"x": {"1"}}, nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": status}, nil
	})
	env.start()
	_, _, _, _ = env.setupViaHTTP()
	dashTok, err := env.acc.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}

	// A logged-in request that carries browser credentials: the inner
	// request must carry ONLY the dashboard token — never the browser's
	// Authorization (the pipeline drops it before anything else), and no
	// header can switch the dispatch on without a session.
	st, _, body := env.c.get("/iso/poll", map[string][]string{
		"Authorization":          {"Bearer browser-supplied-credential"},
		"X-Aiploy-Dispatch":      {"1"},
		"X-Aiploy-Client-Serial": {"forged-serial"},
	})
	if st != http.StatusOK {
		t.Fatalf("poll: %d %s", st, body)
	}
	calls := env.api.recorded()
	if len(calls) != 1 {
		t.Fatalf("%d dispatch calls, want 1", len(calls))
	}
	call := calls[0]
	if call.Method != http.MethodGet || call.Path != "/v1/whoami" || call.Query != "x=1" {
		t.Fatalf("inner request: %s %s?%s", call.Method, call.Path, call.Query)
	}
	// The dashboard token travels as the token argument (the real Dispatch
	// builds the inner Authorization from it) — never from the browser.
	if call.Token != dashTok {
		t.Errorf("dispatch token: %q..., want the dashboard token", call.Token[:min(12, len(call.Token))])
	}
	if call.Authorization != "" {
		t.Errorf("the raw inner request carries %q", call.Authorization)
	}
	for k, vs := range call.Header {
		for _, v := range vs {
			if strings.Contains(v, "browser-supplied-credential") {
				t.Errorf("the browser credential reached the inner request via %s", k)
			}
		}
	}
	// The identity stamps are Caddy's channel, not the browser's: Caddy
	// overwrites them for its site, so the values the dispatch copies are
	// exactly the stamps of the request as it arrived on the loopback
	// listener. The dispatch itself is never triggered by a header — only
	// cx.API dispatches, always with the dashboard token in the context.

	// Without a session no dispatch happens at all.
	c2 := newTestClient(t, env.base)
	st, _, _ = c2.get("/iso/poll", map[string][]string{"Authorization": {"Bearer browser-supplied-credential"}})
	if st != http.StatusSeeOther {
		t.Fatalf("unauthenticated poll: %d", st)
	}
	if n := len(env.api.recorded()); n != 1 {
		t.Fatalf("an unauthenticated request dispatched %d extra call(s)", n-1)
	}
}

// --- Test 9: revoked dashboard token ---------------------------------------

func TestRevokedDashboardTokenShowsSetupHint(t *testing.T) {
	env := newTestEnv(t, nil)
	const revTmpl = `{{define "page-title"}}Test{{end}}
{{define "content"}}<p>Die Seite mit API-Zugriff.</p>{{end}}`
	if err := env.srv.setTemplate("revpage.html", revTmpl); err != nil {
		t.Fatal(err)
	}
	env.srv.Page("/rev/page", "revpage.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		if _, _, err := cx.API(http.MethodGet, "overview", nil, nil); err != nil {
			return nil, err
		}
		return map[string]any{"Note": "ok"}, nil
	})
	env.srv.JSON("/rev/poll", func(cx *Context) (any, error) {
		_, _, err := cx.API(http.MethodGet, "overview", nil, nil)
		if err != nil {
			return nil, err
		}
		return map[string]any{"state": "run"}, nil
	})
	env.start()
	env.setupViaHTTP()

	// Revoke the dashboard token directly in the store.
	tokens, err := env.st.ListTokens()
	if err != nil {
		t.Fatal(err)
	}
	revoked := false
	for _, tok := range tokens {
		if tok.Name == store.DashboardTokenName && tok.RevokedAt == "" {
			if err := env.st.RevokeToken(tok.ID); err != nil {
				t.Fatal(err)
			}
			revoked = true
		}
	}
	if !revoked {
		t.Fatal("no dashboard token to revoke")
	}

	// The page fails closed BEFORE any dispatch: setup hint, session ends.
	st, _, body := env.c.get("/rev/page", nil)
	if st != http.StatusOK {
		t.Fatalf("page: %d", st)
	}
	if !strings.Contains(body, "aiployd operator setup-code") {
		t.Errorf("the page does not show the setup hint: %s", body)
	}
	if strings.Contains(strings.ToLower(body), "sitzung abgelaufen") || strings.Contains(strings.ToLower(body), "session expired") {
		t.Error("the page speaks of a session expiry")
	}
	if n := len(env.api.recorded()); n != 0 {
		t.Fatalf("%d dispatch(es) happened despite the revoked token", n)
	}
	if _, ok := env.c.cookies[sessionCookie]; ok {
		t.Error("the session cookie survived")
	}
	// The session is revoked in the store: the next request redirects.
	if st, loc, _ := env.c.get("/account", nil); st != http.StatusSeeOther || loc.Get("Location") != "/login" {
		t.Errorf("after the revocation: %d %q", st, loc.Get("Location"))
	}
	// The JSON endpoint answers the setup hint as JSON, no dispatch. (The
	// page call above ended this session, so a fresh one logs in again.)
	c2 := env.clientLike()
	if st := c2.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("second login: %d", st)
	}
	st, _, body = c2.get("/rev/poll", nil)
	if st != http.StatusUnauthorized || !strings.Contains(body, "setup_required") {
		t.Fatalf("poll: %d %s", st, body)
	}
	if n := len(env.api.recorded()); n != 0 {
		t.Fatalf("%d dispatch(es) happened on the JSON endpoint", n)
	}
}
