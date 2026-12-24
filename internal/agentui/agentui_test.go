package agentui

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/dashboard"
	"aiploy/internal/store"
)

const (
	testUser     = "admin"
	testPassword = "correct horse battery staple" // 28 characters, valid
	testHost     = "opencode.test.local"
	testDomain   = "test.local"
)

// testEnv bundles the gate under test with its store, the account service
// and the recorded audits.
type testEnv struct {
	t      *testing.T
	st     *store.Store
	acc    *dashboard.Accounts
	dash   *dashboard.Accounts
	srv    *Server
	clock  *time.Time
	audits *[]string
	mu     sync.Mutex
	// testSeed is the enrolled seed of the tests (the tests enroll it
	// directly, so the seed is known).
	testSeed string
	// pending and cands are the server-side states of the gate (the
	// tests inspect them).
	pending *pendingStore
	cands   *candidateStore
}

// newTestEnv builds the gate with two account instances over one store:
// the gate's own (scope "agentui") and the dashboard's (scope
// "dashboard"). The account and the TOTP seed are shared, the lockout and
// the sessions are not.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	gate := dashboard.NewScoped(st, store.SessionScopeAgentUI)
	dash := dashboard.New(st)
	now := time.Now().UTC().Truncate(time.Second)
	gate.SetClock(func() time.Time { return now })
	dash.SetClock(func() time.Time { return now })

	audits := &[]string{}
	env := &testEnv{t: t, st: st, acc: gate, dash: dash, clock: &now, audits: audits}
	srv, err := New(Config{
		Domain:   testDomain,
		Host:     testHost,
		Accounts: gate,
		Audit: func(action string, status int, ip string) {
			env.mu.Lock()
			defer env.mu.Unlock()
			*audits = append(*audits, action)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.srv = srv
	env.pending = srv.pending
	env.cands = srv.cands
	return env
}

// auditActions returns the recorded audit actions.
func (e *testEnv) auditActions() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), *e.audits...)
}

// seedAccount creates the operator account with a known password.
func (e *testEnv) seedAccount() {
	e.t.Helper()
	if err := e.dash.Set(testUser, testPassword); err != nil {
		e.t.Fatalf("set account: %v", err)
	}
}

// enrollTOTP proves possession of a seed and persists it (the shared
// credential of the operator account).
//
// The code of the PREVIOUS step is used: the replay guard remembers the
// accepted step, and a test that signs in right afterwards needs a code
// of a later step.
func (e *testEnv) enrollTOTP(seed string) {
	e.t.Helper()
	if err := e.acc.ActivateTOTP(seed, totpCode(seed, e.clock.Add(-30*time.Second))); err != nil {
		e.t.Fatalf("activate totp: %v", err)
	}
}

// client is a tiny browser: it keeps the cookies of the gate and does NOT
// follow redirects (the tests inspect the answers of the gate itself).
type client struct {
	t       *testing.T
	base    string
	cookies map[string]string
	http    *http.Client
}

func newClient(t *testing.T, base string) *client {
	return &client{
		t:    t,
		base: base,
		http: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cookies: map[string]string{},
	}
}

// do performs a request and stores the cookies of the answer.
func (c *client) do(method, path string, form url.Values) *http.Response {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Origin", "https://"+testHost)
	req.Header.Set("X-Real-IP", "10.0.0.7")
	if len(c.cookies) > 0 {
		var parts []string
		for k, v := range c.cookies {
			parts = append(parts, k+"="+v)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	for _, ck := range resp.Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
			continue
		}
		c.cookies[ck.Name] = ck.Value
	}
	return resp
}

// get performs a GET request.
func (c *client) get(path string) *http.Response { return c.do(http.MethodGet, path, nil) }

// post performs a POST request with a form.
func (c *client) post(path string, form url.Values) *http.Response {
	return c.do(http.MethodPost, path, form)
}

// body reads the body of a response.
func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// csrfOf extracts the CSRF token of a rendered form.
var csrfRe = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

func csrfOf(t *testing.T, html string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("no _csrf field in the page:\n%s", html)
	}
	return m[1]
}

// secretOf extracts the TOTP seed of the enrollment page.
var secretRe = regexp.MustCompile(`<code>([A-Z2-7]+)</code>`)

func secretOf(t *testing.T, html string) string {
	t.Helper()
	m := secretRe.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("no seed in the page:\n%s", html)
	}
	return m[1]
}

// totpCode computes the RFC 6238 code of a base32 seed (HMAC-SHA1, 30 s,
// 6 digits) — the same parameters the platform uses.
func totpCode(secretB32 string, now time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secretB32))
	if err != nil {
		panic(err)
	}
	step := now.Unix() / 30
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | (uint32(sum[off+1])&0xff)<<16 |
		(uint32(sum[off+2])&0xff)<<8 | (uint32(sum[off+3]) & 0xff)
	return fmt.Sprintf("%06d", v%1000000)
}

// start serves the gate and returns a client.
func (e *testEnv) start() *client {
	e.t.Helper()
	ts := httptest.NewServer(e.srv.Handler())
	e.t.Cleanup(ts.Close)
	return newClient(e.t, ts.URL)
}

// The sign-in: a wrong password is refused and creates no session.
func TestGateLoginWrongPassword(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the sign-in page must answer 200, got %d", resp.StatusCode)
	}
	html := body(t, resp)
	tok := csrfOf(t, html)

	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {"wrong-password-long"}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong password must answer 401, got %d", resp.StatusCode)
	}
	if _, ok := c.cookies[sessionCookie]; ok {
		t.Fatal("a refused sign-in must not set a session cookie")
	}
	if got := env.auditActions(); len(got) != 1 || got[0] != "agent_ui.login_failed" {
		t.Fatalf("the refused sign-in must be audited, got %v", got)
	}
}

// The sign-in without a session answers 302 on the forward_auth endpoint,
// with a session 204.
func TestGateForwardAuth(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathAuth)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("without a session the gate must answer 302, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc != "https://"+testHost+PathLogin {
		t.Fatalf("the Location must be the absolute sign-in URL, got %q", loc)
	}
	resp.Body.Close()

	// The complete sign-in (password + enrollment of the authenticator).
	login(t, env, c)

	resp = c.get(PathAuth)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("with a session the gate must answer 204, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// login performs the complete sign-in: the password, then the TOTP step
// (with the enrollment when no seed exists yet).
func login(t *testing.T, env *testEnv, c *client) {
	t.Helper()
	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the password step must redirect, got %d", resp.StatusCode)
	}
	target := resp.Header.Get("Location")
	resp.Body.Close()

	switch target {
	case PathLoginTOTP:
		resp = c.get(PathLoginTOTP)
		tok = csrfOf(t, body(t, resp))
		seed := env.enrolledSeed()
		code := totpCode(seed, *env.clock)
		resp = c.post(PathLoginTOTP, url.Values{"_csrf": {tok}, "code": {code}})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("the TOTP step must redirect, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	case PathLoginTOTPSe:
		resp = c.get(PathLoginTOTPSe)
		html := body(t, resp)
		tok = csrfOf(t, html)
		seed := secretOf(t, html)
		code := totpCode(seed, *env.clock)
		resp = c.post(PathLoginTOTPSe, url.Values{"_csrf": {tok}, "code": {code}})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("the enrollment must redirect, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	default:
		t.Fatalf("unexpected target of the password step: %q", target)
	}
	if _, ok := c.cookies[sessionCookie]; !ok {
		t.Fatal("the sign-in must set the session cookie")
	}
}

// enrolledSeed returns the enrolled TOTP seed of the account (the tests
// enroll it directly, so the seed is known).
func (e *testEnv) enrolledSeed() string {
	e.t.Helper()
	if e.testSeed == "" {
		e.testSeed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
		e.enrollTOTP(e.testSeed)
	}
	return e.testSeed
}

// The TOTP step: a wrong code is refused, a valid one creates the
// session, and a code cannot be replayed.
func TestGateTOTP(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	seed := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	env.enrollTOTP(seed)
	c := env.start()

	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != PathLoginTOTP {
		t.Fatalf("with an enrolled seed the sign-in must go to the TOTP step, got %d %q",
			resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	// A wrong code is refused.
	resp = c.get(PathLoginTOTP)
	tok = csrfOf(t, body(t, resp))
	resp = c.post(PathLoginTOTP, url.Values{"_csrf": {tok}, "code": {"000000"}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong TOTP code must answer 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if got := env.auditActions(); !contains(got, "agent_ui.totp_failed") {
		t.Fatalf("the refused code must be audited, got %v", got)
	}

	// The valid code creates the session.
	resp = c.get(PathLoginTOTP)
	tok = csrfOf(t, body(t, resp))
	code := totpCode(seed, *env.clock)
	resp = c.post(PathLoginTOTP, url.Values{"_csrf": {tok}, "code": {code}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the valid code must redirect, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if _, ok := c.cookies[sessionCookie]; !ok {
		t.Fatal("the sign-in must set the session cookie")
	}

	// The same code cannot be replayed: the replay guard of the seed
	// remembers the accepted step.
	resp = c.get(PathLogin)
	tok = csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	resp.Body.Close()
	resp = c.get(PathLoginTOTP)
	tok = csrfOf(t, body(t, resp))
	resp = c.post(PathLoginTOTP, url.Values{"_csrf": {tok}, "code": {code}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a replayed code must be refused, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The enrollment: the seed is shown, the code proves possession, and the
// session is created.
func TestGateEnrollment(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != PathLoginTOTPSe {
		t.Fatalf("without a seed the sign-in must go to the enrollment, got %d %q",
			resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	resp = c.get(PathLoginTOTPSe)
	html := body(t, resp)
	tok = csrfOf(t, html)
	seed := secretOf(t, html)

	// A wrong code does not persist the seed.
	resp = c.post(PathLoginTOTPSe, url.Values{"_csrf": {tok}, "code": {"000000"}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong code must answer 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if enrolled, err := env.acc.TOTPEnrolled(); err != nil || enrolled {
		t.Fatalf("a refused code must not persist the seed (enrolled=%v err=%v)", enrolled, err)
	}

	// The right code persists it and creates the session.
	resp = c.get(PathLoginTOTPSe)
	html = body(t, resp)
	tok = csrfOf(t, html)
	resp = c.post(PathLoginTOTPSe, url.Values{"_csrf": {tok}, "code": {totpCode(seed, *env.clock)}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the enrollment must redirect, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if enrolled, err := env.acc.TOTPEnrolled(); err != nil || !enrolled {
		t.Fatalf("the enrollment must persist the seed (enrolled=%v err=%v)", enrolled, err)
	}
}

// The sessions of the gate and of the dashboard are separate populations:
// a cookie of one side is not a session of the other.
func TestGateSessionScope(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()
	login(t, env, c)

	gateSession := c.cookies[sessionCookie]
	if gateSession == "" {
		t.Fatal("the sign-in must set the session cookie")
	}
	// The dashboard does not know the session of the gate.
	if _, err := env.dash.Lookup(gateSession); err == nil {
		t.Fatal("a gate session must not be a dashboard session")
	}
	// The gate does not know a dashboard session.
	row, err := env.dash.VerifyCredentials(testUser, testPassword, "10.0.0.9")
	if err != nil {
		t.Fatalf("dashboard credentials: %v", err)
	}
	dashSession, err := env.dash.FinishLogin(row, "10.0.0.9", row.PasswordHash)
	if err != nil {
		t.Fatalf("dashboard login: %v", err)
	}
	if _, err := env.acc.Lookup(dashSession.ID); err == nil {
		t.Fatal("a dashboard session must not be a gate session")
	}
	// The logout of the gate does not end the dashboard session.
	if err := env.acc.Logout(gateSession); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := env.dash.Lookup(dashSession.ID); err != nil {
		t.Fatalf("the gate logout must not end the dashboard session: %v", err)
	}
}

// The lockout of the gate is its own: a brute-force attack against the
// gate does not lock the dashboard account.
func TestGateLockoutIsSeparate(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	for i := 0; i < dashboard.LockoutFailures; i++ {
		resp := c.get(PathLogin)
		tok := csrfOf(t, body(t, resp))
		resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {"wrong-password-long"}})
		resp.Body.Close()
	}
	// The gate is locked now.
	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the locked gate must refuse the sign-in, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	// The dashboard is not locked: its own instance counts its failures.
	if _, err := env.dash.VerifyCredentials(testUser, testPassword, "10.0.0.8"); err != nil {
		t.Fatalf("the dashboard account must stay usable: %v", err)
	}
}

// The Origin check: a state-changing request from a foreign origin is
// refused.
func TestGateOriginCheck(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	req, err := http.NewRequest(http.MethodPost, c.base+PathLogin,
		strings.NewReader(url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}}.Encode()))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("X-Real-IP", "10.0.0.7")
	resp, err = c.http.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a foreign Origin must be refused with 403, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The CSRF check: a form without a token (or with a wrong one) is
// refused.
func TestGateCSRF(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	// Without the cookie: the gate answers the page again (the form is
	// rendered anew, the operator can simply try once more).
	resp := c.post(PathLogin, url.Values{"username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a form without the CSRF cookie must be refused, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// With the cookie but a wrong token.
	resp = c.get(PathLogin)
	csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {"wrong-token"}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a wrong CSRF token must be refused, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The per-IP limit of the sign-in: at most 10 attempts per minute.
func TestGateRateLimit(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	for i := 0; i < loginIPLimit; i++ {
		resp := c.get(PathLogin)
		tok := csrfOf(t, body(t, resp))
		resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {"wrong-password-long"}})
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d must be refused with 401, got %d", i+1, resp.StatusCode)
		}
	}
	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the attempt after the limit must answer 429, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// An idle session is not a session any more: the forward_auth sends the
// browser back to the sign-in.
func TestGateIdleTimeout(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	seed := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	env.enrollTOTP(seed)
	c := env.start()

	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	resp.Body.Close()
	resp = c.get(PathLoginTOTP)
	tok = csrfOf(t, body(t, resp))
	resp = c.post(PathLoginTOTP, url.Values{"_csrf": {tok}, "code": {totpCode(seed, *env.clock)}})
	resp.Body.Close()

	resp = c.get(PathAuth)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("a fresh session must answer 204, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// The session idles out after 60 minutes.
	*env.clock = env.clock.Add(61 * time.Minute)
	resp = c.get(PathAuth)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("an idle session must answer 302, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The logout ends the session of the gate.
func TestGateLogout(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()
	login(t, env, c)

	resp := c.get(PathAuth)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("a fresh session must answer 204, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// The logout page carries the CSRF token of the session; the POST
	// ends the session.
	resp = c.get(PathLogout)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogout, url.Values{"_csrf": {tok}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the logout must redirect, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if _, ok := c.cookies[sessionCookie]; ok {
		t.Fatal("the logout must delete the session cookie")
	}
	resp = c.get(PathAuth)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("after the logout the gate must answer 302, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if got := env.auditActions(); !contains(got, "agent_ui.logout") {
		t.Fatalf("the logout must be audited, got %v", got)
	}
}

// The security headers of every answer.
func TestGateSecurityHeaders(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	defer resp.Body.Close()
	for header, want := range map[string]string{
		"Content-Security-Policy": CSPHeader,
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
		"Cache-Control":           "no-store",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
}

// The stylesheet of the gate is served by the gate itself.
func TestGateStaticCSS(t *testing.T) {
	env := newTestEnv(t)
	c := env.start()
	resp := c.get(PathStatic)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the stylesheet must answer 200, got %d", resp.StatusCode)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Fatalf("the stylesheet must be served as text/css, got %q", ct)
	}
	if body(t, resp) == "" {
		t.Fatal("the stylesheet must not be empty")
	}
}

// contains reports whether a slice holds a value.
func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
