package agentui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The enrollment must not overwrite a seed that another surface enrolled
// in the meantime: the dashboard and the gate share ONE credential, and a
// second enrollment would break the authenticator of the operator.
func TestGateEnrollmentDoesNotOverwriteAnEnrolledSeed(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	// The first sign-in opens the enrollment (no seed yet) and keeps the
	// pending login open.
	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != PathLoginTOTPSe {
		t.Fatalf("the first sign-in must open the enrollment, got %d %q",
			resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()
	resp = c.get(PathLoginTOTPSe)
	html := body(t, resp)
	tok = csrfOf(t, html)
	seed := secretOf(t, html)

	// Meanwhile the dashboard enrolls a seed of its own.
	other := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	if err := env.dash.ActivateTOTP(other, totpCode(other, env.clock.Add(-30*time.Second))); err != nil {
		t.Fatalf("activate: %v", err)
	}

	// The gate's enrollment must not overwrite it.
	resp = c.post(PathLoginTOTPSe, url.Values{"_csrf": {tok}, "code": {totpCode(seed, *env.clock)}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != PathLogin {
		t.Fatalf("the enrollment must not overwrite the existing seed, got %d %q",
			resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	// The seed of the dashboard is still the valid one.
	if err := env.acc.VerifyTOTP(totpCode(other, *env.clock)); err != nil {
		t.Fatalf("the enrolled seed of the dashboard must still be valid: %v", err)
	}
}

// A parallel sign-in must not share the candidate seed: the second login
// would invalidate the first one.
func TestGateParallelLoginsHaveOwnCandidateSeeds(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()

	c1 := env.start()
	c2 := env.start()
	for _, c := range []*client{c1, c2} {
		resp := c.get(PathLogin)
		tok := csrfOf(t, body(t, resp))
		resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
		resp.Body.Close()
	}
	resp := c1.get(PathLoginTOTPSe)
	seed1 := secretOf(t, body(t, resp))
	resp = c2.get(PathLoginTOTPSe)
	seed2 := secretOf(t, body(t, resp))
	if seed1 == seed2 {
		t.Fatal("two parallel logins must not share the candidate seed")
	}
}

// The candidate seeds of abandoned logins must not pile up: the store is
// swept with the pending logins.
func TestGateCandidateSeedsAreSwept(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	tok := csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	resp.Body.Close()

	env.pending.mu.Lock()
	pendings := len(env.pending.entries)
	env.pending.mu.Unlock()
	env.cands.mu.Lock()
	seeds := len(env.cands.entries)
	env.cands.mu.Unlock()
	if pendings != 1 || seeds != 1 {
		t.Fatalf("expected one pending login and one candidate seed, got %d/%d", pendings, seeds)
	}

	// An abandoned login (expired) with a candidate seed: the next login
	// sweeps it. The expiry of a pending login is written with the real
	// clock, the test puts it into the past.
	env.pending.mu.Lock()
	env.pending.entries["expired-id"] = pendingLogin{
		username: testUser, ip: "10.0.0.7",
		expires: time.Now().Add(-time.Minute), candidateKey: "pend:expired",
	}
	env.pending.mu.Unlock()
	env.cands.put("pend:expired", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")

	resp = c.get(PathLogin)
	tok = csrfOf(t, body(t, resp))
	resp = c.post(PathLogin, url.Values{"_csrf": {tok}, "username": {testUser}, "password": {testPassword}})
	resp.Body.Close()

	env.cands.mu.Lock()
	_, left := env.cands.entries["pend:expired"]
	seeds = len(env.cands.entries)
	env.cands.mu.Unlock()
	if left {
		t.Fatalf("the candidate seed of the expired login must be dropped (%d seeds left)", seeds)
	}
}

// A database error must not end the session of the operator: the request
// fails with 500, the cookie stays.
func TestGateSessionSurvivesALookupError(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()
	login(t, env, c)

	// Break the store (close the database) and try the forward_auth.
	env.st.Close()
	resp := c.get(PathAuth)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("a database error must answer 500, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	if _, ok := c.cookies[sessionCookie]; !ok {
		t.Fatal("a database error must not delete the session cookie")
	}
}

// The forward_auth endpoint must answer a POST as well (Caddy asks with a
// GET today; a change of the block must not break the gate).
func TestGateAuthEndpointAnswersEveryMethod(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()
	resp := c.post(PathAuth, url.Values{})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("the auth endpoint must answer 302 for a POST, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The CSRF cookie of the pre-session forms must not accept a timestamp in
// the future (the client must not be able to pin its own token).
func TestGateCSRFCookieRejectsAFutureTimestamp(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	resp := c.get(PathLogin)
	html := body(t, resp)
	tok := csrfOf(t, html)
	// The browser keeps the cookie of the server; a client that sets a
	// token with a timestamp far in the future gets a fresh one.
	future := "4102444800-" + tok
	c.cookies[csrfCookieLogin] = future
	resp = c.get(PathLogin)
	html = body(t, resp)
	if newTok := csrfOf(t, html); newTok == tok {
		t.Fatal("a CSRF cookie with a future timestamp must not be accepted")
	}
	resp.Body.Close()
	_ = strings.TrimSpace(html)
}
