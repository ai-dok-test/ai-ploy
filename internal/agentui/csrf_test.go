package agentui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A form that is older than the token (the page was loaded before a reset
// of the account or before a restart of the gate) must not leave the
// operator stuck: the gate answers with the same page again, rendered with
// a fresh token, so the next attempt works.
func TestGateCSRFFailureRendersTheFormAgain(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	// The page with a fresh token (der erste Token wird absichtlich nicht
	// verwendet: das Formular gilt als veraltet).
	resp := c.get(PathLogin)
	csrfOf(t, body(t, resp))

	// A form with a wrong token: the gate refuses (and says why in the
	// log), but it answers with the page again.
	resp = c.post(PathLogin, url.Values{"_csrf": {"falscher-token"}, "username": {testUser}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a refused CSRF must redirect to the form, got %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, PathLogin) {
		t.Fatalf("the redirect must point to the sign-in, got %q", loc)
	}
	resp.Body.Close()

	// The page now has a fresh token and the hint.
	resp = c.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the sign-in page must answer 200, got %d", resp.StatusCode)
	}
	html := body(t, resp)
	if !strings.Contains(html, "Die Anmeldung ist abgelaufen") {
		t.Errorf("the page must carry the hint about the expired form:\n%s", html)
	}
	newTok := csrfOf(t, html)
	if newTok == "falscher-token" {
		t.Fatal("the page must carry a fresh token")
	}
	// The retry with the fresh token works (the password is wrong here —
	// the CSRF check must pass, so the answer is 401 and not 403).
	resp = c.post(PathLogin, url.Values{"_csrf": {newTok}, "username": {testUser}, "password": {"falsch-falsch-falsch"}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the retry with the fresh token must reach the password check (401), got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// The same for the TOTP step and the enrollment: a refused CSRF check
// answers with the page of that step again.
func TestGateCSRFFailureOnTheTOTPSteps(t *testing.T) {
	env := newTestEnv(t)
	env.seedAccount()
	c := env.start()

	for _, path := range []string{PathLoginTOTP, PathLoginTOTPSe} {
		resp := c.post(path, url.Values{"_csrf": {"falsch"}, "code": {"000000"}})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: a refused CSRF must redirect, got %d", path, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, path) {
			t.Fatalf("%s: the redirect must point to the same step, got %q", path, loc)
		}
		resp.Body.Close()
	}
}
