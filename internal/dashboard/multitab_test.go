package dashboard

import (
	"net/http"
	"net/url"
	"testing"
)

// TestTwoTabsDoNotInvalidateEachOther: two open tabs (the login page and
// the setup page) must not invalidate each other — each form has its own
// CSRF cookie, and a render inside the grace period keeps the token.
func TestTwoTabsDoNotInvalidateEachOther(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)

	// Tab A: the login page.
	if st, _, _ := env.c.get("/login", nil); st != http.StatusOK {
		t.Fatalf("GET /login: %d", st)
	}
	loginTok := csrfTokenOf(env.c.cookies[csrfCookieLogin])

	// Tab B: the setup page (a second render must not break tab A).
	if st, _, _ := env.c.get("/setup", nil); st != http.StatusOK {
		t.Fatalf("GET /setup: %d", st)
	}
	setupTok := csrfTokenOf(env.c.cookies[csrfCookieSetup])

	// Tab A still works with its token.
	st, _, _ := env.c.post("/login", url.Values{
		"username": {"operator"}, "password": {testPassword}, "_csrf": {loginTok},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("the login of tab A was refused: %d", st)
	}

	// Tab B works with its own token.
	code, _, err := env.acc.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	st, _, _ = env.c.post("/setup", url.Values{
		"code": {code}, "username": {"operator"}, "password": {testPassword}, "_csrf": {setupTok},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("the setup of tab B was refused: %d", st)
	}
}

// TestPreSessionTokenSurvivesASecondRender: a second render of the same
// form inside the grace period keeps the token (the operator reloads the
// page, the old form still works).
func TestPreSessionTokenSurvivesASecondRender(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)
	if st, _, _ := env.c.get("/login", nil); st != http.StatusOK {
		t.Fatalf("GET /login: %d", st)
	}
	first := csrfTokenOf(env.c.cookies[csrfCookieLogin])
	if st, _, _ := env.c.get("/login", nil); st != http.StatusOK {
		t.Fatalf("GET /login (2): %d", st)
	}
	second := csrfTokenOf(env.c.cookies[csrfCookieLogin])
	if first != second {
		t.Error("the token changed inside the grace period")
	}
	// The token of the first render is still accepted.
	st, _, _ := env.c.post("/login", url.Values{
		"username": {"operator"}, "password": {testPassword}, "_csrf": {first},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("the login with the first token was refused: %d", st)
	}
}
