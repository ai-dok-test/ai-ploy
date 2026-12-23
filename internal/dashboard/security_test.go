package dashboard

// Security tests of the HTTP skeleton (phase D, spec 07 §2, §7): the exact
// security headers, no inline code under the CSP, the live lockout and the
// per-IP login limit before any password hash, the body cap and the source
// address guard.

import (
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// --- Test 3: security headers on every response, exact CSP ------------------

func TestSecurityHeadersEverywhere(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()

	routes := []struct {
		label string
		do    func() (int, http.Header, string)
	}{
		{"login-page", func() (int, http.Header, string) { return env.c.get("/login", nil) }},
		{"setup-page", func() (int, http.Header, string) { return env.c.get("/setup", nil) }},
		{"account-page", func() (int, http.Header, string) { return env.c.get("/account", nil) }},
		{"static-css", func() (int, http.Header, string) { return env.c.get("/static/static.css", nil) }},
		{"static-js", func() (int, http.Header, string) { return env.c.get("/static/app.js", nil) }},
		{"static-404", func() (int, http.Header, string) { return env.c.get("/static/nope.css", nil) }},
		{"404", func() (int, http.Header, string) { return env.c.get("/nowhere", nil) }},
		{"redirect", func() (int, http.Header, string) { return env.c.get("/login", nil) /* 303 */ }},
	}
	for _, rq := range routes {
		st, hdr, _ := rq.do()
		if got := hdr.Get("Content-Security-Policy"); got != CSPHeader {
			t.Errorf("%s (%d): CSP = %q, want the exact constant", rq.label, st, got)
		}
		if got := hdr.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s (%d): X-Frame-Options = %q", rq.label, st, got)
		}
		// same-origin, never no-referrer: under no-referrer a real browser
		// sends "Origin: null" on every form POST and nobody could log in.
		if got := hdr.Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s (%d): Referrer-Policy = %q, want same-origin", rq.label, st, got)
		}
		if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s (%d): X-Content-Type-Options = %q", rq.label, st, got)
		}
	}
	// Caching: no-store everywhere, max-age only for the two assets.
	for _, rq := range routes {
		_, hdr, _ := rq.do()
		cc := hdr.Get("Cache-Control")
		if strings.HasPrefix(rq.label, "static-css") || strings.HasPrefix(rq.label, "static-js") {
			if cc != "max-age=3600" {
				t.Errorf("%s: Cache-Control = %q, want max-age=3600", rq.label, cc)
			}
			continue
		}
		if !strings.Contains(cc, "no-store") {
			t.Errorf("%s: Cache-Control = %q, want no-store", rq.label, cc)
		}
	}
	// Content types of the two assets.
	if _, hdr, _ := env.c.get("/static/static.css", nil); !strings.HasPrefix(hdr.Get("Content-Type"), "text/css") {
		t.Errorf("static.css Content-Type: %q", hdr.Get("Content-Type"))
	}
	if _, hdr, _ := env.c.get("/static/app.js", nil); !strings.HasPrefix(hdr.Get("Content-Type"), "text/javascript") {
		t.Errorf("app.js Content-Type: %q", hdr.Get("Content-Type"))
	}
	// 403 and 429 pages carry the headers as well (they come from the
	// pipeline before the check runs).
	st, hdr, _ := env.c.post("/account/password", nil, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusForbidden {
		t.Fatalf("POST without CSRF: %d", st)
	}
	if hdr.Get("Content-Security-Policy") != CSPHeader || !strings.Contains(hdr.Get("Cache-Control"), "no-store") {
		t.Error("the 403 page misses the security headers")
	}
}

// --- Test 3: no inline script, no style=, no on*= ---------------------------

// inlineEvent is the attribute shape of an event handler (onclick=, onerror=
// and friends) in rendered output.
var inlineEvent = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)

func TestNoInlineScriptOrStyle(t *testing.T) {
	// 1. Raw template sources: no <script> without src, no style=.
	err := fs.WalkDir(templatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(templatesFS, p)
		if err != nil {
			return err
		}
		s := string(raw)
		if strings.Contains(s, ` style="`) {
			t.Errorf("%s: contains style=", p)
		}
		if strings.Contains(s, "javascript:") {
			t.Errorf("%s: contains javascript: URL", p)
		}
		for idx := 0; idx < len(s); {
			start := strings.Index(s[idx:], "<script")
			if start < 0 {
				break
			}
			start += idx
			end := strings.Index(s[start:], ">")
			if end < 0 {
				t.Errorf("%s: unterminated script tag", p)
				break
			}
			tag := s[start : start+end]
			if !strings.Contains(tag, "src=") {
				t.Errorf("%s: <script> without src: %q", p, tag)
			}
			idx = start + end
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. The rendered output of a full render: parse every template set,
	// render it and grep for style= and on*=.
	env := newTestEnv(t, nil)
	const demoTmpl = `{{define "page-title"}}Demo{{end}}
{{define "content"}}<p class="demo">{{.Data.Text}}</p>
<table><tr><td class="cell">{{.Data.Text}}</td></tr></table>
<p data-poll="/x" data-poll-text="state">warten</p>{{end}}`
	if err := env.srv.setTemplate("demo.html", demoTmpl); err != nil {
		t.Fatal(err)
	}
	env.start()
	seedAccount(env.t, env.st)
	if st := env.c.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("login: %d", st)
	}

	type rendered struct {
		label, body string
	}
	var outs []rendered
	c2 := newTestClient(t, env.base) // a logged-out client for the public pages
	outs = append(outs,
		rendered{"demo-page", func() string { _, _, b := env.c.get("/demo", nil); return b }()},
		rendered{"account-page", func() string { _, _, b := env.c.get("/account", nil); return b }()},
		rendered{"login-page", func() string { _, _, b := c2.get("/login", nil); return b }()},
		rendered{"setup-page", func() string { _, _, b := c2.get("/setup", nil); return b }()},
		rendered{"error-404", func() string { _, _, b := env.c.get("/nowhere", nil); return b }()},
	)
	for _, o := range outs {
		if strings.Contains(o.body, ` style="`) {
			t.Errorf("%s: rendered output contains style=", o.label)
		}
		if inlineEvent.MatchString(o.body) {
			t.Errorf("%s: rendered output contains an event handler attribute: %q", o.label, inlineEvent.FindString(o.body))
		}
		// The only script is the shared app.js from this origin. Its URL may
		// carry the ?v= version of the asset — hence no closing quote in
		// the needle; an inline or foreign script still does not match.
		if strings.Contains(o.body, "<script") && !strings.Contains(o.body, `<script src="/static/app.js`) {
			t.Errorf("%s: rendered output contains a script without the app.js src", o.label)
		}
	}
	// The poll contract lives in the single script file — and it never
	// injects markup from data.
	js, err := fs.ReadFile(assetsFS, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	sjs := string(js)
	if !strings.Contains(sjs, "textContent") || strings.Contains(sjs, "innerHTML") || strings.Contains(sjs, "document.write") {
		t.Error("app.js must set textContent only (never HTML)")
	}
}

// --- Test 4a: the lockout is live over HTTP ---------------------------------

func TestLoginLockoutLive(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)

	for i := 0; i < LockoutFailures; i++ {
		st, _ := env.c.login2("operator", "wrong password indeed")
		if st != http.StatusOK {
			t.Fatalf("wrong login %d: %d", i+1, st)
		}
	}
	// The 6th attempt with the CORRECT password is refused with the same
	// generic message (200, no redirect, nothing enumerable).
	st, body := env.c.login2("operator", testPassword)
	if st != http.StatusOK {
		t.Fatalf("locked login: %d", st)
	}
	if !strings.Contains(body, "Anmeldung fehlgeschlagen") {
		t.Errorf("the locked login does not show the generic message: %s", body)
	}
	if env.c.sessionID() != "" {
		t.Error("the locked login created a session cookie")
	}
	// After the lock window the correct password works again.
	*env.clock = env.clock.Add(LockoutDuration)
	if st := env.c.login("operator", testPassword); st != http.StatusSeeOther {
		t.Fatalf("after the lock window: %d", st)
	}
}

// --- Test 4b: per-IP limit of 10/min, checked BEFORE any password hash ------

func TestPerIPLoginLimitBeforeHash(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)

	// Saturate the argon2id gate: every verification would fail with
	// ErrBusy (rendered as the generic message). A 429 therefore proves
	// that the per-IP check ran before any hash.
	old := gateTimeout
	gateTimeout = 20 * time.Millisecond
	t.Cleanup(func() { gateTimeout = old })
	r1, ok := hashGate.acquire(time.Second)
	if !ok {
		t.Fatal("acquire 1 failed")
	}
	r2, ok := hashGate.acquire(time.Second)
	if !ok {
		r1()
		t.Fatal("acquire 2 failed")
	}
	defer r1()
	defer r2()

	for i := 0; i < loginIPLimit; i++ {
		st, _ := env.c.login2("operator", "wrong password indeed")
		if st != http.StatusOK {
			t.Fatalf("attempt %d: %d, want 200 (generic message)", i+1, st)
		}
	}
	// The 11th attempt from the same address: 429 before any hash.
	st, body := env.c.login2("operator", testPassword)
	if st != http.StatusTooManyRequests {
		t.Fatalf("attempt %d: %d, want 429", loginIPLimit+1, st)
	}
	if strings.Contains(body, "Anmeldung fehlgeschlagen") {
		t.Error("the 429 page must be plain, not the login form message")
	}

	// A different source address is unaffected (and, with the gate now
	// released, hashes normally: the answer is the generic message of a
	// wrong password, not 429).
	st, _, _ = env.c.get("/login", map[string][]string{"X-Real-IP": {"10.9.8.7"}})
	if st != http.StatusOK {
		t.Fatalf("GET /login for the other address: %d", st)
	}
	form := url.Values{"username": {"operator"}, "password": {"wrong password indeed"}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieLogin])}}
	st, _, _ = env.c.post("/login", form, map[string][]string{"Origin": {testOrigin}, "X-Real-IP": {"10.9.8.7"}})
	if st == http.StatusTooManyRequests {
		t.Fatal("the other source address was limited as well")
	}
}

// --- Body cap and source address -------------------------------------------

func TestBodyCapRejectsOversizedForms(t *testing.T) {
	env := newTestEnv(t, nil).start()
	seedAccount(env.t, env.st)
	env.c.get("/login", nil)
	form := url.Values{"username": {strings.Repeat("a", maxBodyBytes+1024)}, "password": {"x"}, "_csrf": {csrfTokenOf(env.c.cookies[csrfCookieLogin])}}
	st, _, _ := env.c.post("/login", form, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusBadRequest {
		t.Fatalf("oversized body: %d, want 400", st)
	}
}

func TestSourceAddressGuards(t *testing.T) {
	env := newTestEnv(t, nil).start()
	// Two X-Real-IP values → 400.
	st, _, _ := env.c.get("/login", map[string][]string{"X-Real-IP": {"10.0.0.1", "10.0.0.2"}})
	if st != http.StatusBadRequest {
		t.Fatalf("two X-Real-IP values: %d, want 400", st)
	}
	// A folded value is equally refused.
	st, _, _ = env.c.get("/login", map[string][]string{"X-Real-IP": {"10.0.0.1, 10.0.0.2"}})
	if st != http.StatusBadRequest {
		t.Fatalf("folded X-Real-IP: %d, want 400", st)
	}
	// A single value passes (it is what Caddy stamps).
	st, _, _ = env.c.get("/login", map[string][]string{"X-Real-IP": {"10.0.0.1"}})
	if st != http.StatusOK {
		t.Fatalf("single X-Real-IP: %d", st)
	}
}

// TestOriginNullIsForeignAndRefererFallbackEverywhere: the two facts of the
// operator report of 2026-12-23. A page under Referrer-Policy: no-referrer
// makes a browser send "Origin: null" on form posts — that must be refused
// (it is also what a sandboxed frame sends). A browser that sends no Origin
// at all is accepted with a Referer of exactly this origin on EVERY
// state-changing endpoint (not only login/setup/logout).
func TestOriginNullIsForeignAndRefererFallbackEverywhere(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	csrf := env.c.sessionCSRF()
	form := url.Values{"old_password": {testPassword}, "new_password": {"a new valid passphrase"}}
	// Origin: null — login and an authenticated action.
	st, _, _ := env.c.post("/account/password", withCSRF(form, csrf), map[string][]string{"Origin": {"null"}})
	if st != http.StatusForbidden {
		t.Fatalf("Origin: null on an action: %d, want 403", st)
	}
	c2 := newTestClient(t, env.base)
	c2.get("/login", nil)
	lform := url.Values{"username": {"operator"}, "password": {testPassword}, "_csrf": {csrfTokenOf(c2.cookies[csrfCookieLogin])}}
	if st, _, _ := c2.post("/login", lform, map[string][]string{"Origin": {"null"}}); st != http.StatusForbidden {
		t.Fatalf("Origin: null on login: %d, want 403", st)
	}
	// No Origin, exact same-origin Referer — accepted on an authenticated
	// action; the token check still runs.
	st, _, _ = env.c.post("/account/password", withCSRF(form, csrf), map[string][]string{"Referer": {testOrigin + "/account"}})
	if st != http.StatusSeeOther {
		t.Fatalf("same-origin Referer without Origin on an action: %d, want 303", st)
	}
	// ... but never without the CSRF token.
	st, _, _ = env.c.post("/account/logout-all", url.Values{}, map[string][]string{"Referer": {testOrigin + "/account"}})
	if st != http.StatusForbidden {
		t.Fatalf("Referer fallback without a token: %d, want 403", st)
	}
	// A foreign Referer stays refused.
	st, _, _ = env.c.post("/account/logout-all", withCSRF(url.Values{}, csrf), map[string][]string{"Referer": {"https://evil.example/account"}})
	if st != http.StatusForbidden {
		t.Fatalf("foreign Referer: %d, want 403", st)
	}
}
