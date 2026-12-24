package dashboard

// The fixes of the audit around the forms: the pasted host line (it carries
// the operator token) is never preserved, the three forms of the tokens page
// share no key, the hosts page tells a failing API from a host manager that
// is not wired, the host switcher marks the current entry like the sidebar
// and the audit filter says that the action is a prefix match.

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestFixHostLineIsNeverPreserved: the pasted host line carries the
// operator token — like every other secret it is never preserved (form.go).
func TestFixHostLineIsNeverPreserved(t *testing.T) {
	if !formFieldSkip("line") {
		t.Error("the host line must never be preserved")
	}
	env, _ := newFixEnv(t, nil)
	const token = "operator-token-marker-4711"
	line := "aiploy-host: domain=edge.example.net api=https://api.edge.example.net fingerprint=sha256:" +
		strings.Repeat("ab", 32) + " operator=" + token

	// The attach fails (the API refuses the unknown host) — the failed
	// submission is the case that preserves the typed values.
	st, _, _ := fixPostFrom(env, "/hosts", "/hosts/attach",
		url.Values{"line": {line}, "name": {"edge"}})
	if st != http.StatusSeeOther {
		t.Fatalf("attach: %d", st)
	}
	// The preserved values of the session carry no line at all.
	env.srv.forms.mu.Lock()
	entry, ok := env.srv.forms.items[env.c.sessionID()]
	env.srv.forms.mu.Unlock()
	if !ok {
		t.Fatal("the failed submission preserved nothing")
	}
	if _, ok := entry.Values["line"]; ok {
		t.Error("the host line was preserved")
	}
	for name, value := range entry.Values {
		if strings.Contains(value, token) {
			t.Errorf("the operator token was preserved in %q", name)
		}
	}
	// The page shows the token nowhere.
	_, _, body := env.c.get("/hosts", nil)
	if strings.Contains(body, token) {
		t.Error("the operator token is on the hosts page")
	}
}

// fixInputRE reads the value of the input with the given id.
func fixInputRE(id string) *regexp.Regexp {
	return regexp.MustCompile(`id="` + id + `"[^>]*value="([^"]*)"`)
}

// TestFixTokenFormsShareNoKey: the three forms of the tokens page carry a
// key per form — a failed submission refills only its own form.
func TestFixTokenFormsShareNoKey(t *testing.T) {
	env, _ := newFixEnv(t, func(f *fixAPI) {
		f.set(http.MethodGet, "/v1/tokens", 200,
			`{"tokens":[{"id":"tok_abc123","name":"dashboard","role":"operator","scope_project":"","revoked_at":""}]}`)
		f.set(http.MethodGet, "/v1/health", 200, `{"mtls":{"mode":"required","client_ca_fingerprint":"sha256:x"}}`)
	})
	st, _, body := env.c.get("/hosts/local/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("the tokens page: %d %s", st, body)
	}
	// Every form has its own field names.
	for _, want := range []string{
		`name="token_name"`, `name="token_scope_project"`,
		`name="setup_name"`, `name="setup_scope_project"`, `name="setup_label"`, `name="setup_ttl_minutes"`,
		`name="enroll_label"`, `name="enroll_ttl_minutes"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the tokens page misses %q", want)
		}
	}
	// The old, shared keys are gone.
	for _, bad := range []string{`name="name"`, `name="scope_project"`, `name="label"`, `name="ttl_minutes"`} {
		if strings.Contains(body, bad) {
			t.Errorf("the tokens page still uses the shared key %q", bad)
		}
	}

	// The create form fails (the API refuses the token): only the create
	// form is refilled.
	st, _, _ = fixPostFrom(env, "/hosts/local/tokens", "/hosts/local/tokens/create",
		url.Values{"token_name": {"mein-token"}, "token_role": {"agent"}})
	if st != http.StatusSeeOther {
		t.Fatalf("create token: %d", st)
	}
	_, _, body = env.c.get("/hosts/local/tokens", nil)
	if got := fixInputRE("token-name").FindStringSubmatch(body); got == nil || got[1] != "mein-token" {
		t.Errorf("the create form was not refilled: %v", got)
	}
	if got := fixInputRE("setup-name").FindStringSubmatch(body); got == nil || got[1] != "" {
		t.Errorf("the setup form was refilled by the create form: %v", got)
	}
	if got := fixInputRE("enroll-label").FindStringSubmatch(body); got == nil || got[1] != "" {
		t.Errorf("the enrollment form was refilled by the create form: %v", got)
	}

	// The setup form fails (an invalid TTL): only the setup form is
	// refilled.
	st, _, _ = fixPostFrom(env, "/hosts/local/tokens", "/hosts/local/tokens/setup",
		url.Values{"setup_name": {"mein-agent"}, "setup_label": {"mein-label"}, "setup_ttl_minutes": {"keine-zahl"}})
	if st != http.StatusSeeOther {
		t.Fatalf("agent setup: %d", st)
	}
	_, _, body = env.c.get("/hosts/local/tokens", nil)
	if got := fixInputRE("setup-name").FindStringSubmatch(body); got == nil || got[1] != "mein-agent" {
		t.Errorf("the setup form was not refilled: %v", got)
	}
	if got := fixInputRE("setup-label").FindStringSubmatch(body); got == nil || got[1] != "mein-label" {
		t.Errorf("the label of the setup form was not refilled: %v", got)
	}
	if got := fixInputRE("token-name").FindStringSubmatch(body); got == nil || got[1] != "" {
		t.Errorf("the create form was refilled by the setup form: %v", got)
	}
	if got := fixInputRE("enroll-label").FindStringSubmatch(body); got == nil || got[1] != "" {
		t.Errorf("the enrollment form was refilled by the setup form: %v", got)
	}
}

// TestFixHostsPageDistinguishesTheErrors: only the API's own "the host
// manager is not wired" answers the note about the host manager — every
// other error shows its mapped message.
func TestFixHostsPageDistinguishesTheErrors(t *testing.T) {
	env, fake := newFixEnv(t, nil)
	fake.set(http.MethodGet, "/v1/hosts", 500,
		`{"error":{"code":"internal","message":"the host manager is not wired","hint":""}}`)
	st, _, body := env.c.get("/hosts", nil)
	if st != http.StatusOK {
		t.Fatalf("the hosts page: %d %s", st, body)
	}
	if !strings.Contains(body, "Die Host-Verwaltung ist auf diesem Host nicht aktiv") {
		t.Errorf("the note about the missing host manager is missing: %s", body)
	}

	// Another error is not a missing host manager: the page shows the
	// mapped error message.
	fake.set(http.MethodGet, "/v1/hosts", 500,
		`{"error":{"code":"internal","message":"the database is locked","hint":""}}`)
	st, _, body = env.c.get("/hosts", nil)
	if st != http.StatusOK {
		t.Fatalf("the hosts page: %d %s", st, body)
	}
	if strings.Contains(body, "Die Host-Verwaltung ist auf diesem Host nicht aktiv") {
		t.Errorf("the page claims a missing host manager for another error: %s", body)
	}
	if !strings.Contains(body, "internal — Interner Fehler.") {
		t.Errorf("the page shows no mapped error message: %s", body)
	}
}

// TestFixHostSwitcherMarksTheCurrentPage: the host switcher uses
// aria-current="page" like the sidebar (spec 07 §3).
func TestFixHostSwitcherMarksTheCurrentPage(t *testing.T) {
	env, _ := newFixEnv(t, nil)
	env.srv.hosts = newFixHosts()
	st, _, body := env.c.get("/account", nil)
	if st != http.StatusOK {
		t.Fatalf("the account page: %d %s", st, body)
	}
	if !strings.Contains(body, `aria-current="page"`) {
		t.Error("the navigation marks no current entry")
	}
	if strings.Contains(body, `aria-current="true"`) {
		t.Errorf("the navigation still uses aria-current=\"true\": %s", body)
	}
}

// TestFixAuditFilterLabelSaysThePrefix: the action filter is a prefix match
// (spec 07 §4.5) — the label says so.
func TestFixAuditFilterLabelSaysThePrefix(t *testing.T) {
	env, _ := newFixEnv(t, nil)
	st, _, body := env.c.get("/hosts/local/audit", nil)
	if st != http.StatusOK {
		t.Fatalf("the audit page: %d %s", st, body)
	}
	if !strings.Contains(body, "Action (Präfix)") {
		t.Errorf("the audit filter does not say that the action is a prefix: %s", body)
	}
	if strings.Contains(body, "Action (exakt)") {
		t.Errorf("the audit filter still promises an exact match: %s", body)
	}
}
