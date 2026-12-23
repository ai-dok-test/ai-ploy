package dashboard

// Tests of the browser certificate section of the mTLS page (OPS-14, spec 07
// §7.2, command-free browser setup): the page renders with and without
// browser certificates, the create action streams the API's PKCS#12 answer
// with its Content-Type and Content-Disposition and never stores or flashes
// the password, the enrollment token is shown exactly once (server-side
// one-shot), both actions enforce CSRF + Origin, other hosts' mTLS pages
// carry no browser forms, and the marker test keeps the password, the token
// and the bundle bytes out of responses and cookies.
//
// The API contract is answered by the canned fake: the real endpoints of
// internal/api are built in a parallel lane and are deliberately not needed
// here (the dashboard is a pure client of the API).

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// browserHealthOK is the canned GET /v1/health answer the mtls page reads
// the mode and the client CA fingerprint from.
var browserHealthOK = cannedAnswer{status: http.StatusOK, body: `{"mtls":{"mode":"required","client_ca_fingerprint":"ca:fe:01"}}` + "\n"}

// emptyClientCerts is the empty GET /v1/mtls/certs answer (the agent table).
const emptyClientCerts = `{"certs":[]}` + "\n"

// browserFakeP12 answers POST /v1/mtls/browser-certs: 201 with the exact
// headers the API contract pins.
func browserFakeP12(body string) cannedAnswer {
	return cannedAnswer{
		status: http.StatusCreated,
		body:   body,
		header: http.Header{
			"Content-Type":        {"application/x-pkcs12"},
			"Content-Disposition": {`attachment; filename="aiploy-browser-ops-laptop-20261223.p12"`},
		},
	}
}

// flashCookieValue decodes the flash cookie of a response (the level and the
// message, exactly as setFlash stored them).
func flashCookieValue(t *testing.T, hdr http.Header) string {
	t.Helper()
	for _, sc := range hdr.Values("Set-Cookie") {
		if !strings.HasPrefix(sc, flashCookie+"=") {
			continue
		}
		v := strings.SplitN(sc, "=", 2)[1]
		v = strings.Split(v, ";")[0]
		raw, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil {
			t.Fatalf("flash cookie: %v", err)
		}
		return string(raw)
	}
	return ""
}

// --- rendering ----------------------------------------------------------------

func TestMTLSPageRendersBrowserCertificates(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	e.api.set(http.MethodGet, "/v1/mtls/browser-certs", cannedAnswer{status: http.StatusOK, body: `{"token_id":"tok_browser","certificates":[` +
		`{"serial":"ff01","label":"ops-laptop","fingerprint":"cc:dd","issued_at":"2026-12-23T00:00:00Z","not_after":"2027-12-23T00:00:00Z","revoked_at":""},` +
		`{"serial":"ff02","label":"old-tablet","fingerprint":"ee:ff","issued_at":"2025-12-23T00:00:00Z","not_after":"2026-12-23T00:00:00Z","revoked_at":"2026-12-23T01:00:00Z"}]}` + "\n"})
	e.start()
	e.seedAndLogin()
	st, _, body := e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("mtls page: %d\n%s", st, body)
	}
	containsAll(t, "mtls page", body,
		"Browser-Zertifikat",
		"Browser-Zertifikat erstellen",
		`action="/hosts/local/mtls/browser-cert"`,
		`action="/hosts/local/mtls/browser-enroll-token"`,
		"Einrichtungs-Token für die Ersteinrichtung ausstellen",
		"http://ca.test.local/root.cer",
		"https://enroll.test.local/",
		"https://ai-ploy.test.local/",
		"Gerätename", "Import-Passwort",
		"ops-laptop", "ff01",
		"old-tablet", "widerrufen",
		"Client-Zertifikate",
		// The CLI stays mentioned in one sentence — for agent machines only.
		"aiploy mtls enroll",
	)
	assertNoStyleOrScript(t, "mtls page", body)
	if n := strings.Count(body, `action="/hosts/local/mtls/browser-cert"`); n != 1 {
		t.Errorf("the create form appears %d times, want once", n)
	}
	if n := strings.Count(body, `action="/hosts/local/mtls/browser-enroll-token"`); n != 1 {
		t.Errorf("the enroll-token form appears %d times, want once", n)
	}
}

func TestMTLSPageWithoutBrowserCertificates(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	e.api.set(http.MethodGet, "/v1/mtls/browser-certs", cannedAnswer{status: http.StatusOK, body: `{"token_id":"tok_browser","certificates":[]}` + "\n"})
	e.start()
	e.seedAndLogin()
	st, _, body := e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("mtls page (empty): %d\n%s", st, body)
	}
	containsAll(t, "mtls page (empty)", body,
		"Browser-Zertifikat erstellen",
		"Einrichtungs-Token für die Ersteinrichtung ausstellen",
		"Noch keine Browser-Zertifikate ausgestellt.",
	)
	if strings.Contains(body, "old-tablet") || strings.Contains(body, "ff01") {
		t.Error("the empty page renders certificate rows")
	}
}

func TestMTLSPageBrowserCertsAPIError(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	e.api.set(http.MethodGet, "/v1/mtls/browser-certs", cannedAnswer{status: http.StatusInternalServerError,
		body: `{"error":{"code":"internal","message":"kaputt","hint":""}}` + "\n"})
	e.start()
	e.seedAndLogin()
	st, _, body := e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("mtls page (api error): %d\n%s", st, body)
	}
	containsAll(t, "mtls page (api error)", body,
		"Browser-Zertifikat erstellen",
		"Interner Fehler in der Plattform-API.",
	)
	if strings.Contains(body, "Noch keine Browser-Zertifikate ausgestellt.") {
		t.Error("the error page also claims an empty list")
	}
}

// TestAttachedHostMTLSPageHasNoBrowserForms: the browser forms are local
// only — an attached host's page stays read-only and never calls
// /v1/mtls/browser-certs there.
func TestAttachedHostMTLSPageHasNoBrowserForms(t *testing.T) {
	fh := newFakeHostB()
	fh.set("GET", "/v1/health", fakeHostAnswer{status: 200, body: `{"mtls":{"mode":"required"}}`})
	fh.set("GET", "/v1/mtls/certs", fakeHostAnswer{status: 200, body: emptyClientCerts})
	e := newCannedEnvB(t, nil)
	e.srv.hosts = fh
	e.start()
	e.seedAndLogin()
	st, _, body := e.c.get("/hosts/edge-1/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("attached mtls page: %d\n%s", st, body)
	}
	if strings.Contains(body, "browser-cert") || strings.Contains(body, "browser-enroll-token") {
		t.Error("the attached host page carries a browser form")
	}
	containsAll(t, "attached mtls page", body,
		"Browser-Zertifikate werden nur auf dem lokalen Host",
		"Client-Zertifikate",
	)
	if n := fh.callsOf("browser-certs"); n != 0 {
		t.Errorf("the attached host answered %d browser-certs call(s)", n)
	}
	// The literal local routes never match another host id: with a valid
	// CSRF token the POST still lands nowhere (404, no dispatch).
	if st, _, _ := e.c.post("/hosts/edge-1/mtls/browser-cert", url.Values{"_csrf": {e.c.sessionCSRF()}},
		map[string][]string{"Origin": {testOrigin}}); st != http.StatusNotFound {
		t.Errorf("POST on an attached host id: %d, want 404", st)
	}
}

// --- create: the download -------------------------------------------------------

func TestBrowserCertCreateStreamsDownload(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	const p12Body = "\x30\x82\x03\x10fake-pkcs12-bytes-for-the-e2e-download"
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", browserFakeP12(p12Body))
	e.start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	st, hdr, body := e.c.post("/hosts/local/mtls/browser-cert", url.Values{
		"_csrf": {csrf}, "label": {"ops laptop"}, "password": {"t0p-secret-import-pw"},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusCreated {
		t.Fatalf("download: %d\n%s", st, body)
	}
	if got := hdr.Get("Content-Type"); got != "application/x-pkcs12" {
		t.Errorf("Content-Type: %q", got)
	}
	if got := hdr.Get("Content-Disposition"); got != `attachment; filename="aiploy-browser-ops-laptop-20261223.p12"` {
		t.Errorf("Content-Disposition: %q", got)
	}
	if body != p12Body {
		t.Errorf("the body is not the API's bundle")
	}
	if n := len(hdr.Values("Set-Cookie")); n != 0 {
		t.Errorf("the download set %d cookie(s), want none", n)
	}
	// Exactly one dispatch, carrying label and password (in-process only).
	n := 0
	for _, c := range e.api.recorded() {
		if c.Method == http.MethodPost && c.Path == "/v1/mtls/browser-certs" {
			n++
			if !strings.Contains(c.Body, `"label":"ops laptop"`) || !strings.Contains(c.Body, `"password":"t0p-secret-import-pw"`) {
				t.Errorf("the dispatch body misses the form fields: %s", c.Body)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d dispatch(es), want 1", n)
	}
}

// TestBrowserCertPasswordNeverRenderedOrFlashed: the password is used once
// for the API call and never lands in a flash message, a cookie, a one-shot
// entry or a later page.
func TestBrowserCertPasswordNeverRenderedOrFlashed(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	const p12Body = "opaque-pkcs12-bytes"
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", browserFakeP12(p12Body))
	e.start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	const pw = "geheim-marker-pw-7c31"

	// Too short: refused before the API, the flash carries no password.
	st, hdr, _ := e.c.post("/hosts/local/mtls/browser-cert", url.Values{
		"_csrf": {csrf}, "label": {"laptop"}, "password": {"abc"},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/mtls" {
		t.Fatalf("short password: %d %q", st, hdr.Get("Location"))
	}
	if fv := flashCookieValue(t, hdr); strings.Contains(fv, "abc") {
		t.Errorf("the flash echoes the refused password: %s", fv)
	}
	if n := len(e.api.recorded()); n != 0 {
		t.Errorf("the refused form dispatched %d API call(s)", n)
	}

	// The API refuses the label: the redirect flashes the API text only.
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", cannedAnswer{status: http.StatusBadRequest,
		body: `{"error":{"code":"invalid_label","message":"bad label","hint":""}}` + "\n"})
	st, hdr, _ = e.c.post("/hosts/local/mtls/browser-cert", url.Values{
		"_csrf": {csrf}, "label": {"bad/label"}, "password": {pw},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("api error: %d", st)
	}
	if fv := flashCookieValue(t, hdr); fv == "" || strings.Contains(fv, pw) || strings.Contains(fv, p12Body) {
		t.Errorf("the failure flash carries the password or the bundle: %q", fv)
	}

	// Success: the download carries no password anywhere, and nothing is
	// stored server-side (no one-shot, no flash).
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", browserFakeP12(p12Body))
	var body string
	st, hdr, body = e.c.post("/hosts/local/mtls/browser-cert", url.Values{
		"_csrf": {csrf}, "label": {"laptop"}, "password": {pw},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusCreated {
		t.Fatalf("download: %d %s", st, body)
	}
	checkMarkerFree(t, "download", hdr, body, []string{pw}, "")
	if n := len(e.srv.oneShots.items); n != 0 {
		t.Errorf("the create left %d one-shot entr(y/ies) behind", n)
	}

	// Later pages never carry the password.
	for _, p := range []string{"/hosts/local/mtls", "/account", "/hosts/local/tokens"} {
		st, hdr, body := e.c.get(p, nil)
		if st != http.StatusOK {
			t.Fatalf("%s: %d", p, st)
		}
		checkMarkerFree(t, p, hdr, body, []string{pw, p12Body}, "")
	}
}

// --- enrollment token: shown exactly once ---------------------------------------

func TestBrowserEnrollTokenShownExactlyOnce(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	const tok = "enr_a1b2c3d4e5f6_00112233445566778899aabbccddeeff0011223"
	e.api.set(http.MethodPost, "/v1/mtls/browser-enroll-tokens", cannedAnswer{status: http.StatusCreated,
		body: `{"token":"` + tok + `","expires_at":"2026-12-23T18:00:00Z","token_id":"tok_browser"}` + "\n"})
	e.start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	// An invalid TTL is refused before the API (at most 1440 minutes).
	st, hdr, _ := e.c.post("/hosts/local/mtls/browser-enroll-token", url.Values{
		"_csrf": {csrf}, "ttl_minutes": {"2000"},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("invalid ttl: %d", st)
	}
	if n := e.api.callsOf("POST", "/v1/mtls/browser-enroll-tokens"); n != 0 {
		t.Errorf("the invalid ttl dispatched %d call(s)", n)
	}

	st, hdr, _ = e.c.post("/hosts/local/mtls/browser-enroll-token", url.Values{
		"_csrf": {csrf}, "ttl_minutes": {"60"},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/mtls" {
		t.Fatalf("mint: %d %q", st, hdr.Get("Location"))
	}
	// The token never travels in a cookie.
	for _, sc := range hdr.Values("Set-Cookie") {
		if strings.Contains(sc, tok) {
			t.Errorf("the token is in a cookie: %s", sc)
		}
	}
	// Shown exactly once, on the redirect target, next to the enroll link.
	st, _, body := e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("mtls page: %d", st)
	}
	if n := strings.Count(body, tok); n != 1 {
		t.Errorf("the token appears %d times, want exactly once", n)
	}
	containsAll(t, "mtls page", body, "Einrichtungs-Token (Browser-Ersteinrichtung)", "https://enroll.test.local/")
	// The dispatch carried the default TTL.
	found := false
	for _, c := range e.api.recorded() {
		if c.Method == http.MethodPost && c.Path == "/v1/mtls/browser-enroll-tokens" && strings.Contains(c.Body, `"ttl_minutes":60`) {
			found = true
		}
	}
	if !found {
		t.Error("the dispatch did not carry the 60 minute default")
	}
	// Never again: the one-shot is consumed by the first render.
	st, _, body = e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK || strings.Contains(body, tok) {
		t.Error("the token survived a second render")
	}
}

// --- CSRF and method -------------------------------------------------------------

func TestBrowserActionsEnforceCSRFAndOrigin(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", browserFakeP12("opaque"))
	e.api.set(http.MethodPost, "/v1/mtls/browser-enroll-tokens", cannedAnswer{status: http.StatusCreated,
		body: `{"token":"enr_x","expires_at":"2026-12-23T18:00:00Z","token_id":"tok_browser"}` + "\n"})
	e.start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()
	for _, route := range []string{"/hosts/local/mtls/browser-cert", "/hosts/local/mtls/browser-enroll-token"} {
		form := url.Values{"_csrf": {csrf}, "label": {"laptop"}, "password": {"valid-password-1"}}
		noToken := url.Values{"label": {form.Get("label")}, "password": {form.Get("password")}}
		if st, _, _ := e.c.post(route, noToken, map[string][]string{"Origin": {testOrigin}}); st != http.StatusForbidden {
			t.Errorf("%s without CSRF token: %d, want 403", route, st)
		}
		if st, _, _ := e.c.post(route, form, map[string][]string{"Origin": {"https://evil.example"}}); st != http.StatusForbidden {
			t.Errorf("%s with a foreign Origin: %d, want 403", route, st)
		}
		if st, _, _ := e.c.get(route, nil); st != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d, want 405", route, st)
		}
	}
	if n := e.api.callsOf("POST", "/v1/mtls/browser-certs") + e.api.callsOf("POST", "/v1/mtls/browser-enroll-tokens"); n != 0 {
		t.Errorf("the refused requests dispatched %d API call(s)", n)
	}
}

// --- marker test ------------------------------------------------------------------

// TestBrowserCertSecretsNeverLeak: the password never appears in any
// response or cookie, the enrollment token only in its one one-shot render,
// the bundle bytes only in the download itself.
func TestBrowserCertSecretsNeverLeak(t *testing.T) {
	e := newCannedEnvB(t, nil)
	e.api.set(http.MethodGet, "/v1/health", browserHealthOK)
	e.api.set(http.MethodGet, "/v1/mtls/certs", cannedAnswer{status: http.StatusOK, body: emptyClientCerts})
	const p12Body = "q83hfksl29-pkcs12-opaque-bytes-not-a-secret"
	const pw = "pw-marker-7c31-topsecret"
	const tok = "enr_tokmarker_c0ffee0011223344556677889900aabbccddeeff0011"
	e.api.set(http.MethodPost, "/v1/mtls/browser-certs", browserFakeP12(p12Body))
	e.api.set(http.MethodPost, "/v1/mtls/browser-enroll-tokens", cannedAnswer{status: http.StatusCreated,
		body: `{"token":"` + tok + `","expires_at":"2026-12-23T18:00:00Z","token_id":"tok_browser"}` + "\n"})
	e.start()
	e.seedAndLogin()
	csrf := e.c.sessionCSRF()

	st, hdr, body := e.c.post("/hosts/local/mtls/browser-cert", url.Values{
		"_csrf": {csrf}, "label": {"laptop"}, "password": {pw},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusCreated || body != p12Body {
		t.Fatalf("download: %d %q", st, body)
	}
	checkMarkerFree(t, "download headers", hdr, "", []string{pw, tok, p12Body}, "")

	st, hdr, _ = e.c.post("/hosts/local/mtls/browser-enroll-token", url.Values{
		"_csrf": {csrf}, "ttl_minutes": {"60"},
	}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther {
		t.Fatalf("mint: %d", st)
	}
	checkMarkerFree(t, "enroll redirect", hdr, "", []string{pw, tok, p12Body}, "")

	// The one-shot page shows the token exactly once and never the password
	// or the bundle.
	st, _, body = e.c.get("/hosts/local/mtls", nil)
	if st != http.StatusOK {
		t.Fatalf("mtls page: %d", st)
	}
	checkMarkerFree(t, "mtls page", nil, body, []string{pw, p12Body}, "")
	if n := strings.Count(body, tok); n != 1 {
		t.Errorf("the token appears %d times on its one-shot page", n)
	}
	// Every later page and every cookie: no secret at all.
	for _, p := range []string{"/hosts/local/mtls", "/account", "/hosts/local/tokens", "/hosts/local/audit"} {
		st, hdr, body := e.c.get(p, nil)
		if st != http.StatusOK {
			t.Fatalf("%s: %d", p, st)
		}
		checkMarkerFree(t, p, hdr, body, []string{pw, tok, p12Body}, "")
	}
}
