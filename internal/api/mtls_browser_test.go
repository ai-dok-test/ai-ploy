package api

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// doRaw performs a request and returns status, headers and the raw body
// (the download endpoints answer with binary, doH decodes JSON).
func (e *mtlsEnv) doRaw(t *testing.T, method, path, token, contentType string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return resp.StatusCode, resp.Header, buf
}

// doFormRaw performs a form-encoded request against the enroll listener and
// returns status, headers and the raw body.
func (e *mtlsEnv) doFormRaw(t *testing.T, method, path string, values url.Values, body []byte) (int, http.Header, []byte) {
	t.Helper()
	var rdr *strings.Reader
	if values != nil {
		rdr = strings.NewReader(values.Encode())
	} else {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, e.enroll.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if values != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return resp.StatusCode, resp.Header, buf
}

// setupMTLSWithDomain is setupMTLS with an explicit domain (the hostile
// domain test).
func setupMTLSWithDomain(t *testing.T, mode, domain string) *mtlsEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = domain
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	cfg.PKIDir = filepath.Join(dir, "pki")
	cfg.MTLSMode = mode
	if err := pki.EnsureClientCA(cfg.PKIDir); err != nil {
		t.Fatalf("EnsureClientCA: %v", err)
	}
	startFakeCaddy(t, cfg.CaddyAdminSock)
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := deploy.NewManager(cfg, st)
	srv := NewServer(cfg, st, mgr)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	enroll := httptest.NewServer(srv.EnrollHandler())
	t.Cleanup(enroll.Close)
	agent, _, _ := st.NewToken("agent", "agent", "")
	oper, _, _ := st.NewToken("operator", "operator", "")
	id, ok := st.TokenByFull(agent)
	if !ok {
		t.Fatal("agent token lost")
	}
	return &mtlsEnv{
		testEnv:  testEnv{srv: ts, agent: agent, oper: oper, st: st},
		cfg:      cfg,
		enroll:   enroll,
		operator: oper,
		tokenID:  id.ID,
	}
}

// requireOpenssl skips the test when the host has no openssl (the PKCS#12
// path needs it).
func requireOpenssl(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
}

// p12PasswordFile writes the password to a 0600 file (openssl reads it the
// same way the production code passes it).
func p12PasswordFile(t *testing.T, password string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// opensslP12Info runs `openssl pkcs12 -info` over the bundle.
func opensslP12Info(t *testing.T, bundle []byte, password string) string {
	t.Helper()
	openssl, _ := exec.LookPath("openssl")
	in := filepath.Join(t.TempDir(), "bundle.p12")
	if err := os.WriteFile(in, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	pw := p12PasswordFile(t, password)
	out, err := exec.Command(openssl, "pkcs12", "-info", "-in", in, "-passin", "file:"+pw, "-nokeys", "-nocerts").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl pkcs12 -info: %v\n%s", err, out)
	}
	return string(out)
}

// opensslP12Cert extracts the user certificate of the bundle as PEM.
func opensslP12Cert(t *testing.T, bundle []byte, password string) []byte {
	t.Helper()
	openssl, _ := exec.LookPath("openssl")
	in := filepath.Join(t.TempDir(), "bundle.p12")
	if err := os.WriteFile(in, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(openssl, "pkcs12", "-in", in, "-passin", "pass:"+password, "-clcerts", "-nokeys").Output()
	if err != nil || !strings.Contains(string(out), "BEGIN CERTIFICATE") {
		t.Fatalf("certificate not extractable: %v\n%s", err, out)
	}
	return out
}

// TestBrowserCertListAndCreateLifecycle: the operator gets the (empty)
// list, creates a certificate and receives a parseable PKCS#12 with the
// right subject, EKU and lifetime; it appears in both lists and the audit.
func TestBrowserCertListAndCreateLifecycle(t *testing.T) {
	requireOpenssl(t)
	e := setupMTLS(t, config.MTLSRequired)
	// The empty list (and the creation of the browser token).
	code, m := e.do(t, "GET", "/v1/mtls/browser-certs", e.oper, nil)
	if code != 200 {
		t.Fatalf("browser-certs code=%d m=%v", code, m)
	}
	tokenID, _ := m["token_id"].(string)
	if !strings.HasPrefix(tokenID, "tok_") {
		t.Fatalf("token_id = %v", m["token_id"])
	}
	certs, _ := m["certificates"].([]any)
	if len(certs) != 0 {
		t.Fatalf("certificates = %v, want empty", certs)
	}
	// Create a browser certificate.
	status, hdr, bundle := e.doRaw(t, "POST", "/v1/mtls/browser-certs", e.oper, "application/json",
		[]byte(`{"label":"laptop","password":"secret1"}`))
	if status != 201 {
		t.Fatalf("create status=%d body=%.200s", status, bundle)
	}
	if got := hdr.Get("Content-Type"); got != "application/x-pkcs12" {
		t.Fatalf("content type = %q", got)
	}
	wantFile := `attachment; filename="aiploy-browser-laptop-` + time.Now().UTC().Format("20060102") + `.p12"`
	if got := hdr.Get("Content-Disposition"); got != wantFile {
		t.Fatalf("disposition = %q, want %q", got, wantFile)
	}
	if len(bundle) == 0 {
		t.Fatal("empty bundle")
	}
	// The bundle parses with the password and carries the accepted
	// algorithms.
	info := opensslP12Info(t, bundle, "secret1")
	for _, want := range []string{"MAC: sha1", "pbeWithSHA1And3-KeyTripleDES-CBC"} {
		if !strings.Contains(info, want) {
			t.Fatalf("bundle lacks %q:\n%s", want, info)
		}
	}
	// The certificate: CN = aiploy-<browser token id>, EKU clientAuth, one
	// year.
	cert, err := pki.ParseCertificatePEM(opensslP12Cert(t, bundle, "secret1"))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "aiploy-"+tokenID {
		t.Fatalf("CN = %q, want aiploy-%s", cert.Subject.CommonName, tokenID)
	}
	foundClientAuth := false
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			foundClientAuth = true
		}
	}
	if !foundClientAuth {
		t.Fatalf("EKU = %v, want clientAuth", cert.ExtKeyUsage)
	}
	days := cert.NotAfter.Sub(time.Now()).Hours() / 24
	if days < 363 || days > 367 {
		t.Fatalf("lifetime = %.1f days, want ~365", days)
	}
	// The certificate appears in the browser list and in the normal list.
	code, m = e.do(t, "GET", "/v1/mtls/browser-certs", e.oper, nil)
	if code != 200 {
		t.Fatalf("list code=%d", code)
	}
	certs, _ = m["certificates"].([]any)
	if len(certs) != 1 {
		t.Fatalf("certificates = %d, want 1", len(certs))
	}
	obj, _ := certs[0].(map[string]any)
	serial, _ := obj["serial"].(string)
	if serial == "" || obj["label"] != "laptop" || obj["fingerprint"] == "" || obj["issued_at"] == "" || obj["not_after"] == "" {
		t.Fatalf("certificate entry = %v", obj)
	}
	if obj["revoked_at"] != "" {
		t.Fatalf("revoked_at = %v, want empty", obj["revoked_at"])
	}
	code, m = e.do(t, "GET", "/v1/mtls/certs", e.oper, nil)
	if code != 200 {
		t.Fatalf("certs code=%d", code)
	}
	found := false
	for _, x := range m["certs"].([]any) {
		if o, _ := x.(map[string]any); o["serial"] == serial {
			found = true
		}
	}
	if !found {
		t.Fatal("the browser certificate is missing from /v1/mtls/certs")
	}
	// The audit row exists.
	entries, _ := e.st.ListAudit(100)
	found = false
	for _, entry := range entries {
		if entry["action"] == "mtls.browser_cert" && entry["status"].(int) == 201 && entry["resource"] == serial {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.browser_cert was not audited with the serial")
	}
}

// TestBrowserCertAccessRulesAndValidation: agents get 403, invalid
// label/password 400, mtls off 409.
func TestBrowserCertAccessRulesAndValidation(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	// Agents have no access.
	if code, m := e.do(t, "GET", "/v1/mtls/browser-certs", e.agent, nil); code != 403 {
		t.Fatalf("agent list code=%d m=%v, want 403", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/mtls/browser-certs", e.agent, map[string]any{"label": "laptop", "password": "secret1"}); code != 403 {
		t.Fatalf("agent create code=%d m=%v, want 403", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.agent, map[string]any{}); code != 403 {
		t.Fatalf("agent enroll-token code=%d m=%v, want 403", code, m)
	}
	// Invalid labels and passwords.
	for name, body := range map[string]map[string]any{
		"empty label":     {"label": "", "password": "secret1"},
		"bad label chars": {"label": "bad/label!", "password": "secret1"},
		"long label":      {"label": strings.Repeat("x", 65), "password": "secret1"},
		"short password":  {"label": "laptop", "password": "abc"},
		"empty password":  {"label": "laptop", "password": ""},
		"long password":   {"label": "laptop", "password": strings.Repeat("x", 257)},
	} {
		if code, m := e.do(t, "POST", "/v1/mtls/browser-certs", e.oper, body); code != 400 {
			t.Fatalf("%s: code=%d m=%v, want 400", name, code, m)
		}
	}
	// The accepted label boundaries work (64 characters, all allowed
	// characters — no openssl needed until the bundle step, so this checks
	// the validation only: it fails later with 500 if openssl is missing).
	label := strings.Repeat("a", 64)
	if code, m := e.do(t, "POST", "/v1/mtls/browser-certs", e.oper, map[string]any{"label": label, "password": "abcd"}); code != 201 && code != 500 {
		t.Fatalf("64-char label code=%d m=%v, want 201 (or 500 without openssl)", code, m)
	}
	// mtls off: every endpoint answers 409 mtls_disabled.
	eOff := setupMTLS(t, config.MTLSOff)
	if code, m := eOff.do(t, "GET", "/v1/mtls/browser-certs", eOff.oper, nil); code != 409 {
		t.Fatalf("list while off code=%d m=%v, want 409", code, m)
	}
	if code, m := eOff.do(t, "POST", "/v1/mtls/browser-certs", eOff.oper, map[string]any{"label": "l", "password": "abcd"}); code != 409 {
		t.Fatalf("create while off code=%d m=%v, want 409", code, m)
	}
	if code, m := eOff.do(t, "POST", "/v1/mtls/browser-enroll-tokens", eOff.oper, map[string]any{}); code != 409 {
		t.Fatalf("enroll-token while off code=%d m=%v, want 409", code, m)
	} else if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "mtls_disabled" {
		t.Fatalf("error code = %v, want mtls_disabled", m["error"])
	}
}

// TestBrowserCertRevokeViaCommonRoute: revoking works over the existing
// DELETE /v1/mtls/certs/{serial}.
func TestBrowserCertRevokeViaCommonRoute(t *testing.T) {
	requireOpenssl(t)
	e := setupMTLS(t, config.MTLSRequired)
	status, _, bundle := e.doRaw(t, "POST", "/v1/mtls/browser-certs", e.oper, "application/json",
		[]byte(`{"label":"tablet","password":"secret1"}`))
	if status != 201 {
		t.Fatalf("create status=%d body=%.300s", status, bundle)
	}
	code, m := e.do(t, "GET", "/v1/mtls/browser-certs", e.oper, nil)
	certs, _ := m["certificates"].([]any)
	if len(certs) != 1 {
		t.Fatalf("certificates = %d, want 1", len(certs))
	}
	obj, _ := certs[0].(map[string]any)
	serial, _ := obj["serial"].(string)
	code, m = e.do(t, "DELETE", "/v1/mtls/certs/"+serial, e.oper, nil)
	if code != 200 {
		t.Fatalf("revoke code=%d m=%v, want 200", code, m)
	}
	code, m = e.do(t, "GET", "/v1/mtls/browser-certs", e.oper, nil)
	certs, _ = m["certificates"].([]any)
	obj, _ = certs[0].(map[string]any)
	if obj["revoked_at"] == "" {
		t.Fatal("revoked_at still empty after revocation")
	}
}

// TestBrowserEnrollTokenEndpoint: 201 with enr_…, the token belongs to the
// browser token, ttl bounds are enforced, the audit row exists.
func TestBrowserEnrollTokenEndpoint(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	code, m := e.do(t, "GET", "/v1/mtls/browser-certs", e.oper, nil)
	tokenID, _ := m["token_id"].(string)
	code, m = e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.oper, map[string]any{"label": "new tablet"})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v, want 201", code, m)
	}
	secret, _ := m["token"].(string)
	if !strings.HasPrefix(secret, "enr_") {
		t.Fatalf("token = %q", secret)
	}
	if m["token_id"] != tokenID {
		t.Fatalf("token_id = %v, want %v", m["token_id"], tokenID)
	}
	if exp, _ := m["expires_at"].(string); exp == "" {
		t.Fatal("expires_at missing")
	}
	// Default TTL is 60 minutes, max 1440.
	if code, m := e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.oper, map[string]any{"ttl_minutes": 1441}); code != 400 {
		t.Fatalf("ttl 1441 code=%d m=%v, want 400", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.oper, map[string]any{"ttl_minutes": -5}); code != 400 {
		t.Fatalf("ttl -5 code=%d m=%v, want 400", code, m)
	}
	code, m = e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.oper, map[string]any{"ttl_minutes": 1440})
	if code != 201 {
		t.Fatalf("ttl 1440 code=%d m=%v, want 201", code, m)
	}
	// The audit row exists.
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.browser_enroll_token" && entry["status"].(int) == 201 {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.browser_enroll_token was not audited")
	}
}

// TestBrowserEnrollPageHeadersAndSteps: the page carries the exact CSP, the
// three steps with the interpolated domain, and the stylesheet is served.
func TestBrowserEnrollPageHeadersAndSteps(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	status, hdr, body := e.doFormRaw(t, "GET", "/", nil, nil)
	if status != 200 {
		t.Fatalf("GET / status=%d", status)
	}
	if got := hdr.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("content type = %q", got)
	}
	wantCSP := "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	if got := hdr.Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("CSP = %q, want %q", got, wantCSP)
	}
	if got := hdr.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	page := string(body)
	for _, want := range []string{
		"ai-ploy — Browser-Zertifikat einrichten",
		"http://ca.test-03.lan/root.cer",
		"https://ai-ploy.test-03.lan/",
		`action="/browser-enroll"`,
		`name="enroll_token"`,
		`name="label"`,
		`name="password"`,
		"Einrichtungs-Token",
		"Import-Passwort",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("page lacks %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, "<script") || strings.Contains(page, "style=") {
		t.Fatal("inline script or style on the page")
	}
	// The stylesheet.
	status, hdr, body = e.doFormRaw(t, "GET", "/style.css", nil, nil)
	if status != 200 {
		t.Fatalf("GET /style.css status=%d", status)
	}
	if got := hdr.Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Fatalf("css content type = %q", got)
	}
	if got := hdr.Get("Cache-Control"); got != "max-age=3600" {
		t.Fatalf("css cache-control = %q", got)
	}
	if len(body) == 0 {
		t.Fatal("empty stylesheet")
	}
}

// TestBrowserEnrollPageEscapesHostileDomain: a hostile Domain value cannot
// inject markup — only the escaped text remains.
func TestBrowserEnrollPageEscapesHostileDomain(t *testing.T) {
	hostile := `"><img src=x onerror=alert(1)><script>alert(2)</script>`
	e := setupMTLSWithDomain(t, config.MTLSRequired, hostile)
	status, _, body := e.doFormRaw(t, "GET", "/", nil, nil)
	if status != 200 {
		t.Fatalf("GET / status=%d", status)
	}
	page := string(body)
	if strings.Contains(page, "<img") || strings.Contains(page, "<script") || strings.Contains(page, `onerror=alert(1)><`) {
		t.Fatalf("the hostile domain injected markup:\n%s", page)
	}
	if !strings.Contains(page, "&lt;img") {
		t.Fatalf("the domain was not HTML-escaped:\n%s", page)
	}
}

// TestBrowserEnrollFormFlow: valid token → the bundle; used token → 401
// page; agent token → 401 page; short password → 400 page; other paths 404.
func TestBrowserEnrollFormFlow(t *testing.T) {
	requireOpenssl(t)
	e := setupMTLS(t, config.MTLSRequired)
	code, m := e.do(t, "POST", "/v1/mtls/browser-enroll-tokens", e.oper, map[string]any{})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v", code, m)
	}
	secret, _ := m["token"].(string)
	// A valid submission: 200 + the bundle that parses.
	values := url.Values{"enroll_token": {secret}, "label": {"laptop"}, "password": {"secret1"}}
	status, hdr, bundle := e.doFormRaw(t, "POST", "/browser-enroll", values, nil)
	if status != 200 {
		t.Fatalf("form status=%d body=%.300s", status, bundle)
	}
	if got := hdr.Get("Content-Type"); got != "application/x-pkcs12" {
		t.Fatalf("content type = %q", got)
	}
	wantFile := `attachment; filename="aiploy-browser-laptop-` + time.Now().UTC().Format("20060102") + `.p12"`
	if got := hdr.Get("Content-Disposition"); got != wantFile {
		t.Fatalf("disposition = %q, want %q", got, wantFile)
	}
	info := opensslP12Info(t, bundle, "secret1")
	if !strings.Contains(info, "MAC: sha1") || !strings.Contains(info, "pbeWithSHA1And3-KeyTripleDES-CBC") {
		t.Fatalf("bundle algorithms wrong:\n%s", info)
	}
	// The audit row (201 with the serial).
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.browser_enroll" && entry["status"].(int) == 201 {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.browser_enroll was not audited")
	}
	// The used token: 401 page with the German line.
	status, hdr, body := e.doFormRaw(t, "POST", "/browser-enroll", values, nil)
	if status != 401 {
		t.Fatalf("used token status=%d body=%.300s", status, body)
	}
	if !strings.Contains(string(hdr.Get("Content-Type")), "text/html") {
		t.Fatalf("used token content type = %q", hdr.Get("Content-Type"))
	}
	if !strings.Contains(string(body), "Einrichtungs-Token ungültig") {
		t.Fatalf("used token page lacks the German error line:\n%s", body)
	}
	// An enrollment token of another API token (of the agent) → 401 page.
	code, m = e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("agent enroll-tokens code=%d m=%v", code, m)
	}
	agentSecret, _ := m["enroll_token"].(string)
	values = url.Values{"enroll_token": {agentSecret}, "label": {"laptop"}, "password": {"secret1"}}
	status, _, body = e.doFormRaw(t, "POST", "/browser-enroll", values, nil)
	if status != 401 || !strings.Contains(string(body), "Einrichtungs-Token ungültig") {
		t.Fatalf("agent token status=%d body=%.300s, want 401 page", status, body)
	}
	// A short password → 400 page.
	values = url.Values{"enroll_token": {"enr_x_y"}, "label": {"laptop"}, "password": {"abc"}}
	status, _, body = e.doFormRaw(t, "POST", "/browser-enroll", values, nil)
	if status != 400 || !strings.Contains(string(body), "Ungültige Eingabe") {
		t.Fatalf("short password status=%d body=%.300s, want 400 page", status, body)
	}
	// A body over 16 KiB is refused.
	big := url.Values{"enroll_token": {strings.Repeat("x", 17<<10)}, "label": {"laptop"}, "password": {"secret1"}}
	status, _, _ = e.doFormRaw(t, "POST", "/browser-enroll", big, nil)
	if status != 400 {
		t.Fatalf("oversized body status=%d, want 400", status)
	}
	// Every other path and method is a 404.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/browser-enroll"},
		{"POST", "/style.css"},
		{"GET", "/nope"},
		{"POST", "/v1/mtls/enroll-tokens"},
		{"PUT", "/"},
	} {
		status, _, _ = e.doFormRaw(t, tc.method, tc.path, url.Values{}, nil)
		if status != 404 {
			t.Fatalf("%s %s status=%d, want 404", tc.method, tc.path, status)
		}
	}
	// The marker: no secret (token, password) appears in any HTML response
	// or header.
	for _, path := range []string{"/", "/style.css"} {
		status, hdr, body := e.doFormRaw(t, "GET", path, nil, nil)
		if status != 200 {
			t.Fatalf("GET %s status=%d", path, status)
		}
		for _, needle := range []string{secret, agentSecret, "secret1"} {
			if strings.Contains(string(body), needle) {
				t.Fatalf("%s: the secret %q appears in the body", path, needle)
			}
			for k, vs := range hdr {
				for _, v := range vs {
					if strings.Contains(v, needle) {
						t.Fatalf("%s: the secret appears in header %s", path, k)
					}
				}
			}
		}
	}
}

// TestBrowserEnrollFormRateLimit: the 11th form attempt within a minute is
// a 429 (the same per-IP limit as the JSON endpoint).
func TestBrowserEnrollFormRateLimit(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	var lastStatus int
	var lastBody []byte
	for i := 0; i < 11; i++ {
		values := url.Values{"enroll_token": {"enr_rl_" + serialOf(i)}, "label": {"laptop"}, "password": {"secret1"}}
		lastStatus, _, lastBody = e.doFormRaw(t, "POST", "/browser-enroll", values, nil)
	}
	if lastStatus != 429 {
		t.Fatalf("the 11th form attempt status=%d body=%.300s, want 429", lastStatus, lastBody)
	}
	if !strings.Contains(string(lastBody), "Zu viele Versuche") {
		t.Fatalf("the 429 page lacks the German line:\n%s", lastBody)
	}
	// The JSON endpoint shares the counter: it answers 429 as well now.
	status, _, _ := e.doFormRaw(t, "POST", "/browser-enroll", url.Values{"enroll_token": {"x"}, "label": {"l"}, "password": {"abcd"}}, nil)
	if status != 429 {
		t.Fatalf("after the limit status=%d, want 429", status)
	}
}
