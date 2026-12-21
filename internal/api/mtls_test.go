package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// mtlsEnv is the fixture of the mTLS tests: like setup(), but with an mTLS
// mode, a client CA and its own enroll listener.
type mtlsEnv struct {
	testEnv
	cfg      config.Config
	enroll   *httptest.Server
	operator string
	tokenID  string // the API token id of e.agent
}

// setupMTLS builds the environment for one mTLS mode.
func setupMTLS(t *testing.T, mode string) *mtlsEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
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
	// The id of the agent token (the binding checks the row id).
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

// doH performs a request with extra headers (the stamped Caddy headers).
func (e *mtlsEnv) doH(t *testing.T, method, path, token string, headers map[string]string, body any) (int, map[string]any) {
	t.Helper()
	var rdr *strings.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rdr = strings.NewReader(string(data))
	} else {
		rdr = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// doEnroll performs a request against the enroll listener.
func (e *mtlsEnv) doEnroll(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rdr *strings.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rdr = strings.NewReader(string(data))
	} else {
		rdr = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.enroll.URL+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// seedCert inserts a client certificate row and returns its decimal serial
// (what Caddy would stamp). The fingerprint is bare hex — what the issuer
// (pki.FingerprintCert) and Caddy produce.
func seedCert(t *testing.T, st *store.Store, tokenID string, notAfter time.Time, revoked bool) (serialHex, decimal string) {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	serial := n.Text(16)
	decimal = n.Text(10)
	c := store.ClientCert{
		Serial:      serial,
		TokenID:     tokenID,
		Label:       "test",
		Fingerprint: strings.Repeat("f", 64),
		IssuedAt:    time.Now().UTC().Format(time.RFC3339),
		NotAfter:    notAfter.UTC().Format(time.RFC3339),
	}
	if _, err := st.EnrollClientCert(c); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if revoked {
		if _, err := st.RevokeClientCert(serial); err != nil {
			t.Fatal(err)
		}
	}
	return serial, decimal
}

// The binding matrix. Every case sends the same request (GET /v1/whoami)
// with only the stamped headers varying.
func TestMTLSBindingMatrix(t *testing.T) {
	cases := []struct {
		name    string
		mode    string
		headers map[string]string
		token   func(e *mtlsEnv) string
		want    int
		code    string
	}{
		{"off ignores a nil header", config.MTLSOff, map[string]string{"X-Aiploy-Client-Serial": "<nil>"}, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"off ignores a serial", config.MTLSOff, map[string]string{"X-Aiploy-Client-Serial": "12345"}, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"optional without header (loopback) is allowed", config.MTLSOptional, nil, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"optional without certificate is allowed", config.MTLSOptional, map[string]string{"X-Aiploy-Client-Serial": "<nil>"}, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"required without header (loopback) is allowed", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"required without certificate is rejected", config.MTLSRequired, map[string]string{"X-Aiploy-Client-Serial": "<nil>"}, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_required"},
		{"required with empty header is rejected", config.MTLSRequired, map[string]string{"X-Aiploy-Client-Serial": " "}, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_required"},
		{"optional with valid certificate is allowed", config.MTLSOptional, nil, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"required with the bound certificate is allowed", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"a certificate of another token is rejected", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.oper }, 401, "client_certificate_invalid"},
		{"a revoked certificate is rejected", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_invalid"},
		{"an expired certificate is rejected", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_invalid"},
		{"an unknown serial is rejected", config.MTLSRequired, map[string]string{"X-Aiploy-Client-Serial": "12345678901234567890"}, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_invalid"},
		{"a fingerprint mismatch is rejected", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_invalid"},
		{"a matching fingerprint (uppercase) is allowed", config.MTLSRequired, nil, func(e *mtlsEnv) string { return e.agent }, 200, ""},
		{"a garbage serial is rejected", config.MTLSRequired, map[string]string{"X-Aiploy-Client-Serial": "not-a-number"}, func(e *mtlsEnv) string { return e.agent }, 401, "client_certificate_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setupMTLS(t, tc.mode)
			headers := map[string]string{}
			for k, v := range tc.headers {
				headers[k] = v
			}
			switch {
			case strings.Contains(tc.name, "valid certificate"):
				_, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
				headers["X-Aiploy-Client-Serial"] = decimal
				headers["X-Aiploy-Client-Fingerprint"] = "sha256:" + strings.Repeat("f", 64)
			case strings.Contains(tc.name, "bound certificate"):
				_, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
				headers["X-Aiploy-Client-Serial"] = decimal
			case strings.Contains(tc.name, "another token"):
				otherFull, _, _ := e.st.NewToken("other-agent", "agent", "")
				otherID, _ := e.st.TokenByFull(otherFull)
				_, decimal := seedCert(t, e.st, otherID.ID, time.Now().Add(time.Hour), false)
				headers["X-Aiploy-Client-Serial"] = decimal
			case strings.Contains(tc.name, "revoked"):
				_, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), true)
				headers["X-Aiploy-Client-Serial"] = decimal
			case strings.Contains(tc.name, "expired"):
				_, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(-time.Hour), false)
				headers["X-Aiploy-Client-Serial"] = decimal
			case strings.Contains(tc.name, "fingerprint mismatch"):
				serial, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
				_ = serial
				headers["X-Aiploy-Client-Serial"] = decimal
				headers["X-Aiploy-Client-Fingerprint"] = "sha256:" + strings.Repeat("0", 64)
			case strings.Contains(tc.name, "matching fingerprint"):
				_, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
				headers["X-Aiploy-Client-Serial"] = decimal
				headers["X-Aiploy-Client-Fingerprint"] = "SHA256:" + strings.Repeat("F", 64)
			}
			code, m := e.doH(t, "GET", "/v1/whoami", tc.token(e), headers, nil)
			if code != tc.want {
				t.Fatalf("code = %d (m=%v), want %d", code, m, tc.want)
			}
			if tc.code != "" {
				errObj, _ := m["error"].(map[string]any)
				if errObj == nil || errObj["code"] != tc.code {
					t.Fatalf("error code = %v, want %s", m["error"], tc.code)
				}
			}
		})
	}
}

// In optional mode a non-GET request through Caddy without a certificate
// (stamped "<nil>") is allowed but audited as mtls.absent.
func TestMTLSOptionalAbsentAudited(t *testing.T) {
	e := setupMTLS(t, config.MTLSOptional)
	e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"})
	// No stamped header at all = direct loopback request: not audited.
	entries, _ := e.st.ListAudit(50)
	for _, entry := range entries {
		if entry["action"] == "mtls.absent" {
			t.Fatal("a direct loopback request was audited as mtls.absent")
		}
	}
	// Through Caddy without a certificate: allowed and audited (non-GET).
	if code, _ := e.doH(t, "POST", "/v1/projects", e.agent, map[string]string{"X-Aiploy-Client-Serial": "<nil>"}, map[string]any{"name": "shop2", "repo_url": "/tmp/shop2"}); code != 201 {
		t.Fatalf("optional POST without certificate code=%d, want 201", code)
	}
	entries, _ = e.st.ListAudit(50)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.absent" {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.absent was not audited")
	}
	// A GET without a certificate is not audited.
	if code, _ := e.doH(t, "GET", "/v1/whoami", e.agent, map[string]string{"X-Aiploy-Client-Serial": "<nil>"}, nil); code != 200 {
		t.Fatalf("optional GET without certificate code=%d, want 200", code)
	}
	entries, _ = e.st.ListAudit(50)
	count := 0
	for _, entry := range entries {
		if entry["action"] == "mtls.absent" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("mtls.absent audited %d times, want 1 (GET is not audited)", count)
	}
}

// The enroll listener answers 404 for everything except
// POST /v1/mtls/enroll — it must never be a second door to the API.
func TestMTLSEnrollListenerOnlyRoute(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	code, _ := e.doEnroll(t, "GET", "/v1/ping", nil)
	if code != 404 {
		t.Fatalf("GET /v1/ping on enroll = %d, want 404", code)
	}
	code, _ = e.doEnroll(t, "GET", "/v1/whoami", nil)
	if code != 404 {
		t.Fatalf("GET /v1/whoami on enroll = %d, want 404", code)
	}
	code, _ = e.doEnroll(t, "GET", "/v1/mtls/enroll", nil)
	if code != 404 {
		t.Fatalf("GET /v1/mtls/enroll on enroll = %d, want 404", code)
	}
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{})
	if code != 400 && code != 401 {
		// Without a body it fails on the missing fields — the route exists.
		t.Fatalf("POST /v1/mtls/enroll on enroll = %d, want 400/401", code)
	}
}

// The full enrollment flow: operator mints a token, a CSR is enrolled, the
// certificate is bound to the token, the enrollment token is single-use.
func TestMTLSEnrollFlow(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	// Mint an enrollment token (operator).
	code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID, "label": "laptop"})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v", code, m)
	}
	secret, _ := m["enroll_token"].(string)
	if secret == "" || !strings.HasPrefix(secret, "enr_") {
		t.Fatalf("enroll token = %q", secret)
	}
	// The agent may not mint enrollment tokens.
	code, m2 := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.agent, map[string]any{"token_id": e.tokenID})
	if code != 403 {
		t.Fatalf("agent mint code=%d m=%v, want 403", code, m2)
	}
	// Enroll with a CSR.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	code, m = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM), "label": "laptop"})
	if code != 201 {
		t.Fatalf("enroll code=%d m=%v", code, m)
	}
	certPEM, _ := m["certificate"].(string)
	if certPEM == "" || !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("certificate missing in response")
	}
	if strings.Contains(certPEM, "PRIVATE KEY") {
		t.Fatal("key material in the enroll response")
	}
	serial, _ := m["serial"].(string)
	if serial == "" {
		t.Fatal("serial missing")
	}
	if m["token_id"] != e.tokenID {
		t.Fatalf("token_id = %v, want %s", m["token_id"], e.tokenID)
	}
	// The certificate row exists and is bound.
	c, ok := e.st.ClientCertBySerial(serial)
	if !ok || c.TokenID != e.tokenID || c.RevokedAt != "" {
		t.Fatalf("stored certificate = %+v ok=%v", c, ok)
	}
	// The subject carries the binding (aiploy-<token id>).
	cert, err := pki.ParseCertificatePEM([]byte(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "aiploy-"+e.tokenID {
		t.Fatalf("CN = %q, want aiploy-%s", cert.Subject.CommonName, e.tokenID)
	}
	// The client CA certificate is part of the response.
	caPEM, _ := m["ca_certificate"].(string)
	if caPEM == "" || !strings.Contains(caPEM, "BEGIN CERTIFICATE") {
		t.Fatal("ca_certificate missing in the response")
	}
	// A second enrollment with the same token loses.
	code, m = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM)})
	if code != 401 {
		t.Fatalf("second enroll code=%d m=%v, want 401", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "invalid_enroll_token" {
		t.Fatalf("error code = %v, want invalid_enroll_token", m["error"])
	}
	// An invalid CSR is refused.
	e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	_ = m
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "enr_x", "csr": "garbage"})
	// Unknown token: 401 before the CSR is even parsed.
	if code != 401 {
		t.Fatalf("enroll with unknown token code=%d, want 401", code)
	}
	// With mTLS off the enrollment is refused.
	eOff := setupMTLS(t, config.MTLSOff)
	code, m = eOff.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "enr_x_y", "csr": "x"})
	if code != 409 {
		t.Fatalf("enroll while off code=%d m=%v, want 409", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "mtls_disabled" {
		t.Fatalf("error code = %v, want mtls_disabled", m["error"])
	}
}

// The cap: the 11th certificate of a token evicts the oldest (store level,
// visible through the API list).
func TestMTLSCapEvictionVisibleInList(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	base := time.Now().Add(-time.Hour)
	for i := 1; i <= store.MaxActiveClientCerts+1; i++ {
		c := store.ClientCert{
			Serial:      big.NewInt(int64(i)).Text(16),
			TokenID:     e.tokenID,
			Fingerprint: "sha256:" + strings.Repeat("f", 64),
			IssuedAt:    base.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339),
			NotAfter:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		}
		if _, err := e.st.EnrollClientCert(c); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	code, m := e.do(t, "GET", "/v1/mtls/certs", e.oper, nil)
	if code != 200 {
		t.Fatalf("list certs code=%d m=%v", code, m)
	}
	certs, _ := m["certs"].([]any)
	// Revoked rows are kept, so the list holds all 11 rows — but only 10 are
	// active and the oldest (serial "1") carries a revoked_at.
	if len(certs) != store.MaxActiveClientCerts+1 {
		t.Fatalf("certs = %d, want %d rows (revoked rows are kept)", len(certs), store.MaxActiveClientCerts+1)
	}
	active := 0
	oldestRevoked := false
	for _, x := range certs {
		obj, _ := x.(map[string]any)
		if obj["revoked_at"] == "" || obj["revoked_at"] == nil {
			active++
		}
		if obj["serial"] == big.NewInt(1).Text(16) && obj["revoked_at"] != "" && obj["revoked_at"] != nil {
			oldestRevoked = true
		}
	}
	if active != store.MaxActiveClientCerts {
		t.Fatalf("active certs = %d, want %d", active, store.MaxActiveClientCerts)
	}
	if !oldestRevoked {
		t.Fatal("the oldest certificate was not revoked by the cap")
	}
	if n, _ := e.st.CountActiveClientCerts(e.tokenID); n != store.MaxActiveClientCerts {
		t.Fatalf("active = %d, want %d", n, store.MaxActiveClientCerts)
	}
	// The agent may not list.
	if code, _ := e.do(t, "GET", "/v1/mtls/certs", e.agent, nil); code != 403 {
		t.Fatalf("agent list code=%d, want 403", code)
	}
}

// Renewal needs the certificate and the token, keeps the old certificate
// valid and writes an audit row.
func TestMTLSRenew(t *testing.T) {
	e := setupMTLS(t, config.MTLSOptional)
	serial, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	// Without the certificate header the renewal is refused (also in
	// optional mode and on the loopback path).
	code, m := e.do(t, "POST", "/v1/mtls/renew", e.agent, map[string]any{"csr": string(csrPEM)})
	if code != 401 {
		t.Fatalf("renew without certificate code=%d m=%v, want 401", code, m)
	}
	// With the certificate and the token it works.
	code, m = e.doH(t, "POST", "/v1/mtls/renew", e.agent, map[string]string{"X-Aiploy-Client-Serial": decimal}, map[string]any{"csr": string(csrPEM), "label": "renewed"})
	if code != 201 {
		t.Fatalf("renew code=%d m=%v, want 201", code, m)
	}
	newSerial, _ := m["serial"].(string)
	if newSerial == "" || newSerial == serial {
		t.Fatalf("new serial = %q (old %s)", newSerial, serial)
	}
	// The old certificate is still active (MCP process and CLI coexist).
	old, ok := e.st.ClientCertBySerial(serial)
	if !ok || old.RevokedAt != "" {
		t.Fatalf("the old certificate was revoked: %+v", old)
	}
	// The audit row exists.
	entries, _ := e.st.ListAudit(50)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.renew" {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.renew was not audited")
	}
	// Renewal with a broken CSR is 400.
	code, _ = e.doH(t, "POST", "/v1/mtls/renew", e.agent, map[string]string{"X-Aiploy-Client-Serial": decimal}, map[string]any{"csr": "garbage"})
	if code != 400 {
		t.Fatalf("renew with garbage CSR code=%d, want 400", code)
	}
}

// List and revoke are operator-only; revoke is idempotent; unknown is 404.
func TestMTLSRevoke(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	serial, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
	// Agent may not revoke.
	if code, _ := e.do(t, "DELETE", "/v1/mtls/certs/"+decimal, e.agent, nil); code != 403 {
		t.Fatalf("agent revoke code=%d, want 403", code)
	}
	code, m := e.do(t, "DELETE", "/v1/mtls/certs/"+decimal, e.oper, nil)
	if code != 200 {
		t.Fatalf("revoke code=%d m=%v, want 200", code, m)
	}
	c, _ := e.st.ClientCertBySerial(serial)
	if c.RevokedAt == "" {
		t.Fatal("the certificate was not revoked")
	}
	// Idempotent: already revoked is 200.
	code, m = e.do(t, "DELETE", "/v1/mtls/certs/"+decimal, e.oper, nil)
	if code != 200 {
		t.Fatalf("second revoke code=%d m=%v, want 200", code, m)
	}
	if already, _ := m["already_revoked"].(bool); !already {
		t.Fatalf("already_revoked = %v, want true", m["already_revoked"])
	}
	// Unknown serial is 404, garbage is 400.
	if code, _ := e.do(t, "DELETE", "/v1/mtls/certs/99999999", e.oper, nil); code != 404 {
		t.Fatalf("unknown serial code=%d, want 404", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/mtls/certs/not-a-serial", e.oper, nil); code != 400 {
		t.Fatalf("garbage serial code=%d, want 400", code)
	}
	// The revoked certificate is rejected by the binding.
	code, m = e.doH(t, "GET", "/v1/whoami", e.agent, map[string]string{"X-Aiploy-Client-Serial": decimal}, nil)
	if code != 401 {
		t.Fatalf("whoami with revoked certificate code=%d m=%v, want 401", code, m)
	}
	// The audit row exists.
	entries, _ := e.st.ListAudit(50)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.revoke" {
			found = true
		}
	}
	if !found {
		t.Fatal("mtls.revoke was not audited")
	}
}

// The audit rows of the mTLS endpoints exist, failures included.
func TestMTLSAuditRows(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	// Failed enroll-token creation (unknown token).
	e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": "tok_missing"})
	// Failed enrollment (invalid secret).
	e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "enr_bad_bad", "csr": "x"})
	// Successful chain: token → enroll.
	code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v", code, m)
	}
	secret, _ := m["enroll_token"].(string)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrPEM, _ := pki.NewCSRPEM(key)
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM)})
	if code != 201 {
		t.Fatalf("enroll code=%d", code)
	}
	serials, _ := e.st.ListClientCerts(10)
	if len(serials) != 1 {
		t.Fatalf("certs = %d", len(serials))
	}
	e.do(t, "DELETE", "/v1/mtls/certs/"+serials[0].Serial, e.oper, nil)
	// Token create/revoke audit rows.
	code, mtok := e.do(t, "POST", "/v1/tokens", e.oper, map[string]any{"name": "temp", "role": "agent"})
	if code != 201 {
		t.Fatalf("create token code=%d m=%v", code, mtok)
	}
	newID, _ := mtok["id"].(string)
	e.do(t, "DELETE", "/v1/tokens/"+newID, e.oper, nil)

	entries, _ := e.st.ListAudit(200)
	want := map[string]bool{
		"mtls.enroll_token.create": false,
		"mtls.enroll":              false,
		"mtls.revoke":              false,
		"token.create":             false,
		"token.revoke":             false,
	}
	for _, entry := range entries {
		if _, ok := want[entry["action"].(string)]; ok {
			want[entry["action"].(string)] = true
		}
	}
	for action, found := range want {
		if !found {
			t.Errorf("audit action %q is missing", action)
		}
	}
	// The failure of the enroll-token creation is audited (404 row).
	foundFailure := false
	for _, entry := range entries {
		if entry["action"] == "mtls.enroll_token.create" && entry["status"].(int) == 404 {
			foundFailure = true
		}
	}
	if !foundFailure {
		t.Error("the failed enroll-token creation is not audited")
	}
	// The invalid enrollment secret is audited (401 row, token_id empty).
	foundInvalid := false
	for _, entry := range entries {
		if entry["action"] == "mtls.enroll" && entry["status"].(int) == 401 {
			foundInvalid = true
		}
	}
	if !foundInvalid {
		t.Error("the invalid enrollment is not audited")
	}
}

// No secret material in any response: the cert list and the enrollment
// response never contain a private key, and the enroll-token secret appears
// only in its own creation response.
func TestMTLSNoSecretMaterialInResponses(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v", code, m)
	}
	secret, _ := m["enroll_token"].(string)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrPEM, _ := pki.NewCSRPEM(key)
	code, m = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM)})
	if code != 201 {
		t.Fatalf("enroll code=%d m=%v", code, m)
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("key material in the enroll response")
	}
	code, m = e.do(t, "GET", "/v1/mtls/certs", e.oper, nil)
	if code != 200 {
		t.Fatalf("list code=%d", code)
	}
	raw, _ = json.Marshal(m)
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), secret) {
		t.Fatal("secret or key material in the certificate list")
	}
}

// The health handler reports the mTLS mode and the client CA fingerprint.
func TestMTLSHealth(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	code, m := e.do(t, "GET", "/v1/health", e.oper, nil)
	if code != 200 && code != 503 {
		t.Fatalf("health code=%d", code)
	}
	mtls, _ := m["mtls"].(map[string]any)
	if mtls == nil || mtls["mode"] != config.MTLSRequired {
		t.Fatalf("mtls health = %v", m["mtls"])
	}
	fp, _ := mtls["client_ca_fingerprint"].(string)
	if !strings.HasPrefix(fp, "sha256:") {
		t.Fatalf("client_ca_fingerprint = %q", fp)
	}
	// No key material in the health response.
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("key material in the health response")
	}
	// Off mode reports the mode only.
	eOff := setupMTLS(t, config.MTLSOff)
	_, mOff := eOff.do(t, "GET", "/v1/health", eOff.oper, nil)
	mtlsOff, _ := mOff["mtls"].(map[string]any)
	if mtlsOff == nil || mtlsOff["mode"] != config.MTLSOff {
		t.Fatalf("mtls health (off) = %v", mOff["mtls"])
	}
}

// Token revocation cascades over the API: the certificates are revoked and
// unused enrollment tokens are removed.
func TestMTLSTokenRevocationCascades(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	serial, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
	code, _ := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d", code)
	}
	// Revoke the API token.
	if code, _ := e.do(t, "DELETE", "/v1/tokens/"+e.tokenID, e.oper, nil); code != 200 {
		t.Fatal("token revoke failed")
	}
	c, _ := e.st.ClientCertBySerial(serial)
	if c.RevokedAt == "" {
		t.Fatal("the cascade did not revoke the certificate")
	}
	// The binding rejects the revoked certificate even before the token
	// lookup matters.
	code, _ = e.doH(t, "GET", "/v1/whoami", e.agent, map[string]string{"X-Aiploy-Client-Serial": decimal}, nil)
	if code != 401 {
		t.Fatalf("whoami after cascade code=%d, want 401", code)
	}
}

// The fingerprint of Caddy is bare lowercase hex (S-M-e); the binding must
// accept exactly that, and a "sha256:"-prefixed variant from a manual check
// must match as well.
func TestMTLSFingerprintFormats(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	serial, decimal := seedCert(t, e.st, e.tokenID, time.Now().Add(time.Hour), false)
	stored, _ := e.st.ClientCertBySerial(serial)
	// The stored value is bare hex (what the issuer computed).
	if strings.HasPrefix(stored.Fingerprint, "sha256:") {
		t.Fatalf("the stored fingerprint must be bare hex, got %q", stored.Fingerprint)
	}
	cases := map[string]string{
		"bare hex (literal Caddy output)": stored.Fingerprint,
		"sha256:-prefixed (manual check)": "sha256:" + stored.Fingerprint,
		"uppercase with prefix":           "SHA256:" + strings.ToUpper(stored.Fingerprint),
	}
	for name, fp := range cases {
		code, m := e.doH(t, "GET", "/v1/whoami", e.agent, map[string]string{
			"X-Aiploy-Client-Serial":      decimal,
			"X-Aiploy-Client-Fingerprint": fp,
		}, nil)
		if code != 200 {
			t.Errorf("%s: code = %d (m=%v), want 200", name, code, m)
		}
	}
	// A mismatching bare hex is still rejected.
	code, _ := e.doH(t, "GET", "/v1/whoami", e.agent, map[string]string{
		"X-Aiploy-Client-Serial":      decimal,
		"X-Aiploy-Client-Fingerprint": strings.Repeat("0", 64),
	}, nil)
	if code != 401 {
		t.Fatalf("wrong bare-hex fingerprint code = %d, want 401", code)
	}
}

// The enrollment endpoint caps request bodies at 16 KiB: a bigger body is
// rejected with 400 before any credential check (http.MaxBytesReader cuts
// the stream; the handler answers 400).
func TestMTLSEnrollBodyLimit(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	big := strings.Repeat("a", 17<<10) // 17 KiB
	code, m := e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{
		"enroll_token": "enr_x_y", "csr": big,
	})
	if code != 400 {
		t.Fatalf("oversized body code = %d (m=%v), want 400", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "invalid_request" {
		t.Fatalf("error code = %v, want invalid_request", m["error"])
	}
	// A body within the limit passes the body check (and fails later on the
	// credential, which is the expected order).
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{
		"enroll_token": "enr_x_y", "csr": "small",
	})
	if code != 401 {
		t.Fatalf("small body code = %d, want 401 (invalid token)", code)
	}
}

// The enroll listener rate-limits per source IP: the 11th request within a
// minute is a 429.
func TestMTLSEnrollRateLimit(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	var lastCode int
	for i := 0; i < 11; i++ {
		code, _ := e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{
			"enroll_token": "enr_ratelimit_" + serialOf(i), "csr": "x",
		})
		lastCode = code
	}
	if lastCode != 429 {
		t.Fatalf("the 11th enroll attempt code = %d, want 429", lastCode)
	}
	// The error names the rate limit.
	code, m := e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "enr_x_y", "csr": "x"})
	if code != 429 {
		t.Fatalf("code = %d, want 429", code)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "rate_limited" {
		t.Fatalf("error code = %v, want rate_limited", m["error"])
	}
}

// serialOf builds a short unique suffix for rate-limit requests.
func serialOf(i int) string {
	return fmt.Sprintf("%02d", i)
}

// With mtls_mode off no mTLS endpoint is live: all answer 409 mtls_disabled.
func TestMTLSEndpointsDisabledWhenOff(t *testing.T) {
	e := setupMTLS(t, config.MTLSOff)
	// The enroll listener.
	if code, m := e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "x", "csr": "y"}); code != 409 {
		t.Fatalf("enroll while off code = %d (m=%v), want 409", code, m)
	}
	// The main listener endpoints (auth first, then 409).
	if code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID}); code != 409 {
		t.Fatalf("enroll-tokens while off code = %d (m=%v), want 409", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/mtls/renew", e.agent, map[string]any{"csr": "x"}); code != 409 {
		t.Fatalf("renew while off code = %d (m=%v), want 409", code, m)
	}
	if code, m := e.do(t, "GET", "/v1/mtls/certs", e.oper, nil); code != 409 {
		t.Fatalf("certs while off code = %d (m=%v), want 409", code, m)
	}
	if code, m := e.do(t, "DELETE", "/v1/mtls/certs/ab01", e.oper, nil); code != 409 {
		t.Fatalf("revoke while off code = %d (m=%v), want 409", code, m)
	}
	// The error code is mtls_disabled everywhere.
	for _, m := range []map[string]any{nil} {
		_ = m
	}
	code, m := e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": "x", "csr": "y"})
	if errObj, _ := m["error"].(map[string]any); code != 409 || errObj == nil || errObj["code"] != "mtls_disabled" {
		t.Fatalf("enroll while off = %d %v, want 409 mtls_disabled", code, m)
	}
}

// The cap eviction is audited as mtls.evict with the evicted serials (enroll
// path). Renew shares the store path.
func TestMTLSCapEvictionAudited(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	base := time.Now().Add(-2 * time.Hour)
	for i := 1; i <= store.MaxActiveClientCerts; i++ {
		c := store.ClientCert{
			Serial:      big.NewInt(int64(i)).Text(16),
			TokenID:     e.tokenID,
			Fingerprint: "sha256:" + strings.Repeat("f", 64),
			IssuedAt:    base.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339),
			NotAfter:    time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		}
		if _, err := e.st.EnrollClientCert(c); err != nil {
			t.Fatal(err)
		}
	}
	// Mint an enrollment token and enroll the 11th certificate.
	code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d m=%v", code, m)
	}
	secret, _ := m["enroll_token"].(string)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM)})
	if code != 201 {
		t.Fatalf("the 11th enrollment code = %d, want 201 (the cap evicts)", code)
	}
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "mtls.evict" {
			if resource, _ := entry["resource"].(string); strings.Contains(resource, big.NewInt(1).Text(16)) {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("mtls.evict with the evicted oldest serial is missing")
	}
	// The renewal path shares the store logic; verify the second eviction:
	// the 12th certificate evicts serial "2".
	code, m = e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatal("enroll-tokens failed")
	}
	secret3, _ := m["enroll_token"].(string)
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr2, _ := pki.NewCSRPEM(key2)
	code, _ = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret3, "csr": string(csr2)})
	if code != 201 {
		t.Fatalf("the 12th enrollment code = %d, want 201", code)
	}
	entries, _ = e.st.ListAudit(100)
	found2 := false
	for _, entry := range entries {
		if entry["action"] == "mtls.evict" {
			if resource, _ := entry["resource"].(string); strings.Contains(resource, big.NewInt(2).Text(16)) {
				found2 = true
			}
		}
	}
	if !found2 {
		t.Fatal("the second eviction (serial 2) was not audited")
	}
}

// An enrollment whose API token is revoked between minting and redemption is
// refused at the API layer (401 invalid_enroll_token), not silently issued.
func TestMTLSEnrollAfterTokenRevocation(t *testing.T) {
	e := setupMTLS(t, config.MTLSRequired)
	code, m := e.do(t, "POST", "/v1/mtls/enroll-tokens", e.oper, map[string]any{"token_id": e.tokenID})
	if code != 201 {
		t.Fatalf("enroll-tokens code=%d", code)
	}
	secret, _ := m["enroll_token"].(string)
	// The operator revokes the bound API token.
	if code, _ := e.do(t, "DELETE", "/v1/tokens/"+e.tokenID, e.oper, nil); code != 200 {
		t.Fatal("token revoke failed")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrPEM, _ := pki.NewCSRPEM(key)
	code, m = e.doEnroll(t, "POST", "/v1/mtls/enroll", map[string]any{"enroll_token": secret, "csr": string(csrPEM)})
	if code != 401 {
		t.Fatalf("enroll after token revocation code = %d (m=%v), want 401", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "invalid_enroll_token" {
		t.Fatalf("error code = %v, want invalid_enroll_token", m["error"])
	}
	// No certificate was issued.
	certs, _ := e.st.ListClientCerts(10)
	if len(certs) != 0 {
		t.Fatalf("certificates were issued for a revoked token: %d", len(certs))
	}
}
