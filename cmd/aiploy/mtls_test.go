package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/pki"
)

// x509MarshalKey marshals an ECDSA key as PKCS#8 PEM (what the client
// writes).
func x509MarshalKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// writeClientConfig writes a client config file and returns its path.
func writeClientConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestClientConfigPrecedence: the environment wins over the file, and the
// new mTLS fields follow the same precedence.
func TestClientConfigPrecedence(t *testing.T) {
	for _, k := range []string{"AIPLOY_API", "AIPLOY_TOKEN", "AIPLOY_CA", "AIPLOY_CLIENT_CERT", "AIPLOY_CLIENT_KEY", "AIPLOY_ENROLL_URL"} {
		t.Setenv(k, "")
	}
	path := writeClientConfig(t, `{
		"api": "https://api.file.example",
		"token": "tok_file",
		"ca_file": "/tmp/ca-file.crt",
		"client_cert": "/tmp/cert-file.crt",
		"client_key": "/tmp/key-file.key",
		"enroll_url": "https://enroll.file.example"
	}`)
	t.Setenv("AIPLOY_CONFIG", path)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.API != "https://api.file.example" || cfg.Token != "tok_file" || cfg.EnrollURL != "https://enroll.file.example" {
		t.Fatalf("file config lost: %+v", cfg)
	}
	if cfg.ClientCert != "/tmp/cert-file.crt" || cfg.ClientKey != "/tmp/key-file.key" {
		t.Fatalf("client cert/key from file lost: %+v", cfg)
	}
	// The environment wins.
	t.Setenv("AIPLOY_API", "https://api.env.example")
	t.Setenv("AIPLOY_CLIENT_CERT", "/tmp/cert-env.crt")
	t.Setenv("AIPLOY_CLIENT_KEY", "/tmp/key-env.key")
	t.Setenv("AIPLOY_ENROLL_URL", "https://enroll.env.example")
	cfg, err = loadConfig()
	if err != nil {
		t.Fatalf("loadConfig with env: %v", err)
	}
	if cfg.API != "https://api.env.example" || cfg.ClientCert != "/tmp/cert-env.crt" || cfg.ClientKey != "/tmp/key-env.key" || cfg.EnrollURL != "https://enroll.env.example" {
		t.Fatalf("env overrides lost: %+v", cfg)
	}
	// Without an API configured anywhere the normal loader fails, the
	// lenient loader (enrollment) still works.
	t.Setenv("AIPLOY_API", "")
	t.Setenv("AIPLOY_CLIENT_CERT", "")
	t.Setenv("AIPLOY_CLIENT_KEY", "")
	t.Setenv("AIPLOY_ENROLL_URL", "")
	t.Setenv("AIPLOY_CONFIG", writeClientConfig(t, `{"enroll_url": "https://enroll.only.example"}`))
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig without API must fail")
	}
	cfgLenient, err := loadConfigLenient()
	if err != nil {
		t.Fatalf("loadConfigLenient: %v", err)
	}
	if cfgLenient.EnrollURL != "https://enroll.only.example" {
		t.Fatalf("lenient config lost the enroll url: %+v", cfgLenient)
	}
}

// mtlsTestCA builds a client CA in a temp dir.
func mtlsTestCA(t *testing.T) (pkiDir string) {
	t.Helper()
	pkiDir = t.TempDir()
	if err := pki.EnsureClientCA(pkiDir); err != nil {
		t.Fatal(err)
	}
	return pkiDir
}

// issueTestClientCert issues a client certificate for the test token with a
// custom TTL and writes cert/key files.
func issueTestClientCert(t *testing.T, pkiDir, certPath, keyPath string, ttl time.Duration) string {
	t.Helper()
	caCertPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.ClientCACertFile))
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.ClientCAKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_renew", ttl)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509MarshalKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyDER, 0o600); err != nil {
		t.Fatal(err)
	}
	return pki.SerialHex(cert)
}

// mtlsAPIFixture is a test API that renews (signing with the test CA) and
// answers whoami.
type mtlsAPIFixture struct {
	server *httptest.Server
	pkiDir string
}

func newMTLSAPIFixture(t *testing.T) *mtlsAPIFixture {
	t.Helper()
	f := &mtlsAPIFixture{pkiDir: mtlsTestCA(t)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mtls/renew", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSR string `json:"csr"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		csr, err := pki.ParseCSRPEM([]byte(body.CSR))
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		caCertPEM, _ := os.ReadFile(filepath.Join(f.pkiDir, pki.ClientCACertFile))
		caKeyPEM, _ := os.ReadFile(filepath.Join(f.pkiDir, pki.ClientCAKeyFile))
		cert, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_renew", 168*time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = cert
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate": string(certPEM),
			"serial":      "fedcba",
			"expires_at":  time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
		})
	})
	mux.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// TestRenewalThresholdAndAtomicWrite: below a third of the lifetime the
// client renews before the request and atomically replaces cert and key;
// above the threshold nothing is written.
func TestRenewalThresholdAndAtomicWrite(t *testing.T) {
	f := newMTLSAPIFixture(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")

	// Fresh certificate (168h): no renewal, files stay byte-identical.
	issueTestClientCert(t, f.pkiDir, certPath, keyPath, 168*time.Hour)
	beforeCert, _ := os.ReadFile(certPath)
	cfg := ClientConfig{API: f.server.URL, Token: "tok", ClientCert: certPath, ClientKey: keyPath}
	client, err := newClient(cfg)
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	if _, err := client.do("GET", "/v1/whoami", nil); err != nil {
		t.Fatalf("request: %v", err)
	}
	afterCert, _ := os.ReadFile(certPath)
	if string(beforeCert) != string(afterCert) {
		t.Fatal("a fresh certificate was renewed")
	}

	// Soon-expiring certificate (10 min of 1h10m lifetime < a third):
	// the request triggers the renewal.
	issueTestClientCert(t, f.pkiDir, certPath, keyPath, 10*time.Minute)
	beforeCert, _ = os.ReadFile(certPath)
	beforeKey, _ := os.ReadFile(keyPath)
	client, err = newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.do("GET", "/v1/whoami", nil); err != nil {
		t.Fatalf("request with renewal: %v", err)
	}
	afterCert, _ = os.ReadFile(certPath)
	afterKey, _ := os.ReadFile(keyPath)
	if string(beforeCert) == string(afterCert) {
		t.Fatal("the expiring certificate was not renewed")
	}
	if string(beforeKey) == string(afterKey) {
		t.Fatal("the renewal did not replace the key")
	}
	// Modes: cert 0644, key 0600.
	ci, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if ci.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode = %o, want 644", ci.Mode().Perm())
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if ki.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", ki.Mode().Perm())
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// The new pair is consistent and loads.
	client2, err := newClient(cfg)
	if err != nil {
		t.Fatalf("the renewed pair does not load: %v", err)
	}
	if _, err := client2.do("GET", "/v1/whoami", nil); err != nil {
		t.Fatalf("request with the renewed pair: %v", err)
	}
	// The renewal is throttled: a second request within the minute does not
	// rewrite the files.
	afterKey2, _ := os.ReadFile(keyPath)
	if _, err := client2.do("GET", "/v1/whoami", nil); err != nil {
		t.Fatal(err)
	}
	afterKey3, _ := os.ReadFile(keyPath)
	if string(afterKey2) != string(afterKey3) {
		t.Fatal("a second request renewed again (throttle broken)")
	}
}

// TestRenewalFailureIsExplicit: when the server rejects the certificate the
// error says what to do — no silent fallback to token-only.
func TestRenewalFailureIsExplicit(t *testing.T) {
	pkiDir := mtlsTestCA(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	issueTestClientCert(t, pkiDir, certPath, keyPath, 10*time.Minute)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mtls/renew", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"client_certificate_invalid","message":"nope"}}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	cfg := ClientConfig{API: server.URL, Token: "tok", ClientCert: certPath, ClientKey: keyPath}
	client, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.do("GET", "/v1/whoami", nil)
	if err == nil {
		t.Fatal("the renewal failure vanished silently")
	}
	if !strings.Contains(err.Error(), "enrollment token") || !strings.Contains(err.Error(), "renew") {
		t.Fatalf("the error is not explicit: %v", err)
	}
}

// TestMCPPathUsesSameRenewal: the MCP server builds its client once — the
// renewal must still happen inside the long-running process (callTool →
// call → do → maybeRenew).
func TestMCPPathUsesSameRenewal(t *testing.T) {
	f := newMTLSAPIFixture(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	issueTestClientCert(t, f.pkiDir, certPath, keyPath, 10*time.Minute)
	beforeCert, _ := os.ReadFile(certPath)

	cfg := ClientConfig{API: f.server.URL, Token: "tok", ClientCert: certPath, ClientKey: keyPath}
	client, err := newClient(cfg) // built once, like runMCP
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.callTool("aiploy_whoami", map[string]any{}); err != nil {
		t.Fatalf("callTool: %v", err)
	}
	afterCert, _ := os.ReadFile(certPath)
	if string(beforeCert) == string(afterCert) {
		t.Fatal("the MCP path did not renew the certificate")
	}
}

// TestMTLSEnrollEndToEnd: `mtls enroll` generates the key locally, posts the
// CSR and stores key, certificate and CA atomically.
func TestMTLSEnrollEndToEnd(t *testing.T) {
	pkiDir := mtlsTestCA(t)
	caCertPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.ClientCACertFile))
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(pkiDir, pki.ClientCAKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	usedTokens := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mtls/enroll", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EnrollToken string `json:"enroll_token"`
			CSR         string `json:"csr"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.EnrollToken != "enr_0123456789ab_"+strings.Repeat("0", 48) || usedTokens[body.EnrollToken] {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_enroll_token","message":"bad token"}}`))
			return
		}
		usedTokens[body.EnrollToken] = true
		csr, err := pki.ParseCSRPEM([]byte(body.CSR))
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		cert, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_x", 168*time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = cert
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate":    string(certPEM),
			"ca_certificate": string(caCertPEM),
			"serial":         "abc123",
			"expires_at":     time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
			"token_id":       "tok_x",
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configFile, []byte(`{"enroll_url": "`+server.URL+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIPLOY_CONFIG", configFile)
	for _, k := range []string{"AIPLOY_ENROLL_URL", "AIPLOY_API", "AIPLOY_CLIENT_CERT", "AIPLOY_CLIENT_KEY"} {
		t.Setenv(k, "")
	}
	tokenFile := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(tokenFile, []byte("enr_0123456789ab_"+strings.Repeat("0", 48)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := mtlsEnroll([]string{"--enroll-token-file", tokenFile, "--label", "laptop"}); code != 0 {
		t.Fatalf("mtlsEnroll exit = %d", code)
	}
	// The files are next to the config.
	ci, err := os.Stat(filepath.Join(dir, "config.crt"))
	if err != nil {
		t.Fatalf("client certificate missing: %v", err)
	}
	if ci.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode = %o, want 644", ci.Mode().Perm())
	}
	ki, err := os.Stat(filepath.Join(dir, "config.key"))
	if err != nil {
		t.Fatalf("client key missing: %v", err)
	}
	if ki.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", ki.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "client-ca.crt")); err != nil {
		t.Fatalf("client CA missing: %v", err)
	}
	// The stored pair is consistent.
	certPEM, _ := os.ReadFile(filepath.Join(dir, "config.crt"))
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "config.key"))
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("the stored pair does not load: %v", err)
	}
	// A second enrollment with the same token fails with an explicit error.
	if code := mtlsEnroll([]string{"--enroll-token-file", tokenFile}); code != 1 {
		t.Fatalf("second enroll exit = %d, want 1", code)
	}
	// Without an enroll URL the command is an explicit error.
	t.Setenv("AIPLOY_CONFIG", filepath.Join(dir, "missing.json"))
	if code := mtlsEnroll([]string{"--enroll-token-file", tokenFile}); code != 2 {
		t.Fatalf("enroll without URL exit = %d, want 2", code)
	}
}

// TestConcurrentRenewalLeavesConsistentPair: two clients (like a CLI call
// and the long-running MCP process) share the key pair; forced renewals are
// serialized by the lock file so the final pair on disk is always
// consistent.
func TestConcurrentRenewalLeavesConsistentPair(t *testing.T) {
	f := newMTLSAPIFixture(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	issueTestClientCert(t, f.pkiDir, certPath, keyPath, 10*time.Minute) // below the threshold

	cfg := ClientConfig{API: f.server.URL, Token: "tok", ClientCert: certPath, ClientKey: keyPath}
	clientA, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, c := range []*Client{clientA, clientB} {
		wg.Add(1)
		go func(i int, c *Client) {
			defer wg.Done()
			errs[i] = c.maybeRenew()
		}(i, c)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}
	// The pair on disk is consistent and fresh (well above the threshold).
	certPEM, _ := os.ReadFile(certPath)
	keyPEM, _ := os.ReadFile(keyPath)
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("the pair after concurrent renewals does not load: %v", err)
	}
	cert, err := pki.ParseCertificateFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if time.Until(cert.NotAfter)*3 < lifetime {
		t.Fatal("the certificate on disk is still close to expiry (the second process should have skipped its renewal)")
	}
	// The lock file exists next to the key and no temp files remain.
	if _, err := os.Stat(filepath.Join(dir, ".client-renew.lock")); err != nil {
		t.Fatalf("the renewal lock file is missing: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// TestEnrollmentRefusalMessages (I5): a 429 with code rate_limited is the
// per-IP rate limit (transient), a 429 with mtls_cert_limit is the token
// cap — the messages must not mix them up.
func TestEnrollmentRefusalMessages(t *testing.T) {
	rateLimited := []byte(`{"error":{"code":"rate_limited","message":"Too many enrollment attempts from this source","hint":"wait a minute"}}`)
	certLimit := []byte(`{"error":{"code":"mtls_cert_limit","message":"limit","hint":""}}`)
	msg := enrollmentRefusalMessage(429, rateLimited)
	if !strings.Contains(msg, "rate limited") || !strings.Contains(msg, "retry in a minute") {
		t.Fatalf("rate_limited message wrong: %q", msg)
	}
	if strings.Contains(msg, "certificate limit") {
		t.Fatalf("rate_limited must not be reported as a certificate cap: %q", msg)
	}
	msg = enrollmentRefusalMessage(429, certLimit)
	if !strings.Contains(msg, "certificate limit") {
		t.Fatalf("mtls_cert_limit message wrong: %q", msg)
	}
	if strings.Contains(msg, "retry in a minute") {
		t.Fatalf("mtls_cert_limit must not be reported as rate limiting: %q", msg)
	}
	// The other refusals keep their messages; an unknown status is empty.
	if m := enrollmentRefusalMessage(401, nil); !strings.Contains(m, "invalid, already used or expired") {
		t.Fatalf("401 message wrong: %q", m)
	}
	if m := enrollmentRefusalMessage(500, nil); m != "" {
		t.Fatalf("unknown status must map to an empty message, got %q", m)
	}
}
