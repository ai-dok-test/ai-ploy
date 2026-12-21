package main

// The mTLS client side (phase C2): renewal before a request when less than a
// third of the certificate lifetime remains (also inside the long-running
// MCP process, which builds its client once), enrollment with a locally
// generated key, and the operator subcommands for enrollment tokens and
// certificate administration.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"aiploy/internal/pki"
)

// maybeRenew renews the client certificate before a request when less than a
// third of its lifetime remains. The check bookkeeping runs at most once per
// minute and the renewal is serialized, so concurrent requests (MCP) neither
// renew twice nor race. After a successful renewal the HTTP client is rebuilt
// with the fresh key pair — the same Client object keeps working.
func (c *Client) maybeRenew() error {
	if c.cfg.ClientCert == "" || c.cfg.ClientKey == "" {
		return nil // no certificate configured: token-only client
	}
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	if !c.lastRenewTime.IsZero() && time.Since(c.lastRenewTime) < time.Minute {
		return c.renewErr
	}
	c.lastRenewTime = time.Now()
	cert, err := pki.ParseCertificateFile(c.cfg.ClientCert)
	if err != nil {
		return fmt.Errorf("the configured client certificate is not readable — run 'aiploy mtls enroll' first: %w", err)
	}
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	remaining := time.Until(cert.NotAfter)
	if lifetime <= 0 || remaining*3 >= lifetime {
		return nil // enough lifetime left
	}
	if err := c.renewLocked(); err != nil {
		c.renewErr = err
		return fmt.Errorf("the client certificate must be renewed (about %s remaining) but renewal failed — if the server rejected or no longer knows the certificate, ask the operator to mint a new enrollment token (aiploy mtls enroll-token): %w", remaining.Round(time.Second), err)
	}
	c.renewErr = nil
	return nil
}

// renewLocked performs the renewal (renewMu must be held): a fresh key, a
// CSR through the normal client (current certificate + token), atomic
// replacement of the local files, then a rebuilt transport.
//
// In-process concurrency is serialized by renewMu; concurrent PROCESSES
// (CLI call and long-running MCP process on the same machine) are serialized
// by an flock on a lock file next to the key: both files are written while
// the lock is held, so a mismatched key/cert pair is impossible. After
// taking the lock the freshness is re-checked — another process may have
// renewed while we waited.
func (c *Client) renewLocked() error {
	if c.cfg.ClientKey == "" {
		return fmt.Errorf("no client key configured")
	}
	lockPath := filepath.Join(filepath.Dir(c.cfg.ClientKey), ".client-renew.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open renewal lock %s: %w", lockPath, err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock renewal (%s): %w", lockPath, err)
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()

	// Re-check under the lock: a concurrent process may have renewed while
	// we waited, and the new certificate is already on disk.
	if cert, err := pki.ParseCertificateFile(c.cfg.ClientCert); err == nil {
		lifetime := cert.NotAfter.Sub(cert.NotBefore)
		if lifetime > 0 && time.Until(cert.NotAfter)*3 >= lifetime {
			// Fresh enough again — rebuild the transport with the new pair
			// and be done.
			return c.rebuildTransport()
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		return err
	}
	resp, err := c.doRaw("POST", "/v1/mtls/renew", map[string]any{"csr": string(csrPEM)})
	if err != nil {
		return err
	}
	if resp.Status >= 400 {
		if resp.Status == 401 {
			return fmt.Errorf("the server rejected the client certificate for renewal (HTTP 401): the certificate is unknown, revoked or expired — ask the operator to mint a new enrollment token")
		}
		return fmt.Errorf("renewal failed: HTTP %d: %s", resp.Status, string(resp.Body))
	}
	var out struct {
		Certificate string `json:"certificate"`
		Serial      string `json:"serial"`
		ExpiresAt   string `json:"expires_at"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.Certificate == "" {
		return fmt.Errorf("the renewal response contains no certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	// Sanity before anything is written: the new certificate must match the
	// new key.
	if _, err := tls.X509KeyPair([]byte(out.Certificate), keyPEM); err != nil {
		return fmt.Errorf("the renewed certificate does not match the new key: %w", err)
	}
	// Atomic replacement (temp + rename), both while holding the lock.
	if err := atomicWriteClientFile(c.cfg.ClientKey, keyPEM, 0o600); err != nil {
		return err
	}
	if err := atomicWriteClientFile(c.cfg.ClientCert, []byte(out.Certificate), 0o644); err != nil {
		return err
	}
	// Rebuild the transport with the fresh pair for every following request.
	return c.rebuildTransport()
}

// rebuildTransport rebuilds the HTTP client with the key pair currently on
// disk (used by the renewal and by the lock-contention shortcut above).
func (c *Client) rebuildTransport() error {
	tr, err := transportWithRoots(c.cfg.CAFile)
	if err != nil {
		return err
	}
	if err := loadClientPair(tr, c.cfg.ClientCert, c.cfg.ClientKey); err != nil {
		return err
	}
	c.mu.Lock()
	c.http = &http.Client{Transport: tr, Timeout: 120 * time.Second}
	c.mu.Unlock()
	return nil
}

// atomicWriteClientFile writes a client credential atomically (temp +
// rename) with the requested mode.
func atomicWriteClientFile(path string, data []byte, mode os.FileMode) error {
	if path == "" {
		return fmt.Errorf("no path configured for a client credential")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d", filepath.Base(path), os.Getpid()))
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// runMTLS dispatches `aiploy mtls ...`. It exits with 0/1/2 (like runCA).
func runMTLS(args []string) int {
	if len(args) == 0 {
		mtlsUsage()
		return 2
	}
	switch args[0] {
	case "enroll":
		return mtlsEnroll(args[1:])
	case "enroll-token":
		return mtlsEnrollToken(args[1:])
	case "list":
		return mtlsList(args[1:])
	case "revoke":
		return mtlsRevoke(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "fehler: unknown mtls command %q\n", args[0])
		mtlsUsage()
		return 2
	}
}

func mtlsUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  aiploy mtls enroll --enroll-token-file F [--label L] [--enroll-url URL]
  aiploy mtls enroll-token --token-id tok_x [--label L] [--ttl-minutes N]
  aiploy mtls list
  aiploy mtls revoke <serial>`)
}

// mtlsEnroll generates a key locally, posts a CSR to the enroll URL (with
// the configured CA file for TLS verification and without a client
// certificate) and stores client.key 0600 and client.crt 0644 next to the
// config. The response carries the client CA certificate, which is stored as
// well.
func mtlsEnroll(args []string) int {
	fs := flag.NewFlagSet("mtls enroll", flag.ContinueOnError)
	tokenFile := fs.String("enroll-token-file", "", "file with the enrollment token (required)")
	label := fs.String("label", "", "label for the certificate")
	enrollURL := fs.String("enroll-url", "", "enrollment URL (overrides the config)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tokenFile == "" {
		fmt.Fprintln(os.Stderr, "fehler: --enroll-token-file is required")
		return 2
	}
	secret, err := os.ReadFile(*tokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: enrollment token file: %v\n", err)
		return 1
	}
	token := strings.TrimSpace(string(secret))
	if token == "" {
		fmt.Fprintln(os.Stderr, "fehler: the enrollment token file is empty")
		return 1
	}
	cfg, err := loadConfigLenient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 2
	}
	url := *enrollURL
	if url == "" {
		url = cfg.EnrollURL
	}
	if url == "" {
		fmt.Fprintln(os.Stderr, "fehler: no enrollment URL configured (--enroll-url or enroll_url in the config)")
		return 2
	}
	// The key never leaves the machine — only its CSR does.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	// No client certificate, no API token: the enrollment credential carries
	// the binding.
	resp, err := postJSONTo(url, "/v1/mtls/enroll", map[string]any{
		"enroll_token": token,
		"csr":          string(csrPEM),
		"label":        *label,
	}, cfg.CAFile, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: the enrollment host is unreachable (%s): %v\n", url, err)
		return 1
	}
	if resp.Status >= 400 {
		msg := enrollmentRefusalMessage(resp.Status, resp.Body)
		if msg == "" {
			msg = fmt.Sprintf("enrollment failed: HTTP %d: %s", resp.Status, string(resp.Body))
		}
		fmt.Fprintln(os.Stderr, "fehler: "+msg)
		return 1
	}
	var out struct {
		Certificate   string `json:"certificate"`
		CACertificate string `json:"ca_certificate"`
		Serial        string `json:"serial"`
		ExpiresAt     string `json:"expires_at"`
		TokenID       string `json:"token_id"`
		Label         string `json:"label"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.Certificate == "" {
		fmt.Fprintf(os.Stderr, "fehler: the enrollment response contains no certificate\n")
		return 1
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	// Sanity: the issued certificate must match the local key.
	if _, err := tls.X509KeyPair([]byte(out.Certificate), keyPEM); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: the issued certificate does not match the local key: %v\n", err)
		return 1
	}
	base := strings.TrimSuffix(configPath(), filepath.Ext(configPath()))
	keyPath := base + ".key"
	certPath := base + ".crt"
	if err := atomicWriteClientFile(keyPath, keyPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: write %s: %v\n", keyPath, err)
		return 1
	}
	if err := atomicWriteClientFile(certPath, []byte(out.Certificate), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: write %s: %v\n", certPath, err)
		return 1
	}
	if out.CACertificate != "" {
		caPath := filepath.Join(filepath.Dir(keyPath), "client-ca.crt")
		if err := atomicWriteClientFile(caPath, []byte(out.CACertificate), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "warn: write %s: %v\n", caPath, err)
		}
	}
	fmt.Printf("serial:      %s\nexpires_at:  %s\nkey:         %s\ncertificate: %s\n", out.Serial, out.ExpiresAt, keyPath, certPath)
	fmt.Printf("add to the client config:\n  \"client_cert\": %q,\n  \"client_key\": %q\n", certPath, keyPath)
	return 0
}

// enrollmentRefusalMessage maps an enrollment refusal to a precise message.
// Two different 429s exist: the per-IP rate limit of the enroll listener
// (rate_limited, transient) and the certificate cap of the token
// (mtls_cert_limit) — the messages must not mix them up. An empty result
// means "unknown refusal, print the body".
func enrollmentRefusalMessage(status int, body []byte) string {
	switch status {
	case 401:
		return "enrollment refused (HTTP 401): the enrollment token is invalid, already used or expired — ask the operator to mint a new one (aiploy mtls enroll-token)"
	case 403:
		return "enrollment refused (HTTP 403): this source is not allowed to enroll (mtls_enroll_cidrs)"
	case 409:
		return "enrollment refused (HTTP 409): mTLS is disabled on the platform (mtls_mode: off)"
	case 429:
		if apiErrCode(body) == "mtls_cert_limit" {
			return "enrollment refused (HTTP 429): the certificate limit of the token is exhausted — the operator can revoke certificates (aiploy mtls revoke <serial>)"
		}
		return "enrollment refused (HTTP 429): rate limited — too many attempts from this source, retry in a minute"
	}
	return ""
}

// apiErrCode extracts the error code ("error.code") from an API response
// body, or "" when there is none.
func apiErrCode(body []byte) string {
	var m struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return ""
	}
	return m.Error.Code
}

// mtlsEnrollToken mints a one-time enrollment credential (operator only).
func mtlsEnrollToken(args []string) int {
	fs := flag.NewFlagSet("mtls enroll-token", flag.ContinueOnError)
	tokenID := fs.String("token-id", "", "API token id (tok_..., required)")
	label := fs.String("label", "", "label for the enrollment")
	ttl := fs.Int("ttl-minutes", 0, "TTL in minutes (default 60)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tokenID == "" {
		fmt.Fprintln(os.Stderr, "fehler: --token-id is required")
		return 2
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	body := map[string]any{"token_id": *tokenID, "label": *label}
	if *ttl > 0 {
		body["ttl_minutes"] = *ttl
	}
	m, _, err := client.call("POST", "/v1/mtls/enroll-tokens", body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}

// mtlsList lists the client certificates (operator only).
func mtlsList(args []string) int {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	m, _, err := client.call("GET", "/v1/mtls/certs", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}

// mtlsRevoke revokes one certificate by serial (operator only).
func mtlsRevoke(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "fehler: mtls revoke <serial>")
		return 2
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	m, _, err := client.call("DELETE", "/v1/mtls/certs/"+args[0], nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}

// postJSON posts a JSON body to base+path. TLS uses the given CA file (empty:
// system roots); when a bearer token is given it is sent, otherwise not.
func postJSONTo(base, path string, body any, caFile, bearer string) (apiResp, error) {
	tr, err := transportWithRoots(caFile)
	if err != nil {
		return apiResp{}, err
	}
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	data, err := json.Marshal(body)
	if err != nil {
		return apiResp{}, err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(data))
	if err != nil {
		return apiResp{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return apiResp{}, err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	return apiResp{Status: resp.StatusCode, Body: bodyBytes}, nil
}
