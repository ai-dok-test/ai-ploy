package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aiploy/internal/pki"
)

// testRootCA generates a self-signed platform root (the pinned anchor of the
// tests).
func testRootCA(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	certPEM, keyPEM, err := pki.GenerateSelfSignedCA(cn, 3650)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

// testServerCert signs a server certificate for the given DNS names with the
// test root.
func testServerCert(t *testing.T, caCertPEM, caKeyPEM []byte, dnsNames ...string) tls.Certificate {
	t.Helper()
	ca, err := pki.ParseCertificatePEM(caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := pki.ParsePrivateKeyPEM(caKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// startTLSTestServer starts a TLS test server; dialFor maps a platform name
// (e.g. api.test.lan) to its listener.
func startTLSTestServer(t *testing.T, cert tls.Certificate, handler http.Handler, clientAuth *tls.ClientAuthType, clientCAs []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if clientAuth != nil {
		srv.TLS.ClientAuth = *clientAuth
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(clientCAs)
		srv.TLS.ClientCAs = pool
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// nameDialer maps platform names to a listener address (plain TCP — the
// transport performs the TLS handshake itself).
func nameDialer(routes map[string]string) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target, ok := routes[host]
		if !ok {
			return nil, errors.New("no route to " + host)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func listenerAddr(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return srv.Listener.Addr().String()
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "role": "operator"})
	})
}

// TestTransportWithRootsPinned: the pinned root is the whole trust anchor —
// it is accepted, a wrong hostname and a certificate of another CA are
// refused.
func TestTransportWithRootsPinned(t *testing.T) {
	rootPEM, rootKeyPEM := testRootCA(t, "ai-ploy test root A")
	cert := testServerCert(t, rootPEM, rootKeyPEM, "api.test.lan")
	srv := startTLSTestServer(t, cert, okHandler(), nil, nil)

	dial := nameDialer(map[string]string{"api.test.lan": listenerAddr(t, srv)})
	c, err := New(Config{API: "https://api.test.lan", Token: "tok", RootPEM: rootPEM, DialContext: dial})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Do("GET", "/v1/whoami", nil); err != nil || r.Status != 200 {
		t.Fatalf("pinned root refused: status=%d err=%v", r.Status, err)
	}

	// Wrong hostname: the certificate is valid for another name.
	certOther := testServerCert(t, rootPEM, rootKeyPEM, "other.test.lan")
	srvWrong := startTLSTestServer(t, certOther, okHandler(), nil, nil)
	dial = nameDialer(map[string]string{"api.test.lan": listenerAddr(t, srvWrong)})
	c, err = New(Config{API: "https://api.test.lan", Token: "tok", RootPEM: rootPEM, DialContext: dial})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("GET", "/v1/whoami", nil); err == nil {
		t.Fatal("a wrong hostname was accepted")
	}

	// Foreign CA: the server presents a certificate of another CA, the
	// pinned root is the first one — refused.
	rootBPEM, rootBKeyPEM := testRootCA(t, "ai-ploy test root B")
	certB := testServerCert(t, rootBPEM, rootBKeyPEM, "api.test.lan")
	srvB := startTLSTestServer(t, certB, okHandler(), nil, nil)
	dial = nameDialer(map[string]string{"api.test.lan": listenerAddr(t, srvB)})
	c, err = New(Config{API: "https://api.test.lan", Token: "tok", RootPEM: rootPEM, DialContext: dial})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("GET", "/v1/whoami", nil); err == nil {
		t.Fatal("a certificate of another CA was accepted")
	}
}

// TestPostJSONBearer: the bearer token is sent only when given.
func TestPostJSONBearer(t *testing.T) {
	var mu sync.Mutex
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	if _, err := PostJSON(srv.URL, "/v1/mtls/enroll", map[string]any{"a": 1}, nil, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := PostJSON(srv.URL, "/v1/mtls/enroll", map[string]any{"a": 1}, nil, ""); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auth) != 2 || auth[0] != "Bearer tok" || auth[1] != "" {
		t.Fatalf("authorization headers = %q, want [Bearer tok, \"\"]", auth)
	}
}

// enrollFixture is a fake enroll listener with its own client CA; the first
// use of the token succeeds, every later one is refused.
func enrollFixture(t *testing.T) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	caCertPEM, _ := os.ReadFile(filepath.Join(dir, pki.ClientCACertFile))
	caKeyPEM, _ := os.ReadFile(filepath.Join(dir, pki.ClientCAKeyFile))
	used := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mtls/enroll", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EnrollToken string `json:"enroll_token"`
			CSR         string `json:"csr"`
			Label       string `json:"label"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.EnrollToken != "enr_ok" || used[body.EnrollToken] {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_enroll_token","message":"bad token"}}`))
			return
		}
		used[body.EnrollToken] = true
		csr, err := pki.ParseCSRPEM([]byte(body.CSR))
		if err != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_fix", 168*time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate":    string(certPEM),
			"ca_certificate": string(caCertPEM),
			"serial":         "abc123",
			"expires_at":     time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
			"token_id":       "tok_fix",
			"label":          body.Label,
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestEnrollFlow: the key is generated locally and returned (never sent),
// the certificate matches it, and a used enrollment token is a typed error
// with the status and code of the remote answer.
func TestEnrollFlow(t *testing.T) {
	srv := enrollFixture(t)
	res, err := Enroll(srv.URL, "enr_ok", "laptop", nil)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if res.TokenID != "tok_fix" || res.Serial != "abc123" || res.Label != "laptop" {
		t.Fatalf("enroll result incomplete: %+v", res)
	}
	if _, err := LoadClientPair([]byte(res.Certificate), res.KeyPEM); err != nil {
		t.Fatalf("the returned pair does not load: %v", err)
	}
	// The key was never sent: the request had only the CSR.
	_, err = Enroll(srv.URL, "enr_ok", "laptop", nil)
	var rerr *Error
	if !errors.As(err, &rerr) || rerr.Status != 401 || rerr.Code != "invalid_enroll_token" {
		t.Fatalf("second enroll err = %v, want 401 invalid_enroll_token", err)
	}
	if strings.Contains(err.Error(), "enr_ok") {
		t.Fatal("the error carries the token")
	}
}

// verifyClientIfGiven makes the test TLS server request (and verify) a
// client certificate without requiring one.
var verifyClientIfGiven = tls.VerifyClientCertIfGiven

// issueTestPair issues a client certificate pair from the test client CA in
// dir and returns cert PEM, key PEM and the serial (hex, like the renew
// responses and the Caddy stamp).
func issueTestPair(t *testing.T, dir, tokenID string, ttl time.Duration) ([]byte, []byte, string) {
	t.Helper()
	caCertPEM, err := os.ReadFile(filepath.Join(dir, pki.ClientCACertFile))
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(dir, pki.ClientCAKeyFile))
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
	_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, tokenID, ttl)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := pki.ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, pki.SerialHex(cert)
}

// TestRenewalPresentedToServer (blocker 1): after the renewal the client
// presents the NEW certificate — in memory mode and in file mode. The test
// server only accepts the renewed serial, so a client that still presented
// the original certificate would fail here.
func TestRenewalPresentedToServer(t *testing.T) {
	for _, mode := range []string{"memory", "file"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := pki.EnsureClientCA(dir); err != nil {
				t.Fatal(err)
			}
			caCertPEM, err := os.ReadFile(filepath.Join(dir, pki.ClientCACertFile))
			if err != nil {
				t.Fatal(err)
			}
			caKeyPEM, err := os.ReadFile(filepath.Join(dir, pki.ClientCAKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			firstCertPEM, firstKeyPEM, firstSerial := issueTestPair(t, dir, "tok_renew", 10*time.Minute) // below the threshold

			var mu sync.Mutex
			renewedSerial := ""
			var whoamiSerials []string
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
				_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_renew", 168*time.Hour)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				cert, err := pki.ParseCertificatePEM(certPEM)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				mu.Lock()
				renewedSerial = pki.SerialHex(cert)
				mu.Unlock()
				_, _ = w.Write(mustJSON(t, map[string]any{
					"certificate": string(certPEM),
					"serial":      renewedSerial,
					"expires_at":  time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
				}))
			})
			mux.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":{"code":"client_certificate_required","message":"no cert"}}`))
					return
				}
				seen := r.TLS.PeerCertificates[0].SerialNumber.Text(16)
				mu.Lock()
				whoamiSerials = append(whoamiSerials, seen)
				accepted := seen == renewedSerial
				mu.Unlock()
				if !accepted {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":{"code":"client_certificate_invalid","message":"old cert"}}`))
					return
				}
				_, _ = w.Write([]byte(`{"ok":true,"role":"operator"}`))
			})
			rootPEM, rootKeyPEM := testRootCA(t, "ai-ploy test root")
			srv := startTLSTestServer(t, testServerCert(t, rootPEM, rootKeyPEM, "api.test.lan"), mux, &verifyClientIfGiven, caCertPEM)

			dial := nameDialer(map[string]string{"api.test.lan": listenerAddr(t, srv)})
			var c *Client
			if mode == "memory" {
				c, err = New(Config{API: "https://api.test.lan", Token: "tok", RootPEM: rootPEM, CertPEM: firstCertPEM, KeyPEM: firstKeyPEM, DialContext: dial})
			} else {
				pairDir := t.TempDir()
				certPath := filepath.Join(pairDir, "client.crt")
				keyPath := filepath.Join(pairDir, "client.key")
				if err := os.WriteFile(certPath, firstCertPEM, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(keyPath, firstKeyPEM, 0o600); err != nil {
					t.Fatal(err)
				}
				c, err = New(Config{API: "https://api.test.lan", Token: "tok", RootPEM: rootPEM, CertFile: certPath, KeyFile: keyPath, DialContext: dial})
			}
			if err != nil {
				t.Fatal(err)
			}
			// The renewal happens before the request: the very first request
			// must already present the renewed certificate.
			if r, err := c.Do("GET", "/v1/whoami", nil); err != nil || r.Status != 200 {
				t.Fatalf("the renewed certificate was not presented: status=%d err=%v", r.Status, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if renewedSerial == "" || renewedSerial == firstSerial {
				t.Fatalf("renewed serial %q (first %q)", renewedSerial, firstSerial)
			}
			if len(whoamiSerials) == 0 || whoamiSerials[0] != renewedSerial {
				t.Fatalf("the server saw serials %v, want [%s]", whoamiSerials, renewedSerial)
			}
		})
	}
}

// TestRenewMemoryMode: below a third of the lifetime the in-memory client
// renews before the request, the hook sees the fresh pair, and the throttle
// prevents a second renewal within the minute.
func TestRenewMemoryMode(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	caCertPEM, _ := os.ReadFile(filepath.Join(dir, pki.ClientCACertFile))
	caKeyPEM, _ := os.ReadFile(filepath.Join(dir, pki.ClientCAKeyFile))

	newClientCert := func(ttl time.Duration) (certPEM, keyPEM []byte) {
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
		_, certPEM, err = pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_renew", ttl)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}

	var mu sync.Mutex
	renews := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/mtls/renew" {
			var body struct {
				CSR string `json:"csr"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			csr, err := pki.ParseCSRPEM([]byte(body.CSR))
			if err != nil {
				http.Error(w, "bad csr", http.StatusBadRequest)
				return
			}
			_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_renew", 168*time.Hour)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			mu.Lock()
			renews++
			mu.Unlock()
			_, _ = w.Write(mustJSON(t, map[string]any{
				"certificate": string(certPEM),
				"serial":      "fedcba",
				"expires_at":  time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
			}))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	certPEM, keyPEM := newClientCert(10 * time.Minute) // below the threshold
	var hookPair [2][]byte
	hookCalled := false
	c, err := New(Config{
		API: srv.URL, Token: "tok", CertPEM: certPEM, KeyPEM: keyPEM,
		RenewHook: func(cp, kp []byte) error {
			hookPair = [2][]byte{cp, kp}
			hookCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("GET", "/v1/whoami", nil); err != nil {
		t.Fatalf("request with renewal: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if renews != 1 {
		t.Fatalf("renews = %d, want 1", renews)
	}
	if !hookCalled {
		t.Fatal("the renew hook was not called")
	}
	if _, err := LoadClientPair(hookPair[0], hookPair[1]); err != nil {
		t.Fatalf("the hooked pair does not load: %v", err)
	}
	// Throttled: a second request within the minute does not renew again.
	if _, err := c.Do("GET", "/v1/whoami", nil); err != nil {
		t.Fatal(err)
	}
	if renews != 1 {
		t.Fatalf("renews after the second request = %d, want 1", renews)
	}
	// A fresh certificate is not renewed.
	freshCert, freshKey := newClientCert(168 * time.Hour)
	c2, err := New(Config{API: srv.URL, Token: "tok", CertPEM: freshCert, KeyPEM: freshKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Do("GET", "/v1/whoami", nil); err != nil {
		t.Fatal(err)
	}
	if renews != 1 {
		t.Fatalf("a fresh certificate was renewed (renews=%d)", renews)
	}
}

// TestSendCapsResponseStopsReading (blocker 2): an answer one byte over the
// cap is ErrResponseTooLarge and the client stops reading — the server,
// blocked after writing exactly cap+1 bytes, is not waited for.
func TestSendCapsResponseStopsReading(t *testing.T) {
	const limit = int64(512 << 10)
	releaseCh := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
	var written atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		chunk := make([]byte, 32<<10)
		for i := 0; i < 16; i++ { // exactly the cap
			if _, err := w.Write(chunk); err != nil {
				return
			}
			written.Add(int64(len(chunk)))
			f.Flush()
		}
		if _, err := w.Write([]byte("x")); err != nil { // one byte over the cap
			return
		}
		written.Add(1)
		f.Flush()
		<-releaseCh // never reached by a capped client
	}))
	t.Cleanup(srv.Close) // runs after the release (LIFO)
	t.Cleanup(release)

	c, err := New(Config{API: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		r   Resp
		err error
	}
	ch := make(chan result, 1)
	go func() {
		r, err := c.DoCapped("GET", "/v1/big", nil, nil, limit)
		ch <- result{r, err}
	}()
	select {
	case res := <-ch:
		if !errors.Is(res.err, ErrResponseTooLarge) {
			t.Fatalf("err = %v, want ErrResponseTooLarge", res.err)
		}
		// The server wrote exactly cap+1 bytes and then blocked: the client
		// read to the cap and no further.
		if got := written.Load(); got != limit+1 {
			t.Fatalf("the server wrote %d bytes before blocking, want %d", got, limit+1)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read did not stop at the cap (unbounded read blocks on the server)")
	}
	release()
}

// TestDefaultCapOnDo: plain Do is capped as well (DefaultMaxResponse) — an
// answer larger than that is ErrResponseTooLarge.
func TestDefaultCapOnDo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, DefaultMaxResponse+1))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{API: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("GET", "/v1/big", nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

// TestRenewResponseTooLarge (blocker 2): an oversized renewal answer aborts
// the renewal with ErrResponseTooLarge.
func TestRenewResponseTooLarge(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := issueTestPair(t, dir, "tok_renew", 10*time.Minute) // below the threshold
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, DefaultMaxResponse+1))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{API: srv.URL, Token: "tok", CertPEM: certPEM, KeyPEM: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do("GET", "/v1/whoami", nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestDoCappedCapsResponse: a capped response larger than the limit is an
// error, not a truncation.
func TestDoCappedCapsResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, strings.NewReader(strings.Repeat("x", 4096)))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{API: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DoCapped("GET", "/v1/x", nil, nil, 1024); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
	if r, err := c.DoCapped("GET", "/v1/x", nil, nil, 8192); err != nil || len(r.Body) != 4096 {
		t.Fatalf("within the limit: len=%d err=%v", len(r.Body), err)
	}
}

// TestAtomicWriteFile: content, mode and no temp files left behind.
func TestAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "client.key")
	if err := AtomicWriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "secret" {
		t.Fatalf("read back: %q err=%v", data, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	if err := AtomicWriteFile("", []byte("x"), 0o600); err == nil {
		t.Fatal("an empty path must be an error")
	}
}
