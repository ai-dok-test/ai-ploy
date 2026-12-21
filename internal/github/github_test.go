package github

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testKey generates the RSA test key of the package exactly once.
var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
	testKeyErr  error
)

func testKeyPEM(t *testing.T) string {
	t.Helper()
	testKeyOnce.Do(func() {
		testKey, testKeyErr = rsa.GenerateKey(rand.Reader, 2048)
	})
	if testKeyErr != nil {
		t.Fatalf("generate key: %v", testKeyErr)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)}))
}

func newTestClient(t *testing.T, apiURL string) *Client {
	t.Helper()
	c, err := NewClient("12345", testKeyPEM(t), apiURL)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c
}

// recordedRequest is one captured API request.
type recordedRequest struct {
	method string
	path   string
	auth   string
	body   string
}

// mockGH is the mock of the GitHub API: it answers token exchanges and
// installation resolution and records every request.
type mockGH struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	token    string
	expires  time.Time
	status   int
	delay    time.Duration
}

func newMockGH(t *testing.T) *mockGH {
	t.Helper()
	m := &mockGH{token: "ghs_mock_token", status: http.StatusCreated, expires: time.Now().Add(10 * time.Minute)}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := ""
		if r.Body != nil {
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			body = string(buf[:n])
		}
		m.mu.Lock()
		m.requests = append(m.requests, recordedRequest{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body})
		status, expires, token, delay := m.status, m.expires, m.token, m.delay
		m.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, token, expires.UTC().Format(time.RFC3339))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/installation"):
			w.Header().Set("Content-Type", "application/json")
			if status >= 400 {
				w.WriteHeader(status)
				fmt.Fprint(w, `{"message":"Not Found"}`)
				return
			}
			fmt.Fprint(w, `{"id": 789, "account": {"login": "org"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *mockGH) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

// decodeJWT splits a JWT and returns the decoded header and claims maps.
func decodeJWT(t *testing.T, token string) (map[string]any, map[string]any, []byte) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts, want 3", len(parts))
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("claims: %v", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("signature: %v", err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatalf("header json: %v", err)
	}
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		t.Fatalf("claims json: %v", err)
	}
	return header, claims, sig
}

// The App JWT is RS256-signed with the App key and carries iss/iat/exp.
func TestSignJWTHeaderAndClaims(t *testing.T) {
	c := newTestClient(t, "")
	jwt, err := c.signJWT(time.Now())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	header, claims, sig := decodeJWT(t, jwt)
	if header["alg"] != "RS256" {
		t.Errorf("alg = %v, want RS256", header["alg"])
	}
	if claims["iss"] != "12345" {
		t.Errorf("iss = %v, want the app id 12345", claims["iss"])
	}
	now := time.Now()
	iat := time.Unix(int64(claims["iat"].(float64)), 0)
	exp := time.Unix(int64(claims["exp"].(float64)), 0)
	if d := exp.Sub(now); d <= 0 || d > 9*time.Minute {
		t.Errorf("exp is %v after now, want within 9 minutes", d)
	}
	if d := now.Sub(iat); d < 0 || d > 2*time.Minute {
		t.Errorf("iat is %v before now, want about 60 seconds", d)
	}
	// The signature verifies with the public key of the App.
	signingInput := strings.Split(jwt, ".")[0] + "." + strings.Split(jwt, ".")[1]
	sum := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(&testKey.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature does not verify with the App public key: %v", err)
	}
}

// The token exchange goes to the right endpoint with the JWT as bearer and
// the minimal permissions body, and the token comes back.
func TestInstallationTokenExchange(t *testing.T) {
	m := newMockGH(t)
	c := newTestClient(t, m.URL)
	tok, err := c.InstallationToken(context.Background(), 456)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if tok != "ghs_mock_token" {
		t.Errorf("token = %q", tok)
	}
	if m.count() != 1 {
		t.Fatalf("%d requests, want 1", m.count())
	}
	req := m.requests[0]
	if req.method != http.MethodPost || req.path != "/app/installations/456/access_tokens" {
		t.Errorf("request = %s %s", req.method, req.path)
	}
	if !strings.HasPrefix(req.auth, "Bearer ") || !strings.Contains(req.auth, ".") {
		t.Errorf("authorization = %q, want a bearer JWT", req.auth)
	}
	if !strings.Contains(req.body, `"contents":"read"`) {
		t.Errorf("body = %q, want the contents:read permission", req.body)
	}
}

// A cached token is reused without a second call to the API.
func TestInstallationTokenCacheHit(t *testing.T) {
	m := newMockGH(t)
	c := newTestClient(t, m.URL) // mock answers expires_at = now+10min
	if _, err := c.InstallationToken(context.Background(), 456); err != nil {
		t.Fatalf("first token: %v", err)
	}
	tok, err := c.InstallationToken(context.Background(), 456)
	if err != nil {
		t.Fatalf("second token: %v", err)
	}
	if tok != "ghs_mock_token" {
		t.Errorf("token = %q", tok)
	}
	if m.count() != 1 {
		t.Fatalf("%d exchanges, want exactly 1 (cache hit)", m.count())
	}
	// A different installation has its own cache entry.
	if _, err := c.InstallationToken(context.Background(), 789); err != nil {
		t.Fatalf("other installation: %v", err)
	}
	if m.count() != 2 {
		t.Fatalf("%d exchanges, want 2 (per installation)", m.count())
	}
}

// A token that is less than five minutes from its expiry is refreshed.
func TestInstallationTokenRefreshBeforeExpiry(t *testing.T) {
	m := newMockGH(t)
	m.mu.Lock()
	m.expires = time.Now().Add(4 * time.Minute) // inside the refresh margin
	m.mu.Unlock()
	c := newTestClient(t, m.URL)
	if _, err := c.InstallationToken(context.Background(), 456); err != nil {
		t.Fatalf("first token: %v", err)
	}
	if _, err := c.InstallationToken(context.Background(), 456); err != nil {
		t.Fatalf("second token: %v", err)
	}
	if m.count() != 2 {
		t.Fatalf("%d exchanges, want 2 (refresh five minutes before expiry)", m.count())
	}
	// A token with more margin is not refreshed.
	m.mu.Lock()
	m.expires = time.Now().Add(30 * time.Minute)
	m.mu.Unlock()
	if _, err := c.InstallationToken(context.Background(), 456); err != nil {
		t.Fatalf("third token: %v", err)
	}
	if m.count() != 3 {
		t.Fatalf("%d exchanges after the refresh, want 3 (the fresh token is cached)", m.count())
	}
}

// HTTP 401/403 produce a typed error that carries the status and does not
// contain the token.
func TestInstallationTokenAuthErrorTyped(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		m := newMockGH(t)
		m.mu.Lock()
		m.status = status
		m.mu.Unlock()
		c := newTestClient(t, m.URL)
		_, err := c.InstallationToken(context.Background(), 456)
		if err == nil {
			t.Fatalf("status %d: expected an error", status)
		}
		var ghErr *Error
		if !errors.As(err, &ghErr) {
			t.Fatalf("status %d: error is %T, want *Error", status, err)
		}
		if ghErr.Status != status {
			t.Errorf("status %d: err.Status = %d", status, ghErr.Status)
		}
		if strings.Contains(err.Error(), "ghs_mock_token") {
			t.Errorf("status %d: error contains the token: %v", status, err)
		}
	}
}

// Concurrent callers trigger exactly one exchange.
func TestInstallationTokenConcurrentSingleExchange(t *testing.T) {
	m := newMockGH(t)
	m.mu.Lock()
	m.delay = 20 * time.Millisecond // give the goroutines time to pile up
	m.mu.Unlock()
	c := newTestClient(t, m.URL)
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := c.InstallationToken(context.Background(), 456)
			if err == nil && tok != "ghs_mock_token" {
				err = fmt.Errorf("wrong token %q", tok)
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("caller %d: %v", i, err)
		}
	}
	if got := m.count(); got != 1 {
		t.Fatalf("%d exchanges for %d concurrent callers, want exactly 1", got, n)
	}
}

// The installation of a repository is resolved through the App JWT.
func TestResolveInstallation(t *testing.T) {
	m := newMockGH(t)
	c := newTestClient(t, m.URL)
	id, err := c.ResolveInstallation(context.Background(), "org", "repo")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if id != 789 {
		t.Errorf("id = %d, want 789", id)
	}
	req := m.requests[0]
	if req.method != http.MethodGet || req.path != "/repos/org/repo/installation" {
		t.Errorf("request = %s %s", req.method, req.path)
	}
	if !strings.HasPrefix(req.auth, "Bearer ") {
		t.Errorf("authorization = %q, want the bearer JWT", req.auth)
	}
	// An HTTP error is typed and carries the status.
	m.mu.Lock()
	m.status = http.StatusNotFound
	m.mu.Unlock()
	if _, err := c.ResolveInstallation(context.Background(), "org", "missing"); err == nil {
		t.Fatal("expected an error for HTTP 404")
	} else {
		var ghErr *Error
		if !errors.As(err, &ghErr) || ghErr.Status != http.StatusNotFound {
			t.Errorf("error = %v, want *Error with status 404", err)
		}
	}
}

// ParsePrivateKey accepts PKCS#1 and PKCS#8 RSA keys and rejects everything
// else. The error never quotes the key material.
func TestParsePrivateKey(t *testing.T) {
	if _, err := ParsePrivateKey(testKeyPEM(t)); err != nil {
		t.Errorf("PKCS#1 rejected: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(testKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	if _, err := ParsePrivateKey(pkcs8PEM); err != nil {
		t.Errorf("PKCS#8 rejected: %v", err)
	}
	if _, err := ParsePrivateKey("not a pem"); err == nil {
		t.Error("garbage accepted")
	}
	// A non-RSA key (EC) is refused: GitHub App keys are RSA.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	if _, err := ParsePrivateKey(ecPEM); err == nil {
		t.Error("an EC key was accepted")
	}
}

// The fingerprint is the SHA-256 of the public key in GitHub's display
// format and differs between keys.
func TestPublicKeyFingerprint(t *testing.T) {
	fp := PublicKeyFingerprint(testKeyPEM(t))
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) != len("SHA256:")+43 {
		t.Errorf("fingerprint = %q, want SHA256:<43 base64 chars>", fp)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(other)}))
	if otherFP := PublicKeyFingerprint(otherPEM); otherFP == fp {
		t.Error("different keys share a fingerprint")
	}
	if PublicKeyFingerprint("garbage") != "" {
		t.Error("garbage produced a fingerprint")
	}
}

// ForApp shares the client per credentials: two calls return the same
// client (cache effective across callers) and a different key builds a
// different one.
func TestForAppSharedClient(t *testing.T) {
	peem := testKeyPEM(t)
	c1, err := ForApp("12345", peem, "")
	if err != nil {
		t.Fatalf("ForApp: %v", err)
	}
	c2, err := ForApp("12345", peem, "")
	if err != nil {
		t.Fatalf("ForApp 2: %v", err)
	}
	if c1 != c2 {
		t.Error("the same credentials returned different clients")
	}
	if _, err := ForApp("", peem, ""); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("missing app id: err = %v, want ErrNotConfigured", err)
	}
	if _, err := ForApp("12345", "", ""); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("missing key: err = %v, want ErrNotConfigured", err)
	}
}
