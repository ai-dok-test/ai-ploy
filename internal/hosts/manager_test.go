package hosts

// The fake remote platform of the tests: a plain listener that serves the
// root (http://ca.<domain>/root.crt), a TLS listener for
// https://api.<domain> (optionally with client certificate requirement, at
// the TLS layer or at the API layer) and one for https://enroll.<domain>.
// The dialer of the manager maps the platform names to these listeners.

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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/client"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// fixtureToken is a token of the fake platform.
type fixtureToken struct {
	id      string
	secret  string
	name    string
	role    string
	revoked bool
}

// fixtureEnroll is a minted enrollment credential of the fake platform.
type fixtureEnroll struct {
	tokenID string
	used    bool
}

// fixturePlatform is the fake remote installation.
type fixturePlatform struct {
	t      *testing.T
	domain string

	rootPEM, rootKeyPEM []byte
	clientCADir         string

	plain  *httptest.Server
	api    *httptest.Server
	enroll *httptest.Server

	mu               sync.Mutex
	tokens           map[string]*fixtureToken
	enrollTokens     map[string]*fixtureEnroll
	createdTokens    []*fixtureToken
	deletedTokenIDs  []string
	enrollCallsDone  int
	enrollEnabled    bool
	failSecondEnroll bool
	failDelete       bool
	hugeWhoami       bool
	renews           int
	healthFail       bool
	apiLayerRequired bool
	dead             bool
}

// newFixturePlatform builds the fake platform. required = the TLS listener
// demands a client certificate (mtls_mode: required behind Caddy).
func newFixturePlatform(t *testing.T, domain string, required bool) *fixturePlatform {
	t.Helper()
	rootPEM, rootKeyPEM, err := pki.GenerateSelfSignedCA("ai-ploy test root", 3650)
	if err != nil {
		t.Fatal(err)
	}
	clientCADir := t.TempDir()
	if err := pki.EnsureClientCA(clientCADir); err != nil {
		t.Fatal(err)
	}
	clientCAPEM, err := os.ReadFile(filepath.Join(clientCADir, pki.ClientCACertFile))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixturePlatform{
		t: t, domain: domain,
		rootPEM: rootPEM, rootKeyPEM: rootKeyPEM,
		clientCADir:      clientCADir,
		tokens:           map[string]*fixtureToken{},
		enrollTokens:     map[string]*fixtureEnroll{},
		apiLayerRequired: false,
	}

	apiCert := fixtureServerCert(t, rootPEM, rootKeyPEM, "api."+domain)
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /v1/whoami", f.handleWhoami)
	apiMux.HandleFunc("GET /v1/health", f.handleHealth)
	apiMux.HandleFunc("POST /v1/tokens", f.handleCreateToken)
	apiMux.HandleFunc("DELETE /v1/tokens/{id}", f.handleDeleteToken)
	apiMux.HandleFunc("POST /v1/mtls/enroll-tokens", f.handleEnrollTokens)
	apiMux.HandleFunc("POST /v1/mtls/renew", f.handleRenew)
	auth := tls.VerifyClientCertIfGiven // certificates are checked when presented
	if required {
		auth = tls.RequireAndVerifyClientCert
	}
	f.api = startFixtureTLS(t, apiCert, apiMux, auth, clientCAPEM)

	enrollCert := fixtureServerCert(t, rootPEM, rootKeyPEM, "enroll."+domain)
	enrollMux := http.NewServeMux()
	enrollMux.HandleFunc("POST /v1/mtls/enroll", f.handleEnroll)
	f.enroll = startFixtureTLS(t, enrollCert, enrollMux, tls.NoClientCert, nil)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /root.crt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(f.rootPEM)
	})
	f.plain = httptest.NewServer(mux)
	t.Cleanup(f.plain.Close)
	return f
}

// dial is the manager dialer: platform names route to the listeners.
func (f *fixturePlatform) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	dead := f.dead
	f.mu.Unlock()
	if dead {
		return nil, errors.New("connection refused (dead)")
	}
	var target string
	switch host {
	case "ca." + f.domain:
		target = strings.TrimPrefix(f.plain.URL, "http://")
	case "api." + f.domain:
		target = f.api.Listener.Addr().String()
	case "enroll." + f.domain:
		target = f.enroll.Listener.Addr().String()
	default:
		return nil, errors.New("no route to " + host)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

// addToken registers a token directly (server side).
func (f *fixturePlatform) addToken(name, role string) *fixtureToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := &fixtureToken{
		id:     "tok_fx" + strconv.Itoa(len(f.tokens)+1),
		secret: "aip_fx" + strconv.Itoa(len(f.tokens)+1) + "_" + strings.Repeat("s", 40),
		name:   name, role: role,
	}
	f.tokens[rec.secret] = rec
	return rec
}

// mintEnrollToken mints an enrollment credential directly (server side).
func (f *fixturePlatform) mintEnrollToken(tokenID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := "enr_fx" + strconv.Itoa(len(f.enrollTokens)+1)
	f.enrollTokens[s] = &fixtureEnroll{tokenID: tokenID}
	return s
}

// fingerprint is the pinned fingerprint of the fake platform root.
func (f *fixturePlatform) fingerprint() string {
	cert, err := pki.ParseCertificatePEM(f.rootPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	return "sha256:" + pki.FingerprintCert(cert)
}

// hostLine is the installer host line of the fake platform.
func (f *fixturePlatform) hostLine(operator string) string {
	return "aiploy-host: domain=" + f.domain + " api=https://api." + f.domain +
		" fingerprint=" + f.fingerprint() + " operator=" + operator + " future=ignored"
}

func bearerToken(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// peerCert returns the presented client certificate (nil when none).
func peerCert(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrJSON(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": code}})
}

// authOK checks bearer + certificate binding (the CN of the certificate
// names the token it was issued for, like aiploy-<token id>).
func (f *fixturePlatform) authOK(r *http.Request) *fixtureToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := f.tokens[bearerToken(r)]
	if rec == nil || rec.revoked {
		return nil
	}
	if cert := peerCert(r); cert != nil && cert.Subject.CommonName != "aiploy-"+rec.id {
		return nil
	}
	return rec
}

func (f *fixturePlatform) handleWhoami(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	huge := f.hugeWhoami
	f.mu.Unlock()
	if huge {
		// Blocker 2: an oversized answer must abort the attach.
		_, _ = w.Write(make([]byte, client.DefaultMaxResponse+1))
		return
	}
	cert := peerCert(r)
	rec := f.authOK(r)
	if rec == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	if cert == nil && f.apiLayerRequired {
		writeErrJSON(w, 401, "client_certificate_required")
		return
	}
	writeJSON(w, 200, map[string]any{"name": rec.name, "role": rec.role, "scope_project": ""})
}

func (f *fixturePlatform) handleHealth(w http.ResponseWriter, r *http.Request) {
	if f.authOK(r) == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	f.mu.Lock()
	fail := f.healthFail
	f.mu.Unlock()
	if fail {
		writeErrJSON(w, 503, "unhealthy")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "checks": map[string]any{"docker": "ok"}})
}

func (f *fixturePlatform) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	rec := f.authOK(r)
	if rec == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	if rec.role != "operator" {
		writeErrJSON(w, 403, "forbidden")
		return
	}
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	newRec := &fixtureToken{
		id:     "tok_fx" + strconv.Itoa(len(f.tokens)+1),
		secret: "aip_fx" + strconv.Itoa(len(f.tokens)+1) + "_" + strings.Repeat("n", 40),
		name:   body.Name, role: body.Role,
	}
	f.tokens[newRec.secret] = newRec
	f.createdTokens = append(f.createdTokens, newRec)
	f.mu.Unlock()
	writeJSON(w, 201, map[string]any{"token": newRec.secret, "id": newRec.id, "name": newRec.name, "role": newRec.role})
}

func (f *fixturePlatform) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	if f.authOK(r) == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	f.mu.Lock()
	fail := f.failDelete
	f.mu.Unlock()
	if fail {
		writeErrJSON(w, 500, "internal")
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rec := range f.tokens {
		if rec.id == id {
			rec.revoked = true
			f.deletedTokenIDs = append(f.deletedTokenIDs, id)
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
	}
	writeErrJSON(w, 404, "not_found")
}

func (f *fixturePlatform) handleEnrollTokens(w http.ResponseWriter, r *http.Request) {
	rec := f.authOK(r)
	if rec == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	if rec.role != "operator" || peerCert(r) == nil {
		writeErrJSON(w, 403, "forbidden")
		return
	}
	var body struct {
		TokenID string `json:"token_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	secret := f.mintEnrollToken(body.TokenID)
	writeJSON(w, 201, map[string]any{"enroll_token": secret, "token_id": body.TokenID})
}

func (f *fixturePlatform) handleRenew(w http.ResponseWriter, r *http.Request) {
	cert := peerCert(r)
	rec := f.authOK(r)
	if rec == nil || cert == nil {
		writeErrJSON(w, 401, "unauthorized")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		writeErrJSON(w, 400, "invalid_csr")
		return
	}
	secret, serial := f.issueClientCert(csr, rec.id, 168*time.Hour)
	f.mu.Lock()
	f.renews++
	f.mu.Unlock()
	writeJSON(w, 201, map[string]any{
		"certificate": secret,
		"serial":      serial,
		"expires_at":  time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
	})
}

func (f *fixturePlatform) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EnrollToken string `json:"enroll_token"`
		CSR         string `json:"csr"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.enrollCallsDone++
	enrollEnabled := f.enrollEnabled
	failSecond := f.failSecondEnroll && f.enrollCallsDone >= 2
	rec := f.enrollTokens[body.EnrollToken]
	if rec != nil && rec.used {
		rec = nil
	}
	f.mu.Unlock()
	if !enrollEnabled || rec == nil {
		writeErrJSON(w, 401, "invalid_enroll_token")
		return
	}
	if failSecond {
		writeErrJSON(w, 500, "internal")
		return
	}
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		writeErrJSON(w, 400, "invalid_csr")
		return
	}
	certPEM, serial := f.issueClientCert(csr, rec.tokenID, 168*time.Hour)
	f.mu.Lock()
	rec.used = true
	f.mu.Unlock()
	caCertPEM, _ := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCACertFile))
	writeJSON(w, 201, map[string]any{
		"certificate":    certPEM,
		"ca_certificate": string(caCertPEM),
		"serial":         serial,
		"expires_at":     time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
		"token_id":       rec.tokenID,
	})
}

// issueClientCert signs a client certificate bound to the token id (the CN
// names the binding, like the real issuer).
func (f *fixturePlatform) issueClientCert(csr *x509.CertificateRequest, tokenID string, ttl time.Duration) (string, string) {
	caCertPEM, err := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCACertFile))
	if err != nil {
		f.t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCAKeyFile))
	if err != nil {
		f.t.Fatal(err)
	}
	_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, tokenID, ttl)
	if err != nil {
		f.t.Fatal(err)
	}
	cert, err := pki.ParseCertificatePEM(certPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(certPEM), pki.SerialHex(cert)
}

// fixtureServerCert signs a server certificate for the given names with the
// fake platform root.
func fixtureServerCert(t *testing.T, caCertPEM, caKeyPEM []byte, dnsNames ...string) tls.Certificate {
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

func startFixtureTLS(t *testing.T, cert tls.Certificate, handler http.Handler, clientAuth tls.ClientAuthType, clientCAs []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   clientAuth,
	}
	if len(clientCAs) > 0 {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(clientCAs)
		srv.TLS.ClientCAs = pool
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// openHostStore opens a store with the real migrations.
func openHostStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// newTestManager builds a manager wired to the fake platform.
func newTestManager(t *testing.T, st *store.Store, f *fixturePlatform) *Manager {
	t.Helper()
	mgr, err := NewManager(Config{
		Store:       st,
		Domain:      func() string { return "test-03.lan" },
		DialContext: f.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mgr
}

// attachInput is the minimal valid attach input for the fake platform.
func attachInput(name string, f *fixturePlatform, pasted *fixtureToken) AttachInput {
	return AttachInput{Name: name, Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret}
}

// TestAttachPlainHost (acceptance a): dedicated token created with the
// local domain in its name, the pasted token is not stored, no mTLS.
func TestAttachPlainHost(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator-pasted", "operator")

	h, err := mgr.Attach(attachInput("second", f, pasted))
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	row, ok := st.HostByName("second")
	if !ok {
		t.Fatal("the host was not stored")
	}
	if row.ID != h.ID || row.Domain != "test-04.lan" {
		t.Fatalf("wrong row: %+v", row)
	}
	if row.Token == pasted.secret || row.Token == "" {
		t.Fatal("the pasted token was stored (or no token at all)")
	}
	if row.MTLS || row.ClientCert != "" || row.ClientKey != "" {
		t.Fatalf("unexpected credentials on a plain host: %+v", row)
	}
	if row.RemoteTokenID == "" {
		t.Fatal("the remote token id is missing")
	}
	// The dedicated token exists on the fake host with the local domain in
	// its name and the operator role.
	f.mu.Lock()
	var dedicated *fixtureToken
	for _, rec := range f.createdTokens {
		if rec.secret == row.Token {
			dedicated = rec
		}
	}
	f.mu.Unlock()
	if dedicated == nil || dedicated.name != "dashboard@test-03.lan" || dedicated.role != "operator" {
		t.Fatalf("dedicated token wrong: %+v", dedicated)
	}
	// The pinned root is the fetched root (fingerprint matches).
	if got := EntryOf(row).CAFingerprint; got != f.fingerprint() {
		t.Fatalf("pinned fingerprint = %s, want %s", got, f.fingerprint())
	}
}

// TestAttachHostLine: the host line of the installer provides the fields;
// unknown fields are ignored.
func TestAttachHostLine(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator-pasted", "operator")

	h, err := mgr.Attach(AttachInput{Name: "second", Line: f.hostLine(pasted.secret)})
	if err != nil {
		t.Fatalf("attach via line: %v", err)
	}
	if h.Domain != "test-04.lan" || h.Token == "" {
		t.Fatalf("attach via line lost fields: %+v", h)
	}
}

// TestAttachMTLSRequired (acceptance b): the host requires client
// certificates — without enroll_token the attach refuses, with one the
// second certificate (bound to the dedicated token) is stored.
func TestAttachMTLSRequired(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", true)
	f.enrollEnabled = true
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator-pasted", "operator")

	// Without enroll_token: 401 client_certificate_required, nothing stored.
	if _, err := mgr.Attach(attachInput("second", f, pasted)); !errors.Is(err, ErrCertRequired) {
		t.Fatalf("attach without enroll token = %v, want ErrCertRequired", err)
	}
	if st.CountHosts() != 0 {
		t.Fatal("a refused attach stored something")
	}

	// With enroll_token: the first certificate is bound to the pasted token
	// and discarded, the stored one is bound to the dedicated token.
	et := f.mintEnrollToken(pasted.id)
	if _, err := mgr.Attach(AttachInput{Name: "second", Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret, EnrollToken: et}); err != nil {
		t.Fatalf("attach with enroll token: %v", err)
	}
	row, _ := st.HostByName("second")
	if !row.MTLS || row.ClientCert == "" || row.ClientKey == "" {
		t.Fatalf("the mtls host was stored without a certificate: %+v", row)
	}
	cert, err := pki.ParseCertificatePEM([]byte(row.ClientCert))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "aiploy-"+row.RemoteTokenID {
		t.Fatalf("the stored certificate is bound to %q, want the dedicated token %s", cert.Subject.CommonName, row.RemoteTokenID)
	}
	if _, err := tls.X509KeyPair([]byte(row.ClientCert), []byte(row.ClientKey)); err != nil {
		t.Fatalf("the stored pair does not load: %v", err)
	}
	f.mu.Lock()
	enrolls := f.enrollCallsDone
	f.mu.Unlock()
	if enrolls != 2 {
		t.Fatalf("enroll calls = %d, want 2 (first for the pasted token, second for the dedicated one)", enrolls)
	}
}

// TestAttachMTLSViaAPILayer (acceptance b, variant): the host reports the
// missing certificate over the API (401 client_certificate_required, as
// behind Caddy in required mode) instead of the TLS alert.
func TestAttachMTLSViaAPILayer(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	f.apiLayerRequired = true
	f.enrollEnabled = true
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator-pasted", "operator")

	if _, err := mgr.Attach(attachInput("second", f, pasted)); !errors.Is(err, ErrCertRequired) {
		t.Fatalf("err = %v, want ErrCertRequired", err)
	}
	et := f.mintEnrollToken(pasted.id)
	if _, err := mgr.Attach(AttachInput{Name: "second", Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret, EnrollToken: et}); err != nil {
		t.Fatalf("attach with enroll token: %v", err)
	}
	if st.CountHosts() != 1 {
		t.Fatalf("hosts = %d", st.CountHosts())
	}
}

// TestAttachFailuresStoreNothing (acceptance c): wrong role, unreachable,
// fingerprint mismatch, invalid enrollment token and a failing second
// enrollment leave no row behind.
func TestAttachFailuresStoreNothing(t *testing.T) {
	pastedBadRole := func(t *testing.T, f *fixturePlatform) *fixtureToken {
		return f.addToken("agent-pasted", "agent")
	}

	t.Run("wrong role", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := pastedBadRole(t, f)
		if _, err := mgr.Attach(attachInput("second", f, pasted)); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("err = %v, want ErrUnauthorized", err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		in := attachInput("second", f, pasted)
		in.Domain = "ghost.lan" // no route
		if _, err := mgr.Attach(in); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("err = %v, want ErrUnreachable", err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})

	t.Run("fingerprint mismatch", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		otherPEM, _, err := pki.GenerateSelfSignedCA("another root", 3650)
		if err != nil {
			t.Fatal(err)
		}
		otherCert, err := pki.ParseCertificatePEM(otherPEM)
		if err != nil {
			t.Fatal(err)
		}
		in := attachInput("second", f, pasted)
		in.CAFingerprint = "sha256:" + pki.FingerprintCert(otherCert)
		if _, err := mgr.Attach(in); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("err = %v, want ErrFingerprintMismatch", err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})

	t.Run("invalid enroll token", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", true)
		f.enrollEnabled = true
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		in := attachInput("second", f, pasted)
		in.EnrollToken = "enr_bogus"
		if _, err := mgr.Attach(in); err == nil || errors.Is(err, ErrCertRequired) {
			t.Fatalf("err = %v, want an enrollment refusal", err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})

	t.Run("second enrollment fails", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", true)
		f.enrollEnabled = true
		f.failSecondEnroll = true
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		in := attachInput("second", f, pasted)
		in.EnrollToken = f.mintEnrollToken(pasted.id)
		if _, err := mgr.Attach(in); err == nil {
			t.Fatal("the failing second enrollment did not fail the attach")
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})
}

// TestAttachFailureRevokesTokenOnHost (blocker 3): a failing second
// enrollment revokes the dedicated token best-effort on the host (the
// secret would otherwise be lost); nothing is stored locally. When the
// revocation itself fails, the error says so.
func TestAttachFailureRevokesTokenOnHost(t *testing.T) {
	t.Run("cleanup succeeds", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", true)
		f.enrollEnabled = true
		f.failSecondEnroll = true
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		in := attachInput("second", f, pasted)
		in.EnrollToken = f.mintEnrollToken(pasted.id)
		_, err := mgr.Attach(in)
		if err == nil {
			t.Fatal("the failing second enrollment did not fail the attach")
		}
		// The dedicated token that was created during the attach was
		// deleted on the host again.
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.createdTokens) == 0 {
			t.Fatal("no dedicated token was created")
		}
		dedicated := f.createdTokens[len(f.createdTokens)-1]
		if len(f.deletedTokenIDs) == 0 || f.deletedTokenIDs[len(f.deletedTokenIDs)-1] != dedicated.id {
			t.Fatalf("deleted = %v, want the dedicated token %s", f.deletedTokenIDs, dedicated.id)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
		// The cleanup succeeded — the error does not complain about it.
		if strings.Contains(err.Error(), "revoked") {
			t.Fatalf("cleanup succeeded but the error complains: %v", err)
		}
	})

	t.Run("cleanup fails", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", true)
		f.enrollEnabled = true
		f.failSecondEnroll = true
		f.failDelete = true
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		in := attachInput("second", f, pasted)
		in.EnrollToken = f.mintEnrollToken(pasted.id)
		_, err := mgr.Attach(in)
		if err == nil {
			t.Fatal("the attach did not fail")
		}
		if !strings.Contains(err.Error(), "could not be revoked") {
			t.Fatalf("the error does not report the failed cleanup: %v", err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("a refused attach stored something")
		}
	})
}

// TestAttachResponseTooLarge (blocker 2): an oversized whoami answer aborts
// the attach with ErrTooLarge and stores nothing.
func TestAttachResponseTooLarge(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	f.hugeWhoami = true
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	_, err := mgr.Attach(attachInput("second", f, pasted))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if st.CountHosts() != 0 {
		t.Fatal("a refused attach stored something")
	}
}

// TestAttachValidation (acceptance d): reserved name, name/domain conflict,
// host limit of 32 and invalid input.
func TestAttachValidation(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")

	if _, err := mgr.Attach(AttachInput{Name: "local", Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret}); !errors.Is(err, ErrReservedName) {
		t.Fatalf("local err = %v, want ErrReservedName", err)
	}
	if _, err := mgr.Attach(AttachInput{Name: "Second", Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret}); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid name err = %v, want ErrInvalidName", err)
	}
	h, err := mgr.Attach(attachInput("second", f, pasted))
	if err != nil {
		t.Fatal(err)
	}
	// Same name, other domain: conflict before any network activity.
	if _, err := mgr.Attach(AttachInput{Name: "second", Domain: "other.lan", CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret}); !errors.Is(err, ErrConflict) {
		t.Fatalf("name conflict err = %v, want ErrConflict", err)
	}
	// Other name, same domain.
	if _, err := mgr.Attach(attachInput("third", f, pasted)); !errors.Is(err, ErrConflict) {
		t.Fatalf("domain conflict err = %v, want ErrConflict", err)
	}
	// Invalid input: domain, fingerprint, missing token, bad line.
	cases := []AttachInput{
		{Name: "fourth", Domain: "nodot", CAFingerprint: f.fingerprint(), OperatorToken: pasted.secret},
		{Name: "fourth", Domain: f.domain, CAFingerprint: "nothex", OperatorToken: pasted.secret},
		{Name: "fourth", Domain: f.domain, CAFingerprint: f.fingerprint(), OperatorToken: ""},
		{Name: "fourth", Line: "aiploy-host: domain=" + f.domain + " fingerprint=" + f.fingerprint()},
		{Name: "fourth", Line: f.hostLine(pasted.secret) + " api=https://evil.example"},
	}
	for i, in := range cases {
		if _, err := mgr.Attach(in); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("case %d err = %v, want ErrInvalidRequest", i, err)
		}
	}
	_ = h
}

// TestAttachHostLimit (acceptance d): at most 32 hosts.
func TestAttachHostLimit(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	for i := 0; i < MaxHosts; i++ {
		name := fmt.Sprintf("h%02d", i)
		if _, err := st.CreateHost(store.Host{Name: name, Domain: name + ".lan", Token: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := mgr.Attach(attachInput("second", f, pasted)); !errors.Is(err, ErrHostLimit) {
		t.Fatalf("err = %v, want ErrHostLimit", err)
	}
	if st.CountHosts() != MaxHosts {
		t.Fatalf("hosts = %d", st.CountHosts())
	}
}

// TestAllowlist (acceptance): the listed method+path patterns pass, every
// refused class is rejected.
func TestAllowlist(t *testing.T) {
	accepted := []struct {
		method, path string
	}{
		{"GET", "/v1/whoami"}, {"GET", "/v1/health"}, {"GET", "/v1/overview"},
		{"GET", "/v1/projects"}, {"GET", "/v1/audit"}, {"GET", "/v1/tokens"},
		{"GET", "/v1/hosts"}, {"GET", "/v1/mtls/certs"}, {"GET", "/v1/settings"},
		{"GET", "/v1/settings/pending"}, {"GET", "/v1/platform/logs"},
		{"GET", "/v1/metrics/series"}, {"GET", "/v1/metrics/export"},
		{"POST", "/v1/projects"}, {"PUT", "/v1/projects/shop/environments/dev/secrets"},
		{"PATCH", "/v1/projects/shop"}, {"DELETE", "/v1/projects/shop"},
		{"GET", "/v1/projects/shop/environments/dev"},
		{"GET", "/v1/projects/shop/github"},
		{"GET", "/v1/deployments/dep_1"}, {"GET", "/v1/deployments/dep_1/logs"},
		{"POST", "/v1/deployments/dep_1/cancel"},
		{"POST", "/v1/tokens"}, {"DELETE", "/v1/tokens/tok_x"},
		{"POST", "/v1/mtls/enroll-tokens"}, {"POST", "/v1/mtls/renew"},
		{"DELETE", "/v1/mtls/certs/abc123"},
	}
	for _, c := range accepted {
		if !Allowed(c.method, c.path, nil) {
			t.Errorf("Allowed(%s %s) = false, want true", c.method, c.path)
		}
	}
	refused := []struct {
		method, path string
		why          string
	}{
		{"GET", "/v1/github-app/manifest", "github-app"},
		{"PUT", "/v1/settings", "settings write"},
		{"POST", "/v1/settings", "settings write"},
		{"GET", "/v1/hosts/abc", "hosts nesting"},
		{"DELETE", "/v1/hosts/abc", "hosts nesting"},
		{"GET", "/v2/health", "not /v1"},
		{"GET", "/v1/deployments/dep_1/cancel", "a cancel is a write, never a GET"},
		{"POST", "/v1/deployments/dep_1/logs", "logs are read"},
		{"GET", "/health", "no prefix"},
		{"GET", "/v1/projects/../health", "dot segment"},
		{"GET", "/v1/./health", "dot segment"},
		{"GET", "/v1//health", "empty segment"},
		{"GET", "/v1/health/", "trailing slash"},
		{"GET", "/v1/he%2falth", "encoded separator"},
		{"GET", "/v1/x%5Cy", "encoded separator"},
		{"GET", "/v1/he\nalth", "control character"},
		{"DELETE", "/v1/deployments/dep_1", "method"},
		{"GET", "/v1/tokens/tok_x", "not listed"},
		{"POST", "/v1/mtls/certs", "not listed"},
		{"GET", "/v1/platform", "not listed"},
		{"GET", "/v1", "not listed"},
		{"PUT", "/v1/projects/shop/github", "github write"},
		{"DELETE", "/v1/projects/shop/github", "github write"},
		{"POST", "/v1/projects/shop/github/installations", "github write"},
		{"PATCH", "/v1/projects/shop/github", "github write"},
	}
	for _, c := range refused {
		if Allowed(c.method, c.path, nil) {
			t.Errorf("Allowed(%s %s) = true, want false (%s)", c.method, c.path, c.why)
		}
	}
	// An oversized query is refused, a small one is fine.
	if Allowed("GET", "/v1/health", url.Values{"q": {strings.Repeat("x", 3000)}}) {
		t.Error("an oversized query was accepted")
	}
	if !Allowed("GET", "/v1/health", url.Values{"q": {"x"}}) {
		t.Error("a small query was refused")
	}
}

// TestDoNeverDialsRefusedPath (acceptance): a refused request opens no
// connection — the dial counter stays at zero.
func TestDoNeverDialsRefusedPath(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	h, err := mgr.Attach(attachInput("second", f, pasted))
	if err != nil {
		t.Fatal(err)
	}
	dials := 0
	mgr.mu.Lock()
	base := mgr.cfg.DialContext
	mgr.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		return base(ctx, network, addr)
	}
	mgr.mu.Unlock()

	if _, _, err := mgr.Do(h.ID, "GET", "/v1/github-app/manifest", nil, nil, 0); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("err = %v, want ErrNotAllowed", err)
	}
	if dials != 0 {
		t.Fatalf("a refused request dialed %d times", dials)
	}
	if status, _, err := mgr.Do(h.ID, "GET", "/v1/whoami", nil, nil, 0); err != nil || status != 200 {
		t.Fatalf("allowed request: status=%d err=%v", status, err)
	}
	if dials != 1 {
		t.Fatalf("dials = %d, want 1", dials)
	}
}

// TestCheckLoopMarksNotRemoves (acceptance): a failing host is marked, not
// removed; the loop runs with the injected interval.
func TestCheckLoopMarksNotRemoves(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	h, err := mgr.Attach(attachInput("second", f, pasted))
	if err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	f.healthFail = true
	f.mu.Unlock()
	if _, err := mgr.Check(h.ID); err == nil {
		t.Fatal("a failing health check passed")
	}
	row, _ := st.HostByID(h.ID)
	if row.LastError == "" || row.LastCheckAt == "" {
		t.Fatalf("the failure was not cached: %+v", row)
	}
	if st.CountHosts() != 1 {
		t.Fatal("a failing host was removed")
	}
	// Recovery clears the error.
	f.mu.Lock()
	f.healthFail = false
	f.mu.Unlock()
	health, err := mgr.Check(h.ID)
	if err != nil {
		t.Fatalf("recovery check: %v", err)
	}
	if ok, _ := health["ok"].(bool); !ok {
		t.Fatalf("health = %v", health)
	}
	if row, _ = st.HostByID(h.ID); row.LastError != "" {
		t.Fatalf("the error survived a successful check: %+v", row.LastError)
	}
	// The loop marks again without removing.
	f.mu.Lock()
	f.healthFail = true
	f.mu.Unlock()
	mgr.Start(func() time.Duration { return 5 * time.Millisecond })
	time.Sleep(80 * time.Millisecond)
	mgr.Stop()
	row, _ = st.HostByID(h.ID)
	if row.LastError == "" {
		t.Fatal("the loop did not mark the failing host")
	}
	if st.CountHosts() != 1 {
		t.Fatal("the loop removed a host")
	}
}

// TestDetach (acceptance): reachable → remote revocation; unreachable →
// still deleted locally.
func TestDetach(t *testing.T) {
	t.Run("reachable", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		h, err := mgr.Attach(attachInput("second", f, pasted))
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := mgr.Detach(h.ID)
		if err != nil || !revoked {
			t.Fatalf("detach: revoked=%v err=%v", revoked, err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("the row survived the detach")
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.deletedTokenIDs) != 1 || f.deletedTokenIDs[0] != h.RemoteTokenID {
			t.Fatalf("deleted = %v, want [%s]", f.deletedTokenIDs, h.RemoteTokenID)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		pasted := f.addToken("operator", "operator")
		h, err := mgr.Attach(attachInput("second", f, pasted))
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.dead = true
		f.mu.Unlock()
		revoked, err := mgr.Detach(h.ID)
		if err != nil || revoked {
			t.Fatalf("detach: revoked=%v err=%v, want revoked=false", revoked, err)
		}
		if st.CountHosts() != 0 {
			t.Fatal("the row survived the detach of an unreachable host")
		}
	})

	t.Run("unknown", func(t *testing.T) {
		f := newFixturePlatform(t, "test-04.lan", false)
		st := openHostStore(t)
		mgr := newTestManager(t, st, f)
		if _, err := mgr.Detach("host_missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	})
}

// TestEnrollLater: the later enrollment (mtls_mode switched to required)
// stores a certificate bound to the dedicated token; a certificate for
// another token is refused.
func TestEnrollLater(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", false)
	f.enrollEnabled = true
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	h, err := mgr.Attach(attachInput("second", f, pasted))
	if err != nil {
		t.Fatal(err)
	}
	// A certificate for the pasted token fails the binding of the dedicated
	// one.
	if _, err := mgr.Enroll(h.ID, f.mintEnrollToken(pasted.id)); err == nil {
		t.Fatal("a certificate for another token was accepted")
	}
	if row, _ := st.HostByID(h.ID); row.MTLS {
		t.Fatal("the refused enrollment changed the row")
	}
	stored, err := mgr.Enroll(h.ID, f.mintEnrollToken(h.RemoteTokenID))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if !stored.MTLS {
		t.Fatal("the enrolled certificate did not switch the host to mtls")
	}
	cert, err := pki.ParseCertificatePEM([]byte(stored.ClientCert))
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "aiploy-"+h.RemoteTokenID {
		t.Fatalf("the stored certificate is bound to %q, want %q", cert.Subject.CommonName, "aiploy-"+h.RemoteTokenID)
	}
}

// TestDoRenewsAndPersists: below a third of the lifetime the manager renews
// before the request and persists the fresh pair with the host.
func TestDoRenewsAndPersists(t *testing.T) {
	f := newFixturePlatform(t, "test-04.lan", true)
	f.enrollEnabled = true
	st := openHostStore(t)
	mgr := newTestManager(t, st, f)
	pasted := f.addToken("operator", "operator")
	in := attachInput("second", f, pasted)
	in.EnrollToken = f.mintEnrollToken(pasted.id)
	h, err := mgr.Attach(in)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the stored certificate with one close to expiry.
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
	caCertPEM, _ := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCACertFile))
	caKeyPEM, _ := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCAKeyFile))
	shortCert, shortCertPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, h.RemoteTokenID, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	shortKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := st.UpdateHostCert(h.ID, string(shortCertPEM), string(shortKeyPEM), true); err != nil {
		t.Fatal(err)
	}
	mgr.forgetClient(h.ID)

	status, _, err := mgr.Do(h.ID, "GET", "/v1/whoami", nil, nil, 0)
	if err != nil || status != 200 {
		t.Fatalf("request with renewal: status=%d err=%v", status, err)
	}
	f.mu.Lock()
	renews := f.renews
	f.mu.Unlock()
	if renews != 1 {
		t.Fatalf("renews = %d, want 1", renews)
	}
	row, _ := st.HostByID(h.ID)
	if row.ClientCert == string(shortCertPEM) {
		t.Fatal("the renewed certificate was not persisted")
	}
	cert, err := pki.ParseCertificatePEM([]byte(row.ClientCert))
	if err != nil {
		t.Fatal(err)
	}
	if cert.SerialNumber.Cmp(shortCert.SerialNumber) == 0 {
		t.Fatal("the persisted certificate is still the short-lived one")
	}
	if cert.NotAfter.Before(time.Now().Add(24 * time.Hour)) {
		t.Fatalf("the persisted certificate expires too soon: %v", cert.NotAfter)
	}
}
