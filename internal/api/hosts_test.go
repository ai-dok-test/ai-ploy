package api

// Tests of the attached-hosts routes (phase D, spec 07 §4.7) against a fake
// remote installation: a plain listener for the root, a TLS listener for
// api.<domain> and one for enroll.<domain>. The manager is wired before the
// handler is built — exactly what the daemon start must do.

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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// apiToken is a token of the fake remote platform.
type apiToken struct {
	id      string
	secret  string
	role    string
	revoked bool
}

// apiRemoteHost is the fake remote installation the dashboard attaches.
type apiRemoteHost struct {
	t      *testing.T
	domain string

	rootPEM, rootKeyPEM []byte
	clientCADir         string

	plain, api, enroll *httptest.Server

	mu           sync.Mutex
	tokens       map[string]*apiToken
	enrollTokens map[string]string // secret → token id
	created      []*apiToken
	deleted      []string
	enrollOn     bool
	dead         bool
}

func newAPIRemoteHost(t *testing.T, domain string) *apiRemoteHost {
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
	f := &apiRemoteHost{
		t: t, domain: domain,
		rootPEM: rootPEM, rootKeyPEM: rootKeyPEM, clientCADir: clientCADir,
		tokens:       map[string]*apiToken{},
		enrollTokens: map[string]string{},
	}
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /v1/whoami", f.handleWhoami)
	apiMux.HandleFunc("GET /v1/health", f.handleHealth)
	apiMux.HandleFunc("POST /v1/tokens", f.handleCreateToken)
	apiMux.HandleFunc("DELETE /v1/tokens/{id}", f.handleDeleteToken)
	apiMux.HandleFunc("POST /v1/mtls/enroll-tokens", f.handleEnrollTokens)
	apiMux.HandleFunc("POST /v1/mtls/renew", f.handleRenew)
	f.api = apiTestTLS(t, apiTestServerCert(t, rootPEM, rootKeyPEM, "api."+domain), apiMux, tls.VerifyClientCertIfGiven, clientCAPEM)

	enrollMux := http.NewServeMux()
	enrollMux.HandleFunc("POST /v1/mtls/enroll", f.handleEnroll)
	f.enroll = apiTestTLS(t, apiTestServerCert(t, rootPEM, rootKeyPEM, "enroll."+domain), enrollMux, tls.NoClientCert, nil)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /root.crt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(f.rootPEM)
	})
	f.plain = httptest.NewServer(mux)
	t.Cleanup(f.plain.Close)
	return f
}

func (f *apiRemoteHost) dial(ctx context.Context, network, addr string) (net.Conn, error) {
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

func (f *apiRemoteHost) addToken(role string) *apiToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := &apiToken{
		id:     "tok_fx" + strconv.Itoa(len(f.tokens)+1),
		secret: "aip_fx" + strconv.Itoa(len(f.tokens)+1) + "_" + strings.Repeat("s", 40),
		role:   role,
	}
	f.tokens[rec.secret] = rec
	return rec
}

func (f *apiRemoteHost) mintEnrollToken(tokenID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := "enr_fx" + strconv.Itoa(len(f.enrollTokens)+1)
	f.enrollTokens[s] = tokenID
	return s
}

func (f *apiRemoteHost) fingerprint() string {
	cert, err := pki.ParseCertificatePEM(f.rootPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	return "sha256:" + pki.FingerprintCert(cert)
}

func (f *apiRemoteHost) hostLine(operator string) string {
	return "aiploy-host: domain=" + f.domain + " api=https://api." + f.domain +
		" fingerprint=" + f.fingerprint() + " operator=" + operator
}

func apiTestBearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func apiTestPeer(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func apiTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiTestErr(w http.ResponseWriter, status int, code string) {
	apiTestJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": code}})
}

func (f *apiRemoteHost) authOK(r *http.Request) *apiToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := f.tokens[apiTestBearer(r)]
	if rec == nil || rec.revoked {
		return nil
	}
	if cert := apiTestPeer(r); cert != nil && cert.Subject.CommonName != "aiploy-"+rec.id {
		return nil
	}
	return rec
}

func (f *apiRemoteHost) handleWhoami(w http.ResponseWriter, r *http.Request) {
	rec := f.authOK(r)
	if rec == nil {
		apiTestErr(w, 401, "unauthorized")
		return
	}
	apiTestJSON(w, 200, map[string]any{"name": rec.id, "role": rec.role, "scope_project": ""})
}

func (f *apiRemoteHost) handleHealth(w http.ResponseWriter, r *http.Request) {
	if f.authOK(r) == nil {
		apiTestErr(w, 401, "unauthorized")
		return
	}
	apiTestJSON(w, 200, map[string]any{"ok": true, "checks": map[string]any{"docker": "ok"}})
}

func (f *apiRemoteHost) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	rec := f.authOK(r)
	if rec == nil || rec.role != "operator" {
		apiTestErr(w, 401, "unauthorized")
		return
	}
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	newRec := &apiToken{
		id:     "tok_fx" + strconv.Itoa(len(f.tokens)+1),
		secret: "aip_fx" + strconv.Itoa(len(f.tokens)+1) + "_" + strings.Repeat("n", 40),
		role:   body.Role,
	}
	f.tokens[newRec.secret] = newRec
	f.created = append(f.created, newRec)
	f.mu.Unlock()
	apiTestJSON(w, 201, map[string]any{"token": newRec.secret, "id": newRec.id, "name": body.Name, "role": body.Role})
}

func (f *apiRemoteHost) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	if f.authOK(r) == nil {
		apiTestErr(w, 401, "unauthorized")
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rec := range f.tokens {
		if rec.id == id {
			rec.revoked = true
			f.deleted = append(f.deleted, id)
			apiTestJSON(w, 200, map[string]any{"ok": true})
			return
		}
	}
	apiTestErr(w, 404, "not_found")
}

func (f *apiRemoteHost) handleEnrollTokens(w http.ResponseWriter, r *http.Request) {
	rec := f.authOK(r)
	if rec == nil || rec.role != "operator" || apiTestPeer(r) == nil {
		apiTestErr(w, 403, "forbidden")
		return
	}
	var body struct {
		TokenID string `json:"token_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	secret := f.mintEnrollToken(body.TokenID)
	apiTestJSON(w, 201, map[string]any{"enroll_token": secret, "token_id": body.TokenID})
}

func (f *apiRemoteHost) handleRenew(w http.ResponseWriter, r *http.Request) {
	cert := apiTestPeer(r)
	rec := f.authOK(r)
	if rec == nil || cert == nil {
		apiTestErr(w, 401, "unauthorized")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		apiTestErr(w, 400, "invalid_csr")
		return
	}
	certPEM, serial := f.issueClientCert(csr, rec.id)
	apiTestJSON(w, 201, map[string]any{
		"certificate": string(certPEM), "serial": serial,
		"expires_at": time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
	})
}

func (f *apiRemoteHost) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EnrollToken string `json:"enroll_token"`
		CSR         string `json:"csr"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	tokenID, ok := f.enrollTokens[body.EnrollToken]
	enrollOn := f.enrollOn
	f.mu.Unlock()
	if !enrollOn || !ok {
		apiTestErr(w, 401, "invalid_enroll_token")
		return
	}
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		apiTestErr(w, 400, "invalid_csr")
		return
	}
	certPEM, serial := f.issueClientCert(csr, tokenID)
	caCertPEM, _ := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCACertFile))
	apiTestJSON(w, 201, map[string]any{
		"certificate":    certPEM,
		"ca_certificate": string(caCertPEM),
		"serial":         serial,
		"expires_at":     time.Now().Add(168 * time.Hour).UTC().Format(time.RFC3339),
		"token_id":       tokenID,
	})
}

func (f *apiRemoteHost) issueClientCert(csr *x509.CertificateRequest, tokenID string) (string, string) {
	caCertPEM, err := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCACertFile))
	if err != nil {
		f.t.Fatal(err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(f.clientCADir, pki.ClientCAKeyFile))
	if err != nil {
		f.t.Fatal(err)
	}
	_, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, tokenID, 168*time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	cert, err := pki.ParseCertificatePEM(certPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(certPEM), pki.SerialHex(cert)
}

func apiTestServerCert(t *testing.T, caCertPEM, caKeyPEM []byte, dnsNames ...string) tls.Certificate {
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
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func apiTestTLS(t *testing.T, cert tls.Certificate, handler http.Handler, clientAuth tls.ClientAuthType, clientCAs []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientAuth: clientAuth}
	if len(clientCAs) > 0 {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(clientCAs)
		srv.TLS.ClientCAs = pool
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// setupHostsAPI builds the API environment with a wired host manager and a
// fake remote host. The manager is wired BEFORE the handler is built — the
// same order the daemon start must keep.
func setupHostsAPI(t *testing.T) (testEnv, *apiRemoteHost) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	startFakeCaddy(t, cfg.CaddyAdminSock)
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := deploy.NewManager(cfg, st)
	srv := NewServer(cfg, st, mgr)
	f := newAPIRemoteHost(t, "test-04.lan")
	hm, err := hosts.NewManager(hosts.Config{
		Store:       st,
		Domain:      func() string { return cfg.Domain },
		DialContext: f.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.UseHosts(hm)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	oper, _, _ := st.NewToken("operator", "operator", "")
	agent, _, _ := st.NewToken("agent", "agent", "")
	return testEnv{srv: ts, agent: agent, oper: oper, st: st, api: srv}, f
}

// doRaw sends a request and returns status and raw body (for secret
// scanning and malformed bodies).
func (e testEnv) doRaw(t *testing.T, method, path, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(data)
}

// TestHostRoutesOperatorOnly: the routes exist only for the operator and
// answer 404 for unknown host ids.
func TestHostRoutesOperatorOnly(t *testing.T) {
	e, _ := setupHostsAPI(t)
	if code, _ := e.do(t, "GET", "/v1/hosts", e.agent, nil); code != 403 {
		t.Fatalf("GET as agent = %d, want 403", code)
	}
	if code, _ := e.do(t, "POST", "/v1/hosts", e.agent, map[string]any{"name": "x"}); code != 403 {
		t.Fatalf("POST as agent = %d, want 403", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/hosts/host_x", e.agent, nil); code != 403 {
		t.Fatalf("DELETE as agent = %d, want 403", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/hosts/host_missing", e.oper, nil); code != 404 {
		t.Fatalf("DELETE unknown = %d, want 404", code)
	}
	if code, _ := e.do(t, "POST", "/v1/hosts/host_missing/enroll", e.oper, map[string]any{"enroll_token": "x"}); code != 404 {
		t.Fatalf("enroll unknown = %d, want 404", code)
	}
	if code, _ := e.do(t, "POST", "/v1/hosts/host_missing/check", e.oper, nil); code != 404 {
		t.Fatalf("check unknown = %d, want 404", code)
	}
}

// TestAttachEndpointPlain: the plain attach answers 201 with the host entry
// (no secrets), the list shows the host, and host.attach is audited.
func TestAttachEndpointPlain(t *testing.T) {
	e, f := setupHostsAPI(t)
	pasted := f.addToken("operator")
	body := map[string]any{
		"name": "second", "domain": f.domain,
		"ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret,
	}
	code, raw := e.doRaw(t, "POST", "/v1/hosts", e.oper, string(mustJSONHost(body)))
	if code != 201 {
		t.Fatalf("attach = %d: %s", code, raw)
	}
	if strings.Contains(raw, pasted.secret) {
		t.Fatal("the pasted token appears in the response")
	}
	var resp struct {
		Host hosts.Entry `json:"host"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatal(err)
	}
	h := resp.Host
	if h.Name != "second" || h.Domain != f.domain || h.APIURL != "https://api."+f.domain {
		t.Fatalf("host entry incomplete: %+v", h)
	}
	if h.CAFingerprint != f.fingerprint() || h.MTLS || h.Reachable {
		t.Fatalf("host entry wrong: %+v", h)
	}
	if _, ok := e.st.HostByName("second"); !ok {
		t.Fatal("the host was not stored")
	}
	// The dedicated token (not the pasted one) is stored.
	row, _ := e.st.HostByName("second")
	if row.Token == pasted.secret {
		t.Fatal("the pasted token was stored")
	}

	code, m := e.do(t, "GET", "/v1/hosts", e.oper, nil)
	if code != 200 {
		t.Fatalf("list = %d", code)
	}
	list, _ := m["hosts"].([]any)
	if len(list) != 1 {
		t.Fatalf("hosts = %v", m)
	}
	entry, _ := list[0].(map[string]any)
	for _, k := range []string{"id", "name", "domain", "api_url", "ca_fingerprint", "mtls", "created_at", "last_check_at", "reachable", "error"} {
		if _, ok := entry[k]; !ok {
			t.Fatalf("the list entry misses %q: %v", k, entry)
		}
	}
	if strings.Contains(fmt.Sprint(m), row.Token) {
		t.Fatal("the dedicated token appears in the list")
	}
	// The attach is audited.
	rows, _ := e.st.ListAudit(10)
	found := false
	for _, r := range rows {
		if r["action"] == "host.attach" && r["resource"] == "second@"+f.domain {
			found = true
		}
	}
	if !found {
		t.Fatal("host.attach was not audited")
	}
}

// TestAttachEndpointLine: the installer host line attaches the host.
func TestAttachEndpointLine(t *testing.T) {
	e, f := setupHostsAPI(t)
	pasted := f.addToken("operator")
	// A line alone has no name: the caller supplies name and line.
	code, raw := e.doRaw(t, "POST", "/v1/hosts", e.oper, `{"line": `+jsonQuote(f.hostLine(pasted.secret))+`}`)
	if code != 400 {
		t.Fatalf("attach via line without name = %d (%s), want 400", code, raw)
	}
	code, raw = e.doRaw(t, "POST", "/v1/hosts", e.oper, `{"name": "second", "line": `+jsonQuote(f.hostLine(pasted.secret))+`}`)
	if code != 201 {
		t.Fatalf("attach via line with name = %d: %s", code, raw)
	}
	if _, ok := e.st.HostByName("second"); !ok {
		t.Fatal("the host was not stored")
	}
	if strings.Contains(raw, pasted.secret) {
		t.Fatal("the pasted token appears in the response")
	}
}

// TestAttachEndpointErrors: invalid body, missing fields, reserved name,
// conflict and the host limit answer the codes of spec 07 §6.
func TestAttachEndpointErrors(t *testing.T) {
	e, f := setupHostsAPI(t)
	pasted := f.addToken("operator")

	// Invalid JSON.
	if code, _ := e.doRaw(t, "POST", "/v1/hosts", e.oper, "{"); code != 400 {
		t.Fatalf("invalid body = %d, want 400", code)
	}
	// Missing operator token.
	code, m := e.do(t, "POST", "/v1/hosts", e.oper, map[string]any{"name": "second", "domain": f.domain, "ca_fingerprint": f.fingerprint()})
	if code != 400 || errCodeOf(m) != "invalid_request" {
		t.Fatalf("missing token = %d %v, want 400 invalid_request", code, m)
	}
	// Reserved name.
	code, m = e.do(t, "POST", "/v1/hosts", e.oper, map[string]any{"name": "local", "domain": f.domain, "ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret})
	if code != 409 || errCodeOf(m) != "reserved_name" {
		t.Fatalf("local = %d %v, want 409 reserved_name", code, m)
	}
	// Host limit of 32.
	for i := 0; i < hosts.MaxHosts; i++ {
		name := fmt.Sprintf("h%02d", i)
		if _, err := e.st.CreateHost(store.Host{Name: name, Domain: name + ".lan", Token: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	code, m = e.do(t, "POST", "/v1/hosts", e.oper, map[string]any{"name": "second", "domain": f.domain, "ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret})
	if code != 409 || errCodeOf(m) != "host_limit" {
		t.Fatalf("host limit = %d %v, want 409 host_limit", code, m)
	}
}

// TestAttachEndpointConflict: a second host with the same name or domain is
// a conflict; the failure is audited.
func TestAttachEndpointConflict(t *testing.T) {
	e, f := setupHostsAPI(t)
	pasted := f.addToken("operator")
	in := map[string]any{"name": "second", "domain": f.domain, "ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret}
	if code, _ := e.do(t, "POST", "/v1/hosts", e.oper, in); code != 201 {
		t.Fatalf("first attach = %d", code)
	}
	code, m := e.do(t, "POST", "/v1/hosts", e.oper, in)
	if code != 409 || errCodeOf(m) != "conflict" {
		t.Fatalf("second attach = %d %v, want 409 conflict", code, m)
	}
	rows, _ := e.st.ListAudit(10)
	found := false
	for _, r := range rows {
		if r["action"] == "host.attach" && r["status"] == 409 {
			found = true
		}
	}
	if !found {
		t.Fatal("the failed attach was not audited")
	}
}

// TestHostEnrollCheckDetach: enroll later, check now, detach with remote
// revocation.
func TestHostEnrollCheckDetach(t *testing.T) {
	e, f := setupHostsAPI(t)
	f.mu.Lock()
	f.enrollOn = true
	f.mu.Unlock()
	pasted := f.addToken("operator")
	code, raw := e.doRaw(t, "POST", "/v1/hosts", e.oper, string(mustJSONHost(map[string]any{
		"name": "second", "domain": f.domain, "ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret,
	})))
	if code != 201 {
		t.Fatalf("attach = %d: %s", code, raw)
	}
	row, _ := e.st.HostByName("second")

	// Enroll later (mtls_mode switched to required on that host).
	et := f.mintEnrollToken(row.RemoteTokenID)
	code, m := e.do(t, "POST", "/v1/hosts/"+row.ID+"/enroll", e.oper, map[string]any{"enroll_token": et})
	if code != 200 {
		t.Fatalf("enroll = %d %v", code, m)
	}
	host, _ := m["host"].(map[string]any)
	if mtls, _ := host["mtls"].(bool); !mtls {
		t.Fatalf("enroll did not switch mtls: %v", m)
	}
	if _, ok := e.st.HostByID(row.ID); !ok {
		t.Fatal("the host vanished")
	}

	// Check now answers the host JSON and caches reachability.
	code, m = e.do(t, "POST", "/v1/hosts/"+row.ID+"/check", e.oper, nil)
	if code != 200 {
		t.Fatalf("check = %d %v", code, m)
	}
	if ok, _ := m["ok"].(bool); !ok {
		t.Fatalf("check answer = %v", m)
	}
	_, lm := e.do(t, "GET", "/v1/hosts", e.oper, nil)
	list, _ := lm["hosts"].([]any)
	entry, _ := list[0].(map[string]any)
	if reachable, _ := entry["reachable"].(bool); !reachable {
		t.Fatalf("reachable = %v (%v)", reachable, entry)
	}

	// Detach revokes remotely.
	code, m = e.do(t, "DELETE", "/v1/hosts/"+row.ID, e.oper, nil)
	if code != 200 {
		t.Fatalf("detach = %d %v", code, m)
	}
	if ok, _ := m["ok"].(bool); !ok {
		t.Fatalf("detach answer = %v", m)
	}
	if revoked, _ := m["revoked_remote"].(bool); !revoked {
		t.Fatalf("revoked_remote = %v, want true", m)
	}
	if _, ok := e.st.HostByID(row.ID); ok {
		t.Fatal("the row survived the detach")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.deleted) != 1 || f.deleted[0] != row.RemoteTokenID {
		t.Fatalf("deleted = %v, want [%s]", f.deleted, row.RemoteTokenID)
	}
	// Audits.
	audit, _ := e.st.ListAudit(20)
	seen := map[string]bool{}
	for _, r := range audit {
		seen[r["action"].(string)] = true
	}
	if !seen["host.enroll"] || !seen["host.detach"] {
		t.Fatalf("audits missing: %v", seen)
	}
}

// TestDetachEndpointUnreachable: an unreachable host is still detached, the
// response reports revoked_remote false.
func TestDetachEndpointUnreachable(t *testing.T) {
	e, f := setupHostsAPI(t)
	pasted := f.addToken("operator")
	code, _ := e.do(t, "POST", "/v1/hosts", e.oper, map[string]any{
		"name": "second", "domain": f.domain, "ca_fingerprint": f.fingerprint(), "operator_token": pasted.secret,
	})
	if code != 201 {
		t.Fatalf("attach = %d", code)
	}
	row, _ := e.st.HostByName("second")
	f.mu.Lock()
	f.dead = true
	f.mu.Unlock()
	code, m := e.do(t, "DELETE", "/v1/hosts/"+row.ID, e.oper, nil)
	if code != 200 {
		t.Fatalf("detach = %d %v", code, m)
	}
	if revoked, _ := m["revoked_remote"].(bool); revoked {
		t.Fatal("revoked_remote must be false for an unreachable host")
	}
	if _, ok := e.st.HostByID(row.ID); ok {
		t.Fatal("the row survived the detach of an unreachable host")
	}
}

// TestHostRoutesWithoutManager: without wiring the routes do not exist.
func TestHostRoutesWithoutManager(t *testing.T) {
	e := setup(t)
	if code, _ := e.do(t, "GET", "/v1/hosts", e.oper, nil); code != 404 {
		t.Fatalf("GET /v1/hosts without a manager = %d, want 404", code)
	}
}

func errCodeOf(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func mustJSONHost(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func jsonQuote(s string) string {
	data, _ := json.Marshal(s)
	return string(data)
}
