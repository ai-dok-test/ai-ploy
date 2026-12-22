package hosts

// The host manager (phase D, spec 07 §4.7): attach, later enrollment,
// health check loop, detach and the proxied requests of the dashboard. Every
// call to an attached host trusts only the root that was pinned at attach
// time, uses the dedicated operator token (never the pasted one) and
// renews the client certificate before a request when less than a third of
// its lifetime remains — through the shared client package, as the agent
// client does.

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"aiploy/internal/client"
	"aiploy/internal/deploy"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// Limits of spec 07 §10 and the design review.
const (
	// MaxHosts is the limit of attached hosts.
	MaxHosts = 32
	// DefaultCheckInterval is the period of the health check loop.
	DefaultCheckInterval = 60 * time.Second
	// DefaultMaxResponse caps proxied responses.
	DefaultMaxResponse = 64 << 20
	// requestTimeout is the per-request timeout to an attached host.
	requestTimeout = 30 * time.Second
	// maxRootBytes caps the fetched platform root.
	maxRootBytes = 1 << 20
	// maxHealthBytes caps a health answer (a JSON object, never logs).
	maxHealthBytes = 1 << 20
)

// Errors of the attach/detach state machine; the API maps them to the codes
// of spec 07 §6.
var (
	ErrInvalidName         = errors.New("the name must comply with RFC 1123")
	ErrInvalidRequest      = errors.New("invalid request")
	ErrReservedName        = errors.New("the name is reserved")
	ErrConflict            = errors.New("a host with this name or domain is already attached")
	ErrHostLimit           = errors.New("at most 32 hosts can be attached")
	ErrUnreachable         = errors.New("the host does not answer")
	ErrFingerprintMismatch = errors.New("the served root does not match the fingerprint")
	ErrUnauthorized        = errors.New("the token is not an operator token of that host")
	ErrCertRequired        = errors.New("the host requires a client certificate")
	ErrNotFound            = errors.New("host not found")
	ErrNotAllowed          = errors.New("method or path is not allowed for an attached host")
	ErrTooLarge            = errors.New("the response of the host exceeds the size limit")
)

// Config of a Manager.
type Config struct {
	Store *store.Store
	// Domain returns the local platform domain (live configuration): the
	// dedicated token on an attached host is named "dashboard@<local
	// domain>", independent of the domain of the attached host.
	Domain func() string
	// DialContext overrides dialing (tests map the platform names of a fake
	// host to local listeners). nil dials normally.
	DialContext client.DialFunc
	// Now returns the current time (tests). nil: time.Now.
	Now func() time.Time
}

// Manager operates the attached hosts. Do and the check loop serialize per
// host: the renewal of a certificate and the requests of one host never
// race, and hosts do not block each other.
type Manager struct {
	cfg     Config
	mu      sync.Mutex
	clients map[string]*client.Client
	locks   map[string]*sync.Mutex
	stop    chan struct{}
	stopOne sync.Once
}

// NewManager builds a manager (no loop is started; Start does that).
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("hosts: no store configured")
	}
	if cfg.Domain == nil {
		cfg.Domain = func() string { return "" }
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Manager{
		cfg:     cfg,
		clients: map[string]*client.Client{},
		locks:   map[string]*sync.Mutex{},
	}, nil
}

// URL helpers: every target of an attached host is derived from its domain,
// never from browser input.
func apiURL(domain string) string    { return "https://api." + domain }
func caURL(domain string) string     { return "http://ca." + domain }
func enrollURL(domain string) string { return "https://enroll." + domain }

// validDomain accepts RFC 1123 hostnames with at least two labels (the
// platform names are subdomains of it).
var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func validDomain(d string) bool {
	return len(d) <= 253 && domainRE.MatchString(d)
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// errCode extracts the error code of a remote answer body ("" when none).
func errCode(body []byte) string {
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

// isCertRequiredErr recognizes the TLS alert of a host that requires a
// client certificate ("remote error: tls: certificate required").
func isCertRequiredErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "certificate required")
}

// AttachInput is the body of the attach: the four fields of the host line
// or the line itself.
type AttachInput struct {
	Name          string
	Domain        string
	CAFingerprint string // "sha256:<hex>", as printed by the installer
	OperatorToken string // the pasted operator token (not kept)
	EnrollToken   string // enrollment token for the case mtls_mode: required
	Line          string // the host line of the installer (§8)
}

// parseHostLine parses the host line of the installer:
//
//	aiploy-host: domain=<domain> api=https://api.<domain> fingerprint=sha256:<hex> operator=<operator token>
//
// Unknown fields are ignored; the four known ones must be present.
func parseHostLine(line string) (domain, api, fingerprint, operator string, err error) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "aiploy-host:"))
	for _, f := range strings.Fields(s) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue // unknown garbage is ignored
		}
		switch k {
		case "domain":
			domain = v
		case "api":
			api = v
		case "fingerprint":
			fingerprint = v
		case "operator":
			operator = v
		}
	}
	if domain == "" || api == "" || fingerprint == "" || operator == "" {
		return "", "", "", "", errors.New("the host line is missing domain, api, fingerprint or operator")
	}
	return domain, api, fingerprint, operator, nil
}

// Attach attaches a host: fetch and pin its root, verify the pasted
// operator token, create the dedicated operator token (with a client
// certificate of its own when the host requires certificates) and store the
// row. One flow, nothing is stored when any step fails; the pasted token is
// not kept.
func (m *Manager) Attach(in AttachInput) (store.Host, error) {
	if in.Line != "" {
		domain, api, fingerprint, operator, err := parseHostLine(in.Line)
		if err != nil {
			return store.Host{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
		// api_url is always https://api.<domain> (spec 07 §4.7); a deviating
		// value in the line is not accepted.
		if api != apiURL(domain) {
			return store.Host{}, fmt.Errorf("%w: api must be %s", ErrInvalidRequest, apiURL(domain))
		}
		in.Domain, in.CAFingerprint, in.OperatorToken = domain, fingerprint, operator
	}
	// Everything that can fail locally fails before any network activity.
	if !deploy.ValidName(in.Name) {
		return store.Host{}, ErrInvalidName
	}
	if in.Name == "local" || deploy.ReservedNames[in.Name] {
		return store.Host{}, ErrReservedName
	}
	if !validDomain(in.Domain) {
		return store.Host{}, fmt.Errorf("%w: the domain is not a valid hostname", ErrInvalidRequest)
	}
	wantFP := pki.NormalizeFingerprint(in.CAFingerprint)
	if len(wantFP) != 64 || !isHex(wantFP) {
		return store.Host{}, fmt.Errorf("%w: ca_fingerprint must be sha256:<64 hex characters>", ErrInvalidRequest)
	}
	if in.OperatorToken == "" {
		return store.Host{}, fmt.Errorf("%w: operator_token is required", ErrInvalidRequest)
	}
	if _, ok := m.cfg.Store.HostByName(in.Name); ok {
		return store.Host{}, ErrConflict
	}
	if _, ok := m.cfg.Store.HostByDomain(in.Domain); ok {
		return store.Host{}, ErrConflict
	}
	if m.cfg.Store.CountHosts() >= MaxHosts {
		return store.Host{}, ErrHostLimit
	}

	// The fetched root is the only trust anchor of this attach — and of
	// every later request to that host.
	rootPEM, err := m.fetchRoot(in.Domain, wantFP)
	if err != nil {
		return store.Host{}, err
	}

	// whoami with the pasted operator token (no client certificate yet).
	role, certRequired, err := m.whoami(in.Domain, rootPEM, in.OperatorToken, "", "")
	if err != nil {
		return store.Host{}, err
	}
	var cert1PEM, key1PEM string
	if certRequired {
		if in.EnrollToken == "" {
			return store.Host{}, ErrCertRequired
		}
		res, err := m.enrollCert(in.Domain, rootPEM, in.EnrollToken, "dashboard@"+m.cfg.Domain())
		if err != nil {
			return store.Host{}, err
		}
		// The first certificate is bound to the pasted token; it only
		// carries the setup below and is discarded afterwards.
		cert1PEM, key1PEM = res.Certificate, string(res.KeyPEM)
		role, certRequired, err = m.whoami(in.Domain, rootPEM, in.OperatorToken, cert1PEM, key1PEM)
		if err != nil {
			return store.Host{}, err
		}
		if certRequired {
			return store.Host{}, fmt.Errorf("%w: the enrolled certificate was not accepted", ErrUnauthorized)
		}
	}
	if role != "operator" {
		return store.Host{}, ErrUnauthorized
	}

	// The dedicated operator token of the dashboard on that host; the
	// pasted token is not stored — the page asks to revoke it on the host.
	secret, tokID, err := m.createTokenOn(in.Domain, rootPEM, in.OperatorToken, cert1PEM, key1PEM, "dashboard@"+m.cfg.Domain())
	if err != nil {
		return store.Host{}, err
	}
	// From here on a failure would leave the dedicated token (and its unused
	// enrollment credential) on the remote host with the secret lost — it is
	// revoked best-effort with the pasted token (and its certificate, when
	// the host required one). The error says whether that succeeded.
	cleanup := func(err error) (store.Host, error) {
		if m.revokeOnHost(in.Domain, rootPEM, in.OperatorToken, cert1PEM, key1PEM, tokID) {
			return store.Host{}, err
		}
		// The identifier is not a secret (the local audit log carries it as
		// well); the token itself is never logged.
		log.Printf("hosts: attach of %s@%s failed and the dedicated token %s could not be revoked on that host — revoke it there manually", in.Name, in.Domain, tokID)
		return store.Host{}, fmt.Errorf("%w (the dedicated token %s could not be revoked on that host — revoke it there)", err, tokID)
	}

	certPEM, keyPEM := "", ""
	mtls := false
	if cert1PEM != "" {
		// The host requires client certificates: the first certificate is
		// bound to the pasted token and would fail the binding of the
		// dedicated one. An enrollment token for the DEDICATED token is
		// minted and a second certificate enrolled; a failure here fails the
		// whole attach (nothing is stored, the dedicated token is revoked).
		et, err := m.mintEnrollToken(in.Domain, rootPEM, in.OperatorToken, cert1PEM, key1PEM, tokID)
		if err != nil {
			return cleanup(err)
		}
		res2, err := m.enrollCert(in.Domain, rootPEM, et, "dashboard@"+m.cfg.Domain())
		if err != nil {
			return cleanup(err)
		}
		role, certRequired, err := m.whoami(in.Domain, rootPEM, secret, res2.Certificate, string(res2.KeyPEM))
		if err != nil {
			return cleanup(err)
		}
		if certRequired || role != "operator" {
			return cleanup(fmt.Errorf("%w: the certificate for the dedicated token was not accepted", ErrUnauthorized))
		}
		certPEM, keyPEM, mtls = res2.Certificate, string(res2.KeyPEM), true
	}

	stored, err := m.cfg.Store.CreateHost(store.Host{
		Name: in.Name, Domain: in.Domain, CAPEM: string(rootPEM),
		Token: secret, RemoteTokenID: tokID,
		ClientCert: certPEM, ClientKey: keyPEM, MTLS: mtls,
	})
	if err != nil {
		return cleanup(err)
	}
	return stored, nil
}

// fetchRoot fetches the platform root of the host over plain HTTP and pins
// it: the SHA-256 over the DER certificate must equal the fingerprint of the
// host line in a constant-time comparison, otherwise nothing is trusted.
func (m *Manager) fetchRoot(domain, wantHex string) ([]byte, error) {
	tr := &http.Transport{}
	if m.cfg.DialContext != nil {
		tr.DialContext = m.cfg.DialContext
	}
	hc := &http.Client{Transport: tr, Timeout: requestTimeout}
	resp, err := hc.Get(caURL(domain) + "/root.crt")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d from ca.%s", ErrUnreachable, resp.StatusCode, domain)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRootBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if int64(len(data)) > maxRootBytes {
		return nil, fmt.Errorf("%w: the served root is too large", ErrUnreachable)
	}
	der := data
	if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		// The host answered, but not with a certificate: like a mismatch —
		// nothing is pinned.
		return nil, ErrFingerprintMismatch
	}
	sum := sha256.Sum256(cert.Raw)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(wantHex)) != 1 {
		return nil, ErrFingerprintMismatch
	}
	// Canonical PEM form: the pinned anchor of every later request.
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
}

// whoami probes GET /v1/whoami on the host. It returns the role of the
// token, whether the host demands a client certificate (TLS alert or 401
// client_certificate_required) and an error for everything else.
func (m *Manager) whoami(domain string, rootPEM []byte, token, certPEM, keyPEM string) (string, bool, error) {
	c, err := client.New(client.Config{
		API: apiURL(domain), Token: token, RootPEM: rootPEM,
		CertPEM: []byte(certPEM), KeyPEM: []byte(keyPEM),
		Timeout: requestTimeout, DialContext: m.cfg.DialContext,
	})
	if err != nil {
		return "", false, err
	}
	r, err := c.Do("GET", "/v1/whoami", nil)
	if err != nil {
		if isCertRequiredErr(err) {
			return "", true, nil
		}
		if errors.Is(err, client.ErrResponseTooLarge) {
			return "", false, ErrTooLarge
		}
		return "", false, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if r.Status == http.StatusUnauthorized {
		if errCode(r.Body) == "client_certificate_required" {
			return "", true, nil
		}
		return "", false, ErrUnauthorized
	}
	if r.Status != http.StatusOK {
		return "", false, fmt.Errorf("%w: HTTP %d from api.%s", ErrUnreachable, r.Status, domain)
	}
	var out struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil || out.Role == "" {
		return "", false, fmt.Errorf("%w: the whoami answer of the host is incomplete", ErrUnreachable)
	}
	return out.Role, false, nil
}

// newSessionClient builds a one-shot client for the attach/enroll flows.
func (m *Manager) newSessionClient(domain string, rootPEM []byte, token, certPEM, keyPEM string) (*client.Client, error) {
	return client.New(client.Config{
		API: apiURL(domain), Token: token, RootPEM: rootPEM,
		CertPEM: []byte(certPEM), KeyPEM: []byte(keyPEM),
		Timeout: requestTimeout, DialContext: m.cfg.DialContext,
	})
}

// createTokenOn creates a token on the host with the given session (bearer
// + optional certificate) and returns secret and id.
func (m *Manager) createTokenOn(domain string, rootPEM []byte, bearer, certPEM, keyPEM, name string) (string, string, error) {
	c, err := m.newSessionClient(domain, rootPEM, bearer, certPEM, keyPEM)
	if err != nil {
		return "", "", err
	}
	r, err := c.Do("POST", "/v1/tokens", map[string]any{"name": name, "role": "operator"})
	if err != nil {
		if errors.Is(err, client.ErrResponseTooLarge) {
			return "", "", ErrTooLarge
		}
		return "", "", fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if r.Status >= 400 {
		return "", "", &client.Error{Status: r.Status, Code: errCode(r.Body)}
	}
	var out struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil || out.Token == "" || out.ID == "" {
		return "", "", fmt.Errorf("%w: the token answer of the host is incomplete", ErrUnreachable)
	}
	return out.Token, out.ID, nil
}

// mintEnrollToken mints a one-time enrollment credential for the given
// token id on the host.
func (m *Manager) mintEnrollToken(domain string, rootPEM []byte, bearer, certPEM, keyPEM, tokenID string) (string, error) {
	c, err := m.newSessionClient(domain, rootPEM, bearer, certPEM, keyPEM)
	if err != nil {
		return "", err
	}
	r, err := c.Do("POST", "/v1/mtls/enroll-tokens", map[string]any{
		"token_id": tokenID, "label": "dashboard@" + m.cfg.Domain(), "ttl_minutes": 60,
	})
	if err != nil {
		if errors.Is(err, client.ErrResponseTooLarge) {
			return "", ErrTooLarge
		}
		return "", fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if r.Status >= 400 {
		return "", &client.Error{Status: r.Status, Code: errCode(r.Body)}
	}
	var out struct {
		EnrollToken string `json:"enroll_token"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil || out.EnrollToken == "" {
		return "", fmt.Errorf("%w: the enrollment token answer of the host is incomplete", ErrUnreachable)
	}
	return out.EnrollToken, nil
}

// enrollCert enrolls a client certificate on the enrollment host of the
// attached host (key generated inside the call, never sent).
func (m *Manager) enrollCert(domain string, rootPEM []byte, enrollToken, label string) (client.EnrollResult, error) {
	return client.EnrollWithDial(enrollURL(domain), enrollToken, label, rootPEM, m.cfg.DialContext)
}

// revokeOnHost deletes a token on the host best-effort — the cleanup of a
// failed attach, with the pasted token (and its certificate, when the host
// required one). 404 counts as revoked: the token is already gone.
func (m *Manager) revokeOnHost(domain string, rootPEM []byte, bearer, certPEM, keyPEM, tokenID string) bool {
	c, err := m.newSessionClient(domain, rootPEM, bearer, certPEM, keyPEM)
	if err != nil {
		return false
	}
	r, err := c.Do("DELETE", "/v1/tokens/"+tokenID, nil)
	return err == nil && (r.Status == http.StatusOK || r.Status == http.StatusNoContent || r.Status == http.StatusNotFound)
}

// Entry is the API shape of an attached host (no secrets).
type Entry struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Domain        string `json:"domain"`
	APIURL        string `json:"api_url"`
	CAFingerprint string `json:"ca_fingerprint"`
	MTLS          bool   `json:"mtls"`
	CreatedAt     string `json:"created_at"`
	LastCheckAt   string `json:"last_check_at"`
	Reachable     bool   `json:"reachable"`
	Error         string `json:"error"`
}

// EntryOf projects a stored host to its API shape; the fingerprint is
// computed over the stored root (the value the operator pinned at attach).
func EntryOf(h store.Host) Entry {
	e := Entry{
		ID: h.ID, Name: h.Name, Domain: h.Domain, APIURL: apiURL(h.Domain),
		MTLS: h.MTLS, CreatedAt: h.CreatedAt, LastCheckAt: h.LastCheckAt,
		Reachable: h.LastCheckAt != "" && h.LastError == "", Error: h.LastError,
	}
	if cert, err := pki.ParseCertificatePEM([]byte(h.CAPEM)); err == nil {
		e.CAFingerprint = "sha256:" + pki.FingerprintCert(cert)
	}
	return e
}

// List returns every attached host in its API shape (the local host is not
// a row, it is the id "local").
func (m *Manager) List() ([]Entry, error) {
	hs, err := m.cfg.Store.ListHosts()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(hs))
	for _, h := range hs {
		out = append(out, EntryOf(h))
	}
	return out, nil
}

// hostLock serializes the requests of one host (the renewal and the
// requests of a host never race; different hosts do not block each other).
func (m *Manager) hostLock(id string) func() {
	m.mu.Lock()
	l, ok := m.locks[id]
	if !ok {
		l = &sync.Mutex{}
		m.locks[id] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// forgetClient drops the cached client of a host (after Enroll changed its
// certificate or Detach removed it).
func (m *Manager) forgetClient(id string) {
	m.mu.Lock()
	delete(m.clients, id)
	m.mu.Unlock()
}

// clientFor returns the cached client of a host or builds one from the
// stored row: the pinned root as the only trust anchor, the dedicated token
// and — when the host requires certificates — the stored client certificate.
func (m *Manager) clientFor(h store.Host) (*client.Client, error) {
	m.mu.Lock()
	c, ok := m.clients[h.ID]
	m.mu.Unlock()
	if ok {
		return c, nil
	}
	cfg := client.Config{
		API: apiURL(h.Domain), Token: h.Token, RootPEM: []byte(h.CAPEM),
		Timeout: requestTimeout, DialContext: m.cfg.DialContext,
	}
	if h.MTLS && h.ClientCert != "" {
		cfg.CertPEM, cfg.KeyPEM = []byte(h.ClientCert), []byte(h.ClientKey)
		// The renewal swaps the pair in memory; the hook persists it with
		// the host so a restart finds the current certificate.
		id := h.ID
		cfg.RenewHook = func(certPEM, keyPEM []byte) error {
			return m.cfg.Store.UpdateHostCert(id, string(certPEM), string(keyPEM), true)
		}
	}
	c, err := client.New(cfg)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.clients[h.ID] = c
	m.mu.Unlock()
	return c, nil
}

// Do performs a request against an attached host: fixed target (the stored
// host), the stored root as trust anchor, 30 s timeout, capped response and
// the allowlist checked before any connection is opened.
func (m *Manager) Do(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, []byte, error) {
	if !Allowed(method, path, query) {
		return 0, nil, ErrNotAllowed
	}
	h, ok := m.cfg.Store.HostByID(hostID)
	if !ok {
		return 0, nil, ErrNotFound
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponse
	}
	unlock := m.hostLock(h.ID)
	defer unlock()
	c, err := m.clientFor(h)
	if err != nil {
		return 0, nil, err
	}
	r, err := c.DoCapped(method, path, query, body, maxBytes)
	if err != nil {
		var terr *client.TransportError
		if errors.As(err, &terr) {
			return 0, nil, fmt.Errorf("%w: %v", ErrUnreachable, terr.Err)
		}
		if errors.Is(err, client.ErrResponseTooLarge) {
			return 0, nil, ErrTooLarge
		}
		// A failed renewal carries its explicit instruction.
		return 0, nil, err
	}
	return r.Status, r.Body, nil
}

// Enroll enrolls a client certificate later (the host switched to
// mtls_mode: required). The certificate must be bound to the dedicated
// token of the dashboard: the verification whoami with the new certificate
// fails otherwise.
func (m *Manager) Enroll(hostID, enrollToken string) (store.Host, error) {
	h, ok := m.cfg.Store.HostByID(hostID)
	if !ok {
		return store.Host{}, ErrNotFound
	}
	if enrollToken == "" {
		return store.Host{}, fmt.Errorf("%w: enroll_token is required", ErrInvalidRequest)
	}
	rootPEM := []byte(h.CAPEM)
	res, err := m.enrollCert(h.Domain, rootPEM, enrollToken, "dashboard@"+m.cfg.Domain())
	if err != nil {
		return store.Host{}, err
	}
	role, certRequired, err := m.whoami(h.Domain, rootPEM, h.Token, res.Certificate, string(res.KeyPEM))
	if err != nil {
		return store.Host{}, err
	}
	if certRequired || role != "operator" {
		return store.Host{}, fmt.Errorf("%w: the certificate is not bound to the token of this dashboard", ErrUnauthorized)
	}
	if err := m.cfg.Store.UpdateHostCert(h.ID, res.Certificate, string(res.KeyPEM), true); err != nil {
		return store.Host{}, err
	}
	m.forgetClient(h.ID)
	stored, _ := m.cfg.Store.HostByID(h.ID)
	return stored, nil
}

// Check probes reachability and health now and caches the result in the
// row: a failure only marks the host, never removes it.
func (m *Manager) Check(hostID string) (map[string]any, error) {
	status, body, err := m.Do(hostID, http.MethodGet, "/v1/health", nil, nil, maxHealthBytes)
	ts := m.cfg.Now().UTC().Format(time.RFC3339)
	if err != nil || status >= 400 {
		msg := "the host does not answer"
		if err != nil && !errors.Is(err, ErrUnreachable) {
			msg = err.Error()
		} else if status >= 400 {
			msg = fmt.Sprintf("HTTP %d: %s", status, errCode(body))
		}
		_ = m.cfg.Store.UpdateHostCheck(hostID, ts, msg)
		if err == nil {
			err = &client.Error{Status: status, Code: errCode(body)}
		}
		return nil, err
	}
	var health map[string]any
	_ = json.Unmarshal(body, &health)
	_ = m.cfg.Store.UpdateHostCheck(hostID, ts, "")
	return health, nil
}

// Detach detaches a host: the dedicated token is revoked on the host when
// it is reachable (with the dedicated token itself), and every stored
// credential is forgotten locally in any case. The return reports whether
// the remote revocation succeeded.
func (m *Manager) Detach(hostID string) (bool, error) {
	h, ok := m.cfg.Store.HostByID(hostID)
	if !ok {
		return false, ErrNotFound
	}
	revoked := false
	if h.RemoteTokenID != "" {
		// 404 counts as revoked: the token is already gone on that host.
		status, _, err := m.Do(h.ID, http.MethodDelete, "/v1/tokens/"+h.RemoteTokenID, nil, nil, maxHealthBytes)
		revoked = err == nil && (status == http.StatusOK || status == http.StatusNoContent || status == http.StatusNotFound)
	}
	if err := m.cfg.Store.DeleteHost(h.ID); err != nil {
		return revoked, err
	}
	m.forgetClient(h.ID)
	return revoked, nil
}

// Start runs the health check loop: every interval (default 60 s) every
// attached host is probed once, serially, each with its own timeout. The
// loop runs until Stop.
func (m *Manager) Start(checkEvery func() time.Duration) {
	m.stop = make(chan struct{})
	go func() {
		for {
			d := DefaultCheckInterval
			if checkEvery != nil {
				if x := checkEvery(); x > 0 {
					d = x
				}
			}
			t := time.NewTimer(d)
			select {
			case <-m.stop:
				t.Stop()
				return
			case <-t.C:
			}
			m.checkAll()
		}
	}()
}

// Stop ends the check loop.
func (m *Manager) Stop() {
	m.stopOne.Do(func() {
		if m.stop != nil {
			close(m.stop)
		}
	})
}

// checkAll probes every attached host once; a failure only marks the row.
func (m *Manager) checkAll() {
	hs, err := m.cfg.Store.ListHosts()
	if err != nil {
		return
	}
	for _, h := range hs {
		_, _ = m.Check(h.ID)
	}
}
