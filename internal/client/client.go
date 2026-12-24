// Package client is the API client for an ai-ploy platform with a pinned
// root CA: transport with the pinned trust anchor, loading of a client key
// pair, opportunistic renewal of the client certificate (before a request
// when less than a third of its lifetime remains), the enrollment call and
// the small helpers around them (atomic writes, plain JSON POST).
//
// The client key pair belongs together: a certificate without its key loads
// nowhere. The renewal therefore writes both files as one unit (both
// temporary files first, then both renames, while the cross-process lock is
// held) and keeps the previous valid pair as a backup (<file>.bak). A
// crash between the two renames can still leave a new key next to the old
// certificate — the load detects the mismatch and repairs the pair from the
// backup instead of failing permanently (the operator is told about the
// repair through Config.RepairHook).
//
// It is used by the aiploy CLI (credentials as files — the phase C2
// behaviour, unchanged) and by the dashboard for attached hosts
// (credentials in memory, decrypted from the store; phase D, spec 07 §9).
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"aiploy/internal/pki"
)

// DefaultTimeout is the per-request timeout of the CLI client (long logs,
// slow builds); attached hosts use a shorter one (spec 07 §10).
const DefaultTimeout = 120 * time.Second

// ProbeTimeout is the timeout of the one-shot helpers (PostJSON, Enroll).
const ProbeTimeout = 30 * time.Second

// ErrResponseTooLarge is returned when a capped response exceeds its limit.
var ErrResponseTooLarge = errors.New("the response exceeds the size limit")

// DefaultMaxResponse caps every response this package reads: the JSON calls
// of the CLI and MCP, and the attach and renewal helpers (the shape the
// dashboard uses for attached hosts carries its own, much smaller caps on
// top; dashboard downloads pass an explicit 64 MiB limit). No read in this
// package is unbounded — a compromised endpoint cannot stream into memory.
const DefaultMaxResponse = 8 << 20

// DialFunc opens the raw connection for a request. Production leaves it nil
// (the transport dials normally); the tests map the platform names of a fake
// host to local listeners.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Resp is a raw API response.
type Resp struct {
	Status int
	Body   []byte
}

// Error is an error answer of the remote API. It carries the HTTP status and
// the error code — never the body verbatim, so no token, key or message of
// the remote host leaks into logs or into the dashboard.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Code)
}

// TransportError is a network failure (DNS, connection refused, TLS
// handshake): the remote host did not answer at all.
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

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

// Config is the configuration of a client. The client certificate/key pair
// is given either as PEM (in memory — the dashboard with attached hosts) or
// as file paths (the CLI, which renews its files in place); the two forms
// are mutually exclusive.
type Config struct {
	// API is the base URL, e.g. https://api.<domain>.
	API string
	// Token is the bearer token ("" sends none).
	Token string
	// RootPEM is the pinned platform root (the only trust anchor). nil uses
	// the system roots (CLI without a configured CA file).
	RootPEM []byte
	// CertPEM/KeyPEM are the client certificate and key as PEM.
	CertPEM []byte
	KeyPEM  []byte
	// CertFile/KeyFile are the client certificate and key as file paths.
	CertFile string
	KeyFile  string
	// Timeout is the per-request timeout (default DefaultTimeout).
	Timeout time.Duration
	// RenewHook is called after a successful in-memory renewal so the caller
	// can persist the fresh pair. A hook error is not fatal: the renewal
	// already happened (in memory and on the server), the next renewal
	// persists again.
	RenewHook func(certPEM, keyPEM []byte) error
	// RepairHook is called after a client key pair was repaired from its
	// backup (a crash between the two renames of the renewal left a new key
	// next to the old certificate). The operator should learn about the
	// repair — the pair works again, but it is the old one.
	RepairHook func(certFile, keyFile string)
	// DialContext overrides dialing (tests). nil dials normally.
	DialContext DialFunc
}

// Client speaks to one platform with a pinned root and an optional client
// certificate. It is safe for concurrent use; the renewal is serialized and
// throttled (the long-running MCP process and the dashboard issue requests
// concurrently).
type Client struct {
	cfg     Config
	mu      sync.Mutex
	http    *http.Client
	certPEM []byte // current certificate (memory mode)
	keyPEM  []byte // current key (memory mode)
	cert    *x509.Certificate
	// Renewal bookkeeping: the check runs before every request, the renewal
	// itself at most once per minute and serialized.
	renewMu       sync.Mutex
	lastRenewTime time.Time
	// renewErr caches a failed renewal for the requests of the same minute
	// (the check is throttled; the error must not vanish between them).
	renewErr error
}

// New builds a client. A configured key pair that cannot be loaded is an
// explicit error — never a silent fallback to token-only.
func New(cfg Config) (*Client, error) {
	if cfg.API == "" {
		return nil, errors.New("client: no API base URL configured")
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return nil, errors.New("client: cert file and key file must be configured together")
	}
	if (len(cfg.CertPEM) > 0) != (len(cfg.KeyPEM) > 0) {
		return nil, errors.New("client: cert PEM and key PEM must be configured together")
	}
	if cfg.CertFile != "" && len(cfg.CertPEM) > 0 {
		return nil, errors.New("client: configure the key pair as files or as PEM, not both")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	c := &Client{cfg: cfg, certPEM: cfg.CertPEM, keyPEM: cfg.KeyPEM}
	tr, err := TransportWithRoots(cfg.RootPEM)
	if err != nil {
		return nil, err
	}
	tr.DialContext = cfg.DialContext
	switch {
	case cfg.CertFile != "":
		certPEM, err := os.ReadFile(cfg.CertFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate %s is not readable — run 'aiploy mtls enroll' first: %w", cfg.CertFile, err)
		}
		keyPEM, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("client key %s is not readable — run 'aiploy mtls enroll' first: %w", cfg.KeyFile, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			// The pair does not load. A crash between the two renames of
			// the renewal leaves a new key next to the old certificate;
			// the backup of the last valid pair repairs it.
			repairedCert, repairedKey, ok := restorePairBackup(cfg.CertFile, cfg.KeyFile)
			if !ok {
				return nil, fmt.Errorf("client certificate/key pair is invalid: %w", err)
			}
			certPEM, keyPEM = repairedCert, repairedKey
			pair, err = tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, fmt.Errorf("client certificate/key pair is invalid: %w", err)
			}
			if cfg.RepairHook != nil {
				cfg.RepairHook(cfg.CertFile, cfg.KeyFile)
			}
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	case len(cfg.CertPEM) > 0:
		pair, err := tls.X509KeyPair(cfg.CertPEM, cfg.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("client certificate/key pair is invalid: %w", err)
		}
		cert, err := pki.ParseCertificatePEM(cfg.CertPEM)
		if err != nil {
			return nil, fmt.Errorf("client certificate does not parse: %w", err)
		}
		c.cert = cert
		tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	}
	c.http = &http.Client{Transport: tr, Timeout: cfg.Timeout}
	return c, nil
}

// TransportWithRoots builds a transport that trusts only the given root PEM
// (nil: the system roots). The pinned root is the whole trust anchor — the
// system pool is never mixed in.
func TransportWithRoots(rootPEM []byte) (*http.Transport, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if len(rootPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootPEM) {
			return nil, errors.New("client: the pinned root certificate does not parse")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return tr, nil
}

// LoadClientPair loads a client key pair from PEM.
func LoadClientPair(certPEM, keyPEM []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("client certificate/key pair is invalid: %w", err)
	}
	return pair, nil
}

// hasCert reports whether a client certificate is configured.
func (c *Client) hasCert() bool { return c.cfg.CertFile != "" || len(c.certPEM) > 0 }

// currentCert returns the certificate the renewal threshold is judged on:
// in file mode it is re-read (another process may have renewed), in memory
// mode it is the parsed copy.
func (c *Client) currentCert() (*x509.Certificate, error) {
	if c.cfg.CertFile != "" {
		return pki.ParseCertificateFile(c.cfg.CertFile)
	}
	return c.cert, nil
}

// RenewIfNeeded renews the client certificate before a request when less
// than a third of its lifetime remains. The check bookkeeping runs at most
// once per minute and the renewal is serialized, so concurrent requests
// neither renew twice nor race. After a successful renewal the HTTP client
// is rebuilt with the fresh key pair — the same Client keeps working.
func (c *Client) RenewIfNeeded() error {
	if !c.hasCert() {
		return nil // no certificate configured: token-only client
	}
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	if !c.lastRenewTime.IsZero() && time.Since(c.lastRenewTime) < time.Minute {
		return c.renewErr
	}
	c.lastRenewTime = time.Now()
	cert, err := c.currentCert()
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
// CSR through the normal client (current certificate + token), replacement
// of the credentials, then a rebuilt transport.
func (c *Client) renewLocked() error {
	if c.cfg.CertFile != "" {
		return c.renewFileLocked()
	}
	return c.renewMemoryLocked()
}

// renewFileLocked is the file-based renewal of the CLI. In-process
// concurrency is serialized by renewMu; concurrent PROCESSES (CLI call and
// long-running MCP process on the same machine) are serialized by an flock
// on a lock file next to the key: both files are written while the lock is
// held, so a mismatched key/cert pair is impossible. After taking the lock
// the freshness is re-checked — another process may have renewed while we
// waited.
func (c *Client) renewFileLocked() error {
	if c.cfg.KeyFile == "" {
		return errors.New("no client key configured")
	}
	lockPath := filepath.Join(filepath.Dir(c.cfg.KeyFile), ".client-renew.lock")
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
	if cert, err := pki.ParseCertificateFile(c.cfg.CertFile); err == nil {
		lifetime := cert.NotAfter.Sub(cert.NotBefore)
		if lifetime > 0 && time.Until(cert.NotAfter)*3 >= lifetime {
			// Fresh enough again — rebuild the transport with the new pair
			// and be done.
			return c.rebuildTransport()
		}
	}

	keyPEM, certPEM, err := c.postRenew()
	if err != nil {
		return err
	}
	// Sanity before anything is written: the new certificate must match the
	// new key.
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("the renewed certificate does not match the new key: %w", err)
	}
	// Atomic replacement: both temporary files are written first, then
	// both are renamed — while the lock is held. The previous pair stays
	// as a backup, so a crash between the two renames is repaired on the
	// next load (see restorePairBackup).
	if err := WriteFilePair(c.cfg.KeyFile, keyPEM, c.cfg.CertFile, certPEM, 0o600, 0o644); err != nil {
		return err
	}
	// Rebuild the transport with the fresh pair for every following request.
	return c.rebuildTransport()
}

// renewMemoryLocked is the in-memory renewal (attached hosts): the fresh
// pair replaces the current one under renewMu and the transport is rebuilt;
// the hook persists it for the next restart.
func (c *Client) renewMemoryLocked() error {
	keyPEM, certPEM, err := c.postRenew()
	if err != nil {
		return err
	}
	if _, err := LoadClientPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("the renewed certificate does not match the new key: %w", err)
	}
	cert, err := pki.ParseCertificatePEM(certPEM)
	if err != nil {
		return fmt.Errorf("the renewed certificate does not parse: %w", err)
	}
	c.certPEM, c.keyPEM, c.cert = certPEM, keyPEM, cert
	if err := c.rebuildTransport(); err != nil {
		return err
	}
	if c.cfg.RenewHook != nil {
		// Best effort: the renewal already happened in memory and on the
		// server; a persistence failure is healed by the next renewal.
		_ = c.cfg.RenewHook(certPEM, keyPEM)
	}
	return nil
}

// postRenew generates a key, posts the CSR to /v1/mtls/renew (with the
// current certificate and the token) and returns the new key and
// certificate PEM.
func (c *Client) postRenew() (keyPEM, certPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.DoRaw("POST", "/v1/mtls/renew", map[string]any{"csr": string(csrPEM)})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status >= 400 {
		if resp.Status == 401 {
			return nil, nil, errors.New("the server rejected the client certificate for renewal (HTTP 401): the certificate is unknown, revoked or expired — ask the operator to mint a new enrollment token")
		}
		return nil, nil, fmt.Errorf("renewal failed: %s", (&Error{Status: resp.Status, Code: apiErrCode(resp.Body)}).Error())
	}
	var out struct {
		Certificate string `json:"certificate"`
		Serial      string `json:"serial"`
		ExpiresAt   string `json:"expires_at"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.Certificate == "" {
		return nil, nil, errors.New("the renewal response contains no certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return keyPEM, []byte(out.Certificate), nil
}

// rebuildTransport rebuilds the HTTP client with the key pair currently
// configured: files on disk (CLI) or the in-memory pair, which the renewal
// swapped (attached hosts). Called from New and from the renewal paths
// (renewMu held), so the in-memory pair is read without an extra lock.
func (c *Client) rebuildTransport() error {
	tr, err := TransportWithRoots(c.cfg.RootPEM)
	if err != nil {
		return err
	}
	tr.DialContext = c.cfg.DialContext
	certPEM, keyPEM := c.cfg.CertPEM, c.cfg.KeyPEM
	if c.cfg.CertFile != "" {
		certPEM, err = os.ReadFile(c.cfg.CertFile)
		if err != nil {
			return fmt.Errorf("client certificate %s is not readable — run 'aiploy mtls enroll' first: %w", c.cfg.CertFile, err)
		}
		keyPEM, err = os.ReadFile(c.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("client key %s is not readable — run 'aiploy mtls enroll' first: %w", c.cfg.KeyFile, err)
		}
	} else if len(c.certPEM) > 0 {
		// Memory mode: the renewal replaced the in-memory pair — the
		// transport must present the CURRENT certificate, never the one the
		// client was built with (it may already be expired).
		certPEM, keyPEM = c.certPEM, c.keyPEM
	}
	pair, err := LoadClientPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	c.mu.Lock()
	c.http = &http.Client{Transport: tr, Timeout: c.cfg.Timeout}
	c.mu.Unlock()
	return nil
}

// AtomicWriteFile writes a client credential atomically (temp + rename)
// with the requested mode.
func AtomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if path == "" {
		return errors.New("no path configured for a client credential")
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

// PairBackupSuffix is the suffix of the backup files of a client key pair
// (client.key.bak, client.crt.bak).
const PairBackupSuffix = ".bak"

// WriteFilePair replaces the key and the certificate of a client in one
// step: both temporary files are written (and flushed to the disk) first,
// then both are renamed. The caller holds the renewal lock, so no other
// process writes the pair in between.
//
// The pair belongs together: a certificate without its key loads
// nowhere. The previous (valid) pair is kept as a backup
// (<file>.bak) before the first rename — a crash between the two renames
// can still leave a new key next to the old certificate; the backup
// repairs that on the next load (restorePairBackup).
func WriteFilePair(keyPath string, keyPEM []byte, certPath string, certPEM []byte, keyMode, certMode os.FileMode) error {
	if keyPath == "" || certPath == "" {
		return errors.New("no path configured for a client credential")
	}
	// The backup of the current pair — the repair source. A pair that does
	// not load is never backed up: an existing (valid) backup stays.
	if err := backupPair(keyPath, certPath); err != nil {
		return err
	}
	keyTmp, err := writeTempFile(keyPath, keyPEM, keyMode)
	if err != nil {
		return err
	}
	certTmp, err := writeTempFile(certPath, certPEM, certMode)
	if err != nil {
		_ = os.Remove(keyTmp)
		return err
	}
	// Both temporary files exist: now the two renames, back to back.
	if err := os.Rename(certTmp, certPath); err != nil {
		_ = os.Remove(keyTmp)
		_ = os.Remove(certTmp)
		return err
	}
	if err := os.Rename(keyTmp, keyPath); err != nil {
		_ = os.Remove(keyTmp)
		return err
	}
	return nil
}

// writeTempFile writes data into a temporary file next to path (same
// directory, same file system) and returns the name of it. The file is
// flushed: a rename of a flushed file is durable.
func writeTempFile(path string, data []byte, mode os.FileMode) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d", filepath.Base(path), os.Getpid()))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// backupPair keeps the current (valid) key/cert pair as a backup. A pair
// that does not load is not backed up — the existing backup stays, it is
// the only repair source.
func backupPair(keyPath, certPath string) error {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil // nothing to back up (the first enrollment)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil // the current pair is broken: keep the existing backup
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		return nil
	}
	certInfo, err := os.Stat(certPath)
	if err != nil {
		return nil
	}
	if err := AtomicWriteFile(keyPath+PairBackupSuffix, keyPEM, keyInfo.Mode().Perm()); err != nil {
		return err
	}
	return AtomicWriteFile(certPath+PairBackupSuffix, certPEM, certInfo.Mode().Perm())
}

// restorePairBackup repairs a client key pair that does not load from the
// backup of the last valid pair: the backup is written back to the
// configured files and returned. The second return value is false when
// there is no usable backup — then the caller must report the error (the
// agent has to be enrolled again).
func restorePairBackup(certPath, keyPath string) (certPEM, keyPEM []byte, ok bool) {
	backupCert, err := os.ReadFile(certPath + PairBackupSuffix)
	if err != nil {
		return nil, nil, false
	}
	backupKey, err := os.ReadFile(keyPath + PairBackupSuffix)
	if err != nil {
		return nil, nil, false
	}
	if _, err := tls.X509KeyPair(backupCert, backupKey); err != nil {
		return nil, nil, false
	}
	// The backup is the repair source: write it back (key first, the
	// certificate second — both belong to each other).
	keyInfo, err := os.Stat(keyPath + PairBackupSuffix)
	if err != nil {
		return nil, nil, false
	}
	certInfo, err := os.Stat(certPath + PairBackupSuffix)
	if err != nil {
		return nil, nil, false
	}
	if err := AtomicWriteFile(keyPath, backupKey, keyInfo.Mode().Perm()); err != nil {
		return nil, nil, false
	}
	if err := AtomicWriteFile(certPath, backupCert, certInfo.Mode().Perm()); err != nil {
		return nil, nil, false
	}
	return backupCert, backupKey, true
}

// Do performs a request after the opportunistic certificate renewal.
func (c *Client) Do(method, path string, body any) (Resp, error) {
	if err := c.RenewIfNeeded(); err != nil {
		return Resp{}, err
	}
	return c.DoRaw(method, path, body)
}

// DoRaw performs a request without the renewal check (the renewal itself
// must not recurse into it).
func (c *Client) DoRaw(method, path string, body any) (Resp, error) {
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	return c.send(method, path, nil, data, 0)
}

// DoQuery performs a request with an explicit query (url.Values): the
// values are escaped by the transport, so a value with a space, an
// ampersand or a hash can never break the request or inject a parameter.
// The path itself stays free of a "?".
func (c *Client) DoQuery(method, path string, query url.Values, body any) (Resp, error) {
	if err := c.RenewIfNeeded(); err != nil {
		return Resp{}, err
	}
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	return c.send(method, path, query, data, 0)
}

// DoCapped is Do with an explicit query, raw JSON body and response size
// cap — the shape the dashboard uses for attached hosts. maxBytes <= 0
// selects DefaultMaxResponse (no read is unbounded).
func (c *Client) DoCapped(method, path string, query url.Values, body []byte, maxBytes int64) (Resp, error) {
	if err := c.RenewIfNeeded(); err != nil {
		return Resp{}, err
	}
	return c.send(method, path, query, body, maxBytes)
}

// send performs one request against base+path. The response is always
// capped (maxBytes, or DefaultMaxResponse for <= 0): a longer answer is
// ErrResponseTooLarge and the connection is not read past the limit.
func (c *Client) send(method, path string, query url.Values, body []byte, maxBytes int64) (Resp, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponse
	}
	u := strings.TrimRight(c.cfg.API, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, reader)
	if err != nil {
		return Resp{}, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	c.mu.Lock()
	hc := c.http
	c.mu.Unlock()
	resp, err := hc.Do(req)
	if err != nil {
		return Resp{}, &TransportError{Err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return Resp{}, &TransportError{Err: err}
	}
	if int64(len(data)) > maxBytes {
		return Resp{}, ErrResponseTooLarge
	}
	return Resp{Status: resp.StatusCode, Body: data}, nil
}

// CheckServerTrust opens a TLS connection to the host of rawURL and
// verifies the served chain against the pinned root (nil: the system
// roots). With a client certificate the handshake presents it (the mTLS of
// the platform). The leaf certificate is returned.
//
// It is the explicit check of the self-test ("checks the HTTPS URL against
// its own CA"): the transport verifies the chain on every request, this
// helper reports the certificate of the platform.
func CheckServerTrust(rawURL string, rootPEM []byte, certFile, keyFile string) (*x509.Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid URL %q: no host", rawURL)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if len(rootPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootPEM) {
			return nil, errors.New("client: the pinned root certificate does not parse")
		}
		tlsCfg.RootCAs = pool
	}
	if certFile != "" && keyFile != "" {
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate %s is not readable: %w", certFile, err)
		}
		keyPEM, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("client key %s is not readable: %w", keyFile, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("client certificate/key pair is invalid: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), tlsCfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	return state.PeerCertificates[0], nil
}

// EnrollResult is the answer of an enrollment. KeyPEM is the freshly
// generated private key: it is returned to the caller and never sent — only
// its CSR was.
type EnrollResult struct {
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
	Serial        string `json:"serial"`
	ExpiresAt     string `json:"expires_at"`
	TokenID       string `json:"token_id"`
	Label         string `json:"label"`
	KeyPEM        []byte `json:"-"`
}

// Enroll enrolls a client certificate: a key is generated locally, a CSR is
// posted to /v1/mtls/enroll (no client certificate, no API token — the
// enrollment credential carries the binding) and the issued certificate is
// checked against the local key. TLS is verified against the given pinned
// root.
func Enroll(enrollURL, enrollToken, label string, rootPEM []byte) (EnrollResult, error) {
	return EnrollWithDial(enrollURL, enrollToken, label, rootPEM, nil)
}

// EnrollWithDial is Enroll with a dial override (tests).
func EnrollWithDial(enrollURL, enrollToken, label string, rootPEM []byte, dial DialFunc) (EnrollResult, error) {
	// The key never leaves the machine — only its CSR does.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return EnrollResult{}, err
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		return EnrollResult{}, err
	}
	resp, err := PostJSONWithDial(enrollURL, "/v1/mtls/enroll", map[string]any{
		"enroll_token": enrollToken,
		"csr":          string(csrPEM),
		"label":        label,
	}, rootPEM, "", dial)
	if err != nil {
		return EnrollResult{}, err
	}
	if resp.Status >= 400 {
		return EnrollResult{}, &Error{Status: resp.Status, Code: apiErrCode(resp.Body)}
	}
	var out EnrollResult
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.Certificate == "" {
		return EnrollResult{}, errors.New("the enrollment response contains no certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return EnrollResult{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	// Sanity: the issued certificate must match the local key.
	if _, err := tls.X509KeyPair([]byte(out.Certificate), keyPEM); err != nil {
		return EnrollResult{}, fmt.Errorf("the issued certificate does not match the local key: %w", err)
	}
	out.KeyPEM = keyPEM
	return out, nil
}

// PostJSON posts a JSON body to base+path. TLS trusts only the given root
// PEM (nil: system roots); when a bearer token is given it is sent,
// otherwise not.
func PostJSON(base, path string, body any, rootPEM []byte, bearer string) (Resp, error) {
	return PostJSONWithDial(base, path, body, rootPEM, bearer, nil)
}

// PostJSONWithDial is PostJSON with a dial override (tests).
func PostJSONWithDial(base, path string, body any, rootPEM []byte, bearer string, dial DialFunc) (Resp, error) {
	tr, err := TransportWithRoots(rootPEM)
	if err != nil {
		return Resp{}, err
	}
	tr.DialContext = dial
	hc := &http.Client{Transport: tr, Timeout: ProbeTimeout}
	data, err := json.Marshal(body)
	if err != nil {
		return Resp{}, err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(data))
	if err != nil {
		return Resp{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Resp{}, &TransportError{Err: err}
	}
	defer resp.Body.Close()
	// Capped like every read in this package: the enrollment host is
	// reached over the network and must not stream into memory.
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, DefaultMaxResponse+1))
	if err != nil {
		return Resp{}, &TransportError{Err: err}
	}
	if int64(len(bodyBytes)) > DefaultMaxResponse {
		return Resp{}, ErrResponseTooLarge
	}
	return Resp{Status: resp.StatusCode, Body: bodyBytes}, nil
}
