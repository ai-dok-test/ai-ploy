// Package github implements the platform side of phase C6 (GitHub App
// instead of deploy keys): the RS256 App JWT, the exchange of an
// installation token and an in-memory token cache per installation.
//
// Security invariants:
//
//   - Tokens and the private key never appear in an error value, never in a
//     log line of this package and never in argv or on disk.
//   - The App JWT travels only in the Authorization header of the exchange
//     and installation resolution requests.
//   - The installation token is held in memory only (per installation,
//     refreshed five minutes before its expiry).
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAPIURL = "https://api.github.com"

	// jwtTTL is the validity of the App JWT. GitHub accepts at most ten
	// minutes; nine keep a margin (and are the phase-C plan values).
	jwtTTL = 9 * time.Minute
	// jwtBackdate compensates small clock differences between host and API.
	jwtBackdate = 60 * time.Second
	// refreshMargin: a cached installation token is used only while it stays
	// valid at least this long; shortly before the expiry it is refreshed.
	refreshMargin = 5 * time.Minute
	// fallbackTTL applies when the API answer carries no parsable expiry.
	fallbackTTL = 10 * time.Minute
	// maxResponseBytes caps the response body of the API calls. The limit
	// is a safety net against a hostile endpoint, not a truncation: an
	// answer that reaches the limit is refused with a clear error (the
	// drill against the real GitHub found it — the list of the commits of
	// a real repository is bigger than 64 KiB).
	maxResponseBytes = 4 << 20
)

// ErrNotConfigured is returned when no App credentials exist (the caller
// then keeps the deploy-key path).
var ErrNotConfigured = errors.New("github app is not configured")

// Error is a typed GitHub API error. It carries the operation and the HTTP
// status — never the installation token, the App JWT or the private key.
type Error struct {
	Op     string // "token_exchange", "resolve_installation", "sign", "request"
	Status int    // HTTP status; 0 when the request failed before an answer
	err    error
}

func (e *Error) Error() string {
	// The inner error carries the reason (the endpoint, the shape of the
	// answer) — without it a "HTTP 200" would be the whole message and the
	// operator would learn nothing (the drill against the real GitHub found
	// it).
	if e.Status != 0 {
		if e.err != nil {
			return fmt.Sprintf("github %s: HTTP %d (%v)", e.Op, e.Status, e.err)
		}
		return fmt.Sprintf("github %s: HTTP %d", e.Op, e.Status)
	}
	if e.err != nil {
		return "github " + e.Op + ": " + e.err.Error()
	}
	return "github " + e.Op + " failed"
}

func (e *Error) Unwrap() error { return e.err }

// ParsePrivateKey parses the PEM of a GitHub App private key. Only RSA keys
// are accepted (PKCS#1 "RSA PRIVATE KEY" or PKCS#8 "PRIVATE KEY") — that is
// what GitHub generates. The error never quotes key material.
func ParsePrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("private key is not PEM encoded")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key is not an RSA key")
		}
		return rsaKey, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q (want RSA PRIVATE KEY or PRIVATE KEY)", block.Type)
	}
}

// PublicKeyFingerprint returns the SHA-256 fingerprint of the public key
// belonging to a private key PEM, in the display format
// "SHA256:<base64>" (GitHub's format). An unparsable key returns "".
func PublicKeyFingerprint(privateKeyPEM string) string {
	key, err := ParsePrivateKey(privateKeyPEM)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// cachedToken is one installation token in the cache. The token lives in
// memory only.
type cachedToken struct {
	token   string
	expires time.Time
}

// exchange is the in-flight marker of a token exchange: concurrent callers
// wait for it instead of exchanging twice.
type exchange struct {
	done  chan struct{}
	token string
	err   error
}

// Client talks to the GitHub API on behalf of one GitHub App. It is safe
// for concurrent use.
type Client struct {
	apiURL string
	appID  string
	key    *rsa.PrivateKey
	hc     *http.Client

	mu       sync.Mutex
	cache    map[int64]cachedToken
	inflight map[int64]*exchange
}

// NewClient builds a client from the App credentials. The private key must
// parse as RSA (PKCS#1 or PKCS#8).
func NewClient(appID, privateKeyPEM, apiURL string) (*Client, error) {
	key, err := ParsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(apiURL) == "" {
		apiURL = defaultAPIURL
	}
	return &Client{
		apiURL:   strings.TrimRight(apiURL, "/"),
		appID:    appID,
		key:      key,
		hc:       &http.Client{Timeout: 30 * time.Second},
		cache:    map[int64]cachedToken{},
		inflight: map[int64]*exchange{},
	}, nil
}

var (
	registryMu sync.Mutex
	registry   = map[string]*Client{}
)

// ForApp returns a shared client for the given App credentials. Sharing the
// client keeps the token cache effective across callers (the deployment
// pipeline and the API verify run GitCredentialEnv separately). The registry
// key contains a hash of the private key, so a rotated key builds a new
// client; the old entry is dropped.
func ForApp(appID, privateKeyPEM, apiURL string) (*Client, error) {
	if strings.TrimSpace(appID) == "" || strings.TrimSpace(privateKeyPEM) == "" {
		return nil, ErrNotConfigured
	}
	sum := sha256.Sum256([]byte(privateKeyPEM))
	k := apiURL + "\x00" + appID + "\x00" + hex.EncodeToString(sum[:])
	registryMu.Lock()
	defer registryMu.Unlock()
	if c, ok := registry[k]; ok {
		return c, nil
	}
	c, err := NewClient(appID, privateKeyPEM, apiURL)
	if err != nil {
		return nil, err
	}
	registry[k] = c
	// Bound the registry: drop entries of other key material (rotations).
	if len(registry) > 8 {
		for k2 := range registry {
			if k2 != k {
				delete(registry, k2)
			}
		}
	}
	return c, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signJWT creates the RS256 App JWT (iss = app id, iat = now-60s,
// exp = now+9min), signed with the App private key.
func (c *Client) signJWT(now time.Time) (string, error) {
	header := `{"alg":"RS256","typ":"JWT"}`
	claims, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{Iss: c.appID, Iat: now.Add(-jwtBackdate).Unix(), Exp: now.Add(jwtTTL).Unix()})
	if err != nil {
		return "", &Error{Op: "sign", err: err}
	}
	signingInput := b64url([]byte(header)) + "." + b64url(claims)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", &Error{Op: "sign", err: err}
	}
	return signingInput + "." + b64url(sig), nil
}

// InstallationToken returns a valid installation token: from the cache while
// it stays valid for at least refreshMargin, otherwise from a fresh exchange
// (POST /app/installations/{id}/access_tokens). Concurrent callers share one
// exchange.
func (c *Client) InstallationToken(ctx context.Context, installation int64) (string, error) {
	c.mu.Lock()
	if t, ok := c.cache[installation]; ok && time.Now().Before(t.expires.Add(-refreshMargin)) {
		tok := t.token
		c.mu.Unlock()
		return tok, nil
	}
	if call, ok := c.inflight[installation]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		return call.token, call.err
	}
	call := &exchange{done: make(chan struct{})}
	c.inflight[installation] = call
	c.mu.Unlock()

	tok, expires, err := c.exchangeToken(ctx, installation)
	c.mu.Lock()
	delete(c.inflight, installation)
	if err == nil {
		c.cache[installation] = cachedToken{token: tok, expires: expires}
	}
	c.mu.Unlock()
	call.token, call.err = tok, err
	close(call.done)
	if err != nil {
		return "", err
	}
	return tok, nil
}

// exchangeToken performs the token exchange. The request body keeps the
// permissions minimal (contents: read). The answer carries the token and its
// expiry (expires_at, RFC3339).
func (c *Client) exchangeToken(ctx context.Context, installation int64) (string, time.Time, error) {
	jwt, err := c.signJWT(time.Now())
	if err != nil {
		return "", time.Time{}, err
	}
	endpoint := c.apiURL + "/app/installations/" + strconv.FormatInt(installation, 10) + "/access_tokens"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		bytes.NewReader([]byte(`{"permissions":{"contents":"read"}}`)))
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", err: err}
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: errors.New("token exchange refused")}
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Token == "" {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: errors.New("answer without token")}
	}
	expires := time.Now().Add(fallbackTTL)
	if t, perr := time.Parse(time.RFC3339, out.ExpiresAt); perr == nil {
		expires = t
	}
	return out.Token, expires, nil
}

// ResolveInstallation resolves the installation id of a repository through
// GET /repos/{owner}/{repo}/installation with the App JWT. It is used when
// the operator stores a project's GitHub connection without an installation
// id (github.com repositories only).
func (c *Client) ResolveInstallation(ctx context.Context, owner, repo string) (int64, error) {
	jwt, err := c.signJWT(time.Now())
	if err != nil {
		return 0, err
	}
	endpoint := c.apiURL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(strings.TrimSuffix(repo, ".git")) + "/installation"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, &Error{Op: "resolve_installation", err: err}
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, &Error{Op: "resolve_installation", err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, &Error{Op: "resolve_installation", Status: resp.StatusCode, err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, &Error{Op: "resolve_installation", Status: resp.StatusCode, err: errors.New("installation not found (is the App installed on the repository?)")}
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ID <= 0 {
		return 0, &Error{Op: "resolve_installation", Status: resp.StatusCode, err: errors.New("answer without installation id")}
	}
	return out.ID, nil
}
