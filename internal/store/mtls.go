package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// The state of the mTLS second factor (phase C2): issued client
// certificates and one-time enrollment tokens.

// MaxActiveClientCerts is the cap of active client certificates per API
// token. When it is exceeded, the oldest active certificates are revoked to
// make room (enrollment stays possible; the cap bounds the credential pool).
const MaxActiveClientCerts = 10

var (
	// ErrEnrollTokenUsed is returned when a second concurrent redemption
	// loses the race for a single-use enrollment token.
	ErrEnrollTokenUsed = errors.New("enrollment token already used")
	// ErrClientCertLimit is returned when the certificate cap cannot be
	// satisfied even after revoking the oldest active certificates.
	ErrClientCertLimit = errors.New("client certificate limit reached")
)

// ClientCert is a client certificate issued for an API token. The serial is
// lowercase hex without leading zeros; no certificate material is stored,
// only the SHA-256 fingerprint.
type ClientCert struct {
	Serial      string
	TokenID     string
	Label       string
	Fingerprint string
	IssuedAt    string
	NotAfter    string
	RevokedAt   string
}

// EnrollToken is a one-time credential that allows exactly one enrollment
// for one API token. Only the SHA-256 hash of the secret is stored.
type EnrollToken struct {
	ID        string
	TokenID   string
	Label     string
	Hash      string
	CreatedAt string
	ExpiresAt string
	UsedAt    string
}

// NewEnrollToken mints a one-time enrollment token for an API token and
// returns the plaintext secret (enr_<12hex>_<48hex>) exactly once.
func (s *Store) NewEnrollToken(apiTokenID, label string, ttl time.Duration) (secret string, rec EnrollToken, err error) {
	if apiTokenID == "" {
		return "", EnrollToken{}, errors.New("enrollment token needs an API token id")
	}
	if ttl <= 0 {
		ttl = 60 * time.Minute
	}
	id := RandID("enr_")
	secretBytes := make([]byte, 24)
	if _, err := rand.Read(secretBytes); err != nil {
		return "", EnrollToken{}, err
	}
	secret = id + "_" + hex.EncodeToString(secretBytes)
	rec = EnrollToken{
		ID:        id,
		TokenID:   apiTokenID,
		Label:     label,
		Hash:      HashToken(secret),
		CreatedAt: now(),
		ExpiresAt: time.Now().UTC().Add(ttl).Format(time.RFC3339),
	}
	if _, err := s.db.Exec(`INSERT INTO mtls_enroll_tokens(id,token_id,label,hash,created_at,expires_at,used_at) VALUES(?,?,?,?,?,?,'')`,
		rec.ID, rec.TokenID, rec.Label, rec.Hash, rec.CreatedAt, rec.ExpiresAt); err != nil {
		return "", EnrollToken{}, err
	}
	return secret, rec, nil
}

// EnrollTokenByID returns an enrollment token row by id.
func (s *Store) EnrollTokenByID(id string) (EnrollToken, bool) {
	var rec EnrollToken
	row := s.db.QueryRow(`SELECT id,token_id,label,hash,created_at,expires_at,used_at FROM mtls_enroll_tokens WHERE id=?`, id)
	if err := row.Scan(&rec.ID, &rec.TokenID, &rec.Label, &rec.Hash, &rec.CreatedAt, &rec.ExpiresAt, &rec.UsedAt); err != nil {
		return EnrollToken{}, false
	}
	return rec, true
}

// CheckEnrollToken validates an enrollment secret with a constant-time hash
// comparison and returns the record when it is valid, unused and unexpired.
func (s *Store) CheckEnrollToken(secret string) (EnrollToken, bool) {
	id, ok := enrollSecretID(secret)
	if !ok {
		return EnrollToken{}, false
	}
	rec, found := s.EnrollTokenByID(id)
	if !found {
		return EnrollToken{}, false
	}
	if subtle.ConstantTimeCompare([]byte(rec.Hash), []byte(HashToken(secret))) != 1 {
		return EnrollToken{}, false
	}
	if rec.UsedAt != "" {
		return EnrollToken{}, false
	}
	if rec.ExpiresAt != "" && rec.ExpiresAt < now() {
		return EnrollToken{}, false
	}
	return rec, true
}

// enrollSecretID splits an enrollment secret (enr_<12hex>_<48hex>) into its
// id part.
func enrollSecretID(secret string) (string, bool) {
	parts := splitNFromLeft(secret, '_', 3)
	if len(parts) != 3 || parts[0] != "enr" || parts[1] == "" || parts[2] == "" {
		return "", false
	}
	return parts[0] + "_" + parts[1], true
}

// splitNFromLeft splits s at the first n-1 occurrences of sep.
func splitNFromLeft(s string, sep rune, n int) []string {
	if n < 1 {
		return nil
	}
	out := make([]string, 0, n)
	for len(out) < n-1 {
		i := -1
		for j, c := range s {
			if c == sep {
				i = j
				break
			}
		}
		if i < 0 {
			break
		}
		out = append(out, s[:i])
		s = s[i+1:]
	}
	out = append(out, s)
	return out
}

// RedeemEnrollToken atomically consumes the enrollment token and inserts the
// client certificate (revoking the oldest active certificates when the cap
// is reached). A concurrent second use loses: the consumption happens in the
// same IMMEDIATE transaction as the insert, and the UPDATE matches only
// unused tokens.
func (s *Store) RedeemEnrollToken(rec EnrollToken, cert ClientCert) (evicted []string, err error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	res, err := conn.ExecContext(ctx, `UPDATE mtls_enroll_tokens SET used_at=? WHERE id=? AND used_at=''`, now(), rec.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrEnrollTokenUsed
	}
	// Token liveness: the bound API token must still exist, be unrevoked and
	// unexpired at redemption time — a token revoked moments ago must not
	// mint one last certificate through its (not yet pruned) enrollment
	// token.
	if err := checkAPITokenAlive(ctx, conn, cert.TokenID); err != nil {
		return nil, err
	}
	evicted, err = enforceCertCap(ctx, conn, cert.TokenID)
	if err != nil {
		return nil, err
	}
	if err := insertClientCert(ctx, conn, cert); err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return nil, err
	}
	committed = true
	return evicted, nil
}

// EnrollClientCert inserts a client certificate without consuming an
// enrollment token (the renewal path), with the same cap enforcement. It
// returns the serials that were revoked to make room.
func (s *Store) EnrollClientCert(cert ClientCert) (evicted []string, err error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	evicted, err = enforceCertCap(ctx, conn, cert.TokenID)
	if err != nil {
		return nil, err
	}
	if err := insertClientCert(ctx, conn, cert); err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return nil, err
	}
	committed = true
	return evicted, nil
}

// checkAPITokenAlive verifies that the API token bound to an enrollment (or
// certificate) still exists, is not revoked and is not expired. Any problem
// maps to ErrEnrollTokenUsed so the caller answers 401 invalid_enroll_token.
func checkAPITokenAlive(ctx context.Context, conn *sql.Conn, tokenID string) error {
	var revokedAt, expiresAt sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT revoked_at, expires_at FROM tokens WHERE id=?`, tokenID).Scan(&revokedAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrEnrollTokenUsed
	}
	if err != nil {
		return err
	}
	if revokedAt.Valid && revokedAt.String != "" {
		return ErrEnrollTokenUsed
	}
	if expiresAt.Valid && expiresAt.String != "" && expiresAt.String < now() {
		return ErrEnrollTokenUsed
	}
	return nil
}

// enforceCertCap revokes the oldest active certificates of a token until
// there is room for one more. It fails closed (ErrClientCertLimit) when the
// cap cannot be satisfied.
func enforceCertCap(ctx context.Context, conn *sql.Conn, tokenID string) ([]string, error) {
	var active int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_certs WHERE token_id=? AND revoked_at=''`, tokenID).Scan(&active); err != nil {
		return nil, err
	}
	need := active - MaxActiveClientCerts + 1
	if need <= 0 {
		return nil, nil
	}
	rows, err := conn.QueryContext(ctx, `SELECT serial FROM client_certs WHERE token_id=? AND revoked_at='' ORDER BY issued_at ASC, rowid ASC LIMIT ?`, tokenID, need)
	if err != nil {
		return nil, err
	}
	var serials []string
	for rows.Next() {
		var serial string
		if err := rows.Scan(&serial); err != nil {
			rows.Close()
			return nil, err
		}
		serials = append(serials, serial)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(serials) < need {
		return nil, ErrClientCertLimit
	}
	for _, serial := range serials {
		if _, err := conn.ExecContext(ctx, `UPDATE client_certs SET revoked_at=? WHERE serial=? AND revoked_at=''`, now(), serial); err != nil {
			return nil, err
		}
	}
	return serials, nil
}

func insertClientCert(ctx context.Context, conn *sql.Conn, cert ClientCert) error {
	_, err := conn.ExecContext(ctx, `INSERT INTO client_certs(serial,token_id,label,fingerprint,issued_at,not_after,revoked_at) VALUES(?,?,?,?,?,?,?)`,
		cert.Serial, cert.TokenID, cert.Label, cert.Fingerprint, cert.IssuedAt, cert.NotAfter, cert.RevokedAt)
	return err
}

// ClientCertBySerial returns a client certificate row (the serial is the
// lowercase hex form without leading zeros).
func (s *Store) ClientCertBySerial(serial string) (ClientCert, bool) {
	var c ClientCert
	row := s.db.QueryRow(`SELECT serial,token_id,label,fingerprint,issued_at,not_after,revoked_at FROM client_certs WHERE serial=?`, serial)
	if err := row.Scan(&c.Serial, &c.TokenID, &c.Label, &c.Fingerprint, &c.IssuedAt, &c.NotAfter, &c.RevokedAt); err != nil {
		return ClientCert{}, false
	}
	return c, true
}

// ListClientCerts returns the newest client certificates (all tokens).
func (s *Store) ListClientCerts(limit int) ([]ClientCert, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT serial,token_id,label,fingerprint,issued_at,not_after,revoked_at FROM client_certs ORDER BY issued_at DESC, rowid DESC LIMIT ?`, limit)
	return scanClientCerts(rows, err)
}

// ListClientCertsForToken returns the newest certificates of one token.
func (s *Store) ListClientCertsForToken(tokenID string, limit int) ([]ClientCert, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT serial,token_id,label,fingerprint,issued_at,not_after,revoked_at FROM client_certs WHERE token_id=? ORDER BY issued_at DESC, rowid DESC LIMIT ?`, tokenID, limit)
	return scanClientCerts(rows, err)
}

func scanClientCerts(rows *sql.Rows, err error) ([]ClientCert, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientCert
	for rows.Next() {
		var c ClientCert
		if err := rows.Scan(&c.Serial, &c.TokenID, &c.Label, &c.Fingerprint, &c.IssuedAt, &c.NotAfter, &c.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountActiveClientCerts counts the not-revoked certificates of a token.
func (s *Store) CountActiveClientCerts(tokenID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM client_certs WHERE token_id=? AND revoked_at=''`, tokenID).Scan(&n)
	return n, err
}

// CountClientCerts counts all client certificate rows (for the startup
// check: certificates without their issuing client CA are invalid after a
// restore).
func (s *Store) CountClientCerts() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM client_certs`).Scan(&n)
	return n, err
}

// RevokeClientCert revokes one certificate. It returns false when the
// certificate was already revoked (or does not exist — callers distinguish
// with ClientCertBySerial).
func (s *Store) RevokeClientCert(serial string) (bool, error) {
	res, err := s.db.Exec(`UPDATE client_certs SET revoked_at=? WHERE serial=? AND revoked_at=''`, now(), serial)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// PruneClientCerts deletes expired client certificates (rows; the
// certificates themselves are short-lived). It returns the deleted count.
func (s *Store) PruneClientCerts() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM client_certs WHERE not_after != '' AND not_after < ?`, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneEnrollTokens deletes used and expired enrollment tokens. Fresh ones
// stay.
func (s *Store) PruneEnrollTokens() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM mtls_enroll_tokens WHERE used_at != '' OR (expires_at != '' AND expires_at < ?)`, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TokenByID returns an API token by its id (unlike TokenByFull it takes the
// row id, not the plaintext secret).
func (s *Store) TokenByID(id string) (Token, bool) {
	var t Token
	row := s.db.QueryRow(`SELECT id,name,hash,role,scope_project,revoked_at,expires_at FROM tokens WHERE id=?`, id)
	if err := row.Scan(&t.ID, &t.Name, &t.Hash, &t.Role, &t.ScopeProject, &t.RevokedAt, &t.ExpiresAt); err != nil {
		return Token{}, false
	}
	return t, true
}

// Browser certificates (operator requirement of 2026-12-23) are bound to
// ONE dedicated operator token named "browser" that the platform creates
// once and keeps: its secret is stored encrypted (credentials scope
// "platform", kind "browser_token", name "token") so that it survives
// restarts. The token is deliberately NOT rotated by `aiployd operator set`
// or the setup (the dashboard token is): a password reset must not kill
// every browser certificate, otherwise the operator could not reach the
// dashboard any more to create a new one.
const (
	// BrowserTokenName is the name of the API token the browser
	// certificates are bound to (role operator).
	BrowserTokenName = "browser"
	// CredentialKindBrowserToken is the credentials kind that holds the
	// secret of the browser token (scope platform, name "token").
	CredentialKindBrowserToken = "browser_token"
)

// EnsureBrowserToken returns the active operator token named "browser",
// creating it when it does not exist. The secret is generated like every
// API token (aip_<12hex>_<48hex>) and only its SHA-256 is stored in the
// token row; the plaintext goes encrypted into credentials and is never
// shown anywhere.
func (s *Store) EnsureBrowserToken() (Token, error) {
	// Reuse the active operator token named "browser".
	toks, err := s.ListTokens()
	if err != nil {
		return Token{}, err
	}
	for _, t := range toks {
		if t.Name == BrowserTokenName && t.Role == "operator" && t.RevokedAt == "" &&
			(t.ExpiresAt == "" || t.ExpiresAt > now()) {
			return t, nil
		}
	}
	// Create it exactly like the dashboard token (same transaction shape:
	// revoke strays, mint, store the secret encrypted — a crash cannot
	// leave a live token without its stored secret).
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return Token{}, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return Token{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	// At most one active token may carry the name.
	if _, err := conn.ExecContext(ctx, `UPDATE tokens SET revoked_at=? WHERE name=? AND revoked_at=''`, now(), BrowserTokenName); err != nil {
		return Token{}, err
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM credentials WHERE scope=? AND kind=? AND name=?`,
		CredentialScopePlatform, CredentialKindBrowserToken, dashboardTokenCredentialName); err != nil {
		return Token{}, err
	}
	id := RandID("tok_")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return Token{}, err
	}
	full := "aip_" + strings.TrimPrefix(id, "tok_") + "_" + hex.EncodeToString(secret)
	if _, err := conn.ExecContext(ctx, `INSERT INTO tokens(id,name,hash,role,scope_project,created_at) VALUES(?,?,?,?,?,?)`,
		id, BrowserTokenName, HashToken(full), "operator", "", now()); err != nil {
		return Token{}, err
	}
	enc, err := encryptSecret(s, full)
	if err != nil {
		return Token{}, err
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO credentials(scope,kind,name,value_enc,updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(scope, kind, name) DO UPDATE SET value_enc=excluded.value_enc, updated_at=excluded.updated_at`,
		CredentialScopePlatform, CredentialKindBrowserToken, dashboardTokenCredentialName, enc, now()); err != nil {
		return Token{}, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return Token{}, err
	}
	committed = true
	tok, ok := s.TokenByID(id)
	if !ok {
		return Token{}, errors.New("browser token row lost after insert")
	}
	return tok, nil
}
