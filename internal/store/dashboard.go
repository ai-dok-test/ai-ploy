package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The operator account of the dashboard, its sessions and its setup codes
// (phase D, spec 07 §2; tables of migration v7). The store keeps no secret
// in the clear: session ids and setup codes are stored as SHA-256 (the
// plaintext lives in memory and in the cookie only), passwords as argon2id
// PHC strings (internal/dashboard owns the hashing) and the secret of the
// dashboard token encrypted in credentials.

const (
	// CredentialKindDashboardToken is the credentials kind that holds the
	// secret of the dashboard's own API token (scope platform, name "token").
	CredentialKindDashboardToken = "dashboard_token"
	// DashboardTokenName is the name of the API token the dashboard acts
	// through (role operator, spec 07 §1). At most one active token carries
	// this name.
	DashboardTokenName = "dashboard"
	// dashboardTokenCredentialName is the credentials row of the token
	// secret: credentials(scope,kind,name) = ("platform","dashboard_token","token").
	dashboardTokenCredentialName = "token"
)

// ErrDashboardToken is returned when the dashboard cannot act: no token
// secret is stored, or the stored token is revoked, expired, not named
// "dashboard" or has the wrong role. Fail closed — the HTTP layer answers
// the setup page in this state.
var ErrDashboardToken = errors.New("dashboard token missing or revoked")

// ErrDashboardSetupCode is returned when a setup code cannot be consumed:
// unknown, already used or expired.
var ErrDashboardSetupCode = errors.New("setup code unknown, used or expired")

// dashboardOperatorID is the id of the single dashboard account row.
const dashboardOperatorID = 1

// encryptSecret encrypts a secret for the credentials table (AES-GCM with
// the master key). It is a variable so that a test can inject a failure:
// the reset of the account must change nothing when the rotation of the
// dashboard token fails.
var encryptSecret = func(s *Store, plain string) ([]byte, error) {
	return s.encrypt(plain)
}

// DashboardOperatorRow is the single dashboard account (id = 1).
type DashboardOperatorRow struct {
	Username     string
	PasswordHash string
	CreatedAt    string
	UpdatedAt    string
}

// DashboardSessionRow is one dashboard session. The id is the SHA-256 of
// the raw session id; CSRF is the token of the session (per-session, not a
// secret of the same value class as the session id). Scope names the
// population the session belongs to: the dashboard and the agent-UI gate
// keep separate populations (docs/plan/agent-ui.md §6.3).
type DashboardSessionRow struct {
	IDHash     string
	OperatorID int
	CSRF       string
	IP         string
	CreatedAt  string
	LastSeenAt string
	ExpiresAt  string
	RevokedAt  string
	Scope      string
}

// The session scopes (docs/plan/agent-ui.md §6.3).
const (
	// SessionScopeDashboard is the scope of the dashboard's own sessions.
	SessionScopeDashboard = "dashboard"
	// SessionScopeAgentUI is the scope of the sessions of the gate in
	// front of the OpenCode container.
	SessionScopeAgentUI = "agentui"
)

// DashboardOperator returns the dashboard account; ok is false when no
// account exists (first run — the setup page shows).
func (s *Store) DashboardOperator() (DashboardOperatorRow, bool, error) {
	var row DashboardOperatorRow
	err := s.db.QueryRow(`SELECT username,password_hash,created_at,updated_at FROM dashboard_operator WHERE id=1`).
		Scan(&row.Username, &row.PasswordHash, &row.CreatedAt, &row.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DashboardOperatorRow{}, false, nil
	}
	if err != nil {
		return DashboardOperatorRow{}, false, err
	}
	return row, true, nil
}

// SetDashboardOperator creates or resets the account (single row id=1).
// created_at survives an update (a reset keeps the account), updated_at is
// always the current time.
func (s *Store) SetDashboardOperator(username, passwordHash string) error {
	_, err := s.db.Exec(`INSERT INTO dashboard_operator(id,username,password_hash,created_at,updated_at) VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET username=excluded.username, password_hash=excluded.password_hash, updated_at=excluded.updated_at`,
		username, passwordHash, now(), now())
	return err
}

// DeleteDashboardOperator removes the account. Sessions and codes stay in
// the tables (they are pruned by age); --purge of the installer drops the
// whole state directory anyway.
func (s *Store) DeleteDashboardOperator() error {
	_, err := s.db.Exec(`DELETE FROM dashboard_operator WHERE id=1`)
	return err
}

// CreateDashboardSession inserts a session row. idHash is the SHA-256 of
// the raw session id — the plaintext never reaches this call. The scope
// names the population the session belongs to (an empty scope is the
// dashboard's).
func (s *Store) CreateDashboardSession(idHash, csrf string, operatorID int, ip, createdAt, lastSeenAt, expiresAt, scope string) error {
	_, err := s.db.Exec(`INSERT INTO dashboard_sessions(id_hash,operator_id,csrf,ip,created_at,last_seen_at,expires_at,revoked_at,scope) VALUES(?,?,?,?,?,?,?,'',?)`,
		idHash, operatorID, csrf, ip, createdAt, lastSeenAt, expiresAt, normalizeScope(scope))
	return err
}

// CreateDashboardSessionForHash inserts a session in one transaction, but
// only while the operator row still carries expectedPasswordHash — the
// hash the login verified against. 0 rows (false) means the hash changed
// in between: a reset (setup code, `operator set`, another process) ran
// between the verification of the password and this insert, and the
// session of the old password must not survive the reset. Nothing is
// written then.
func (s *Store) CreateDashboardSessionForHash(idHash, csrf, ip, createdAt, lastSeenAt, expiresAt, expectedPasswordHash, scope string) (bool, error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	res, err := conn.ExecContext(ctx, `INSERT INTO dashboard_sessions(id_hash,operator_id,csrf,ip,created_at,last_seen_at,expires_at,revoked_at,scope)
		SELECT ?,1,?,?,?,?,?,'',? WHERE EXISTS(SELECT 1 FROM dashboard_operator WHERE id=1 AND password_hash=?)`,
		idHash, csrf, ip, createdAt, lastSeenAt, expiresAt, normalizeScope(scope), expectedPasswordHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return false, err
	}
	committed = true
	return n == 1, nil
}

// normalizeScope maps an empty scope to the dashboard's — a session
// without a scope belongs to the population that existed first.
func normalizeScope(scope string) string {
	if scope == "" {
		return SessionScopeDashboard
	}
	return scope
}

// DashboardSessionByIDHash returns a session row by the hash of its id.
func (s *Store) DashboardSessionByIDHash(idHash string) (DashboardSessionRow, bool, error) {
	var row DashboardSessionRow
	err := s.db.QueryRow(`SELECT id_hash,operator_id,csrf,ip,created_at,last_seen_at,expires_at,revoked_at,scope FROM dashboard_sessions WHERE id_hash=?`, idHash).
		Scan(&row.IDHash, &row.OperatorID, &row.CSRF, &row.IP, &row.CreatedAt, &row.LastSeenAt, &row.ExpiresAt, &row.RevokedAt, &row.Scope)
	if errors.Is(err, sql.ErrNoRows) {
		return DashboardSessionRow{}, false, nil
	}
	if err != nil {
		return DashboardSessionRow{}, false, err
	}
	return row, true, nil
}

// TouchDashboardSession writes last_seen_at, but only when the stored value
// is older than minAge — the caller passes at-60s so that an idle session
// writes the column at most once a minute. It returns the number of rows
// changed (0 = below the threshold, revoked, or unknown).
func (s *Store) TouchDashboardSession(idHash, at, minAge string) (int64, error) {
	res, err := s.db.Exec(`UPDATE dashboard_sessions SET last_seen_at=? WHERE id_hash=? AND revoked_at='' AND last_seen_at<?`,
		at, idHash, minAge)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeDashboardSession ends one session. Revoking an already revoked
// session is not an error. The scope limits the revocation to one
// population: a session of the agent-UI gate is never ended by the
// dashboard's logout (an empty scope is the dashboard's).
func (s *Store) RevokeDashboardSession(idHash, scope string) error {
	_, err := s.db.Exec(`UPDATE dashboard_sessions SET revoked_at=? WHERE id_hash=? AND scope=? AND revoked_at=''`, now(), idHash, normalizeScope(scope))
	return err
}

// RevokeDashboardSessions ends every session of the account except
// exceptIDHash (empty revokes all) — of one scope only. It returns the
// number of revoked rows.
func (s *Store) RevokeDashboardSessions(operatorID int, exceptIDHash, scope string) (int64, error) {
	res, err := s.db.Exec(`UPDATE dashboard_sessions SET revoked_at=? WHERE operator_id=? AND scope=? AND revoked_at='' AND id_hash != ?`,
		now(), operatorID, normalizeScope(scope), exceptIDHash)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneDashboardSessions deletes rows that ended (revoked or expired) more
// than 24 h ago — audit-worthy recent rows stay.
func (s *Store) PruneDashboardSessions(at string) (int64, error) {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return 0, fmt.Errorf("prune dashboard sessions: %w", err)
	}
	cutoff := t.UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	res, err := s.db.Exec(`DELETE FROM dashboard_sessions WHERE (revoked_at != '' AND revoked_at < ?) OR (expires_at != '' AND expires_at < ?)`, cutoff, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// InsertDashboardSetupCode stores a new setup code (only its SHA-256). In
// one transaction it marks every earlier unused code as used: at most one
// open code exists at a time, a minted code invalidates the previous one.
func (s *Store) InsertDashboardSetupCode(id, hash, createdAt, expiresAt string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if _, err := conn.ExecContext(ctx, `UPDATE dashboard_setup_codes SET used_at=? WHERE used_at=''`, createdAt); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO dashboard_setup_codes(id,hash,created_at,expires_at,used_at) VALUES(?,?,?,?,?)`,
		id, hash, createdAt, expiresAt, ""); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

// ConsumeDashboardSetupCode atomically consumes a setup code: the constant
// time hash comparison decides the answer, and the UPDATE matches only the
// row with that hash that is unused and unexpired — a second consume of the
// same code (and any race) changes zero rows and returns false. Exactly one
// row must change.
func (s *Store) ConsumeDashboardSetupCode(id, hash, at string) (bool, error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	ok, err := consumeSetupCodeTx(ctx, conn, id, hash, at)
	if err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return false, err
	}
	committed = true
	return ok, nil
}

// consumeSetupCodeTx consumes a setup code inside the caller's
// transaction: the hash is compared in constant time and the UPDATE
// matches only the row with that hash that is unused and unexpired. It
// returns true only when exactly one row changed.
func consumeSetupCodeTx(ctx context.Context, conn *sql.Conn, id, hash, at string) (bool, error) {
	var stored string
	err := conn.QueryRowContext(ctx, `SELECT hash FROM dashboard_setup_codes WHERE id=?`, id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) != 1 {
		return false, nil
	}
	res, err := conn.ExecContext(ctx, `UPDATE dashboard_setup_codes SET used_at=? WHERE id=? AND hash=? AND used_at='' AND expires_at>?`,
		at, id, hash, at)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// PruneDashboardSetupCodes deletes used and expired codes.
func (s *Store) PruneDashboardSetupCodes(at string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM dashboard_setup_codes WHERE used_at != '' OR expires_at <= ?`, at)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DashboardToken returns the plaintext of the dashboard's own operator
// token. It fails closed (ErrDashboardToken) when no secret is stored or
// the token row is missing, revoked, expired, not named "dashboard" or has
// another role.
func (s *Store) DashboardToken() (string, error) {
	full, ok, err := s.Credential(CredentialScopePlatform, CredentialKindDashboardToken, dashboardTokenCredentialName)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrDashboardToken
	}
	tok, found := s.TokenByFull(full)
	if !found || tok.Name != DashboardTokenName || tok.Role != "operator" {
		return "", ErrDashboardToken
	}
	return full, nil
}

// RotateDashboardToken revokes every active token named "dashboard", mints
// a fresh operator token with that name and stores its secret encrypted —
// all in one transaction, so a crash cannot leave the dashboard without a
// usable token. A reset of the account always rotates (design review: a
// leaked dashboard token must not survive a password reset).
func (s *Store) RotateDashboardToken() (string, error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	full, err := rotateDashboardTokenTx(ctx, conn, s)
	if err != nil {
		return "", err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return "", err
	}
	committed = true
	return full, nil
}

// rotateDashboardTokenTx revokes every active token named "dashboard",
// creates a fresh operator token with that name and stores its secret
// encrypted. It runs inside the caller's transaction and returns the
// plaintext of the new token.
func rotateDashboardTokenTx(ctx context.Context, conn *sql.Conn, s *Store) (string, error) {
	// At most one active token may carry the name (design review).
	if _, err := conn.ExecContext(ctx, `UPDATE tokens SET revoked_at=? WHERE name=? AND revoked_at=''`, now(), DashboardTokenName); err != nil {
		return "", err
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM credentials WHERE scope=? AND kind=? AND name=?`,
		CredentialScopePlatform, CredentialKindDashboardToken, dashboardTokenCredentialName); err != nil {
		return "", err
	}
	// The same insert as NewToken (the transaction owns the connection, the
	// helper writes over s.db): aip_<12hex>_<48hex>, stored as SHA-256.
	id := RandID("tok_")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	full := "aip_" + strings.TrimPrefix(id, "tok_") + "_" + hex.EncodeToString(secret)
	if _, err := conn.ExecContext(ctx, `INSERT INTO tokens(id,name,hash,role,scope_project,created_at) VALUES(?,?,?,?,?,?)`,
		id, DashboardTokenName, HashToken(full), "operator", "", now()); err != nil {
		return "", err
	}
	enc, err := encryptSecret(s, full)
	if err != nil {
		return "", err
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO credentials(scope,kind,name,value_enc,updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(scope, kind, name) DO UPDATE SET value_enc=excluded.value_enc, updated_at=excluded.updated_at`,
		CredentialScopePlatform, CredentialKindDashboardToken, dashboardTokenCredentialName, enc, now()); err != nil {
		return "", err
	}
	return full, nil
}

// ResetOperator creates or resets the account in ONE transaction: the
// account row is written, every session is revoked and the dashboard token
// is revoked and replaced.
//
// The three steps belong together: a leaked dashboard token must not
// survive a password reset, and a failure in the middle (encryption error,
// SQLITE_BUSY, a crash) must not leave a new password with the old token
// live. Either all of it happens or none of it does.
func (s *Store) ResetOperator(username, passwordHash string) error {
	return s.resetOperator("", "", "", username, passwordHash)
}

// ResetOperatorWithSetupCode consumes a setup code and resets the account
// in one transaction — the code is consumed before the account is touched
// (exactly one row) and a failure of the reset rolls the consumption back:
// the code stays usable and the operator can try again.
func (s *Store) ResetOperatorWithSetupCode(codeID, codeHash, at, username, passwordHash string) error {
	return s.resetOperator(codeID, codeHash, at, username, passwordHash)
}

// resetOperator runs the reset in one transaction. With an empty codeID no
// setup code is consumed.
func (s *Store) resetOperator(codeID, codeHash, at, username, passwordHash string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if codeID != "" {
		ok, err := consumeSetupCodeTx(ctx, conn, codeID, codeHash, at)
		if err != nil {
			return err
		}
		if !ok {
			return ErrDashboardSetupCode
		}
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO dashboard_operator(id,username,password_hash,created_at,updated_at) VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET username=excluded.username, password_hash=excluded.password_hash, updated_at=excluded.updated_at`,
		username, passwordHash, now(), now()); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `UPDATE dashboard_sessions SET revoked_at=? WHERE operator_id=? AND revoked_at=''`,
		now(), dashboardOperatorID); err != nil {
		return err
	}
	if _, err := rotateDashboardTokenTx(ctx, conn, s); err != nil {
		return err
	}
	// Phase E: the reset clears the TOTP seed in the SAME transaction as
	// the password — the account is never left with a password the
	// operator does not know and a seed of a lost authenticator.
	if _, err := conn.ExecContext(ctx, `DELETE FROM credentials WHERE scope=? AND kind=? AND name=?`,
		CredentialScopePlatform, CredentialKindDashboardTOTP, dashboardTOTPCredentialName); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

// ChangeOperatorPassword sets a new password hash and ends every session
// except the one with idHashKeep — in one transaction, so a failure leaves
// the old password and the old sessions untouched. The username of the
// account does not change.
func (s *Store) ChangeOperatorPassword(idHashKeep, passwordHash string) error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	// The username stays: it is read inside the transaction, the upsert
	// writes only the hash.
	var username string
	if err := conn.QueryRowContext(ctx, `SELECT username FROM dashboard_operator WHERE id=1`).Scan(&username); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("no dashboard account")
		}
		return err
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO dashboard_operator(id,username,password_hash,created_at,updated_at) VALUES(1,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at`,
		username, passwordHash, now(), now()); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `UPDATE dashboard_sessions SET revoked_at=? WHERE operator_id=? AND revoked_at='' AND id_hash != ?`,
		now(), dashboardOperatorID, idHashKeep); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

// CountDashboardSessions counts the session rows (the HTTP layer shows the
// number of live sessions; the tests use it to prove that a refused login
// created none).
func (s *Store) CountDashboardSessions() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM dashboard_sessions`).Scan(&n)
	return n, err
}
