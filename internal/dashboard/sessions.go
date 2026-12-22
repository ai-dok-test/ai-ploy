package dashboard

import (
	"crypto/rand"
	"encoding/base64"
	"time"

	"aiploy/internal/store"
)

// Session model (spec 07 §2.2): the cookie holds the raw session id (32
// random bytes, base64url without padding), the database only its SHA-256.
// Absolute lifetime 12 h, idle timeout 60 min, both decided from the
// stored last_seen_at/expires_at. last_seen_at is written at most once a
// minute.
const (
	SessionLifetime       = 12 * time.Hour
	SessionIdleTimeout    = 60 * time.Minute
	SessionTouchThreshold = time.Minute
)

// randomToken returns 32 random bytes as base64url without padding — the
// shape of a session id and of a CSRF token.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// createSession mints a fresh session (a new random id, never a reuse)
// and stores it hashed.
func (a *Accounts) createSession(row store.DashboardOperatorRow, ip string, now time.Time) (Session, error) {
	id, err := randomToken()
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken()
	if err != nil {
		return Session{}, err
	}
	expires := now.Add(SessionLifetime)
	if err := a.st.CreateDashboardSession(store.HashToken(id), csrf, operatorRowID, ip, rfc3339(now), rfc3339(now), rfc3339(expires)); err != nil {
		return Session{}, err
	}
	return Session{ID: id, CSRF: csrf, Username: row.Username, IP: ip, CreatedAt: now, LastSeenAt: now, ExpiresAt: expires}, nil
}

// Lookup validates a raw session id and returns the session, refreshing
// last_seen_at. Unknown, revoked, idle (more than 60 min) or too old
// (past the absolute lifetime) sessions answer ErrSession — the HTTP layer
// clears the cookie and shows the login page.
func (a *Accounts) Lookup(id string) (Session, error) {
	now := a.clock()
	if id == "" {
		return Session{}, ErrSession
	}
	idHash := store.HashToken(id)
	row, ok, err := a.st.DashboardSessionByIDHash(idHash)
	if err != nil {
		return Session{}, err
	}
	if !ok || row.RevokedAt != "" {
		return Session{}, ErrSession
	}
	created, errC := time.Parse(time.RFC3339, row.CreatedAt)
	lastSeen, errL := time.Parse(time.RFC3339, row.LastSeenAt)
	expires, errE := time.Parse(time.RFC3339, row.ExpiresAt)
	if errC != nil || errL != nil || errE != nil {
		// A corrupt row is an invalid session, never a live one (fail closed).
		return Session{}, ErrSession
	}
	if now.After(expires) || now.Sub(lastSeen) > SessionIdleTimeout {
		return Session{}, ErrSession
	}
	seen := lastSeen
	n, err := a.st.TouchDashboardSession(idHash, rfc3339(now), rfc3339(now.Add(-SessionTouchThreshold)))
	if err != nil {
		return Session{}, err
	}
	if n > 0 {
		seen = now
	}
	op, exists, err := a.st.DashboardOperator()
	if err != nil {
		return Session{}, err
	}
	if !exists {
		return Session{}, ErrNoAccount
	}
	return Session{ID: id, CSRF: row.CSRF, Username: op.Username, IP: row.IP, CreatedAt: created, LastSeenAt: seen, ExpiresAt: expires}, nil
}
