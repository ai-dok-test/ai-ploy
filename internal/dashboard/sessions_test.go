package dashboard

import (
	"errors"
	"testing"
	"time"

	"aiploy/internal/store"
)

// TestSessionIdleTimeout: a session that was not seen for more than 60
// minutes is invalid.
func TestSessionIdleTimeout(t *testing.T) {
	a, _, clock := newAccounts(t)
	seedAccount(t, a.st)
	s, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	// The initial lookup is within the touch threshold (no refresh).
	if _, err := a.Lookup(s.ID); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(61 * time.Minute)
	if _, err := a.Lookup(s.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("61 min idle: %v", err)
	}
}

// TestSessionAbsoluteTimeout: a session older than 12 h is invalid even
// when it stayed active the whole time (the idle timeout is kept well
// below its limit until the very end).
func TestSessionAbsoluteTimeout(t *testing.T) {
	a, _, clock := newAccounts(t)
	seedAccount(t, a.st)
	s, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 12; i++ { // active: lookup every 55 min, up to 11 h
		*clock = clock.Add(55 * time.Minute)
		if _, err := a.Lookup(s.ID); err != nil {
			t.Fatalf("lookup after %d min: %v", i*55, err)
		}
	}
	*clock = clock.Add(59 * time.Minute) // 11 h 59 m, still idle-valid
	if _, err := a.Lookup(s.ID); err != nil {
		t.Fatalf("lookup at 11h59m: %v", err)
	}
	*clock = clock.Add(2 * time.Minute) // 12 h 1 m after creation
	if _, err := a.Lookup(s.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("past 12 h: %v", err)
	}
}

// TestSessionTouchOncePerMinute: last_seen_at is written at most once per
// 60 s (read back through the store row).
func TestSessionTouchOncePerMinute(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, a.st)
	s, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	idHash := store.HashToken(s.ID)
	lastSeen := func() string {
		t.Helper()
		row, ok, err := st.DashboardSessionByIDHash(idHash)
		if !ok || err != nil {
			t.Fatalf("session row: ok=%v err=%v", ok, err)
		}
		return row.LastSeenAt
	}
	t0 := *clock
	if got := lastSeen(); got != rfc3339(t0) {
		t.Fatalf("initial last_seen_at: %q, want %q", got, rfc3339(t0))
	}
	// 30 s later: below the threshold, no write.
	*clock = t0.Add(30 * time.Second)
	if _, err := a.Lookup(s.ID); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(); got != rfc3339(t0) {
		t.Fatalf("last_seen_at written below the threshold: %q", got)
	}
	// 91 s after the start: above the threshold, written once.
	*clock = t0.Add(91 * time.Second)
	if _, err := a.Lookup(s.ID); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(); got != rfc3339(t0.Add(91*time.Second)) {
		t.Fatalf("last_seen_at not written above the threshold: %q", got)
	}
	// 119 s: the stored value is only 28 s old, no write.
	*clock = t0.Add(119 * time.Second)
	if _, err := a.Lookup(s.ID); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(); got != rfc3339(t0.Add(91*time.Second)) {
		t.Fatalf("last_seen_at written below the threshold: %q", got)
	}
}

// TestLogoutAndRevokeAll: logout ends one session, revoke-all ends every
// session.
func TestLogoutAndRevokeAll(t *testing.T) {
	a, _, _ := newAccounts(t)
	seedAccount(t, a.st)
	s1, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if s1.ID == s2.ID {
		t.Fatal("login reused a session id")
	}
	if err := a.Logout(s1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(s1.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("logged-out session: %v", err)
	}
	if _, err := a.Lookup(s2.ID); err != nil {
		t.Fatalf("other session affected by the logout: %v", err)
	}
	if err := a.RevokeAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(s2.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("session survived revoke-all: %v", err)
	}
	// Logging out an unknown session is not an error.
	if err := a.Logout("does-not-exist"); err != nil {
		t.Fatalf("logout of an unknown session: %v", err)
	}
}

// TestChangePassword: verifies the old password, ends every other session
// and keeps the current one.
func TestChangePassword(t *testing.T) {
	a, _, _ := newAccounts(t)
	seedAccount(t, a.st)
	s1, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "the new passphrase of the operator"
	if err := a.ChangePassword(s1, testPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(s1.ID); err != nil {
		t.Fatalf("current session ended by the change: %v", err)
	}
	if _, err := a.Lookup(s2.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("other session survived the change: %v", err)
	}
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still valid: %v", err)
	}
	s3, err := a.Login("operator", newPassword, "")
	if err != nil {
		t.Fatalf("new password: %v", err)
	}
	// Wrong old password.
	if err := a.ChangePassword(s3, testPassword, "another valid passphrase"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong old password: %v", err)
	}
	// Policy.
	if err := a.ChangePassword(s3, newPassword, "short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("short new password: %v", err)
	}
	// A revoked session cannot change the password (Lookup fails first).
	if err := a.RevokeAll(); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangePassword(s3, newPassword, "yet another passphrase"); !errors.Is(err, ErrSession) {
		t.Fatalf("revoked session changed the password: %v", err)
	}
}

// TestPrune: ended sessions and used/expired setup codes are deleted —
// a revoked session goes 24 h after its end, a live (expired) one with it.
func TestPrune(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, a.st)
	sLive, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	sEnd, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Logout(sEnd.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.Prune(); err != nil {
		t.Fatal(err)
	}
	// Nothing ended 24 h ago yet: both sessions stay.
	for _, s := range []Session{sLive, sEnd} {
		if _, ok, _ := st.DashboardSessionByIDHash(store.HashToken(s.ID)); !ok {
			t.Fatal("fresh session pruned too early")
		}
	}
	// 37 h later: the revoked row ended 37 h ago, the live row expired at
	// 12 h (25 h ago) — both are past the 24 h cutoff (now-24 h = 13 h).
	*clock = clock.Add(37 * time.Hour)
	if err := a.Prune(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.DashboardSessionByIDHash(store.HashToken(sEnd.ID)); ok {
		t.Fatal("revoked session survived the prune")
	}
	if _, ok, _ := st.DashboardSessionByIDHash(store.HashToken(sLive.ID)); ok {
		t.Fatal("expired session survived the prune")
	}
	// The pruned code is gone (the consume finds no row at all).
	if _, err := a.Setup(code, "operator", testPassword, ""); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("setup after prune: %v", err)
	}
	// Pruning twice is harmless.
	if err := a.Prune(); err != nil {
		t.Fatal(err)
	}
}
