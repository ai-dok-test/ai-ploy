package dashboard

import (
	"path/filepath"
	"testing"
	"time"

	"aiploy/internal/store"
)

// The session scope (docs/plan/agent-ui.md §6.3): two Accounts over one
// store keep separate session populations — the session of one is not a
// session of the other, even when the cookie value is copied.
func TestAccountsSessionScope(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	dash := New(st)
	gate := NewScoped(st, store.SessionScopeAgentUI)
	now := time.Now().UTC().Truncate(time.Second)
	dash.SetClock(func() time.Time { return now })
	gate.SetClock(func() time.Time { return now })

	if dash.Scope() != store.SessionScopeDashboard {
		t.Errorf("the scope of the dashboard is %q", dash.Scope())
	}
	if gate.Scope() != store.SessionScopeAgentUI {
		t.Errorf("the scope of the gate is %q", gate.Scope())
	}

	if err := dash.Set("operator", testPassword); err != nil {
		t.Fatalf("set account: %v", err)
	}
	row, err := dash.VerifyCredentials("operator", testPassword, "10.0.0.1")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	dashSession, err := dash.FinishLogin(row, "10.0.0.1", row.PasswordHash)
	if err != nil {
		t.Fatalf("dashboard session: %v", err)
	}
	gateSession, err := gate.FinishLogin(row, "10.0.0.2", row.PasswordHash)
	if err != nil {
		t.Fatalf("gate session: %v", err)
	}
	if dashSession.ID == gateSession.ID {
		t.Fatal("the two sessions must differ")
	}

	// The session of the gate is not a session of the dashboard.
	if _, err := dash.Lookup(gateSession.ID); err == nil {
		t.Error("a gate session must not be a dashboard session")
	}
	if _, err := gate.Lookup(dashSession.ID); err == nil {
		t.Error("a dashboard session must not be a gate session")
	}
	// Each side finds its own.
	if _, err := dash.Lookup(dashSession.ID); err != nil {
		t.Errorf("the dashboard must find its own session: %v", err)
	}
	if _, err := gate.Lookup(gateSession.ID); err != nil {
		t.Errorf("the gate must find its own session: %v", err)
	}

	// The logout of one side does not end the sessions of the other.
	if err := gate.Logout(gateSession.ID); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := gate.Lookup(gateSession.ID); err == nil {
		t.Error("the ended session must not be found any more")
	}
	if _, err := dash.Lookup(dashSession.ID); err != nil {
		t.Errorf("the dashboard session must survive the logout of the gate: %v", err)
	}
	// "Log out everywhere" of one side leaves the other side alone.
	if err := gate.RevokeAll(); err != nil {
		t.Fatalf("revoke all: %v", err)
	}
	if _, err := dash.Lookup(dashSession.ID); err != nil {
		t.Errorf("the dashboard session must survive the revoke-all of the gate: %v", err)
	}
}

// The lockout is per instance: a brute-force attack against the gate does
// not lock the dashboard account.
func TestAccountsLockoutIsPerInstance(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	dash := New(st)
	gate := NewScoped(st, store.SessionScopeAgentUI)
	if err := dash.Set("operator", testPassword); err != nil {
		t.Fatalf("set account: %v", err)
	}
	for i := 0; i < LockoutFailures; i++ {
		if _, err := gate.VerifyCredentials("operator", "wrong-password-long", "10.0.0.1"); err == nil {
			t.Fatalf("attempt %d must fail", i+1)
		}
	}
	if _, err := gate.VerifyCredentials("operator", testPassword, "10.0.0.1"); err != ErrAccountLocked {
		t.Fatalf("the gate must be locked, got %v", err)
	}
	if _, err := dash.VerifyCredentials("operator", testPassword, "10.0.0.1"); err != nil {
		t.Fatalf("the dashboard account must stay usable: %v", err)
	}
}
