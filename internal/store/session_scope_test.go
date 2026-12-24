package store

import (
	"path/filepath"
	"testing"
	"time"
)

// The migration v11 adds the scope of a session: the existing rows keep
// the scope of the dashboard, a new session carries its own.
func TestMigrationSessionScope(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// The version of the schema is the last migration.
	//
	// The version changed with the migration v12 (the creator of a project,
	// the quota of spec 02): the test follows the last migration, not a
	// fixed number.
	var v int
	if err := st.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		t.Fatalf("version: %v", err)
	}
	if v != len(migrations) {
		t.Fatalf("the schema version is %d, want %d (the last migration)", v, len(migrations))
	}
	// The column exists with the default of the dashboard.
	var dflt string
	if err := st.db.QueryRow(`SELECT dflt_value FROM pragma_table_info('dashboard_sessions') WHERE name='scope'`).Scan(&dflt); err != nil {
		t.Fatalf("the scope column is missing: %v", err)
	}
	if dflt != "'dashboard'" {
		t.Errorf("the default of the scope column is %q, want 'dashboard'", dflt)
	}
	// The index exists.
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_dashboard_sessions_scope'`).Scan(&n); err != nil {
		t.Fatalf("index: %v", err)
	}
	if n != 1 {
		t.Error("the index of the scope column is missing")
	}
}

// The round trip: a session keeps its scope, the lookup returns it and the
// revocation is limited to the scope.
func TestSessionScopeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Second)
	rfc := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }

	if err := st.CreateDashboardSession("dash", "c", 1, "10.0.0.1", rfc(now), rfc(now), rfc(now.Add(time.Hour)), SessionScopeDashboard); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDashboardSession("agent", "c", 1, "10.0.0.2", rfc(now), rfc(now), rfc(now.Add(time.Hour)), SessionScopeAgentUI); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.DashboardSessionByIDHash("agent")
	if err != nil || !ok {
		t.Fatalf("lookup: ok=%v err=%v", ok, err)
	}
	if row.Scope != SessionScopeAgentUI {
		t.Errorf("the scope of the session is %q, want %q", row.Scope, SessionScopeAgentUI)
	}

	// The revocation of one scope does not touch the other.
	if err := st.RevokeDashboardSession("agent", SessionScopeAgentUI); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.DashboardSessionByIDHash("agent"); row.RevokedAt == "" {
		t.Error("the session of the agent-UI was not revoked")
	}
	if row, _, _ := st.DashboardSessionByIDHash("dash"); row.RevokedAt != "" {
		t.Error("the session of the dashboard was revoked by the scope of the agent-UI")
	}
	// The scope protects the revocation: a session of the other scope is
	// not ended.
	if err := st.CreateDashboardSession("agent2", "c", 1, "", rfc(now), rfc(now), rfc(now.Add(time.Hour)), SessionScopeAgentUI); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeDashboardSession("agent2", SessionScopeDashboard); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.DashboardSessionByIDHash("agent2"); row.RevokedAt != "" {
		t.Error("a session of another scope was revoked")
	}
	// RevokeDashboardSessions is limited to the scope as well.
	if n, err := st.RevokeDashboardSessions(1, "", SessionScopeAgentUI); err != nil || n != 1 {
		t.Fatalf("revoke all of the scope: n=%d err=%v", n, err)
	}
	if row, _, _ := st.DashboardSessionByIDHash("dash"); row.RevokedAt != "" {
		t.Error("the session of the dashboard was revoked by the scope of the agent-UI")
	}
}
