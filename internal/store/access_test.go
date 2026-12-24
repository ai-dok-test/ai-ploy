package store

import "testing"

// The access columns of an environment (access_mode, access_hash) have
// exactly one writer: SetEnvironmentAccess. A writer that works with a
// snapshot of the row (the reconciler, the deployment pipeline, the
// rollback of an environment) must not be able to wipe the password of an
// environment — a token environment without a hash publishes its route
// without a password.

const markerHash = "$2a$10$marker-access-hash-for-tests-only-aaaaaaaaaaaaaa"

// seededTokenEnv creates a project and a preview environment with a
// password.
func seededTokenEnv(t *testing.T, st *Store) Environment {
	t.Helper()
	if err := st.CreateProject(Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatal(err)
	}
	env, err := st.CreateEnvironment("shop", "preview", "", "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetEnvironmentAccess(env.ID, "token", markerHash); err != nil {
		t.Fatal(err)
	}
	return env
}

// TestUpdateEnvironmentKeepsTheAccessData: a snapshot with an empty hash
// (and a different mode) must not change the access data of the row.
func TestUpdateEnvironmentKeepsTheAccessData(t *testing.T) {
	st := testStore(t)
	env := seededTokenEnv(t, st)

	// The stale snapshot: it was read before the password was stored.
	stale := env
	stale.AccessMode = "lan"
	stale.AccessHash = ""
	stale.State = "ready"
	stale.Port = 8081
	if err := st.UpdateEnvironment(stale); err != nil {
		t.Fatal(err)
	}

	got, ok := st.EnvironmentByKind("shop", "preview")
	if !ok {
		t.Fatal("the environment is gone")
	}
	if got.AccessMode != "token" {
		t.Errorf("access_mode = %q, want token (the snapshot must not change it)", got.AccessMode)
	}
	if got.AccessHash != markerHash {
		t.Errorf("access_hash = %q, want the stored hash (the snapshot must not wipe it)", got.AccessHash)
	}
	// The other columns of the snapshot are written as before.
	if got.State != "ready" || got.Port != 8081 {
		t.Errorf("state = %q port = %d, want ready/8081", got.State, got.Port)
	}
}

// TestSetEnvironmentAccessWritesBothColumns: the mode and the hash go
// together — the password is gone with the mode "lan".
func TestSetEnvironmentAccessWritesBothColumns(t *testing.T) {
	st := testStore(t)
	env := seededTokenEnv(t, st)

	if err := st.SetEnvironmentAccess(env.ID, "lan", ""); err != nil {
		t.Fatal(err)
	}
	got, _ := st.EnvironmentByKind("shop", "preview")
	if got.AccessMode != "lan" {
		t.Errorf("access_mode = %q, want lan", got.AccessMode)
	}
	if got.AccessHash != "" {
		t.Errorf("access_hash = %q, want empty (the password is gone with the mode)", got.AccessHash)
	}

	// A new password replaces the old one.
	if err := st.SetEnvironmentAccess(env.ID, "token", "$2a$10$second-hash"); err != nil {
		t.Fatal(err)
	}
	got, _ = st.EnvironmentByKind("shop", "preview")
	if got.AccessMode != "token" || got.AccessHash != "$2a$10$second-hash" {
		t.Errorf("mode = %q hash = %q, want token with the new hash", got.AccessMode, got.AccessHash)
	}
}

// TestSetEnvironmentDesiredTouchesOnlyTheDesiredColumns: the desired state
// is written without touching the columns of the deployment pipeline (the
// state, the current deployment, the blue-green slot, the port) and without
// touching the access data.
func TestSetEnvironmentDesiredTouchesOnlyTheDesiredColumns(t *testing.T) {
	st := testStore(t)
	env := seededTokenEnv(t, st)

	// The state of the deployment pipeline.
	env.State = "ready"
	env.CurrentDeploymentID = "dep_1"
	env.LastGoodDeploymentID = "dep_1"
	env.ActiveSlot = "b"
	env.Port = 8081
	env.WebService = "web"
	env.LastActivityAt = "2026-12-24T10:00:00Z"
	env.LastErrorCode = "policy_violation"
	env.LastErrorMessage = "the compose file violates the policy"
	if err := st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}

	if err := st.SetEnvironmentDesired(env.ID, "main", "abc123", "def456"); err != nil {
		t.Fatal(err)
	}
	got, ok := st.EnvironmentByKind("shop", "preview")
	if !ok {
		t.Fatal("the environment is gone")
	}
	if got.DesiredRef != "main" || got.DesiredSHA != "abc123" || got.PinnedSHA != "def456" {
		t.Errorf("desired = %q/%q pinned = %q, want main/abc123/def456", got.DesiredRef, got.DesiredSHA, got.PinnedSHA)
	}
	if got.State != "ready" {
		t.Errorf("state = %q, want ready (the pipeline column must not be touched)", got.State)
	}
	if got.CurrentDeploymentID != "dep_1" || got.LastGoodDeploymentID != "dep_1" {
		t.Errorf("deployments = %q/%q, want dep_1/dep_1", got.CurrentDeploymentID, got.LastGoodDeploymentID)
	}
	if got.ActiveSlot != "b" {
		t.Errorf("active_slot = %q, want b", got.ActiveSlot)
	}
	if got.Port != 8081 {
		t.Errorf("port = %d, want 8081", got.Port)
	}
	if got.WebService != "web" {
		t.Errorf("web_service = %q, want web", got.WebService)
	}
	if got.LastErrorCode != "policy_violation" || got.LastErrorMessage == "" {
		t.Errorf("last error = %q/%q, want it unchanged", got.LastErrorCode, got.LastErrorMessage)
	}
	if got.AccessMode != "token" || got.AccessHash != markerHash {
		t.Errorf("access = %q/%q, want token with the stored hash", got.AccessMode, got.AccessHash)
	}
}
