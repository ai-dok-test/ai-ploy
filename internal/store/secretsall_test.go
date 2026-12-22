package store

// Tests of the masking read over all environments (phase D, spec 07 §4.4):
// the values of destroyed environments stay in the database and must mask
// the logs, the read dedupes.

import "testing"

// TestAllSecretValuesIncludesDestroyed: AllSecretValues returns the
// distinct values of every environment — including a destroyed one whose
// secret rows survive the destroy.
func TestAllSecretValuesIncludesDestroyed(t *testing.T) {
	st := testStore(t)
	if err := st.CreateProject(Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	envA, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	if err := st.SetSecret(envA.ID, "A_KEY", "value-alpha-1111"); err != nil {
		t.Fatal(err)
	}
	envB, err := st.CreateEnvironment("shop", "preview", "", "lan")
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	if err := st.SetSecret(envB.ID, "B_KEY", "value-beta-2222"); err != nil {
		t.Fatal(err)
	}
	// The same value in another environment: the read dedupes.
	if err := st.SetSecret(envA.ID, "A2", "value-beta-2222"); err != nil {
		t.Fatal(err)
	}
	// Destroy preview: its row leaves the live list, its secret rows stay.
	envB.DestroyedAt = "2026-12-22T00:00:00Z"
	if err := st.UpdateEnvironment(envB); err != nil {
		t.Fatal(err)
	}

	values, err := st.AllSecretValues()
	if err != nil {
		t.Fatalf("AllSecretValues: %v", err)
	}
	got := map[string]bool{}
	for _, v := range values {
		got[v] = true
	}
	if !got["value-alpha-1111"] || !got["value-beta-2222"] {
		t.Fatalf("values = %v, want the values of the live and of the destroyed environment", values)
	}
	if len(values) != 2 {
		t.Fatalf("values = %v, want 2 distinct values (dedupe)", values)
	}
	// The destroyed environment is gone from the live list, but its secret
	// still masks the logs.
	envs, _ := st.ListEnvironments()
	for _, e := range envs {
		if e.ID == envB.ID {
			t.Fatal("the destroyed environment is in the live list")
		}
	}
}
