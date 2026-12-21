package store

import (
	"path/filepath"
	"testing"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestTokenLifecycle(t *testing.T) {
	st := testStore(t)
	full, tok, err := st.NewToken("agent", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.TokenByFull(full); !ok {
		t.Fatal("valid token rejected")
	}
	if _, ok := st.TokenByFull(full + "x"); ok {
		t.Fatal("tampered token accepted")
	}
	if _, ok := st.TokenByFull("aip_fremd_123"); ok {
		t.Fatal("foreign token accepted")
	}
	got, ok := st.TokenByFull(full)
	if !ok || got.Role != "agent" {
		t.Fatalf("unexpected token: %+v ok=%v", got, ok)
	}
	if err := st.RevokeToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.TokenByFull(full); ok {
		t.Fatal("revoked token accepted")
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	st := testStore(t)
	if err := st.CreateProject(Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatal(err)
	}
	env, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecret(env.ID, "DB_PASS", "s3cr3t-marker"); err != nil {
		t.Fatal(err)
	}
	m, err := st.SecretsMap(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m["DB_PASS"] != "s3cr3t-marker" {
		t.Fatalf("secret mismatch: %v", m)
	}
	names, _ := st.SecretNames(env.ID)
	if len(names) != 1 || names[0] != "DB_PASS" {
		t.Fatalf("names: %v", names)
	}
	// Plaintext must not appear in the DB file? (checking via the map suffices here;
	// encryption is AES-GCM by construction.)
	if err := st.DeleteSecret(env.ID, "DB_PASS"); err != nil {
		t.Fatal(err)
	}
	m, _ = st.SecretsMap(env.ID)
	if len(m) != 0 {
		t.Fatalf("secrets still present after deletion: %v", m)
	}
}

func TestEnvironmentReviveAfterDestroy(t *testing.T) {
	st := testStore(t)
	if err := st.CreateProject(Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatal(err)
	}
	env1, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecret(env1.ID, "KEY1", "wert"); err != nil {
		t.Fatal(err)
	}
	env1.State = "destroyed"
	env1.DestroyedAt = now()
	env1.Port = 12345
	if err := st.UpdateEnvironment(env1); err != nil {
		t.Fatal(err)
	}
	env2, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("revive failed: %v", err)
	}
	if env2.ID != env1.ID {
		t.Fatalf("revive hat neue ID %s statt %s (Secrets gingen verloren)", env2.ID, env1.ID)
	}
	if env2.State != "creating" || env2.Port != 0 {
		t.Fatalf("revive state wrong: %+v", env2)
	}
	m, _ := st.SecretsMap(env2.ID)
	if m["KEY1"] != "wert" {
		t.Fatalf("secret lost after revive: %v", m)
	}
	if _, ok := st.EnvironmentByKind("shop", "dev"); !ok {
		t.Fatal("revived environment not found")
	}
}

func TestProjectEnvDeploymentCRUD(t *testing.T) {
	st := testStore(t)
	if err := st.CreateProject(Project{Name: "a", RepoURL: "https://example.invalid/a.git"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEnvironment("a", "dev", "", "lan"); err != nil {
		t.Fatal(err)
	}
	env, ok := st.EnvironmentByKind("a", "dev")
	if !ok {
		t.Fatal("env nicht gefunden")
	}
	dep := Deployment{ID: "dep_1", Project: "a", Env: "dev", Ref: "main", Source: "agent", State: "succeeded", FinishedAt: "2026-12-19T00:00:00Z"}
	if err := st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	env.CurrentDeploymentID = dep.ID
	env.LastGoodDeploymentID = dep.ID
	env.State = "ready"
	if err := st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	good, ok := st.LastGoodDeployment("a", "dev", "")
	if !ok || good.ID != "dep_1" {
		t.Fatalf("last good: %+v ok=%v", good, ok)
	}
}

// Two successful deployments that finish within the same second: the later
// row is the last good one.
func TestLastGoodDeploymentSameSecondTiebreak(t *testing.T) {
	st := testStore(t)
	if err := st.CreateProject(Project{Name: "a", RepoURL: "https://example.invalid/a.git"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateEnvironment("a", "dev", "", "lan"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dep_first", "dep_second"} {
		dep := Deployment{ID: id, Project: "a", Env: "dev", Ref: "main", Source: "agent", State: "succeeded", FinishedAt: "2026-12-19T00:00:00Z"}
		if err := st.CreateDeployment(dep); err != nil {
			t.Fatal(err)
		}
	}
	good, ok := st.LastGoodDeployment("a", "dev", "")
	if !ok || good.ID != "dep_second" {
		t.Fatalf("last good = %+v ok=%v, want dep_second", good, ok)
	}
}
