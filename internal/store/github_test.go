package store

import (
	"path/filepath"
	"testing"
)

func testStore2(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// The App credentials round-trip encrypted; a half-written state (only one
// of the two values) is not configured.
func TestGitHubAppCredentialsRoundTrip(t *testing.T) {
	st := testStore2(t)
	if ok, err := st.GitHubAppConfigured(); ok || err != nil {
		t.Fatalf("configured before the first set: %v %v", ok, err)
	}
	if err := st.SetGitHubApp("12345", "-----BEGIN RSA PRIVATE KEY-----\nkey\n-----END RSA PRIVATE KEY-----\n"); err != nil {
		t.Fatalf("set: %v", err)
	}
	appID, key, ok, err := st.GitHubApp()
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if appID != "12345" {
		t.Errorf("app id = %q", appID)
	}
	if key != "-----BEGIN RSA PRIVATE KEY-----\nkey\n-----END RSA PRIVATE KEY-----\n" {
		t.Errorf("key mismatch: %q", key)
	}
	if ok, err := st.GitHubAppConfigured(); !ok || err != nil {
		t.Fatalf("configured after the set: %v %v", ok, err)
	}
	// An update replaces both values.
	if err := st.SetGitHubApp("99", "neu"); err != nil {
		t.Fatalf("update: %v", err)
	}
	if appID, key, _, _ := st.GitHubApp(); appID != "99" || key != "neu" {
		t.Errorf("update lost: %q %q", appID, key)
	}
	if err := st.DeleteGitHubApp(); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, ok, _ := st.GitHubApp(); ok {
		t.Error("app credentials still present after delete")
	}
	if ok, _ := st.GitHubAppConfigured(); ok {
		t.Error("configured after delete")
	}
}

// The installation id is stored per project and does not leak between
// projects; a destroyed value is not reported.
func TestGitHubInstallationPerProject(t *testing.T) {
	st := testStore2(t)
	if _, ok, _ := st.GitHubInstallation("shop"); ok {
		t.Fatal("installation before the first set")
	}
	if err := st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatalf("set: %v", err)
	}
	if id, ok, _ := st.GitHubInstallation("shop"); !ok || id != 456 {
		t.Fatalf("get: %d %v", id, ok)
	}
	// Another project has none.
	if _, ok, _ := st.GitHubInstallation("blog"); ok {
		t.Fatal("the installation of shop leaked to blog")
	}
	// Updating overwrites.
	if err := st.SetGitHubInstallation("shop", 789); err != nil {
		t.Fatalf("update: %v", err)
	}
	if id, _, _ := st.GitHubInstallation("shop"); id != 789 {
		t.Errorf("update lost: %d", id)
	}
	// Deleting removes exactly this project's installation.
	if err := st.DeleteGitHubInstallation("shop"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, _ := st.GitHubInstallation("shop"); ok {
		t.Error("installation still present after delete")
	}
	if err := st.DeleteGitHubInstallation("shop"); err != nil {
		t.Errorf("delete without a row must not fail: %v", err)
	}
}
