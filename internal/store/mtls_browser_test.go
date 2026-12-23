package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEnsureBrowserTokenCreatesOnceAndReuses: the first call creates the
// operator token named "browser", later calls return the same row.
func TestEnsureBrowserTokenCreatesOnceAndReuses(t *testing.T) {
	st := testStore(t)
	tok, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatalf("EnsureBrowserToken: %v", err)
	}
	if tok.Name != BrowserTokenName || tok.Role != "operator" || tok.RevokedAt != "" {
		t.Fatalf("token row: %+v", tok)
	}
	if !strings.HasPrefix(tok.ID, "tok_") {
		t.Fatalf("token id = %q", tok.ID)
	}
	// Reuse: the same row comes back.
	tok2, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatalf("second EnsureBrowserToken: %v", err)
	}
	if tok2.ID != tok.ID {
		t.Fatalf("the second call created a new token: %s != %s", tok2.ID, tok.ID)
	}
	// At most one active token carries the name.
	active := 0
	for _, tk := range mustListTokens(t, st) {
		if tk.Name == BrowserTokenName && tk.RevokedAt == "" {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("%d active browser tokens", active)
	}
}

// TestBrowserTokenSecretStoredEncrypted: the plaintext secret appears
// nowhere in the database file — only the AES-GCM ciphertext.
func TestBrowserTokenSecretStoredEncrypted(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db.sqlite")
	st, err := Open(dbPath, filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.EnsureBrowserToken(); err != nil {
		t.Fatal(err)
	}
	// The plaintext of the secret (from the decrypted credential) must not
	// appear in the raw database file.
	full, ok, err := st.Credential(CredentialScopePlatform, CredentialKindBrowserToken, "token")
	if err != nil || !ok {
		t.Fatalf("credential: ok=%v err=%v", ok, err)
	}
	if !strings.HasPrefix(full, "aip_") {
		t.Fatalf("secret format: %q", full[:8])
	}
	tok, ok2 := st.TokenByFull(full)
	if !ok2 || tok.Name != BrowserTokenName || tok.Role != "operator" {
		t.Fatalf("token row: %+v ok=%v", tok, ok2)
	}
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), full) {
		t.Fatal("the browser token secret appears in plaintext in the database file")
	}
	if strings.Contains(string(raw), strings.TrimPrefix(full, "aip_")) {
		t.Fatal("the browser token secret appears (without prefix) in the database file")
	}
}

// TestBrowserTokenSurvivesDashboardRotation: `aiployd operator set` and the
// setup rotate the dashboard token — the browser token must survive that
// (a password reset must not kill every browser certificate).
func TestBrowserTokenSurvivesDashboardRotation(t *testing.T) {
	st := testStore(t)
	browser, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatal(err)
	}
	full1, err := st.RotateDashboardToken()
	if err != nil {
		t.Fatalf("RotateDashboardToken: %v", err)
	}
	if _, ok := st.TokenByFull(full1); !ok {
		t.Fatal("the rotated dashboard token is unusable (fixture broken)")
	}
	// The browser token is untouched.
	again, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != browser.ID || again.RevokedAt != "" {
		t.Fatalf("the browser token did not survive the dashboard rotation: %+v (was %+v)", again, browser)
	}
	full, ok, err := st.Credential(CredentialScopePlatform, CredentialKindBrowserToken, "token")
	if err != nil || !ok {
		t.Fatalf("browser credential lost: ok=%v err=%v", ok, err)
	}
	if _, ok := st.TokenByFull(full); !ok {
		t.Fatal("the stored browser secret no longer validates")
	}
	// The dashboard credential is a different row: the browser secret is not
	// it.
	dash, err := st.DashboardToken()
	if err != nil || dash != full1 {
		t.Fatalf("dashboard token: %q err=%v", dash, err)
	}
}

// TestEnsureBrowserTokenRecreatesAfterRevocation: a revoked browser token is
// replaced by a fresh one (fail visible, not silently unusable).
func TestEnsureBrowserTokenRecreatesAfterRevocation(t *testing.T) {
	st := testStore(t)
	tok, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatal(err)
	}
	oldFull, ok, err := st.Credential(CredentialScopePlatform, CredentialKindBrowserToken, "token")
	if err != nil || !ok {
		t.Fatalf("credential: ok=%v err=%v", ok, err)
	}
	if err := st.RevokeToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	fresh, err := st.EnsureBrowserToken()
	if err != nil {
		t.Fatalf("EnsureBrowserToken after revocation: %v", err)
	}
	if fresh.ID == tok.ID {
		t.Fatal("the revoked token was reused")
	}
	if fresh.Role != "operator" || fresh.RevokedAt != "" {
		t.Fatalf("fresh token: %+v", fresh)
	}
	// The old secret no longer works, the new one does.
	if _, ok := st.TokenByFull(oldFull); ok {
		t.Fatal("the old browser secret still validates after recreation")
	}
	newFull, ok, err := st.Credential(CredentialScopePlatform, CredentialKindBrowserToken, "token")
	if err != nil || !ok {
		t.Fatalf("new credential: ok=%v err=%v", ok, err)
	}
	if newFull == oldFull {
		t.Fatal("the credential was not replaced")
	}
	if _, ok := st.TokenByFull(newFull); !ok || mustToken(t, st, newFull).ID != fresh.ID {
		t.Fatal("the stored credential does not match the fresh token")
	}
}

// mustToken resolves a plaintext token secret to its row (test helper).
func mustToken(t *testing.T, st *Store, full string) Token {
	t.Helper()
	tok, ok := st.TokenByFull(full)
	if !ok {
		t.Fatalf("token %q does not resolve", full[:8]+"…")
	}
	return tok
}
