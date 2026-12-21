package store

import (
	"path/filepath"
	"testing"
)

func TestCredentialsRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "aiploy.db"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.SetCredential("shop", CredentialKindRegistry, "registry.example.com", `{"username":"u","password":"p"}`); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := st.SetCredential("shop", CredentialKindBuildSecret, "npm_token", "s3cr3t"); err != nil {
		t.Fatalf("set secret: %v", err)
	}
	v, ok, err := st.Credential("shop", CredentialKindRegistry, "registry.example.com")
	if err != nil || !ok || v != `{"username":"u","password":"p"}` {
		t.Fatalf("get: %q %v %v", v, ok, err)
	}
	if err := st.SetCredential("shop", CredentialKindBuildSecret, "npm_token", "rotated"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if v, _, _ := st.Credential("shop", CredentialKindBuildSecret, "npm_token"); v != "rotated" {
		t.Fatalf("upsert did not replace: %q", v)
	}
	names, err := st.CredentialNames("shop", CredentialKindBuildSecret)
	if err != nil || len(names) != 1 || names[0] != "npm_token" {
		t.Fatalf("names: %v %v", names, err)
	}
	if _, ok, err := st.Credential("shop", CredentialKindRegistry, "other"); err != nil || ok {
		t.Fatalf("missing credential: ok=%v err=%v", ok, err)
	}
	if err := st.DeleteCredential("shop", CredentialKindRegistry, "registry.example.com"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok, _ := st.Credential("shop", CredentialKindRegistry, "registry.example.com"); ok {
		t.Fatal("credential still present after delete")
	}
	if err := st.DeleteCredentialsOfProject("shop"); err != nil {
		t.Fatalf("delete all: %v", err)
	}
	if names, _ := st.CredentialNames("shop", CredentialKindBuildSecret); len(names) != 0 {
		t.Fatalf("credentials of the project left: %v", names)
	}
}
