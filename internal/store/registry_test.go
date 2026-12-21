package store

import (
	"path/filepath"
	"testing"
)

// The registry credentials and build secrets of a project (phase C7) on top
// of the credentials helper: round trip, upsert, delete, list.
func TestRegistryCredentialsAndBuildSecrets(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "aiploy.db"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// Round trip: username and password come back, encrypted at rest.
	if err := st.SetRegistryCredential("shop", "registry.example.com:5000", "bot", "sup3r-s3cret"); err != nil {
		t.Fatalf("set registry: %v", err)
	}
	user, pass, ok, err := st.RegistryCredential("shop", "registry.example.com:5000")
	if err != nil || !ok {
		t.Fatalf("get registry: ok=%v err=%v", ok, err)
	}
	if user != "bot" || pass != "sup3r-s3cret" {
		t.Fatalf("registry round trip: %q / %q", user, pass)
	}

	// Upsert per host: the second write replaces the first.
	if err := st.SetRegistryCredential("shop", "registry.example.com:5000", "bot2", "rotated"); err != nil {
		t.Fatalf("upsert registry: %v", err)
	}
	if user, pass, _, _ := st.RegistryCredential("shop", "registry.example.com:5000"); user != "bot2" || pass != "rotated" {
		t.Fatalf("registry upsert did not replace: %q / %q", user, pass)
	}
	if err := st.SetRegistryCredential("shop", "ghcr.io", "other", "pw2"); err != nil {
		t.Fatalf("set second registry: %v", err)
	}

	// List: stable order, all fields.
	auths, err := st.RegistryCredentials("shop")
	if err != nil {
		t.Fatalf("list registries: %v", err)
	}
	if len(auths) != 2 || auths[0].Host != "ghcr.io" || auths[1].Host != "registry.example.com:5000" {
		t.Fatalf("registry list: %+v", auths)
	}
	if auths[1].Username != "bot2" || auths[1].Password != "rotated" {
		t.Fatalf("registry list fields: %+v", auths[1])
	}

	// Isolation: another project sees nothing.
	if auths, _ := st.RegistryCredentials("other"); len(auths) != 0 {
		t.Fatalf("credentials leaked into another project: %+v", auths)
	}

	// Delete: idempotent, only the named host goes away.
	if err := st.DeleteRegistryCredential("shop", "ghcr.io"); err != nil {
		t.Fatalf("delete registry: %v", err)
	}
	if err := st.DeleteRegistryCredential("shop", "ghcr.io"); err != nil {
		t.Fatalf("delete absent registry: %v", err)
	}
	if _, _, ok, _ := st.RegistryCredential("shop", "ghcr.io"); ok {
		t.Fatal("registry still present after delete")
	}
	if _, _, ok, _ := st.RegistryCredential("shop", "registry.example.com:5000"); !ok {
		t.Fatal("the other host was deleted as well")
	}

	// Build secrets: round trip, upsert, names, map, delete.
	if err := st.SetBuildSecret("shop", "npm_token", "npm-s3cret"); err != nil {
		t.Fatalf("set build secret: %v", err)
	}
	if v, ok, _ := st.BuildSecret("shop", "npm_token"); !ok || v != "npm-s3cret" {
		t.Fatalf("build secret round trip: %q %v", v, ok)
	}
	if err := st.SetBuildSecret("shop", "npm_token", "rotated"); err != nil {
		t.Fatalf("upsert build secret: %v", err)
	}
	if err := st.SetBuildSecret("shop", "GH_TOKEN", "gh-s3cret"); err != nil {
		t.Fatalf("set second build secret: %v", err)
	}
	names, err := st.BuildSecretNames("shop")
	if err != nil || len(names) != 2 || names[0] != "GH_TOKEN" || names[1] != "npm_token" {
		t.Fatalf("build secret names: %v %v", names, err)
	}
	secrets, err := st.BuildSecrets("shop")
	if err != nil || len(secrets) != 2 || secrets["npm_token"] != "rotated" || secrets["GH_TOKEN"] != "gh-s3cret" {
		t.Fatalf("build secrets map: %v %v", secrets, err)
	}
	if err := st.DeleteBuildSecret("shop", "GH_TOKEN"); err != nil {
		t.Fatalf("delete build secret: %v", err)
	}
	if err := st.DeleteBuildSecret("shop", "GH_TOKEN"); err != nil {
		t.Fatalf("delete absent build secret: %v", err)
	}
	if _, ok, _ := st.BuildSecret("shop", "GH_TOKEN"); ok {
		t.Fatal("build secret still present after delete")
	}

	// The values are stored encrypted: the raw column must not contain them.
	var blob []byte
	if err := st.db.QueryRow(`SELECT value_enc FROM credentials WHERE scope='shop' AND kind='build_secret' AND name='npm_token'`).Scan(&blob); err != nil {
		t.Fatalf("read encrypted value: %v", err)
	}
	if containsBytes(blob, []byte("rotated")) {
		t.Fatal("the build secret value is stored unencrypted")
	}
}

func containsBytes(b, sub []byte) bool {
	for i := 0; i+len(sub) <= len(b); i++ {
		match := true
		for j := range sub {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
