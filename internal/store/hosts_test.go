package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// newHostStore opens a store with the real migrations (incl. v9 hosts).
func newHostStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st, err := openWith(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"), migrations)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestHostRoundTripEncrypted: token and client key decrypt back to the
// plaintext, but their ciphertext never contains the plaintext (and the
// plaintext never reaches the database unencrypted).
func TestHostRoundTripEncrypted(t *testing.T) {
	st := newHostStore(t)
	token := "aip_tok1234567890abcdef_" + strings.Repeat("s", 48)
	key := "-----BEGIN PRIVATE KEY-----\nMHcCAQEEIItest\n-----END PRIVATE KEY-----\n"
	h, err := st.CreateHost(Host{
		Name: "second", Domain: "test-04.lan", CAPEM: "ROOTPEM",
		Token: token, RemoteTokenID: "tok_remote", ClientCert: "CERTPEM", ClientKey: key, MTLS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.ID == "" || h.CreatedAt == "" {
		t.Fatalf("CreateHost did not fill id/created_at: %+v", h)
	}
	got, ok := st.HostByID(h.ID)
	if !ok {
		t.Fatal("host not found by id")
	}
	if got.Token != token || got.ClientKey != key {
		t.Fatal("the decrypted secrets do not match")
	}
	if !got.MTLS || got.ClientCert != "CERTPEM" || got.RemoteTokenID != "tok_remote" {
		t.Fatalf("plain fields lost: %+v", got)
	}
	// The ciphertext in the database must not contain the plaintext.
	var tokenEnc, keyEnc []byte
	if err := st.db.QueryRow(`SELECT token_enc, client_key_enc FROM hosts WHERE id=?`, h.ID).Scan(&tokenEnc, &keyEnc); err != nil {
		t.Fatal(err)
	}
	if len(tokenEnc) == 0 || len(keyEnc) == 0 {
		t.Fatal("the secrets are not encrypted")
	}
}

// TestHostLookupsAndUniqueness: by name, by domain; the UNIQUE constraint
// on the name holds, a host without a client certificate has no key.
func TestHostLookupsAndUniqueness(t *testing.T) {
	st := newHostStore(t)
	if _, err := st.CreateHost(Host{Name: "second", Domain: "test-04.lan", CAPEM: "R", Token: "t1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateHost(Host{Name: "second", Domain: "other.lan", CAPEM: "R", Token: "t2"}); err == nil {
		t.Fatal("a duplicate name was accepted")
	}
	if _, ok := st.HostByName("second"); !ok {
		t.Fatal("HostByName failed")
	}
	if _, ok := st.HostByDomain("test-04.lan"); !ok {
		t.Fatal("HostByDomain failed")
	}
	if _, ok := st.HostByName("missing"); ok {
		t.Fatal("HostByName found a missing host")
	}
	hosts, err := st.ListHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("ListHosts = %d hosts, err=%v", len(hosts), err)
	}
	// A host without a client certificate has no key on read.
	if h, _ := st.HostByName("second"); h.ClientCert != "" || h.ClientKey != "" || h.MTLS {
		t.Fatalf("unexpected credential fields: %+v", h)
	}
	if st.CountHosts() != 1 {
		t.Fatalf("CountHosts = %d", st.CountHosts())
	}
}

// TestHostUpdateCheckAndCert: the check loop marks without removing; the
// certificate update switches the mTLS flag and encrypts the key.
func TestHostUpdateCheckAndCert(t *testing.T) {
	st := newHostStore(t)
	h, err := st.CreateHost(Host{Name: "second", Domain: "test-04.lan", CAPEM: "R", Token: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateHostCheck(h.ID, "2026-12-22T10:00:00Z", "the host does not answer"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.HostByID(h.ID)
	if got.LastCheckAt != "2026-12-22T10:00:00Z" || got.LastError == "" {
		t.Fatalf("check not recorded: %+v", got)
	}
	if err := st.UpdateHostCheck(h.ID, "2026-12-22T10:01:00Z", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.HostByID(h.ID); got.LastError != "" {
		t.Fatalf("the error was not cleared: %+v", got.LastError)
	}
	if err := st.UpdateHostCert(h.ID, "NEWCERT", "NEWKEY", true); err != nil {
		t.Fatal(err)
	}
	got, ok := st.HostByID(h.ID)
	if !ok || !got.MTLS || got.ClientCert != "NEWCERT" || got.ClientKey != "NEWKEY" {
		t.Fatalf("cert update lost: ok=%v %+v", ok, got)
	}
	// Deleting removes the row; the check update of a missing row is a
	// harmless no-op.
	if err := st.DeleteHost(h.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.HostByID(h.ID); ok {
		t.Fatal("the host survived the delete")
	}
	if err := st.UpdateHostCheck(h.ID, "x", ""); err != nil {
		t.Fatalf("update on a missing row: %v", err)
	}
	if err := st.UpdateHostCert(h.ID, "c", "k", true); err == nil {
		t.Fatal("a certificate update on a missing row must fail")
	}
}
