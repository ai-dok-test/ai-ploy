package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aiploy/internal/pki"
)

// writePairFiles writes a client pair into a directory and returns the
// paths of the certificate and of the key.
func writePairFiles(t *testing.T, dir string, certPEM, keyPEM []byte) (string, string) {
	t.Helper()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// TestWriteFilePairKeepsBackup: the pair is written as one unit (both
// temporary files first, then both renames) and the previous valid pair
// stays as a backup.
func TestWriteFilePairKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	certPath, keyPath := writePairFiles(t, dir, certPEM, keyPEM)

	// The first pair: no backup exists yet.
	newCert, newKey, _ := issueTestPair(t, dir, "tok_pair", 48*time.Hour)
	if err := WriteFilePair(keyPath, newKey, certPath, newCert, 0o600, 0o644); err != nil {
		t.Fatal(err)
	}
	// The new pair is in place and loads.
	gotCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(gotCert, gotKey); err != nil {
		t.Fatalf("the written pair does not load: %v", err)
	}
	if string(gotCert) != string(newCert) {
		t.Fatal("the certificate was not written")
	}
	// The backup holds the previous pair.
	backupCert, err := os.ReadFile(certPath + PairBackupSuffix)
	if err != nil {
		t.Fatalf("no backup of the certificate: %v", err)
	}
	backupKey, err := os.ReadFile(keyPath + PairBackupSuffix)
	if err != nil {
		t.Fatalf("no backup of the key: %v", err)
	}
	if _, err := tls.X509KeyPair(backupCert, backupKey); err != nil {
		t.Fatalf("the backup does not load: %v", err)
	}
	if string(backupCert) != string(certPEM) {
		t.Fatal("the backup does not hold the previous certificate")
	}
	// The key of the backup keeps the mode of the key.
	info, err := os.Stat(keyPath + PairBackupSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode of the key backup = %o, want 600", info.Mode().Perm())
	}
	// No temporary file is left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// TestWriteFilePairKeepsGoodBackup: a broken pair is never backed up — the
// existing (valid) backup stays the repair source.
func TestWriteFilePairKeepsGoodBackup(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	certPath, keyPath := writePairFiles(t, dir, certPEM, keyPEM)

	newCert, newKey, _ := issueTestPair(t, dir, "tok_pair", 48*time.Hour)
	if err := WriteFilePair(keyPath, newKey, certPath, newCert, 0o600, 0o644); err != nil {
		t.Fatal(err)
	}
	goodBackup, err := os.ReadFile(certPath + PairBackupSuffix)
	if err != nil {
		t.Fatal(err)
	}

	// A broken pair on disk (a new key next to the old certificate).
	_, otherKey, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	if err := os.WriteFile(keyPath, otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFilePair(keyPath, newKey, certPath, newCert, 0o600, 0o644); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(certPath + PairBackupSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(goodBackup) {
		t.Fatal("the broken pair overwrote the valid backup")
	}
}

// TestLoadRepairsBrokenPair: a pair that does not load (a crash between the
// two renames of the renewal) is repaired from the backup on the load — the
// client works again instead of failing permanently.
func TestLoadRepairsBrokenPair(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	certPath, keyPath := writePairFiles(t, dir, certPEM, keyPEM)

	// A renewal wrote a new key and crashed before the certificate: the
	// key does not belong to the certificate any more.
	_, newKey, _ := issueTestPair(t, dir, "tok_pair", 48*time.Hour)
	if err := WriteFilePair(keyPath, newKey, certPath, certPEM, 0o600, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(certPEM, newKey); err == nil {
		t.Fatal("the test pair loads — it should not")
	}

	repaired := false
	c, err := New(Config{
		API: "https://api.test.lan", Token: "tok", CertFile: certPath, KeyFile: keyPath,
		RepairHook: func(certFile, keyFile string) { repaired = true },
	})
	if err != nil {
		t.Fatalf("the broken pair was not repaired: %v", err)
	}
	if !repaired {
		t.Error("the repair hook was not called")
	}
	// The files on disk load again — and they are the old (valid) pair.
	gotCert, _ := os.ReadFile(certPath)
	gotKey, _ := os.ReadFile(keyPath)
	if _, err := tls.X509KeyPair(gotCert, gotKey); err != nil {
		t.Fatalf("the repaired pair does not load: %v", err)
	}
	if string(gotCert) != string(certPEM) {
		t.Fatal("the repaired certificate is not the backed-up one")
	}
	// The client presents the repaired pair.
	if c == nil {
		t.Fatal("no client")
	}
}

// TestLoadBrokenPairWithoutBackupFails: without a usable backup the error
// stays an error — the agent has to be enrolled again.
func TestLoadBrokenPairWithoutBackupFails(t *testing.T) {
	dir := t.TempDir()
	if err := pki.EnsureClientCA(dir); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	certPath, keyPath := writePairFiles(t, dir, certPEM, keyPEM)
	otherCert, otherKey, _ := issueTestPair(t, dir, "tok_pair", 24*time.Hour)
	_ = otherCert
	if err := os.WriteFile(keyPath, otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{API: "https://api.test.lan", Token: "tok", CertFile: certPath, KeyFile: keyPath}); err == nil {
		t.Fatal("a broken pair without a backup must be an error")
	}
}

// TestDoQueryEscapesValues: the values of the query are escaped — a service
// name with a space or an ampersand cannot break the request and cannot
// inject a parameter.
func TestDoQueryEscapesValues(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{API: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"stream": {"run"}, "service": {"web api&admin=1"}}
	if _, err := c.DoQuery("GET", "/v1/deployments/dep_1/logs", q, nil); err != nil {
		t.Fatal(err)
	}
	if got.Get("stream") != "run" {
		t.Fatalf("stream = %q, want run", got.Get("stream"))
	}
	if got.Get("service") != "web api&admin=1" {
		t.Fatalf("service = %q, want %q", got.Get("service"), "web api&admin=1")
	}
	if got.Get("admin") != "" {
		t.Fatalf("the service name injected the parameter admin=%q", got.Get("admin"))
	}
	if len(got) != 2 {
		t.Fatalf("the query has %d parameters, want 2: %v", len(got), got)
	}
}

// TestCheckServerTrust: the chain of the platform verifies against the
// pinned root; a foreign root is refused.
func TestCheckServerTrust(t *testing.T) {
	rootPEM, rootKeyPEM := testRootCA(t, "ai-ploy test root")
	cert := testServerCertIP(t, rootPEM, rootKeyPEM, net.ParseIP("127.0.0.1"))
	srv := startTLSTestServer(t, cert, okHandler(), nil, nil)

	leaf, err := CheckServerTrust(srv.URL, rootPEM, "", "")
	if err != nil {
		t.Fatalf("the pinned root was refused: %v", err)
	}
	if leaf.Subject.CommonName != "127.0.0.1" {
		t.Fatalf("common name = %q, want 127.0.0.1", leaf.Subject.CommonName)
	}

	otherRoot, _ := testRootCA(t, "ai-ploy test root B")
	if _, err := CheckServerTrust(srv.URL, otherRoot, "", ""); err == nil {
		t.Fatal("a foreign root was accepted")
	}
	if _, err := CheckServerTrust("not a url", rootPEM, "", ""); err == nil {
		t.Fatal("an invalid URL must be an error")
	}
}

// testServerCertIP signs a server certificate for an IP address.
func testServerCertIP(t *testing.T, caCertPEM, caKeyPEM []byte, ip net.IP) tls.Certificate {
	t.Helper()
	ca, err := pki.ParseCertificatePEM(caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := pki.ParsePrivateKeyPEM(caKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: ip.String()},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
