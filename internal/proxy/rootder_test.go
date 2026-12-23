package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
)

func writeTestRoot(t *testing.T, caDir string, cn string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return der
}

// TestEnsureRootDER: the DER copy is written from the PEM, is byte-identical
// to the certificate, is world-readable (the caddy user serves it), is not
// rewritten when current, and follows a rotated root.
func TestEnsureRootDER(t *testing.T) {
	dir := t.TempDir()
	// No root yet (managed CA creates it lazily): not an error, nothing written.
	if err := EnsureRootDER(dir); err != nil {
		t.Fatalf("without root.crt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, RootDERName)); !os.IsNotExist(err) {
		t.Fatal("a DER file was written without a root")
	}
	der := writeTestRoot(t, dir, "root 1")
	if err := EnsureRootDER(dir); err != nil {
		t.Fatalf("EnsureRootDER: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, RootDERName))
	if err != nil || string(got) != string(der) {
		t.Fatalf("DER copy differs: %v", err)
	}
	info, _ := os.Stat(filepath.Join(dir, RootDERName))
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, want 0644", info.Mode().Perm())
	}
	cert, err := x509.ParseCertificate(got)
	if err != nil || cert.Subject.CommonName != "root 1" {
		t.Fatalf("parse: %v %v", err, cert)
	}
	// Unchanged root: the file is not touched.
	before := info.ModTime()
	if err := EnsureRootDER(dir); err != nil {
		t.Fatal(err)
	}
	if info2, _ := os.Stat(filepath.Join(dir, RootDERName)); !info2.ModTime().Equal(before) {
		t.Fatal("an unchanged root rewrote the DER file")
	}
	// A rotated root is followed.
	der2 := writeTestRoot(t, dir, "root 2")
	if err := EnsureRootDER(dir); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(filepath.Join(dir, RootDERName))
	if string(got) != string(der2) {
		t.Fatal("the rotated root was not picked up")
	}
	// Garbage is an error, never a broken DER file.
	if err := os.WriteFile(filepath.Join(dir, "root.crt"), []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureRootDER(dir); err == nil {
		t.Fatal("a PEM without a certificate must be an error")
	}
}

// TestRenderServesRootDERMatcher: the ca.<domain> site answers /root.cer as
// DER with its own download name and keeps everything but the two exact
// paths at 404.
func TestRenderServesRootDERMatcher(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	out := Render(cfg, nil)
	for _, want := range []string{
		"@root path /root.crt\n",
		"header @root Content-Type application/x-x509-ca-cert\n",
		`header @root Content-Disposition "attachment; filename=aiploy-root.crt"` + "\n",
		"@der path /root.cer\n",
		"header @der Content-Type application/pkix-cert\n",
		`header @der Content-Disposition "attachment; filename=aiploy-root.cer"` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render lacks %q\n%s", want, out)
		}
	}
	// Exact matchers only: no prefix matcher and no directory listing of
	// ca_dir (which may hold intermediate.key).
	if strings.Contains(out, "path /root*") || strings.Contains(out, "file_server browse") {
		t.Fatal("ca_dir is exposed beyond the two exact paths")
	}
}
