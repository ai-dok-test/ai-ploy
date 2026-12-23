package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pkcs12Fixture builds a self-signed client pair (PEM) like the issuer
// would produce.
func pkcs12Fixture(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "aiploy-tok_browser", Organization: []string{"ai-ploy"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: keyDER})
}

// opensslInfo runs `openssl pkcs12 -info` with the password passed through
// a 0600 file (the same way the production code passes it to openssl).
func opensslInfo(t *testing.T, bundle []byte, password string) string {
	t.Helper()
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "bundle.p12")
	if err := os.WriteFile(in, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(openssl, "pkcs12", "-info", "-in", in, "-passin", "file:"+pw, "-nokeys", "-nocerts").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl pkcs12 -info: %v\n%s", err, out)
	}
	return string(out)
}

// TestPKCS12BuildsCompatibleBundle: the bundle parses with the password and
// uses the algorithms the Apple and Windows importers accept (PBE-SHA1-3DES,
// SHA-1 MAC) — never the OpenSSL 3 default AES/PBKDF2.
func TestPKCS12BuildsCompatibleBundle(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	certPEM, keyPEM := pkcs12Fixture(t)
	bundle, err := PKCS12(keyPEM, certPEM, "import-password-1", "ai-ploy browser laptop")
	if err != nil {
		t.Fatalf("PKCS12: %v", err)
	}
	if len(bundle) == 0 {
		t.Fatal("empty bundle")
	}
	text := opensslInfo(t, bundle, "import-password-1")
	for _, want := range []string{"MAC: sha1", "pbeWithSHA1And3-KeyTripleDES-CBC"} {
		if !strings.Contains(text, want) {
			t.Fatalf("bundle lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "PBES2") || strings.Contains(text, "AES-256-CBC") || strings.Contains(text, "aes-256-cbc") {
		t.Fatalf("bundle uses the OpenSSL 3 default encryption:\n%s", text)
	}
	// The bundle is a valid PKCS#12: openssl can extract the certificate
	// from it (with the key encrypted, i.e. the key is really inside).
	dir := t.TempDir()
	in := filepath.Join(dir, "bundle.p12")
	if err := os.WriteFile(in, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	openssl, _ := exec.LookPath("openssl")
	if out, err := exec.Command(openssl, "pkcs12", "-in", in, "-passin", "pass:import-password-1", "-clcerts", "-nokeys").Output(); err != nil || !strings.Contains(string(out), "BEGIN CERTIFICATE") {
		t.Fatalf("certificate not extractable: %v\n%s", err, out)
	}
}

// TestPKCS12WrongPasswordFails: openssl refuses to open the bundle with a
// wrong password.
func TestPKCS12WrongPasswordFails(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	certPEM, keyPEM := pkcs12Fixture(t)
	bundle, err := PKCS12(keyPEM, certPEM, "right-password", "n")
	if err != nil {
		t.Fatalf("PKCS12: %v", err)
	}
	openssl, _ := exec.LookPath("openssl")
	dir := t.TempDir()
	in := filepath.Join(dir, "bundle.p12")
	if err := os.WriteFile(in, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(openssl, "pkcs12", "-info", "-in", in, "-passin", "pass:wrong-password", "-nokeys", "-nocerts").CombinedOutput(); err == nil {
		t.Fatalf("the bundle opened with the wrong password:\n%s", out)
	}
}

// TestPKCS12RefusesEmptyInputs: an empty password (and empty key or
// certificate) is refused before openssl runs.
func TestPKCS12RefusesEmptyInputs(t *testing.T) {
	certPEM, keyPEM := pkcs12Fixture(t)
	if _, err := PKCS12(keyPEM, certPEM, "", "n"); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("empty password: %v", err)
	}
	if _, err := PKCS12(nil, certPEM, "pw1234", "n"); err == nil {
		t.Fatal("empty key accepted")
	}
	if _, err := PKCS12(keyPEM, nil, "pw1234", "n"); err == nil {
		t.Fatal("empty certificate accepted")
	}
}

// TestPKCS12MissingOpenssl: a host without openssl gets a clear error that
// names the requirement — not a confusing exec failure.
func TestPKCS12MissingOpenssl(t *testing.T) {
	restore := opensslBinary
	opensslBinary = "/nonexistent-dir/aiploy-no-openssl"
	defer func() { opensslBinary = restore }()
	certPEM, keyPEM := pkcs12Fixture(t)
	_, err := PKCS12(keyPEM, certPEM, "pw1234", "n")
	if err == nil {
		t.Fatal("missing openssl must fail")
	}
	if !strings.Contains(err.Error(), "openssl is required") {
		t.Fatalf("error does not name openssl: %v", err)
	}
}
