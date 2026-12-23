package main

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

// p12Fixture writes a self-signed client pair (PEM) and a 0600 password
// file.
func p12Fixture(t *testing.T) (cert, key, pwFile string) {
	t.Helper()
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aiploy-tok_test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert = filepath.Join(dir, "client.crt")
	key = filepath.Join(dir, "client.key")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pwFile = filepath.Join(dir, "pw")
	if err := os.WriteFile(pwFile, []byte("import-password-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key, pwFile
}

// TestExportPKCS12BuildsCompatibleBundle: the bundle parses with the
// password and uses the algorithms Apple and Windows importers accept
// (PBE-SHA1-3DES, SHA-1 MAC) — not the OpenSSL 3 default AES/PBKDF2.
func TestExportPKCS12BuildsCompatibleBundle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	cert, key, pwFile := p12Fixture(t)
	out := filepath.Join(t.TempDir(), "dashboard.p12")
	a := p12Args{CertFile: cert, KeyFile: key, OutFile: out, Name: "ai-ploy dashboard", PasswordFile: pwFile}
	if err := exportPKCS12(a); err != nil {
		t.Fatalf("exportPKCS12: %v", err)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("bundle: %v mode %v", err, info)
	}
	// The password never reaches argv of our own process; openssl reads it
	// from a file — here the test passes it the same way.
	cmd := exec.Command(openssl, "pkcs12", "-info", "-in", out, "-passin", "file:"+pwFile, "-nokeys", "-nocerts")
	outb, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl pkcs12 -info: %v\n%s", err, outb)
	}
	text := string(outb)
	for _, want := range []string{"MAC: sha1", "pbeWithSHA1And3-KeyTripleDES-CBC"} {
		if !strings.Contains(text, want) {
			t.Fatalf("bundle lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "AES-256-CBC") || strings.Contains(text, "PBES2") {
		t.Fatalf("bundle uses the OpenSSL 3 default encryption:\n%s", text)
	}
	// A second run never overwrites an existing bundle.
	if err := exportPKCS12(a); err == nil {
		t.Fatal("an existing output file was overwritten")
	}
}

// TestExportPKCS12RefusesLoosePasswordAndEmpty: the password file must be
// 0600 or stricter and the password must not be empty.
func TestExportPKCS12RefusesLoosePasswordAndEmpty(t *testing.T) {
	cert, key, pwFile := p12Fixture(t)
	if err := os.Chmod(pwFile, 0o644); err != nil {
		t.Fatal(err)
	}
	a := p12Args{CertFile: cert, KeyFile: key, OutFile: filepath.Join(t.TempDir(), "x.p12"), PasswordFile: pwFile}
	if err := exportPKCS12(a); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("loose password file: %v", err)
	}
	if err := os.Chmod(pwFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwFile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exportPKCS12(a); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty password: %v", err)
	}
	if _, err := parseP12Args(nil, ClientConfig{}); err == nil {
		t.Fatal("no certificate configured must be an error")
	}
}

// TestParseP12Args: --cert/--key default to the configured pair, the
// password file is mandatory, unknown arguments are refused.
func TestParseP12Args(t *testing.T) {
	_, _, pwFile := p12Fixture(t)
	cfg := ClientConfig{ClientCert: "/c.crt", ClientKey: "/c.key"}
	a, err := parseP12Args([]string{"--password-file", pwFile}, cfg)
	if err != nil || a.CertFile != "/c.crt" || a.KeyFile != "/c.key" || a.OutFile != "dashboard.p12" {
		t.Fatalf("parse: %+v %v", a, err)
	}
	if _, err := parseP12Args(nil, cfg); err == nil {
		t.Fatal("missing --password-file must be an error")
	}
	if _, err := parseP12Args([]string{"--password-file", pwFile, "stray"}, cfg); err == nil {
		t.Fatal("unknown argument accepted")
	}
}
