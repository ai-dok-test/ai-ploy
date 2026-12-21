package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// caTrueExtension is a DER-encoded BasicConstraints CA:TRUE (smuggled into a
// CSR by the negative test; the issuer must ignore it).
var caTrueExtension, _ = asn1.Marshal(struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,explicit,tag:0,default:-1"`
}{IsCA: true, MaxPathLen: 1})

// clientCAFixture creates the client CA in a temporary pki dir.
func clientCAFixture(t *testing.T) (pkiDir string, caCertPEM, caKeyPEM []byte) {
	t.Helper()
	pkiDir = t.TempDir()
	if err := EnsureClientCA(pkiDir); err != nil {
		t.Fatalf("EnsureClientCA: %v", err)
	}
	var err error
	caCertPEM, err = os.ReadFile(filepath.Join(pkiDir, ClientCACertFile))
	if err != nil {
		t.Fatal(err)
	}
	caKeyPEM, err = os.ReadFile(filepath.Join(pkiDir, ClientCAKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	return pkiDir, caCertPEM, caKeyPEM
}

// TestClientCAProperties: the client CA is self-signed, CA:TRUE pathlen:0,
// ten years, CN "ai-ploy Client CA" and is not chained to the server CA.
func TestClientCAProperties(t *testing.T) {
	_, caCertPEM, _ := clientCAFixture(t)
	ca, err := ParseCertificatePEM(caCertPEM)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !ca.IsCA || !ca.BasicConstraintsValid {
		t.Fatal("client CA is not marked as CA")
	}
	if !ca.MaxPathLenZero || ca.MaxPathLen != 0 {
		t.Fatalf("pathlen = %d (zero=%v), want pathlen:0", ca.MaxPathLen, ca.MaxPathLenZero)
	}
	if ca.Subject.CommonName != ClientCACN {
		t.Fatalf("CN = %q, want %q", ca.Subject.CommonName, ClientCACN)
	}
	days := ca.NotAfter.Sub(ca.NotBefore).Hours() / 24
	if days < 3648 || days > 3651 {
		t.Fatalf("validity = %f days, want ~3650", days)
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("self signature invalid: %v", err)
	}
	// Not chained to the server CA: the client CA does not verify against a
	// freshly generated offline root.
	rootCertPEM, _, _, _ := generateHierarchy(t, 3650)
	root, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Issuer.CommonName == root.Subject.CommonName && string(ca.AuthorityKeyId) == string(root.SubjectKeyId) {
		t.Fatal("the client CA is chained to the server CA")
	}
	if ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("client CA cannot sign certificates")
	}
}

// TestEnsureClientCAIdempotentAndConcurrent: a second call changes nothing
// and N concurrent calls leave exactly one CA behind.
func TestEnsureClientCAIdempotentAndConcurrent(t *testing.T) {
	pkiDir, caCertPEM, _ := clientCAFixture(t)
	certPath := filepath.Join(pkiDir, ClientCACertFile)
	keyPath := filepath.Join(pkiDir, ClientCAKeyFile)
	info, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode = %o, want 644", info.Mode().Perm())
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", keyInfo.Mode().Perm())
	}
	if err := EnsureClientCA(pkiDir); err != nil {
		t.Fatalf("second EnsureClientCA: %v", err)
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(caCertPEM) {
		t.Fatal("the second call replaced the client CA")
	}
	// Concurrent starts must not create two CAs.
	dir2 := t.TempDir()
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = EnsureClientCA(dir2)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnsureClientCA %d: %v", i, err)
		}
	}
	// The pair is consistent.
	if err := verifyClientCAPair(dir2); err != nil {
		t.Fatalf("concurrent creation broke the pair: %v", err)
	}
}

// TestEnsureClientCAIncompletePairFails: a certificate without its key (or
// vice versa) is an error, never a silent replacement.
func TestEnsureClientCAIncompletePairFails(t *testing.T) {
	pkiDir, caCertPEM, caKeyPEM := clientCAFixture(t)
	// Key removed.
	os.Remove(filepath.Join(pkiDir, ClientCAKeyFile))
	if err := EnsureClientCA(pkiDir); err == nil {
		t.Fatal("expected an error for a certificate without key")
	} else if !strings.Contains(err.Error(), "missing") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Restored, then the certificate removed.
	if err := os.WriteFile(filepath.Join(pkiDir, ClientCAKeyFile), caKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(pkiDir, ClientCACertFile))
	if err := EnsureClientCA(pkiDir); err == nil {
		t.Fatal("expected an error for a key without certificate")
	}
	// A mismatched pair is refused.
	if err := os.WriteFile(filepath.Join(pkiDir, ClientCACertFile), caCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	otherDir, _, otherKey := clientCAFixture(t)
	_ = otherDir
	if err := os.WriteFile(filepath.Join(pkiDir, ClientCAKeyFile), otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureClientCA(pkiDir); err == nil {
		t.Fatal("expected an error for a mismatched pair")
	} else if !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestValidateClientCSR: bad signature and RSA 1024 are refused, P-384 is
// accepted.
func TestValidateClientCSR(t *testing.T) {
	// Valid P-256.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateClientCSR(csr); err != nil {
		t.Fatalf("P-256 CSR rejected: %v", err)
	}
	// P-384 is accepted.
	key384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr384DER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: mustPKIXName("x")}, key384)
	if err != nil {
		t.Fatal(err)
	}
	csr384, err := ParseCSRPEM(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: csr384DER}))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateClientCSR(csr384); err != nil {
		t.Fatalf("P-384 CSR rejected: %v", err)
	}
	// RSA 1024 is refused.
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	csrRSADER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: mustPKIXName("x")}, rsa1024)
	if err != nil {
		t.Fatal(err)
	}
	csrRSA, err := ParseCSRPEM(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: csrRSADER}))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateClientCSR(csrRSA); err == nil {
		t.Fatal("RSA 1024 accepted")
	} else if !strings.Contains(err.Error(), "2048") {
		t.Fatalf("unexpected error: %v", err)
	}
	// RSA 2048 is accepted.
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrRSA2DER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: mustPKIXName("x")}, rsa2048)
	if err != nil {
		t.Fatal(err)
	}
	csrRSA2, err := ParseCSRPEM(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: csrRSA2DER}))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateClientCSR(csrRSA2); err != nil {
		t.Fatalf("RSA 2048 CSR rejected: %v", err)
	}
	// A tampered CSR fails the signature check.
	tampered := append([]byte(nil), csr.Raw...)
	tampered[len(tampered)-1] ^= 0xff
	broken, err := ParseCSRPEM(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: tampered}))
	if err != nil {
		// DER-level breakage is also a refusal.
		if err := ValidateClientCSR(nil); err == nil {
			t.Fatal("expected an error")
		}
	} else if err := ValidateClientCSR(broken); err == nil {
		t.Fatal("a tampered CSR was accepted")
	}
}

// TestIssueClientCertificate: the subject/SANs of the CSR are ignored, the
// certificate is CA:FALSE with digitalSignature/clientAuth only and
// CN=aiploy-<token id>.
func TestIssueClientCertificate(t *testing.T) {
	_, caCertPEM, caKeyPEM := clientCAFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A CSR with a smuggled basic-constraints CA:TRUE extension and a bogus
	// subject (the issuer must ignore all of it).
	template := &x509.CertificateRequest{
		Subject:  mustPKIXName("evil-ca"),
		DNSNames: []string{"evil.example.com"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: caTrueExtension},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: csrDER}))
	if err != nil {
		t.Fatal(err)
	}
	cert, certPEM, err := IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_abc123", 168*time.Hour)
	if err != nil {
		t.Fatalf("IssueClientCertificate: %v", err)
	}
	if cert.Subject.CommonName != "aiploy-tok_abc123" {
		t.Fatalf("CN = %q, want aiploy-tok_abc123", cert.Subject.CommonName)
	}
	if cert.IsCA || cert.BasicConstraintsValid && cert.IsCA {
		t.Fatal("the client certificate is a CA")
	}
	if !cert.BasicConstraintsValid {
		t.Fatal("basic constraints missing")
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("key usage = %d, want digitalSignature only", cert.KeyUsage)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("EKU = %v, want clientAuth only", cert.ExtKeyUsage)
	}
	if len(cert.DNSNames) != 0 {
		t.Fatalf("SANs were not ignored: %v", cert.DNSNames)
	}
	// Signed by the client CA.
	ca, err := ParseCertificatePEM(caCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("not signed by the client CA: %v", err)
	}
	// Serial hex format: lowercase, no leading zeros.
	if SerialHex(cert) != cert.SerialNumber.Text(16) {
		t.Fatalf("serial hex = %q, want %q", SerialHex(cert), cert.SerialNumber.Text(16))
	}
	if strings.Contains(SerialHex(cert), strings.ToUpper("a")) {
		t.Fatal("serial hex is not lowercase")
	}
	// PEM parses back.
	if _, err := ParseCertificatePEM(certPEM); err != nil {
		t.Fatalf("issued PEM does not parse: %v", err)
	}
	// The issued certificate verifies against the client CA.
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client certificate does not verify: %v", err)
	}
}

// TestIssueClientCertificateRefusals: empty token id, non-positive ttl, bad
// signature and key/CA mismatch.
func TestIssueClientCertificateRefusals(t *testing.T) {
	_, caCertPEM, caKeyPEM := clientCAFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := NewCSRPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := IssueClientCertificate(caCertPEM, caKeyPEM, csr, "", time.Hour); err == nil {
		t.Fatal("empty token id accepted")
	}
	if _, _, err := IssueClientCertificate(caCertPEM, caKeyPEM, csr, "tok_x", 0); err == nil {
		t.Fatal("zero ttl accepted")
	}
	// Wrong CA key.
	_, _, otherKey := clientCAFixture(t)
	if _, _, err := IssueClientCertificate(caCertPEM, otherKey, csr, "tok_x", time.Hour); err == nil {
		t.Fatal("wrong CA key accepted")
	}
	// A non-CA certificate as the issuing certificate is refused.
	rootCertPEM, _, interCertPEM, interKeyPEM := generateHierarchy(t, 1825)
	_ = rootCertPEM
	leafCertPEM, leafKeyPEM := issueLeaf(t, interCertPEM, interKeyPEM)
	if _, _, err := IssueClientCertificate(leafCertPEM, leafKeyPEM, csr, "tok_x", time.Hour); err == nil {
		t.Fatal("a non-CA certificate issued a client certificate")
	} else if !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// mustPKIXName builds a pkix.Name for CSR templates.
func mustPKIXName(cn string) pkix.Name {
	return pkix.Name{CommonName: cn}
}

// TestEnsureClientCAUmaskIndependent: a restrictive umask must not change
// the modes — the caddy user reads client-ca.crt from this directory, so
// the directory is 0755, the certificate 0644 and the key 0600 regardless.
func TestEnsureClientCAUmaskIndependent(t *testing.T) {
	old := syscall.Umask(0o077) // group/other have no bits after this
	defer syscall.Umask(old)

	pkiDir := t.TempDir()
	if err := EnsureClientCA(pkiDir); err != nil {
		t.Fatalf("EnsureClientCA: %v", err)
	}
	if info, err := os.Stat(pkiDir); err != nil {
		t.Fatal(err)
	} else if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("pki dir mode = %o under umask 077, want 755", got)
	}
	if info, err := os.Stat(filepath.Join(pkiDir, ClientCACertFile)); err != nil {
		t.Fatal(err)
	} else if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("cert mode = %o under umask 077, want 644", got)
	}
	if info, err := os.Stat(filepath.Join(pkiDir, ClientCAKeyFile)); err != nil {
		t.Fatal(err)
	} else if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key mode = %o under umask 077, want 600", got)
	}
	// The fingerprint normalization also strips openssl-style colons.
	if got := NormalizeFingerprint("SHA256:AA:BB:0F"); got != "aabb0f" {
		t.Fatalf("NormalizeFingerprint = %q, want aabb0f", got)
	}
}
