package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// generateHierarchy generates root and intermediate through the public API.
func generateHierarchy(t *testing.T, days int) (rootCertPEM, rootKeyPEM, interCertPEM, interKeyPEM []byte) {
	t.Helper()
	rootCertPEM, rootKeyPEM, err := GenerateRoot("ai-ploy Root CA", 3650)
	if err != nil {
		t.Fatalf("GenerateRoot: %v", err)
	}
	interCertPEM, interKeyPEM, err = IssueIntermediate(rootCertPEM, rootKeyPEM, "ai-ploy Intermediate CA", days)
	if err != nil {
		t.Fatalf("IssueIntermediate: %v", err)
	}
	return rootCertPEM, rootKeyPEM, interCertPEM, interKeyPEM
}

// issueCustomIntermediate issues an intermediate with an arbitrary validity
// window (the tests need expired and not-yet-valid certificates).
func issueCustomIntermediate(t *testing.T, rootCertPEM, rootKeyPEM []byte, notBefore, notAfter time.Time) (interCertPEM, interKeyPEM []byte) {
	t.Helper()
	root, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	interCertPEM, interKeyPEM, err = issueFromRoot(root, rootKey, "test intermediate", notBefore, notAfter)
	if err != nil {
		t.Fatalf("issueFromRoot: %v", err)
	}
	return interCertPEM, interKeyPEM
}

// TestGenerateRootProperties: the root is a self-signed CA with pathlen:1,
// keyCertSign|cRLSign and an SKI.
func TestGenerateRootProperties(t *testing.T) {
	certPEM, keyPEM, err := GenerateRoot("test-root", 3650)
	if err != nil {
		t.Fatalf("GenerateRoot: %v", err)
	}
	cert, err := ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatal("root is not marked as CA")
	}
	if cert.MaxPathLen != 1 || cert.MaxPathLenZero {
		t.Fatalf("pathlen = %d (zero=%v), want 1", cert.MaxPathLen, cert.MaxPathLenZero)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatalf("key usage = %d, want keyCertSign|cRLSign", cert.KeyUsage)
	}
	if len(cert.SubjectKeyId) == 0 {
		t.Fatal("SKI missing")
	}
	if cert.Subject.CommonName != "test-root" {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("self signature invalid: %v", err)
	}
	key, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("key does not match the certificate")
	}
	days := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24
	if days < 3649 || days > 3651 {
		t.Fatalf("validity = %f days, want ~3650", days)
	}
}

// TestIssueIntermediateProperties: the intermediate is a CA with pathlen:0,
// signed by the root, with SKI and AKI, and its own fresh key.
func TestIssueIntermediateProperties(t *testing.T) {
	rootCertPEM, rootKeyPEM, interCertPEM, interKeyPEM := generateHierarchy(t, 1825)
	root, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := ParseCertificatePEM(interCertPEM)
	if err != nil {
		t.Fatalf("parse intermediate: %v", err)
	}
	if !inter.IsCA || !inter.BasicConstraintsValid {
		t.Fatal("intermediate is not marked as CA")
	}
	if !inter.MaxPathLenZero || inter.MaxPathLen != 0 {
		t.Fatalf("pathlen = %d (zero=%v), want pathlen:0", inter.MaxPathLen, inter.MaxPathLenZero)
	}
	if inter.KeyUsage&x509.KeyUsageCertSign == 0 || inter.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatalf("key usage = %d, want keyCertSign|cRLSign", inter.KeyUsage)
	}
	if len(inter.SubjectKeyId) == 0 {
		t.Fatal("SKI missing")
	}
	if string(inter.AuthorityKeyId) != string(root.SubjectKeyId) {
		t.Fatal("AKI does not reference the root SKI")
	}
	if inter.Issuer.CommonName != root.Subject.CommonName {
		t.Fatalf("issuer = %q, want the root subject", inter.Issuer.CommonName)
	}
	key, err := ParsePrivateKeyPEM(interKeyPEM)
	if err != nil {
		t.Fatalf("parse intermediate key: %v", err)
	}
	if !key.PublicKey.Equal(inter.PublicKey) {
		t.Fatal("intermediate key does not match its certificate")
	}
	if key.PublicKey.Equal(&rootKey.PublicKey) {
		t.Fatal("intermediate key equals the root key")
	}
	if err := inter.CheckSignatureFrom(root); err != nil {
		t.Fatalf("the root did not sign the intermediate: %v", err)
	}
}

// TestVerifyChainOK: the happy path reports the fingerprints and a sane
// remaining lifetime without a warning.
func TestVerifyChainOK(t *testing.T) {
	rootCertPEM, _, interCertPEM, interKeyPEM := generateHierarchy(t, 1825)
	rep, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	rootFP, err := Fingerprint(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	interFP, err := Fingerprint(interCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RootFingerprint != rootFP {
		t.Fatalf("root fingerprint = %q, want %q", rep.RootFingerprint, rootFP)
	}
	if rep.IntermediateFingerprint != interFP {
		t.Fatalf("intermediate fingerprint = %q, want %q", rep.IntermediateFingerprint, interFP)
	}
	if rep.DaysLeft < 1824 || rep.DaysLeft > 1825 {
		t.Fatalf("days left = %d, want ~1825", rep.DaysLeft)
	}
	if rep.Warning != "" {
		t.Fatalf("unexpected warning: %q", rep.Warning)
	}
	if time.Until(rep.IntermediateNotAfter) <= 0 {
		t.Fatalf("intermediate not_after in the past: %v", rep.IntermediateNotAfter)
	}
}

// TestVerifyChainKeyMismatch: a foreign key for the intermediate is an
// error.
func TestVerifyChainKeyMismatch(t *testing.T) {
	rootCertPEM, _, interCertPEM, _ := generateHierarchy(t, 1825)
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreignKeyPEM, err := marshalPrivateKey(foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyChain(rootCertPEM, interCertPEM, foreignKeyPEM)
	if err == nil {
		t.Fatal("expected an error for a mismatching intermediate key")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error does not name the mismatch: %v", err)
	}
}

// TestVerifyChainExpired: an expired intermediate is an error.
func TestVerifyChainExpired(t *testing.T) {
	rootCertPEM, rootKeyPEM, _, _ := generateHierarchy(t, 1825)
	interCertPEM, interKeyPEM := issueCustomIntermediate(t, rootCertPEM, rootKeyPEM,
		now().Add(-48*time.Hour), now().Add(-24*time.Hour))
	_, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err == nil {
		t.Fatal("expected an error for an expired intermediate")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error does not say expired: %v", err)
	}
}

// TestVerifyChainNotYetValid: an intermediate with a future validity start
// is an error.
func TestVerifyChainNotYetValid(t *testing.T) {
	rootCertPEM, rootKeyPEM, _, _ := generateHierarchy(t, 1825)
	interCertPEM, interKeyPEM := issueCustomIntermediate(t, rootCertPEM, rootKeyPEM,
		now().Add(48*time.Hour), now().Add(72*time.Hour))
	_, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err == nil {
		t.Fatal("expected an error for a not-yet-valid intermediate")
	}
	if !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("error does not say not yet valid: %v", err)
	}
}

// TestVerifyChainForeignRoot: an intermediate of another root does not
// verify.
func TestVerifyChainForeignRoot(t *testing.T) {
	rootCertPEM, _, interCertPEM, interKeyPEM := generateHierarchy(t, 1825)
	otherCertPEM, _, _, _ := generateHierarchy(t, 1825)
	if _, err := VerifyChain(otherCertPEM, interCertPEM, interKeyPEM); err == nil {
		t.Fatal("expected an error for a foreign root")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM); err != nil {
		t.Fatalf("the own chain must verify: %v", err)
	}
}

// TestVerifyChainExpiredRoot: an expired root is an error as well.
func TestVerifyChainExpiredRoot(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := caTemplate("expired-root", now().Add(-48*time.Hour), now().Add(-24*time.Hour), 1, false)
	tmpl.SubjectKeyId, _ = subjectKeyId(&rootKey.PublicKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCertPEM := pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	rootKeyPEM, err := marshalPrivateKey(rootKey)
	if err != nil {
		t.Fatal(err)
	}
	// IssueIntermediate itself must not refuse a root in the past (an
	// operator may issue before activating), VerifyChain must.
	interCertPEM, interKeyPEM, err := IssueIntermediate(rootCertPEM, rootKeyPEM, "inter", 30)
	if err != nil {
		t.Fatalf("IssueIntermediate: %v", err)
	}
	_, err = VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err == nil {
		t.Fatal("expected an error for an expired root")
	}
	if !strings.Contains(err.Error(), "root") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error does not name the expired root: %v", err)
	}
}

// TestVerifyChainRootNotCA: a certificate without CA basic constraints is
// refused as a root.
func TestVerifyChainRootNotCA(t *testing.T) {
	_, _, interCertPEM, interKeyPEM := generateHierarchy(t, 1825)
	leafCertPEM, leafKeyPEM := issueLeaf(t, interCertPEM, interKeyPEM)
	if _, err := VerifyChain(leafCertPEM, interCertPEM, leafKeyPEM); err == nil {
		t.Fatal("expected an error for a non-CA root")
	} else if !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestVerifyChainIntermediateOutlivesRoot: an intermediate that expires
// after the root is an error.
func TestVerifyChainIntermediateOutlivesRoot(t *testing.T) {
	rootCertPEM, rootKeyPEM, _, _ := generateHierarchy(t, 3650)
	interCertPEM, interKeyPEM := issueCustomIntermediate(t, rootCertPEM, rootKeyPEM,
		now().Add(-time.Hour), now().AddDate(0, 0, 3650*2))
	_, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err == nil {
		t.Fatal("expected an error for an intermediate that outlives the root")
	}
	if !strings.Contains(err.Error(), "outlives") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestVerifyChainRotationWarning: fewer than 30 days produce a warning but
// no error.
func TestVerifyChainRotationWarning(t *testing.T) {
	rootCertPEM, _, interCertPEM, interKeyPEM := generateHierarchy(t, 10)
	rep, err := VerifyChain(rootCertPEM, interCertPEM, interKeyPEM)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if rep.Warning == "" {
		t.Fatal("expected a rotation warning for 10 days")
	}
	if rep.DaysLeft < 0 || rep.DaysLeft > 10 {
		t.Fatalf("days left = %d, want 0..10", rep.DaysLeft)
	}
}

// TestFingerprintFormat: "sha256:" plus 64 lowercase hex digits, equal to
// the SHA-256 over the DER (the installers compare exactly this value).
func TestFingerprintFormat(t *testing.T) {
	rootCertPEM, _, _, _ := generateHierarchy(t, 1825)
	fp, err := Fingerprint(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(fp) {
		t.Fatalf("fingerprint format wrong: %q", fp)
	}
	cert, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	if fp != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint = %q, want the SHA-256 over the DER", fp)
	}
}

// TestParsePrivateKeyRejectsWrongTypeAndSize: non-PEM input, certificates,
// RSA keys and wrong curves are refused.
func TestParsePrivateKeyRejectsWrongTypeAndSize(t *testing.T) {
	if _, err := ParsePrivateKeyPEM([]byte("not a pem at all")); err == nil {
		t.Fatal("expected an error for non-PEM input")
	}
	rootCertPEM, _, _, _ := generateHierarchy(t, 1825)
	if _, err := ParsePrivateKeyPEM(rootCertPEM); err == nil {
		t.Fatal("expected an error for a certificate passed as a key")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der})
	if _, err := ParsePrivateKeyPEM(rsaPEM); err == nil {
		t.Fatal("expected an error for an RSA key")
	} else if !strings.Contains(err.Error(), "ECDSA") {
		t.Fatalf("error does not name the key type: %v", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKCS8PrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	p384PEM := pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der})
	if _, err := ParsePrivateKeyPEM(p384PEM); err == nil {
		t.Fatal("expected an error for a P-384 key")
	} else if !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("error does not name the curve: %v", err)
	}
}

// TestParseKeyFilesRoundTrip: the file helpers read what the generators
// write, including SEC1 keys from openssl workflows.
func TestParseKeyFilesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rootCertPEM, rootKeyPEM, _, _ := generateHierarchy(t, 1825)
	certPath := filepath.Join(dir, "root.crt")
	keyPath := filepath.Join(dir, "root.key")
	if err := os.WriteFile(certPath, rootCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, rootKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificateFile(certPath)
	if err != nil {
		t.Fatalf("ParseCertificateFile: %v", err)
	}
	key, err := ParsePrivateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("ParsePrivateKeyFile: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("file helpers lost the key/certificate match")
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	if _, err := ParsePrivateKeyPEM(sec1PEM); err != nil {
		t.Fatalf("SEC1 key rejected: %v", err)
	}
}

// TestIssueIntermediateRefusals: empty CN, non-positive days, a key that
// does not match, a pathlen:0 root and broken input are refused.
func TestIssueIntermediateRefusals(t *testing.T) {
	rootCertPEM, rootKeyPEM, _, _ := generateHierarchy(t, 1825)
	if _, _, err := IssueIntermediate(rootCertPEM, rootKeyPEM, "", 30); err == nil {
		t.Fatal("expected an error for an empty CN")
	}
	if _, _, err := IssueIntermediate(rootCertPEM, rootKeyPEM, "x", 0); err == nil {
		t.Fatal("expected an error for days=0")
	}
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreignKeyPEM, err := marshalPrivateKey(foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := IssueIntermediate(rootCertPEM, foreignKeyPEM, "x", 30); err == nil {
		t.Fatal("expected an error for a foreign root key")
	} else if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error does not name the key mismatch: %v", err)
	}
	if _, _, err := IssueIntermediate([]byte("garbage"), rootKeyPEM, "x", 30); err == nil {
		t.Fatal("expected an error for a broken root certificate")
	}
	// A pathlen:0 root cannot sign an intermediate.
	p0RootCertPEM, p0RootKeyPEM := issuePathLenZeroRoot(t)
	if _, _, err := IssueIntermediate(p0RootCertPEM, p0RootKeyPEM, "x", 30); err == nil {
		t.Fatal("expected an error for a pathlen:0 root")
	} else if !strings.Contains(err.Error(), "pathlen") {
		t.Fatalf("error does not name the path length: %v", err)
	}
}

// TestGenerateRootRefusals: empty CN and non-positive days.
func TestGenerateRootRefusals(t *testing.T) {
	if _, _, err := GenerateRoot("", 30); err == nil {
		t.Fatal("expected an error for an empty CN")
	}
	if _, _, err := GenerateRoot("x", -1); err == nil {
		t.Fatal("expected an error for negative days")
	}
}

// issuePathLenZeroRoot generates a root with an explicit pathlen:0.
func issuePathLenZeroRoot(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := caTemplate("pathlen-zero-root", now().Add(-time.Hour), now().AddDate(0, 0, 365), 0, true)
	tmpl.SubjectKeyId, _ = subjectKeyId(&key.PublicKey)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	keyPEM, err = marshalPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

// issueLeaf issues a non-CA leaf (signed by the intermediate) for the
// negative tests.
func issueLeaf(t *testing.T, interCertPEM, interKeyPEM []byte) (leafCertPEM, leafKeyPEM []byte) {
	t.Helper()
	inter, err := ParseCertificatePEM(interCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	interKey, err := ParsePrivateKeyPEM(interKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: "aiploy-leaf"},
		NotBefore:    now().Add(-time.Hour),
		NotAfter:     now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCertPEM = pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	leafKeyPEM, err = marshalPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return leafCertPEM, leafKeyPEM
}
