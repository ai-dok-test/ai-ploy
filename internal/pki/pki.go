// Package pki implements the offline root CA of phase C1: a self-signed
// root (the key never touches a host) with a host-only intermediate that
// Caddy uses to issue leaf certificates.
//
// Everything is pure Go with crypto/x509 and crypto/ecdsa on P-256. PEM
// parsing rejects keys of the wrong type or curve, so an accidentally
// swapped file fails loudly instead of producing a broken hierarchy.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

const (
	certPEMType = "CERTIFICATE"
	keyPEMType  = "PRIVATE KEY" // PKCS#8 (SEC1 "EC PRIVATE KEY" is accepted when reading)

	// validityBackdate compensates for small clock differences between the
	// machine that issues and the machines that verify.
	validityBackdate = time.Hour

	// rotateWarningDays is the remaining-lifetime threshold below which
	// VerifyChain sets a rotation warning in the report.
	rotateWarningDays = 30
)

// GenerateRoot creates a self-signed root CA certificate and key.
//
// The certificate is a CA with BasicConstraints CA:TRUE, pathlen:1 (exactly
// one intermediate level below the root), KeyUsage keyCertSign|cRLSign and a
// subject key identifier. The key material must stay on the operator's
// machine — nothing here uploads, prints or stores it anywhere else.
func GenerateRoot(cn string, days int) (certPEM, keyPEM []byte, err error) {
	if cn == "" {
		return nil, nil, fmt.Errorf("pki: cn must not be empty")
	}
	if days < 1 {
		return nil, nil, fmt.Errorf("pki: days must be >= 1, got %d", days)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: generate root key: %w", err)
	}
	now := time.Now()
	tmpl := caTemplate(cn, now.Add(-validityBackdate), now.AddDate(0, 0, days), 1, false)
	ski, err := subjectKeyId(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl.SubjectKeyId = ski
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: self-sign root certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	keyPEM, err = marshalPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// IssueIntermediate creates an intermediate CA signed by the given root:
// BasicConstraints CA:TRUE, pathlen:0 (leaves only, no further CAs below),
// the same key usage as the root, an SKI and the AKI of the root.
//
// The root key must match the root certificate; a root with pathlen:0 is
// refused because such a root cannot sign an intermediate at all.
func IssueIntermediate(rootCertPEM, rootKeyPEM []byte, cn string, days int) (certPEM, keyPEM []byte, err error) {
	if cn == "" {
		return nil, nil, fmt.Errorf("pki: cn must not be empty")
	}
	if days < 1 {
		return nil, nil, fmt.Errorf("pki: days must be >= 1, got %d", days)
	}
	root, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: root certificate: %w", err)
	}
	rootKey, err := ParsePrivateKeyPEM(rootKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: root key: %w", err)
	}
	if err := checkCanSignIntermediate(root); err != nil {
		return nil, nil, err
	}
	if !rootKey.PublicKey.Equal(root.PublicKey) {
		return nil, nil, fmt.Errorf("pki: the root key does not match the root certificate")
	}
	return issueFromRoot(root, rootKey, cn, now().Add(-validityBackdate), now().AddDate(0, 0, days))
}

// issueFromRoot is the issuing path of the intermediate. The validity
// window is a parameter so that the tests can build expired and
// not-yet-valid certificates.
func issueFromRoot(root *x509.Certificate, rootKey *ecdsa.PrivateKey, cn string, notBefore, notAfter time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: generate intermediate key: %w", err)
	}
	tmpl := caTemplate(cn, notBefore, notAfter, 0, true)
	ski, err := subjectKeyId(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl.SubjectKeyId = ski
	tmpl.AuthorityKeyId = root.SubjectKeyId
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: sign intermediate certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	keyPEM, err := marshalPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// now is a variable so that nothing else in the package needs to fake time.
var now = time.Now

// caTemplate builds the certificate template of a CA certificate.
func caTemplate(cn string, notBefore, notAfter time.Time, maxPathLen int, maxPathLenZero bool) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"ai-ploy"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		// BasicConstraints CA:TRUE with the path length: the root allows
		// exactly one intermediate level, the intermediate allows none.
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLenZero,
	}
}

// checkCanSignIntermediate verifies that the certificate may act as the
// parent of an intermediate (a CA whose path length allows one more level).
func checkCanSignIntermediate(parent *x509.Certificate) error {
	if !parent.IsCA || !parent.BasicConstraintsValid {
		return fmt.Errorf("pki: the root certificate is not a CA (BasicConstraints CA:TRUE missing)")
	}
	if parent.MaxPathLenZero || parent.MaxPathLen == 0 {
		return fmt.Errorf("pki: the root certificate cannot sign an intermediate (pathlen:0)")
	}
	return nil
}

// subjectKeyId computes the subject key identifier (SHA-1 over the DER of
// the public key, the common RFC 5280 variant).
func subjectKeyId(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal public key: %w", err)
	}
	sum := sha1.Sum(der)
	return sum[:], nil
}

// randomSerial returns a positive 128-bit serial number.
func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		// crypto/rand only fails on a broken system RNG; a time-based
		// serial keeps the tool working instead of panicking.
		return big.NewInt(now().UnixNano())
	}
	return n
}

// marshalPrivateKey encodes an ECDSA key as PKCS#8 PEM ("PRIVATE KEY").
func marshalPrivateKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: keyPEMType, Bytes: der}), nil
}

// --- Parsing ---

// ParseCertificatePEM parses the first CERTIFICATE block of a PEM document.
func ParseCertificatePEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != certPEMType {
		return nil, fmt.Errorf("pki: no %s PEM block found", certPEMType)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse certificate: %w", err)
	}
	return cert, nil
}

// ParseCertificateFile reads and parses a certificate PEM file.
func ParseCertificateFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki: read %s: %w", path, err)
	}
	cert, err := ParseCertificatePEM(data)
	if err != nil {
		return nil, fmt.Errorf("pki: %s: %w", path, err)
	}
	return cert, nil
}

// ParsePrivateKeyPEM parses a private key (PKCS#8 or SEC1) and rejects
// everything that is not an ECDSA P-256 key: the offline CA is generated
// with this package, so anything else is a swapped or foreign file.
func ParsePrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("pki: no private key PEM block found")
	}
	var key crypto.PrivateKey
	var err error
	switch block.Type {
	case keyPEMType:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("pki: unsupported PEM block %q (want a private key)", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("pki: parse private key: %w", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("pki: key is %T, want an ECDSA private key", key)
	}
	if ec.Curve.Params().Name != elliptic.P256().Params().Name {
		return nil, fmt.Errorf("pki: key is on curve %s, want P-256", ec.Curve.Params().Name)
	}
	return ec, nil
}

// ParsePrivateKeyFile reads and parses a private key PEM file.
func ParsePrivateKeyFile(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki: read %s: %w", path, err)
	}
	key, err := ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("pki: %s: %w", path, err)
	}
	return key, nil
}

// --- Fingerprints ---

// Fingerprint returns the SHA-256 fingerprint of a certificate in the
// format the installers use: "sha256:<lowercase hex without colons>".
func Fingerprint(certPEM []byte) (string, error) {
	cert, err := ParseCertificatePEM(certPEM)
	if err != nil {
		return "", err
	}
	return "sha256:" + FingerprintCert(cert), nil
}

// FingerprintCert returns the bare SHA-256 of the certificate: lowercase hex
// without prefix or colons. This is exactly the value Caddy stamps into
// X-Aiploy-Client-Fingerprint ({http.request.tls.client.fingerprint}, S-M-e)
// and the form stored in client_certs.
func FingerprintCert(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// NormalizeFingerprint strips an optional "sha256:" prefix and any colons
// (openssl prints colon-separated), and lowercases, so a stored fingerprint
// always compares equal to the bare-hex Caddy output — and a
// "sha256:"-prefixed or openssl-style value from a manual check still
// matches.
func NormalizeFingerprint(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

// --- Verification ---

// Report carries the result of a successful VerifyChain call.
type Report struct {
	RootFingerprint         string
	IntermediateFingerprint string
	IntermediateNotAfter    time.Time
	// DaysLeft is the remaining lifetime of the intermediate in whole days
	// (0 means less than a day).
	DaysLeft int
	// Warning is set when fewer than 30 days remain.
	Warning string
}

// VerifyChain checks the offline CA hierarchy: the root must be a CA, the
// intermediate must verify against the root (x509 path validation with the
// root as the only trust anchor), the intermediate's public key must match
// its private key, and the validity windows must be sane. An expired or
// not-yet-valid certificate is an error, an intermediate that outlives its
// root as well.
//
// The report carries the fingerprints and the remaining lifetime of the
// intermediate (with a rotation warning below 30 days).
func VerifyChain(rootCertPEM, interCertPEM, interKeyPEM []byte) (Report, error) {
	var rep Report
	root, err := ParseCertificatePEM(rootCertPEM)
	if err != nil {
		return rep, fmt.Errorf("pki: root certificate: %w", err)
	}
	inter, err := ParseCertificatePEM(interCertPEM)
	if err != nil {
		return rep, fmt.Errorf("pki: intermediate certificate: %w", err)
	}
	interKey, err := ParsePrivateKeyPEM(interKeyPEM)
	if err != nil {
		return rep, fmt.Errorf("pki: intermediate key: %w", err)
	}
	if !root.IsCA || !root.BasicConstraintsValid {
		return rep, fmt.Errorf("pki: the root certificate is not a CA (BasicConstraints CA:TRUE missing)")
	}
	if err := checkValidityWindow(root, "root"); err != nil {
		return rep, err
	}
	if err := checkValidityWindow(inter, "intermediate"); err != nil {
		return rep, err
	}
	if inter.NotAfter.After(root.NotAfter) {
		return rep, fmt.Errorf(
			"pki: the intermediate outlives the root (intermediate expires %s, root expires %s)",
			inter.NotAfter.UTC().Format(time.RFC3339), root.NotAfter.UTC().Format(time.RFC3339))
	}
	interPub, ok := inter.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return rep, fmt.Errorf("pki: the intermediate certificate has no ECDSA public key")
	}
	if !interPub.Equal(&interKey.PublicKey) {
		return rep, fmt.Errorf("pki: the intermediate private key does not match its certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := inter.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return rep, fmt.Errorf("pki: the intermediate does not verify against the root: %w", err)
	}
	rep.RootFingerprint = "sha256:" + FingerprintCert(root)
	rep.IntermediateFingerprint = "sha256:" + FingerprintCert(inter)
	rep.IntermediateNotAfter = inter.NotAfter
	rep.DaysLeft = DaysLeft(inter)
	if rep.DaysLeft < rotateWarningDays {
		rep.Warning = fmt.Sprintf(
			"the intermediate expires in %d day(s) (%s), rotate it soon",
			rep.DaysLeft, inter.NotAfter.UTC().Format(time.RFC3339))
	}
	return rep, nil
}

// checkValidityWindow reports an expired or not-yet-valid certificate with
// a precise message.
func checkValidityWindow(cert *x509.Certificate, what string) error {
	t := now()
	if t.Before(cert.NotBefore) {
		return fmt.Errorf("pki: the %s certificate is not yet valid (valid from %s)",
			what, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if t.After(cert.NotAfter) {
		return fmt.Errorf("pki: the %s certificate expired on %s",
			what, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// DaysLeft returns the remaining lifetime of a certificate in whole days.
func DaysLeft(cert *x509.Certificate) int {
	return int(time.Until(cert.NotAfter).Hours() / 24)
}
