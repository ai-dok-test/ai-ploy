package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The client CA of the mTLS second factor (phase C2): a self-signed CA with
// pathlen:0 that issues only client certificates. It is deliberately not
// chained to the server CA, so a client certificate can never be used as a
// server certificate.
const (
	ClientCACertFile = "client-ca.crt"
	ClientCAKeyFile  = "client-ca.key"
	ClientCACN       = "ai-ploy Client CA"
	ClientCADays     = 3650 // ten years

	csrPEMType = "CERTIFICATE REQUEST"
)

// VerifyClientCA checks that a complete, matching client CA pair exists in
// pkiDir. Unlike EnsureClientCA it never creates anything — aiployd uses it
// when the database already holds client certificates (creating a new CA
// there would silently invalidate them).
func VerifyClientCA(pkiDir string) error {
	if pkiDir == "" {
		return fmt.Errorf("pki: pki_dir is not set")
	}
	certPath := filepath.Join(pkiDir, ClientCACertFile)
	keyPath := filepath.Join(pkiDir, ClientCAKeyFile)
	if _, err := os.Stat(certPath); err != nil {
		return fmt.Errorf("%s is missing: %w", certPath, err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		return fmt.Errorf("%s is missing: %w", keyPath, err)
	}
	return verifyClientCAPair(pkiDir)
}

// EnsureClientCA creates the client CA in pkiDir if it does not exist:
// client-ca.crt 0644, client-ca.key 0600, directory 0755.
//
// The creation is atomic (temp file + rename) and idempotent under
// concurrent starts: the check-and-create runs under an exclusive flock on
// <pkiDir>/.client-ca.lock, which the kernel releases automatically when a
// process dies. An existing certificate without its key (or vice versa) is
// an error — the CA is never silently replaced.
func EnsureClientCA(pkiDir string) error {
	if pkiDir == "" {
		return fmt.Errorf("pki: pki_dir is not set")
	}
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		return fmt.Errorf("pki: create %s: %w", pkiDir, err)
	}
	// MkdirAll applies the umask: a restrictive umask would leave the
	// directory at 0700 and the caddy user could not read client-ca.crt —
	// with mTLS enabled that turns into a fatal start ("host without an
	// API"). The mode of the directory (and of both files below) is forced
	// explicitly, regardless of the umask.
	if err := os.Chmod(pkiDir, 0o755); err != nil {
		return fmt.Errorf("pki: chmod %s: %w", pkiDir, err)
	}
	lock, err := os.OpenFile(filepath.Join(pkiDir, ".client-ca.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("pki: open client CA lock: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("pki: lock client CA: %w", err)
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()

	certPath := filepath.Join(pkiDir, ClientCACertFile)
	keyPath := filepath.Join(pkiDir, ClientCAKeyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		// Already there (restart or a concurrent start won the race).
		return verifyClientCAPair(pkiDir)
	case certErr == nil && keyErr != nil:
		return fmt.Errorf("pki: %s exists but %s is missing: restore the key or remove the certificate", certPath, keyPath)
	case certErr != nil && keyErr == nil:
		return fmt.Errorf("pki: %s exists but %s is missing: remove the key to recreate the client CA", keyPath, certPath)
	}
	certPEM, keyPEM, err := GenerateSelfSignedCA(ClientCACN, ClientCADays)
	if err != nil {
		return err
	}
	// The key first: a visible certificate without its key must never exist.
	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	return nil
}

// verifyClientCAPair checks that an existing client CA certificate matches
// its key (a mismatch makes every issued client certificate unusable).
func verifyClientCAPair(pkiDir string) error {
	cert, err := ParseCertificateFile(filepath.Join(pkiDir, ClientCACertFile))
	if err != nil {
		return err
	}
	key, err := ParsePrivateKeyFile(filepath.Join(pkiDir, ClientCAKeyFile))
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return fmt.Errorf("pki: %s and %s do not match: remove both to recreate the client CA",
			filepath.Join(pkiDir, ClientCACertFile), filepath.Join(pkiDir, ClientCAKeyFile))
	}
	return nil
}

// atomicWriteFile writes a file atomically (temp file in the same directory
// + rename) with the requested mode.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + fmt.Sprintf(".tmp-%d", os.Getpid())
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("pki: write %s: %w", tmp, err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("pki: publish %s: %w", path, err)
	}
	return nil
}

// GenerateSelfSignedCA creates a self-signed CA with pathlen:0 (it may only
// issue leaf certificates — exactly what the client CA needs).
func GenerateSelfSignedCA(cn string, days int) (certPEM, keyPEM []byte, err error) {
	if cn == "" {
		return nil, nil, fmt.Errorf("pki: cn must not be empty")
	}
	if days < 1 {
		return nil, nil, fmt.Errorf("pki: days must be >= 1, got %d", days)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: generate CA key: %w", err)
	}
	t := now()
	tmpl := caTemplate(cn, t.Add(-validityBackdate), t.AddDate(0, 0, days), 0, true)
	ski, err := subjectKeyId(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl.SubjectKeyId = ski
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: self-sign CA certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der})
	keyPEM, err = marshalPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// ParseCSRPEM parses a CSR PEM document.
func ParseCSRPEM(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != csrPEMType {
		return nil, fmt.Errorf("pki: no %s PEM block found", csrPEMType)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CSR: %w", err)
	}
	return csr, nil
}

// ValidateClientCSR checks proof of possession (the CSR signature) and the
// key rules: ECDSA P-256/P-384 or RSA >= 2048. The subject, the SANs and all
// extensions of the CSR are ignored by the issuer — they carry no trust.
func ValidateClientCSR(csr *x509.CertificateRequest) error {
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("pki: CSR signature is invalid: %w", err)
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		name := pub.Curve.Params().Name
		if name != elliptic.P256().Params().Name && name != elliptic.P384().Params().Name {
			return fmt.Errorf("pki: CSR key is ECDSA %s, want P-256 or P-384", name)
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return fmt.Errorf("pki: CSR RSA key is %d bits, want >= 2048", pub.N.BitLen())
		}
	default:
		return fmt.Errorf("pki: CSR key is %T, want ECDSA P-256/P-384 or RSA >= 2048", csr.PublicKey)
	}
	return nil
}

// IssueClientCertificate signs a client certificate from a CSR: the subject,
// SANs and extensions of the CSR are ignored, the certificate carries
// CN=aiploy-<token id>, BasicConstraints CA:FALSE, KeyUsage digitalSignature
// and EKU clientAuth only — never keyCertSign, so one enrollment can mint
// exactly one client certificate and no further CAs.
func IssueClientCertificate(caCertPEM, caKeyPEM []byte, csr *x509.CertificateRequest, tokenID string, ttl time.Duration) (cert *x509.Certificate, certPEM []byte, err error) {
	if tokenID == "" {
		return nil, nil, fmt.Errorf("pki: token id is required")
	}
	if ttl <= 0 {
		return nil, nil, fmt.Errorf("pki: ttl must be positive, got %v", ttl)
	}
	if err := ValidateClientCSR(csr); err != nil {
		return nil, nil, err
	}
	ca, err := ParseCertificatePEM(caCertPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: client CA certificate: %w", err)
	}
	caKey, err := ParsePrivateKeyPEM(caKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: client CA key: %w", err)
	}
	if !ca.IsCA || !ca.BasicConstraintsValid {
		return nil, nil, fmt.Errorf("pki: the client CA certificate is not a CA")
	}
	if !caKey.PublicKey.Equal(ca.PublicKey) {
		return nil, nil, fmt.Errorf("pki: the client CA key does not match the client CA certificate")
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: "aiploy-" + tokenID, Organization: []string{"ai-ploy"}},
		NotBefore:    now().Add(-validityBackdate),
		NotAfter:     now().Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		// CA:FALSE, explicit: the CSR cannot smuggle in CA capabilities.
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        ca.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: sign client certificate: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: re-parse client certificate: %w", err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: certPEMType, Bytes: der}), nil
}

// SerialHex returns the certificate serial in lowercase hex without leading
// zeros — the format stored in client_certs. The Caddy placeholder delivers
// the serial in decimal; the API converts it with big.Int.
func SerialHex(cert *x509.Certificate) string {
	return cert.SerialNumber.Text(16)
}

// NewCSRPEM builds a CSR for a client key. The subject is a placeholder: the
// server ignores it and stamps CN=aiploy-<token id>.
func NewCSRPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "aiploy-client"},
	}, key)
	if err != nil {
		return nil, fmt.Errorf("pki: create CSR: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: csr}), nil
}
