package pki

// PKCS#12 for the browser (operator requirement of 2026-12-23): browsers and
// the system key stores of Apple and Windows import a client certificate
// only as a PKCS#12 bundle (key + certificate). The platform therefore
// builds the bundle on the host, in the encryption the importers of iOS,
// iPadOS, older macOS and older Windows accept.
//
// OpenSSL 3 encrypts PKCS#12 with AES-256/PBKDF2 by default, which those
// importers refuse ("Ungültiges Profil", or a wrong-password message) — the
// same bug the operator reported for `aiploy mtls export-p12`. The bundle is
// a transport file protected by a password and is deleted after the import;
// the older PBE-SHA1-3DES with a SHA-1 MAC is acceptable for that (the
// certificate itself is unaffected).

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// opensslBinary is looked up at every call (a variable so that a test can
// simulate a host without openssl).
var opensslBinary = "openssl"

// PKCS12 builds a PKCS#12 bundle from a PEM key and a PEM certificate with
// the host's openssl, in the algorithms Apple and Windows accept:
// PBE-SHA1-3DES for key and certificates, SHA-1 MAC.
//
// The key and the password exist only in 0600 temporary files inside a
// private 0700 temporary directory that is removed afterwards; the password
// never appears in argv or the environment. The bundle is returned in
// memory — nothing is written to disk. An empty password is refused (the
// importers of iOS and Windows reject a bundle without one). Errors say
// that openssl is required.
func PKCS12(keyPEM, certPEM []byte, password, name string) ([]byte, error) {
	if len(keyPEM) == 0 {
		return nil, fmt.Errorf("pki: the private key is missing")
	}
	if len(certPEM) == 0 {
		return nil, fmt.Errorf("pki: the certificate is missing")
	}
	if password == "" {
		return nil, fmt.Errorf("pki: the import password must not be empty (iOS and Windows refuse a bundle without one)")
	}
	openssl, err := exec.LookPath(opensslBinary)
	if err != nil {
		return nil, fmt.Errorf("pki: openssl is required to build the PKCS#12 bundle (install the openssl package on the host): %w", err)
	}
	// Private temporary directory: the key and the password live in 0600
	// files inside it and everything is removed afterwards.
	tmpDir, err := os.MkdirTemp("", "aiploy-p12-")
	if err != nil {
		return nil, fmt.Errorf("pki: create temporary directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	keyPath := filepath.Join(tmpDir, "key.pem")
	certPath := filepath.Join(tmpDir, "cert.pem")
	pwPath := filepath.Join(tmpDir, "pass")
	for _, f := range []struct {
		path string
		data []byte
	}{
		{keyPath, keyPEM},
		{certPath, certPEM},
		{pwPath, []byte(password)},
	} {
		if err := os.WriteFile(f.path, f.data, 0o600); err != nil {
			return nil, fmt.Errorf("pki: write temporary file: %w", err)
		}
		if err := os.Chmod(f.path, 0o600); err != nil {
			return nil, err
		}
	}
	// The password reaches openssl only through the 0600 file (-passout
	// file:…); argv and the environment never carry it. Without -out the
	// bundle goes to stdout and stays in memory.
	var out, stderr bytes.Buffer
	cmd := exec.Command(openssl, "pkcs12", "-export",
		"-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1",
		"-name", name, "-inkey", keyPath, "-in", certPath,
		"-passout", "file:"+pwPath)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("pki: openssl pkcs12 failed (openssl is required): %s", msg)
	}
	if out.Len() == 0 {
		return nil, fmt.Errorf("pki: openssl produced an empty PKCS#12 bundle")
	}
	return out.Bytes(), nil
}
