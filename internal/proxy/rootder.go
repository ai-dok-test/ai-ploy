package proxy

// The platform root in DER form (phase D, operator report of 2026-12-23).
//
// ca.<domain>/root.crt serves the root as PEM — the form the agent
// installer, the attach flow and the aiploy client parse. Browsers and the
// system key stores of iOS, iPadOS, Android and Windows want the DER form
// for installing a root: a PEM file named .crt is refused there with
// "ungültiges Profil" or an invalid-format message. The same root is
// therefore also served as /root.cer (DER), generated from root.crt before
// every proxy render so that a lazily created or rotated root is picked up.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// RootDERName is the file name of the DER copy next to root.crt.
const RootDERName = "root.cer"

// EnsureRootDER writes <caDir>/root.cer (DER, 0644 — the caddy user reads
// it) from <caDir>/root.crt when it is missing or differs from the PEM. A
// missing root.crt is not an error here: in the managed CA mode Caddy
// creates it lazily, and the next render retries.
func EnsureRootDER(caDir string) error {
	pemPath := filepath.Join(caDir, "root.crt")
	derPath := filepath.Join(caDir, RootDERName)
	data, err := os.ReadFile(pemPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("%s is not a PEM certificate", pemPath)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("%s: %w", pemPath, err)
	}
	if existing, err := os.ReadFile(derPath); err == nil && string(existing) == string(block.Bytes) {
		return nil
	}
	tmp := derPath + fmt.Sprintf(".tmp-%d", os.Getpid())
	if err := os.WriteFile(tmp, block.Bytes, 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, derPath)
}
