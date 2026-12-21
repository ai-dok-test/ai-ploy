package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"aiploy/internal/pki"
)

// The offline root CA tooling (`aiploy ca ...`, phase C1): the operator
// generates the root offline, issues a host-only intermediate and verifies
// the hierarchy before it is installed on a host. Everything runs on local
// files and needs no API configuration — main() dispatches `ca` before the
// HTTP client is built.
func runCA(args []string) int {
	if len(args) == 0 {
		caUsage()
		return 2
	}
	switch args[0] {
	case "init-root":
		return caInitRoot(args[1:])
	case "issue-intermediate":
		return caIssueIntermediate(args[1:])
	case "verify":
		return caVerify(args[1:])
	case "fingerprint":
		return caFingerprint(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "fehler: unknown ca command %q\n", args[0])
		caUsage()
		return 2
	}
}

func caUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  aiploy ca init-root --out DIR [--cn "ai-ploy Root CA"] [--days 3650] [--force]
  aiploy ca issue-intermediate --root-cert F --root-key F --out DIR [--cn "ai-ploy Intermediate CA"] [--days 1825] [--force]
  aiploy ca verify --root-cert F --intermediate-cert F --intermediate-key F
  aiploy ca fingerprint --cert F`)
}

// writePEM writes a PEM file unless it exists and --force was not given.
func writePEM(path string, data []byte, mode os.FileMode, force bool) error {
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%s already exists (use --force to overwrite)", path)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	// An existing file keeps its old mode on write; enforce the requested one.
	return os.Chmod(path, mode)
}

func caInitRoot(args []string) int {
	fs := flag.NewFlagSet("ca init-root", flag.ContinueOnError)
	out := fs.String("out", "", "output directory (required)")
	cn := fs.String("cn", "ai-ploy Root CA", "common name of the root")
	days := fs.Int("days", 3650, "validity in days")
	force := fs.Bool("force", false, "overwrite existing files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "fehler: --out is required")
		return 2
	}
	certPEM, keyPEM, err := pki.GenerateRoot(*cn, *days)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	certPath := filepath.Join(*out, "root.crt")
	keyPath := filepath.Join(*out, "root.key")
	if err := writePEM(certPath, certPEM, 0o644, *force); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	if err := writePEM(keyPath, keyPEM, 0o600, *force); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fp, err := pki.Fingerprint(certPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fmt.Printf("root certificate: %s\nroot key:         %s\nroot fingerprint: %s\n", certPath, keyPath, fp)
	return 0
}

func caIssueIntermediate(args []string) int {
	fs := flag.NewFlagSet("ca issue-intermediate", flag.ContinueOnError)
	rootCert := fs.String("root-cert", "", "root certificate PEM (required)")
	rootKey := fs.String("root-key", "", "root key PEM (required, stays on this machine)")
	out := fs.String("out", "", "output directory (required)")
	cn := fs.String("cn", "ai-ploy Intermediate CA", "common name of the intermediate")
	days := fs.Int("days", 1825, "validity in days")
	force := fs.Bool("force", false, "overwrite existing files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *rootCert == "" || *rootKey == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "fehler: --root-cert, --root-key and --out are required")
		return 2
	}
	certPEM, err := os.ReadFile(*rootCert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	keyPEM, err := os.ReadFile(*rootKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	interCertPEM, interKeyPEM, err := pki.IssueIntermediate(certPEM, keyPEM, *cn, *days)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	certPath := filepath.Join(*out, "intermediate.crt")
	keyPath := filepath.Join(*out, "intermediate.key")
	if err := writePEM(certPath, interCertPEM, 0o644, *force); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	if err := writePEM(keyPath, interKeyPEM, 0o600, *force); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	interFP, err := pki.Fingerprint(interCertPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	rootFP, err := pki.Fingerprint(certPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fmt.Printf("intermediate certificate: %s\nintermediate key:         %s\nintermediate fingerprint: %s\nroot fingerprint:         %s\n",
		certPath, keyPath, interFP, rootFP)
	return 0
}

func caVerify(args []string) int {
	fs := flag.NewFlagSet("ca verify", flag.ContinueOnError)
	rootCert := fs.String("root-cert", "", "root certificate PEM (required)")
	interCert := fs.String("intermediate-cert", "", "intermediate certificate PEM (required)")
	interKey := fs.String("intermediate-key", "", "intermediate key PEM (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *rootCert == "" || *interCert == "" || *interKey == "" {
		fmt.Fprintln(os.Stderr, "fehler: --root-cert, --intermediate-cert and --intermediate-key are required")
		return 2
	}
	rootPEM, err := os.ReadFile(*rootCert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	interPEM, err := os.ReadFile(*interCert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	keyPEM, err := os.ReadFile(*interKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	rep, err := pki.VerifyChain(rootPEM, interPEM, keyPEM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fmt.Printf("root fingerprint:         %s\nintermediate fingerprint: %s\nvalid until:              %s (%d day(s) left)\n",
		rep.RootFingerprint, rep.IntermediateFingerprint, rep.IntermediateNotAfter.UTC().Format("2006-01-02 15:04:05 MST"), rep.DaysLeft)
	if rep.Warning != "" {
		fmt.Printf("warning: %s\n", rep.Warning)
	}
	return 0
}

func caFingerprint(args []string) int {
	fs := flag.NewFlagSet("ca fingerprint", flag.ContinueOnError)
	cert := fs.String("cert", "", "certificate PEM (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cert == "" {
		fmt.Fprintln(os.Stderr, "fehler: --cert is required")
		return 2
	}
	data, err := os.ReadFile(*cert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fp, err := pki.Fingerprint(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	fmt.Println(fp)
	return 0
}
