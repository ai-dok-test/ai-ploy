package main

// `aiploy mtls export-p12` — the browser bundle of the client certificate
// (spec 07 §7.2, public operation with a browser certificate).
//
// `aiploy mtls enroll` writes key and certificate as PEM files; browsers
// and the system key stores of Apple and Windows take a client certificate
// only as PKCS#12. The bundle is built with the openssl of the operator's
// machine, in the oldest still supported encryption (PBE-SHA1-3DES with a
// SHA-1 MAC): OpenSSL 3 encrypts PKCS#12 with AES-256/PBKDF2 by default,
// which the importers of iOS, iPadOS, older macOS and older Windows refuse
// ("Ungültiges Profil", or a wrong-password message) — reported by the
// operator on 2026-12-23. The bundle is a transport file protected by a
// password and is deleted after the import; the weaker PBE is acceptable
// for that (the certificate itself is unaffected).

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// p12Args holds the arguments of `aiploy mtls export-p12`.
type p12Args struct {
	CertFile     string
	KeyFile      string
	OutFile      string
	Name         string
	PasswordFile string
}

// parseP12Args parses the arguments; the configuration supplies the
// certificate pair when --cert/--key are not given.
func parseP12Args(args []string, cfg ClientConfig) (p12Args, error) {
	var a p12Args
	fs := flag.NewFlagSet("mtls export-p12", flag.ContinueOnError)
	fs.StringVar(&a.CertFile, "cert", cfg.ClientCert, "client certificate (PEM; default: the configured client_cert)")
	fs.StringVar(&a.KeyFile, "key", cfg.ClientKey, "client key (PEM; default: the configured client_key)")
	fs.StringVar(&a.OutFile, "out", "dashboard.p12", "output file (PKCS#12)")
	fs.StringVar(&a.Name, "name", "ai-ploy dashboard", "name of the certificate in the key store")
	fs.StringVar(&a.PasswordFile, "password-file", "", "file with the import password (mode 0600 or stricter; required)")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	if fs.NArg() > 0 {
		return a, fmt.Errorf("unknown argument %q", fs.Arg(0))
	}
	if a.CertFile == "" || a.KeyFile == "" {
		return a, fmt.Errorf("no client certificate configured — enroll one (aiploy mtls enroll) or pass --cert and --key")
	}
	if a.PasswordFile == "" {
		return a, fmt.Errorf("--password-file is required (the bundle must carry an import password; iOS and Windows refuse one without)")
	}
	return a, nil
}

// exportPKCS12 builds the PKCS#12 bundle. The password never appears in an
// argument (it reaches openssl over a 0600 temporary file), an existing
// output file is never overwritten, and the bundle is written 0600.
func exportPKCS12(a p12Args) error {
	password, err := readPasswordFile(a.PasswordFile)
	if err != nil {
		return err
	}
	if _, err := os.Stat(a.OutFile); err == nil {
		return fmt.Errorf("%s exists — remove it first or choose another --out", a.OutFile)
	} else if !os.IsNotExist(err) {
		return err
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		return fmt.Errorf("openssl is needed to build the bundle (package openssl on your machine)")
	}
	// The password goes to openssl through a file only the operator can
	// read; argv and the environment never carry it.
	tmpDir := os.TempDir()
	pwFile, err := os.CreateTemp(tmpDir, "aiploy-p12-pass-")
	if err != nil {
		return err
	}
	pwPath := pwFile.Name()
	defer os.Remove(pwPath)
	if err := pwFile.Chmod(0o600); err != nil {
		pwFile.Close()
		return err
	}
	if _, err := pwFile.WriteString(password); err != nil {
		pwFile.Close()
		return err
	}
	if err := pwFile.Close(); err != nil {
		return err
	}
	outTmp := a.OutFile + fmt.Sprintf(".tmp-%d", os.Getpid())
	defer os.Remove(outTmp)
	cmd := exec.Command(openssl, "pkcs12", "-export",
		"-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1",
		"-inkey", a.KeyFile, "-in", a.CertFile, "-name", a.Name,
		"-out", outTmp, "-passout", "file:"+pwPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("openssl pkcs12: %v: %s", err, msg)
	}
	if err := os.Chmod(outTmp, 0o600); err != nil {
		return err
	}
	return os.Rename(outTmp, a.OutFile)
}

// readPasswordFile reads the first line of a password file that only the
// owner may read (mode 0600 or stricter); an empty password is refused
// (the importers of iOS and Windows do not accept a bundle without one).
func readPasswordFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("password file: %w", err)
	}
	if info.Mode().IsDir() || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("password file %s must have mode 0600 or stricter", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("password file %s is empty", path)
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		return "", fmt.Errorf("the import password must not be empty (iOS and Windows refuse a bundle without one)")
	}
	return password, nil
}

// mtlsExportP12 is the CLI entry point.
func mtlsExportP12(args []string) int {
	cfg, err := loadConfigLenient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 2
	}
	a, err := parseP12Args(args, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Usage: aiploy mtls export-p12 [--cert F] [--key F] [--out dashboard.p12] [--name N] --password-file F")
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 2
	}
	if err := exportPKCS12(a); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		return 1
	}
	out, _ := filepath.Abs(a.OutFile)
	fmt.Printf("PKCS#12 bundle written: %s\n", out)
	fmt.Println("import it in the browser or the system key store (certificates → personal), then delete the file:")
	fmt.Println("  macOS/iOS/iPadOS: open the file, then Settings → Profile Downloaded → Install")
	fmt.Println("  Windows: double click → install in the personal certificate store; Chrome and Edge use it")
	fmt.Println("  Firefox: Settings → Privacy & Security → Certificates → View Certificates → Import")
	fmt.Println("  Linux/Chrome: Settings → Privacy and security → Security → Manage certificates → Import")
	return 0
}
