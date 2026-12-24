package main

// The mTLS client side (phase C2): renewal before a request when less than a
// third of the certificate lifetime remains, enrollment with a locally
// generated key, and the operator subcommands for enrollment tokens and
// certificate administration. The mechanics (pinned-root transport, renewal
// with the cross-process lock, enrollment call, atomic writes) live in
// internal/client since phase D — the dashboard reuses them for attached
// hosts; this file keeps the CLI surface and its messages.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aiploy/internal/client"
)

// maybeRenew renews the client certificate before a request when less than
// a third of its lifetime remains (the file-based variant of
// internal/client).
func (c *Client) maybeRenew() error { return c.RenewIfNeeded() }

// runMTLS dispatches `aiploy mtls ...`. It exits with 0/1/2 (like runCA).
func runMTLS(args []string) int {
	if len(args) == 0 {
		mtlsUsage()
		return 2
	}
	switch args[0] {
	case "enroll":
		return mtlsEnroll(args[1:])
	case "enroll-token":
		return mtlsEnrollToken(args[1:])
	case "list":
		return mtlsList(args[1:])
	case "revoke":
		return mtlsRevoke(args[1:])
	// Phase E: export-p12 is gone — the dashboard sign-in is password + TOTP.
	default:
		fmt.Fprintf(os.Stderr, "fehler: unknown mtls command %q\n", args[0])
		mtlsUsage()
		return 2
	}
}

func mtlsUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  aiploy mtls enroll --enroll-token-file F [--label L] [--enroll-url URL]
  aiploy mtls enroll-token --token-id tok_x [--label L] [--ttl-minutes N]
  aiploy mtls list
  aiploy mtls revoke <serial>`)
}

// mtlsEnroll generates a key locally (inside client.Enroll — the key never
// leaves the machine, only its CSR does), posts the CSR to the enroll URL
// (with the configured CA file as the pinned trust anchor and without a
// client certificate) and stores client.key 0600 and client.crt 0644 next
// to the config. The response carries the client CA certificate, which is
// stored as well.
func mtlsEnroll(args []string) int {
	fs := flag.NewFlagSet("mtls enroll", flag.ContinueOnError)
	tokenFile := fs.String("enroll-token-file", "", "file with the enrollment token (required unless AIPLOY_ENROLL_TOKEN is set)")
	label := fs.String("label", "", "label for the certificate")
	enrollURL := fs.String("enroll-url", "", "enrollment URL (overrides the config)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var token string
	if *tokenFile != "" {
		secret, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fehler: enrollment token file: %v\n", err)
			return 1
		}
		token = strings.TrimSpace(string(secret))
		if token == "" {
			fmt.Fprintln(os.Stderr, "fehler: the enrollment token file is empty")
			return 1
		}
	} else if env := strings.TrimSpace(os.Getenv("AIPLOY_ENROLL_TOKEN")); env != "" {
		// Phase E: the agent installer's setup file / environment carries
		// the enrollment token without another file on argv or disk.
		token = env
	} else {
		fmt.Fprintln(os.Stderr, "fehler: --enroll-token-file is required (or AIPLOY_ENROLL_TOKEN)")
		return 2
	}
	cfg, err := loadConfigLenient()
	if err != nil {
		// A broken configuration file is a warning here: the enrollment
		// works on the environment configuration (the enrollment URL) and
		// must not be blocked by it. The error is named, never hidden.
		var cerr *configError
		if errors.As(err, &cerr) {
			fmt.Fprintf(os.Stderr, "warn: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
			return 2
		}
	}
	url := *enrollURL
	if url == "" {
		url = cfg.EnrollURL
	}
	if url == "" {
		fmt.Fprintln(os.Stderr, "fehler: no enrollment URL configured (--enroll-url or enroll_url in the config)")
		return 2
	}
	var rootPEM []byte
	if cfg.CAFile != "" {
		if rootPEM, err = os.ReadFile(cfg.CAFile); err != nil {
			fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
			return 1
		}
	}
	res, err := client.Enroll(url, token, *label, rootPEM)
	if err != nil {
		var rerr *client.Error
		var terr *client.TransportError
		switch {
		case errors.As(err, &rerr):
			msg := enrollmentRefusalMessageFor(rerr.Status, rerr.Code)
			if msg == "" {
				msg = fmt.Sprintf("enrollment failed: HTTP %d: %s", rerr.Status, rerr.Code)
			}
			fmt.Fprintln(os.Stderr, "fehler: "+msg)
		case errors.As(err, &terr):
			fmt.Fprintf(os.Stderr, "fehler: the enrollment host is unreachable (%s): %v\n", url, terr.Err)
		default:
			fmt.Fprintf(os.Stderr, "fehler: %v\n", err)
		}
		return 1
	}
	base := strings.TrimSuffix(configPath(), filepath.Ext(configPath()))
	keyPath := base + ".key"
	certPath := base + ".crt"
	// The key and the certificate belong together: they are written as one
	// pair (both temporary files first, then both renames) — a crash in
	// between cannot leave a new key next to an old certificate. The
	// previous pair stays as a backup (<file>.bak) and repairs such a
	// half-written pair on the next load.
	if err := client.WriteFilePair(keyPath, res.KeyPEM, certPath, []byte(res.Certificate), 0o600, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "fehler: write %s: %v\n", keyPath, err)
		return 1
	}
	if res.CACertificate != "" {
		caPath := filepath.Join(filepath.Dir(keyPath), "client-ca.crt")
		if err := client.AtomicWriteFile(caPath, []byte(res.CACertificate), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "warn: write %s: %v\n", caPath, err)
		}
	}
	fmt.Printf("serial:      %s\nexpires_at:  %s\nkey:         %s\ncertificate: %s\n", res.Serial, res.ExpiresAt, keyPath, certPath)
	fmt.Printf("add to the client config:\n  \"client_cert\": %q,\n  \"client_key\": %q\n", certPath, keyPath)
	return 0
}

// enrollmentRefusalMessage maps an enrollment refusal to a precise message.
// Two different 429s exist: the per-IP rate limit of the enroll listener
// (rate_limited, transient) and the certificate cap of the token
// (mtls_cert_limit) — the messages must not mix them up. An empty result
// means "unknown refusal, print the body".
func enrollmentRefusalMessage(status int, body []byte) string {
	return enrollmentRefusalMessageFor(status, apiErrCode(body))
}

// enrollmentRefusalMessageFor is enrollmentRefusalMessage for a code that
// was already extracted (the client package carries codes, not bodies).
func enrollmentRefusalMessageFor(status int, code string) string {
	switch status {
	case 401:
		return "enrollment refused (HTTP 401): the enrollment token is invalid, already used or expired — ask the operator to mint a new one (aiploy mtls enroll-token)"
	case 403:
		return "enrollment refused (HTTP 403): this source is not allowed to enroll (mtls_enroll_cidrs)"
	case 409:
		return "enrollment refused (HTTP 409): mTLS is disabled on the platform (mtls_mode: off)"
	case 429:
		if code == "mtls_cert_limit" {
			return "enrollment refused (HTTP 429): the certificate limit of the token is exhausted — the operator can revoke certificates (aiploy mtls revoke <serial>)"
		}
		return "enrollment refused (HTTP 429): rate limited — too many attempts from this source, retry in a minute"
	}
	return ""
}

// apiErrCode extracts the error code ("error.code") from an API response
// body, or "" when there is none.
func apiErrCode(body []byte) string {
	var m struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return ""
	}
	return m.Error.Code
}

// mtlsEnrollToken mints a one-time enrollment credential (operator only).
func mtlsEnrollToken(args []string) int {
	fs := flag.NewFlagSet("mtls enroll-token", flag.ContinueOnError)
	tokenID := fs.String("token-id", "", "API token id (tok_..., required)")
	label := fs.String("label", "", "label for the enrollment")
	ttl := fs.Int("ttl-minutes", 0, "TTL in minutes (default 60)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tokenID == "" {
		fmt.Fprintln(os.Stderr, "fehler: --token-id is required")
		return 2
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	body := map[string]any{"token_id": *tokenID, "label": *label}
	if *ttl > 0 {
		body["ttl_minutes"] = *ttl
	}
	m, _, err := client.call("POST", "/v1/mtls/enroll-tokens", body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}

// mtlsList lists the client certificates (operator only).
func mtlsList(args []string) int {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	m, _, err := client.call("GET", "/v1/mtls/certs", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}

// mtlsRevoke revokes one certificate by serial (operator only).
func mtlsRevoke(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "fehler: mtls revoke <serial>")
		return 2
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 2
	}
	m, _, err := client.call("DELETE", "/v1/mtls/certs/"+args[0], nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		return 1
	}
	printJSON(m)
	return 0
}
