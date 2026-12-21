package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config ist die Konfiguration von aiployd (siehe docs/spec/01 und 05).
type Config struct {
	Domain          string `yaml:"domain"`
	Listen          string `yaml:"listen"`
	StateDir        string `yaml:"state_dir"`
	CaddyAdminSock  string `yaml:"caddy_admin_socket"`
	CaddyConfigPath string `yaml:"caddy_config_path"`
	CADir           string `yaml:"ca_dir"`
	// CAMode selects the CA: "managed" (Caddy provisions and holds its own
	// CA, the default) or "offline" (an operator root with a host-only
	// intermediate in ca_dir). An unknown value is a start-up error.
	CAMode string `yaml:"ca_mode"`
	// EnrollListen is the loopback listener of the mTLS enrollment API
	// (phase C2). It is a separate listener behind enroll.<domain>.
	EnrollListen string `yaml:"enroll_listen"`
	// PKIDir holds the client CA of the mTLS second factor
	// (client-ca.crt/client-ca.key). In offline mode ca_dir may be the same
	// directory.
	PKIDir string `yaml:"pki_dir"`
	// MTLSMode: "off" (default), "optional" (verify_if_given, migration
	// mode) or "required" (require_and_verify). An unknown value is a
	// start-up error.
	MTLSMode string `yaml:"mtls_mode"`
	// MTLSCertTTLHours is the validity of an issued client certificate
	// (1-8760, default 168).
	MTLSCertTTLHours int `yaml:"mtls_cert_ttl_hours"`
	// MTLSEnrollCIDRs is a comma-separated list of CIDRs that may reach the
	// enrollment host. Empty means any source. It is mandatory when
	// mtls_mode is required and exposure is public.
	MTLSEnrollCIDRs string `yaml:"mtls_enroll_cidrs"`
	DNSAddr         string `yaml:"dns_addr"`
	Exposure        string `yaml:"exposure"`
	TLSMode         string `yaml:"tls_mode"`
	ACMEEmail       string `yaml:"acme_email"`
	BackupRepo      string `yaml:"backup_repo"`
	BackupPassFile  string `yaml:"backup_passphrase_file"`
	// BackupResticEnvFile points to a root-only KEY=VALUE file whose entries
	// are passed to every restic call (e.g. AWS_ACCESS_KEY_ID,
	// AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION).
	BackupResticEnvFile string `yaml:"backup_restic_env_file"`
	AllowLocalRepos     bool   `yaml:"allow_local_repos"`
	// MonitorIntervalSec is the interval of the runtime monitoring (the
	// health probes of the ready environments). Values below five seconds
	// fall back to 30 seconds.
	MonitorIntervalSec int `yaml:"monitor_interval_sec"`
	// MonitorFailThreshold is the number of consecutive failed probes that
	// raise an alarm. Values below one fall back to three.
	MonitorFailThreshold int `yaml:"monitor_fail_threshold"`
	// MonitorAutoRollback enables the automatic rollback to the last good
	// state when a preview or beta environment degrades at runtime.
	MonitorAutoRollback bool `yaml:"monitor_auto_rollback"`
	// MonitorWebhookURL is the endpoint that receives the degradation
	// events. Empty means that no notification is sent.
	MonitorWebhookURL string `yaml:"monitor_webhook_url"`
	// VolumeDefaultQuota is the platform-wide default quota for the named
	// volumes of an environment (phase C4): a size such as "10G", "512M"
	// or plain bytes. Empty or 0 means unlimited. Per-volume quotas in the
	// aiploy.yaml of a project override this default.
	VolumeDefaultQuota string `yaml:"volume_default_quota"`
	// VolumeQuotaAction decides what happens when a volume is over its
	// quota: "block" (default) refuses new deployments, "stop"
	// additionally stops the stack of the environment. An unknown value is
	// a start-up error.
	VolumeQuotaAction string `yaml:"volume_quota_action"`
	// VolumeCheckIntervalSec is the interval of the quota measurement loop
	// in seconds (default 300, minimum 30).
	VolumeCheckIntervalSec int `yaml:"volume_check_interval_sec"`
	// GitHubAPIURL is the base URL of the GitHub REST API (phase C6, GitHub
	// App installation tokens). Default https://api.github.com; a mock for
	// the hermetic tests uses http://127.0.0.1:<port> — plain http is
	// therefore accepted only for loopback hosts (Validate).
	GitHubAPIURL string `yaml:"github_api_url"`
	// EgressAllowPrivate is the platform-side opt-in (phase C3) that
	// egress.allow entries may overlap the protected ranges (10/8,
	// 172.16/12, 192.168/16, 169.254/16): without it such entries are
	// rejected at parse time (egress_rule_protected) and resolved hostname
	// addresses inside a protected range are dropped from the set. Raw
	// string, validated as a boolean in Validate (empty = "false"); env
	// override AIPLOY_EGRESS_ALLOW_PRIVATE.
	EgressAllowPrivate string `yaml:"egress_allow_private"`
}

// CA modes (ca_mode). Anything else is rejected by Validate.
const (
	CAModeManaged = "managed"
	CAModeOffline = "offline"
)

// managedCADir is the default ca_dir: the directory of the CA that Caddy
// provisions and holds itself. It contains the private keys of that CA and
// must never be configured as the ca_dir of the offline mode.
const managedCADir = "/var/lib/caddy/.local/share/caddy/pki/authorities/local"

// mTLS modes (mtls_mode). Anything else is rejected by Validate.
const (
	MTLSOff      = "off"
	MTLSOptional = "optional"
	MTLSRequired = "required"
)

// Bounds of mtls_cert_ttl_hours (outside is a start-up error, not a silent
// fallback).
const (
	MinCertTTLHours = 1
	MaxCertTTLHours = 8760
)

// Volume quota actions (volume_quota_action). Anything else is rejected by
// Validate.
const (
	VolumeQuotaActionBlock = "block"
	VolumeQuotaActionStop  = "stop"
)

// Bounds of volume_check_interval_sec. A value below the minimum falls back
// to the default (a too fast loop would measure constantly, a garbage value
// must not disable the loop).
const (
	DefaultVolumeCheckIntervalSec = 300
	MinVolumeCheckIntervalSec     = 30
)

func Defaults() Config {
	return Config{
		Listen:           "127.0.0.1:8080",
		StateDir:         "/var/lib/aiploy",
		CaddyAdminSock:   "/run/caddy/admin.sock",
		CaddyConfigPath:  "/var/lib/aiploy/caddy/Caddyfile",
		CADir:            managedCADir,
		CAMode:           CAModeManaged,
		EnrollListen:     "127.0.0.1:8081",
		PKIDir:           "/var/lib/aiploy/pki",
		MTLSMode:         MTLSOff,
		MTLSCertTTLHours: 168,
		Exposure:         "lan",
		TLSMode:          "internal",
		BackupRepo:       "/var/lib/aiploy/backups/restic",
		BackupPassFile:   "/etc/aiploy/restic-passphrase",

		MonitorIntervalSec:   30,
		MonitorFailThreshold: 3,
		MonitorAutoRollback:  true,
		MonitorWebhookURL:    "",

		VolumeDefaultQuota:     "",
		VolumeQuotaAction:      VolumeQuotaActionBlock,
		VolumeCheckIntervalSec: DefaultVolumeCheckIntervalSec,

		GitHubAPIURL: "https://api.github.com",
	}
}

// The defaults of the runtime monitoring. A value outside of the valid range
// falls back to them.
const (
	defaultMonitorIntervalSec   = 30
	defaultMonitorFailThreshold = 3
)

// normalizeMonitorInterval returns a usable monitoring interval.
func normalizeMonitorInterval(secs int) int {
	if secs < 5 {
		return defaultMonitorIntervalSec
	}
	return secs
}

// normalizeMonitorThreshold returns a usable failure threshold.
func normalizeMonitorThreshold(n int) int {
	if n < 1 {
		return defaultMonitorFailThreshold
	}
	return n
}

// normalizeVolumeCheckInterval returns a usable quota loop interval. The
// default applies below the minimum: the loop must not spin, and a missing
// or unparsable value must not disable the measurement either.
func normalizeVolumeCheckInterval(secs int) int {
	if secs < MinVolumeCheckIntervalSec {
		return DefaultVolumeCheckIntervalSec
	}
	return secs
}

// ParseQuotaBytes parses a size as it is written in volume_default_quota or
// in the volumes section of aiploy.yaml: "1G", "512M", "10GB", "100kib" or
// plain bytes ("1073741824"). The multiples are binary (1G = 1<<30). An
// unparsable or negative value is an error — quota configuration must fail
// closed, a silent 0 would mean "unlimited".
func ParseQuotaBytes(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	units := []struct {
		suf  string
		mult int64
	}{
		{"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10},
		{"gb", 1 << 30}, {"mb", 1 << 20}, {"kb", 1 << 10},
		{"g", 1 << 30}, {"m", 1 << 20}, {"k", 1 << 10}, {"b", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suf) {
			num := strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			f, err := strconv.ParseFloat(num, 64)
			if err != nil || f < 0 {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			return int64(f * float64(u.mult)), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n, nil
}

// Load reads a simple YAML file (key: value) and applies
// AIPLOY_* environment variables as overrides.
func Load(path string) (Config, error) {
	cfg := Defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("config lesen: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "domain":
				cfg.Domain = v
			case "listen":
				cfg.Listen = v
			case "state_dir":
				cfg.StateDir = v
			case "caddy_admin_socket":
				cfg.CaddyAdminSock = v
			case "caddy_config_path":
				cfg.CaddyConfigPath = v
			case "ca_dir":
				cfg.CADir = v
			case "ca_mode":
				cfg.CAMode = v
			case "enroll_listen":
				cfg.EnrollListen = v
			case "pki_dir":
				cfg.PKIDir = v
			case "mtls_mode":
				cfg.MTLSMode = v
			case "mtls_cert_ttl_hours":
				cfg.MTLSCertTTLHours = parseIntOrZero(v)
			case "mtls_enroll_cidrs":
				cfg.MTLSEnrollCIDRs = v
			case "dns_addr":
				cfg.DNSAddr = v
			case "exposure":
				cfg.Exposure = v
			case "tls_mode":
				cfg.TLSMode = v
			case "acme_email":
				cfg.ACMEEmail = v
			case "backup_repo":
				cfg.BackupRepo = v
			case "backup_passphrase_file":
				cfg.BackupPassFile = v
			case "backup_restic_env_file":
				cfg.BackupResticEnvFile = v
			case "allow_local_repos":
				cfg.AllowLocalRepos = v == "true"
			case "monitor_interval_sec":
				cfg.MonitorIntervalSec = parseIntOrZero(v)
			case "monitor_fail_threshold":
				cfg.MonitorFailThreshold = parseIntOrZero(v)
			case "monitor_auto_rollback":
				switch v {
				case "true":
					cfg.MonitorAutoRollback = true
				case "false":
					cfg.MonitorAutoRollback = false
				}
			case "monitor_webhook_url":
				cfg.MonitorWebhookURL = v
			case "volume_default_quota":
				cfg.VolumeDefaultQuota = v
			case "volume_quota_action":
				cfg.VolumeQuotaAction = v
			case "volume_check_interval_sec":
				cfg.VolumeCheckIntervalSec = parseIntOrZero(v)
			case "github_api_url":
				cfg.GitHubAPIURL = v
			case "egress_allow_private":
				cfg.EgressAllowPrivate = v
			}
		}
	}
	if v := os.Getenv("AIPLOY_DOMAIN"); v != "" {
		cfg.Domain = v
	}
	if v := os.Getenv("AIPLOY_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	// The CA settings: the environment wins over the file. An unknown
	// ca_mode fails the validation below.
	if v := os.Getenv("AIPLOY_CA_MODE"); v != "" {
		cfg.CAMode = v
	}
	if v := os.Getenv("AIPLOY_ENROLL_LISTEN"); v != "" {
		cfg.EnrollListen = v
	}
	if v := os.Getenv("AIPLOY_PKI_DIR"); v != "" {
		cfg.PKIDir = v
	}
	if v := os.Getenv("AIPLOY_MTLS_MODE"); v != "" {
		cfg.MTLSMode = v
	}
	if v := os.Getenv("AIPLOY_MTLS_CERT_TTL_HOURS"); v != "" {
		cfg.MTLSCertTTLHours = parseIntOrZero(v)
	}
	if v := os.Getenv("AIPLOY_MTLS_ENROLL_CIDRS"); v != "" {
		cfg.MTLSEnrollCIDRs = v
	}
	// The monitoring settings: the environment wins over the file, an
	// invalid value falls back to the default.
	if v := os.Getenv("AIPLOY_MONITOR_INTERVAL_SEC"); v != "" {
		cfg.MonitorIntervalSec = parseIntOrZero(v)
	}
	if v := os.Getenv("AIPLOY_MONITOR_FAIL_THRESHOLD"); v != "" {
		cfg.MonitorFailThreshold = parseIntOrZero(v)
	}
	if v := os.Getenv("AIPLOY_MONITOR_AUTO_ROLLBACK"); v != "" {
		switch v {
		case "true":
			cfg.MonitorAutoRollback = true
		case "false":
			cfg.MonitorAutoRollback = false
		}
	}
	if v := os.Getenv("AIPLOY_MONITOR_WEBHOOK_URL"); v != "" {
		cfg.MonitorWebhookURL = v
	}
	if v := os.Getenv("AIPLOY_EGRESS_ALLOW_PRIVATE"); v != "" {
		cfg.EgressAllowPrivate = v
	}
	// The volume quota settings (phase C4): the environment wins over the
	// file. An unknown action fails the validation below.
	if v := os.Getenv("AIPLOY_VOLUME_DEFAULT_QUOTA"); v != "" {
		cfg.VolumeDefaultQuota = v
	}
	if v := os.Getenv("AIPLOY_VOLUME_QUOTA_ACTION"); v != "" {
		cfg.VolumeQuotaAction = v
	}
	if v := os.Getenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC"); v != "" {
		cfg.VolumeCheckIntervalSec = parseIntOrZero(v)
	}
	// The GitHub API URL (phase C6): the environment wins over the file.
	// Validation happens below (https everywhere, plain http only loopback).
	if v := os.Getenv("AIPLOY_GITHUB_API_URL"); v != "" {
		cfg.GitHubAPIURL = v
	}
	cfg.MonitorIntervalSec = normalizeMonitorInterval(cfg.MonitorIntervalSec)
	cfg.MonitorFailThreshold = normalizeMonitorThreshold(cfg.MonitorFailThreshold)
	cfg.VolumeCheckIntervalSec = normalizeVolumeCheckInterval(cfg.VolumeCheckIntervalSec)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	if cfg.Domain == "" {
		return cfg, fmt.Errorf("domain is not set (config or AIPLOY_DOMAIN)")
	}
	return cfg, nil
}

// Validate checks the whole configuration fail-closed. Both CA modes run the
// mTLS checks (an offline installation is exactly the configuration that
// enables mTLS), and every value that is interpolated into the Caddyfile is
// checked for the hostname/path charset: an unusable value is a start-up
// error, not a broken reload.
func (c Config) Validate() error {
	// --- egress_allow_private (phase C3): validated as a boolean ---
	switch c.EgressAllowPrivate {
	case "", "false", "true":
	default:
		return fmt.Errorf("egress_allow_private must be true or false, got %q (config or AIPLOY_EGRESS_ALLOW_PRIVATE)", c.EgressAllowPrivate)
	}

	// --- ca_mode ---
	switch c.CAMode {
	case CAModeManaged:
		// nothing to check
	case CAModeOffline:
		if c.CADir == "" {
			return fmt.Errorf("ca_mode offline requires ca_dir")
		}
		if c.CADir == managedCADir {
			return fmt.Errorf("ca_mode offline requires an explicit ca_dir (the default %s belongs to the CA managed by Caddy and holds its private keys)", managedCADir)
		}
		for _, name := range []string{"root.crt", "intermediate.crt", "intermediate.key"} {
			p := filepath.Join(c.CADir, name)
			f, err := os.Open(p)
			if err != nil {
				return fmt.Errorf("ca_mode offline: %s is not readable: %w", p, err)
			}
			f.Close()
		}
	default:
		return fmt.Errorf("ca_mode must be %s or %s, got %q (config or AIPLOY_CA_MODE)", CAModeManaged, CAModeOffline, c.CAMode)
	}

	// --- mTLS: checked in both CA modes ---
	switch c.MTLSMode {
	case MTLSOff, MTLSOptional, MTLSRequired:
	default:
		return fmt.Errorf("mtls_mode must be %s, %s or %s, got %q (config or AIPLOY_MTLS_MODE)", MTLSOff, MTLSOptional, MTLSRequired, c.MTLSMode)
	}
	if c.MTLSCertTTLHours < MinCertTTLHours || c.MTLSCertTTLHours > MaxCertTTLHours {
		return fmt.Errorf("mtls_cert_ttl_hours must be between %d and %d, got %d", MinCertTTLHours, MaxCertTTLHours, c.MTLSCertTTLHours)
	}
	cidrs := c.EnrollCIDRs()
	for _, cidr := range cidrs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("mtls_enroll_cidrs: %q is not a valid CIDR (%w)", cidr, err)
		}
	}
	if c.MTLSMode == MTLSRequired && c.Exposure == "public" && len(cidrs) == 0 {
		return fmt.Errorf("mtls_enroll_cidrs is mandatory when mtls_mode is %s and exposure is public (otherwise the enrollment host is reachable from anywhere)", MTLSRequired)
	}
	// The binding and the CIDR filter rely on loopback-only listeners: a
	// remote client could not set the identity headers on a loopback
	// listener, so they are only trusted there. Only IP loopback addresses
	// count (127.0.0.0/8, ::1) — the name "localhost" is not accepted
	// because Go and Caddy can resolve it differently.
	if c.MTLSEnabled() && !isLoopbackListen(c.Listen) {
		return fmt.Errorf("listen must be a loopback IP address (127.0.0.0/8 or ::1) when mtls_mode is %s, got %q", c.MTLSMode, c.Listen)
	}
	if !isLoopbackListen(c.EnrollListen) {
		return fmt.Errorf("enroll_listen must always be a loopback IP address (127.0.0.0/8 or ::1), got %q", c.EnrollListen)
	}

	// --- Volume quotas (phase C4) ---
	switch c.VolumeQuotaAction {
	case VolumeQuotaActionBlock, VolumeQuotaActionStop:
	default:
		return fmt.Errorf("volume_quota_action must be %s or %s, got %q (config or AIPLOY_VOLUME_QUOTA_ACTION)", VolumeQuotaActionBlock, VolumeQuotaActionStop, c.VolumeQuotaAction)
	}
	// The default quota is parsed fail-closed: garbage must be a start-up
	// error, not a silent "unlimited".
	if strings.TrimSpace(c.VolumeDefaultQuota) != "" {
		if _, err := ParseQuotaBytes(c.VolumeDefaultQuota); err != nil {
			return fmt.Errorf("volume_default_quota: %v", err)
		}
	}

	// --- GitHub API URL (phase C6) ---
	// https everywhere; plain http only for loopback hosts, so that the
	// hermetic tests can run a mock on 127.0.0.1. An empty value is
	// tolerated here (tests build Config{} directly); GitHubAPI() then
	// returns the default.
	if strings.TrimSpace(c.GitHubAPIURL) != "" {
		if strings.ContainsAny(c.GitHubAPIURL, " \t\r\n") {
			return fmt.Errorf("github_api_url must not contain whitespace, got %q", c.GitHubAPIURL)
		}
		u, err := url.Parse(c.GitHubAPIURL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("github_api_url must be an absolute URL with a host, got %q", c.GitHubAPIURL)
		}
		switch u.Scheme {
		case "https":
		case "http":
			if !isLoopbackHost(u.Hostname()) {
				return fmt.Errorf("github_api_url must be an https URL (plain http is allowed only for loopback hosts), got %q", c.GitHubAPIURL)
			}
		default:
			return fmt.Errorf("github_api_url must be an https URL, got %q", c.GitHubAPIURL)
		}
	}

	// --- Values interpolated into the Caddyfile (no whitespace/newlines) ---
	if c.Domain != "" && !validHostname(c.Domain) {
		return fmt.Errorf("domain %q is not a valid hostname (labels of letters, digits and hyphens)", c.Domain)
	}
	if strings.ContainsAny(c.ACMEEmail, " \t\r\n") {
		return fmt.Errorf("acme_email must not contain whitespace (it is interpolated into the Caddyfile): %q", c.ACMEEmail)
	}
	for name, addr := range map[string]string{"listen": c.Listen, "enroll_listen": c.EnrollListen} {
		if strings.ContainsAny(addr, " \t\r\n") {
			return fmt.Errorf("%s must not contain whitespace: %q", name, addr)
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("%s must be host:port: %q (%v)", name, addr, err)
		}
	}
	for name, p := range map[string]string{
		"ca_dir":             c.CADir,
		"pki_dir":            c.PKIDir,
		"caddy_config_path":  c.CaddyConfigPath,
		"caddy_admin_socket": c.CaddyAdminSock,
	} {
		if err := validCaddyPath(name, p); err != nil {
			return err
		}
	}
	return nil
}

// isLoopbackListen reports whether "host:port" listens on an IP loopback
// address (127.0.0.0/8 or ::1). The name "localhost" is not accepted: Go and
// Caddy can resolve it differently, and the mTLS trust model depends on the
// literal loopback. An unparsable value is not loopback.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackHost reports whether a hostname is a loopback IP literal or the
// name "localhost" (a mock GitHub API in tests binds to such a host).
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// GitHubAPI returns the base URL of the GitHub REST API without a trailing
// slash. An unset value falls back to https://api.github.com.
func (c Config) GitHubAPI() string {
	if strings.TrimSpace(c.GitHubAPIURL) == "" {
		return "https://api.github.com"
	}
	return strings.TrimRight(c.GitHubAPIURL, "/")
}

// validHostname checks the hostname charset of the domain: labels of
// letters, digits and hyphens (no underscores, spaces, wildcards or empty
// labels).
func validHostname(domain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// validCaddyPath rejects values that would break the Caddyfile interpolation
// (whitespace of any kind forces quoting games) or that are empty.
func validCaddyPath(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("%s must not contain whitespace (it is interpolated into the Caddyfile): %q", name, value)
	}
	return nil
}

// EnrollCIDRs splits the comma-separated list of enrollment CIDRs. Empty
// entries are dropped; an empty list means "any source".
func (c Config) EnrollCIDRs() []string {
	var out []string
	for _, part := range strings.Split(c.MTLSEnrollCIDRs, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// MTLSEnabled reports whether the mTLS second factor is switched on (an
// unset mode behaves like off; real loads are validated).
func (c Config) MTLSEnabled() bool {
	return c.MTLSMode == MTLSOptional || c.MTLSMode == MTLSRequired
}

// CertTTL is the validity of issued client certificates.
func (c Config) CertTTL() time.Duration {
	return time.Duration(c.MTLSCertTTLHours) * time.Hour
}

// EgressAllowPrivateEnabled reports whether egress.allow entries may
// overlap the protected ranges (the platform-side opt-in; an unknown raw
// value never enables it, Validate rejects those).
func (c Config) EgressAllowPrivateEnabled() bool { return c.EgressAllowPrivate == "true" }

// parseIntOrZero parses an integer. An invalid value becomes 0, which the
// normalizers of the monitoring settings turn into the default.
func parseIntOrZero(v string) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0
	}
	return n
}

func (c Config) DBPath() string        { return filepath.Join(c.StateDir, "aiploy.db") }
func (c Config) MasterKeyPath() string { return filepath.Join(c.StateDir, "master.key") }
func (c Config) WorkDir() string       { return filepath.Join(c.StateDir, "work") }
func (c Config) KeysDir() string       { return filepath.Join(c.StateDir, "keys") }
func (c Config) LogsDir() string       { return filepath.Join(c.StateDir, "logs") }
func (c Config) BootstrapPath() string { return filepath.Join(c.StateDir, "bootstrap-tokens.txt") }

func EnvURL(project, env, domain string) string {
	sub := map[string]string{"dev": "dev", "preview": "prev", "beta": "beta"}
	s := sub[env]
	if s == "prod" || s == "" {
		return "https://" + project + "." + domain
	}
	return "https://" + project + "." + s + "." + domain
}

func EnvHost(project, env, domain string) string {
	return strings.TrimPrefix(EnvURL(project, env, domain), "https://")
}
