package config

import (
	"fmt"
	"net"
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
	// (1-8760, default 8760; phase E: a year, so a long-idle agent
	// does not need re-enrollment — revocation stays available).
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
	// DashboardListen is the loopback listener of the dashboard (phase D,
	// spec 07): the API and the dashboard run behind the same Caddy. Empty
	// switches the dashboard off. The default is 127.0.0.1:8082.
	DashboardListen string `yaml:"dashboard_listen"`
	// AgentUIListen is the loopback listener of the gate in front of the
	// agent-UI (the OpenCode container, docs/plan/agent-ui.md §6.1): the
	// gate answers the sign-in (password + TOTP) and the forward_auth
	// request of Caddy. Empty switches the agent-UI off.
	AgentUIListen string `yaml:"agent_ui_listen"`
	// AgentUIUpstream is the loopback port of the OpenCode container that
	// serves the web UI (127.0.0.1:4097 by default). The gate never sees
	// it: Caddy proxies past the gate to it.
	AgentUIUpstream string `yaml:"agent_ui_upstream"`
	// AgentUIHost is the hostname of the web UI (opencode.<domain> by
	// default). Empty means the derived default; a value must be a valid
	// hostname and must not be a platform host.
	AgentUIHost string `yaml:"agent_ui_host"`
	// ReconcileIntervalSec is the interval of the preview/beta
	// reconciliation loop in seconds (default 120, minimum 5). Before
	// phase D it existed only as the environment variable
	// AIPLOY_RECONCILE_INTERVAL_SEC.
	ReconcileIntervalSec int `yaml:"reconcile_interval_sec"`
	// PortRefreshIntervalSec is the interval of the port refresh loop in
	// seconds (default 60, minimum 10). Before phase D it existed only as
	// the environment variable AIPLOY_PORT_REFRESH_INTERVAL_SEC.
	PortRefreshIntervalSec int `yaml:"port_refresh_interval_sec"`
	// MetricsIntervalSec is the collection interval of the platform
	// metrics (phase D spec 07 §6, default 60, minimum 30).
	MetricsIntervalSec int `yaml:"metrics_interval_sec"`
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

// Bounds of the loop intervals that became configuration keys in phase D.
// A value below the minimum falls back to the default; ApplySetting rejects
// such a value instead (the API never normalizes silently).
const (
	DefaultReconcileIntervalSec   = 120
	MinReconcileIntervalSec       = 5
	DefaultPortRefreshIntervalSec = 60
	MinPortRefreshIntervalSec     = 10
	DefaultMetricsIntervalSec     = 60
	MinMetricsIntervalSec         = 30
)

// DefaultDashboardListen is the default dashboard listener (phase D). It is
// a start-up setting: an empty value switches the dashboard off.
const DefaultDashboardListen = "127.0.0.1:8082"

// DefaultAgentUIListen and DefaultAgentUIUpstream are the values of the
// agent-UI (docs/plan/agent-ui.md §6.1): the gate listens on 8083, the
// OpenCode container publishes 4097 on the loopback.
//
// The DEFAULT of agent_ui_listen is EMPTY — the agent-UI is OFF until the
// installer writes the key. An installation that only upgrades aiployd
// must not get a new public hostname (opencode.<domain>) and must not
// lose a project that is called "opencode" (the name is reserved for the
// platform site) — the agent-UI is switched on explicitly.
const (
	DefaultAgentUIListen   = "127.0.0.1:8083"
	DefaultAgentUIUpstream = "127.0.0.1:4097"
	// DefaultAgentUIHostPrefix is the hostname the web UI gets when
	// agent_ui_host is not configured: opencode.<domain>.
	DefaultAgentUIHostPrefix = "opencode"
)

// MinMonitorIntervalSec and MinMonitorFailThreshold are the bounds below
// which the monitor normalizes (and ApplySetting rejects).
const (
	MinMonitorIntervalSec   = 5
	MinMonitorFailThreshold = 1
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
		MTLSCertTTLHours: 8760,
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

		DashboardListen:        DefaultDashboardListen,
		AgentUIListen:          "",
		AgentUIUpstream:        DefaultAgentUIUpstream,
		ReconcileIntervalSec:   DefaultReconcileIntervalSec,
		PortRefreshIntervalSec: DefaultPortRefreshIntervalSec,
		MetricsIntervalSec:     DefaultMetricsIntervalSec,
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

// File is a configuration file as it was read: the resulting Config and
// the set of keys the file actually contains (the layer decision of the
// live configuration needs it).
type File struct {
	Config  Config
	Present map[string]bool
}

// ReadFile reads a simple YAML file (key: value) on top of the defaults.
// The environment is NOT applied here — ApplyEnv does that, so that the
// daemon start (Load) and the settings manager can layer them separately.
// Unknown keys are ignored; an empty value of an enum key (exposure,
// tls_mode) keeps the default instead of overriding it with "".
//
// The parser is YAML-tolerant (spec 05): a trailing " # comment" and one
// pair of surrounding quotes are stripped, so that the form the installer
// writes (dashboard_listen: "") means "the dashboard is off" and not the
// two-character string `""`.
func ReadFile(path string) (File, error) {
	file := File{Config: Defaults(), Present: map[string]bool{}}
	if path == "" {
		return file, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return file, fmt.Errorf("config lesen: %w", err)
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
		v = stripFileValue(v)
		if _, known := SettingByKey(k); !known {
			continue
		}
		// An empty enum value keeps the default: "exposure:" must not
		// override the default with an invalid empty mode.
		if v == "" && isEnumKey(k) {
			continue
		}
		file.Present[k] = true
		applyFileValue(&file.Config, k, v)
	}
	return file, nil
}

// isEnumKey reports whether an empty value of the key keeps the default.
func isEnumKey(key string) bool {
	switch key {
	case "exposure", "tls_mode":
		return true
	}
	return false
}

// stripFileValue applies the YAML-tolerant scalar rules of the file parser
// to a raw value: a trailing comment (a "#" that starts a word and is not
// inside a quoted value) is removed, the spaces around the value are
// trimmed and one pair of surrounding quotes is removed. The rest is taken
// literally — nothing is unescaped or interpreted (no yaml library).
//
// An empty value stays empty: dashboard_listen: "" and dashboard_listen:
// both switch the dashboard off.
func stripFileValue(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimSpace(stripFileComment(v))
	return stripSurroundingQuotes(v)
}

// stripFileComment removes a trailing comment from a raw file value: a "#"
// that starts a word (at the beginning of the value or after a space or a
// tab) and is not inside a quoted value. A "#" inside quotes is part of
// the value.
func stripFileComment(v string) string {
	var quote byte
	for i := 0; i < len(v); i++ {
		c := v[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			if i == 0 || v[i-1] == ' ' || v[i-1] == '\t' {
				return v[:i]
			}
		}
	}
	return v
}

// stripSurroundingQuotes removes one matching pair of surrounding quotes
// (double or single). Only a matching pair is removed — a lone quote is
// part of the value.
func stripSurroundingQuotes(v string) string {
	if len(v) < 2 {
		return v
	}
	q := v[0]
	if (q == '"' || q == '\'') && v[len(v)-1] == q {
		return v[1 : len(v)-1]
	}
	return v
}

// applyFileValue applies one file value with the lenient semantics of the
// file parser: integers fall back to 0 on garbage (the normalizers turn
// that into the default), unknown boolean words are ignored. The file was
// written by the installer; Validate catches the rest.
func applyFileValue(c *Config, key, value string) {
	switch key {
	case "domain":
		c.Domain = value
	case "listen":
		c.Listen = value
	case "state_dir":
		c.StateDir = value
	case "dashboard_listen":
		c.DashboardListen = value
	case "agent_ui_listen":
		c.AgentUIListen = value
	case "agent_ui_upstream":
		c.AgentUIUpstream = value
	case "agent_ui_host":
		c.AgentUIHost = value
	case "caddy_admin_socket":
		c.CaddyAdminSock = value
	case "caddy_config_path":
		c.CaddyConfigPath = value
	case "ca_dir":
		c.CADir = value
	case "ca_mode":
		c.CAMode = value
	case "enroll_listen":
		c.EnrollListen = value
	case "pki_dir":
		c.PKIDir = value
	case "mtls_mode":
		c.MTLSMode = value
	case "mtls_cert_ttl_hours":
		c.MTLSCertTTLHours = parseIntOrZero(value)
	case "mtls_enroll_cidrs":
		c.MTLSEnrollCIDRs = value
	case "dns_addr":
		c.DNSAddr = value
	case "exposure":
		c.Exposure = value
	case "tls_mode":
		c.TLSMode = value
	case "acme_email":
		c.ACMEEmail = value
	case "backup_repo":
		c.BackupRepo = value
	case "backup_passphrase_file":
		c.BackupPassFile = value
	case "backup_restic_env_file":
		c.BackupResticEnvFile = value
	case "allow_local_repos":
		c.AllowLocalRepos = value == "true"
	case "monitor_interval_sec":
		c.MonitorIntervalSec = parseIntOrZero(value)
	case "monitor_fail_threshold":
		c.MonitorFailThreshold = parseIntOrZero(value)
	case "monitor_auto_rollback":
		switch value {
		case "true":
			c.MonitorAutoRollback = true
		case "false":
			c.MonitorAutoRollback = false
		}
	case "monitor_webhook_url":
		c.MonitorWebhookURL = value
	case "volume_default_quota":
		c.VolumeDefaultQuota = value
	case "volume_quota_action":
		c.VolumeQuotaAction = value
	case "volume_check_interval_sec":
		c.VolumeCheckIntervalSec = parseIntOrZero(value)
	case "github_api_url":
		c.GitHubAPIURL = value
	case "egress_allow_private":
		c.EgressAllowPrivate = value
	case "reconcile_interval_sec":
		c.ReconcileIntervalSec = parseIntOrZero(value)
	case "port_refresh_interval_sec":
		c.PortRefreshIntervalSec = parseIntOrZero(value)
	case "metrics_interval_sec":
		c.MetricsIntervalSec = parseIntOrZero(value)
	}
}

// ApplyEnv applies the AIPLOY_* environment variables as overrides: every
// registered key has one environment variable (AIPLOY_<KEY UPPER CASED>),
// the environment wins over file and database. An empty value is ignored
// (unset). Callers pass os.Getenv (tests pass their own function).
func ApplyEnv(c *Config, getenv func(string) string) {
	for _, sk := range settingKeys {
		v := getenv(sk.Env)
		if v == "" {
			continue
		}
		applyFileValue(c, sk.Key, v)
	}
	// The alternative names of the agent-UI keys (the plan names them
	// AIPLOY_AGENTUI_…): they apply only when the generic name is unset.
	for env, key := range envAliases {
		if getenv(settingEnvOf(key)) != "" {
			continue
		}
		v := getenv(env)
		if v == "" {
			continue
		}
		applyFileValue(c, key, v)
	}
}

// envAliases are alternative environment variable names of registered keys.
// The registry rule is AIPLOY_<KEY UPPER CASED>; the plan of the agent-UI
// (docs/plan/agent-ui.md §6.1) names its keys AIPLOY_AGENTUI_…. Both are
// accepted, the generic name wins when both are set.
var envAliases = map[string]string{
	"AIPLOY_AGENTUI_LISTEN":   "agent_ui_listen",
	"AIPLOY_AGENTUI_UPSTREAM": "agent_ui_upstream",
	"AIPLOY_AGENTUI_HOST":     "agent_ui_host",
}

// settingEnvOf returns the environment variable of a registered key.
func settingEnvOf(key string) string {
	if sk, ok := SettingByKey(key); ok {
		return sk.Env
	}
	return ""
}

// Normalize turns the lenient values of file and environment into usable
// ones: a value outside of the valid range falls back to the default (the
// start-up configuration must stay usable; the API path rejects instead —
// ApplySetting).
func Normalize(c *Config) {
	c.MonitorIntervalSec = normalizeMonitorInterval(c.MonitorIntervalSec)
	c.MonitorFailThreshold = normalizeMonitorThreshold(c.MonitorFailThreshold)
	c.VolumeCheckIntervalSec = normalizeVolumeCheckInterval(c.VolumeCheckIntervalSec)
	c.ReconcileIntervalSec = normalizeIntervalSec(c.ReconcileIntervalSec, MinReconcileIntervalSec, DefaultReconcileIntervalSec)
	c.PortRefreshIntervalSec = normalizeIntervalSec(c.PortRefreshIntervalSec, MinPortRefreshIntervalSec, DefaultPortRefreshIntervalSec)
	c.MetricsIntervalSec = normalizeIntervalSec(c.MetricsIntervalSec, MinMetricsIntervalSec, DefaultMetricsIntervalSec)
}

// normalizeIntervalSec returns the default below the minimum.
func normalizeIntervalSec(secs, min, def int) int {
	if secs < min {
		return def
	}
	return secs
}

// Load reads a simple YAML file (key: value), applies AIPLOY_*
// environment variables as overrides, normalizes and validates. The
// semantics are unchanged: the environment wins over the file, an invalid
// environment or file value fails the start (after the normalizers).
func Load(path string) (Config, error) {
	file, err := ReadFile(path)
	if err != nil {
		return file.Config, err
	}
	cfg := file.Config
	ApplyEnv(&cfg, os.Getenv)
	Normalize(&cfg)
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

	// --- exposure and tls_mode (phase D, §4.1.2): the guarded switch
	// validates the resulting combination; the start-up configuration
	// must be valid on its own ---
	switch c.Exposure {
	case "lan", "public":
	default:
		return fmt.Errorf("exposure must be lan or public, got %q (config or AIPLOY_EXPOSURE)", c.Exposure)
	}
	switch c.TLSMode {
	case "internal", "acme":
	default:
		return fmt.Errorf("tls_mode must be internal or acme, got %q (config or AIPLOY_TLS_MODE)", c.TLSMode)
	}
	if c.TLSMode == "acme" && strings.TrimSpace(c.ACMEEmail) == "" {
		return fmt.Errorf("tls_mode acme requires acme_email")
	}
	if c.Exposure == "public" {
		if c.MTLSMode != MTLSRequired {
			return fmt.Errorf("exposure public requires mtls_mode %s, got %q", MTLSRequired, c.MTLSMode)
		}
		// The enroll-CIDR rule (already there before phase D) is checked
		// before the TLS rule: it is the more specific requirement and the
		// error names the fix.
		if len(c.EnrollCIDRs()) == 0 {
			return fmt.Errorf("mtls_enroll_cidrs is mandatory when mtls_mode is %s and exposure is public (otherwise the enrollment host is reachable from anywhere)", MTLSRequired)
		}
		if c.TLSMode != "acme" {
			return fmt.Errorf("exposure public requires tls_mode acme, got %q", c.TLSMode)
		}
	}

	// --- loop intervals (phase D): the start-up configuration normalizes
	// first, so an in-range value is the only way to get here; a Config
	// built elsewhere (ApplySetting path) is caught here ---
	if c.MonitorIntervalSec < MinMonitorIntervalSec {
		return fmt.Errorf("monitor_interval_sec must be at least %d, got %d", MinMonitorIntervalSec, c.MonitorIntervalSec)
	}
	if c.MonitorFailThreshold < MinMonitorFailThreshold {
		return fmt.Errorf("monitor_fail_threshold must be at least %d, got %d", MinMonitorFailThreshold, c.MonitorFailThreshold)
	}
	if c.VolumeCheckIntervalSec < MinVolumeCheckIntervalSec {
		return fmt.Errorf("volume_check_interval_sec must be at least %d, got %d", MinVolumeCheckIntervalSec, c.VolumeCheckIntervalSec)
	}
	if c.ReconcileIntervalSec < MinReconcileIntervalSec {
		return fmt.Errorf("reconcile_interval_sec must be at least %d, got %d", MinReconcileIntervalSec, c.ReconcileIntervalSec)
	}
	if c.PortRefreshIntervalSec < MinPortRefreshIntervalSec {
		return fmt.Errorf("port_refresh_interval_sec must be at least %d, got %d", MinPortRefreshIntervalSec, c.PortRefreshIntervalSec)
	}
	if c.MetricsIntervalSec < MinMetricsIntervalSec {
		return fmt.Errorf("metrics_interval_sec must be at least %d, got %d", MinMetricsIntervalSec, c.MetricsIntervalSec)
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
	// The dashboard listener (phase D): loopback like the other listeners
	// (the dashboard is published through Caddy), empty switches it off.
	if c.DashboardListen != "" && !isLoopbackListen(c.DashboardListen) {
		return fmt.Errorf("dashboard_listen must be a loopback IP address (127.0.0.0/8 or ::1) or empty, got %q", c.DashboardListen)
	}
	// The agent-UI (docs/plan/agent-ui.md §6.1): the gate and the upstream
	// of the OpenCode container are loopback like every other listener —
	// Caddy is the only way in. An empty agent_ui_listen switches the whole
	// agent-UI off (no gate, no route).
	if c.AgentUIListen != "" && !isLoopbackListen(c.AgentUIListen) {
		return fmt.Errorf("agent_ui_listen must be a loopback IP address (127.0.0.0/8 or ::1) or empty, got %q", c.AgentUIListen)
	}
	if !isLoopbackListen(c.AgentUIUpstream) {
		return fmt.Errorf("agent_ui_upstream must be a loopback IP address (127.0.0.0/8 or ::1), got %q", c.AgentUIUpstream)
	}
	// The hostname of the web UI: a valid hostname and never a platform
	// host — the agent-UI must not take the API, the enrollment, the CA or
	// the dashboard site.
	if c.AgentUIHost != "" {
		if !validHostname(c.AgentUIHost) {
			return fmt.Errorf("agent_ui_host %q is not a valid hostname (labels of letters, digits and hyphens)", c.AgentUIHost)
		}
		for _, reserved := range []string{"api." + c.Domain, "enroll." + c.Domain, "ca." + c.Domain, "ai-ploy." + c.Domain, c.Domain} {
			if c.AgentUIHost == reserved {
				return fmt.Errorf("agent_ui_host %q is a platform host — the agent-UI needs its own hostname", c.AgentUIHost)
			}
		}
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
	if err := validGitHubURL(c.GitHubAPIURL); err != nil {
		return err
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
	return splitCIDRs(c.MTLSEnrollCIDRs)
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

// AgentUIHostname returns the hostname of the agent-UI web UI: the
// configured agent_ui_host, or opencode.<domain> when it is not set. A
// trailing dot is removed (the browser sends the origin without it — the
// Origin check would otherwise refuse every write).
func (c Config) AgentUIHostname() string {
	if h := strings.TrimSpace(c.AgentUIHost); h != "" {
		return strings.TrimSuffix(h, ".")
	}
	return DefaultAgentUIHostPrefix + "." + c.Domain
}

// AgentUIEnabled reports whether the agent-UI is switched on: the gate
// listener is configured (an empty agent_ui_listen switches it off).
func (c Config) AgentUIEnabled() bool { return strings.TrimSpace(c.AgentUIListen) != "" }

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
