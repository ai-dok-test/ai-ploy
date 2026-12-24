package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// The settings registry (phase D, spec 07 §4.1): every configuration key
// with its environment variable, its dashboard group and its changeability.
//
//   - runtime (§4.1.1): effective without a restart, changed over
//     PUT /v1/settings.
//   - guarded (§4.1.2): reachability settings (TLS, exposure, mTLS); they
//     change the Caddy configuration of every site and are changed only
//     through the guarded switch.
//   - startup: read by the daemon start only (domain, listeners, paths);
//     read-only for the API and the dashboard.
type SettingKind string

const (
	KindRuntime SettingKind = "runtime"
	KindGuarded SettingKind = "guarded"
	KindStartup SettingKind = "startup"
)

// SettingKey describes one registered setting.
type SettingKey struct {
	Key   string
	Env   string
	Group string
	Kind  SettingKind
}

// settingKeys is the registry in its stable order (the API and the
// dashboard show it in this order).
var settingKeys = []SettingKey{
	// Startup: read once at daemon start, read-only over the API.
	{"domain", "AIPLOY_DOMAIN", "startup", KindStartup},
	{"listen", "AIPLOY_LISTEN", "startup", KindStartup},
	{"state_dir", "AIPLOY_STATE_DIR", "startup", KindStartup},
	{"dashboard_listen", "AIPLOY_DASHBOARD_LISTEN", "startup", KindStartup},
	// Agent-UI (docs/plan/agent-ui.md §6.1): the gate in front of the
	// OpenCode container, its upstream and the hostname of the web UI.
	// Start-up settings: the gate is a listener like the dashboard.
	{"agent_ui_listen", "AIPLOY_AGENT_UI_LISTEN", "startup", KindStartup},
	{"agent_ui_upstream", "AIPLOY_AGENT_UI_UPSTREAM", "startup", KindStartup},
	{"agent_ui_host", "AIPLOY_AGENT_UI_HOST", "startup", KindStartup},
	{"enroll_listen", "AIPLOY_ENROLL_LISTEN", "startup", KindStartup},
	{"caddy_admin_socket", "AIPLOY_CADDY_ADMIN_SOCKET", "startup", KindStartup},
	{"caddy_config_path", "AIPLOY_CADDY_CONFIG_PATH", "startup", KindStartup},
	{"ca_dir", "AIPLOY_CA_DIR", "startup", KindStartup},
	{"ca_mode", "AIPLOY_CA_MODE", "startup", KindStartup},
	{"pki_dir", "AIPLOY_PKI_DIR", "startup", KindStartup},
	{"dns_addr", "AIPLOY_DNS_ADDR", "startup", KindStartup},
	// Reachability (§4.1.2): changed only through the guarded switch.
	{"exposure", "AIPLOY_EXPOSURE", "reachability", KindGuarded},
	{"tls_mode", "AIPLOY_TLS_MODE", "reachability", KindGuarded},
	{"acme_email", "AIPLOY_ACME_EMAIL", "reachability", KindGuarded},
	{"mtls_mode", "AIPLOY_MTLS_MODE", "reachability", KindGuarded},
	{"mtls_enroll_cidrs", "AIPLOY_MTLS_ENROLL_CIDRS", "reachability", KindGuarded},
	// mTLS runtime setting.
	{"mtls_cert_ttl_hours", "AIPLOY_MTLS_CERT_TTL_HOURS", "mtls", KindRuntime},
	// Monitoring (§4.1.1).
	{"monitor_interval_sec", "AIPLOY_MONITOR_INTERVAL_SEC", "monitoring", KindRuntime},
	{"monitor_fail_threshold", "AIPLOY_MONITOR_FAIL_THRESHOLD", "monitoring", KindRuntime},
	{"monitor_auto_rollback", "AIPLOY_MONITOR_AUTO_ROLLBACK", "monitoring", KindRuntime},
	{"monitor_webhook_url", "AIPLOY_MONITOR_WEBHOOK_URL", "monitoring", KindRuntime},
	// Volumes (phase C4).
	{"volume_default_quota", "AIPLOY_VOLUME_DEFAULT_QUOTA", "volumes", KindRuntime},
	{"volume_quota_action", "AIPLOY_VOLUME_QUOTA_ACTION", "volumes", KindRuntime},
	{"volume_check_interval_sec", "AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "volumes", KindRuntime},
	// Egress (phase C3).
	{"egress_allow_private", "AIPLOY_EGRESS_ALLOW_PRIVATE", "egress", KindRuntime},
	// GitHub App (phase C6).
	{"github_api_url", "AIPLOY_GITHUB_API_URL", "github", KindRuntime},
	// Repositories.
	{"allow_local_repos", "AIPLOY_ALLOW_LOCAL_REPOS", "repositories", KindRuntime},
	// Loop intervals of the platform (phase D: previously environment
	// variables only).
	{"reconcile_interval_sec", "AIPLOY_RECONCILE_INTERVAL_SEC", "intervals", KindRuntime},
	{"port_refresh_interval_sec", "AIPLOY_PORT_REFRESH_INTERVAL_SEC", "intervals", KindRuntime},
	{"metrics_interval_sec", "AIPLOY_METRICS_INTERVAL_SEC", "intervals", KindRuntime},
	// Beta backups with restic (phase 4).
	{"backup_repo", "AIPLOY_BACKUP_REPO", "backup", KindRuntime},
	{"backup_passphrase_file", "AIPLOY_BACKUP_PASSPHRASE_FILE", "backup", KindRuntime},
	{"backup_restic_env_file", "AIPLOY_BACKUP_RESTIC_ENV_FILE", "backup", KindRuntime},
}

// SettingKeys returns the registered settings in their stable order.
func SettingKeys() []SettingKey {
	return append([]SettingKey(nil), settingKeys...)
}

// SettingByKey returns the registry entry of a key.
func SettingByKey(key string) (SettingKey, bool) {
	for _, sk := range settingKeys {
		if sk.Key == key {
			return sk, true
		}
	}
	return SettingKey{}, false
}

// ApplySetting parses one setting value strictly and writes it into c. The
// API uses it: an out-of-range or unparsable value is an error, never a
// silent normalization (Load keeps normalizing as before). The value is
// validated on its own; the whole-configuration rules stay with Validate.
func ApplySetting(c *Config, key, value string) error {
	switch key {
	case "domain":
		if !validHostname(value) {
			return fmt.Errorf("domain %q is not a valid hostname (labels of letters, digits and hyphens)", value)
		}
		c.Domain = value
	case "listen":
		if err := validListenValue(value); err != nil {
			return err
		}
		c.Listen = value
	case "state_dir":
		if err := validCaddyPath("state_dir", value); err != nil {
			return err
		}
		c.StateDir = value
	case "dashboard_listen":
		if value != "" && !isLoopbackListen(value) {
			return fmt.Errorf("dashboard_listen must be a loopback IP address (127.0.0.0/8 or ::1) or empty, got %q", value)
		}
		c.DashboardListen = value
	case "agent_ui_listen":
		if value != "" && !isLoopbackListen(value) {
			return fmt.Errorf("agent_ui_listen must be a loopback IP address (127.0.0.0/8 or ::1) or empty, got %q", value)
		}
		c.AgentUIListen = value
	case "agent_ui_upstream":
		if !isLoopbackListen(value) {
			return fmt.Errorf("agent_ui_upstream must be a loopback IP address (127.0.0.0/8 or ::1), got %q", value)
		}
		c.AgentUIUpstream = value
	case "agent_ui_host":
		if value != "" && !validHostname(value) {
			return fmt.Errorf("agent_ui_host %q is not a valid hostname (labels of letters, digits and hyphens)", value)
		}
		c.AgentUIHost = value
	case "enroll_listen":
		if !isLoopbackListen(value) {
			return fmt.Errorf("enroll_listen must always be a loopback IP address (127.0.0.0/8 or ::1), got %q", value)
		}
		c.EnrollListen = value
	case "caddy_admin_socket":
		if err := validCaddyPath("caddy_admin_socket", value); err != nil {
			return err
		}
		c.CaddyAdminSock = value
	case "caddy_config_path":
		if err := validCaddyPath("caddy_config_path", value); err != nil {
			return err
		}
		c.CaddyConfigPath = value
	case "ca_dir":
		if err := validCaddyPath("ca_dir", value); err != nil {
			return err
		}
		c.CADir = value
	case "ca_mode":
		switch value {
		case CAModeManaged, CAModeOffline:
			c.CAMode = value
		default:
			return fmt.Errorf("ca_mode must be %s or %s, got %q", CAModeManaged, CAModeOffline, value)
		}
	case "pki_dir":
		if err := validCaddyPath("pki_dir", value); err != nil {
			return err
		}
		c.PKIDir = value
	case "dns_addr":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("dns_addr must not contain whitespace: %q", value)
		}
		c.DNSAddr = value
	case "exposure":
		switch value {
		case "lan", "public":
			c.Exposure = value
		default:
			return fmt.Errorf("exposure must be lan or public, got %q", value)
		}
	case "tls_mode":
		switch value {
		case "internal", "acme":
			c.TLSMode = value
		default:
			return fmt.Errorf("tls_mode must be internal or acme, got %q", value)
		}
	case "acme_email":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("acme_email must not contain whitespace: %q", value)
		}
		c.ACMEEmail = value
	case "mtls_mode":
		switch value {
		case MTLSOff, MTLSOptional, MTLSRequired:
			c.MTLSMode = value
		default:
			return fmt.Errorf("mtls_mode must be %s, %s or %s, got %q", MTLSOff, MTLSOptional, MTLSRequired, value)
		}
	case "mtls_enroll_cidrs":
		for _, cidr := range splitCIDRs(value) {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("mtls_enroll_cidrs: %q is not a valid CIDR (%v)", cidr, err)
			}
		}
		c.MTLSEnrollCIDRs = value
	case "mtls_cert_ttl_hours":
		n, err := parseIntStrict(value)
		if err != nil {
			return err
		}
		if n < MinCertTTLHours || n > MaxCertTTLHours {
			return fmt.Errorf("mtls_cert_ttl_hours must be between %d and %d, got %d", MinCertTTLHours, MaxCertTTLHours, n)
		}
		c.MTLSCertTTLHours = n
	case "monitor_interval_sec":
		n, err := parseMinInt(value, MinMonitorIntervalSec)
		if err != nil {
			return err
		}
		c.MonitorIntervalSec = n
	case "monitor_fail_threshold":
		n, err := parseMinInt(value, MinMonitorFailThreshold)
		if err != nil {
			return err
		}
		c.MonitorFailThreshold = n
	case "monitor_auto_rollback":
		b, err := parseBoolStrict(value)
		if err != nil {
			return err
		}
		c.MonitorAutoRollback = b
	case "monitor_webhook_url":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("monitor_webhook_url must not contain whitespace: %q", value)
		}
		c.MonitorWebhookURL = value
	case "volume_default_quota":
		if strings.TrimSpace(value) != "" {
			if _, err := ParseQuotaBytes(value); err != nil {
				return fmt.Errorf("volume_default_quota: %v", err)
			}
		}
		c.VolumeDefaultQuota = value
	case "volume_quota_action":
		switch value {
		case VolumeQuotaActionBlock, VolumeQuotaActionStop:
			c.VolumeQuotaAction = value
		default:
			return fmt.Errorf("volume_quota_action must be %s or %s, got %q", VolumeQuotaActionBlock, VolumeQuotaActionStop, value)
		}
	case "volume_check_interval_sec":
		n, err := parseMinInt(value, MinVolumeCheckIntervalSec)
		if err != nil {
			return err
		}
		c.VolumeCheckIntervalSec = n
	case "egress_allow_private":
		b, err := parseBoolStrict(value)
		if err != nil {
			return err
		}
		c.EgressAllowPrivate = strconv.FormatBool(b)
	case "github_api_url":
		if err := validGitHubURL(value); err != nil {
			return err
		}
		c.GitHubAPIURL = value
	case "allow_local_repos":
		b, err := parseBoolStrict(value)
		if err != nil {
			return err
		}
		c.AllowLocalRepos = b
	case "reconcile_interval_sec":
		n, err := parseMinInt(value, MinReconcileIntervalSec)
		if err != nil {
			return err
		}
		c.ReconcileIntervalSec = n
	case "port_refresh_interval_sec":
		n, err := parseMinInt(value, MinPortRefreshIntervalSec)
		if err != nil {
			return err
		}
		c.PortRefreshIntervalSec = n
	case "metrics_interval_sec":
		n, err := parseMinInt(value, MinMetricsIntervalSec)
		if err != nil {
			return err
		}
		c.MetricsIntervalSec = n
	case "backup_repo":
		if strings.ContainsAny(value, " \t\r\n") {
			// The value can carry a password (restic URLs) — it must not
			// be quoted into the error message: the message ends up in the
			// API answer and in the journal.
			return fmt.Errorf("backup_repo must not contain whitespace")
		}
		c.BackupRepo = value
	case "backup_passphrase_file":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("backup_passphrase_file must not contain whitespace: %q", value)
		}
		c.BackupPassFile = value
	case "backup_restic_env_file":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("backup_restic_env_file must not contain whitespace: %q", value)
		}
		c.BackupResticEnvFile = value
	default:
		return fmt.Errorf("unknown setting: %s", key)
	}
	return nil
}

// ReadSetting returns the current value of a registered setting as a
// string: booleans as "true"/"false", integers decimal, strings as they
// are (an unset string is the empty string). The second return reports
// whether the key is registered.
func ReadSetting(c Config, key string) (string, bool) {
	switch key {
	case "domain":
		return c.Domain, true
	case "listen":
		return c.Listen, true
	case "state_dir":
		return c.StateDir, true
	case "dashboard_listen":
		return c.DashboardListen, true
	case "agent_ui_listen":
		return c.AgentUIListen, true
	case "agent_ui_upstream":
		return c.AgentUIUpstream, true
	case "agent_ui_host":
		return c.AgentUIHost, true
	case "enroll_listen":
		return c.EnrollListen, true
	case "caddy_admin_socket":
		return c.CaddyAdminSock, true
	case "caddy_config_path":
		return c.CaddyConfigPath, true
	case "ca_dir":
		return c.CADir, true
	case "ca_mode":
		return c.CAMode, true
	case "pki_dir":
		return c.PKIDir, true
	case "dns_addr":
		return c.DNSAddr, true
	case "exposure":
		return c.Exposure, true
	case "tls_mode":
		return c.TLSMode, true
	case "acme_email":
		return c.ACMEEmail, true
	case "mtls_mode":
		return c.MTLSMode, true
	case "mtls_enroll_cidrs":
		return c.MTLSEnrollCIDRs, true
	case "mtls_cert_ttl_hours":
		return strconv.Itoa(c.MTLSCertTTLHours), true
	case "monitor_interval_sec":
		return strconv.Itoa(c.MonitorIntervalSec), true
	case "monitor_fail_threshold":
		return strconv.Itoa(c.MonitorFailThreshold), true
	case "monitor_auto_rollback":
		return strconv.FormatBool(c.MonitorAutoRollback), true
	case "monitor_webhook_url":
		return c.MonitorWebhookURL, true
	case "volume_default_quota":
		return c.VolumeDefaultQuota, true
	case "volume_quota_action":
		return c.VolumeQuotaAction, true
	case "volume_check_interval_sec":
		return strconv.Itoa(c.VolumeCheckIntervalSec), true
	case "egress_allow_private":
		// An empty raw value behaves like "false" (Validate); show the
		// canonical boolean.
		if c.EgressAllowPrivate == "" {
			return "false", true
		}
		return c.EgressAllowPrivate, true
	case "github_api_url":
		return c.GitHubAPIURL, true
	case "allow_local_repos":
		return strconv.FormatBool(c.AllowLocalRepos), true
	case "reconcile_interval_sec":
		return strconv.Itoa(c.ReconcileIntervalSec), true
	case "port_refresh_interval_sec":
		return strconv.Itoa(c.PortRefreshIntervalSec), true
	case "metrics_interval_sec":
		return strconv.Itoa(c.MetricsIntervalSec), true
	case "backup_repo":
		return c.BackupRepo, true
	case "backup_passphrase_file":
		return c.BackupPassFile, true
	case "backup_restic_env_file":
		return c.BackupResticEnvFile, true
	}
	return "", false
}

// strict parser helpers -------------------------------------------------------------

func parseIntStrict(value string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("must be an integer, got %q", value)
	}
	return n, nil
}

// parseMinInt parses an integer that must be at least min.
func parseMinInt(value string, min int) (int, error) {
	n, err := parseIntStrict(value)
	if err != nil {
		return 0, err
	}
	if n < min {
		return 0, fmt.Errorf("must be at least %d, got %d", min, n)
	}
	return n, nil
}

func parseBoolStrict(value string) (bool, error) {
	switch strings.TrimSpace(value) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("must be true or false, got %q", value)
}

// validListenValue checks the host:port shape of a listener value.
func validListenValue(value string) error {
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("must not contain whitespace: %q", value)
	}
	if _, _, err := net.SplitHostPort(value); err != nil {
		return fmt.Errorf("must be host:port: %q (%v)", value, err)
	}
	return nil
}

// validGitHubURL is the github_api_url rule of Validate, reusable for
// ApplySetting: https everywhere, plain http only for loopback hosts.
func validGitHubURL(value string) error {
	if strings.TrimSpace(value) == "" {
		return nil // unset: GitHubAPI() falls back to the default
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("github_api_url must not contain whitespace, got %q", value)
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return fmt.Errorf("github_api_url must be an absolute URL with a host, got %q", value)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("github_api_url must be an https URL (plain http is allowed only for loopback hosts), got %q", value)
		}
	default:
		return fmt.Errorf("github_api_url must be an https URL, got %q", value)
	}
	return nil
}

// splitCIDRs splits a comma-separated CIDR list (empty entries dropped).
func splitCIDRs(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
