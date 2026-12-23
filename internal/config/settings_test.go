package config

import (
	"strings"
	"testing"
)

// clearSettingEnv removes every AIPLOY_* variable the registry knows, so
// that a test does not see the environment of the machine or of another
// test.
func clearSettingEnv(t *testing.T) {
	t.Helper()
	for _, sk := range SettingKeys() {
		t.Setenv(sk.Env, "")
	}
}

// Every registered key has an environment variable of the generic rule.
func TestSettingKeysGenericEnvNames(t *testing.T) {
	for _, sk := range SettingKeys() {
		want := "AIPLOY_" + strings.ToUpper(sk.Key)
		if sk.Env != want {
			t.Errorf("%s: env = %q, want %q (AIPLOY_<KEY UPPER CASED>)", sk.Key, sk.Env, want)
		}
		if sk.Group == "" {
			t.Errorf("%s: group is empty", sk.Key)
		}
		switch sk.Kind {
		case KindRuntime, KindGuarded, KindStartup:
		default:
			t.Errorf("%s: kind = %q is unknown", sk.Key, sk.Kind)
		}
	}
	// Stable order: two calls return the same list.
	a := SettingKeys()
	b := SettingKeys()
	if len(a) != len(b) {
		t.Fatalf("SettingKeys is not stable: %d vs %d entries", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("SettingKeys is not stable at %d", i)
		}
	}
}

// The kinds: startup keys are read-only, the reachability settings are
// guarded, everything of §4.1.1 is runtime.
func TestSettingKinds(t *testing.T) {
	for _, key := range []string{"domain", "listen", "enroll_listen", "dashboard_listen",
		"state_dir", "caddy_admin_socket", "caddy_config_path", "ca_dir", "ca_mode",
		"pki_dir", "dns_addr"} {
		if sk, ok := SettingByKey(key); !ok || sk.Kind != KindStartup {
			t.Errorf("%s: kind = %v, want startup", key, sk.Kind)
		}
	}
	for _, key := range []string{"tls_mode", "exposure", "acme_email", "mtls_mode", "mtls_enroll_cidrs"} {
		if sk, ok := SettingByKey(key); !ok || sk.Kind != KindGuarded || sk.Group != "reachability" {
			t.Errorf("%s: kind = %v group = %q, want guarded/reachability", key, sk.Kind, sk.Group)
		}
	}
	for _, key := range []string{
		"monitor_interval_sec", "monitor_fail_threshold", "monitor_auto_rollback", "monitor_webhook_url",
		"volume_default_quota", "volume_quota_action", "volume_check_interval_sec",
		"egress_allow_private", "github_api_url", "allow_local_repos", "mtls_cert_ttl_hours",
		"reconcile_interval_sec", "port_refresh_interval_sec", "metrics_interval_sec",
		"backup_repo", "backup_passphrase_file", "backup_restic_env_file"} {
		if sk, ok := SettingByKey(key); !ok || sk.Kind != KindRuntime {
			t.Errorf("%s: kind = %v, want runtime", key, sk.Kind)
		}
	}
}

// ApplySetting is strict: an out-of-range integer is an error, never a
// silent normalization.
func TestApplySettingStrictRanges(t *testing.T) {
	cases := []struct {
		key   string
		value string
	}{
		{"monitor_interval_sec", "4"},
		{"monitor_interval_sec", "bogus"},
		{"monitor_fail_threshold", "0"},
		{"volume_check_interval_sec", "29"},
		{"reconcile_interval_sec", "4"},
		{"port_refresh_interval_sec", "9"},
		{"metrics_interval_sec", "29"},
		{"mtls_cert_ttl_hours", "0"},
		{"mtls_cert_ttl_hours", "8761"},
	}
	for _, tc := range cases {
		cfg := Defaults()
		if err := ApplySetting(&cfg, tc.key, tc.value); err == nil {
			t.Errorf("%s=%q: accepted, want an error", tc.key, tc.value)
		}
	}
	// The lower bounds themselves are accepted.
	for _, tc := range []struct{ key, value string }{
		{"monitor_interval_sec", "5"}, {"monitor_fail_threshold", "1"},
		{"volume_check_interval_sec", "30"}, {"reconcile_interval_sec", "5"},
		{"port_refresh_interval_sec", "10"}, {"metrics_interval_sec", "30"},
		{"mtls_cert_ttl_hours", "8760"},
	} {
		cfg := Defaults()
		if err := ApplySetting(&cfg, tc.key, tc.value); err != nil {
			t.Errorf("%s=%q: %v", tc.key, tc.value, err)
		}
	}
}

// ApplySetting validates enums, booleans, quotas, URLs, CIDRs and
// listeners on their own.
func TestApplySettingValueRules(t *testing.T) {
	ok := []struct{ key, value string }{
		{"volume_quota_action", "stop"},
		{"exposure", "public"},
		{"tls_mode", "acme"},
		{"mtls_mode", "required"},
		{"monitor_auto_rollback", "false"},
		{"allow_local_repos", "true"},
		{"egress_allow_private", "true"},
		{"volume_default_quota", "512M"},
		{"volume_default_quota", ""},
		{"github_api_url", "http://127.0.0.1:8080"},
		{"mtls_enroll_cidrs", "10.0.0.0/8, 192.168.1.0/24"},
		{"dashboard_listen", ""},
		{"dashboard_listen", "127.0.0.1:8082"},
		{"monitor_webhook_url", "http://127.0.0.1:9000/hook"},
	}
	for _, tc := range ok {
		cfg := Defaults()
		if err := ApplySetting(&cfg, tc.key, tc.value); err != nil {
			t.Errorf("%s=%q: %v", tc.key, tc.value, err)
		}
	}
	bad := []struct{ key, value string }{
		{"volume_quota_action", "kill"},
		{"exposure", "internet"},
		{"tls_mode", "letsencrypt"},
		{"mtls_mode", "strict"},
		{"monitor_auto_rollback", "yes"},
		{"egress_allow_private", "1"},
		{"volume_default_quota", "-5"},
		{"volume_default_quota", "huge"},
		{"github_api_url", "http://example.com"},
		{"github_api_url", "ftp://example.com"},
		{"github_api_url", "not a url"},
		{"mtls_enroll_cidrs", "10.0.0.0/8,bad"},
		{"dashboard_listen", "0.0.0.0:8082"},
		{"dashboard_listen", "localhost:8082"},
		{"unknown_key", "1"},
	}
	for _, tc := range bad {
		cfg := Defaults()
		if err := ApplySetting(&cfg, tc.key, tc.value); err == nil {
			t.Errorf("%s=%q: accepted, want an error", tc.key, tc.value)
		}
	}
	// The URL rule of github_api_url: https everywhere, plain http only
	// loopback — the production value is fine.
	cfg := Defaults()
	if err := ApplySetting(&cfg, "github_api_url", "https://api.github.com"); err != nil {
		t.Errorf("https URL: %v", err)
	}
}

// ReadSetting renders the values as strings: bools, ints, empty strings.
func TestReadSetting(t *testing.T) {
	cfg := Defaults()
	cfg.MonitorIntervalSec = 45
	cfg.MonitorAutoRollback = false
	cfg.AllowLocalRepos = true
	cfg.MonitorWebhookURL = ""
	if v, ok := ReadSetting(cfg, "monitor_interval_sec"); !ok || v != "45" {
		t.Errorf("monitor_interval_sec = %q ok=%v", v, ok)
	}
	if v, ok := ReadSetting(cfg, "monitor_auto_rollback"); !ok || v != "false" {
		t.Errorf("monitor_auto_rollback = %q ok=%v", v, ok)
	}
	if v, ok := ReadSetting(cfg, "allow_local_repos"); !ok || v != "true" {
		t.Errorf("allow_local_repos = %q ok=%v", v, ok)
	}
	if v, ok := ReadSetting(cfg, "monitor_webhook_url"); !ok || v != "" {
		t.Errorf("monitor_webhook_url = %q ok=%v (unset is the empty string)", v, ok)
	}
	if v, ok := ReadSetting(cfg, "egress_allow_private"); !ok || v != "false" {
		t.Errorf("egress_allow_private = %q ok=%v (the canonical boolean)", v, ok)
	}
	if v, ok := ReadSetting(cfg, "mtls_cert_ttl_hours"); !ok || v != "8760" {
		t.Errorf("mtls_cert_ttl_hours = %q ok=%v", v, ok)
	}
	if _, ok := ReadSetting(cfg, "no_such_key"); ok {
		t.Error("an unknown key is reported as not registered")
	}
}

// An empty enum value in the file keeps the default (exposure:, tls_mode:).
func TestReadFileEmptyEnumKeepsDefault(t *testing.T) {
	file, err := ReadFile(writeConfig(t, "domain: test.local\nexposure:\ntls_mode:\n"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if file.Config.Exposure != "lan" {
		t.Errorf("exposure = %q, want the default lan", file.Config.Exposure)
	}
	if file.Config.TLSMode != "internal" {
		t.Errorf("tls_mode = %q, want the default internal", file.Config.TLSMode)
	}
	if file.Present["exposure"] || file.Present["tls_mode"] {
		t.Error("an empty enum value must not count as present")
	}
	if !file.Present["domain"] {
		t.Error("domain must be marked present")
	}
}

// ApplyEnv applies every registered key through the generic rule; an empty
// value is ignored.
func TestApplyEnvGenericRule(t *testing.T) {
	clearSettingEnv(t)
	values := map[string]string{
		"AIPLOY_MONITOR_INTERVAL_SEC":      "12",
		"AIPLOY_VOLUME_DEFAULT_QUOTA":      "2G",
		"AIPLOY_ALLOW_LOCAL_REPOS":         "true",
		"AIPLOY_BACKUP_REPO":               "s3:bucket",
		"AIPLOY_RECONCILE_INTERVAL_SEC":    "30",
		"AIPLOY_PORT_REFRESH_INTERVAL_SEC": "15",
	}
	cfg := Defaults()
	ApplyEnv(&cfg, func(k string) string { return values[k] })
	if cfg.MonitorIntervalSec != 12 {
		t.Errorf("monitor_interval_sec = %d, want 12", cfg.MonitorIntervalSec)
	}
	if cfg.VolumeDefaultQuota != "2G" {
		t.Errorf("volume_default_quota = %q, want 2G", cfg.VolumeDefaultQuota)
	}
	if !cfg.AllowLocalRepos {
		t.Error("allow_local_repos = false, want true")
	}
	if cfg.BackupRepo != "s3:bucket" {
		t.Errorf("backup_repo = %q, want s3:bucket", cfg.BackupRepo)
	}
	if cfg.ReconcileIntervalSec != 30 {
		t.Errorf("reconcile_interval_sec = %d, want 30", cfg.ReconcileIntervalSec)
	}
	if cfg.PortRefreshIntervalSec != 15 {
		t.Errorf("port_refresh_interval_sec = %d, want 15", cfg.PortRefreshIntervalSec)
	}
	// An empty environment value is ignored (the default stays).
	cfg = Defaults()
	ApplyEnv(&cfg, func(string) string { return "" })
	if cfg != Defaults() {
		t.Error("an empty environment must not change the defaults")
	}
}

// Load keeps its semantics: file, environment, normalization, validation.
func TestLoadLayeredEqualsOldBehaviour(t *testing.T) {
	clearSettingEnv(t)
	path := writeConfig(t, "domain: test.local\nmonitor_interval_sec: 2\nexposure: lan\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// 2 is below the minimum: the normalizer turns it into the default.
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor_interval_sec = %d, want the normalized 30", cfg.MonitorIntervalSec)
	}
	// The environment wins over the file.
	t.Setenv("AIPLOY_MONITOR_INTERVAL_SEC", "7")
	t.Setenv("AIPLOY_TLS_MODE", "acme")
	t.Setenv("AIPLOY_ACME_EMAIL", "ops@example.com")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with environment: %v", err)
	}
	if cfg.MonitorIntervalSec != 7 {
		t.Errorf("monitor_interval_sec = %d, want 7 (environment)", cfg.MonitorIntervalSec)
	}
	if cfg.TLSMode != "acme" || cfg.ACMEEmail != "ops@example.com" {
		t.Errorf("reachability settings from the environment: tls=%q email=%q",
			cfg.TLSMode, cfg.ACMEEmail)
	}
	// An invalid environment value fails like today (fail-closed enums).
	t.Setenv("AIPLOY_TLS_MODE", "letsencrypt")
	if _, err := Load(path); err == nil {
		t.Error("an invalid tls_mode environment value must fail the start")
	}
}

// The new keys normalize below their minimum and validate above it.
func TestNormalizeNewIntervals(t *testing.T) {
	cfg := Defaults()
	cfg.ReconcileIntervalSec = 1
	cfg.PortRefreshIntervalSec = 1
	cfg.MetricsIntervalSec = 1
	Normalize(&cfg)
	if cfg.ReconcileIntervalSec != 120 || cfg.PortRefreshIntervalSec != 60 || cfg.MetricsIntervalSec != 60 {
		t.Errorf("Normalize fell back wrong: reconcile=%d port=%d metrics=%d",
			cfg.ReconcileIntervalSec, cfg.PortRefreshIntervalSec, cfg.MetricsIntervalSec)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("normalized configuration must validate: %v", err)
	}
}

// dashboard_listen: loopback or empty; anything else is a start-up error.
func TestValidateDashboardListen(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"
	if _, err := Load(writeConfig(t, base+"dashboard_listen: 127.0.0.1:8082\n")); err != nil {
		t.Errorf("loopback dashboard_listen must load: %v", err)
	}
	if _, err := Load(writeConfig(t, base+"dashboard_listen:\n")); err != nil {
		t.Errorf("an empty dashboard_listen must load: %v", err)
	}
	if _, err := Load(writeConfig(t, base+"dashboard_listen: 0.0.0.0:8082\n")); err == nil {
		t.Error("a non-loopback dashboard_listen must fail")
	}
	if _, err := Load(writeConfig(t, base+"dashboard_listen: localhost:8082\n")); err == nil {
		t.Error("the name localhost is not a loopback IP listener")
	}
}
