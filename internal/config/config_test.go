package config

import (
	"os"
	"path/filepath"
	"testing"
)

// clearMonitorEnv removes the monitoring environment variables, so that the
// test does not depend on the environment of the machine.
func clearMonitorEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"AIPLOY_MONITOR_INTERVAL_SEC",
		"AIPLOY_MONITOR_FAIL_THRESHOLD",
		"AIPLOY_MONITOR_AUTO_ROLLBACK",
		"AIPLOY_MONITOR_WEBHOOK_URL",
	} {
		t.Setenv(k, "")
	}
}

// writeConfig writes a configuration file and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// The monitoring settings have defaults.
func TestConfigMonitorDefaults(t *testing.T) {
	clearMonitorEnv(t)
	cfg := Defaults()
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor interval = %d, want 30", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 3 {
		t.Errorf("monitor fail threshold = %d, want 3", cfg.MonitorFailThreshold)
	}
	if !cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = false, want true")
	}
	if cfg.MonitorWebhookURL != "" {
		t.Errorf("monitor webhook url = %q, want none", cfg.MonitorWebhookURL)
	}
}

// The monitoring settings are read from the configuration file.
func TestConfigMonitorFromFile(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, `domain: test.local
monitor_interval_sec: 45
monitor_fail_threshold: 5
monitor_auto_rollback: false
monitor_webhook_url: https://hooks.example.com/aiploy
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 45 {
		t.Errorf("monitor interval = %d, want 45", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 5 {
		t.Errorf("monitor fail threshold = %d, want 5", cfg.MonitorFailThreshold)
	}
	if cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = true, want false")
	}
	if cfg.MonitorWebhookURL != "https://hooks.example.com/aiploy" {
		t.Errorf("monitor webhook url = %q, want the url of the file", cfg.MonitorWebhookURL)
	}
}

// Without the settings in the file the defaults apply.
func TestConfigMonitorDefaultsWithoutFileSettings(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, "domain: test.local\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor interval = %d, want 30", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 3 {
		t.Errorf("monitor fail threshold = %d, want 3", cfg.MonitorFailThreshold)
	}
	if !cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = false, want true")
	}
	if cfg.MonitorWebhookURL != "" {
		t.Errorf("monitor webhook url = %q, want none", cfg.MonitorWebhookURL)
	}
}

// The environment wins over the file.
func TestConfigMonitorEnvOverridesFile(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, `domain: test.local
monitor_interval_sec: 45
monitor_fail_threshold: 5
monitor_auto_rollback: true
monitor_webhook_url: https://hooks.example.com/file
`)
	t.Setenv("AIPLOY_MONITOR_INTERVAL_SEC", "15")
	t.Setenv("AIPLOY_MONITOR_FAIL_THRESHOLD", "2")
	t.Setenv("AIPLOY_MONITOR_AUTO_ROLLBACK", "false")
	t.Setenv("AIPLOY_MONITOR_WEBHOOK_URL", "https://hooks.example.com/env")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 15 {
		t.Errorf("monitor interval = %d, want 15", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 2 {
		t.Errorf("monitor fail threshold = %d, want 2", cfg.MonitorFailThreshold)
	}
	if cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = true, want false")
	}
	if cfg.MonitorWebhookURL != "https://hooks.example.com/env" {
		t.Errorf("monitor webhook url = %q, want the url of the environment", cfg.MonitorWebhookURL)
	}
}

// The environment alone is enough: without a file the defaults apply for
// everything that is not set.
func TestConfigMonitorEnvOnly(t *testing.T) {
	clearMonitorEnv(t)
	t.Setenv("AIPLOY_DOMAIN", "test.local")
	t.Setenv("AIPLOY_MONITOR_INTERVAL_SEC", "20")
	t.Setenv("AIPLOY_MONITOR_FAIL_THRESHOLD", "7")
	t.Setenv("AIPLOY_MONITOR_AUTO_ROLLBACK", "false")
	t.Setenv("AIPLOY_MONITOR_WEBHOOK_URL", "https://hooks.example.com/env")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 20 {
		t.Errorf("monitor interval = %d, want 20", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 7 {
		t.Errorf("monitor fail threshold = %d, want 7", cfg.MonitorFailThreshold)
	}
	if cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = true, want false")
	}
	if cfg.MonitorWebhookURL != "https://hooks.example.com/env" {
		t.Errorf("monitor webhook url = %q, want the url of the environment", cfg.MonitorWebhookURL)
	}
}

// Invalid values fall back to the defaults: an interval below five seconds
// and a threshold below one are not usable.
func TestConfigMonitorInvalidValuesFallBack(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, `domain: test.local
monitor_interval_sec: 4
monitor_fail_threshold: 0
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor interval = %d, want 30", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 3 {
		t.Errorf("monitor fail threshold = %d, want 3", cfg.MonitorFailThreshold)
	}
}

// A value that is not a number falls back to the default as well.
func TestConfigMonitorUnparsableValuesFallBack(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, `domain: test.local
monitor_interval_sec: abc
monitor_fail_threshold: xyz
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor interval = %d, want 30", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 3 {
		t.Errorf("monitor fail threshold = %d, want 3", cfg.MonitorFailThreshold)
	}
}

// An invalid value in the environment falls back to the default too.
func TestConfigMonitorInvalidEnvValuesFallBack(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, `domain: test.local
monitor_interval_sec: 45
monitor_fail_threshold: 5
`)
	t.Setenv("AIPLOY_MONITOR_INTERVAL_SEC", "abc")
	t.Setenv("AIPLOY_MONITOR_FAIL_THRESHOLD", "0")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorIntervalSec != 30 {
		t.Errorf("monitor interval = %d, want 30", cfg.MonitorIntervalSec)
	}
	if cfg.MonitorFailThreshold != 3 {
		t.Errorf("monitor fail threshold = %d, want 3", cfg.MonitorFailThreshold)
	}
}

// A boolean that is neither "true" nor "false" keeps the value of the file.
func TestConfigMonitorInvalidEnvBoolKeepsFileValue(t *testing.T) {
	clearMonitorEnv(t)
	path := writeConfig(t, "domain: test.local\nmonitor_auto_rollback: false\n")
	t.Setenv("AIPLOY_MONITOR_AUTO_ROLLBACK", "maybe")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MonitorAutoRollback {
		t.Error("monitor auto rollback = true, want the value of the file (false)")
	}
}
