package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// clearCAEnv removes the CA environment variables, so that a test does not
// see the values of another test or of the machine.
func clearCAEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"AIPLOY_CA_MODE",
		"AIPLOY_ENROLL_LISTEN",
	} {
		t.Setenv(k, "")
	}
}

// writeOfflineCAFiles creates a readable offline CA directory (the file
// contents are placeholders; the readability is what Validate checks — the
// cryptographic check happens in aiployd via pki.VerifyChain).
func writeOfflineCAFiles(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root.crt", "intermediate.crt", "intermediate.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("placeholder\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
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

// The CA settings have defaults: managed mode and the loopback enrollment
// listener of the mTLS phase.
func TestConfigCADefaults(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	cfg := Defaults()
	cfg.Domain = "test.local"
	if cfg.CAMode != CAModeManaged {
		t.Errorf("ca_mode = %q, want %q", cfg.CAMode, CAModeManaged)
	}
	if cfg.EnrollListen != "127.0.0.1:8081" {
		t.Errorf("enroll_listen = %q", cfg.EnrollListen)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("defaults must validate: %v", err)
	}
}

// The CA settings are read from the configuration file and override the
// defaults.
func TestConfigCAFromFile(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	caDir := writeOfflineCAFiles(t, filepath.Join(t.TempDir(), "pki"))
	path := writeConfig(t, "domain: test.local\n"+
		"ca_mode: offline\n"+
		"ca_dir: "+caDir+"\n"+
		"enroll_listen: 127.0.0.1:9081\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.CAMode != CAModeOffline {
		t.Errorf("ca_mode = %q, want offline", cfg.CAMode)
	}
	if cfg.CADir != caDir {
		t.Errorf("ca_dir = %q, want %q", cfg.CADir, caDir)
	}
	if cfg.EnrollListen != "127.0.0.1:9081" {
		t.Errorf("enroll_listen = %q", cfg.EnrollListen)
	}
}

// The CA environment variables win over the file.
func TestConfigCAEnvOverridesFile(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	caDir := writeOfflineCAFiles(t, filepath.Join(t.TempDir(), "pki"))
	path := writeConfig(t, "domain: test.local\nca_mode: managed\nca_dir: "+caDir+"\n")
	t.Setenv("AIPLOY_CA_MODE", "offline")
	t.Setenv("AIPLOY_ENROLL_LISTEN", "127.0.0.1:9082")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.CAMode != CAModeOffline {
		t.Errorf("ca_mode = %q, want offline", cfg.CAMode)
	}
	if cfg.EnrollListen != "127.0.0.1:9082" {
		t.Errorf("enroll_listen = %q", cfg.EnrollListen)
	}
}

// An unknown ca_mode is a start-up error, not a silent default.
func TestConfigCAInvalidModeIsError(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, "domain: test.local\nca_mode: ofline\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unknown ca_mode")
	} else if !strings.Contains(err.Error(), "ca_mode") {
		t.Fatalf("error does not name ca_mode: %v", err)
	}
	// The same via the environment.
	path = writeConfig(t, "domain: test.local\n")
	t.Setenv("AIPLOY_CA_MODE", "strict")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unknown AIPLOY_CA_MODE")
	}
}

// The offline mode requires an explicit ca_dir: the managed default belongs
// to the Caddy-internal CA and holds its private keys.
func TestConfigOfflineRequiresExplicitCADir(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, "domain: test.local\nca_mode: offline\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for offline mode without ca_dir")
	} else if !strings.Contains(err.Error(), "ca_dir") {
		t.Fatalf("error does not name ca_dir: %v", err)
	}
}

// The offline mode requires readable root.crt, intermediate.crt and
// intermediate.key in ca_dir.
func TestConfigOfflineRequiresReadableFiles(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	dir := t.TempDir()
	path := writeConfig(t, "domain: test.local\nca_mode: offline\nca_dir: "+dir+"\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error while the CA files are missing")
	} else if !strings.Contains(err.Error(), "root.crt") {
		t.Fatalf("error does not name the missing file: %v", err)
	}
	// Only the root certificate is not enough either.
	if err := os.WriteFile(filepath.Join(dir, "root.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error while the intermediate is missing")
	} else if !strings.Contains(err.Error(), "intermediate.crt") {
		t.Fatalf("error does not name the missing file: %v", err)
	}
	// All three files: valid.
	writeOfflineCAFiles(t, dir)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.CAMode != CAModeOffline {
		t.Errorf("ca_mode = %q, want offline", cfg.CAMode)
	}
}

// The mTLS settings have defaults: off, a TTL of 168 hours and the pki
// directory next to the state directory.
func TestConfigMTLSDefaults(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	cfg := Defaults()
	cfg.Domain = "test.local"
	if cfg.MTLSMode != MTLSOff {
		t.Errorf("mtls_mode = %q, want off", cfg.MTLSMode)
	}
	if cfg.MTLSCertTTLHours != 8760 {
		t.Errorf("mtls_cert_ttl_hours = %d, want 8760", cfg.MTLSCertTTLHours)
	}
	if cfg.PKIDir != "/var/lib/aiploy/pki" {
		t.Errorf("pki_dir = %q", cfg.PKIDir)
	}
	if cfg.EnrollListen != "127.0.0.1:8081" {
		t.Errorf("enroll_listen = %q", cfg.EnrollListen)
	}
	if cfg.MTLSEnabled() {
		t.Error("mtls must be disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("defaults must validate: %v", err)
	}
}

// The mTLS settings are read from the file and the environment wins.
func TestConfigMTLSFromFileAndEnv(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, `domain: test.local
mtls_mode: optional
mtls_cert_ttl_hours: 72
mtls_enroll_cidrs: 10.0.0.0/8, 192.168.1.0/24
pki_dir: /tmp/aiploy-pki-test
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MTLSMode != MTLSOptional || !cfg.MTLSEnabled() {
		t.Errorf("mtls_mode = %q", cfg.MTLSMode)
	}
	if cfg.MTLSCertTTLHours != 72 || cfg.CertTTL() != 72*time.Hour {
		t.Errorf("mtls_cert_ttl_hours = %d", cfg.MTLSCertTTLHours)
	}
	if cfg.PKIDir != "/tmp/aiploy-pki-test" {
		t.Errorf("pki_dir = %q", cfg.PKIDir)
	}
	got := cfg.EnrollCIDRs()
	if len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "192.168.1.0/24" {
		t.Errorf("enroll cidrs = %v", got)
	}
	// The environment wins over the file.
	t.Setenv("AIPLOY_MTLS_MODE", "required")
	t.Setenv("AIPLOY_MTLS_CERT_TTL_HOURS", "48")
	t.Setenv("AIPLOY_MTLS_ENROLL_CIDRS", "172.16.0.0/12")
	t.Setenv("AIPLOY_PKI_DIR", "/tmp/aiploy-pki-env")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("load config with env: %v", err)
	}
	if cfg.MTLSMode != MTLSRequired || cfg.MTLSCertTTLHours != 48 || cfg.PKIDir != "/tmp/aiploy-pki-env" {
		t.Fatalf("env overrides lost: %+v", cfg)
	}
	if len(cfg.EnrollCIDRs()) != 1 || cfg.EnrollCIDRs()[0] != "172.16.0.0/12" {
		t.Errorf("env enroll cidrs = %v", cfg.EnrollCIDRs())
	}
}

// An unknown mtls_mode is a start-up error.
func TestConfigMTLSInvalidModeIsError(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, "domain: test.local\nmtls_mode: strict\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unknown mtls_mode")
	} else if !strings.Contains(err.Error(), "mtls_mode") {
		t.Fatalf("error does not name mtls_mode: %v", err)
	}
	t.Setenv("AIPLOY_MTLS_MODE", "Required")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err == nil {
		t.Fatal("expected an error for a case-mismatched AIPLOY_MTLS_MODE")
	}
}

// The certificate TTL is validated (out of range is a start-up error).
func TestConfigMTLSTTLRange(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_cert_ttl_hours: 0\n")); err == nil {
		t.Fatal("expected an error for a TTL of 0")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_cert_ttl_hours: 8761\n")); err == nil {
		t.Fatal("expected an error for a TTL above 8760")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_cert_ttl_hours: 8760\n")); err != nil {
		t.Fatalf("8760 must be valid: %v", err)
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_cert_ttl_hours: 1\n")); err != nil {
		t.Fatalf("1 must be valid: %v", err)
	}
}

// Unparsable CIDRs are a start-up error.
func TestConfigMTLSInvalidCIDRs(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, "domain: test.local\nmtls_enroll_cidrs: 10.0.0.0/8,not-a-cidr\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an invalid CIDR")
	} else if !strings.Contains(err.Error(), "not-a-cidr") {
		t.Fatalf("error does not name the bad CIDR: %v", err)
	}
}

// mtls_enroll_cidrs is mandatory when required meets public exposure.
func TestConfigMTLSCIDRsMandatoryForPublicRequired(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	path := writeConfig(t, "domain: test.local\nexposure: public\nmtls_mode: required\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for required+public without enroll CIDRs")
	} else if !strings.Contains(err.Error(), "mtls_enroll_cidrs") {
		t.Fatalf("error does not name mtls_enroll_cidrs: %v", err)
	}
	// With CIDRs the configuration is valid. Since phase D a public
	// exposure also requires tls_mode acme (with an acme_email).
	path = writeConfig(t, "domain: test.local\nexposure: public\nmtls_mode: required\nmtls_enroll_cidrs: 10.0.0.0/8\ntls_mode: acme\nacme_email: ops@example.com\n")
	if _, err := Load(path); err != nil {
		t.Fatalf("required+public with CIDRs and ACME must validate: %v", err)
	}
	// Without ACME the public configuration is invalid (phase D).
	path = writeConfig(t, "domain: test.local\nexposure: public\nmtls_mode: required\nmtls_enroll_cidrs: 10.0.0.0/8\n")
	if _, err := Load(path); err == nil {
		t.Fatal("public without tls_mode acme must be an error")
	}
	// required with lan exposure needs no CIDRs.
	path = writeConfig(t, "domain: test.local\nexposure: lan\nmtls_mode: required\n")
	if _, err := Load(path); err != nil {
		t.Fatalf("required+lan must validate without CIDRs: %v", err)
	}
}

// The mTLS validation also runs in offline mode — exactly the Pass 2
// configuration. A typo in mtls_mode must not silently disable mTLS there.
func TestConfigOfflineRunsMTLSValidation(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	caDir := writeOfflineCAFiles(t, filepath.Join(t.TempDir(), "pki"))
	base := "ca_mode: offline\nca_dir: " + caDir + "\n"

	// Offline + unknown mtls_mode -> error.
	if _, err := Load(writeConfig(t, "domain: test.local\n"+base+"mtls_mode: ofline\n")); err == nil {
		t.Error("offline + unknown mtls_mode must be an error")
	} else if !strings.Contains(err.Error(), "mtls_mode") {
		t.Errorf("error does not name mtls_mode: %v", err)
	}
	// Offline + TTL out of range -> error.
	if _, err := Load(writeConfig(t, "domain: test.local\n"+base+"mtls_cert_ttl_hours: 0\n")); err == nil {
		t.Error("offline + ttl 0 must be an error")
	}
	// Offline + unparsable CIDR -> error.
	if _, err := Load(writeConfig(t, "domain: test.local\n"+base+"mtls_enroll_cidrs: bad/cidr\n")); err == nil {
		t.Error("offline + invalid cidr must be an error")
	}
	// Offline + required + public without CIDRs -> error.
	if _, err := Load(writeConfig(t, "domain: test.local\nexposure: public\n"+base+"mtls_mode: required\n")); err == nil {
		t.Error("offline + required + public without cidrs must be an error")
	}
	// Offline + valid mTLS settings -> no error.
	if _, err := Load(writeConfig(t, "domain: test.local\n"+base+"mtls_mode: required\nmtls_enroll_cidrs: 10.0.0.0/8\n")); err != nil {
		t.Errorf("offline + valid mTLS settings must load: %v", err)
	}
}

// The listeners must be loopback: the binding and the CIDR filter depend on
// it. enroll_listen is always loopback, listen whenever mTLS is not off.
func TestConfigLoopbackListeners(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	// enroll_listen non-loopback is always an error.
	if _, err := Load(writeConfig(t, "domain: test.local\nenroll_listen: 0.0.0.0:8081\n")); err == nil {
		t.Error("a non-loopback enroll_listen must be an error")
	} else if !strings.Contains(err.Error(), "enroll_listen") {
		t.Errorf("error does not name enroll_listen: %v", err)
	}
	// listen non-loopback is an error with mTLS on.
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_mode: required\nlisten: 0.0.0.0:8080\n")); err == nil {
		t.Error("a non-loopback listen with mTLS must be an error")
	} else if !strings.Contains(err.Error(), "listen") {
		t.Errorf("error does not name listen: %v", err)
	}
	// listen non-loopback is fine with mTLS off.
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_mode: off\nlisten: 0.0.0.0:8080\n")); err != nil {
		t.Errorf("a non-loopback listen with mTLS off must load: %v", err)
	}
	// Loopback IP variants are accepted; the name "localhost" is not
	// (Go and Caddy can resolve it differently).
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_mode: required\nlisten: [::1]:8080\nenroll_listen: 127.0.0.1:8081\n")); err != nil {
		t.Errorf("loopback IP listeners must load: %v", err)
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nenroll_listen: localhost:8081\n")); err == nil {
		t.Error("the name localhost must not count as loopback")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nmtls_mode: required\nlisten: 127.0.0.2:8080\n")); err != nil {
		t.Errorf("any 127.0.0.0/8 address must count as loopback: %v", err)
	}
}

// acme_email is interpolated into the Caddyfile: whitespace is a start-up
// error.
func TestConfigACMEEmailNoWhitespace(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	if _, err := Load(writeConfig(t, "domain: test.local\ntls_mode: acme\nacme_email: ops@example.com\n")); err != nil {
		t.Errorf("a clean acme_email must load: %v", err)
	}
	if _, err := Load(writeConfig(t, "domain: test.local\ntls_mode: acme\nacme_email: ops@example.com, other@example.com\n")); err == nil {
		t.Error("an acme_email with whitespace must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nacme_email: ops@example.com\n")); err != nil {
		t.Errorf("acme_email is validated whenever it is set: %v", err)
	}
}

// The domain and the interpolated paths/listens are validated: an unusable
// value is a start-up error, not a broken reload.
func TestConfigCaddyfileInterpolationSafety(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	// Domain charset.
	if _, err := Load(writeConfig(t, "domain: smoke .invalid\n")); err == nil {
		t.Error("a domain with a space must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: smoke_in.valid\n")); err == nil {
		t.Error("an underscore domain must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: \n")); err == nil {
		t.Error("an empty domain must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: smoke.invalid\n")); err != nil {
		t.Errorf("a valid domain must load: %v", err)
	}
	// Path charset (no whitespace/newlines).
	caDir := writeOfflineCAFiles(t, filepath.Join(t.TempDir(), "pki"))
	if _, err := Load(writeConfig(t, "domain: test.local\nca_mode: offline\nca_dir: "+caDir+"\npki_dir: /tmp/a ploy\n")); err == nil {
		t.Error("a pki_dir with whitespace must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\ncaddy_admin_socket: /run/sock\n")); err != nil {
		t.Errorf("a clean caddy_admin_socket must load: %v", err)
	}
	if _, err := Load(writeConfig(t, "domain: test.local\ncaddy_admin_socket: /run/ca ddy.sock\n")); err == nil {
		t.Error("a caddy_admin_socket with whitespace must be an error")
	}
	// Listen values must parse as host:port.
	if _, err := Load(writeConfig(t, "domain: test.local\nenroll_listen: no-port\n")); err == nil {
		t.Error("an enroll_listen without port must be an error")
	}
	if _, err := Load(writeConfig(t, "domain: test.local\nlisten: 127.0.0.1 8080\n")); err == nil {
		t.Error("a listen with whitespace must be an error")
	}
}

// clearVolumeQuotaEnv removes the volume quota environment variables, so
// that a test does not see the values of the machine.
func clearVolumeQuotaEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"AIPLOY_VOLUME_DEFAULT_QUOTA",
		"AIPLOY_VOLUME_QUOTA_ACTION",
		"AIPLOY_VOLUME_CHECK_INTERVAL_SEC",
	} {
		t.Setenv(k, "")
	}
}

// ParseQuotaBytes understands the size formats of the quotas: binary
// multiples with the common suffixes and plain bytes. Garbage is an error.
func TestConfigParseQuotaBytes(t *testing.T) {
	cases := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"1G", 1 << 30, false},
		{"512M", 512 << 20, false},
		{"10GB", 10 << 30, false},
		{"100k", 100 << 10, false},
		{"1kib", 1 << 10, false},
		{"1073741824", 1 << 30, false},
		{"1.5G", int64(1.5 * (1 << 30)), false},
		{"0", 0, false},
		{" 2m ", 2 << 20, false},
		{"1 G", 1 << 30, false},
		{"", 0, true},
		{"   ", 0, true},
		{"1X", 0, true},
		{"banana", 0, true},
		{"-5", 0, true},
		{"G", 0, true},
	}
	for _, c := range cases {
		got, err := ParseQuotaBytes(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseQuotaBytes(%q) = %d, want an error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseQuotaBytes(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseQuotaBytes(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

// The volume quota settings have defaults: unlimited, block and 300 s.
func TestConfigVolumeQuotaDefaults(t *testing.T) {
	clearMonitorEnv(t)
	clearVolumeQuotaEnv(t)
	cfg := Defaults()
	cfg.Domain = "test.local"
	if cfg.VolumeDefaultQuota != "" {
		t.Errorf("volume_default_quota = %q, want none (unlimited)", cfg.VolumeDefaultQuota)
	}
	if cfg.VolumeQuotaAction != VolumeQuotaActionBlock {
		t.Errorf("volume_quota_action = %q, want %q", cfg.VolumeQuotaAction, VolumeQuotaActionBlock)
	}
	if cfg.VolumeCheckIntervalSec != 300 {
		t.Errorf("volume_check_interval_sec = %d, want 300", cfg.VolumeCheckIntervalSec)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("defaults must validate: %v", err)
	}
}

// The volume quota settings are read from the file and the environment
// wins.
func TestConfigVolumeQuotaFromFileAndEnv(t *testing.T) {
	clearMonitorEnv(t)
	clearVolumeQuotaEnv(t)
	path := writeConfig(t, `domain: test.local
volume_default_quota: 10G
volume_quota_action: stop
volume_check_interval_sec: 60
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if n, err := ParseQuotaBytes(cfg.VolumeDefaultQuota); err != nil || n != 10<<30 {
		t.Errorf("volume_default_quota = %q (%d, %v), want 10G", cfg.VolumeDefaultQuota, n, err)
	}
	if cfg.VolumeQuotaAction != VolumeQuotaActionStop {
		t.Errorf("volume_quota_action = %q, want stop", cfg.VolumeQuotaAction)
	}
	if cfg.VolumeCheckIntervalSec != 60 {
		t.Errorf("volume_check_interval_sec = %d, want 60", cfg.VolumeCheckIntervalSec)
	}

	// The environment wins over the file.
	t.Setenv("AIPLOY_VOLUME_DEFAULT_QUOTA", "512M")
	t.Setenv("AIPLOY_VOLUME_QUOTA_ACTION", "block")
	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "45")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("load config with env: %v", err)
	}
	if n, err := ParseQuotaBytes(cfg.VolumeDefaultQuota); err != nil || n != 512<<20 {
		t.Errorf("volume_default_quota = %q (%d, %v), want 512M from the environment", cfg.VolumeDefaultQuota, n, err)
	}
	if cfg.VolumeQuotaAction != VolumeQuotaActionBlock {
		t.Errorf("volume_quota_action = %q, want block from the environment", cfg.VolumeQuotaAction)
	}
	if cfg.VolumeCheckIntervalSec != 45 {
		t.Errorf("volume_check_interval_sec = %d, want 45 from the environment", cfg.VolumeCheckIntervalSec)
	}
}

// An unknown volume_quota_action is a start-up error — from the file as
// well as from the environment.
func TestConfigVolumeQuotaInvalidActionIsError(t *testing.T) {
	clearMonitorEnv(t)
	clearVolumeQuotaEnv(t)
	if _, err := Load(writeConfig(t, "domain: test.local\nvolume_quota_action: destroy\n")); err == nil {
		t.Error("expected an error for an unknown volume_quota_action")
	} else if !strings.Contains(err.Error(), "volume_quota_action") {
		t.Fatalf("error does not name volume_quota_action: %v", err)
	}
	t.Setenv("AIPLOY_VOLUME_QUOTA_ACTION", "halt")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err == nil {
		t.Error("expected an error for an unknown AIPLOY_VOLUME_QUOTA_ACTION")
	}
	// An empty value (a file line without a value) is an error too.
	t.Setenv("AIPLOY_VOLUME_QUOTA_ACTION", "")
	if _, err := Load(writeConfig(t, "domain: test.local\nvolume_quota_action:\n")); err == nil {
		t.Error("expected an error for an empty volume_quota_action")
	}
}

// volume_default_quota is parsed fail-closed: garbage must be a start-up
// error, not a silent unlimited.
func TestConfigVolumeQuotaInvalidDefaultQuotaIsError(t *testing.T) {
	clearMonitorEnv(t)
	clearVolumeQuotaEnv(t)
	if _, err := Load(writeConfig(t, "domain: test.local\nvolume_default_quota: banana\n")); err == nil {
		t.Error("expected an error for a garbage volume_default_quota")
	} else if !strings.Contains(err.Error(), "volume_default_quota") {
		t.Fatalf("error does not name volume_default_quota: %v", err)
	}
	t.Setenv("AIPLOY_VOLUME_DEFAULT_QUOTA", "10 XB")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err == nil {
		t.Error("expected an error for a garbage AIPLOY_VOLUME_DEFAULT_QUOTA")
	}
	// Valid sizes (including 0 = unlimited) are accepted.
	t.Setenv("AIPLOY_VOLUME_DEFAULT_QUOTA", "0")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err != nil {
		t.Errorf("volume_default_quota 0 (unlimited) must load: %v", err)
	}
}

// volume_check_interval_sec below the minimum and unparsable values fall
// back to the default (the loop must neither spin nor stop).
func TestConfigVolumeCheckIntervalNormalized(t *testing.T) {
	clearMonitorEnv(t)
	clearVolumeQuotaEnv(t)
	cases := []struct {
		in   string
		want int
	}{
		{"", 300},
		{"10", 300},
		{"29", 300},
		{"30", 30},
		{"45", 45},
		{"abc", 300},
	}
	for _, c := range cases {
		cfg, err := Load(writeConfig(t, "domain: test.local\nvolume_check_interval_sec: "+c.in+"\n"))
		if err != nil {
			t.Fatalf("load %q: %v", c.in, err)
		}
		if cfg.VolumeCheckIntervalSec != c.want {
			t.Errorf("volume_check_interval_sec %q -> %d, want %d", c.in, cfg.VolumeCheckIntervalSec, c.want)
		}
	}
	// The environment override is normalized as well.
	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "5")
	cfg, err := Load(writeConfig(t, "domain: test.local\nvolume_check_interval_sec: 60\n"))
	if err != nil {
		t.Fatalf("load with env: %v", err)
	}
	if cfg.VolumeCheckIntervalSec != 300 {
		t.Errorf("volume_check_interval_sec with a broken env value = %d, want 300", cfg.VolumeCheckIntervalSec)
	}
}

// clearGitHubAPIEnv removes the github_api_url environment variable, so
// that a test does not see the value of the machine.
func clearGitHubAPIEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AIPLOY_GITHUB_API_URL", "")
}

// The GitHub API URL has a default, is read from the file and the
// environment wins. GitHubAPI() trims the trailing slash and falls back to
// the default for an unset value.
func TestConfigGitHubAPIURLFromFileAndEnv(t *testing.T) {
	clearMonitorEnv(t)
	clearGitHubAPIEnv(t)
	cfg := Defaults()
	if cfg.GitHubAPIURL != "https://api.github.com" {
		t.Errorf("default github_api_url = %q", cfg.GitHubAPIURL)
	}
	if cfg.GitHubAPI() != "https://api.github.com" {
		t.Errorf("GitHubAPI() = %q", cfg.GitHubAPI())
	}
	path := writeConfig(t, "domain: test.local\ngithub_api_url: https://api.github.com/\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.GitHubAPIURL != "https://api.github.com/" {
		t.Errorf("github_api_url = %q, want the value of the file", cfg.GitHubAPIURL)
	}
	if cfg.GitHubAPI() != "https://api.github.com" {
		t.Errorf("GitHubAPI() = %q, want the URL without the trailing slash", cfg.GitHubAPI())
	}
	t.Setenv("AIPLOY_GITHUB_API_URL", "http://127.0.0.1:9999")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("load with env: %v", err)
	}
	if cfg.GitHubAPI() != "http://127.0.0.1:9999" {
		t.Errorf("GitHubAPI() with env = %q, want the mock URL", cfg.GitHubAPI())
	}
}

// The GitHub API URL is validated: https everywhere, plain http only for
// loopback hosts (the mock of the tests), garbage is a start-up error.
func TestConfigGitHubAPIURLValidation(t *testing.T) {
	clearMonitorEnv(t)
	clearGitHubAPIEnv(t)
	// Valid values.
	for _, ok := range []string{
		"https://api.github.com",
		"https://github.example.com/api/v3",
		"http://127.0.0.1:34567",
		"http://localhost:8088",
		"http://[::1]:8088",
	} {
		if _, err := Load(writeConfig(t, "domain: test.local\ngithub_api_url: "+ok+"\n")); err != nil {
			t.Errorf("%q must load: %v", ok, err)
		}
	}
	// Invalid values.
	for _, bad := range []string{
		"http://api.github.com", // plain http, public host
		"http://10.0.0.5:9000",  // plain http, private IP
		"api.github.com",        // no scheme
		"ftp://api.github.com",  // wrong scheme
	} {
		if _, err := Load(writeConfig(t, "domain: test.local\ngithub_api_url: "+bad+"\n")); err == nil {
			t.Errorf("%q must be refused", bad)
		} else if !strings.Contains(err.Error(), "github_api_url") {
			t.Errorf("error does not name github_api_url: %v", err)
		}
	}
	// Also via the environment (the value there is not trimmed).
	t.Setenv("AIPLOY_GITHUB_API_URL", "http://api.github.com")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err == nil {
		t.Error("a public plain http AIPLOY_GITHUB_API_URL must be an error")
	}
	t.Setenv("AIPLOY_GITHUB_API_URL", "https://api.github.com/x ")
	if _, err := Load(writeConfig(t, "domain: test.local\n")); err == nil {
		t.Error("an AIPLOY_GITHUB_API_URL with whitespace must be an error")
	}
}

// egress_allow_private (phase C3): default off, boolean-validated, both the
// config key and the environment override; an unknown value is a start-up
// error.
func TestConfigEgressAllowPrivateDefaultOff(t *testing.T) {
	t.Setenv("AIPLOY_EGRESS_ALLOW_PRIVATE", "")
	t.Setenv("AIPLOY_DOMAIN", "test.local")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.EgressAllowPrivateEnabled() {
		t.Error("egress_allow_private must be off by default")
	}
}

func TestConfigEgressAllowPrivateFromFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("domain: test.local\negress_allow_private: true\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("AIPLOY_EGRESS_ALLOW_PRIVATE", "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.EgressAllowPrivateEnabled() {
		t.Error("egress_allow_private: true must enable the opt-in")
	}
	// The environment wins over the file — including back to false.
	t.Setenv("AIPLOY_EGRESS_ALLOW_PRIVATE", "false")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.EgressAllowPrivateEnabled() {
		t.Error("AIPLOY_EGRESS_ALLOW_PRIVATE=false must disable the opt-in")
	}
}

func TestConfigEgressAllowPrivateInvalidIsError(t *testing.T) {
	for _, v := range []string{"yes", "TRUE", "1", "on"} {
		cfg := Defaults()
		cfg.Domain = "test.local"
		cfg.EgressAllowPrivate = v
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "egress_allow_private must be true or false") {
			t.Errorf("egress_allow_private=%q must fail validation, got %v", v, err)
		}
	}
	// The environment override is validated too.
	t.Setenv("AIPLOY_EGRESS_ALLOW_PRIVATE", "yes")
	t.Setenv("AIPLOY_DOMAIN", "test.local")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "egress_allow_private") {
		t.Errorf("invalid env override must fail Load, got %v", err)
	}
}
