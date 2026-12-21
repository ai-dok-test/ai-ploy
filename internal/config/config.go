package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	// CAPublicDir is the directory that the ca.<domain> site serves. It
	// contains only the root certificate; ca_dir may hold private keys and
	// is never served.
	CAPublicDir string `yaml:"ca_public_dir"`
	// EnrollListen is the loopback listener of the mTLS enrollment API
	// (phase C2). It is a separate listener behind enroll.<domain>.
	EnrollListen   string `yaml:"enroll_listen"`
	DNSAddr        string `yaml:"dns_addr"`
	Exposure       string `yaml:"exposure"`
	TLSMode        string `yaml:"tls_mode"`
	ACMEEmail      string `yaml:"acme_email"`
	BackupRepo     string `yaml:"backup_repo"`
	BackupPassFile string `yaml:"backup_passphrase_file"`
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

func Defaults() Config {
	return Config{
		Listen:          "127.0.0.1:8080",
		StateDir:        "/var/lib/aiploy",
		CaddyAdminSock:  "/run/caddy/admin.sock",
		CaddyConfigPath: "/var/lib/aiploy/caddy/Caddyfile",
		CADir:           managedCADir,
		CAMode:          CAModeManaged,
		CAPublicDir:     "/var/lib/aiploy/ca-public",
		EnrollListen:    "127.0.0.1:8081",
		Exposure:        "lan",
		TLSMode:         "internal",
		BackupRepo:      "/var/lib/aiploy/backups/restic",
		BackupPassFile:  "/etc/aiploy/restic-passphrase",

		MonitorIntervalSec:   30,
		MonitorFailThreshold: 3,
		MonitorAutoRollback:  true,
		MonitorWebhookURL:    "",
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
			case "ca_public_dir":
				cfg.CAPublicDir = v
			case "enroll_listen":
				cfg.EnrollListen = v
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
	if v := os.Getenv("AIPLOY_CA_PUBLIC_DIR"); v != "" {
		cfg.CAPublicDir = v
	}
	if v := os.Getenv("AIPLOY_ENROLL_LISTEN"); v != "" {
		cfg.EnrollListen = v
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
	cfg.MonitorIntervalSec = normalizeMonitorInterval(cfg.MonitorIntervalSec)
	cfg.MonitorFailThreshold = normalizeMonitorThreshold(cfg.MonitorFailThreshold)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	if cfg.Domain == "" {
		return cfg, fmt.Errorf("domain is not set (config or AIPLOY_DOMAIN)")
	}
	return cfg, nil
}

// Validate checks the CA configuration. An unknown ca_mode is an error (not
// a silent default), and the offline mode requires a ca_dir of its own that
// contains readable root.crt, intermediate.crt and intermediate.key — this
// checks readability, aiployd additionally checks the cryptographic
// consistency (pki.VerifyChain) before the first proxy reload.
func (c Config) Validate() error {
	switch c.CAMode {
	case CAModeManaged:
		return nil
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
		return nil
	default:
		return fmt.Errorf("ca_mode must be %s or %s, got %q (config or AIPLOY_CA_MODE)", CAModeManaged, CAModeOffline, c.CAMode)
	}
}

// CAPublicRootPath is the published root certificate that the ca.<domain>
// site serves.
func (c Config) CAPublicRootPath() string { return filepath.Join(c.CAPublicDir, "root.crt") }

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
