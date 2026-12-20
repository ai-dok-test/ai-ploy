package config

import (
	"fmt"
	"os"
	"path/filepath"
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
}

func Defaults() Config {
	return Config{
		Listen:          "127.0.0.1:8080",
		StateDir:        "/var/lib/aiploy",
		CaddyAdminSock:  "/run/caddy/admin.sock",
		CaddyConfigPath: "/var/lib/aiploy/caddy/Caddyfile",
		CADir:           "/var/lib/caddy/.local/share/caddy/pki/authorities/local",
		Exposure:        "lan",
		TLSMode:         "internal",
		BackupRepo:      "/var/lib/aiploy/backups/restic",
		BackupPassFile:  "/etc/aiploy/restic-passphrase",
	}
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
			}
		}
	}
	if v := os.Getenv("AIPLOY_DOMAIN"); v != "" {
		cfg.Domain = v
	}
	if v := os.Getenv("AIPLOY_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	if cfg.Domain == "" {
		return cfg, fmt.Errorf("domain is not set (config or AIPLOY_DOMAIN)")
	}
	return cfg, nil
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
