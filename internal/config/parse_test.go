package config

import (
	"testing"
)

// The file parser is YAML-tolerant (spec 05): surrounding quotes and a
// trailing " # comment" are stripped, so that the values the installer
// writes (dashboard_listen: "") mean what they say.
func TestReadFileStripsQuotesAndComments(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	cases := []struct {
		name string
		line string
		key  string
		want string
		// wantKnown is false for a key that is not in the registry: it
		// must be ignored completely.
		wantKnown bool
		// wantPresent is false when the line does not count as a present
		// key (an empty enum value keeps the default).
		wantPresent bool
	}{
		{
			name:        "empty dashboard as an empty quoted string",
			line:        `dashboard_listen: ""`,
			key:         "dashboard_listen",
			want:        "",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "dashboard listener without quotes",
			line:        "dashboard_listen: 127.0.0.1:8082",
			key:         "dashboard_listen",
			want:        "127.0.0.1:8082",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "domain in double quotes",
			line:        `domain: "test.local"`,
			key:         "domain",
			want:        "test.local",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "domain in single quotes",
			line:        "domain: 'test.local'",
			key:         "domain",
			want:        "test.local",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "domain with a trailing comment",
			line:        "domain: test.local # comment",
			key:         "domain",
			want:        "test.local",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "hash without a space is part of the value",
			line:        "domain: test.local#notacomment",
			key:         "domain",
			want:        "test.local#notacomment",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "hash inside quotes is part of the value",
			line:        `domain: "test.local # inside"`,
			key:         "domain",
			want:        "test.local # inside",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "a quoted value may contain a colon",
			line:        `monitor_webhook_url: "https://hooks.example.com/aiploy"`,
			key:         "monitor_webhook_url",
			want:        "https://hooks.example.com/aiploy",
			wantKnown:   true,
			wantPresent: true,
		},
		{
			name:        "an empty enum value keeps the default",
			line:        `exposure: ""`,
			key:         "exposure",
			want:        "lan",
			wantKnown:   true,
			wantPresent: false,
		},
		{
			name:        "an unknown key is ignored",
			line:        "unknown_key: value",
			key:         "unknown_key",
			want:        "",
			wantKnown:   false,
			wantPresent: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.line+"\n")
			file, err := ReadFile(path)
			if err != nil {
				t.Fatalf("read file: %v", err)
			}
			got, known := ReadSetting(file.Config, tc.key)
			if known != tc.wantKnown {
				t.Errorf("key %q known = %v, want %v", tc.key, known, tc.wantKnown)
			}
			if known && got != tc.want {
				t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
			}
			if present := file.Present[tc.key]; present != tc.wantPresent {
				t.Errorf("key %q present = %v, want %v", tc.key, present, tc.wantPresent)
			}
		})
	}
}

// The installer writes dashboard_listen: "" when the dashboard is switched
// off: the daemon must start with it (the value is empty, not the string
// `""`).
func TestLoadAcceptsEmptyQuotedDashboardListen(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	t.Setenv("AIPLOY_DOMAIN", "")
	t.Setenv("AIPLOY_DASHBOARD_LISTEN", "")
	path := writeConfig(t, "domain: test.local\ndashboard_listen: \"\"\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.DashboardListen != "" {
		t.Errorf("dashboard_listen = %q, want empty (the dashboard is off)", cfg.DashboardListen)
	}
}

// A quoted domain with a trailing comment loads: both are stripped.
func TestLoadAcceptsQuotedDomainWithComment(t *testing.T) {
	clearMonitorEnv(t)
	clearCAEnv(t)
	t.Setenv("AIPLOY_DOMAIN", "")
	path := writeConfig(t, "domain: \"test.local\" # the platform domain\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Domain != "test.local" {
		t.Errorf("domain = %q, want test.local", cfg.Domain)
	}
}
