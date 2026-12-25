package config

import (
	"strings"
	"testing"
)

// The agent cockpit keys (spec 08 §2.2): the name of the agent container
// and the environment file of Caddy that carries the Basic header of the
// OpenCode server.
func TestAgentCockpitKeys(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"

	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIContainerName != DefaultAgentUIContainer {
		t.Errorf("agent_ui_container = %q, want %q", cfg.AgentUIContainerName, DefaultAgentUIContainer)
	}
	if cfg.AgentUIEnvFilePath != DefaultAgentUIEnvFile {
		t.Errorf("agent_ui_env_file = %q, want %q", cfg.AgentUIEnvFilePath, DefaultAgentUIEnvFile)
	}
	if got := cfg.AgentUIContainer(); got != "aiploy-agent-ui" {
		t.Errorf("AgentUIContainer() = %q, want aiploy-agent-ui", got)
	}
	if got := cfg.AgentUIEnvFile(); got != "/etc/aiploy/agent-ui.env" {
		t.Errorf("AgentUIEnvFile() = %q, want /etc/aiploy/agent-ui.env", got)
	}

	// The file overrides the default.
	cfg, err = Load(writeConfig(t, base+"agent_ui_container: agent-01\nagent_ui_env_file: /etc/aiploy/other.env\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cfg.AgentUIContainer(); got != "agent-01" {
		t.Errorf("AgentUIContainer() = %q, want agent-01", got)
	}
	if got := cfg.AgentUIEnvFile(); got != "/etc/aiploy/other.env" {
		t.Errorf("AgentUIEnvFile() = %q, want /etc/aiploy/other.env", got)
	}

	// The accessors fall back to the defaults when the value is empty.
	empty := Defaults()
	empty.AgentUIContainerName = ""
	empty.AgentUIEnvFilePath = ""
	if got := empty.AgentUIContainer(); got != DefaultAgentUIContainer {
		t.Errorf("AgentUIContainer() = %q, want the default %q", got, DefaultAgentUIContainer)
	}
	if got := empty.AgentUIEnvFile(); got != DefaultAgentUIEnvFile {
		t.Errorf("AgentUIEnvFile() = %q, want the default %q", got, DefaultAgentUIEnvFile)
	}
}

// The name of the container: not empty, lowercase letters, digits and
// hyphens only, at most 63 characters.
func TestAgentContainerNameRule(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"
	for _, name := range []string{"aiploy-agent-ui", "agent01", "a", strings.Repeat("a", 63)} {
		if _, err := Load(writeConfig(t, base+"agent_ui_container: "+name+"\n")); err != nil {
			t.Errorf("the container name %q must be accepted: %v", name, err)
		}
	}
	for _, name := range []string{"", "Agent-UI", "agent_ui", "agent 01", "agent.01", strings.Repeat("a", 64)} {
		if _, err := Load(writeConfig(t, base+"agent_ui_container: "+name+"\n")); err == nil {
			t.Errorf("the container name %q must be refused", name)
		}
	}
}

// The environment file of Caddy: an absolute path.
func TestAgentEnvFileRule(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"
	if _, err := Load(writeConfig(t, base+"agent_ui_env_file: /etc/aiploy/agent-ui.env\n")); err != nil {
		t.Errorf("an absolute agent_ui_env_file must be accepted: %v", err)
	}
	for _, path := range []string{"", "agent-ui.env", "./agent-ui.env", "etc/aiploy/agent-ui.env"} {
		if _, err := Load(writeConfig(t, base+"agent_ui_env_file: "+path+"\n")); err == nil {
			t.Errorf("the agent_ui_env_file %q must be refused", path)
		}
	}
}

// The environment variables of the cockpit: the generic name of the
// registry.
func TestAgentCockpitEnvNames(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"

	t.Setenv("AIPLOY_AGENT_UI_CONTAINER", "agent-02")
	t.Setenv("AIPLOY_AGENT_UI_ENV_FILE", "/etc/aiploy/agent-02.env")
	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIContainerName != "agent-02" || cfg.AgentUIEnvFilePath != "/etc/aiploy/agent-02.env" {
		t.Fatalf("the environment must override the defaults: %+v", cfg)
	}
}

// The registry of the settings: the cockpit keys are start-up settings.
func TestAgentCockpitStartupKind(t *testing.T) {
	for _, key := range []string{"agent_ui_container", "agent_ui_env_file"} {
		sk, ok := SettingByKey(key)
		if !ok {
			t.Fatalf("%s is not registered", key)
		}
		if sk.Kind != KindStartup {
			t.Errorf("%s: kind = %v, want startup", key, sk.Kind)
		}
	}
}

// The keys of the old gate are gone: they are not registered any more and
// the file parser ignores them silently.
func TestAgentUIKeysAreGone(t *testing.T) {
	for _, key := range []string{"agent_ui_listen", "agent_ui_upstream", "agent_ui_host"} {
		if _, ok := SettingByKey(key); ok {
			t.Errorf("%s must not be registered any more", key)
		}
	}
	clearSettingEnv(t)
	cfg, err := Load(writeConfig(t, "domain: test.local\nagent_ui_listen: 127.0.0.1:8083\nagent_ui_host: opencode.test.local\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIContainer() != DefaultAgentUIContainer {
		t.Errorf("an unknown key must not change the container name: %q", cfg.AgentUIContainer())
	}
}

// ApplySetting is strict, like every other key.
func TestAgentCockpitApplySetting(t *testing.T) {
	c := Defaults()
	if err := ApplySetting(&c, "agent_ui_container", "Agent-UI"); err == nil {
		t.Error("an invalid agent_ui_container must be refused")
	}
	if err := ApplySetting(&c, "agent_ui_env_file", "agent-ui.env"); err == nil {
		t.Error("a relative agent_ui_env_file must be refused")
	}
	if err := ApplySetting(&c, "agent_ui_container", "agent-01"); err != nil {
		t.Errorf("a valid agent_ui_container must be accepted: %v", err)
	}
	if err := ApplySetting(&c, "agent_ui_env_file", "/etc/aiploy/agent-01.env"); err != nil {
		t.Errorf("a valid agent_ui_env_file must be accepted: %v", err)
	}
	if v, ok := ReadSetting(c, "agent_ui_container"); !ok || v != "agent-01" {
		t.Errorf("ReadSetting(agent_ui_container) = %q, %v", v, ok)
	}
	if v, ok := ReadSetting(c, "agent_ui_env_file"); !ok || v != "/etc/aiploy/agent-01.env" {
		t.Errorf("ReadSetting(agent_ui_env_file) = %q, %v", v, ok)
	}
}

// The start-up error names the key.
func TestAgentCockpitErrorNamesTheKey(t *testing.T) {
	clearSettingEnv(t)
	_, err := Load(writeConfig(t, "domain: test.local\nagent_ui_container: Agent-UI\n"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "agent_ui_container") {
		t.Fatalf("the error does not name agent_ui_container: %v", err)
	}
	_, err = Load(writeConfig(t, "domain: test.local\nagent_ui_env_file: relative.env\n"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "agent_ui_env_file") {
		t.Fatalf("the error does not name agent_ui_env_file: %v", err)
	}
}
