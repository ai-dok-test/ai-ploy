package config

import (
	"strings"
	"testing"
)

// The agent-UI keys (docs/plan/agent-ui.md §6.1): the gate, its upstream
// and the hostname of the web UI.
func TestAgentUIKeys(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"

	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// The agent-UI is OFF by default: an installation that only upgrades
	// aiployd must not get a new public hostname.
	if cfg.AgentUIListen != "" {
		t.Errorf("agent_ui_listen = %q, want empty (the agent-UI is off by default)", cfg.AgentUIListen)
	}
	if cfg.AgentUIEnabled() {
		t.Error("the agent-UI must be off by default")
	}
	if cfg.AgentUIUpstream != DefaultAgentUIUpstream {
		t.Errorf("agent_ui_upstream = %q, want %q", cfg.AgentUIUpstream, DefaultAgentUIUpstream)
	}
	if got := cfg.AgentUIHostname(); got != "opencode.test.local" {
		t.Errorf("agent_ui_host = %q, want opencode.test.local", got)
	}

	// The installer switches it on.
	cfg, err = Load(writeConfig(t, base+"agent_ui_listen: 127.0.0.1:8083\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.AgentUIEnabled() {
		t.Error("a configured agent_ui_listen must switch the agent-UI on")
	}

	// An empty agent_ui_listen switches the whole agent-UI off (no gate,
	// no route).
	cfg, err = Load(writeConfig(t, base+"agent_ui_listen:\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIEnabled() {
		t.Error("an empty agent_ui_listen must switch the agent-UI off")
	}

	// The loopback rule of the listeners: the gate and the upstream are
	// reachable through Caddy only.
	if _, err := Load(writeConfig(t, base+"agent_ui_listen: 0.0.0.0:8083\n")); err == nil {
		t.Error("a non-loopback agent_ui_listen must fail")
	}
	if _, err := Load(writeConfig(t, base+"agent_ui_upstream: 0.0.0.0:4097\n")); err == nil {
		t.Error("a non-loopback agent_ui_upstream must fail")
	}
	if _, err := Load(writeConfig(t, base+"agent_ui_listen: localhost:8083\n")); err == nil {
		t.Error("the name localhost is not a loopback IP listener")
	}

	// The hostname of the web UI.
	cfg, err = Load(writeConfig(t, base+"agent_ui_host: agent.test.local\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cfg.AgentUIHostname(); got != "agent.test.local" {
		t.Errorf("agent_ui_host = %q, want agent.test.local", got)
	}
	if _, err := Load(writeConfig(t, base+"agent_ui_host: not a hostname\n")); err == nil {
		t.Error("an invalid agent_ui_host must fail")
	}
	// A platform host must stay a platform host.
	for _, host := range []string{"api.test.local", "enroll.test.local", "ca.test.local", "ai-ploy.test.local", "test.local"} {
		if _, err := Load(writeConfig(t, base+"agent_ui_host: "+host+"\n")); err == nil {
			t.Errorf("the platform host %q must not be usable as agent_ui_host", host)
		}
	}
}

// The environment variables of the agent-UI: the generic name of the
// registry and the alternative name of the plan.
func TestAgentUIEnvNames(t *testing.T) {
	clearSettingEnv(t)
	base := "domain: test.local\n"

	t.Setenv("AIPLOY_AGENT_UI_LISTEN", "127.0.0.1:9999")
	t.Setenv("AIPLOY_AGENT_UI_UPSTREAM", "127.0.0.1:9998")
	t.Setenv("AIPLOY_AGENT_UI_HOST", "agent.test.local")
	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIListen != "127.0.0.1:9999" || cfg.AgentUIUpstream != "127.0.0.1:9998" {
		t.Fatalf("the environment must override the defaults: %+v", cfg)
	}
	if got := cfg.AgentUIHostname(); got != "agent.test.local" {
		t.Errorf("agent_ui_host = %q, want agent.test.local", got)
	}

	// The alternative names of the plan (AIPLOY_AGENTUI_…) work as well.
	clearSettingEnv(t)
	t.Setenv("AIPLOY_AGENTUI_LISTEN", "127.0.0.1:9997")
	t.Setenv("AIPLOY_AGENTUI_UPSTREAM", "127.0.0.1:9996")
	t.Setenv("AIPLOY_AGENTUI_HOST", "agent2.test.local")
	cfg, err = Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIListen != "127.0.0.1:9997" || cfg.AgentUIUpstream != "127.0.0.1:9996" {
		t.Fatalf("the alternative environment names must work: %+v", cfg)
	}
	if got := cfg.AgentUIHostname(); got != "agent2.test.local" {
		t.Errorf("agent_ui_host = %q, want agent2.test.local", got)
	}

	// The generic name wins when both are set.
	clearSettingEnv(t)
	t.Setenv("AIPLOY_AGENT_UI_LISTEN", "127.0.0.1:1111")
	t.Setenv("AIPLOY_AGENTUI_LISTEN", "127.0.0.1:2222")
	cfg, err = Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.AgentUIListen != "127.0.0.1:1111" {
		t.Errorf("the generic name must win, got %q", cfg.AgentUIListen)
	}
}

// The registry of the settings: the agent-UI keys are start-up settings.
func TestAgentUIStartupKind(t *testing.T) {
	for _, key := range []string{"agent_ui_listen", "agent_ui_upstream", "agent_ui_host"} {
		sk, ok := SettingByKey(key)
		if !ok {
			t.Fatalf("%s is not registered", key)
		}
		if sk.Kind != KindStartup {
			t.Errorf("%s: kind = %v, want startup", key, sk.Kind)
		}
	}
}

// ApplySetting is strict, like every other key.
func TestAgentUIApplySetting(t *testing.T) {
	c := Defaults()
	if err := ApplySetting(&c, "agent_ui_listen", "0.0.0.0:8083"); err == nil {
		t.Error("a non-loopback agent_ui_listen must be refused")
	}
	if err := ApplySetting(&c, "agent_ui_upstream", "0.0.0.0:4097"); err == nil {
		t.Error("a non-loopback agent_ui_upstream must be refused")
	}
	if err := ApplySetting(&c, "agent_ui_host", "not a hostname"); err == nil {
		t.Error("an invalid agent_ui_host must be refused")
	}
	if err := ApplySetting(&c, "agent_ui_listen", "127.0.0.1:8083"); err != nil {
		t.Errorf("a loopback agent_ui_listen must be accepted: %v", err)
	}
	if err := ApplySetting(&c, "agent_ui_host", "agent.test.local"); err != nil {
		t.Errorf("a valid agent_ui_host must be accepted: %v", err)
	}
	if v, ok := ReadSetting(c, "agent_ui_host"); !ok || v != "agent.test.local" {
		t.Errorf("ReadSetting(agent_ui_host) = %q, %v", v, ok)
	}
}

// The start-up error names the key.
func TestAgentUIErrorNamesTheKey(t *testing.T) {
	clearSettingEnv(t)
	_, err := Load(writeConfig(t, "domain: test.local\nagent_ui_listen: 0.0.0.0:8083\n"))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "agent_ui_listen") {
		t.Fatalf("the error does not name agent_ui_listen: %v", err)
	}
}
