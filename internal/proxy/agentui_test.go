package proxy

import (
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// agentUICfg is the configuration of a host with the agent-UI switched
// on (the gate on 8083, the OpenCode container on 4097).
func agentUICfg() config.Config {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.AgentUIListen = "127.0.0.1:8083"
	cfg.AgentUIUpstream = "127.0.0.1:4097"
	return cfg
}

// The agent-UI route is rendered when the gate is switched on — and not
// when it is off.
func TestRenderAgentUIRoute(t *testing.T) {
	cfg := agentUICfg()
	routes := []Route{{
		Host: cfg.AgentUIHostname(), Upstream: cfg.AgentUIUpstream,
		GateUpstream: cfg.AgentUIListen,
		Operator:     true, Platform: true, AgentUI: true,
	}}
	out := Render(cfg, routes)
	block := siteBlock(out, "https://opencode.example.com:443")
	if block == "" {
		t.Fatalf("the agent-UI site block is missing\n%s", out)
	}
	for _, want := range []string{
		"@gate path /__aiploy/*",
		"forward_auth 127.0.0.1:8083",
		"uri /__aiploy/auth",
		"reverse_proxy 127.0.0.1:4097",
		"reverse_proxy 127.0.0.1:8083",
		"header_up Authorization \"Basic {env.AIPLOY_AGENTUI_BASIC}\"",
		"header_up X-Real-IP {remote_host}",
		"header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}",
		"header_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}",
		"header_up -X-Aiploy-Proxy-Generation",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the agent-UI site block misses %q\n%s", want, block)
		}
	}
	// The cookies of the gate must not reach the container: the session
	// cookie IS the credential.
	if !strings.Contains(block, "header_up Cookie \"__Host-opencode_") {
		t.Errorf("the agent-UI site block must strip the cookies of the gate\n%s", block)
	}
	// The access is a password + TOTP gate, never a client certificate.
	if strings.Contains(block, "client_auth") {
		t.Errorf("the agent-UI site block must not carry client_auth\n%s", block)
	}
	// The :80 redirect exists like for every other site.
	if !strings.Contains(out, "http://opencode.example.com:80 {\n\tredir https://{host}{uri} 308\n}\n") {
		t.Errorf("the agent-UI :80 redirect is missing\n%s", out)
	}

	// Without the gate there is no agent-UI site.
	off := cfg
	off.AgentUIListen = ""
	out = Render(off, routes)
	if strings.Contains(out, "opencode.example.com:443") {
		t.Errorf("the agent-UI site must not be rendered without a gate\n%s", out)
	}
}

// RoutesFromStoreAddsAgentUIRoute builds a store with one environment.
func mustStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// The route of the agent-UI comes from the store (it is a platform route:
// an environment must not shadow it).
func TestRoutesFromStoreAddsAgentUIRoute(t *testing.T) {
	cfg := agentUICfg()
	st := mustStore(t)
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	var found *Route
	for i := range routes {
		if routes[i].Host == "opencode.example.com" {
			found = &routes[i]
		}
	}
	if found == nil {
		t.Fatalf("the agent-UI route is missing: %+v", routes)
	}
	if !found.AgentUI || !found.Platform || !found.Operator {
		t.Errorf("the agent-UI route must be an operator platform route: %+v", found)
	}
	if found.Upstream != cfg.AgentUIUpstream || found.GateUpstream != cfg.AgentUIListen {
		t.Errorf("the agent-UI route carries the wrong upstreams: %+v", found)
	}

	// Without the gate there is no route.
	cfg.AgentUIListen = ""
	routes, err = RoutesFromStore(cfg, st)
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	for _, r := range routes {
		if r.Host == "opencode.example.com" {
			t.Fatalf("the agent-UI route must not exist without a gate: %+v", routes)
		}
	}
}

// The hostname of the agent-UI is reserved: an environment route with it
// is skipped.
func TestRenderSkipsReservedAgentUIHost(t *testing.T) {
	cfg := agentUICfg()
	out := Render(cfg, []Route{
		{Host: "opencode.example.com", Upstream: "127.0.0.1:32768"},
		{Host: "opencode.dev.example.com", Upstream: "127.0.0.1:32769"},
	})
	if strings.Contains(out, "https://opencode.example.com:443") {
		t.Errorf("the reserved host must not be served for an environment\n%s", out)
	}
	if !strings.Contains(out, "https://opencode.dev.example.com:443") {
		t.Errorf("the environment of another name must be served\n%s", out)
	}
}

// The start-up verification of the agent-UI block.
func TestVerifyAgentUIRendered(t *testing.T) {
	cfg := agentUICfg()
	routes := []Route{{
		Host: cfg.AgentUIHostname(), Upstream: cfg.AgentUIUpstream,
		GateUpstream: cfg.AgentUIListen,
		Operator:     true, Platform: true, AgentUI: true,
	}}
	good := Render(cfg, routes)
	if err := VerifyAgentUIRendered(good, cfg); err != nil {
		t.Fatalf("the rendered agent-UI block must verify: %v", err)
	}

	// Without the gate nothing is verified.
	off := cfg
	off.AgentUIListen = ""
	if err := VerifyAgentUIRendered("", off); err != nil {
		t.Fatalf("without a gate nothing is verified: %v", err)
	}

	// A missing block fails.
	if err := VerifyAgentUIRendered("", cfg); err == nil {
		t.Fatal("a Caddyfile without the agent-UI block must not verify")
	}
	// A client_auth block fails (the access is password + TOTP).
	withAuth := strings.Replace(good,
		"https://opencode.example.com:443 {",
		"https://opencode.example.com:443 {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t}\n\t}", 1)
	if err := VerifyAgentUIRendered(withAuth, cfg); err == nil {
		t.Fatal("an agent-UI block with client_auth must not verify")
	}
	// A missing forward_auth fails.
	noAuth := strings.Replace(good, "forward_auth 127.0.0.1:8083", "reverse_proxy 127.0.0.1:8083", 1)
	if err := VerifyAgentUIRendered(noAuth, cfg); err == nil {
		t.Fatal("an agent-UI block without the forward_auth must not verify")
	}
	// A pending generation marker in the persisted file fails.
	withGen := strings.Replace(good, "header_up -X-Aiploy-Proxy-Generation",
		"header_up X-Aiploy-Proxy-Generation \"abc\"", 1)
	if err := VerifyAgentUIRendered(withGen, cfg); err == nil {
		t.Fatal("an agent-UI block with a pending generation marker must not verify")
	}
	// A Basic header with a secret in the file fails (the secret belongs
	// into the environment of Caddy).
	withSecret := strings.Replace(good, "header_up Authorization \"Basic {env.AIPLOY_AGENTUI_BASIC}\"",
		"header_up Authorization \"Basic b3BlbmNvZGU6c2VjcmV0\"", 1)
	if err := VerifyAgentUIRendered(withSecret, cfg); err == nil {
		t.Fatal("an agent-UI block with a literal Basic header must not verify")
	}
}

// The scope of the sessions lives in the store: the agent-UI uses its own
// population.
func TestSessionScopesAreDistinct(t *testing.T) {
	if store.SessionScopeDashboard == store.SessionScopeAgentUI {
		t.Fatal("the session scopes must differ")
	}
}
