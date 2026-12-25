package proxy

import (
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/agentcockpit"
	"aiploy/internal/config"
	"aiploy/internal/store"
)

// cockpitCfg is the configuration of a host with the dashboard switched on
// (the OpenCode container of the agent on 4097).
func cockpitCfg() config.Config {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	return cfg
}

// The dashboard route is the route with Operator:true AND Platform:true
// (RoutesFromStore adds the host ai-ploy.<domain>).
func dashboardRoute() Route {
	return Route{
		Host: "ai-ploy.example.com", Upstream: "127.0.0.1:8082",
		Operator: true, Platform: true,
	}
}

// The cockpit of the agent (spec 08 §3.1): the OpenCode server is served
// under /agent/ on the dashboard host — with the Basic header from the
// environment of Caddy — and everything else is the dashboard.
func TestRenderDashboardCarriesAgentRoute(t *testing.T) {
	cfg := cockpitCfg()
	out := Render(cfg, []Route{dashboardRoute()})
	block := siteBlock(out, "https://ai-ploy.example.com:443")
	if block == "" {
		t.Fatalf("the dashboard site block is missing\n%s", out)
	}
	for _, want := range []string{
		"handle_path /agent/*",
		"forward_auth 127.0.0.1:8082",
		"uri /__aiploy/agent-auth",
		"reverse_proxy " + agentcockpit.DefaultUpstream,
		"header_up Authorization \"{env.AIPLOY_AGENTUI_BASIC}\"",
		// The session cookie of the dashboard is the credential of the
		// operator: the container must not receive it.
		"header_up Cookie \"__Host-aiploy_session=[^;\\s]*\" \"\"",
		"header_up X-Real-IP {remote_host}",
		"reverse_proxy 127.0.0.1:8082",
		"header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}",
		"header_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}",
		"header_up -X-Aiploy-Proxy-Generation",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the dashboard site block misses %q\n%s", want, block)
		}
	}
	// The reverse_proxy of the dashboard lives in the handle block — a
	// bare reverse_proxy next to the handle blocks would swallow the
	// whole site.
	if strings.Contains(block, "\n\treverse_proxy ") {
		t.Errorf("the dashboard site block carries a top-level reverse_proxy\n%s", block)
	}
	// The prefix is stripped before the request reaches the container and
	// the session of the dashboard is checked before that (the forward_auth).
	if !strings.Contains(block, "handle_path /agent/* {\n\t\tforward_auth ") {
		t.Errorf("the cockpit route is not a handle_path block\n%s", block)
	}
	if !strings.Contains(block, "\t\treverse_proxy "+agentcockpit.DefaultUpstream+" {") {
		t.Errorf("the cockpit route does not proxy to the container\n%s", block)
	}
	// The access is the session of the dashboard, never a client
	// certificate.
	if strings.Contains(block, "client_auth") {
		t.Errorf("the dashboard site block must not carry client_auth\n%s", block)
	}
	// The :80 redirect exists like for every other site.
	if !strings.Contains(out, "http://ai-ploy.example.com:80 {\n\tredir https://{host}{uri} 308\n}\n") {
		t.Errorf("the dashboard :80 redirect is missing\n%s", out)
	}

	// The generation marker of a pending guarded switch goes into the
	// handle block of the dashboard.
	with := RenderGeneration(cfg, []Route{dashboardRoute()}, "a1b2c3d4")
	block = siteBlock(with, "https://ai-ploy.example.com:443")
	if !strings.Contains(block, "header_up X-Aiploy-Proxy-Generation \"a1b2c3d4\"") {
		t.Errorf("the dashboard site block misses the generation marker\n%s", block)
	}
}

// The site of the agent-UI is gone: the gate is not rendered any more
// and the platform adds no site for the container. The only forward_auth
// is the one of the cockpit — it asks the dashboard for the session of the
// operator.
func TestRenderHasNoGate(t *testing.T) {
	cfg := cockpitCfg()
	out := Render(cfg, []Route{dashboardRoute()})
	for _, gone := range []string{
		"@gate path",
		"https://opencode.example.com:443",
		"uri /__aiploy/auth",
		"forward_auth 127.0.0.1:8083",
	} {
		if strings.Contains(out, gone) {
			t.Errorf("the gate must be gone: %q is still in the configuration\n%s", gone, out)
		}
	}
	// The forward_auth of the cockpit asks the dashboard (the session of the
	// operator) — not the listener of the old gate.
	if !strings.Contains(out, "uri /__aiploy/agent-auth") {
		t.Errorf("the cockpit does not ask the dashboard for the session\n%s", out)
	}
}

// RoutesFromStore builds the route list from the database state.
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

// The route list carries the dashboard and no route of the old agent-UI.
func TestRoutesFromStoreHasNoAgentUIRoute(t *testing.T) {
	cfg := cockpitCfg()
	st := mustStore(t)
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	var dash *Route
	for i := range routes {
		switch routes[i].Host {
		case "ai-ploy.example.com":
			dash = &routes[i]
		case "opencode.example.com":
			t.Fatalf("the agent-UI route must be gone: %+v", routes)
		}
	}
	if dash == nil || !dash.Operator || !dash.Platform {
		t.Fatalf("the dashboard route is missing or wrong: %+v", dash)
	}
}

// The start-up verification of the cockpit route.
func TestVerifyAgentRouteRendered(t *testing.T) {
	cfg := cockpitCfg()
	good := Render(cfg, []Route{dashboardRoute()})
	if err := VerifyAgentRouteRendered(good, cfg); err != nil {
		t.Fatalf("the rendered dashboard block must verify: %v", err)
	}

	// A missing block fails.
	if err := VerifyAgentRouteRendered("", cfg); err == nil {
		t.Fatal("a Caddyfile without the dashboard block must not verify")
	}
	// A client_auth block fails (the access is password + TOTP).
	withAuth := strings.Replace(good,
		"https://ai-ploy.example.com:443 {",
		"https://ai-ploy.example.com:443 {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t}\n\t}", 1)
	if err := VerifyAgentRouteRendered(withAuth, cfg); err == nil {
		t.Fatal("a dashboard block with client_auth must not verify")
	}
	// A missing path matcher fails.
	noPath := strings.Replace(good, "handle_path /agent/*", "handle_path /other/*", 1)
	if err := VerifyAgentRouteRendered(noPath, cfg); err == nil {
		t.Fatal("a dashboard block without the path matcher must not verify")
	}
	// A missing forward_auth fails (without it the interface would be
	// reachable without a session).
	noAuth := strings.Replace(good, "forward_auth 127.0.0.1:8082 {\n\t\t\turi /__aiploy/agent-auth\n\t\t\theader_up X-Real-IP {remote_host}\n\t\t}\n\t\t", "", 1)
	if err := VerifyAgentRouteRendered(noAuth, cfg); err == nil {
		t.Fatal("a dashboard block without the forward_auth must not verify")
	}
	// A missing upstream fails.
	noUpstream := strings.Replace(good, "reverse_proxy "+agentcockpit.DefaultUpstream, "reverse_proxy 127.0.0.1:4999", 1)
	if err := VerifyAgentRouteRendered(noUpstream, cfg); err == nil {
		t.Fatal("a dashboard block with a wrong upstream must not verify")
	}
	// A pending generation marker in the persisted file fails.
	withGen := strings.Replace(good, "header_up -X-Aiploy-Proxy-Generation",
		"header_up X-Aiploy-Proxy-Generation \"abc\"", 1)
	if err := VerifyAgentRouteRendered(withGen, cfg); err == nil {
		t.Fatal("a dashboard block with a pending generation marker must not verify")
	}
	// A Basic header with a secret in the file fails (the secret belongs
	// into the environment of Caddy).
	withSecret := strings.Replace(good, "header_up Authorization \"{env.AIPLOY_AGENTUI_BASIC}\"",
		"header_up Authorization \"Basic b3BlbmNvZGU6c2VjcmV0\"", 1)
	if err := VerifyAgentRouteRendered(withSecret, cfg); err == nil {
		t.Fatal("a dashboard block with a literal Basic header must not verify")
	}
}

// The scope of the sessions lives in the store: the dashboard uses its own
// population.
func TestSessionScopesAreDistinct(t *testing.T) {
	if store.SessionScopeDashboard == store.SessionScopeAgentUI {
		t.Fatal("the session scopes must differ")
	}
}
