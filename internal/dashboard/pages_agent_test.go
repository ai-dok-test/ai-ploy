package dashboard

// Tests of the agent cockpit page (spec 08 §2.3): the embedded interface,
// the sidebar of the project, the polling endpoint and the actions.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// newCockpitEnv builds the test server with the routing fake and the pages
// of the cockpit.
func newCockpitEnv(t *testing.T) (*testEnv, *routeAPI) {
	t.Helper()
	fake := newRouteAPI()
	env := newTestEnv(t, func(cfg *Config) { cfg.API = fake })
	RegisterHostPages(env.srv)
	RegisterProjectPages(env.srv)
	RegisterProductionPages(env.srv)
	RegisterAgentPages(env.srv)
	prepareCockpit(fake)
	env.start()
	env.seedAndLogin()
	if _, err := env.st.RotateDashboardToken(); err != nil {
		t.Fatalf("dashboard token: %v", err)
	}
	return env, fake
}

// prepareCockpit registers the answers of the platform for the cockpit page.
func prepareCockpit(fake *routeAPI) {
	fake.set("GET", "/v1/projects/shop", 200, `{"project":{"name":"shop","repo_url":"https://github.com/acme/shop.git","default_branch":"main","state":"ready","environments":[{"project":"shop","env":"dev","state":"ready","url":"https://shop.dev.example.com","current":{"deployment_id":"dep_1","sha":"abcdef1234567890","ref":"main","state":"succeeded","phase":"done"}},{"project":"shop","env":"preview","state":"ready","url":"https://shop.prev.example.com"}]}}`)
	fake.set("GET", "/v1/projects/shop/releases", 200, `{"releases":[{"tag":"v1.2.3","sha":"abcdef1234567890","created_at":"2026-12-20T08:00:00Z"}]}`)
	fake.set("GET", "/v1/projects/shop/agent", 200, `{"agent":{"available":true,"directory":"/workspace/shop","sessions":[{"id":"ses_1","title":"Erste Sitzung","updated":"2026-12-25T09:00:00Z"}],"token":{"configured":true,"id":"tok_1"},"github":{"installation_id":789,"app_configured":true,"write_credential":{"available":true,"expires_at":"2026-12-25T10:00:00Z"}}}}`)
	fake.set("GET", "/v1/projects/shop/github/repo", 200, `{"repository":{"owner":"acme","name":"shop","default_branch":"main","branches":[{"name":"main","sha":"aaa"}],"tags":[{"name":"v1.2.3","sha":"aaa"}],"commits":[],"pull_requests":[{"number":12,"title":"Feature","state":"open","head":"feature/x","base":"main"}],"truncated":false},"installation_id":789,"app_configured":true,"fetched_at":"2026-12-25T09:00:00Z"}`)
	fake.set("POST", "/v1/projects/shop/agent/session", 201, `{"session":{"id":"ses_new","title":"","url":"/agent/?session=ses_new"}}`)
	fake.set("POST", "/v1/projects/shop/environments/preview/reconcile", 200, `{"environment":{"project":"shop","env":"preview","state":"ready"}}`)
	fake.set("POST", "/v1/projects/shop/agent-token", 200, `{"agent_token":{"id":"tok_1","created":true,"role":"agent","scope_project":"shop"},"directory":"/workspace/shop","client_certificate":"enrolled"}`)
}

// The page shows the embedded interface and the sidebar of the project.
func TestCockpitPage(t *testing.T) {
	env, fake := newCockpitEnv(t)

	code, _, body := env.c.get("/hosts/local/projects/shop/agent", nil)
	if code != 200 {
		t.Fatalf("cockpit page code=%d", code)
	}
	for _, want := range []string{
		`src="/agent/"`,
		"shop",
		"/workspace/shop",
		"dep_1",
		"v1.2.3",
		"ses_1",
		"Erste Sitzung",
		"acme/shop",
		"789",
		"12",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// The form of the session carries the CSRF token of the session.
	if !strings.Contains(body, `name="_csrf"`) {
		t.Error("the page has no CSRF field")
	}
	// The sidebar polls the state of the cockpit.
	if !strings.Contains(body, `/hosts/local/json/projects/shop/agent`) {
		t.Error("the page does not poll the state of the cockpit")
	}
	// The page reads the platform state.
	if fake.countCalls("GET", "/v1/projects/shop/agent") == 0 {
		t.Error("the page does not read the state of the agent interface")
	}
}

// The page of a session links into it.
func TestCockpitPageWithSession(t *testing.T) {
	env, _ := newCockpitEnv(t)

	code, _, body := env.c.get("/hosts/local/projects/shop/agent?session=ses_42", nil)
	if code != 200 {
		t.Fatalf("cockpit page code=%d", code)
	}
	if !strings.Contains(body, `src="/agent/?session=ses_42"`) {
		t.Error("the frame does not carry the session")
	}
	// A session id that is not one is ignored (no injection into the URL).
	code, _, body = env.c.get("/hosts/local/projects/shop/agent?session=%3Cscript%3E", nil)
	if code != 200 {
		t.Fatalf("cockpit page code=%d", code)
	}
	if strings.Contains(body, "<script>") {
		t.Error("the session id reached the page")
	}
}

// The polling endpoint answers the state of the cockpit as flat text fields.
func TestCockpitPolling(t *testing.T) {
	env, _ := newCockpitEnv(t)

	code, _, body := env.c.get("/hosts/local/json/projects/shop/agent", nil)
	if code != 200 {
		t.Fatalf("polling code=%d body=%s", code, body)
	}
	for _, want := range []string{
		`"available":"ja"`,
		`"directory":"/workspace/shop"`,
		`"state":"ready"`,
		`"deployment":"dep_1"`,
		`"tag":"v1.2.3"`,
		`"sessions":1`,
		`"branches":1`,
		`"pull_requests":1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the answer lacks %s: %s", want, body)
		}
	}
}

// Without the agent container the page says so and loads no frame (the
// route of the interface would answer an error).
func TestCockpitPageWithoutTheContainer(t *testing.T) {
	fake := newRouteAPI()
	env := newTestEnv(t, func(cfg *Config) { cfg.API = fake })
	RegisterAgentPages(env.srv)
	fake.set("GET", "/v1/projects/shop", 200, `{"project":{"name":"shop","state":"ready","environments":[]}}`)
	fake.set("GET", "/v1/projects/shop/releases", 200, `{"releases":[]}`)
	fake.set("GET", "/v1/projects/shop/agent", 200, `{"agent":{"available":false,"directory":"/workspace/shop","sessions":[]}}`)
	fake.set("GET", "/v1/projects/shop/github/repo", 404, `{"error":{"code":"not_found","message":"no test answer registered","hint":""}}`)
	env.start()
	env.seedAndLogin()
	if _, err := env.st.RotateDashboardToken(); err != nil {
		t.Fatalf("dashboard token: %v", err)
	}
	code, _, body := env.c.get("/hosts/local/projects/shop/agent", nil)
	if code != 200 {
		t.Fatalf("cockpit page code=%d", code)
	}
	if strings.Contains(body, "<iframe") {
		t.Error("the page loads the frame although the interface is not available")
	}
	if !strings.Contains(body, "nicht verfügbar") {
		t.Error("the page does not say that the interface is not available")
	}
}

// The project page links to the cockpit: the operator has to be able to
// find the chat (the live run on test-03 showed the page without a link).
func TestProjectPageLinksToTheCockpit(t *testing.T) {
	env, _ := newCockpitEnv(t)
	code, _, body := env.c.get("/hosts/local/projects/shop", nil)
	if code != 200 {
		t.Fatalf("project page code=%d", code)
	}
	if !strings.Contains(body, "/hosts/local/projects/shop/agent") {
		t.Error("die Projektseite verweist nicht auf das Cockpit")
	}
	if !strings.Contains(body, "zum Agenten") {
		t.Error("die Projektseite verweist nicht auf das Cockpit")
	}
}

// The forward_auth endpoint of Caddy answers the question of the session:
// 204 with a session, a redirect to the sign-in without one.
func TestCockpitAgentAuth(t *testing.T) {
	env, _ := newCockpitEnv(t)
	// Without a session the endpoint redirects to the sign-in.
	anon := newTestClient(t, env.base)
	code, hdr, _ := anon.get("/__aiploy/agent-auth", nil)
	if code != http.StatusFound {
		t.Fatalf("without a session code=%d, want 302", code)
	}
	if got := hdr.Get("Location"); got != "/login" {
		t.Errorf("location = %q, want /login", got)
	}
	// With the session of the operator the endpoint answers 204.
	code, _, _ = env.c.get("/__aiploy/agent-auth", nil)
	if code != http.StatusNoContent {
		t.Errorf("with the session code=%d, want 204", code)
	}
}

// The ladder of the project (preview, beta) is in the sidebar and can be
// reconciled from here.
func TestCockpitReconcile(t *testing.T) {
	env, fake := newCockpitEnv(t)
	code, _, body := env.c.get("/hosts/local/projects/shop/agent", nil)
	if code != 200 {
		t.Fatalf("cockpit page code=%d", code)
	}
	if !strings.Contains(body, "preview") {
		t.Error("the page does not show the preview environment")
	}
	csrf := env.c.sessionCSRF()
	code, hdr, _ := env.c.post("/hosts/local/projects/shop/agent/reconcile",
		withCSRF(url.Values{"env": {"preview"}}, csrf),
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/projects/shop/agent"}})
	if code != http.StatusSeeOther {
		t.Fatalf("reconcile code=%d", code)
	}
	if got := hdr.Get("Location"); got != "/hosts/local/projects/shop/agent" {
		t.Errorf("location = %q", got)
	}
	if fake.countCalls("POST", "/v1/projects/shop/environments/preview/reconcile") != 1 {
		t.Error("the reconciliation was not triggered")
	}
	// Only preview and beta can be triggered: the refusal lands in the
	// flash of the redirect (the pattern of every action).
	code, _, _ = env.c.post("/hosts/local/projects/shop/agent/reconcile",
		withCSRF(url.Values{"env": {"production"}}, csrf),
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/projects/shop/agent"}})
	if code != http.StatusSeeOther {
		t.Errorf("production code=%d, want 303", code)
	}
	if fake.countCalls("POST", "/v1/projects/shop/environments/production/reconcile") != 0 {
		t.Error("the production environment was reconciled")
	}
}

// The action starts a session and links into it.
func TestCockpitStartSession(t *testing.T) {
	env, _ := newCockpitEnv(t)

	csrf := env.c.sessionCSRF()
	code, hdr, _ := env.c.post("/hosts/local/projects/shop/agent/session",
		withCSRF(url.Values{}, csrf),
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/projects/shop/agent"}})
	if code != http.StatusSeeOther {
		t.Fatalf("start session code=%d", code)
	}
	if got := hdr.Get("Location"); got != "/hosts/local/projects/shop/agent?session=ses_new" {
		t.Errorf("location = %q", got)
	}
}

// The action sets the agent up (the token and the configuration of the
// directory).
func TestCockpitSetUpAgent(t *testing.T) {
	env, _ := newCockpitEnv(t)

	csrf := env.c.sessionCSRF()
	code, hdr, _ := env.c.post("/hosts/local/projects/shop/agent/token",
		withCSRF(url.Values{}, csrf),
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/hosts/local/projects/shop/agent"}})
	if code != http.StatusSeeOther {
		t.Fatalf("set up code=%d", code)
	}
	if got := hdr.Get("Location"); got != "/hosts/local/projects/shop/agent" {
		t.Errorf("location = %q", got)
	}
}
