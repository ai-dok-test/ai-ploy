package api

// Tests of the agent cockpit (spec 08): the repository facts, the write
// credential, the project-scoped token and the state of the agent
// interface — their permissions, their error codes and their audit rows.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/agentcockpit"
	"aiploy/internal/store"
)

// --- The mock of the GitHub API for the cockpit -------------------------------

// mockCockpitGH answers the token exchange and the four list endpoints of
// the facts and records the exchanges.
type mockCockpitGH struct {
	*httptest.Server
	mu        sync.Mutex
	exchanges []string
	facts     bool
	refuse    int
}

func newMockCockpitGH(t *testing.T) *mockCockpitGH {
	t.Helper()
	m := &mockCockpitGH{facts: true}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := ""
		if r.Body != nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			body = string(b)
		}
		m.mu.Lock()
		refuse := m.refuse
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens") {
			m.exchanges = append(m.exchanges, body)
		}
		m.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			if refuse != 0 {
				w.WriteHeader(refuse)
				fmt.Fprint(w, `{"message":"Resource not accessible by integration"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":"ghs_write_token","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case r.URL.Path == "/repos/acme/shop":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"default_branch":"main"}`)
		case r.URL.Path == "/repos/acme/shop/branches":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"main","commit":{"sha":"aaa"}}]`)
		case r.URL.Path == "/repos/acme/shop/tags":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"v1.2.3","commit":{"sha":"aaa"}}]`)
		case r.URL.Path == "/repos/acme/shop/commits":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"sha":"aaa","commit":{"message":"m","author":{"name":"Ada","date":"2026-12-20T08:00:00Z"}}}]`)
		case r.URL.Path == "/repos/acme/shop/pulls":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *mockCockpitGH) exchangeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.exchanges)
}

// --- The fake cockpit (the container and the OpenCode server) ----------------

// fakeCockpitRunner answers the docker calls of the cockpit manager.
type fakeCockpitRunner struct {
	mu      sync.Mutex
	calls   []string
	running bool
}

func (f *fakeCockpitRunner) run(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	if len(args) > 1 && args[0] == "inspect" {
		if f.running {
			return "true\n", nil
		}
		return "false\n", nil
	}
	return "", nil
}

func (f *fakeCockpitRunner) joined() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

// mockOpenCodeServer is the OpenCode server of the agent container.
func mockOpenCodeServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/info":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":"2.6.4"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/session":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"ses_1","title":"Erste","time":{"created":1700000000000,"updated":1700000060000}}],"cursor":{}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"id":"ses_new","title":"","time":{"created":1700000000000,"updated":1700000000000}}}`)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// cockpitFor builds a cockpit manager with a fake container and a fake
// OpenCode server.
func cockpitFor(t *testing.T, runner *fakeCockpitRunner) *agentcockpit.Manager {
	t.Helper()
	oc := mockOpenCodeServer(t)
	upstream := strings.TrimPrefix(oc.URL, "http://")
	return agentcockpit.New(agentcockpit.Config{
		Domain:    "test-03.lan",
		Container: "aiploy-agent-ui",
		Upstream:  upstream,
		Basic:     "Basic c2VjcmV0",
		Runner:    runner.run,
	})
}

// setupCockpit is setupGitHubAPI with a project, an App and an
// installation.
func setupCockpit(t *testing.T, ghURL string) (testEnv, *mockCockpitGH) {
	t.Helper()
	gh := newMockCockpitGH(t)
	e := setupGitHubAPI(t, gh.URL)
	if err := e.st.SetGitHubApp("12345", ghTestKey(t)); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{
		"name": "shop", "repo_url": "https://github.com/acme/shop.git"}); code != 201 {
		t.Fatalf("create shop code=%d", code)
	}
	if err := e.st.SetGitHubInstallation("shop", 789); err != nil {
		t.Fatal(err)
	}
	return e, gh
}

// agentTokensOf lists the tokens of the cockpit of a project (the tokens
// the platform minted for it — a token that was created by hand has no
// stored secret and is not one of them).
func agentTokensOf(t *testing.T, e testEnv, project string) []store.Token {
	t.Helper()
	all, err := e.st.AgentTokens(project)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Token
	for _, tok := range all {
		if _, ok, err := e.st.AgentTokenSecret(project, tok.ID); err == nil && ok {
			out = append(out, tok)
		}
	}
	return out
}

// --- The repository facts -----------------------------------------------------

// The facts endpoint is readable for the operator and for an agent of the
// project — and for nobody else.
func TestRepoFactsPermissions(t *testing.T) {
	e, _ := setupCockpit(t, "")
	code, m := e.do(t, "GET", "/v1/projects/shop/github/repo", e.oper, nil)
	if code != 200 {
		t.Fatalf("operator code=%d m=%v", code, m)
	}
	repo, _ := m["repository"].(map[string]any)
	if repo == nil || repo["owner"] != "acme" || repo["name"] != "shop" {
		t.Fatalf("repository = %v", repo)
	}
	if repo["default_branch"] != "main" {
		t.Errorf("default branch = %v", repo["default_branch"])
	}
	if _, ok := repo["branches"].([]any); !ok {
		t.Errorf("the answer has no branches: %v", repo)
	}
	if m["installation_id"] != float64(789) {
		t.Errorf("installation_id = %v", m["installation_id"])
	}
	if m["app_configured"] != true {
		t.Errorf("app_configured = %v", m["app_configured"])
	}
	// An agent of the project may read the facts of its own project.
	scoped, _, _ := e.st.NewToken("scoped-shop", "agent", "shop")
	if code, _ := e.do(t, "GET", "/v1/projects/shop/github/repo", scoped, nil); code != 200 {
		t.Errorf("the agent of the project code=%d, want 200", code)
	}
	// An agent of another project gets nothing (404 — the project must not
	// even be revealed).
	other, _, _ := e.st.NewToken("other-blog", "agent", "blog")
	if code, _ := e.do(t, "GET", "/v1/projects/shop/github/repo", other, nil); code != 404 {
		t.Errorf("the agent of another project code=%d, want 404", code)
	}
	// An unknown project is a 404 as well.
	if code, _ := e.do(t, "GET", "/v1/projects/nope/github/repo", e.oper, nil); code != 404 {
		t.Errorf("an unknown project code=%d, want 404", code)
	}
}

// A repository that is not on GitHub cannot be resolved through the App.
func TestRepoFactsNonGitHubRepository(t *testing.T) {
	e := setupGitHubAPI(t, "")
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{
		"name": "blog", "repo_url": "/tmp/blog"}); code != 201 {
		t.Fatalf("create blog code=%d", code)
	}
	code, m := e.do(t, "GET", "/v1/projects/blog/github/repo", e.oper, nil)
	if code != 404 {
		t.Fatalf("code=%d, want 404", code)
	}
	errObj, _ := m["error"].(map[string]any)
	if errObj["code"] != "github_repo_not_supported" {
		t.Errorf("error = %v, want github_repo_not_supported", errObj)
	}
}

// --- The write credential ----------------------------------------------------

// The write credential is minted for the operator and for the agent of the
// project; it is audited — and the audit row never carries the token.
func TestWriteCredentialMinting(t *testing.T) {
	e, gh := setupCockpit(t, "")
	code, m := e.do(t, "POST", "/v1/projects/shop/github/credential", e.oper, nil)
	if code != 200 {
		t.Fatalf("mint code=%d m=%v", code, m)
	}
	cred, _ := m["credential"].(map[string]any)
	if cred["token"] != "ghs_write_token" {
		t.Fatalf("credential = %v", cred)
	}
	scopes, _ := cred["scopes"].([]any)
	if len(scopes) != 1 || scopes[0] != "contents:write" {
		t.Errorf("scopes = %v", scopes)
	}
	if cred["expires_at"] == nil {
		t.Errorf("the credential carries no expiry: %v", cred)
	}
	// The exchange asks for the write scope and limits the token to the one
	// repository.
	if gh.exchangeCount() != 1 {
		t.Fatalf("exchanges = %d, want 1", gh.exchangeCount())
	}
	if !strings.Contains(gh.exchanges[0], `"contents":"write"`) {
		t.Errorf("the exchange does not ask for contents:write: %s", gh.exchanges[0])
	}
	if !strings.Contains(gh.exchanges[0], `"repositories":["acme/shop"]`) {
		t.Errorf("the exchange does not limit the token to the repository: %s", gh.exchanges[0])
	}
	// The audit row exists and never carries the token.
	if !ghAudit(t, e, "github_credential.mint") {
		t.Error("the audit row github_credential.mint is missing")
	}
	entries, err := e.st.ListAudit(200)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(fmt.Sprint(entry), "ghs_write_token") {
			t.Errorf("the audit log carries the token: %v", entry)
		}
	}
	// The second call reuses the credential (no second exchange).
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/credential", e.oper, nil); code != 200 {
		t.Errorf("the second mint code=%d", code)
	}
	if gh.exchangeCount() != 1 {
		t.Errorf("exchanges = %d, want 1 (the credential is cached)", gh.exchangeCount())
	}
}

// An agent of another project may not mint the write credential.
func TestWriteCredentialPermissions(t *testing.T) {
	e, _ := setupCockpit(t, "")
	other, _, _ := e.st.NewToken("other-blog", "agent", "blog")
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/credential", other, nil); code != 404 {
		t.Errorf("the agent of another project code=%d, want 404", code)
	}
	scoped, _, _ := e.st.NewToken("scoped-shop", "agent", "shop")
	if code, _ := e.do(t, "POST", "/v1/projects/shop/github/credential", scoped, nil); code != 200 {
		t.Errorf("the agent of the project code=%d, want 200", code)
	}
}

// Without the write permission of the App the endpoint answers 409
// github_write_scope_missing — the project stays on the read-only path.
func TestWriteCredentialWithoutWriteScope(t *testing.T) {
	e, gh := setupCockpit(t, "")
	gh.mu.Lock()
	gh.refuse = http.StatusUnprocessableEntity
	gh.mu.Unlock()
	code, m := e.do(t, "POST", "/v1/projects/shop/github/credential", e.oper, nil)
	if code != 409 {
		t.Fatalf("code=%d, want 409", code)
	}
	errObj, _ := m["error"].(map[string]any)
	if errObj["code"] != "github_write_scope_missing" {
		t.Errorf("error = %v, want github_write_scope_missing", errObj)
	}
}

// --- The project-scoped token ------------------------------------------------

// The token is created once and reused afterwards; the configuration of the
// directory of the project is written into the container.
func TestAgentTokenIsIdempotent(t *testing.T) {
	e, _ := setupCockpit(t, "")
	runner := &fakeCockpitRunner{running: true}
	e.api.UseAgentCockpit(cockpitFor(t, runner))

	code, m := e.do(t, "POST", "/v1/projects/shop/agent-token", e.oper, nil)
	if code != 200 {
		t.Fatalf("create code=%d m=%v", code, m)
	}
	tok, _ := m["agent_token"].(map[string]any)
	if tok["created"] != true {
		t.Errorf("created = %v, want true", tok["created"])
	}
	// The secret of a fresh token is shown once.
	if s, _ := m["token"].(string); !strings.HasPrefix(s, "aip_") {
		t.Errorf("the answer carries no token: %v", m["token"])
	}
	if tok["role"] != "agent" || tok["scope_project"] != "shop" {
		t.Errorf("token = %v", tok)
	}
	if m["directory"] != "/workspace/shop" {
		t.Errorf("directory = %v", m["directory"])
	}
	// The configuration of the project is in the container.
	joined := runner.joined()
	if !strings.Contains(joined, "/workspace/shop/opencode.json") {
		t.Errorf("the opencode.json was not written: %s", joined)
	}
	if !strings.Contains(joined, "/workspace/shop/aiploy.json") {
		t.Errorf("the aiploy.json was not written: %s", joined)
	}
	// The token of the project is a token of the platform: role agent, scope
	// the project.
	tokens := agentTokensOf(t, e, "shop")
	if len(tokens) != 1 {
		t.Fatalf("the project has %d agent tokens of the cockpit, want 1", len(tokens))
	}
	if tokens[0].Role != "agent" || tokens[0].ScopeProject != "shop" {
		t.Errorf("token = %+v", tokens[0])
	}
	// The second call reuses the token.
	code, m = e.do(t, "POST", "/v1/projects/shop/agent-token", e.oper, nil)
	if code != 200 {
		t.Fatalf("the second create code=%d", code)
	}
	tok, _ = m["agent_token"].(map[string]any)
	if tok["created"] != false {
		t.Errorf("created = %v, want false", tok["created"])
	}
	// A reused token is not shown again.
	if _, ok := m["token"]; ok {
		t.Error("the reused token was shown again")
	}
	tokens = agentTokensOf(t, e, "shop")
	if len(tokens) != 1 {
		t.Errorf("the project has %d agent tokens of the cockpit, want 1", len(tokens))
	}
	if !ghAudit(t, e, "agent_token.create") {
		t.Error("the audit row agent_token.create is missing")
	}
	if !ghAudit(t, e, "agent_token.reuse") {
		t.Error("the audit row agent_token.reuse is missing")
	}
}

// Without the agent container the endpoint answers 409 agent_not_configured.
func TestAgentTokenWithoutTheContainer(t *testing.T) {
	e, _ := setupCockpit(t, "")
	code, m := e.do(t, "POST", "/v1/projects/shop/agent-token", e.oper, nil)
	if code != 409 {
		t.Fatalf("code=%d, want 409", code)
	}
	errObj, _ := m["error"].(map[string]any)
	if errObj["code"] != "agent_not_configured" {
		t.Errorf("error = %v, want agent_not_configured", errObj)
	}
}

// An agent may not create the token of the project.
func TestAgentTokenIsOperatorOnly(t *testing.T) {
	e, _ := setupCockpit(t, "")
	runner := &fakeCockpitRunner{running: true}
	e.api.UseAgentCockpit(cockpitFor(t, runner))
	if code, _ := e.do(t, "POST", "/v1/projects/shop/agent-token", e.agent, nil); code != 403 {
		t.Errorf("an agent code=%d, want 403", code)
	}
}

// --- The state of the agent interface ----------------------------------------

// The state of the cockpit carries the sessions, the directory, the token
// state and the GitHub connection.
func TestAgentState(t *testing.T) {
	e, _ := setupCockpit(t, "")
	runner := &fakeCockpitRunner{running: true}
	e.api.UseAgentCockpit(cockpitFor(t, runner))
	code, m := e.do(t, "GET", "/v1/projects/shop/agent", e.oper, nil)
	if code != 200 {
		t.Fatalf("code=%d m=%v", code, m)
	}
	agent, _ := m["agent"].(map[string]any)
	if agent["available"] != true {
		t.Errorf("available = %v", agent["available"])
	}
	if agent["directory"] != "/workspace/shop" {
		t.Errorf("directory = %v", agent["directory"])
	}
	sessions, _ := agent["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("sessions = %v", agent["sessions"])
	}
	first, _ := sessions[0].(map[string]any)
	if first["id"] != "ses_1" {
		t.Errorf("session = %v", first)
	}
	token, _ := agent["token"].(map[string]any)
	if token["configured"] != false {
		t.Errorf("token = %v (no token was created yet)", token)
	}
	gh, _ := agent["github"].(map[string]any)
	if gh["installation_id"] != float64(789) {
		t.Errorf("github = %v", gh)
	}
	// The state is for the operator.
	if code, _ := e.do(t, "GET", "/v1/projects/shop/agent", e.agent, nil); code != 403 {
		t.Errorf("an agent code=%d, want 403", code)
	}
}

// A session is started in the directory of the project.
func TestAgentSessionStart(t *testing.T) {
	e, _ := setupCockpit(t, "")
	runner := &fakeCockpitRunner{running: true}
	e.api.UseAgentCockpit(cockpitFor(t, runner))
	code, m := e.do(t, "POST", "/v1/projects/shop/agent/session", e.oper, nil)
	if code != 201 {
		t.Fatalf("code=%d m=%v", code, m)
	}
	session, _ := m["session"].(map[string]any)
	if session["id"] != "ses_new" {
		t.Errorf("session = %v", session)
	}
	if session["url"] != "/agent/?session=ses_new" {
		t.Errorf("url = %v", session["url"])
	}
	if !ghAudit(t, e, "agent_session.create") {
		t.Error("the audit row agent_session.create is missing")
	}
}

// Without the agent interface the session cannot be started.
func TestAgentSessionWithoutTheInterface(t *testing.T) {
	e, _ := setupCockpit(t, "")
	code, m := e.do(t, "POST", "/v1/projects/shop/agent/session", e.oper, nil)
	if code != 502 {
		t.Fatalf("code=%d, want 502", code)
	}
	errObj, _ := m["error"].(map[string]any)
	if errObj["code"] != "agent_ui_unavailable" {
		t.Errorf("error = %v, want agent_ui_unavailable", errObj)
	}
}

// The secret of the token of the agent is stored encrypted — the platform
// must be able to write the configuration of the directory again.
func TestAgentTokenSecretIsStored(t *testing.T) {
	e, _ := setupCockpit(t, "")
	runner := &fakeCockpitRunner{running: true}
	e.api.UseAgentCockpit(cockpitFor(t, runner))
	if code, _ := e.do(t, "POST", "/v1/projects/shop/agent-token", e.oper, nil); code != 200 {
		t.Fatalf("create code=%d", code)
	}
	tokens := agentTokensOf(t, e, "shop")
	if len(tokens) != 1 {
		t.Fatalf("tokens = %v", tokens)
	}
	secret, ok, err := e.st.AgentTokenSecret("shop", tokens[0].ID)
	if err != nil || !ok {
		t.Fatalf("the secret is not stored (ok=%v err=%v)", ok, err)
	}
	if !strings.HasPrefix(secret, "aip_") {
		t.Errorf("the secret is not a token: %q", secret)
	}
	// The secret of the token is a credential of the project — it is
	// stored encrypted like every other secret.
	stored, ok, err := e.st.Credential("shop", "agent_token", tokens[0].ID)
	if err != nil || !ok {
		t.Fatalf("the credential of the project is missing (ok=%v err=%v)", ok, err)
	}
	if stored != secret {
		t.Error("the credential does not carry the secret of the token")
	}
}
