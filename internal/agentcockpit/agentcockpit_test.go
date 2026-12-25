package agentcockpit

// The manager of the agent cockpit: the OpenCode server of the agent
// container, the files of the project directories and the credential helper
// of the agent path (spec 08).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeRunner records the docker calls of the manager and answers them.
type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	// stdin records the content of every call with an input.
	stdin []string
	// running is the answer of "docker inspect".
	running bool
	// fail makes every call fail.
	fail bool
}

func (f *fakeRunner) run(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{}, args...))
	content := ""
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		content = string(b)
		f.stdin = append(f.stdin, content)
	}
	if f.fail {
		return "", fmt.Errorf("docker failed")
	}
	if len(args) > 1 && args[0] == "inspect" {
		if f.running {
			return "true\n", nil
		}
		return "false\n", nil
	}
	return "", nil
}

// callCount reports how many calls reached the runner.
func (f *fakeRunner) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// lastCall returns the arguments of the last call.
func (f *fakeRunner) lastCall() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1]
}

// joined returns all calls as one string (for the search).
func (f *fakeRunner) joined() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, c := range f.calls {
		b.WriteString(strings.Join(c, " "))
		b.WriteString("\n")
	}
	return b.String()
}

// mockOpenCode is the mock of the OpenCode server of the container.
type mockOpenCode struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	bodies   []string
}

func newMockOpenCode(t *testing.T) *mockOpenCode {
	t.Helper()
	m := &mockOpenCode{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := ""
		if r.Body != nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			body = string(b)
		}
		m.mu.Lock()
		m.requests = append(m.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		m.bodies = append(m.bodies, body)
		m.mu.Unlock()
		switch {
		case r.URL.Path == "/api/info":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":"2.6.4"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/session":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[{"id":"ses_1","title":"Erste Sitzung","time":{"created":1700000000000,"updated":1700000060000}}],"cursor":{}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/session":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"id":"ses_new","title":"","time":{"created":1700000000000,"updated":1700000000000}}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/location/reload":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

// basicFile writes an environment file with the Basic header and returns
// its path.
func basicFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-ui.env")
	if err := os.WriteFile(path, []byte("OPENCODE_PASSWORD=x\nAIPLOY_AGENTUI_BASIC=Basic c2VjcmV0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// upstreamOf returns the host:port of the mock server.
func upstreamOf(s *mockOpenCode) string {
	return strings.TrimPrefix(s.URL, "http://")
}

// TestManagerReadsTheBasicHeaderFromTheEnvironmentFile: the password of
// the OpenCode server comes from the file of Caddy — it never reaches the
// browser and never a log line.
func TestManagerReadsTheBasicHeaderFromTheEnvironmentFile(t *testing.T) {
	oc := newMockOpenCode(t)
	m := New(Config{BasicFile: basicFile(t), Upstream: upstreamOf(oc)})
	if got := m.basicHeader(); got != "Basic c2VjcmV0" {
		t.Errorf("basic header = %q", got)
	}
}

// TestManagerWithoutTheBasicHeaderIsUnavailable: without the environment
// file the interface is not available — the platform never guesses.
func TestManagerWithoutTheBasicHeaderIsUnavailable(t *testing.T) {
	oc := newMockOpenCode(t)
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: filepath.Join(t.TempDir(), "missing.env"), Upstream: upstreamOf(oc), Runner: runner.run})
	if m.Available(context.Background()) {
		t.Error("the interface is available without the password")
	}
}

// TestSessionsAreFilteredByTheDirectory: the sessions of a project are the
// sessions of its directory.
func TestSessionsAreFilteredByTheDirectory(t *testing.T) {
	oc := newMockOpenCode(t)
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: basicFile(t), Upstream: upstreamOf(oc), Runner: runner.run})
	sessions, err := m.Sessions(context.Background(), "/workspace/shop")
	if err != nil {
		t.Fatalf("sessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != "ses_1" {
		t.Fatalf("sessions = %+v", sessions)
	}
	if sessions[0].Title != "Erste Sitzung" {
		t.Errorf("title = %q", sessions[0].Title)
	}
	if sessions[0].Updated != "2023-11-14T22:14:20Z" {
		t.Errorf("updated = %q", sessions[0].Updated)
	}
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if !strings.Contains(oc.requests[0], "directory=%2Fworkspace%2Fshop") {
		t.Errorf("the directory is not in the query: %s", oc.requests[0])
	}
}

// TestCreateSessionBindsTheDirectoryInTheBody: the OpenCode server takes
// the directory from the body of the request.
func TestCreateSessionBindsTheDirectoryInTheBody(t *testing.T) {
	oc := newMockOpenCode(t)
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: basicFile(t), Upstream: upstreamOf(oc), Runner: runner.run})
	session, err := m.CreateSession(context.Background(), "/workspace/shop")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if session.ID != "ses_new" {
		t.Errorf("session id = %q", session.ID)
	}
	oc.mu.Lock()
	defer oc.mu.Unlock()
	var body map[string]any
	if err := json.Unmarshal([]byte(oc.bodies[0]), &body); err != nil {
		t.Fatalf("the body is not JSON: %s", oc.bodies[0])
	}
	location, ok := body["location"].(map[string]any)
	if !ok || location["directory"] != "/workspace/shop" {
		t.Errorf("the body does not carry the directory: %s", oc.bodies[0])
	}
}

// TestReloadLocation: the platform reloads the locations, so that a changed
// configuration takes effect without a restart of the container.
func TestReloadLocation(t *testing.T) {
	oc := newMockOpenCode(t)
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: basicFile(t), Upstream: upstreamOf(oc), Runner: runner.run})
	if err := m.ReloadLocation(context.Background()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if oc.requests[0] != "POST /api/location/reload?" {
		t.Errorf("request = %s", oc.requests[0])
	}
}

// TestWriteProject: the platform writes the two files of the project
// directory into the container — the token travels through stdin.
func TestWriteProject(t *testing.T) {
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: basicFile(t), Runner: runner.run})
	cfg := ProjectConfig{
		API:       "https://api.test.local",
		Token:     "aip_secret",
		CAFile:    CAPath,
		EnrollURL: "https://enroll.test.local",
	}
	if err := m.WriteProject(context.Background(), "shop", cfg); err != nil {
		t.Fatalf("write project: %v", err)
	}
	joined := runner.joined()
	if !strings.Contains(joined, "mkdir -p /workspace/shop") {
		t.Errorf("the directory was not created: %s", joined)
	}
	if !strings.Contains(joined, "/workspace/shop/opencode.json") {
		t.Errorf("the opencode.json was not written: %s", joined)
	}
	if !strings.Contains(joined, "chmod 0600 /workspace/shop/aiploy.json") {
		t.Errorf("the aiploy.json was not written with mode 0600: %s", joined)
	}
	// The token never stands in an argument list.
	if strings.Contains(joined, "aip_secret") {
		t.Errorf("the token stands in an argument: %s", joined)
	}
	var found bool
	for _, s := range runner.stdin {
		if strings.Contains(s, "aip_secret") {
			found = true
		}
	}
	if !found {
		t.Error("the token did not travel through stdin")
	}
}

// TestOpenCodeJSONHasTheProjectMCP: the project directory defines the
// aiploy MCP server with its own environment (the project-scoped token).
func TestOpenCodeJSONHasTheProjectMCP(t *testing.T) {
	cfg := ProjectConfig{API: "https://api.test.local", Token: "t", CAFile: CAPath}
	data, err := cfg.OpenCodeJSON("/workspace/shop/aiploy.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("the opencode.json is not JSON: %s", data)
	}
	mcp, ok := doc["mcp"].(map[string]any)
	if !ok {
		t.Fatalf("the opencode.json has no mcp section: %s", data)
	}
	servers, ok := mcp["servers"].(map[string]any)
	if !ok {
		t.Fatalf("the mcp section has no servers: %s", data)
	}
	aiploy, ok := servers["aiploy"].(map[string]any)
	if !ok {
		t.Fatalf("the mcp section has no aiploy server: %s", data)
	}
	if aiploy["type"] != "local" {
		t.Errorf("the aiploy server is not local: %s", data)
	}
	env, ok := aiploy["environment"].(map[string]any)
	if !ok || env["AIPLOY_CONFIG"] != "/workspace/shop/aiploy.json" {
		t.Errorf("the environment does not point at the configuration of the project: %s", data)
	}
}

// TestClientJSONCarriesTheTokenAndTheCertificate: the configuration of the
// client carries the project-scoped token and the paths of the client
// certificate.
func TestClientJSONCarriesTheTokenAndTheCertificate(t *testing.T) {
	cfg := ProjectConfig{
		API: "https://api.test.local", Token: "aip_x", CAFile: CAPath,
		EnrollURL:  "https://enroll.test.local",
		ClientCert: "/workspace/shop/aiploy.crt", ClientKey: "/workspace/shop/aiploy.key",
	}
	data, err := cfg.ClientJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("the aiploy.json is not JSON: %s", data)
	}
	if doc["token"] != "aip_x" {
		t.Errorf("the token is missing: %s", data)
	}
	if doc["ca_file"] != CAPath {
		t.Errorf("the CA is missing: %s", data)
	}
	if doc["client_cert"] != "/workspace/shop/aiploy.crt" {
		t.Errorf("the client certificate is missing: %s", data)
	}
}

// TestValidProjectPath: only the paths of the writable roots of the
// container are accepted — a shell metacharacter never reaches the shell.
func TestValidProjectPath(t *testing.T) {
	for _, ok := range []string{
		"/workspace/shop/opencode.json",
		"/workspace/shop/aiploy.json",
		GitHelperPath,
		GitConfigPath,
		// Die Wurzelordner selbst (die Verzeichnisse werden mit ihnen
		// angelegt).
		"/workspace",
		"/home/opencode/.config/git",
		"/home/opencode/.local/share/opencode/aiploy",
	} {
		if !validProjectPath(ok) {
			t.Errorf("the path %s was refused", ok)
		}
	}
	for _, bad := range []string{
		"",
		"/etc/passwd",
		"/workspace/shop; rm -rf /",
		"/workspace/$(id)",
		"/var/lib/aiploy/x",
	} {
		if validProjectPath(bad) {
			t.Errorf("the path %s was accepted", bad)
		}
	}
}

// TestGitHelperAsksThePlatform: the credential helper asks the platform for
// a write credential — the credential itself is never in a file.
func TestGitHelperAsksThePlatform(t *testing.T) {
	script := string(GitHelperScript())
	for _, want := range []string{
		"/v1/projects/$project/github/credential",
		"username=x-access-token",
		"password=%s",
		"/workspace/$project/aiploy.json",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the helper lacks %s", want)
		}
	}
	config := string(GitConfig())
	if !strings.Contains(config, GitHelperPath) {
		t.Errorf("the git configuration does not register the helper: %s", config)
	}
	if strings.Contains(config, "ghs_") {
		t.Error("the git configuration carries a credential")
	}
}

// TestGitHelperAnswersGit: the helper asks the platform for a credential
// and answers the credential protocol of git. The credential itself never
// reaches a file.
func TestGitHelperAnswersGit(t *testing.T) {
	var gotPath, gotAuth, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotMethod = r.URL.Path, r.Header.Get("Authorization"), r.Method
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"credential":{"token":"ghs_secret","scopes":["contents:write"],"expires_at":"2026-12-25T10:00:00Z"}}`)
	}))
	t.Cleanup(srv.Close)

	// The helper knows the path /workspace — the test gives it its own
	// directory (the script is the same, the path is the only difference).
	dir := t.TempDir()
	work := filepath.Join(dir, "workspace", "shop")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"api":%q,"token":"aip_test","ca_file":""}`, srv.URL)
	if err := os.WriteFile(filepath.Join(work, "aiploy.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(GitHelperScript()), "/workspace", filepath.Join(dir, "workspace"))
	scriptPath := filepath.Join(dir, "helper.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", scriptPath, "get")
	cmd.Dir = work
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the helper failed: %v (%s)", err, out)
	}
	if !strings.Contains(string(out), "username=x-access-token") {
		t.Errorf("the helper answers no user: %q", out)
	}
	if !strings.Contains(string(out), "password=ghs_secret") {
		t.Errorf("the helper answers no credential: %q", out)
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/projects/shop/github/credential" {
		t.Errorf("the helper asked %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer aip_test" {
		t.Errorf("the helper asked with %q", gotAuth)
	}
	// The credential of the answer never reached a file of the workspace.
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "aiploy.json" {
			t.Errorf("the helper wrote %s", e.Name())
		}
	}
}

// TestEnrollClientCert: the enrollment runs inside the container — the
// private key never leaves it — and the enrollment token travels through
// stdin.
func TestEnrollClientCert(t *testing.T) {
	runner := &fakeRunner{running: true}
	m := New(Config{BasicFile: basicFile(t), Runner: runner.run})
	if err := m.EnrollClientCert(context.Background(), "shop", "enr_secret", "agent-shop"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	joined := runner.joined()
	if !strings.Contains(joined, "mtls enroll") {
		t.Errorf("the enrollment did not run: %s", joined)
	}
	if !strings.Contains(joined, "AIPLOY_CONFIG=/workspace/shop/aiploy.json") {
		t.Errorf("the enrollment did not use the configuration of the project: %s", joined)
	}
	if strings.Contains(joined, "enr_secret") {
		t.Errorf("the enrollment token stands in an argument: %s", joined)
	}
	var found bool
	for _, s := range runner.stdin {
		if strings.Contains(s, "enr_secret") {
			found = true
		}
	}
	if !found {
		t.Error("the enrollment token did not travel through stdin")
	}
}
