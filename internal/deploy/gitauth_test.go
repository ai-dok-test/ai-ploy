package deploy

// Tests of the GitHub App credential path (phase C6, lane H):
//
//   - GitCredentialEnv: exact variables, base64 payload, nil for SSH and
//     projects without an installation, typed error without token.
//   - Pipeline: the fake runner of pipeline_test.go receives the credential
//     variables in the environment of the git calls, never the token in
//     argv.
//   - The local git drill: a real git clone over dumb HTTP with the
//     environment GitCredentialEnv produces (skipped without git).

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/github"
	"aiploy/internal/store"
)

// drillKeyPEM generates the RSA test key exactly once per package run.
var (
	drillKeyOnce sync.Once
	drillKey     *rsa.PrivateKey
	drillKeyErr  error
)

func drillKeyPEM(t *testing.T) string {
	t.Helper()
	drillKeyOnce.Do(func() {
		drillKey, drillKeyErr = rsa.GenerateKey(rand.Reader, 2048)
	})
	if drillKeyErr != nil {
		t.Fatalf("generate key: %v", drillKeyErr)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(drillKey)}))
}

// mockGitHubAPI is the mock of the GitHub API for the deploy tests: one
// installation, a fixed token, exchange counting.
type mockGitHubAPI struct {
	*httptest.Server
	mu         sync.Mutex
	exchanges  int
	resolves   int
	token      string
	failStatus int // 0 answers normally; >0 fails every resolution
}

func newMockGitHubAPI(t *testing.T, token string) *mockGitHubAPI {
	t.Helper()
	m := &mockGitHubAPI{token: token}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			m.exchanges++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, m.token, time.Now().Add(10*time.Minute).UTC().Format(time.RFC3339))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/installation"):
			m.resolves++
			if m.failStatus != 0 {
				// A failing resolution must fall back to the deploy key.
				w.WriteHeader(m.failStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id": 456}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *mockGitHubAPI) exchangeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exchanges
}

// failResolutions makes the mock answer every installation resolution with
// the given HTTP status (0 = answer normally) — the deploy-key fallback
// tests of lane H1.
func (m *mockGitHubAPI) failResolutions(status int) {
	m.mu.Lock()
	m.failStatus = status
	m.mu.Unlock()
}

func (m *mockGitHubAPI) resolveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolves
}

// ghCompose is the compose file of the pipeline credential test. The long
// build form is used, so the test does not depend on how the shared fixture
// treats the short form.
const ghCompose = `services:
  web:
    build:
      context: .
    image: nginx:1.25
`

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		if i := strings.Index(kv, "="); i > 0 {
			m[kv[:i]] = kv[i+1:]
		}
	}
	return m
}

// The exact credential variables for an https project with an installation.
func TestGitCredentialEnvHTTPWithInstallation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	token := "ghs_gitcred_token"
	gh := newMockGitHubAPI(t, token)
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "https://github.com/org/repo.git"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.GitHubAPIURL = gh.URL

	env, err := GitCredentialEnv(cfg, st, "shop", "https://github.com/org/repo.git")
	if err != nil {
		t.Fatalf("GitCredentialEnv: %v", err)
	}
	m := envMap(env)
	if m["GIT_CONFIG_COUNT"] != "1" {
		t.Errorf("GIT_CONFIG_COUNT = %q, want 1", m["GIT_CONFIG_COUNT"])
	}
	if m["GIT_CONFIG_KEY_0"] != "http.https://github.com/.extraheader" {
		t.Errorf("GIT_CONFIG_KEY_0 = %q, want the github.com origin", m["GIT_CONFIG_KEY_0"])
	}
	value := m["GIT_CONFIG_VALUE_0"]
	if !strings.HasPrefix(value, "Authorization: Basic ") {
		t.Fatalf("GIT_CONFIG_VALUE_0 = %q, want an Authorization basic header", value)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "Authorization: Basic "))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if string(raw) != "x-access-token:"+token {
		t.Errorf("basic credential = %q, want x-access-token:<token>", raw)
	}
	// The origin scope follows the repo URL: another host, another key.
	env2, err := GitCredentialEnv(cfg, st, "shop", "https://git.example.com/org/repo.git")
	if err != nil {
		t.Fatalf("GitCredentialEnv (second host): %v", err)
	}
	if envMap(env2)["GIT_CONFIG_KEY_0"] != "http.https://git.example.com/.extraheader" {
		t.Errorf("origin scope = %q, want the repo URL host", envMap(env2)["GIT_CONFIG_KEY_0"])
	}
	if gh.exchangeCount() != 1 {
		t.Errorf("%d exchanges for %d calls, want 1 (shared cache)", gh.exchangeCount(), 2)
	}
}

// SSH remotes and projects without an installation keep the deploy-key path
// (nil, nil). Plain http on a public host is not credentialled either.
func TestGitCredentialEnvSSHAndNoInstallation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "git@github.com:org/repo.git"}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	for _, repoURL := range []string{
		"git@github.com:org/repo.git",
		"ssh://git@gitlab.example.com/org/repo.git",
		"https://github.com/org/repo.git", // no installation stored
		"http://example.com/org/repo.git", // plain http, public host
		"/tmp/shop",
	} {
		env, err := GitCredentialEnv(cfg, st, "shop", repoURL)
		if err != nil {
			t.Fatalf("%s: %v", repoURL, err)
		}
		if env != nil {
			t.Errorf("%s: env = %v, want nil", repoURL, env)
		}
	}
	// An installation without an App is also "no credentials".
	if err := st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatal(err)
	}
	env, err := GitCredentialEnv(cfg, st, "shop", "https://github.com/org/repo.git")
	if err != nil {
		t.Fatalf("installation without app: %v", err)
	}
	if env != nil {
		t.Errorf("installation without app: env = %v, want nil", env)
	}
}

// A failing token exchange is an error, the error does not contain the
// token, and no variables are returned.
func TestGitCredentialEnvTokenError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	gh := newMockGitHubAPI(t, "ghs_err_token")
	gh.mu.Lock()
	// Simulate an auth failure by closing the server under the mock.
	gh.Server.Close()
	gh.mu.Unlock()
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "https://github.com/org/repo.git"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.GitHubAPIURL = gh.URL
	env, err := GitCredentialEnv(cfg, st, "shop", "https://github.com/org/repo.git")
	if err == nil {
		t.Fatalf("expected an error, got env %v", env)
	}
	if env != nil {
		t.Errorf("env = %v, want nil on error", env)
	}
	if strings.Contains(err.Error(), "ghs_") {
		t.Errorf("error contains a token: %v", err)
	}
}

// capturedGitCall records a git call of the fake runner with its
// environment.
type capturedGitCall struct {
	args []string
	env  map[string]string
}

// The pipeline passes the credential variables in the environment of the
// git calls; the token never appears in an argument.
func TestPipelineGitCredentialEnvPassedToGit(t *testing.T) {
	f := setupPipeline(t)
	token := "ghs_pipeline_token"
	gh := newMockGitHubAPI(t, token)
	f.cfg.GitHubAPIURL = gh.URL
	mgr := NewManager(f.cfg, f.st) // the pipeline reads its own cfg copy

	if err := f.st.CreateProject(store.Project{
		Name: "ghshop", RepoURL: "https://github.com/org/repo.git",
		DefaultBranch: "main", ComposePath: "compose.yaml", State: "active",
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	env, err := f.st.CreateEnvironment("ghshop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	env.State = "creating"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	if err := f.st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatalf("set app: %v", err)
	}
	if err := f.st.SetGitHubInstallation("ghshop", 456); err != nil {
		t.Fatalf("set installation: %v", err)
	}
	// A populated checkout: the pipeline then fetches instead of cloning.
	repoDir := mgr.checkoutDir("ghshop", "dev", "")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(ghCompose), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "aiploy.yaml"), []byte(fakeManifest), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wrap the fake runner: capture the environment of every git call, then
	// delegate.
	var mu sync.Mutex
	var gitCalls []capturedGitCall
	base := commandRunner()
	setCommandRunner(func(ctx context.Context, e []string, dir, name string, args []string, stdout io.Writer) (string, error) {
		if name == "git" {
			mu.Lock()
			gitCalls = append(gitCalls, capturedGitCall{args: append([]string{}, args...), env: envMap(e)})
			mu.Unlock()
		}
		return base(ctx, e, dir, name, args, stdout)
	})
	t.Cleanup(func() { setCommandRunner(base) })

	dep := f.newDeployment("ghshop", "dev", "main", "agent")
	mgr.RunDeployment(dep.ID)
	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}

	// The fetch call carries the credential variables in its environment.
	var fetch *capturedGitCall
	for i, c := range gitCalls {
		if len(c.args) > 0 && c.args[0] == "fetch" {
			fetch = &gitCalls[i]
			break
		}
	}
	if fetch == nil {
		t.Fatalf("no git fetch recorded, calls: %v", gitCalls)
	}
	if fetch.env["GIT_CONFIG_COUNT"] != "1" {
		t.Errorf("GIT_CONFIG_COUNT = %q, want 1", fetch.env["GIT_CONFIG_COUNT"])
	}
	if fetch.env["GIT_CONFIG_KEY_0"] != "http.https://github.com/.extraheader" {
		t.Errorf("GIT_CONFIG_KEY_0 = %q", fetch.env["GIT_CONFIG_KEY_0"])
	}
	value := fetch.env["GIT_CONFIG_VALUE_0"]
	if !strings.HasPrefix(value, "Authorization: Basic ") {
		t.Fatalf("GIT_CONFIG_VALUE_0 = %q", value)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "Authorization: Basic "))
	if err != nil || string(raw) != "x-access-token:"+token {
		t.Errorf("basic credential = %q (%v), want x-access-token:%s", raw, err, token)
	}
	// No git call carries the token in its arguments.
	for _, c := range gitCalls {
		if strings.Contains(strings.Join(c.args, " "), token) {
			t.Errorf("the token appeared in the arguments: %v", c.args)
		}
	}
	// Several git calls, one token exchange (the shared cache).
	if got := gh.exchangeCount(); got != 1 {
		t.Errorf("%d token exchanges for %d git calls, want 1", got, len(gitCalls))
	}
}

// --- Local git drill (hermetic) -----------------------------------------
//
// A bare repository served over dumb HTTP with a required Authorization
// header is cloned with the real git client using only the environment that
// GitCredentialEnv produces for a repo URL on that server. The installation
// is resolved through the mock GitHub API. Skipped when git is absent.

func drillGit(t *testing.T, ctx context.Context, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestGitDrillCloneOverDumbHTTPWithAppToken(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not on PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 1. A bare repository at base/org/repo.git with one commit.
	base := t.TempDir()
	bare := filepath.Join(base, "org", "repo.git")
	if err := os.MkdirAll(bare, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := drillGit(t, ctx, base, nil, "init", "--bare", "-b", "main", bare); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, out)
	}
	work := filepath.Join(base, "seed")
	if out, err := drillGit(t, ctx, base, nil, "init", "-b", "main", work); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# drill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := drillGit(t, ctx, work, nil, "add", "."); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	gitIdentity := []string{"-c", "user.email=aiploy@test.local", "-c", "user.name=aiploy"}
	if out, err := drillGit(t, ctx, work, nil, append(append([]string{}, gitIdentity...), "commit", "-m", "seed")...); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	if out, err := drillGit(t, ctx, work, nil, "push", bare, "main"); err != nil {
		t.Fatalf("git push: %v\n%s", err, out)
	}
	// Dumb HTTP needs the info files.
	if out, err := drillGit(t, ctx, bare, nil, "update-server-info"); err != nil {
		t.Fatalf("git update-server-info: %v\n%s", err, out)
	}

	// 2. The HTTP server: dumb protocol, Authorization required (401
	// otherwise).
	const drillToken = "ghs_drill_token"
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+drillToken))
	repoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="repo"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.FileServer(http.Dir(base)).ServeHTTP(w, r)
	}))
	t.Cleanup(repoSrv.Close)

	// 3. The mock GitHub API (token exchange + installation resolution).
	gh := newMockGitHubAPI(t, drillToken)

	// 4. Store: App credentials, installation resolved through the mock.
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := drillKeyPEM(t)
	if err := st.SetGitHubApp("777", key); err != nil {
		t.Fatal(err)
	}
	client, err := github.ForApp("777", key, gh.URL)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := client.ResolveInstallation(context.Background(), "org", "repo")
	if err != nil || inst != 456 {
		t.Fatalf("resolve installation: %d %v, want 456", inst, err)
	}
	if err := st.SetGitHubInstallation("shop", inst); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.GitHubAPIURL = gh.URL

	repoURL := repoSrv.URL + "/org/repo.git"
	credEnv, err := GitCredentialEnv(cfg, st, "shop", repoURL)
	if err != nil {
		t.Fatalf("GitCredentialEnv: %v", err)
	}
	origin := func(s string) string {
		u, _ := url.Parse(s)
		return u.Scheme + "://" + u.Host
	}(repoURL)
	if envMap(credEnv)["GIT_CONFIG_KEY_0"] != "http."+origin+"/.extraheader" {
		t.Fatalf("GIT_CONFIG_KEY_0 = %q, want the drill origin", envMap(credEnv)["GIT_CONFIG_KEY_0"])
	}

	// 5. The real clone: only the environment GitCredentialEnv produces.
	dst := filepath.Join(t.TempDir(), "clone")
	if out, err := drillGit(t, ctx, "", credEnv, "clone", repoURL, dst); err != nil {
		t.Fatalf("git clone with credentials failed: %v\n%s", err, out)
	}
	data, rerr := os.ReadFile(filepath.Join(dst, "README.md"))
	if rerr != nil || string(data) != "# drill\n" {
		t.Errorf("the clone does not contain the seed file: %q %v", data, rerr)
	}
	if gh.exchangeCount() < 1 {
		t.Error("the drill did not exchange a token")
	}

	// 6. Negative: the same clone without the credential environment fails
	// (the server demands the header; prompts are disabled).
	dst2 := filepath.Join(t.TempDir(), "clone-nocred")
	if out, err := drillGit(t, ctx, "", []string{"GIT_TERMINAL_PROMPT=0"}, "clone", repoURL, dst2); err == nil {
		t.Errorf("clone without credentials succeeded, want 401\n%s", out)
	}
}

// --- Phase D lane H1: automatic resolution on the deployment path -------

// autoAuditRows returns the audit rows of the automatic installation
// resolution (the deployment path audits with the token id "system").
func autoAuditRows(t *testing.T, st *store.Store) []map[string]any {
	t.Helper()
	rows, err := st.ListAudit(200)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var out []map[string]any
	for _, row := range rows {
		if row["action"] == "github_installation.auto" {
			out = append(out, row)
		}
	}
	return out
}

// The deployment path resolves a missing installation once the App is
// configured ("late resolution"): before that it stays silently on the
// deploy key, afterwards the first deployment resolves, stores and audits
// (token id "system") and further fetches use the stored installation.
func TestGitAuthEnvLateResolution(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	gh := newMockGitHubAPI(t, "ghs_late_token")
	cfg := config.Defaults()
	cfg.GitHubAPIURL = gh.URL
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "https://github.com/org/repo.git"}); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(cfg, st)

	// Without an App: no credentials, no contact with GitHub, no noise in
	// the journal (a project that is not (yet) on the App is normal).
	var logs string
	var env []string
	logs = captureLog(t, func() { env = mgr.gitAuthEnv("shop", "https://github.com/org/repo.git") })
	if env != nil {
		t.Fatalf("env without app = %v, want nil", env)
	}
	if gh.resolveCount() != 0 {
		t.Errorf("resolutions without an App = %d, want 0", gh.resolveCount())
	}
	if strings.Contains(logs, "auto-resolve") {
		t.Errorf("the no-op resolution logged: %s", logs)
	}

	// The App is configured later: the next deployment resolves and gets
	// the credential variables.
	if err := st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	env = mgr.gitAuthEnv("shop", "https://github.com/org/repo.git")
	if len(env) == 0 {
		t.Fatal("no credential variables after the App was configured")
	}
	m := envMap(env)
	if m["GIT_CONFIG_KEY_0"] != "http.https://github.com/.extraheader" {
		t.Errorf("GIT_CONFIG_KEY_0 = %q, want the github.com origin", m["GIT_CONFIG_KEY_0"])
	}
	if !strings.Contains(credentialToken(t, m), "ghs_late_token") {
		t.Errorf("credential = %q, want the token of the resolved installation", credentialToken(t, m))
	}
	if gh.resolveCount() != 1 {
		t.Errorf("resolutions = %d, want 1", gh.resolveCount())
	}
	if inst, ok, _ := st.GitHubInstallation("shop"); !ok || inst != 456 {
		t.Fatalf("stored installation = %d (ok=%v), want 456", inst, ok)
	}
	rows := autoAuditRows(t, st)
	if len(rows) != 1 {
		t.Fatalf("github_installation.auto audit rows = %d, want 1", len(rows))
	}
	if rows[0]["token_id"] != "system" || rows[0]["resource"] != "shop" {
		t.Errorf("audit row = %v, want token_id system, resource shop", rows[0])
	}

	// Further fetches use the stored installation — no new resolution.
	if env = mgr.gitAuthEnv("shop", "https://github.com/org/repo.git"); len(env) == 0 {
		t.Fatal("no credential variables on the second fetch")
	}
	if gh.resolveCount() != 1 {
		t.Errorf("resolutions after the second fetch = %d, want 1 (stored)", gh.resolveCount())
	}

	// A project that is not on GitHub never reaches the network (cheap
	// check first), even with the App configured.
	if err := st.CreateProject(store.Project{Name: "sshproj", RepoURL: "git@github.com:org/other.git"}); err != nil {
		t.Fatal(err)
	}
	if env := mgr.gitAuthEnv("sshproj", "git@github.com:org/other.git"); env != nil {
		t.Errorf("ssh project env = %v, want nil", env)
	}
	if gh.resolveCount() != 1 {
		t.Errorf("resolutions for the ssh project = %d, want 1 (unchanged)", gh.resolveCount())
	}
}

// A failing resolution is not fatal: the deployment path returns no header
// and logs (never secret material), nothing is stored or audited, and the
// direct caller (verify) sees no error — today's deploy-key behaviour.
func TestGitAuthEnvFallbackAfterFailedResolution(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	gh := newMockGitHubAPI(t, "ghs_never_token")
	gh.failResolutions(http.StatusNotFound)
	cfg := config.Defaults()
	cfg.GitHubAPIURL = gh.URL
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "https://github.com/org/repo.git"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(cfg, st)

	var logs string
	var env []string
	logs = captureLog(t, func() { env = mgr.gitAuthEnv("shop", "https://github.com/org/repo.git") })
	if env != nil {
		t.Fatalf("env = %v, want nil (deploy-key fallback)", env)
	}
	if !strings.Contains(logs, "auto-resolve") {
		t.Errorf("the failed resolution was not logged: %s", logs)
	}
	if strings.Contains(logs, "ghs_") || strings.Contains(logs, "PRIVATE KEY") {
		t.Errorf("the log contains secret material: %s", logs)
	}
	if _, ok, _ := st.GitHubInstallation("shop"); ok {
		t.Error("a failed resolution stored an installation")
	}
	if rows := autoAuditRows(t, st); len(rows) != 0 {
		t.Errorf("github_installation.auto audit rows = %v, want none", rows)
	}
	// The direct caller (the verify path) sees no error — only the journal
	// line above.
	if genv, gerr := GitCredentialEnv(cfg, st, "shop", "https://github.com/org/repo.git"); gerr != nil || genv != nil {
		t.Errorf("GitCredentialEnv = %v, %v, want nil, nil", genv, gerr)
	}
	// A second deployment attempts the resolution again and falls back the
	// same way (no state change).
	if env := mgr.gitAuthEnv("shop", "https://github.com/org/repo.git"); env != nil {
		t.Errorf("second env = %v, want nil", env)
	}
	if gh.resolveCount() != 2 {
		t.Errorf("resolutions = %d, want 2 (one per deployment attempt)", gh.resolveCount())
	}
}
