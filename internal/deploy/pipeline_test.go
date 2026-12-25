package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The fixture of the pipeline tests: a fake command runner, a store in a
// temporary directory, a fake repository and a fake health endpoint. No git,
// no docker, no network needed.

// fakeCompose is the compose file of the fake repository. It passes the
// policy validator (no ports, no privileged, build context inside the repo).
const fakeCompose = `services:
  web:
    build: .
    image: nginx:1.25
`

// fakeManifest is the manifest of the fake repository. The health timings are
// tiny, so that the health check loop is fast.
const fakeManifest = `version: 1
service: web
port: 8080
health:
  path: /healthz
  interval: 10ms
  timeout: 1s
  retries: 3
  start_period: 10ms
`

// fakeResolvedConfig is the resolved compose configuration of the fake
// repository: one service with a build section.
const fakeResolvedConfig = `{"services":{"web":{"image":"nginx:1.25","build":{"context":"."},"deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}}}}`

// fakeCall is one recorded command.
type fakeCall struct {
	name string
	args []string
	dir  string
}

// sub returns the compose subcommand of a docker call ("config", "build",
// "up", "port", "logs", ...).
func (c fakeCall) sub() string {
	if c.name != "docker" {
		return ""
	}
	known := map[string]bool{
		"config": true, "build": true, "up": true, "port": true, "logs": true,
		"ps": true, "stop": true, "down": true, "volume": true, "run": true,
	}
	for i := 0; i < len(c.args); i++ {
		a := c.args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && i+1 < len(c.args) {
				i++ // the value of the option
			}
			continue
		}
		if known[a] {
			return a
		}
	}
	return ""
}

// hasArg reports whether the command has the argument (exactly).
func (c fakeCall) hasArg(arg string) bool {
	for _, a := range c.args {
		if a == arg {
			return true
		}
	}
	return false
}

// fakeRunner is the fake command runner of the pipeline tests: it records
// every invocation and answers per command pattern.
type fakeRunner struct {
	mu    sync.Mutex
	calls []fakeCall

	// sha is the commit the fake git answers with.
	sha string
	// port is the published port of the fake stack.
	port int

	// resolvedConfig is the answer of "docker compose config". Empty: the
	// resolved configuration of the fake repository.
	resolvedConfig string
	// imageDigests maps an image reference onto the digests the fake
	// "docker image inspect" answers (the RepoDigests of the image).
	imageDigests map[string][]string
	// imageIDs maps an image reference onto the ID the fake
	// "docker image inspect" answers (the ID of the image).
	imageIDs map[string]string

	// hook may answer a command itself. It may block (the build of the test
	// that cancels during the build).
	hook func(ctx context.Context, c fakeCall) (string, error, bool)
}

// run is the runner of the deployment pipeline.
func (f *fakeRunner) run(ctx context.Context, env []string, dir, name string, args []string, stdout io.Writer) (string, error) {
	c := fakeCall{name: name, args: append([]string{}, args...), dir: dir}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	hook := f.hook
	f.mu.Unlock()
	out, err, handled := "", error(nil), false
	if hook != nil {
		out, err, handled = hook(ctx, c)
	}
	if !handled {
		out = f.answer(c)
	}
	if out != "" && stdout != nil {
		_, _ = io.WriteString(stdout, out)
	}
	return out, err
}

// answer returns the output of a command per command pattern.
func (f *fakeRunner) answer(c fakeCall) string {
	switch c.name {
	case "git":
		if len(c.args) > 0 && c.args[0] == "rev-parse" {
			return f.sha + "\n"
		}
		return ""
	case "docker":
		// The inspection of an image (the resolution of the image
		// references of a deployment).
		if out, ok := f.imageInspect(c); ok {
			return out
		}
		switch c.sub() {
		case "config":
			f.mu.Lock()
			cfg := f.resolvedConfig
			f.mu.Unlock()
			if cfg != "" {
				return cfg
			}
			return fakeResolvedConfig
		case "port":
			return fmt.Sprintf("0.0.0.0:%d\n", f.port)
		case "build":
			return "build ok\n"
		case "up":
			return "up ok\n"
		}
	}
	return ""
}

// imageInspect answers "docker image inspect": the digests of the image
// (the RepoDigests) or its ID. It reports whether the command was an
// inspection of an image.
//
// An image without an answer yields an empty string: the resolution of the
// reference must tolerate it (the tag is kept).
func (f *fakeRunner) imageInspect(c fakeCall) (string, bool) {
	if len(c.args) < 4 || c.args[0] != "image" || c.args[1] != "inspect" {
		return "", false
	}
	format, image := "", ""
	for i := 2; i < len(c.args); i++ {
		switch {
		case c.args[i] == "--format" && i+1 < len(c.args):
			format = c.args[i+1]
			i++
		case strings.HasPrefix(c.args[i], "--format="):
			format = strings.TrimPrefix(c.args[i], "--format=")
		default:
			image = c.args[i]
		}
	}
	switch {
	case strings.Contains(format, "RepoDigests"):
		f.mu.Lock()
		digests := f.imageDigests[image]
		f.mu.Unlock()
		if len(digests) == 0 {
			return "", true
		}
		out, err := json.Marshal(digests)
		if err != nil {
			return "", true
		}
		return string(out), true
	case strings.Contains(format, ".Id"):
		f.mu.Lock()
		id := f.imageIDs[image]
		f.mu.Unlock()
		if id != "" {
			return id, true
		}
		// An image ID resolves if the image is known: the check "does the
		// reference resolve in the local store" must answer yes for a
		// known ID.
		if strings.HasPrefix(image, "sha256:") {
			f.mu.Lock()
			for _, known := range f.imageIDs {
				if known == image {
					f.mu.Unlock()
					return image, true
				}
			}
			f.mu.Unlock()
		}
		// A reference with a digest resolves if the image of the repository
		// is known: the check "does the reference resolve in the local
		// store" must answer yes for a pinned reference. The digest of a
		// LOCALLY BUILT image does not resolve — Docker reports a
		// "RepoDigest" for it, but it is no manifest of the local store
		// ("No such image").
		if i := strings.Index(image, "@sha256:"); i > 0 {
			f.mu.Lock()
			var known, built bool
			for img, d := range f.imageDigests {
				for _, cand := range d {
					if strings.HasSuffix(cand, image[i:]) {
						known = true
						if f.imageIDs[img] != "" {
							built = true
						}
					}
				}
			}
			f.mu.Unlock()
			if known && !built {
				return "sha256:resolved" + image[i+1:], true
			}
		}
		return "", true
	}
	return "", true
}

// setHook sets the hook of the runner.
func (f *fakeRunner) setHook(h func(ctx context.Context, c fakeCall) (string, error, bool)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = h
}

// setResolvedConfig sets the answer of "docker compose config".
func (f *fakeRunner) setResolvedConfig(cfg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolvedConfig = cfg
}

// setImageDigests sets the digests the fake answers for an image.
func (f *fakeRunner) setImageDigests(image string, digests []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.imageDigests == nil {
		f.imageDigests = map[string][]string{}
	}
	f.imageDigests[image] = digests
}

// setImageIDs sets the ID the fake answers for an image.
func (f *fakeRunner) setImageIDs(image, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.imageIDs == nil {
		f.imageIDs = map[string]string{}
	}
	f.imageIDs[image] = id
}

// count returns the number of recorded commands.
func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// callsOf returns the recorded commands of a compose subcommand.
func (f *fakeRunner) callsOf(sub string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if c.sub() == sub {
			out = append(out, c)
		}
	}
	return out
}

// fakeHealth is the health endpoint of the tests. It answers with a
// configurable status code, may delay the answer and may run a hook (the
// test that cancels during the probe).
type fakeHealth struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	delay  time.Duration
	hook   func()
	probes int
}

func newFakeHealth(t *testing.T) *fakeHealth {
	t.Helper()
	h := &fakeHealth{status: http.StatusOK}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		status, delay, hook := h.status, h.delay, h.hook
		h.probes++
		h.mu.Unlock()
		if hook != nil {
			hook()
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(h.Close)
	return h
}

// port returns the port of the health endpoint.
func (h *fakeHealth) port() int {
	u, err := url.Parse(h.URL)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(u.Port())
	return p
}

// setStatus sets the status code of the answer.
func (h *fakeHealth) setStatus(code int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = code
}

// setDelay sets the delay of the answer.
func (h *fakeHealth) setDelay(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.delay = d
}

// setHook sets the hook that runs before the answer.
func (h *fakeHealth) setHook(fn func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hook = fn
}

// probeCount returns the number of probes.
func (h *fakeHealth) probeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.probes
}

// pipelineFixture is the fixture of the pipeline tests.
type pipelineFixture struct {
	t      *testing.T
	mgr    *Manager
	st     *store.Store
	cfg    config.Config
	runner *fakeRunner
	health *fakeHealth
}

// setupPipeline builds the fixture: a store in a temporary directory, a
// manager and the fake command runner (which replaces the real one for the
// duration of the test).
func setupPipeline(t *testing.T) *pipelineFixture {
	t.Helper()
	// The pipeline tests check the deployment in place: the blue-green
	// deployment is switched off for them.
	t.Setenv("AIPLOY_BLUE_GREEN", "false")
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test.local"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	cfg.CADir = filepath.Join(dir, "ca")
	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	health := newFakeHealth(t)
	runner := &fakeRunner{sha: "0123456789abcdef0123456789abcdef01234567", port: health.port()}
	// The runner is replaced under the guard of exec.go: the background
	// loops of the daemon (the cleanup loop) read it while the test runs.
	old := commandRunner()
	setCommandRunner(runner.run)
	t.Cleanup(func() { setCommandRunner(old) })

	return &pipelineFixture{
		t: t, mgr: NewManager(cfg, st), st: st, cfg: cfg, runner: runner, health: health,
	}
}

// seed creates the project, the environment and the checkout of the fake
// repository.
func (f *pipelineFixture) seed(project, kind, state string) store.Environment {
	f.t.Helper()
	if err := f.st.CreateProject(store.Project{
		Name: project, RepoURL: "/tmp/" + project, DefaultBranch: "main",
		ComposePath: "compose.yaml", State: "active",
	}); err != nil {
		f.t.Fatalf("create project: %v", err)
	}
	env, err := f.st.CreateEnvironment(project, kind, "", "lan")
	if err != nil {
		f.t.Fatalf("create environment: %v", err)
	}
	env.State = state
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
	repoDir := f.mgr.checkoutDir(project, kind, "")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		f.t.Fatalf("mkdir checkout: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(fakeCompose), 0o600); err != nil {
		f.t.Fatalf("write compose.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "aiploy.yaml"), []byte(fakeManifest), 0o600); err != nil {
		f.t.Fatalf("write aiploy.yaml: %v", err)
	}
	return env
}

// newDeployment creates a queued deployment.
func (f *pipelineFixture) newDeployment(project, kind, ref, source string) store.Deployment {
	f.t.Helper()
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Ref: ref,
		Source: source, State: stateQueued, Phase: stateQueued,
	}
	if err := f.st.CreateDeployment(dep); err != nil {
		f.t.Fatalf("create deployment: %v", err)
	}
	return dep
}

// deployment reads a deployment from the store.
func (f *pipelineFixture) deployment(id string) store.Deployment {
	f.t.Helper()
	d, ok := f.st.DeploymentByID(id)
	if !ok {
		f.t.Fatalf("deployment %s not found", id)
	}
	return d
}

// environment reads an environment from the store.
func (f *pipelineFixture) environment(project, kind string) store.Environment {
	f.t.Helper()
	e, ok := f.st.EnvironmentByKind(project, kind)
	if !ok {
		f.t.Fatalf("environment %s/%s not found", project, kind)
	}
	return e
}

// deployments lists the deployments of an environment (the default one).
func (f *pipelineFixture) deployments(project, kind string) []store.Deployment {
	f.t.Helper()
	return f.branchDeployments(project, kind, "")
}

// branchDeployments lists the deployments of a branch environment.
func (f *pipelineFixture) branchDeployments(project, kind, branch string) []store.Deployment {
	f.t.Helper()
	deps, err := f.st.ListDeployments(project, kind, branch, 50)
	if err != nil {
		f.t.Fatalf("list deployments: %v", err)
	}
	return deps
}

// waitTerminal waits until the deployment is in a terminal state.
func (f *pipelineFixture) waitTerminal(id string) store.Deployment {
	f.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		d, ok := f.st.DeploymentByID(id)
		if ok {
			switch d.State {
			case stateSucceeded, stateFailed, stateCanceled, stateSuperseded:
				return d
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.t.Fatalf("deployment %s did not finish", id)
	return store.Deployment{}
}

// A deployment that runs normally succeeds, and the build and the start are
// two separate commands.
func TestPipelineSuccessSplitsBuildAndUp(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.Phase != "done" {
		t.Errorf("phase = %q, want done", d.Phase)
	}
	if d.FinishedAt == "" {
		t.Error("finished_at is empty")
	}
	env := f.environment("shop", "dev")
	if env.State != "ready" {
		t.Errorf("environment state = %q, want ready", env.State)
	}
	if env.CurrentDeploymentID != dep.ID {
		t.Errorf("current deployment = %q, want %q", env.CurrentDeploymentID, dep.ID)
	}
	builds := f.runner.callsOf("build")
	ups := f.runner.callsOf("up")
	if len(builds) != 1 {
		t.Fatalf("got %d build commands, want exactly 1", len(builds))
	}
	if len(ups) != 1 {
		t.Fatalf("got %d up commands, want exactly 1", len(ups))
	}
	if !builds[0].hasArg("--progress=plain") {
		t.Errorf("build command = %v, want --progress=plain", builds[0].args)
	}
	if ups[0].hasArg("--build") {
		t.Errorf("up command = %v, must not build", ups[0].args)
	}
	if !ups[0].hasArg("--no-build") {
		t.Errorf("up command = %v, want --no-build", ups[0].args)
	}
	// The build runs before the start.
	buildIdx, upIdx := -1, -1
	for i, c := range f.runner.snapshot() {
		switch c.sub() {
		case "build":
			buildIdx = i
		case "up":
			upIdx = i
		}
	}
	if buildIdx < 0 || upIdx < 0 || buildIdx > upIdx {
		t.Errorf("the build (index %d) must run before the start (index %d)", buildIdx, upIdx)
	}
	// The build log contains the output of the build and of the start.
	data, err := os.ReadFile(d.BuildLogPath)
	if err != nil {
		t.Fatalf("read build log: %v", err)
	}
	if !strings.Contains(string(data), "build ok") {
		t.Errorf("the build log does not contain the output of the build:\n%s", data)
	}
}

// snapshot returns the recorded commands.
func (f *fakeRunner) snapshot() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall{}, f.calls...)
}

// A rollback uses the stored images: it builds nothing and recreates the
// containers.
func TestPipelineRollbackSkipsBuild(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "ready")
	dep := f.newDeployment("shop", "dev", "main", "rollback")
	dep.SHA = "0123456789abcdef0123456789abcdef01234567"
	dep.ImageRefs = `{"web":"aiploy-shop-dev-web:0123456"}`
	if err := f.st.UpdateDeployment(dep); err != nil {
		t.Fatalf("update deployment: %v", err)
	}

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if calls := f.runner.callsOf("build"); len(calls) != 0 {
		t.Errorf("a rollback must not build, got %d build commands", len(calls))
	}
	ups := f.runner.callsOf("up")
	if len(ups) != 1 {
		t.Fatalf("got %d up commands, want exactly 1", len(ups))
	}
	if !ups[0].hasArg("--force-recreate") {
		t.Errorf("up command = %v, want --force-recreate", ups[0].args)
	}
	if !ups[0].hasArg("--no-build") {
		t.Errorf("up command = %v, want --no-build", ups[0].args)
	}
}

// A deployment that is canceled while it waits does not run at all.
func TestCancelQueuedDeploymentDoesNotRun(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	f.mgr.RunDeployment(dep.ID)

	if n := f.runner.count(); n != 0 {
		t.Errorf("the canceled deployment ran %d commands, want none", n)
	}
	d := f.deployment(dep.ID)
	if d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	if d.FinishedAt == "" {
		t.Error("finished_at is not set")
	}
}

// A cancel during the build stops the deployment before the start and
// restores the environment.
func TestCancelDuringBuildStopsBeforeStart(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	buildStarted := make(chan struct{})
	var once sync.Once
	buildCanceled := false
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.sub() != "build" {
			return "", nil, false
		}
		once.Do(func() { close(buildStarted) })
		<-ctx.Done() // the build runs until the deployment is canceled
		buildCanceled = true
		return "", ctx.Err(), true
	})
	dep := f.newDeployment("shop", "dev", "main", "agent")
	done := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(dep.ID)
		close(done)
	}()
	<-buildStarted

	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	<-done

	if !buildCanceled {
		t.Error("the build was not interrupted by the cancel")
	}
	d := f.deployment(dep.ID)
	if d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	if calls := f.runner.callsOf("up"); len(calls) != 0 {
		t.Errorf("the start ran although the deployment was canceled: %v", calls)
	}
	env := f.environment("shop", "dev")
	if env.State != "creating" {
		t.Errorf("environment state = %q, want the state before the deployment", env.State)
	}
	for _, x := range f.deployments("shop", "dev") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued although the stack was not touched: %v", x.ID)
		}
	}
}

// A cancel during the health check touches the stack: the environment is not
// ready and a rollback to the last good state is queued.
func TestCancelDuringHealthCheckQueuesRollback(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "preview", "ready")
	// The last good deployment of the environment.
	good := store.Deployment{
		ID: "dep_good01", Project: "shop", Env: "preview", Ref: "main",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "agent",
		State: stateSucceeded, FinishedAt: "2026-01-01T00:00:00Z",
	}
	if err := f.st.CreateDeployment(good); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	// The stack never becomes healthy.
	f.health.setStatus(http.StatusInternalServerError)
	probed := make(chan struct{})
	var once sync.Once
	f.health.setHook(func() { once.Do(func() { close(probed) }) })
	dep := f.newDeployment("shop", "preview", "main", "agent")
	done := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(dep.ID)
		close(done)
	}()
	<-probed

	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	<-done

	d := f.deployment(dep.ID)
	if d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	// The rollback to the last good state is queued.
	var rollback *store.Deployment
	for _, x := range f.deployments("shop", "preview") {
		if x.Source == "rollback" && x.TriggeredBy == "cancel" {
			r := x
			rollback = &r
		}
	}
	if rollback == nil {
		t.Fatal("no rollback deployment was queued")
	}
	if rollback.SHA != good.SHA {
		t.Errorf("rollback sha = %q, want %q", rollback.SHA, good.SHA)
	}
	if rollback.Ref != good.Ref {
		t.Errorf("rollback ref = %q, want %q", rollback.Ref, good.Ref)
	}
	// The environment is not ready and no attempt was counted for the
	// canceled commit.
	f.waitTerminal(rollback.ID)
	e := f.environment("shop", "preview")
	if e.State == "ready" {
		t.Errorf("environment state = %q, want a state that is not ready", e.State)
	}
	if n := f.mgr.attemptCount(env.ID, f.runner.sha); n != 0 {
		t.Errorf("attempt count = %d, want 0 (the abort path counts no attempt)", n)
	}
}

// A newer job replaces the running one: the running deployment is superseded
// and its commands stop.
func TestSupersedeOlderStopsRunningDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	buildStarted := make(chan struct{})
	var once sync.Once
	block := true
	var mu sync.Mutex
	buildCanceled := false
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.sub() != "build" {
			return "", nil, false
		}
		mu.Lock()
		blocked := block
		mu.Unlock()
		if !blocked {
			return "", nil, false
		}
		once.Do(func() { close(buildStarted) })
		<-ctx.Done()
		buildCanceled = true
		return "", ctx.Err(), true
	})
	depA := f.newDeployment("shop", "dev", "main", "agent")
	doneA := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(depA.ID)
		close(doneA)
	}()
	<-buildStarted

	depB := f.newDeployment("shop", "dev", "main", "agent")
	if err := f.mgr.SupersedeOlder("shop", "dev", "", depB.ID); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	<-doneA

	dA := f.deployment(depA.ID)
	if dA.State != stateSuperseded {
		t.Errorf("state of the replaced deployment = %q, want superseded", dA.State)
	}
	if !buildCanceled {
		t.Error("the build of the replaced deployment was not interrupted")
	}
	// The newer job runs to the end.
	mu.Lock()
	block = false
	mu.Unlock()
	f.mgr.RunDeployment(depB.ID)
	dB := f.deployment(depB.ID)
	if dB.State != stateSucceeded {
		t.Fatalf("state of the new deployment = %q, want succeeded (error: %s / %s)", dB.State, dB.ErrorCode, dB.ErrorMessage)
	}
	// The replaced deployment queued no rollback.
	for _, x := range f.deployments("shop", "dev") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued although the deployment was superseded: %v", x.ID)
		}
	}
}

// An active deployment that already targets the desired state is kept.
func TestReconcileEnvKeepsDeploymentWithSameSHA(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "preview", "ready")
	active := store.Deployment{
		ID: "dep_active1", Project: "shop", Env: "preview", Ref: "main",
		SHA: f.runner.sha, Source: "reconciler", State: stateRunning,
	}
	if err := f.st.CreateDeployment(active); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	id, created, err := f.mgr.ReconcileEnv("shop", "preview")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if created || id != "" {
		t.Errorf("a new deployment was created (%q), want none", id)
	}
	d := f.deployment(active.ID)
	if d.State != stateRunning {
		t.Errorf("state = %q, want running (nothing was superseded)", d.State)
	}
}

// An active deployment with an older commit is replaced by a new one.
func TestReconcileEnvSupersedesOlderDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "preview", "ready")
	active := store.Deployment{
		ID: "dep_active2", Project: "shop", Env: "preview", Ref: "main",
		SHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Source: "reconciler",
		State: stateRunning,
	}
	if err := f.st.CreateDeployment(active); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	id, created, err := f.mgr.ReconcileEnv("shop", "preview")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !created || id == "" {
		t.Fatal("no new deployment was created")
	}
	d := f.deployment(active.ID)
	if d.State != stateSuperseded {
		t.Errorf("state of the old deployment = %q, want superseded", d.State)
	}
	f.waitTerminal(id)
}

// A cancel during the health probe wins against the success of the
// deployment: it never ends "succeeded".
func TestCancelDuringHealthProbeBeatsSuccess(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "ready")
	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.health.setHook(func() {
		// The probe cancels the deployment and answers "healthy".
		_, _ = f.mgr.CancelDeployment(dep.ID)
	})

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State == stateSucceeded {
		t.Error("the deployment succeeded although it was canceled")
	}
	if d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	env := f.environment("shop", "dev")
	if env.CurrentDeploymentID == dep.ID {
		t.Error("the canceled deployment is the current deployment of the environment")
	}
}

// The terminal write of a deployment is conditional: a deployment that was
// canceled keeps its state.
func TestTerminalWriteIsConditional(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")
	d := f.deployment(dep.ID)
	d.State = stateRunning
	d.Phase = "building"
	if err := f.st.UpdateDeployment(d); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	// The deployment is canceled before the result is written.
	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	d.State = stateSucceeded
	d.Phase = "done"
	if !failDeployment(f.st, &d, "internal", "should not be written", "") {
		// failDeployment reports that the write was refused
	} else {
		t.Error("the terminal write of a canceled deployment was not refused")
	}
	got := f.deployment(dep.ID)
	if got.State != stateCanceled {
		t.Errorf("state = %q, want canceled", got.State)
	}
	if got.ErrorCode != "" {
		t.Errorf("error code = %q, want none", got.ErrorCode)
	}
}
