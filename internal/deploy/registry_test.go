package deploy

import (
	"context"
	"errors"
	"io"
	"io/fs"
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

// The pipeline tests of phase C7: registry login before the build, the
// DOCKER_CONFIG of the build and up commands, the transient secret files and
// their cleanup, and the gates (registry_login_failed, build_secret_missing).
// Everything runs against the fake runner fixture of pipeline_test.go.

const (
	testRegistryHost     = "registry.example.com"
	testRegistryPassword = "sup3r-s3cret"
	testSecretValue      = "npm-s3cret-value"
)

// composeShortSecret is a compose file that references the build secret
// npm_token with the short form of build.secrets.
const composeShortSecret = `services:
  web:
    build:
      context: .
      secrets: [npm_token]
    image: nginx:1.25
`

// composeLongSecret references the same build secret with the long form
// (source, target, uid, gid, mode).
const composeLongSecret = `services:
  web:
    build:
      context: .
      secrets:
        - source: npm_token
          target: /run/secrets/npm_token
          uid: "0"
          gid: "0"
          mode: 384
    image: nginx:1.25
`

// composeMissingSecret references a secret the operator never stored.
const composeMissingSecret = `services:
  web:
    build:
      context: .
      secrets: [absent_secret]
    image: nginx:1.25
`

// cmdRecord is one recorded command of the deployment: the fakeCall of the
// fixture plus the environment and the stdin the pipeline handed over.
type cmdRecord struct {
	name    string
	args    []string
	env     []string
	stdin   string
	dir     string
	dirMode fs.FileMode
	dirOK   bool
}

// sub returns the compose subcommand (for docker calls).
func (r cmdRecord) sub() string { return fakeCall{name: r.name, args: r.args}.sub() }

// hasArg reports whether the command has the argument.
func (r cmdRecord) hasArg(arg string) bool { return fakeCall{name: r.name, args: r.args}.hasArg(arg) }

// dockerConfig returns the DOCKER_CONFIG value of the environment.
func (r cmdRecord) dockerConfig() string {
	for _, e := range r.env {
		if strings.HasPrefix(e, "DOCKER_CONFIG=") {
			return strings.TrimPrefix(e, "DOCKER_CONFIG=")
		}
	}
	return ""
}

// credRecorder records the commands of a deployment in order: the env of
// every runCmdCtx call and the stdin of every loginRunner call. The records
// delegate to the fake runner of the fixture, so the order matches the
// recorded calls of the fixture itself.
type credRecorder struct {
	mu   sync.Mutex
	recs []cmdRecord

	loginErr error
	loginOut string
}

func newCredRecorder(t *testing.T, f *pipelineFixture) *credRecorder {
	t.Helper()
	r := &credRecorder{}
	oldRun := commandRunner()
	setCommandRunner(func(ctx context.Context, env []string, dir, name string, args []string, stdout io.Writer) (string, error) {
		rec := cmdRecord{name: name, args: append([]string{}, args...), env: env, dir: dir}
		if dc := rec.dockerConfig(); dc != "" {
			if info, err := os.Stat(dc); err == nil {
				rec.dirOK, rec.dirMode = true, info.Mode().Perm()
			}
		}
		r.add(rec)
		return oldRun(ctx, env, dir, name, args, stdout)
	})
	t.Cleanup(func() { setCommandRunner(oldRun) })
	oldLogin := loginRunner
	loginRunner = func(ctx context.Context, env []string, dir, name string, args []string, stdin io.Reader) (string, error) {
		data, _ := io.ReadAll(stdin)
		rec := cmdRecord{name: name, args: append([]string{}, args...), env: env, stdin: string(data), dir: dir}
		if dc := rec.dockerConfig(); dc != "" {
			if info, err := os.Stat(dc); err == nil {
				rec.dirOK, rec.dirMode = true, info.Mode().Perm()
			}
		}
		r.add(rec)
		if r.loginErr != nil {
			return r.loginOut, r.loginErr
		}
		return "", nil
	}
	t.Cleanup(func() { loginRunner = oldLogin })
	return r
}

func (r *credRecorder) add(rec cmdRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, rec)
}

func (r *credRecorder) snapshot() []cmdRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]cmdRecord{}, r.recs...)
}

// logins returns the recorded docker login commands.
func (r *credRecorder) logins() []cmdRecord {
	var out []cmdRecord
	for _, rec := range r.snapshot() {
		if rec.name == "docker" && len(rec.args) > 0 && rec.args[0] == "login" {
			out = append(out, rec)
		}
	}
	return out
}

// indexOf returns the first record that satisfies the predicate (-1 if none).
func (r *credRecorder) indexOf(pred func(cmdRecord) bool) int {
	for i, rec := range r.snapshot() {
		if pred(rec) {
			return i
		}
	}
	return -1
}

// workPaths returns the transient credential paths of the fixture
// environment.
func (f *pipelineFixture) workPaths(t *testing.T, project, kind string) (dockerConfig, secretDir string) {
	t.Helper()
	work := EnvWorkDir(f.mgr.cfg, project, kind, "")
	return filepath.Join(work, "docker-config"), filepath.Join(work, "build-secrets")
}

// assertGone asserts that the transient credential directories are removed.
func assertGone(t *testing.T, f *pipelineFixture, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s still exists after the deployment: %v", dir, err)
		}
	}
}

// assertNoSecretInLog asserts that a value never reached the build log.
func assertNoSecretInLog(t *testing.T, d store.Deployment, values ...string) {
	t.Helper()
	if d.BuildLogPath == "" {
		return
	}
	data, err := os.ReadFile(d.BuildLogPath)
	if err != nil {
		t.Fatalf("read build log: %v", err)
	}
	for _, v := range values {
		if strings.Contains(string(data), v) {
			t.Errorf("the value %q reached the build log", v)
		}
	}
}

// A deployment with stored registry credentials logs in after the policy
// check (a policy-violating deployment must not authenticate against the
// operator's registry), before the build. It passes DOCKER_CONFIG to the
// build and the start (and to nothing else) and removes the directory when
// the deployment ends.
func TestPipelineRegistryLoginBeforeBuild(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	if err := f.st.SetRegistryCredential("shop", testRegistryHost, "bot", testRegistryPassword); err != nil {
		t.Fatalf("store registry credential: %v", err)
	}
	rec := newCredRecorder(t, f)
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}

	// Exactly one login, before the build, password on stdin and nowhere else.
	logins := rec.logins()
	if len(logins) != 1 {
		t.Fatalf("got %d logins, want exactly 1", len(logins))
	}
	login := logins[0]
	want := []string{"login", testRegistryHost, "--username", "bot", "--password-stdin"}
	if strings.Join(login.args, " ") != strings.Join(want, " ") {
		t.Fatalf("login args = %v, want %v", login.args, want)
	}
	if login.stdin != testRegistryPassword+"\n" {
		t.Fatalf("login stdin = %q, want the password with a line break", login.stdin)
	}
	for _, arg := range login.args {
		if strings.Contains(arg, testRegistryPassword) {
			t.Errorf("the login argv contains the password: %v", login.args)
		}
	}
	if dc := login.dockerConfig(); dc == "" {
		t.Error("the login ran without DOCKER_CONFIG")
	} else if !login.dirOK || login.dirMode != 0o700 {
		t.Errorf("DOCKER_CONFIG dir mode = %v (exists=%v), want 0700", login.dirMode, login.dirOK)
	}
	loginIdx := rec.indexOf(func(r cmdRecord) bool { return len(r.args) > 0 && r.args[0] == "login" })
	configIdx := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "config" })
	buildIdx := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "build" })
	upIdx := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "up" })
	if loginIdx < 0 || configIdx < 0 || buildIdx < 0 || upIdx < 0 || !(configIdx < loginIdx && loginIdx < buildIdx && buildIdx < upIdx) {
		t.Fatalf("wrong order: config=%d login=%d build=%d up=%d (the login must run after the policy check and before the build)", configIdx, loginIdx, buildIdx, upIdx)
	}

	// Build and up carry DOCKER_CONFIG, the config step (policy) does not.
	builds := rec.snapshot()[buildIdx]
	if builds.dockerConfig() == "" || !builds.dirOK {
		t.Error("the build ran without a DOCKER_CONFIG")
	}
	ups := rec.snapshot()[upIdx]
	if ups.dockerConfig() == "" || !ups.dirOK {
		t.Error("the up ran without a DOCKER_CONFIG")
	}
	configs := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "config" })
	if configs < 0 {
		t.Fatal("no config command recorded")
	}
	cfg := rec.snapshot()[configs]
	if cfg.env != nil {
		t.Errorf("the policy config command ran with an environment (%d vars), want nil (inherit)", len(cfg.env))
	}
	for _, rec := range rec.snapshot() {
		if rec.sub() == "config" && rec.dockerConfig() != "" {
			t.Error("the policy config command ran with DOCKER_CONFIG")
		}
	}

	// The directory is removed when the deployment ends.
	dockerConfigDir, _ := f.workPaths(t, "shop", "dev")
	assertGone(t, f, dockerConfigDir)
	assertNoSecretInLog(t, d, testRegistryPassword)
}

// Without stored credentials nothing changes: no login, no DOCKER_CONFIG, no
// secrets block in the override, no leftover directories.
func TestPipelineNoCredentialsNoChange(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	rec := newCredRecorder(t, f)
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if logins := rec.logins(); len(logins) != 0 {
		t.Fatalf("got %d logins without stored credentials", len(logins))
	}
	for _, rec := range rec.snapshot() {
		if rec.dockerConfig() != "" {
			t.Errorf("%s ran with DOCKER_CONFIG without stored credentials: %v", rec.name, rec.args)
		}
	}
	override, err := os.ReadFile(baseOverridePath(f.mgr.cfg, "shop", "dev", ""))
	if err != nil {
		t.Fatalf("read override: %v", err)
	}
	if strings.Contains(string(override), "secrets:") {
		t.Errorf("the override contains a secrets block without stored secrets:\n%s", override)
	}
	dockerConfigDir, secretDir := f.workPaths(t, "shop", "dev")
	assertGone(t, f, dockerConfigDir, secretDir)
}

// A failed login fails the deployment with registry_login_failed — after
// the policy check ran, but before the build — and the error details never
// contain the password.
func TestPipelineRegistryLoginFailure(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	if err := f.st.SetRegistryCredential("shop", testRegistryHost, "bot", testRegistryPassword); err != nil {
		t.Fatalf("store registry credential: %v", err)
	}
	rec := newCredRecorder(t, f)
	rec.loginErr = errors.New("unauthorized: authentication required")
	rec.loginOut = "Error response from daemon: Get " + testRegistryHost + ": unauthorized, password was " + testRegistryPassword
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if d.ErrorCode != "registry_login_failed" {
		t.Fatalf("error code = %q, want registry_login_failed", d.ErrorCode)
	}
	if strings.Contains(d.ErrorDetails, testRegistryPassword) {
		t.Fatalf("the error details contain the password: %s", d.ErrorDetails)
	}
	if !strings.Contains(d.ErrorDetails, "***") {
		t.Errorf("the password was not replaced in the details: %s", d.ErrorDetails)
	}
	// The policy step ran before the login failed.
	if rec.indexOf(func(r cmdRecord) bool { return r.sub() == "config" }) < 0 {
		t.Error("the policy config command did not run before the login failed")
	}
	if rec.indexOf(func(r cmdRecord) bool { return r.sub() == "build" }) >= 0 {
		t.Error("the build ran although the login failed")
	}
	if rec.indexOf(func(r cmdRecord) bool { return r.sub() == "up" }) >= 0 {
		t.Error("the start ran although the login failed")
	}
	dockerConfigDir, _ := f.workPaths(t, "shop", "dev")
	assertGone(t, f, dockerConfigDir)
}

// A compose file that references a build secret the operator never stored
// fails with build_secret_missing before compose loads the model at all.
func TestPipelineBuildSecretMissing(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	if err := os.WriteFile(filepath.Join(f.mgr.checkoutDir("shop", "dev", ""), "compose.yaml"), []byte(composeMissingSecret), 0o600); err != nil {
		t.Fatalf("write compose.yaml: %v", err)
	}
	rec := newCredRecorder(t, f)
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if d.ErrorCode != "build_secret_missing" {
		t.Fatalf("error code = %q, want build_secret_missing", d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "absent_secret") || !strings.Contains(d.ErrorDetails, "absent_secret") {
		t.Fatalf("the error does not name the secret: %q / %q", d.ErrorMessage, d.ErrorDetails)
	}
	// Nothing ran: no config (compose would refuse the reference), no build,
	// no login.
	if rec.indexOf(func(r cmdRecord) bool { return r.name == "docker" }) >= 0 {
		t.Error("a docker command ran although a build secret is missing")
	}
	dockerConfigDir, secretDir := f.workPaths(t, "shop", "dev")
	assertGone(t, f, dockerConfigDir, secretDir)
}

// The happy path with a build secret: the file exists with mode 0600 during
// the deployment, the override references it, the policy step sees only the
// external stub, and everything is removed afterwards. The short and the
// long form of build.secrets are both covered.
func TestPipelineBuildSecretFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		compose string
	}{
		{"short form", composeShortSecret},
		{"long form", composeLongSecret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupPipeline(t)
			f.seed("shop", "dev", "creating")
			repoDir := f.mgr.checkoutDir("shop", "dev", "")
			if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(tc.compose), 0o600); err != nil {
				t.Fatalf("write compose.yaml: %v", err)
			}
			if err := f.st.SetBuildSecret("shop", "npm_token", testSecretValue); err != nil {
				t.Fatalf("store build secret: %v", err)
			}
			_, secretDir := f.workPaths(t, "shop", "dev")
			secretPath := filepath.Join(secretDir, "npm_token")

			// While the build runs, the secret file must exist with 0600 and
			// the stub override must carry the name only.
			var stubContent string
			var secretMode fs.FileMode
			secretSeen := false
			f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
				if c.sub() == "config" {
					for i, arg := range c.args {
						if arg == "-f" && i+1 < len(c.args) && strings.HasSuffix(c.args[i+1], "secrets.external.generated.yaml") {
							data, err := os.ReadFile(c.args[i+1])
							if err != nil {
								t.Errorf("read stub: %v", err)
							}
							stubContent = string(data)
						}
					}
				}
				if c.sub() == "build" {
					if info, err := os.Stat(secretPath); err == nil {
						secretSeen = true
						secretMode = info.Mode().Perm()
					} else {
						t.Errorf("the secret file does not exist during the build: %v", err)
					}
				}
				return "", nil, false
			})
			rec := newCredRecorder(t, f)
			dep := f.newDeployment("shop", "dev", "main", "agent")

			f.mgr.RunDeployment(dep.ID)

			d := f.deployment(dep.ID)
			if d.State != stateSucceeded {
				t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
			}
			if !secretSeen {
				t.Fatal("the build did not run")
			}
			if secretMode != 0o600 {
				t.Errorf("secret file mode during the build = %o, want 600", secretMode)
			}
			// The policy step: config without DOCKER_CONFIG, without the
			// real override and without the secret files; the stub carries
			// the name as external definition, no path, no value.
			configs := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "config" })
			if configs < 0 {
				t.Fatal("no config command recorded")
			}
			cfg := rec.snapshot()[configs]
			if cfg.env != nil {
				t.Errorf("the config command ran with an environment, want nil")
			}
			for _, arg := range cfg.args {
				if strings.Contains(arg, "build-secrets") || strings.Contains(arg, "override.generated.yaml") {
					t.Errorf("the config command sees secret material: %v", cfg.args)
				}
			}
			if !strings.Contains(stubContent, "npm_token") || strings.Contains(stubContent, "file:") {
				t.Errorf("the stub is not a name-only external declaration:\n%s", stubContent)
			}
			if strings.Contains(stubContent, testSecretValue) {
				t.Error("the stub contains the secret value")
			}

			// The override references the secret file; the value itself is
			// nowhere in it.
			override, err := os.ReadFile(baseOverridePath(f.mgr.cfg, "shop", "dev", ""))
			if err != nil {
				t.Fatalf("read override: %v", err)
			}
			if !strings.Contains(string(override), "secrets:") ||
				!strings.Contains(string(override), "npm_token:") ||
				!strings.Contains(string(override), strconv.Quote(secretPath)) {
				t.Errorf("the override does not reference the secret file:\n%s", override)
			}
			if strings.Contains(string(override), testSecretValue) {
				t.Errorf("the override contains the secret value:\n%s", override)
			}

			// The build log and the error details never carry the value.
			assertNoSecretInLog(t, d, testSecretValue)

			// Everything is removed when the deployment ends: the secret
			// files, the DOCKER_CONFIG directory and the stub.
			dockerConfigDir, _ := f.workPaths(t, "shop", "dev")
			assertGone(t, f, dockerConfigDir, secretDir,
				filepath.Join(EnvWorkDir(f.mgr.cfg, "shop", "dev", ""), "secrets.external.generated.yaml"))
			if _, err := os.Stat(secretPath); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the secret file still exists: %v", err)
			}
		})
	}
}

// Only the referenced build secrets are written and rendered: a stored
// secret the compose file does not reference gets no file and no entry in
// the override.
func TestPipelineOnlyReferencedBuildSecretsAreWritten(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(composeShortSecret), 0o600); err != nil {
		t.Fatalf("write compose.yaml: %v", err)
	}
	if err := f.st.SetBuildSecret("shop", "npm_token", testSecretValue); err != nil {
		t.Fatalf("store referenced build secret: %v", err)
	}
	if err := f.st.SetBuildSecret("shop", "extra_secret", "never-used-value"); err != nil {
		t.Fatalf("store unreferenced build secret: %v", err)
	}
	_, secretDir := f.workPaths(t, "shop", "dev")

	// While the build runs, the secret directory holds only the referenced
	// secret.
	var dirEntries []string
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.sub() == "build" {
			entries, err := os.ReadDir(secretDir)
			if err != nil {
				t.Errorf("read secret dir during the build: %v", err)
			}
			for _, e := range entries {
				dirEntries = append(dirEntries, e.Name())
			}
		}
		return "", nil, false
	})
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if len(dirEntries) != 1 || dirEntries[0] != "npm_token" {
		t.Fatalf("secret files during the build = %v, want only [npm_token]", dirEntries)
	}
	override, err := os.ReadFile(baseOverridePath(f.mgr.cfg, "shop", "dev", ""))
	if err != nil {
		t.Fatalf("read override: %v", err)
	}
	if !strings.Contains(string(override), "npm_token:") {
		t.Errorf("the override misses the referenced secret:\n%s", override)
	}
	if strings.Contains(string(override), "extra_secret") || strings.Contains(string(override), "never-used-value") {
		t.Errorf("the override contains the unreferenced secret:\n%s", override)
	}
	assertNoSecretInLog(t, d, "never-used-value")
}

// The cleanup also runs on the failure path of the build and when the
// deployment is canceled during the build.
func TestPipelineCredentialCleanupOnFailureAndCancel(t *testing.T) {
	t.Run("build failure", func(t *testing.T) {
		f := setupPipeline(t)
		f.seed("shop", "dev", "creating")
		if err := f.st.SetRegistryCredential("shop", testRegistryHost, "bot", testRegistryPassword); err != nil {
			t.Fatalf("store registry credential: %v", err)
		}
		if err := f.st.SetBuildSecret("shop", "npm_token", testSecretValue); err != nil {
			t.Fatalf("store build secret: %v", err)
		}
		// The login stub: without it the real docker would be executed and
		// the deployment would fail before the build.
		newCredRecorder(t, f)
		f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
			if c.sub() == "build" {
				return "build went wrong", errors.New("exit status 1"), true
			}
			return "", nil, false
		})
		dep := f.newDeployment("shop", "dev", "main", "agent")
		f.mgr.RunDeployment(dep.ID)
		d := f.deployment(dep.ID)
		if d.State != stateFailed || d.ErrorCode != "build_failed" {
			t.Fatalf("state = %q code = %q, want failed/build_failed", d.State, d.ErrorCode)
		}
		dockerConfigDir, secretDir := f.workPaths(t, "shop", "dev")
		assertGone(t, f, dockerConfigDir, secretDir)
	})

	t.Run("cancel during the build", func(t *testing.T) {
		f := setupPipeline(t)
		f.seed("shop", "dev", "creating")
		if err := f.st.SetRegistryCredential("shop", testRegistryHost, "bot", testRegistryPassword); err != nil {
			t.Fatalf("store registry credential: %v", err)
		}
		if err := f.st.SetBuildSecret("shop", "npm_token", testSecretValue); err != nil {
			t.Fatalf("store build secret: %v", err)
		}
		newCredRecorder(t, f)
		buildStarted := make(chan struct{})
		var once sync.Once
		f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
			if c.sub() != "build" {
				return "", nil, false
			}
			once.Do(func() { close(buildStarted) })
			<-ctx.Done()
			return "", ctx.Err(), true
		})
		dep := f.newDeployment("shop", "dev", "main", "agent")
		done := make(chan struct{})
		go func() {
			f.mgr.RunDeployment(dep.ID)
			close(done)
		}()
		select {
		case <-buildStarted:
		case <-time.After(15 * time.Second):
			t.Fatal("the deployment did not reach the build")
		}
		if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
			t.Fatalf("cancel: %v", err)
		}
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("the deployment did not finish after the cancel")
		}
		d := f.deployment(dep.ID)
		if d.State != stateCanceled {
			t.Fatalf("state = %q, want canceled", d.State)
		}
		dockerConfigDir, secretDir := f.workPaths(t, "shop", "dev")
		assertGone(t, f, dockerConfigDir, secretDir)
	})
}

// A blue-green deployment: the login runs before the build, the base up and
// the slot up both carry DOCKER_CONFIG, and the slot override carries the
// secrets block so that the web service can build in the slot.
func TestPipelineBlueGreenSlotUsesCredentials(t *testing.T) {
	f := setupBlueGreen(t)
	f.base = "cccccccccccc"
	f.seedReady("shop", "dev")
	// The compose file references the secret: the slot override carries the
	// block only for referenced secrets.
	if err := os.WriteFile(filepath.Join(f.mgr.checkoutDir("shop", "dev", ""), "compose.yaml"), []byte(composeShortSecret), 0o600); err != nil {
		t.Fatalf("write compose.yaml: %v", err)
	}
	if err := f.st.SetRegistryCredential("shop", testRegistryHost, "bot", testRegistryPassword); err != nil {
		t.Fatalf("store registry credential: %v", err)
	}
	if err := f.st.SetBuildSecret("shop", "npm_token", testSecretValue); err != nil {
		t.Fatalf("store build secret: %v", err)
	}
	rec := newCredRecorder(t, f.pipelineFixture)
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The login runs before the build, exactly once.
	if logins := rec.logins(); len(logins) != 1 {
		t.Fatalf("got %d logins, want 1", len(logins))
	}
	loginIdx := rec.indexOf(func(r cmdRecord) bool { return len(r.args) > 0 && r.args[0] == "login" })
	buildIdx := rec.indexOf(func(r cmdRecord) bool { return r.sub() == "build" })
	if loginIdx < 0 || buildIdx < 0 || loginIdx > buildIdx {
		t.Fatalf("the login (index %d) did not run before the build (index %d)", loginIdx, buildIdx)
	}
	// The base up and the slot up both carry DOCKER_CONFIG; the slot up uses
	// the slot override with the secrets block.
	ups := 0
	for _, r := range rec.snapshot() {
		if r.sub() != "up" {
			continue
		}
		ups++
		if r.dockerConfig() == "" || !r.dirOK {
			t.Errorf("an up command ran without DOCKER_CONFIG: %v", r.args)
		}
	}
	if ups != 2 {
		t.Fatalf("got %d up commands, want 2 (base and slot)", ups)
	}
	slotOverride, err := os.ReadFile(slotOverridePath(f.mgr.cfg, "shop", "dev", "", "a"))
	if err != nil {
		t.Fatalf("read slot override: %v", err)
	}
	if !strings.Contains(string(slotOverride), "secrets:") || !strings.Contains(string(slotOverride), "npm_token:") {
		t.Errorf("the slot override carries no secrets block:\n%s", slotOverride)
	}
	if strings.Contains(string(slotOverride), testSecretValue) {
		t.Error("the slot override contains the secret value")
	}
	dockerConfigDir, secretDir := f.pipelineFixture.workPaths(t, "shop", "dev")
	assertGone(t, f.pipelineFixture, dockerConfigDir, secretDir)
}

// The renderer: the secrets block, the reference scan of the raw compose
// file (short and long form) and the merge-free behavior without secrets.
func TestRenderSecretsBlockAndReferences(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "aiploy.db"), filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "https://example.com/shop.git", DefaultBranch: "main", ComposePath: "compose.yaml", State: "active"}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	envRow, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	env := &envRow
	proj := store.Project{Name: "shop", ComposePath: "compose.yaml"}
	mf := Manifest{Service: "web", Port: 8080}
	resolved := map[string]map[string]any{
		"web": {"image": "nginx:1.25", "build": map[string]any{"context": "."}},
	}
	files := map[string]string{"npm_token": "/work/build-secrets/npm_token"}

	// The base override renders the block before the services, with the file
	// path quoted and the value absent.
	m := NewManager(config.Defaults(), st)
	override := m.renderBaseOverride(&proj, env, mf, resolved, "0123456789abcdef", nil, "", overrideOptions{secretFiles: files})
	if !strings.Contains(override, "secrets:\n  npm_token:\n    file: \"/work/build-secrets/npm_token\"\n") {
		t.Errorf("the base override misses the secrets block:\n%s", override)
	}
	if strings.Contains(override, "npm-s3cret") {
		t.Error("the override contains a secret value")
	}
	if strings.Contains(override, "services:\nsecrets:") {
		t.Error("the secrets block must precede the services")
	}
	// Without secrets: no block at all.
	override = m.renderBaseOverride(&proj, env, mf, resolved, "0123456789abcdef", nil, "", overrideOptions{})
	if strings.Contains(override, "secrets:") {
		t.Errorf("an empty secrets map must render no block:\n%s", override)
	}

	// The slot override carries the same block (variadic; old callers omit
	// it and get no block).
	slot := m.renderSlotOverride(&proj, env, mf, resolved["web"], "0123456789abcdef", "a", nil, "", map[string]map[string]any{}, map[string]map[string]any{}, false, overrideOptions{secretFiles: files})
	if !strings.Contains(slot, "secrets:\n  npm_token:\n    file: \"/work/build-secrets/npm_token\"\n") {
		t.Errorf("the slot override misses the secrets block:\n%s", slot)
	}
	slot = m.renderSlotOverride(&proj, env, mf, resolved["web"], "0123456789abcdef", "a", nil, "", map[string]map[string]any{}, map[string]map[string]any{}, false)
	if strings.Contains(slot, "secrets:") {
		t.Errorf("the slot override renders a block without secrets:\n%s", slot)
	}
}

// The reference scan of the raw compose file: short form and long form both
// map onto the same name; a compose file without build.secrets yields none.
func TestComposeBuildSecretReferences(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		path := filepath.Join(dir, "compose.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write compose: %v", err)
		}
		return path
	}
	short := write(composeShortSecret)
	refs, err := composeBuildSecretReferences(short)
	if err != nil || len(refs) != 1 || refs[0] != "npm_token" {
		t.Fatalf("short form refs = %v %v, want [npm_token]", refs, err)
	}
	long := write(composeLongSecret)
	refs, err = composeBuildSecretReferences(long)
	if err != nil || len(refs) != 1 || refs[0] != "npm_token" {
		t.Fatalf("long form refs = %v %v, want [npm_token]", refs, err)
	}
	plain := write(fakeCompose)
	refs, err = composeBuildSecretReferences(plain)
	if err != nil || len(refs) != 0 {
		t.Fatalf("plain compose refs = %v %v, want none", refs, err)
	}
	multi := write(`services:
  web:
    build:
      context: .
      secrets: [b_secret, a_secret, npm_token, {source: c_secret}]
    image: nginx:1.25
`)
	refs, err = composeBuildSecretReferences(multi)
	if err != nil || len(refs) != 4 || refs[0] != "a_secret" || refs[3] != "npm_token" {
		t.Fatalf("multi refs = %v %v, want sorted [a_secret b_secret c_secret npm_token]", refs, err)
	}
}
