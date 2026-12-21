package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// stubDocker is a fake docker binary. It logs its argv, answers
// "docker ps -q --filter …" with a container id and "docker port <id>" with
// the published port mappings. No real Docker needed.
const stubDocker = `#!/bin/sh
log="$STUB_DOCKER_LOG"
if [ -n "$log" ]; then
  echo "ARGV $*" >> "$log"
fi
case "$1" in
  ps)
    # A stack that is not running has no container.
    if [ "${STUB_DOCKER_STATE:-running}" != "running" ]; then
      exit 0
    fi
    echo "${STUB_DOCKER_CONTAINER:-c0ffee123456}"
    exit 0 ;;
  port)
    if [ "${STUB_DOCKER_STATE:-running}" != "running" ]; then
      echo "Error response from daemon: No such container" >&2
      exit 1
    fi
    printf '%s\n' "${STUB_DOCKER_MAPPINGS-}"
    exit 0 ;;
esac
exit 0
`

// portTest is the fixture of the port refresh tests: a store and a manager in
// a temporary directory plus a fake docker in PATH.
type portTest struct {
	mgr     *Manager
	st      *store.Store
	cfg     config.Config
	logPath string
}

func setupPortTest(t *testing.T) *portTest {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Config{
		Domain:          "test.local",
		Listen:          "127.0.0.1:8080",
		StateDir:        filepath.Join(dir, "state"),
		CaddyAdminSock:  filepath.Join(dir, "caddy.sock"),
		CaddyConfigPath: filepath.Join(dir, "caddy", "Caddyfile"),
		CADir:           filepath.Join(dir, "ca"),
		TLSMode:         "internal",
	}
	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	// The proxy reload persists the Caddyfile only after a 2xx from the
	// admin API: the fake Caddy makes a successful reload (and thereby the
	// Caddyfile assertions) possible.
	startFakeCaddy(t, cfg.CaddyAdminSock)

	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	logPath := filepath.Join(dir, "docker.log")
	writeFile(t, filepath.Join(binDir, "docker"), stubDocker)
	if err := os.Chmod(filepath.Join(binDir, "docker"), 0o755); err != nil {
		t.Fatalf("chmod docker stub: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_DOCKER_LOG", logPath)
	t.Setenv("STUB_DOCKER_STATE", "running")
	t.Setenv("STUB_DOCKER_CONTAINER", "c0ffee123456")
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	return &portTest{mgr: NewManager(cfg, st), st: st, cfg: cfg, logPath: logPath}
}

// seedEnv creates a project, an environment and the checkout with a manifest.
func (p *portTest) seedEnv(t *testing.T, project, kind, state string, port int) {
	t.Helper()
	if err := p.st.CreateProject(store.Project{
		Name:        project,
		RepoURL:     "/tmp/" + project,
		ComposePath: "compose.yaml",
		State:       "active",
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	p.seedEnvironment(t, project, kind, state, port)
	p.seedCheckout(t, project, kind, 80)
}

// seedEnvironment creates only the environment (without a checkout).
func (p *portTest) seedEnvironment(t *testing.T, project, kind, state string, port int) {
	t.Helper()
	env, err := p.st.CreateEnvironment(project, kind, "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	env.State = state
	env.Port = port
	env.WebService = "web"
	if err := p.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
}

// seedCheckout writes aiploy.yaml with the given container port into the
// checkout.
func (p *portTest) seedCheckout(t *testing.T, project, kind string, containerPort int) {
	t.Helper()
	repoDir := p.mgr.checkoutDir(project, kind, "")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatalf("mkdir checkout: %v", err)
	}
	writeFile(t, filepath.Join(repoDir, "aiploy.yaml"),
		fmt.Sprintf("version: 1\nservice: web\nport: %d\n", containerPort))
}

// envPort returns the stored port of an environment.
func (p *portTest) envPort(t *testing.T, project, kind string) int {
	t.Helper()
	e, ok := p.st.EnvironmentByKind(project, kind)
	if !ok {
		t.Fatalf("environment %s/%s not found", project, kind)
	}
	return e.Port
}

// dockerLog returns the recorded docker calls.
func (p *portTest) dockerLog(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(p.logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read docker log: %v", err)
	}
	return string(data)
}

// A changed published port is written back to the database and the proxy
// configuration is reloaded with the new port.
func TestRefreshPortsUpdatesChangedPort(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	// The fake Caddy answers the reload, so RefreshPorts succeeds fully.
	if err != nil {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Fatalf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32780 {
		t.Errorf("stored port = %d, want 32780", got)
	}
	data, rerr := os.ReadFile(p.cfg.CaddyConfigPath)
	if rerr != nil {
		t.Fatalf("read Caddyfile: %v", rerr)
	}
	if !strings.Contains(string(data), "reverse_proxy 127.0.0.1:32780") {
		t.Errorf("Caddyfile does not contain the new port:\n%s", data)
	}
	// The container is found via the compose labels of project and service.
	log := p.dockerLog(t)
	for _, want := range []string{
		"ARGV ps -q --filter label=com.docker.compose.project=aiploy-shop-dev --filter label=com.docker.compose.service=web",
		"ARGV port c0ffee123456",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("docker was not called with %q, log:\n%s", want, log)
		}
	}
}

// An unchanged port is not written and the proxy configuration stays untouched.
func TestRefreshPortsUnchangedPort(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32774")

	n, err := p.mgr.RefreshPorts()
	if err != nil {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 0 {
		t.Fatalf("RefreshPorts() = %d, want 0", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32774 {
		t.Errorf("stored port = %d, want 32774", got)
	}
	if _, err := os.Stat(p.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Errorf("Caddyfile was written although nothing changed")
	}
}

// An environment that is currently deployed is skipped — the deployment
// writes the port itself.
func TestRefreshPortsSkipsDeployingEnvironment(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "deploying", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	if err != nil {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 0 {
		t.Fatalf("RefreshPorts() = %d, want 0", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32774 {
		t.Errorf("stored port = %d, want 32774", got)
	}
	if log := p.dockerLog(t); strings.Contains(log, "aiploy-shop-dev") {
		t.Errorf("docker was called for a deploying environment:\n%s", log)
	}
}

// A stack that is not running keeps the stored port and is not an error.
func TestRefreshPortsStackNotRunning(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_STATE", "down")

	n, err := p.mgr.RefreshPorts()
	if err != nil {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 0 {
		t.Fatalf("RefreshPorts() = %d, want 0", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32774 {
		t.Errorf("stored port = %d, want 32774", got)
	}
	if _, err := os.Stat(p.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Errorf("Caddyfile was written although nothing changed")
	}
}

// Without a checkout (and without a manifest) a single published mapping is
// used — the port is read from the container, not from the compose files.
func TestRefreshPortsSingleMappingWithoutCheckout(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnvironment(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Fatalf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32780 {
		t.Errorf("stored port = %d, want 32780", got)
	}
}

// Without a manifest several published mappings are ambiguous: the port is
// kept and nothing is reported.
func TestRefreshPortsAmbiguousMappingsWithoutCheckout(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnvironment(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780\n443/tcp -> 127.0.0.1:32781")

	n, err := p.mgr.RefreshPorts()
	if err != nil {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 0 {
		t.Fatalf("RefreshPorts() = %d, want 0", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32774 {
		t.Errorf("stored port = %d, want 32774", got)
	}
	if _, err := os.Stat(p.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Errorf("Caddyfile was written although nothing changed")
	}
}

// The manifest tells which of several published mappings belongs to the web
// service.
func TestRefreshPortsManifestPortDisambiguates(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	p.seedCheckout(t, "shop", "dev", 8080)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780\n8080/tcp -> 127.0.0.1:32781")

	n, err := p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Fatalf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32781 {
		t.Errorf("stored port = %d, want 32781", got)
	}
}

// A failed environment with a running stack is refreshed as well.
func TestRefreshPortsFailedEnvironment(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "failed", 32774)
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Fatalf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32780 {
		t.Errorf("stored port = %d, want 32780", got)
	}
}

// The published port mappings of "docker port <id>" are parsed; lines that do
// not match are ignored.
func TestParsePortMappings(t *testing.T) {
	out := "80/tcp -> 127.0.0.1:32780\n443/tcp -> [::]:32781\nno mapping here\n\n"
	got := parsePortMappings(out)
	if len(got) != 2 {
		t.Fatalf("parsePortMappings() = %v, want 2 mappings", got)
	}
	if got[0].containerPort != 80 || got[0].proto != "tcp" || got[0].hostPort != 32780 {
		t.Errorf("first mapping = %+v, want 80/tcp -> 32780", got[0])
	}
	if got[1].containerPort != 443 || got[1].hostPort != 32781 {
		t.Errorf("second mapping = %+v, want 443/tcp -> 32781", got[1])
	}
	if m := parsePortMappings(""); len(m) != 0 {
		t.Errorf("parsePortMappings(\"\") = %v, want no mappings", m)
	}
}

// The interval of the periodic refresh can be configured, values below ten
// seconds fall back to 60 seconds.
func TestPortRefreshInterval(t *testing.T) {
	t.Setenv("AIPLOY_PORT_REFRESH_INTERVAL_SEC", "")
	if got := portRefreshInterval().Seconds(); got != 60 {
		t.Errorf("portRefreshInterval() = %v, want 60s", got)
	}
	t.Setenv("AIPLOY_PORT_REFRESH_INTERVAL_SEC", "5")
	if got := portRefreshInterval().Seconds(); got != 60 {
		t.Errorf("portRefreshInterval() = %v, want 60s for a value below 10", got)
	}
	t.Setenv("AIPLOY_PORT_REFRESH_INTERVAL_SEC", "abc")
	if got := portRefreshInterval().Seconds(); got != 60 {
		t.Errorf("portRefreshInterval() = %v, want 60s for an invalid value", got)
	}
	t.Setenv("AIPLOY_PORT_REFRESH_INTERVAL_SEC", "30")
	if got := portRefreshInterval().Seconds(); got != 30 {
		t.Errorf("portRefreshInterval() = %v, want 30s", got)
	}
}
