package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"

	_ "modernc.org/sqlite"
)

// The tests of the blue-green deployment. They are hermetic: the fake
// command runner of the pipeline tests answers the docker commands, a fake
// Caddy answers the reload of the proxy and the route verification is
// replaced (the tests have no Caddy and no DNS).

// bgResolved is the resolved compose configuration of the blue-green tests:
// a web service with a build section and a database with an image. The
// placeholder of the network name is replaced with the name of the default
// network of the environment (the network of the base stack).
const bgResolved = `{"services":{"web":{"image":"nginx:1.25","build":{"context":"."},"deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}},"db":{"image":"postgres:16"}},"networks":{"default":{"name":"%NETWORK%"}}}`

// bgResolvedWebOnly is the resolved configuration of a stack with only the
// web service.
const bgResolvedWebOnly = `{"services":{"web":{"image":"nginx:1.25","build":{"context":"."},"deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}}},"networks":{"default":{"name":"%NETWORK%"}}}`

// bgResolvedWithDependsOn is the resolved configuration of a stack with a
// service that waits for a healthy database.
const bgResolvedWithDependsOn = `{"services":{"web":{"image":"nginx:1.25","build":{"context":"."},"deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}},"db":{"image":"postgres:16"},"worker":{"image":"worker:1","depends_on":{"db":{"condition":"service_healthy"}}}},"networks":{"default":{"name":"%NETWORK%"}}}`

// bgResolvedWithVolume is the resolved configuration of a stack whose web
// service mounts a volume: it is not eligible for a blue-green deployment.
const bgResolvedWithVolume = `{"services":{"web":{"image":"nginx:1.25","build":{"context":"."},"volumes":[{"type":"volume","source":"data","target":"/data"}]}},"networks":{"default":{"name":"%NETWORK%"}}}`

// fakeCaddy is the admin API of Caddy: it answers the "load" request of the
// proxy reload.
type fakeCaddy struct {
	ln   net.Listener
	mu   sync.Mutex
	load int
}

// startFakeCaddy starts the admin socket of the fake Caddy.
func startFakeCaddy(t *testing.T, sockPath string) *fakeCaddy {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen on %s: %v", sockPath, err)
	}
	c := &fakeCaddy{ln: ln}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.load++
		c.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return c
}

// loadCount returns the number of reloads of the proxy.
func (c *fakeCaddy) loadCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load
}

// bgFixture is the fixture of the blue-green tests: the fixture of the
// pipeline tests plus the answers of the resolved configuration, of the
// container lookup and of the route verification.
type bgFixture struct {
	*pipelineFixture
	// resolved is the answer of "docker compose config".
	resolved string
	// verifyErr is the error of the route verification.
	verifyErr error
	// verifyFails is the number of initial verification attempts that fail
	// (the switch retries the verification).
	verifyFails int
	// verifyCalls counts the verification attempts.
	verifyCalls int
	// slotA, slotB and base are the answers of "docker ps" per label.
	slotA string
	slotB string
	base  string
	caddy *fakeCaddy
}

// setupBlueGreen builds the fixture of the blue-green tests.
func setupBlueGreen(t *testing.T) *bgFixture {
	t.Helper()
	f := setupPipeline(t)
	// The blue-green deployment is switched on explicitly: the pipeline
	// fixture switches it off.
	t.Setenv("AIPLOY_BLUE_GREEN", "true")
	// The drain would only slow the tests down.
	t.Setenv("AIPLOY_BG_DRAIN_SEC", "0")
	caddy := startFakeCaddy(t, f.cfg.CaddyAdminSock)
	bg := &bgFixture{pipelineFixture: f, resolved: bgResolved, caddy: caddy}
	// The route verification is replaced: the tests have no Caddy and no
	// DNS for the host of the environment. The retry of the switch is
	// shrunk, so that no test actually waits.
	old := verifyRoute
	verifyRoute = func(cfg config.Config, host, path string) error {
		bg.verifyCalls++
		if bg.verifyCalls <= bg.verifyFails {
			return errors.New("the route is not reachable yet")
		}
		return bg.verifyErr
	}
	t.Cleanup(func() { verifyRoute = old })
	oldAttempts, oldDelay := verifyRouteAttempts, verifyRouteDelay
	verifyRouteAttempts, verifyRouteDelay = 3, time.Millisecond
	t.Cleanup(func() { verifyRouteAttempts, verifyRouteDelay = oldAttempts, oldDelay })
	f.runner.setHook(bg.hook)
	return bg
}

// hook answers the commands of the blue-green tests.
func (f *bgFixture) hook(ctx context.Context, c fakeCall) (string, error, bool) {
	switch c.sub() {
	case "config":
		// The name of the default network depends on the environment.
		return strings.ReplaceAll(f.resolved, "%NETWORK%", composeProject(c)+"_default"), nil, true
	case "ps":
		return f.psAnswer(c), nil, true
	}
	return "", nil, false
}

// psAnswer returns the container that the labels of the command select.
func (f *bgFixture) psAnswer(c fakeCall) string {
	joined := strings.Join(c.args, " ")
	switch {
	case strings.Contains(joined, "aiploy.slot=a"):
		return f.slotA
	case strings.Contains(joined, "aiploy.slot=b"):
		return f.slotB
	case strings.Contains(joined, "com.docker.compose.project="):
		return f.base
	}
	return ""
}

// callsWith returns the recorded commands whose first argument is the given
// one ("rm", "network", ...).
func (f *bgFixture) callsWith(first string) []fakeCall {
	var out []fakeCall
	for _, c := range f.runner.snapshot() {
		if len(c.args) > 0 && c.args[0] == first {
			out = append(out, c)
		}
	}
	return out
}

// composeProject returns the compose project of a command.
func composeProject(c fakeCall) string {
	for i, a := range c.args {
		if a == "-p" && i+1 < len(c.args) {
			return c.args[i+1]
		}
	}
	return ""
}

// serviceArgs returns the arguments of a compose command after the
// subcommand ("up", "port", ...).
func serviceArgs(c fakeCall) []string {
	for i, a := range c.args {
		switch a {
		case "up", "port", "logs", "build", "config":
			return c.args[i+1:]
		}
	}
	return nil
}

// serviceSection returns the lines of a service of an override file. The
// section ends at the next service or at the next top level key.
func serviceSection(t *testing.T, content, name string) string {
	t.Helper()
	var out []string
	in := false
	for _, l := range strings.Split(content, "\n") {
		if strings.HasPrefix(l, "  "+name+":") {
			in = true
			out = append(out, l)
			continue
		}
		if in {
			if l == "" || !strings.HasPrefix(l, " ") || strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
				break
			}
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// overrideFile reads a generated override file of an environment.
func (f *bgFixture) overrideFile(project, kind, name string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.cfg.WorkDir(), project, kind, name))
	if err != nil {
		f.t.Fatalf("read override %s: %v", name, err)
	}
	return string(data)
}

// rmTargets returns the container ids of the "docker rm" commands.
func (f *bgFixture) rmTargets() []string {
	var out []string
	for _, c := range f.callsWith("rm") {
		for _, a := range c.args[1:] {
			if a != "-f" {
				out = append(out, a)
			}
		}
	}
	return out
}

// hasTarget reports whether a container was removed.
func (f *bgFixture) hasTarget(id string) bool {
	for _, t := range f.rmTargets() {
		if t == id {
			return true
		}
	}
	return false
}

// seedSlotReady creates an environment that is ready and runs in a slot.
func (f *bgFixture) seedSlotReady(project, kind, slot string) store.Environment {
	f.t.Helper()
	env := f.seed(project, kind, envStateReady)
	env.Port = 12345
	env.WebService = "web"
	env.ActiveSlot = slot
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
	return env
}

// The decision whether the web service runs in a slot. The table covers every
// rule of the decision.
func TestBlueGreenEligibility(t *testing.T) {
	base := "aiploy-shop-dev"
	cases := []struct {
		name     string
		resolved string
		eligible bool
	}{
		{"eligible", bgResolved, true},
		{"bind mount on the web service",
			`{"services":{"web":{"image":"nginx","volumes":[{"type":"bind","source":"./data","target":"/data"}]}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			false},
		{"named volume on the web service",
			`{"services":{"web":{"image":"nginx","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			false},
		{"custom network on the web service",
			`{"services":{"web":{"image":"nginx","networks":{"frontend":null}}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			false},
		{"the default network of the web service",
			`{"services":{"web":{"image":"nginx","networks":{"default":null}}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			true},
		{"two replicas of the web service",
			`{"services":{"web":{"image":"nginx","deploy":{"replicas":2}}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			false},
		{"a service that depends on the web service",
			`{"services":{"web":{"image":"nginx"},"worker":{"image":"worker","depends_on":["web"]}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			false},
		{"a default network with a name of its own",
			`{"services":{"web":{"image":"nginx"}},"networks":{"default":{"name":"custom_net"}}}`,
			false},
		{"no top level networks",
			`{"services":{"web":{"image":"nginx"}}}`,
			true},
		{"top level networks without a default network",
			`{"services":{"web":{"image":"nginx"}},"networks":{"frontend":{"name":"my_frontend"}}}`,
			true},
		{"a default network without a name",
			`{"services":{"web":{"image":"nginx"}},"networks":{"default":{"name":""}}}`,
			true},
		{"the default network of the base stack",
			`{"services":{"web":{"image":"nginx"}},"networks":{"default":{"name":"%NETWORK%"}}}`,
			true},
		{"a volume of another service",
			`{"services":{"web":{"image":"nginx"},"db":{"image":"alpine","volumes":[{"type":"volume","source":"dbdata","target":"/data"}]}},"networks":{"default":{"name":"%NETWORK%"}},"volumes":{"dbdata":{}}}`,
			true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cfg bgConfig
			resolved := strings.ReplaceAll(tc.resolved, "%NETWORK%", base+"_default")
			if err := json.Unmarshal([]byte(resolved), &cfg); err != nil {
				t.Fatalf("parse the resolved configuration: %v", err)
			}
			eligible, reason := blueGreenEligible(cfg, "web", base)
			if eligible != tc.eligible {
				t.Errorf("eligible = %v, want %v (reason: %s)", eligible, tc.eligible, reason)
			}
			if tc.eligible && reason != "" {
				t.Errorf("reason = %q, want none", reason)
			}
			if !tc.eligible && reason == "" {
				t.Error("no reason for the decision")
			}
		})
	}
}

// The kill switch is off by default: without the variable the blue-green
// deployment is enabled.
func TestBlueGreenKillSwitchDefaultIsEnabled(t *testing.T) {
	// The variable is not set at all.
	t.Setenv("AIPLOY_BLUE_GREEN", "true")
	if err := os.Unsetenv("AIPLOY_BLUE_GREEN"); err != nil {
		t.Fatalf("unset the kill switch: %v", err)
	}
	if v, ok := os.LookupEnv("AIPLOY_BLUE_GREEN"); ok {
		t.Fatalf("AIPLOY_BLUE_GREEN = %q, want unset", v)
	}
	if !blueGreenEnabled() {
		t.Error("blue-green is disabled although AIPLOY_BLUE_GREEN is not set")
	}
}

// The kill switch turns the blue-green deployment off.
func TestBlueGreenKillSwitch(t *testing.T) {
	t.Setenv("AIPLOY_BLUE_GREEN", "false")
	if blueGreenEnabled() {
		t.Error("blue-green is enabled although AIPLOY_BLUE_GREEN=false is set")
	}
	t.Setenv("AIPLOY_BLUE_GREEN", "")
	if !blueGreenEnabled() {
		t.Error("blue-green is disabled although the kill switch is not set")
	}
}

// The first blue-green deployment of an environment that ran in place: the
// new version starts in a slot, the route is switched and the container of
// the base stack goes away.
func TestBlueGreenSuccessFromLegacyEnvironment(t *testing.T) {
	f := setupBlueGreen(t)
	f.base = "cccccccccccc"
	f.seedReady("shop", "dev")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	env := f.environment("shop", "dev")
	if env.State != "ready" {
		t.Errorf("environment state = %q, want ready", env.State)
	}
	if env.ActiveSlot != "a" {
		t.Errorf("active slot = %q, want a", env.ActiveSlot)
	}
	if env.Port != f.health.port() {
		t.Errorf("environment port = %d, want the port of the new slot (%d)", env.Port, f.health.port())
	}

	// The order of the commands: build, the other services of the base
	// stack, the web service of the slot.
	calls := f.runner.snapshot()
	buildIdx, baseUpIdx, slotUpIdx := -1, -1, -1
	for i, c := range calls {
		switch {
		case c.sub() == "build":
			buildIdx = i
		case c.sub() == "up" && composeProject(c) == "aiploy-shop-dev":
			baseUpIdx = i
		case c.sub() == "up" && composeProject(c) == "aiploy-shop-dev-a":
			slotUpIdx = i
		}
	}
	if buildIdx < 0 || baseUpIdx < 0 || slotUpIdx < 0 {
		t.Fatalf("missing commands: build=%d base up=%d slot up=%d", buildIdx, baseUpIdx, slotUpIdx)
	}
	if !(buildIdx < baseUpIdx && baseUpIdx < slotUpIdx) {
		t.Errorf("wrong order: build=%d base up=%d slot up=%d", buildIdx, baseUpIdx, slotUpIdx)
	}

	// The other services start in the base stack, without the orphans and
	// with their dependencies: a service that waits for a healthy database
	// must not start too early.
	baseUp := calls[baseUpIdx]
	if baseUp.hasArg("--no-deps") {
		t.Errorf("the base start = %v, must not ignore the dependencies", baseUp.args)
	}
	if baseUp.hasArg("--remove-orphans") {
		t.Errorf("the base start = %v, must not remove the orphans (the container that serves the traffic)", baseUp.args)
	}
	if !baseUp.hasArg("db") {
		t.Errorf("the base start = %v, want the database", baseUp.args)
	}
	if baseUp.hasArg("web") {
		t.Errorf("the base start = %v, must not start the web service", baseUp.args)
	}

	// The web service starts in the slot.
	slotUp := calls[slotUpIdx]
	if !slotUp.hasArg("--no-deps") {
		t.Errorf("the slot start = %v, want --no-deps", slotUp.args)
	}
	if !slotUp.hasArg("web") {
		t.Errorf("the slot start = %v, want the web service", slotUp.args)
	}

	// The override of the slot: only the web service, the network of the
	// base stack and no volumes.
	slot := f.overrideFile("shop", "dev", "override.a.generated.yaml")
	for _, want := range []string{
		"name: aiploy-shop-dev-a",
		"aiploy.slot: a",
		"networks: !override {default: {name: aiploy-shop-dev_default, external: true}}",
		"volumes: !override {}",
	} {
		if !strings.Contains(slot, want) {
			t.Errorf("the override of the slot does not contain %q:\n%s", want, slot)
		}
	}
	if strings.Contains(slot, "\n  db:") {
		t.Errorf("the override of the slot contains the database:\n%s", slot)
	}

	// The base override has no per-deploy values for the other services:
	// their configuration stays the same, so Compose leaves their
	// containers alone.
	base := f.overrideFile("shop", "dev", "override.generated.yaml")
	db := serviceSection(t, base, "db")
	if strings.Contains(db, "aiploy.deployment") {
		t.Errorf("the base override has the deployment label for the database:\n%s", db)
	}
	if strings.Contains(db, "AIPLOY_COMMIT") {
		t.Errorf("the base override has the commit for the database:\n%s", db)
	}
	web := serviceSection(t, base, "web")
	if !strings.Contains(web, "aiploy.deployment") {
		t.Errorf("the base override has no deployment label for the web service:\n%s", web)
	}

	// The container of the base stack goes away.
	if !f.hasTarget("cccccccccccc") {
		t.Errorf("the web container of the base stack was not removed: %v", f.rmTargets())
	}
}

// A service that waits for a healthy database: the base start must not
// ignore the dependencies ("--no-deps" would start it too early).
func TestBlueGreenBaseStartKeepsDependencies(t *testing.T) {
	f := setupBlueGreen(t)
	f.resolved = bgResolvedWithDependsOn
	f.seedReady("shop", "dev")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	if d := f.deployment(dep.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	var baseUp *fakeCall
	for _, c := range f.runner.callsOf("up") {
		if composeProject(c) == "aiploy-shop-dev" {
			cc := c
			baseUp = &cc
		}
	}
	if baseUp == nil {
		t.Fatal("the base stack was not started")
	}
	if baseUp.hasArg("--no-deps") {
		t.Errorf("the base start = %v, must not ignore the dependencies", baseUp.args)
	}
	for _, want := range []string{"db", "worker"} {
		if !baseUp.hasArg(want) {
			t.Errorf("the base start = %v, want %s", baseUp.args, want)
		}
	}
	// The slot starts the web service alone: without "--no-deps" the
	// database of the slot project would start too.
	var slotUp *fakeCall
	for _, c := range f.runner.callsOf("up") {
		if composeProject(c) == "aiploy-shop-dev-a" {
			cc := c
			slotUp = &cc
		}
	}
	if slotUp == nil {
		t.Fatal("the web service did not start in the slot")
	}
	if !slotUp.hasArg("--no-deps") {
		t.Errorf("the slot start = %v, want --no-deps", slotUp.args)
	}
}

// The second deployment uses the other slot and removes the container of the
// slot before.
func TestBlueGreenSecondDeploymentAlternatesSlot(t *testing.T) {
	f := setupBlueGreen(t)
	f.slotA = "aaaaaaaaaaaa"
	f.slotB = "bbbbbbbbbbbb"
	f.seedReady("shop", "dev")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)
	if d := f.deployment(dep.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	env := f.environment("shop", "dev")
	if env.ActiveSlot != "a" {
		t.Fatalf("active slot = %q, want a", env.ActiveSlot)
	}

	dep2 := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep2.ID)
	if d := f.deployment(dep2.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	env = f.environment("shop", "dev")
	if env.ActiveSlot != "b" {
		t.Errorf("active slot = %q, want b", env.ActiveSlot)
	}
	// The second deployment starts in the slot b.
	found := false
	for _, c := range f.runner.callsOf("up") {
		if composeProject(c) == "aiploy-shop-dev-b" {
			found = true
		}
	}
	if !found {
		t.Error("the second deployment did not start in the slot b")
	}
	// The container of the slot a goes away.
	if !f.hasTarget("aaaaaaaaaaaa") {
		t.Errorf("the container of the slot a was not removed: %v", f.rmTargets())
	}
}

// A stack with only the web service: the base stack is never started and the
// slot has its own network.
func TestBlueGreenWebOnlyStackUsesOwnNetwork(t *testing.T) {
	f := setupBlueGreen(t)
	f.resolved = bgResolvedWebOnly
	f.slotA = "aaaaaaaaaaaa"
	f.seedSlotReady("shop", "dev", "a")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	if d := f.deployment(dep.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The base stack is not started: there is no other service.
	for _, c := range f.runner.callsOf("up") {
		if composeProject(c) == "aiploy-shop-dev" {
			t.Errorf("the base stack was started: %v", c.args)
		}
	}
	// The slot has its own network.
	slot := f.overrideFile("shop", "dev", "override.b.generated.yaml")
	want := "networks: !override {default: {name: aiploy-shop-dev-b_default}}"
	if !strings.Contains(slot, want) {
		t.Errorf("the override of the slot does not contain %q:\n%s", want, slot)
	}
	// The network of the old slot goes away.
	found := false
	for _, c := range f.callsWith("network") {
		if c.hasArg("aiploy-shop-dev-a_default") {
			found = true
		}
	}
	if !found {
		t.Errorf("the network of the slot a was not removed: %v", f.callsWith("network"))
	}
}

// A health check that fails in the new slot: the old slot keeps serving, the
// new slot goes away and no rollback is started.
func TestBlueGreenHealthCheckFailureKeepsOldSlot(t *testing.T) {
	f := setupBlueGreen(t)
	f.slotB = "bbbbbbbbbbbb"
	f.seedSlotReady("shop", "preview", "a")
	f.health.setStatus(http.StatusInternalServerError)
	dep := f.newDeployment("shop", "preview", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.ErrorCode != "health_check_failed" {
		t.Errorf("error code = %q, want health_check_failed", d.ErrorCode)
	}
	// The environment keeps the old slot and the old port.
	e := f.environment("shop", "preview")
	if e.State != "ready" {
		t.Errorf("environment state = %q, want ready (the old slot serves)", e.State)
	}
	if e.Port != 12345 {
		t.Errorf("environment port = %d, want 12345 (the port of the old slot)", e.Port)
	}
	if e.ActiveSlot != "a" {
		t.Errorf("active slot = %q, want a", e.ActiveSlot)
	}
	if e.LastErrorCode != "health_check_failed" {
		t.Errorf("last error = %q, want health_check_failed", e.LastErrorCode)
	}
	// The new slot goes away.
	if !f.hasTarget("bbbbbbbbbbbb") {
		t.Errorf("the container of the new slot was not removed: %v", f.rmTargets())
	}
	// No rollback: the old slot is the last good state.
	for _, x := range f.deployments("shop", "preview") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued: %v", x.ID)
		}
	}
	// The attempt is counted, the environment is blocked after three.
	if n := f.mgr.attemptCount(e.ID, f.runner.sha); n != 1 {
		t.Errorf("attempt count = %d, want 1", n)
	}
}

// A switch that fails: the route goes back to the old slot, both slots keep
// running and the deployment fails.
// The verification of the switch is retried: right after the reload the
// proxy may still be setting up the new configuration (and the certificate
// of a host that is served for the first time), so the first attempts fail
// although the route is correct.
// The override of the slot keeps the top-level volumes and networks of the
// base stack as external references: without the definitions Compose
// refuses to load the slot project at all ("service db refers to undefined
// volume dbdata") although the slot only starts the web service. External
// references never create or remove the resource.
func TestBlueGreenSlotOverrideExternalVolumesAndNetworks(t *testing.T) {
	f := setupBlueGreen(t)
	proj := &store.Project{Name: "shop"}
	env := &store.Environment{Project: "shop", Kind: "dev"}
	mf := Manifest{Service: "web", Port: 80}
	networks := map[string]map[string]any{
		"default":   {"name": "aiploy-shop-dev_default"},
		"frontend":  {},
		"explicitn": {"name": "my_frontend"},
	}
	volumes := map[string]map[string]any{
		"dbdata": {},
		"named":  {"name": "my_volume"},
	}
	got := f.mgr.renderSlotOverride(proj, env, mf, map[string]any{}, "abc1234abc1234", "a", nil, "", networks, volumes, true)
	for _, want := range []string{
		"networks: !override {default: {name: aiploy-shop-dev_default, external: true}, explicitn: {name: my_frontend, external: true}, frontend: {name: aiploy-shop-dev_frontend, external: true}}",
		"volumes: !override {dbdata: {name: aiploy-shop-dev_dbdata, external: true}, named: {name: my_volume, external: true}}",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the override of the slot does not contain %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "volumes: !override {}") {
		t.Errorf("the override of the slot strips the volumes:\n%s", got)
	}
}

// The verification of the switch dials the proxy on this host directly: the
// resolver of the host must not be consulted for the local zone (it may
// point at a public resolver that knows nothing about it).
func TestBlueGreenVerifyDialUsesLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
			accepted <- struct{}{}
		}
	}()
	old := verifyDialAddr
	verifyDialAddr = ln.Addr().String()
	t.Cleanup(func() { verifyDialAddr = old })

	conn, err := verifyDial(context.Background(), "tcp", "fulltest3.prev.test-03.lan:443")
	if err != nil {
		t.Fatalf("verifyDial: %v", err)
	}
	_ = conn.Close()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("the loopback listener did not receive the connection")
	}
}

func TestBlueGreenSwitchRetriesRouteVerification(t *testing.T) {
	f := setupBlueGreen(t)
	f.verifyFails = 2
	f.seedSlotReady("shop", "dev", "a")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if f.verifyCalls != 3 {
		t.Errorf("the route was verified %d times, want 3 (2 failures + 1 success)", f.verifyCalls)
	}
	e := f.environment("shop", "dev")
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want ready", e.State)
	}
	if e.ActiveSlot != "b" {
		t.Errorf("active slot = %q, want b", e.ActiveSlot)
	}
}

func TestBlueGreenSwitchFailureRevertsRoute(t *testing.T) {
	f := setupBlueGreen(t)
	f.verifyErr = errors.New("the route is not reachable")
	f.slotB = "bbbbbbbbbbbb"
	f.seedSlotReady("shop", "dev", "a")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.ErrorCode != "proxy_switch_failed" {
		t.Errorf("error code = %q, want proxy_switch_failed", d.ErrorCode)
	}
	if d.Phase != "switching" {
		t.Errorf("phase = %q, want switching", d.Phase)
	}
	// The route points to the old slot again.
	e := f.environment("shop", "dev")
	if e.Port != 12345 {
		t.Errorf("environment port = %d, want 12345 (the port of the old slot)", e.Port)
	}
	if e.ActiveSlot != "a" {
		t.Errorf("active slot = %q, want a", e.ActiveSlot)
	}
	// Both slots keep running.
	if f.hasTarget("bbbbbbbbbbbb") {
		t.Errorf("the container of the new slot was removed: %v", f.rmTargets())
	}
	if f.hasTarget("aaaaaaaaaaaa") {
		t.Errorf("the container of the old slot was removed: %v", f.rmTargets())
	}
	// The proxy was reloaded twice: the switch and the way back.
	if n := f.caddy.loadCount(); n < 2 {
		t.Errorf("the proxy was reloaded %d times, want at least 2", n)
	}
}

// A cancel during the health check of the new slot: the new slot goes away,
// the route and the environment stay untouched and no rollback is queued.
func TestBlueGreenCancelDuringHealthCheck(t *testing.T) {
	f := setupBlueGreen(t)
	f.slotB = "bbbbbbbbbbbb"
	f.seedSlotReady("shop", "preview", "a")
	f.health.setStatus(http.StatusInternalServerError)
	dep := f.newDeployment("shop", "preview", "main", "agent")

	var once sync.Once
	f.health.setHook(func() { once.Do(func() { _, _ = f.mgr.CancelDeployment(dep.ID) }) })
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateCanceled {
		t.Fatalf("state = %q, want canceled (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The new slot goes away.
	if !f.hasTarget("bbbbbbbbbbbb") {
		t.Errorf("the container of the new slot was not removed: %v", f.rmTargets())
	}
	// The route and the environment are untouched.
	e := f.environment("shop", "preview")
	if e.Port != 12345 {
		t.Errorf("environment port = %d, want 12345", e.Port)
	}
	if e.ActiveSlot != "a" {
		t.Errorf("active slot = %q, want a", e.ActiveSlot)
	}
	if e.State != "ready" {
		t.Errorf("environment state = %q, want ready", e.State)
	}
	// No rollback: the old slot is the last good state.
	for _, x := range f.deployments("shop", "preview") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued: %v", x.ID)
		}
	}
}

// A deployment that is replaced by a newer one: the slot of the replaced
// deployment goes away and the newer deployment runs to the end.
func TestBlueGreenSupersedeRemovesSlot(t *testing.T) {
	f := setupBlueGreen(t)
	f.slotB = "bbbbbbbbbbbb"
	f.seedSlotReady("shop", "dev", "a")
	f.health.setStatus(http.StatusInternalServerError)
	depA := f.newDeployment("shop", "dev", "main", "agent")
	other := f.newDeployment("shop", "dev", "main", "agent")

	var once sync.Once
	f.health.setHook(func() { once.Do(func() { _ = f.mgr.SupersedeOlder("shop", "dev", "", other.ID) }) })
	f.mgr.RunDeployment(depA.ID)

	if d := f.deployment(depA.ID); d.State != stateSuperseded {
		t.Fatalf("state = %q, want superseded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The slot of the replaced deployment goes away.
	if !f.hasTarget("bbbbbbbbbbbb") {
		t.Errorf("the container of the slot was not removed: %v", f.rmTargets())
	}
	// The newer deployment runs to the end.
	f.health.setStatus(http.StatusOK)
	f.mgr.RunDeployment(other.ID)
	if d := f.deployment(other.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// No rollback.
	for _, x := range f.deployments("shop", "dev") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued: %v", x.ID)
		}
	}
}

// A stack that is not eligible runs in place: the containers are replaced
// without a slot.
func TestBlueGreenInPlaceFallback(t *testing.T) {
	cases := []struct {
		name     string
		resolved string
		kill     bool
	}{
		{"a volume on the web service", bgResolvedWithVolume, false},
		{"the kill switch", bgResolved, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupBlueGreen(t)
			f.resolved = tc.resolved
			f.slotA = "aaaaaaaaaaaa"
			if tc.kill {
				t.Setenv("AIPLOY_BLUE_GREEN", "false")
			}
			f.seedSlotReady("shop", "dev", "a")
			dep := f.newDeployment("shop", "dev", "main", "agent")

			f.mgr.RunDeployment(dep.ID)

			d := f.deployment(dep.ID)
			if d.State != stateSucceeded {
				t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
			}
			// No slot is started.
			for _, c := range f.runner.callsOf("up") {
				if p := composeProject(c); p != "aiploy-shop-dev" {
					t.Errorf("a slot was started: %v", c.args)
				}
			}
			// The base stack is started in place.
			ups := f.runner.callsOf("up")
			if len(ups) != 1 {
				t.Fatalf("got %d start commands, want exactly 1", len(ups))
			}
			if !ups[0].hasArg("--remove-orphans") {
				t.Errorf("the start = %v, want --remove-orphans", ups[0].args)
			}
			// The container of the slot goes away before the start.
			if !f.hasTarget("aaaaaaaaaaaa") {
				t.Errorf("the container of the slot was not removed: %v", f.rmTargets())
			}
			rmIdx, upIdx := -1, -1
			for i, c := range f.runner.snapshot() {
				if c.name == "docker" && len(c.args) > 0 && c.args[0] == "rm" && rmIdx < 0 {
					rmIdx = i
				}
				if c.sub() == "up" && upIdx < 0 {
					upIdx = i
				}
			}
			if rmIdx < 0 || upIdx < 0 || rmIdx > upIdx {
				t.Errorf("the container of the slot was removed after the start (rm=%d, up=%d)", rmIdx, upIdx)
			}
			// The environment runs in place again.
			e := f.environment("shop", "dev")
			if e.ActiveSlot != "" {
				t.Errorf("active slot = %q, want the empty string", e.ActiveSlot)
			}
		})
	}
}

// Two containers of the web service of a slot are ambiguous: the port is
// not read. One container is read and the port is written, the last error
// stays.
func TestBlueGreenContainerLookupIsAmbiguous(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	env, ok := p.st.EnvironmentByKind("shop", "dev")
	if !ok {
		t.Fatal("environment not found")
	}
	env.ActiveSlot = "a"
	env.LastErrorCode = "runtime_unhealthy"
	env.LastErrorMessage = "the probe failed"
	if err := p.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	// Two containers of the web service: the port is ambiguous.
	t.Setenv("STUB_DOCKER_CONTAINER", "c0ffee123456\ndeadbeef7890")
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 0 {
		t.Errorf("RefreshPorts() = %d, want 0 (the container is ambiguous)", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32774 {
		t.Errorf("stored port = %d, want 32774", got)
	}

	// One container: the port is written, the last error stays.
	t.Setenv("STUB_DOCKER_CONTAINER", "c0ffee123456")
	n, err = p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Errorf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32780 {
		t.Errorf("stored port = %d, want 32780", got)
	}
	e, _ := p.st.EnvironmentByKind("shop", "dev")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error = %q, want runtime_unhealthy (the port refresh must not clear it)", e.LastErrorCode)
	}
}

// A stack that runs in place may have more than one container of the web
// service (the policy allows three replicas): the first one is used, as
// before the blue-green deployment.
func TestBlueGreenContainerLookupInPlaceUsesFirstMatch(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	t.Setenv("STUB_DOCKER_CONTAINER", "c0ffee123456\ndeadbeef7890")
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	n, err := p.mgr.RefreshPorts()
	if err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	if n != 1 {
		t.Errorf("RefreshPorts() = %d, want 1", n)
	}
	if got := p.envPort(t, "shop", "dev"); got != 32780 {
		t.Errorf("stored port = %d, want 32780", got)
	}
	// The first container of the service is used.
	log := p.dockerLog(t)
	if !strings.Contains(log, "ARGV port c0ffee123456") {
		t.Errorf("the first container of the service was not used:\n%s", log)
	}
}

// An environment in a slot is found by the labels of the platform.
func TestBlueGreenContainerLookupUsesSlotLabels(t *testing.T) {
	p := setupPortTest(t)
	p.seedEnv(t, "shop", "dev", "ready", 32774)
	env, ok := p.st.EnvironmentByKind("shop", "dev")
	if !ok {
		t.Fatal("environment not found")
	}
	env.ActiveSlot = "a"
	if err := p.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	t.Setenv("STUB_DOCKER_MAPPINGS", "80/tcp -> 127.0.0.1:32780")

	if _, err := p.mgr.RefreshPorts(); err != nil && !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("RefreshPorts() error: %v", err)
	}
	log := p.dockerLog(t)
	want := "ARGV ps -q --filter label=aiploy.project=shop --filter label=aiploy.env=dev --filter label=aiploy.slot=a --filter label=com.docker.compose.service=web"
	if !strings.Contains(log, want) {
		t.Errorf("the container was not searched with the labels of the slot:\n%s", log)
	}
}

// The destroy of an environment removes the containers of the slots before
// the base stack goes down.
func TestBlueGreenDestroyRemovesSlotContainersFirst(t *testing.T) {
	f := setupBlueGreen(t)
	f.slotA = "aaaaaaaaaaaa"
	f.slotB = "bbbbbbbbbbbb"
	f.seedReady("shop", "dev")

	if err := f.mgr.DestroyEnvironment("shop", "dev", ""); err != nil {
		t.Fatalf("destroy environment: %v", err)
	}

	rmIdx, downIdx := -1, -1
	for i, c := range f.runner.snapshot() {
		if c.name != "docker" || len(c.args) == 0 {
			continue
		}
		switch c.args[0] {
		case "rm":
			if rmIdx < 0 {
				rmIdx = i
			}
		case "compose":
			if c.hasArg("down") && downIdx < 0 {
				downIdx = i
			}
		}
	}
	if rmIdx < 0 {
		t.Fatal("the containers of the slots were not removed")
	}
	if downIdx < 0 {
		t.Fatal("the base stack was not stopped")
	}
	if rmIdx > downIdx {
		t.Errorf("the containers of the slots were removed after the base stack went down (rm=%d, down=%d)", rmIdx, downIdx)
	}
	if slot := f.envSlot("shop", "dev"); slot != "" {
		t.Errorf("active slot = %q, want the empty string", slot)
	}
}

// envSlot reads the active slot of an environment directly from the
// database. The store hides destroyed environments.
func (f *bgFixture) envSlot(project, kind string) string {
	f.t.Helper()
	db, err := sql.Open("sqlite", f.cfg.DBPath())
	if err != nil {
		f.t.Fatalf("open database: %v", err)
	}
	defer db.Close()
	var slot string
	if err := db.QueryRow(`SELECT active_slot FROM environments WHERE project=? AND kind=?`, project, kind).Scan(&slot); err != nil {
		f.t.Fatalf("read environment row: %v", err)
	}
	return slot
}
