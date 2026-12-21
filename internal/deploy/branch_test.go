package deploy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The tests of the branch environments: a project can have several dev
// environments at the same time, one per branch. Every branch has its own
// URL, its own work directory, its own compose project and its own
// deployments.
//
// The tests reuse the harness of the pipeline tests: the fake command
// runner, the store in a temporary directory and a fake health endpoint per
// branch.

// branchFixture is the fixture of the branch tests: the fixture of the
// pipeline tests plus a fake health endpoint per branch.
type branchFixture struct {
	*pipelineFixture
	healthX *fakeHealth
	healthY *fakeHealth
	// containerX makes the container lookup find a container of the branch
	// feature/x (and of no other branch).
	containerX bool
}

// setupBranch builds the fixture of the branch tests.
func setupBranch(t *testing.T) *branchFixture {
	t.Helper()
	f := setupPipeline(t)
	b := &branchFixture{pipelineFixture: f}
	b.healthX = newFakeHealth(t)
	b.healthY = newFakeHealth(t)
	// The reload of the proxy must succeed: the routes of the branches are
	// part of the configuration.
	startFakeCaddy(t, f.cfg.CaddyAdminSock)
	f.runner.setHook(b.hook)
	return b
}

// hook answers the commands of the branch tests: the resolved configuration
// and the published port of the branch.
func (b *branchFixture) hook(ctx context.Context, c fakeCall) (string, error, bool) {
	joined := strings.Join(c.args, " ")
	switch {
	case c.sub() == "config":
		return strings.ReplaceAll(bgResolved, "%NETWORK%", composeProject(c)+"_default"), nil, true
	case c.sub() == "port" && len(c.args) > 0 && c.args[0] == "port":
		// "docker port <id>" of the port refresh.
		return "80/tcp -> 127.0.0.1:32780\n", nil, true
	case c.sub() == "port":
		// "docker compose … port <service> <port>".
		switch {
		case strings.Contains(joined, "-br-feature-y"):
			return fmt.Sprintf("0.0.0.0:%d\n", b.healthY.port()), nil, true
		case strings.Contains(joined, "-br-feature-x"):
			return fmt.Sprintf("0.0.0.0:%d\n", b.healthX.port()), nil, true
		}
	case c.sub() == "ps":
		// Only the branch "feature/x" has a running container.
		if b.containerX && strings.Contains(joined, "feature-x") {
			return "aaaa11112222\n", nil, true
		}
		return "", nil, true
	}
	return "", nil, false
}

// seedBranch creates a branch environment with the checkout of the fake
// repository.
func (b *branchFixture) seedBranch(project, kind, branch, state string) store.Environment {
	b.t.Helper()
	if _, ok := b.st.ProjectByName(project); !ok {
		if err := b.st.CreateProject(store.Project{
			Name: project, RepoURL: "/tmp/" + project, DefaultBranch: "main",
			ComposePath: "compose.yaml", State: "active",
		}); err != nil {
			b.t.Fatalf("create project: %v", err)
		}
	}
	env, err := b.st.CreateEnvironment(project, kind, branch, "lan")
	if err != nil {
		b.t.Fatalf("create environment: %v", err)
	}
	env.State = state
	env.Port = 12345
	env.WebService = "web"
	if err := b.st.UpdateEnvironment(env); err != nil {
		b.t.Fatalf("update environment: %v", err)
	}
	repoDir := b.mgr.checkoutDir(project, kind, branch)
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		b.t.Fatalf("mkdir checkout: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(fakeCompose), 0o600); err != nil {
		b.t.Fatalf("write compose.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "aiploy.yaml"), []byte(fakeManifest), 0o600); err != nil {
		b.t.Fatalf("write aiploy.yaml: %v", err)
	}
	return env
}

// seedDefault creates the default environment of a kind. The project of the
// environment exists already.
func (b *branchFixture) seedDefault(project, kind, state string) store.Environment {
	b.t.Helper()
	env, err := b.st.CreateEnvironment(project, kind, "", "lan")
	if err != nil {
		b.t.Fatalf("create environment: %v", err)
	}
	env.State = state
	env.Port = 12345
	env.WebService = "web"
	if err := b.st.UpdateEnvironment(env); err != nil {
		b.t.Fatalf("update environment: %v", err)
	}
	return env
}

// newBranchDeployment creates a queued deployment of a branch environment.
func (b *branchFixture) newBranchDeployment(project, kind, branch, ref, source string) store.Deployment {
	b.t.Helper()
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Branch: branch, Ref: ref,
		Source: source, State: stateQueued, Phase: stateQueued,
	}
	if err := b.st.CreateDeployment(dep); err != nil {
		b.t.Fatalf("create deployment: %v", err)
	}
	return dep
}

// Two branch environments of a project deploy at the same time: they have
// their own lock, their own compose project, their own work directory and
// their own port. The proxy configuration has a route for both.
func TestBranchEnvironmentsDeployAtTheSameTime(t *testing.T) {
	b := setupBranch(t)
	b.seedBranch("shop", "dev", "feature/x", "creating")
	b.seedBranch("shop", "dev", "feature/y", "creating")
	depX := b.newBranchDeployment("shop", "dev", "feature/x", "feature/x", "agent")
	depY := b.newBranchDeployment("shop", "dev", "feature/y", "feature/y", "agent")

	// The lock of an environment contains the branch: the two deployments do
	// not wait for each other.
	if b.mgr.envLock("shop/dev/feature/x") == b.mgr.envLock("shop/dev/feature/y") {
		t.Error("the two branch environments share the lock")
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b.mgr.RunDeployment(depX.ID)
	}()
	go func() {
		defer wg.Done()
		b.mgr.RunDeployment(depY.ID)
	}()
	wg.Wait()

	for _, id := range []string{depX.ID, depY.ID} {
		d := b.deployment(id)
		if d.State != stateSucceeded {
			t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
		}
		if d.Branch == "" {
			t.Error("the deployment has no branch")
		}
	}
	// Both environments are ready with their own port.
	ex, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/x")
	if !ok {
		t.Fatal("the branch environment feature/x is gone")
	}
	ey, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/y")
	if !ok {
		t.Fatal("the branch environment feature/y is gone")
	}
	if ex.State != "ready" || ey.State != "ready" {
		t.Errorf("the states = %q and %q, want ready", ex.State, ey.State)
	}
	if ex.Port != b.healthX.port() {
		t.Errorf("the port of feature/x = %d, want %d", ex.Port, b.healthX.port())
	}
	if ey.Port != b.healthY.port() {
		t.Errorf("the port of feature/y = %d, want %d", ey.Port, b.healthY.port())
	}

	// The compose projects of the branches are different.
	projects := map[string]bool{}
	for _, c := range b.runner.snapshot() {
		if p := composeProject(c); p != "" {
			projects[p] = true
		}
	}
	for _, want := range []string{"aiploy-shop-dev-br-feature-x", "aiploy-shop-dev-br-feature-y"} {
		if !projects[want] {
			t.Errorf("the compose project %s was not used: %v", want, projects)
		}
	}
	// The work directories of the branches are different.
	for _, slug := range []string{"feature-x", "feature-y"} {
		path := filepath.Join(b.cfg.WorkDir(), "shop", "dev", slug, "override.generated.yaml")
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the override of the branch %s is missing: %v", slug, err)
		}
	}
	// The proxy configuration has a route for both branches.
	data, err := os.ReadFile(b.cfg.CaddyConfigPath)
	if err != nil {
		t.Fatalf("read the Caddyfile: %v", err)
	}
	for _, host := range []string{"shop.dev-feature-x.test.local", "shop.dev-feature-y.test.local"} {
		if !strings.Contains(string(data), host) {
			t.Errorf("the proxy configuration has no route for %s:\n%s", host, data)
		}
	}
}

// The supersede and the rollback of a deployment stay inside the branch of
// the environment.
func TestBranchSupersedeAndRollbackStayInBranch(t *testing.T) {
	b := setupBranch(t)
	b.seedBranch("shop", "dev", "feature/x", envStateReady)
	b.seedBranch("shop", "dev", "feature/y", envStateReady)
	// The last good deployment of the branch feature/x.
	good := store.Deployment{
		ID: "dep_goodx1", Project: "shop", Env: "dev", Branch: "feature/x", Ref: "feature/x",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "agent",
		State: stateSucceeded, FinishedAt: "2026-01-01T00:00:00Z",
	}
	if err := b.st.CreateDeployment(good); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	// A running deployment of every branch.
	depX := b.newBranchDeployment("shop", "dev", "feature/x", "feature/x", "agent")
	depX.State = stateRunning
	if err := b.st.UpdateDeployment(depX); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	depY := b.newBranchDeployment("shop", "dev", "feature/y", "feature/y", "agent")
	depY.State = stateRunning
	if err := b.st.UpdateDeployment(depY); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	// A newer deployment of the branch feature/x.
	newX := b.newBranchDeployment("shop", "dev", "feature/x", "feature/x", "agent")
	if err := b.mgr.SupersedeOlder("shop", "dev", "feature/x", newX.ID); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	if got := b.deployment(depX.ID); got.State != stateSuperseded {
		t.Errorf("the deployment of the branch = %q, want superseded", got.State)
	}
	if got := b.deployment(depY.ID); got.State != stateRunning {
		t.Errorf("the deployment of the other branch = %q, want running (it must not be touched)", got.State)
	}
	if got := b.deployment(newX.ID); got.State != stateQueued {
		t.Errorf("the new deployment = %q, want queued", got.State)
	}

	// A cancel in the health check of the branch feature/x queues a rollback
	// in the same branch.
	b.healthX.setStatus(500)
	dep := b.newBranchDeployment("shop", "dev", "feature/x", "feature/x", "agent")
	var once sync.Once
	b.healthX.setHook(func() { once.Do(func() { _, _ = b.mgr.CancelDeployment(dep.ID) }) })
	b.mgr.RunDeployment(dep.ID)
	if got := b.deployment(dep.ID); got.State != stateCanceled {
		t.Fatalf("state = %q, want canceled", got.State)
	}
	var rollback *store.Deployment
	for _, d := range b.branchDeployments("shop", "dev", "feature/x") {
		if d.Source == "rollback" {
			r := d
			rollback = &r
		}
	}
	if rollback == nil {
		t.Fatal("no rollback was queued in the branch")
	}
	if rollback.Branch != "feature/x" {
		t.Errorf("the branch of the rollback = %q, want feature/x", rollback.Branch)
	}
	if rollback.SHA != good.SHA {
		t.Errorf("the sha of the rollback = %q, want %q", rollback.SHA, good.SHA)
	}
	// The rollback runs in the background: wait for it, so that the test
	// does not race with it.
	b.waitTerminal(rollback.ID)
	for _, d := range b.branchDeployments("shop", "dev", "feature/y") {
		if d.Source == "rollback" {
			t.Errorf("a rollback was queued in the other branch: %v", d.ID)
		}
	}
}

// The monitor probes every branch environment with its own host and port.
func TestBranchMonitorProbesEveryBranch(t *testing.T) {
	b := setupBranch(t)
	ex := b.seedBranch("shop", "dev", "feature/x", envStateReady)
	ex.Port = b.healthX.port()
	if err := b.st.UpdateEnvironment(ex); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	ey := b.seedBranch("shop", "dev", "feature/y", envStateReady)
	ey.Port = b.healthY.port()
	if err := b.st.UpdateEnvironment(ey); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	b.mgr.MonitorOnce()

	if b.healthX.probeCount() == 0 {
		t.Error("the branch feature/x was not probed")
	}
	if b.healthY.probeCount() == 0 {
		t.Error("the branch feature/y was not probed")
	}
	// The healthy environments raise no alarm.
	if n := b.auditCount("monitor.degraded"); n != 0 {
		t.Errorf("got %d audit rows, want none", n)
	}
}

// The port refresh is branch-scoped: a container of another branch does not
// change the port of an environment.
func TestBranchPortRefreshIsBranchScoped(t *testing.T) {
	b := setupBranch(t)
	b.containerX = true
	ex := b.seedBranch("shop", "dev", "feature/x", envStateReady)
	ey := b.seedBranch("shop", "dev", "feature/y", envStateReady)
	// Both environments run in a slot: the container is searched with the
	// labels of the platform, the branch is part of them.
	ex.ActiveSlot = "a"
	ey.ActiveSlot = "a"
	ex.Port = 32774
	ey.Port = 32775
	if err := b.st.UpdateEnvironment(ex); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	if err := b.st.UpdateEnvironment(ey); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	n, err := b.mgr.RefreshPorts()
	if err != nil {
		t.Fatalf("refresh ports: %v", err)
	}
	if n != 1 {
		t.Errorf("refreshed %d environment(s), want 1 (only the branch with a container)", n)
	}
	ex, _ = b.st.EnvironmentByBranch("shop", "dev", "feature/x")
	ey, _ = b.st.EnvironmentByBranch("shop", "dev", "feature/y")
	if ex.Port != 32780 {
		t.Errorf("the port of feature/x = %d, want 32780 (the container of the branch)", ex.Port)
	}
	if ey.Port != 32775 {
		t.Errorf("the port of feature/y = %d, want 32775 (no container of the branch)", ey.Port)
	}
	// The container is searched with the label of the branch.
	found := false
	for _, c := range b.runner.snapshot() {
		if c.sub() == "ps" && strings.Contains(strings.Join(c.args, " "), "aiploy.branch=feature-x") {
			found = true
		}
	}
	if !found {
		t.Error("the container was not searched with the label of the branch")
	}
}

// The cleanup destroys an expired branch environment and keeps the fresh
// ones.
func TestBranchCleanupDestroysExpiredBranchOnly(t *testing.T) {
	b := setupBranch(t)
	expired := b.seedBranch("shop", "dev", "feature/x", envStateReady)
	expired.LastActivityAt = time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	if err := b.st.UpdateEnvironment(expired); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	fresh := b.seedBranch("shop", "dev", "feature/y", envStateReady)
	fresh.LastActivityAt = time.Now().UTC().Format(time.RFC3339)
	if err := b.st.UpdateEnvironment(fresh); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	def := b.seedDefault("shop", "dev", envStateReady)
	def.LastActivityAt = time.Now().UTC().Format(time.RFC3339)
	if err := b.st.UpdateEnvironment(def); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	b.mgr.CleanupOnce()

	// The expired branch environment is destroyed.
	ex, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/x")
	if ok {
		t.Errorf("the expired branch environment is still there: %+v", ex)
	}
	// The fresh branch environment and the default environment stay.
	if _, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/y"); !ok {
		t.Error("the fresh branch environment was destroyed")
	}
	if _, ok := b.st.EnvironmentByKind("shop", "dev"); !ok {
		t.Error("the default environment was destroyed")
	}
}

// The destroy of a branch environment tears down only its own compose
// project.
func TestBranchDestroyTearsDownItsOwnProject(t *testing.T) {
	b := setupBranch(t)
	b.seedBranch("shop", "dev", "feature/x", envStateReady)
	b.seedBranch("shop", "dev", "feature/y", envStateReady)

	if err := b.mgr.DestroyEnvironment("shop", "dev", "feature/x"); err != nil {
		t.Fatalf("destroy environment: %v", err)
	}

	down := ""
	for _, c := range b.runner.snapshot() {
		if c.sub() == "down" {
			down = composeProject(c)
		}
	}
	if down != "aiploy-shop-dev-br-feature-x" {
		t.Errorf("the stopped project = %q, want aiploy-shop-dev-br-feature-x", down)
	}
	if _, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/x"); ok {
		t.Error("the destroyed branch environment is still there")
	}
	if _, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/y"); !ok {
		t.Error("the other branch environment was destroyed")
	}
}

// The blue-green deployment of a branch environment has its own slot
// project, its own label and its own container lookup.
func TestBranchBlueGreenUsesItsOwnSlotProject(t *testing.T) {
	b := setupBranch(t)
	b.t.Setenv("AIPLOY_BLUE_GREEN", "true")
	old := verifyRoute
	verifyRoute = func(cfg config.Config, host, path string) error { return nil }
	b.t.Cleanup(func() { verifyRoute = old })
	b.seedBranch("shop", "dev", "feature/x", envStateReady)
	dep := b.newBranchDeployment("shop", "dev", "feature/x", "feature/x", "agent")

	b.mgr.RunDeployment(dep.ID)

	if d := b.deployment(dep.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The slot project of the branch.
	found := false
	for _, c := range b.runner.callsOf("up") {
		if composeProject(c) == "aiploy-shop-dev-br-feature-x-a" {
			found = true
		}
	}
	if !found {
		t.Errorf("the slot project aiploy-shop-dev-br-feature-x-a was not used: %v", b.runner.callsOf("up"))
	}
	// The override of the slot carries the label of the branch.
	data, err := os.ReadFile(filepath.Join(b.cfg.WorkDir(), "shop", "dev", "feature-x", "override.a.generated.yaml"))
	if err != nil {
		t.Fatalf("read the override of the slot: %v", err)
	}
	if !strings.Contains(string(data), "aiploy.branch: feature-x") {
		t.Errorf("the override of the slot has no branch label:\n%s", data)
	}
	// The environment of the branch runs in the slot.
	env, ok := b.st.EnvironmentByBranch("shop", "dev", "feature/x")
	if !ok {
		t.Fatal("the branch environment is gone")
	}
	if env.ActiveSlot != "a" {
		t.Errorf("the active slot = %q, want a", env.ActiveSlot)
	}
}
