package deploy

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"aiploy/internal/store"

	_ "modernc.org/sqlite"
)

// An unknown deployment cannot be canceled.
func TestCancelDeploymentUnknownID(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	_, err := f.mgr.CancelDeployment("dep_doesnotexist")
	if !errors.Is(err, ErrDeploymentNotFound) {
		t.Errorf("error = %v, want ErrDeploymentNotFound", err)
	}
}

// A deployment that is finished cannot be canceled.
func TestCancelDeploymentFinished(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")
	dep.State = stateSucceeded
	dep.FinishedAt = "2026-01-01T00:00:00Z"
	if err := f.st.UpdateDeployment(dep); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	_, err := f.mgr.CancelDeployment(dep.ID)
	if !errors.Is(err, ErrDeploymentNotCancelable) {
		t.Errorf("error = %v, want ErrDeploymentNotCancelable", err)
	}
	got := f.deployment(dep.ID)
	if got.State != stateSucceeded {
		t.Errorf("state = %q, want succeeded", got.State)
	}
}

// A deployment can only be canceled once.
func TestCancelDeploymentTwice(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")
	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("first cancel: %v", err)
	}
	_, err := f.mgr.CancelDeployment(dep.ID)
	if !errors.Is(err, ErrDeploymentNotCancelable) {
		t.Errorf("error = %v, want ErrDeploymentNotCancelable", err)
	}
	got := f.deployment(dep.ID)
	if got.State != stateCanceled {
		t.Errorf("state = %q, want canceled", got.State)
	}
}

// SupersedeOlder marks the queued and the running deployments of the
// environment, but not the deployment with the given id.
func TestSupersedeOlderKeepsTheExceptedDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	queued := f.newDeployment("shop", "dev", "main", "agent")
	running := f.newDeployment("shop", "dev", "main", "agent")
	running.State = stateRunning
	if err := f.st.UpdateDeployment(running); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	other := f.newDeployment("shop", "beta", "main", "agent")
	keep := f.newDeployment("shop", "dev", "main", "agent")

	if err := f.mgr.SupersedeOlder("shop", "dev", "", keep.ID); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	if got := f.deployment(queued.ID); got.State != stateSuperseded {
		t.Errorf("state of the queued deployment = %q, want superseded", got.State)
	}
	if got := f.deployment(running.ID); got.State != stateSuperseded {
		t.Errorf("state of the running deployment = %q, want superseded", got.State)
	}
	if got := f.deployment(keep.ID); got.State != stateQueued {
		t.Errorf("state of the excepted deployment = %q, want queued", got.State)
	}
	if got := f.deployment(other.ID); got.State != stateQueued {
		t.Errorf("state of the deployment of another environment = %q, want queued", got.State)
	}
}

// The registry remembers the cancel function of a deployment and forgets it
// again.
func TestCancelRegistry(t *testing.T) {
	r := newCancelRegistry()
	called := false
	r.register("dep_1", func() { called = true })
	if !r.cancel("dep_1") {
		t.Error("cancel(dep_1) = false, want true")
	}
	if !called {
		t.Error("the cancel function was not called")
	}
	r.unregister("dep_1")
	if r.cancel("dep_1") {
		t.Error("cancel(dep_1) = true after unregister, want false")
	}
}

// A deployment of another environment is not touched by SupersedeOlder.
func TestSupersedeOlderIsProjectScoped(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	f.seed("blog", "dev", "creating")
	dep := f.newDeployment("blog", "dev", "main", "agent")
	if err := f.mgr.SupersedeOlder("shop", "dev", "", ""); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	got, ok := f.st.DeploymentByID(dep.ID)
	if !ok {
		t.Fatal("deployment not found")
	}
	if got.State != stateQueued {
		t.Errorf("state = %q, want queued", got.State)
	}
	_ = store.Deployment{}
}

// envRow reads the state, the port and the destruction time of an
// environment directly from the database. The store hides destroyed
// environments, the abort path must not change them.
func (f *pipelineFixture) envRow(project, kind string) (state string, port int, destroyedAt string) {
	f.t.Helper()
	db, err := sql.Open("sqlite", f.cfg.DBPath())
	if err != nil {
		f.t.Fatalf("open database: %v", err)
	}
	defer db.Close()
	row := db.QueryRow(`SELECT state, port, destroyed_at FROM environments WHERE project=? AND kind=?`, project, kind)
	if err := row.Scan(&state, &port, &destroyedAt); err != nil {
		f.t.Fatalf("read environment row: %v", err)
	}
	return state, port, destroyedAt
}

// seedReady seeds an environment that is ready with a distinctive port.
func (f *pipelineFixture) seedReady(project, kind string) {
	f.t.Helper()
	env := f.seed(project, kind, envStateReady)
	env.Port = 12345
	env.WebService = "web"
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
}

// seedGoodDeployment creates a successful deployment (the target of a
// rollback).
func (f *pipelineFixture) seedGoodDeployment(project, kind, id, sha string) {
	f.t.Helper()
	good := store.Deployment{
		ID: id, Project: project, Env: kind, Ref: "main", SHA: sha,
		Source: "agent", State: stateSucceeded, FinishedAt: "2026-01-01T00:00:00Z",
	}
	if err := f.st.CreateDeployment(good); err != nil {
		f.t.Fatalf("create deployment: %v", err)
	}
}

// A cancel in the health check must not write the environment: the abort
// path restored it and the port of the unverified stack must not be stored.
func TestCancelDuringHealthCheckKeepsEnvironment(t *testing.T) {
	f := setupPipeline(t)
	f.seedReady("shop", "dev")
	f.seedGoodDeployment("shop", "dev", "dep_good02", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	// The stack never becomes healthy.
	f.health.setStatus(500)
	dep := f.newDeployment("shop", "dev", "main", "agent")

	var once sync.Once
	var mu sync.Mutex
	ups := 0
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		switch c.sub() {
		case "logs":
			// The pipeline collects the runtime logs right before it writes
			// the failure: the cancel happens in that moment.
			once.Do(func() { _, _ = f.mgr.CancelDeployment(dep.ID) })
		case "up":
			mu.Lock()
			ups++
			n := ups
			mu.Unlock()
			if n > 1 {
				// The rollback of the cancel must not change the
				// environment either, so it fails right away.
				return "", errors.New("up failed"), true
			}
		}
		return "", nil, false
	})

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateCanceled {
		t.Fatalf("state = %q, want canceled (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The rollback to the last good state was queued.
	var rollback *store.Deployment
	for _, x := range f.deployments("shop", "dev") {
		if x.Source == "rollback" && x.TriggeredBy == "cancel" {
			r := x
			rollback = &r
		}
	}
	if rollback == nil {
		t.Fatal("no rollback deployment was queued")
	}
	f.waitTerminal(rollback.ID)
	// The environment was not overwritten with the unverified stack.
	e := f.environment("shop", "dev")
	if e.Port != 12345 {
		t.Errorf("environment port = %d, want 12345 (the port before the deployment)", e.Port)
	}
	if e.State == "deploying" {
		t.Errorf("environment state = %q, want a state that is not deploying", e.State)
	}
}

// A supersede in the health check must not write the environment either: the
// environment goes back to the state before the deployment and no rollback is
// queued.
func TestSupersedeDuringHealthCheckKeepsEnvironment(t *testing.T) {
	f := setupPipeline(t)
	f.seedReady("shop", "dev")
	dep := f.newDeployment("shop", "dev", "main", "agent")
	other := f.newDeployment("shop", "dev", "main", "agent")
	f.health.setStatus(500)

	var once sync.Once
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.sub() != "logs" {
			return "", nil, false
		}
		// The pipeline collects the runtime logs right before it writes the
		// failure: the deployment is replaced in that moment.
		once.Do(func() { _ = f.mgr.SupersedeOlder("shop", "dev", "", other.ID) })
		return "", nil, false
	})

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSuperseded {
		t.Fatalf("state = %q, want superseded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	e := f.environment("shop", "dev")
	if e.Port != 12345 {
		t.Errorf("environment port = %d, want 12345 (the port before the deployment)", e.Port)
	}
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want %q (restored exactly)", e.State, envStateReady)
	}
	// A superseded deployment queues no rollback.
	for _, x := range f.deployments("shop", "dev") {
		if x.Source == "rollback" {
			t.Errorf("a rollback was queued although the deployment was superseded: %v", x.ID)
		}
	}
}

// The abort path must not restore the desired state of a newer job.
func TestAbortKeepsConcurrentDesiredState(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "preview", envStateReady)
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
	dep := f.newDeployment("shop", "preview", "main", "agent")
	done := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(dep.ID)
		close(done)
	}()
	<-buildStarted

	// A newer job writes the desired state while the deployment runs.
	e := f.environment("shop", "preview")
	e.DesiredRef = "feature/x"
	e.DesiredSHA = "cccccccccccccccccccccccccccccccccccccccc"
	e.PinnedSHA = "dddddddddddddddddddddddddddddddddddddddd"
	if err := f.st.UpdateEnvironment(e); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	if err := f.mgr.SupersedeOlder("shop", "preview", "", ""); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	<-done

	if d := f.deployment(dep.ID); d.State != stateSuperseded {
		t.Errorf("state = %q, want superseded", d.State)
	}
	e = f.environment("shop", "preview")
	if e.DesiredRef != "feature/x" {
		t.Errorf("desired ref = %q, want %q", e.DesiredRef, "feature/x")
	}
	if e.DesiredSHA != "cccccccccccccccccccccccccccccccccccccccc" {
		t.Errorf("desired sha = %q, want the sha of the newer job", e.DesiredSHA)
	}
	if e.PinnedSHA != "dddddddddddddddddddddddddddddddddddddddd" {
		t.Errorf("pinned sha = %q, want the sha of the newer job", e.PinnedSHA)
	}
}

// The abort path must not resurrect an environment that was destroyed while
// the deployment ran.
func TestAbortKeepsDestroyedEnvironment(t *testing.T) {
	f := setupPipeline(t)
	f.seedReady("shop", "dev")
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
	<-buildStarted

	// The environment is destroyed while the deployment runs.
	e := f.environment("shop", "dev")
	e.State = "destroyed"
	e.DestroyedAt = "2026-12-21T10:00:00Z"
	e.Port = 0
	if err := f.st.UpdateEnvironment(e); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	<-done

	if d := f.deployment(dep.ID); d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	state, port, destroyedAt := f.envRow("shop", "dev")
	if state != "destroyed" {
		t.Errorf("environment state = %q, want destroyed", state)
	}
	if port != 0 {
		t.Errorf("environment port = %d, want 0", port)
	}
	if destroyedAt != "2026-12-21T10:00:00Z" {
		t.Errorf("destroyed_at = %q, want the time of the destroy", destroyedAt)
	}
}

// DestroyEnvironment waits for a running deployment of the environment:
// the deployment owns the environment until it finishes, and neither side
// may overwrite the other afterwards.
func TestDestroyWaitsForRunningDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seedReady("shop", "dev")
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
	runDone := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(dep.ID)
		close(runDone)
	}()
	<-buildStarted

	destroyDone := make(chan struct{})
	go func() {
		// The error is the failing proxy reload of the fixture (no Caddy).
		_ = f.mgr.DestroyEnvironment("shop", "dev", "")
		close(destroyDone)
	}()
	select {
	case <-destroyDone:
		t.Fatal("the destroy returned while the deployment was still running")
	case <-time.After(300 * time.Millisecond):
	}

	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel deployment: %v", err)
	}
	<-runDone
	<-destroyDone

	if d := f.deployment(dep.ID); d.State != stateCanceled {
		t.Errorf("state = %q, want canceled", d.State)
	}
	state, port, destroyedAt := f.envRow("shop", "dev")
	if state != "destroyed" {
		t.Errorf("environment state = %q, want destroyed", state)
	}
	if port != 0 {
		t.Errorf("environment port = %d, want 0", port)
	}
	if destroyedAt == "" {
		t.Error("destroyed_at is empty")
	}
}

// The startup recovery marks the deployments of a previous process that
// still run as failed (interrupted) and returns the queued ones for a
// restart. An environment held in "deploying" by an interrupted deployment
// goes back to ready (it has a current deployment) or failed (it has none).
func TestRecoverOrphanedDeployments(t *testing.T) {
	f := setupPipeline(t)
	f.seedReady("shop", "dev")
	f.seedGoodDeployment("shop", "dev", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	e := f.environment("shop", "dev")
	e.State = "deploying"
	e.CurrentDeploymentID = "dep_good01"
	if err := f.st.UpdateEnvironment(e); err != nil {
		t.Fatal(err)
	}
	running := store.Deployment{
		ID: "dep_run01", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: stateRunning, Phase: "switching",
	}
	if err := f.st.CreateDeployment(running); err != nil {
		t.Fatal(err)
	}
	queued := f.newDeployment("shop", "dev", "main", "agent")

	f.seed("shop2", "preview", "deploying")
	running2 := store.Deployment{
		ID: "dep_run02", Project: "shop2", Env: "preview", Ref: "main",
		Source: "reconciler", State: stateRunning, Phase: "building",
	}
	if err := f.st.CreateDeployment(running2); err != nil {
		t.Fatal(err)
	}

	ids, err := f.mgr.RecoverOrphanedDeployments()
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(ids) != 1 || ids[0] != queued.ID {
		t.Fatalf("restart ids = %v, want [%s]", ids, queued.ID)
	}
	for _, id := range []string{"dep_run01", "dep_run02"} {
		d := f.deployment(id)
		if d.State != stateFailed || d.Phase != "interrupted" || d.ErrorCode != "interrupted" || d.FinishedAt == "" {
			t.Errorf("deployment %s = %+v, want failed/interrupted", id, d)
		}
	}
	if d := f.deployment(queued.ID); d.State != stateQueued {
		t.Errorf("queued deployment state = %q, want queued", d.State)
	}
	dev := f.environment("shop", "dev")
	if dev.State != envStateReady {
		t.Errorf("dev state = %q, want ready (it has a current deployment)", dev.State)
	}
	if dev.LastErrorCode != "interrupted" {
		t.Errorf("dev last error = %q, want interrupted", dev.LastErrorCode)
	}
	prev := f.environment("shop2", "preview")
	if prev.State != envStateFailed {
		t.Errorf("preview state = %q, want failed (it has no current deployment)", prev.State)
	}
}
