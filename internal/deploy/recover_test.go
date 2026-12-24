package deploy

import (
	"context"
	"log"
	"strings"
	"testing"
)

// The panic tests: a panic inside the deployment pipeline must never
// reach the process — a panic in the deployment goroutine kills the whole
// daemon (the API, the reconciler, the monitor, the quota and the egress
// reconciliation with it). The recover at the boundary of the deployment
// (RunDeployment) turns the panic into a failed deployment.
//
// The seam is the command runner of exec.go: the fake runner of the
// pipeline tests panics in its hook. It is the smallest possible seam —
// no production code exists only for this test.

// captureLogOutput redirects the log output of the daemon into a buffer
// for the duration of the test (the buffer is the syncBuffer of
// liveconfig_test.go: the background loops of the daemon log into it
// while the test runs).
func captureLogOutput(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	old := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return buf
}

// A panic inside the pipeline ends the deployment with the failure path of
// the pipeline: the deployment is failed, the environment goes to the
// failed state and the panic is logged with its stack.
func TestPanicInPipelineFailsTheDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	logs := captureLogOutput(t)
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		panic("the pipeline panics")
	})
	dep := f.newDeployment("shop", "dev", "main", "agent")

	// The deployment runs in the goroutine of the daemon. Without the
	// recover of RunDeployment the panic would kill the test process
	// here; the test reaching the next line proves that it did not.
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.ErrorCode != "internal" {
		t.Errorf("error code = %q, want internal", d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "panicked") {
		t.Errorf("error message = %q, want it to name the panic", d.ErrorMessage)
	}
	if !strings.Contains(d.ErrorMessage, "the pipeline panics") {
		t.Errorf("error message = %q, want it to carry the panic", d.ErrorMessage)
	}
	// The details carry the stack of the panic.
	if !strings.Contains(d.ErrorDetails, "goroutine") {
		t.Errorf("the error details carry no stack: %q", d.ErrorDetails)
	}
	env := f.environment("shop", "dev")
	if env.State != "failed" {
		t.Errorf("environment state = %q, want failed", env.State)
	}
	if env.LastErrorCode != "internal" {
		t.Errorf("the last error code of the environment = %q, want internal", env.LastErrorCode)
	}
	if !strings.Contains(logs.String(), "panic in the deployment pipeline") {
		t.Errorf("the panic was not logged:\n%s", logs.String())
	}
}

// The daemon survives the panic: the manager still works and the next
// deployment runs normally.
func TestDaemonSurvivesAPanicInADeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		panic("the pipeline panics")
	})
	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)
	if d := f.deployment(dep.ID); d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}

	// The runner answers normally again.
	f.runner.setHook(nil)
	dep2 := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep2.ID)

	d2 := f.deployment(dep2.ID)
	if d2.State != stateSucceeded {
		t.Fatalf("state of the second deployment = %q, want succeeded (error: %s / %s)", d2.State, d2.ErrorCode, d2.ErrorMessage)
	}
}
