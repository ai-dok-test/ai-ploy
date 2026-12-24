package deploy

import (
	"context"
	"strings"
	"sync"
	"testing"

	"aiploy/internal/config"
)

// The panic barrier of the background loops: a panic of a pass is logged
// and the loop continues — the daemon stays alive.

func TestGuardLoopRecoversPanic(t *testing.T) {
	reached := false
	logs := captureLog(t, func() {
		guardLoop("test loop", func() { panic("boom in the loop") })
		// The barrier returns: the caller continues.
		reached = true
	})
	if !reached {
		t.Error("the caller of the barrier did not continue after the panic")
	}
	if !strings.Contains(logs, "test loop: panic in the background loop: boom in the loop") {
		t.Errorf("the journal does not contain the panic:\n%s", logs)
	}
	// The stack of the panic is logged with it.
	if !strings.Contains(logs, "guardLoop") || !strings.Contains(logs, "goroutine") {
		t.Errorf("the journal does not contain the stack of the panic:\n%s", logs)
	}
}

// The guard swallows the panic: the code after the panic in the guarded
// function does not run, the caller of the guard does.
func TestGuardLoopStopsTheGuardedFunctionOnly(t *testing.T) {
	after := false
	captureLog(t, func() {
		guardLoop("test loop", func() {
			defer func() { after = true }()
			panic("boom")
		})
	})
	if !after {
		t.Error("the deferred function of the guarded function did not run")
	}
}

// A panic in a pass of a background loop does not stop the loop: the next
// iteration runs.
func TestPortRefreshLoopSurvivesPanic(t *testing.T) {
	f, _, clock := setupLive(t, config.Defaults())
	env := f.seed("shop", "dev", "ready")
	env.WebService = "web"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	// The command runner panics in the first pass of the port refresh.
	var once sync.Once
	panicked := false
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "docker" && len(c.args) > 0 && c.args[0] == "ps" {
			once.Do(func() {
				panicked = true
				panic("boom in the port refresh")
			})
		}
		return "", nil, false
	})

	logs := captureLog(t, func() {
		go f.mgr.runPortRefreshLoop()
		clock.waitsAtLeast(t, 1)
		clock.wait()
		// The loop registered the next wait: it continued after the panic.
		clock.waitsAtLeast(t, 2)
	})
	if !panicked {
		t.Fatal("the pass did not panic")
	}
	if !strings.Contains(logs, "port refresh: panic in the background loop: boom in the port refresh") {
		t.Errorf("the journal does not contain the panic:\n%s", logs)
	}
}

// A panic in the reconciliation of one environment does not stop the
// reconciliation of the other environments.
func TestReconcileAllContinuesAfterPanic(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "preview", "ready")
	f.seed("blog", "preview", "ready")

	// The git command of the checkout of "shop" panics.
	var once sync.Once
	panicked := false
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "git" && strings.Contains(c.dir, "/shop/") {
			once.Do(func() {
				panicked = true
				panic("boom in the reconciliation of shop")
			})
		}
		return "", nil, false
	})

	logs := captureLog(t, func() {
		f.mgr.ReconcileAll()
	})
	if !panicked {
		t.Fatal("the reconciliation of shop did not panic")
	}
	if !strings.Contains(logs, "reconcile shop/preview: panic in the background loop: boom in the reconciliation of shop") {
		t.Errorf("the journal does not contain the panic:\n%s", logs)
	}
	// The other environment was reconciled anyway.
	blog, err := f.st.ListDeployments("blog", "preview", "", 50)
	if err != nil {
		t.Fatalf("list deployments: %v", err)
	}
	var blogDeps int
	for _, d := range blog {
		if d.Source == "reconciler" {
			blogDeps++
		}
	}
	if blogDeps != 1 {
		t.Errorf("deployments of blog = %d, want 1 (the other environments are reconciled anyway)", blogDeps)
	}
	// The environment of the panic was not touched.
	shop, err := f.st.ListDeployments("shop", "preview", "", 50)
	if err != nil {
		t.Fatalf("list deployments: %v", err)
	}
	for _, d := range shop {
		if d.Source == "reconciler" {
			t.Errorf("the panicked environment got a deployment: %s", d.ID)
		}
	}
}

// A panic in the probe of one environment does not stop the pass of the
// monitor: the other environments are probed.
func TestMonitorOnceContinuesAfterPanic(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "dev", "ready")
	env.WebService = "web"
	env.Port = f.health.port()
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	// The command runner panics in the port refresh of the environment.
	var once sync.Once
	panicked := false
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "docker" && len(c.args) > 0 && c.args[0] == "ps" {
			once.Do(func() {
				panicked = true
				panic("boom in the monitor")
			})
		}
		return "", nil, false
	})

	logs := captureLog(t, func() {
		f.mgr.MonitorOnce()
	})
	if !panicked {
		t.Fatal("the probe of the environment did not panic")
	}
	if !strings.Contains(logs, "monitor shop/dev: panic in the background loop: boom in the monitor") {
		t.Errorf("the journal does not contain the panic:\n%s", logs)
	}
}
