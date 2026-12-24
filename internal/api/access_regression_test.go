package api

// Regression: the access password of an environment must never be wiped by
// a writer that works with an older snapshot of the row.
//
// The bug: the create of a preview/beta environment stored the password
// with a full-row write, and the reconciler — which reads the environment,
// fetches the repository (a network operation) and writes its snapshot back
// — wrote the (still empty) hash of its snapshot into the row. The mode
// stayed "token", the proxy rendered the route WITHOUT a basic_auth block
// (a route with a mode "token" and an empty hash has no password), and the
// environment was reachable without the password the API had answered with.

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"aiploy/internal/store"
)

// readCaddyfile reads the rendered proxy configuration.
func readCaddyfile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the rendered Caddyfile %s: %v", path, err)
	}
	return string(data)
}

// waitEnvIdle waits until no deployment of the environment is queued or
// running any more: the pipeline writes the environment in the background.
func waitEnvIdle(t *testing.T, st *store.Store, project, kind string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		busy := false
		for _, d := range mustDeployments(t, st, project, kind) {
			if d.State == "queued" || d.State == "running" {
				busy = true
			}
		}
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the deployments of %s/%s did not settle", project, kind)
}

// TestAccessPasswordSurvivesTheReconciler is the regression test of the
// lost update: the password of a preview environment survives the
// reconciler and the route of the environment keeps its basic_auth.
func TestAccessPasswordSurvivesTheReconciler(t *testing.T) {
	e := setup(t)
	repo, _ := initTagRepo(t)
	if code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": repo}); code != 201 {
		t.Fatalf("create project code=%d m=%v", code, m)
	}
	// The preview environment with a password (the API generates one).
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/preview", e.agent, map[string]any{"access_mode": "token"})
	if code != 201 {
		t.Fatalf("create preview code=%d m=%v, want 201", code, m)
	}
	pw, _ := m["access_password"].(string)
	if pw == "" {
		t.Fatal("the answer has no generated access password")
	}
	envObj, _ := m["environment"].(map[string]any)
	access, _ := envObj["access"].(map[string]any)
	if access["mode"] != "token" {
		t.Fatalf("access = %v, want the mode token", envObj["access"])
	}
	env, ok := e.st.EnvironmentByKind("shop", "preview")
	if !ok {
		t.Fatal("the environment is missing")
	}
	if env.AccessHash == "" {
		t.Fatal("the password was not stored")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(env.AccessHash), []byte(pw)); err != nil {
		t.Fatalf("the stored hash does not match the answered password: %v", err)
	}

	// The reconciler: it reads the environment, fetches the repository and
	// writes its snapshot of the row back. The pass is run explicitly, so
	// the test does not depend on the timing of the background pass.
	depID, _, err := e.api.mgr.ReconcileEnv("shop", "preview")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if depID != "" {
		waitForTerminal(t, e.st, depID)
	}
	waitEnvIdle(t, e.st, "shop", "preview")

	// The password is still there.
	env, ok = e.st.EnvironmentByKind("shop", "preview")
	if !ok {
		t.Fatal("the environment is missing")
	}
	if env.AccessHash == "" {
		t.Fatal("the reconciler wiped the access password of the environment")
	}
	if env.AccessMode != "token" {
		t.Fatalf("access mode = %q, want token", env.AccessMode)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(env.AccessHash), []byte(pw)); err != nil {
		t.Fatalf("the stored hash does not match the answered password any more: %v", err)
	}

	// The scenario of the bug, step by step: the reconciler reads the
	// environment (its snapshot is older than the password), the API stores
	// the password, the reconciler writes its snapshot back. The password
	// must survive.
	snapshot, _ := e.st.EnvironmentByKind("shop", "preview")
	if err := e.st.SetEnvironmentAccess(snapshot.ID, "token", "$2a$10$later-password"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetEnvironmentDesired(snapshot.ID, snapshot.DesiredRef, snapshot.DesiredSHA, snapshot.PinnedSHA); err != nil {
		t.Fatal(err)
	}
	env, _ = e.st.EnvironmentByKind("shop", "preview")
	if env.AccessHash != "$2a$10$later-password" {
		t.Fatalf("access hash = %q, want the password that was stored after the snapshot", env.AccessHash)
	}

	// The same for the stale snapshot of a writer that writes its row back
	// (the write the reconciler used to do): the access data of the
	// snapshot must not win.
	stale, _ := e.st.EnvironmentByKind("shop", "preview")
	stale.AccessHash = ""
	if err := e.st.UpdateEnvironment(stale); err != nil {
		t.Fatal(err)
	}
	env, _ = e.st.EnvironmentByKind("shop", "preview")
	if env.AccessHash == "" {
		t.Fatal("the stale snapshot wiped the access password of the environment")
	}
	if env.AccessMode != "token" {
		t.Fatalf("access mode = %q, want token", env.AccessMode)
	}

	// The route of the environment carries the password: the rendered
	// configuration has a basic_auth block with the hash.
	caddyfile := ""
	for i := 0; i < 5; i++ {
		env, _ = e.st.EnvironmentByKind("shop", "preview")
		if _, err := e.st.SetEnvironmentPort(env.ID, 8081); err != nil {
			t.Fatal(err)
		}
		env, _ = e.st.EnvironmentByKind("shop", "preview")
		e.api.reloadProxyAfterAccessChange(env)
		caddyfile = readCaddyfile(t, e.api.Cfg().CaddyConfigPath)
		if strings.Contains(caddyfile, "basic_auth") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(caddyfile, "basic_auth") {
		t.Fatalf("the rendered route of the environment has no basic_auth:\n%s", caddyfile)
	}
	if !strings.Contains(caddyfile, env.AccessHash) {
		t.Fatalf("the rendered route does not carry the hash of the environment:\n%s", caddyfile)
	}
}

// TestReconcilerWriteKeepsThePipelineColumns: the write of the reconciler
// must not revert what the deployment pipeline wrote in the meantime (the
// state, the current deployment, the blue-green slot, the port).
func TestReconcilerWriteKeepsThePipelineColumns(t *testing.T) {
	e := setup(t)
	repo, _ := initTagRepo(t)
	if code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": repo}); code != 201 {
		t.Fatalf("create project code=%d m=%v", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/projects/shop/environments/preview", e.agent, map[string]any{"access_mode": "token"}); code != 201 {
		t.Fatalf("create preview code=%d m=%v, want 201", code, m)
	}
	depID, _, err := e.api.mgr.ReconcileEnv("shop", "preview")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if depID != "" {
		waitForTerminal(t, e.st, depID)
	}
	waitEnvIdle(t, e.st, "shop", "preview")

	// The snapshot of the reconciler: it read the environment before the
	// git fetch.
	snapshot, _ := e.st.EnvironmentByKind("shop", "preview")

	// The pipeline switches the environment to the other slot while the
	// reconciler fetches.
	if _, err := e.st.SetEnvironmentPortAndSlot(snapshot.ID, 9099, "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetEnvironmentPort(snapshot.ID, 9099); err != nil {
		t.Fatal(err)
	}
	cur, _ := e.st.EnvironmentByKind("shop", "preview")
	cur.State = "ready"
	cur.ActiveSlot = "b"
	cur.Port = 9099
	cur.CurrentDeploymentID = "dep_switched01"
	if err := e.st.UpdateEnvironment(cur); err != nil {
		t.Fatal(err)
	}

	// The reconciler writes its desired state back.
	if err := e.st.SetEnvironmentDesired(snapshot.ID, snapshot.DesiredRef, snapshot.DesiredSHA, snapshot.PinnedSHA); err != nil {
		t.Fatal(err)
	}
	got, _ := e.st.EnvironmentByKind("shop", "preview")
	if got.State != "ready" {
		t.Errorf("state = %q, want ready (the reconciler must not revert it)", got.State)
	}
	if got.ActiveSlot != "b" {
		t.Errorf("active_slot = %q, want b (the reconciler must not revert it)", got.ActiveSlot)
	}
	if got.Port != 9099 {
		t.Errorf("port = %d, want 9099 (the reconciler must not revert it)", got.Port)
	}
	if got.CurrentDeploymentID != "dep_switched01" {
		t.Errorf("current_deployment_id = %q, want dep_switched01 (the reconciler must not revert it)", got.CurrentDeploymentID)
	}
	if got.AccessHash == "" || got.AccessMode != "token" {
		t.Errorf("access = %q/%q, want token with the hash", got.AccessMode, got.AccessHash)
	}
}
