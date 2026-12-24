package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/store"
)

// The manifest tests: the health probe of the manifest is validated (spec
// 04 §"aiploy.yaml": the path starts with "/", the port is between 1 and
// 65535). A manifest that breaks the rules is refused with invalid_manifest
// — before the probe of the pipeline builds a URL that cannot be built
// (the request was nil and the deployment goroutine crashed the daemon).

// writeManifest writes an aiploy.yaml into a fresh directory and returns
// the directory (the checkout of the fake repository).
func writeManifest(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aiploy.yaml"), []byte(content), 0o600); err != nil {
		t.Fatalf("write aiploy.yaml: %v", err)
	}
	return dir
}

// readManifest reads a manifest and returns the error of the reader (an
// empty string means: the manifest was accepted).
func readManifest(t *testing.T, content string) (Manifest, string) {
	t.Helper()
	mf, err := (&Manager{}).loadManifest(writeManifest(t, content))
	if err != nil {
		return mf, err.Error()
	}
	return mf, ""
}

// A health path without a leading slash is refused: the probe URL of the
// pipeline ("http://127.0.0.1:<port><path>") cannot be built with it.
func TestManifestHealthPathWithoutLeadingSlashIsRefused(t *testing.T) {
	_, msg := readManifest(t, "version: 1\nservice: web\nport: 8080\nhealth:\n  path: healthz\n")
	if !strings.Contains(msg, "invalid_manifest") {
		t.Fatalf("error = %q, want it to name invalid_manifest", msg)
	}
	if !strings.Contains(msg, "healthz") {
		t.Errorf("error = %q, want it to name the offending path", msg)
	}
}

// A health port outside 1..65535 is refused.
func TestManifestHealthPortOutOfRangeIsRefused(t *testing.T) {
	_, msg := readManifest(t, "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  port: 70000\n")
	if !strings.Contains(msg, "invalid_manifest") {
		t.Fatalf("error = %q, want it to name invalid_manifest", msg)
	}
	if !strings.Contains(msg, "70000") {
		t.Errorf("error = %q, want it to name the offending port", msg)
	}
}

// A health port of 0 falls back to 80 and is accepted.
func TestManifestHealthPortZeroFallsBackTo80(t *testing.T) {
	mf, msg := readManifest(t, "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  port: 0\n")
	if msg != "" {
		t.Fatalf("the manifest was refused: %s", msg)
	}
	if mf.Health.Port != 80 {
		t.Errorf("health.port = %d, want 80", mf.Health.Port)
	}
}

// The port of the manifest (the port of the web service) is validated as
// well: 0 falls back to 80, a port outside 1..65535 is refused.
func TestManifestPortRangeIsValidated(t *testing.T) {
	mf, msg := readManifest(t, "version: 1\nservice: web\nport: 0\nhealth:\n  path: /healthz\n")
	if msg != "" {
		t.Fatalf("the manifest was refused: %s", msg)
	}
	if mf.Port != 80 {
		t.Errorf("port = %d, want 80", mf.Port)
	}
	_, msg = readManifest(t, "version: 1\nservice: web\nport: 70000\nhealth:\n  path: /healthz\n")
	if !strings.Contains(msg, "invalid_manifest") {
		t.Fatalf("error = %q, want it to name invalid_manifest", msg)
	}
}

// A manifest with a valid health probe is accepted.
func TestManifestWithValidHealthProbeIsAccepted(t *testing.T) {
	mf, msg := readManifest(t, "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  port: 8080\n  retries: 3\n")
	if msg != "" {
		t.Fatalf("the manifest was refused: %s", msg)
	}
	if mf.Health.Path != "/healthz" {
		t.Errorf("health.path = %q, want /healthz", mf.Health.Path)
	}
	if mf.Health.Port != 8080 {
		t.Errorf("health.port = %d, want 8080", mf.Health.Port)
	}
	if mf.Port != 8080 {
		t.Errorf("port = %d, want 8080", mf.Port)
	}
}

// An empty health path falls back to "/" and is accepted.
func TestManifestEmptyHealthPathFallsBackToRoot(t *testing.T) {
	mf, msg := readManifest(t, "version: 1\nservice: web\nport: 8080\nhealth:\n  interval: 5s\n")
	if msg != "" {
		t.Fatalf("the manifest was refused: %s", msg)
	}
	if mf.Health.Path != "/" {
		t.Errorf("health.path = %q, want /", mf.Health.Path)
	}
}

// A deployment with a manifest whose health path is broken fails with
// invalid_manifest — it does not panic and it does not take the daemon
// down.
func TestDeploymentWithBrokenHealthPathFailsWithoutPanic(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	broken := "version: 1\nservice: web\nport: 8080\nhealth:\n  path: healthz\n"
	if err := os.WriteFile(filepath.Join(repoDir, "aiploy.yaml"), []byte(broken), 0o600); err != nil {
		t.Fatalf("write aiploy.yaml: %v", err)
	}
	dep := f.newDeployment("shop", "dev", "main", "agent")

	// The deployment runs in the goroutine of the daemon: a panic in it
	// would kill the whole process. The test reaching the next line
	// proves that the daemon is still alive.
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.ErrorCode != "invalid_manifest" {
		t.Errorf("error code = %q, want invalid_manifest", d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "invalid_manifest") {
		t.Errorf("error message = %q, want it to name invalid_manifest", d.ErrorMessage)
	}
	env := f.environment("shop", "dev")
	if env.State != "failed" {
		t.Errorf("environment state = %q, want failed", env.State)
	}
}

// A deployment with a health port outside the valid range fails with
// invalid_manifest as well.
func TestDeploymentWithBrokenHealthPortFailsWithoutPanic(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	broken := "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  port: 70000\n"
	if err := os.WriteFile(filepath.Join(repoDir, "aiploy.yaml"), []byte(broken), 0o600); err != nil {
		t.Fatalf("write aiploy.yaml: %v", err)
	}
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if d.ErrorCode != "invalid_manifest" {
		t.Errorf("error code = %q, want invalid_manifest", d.ErrorCode)
	}
}

// The health check itself does not crash when the probe URL cannot be
// built: the attempt fails and the loop goes on with its retries.
//
// The probe of the pipeline is built from the port and the path of the
// manifest; the manifest is validated now, but the check of the request
// stays (defense in depth: a probe URL that cannot be built must never
// panic the deployment goroutine).
func TestHealthCheckWithBrokenProbeURLDoesNotPanic(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	dep := f.newDeployment("shop", "dev", "main", "agent")

	res := f.mgr.healthCheck(context.Background(), &dep, store.Environment{}, false, &bgContext{}, healthParams{
		port:     8080,
		host:     "shop.test.local",
		path:     "healthz",
		interval: 5 * time.Millisecond,
		timeout:  100 * time.Millisecond,
		retries:  1,
	})

	if res.healthy {
		t.Error("the health check reported a probe URL that cannot be built as healthy")
	}
	if res.attempts == 0 {
		t.Error("the health check made no attempt")
	}
	if !strings.Contains(res.lastErr, "invalid health probe URL") {
		t.Errorf("last error = %q, want it to name the invalid probe URL", res.lastErr)
	}
}
