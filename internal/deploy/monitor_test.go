package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The runtime monitoring tests reuse the fixture of the pipeline tests: a
// store in a temporary directory, a fake command runner and a fake health
// endpoint. No docker, no network beyond the loopback of the test server.

// seedMonitorEnv seeds an environment that is ready and published on the
// given port.
func (f *pipelineFixture) seedMonitorEnv(project, kind string, port int) store.Environment {
	f.t.Helper()
	env := f.seed(project, kind, envStateReady)
	env.Port = port
	env.WebService = "web"
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
	return env
}

// auditCount returns the number of audit rows with the given action.
func (f *pipelineFixture) auditCount(action string) int {
	f.t.Helper()
	rows, err := f.st.ListAudit(500)
	if err != nil {
		f.t.Fatalf("list audit: %v", err)
	}
	n := 0
	for _, r := range rows {
		if a, ok := r["action"].(string); ok && a == action {
			n++
		}
	}
	return n
}

// rollbackDeployment returns the rollback deployment of an environment.
func (f *pipelineFixture) rollbackDeployment(project, kind string) *store.Deployment {
	f.t.Helper()
	for _, d := range f.deployments(project, kind) {
		if d.Source == "rollback" {
			r := d
			return &r
		}
	}
	return nil
}

// A healthy environment stays untouched: no deployment, no audit entry and
// no change of the environment row.
func TestMonitorHealthyEnvironmentIsUntouched(t *testing.T) {
	f := setupPipeline(t)
	f.seedMonitorEnv("shop", "dev", f.health.port())

	f.mgr.MonitorOnce()

	if deps := f.deployments("shop", "dev"); len(deps) != 0 {
		t.Errorf("got %d deployment(s), want none", len(deps))
	}
	if n := f.auditCount("monitor.degraded"); n != 0 {
		t.Errorf("got %d audit rows, want none", n)
	}
	if n := f.auditCount("monitor.rollback"); n != 0 {
		t.Errorf("got %d audit rows, want none", n)
	}
	e := f.environment("shop", "dev")
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want %q", e.State, envStateReady)
	}
	if e.Port != f.health.port() {
		t.Errorf("environment port = %d, want %d", e.Port, f.health.port())
	}
	if e.LastErrorCode != "" {
		t.Errorf("last error code = %q, want none", e.LastErrorCode)
	}
	if e.LastErrorMessage != "" {
		t.Errorf("last error message = %q, want none", e.LastErrorMessage)
	}
	if probes := f.health.probeCount(); probes != 1 {
		t.Errorf("probes = %d, want 1", probes)
	}
}

// A broken environment raises the alarm when the threshold is reached. A dev
// environment is never rolled back automatically.
func TestMonitorBrokenDevAlarmsWithoutRollback(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 2
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(http.StatusInternalServerError)

	// The first failure is below the threshold: nothing happens.
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 0 {
		t.Errorf("got %d audit rows after the first pass, want none", n)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "" {
		t.Errorf("last error code = %q, want none", e.LastErrorCode)
	}

	// The second failure reaches the threshold: the alarm is raised.
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("got %d audit rows, want 1", n)
	}
	e = f.environment("shop", "dev")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error code = %q, want runtime_unhealthy", e.LastErrorCode)
	}
	if e.LastErrorMessage == "" {
		t.Error("last error message is empty")
	}
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want %q", e.State, envStateReady)
	}
	if rb := f.rollbackDeployment("shop", "dev"); rb != nil {
		t.Errorf("a rollback was started for a dev environment: %s", rb.ID)
	}
}

// A broken preview environment is rolled back to the last good state after
// the threshold is reached.
func TestMonitorBrokenPreviewRollsBack(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	env := f.seedMonitorEnv("shop", "preview", f.health.port())
	env.CurrentDeploymentID = "dep_current01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "preview", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	rb := f.rollbackDeployment("shop", "preview")
	if rb == nil {
		t.Fatal("no rollback deployment was created")
	}
	if rb.TriggeredBy != "monitor" {
		t.Errorf("triggered_by = %q, want monitor", rb.TriggeredBy)
	}
	if rb.SHA != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("rollback sha = %q, want the sha of the last good deployment", rb.SHA)
	}
	if rb.State != stateQueued && rb.State != stateRunning && rb.State != stateSucceeded &&
		rb.State != stateFailed && rb.State != stateCanceled && rb.State != stateSuperseded {
		t.Errorf("rollback state = %q, want a known state", rb.State)
	}
	f.waitTerminal(rb.ID)
	// The rollback pins the environment: otherwise the reconciler would
	// supersede the rollback and redeploy the desired (degraded) state.
	pinned := f.environment("shop", "preview")
	if pinned.PinnedSHA != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("pinned_sha = %q, want the sha of the last good deployment", pinned.PinnedSHA)
	}
	if pinned.DesiredSHA != f.runner.sha {
		t.Errorf("desired_sha = %q, want the desired sha %q", pinned.DesiredSHA, f.runner.sha)
	}
	if n := f.auditCount("monitor.rollback"); n != 1 {
		t.Errorf("got %d monitor.rollback audit rows, want 1", n)
	}
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Errorf("got %d monitor.degraded audit rows, want 1", n)
	}
}

// With the automatic rollback disabled the alarm is raised, but nothing is
// rolled back.
func TestMonitorBrokenPreviewWithoutAutoRollbackOnlyAlarms(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	f.mgr.cfg.MonitorAutoRollback = false
	env := f.seedMonitorEnv("shop", "preview", f.health.port())
	env.CurrentDeploymentID = "dep_current01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "preview", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("got %d audit rows, want 1", n)
	}
	e := f.environment("shop", "preview")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error code = %q, want runtime_unhealthy", e.LastErrorCode)
	}
	if rb := f.rollbackDeployment("shop", "preview"); rb != nil {
		t.Errorf("a rollback was started although the automatic rollback is off: %s", rb.ID)
	}
	if n := f.auditCount("monitor.rollback"); n != 0 {
		t.Errorf("got %d monitor.rollback audit rows, want none", n)
	}
}

// The last good deployment is the current one: a rollback would only restart
// the same broken state, so only the alarm is raised.
func TestMonitorDoesNotRollBackToTheCurrentDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	env := f.seedMonitorEnv("shop", "preview", f.health.port())
	env.CurrentDeploymentID = "dep_good01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "preview", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("got %d audit rows, want 1", n)
	}
	if rb := f.rollbackDeployment("shop", "preview"); rb != nil {
		t.Errorf("a rollback to the current deployment was started: %s", rb.ID)
	}
	if n := f.auditCount("monitor.rollback"); n != 0 {
		t.Errorf("got %d monitor.rollback audit rows, want none", n)
	}
}

// An environment with a running deployment is not probed: the pass must not
// race the deployment.
func TestMonitorSkipsEnvironmentWithRunningDeployment(t *testing.T) {
	f := setupPipeline(t)
	f.seedMonitorEnv("shop", "dev", f.health.port())
	dep := f.newDeployment("shop", "dev", "main", "agent")
	dep.State = stateRunning
	if err := f.st.UpdateDeployment(dep); err != nil {
		t.Fatalf("update deployment: %v", err)
	}

	f.mgr.MonitorOnce()

	if probes := f.health.probeCount(); probes != 0 {
		t.Errorf("probes = %d, want 0", probes)
	}
	if n := f.auditCount("monitor.degraded"); n != 0 {
		t.Errorf("got %d audit rows, want none", n)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "" {
		t.Errorf("last error code = %q, want none", e.LastErrorCode)
	}
}

// Environments that are not ready are not probed: creating, failed and
// destroyed environments.
func TestMonitorSkipsEnvironmentsThatAreNotReady(t *testing.T) {
	f := setupPipeline(t)
	// An environment that is still being created.
	creating := f.seed("shop", "dev", "creating")
	creating.Port = f.health.port()
	creating.WebService = "web"
	if err := f.st.UpdateEnvironment(creating); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	// An environment whose deployment failed.
	failed := f.seed("blog", "dev", envStateFailed)
	failed.Port = f.health.port()
	failed.WebService = "web"
	if err := f.st.UpdateEnvironment(failed); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	// A destroyed environment.
	destroyed := f.seed("news", "dev", "destroyed")
	destroyed.Port = f.health.port()
	destroyed.WebService = "web"
	destroyed.DestroyedAt = "2026-01-01T00:00:00Z"
	if err := f.st.UpdateEnvironment(destroyed); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	f.mgr.MonitorOnce()

	if probes := f.health.probeCount(); probes != 0 {
		t.Errorf("probes = %d, want 0", probes)
	}
	if n := f.auditCount("monitor.degraded"); n != 0 {
		t.Errorf("got %d audit rows, want none", n)
	}
}

// A healthy probe resets the failure counter: after an alarm two more
// failing passes are needed for the next alarm.
func TestMonitorResetsCounterAfterHealthyProbe(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 2
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("got %d audit rows, want 1", n)
	}

	// The application recovers: the counter is reset.
	f.health.setStatus(http.StatusOK)
	f.mgr.MonitorOnce()

	// Two more failing passes are needed for the next alarm.
	f.health.setStatus(http.StatusInternalServerError)
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Errorf("got %d audit rows, want 1 (the counter was not reset)", n)
	}
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 2 {
		t.Errorf("got %d audit rows, want 2", n)
	}
}

// The published port is refreshed before the probe: a container that was
// restarted publishes a new port.
func TestMonitorRefreshesPortBeforeProbe(t *testing.T) {
	f := setupPipeline(t)
	// The stored port is stale.
	f.seedMonitorEnv("shop", "dev", 12345)
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if len(c.args) > 0 && c.args[0] == "compose" {
			return "", nil, false
		}
		switch c.sub() {
		case "ps":
			return "abcdef123456\n", nil, true
		case "port":
			return fmt.Sprintf("8080/tcp -> 127.0.0.1:%d\n", f.health.port()), nil, true
		}
		return "", nil, false
	})

	f.mgr.MonitorOnce()

	e := f.environment("shop", "dev")
	if e.Port != f.health.port() {
		t.Errorf("environment port = %d, want %d (the published port)", e.Port, f.health.port())
	}
	if probes := f.health.probeCount(); probes != 1 {
		t.Errorf("probes = %d, want 1 (the probe must use the refreshed port)", probes)
	}
}

// The degradation event is sent to the configured webhook.
func TestMonitorSendsWebhook(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	var mu sync.Mutex
	var payloads []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decoding the webhook payload failed: %v", err)
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	f.mgr.cfg.MonitorWebhookURL = srv.URL
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 1 {
		t.Fatalf("got %d webhook requests, want 1", len(payloads))
	}
	p := payloads[0]
	if p["event"] != "env.degraded" {
		t.Errorf("event = %v, want env.degraded", p["event"])
	}
	if p["project"] != "shop" {
		t.Errorf("project = %v, want shop", p["project"])
	}
	if p["env"] != "dev" {
		t.Errorf("env = %v, want dev", p["env"])
	}
	if want := config.EnvURL("shop", "dev", f.cfg.Domain); p["url"] != want {
		t.Errorf("url = %v, want %v", p["url"], want)
	}
	if p["failures"] != float64(1) {
		t.Errorf("failures = %v, want 1", p["failures"])
	}
	if msg, ok := p["error"].(string); !ok || msg == "" {
		t.Errorf("error = %v, want a message", p["error"])
	}
	if ts, ok := p["ts"].(string); !ok || ts == "" {
		t.Errorf("ts = %v, want a timestamp", p["ts"])
	}
}

// A webhook that fails is logged and never stops the pass.
func TestMonitorSurvivesFailingWebhook(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	f.mgr.cfg.MonitorWebhookURL = srv.URL
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Errorf("got %d audit rows, want 1 (the pass must continue)", n)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error code = %q, want runtime_unhealthy", e.LastErrorCode)
	}
}

// Several ports that change in the same pass (a Docker restart restarts
// every stack at once) are all part of the single reload after the pass.
// Found live on test-03: a reload at the first change left the routes of
// the other environments stale until the next change or a restart.
func TestMonitorReloadsOnceAfterThePassWithAllPorts(t *testing.T) {
	f := setupPipeline(t)
	f.seedMonitorEnv("shop", "dev", 12345)
	f.seedMonitorEnv("blog", "dev", 12346)
	names := []string{"shop", "blog"}
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if len(c.args) > 0 && c.args[0] == "compose" {
			return "", nil, false
		}
		switch c.sub() {
		case "ps":
			for _, name := range names {
				if strings.Contains(strings.Join(c.args, " "), "project=aiploy-"+name+"-dev") {
					return strings.Repeat(map[string]string{"shop": "a", "blog": "b"}[name], 12) + "\n", nil, true
				}
			}
		case "port":
			return fmt.Sprintf("8080/tcp -> 127.0.0.1:%d\n", f.health.port()), nil, true
		}
		return "", nil, false
	})

	f.mgr.MonitorOnce()

	for _, name := range names {
		if e := f.environment(name, "dev"); e.Port != f.health.port() {
			t.Errorf("%s: stored port = %d, want %d", name, e.Port, f.health.port())
		}
	}
	// Without Caddy the reload persists the rendered configuration and
	// reports the unreachable admin socket; the file is what a restart
	// would load, so it must carry both corrected ports.
	data, err := os.ReadFile(f.mgr.cfg.CaddyConfigPath)
	if err != nil {
		t.Fatalf("persisted Caddyfile: %v", err)
	}
	if n := strings.Count(string(data), fmt.Sprintf("reverse_proxy 127.0.0.1:%d\n", f.health.port())); n != len(names) {
		t.Errorf("environment routes with the corrected port = %d, want %d:\n%s", n, len(names), data)
	}
}
