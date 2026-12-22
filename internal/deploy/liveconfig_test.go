package deploy

import (
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/egress"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

// Live configuration tests (phase D): every runtime key is effective in
// the next pass. The loops run with a fake clock (the injectable wait), so
// the tests drive pass by pass deterministically.

// stepClock records the waits of the loops and lets the test wake them.
type stepClock struct {
	mu    sync.Mutex
	waits []time.Duration
	chans []chan time.Time
}

func (c *stepClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time)
	c.waits = append(c.waits, d)
	c.chans = append(c.chans, ch)
	return ch
}

// waitsAtLeast waits until the loops registered n waits.
func (c *stepClock) waitsAtLeast(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := len(c.waits)
		c.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("the loops registered only %d wait(s), want %d", len(c.waits), n)
}

// wait wakes the current wait of the loops (the last one registered).
func (c *stepClock) wait() {
	c.mu.Lock()
	ch := c.chans[len(c.chans)-1]
	c.mu.Unlock()
	ch <- time.Now()
}

// lastWait returns the most recent duration a loop waited for.
func (c *stepClock) lastWait() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waits[len(c.waits)-1]
}

// captureLog captures the package log for the duration of fn (the live
// check looks for the interval lines in the journal).
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf syncBuffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	fn()
	return buf.String()
}

type syncBuffer struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

// setupLive extends the pipeline fixture with a settings manager and the
// fake clock. The file layer carries the given cfg (the installer's
// config); the environment is empty.
func setupLive(t *testing.T, fileCfg config.Config) (*pipelineFixture, *settings.Manager, *stepClock) {
	t.Helper()
	f := setupPipeline(t)
	set, err := settings.New(config.File{Config: fileCfg, Present: map[string]bool{}}, f.st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f.mgr.UseSettings(set)
	clock := &stepClock{}
	f.mgr.after = clock.after
	return f, set, clock
}

// The monitor reads monitor_interval_sec per iteration: a change is
// effective in the next pass and is logged once.
func TestLiveMonitorIntervalChange(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.Domain = "test.local"
	fileCfg.MonitorIntervalSec = 3600
	f, set, clock := setupLive(t, fileCfg)

	logs := captureLog(t, func() {
		f.mgr.StartMonitor()
		clock.waitsAtLeast(t, 1)
		if got := clock.lastWait(); got != 3600*time.Second {
			t.Errorf("first wait = %v, want 3600s", got)
		}
		// The change takes effect in the next pass.
		if _, _, err := set.Set(map[string]string{"monitor_interval_sec": "5"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		clock.wait()
		clock.waitsAtLeast(t, 2)
	})
	if got := clock.lastWait(); got != 5*time.Second {
		t.Errorf("second wait = %v, want 5s (the setting wins)", got)
	}
	if !strings.Contains(logs, "monitor: interval now 5s") {
		t.Errorf("the journal does not contain the interval line: %s", logs)
	}
}

// The threshold and the webhook are read from the snapshot per pass: a
// changed threshold alarms on the next pass, the event goes to the new
// webhook.
func TestLiveMonitorThresholdAndWebhookNextPass(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After // MonitorOnce is called directly, no loop needed
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(500)

	// Default threshold 3: one failing pass does not alarm.
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 0 {
		t.Fatalf("alarm before the change: %d row(s)", n)
	}

	var mu sync.Mutex
	payloads := 0
	srv := newWebhookServer(t, func() { mu.Lock(); payloads++; mu.Unlock() })
	if _, _, err := set.Set(map[string]string{
		"monitor_fail_threshold": "1",
		"monitor_webhook_url":    srv,
	}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	f.mgr.MonitorOnce()

	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Errorf("audit rows = %d, want 1 (the new threshold is effective)", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if payloads != 1 {
		t.Errorf("webhook calls = %d, want 1 (the new webhook is effective)", payloads)
	}
}

// The automatic rollback switch is read from the snapshot per pass.
func TestLiveMonitorAutoRollbackNextPass(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After
	env := f.seedMonitorEnv("shop", "preview", f.health.port())
	env.CurrentDeploymentID = "dep_current01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "preview", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.health.setStatus(500)

	// First alarm with the default configuration (threshold 3): the
	// rollback starts after three failing passes.
	f.health.setStatus(500)
	f.mgr.MonitorOnce()
	f.mgr.MonitorOnce()
	f.mgr.MonitorOnce()
	rb := f.rollbackDeployment("shop", "preview")
	if rb == nil {
		t.Fatal("no rollback with the default configuration")
	}
	// The rollback runs against a healthy stack (the degraded application
	// recovered): it succeeds and the environment is ready again. Without
	// this the failed rollback would leave the environment "failed" and
	// the monitor would skip it.
	f.health.setStatus(200)
	f.waitTerminal(rb.ID)
	// The pipeline goroutine releases the environment lock after the row
	// went terminal; give it a moment so the next passes can probe.
	time.Sleep(100 * time.Millisecond)
	if e := f.environment("shop", "preview"); e.State != envStateReady {
		t.Fatalf("environment state = %q after the rollback, want ready", e.State)
	}

	// The switch goes off: the application degrades again and the next
	// alarm (three failing passes, the counter was reset) rolls nothing
	// back.
	if _, _, err := set.Set(map[string]string{"monitor_auto_rollback": "false"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	f.health.setStatus(500)
	f.mgr.MonitorOnce()
	f.mgr.MonitorOnce()
	f.mgr.MonitorOnce()
	before := f.auditCount("monitor.rollback")
	if n := f.auditCount("monitor.degraded"); n < 2 {
		t.Errorf("audit rows = %d, want a second alarm", n)
	}
	rollbackDeployments := 0
	for _, d := range f.deployments("shop", "preview") {
		if d.Source == "rollback" {
			rollbackDeployments++
		}
	}
	if rollbackDeployments != 1 {
		t.Errorf("%d rollback deployment(s), want 1 (no second rollback)", rollbackDeployments)
	}
	if before != 1 {
		t.Errorf("monitor.rollback rows = %d, want 1", before)
	}
}

// A pass that started before a change still uses its snapshot: the change
// happens during the pass (the health endpoint triggers it) and the pass
// still applies the old threshold.
func TestLiveMonitorPassUsesSnapshotOnce(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After
	f.seedMonitorEnv("shop", "dev", f.health.port())
	f.health.setStatus(500)

	// The pass reads the snapshot once at its start; the hook changes the
	// threshold while the pass is probing.
	var once sync.Once
	f.health.setHook(func() {
		once.Do(func() {
			if _, _, err := set.Set(map[string]string{"monitor_fail_threshold": "3"}); err != nil {
				t.Errorf("Set during the pass: %v", err)
			}
		})
	})
	// The pass started with threshold 1 (set below via the snapshot of the
	// file layer? No — the default is 3; the test sets 1 first).
	if _, _, err := set.Set(map[string]string{"monitor_fail_threshold": "1"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("audit rows = %d, want 1 (the pass kept its snapshot)", n)
	}
	// The next pass uses the new threshold: one failure does not alarm.
	f.health.setHook(nil)
	f.mgr.MonitorOnce()
	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Errorf("audit rows = %d, want still 1 (the new threshold is effective now)", n)
	}
}

// The quota loop reads volume_check_interval_sec per iteration.
func TestLiveQuotaIntervalChange(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.Domain = "test.local"
	fileCfg.VolumeCheckIntervalSec = 3600
	f, set, clock := setupLive(t, fileCfg)

	logs := captureLog(t, func() {
		go f.mgr.runQuotaLoop()
		clock.waitsAtLeast(t, 1)
		if got := clock.lastWait(); got != 3600*time.Second {
			t.Errorf("first wait = %v, want 3600s", got)
		}
		if _, _, err := set.Set(map[string]string{"volume_check_interval_sec": "45"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		clock.wait()
		clock.waitsAtLeast(t, 2)
	})
	if got := clock.lastWait(); got != 45*time.Second {
		t.Errorf("second wait = %v, want 45s", got)
	}
	if !strings.Contains(logs, "volume quotas: interval now 45s") {
		t.Errorf("the journal does not contain the interval line: %s", logs)
	}
}

// volume_default_quota is effective in the next quota pass: an environment
// that was fine under "unlimited" is over its quota after the change.
func TestLiveVolumeDefaultQuotaNextPass(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After
	f.seedWithCurrentDeployment("shop", "dev")
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	if n, err := f.mgr.QuotaOnce(); err != nil || n != 0 {
		t.Fatalf("pass without a quota: n=%d err=%v", n, err)
	}
	if _, _, err := set.Set(map[string]string{"volume_default_quota": "1G"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	n, err := f.mgr.QuotaOnce()
	if err != nil || n != 1 {
		t.Fatalf("pass with the new quota: n=%d err=%v, want 1", n, err)
	}
	if e := f.environment("shop", "dev"); e.LastErrorCode != volumeQuotaErrorCode {
		t.Errorf("last error = %q, want volume_quota_exceeded", e.LastErrorCode)
	}
}

// volume_quota_action is effective in the next pass: after the alarm
// recovered and exceeded again, the stop action stops the stack.
func TestLiveVolumeQuotaActionNextPass(t *testing.T) {
	resetQuotaStopState()
	defer resetQuotaStopState()
	fileCfg := config.Defaults()
	fileCfg.VolumeDefaultQuota = "1G"
	f, set, _ := setupLive(t, fileCfg)
	f.mgr.after = time.After
	f.seedWithCurrentDeployment("shop", "dev")
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	// First exceed: block (the default), nothing is stopped.
	if n, err := f.mgr.QuotaOnce(); err != nil || n != 1 {
		t.Fatalf("first pass: n=%d err=%v", n, err)
	}
	if calls := f.stopCalls(); len(calls) != 0 {
		t.Fatalf("stop calls with action block: %v", calls)
	}
	// Recover, then switch the action to stop.
	if _, _, err := set.Set(map[string]string{"volume_default_quota": "10G"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if n, err := f.mgr.QuotaOnce(); err != nil || n != 0 {
		t.Fatalf("recovery pass: n=%d err=%v", n, err)
	}
	if _, _, err := set.Set(map[string]string{"volume_quota_action": "stop", "volume_default_quota": "1G"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	quotaStopContainers["aiploy-shop-dev"] = []string{"abc123456789"}
	if n, err := f.mgr.QuotaOnce(); err != nil || n != 1 {
		t.Fatalf("pass with the stop action: n=%d err=%v", n, err)
	}
	calls := f.stopCalls()
	if len(calls) == 0 {
		t.Fatal("no stack was stopped (volume_quota_action is not effective)")
	}
	if !strings.Contains(strings.Join(calls[0], " "), "abc123456789") {
		t.Errorf("stop call = %v", calls[0])
	}
}

// egress_allow_private is effective in the next egress pass: a protected
// CIDR is refused without the opt-in and accepted with it.
func TestLiveEgressAllowPrivateNextPass(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After
	manifest := `version: 1
service: web
port: 8080
egress:
  allow:
    - "10.0.0.0/8"
`
	f.seedEgress("shop", "dev", f.runner.sha)
	f.installQuotaHook(manifest, nil)

	// Without the opt-in the protected entry removes the rules.
	rules, state := f.mgr.egressRules(f.mgr.Cfg(), mustEgressEnv(t, f, "shop"), "")
	if state != egressRulesProtected {
		t.Fatalf("state = %v, want egressRulesProtected (opt-in off)", state)
	}
	if _, _, err := set.Set(map[string]string{"egress_allow_private": "true"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	rules, state = f.mgr.egressRules(f.mgr.Cfg(), mustEgressEnv(t, f, "shop"), "")
	if state != egressRulesKnown || len(rules) != 1 || rules[0].CIDR != "10.0.0.0/8" {
		t.Fatalf("state = %v rules = %v, want the parsed rule (opt-in on)", state, rules)
	}
	if rules[0].Kind != egress.KindCIDR {
		t.Errorf("rule kind = %v, want cidr", rules[0].Kind)
	}
}

// github_api_url is read per call: the next credential call uses the new
// API URL.
func TestLiveGitHubURLNextCall(t *testing.T) {
	fileCfg := config.Defaults()
	mockA := newMockGitHubAPI(t, "ghs_token_a")
	fileCfg.GitHubAPIURL = mockA.URL
	f, set, _ := setupLive(t, fileCfg)

	if err := f.st.CreateProject(store.Project{
		Name: "shop", RepoURL: "https://github.com/org/repo.git", DefaultBranch: "main",
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	if err := f.st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatalf("SetGitHubApp: %v", err)
	}
	if err := f.st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatalf("SetGitHubInstallation: %v", err)
	}

	mockB := newMockGitHubAPI(t, "ghs_token_b")
	if _, _, err := set.Set(map[string]string{"github_api_url": mockB.URL}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	env := f.mgr.gitAuthEnv("shop", "https://github.com/org/repo.git")
	if len(env) == 0 {
		t.Fatal("no credential variables were returned")
	}
	m := envMap(env)
	if m["GIT_CONFIG_COUNT"] != "1" || !strings.Contains(credentialToken(t, m), "ghs_token_b") {
		t.Fatalf("credentials = %v, want the token of the new API URL", m)
	}
	if mockB.exchangeCount() != 1 {
		t.Errorf("mock B exchanges = %d, want 1", mockB.exchangeCount())
	}
	if mockA.exchangeCount() != 0 {
		t.Errorf("mock A exchanges = %d, want 0", mockA.exchangeCount())
	}
}

// The reconciler reads reconcile_interval_sec per iteration when a manager
// is attached.
func TestLiveReconcileIntervalChange(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.Domain = "test.local"
	fileCfg.ReconcileIntervalSec = 3600
	f, set, clock := setupLive(t, fileCfg)

	logs := captureLog(t, func() {
		f.mgr.StartReconciler(3600 * time.Second)
		clock.waitsAtLeast(t, 1)
		if got := clock.lastWait(); got < 3600*time.Second*80/100 || got > 3600*time.Second*120/100 {
			t.Errorf("first wait = %v, want 3600s (+-20%% jitter)", got)
		}
		if _, _, err := set.Set(map[string]string{"reconcile_interval_sec": "5"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		clock.wait()
		clock.waitsAtLeast(t, 2)
	})
	got := clock.lastWait()
	if got < 4*time.Second || got > 6*time.Second {
		t.Errorf("second wait = %v, want 5s (+-20%% jitter)", got)
	}
	if !strings.Contains(logs, "reconciler: interval now 5s") {
		t.Errorf("the journal does not contain the interval line: %s", logs)
	}
}

// The port refresh loop reads port_refresh_interval_sec per iteration.
func TestLivePortRefreshIntervalChange(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.Domain = "test.local"
	fileCfg.PortRefreshIntervalSec = 3600
	f, set, clock := setupLive(t, fileCfg)

	logs := captureLog(t, func() {
		go f.mgr.runPortRefreshLoop()
		clock.waitsAtLeast(t, 1)
		if got := clock.lastWait(); got != 3600*time.Second {
			t.Errorf("first wait = %v, want 3600s", got)
		}
		if _, _, err := set.Set(map[string]string{"port_refresh_interval_sec": "10"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		clock.wait()
		clock.waitsAtLeast(t, 2)
	})
	if got := clock.lastWait(); got != 10*time.Second {
		t.Errorf("second wait = %v, want 10s", got)
	}
	if !strings.Contains(logs, "port refresh: interval now 10s") {
		t.Errorf("the journal does not contain the interval line: %s", logs)
	}
}

// The backup settings are read from the snapshot per restic call: the
// restic environment of the next backup carries the new values.
func TestLiveBackupSettingsPerCall(t *testing.T) {
	f, set, _ := setupLive(t, config.Defaults())
	f.mgr.after = time.After

	envFile := writeFile(t, f.cfg.StateDir+"/restic-env", "AWS_ACCESS_KEY_ID=LIVEKEY\n")
	if _, _, err := set.Set(map[string]string{
		"backup_repo":            "s3:live-bucket",
		"backup_passphrase_file": "/etc/aiploy/live-pass",
		"backup_restic_env_file": envFile,
	}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	env, err := f.mgr.resticEnv()
	if err != nil {
		t.Fatalf("resticEnv: %v", err)
	}
	m := envMap(env)
	if m["RESTIC_REPOSITORY"] != "s3:live-bucket" {
		t.Errorf("RESTIC_REPOSITORY = %q, want s3:live-bucket", m["RESTIC_REPOSITORY"])
	}
	if m["RESTIC_PASSWORD_FILE"] != "/etc/aiploy/live-pass" {
		t.Errorf("RESTIC_PASSWORD_FILE = %q", m["RESTIC_PASSWORD_FILE"])
	}
	if m["AWS_ACCESS_KEY_ID"] != "LIVEKEY" {
		t.Errorf("AWS_ACCESS_KEY_ID = %q, want LIVEKEY (env file from the snapshot)", m["AWS_ACCESS_KEY_ID"])
	}
}

// Startup with a setting in the database renders from it (acceptance 4,
// deploy side): the first snapshot carries the database value and a real
// consumer (the credential path of the next git call — the same snapshot a
// proxy render reads) uses it.
func TestLiveStartupWithDatabaseSettingRenders(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.Domain = "test.local"
	f := setupPipeline(t)
	mock := newMockGitHubAPI(t, "ghs_db_token")
	if err := f.st.SetSettings(map[string]string{"github_api_url": mock.URL}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	set, err := settings.New(config.File{Config: fileCfg, Present: map[string]bool{}}, f.st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f.mgr.UseSettings(set)

	cfg := f.mgr.Cfg()
	if cfg.GitHubAPIURL != mock.URL {
		t.Fatalf("snapshot github_api_url = %q, want the database value", cfg.GitHubAPIURL)
	}
	if err := f.st.CreateProject(store.Project{
		Name: "shop", RepoURL: "https://github.com/org/repo.git", DefaultBranch: "main",
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	if err := f.st.SetGitHubApp("12345", drillKeyPEM(t)); err != nil {
		t.Fatalf("SetGitHubApp: %v", err)
	}
	if err := f.st.SetGitHubInstallation("shop", 456); err != nil {
		t.Fatalf("SetGitHubInstallation: %v", err)
	}
	env := f.mgr.gitAuthEnv("shop", "https://github.com/org/repo.git")
	if len(env) == 0 {
		t.Fatal("no credential variables were returned")
	}
	if !strings.Contains(credentialToken(t, envMap(env)), "ghs_db_token") {
		t.Fatalf("credentials = %v, want the token exchanged against the database API URL", env)
	}
	if mock.exchangeCount() != 1 {
		t.Errorf("exchanges = %d, want 1", mock.exchangeCount())
	}
}

// credentialToken decodes the basic credential of the git config variables.
func credentialToken(t *testing.T, m map[string]string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(m["GIT_CONFIG_VALUE_0"], "Authorization: Basic "))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	return string(raw)
}

// mustEgressEnv re-reads the environment row (the seed returns a copy).
func mustEgressEnv(t *testing.T, f *pipelineFixture, project string) *store.Environment {
	t.Helper()
	env, ok := f.st.EnvironmentByKind(project, "dev")
	if !ok {
		t.Fatalf("environment %s/dev is missing", project)
	}
	return &env
}

// newWebhookServer starts a webhook endpoint that counts its requests.
func newWebhookServer(t *testing.T, onPost func()) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			onPost()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
