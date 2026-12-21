package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The volume quota tests (phase C4) reuse the fixture of the pipeline
// tests: a store in a temporary directory, a fake command runner, no real
// docker and no real git. The fake answers the quota commands (git show at
// the SHA, docker volume ls/inspect, du) per test.

// fakeVolume describes one named volume the fake docker answers with.
type fakeVolume struct {
	project      string // compose project of the label filter
	name         string // docker volume name
	mountpoint   string // answer of docker volume inspect
	inspectFails bool   // the mountpoint cannot be determined
	duBytes      int64  // answer of du -sB1
	duFails      bool   // du fails (unmeasurable)
}

// installQuotaHook teaches the fake runner the quota commands. Everything
// else falls through to the default answers of the pipeline fake.
func (f *pipelineFixture) installQuotaHook(manifestAtSHA string, vols []fakeVolume) {
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		switch c.name {
		case "git":
			if len(c.args) >= 2 && c.args[0] == "show" && strings.HasSuffix(c.args[1], ":aiploy.yaml") {
				if manifestAtSHA == "" {
					return "", fmt.Errorf("path %s does not exist", c.args[1]), true
				}
				return manifestAtSHA, nil, true
			}
		case "docker":
			if len(c.args) >= 2 && c.args[0] == "volume" {
				switch c.args[1] {
				case "ls":
					proj := labelArgValue(c.args, "label=com.docker.compose.project=")
					var b strings.Builder
					for _, v := range vols {
						if v.project == proj {
							b.WriteString(v.name + "\n")
						}
					}
					return b.String(), nil, true
				case "inspect":
					name := c.args[len(c.args)-1]
					for _, v := range vols {
						if v.name == name {
							if v.inspectFails {
								return "", fmt.Errorf("no such volume: %s", name), true
							}
							return v.mountpoint + "\n", nil, true
						}
					}
					return "\n", nil, true
				}
			}
		case "du":
			mp := c.args[len(c.args)-1]
			for _, v := range vols {
				if v.mountpoint != "" && v.mountpoint == mp {
					if v.duFails {
						return "", fmt.Errorf("du: %s: input/output error", mp), true
					}
					return fmt.Sprintf("%d\t%s\n", v.duBytes, mp), nil, true
				}
			}
			return "", nil, true
		}
		return "", nil, false
	})
}

// labelArgValue returns the value of a "prefix=value" argument.
func labelArgValue(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix)
		}
	}
	return ""
}

// stopCalls returns the recorded "docker compose … stop" commands (the
// full argument list, without the leading program name).
func (f *pipelineFixture) stopCalls() [][]string {
	var calls [][]string
	for _, c := range f.runner.snapshot() {
		if c.name != "docker" || len(c.args) == 0 || c.args[len(c.args)-1] != "stop" {
			continue
		}
		if c.args[0] == "compose" {
			calls = append(calls, c.args)
		}
	}
	return calls
}

// stopCallFor returns the stop command of one compose project.
func (f *pipelineFixture) stopCallFor(project string) []string {
	f.t.Helper()
	for _, args := range f.stopCalls() {
		for i, a := range args {
			if a == "-p" && i+1 < len(args) && args[i+1] == project {
				return args
			}
		}
	}
	f.t.Fatalf("no stop command for %s was recorded: %v", project, f.stopCalls())
	return nil
}

// writeGeneratedOverride writes one of the generated override files (the
// quota stop attaches them when they exist, like the destroy path).
func (f *pipelineFixture) writeGeneratedOverride(name, content string) {
	f.t.Helper()
	path := filepath.Join(envWorkDir(f.cfg, "shop", "dev", ""), name)
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		f.t.Fatalf("write override %s: %v", name, err)
	}
}

// seedWithCurrentDeployment seeds a ready environment whose current
// deployment carries the SHA of the fake git (the manifest the quota loop
// reads).
func (f *pipelineFixture) seedWithCurrentDeployment(project, kind string) store.Environment {
	f.t.Helper()
	env := f.seed(project, kind, envStateReady)
	dep := f.newDeployment(project, kind, "main", "agent")
	dep.SHA = f.runner.sha
	dep.State = stateSucceeded
	dep.FinishedAt = nowStamp()
	if err := f.st.UpdateDeployment(dep); err != nil {
		f.t.Fatalf("update deployment: %v", err)
	}
	env.CurrentDeploymentID = dep.ID
	env.DesiredSHA = f.runner.sha
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
	return env
}

// writeCheckoutManifest overwrites the aiploy.yaml of the checkout (the
// gate reads the manifest from the working tree).
func (f *pipelineFixture) writeCheckoutManifest(project, kind, content string) {
	f.t.Helper()
	path := filepath.Join(f.mgr.checkoutDir(project, kind, ""), "aiploy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.t.Fatalf("write checkout manifest: %v", err)
	}
}

// overQuotaVolume is the volume of the shop/dev fixture, over a 1G quota.
func overQuotaVolume() fakeVolume {
	return fakeVolume{
		project:    "aiploy-shop-dev",
		name:       "aiploy-shop-dev_db",
		mountpoint: "/mp/db",
		duBytes:    2 << 30,
	}
}

const manifestWithDBQuota = `version: 1
service: web
port: 8080
health:
  path: /healthz
  interval: 10ms
  timeout: 1s
  retries: 3
  start_period: 10ms
volumes:
  db:
    size: 1G
`

// The measurement aggregates by compose volume key across the base stack
// and both slots, skips external volumes (no project prefix), volumes with
// an unknown mountpoint, unmeasurable volumes and volumes of other
// projects.
func TestQuotaMeasuresVolumesOfEnvironment(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "ready")
	f.installQuotaHook("", []fakeVolume{
		{project: "aiploy-shop-dev", name: "aiploy-shop-dev_db", mountpoint: "/mp/db", duBytes: 2000},
		{project: "aiploy-shop-dev-a", name: "aiploy-shop-dev-a_db", mountpoint: "/mp/db-a", duBytes: 3000},
		{project: "aiploy-shop-dev", name: "aiploy-shop-dev_logs", mountpoint: "/mp/logs", duBytes: 100},
		// External volume: no "<project>_" prefix, no compose key.
		{project: "aiploy-shop-dev", name: "external-data", mountpoint: "/mp/ext", duBytes: 99999},
		// Unknown mountpoint: skipped.
		{project: "aiploy-shop-dev", name: "aiploy-shop-dev_nomount", mountpoint: "", inspectFails: true},
		// du fails: unmeasured.
		{project: "aiploy-shop-dev", name: "aiploy-shop-dev_dufail", mountpoint: "/mp/dufail", duFails: true},
		// Another project: never listed at all.
		{project: "aiploy-other", name: "aiploy-other_cache", mountpoint: "/mp/other", duBytes: 12345},
	})

	proj, ok := f.st.ProjectByName("shop")
	if !ok {
		t.Fatal("project not found")
	}
	env := f.environment("shop", "dev")
	usage, err := f.mgr.measureEnvVolumes(context.Background(), &proj, &env)
	if err != nil {
		t.Fatalf("measure: %v", err)
	}

	var got []string
	byKey := map[string]volumeUsage{}
	for _, u := range usage {
		got = append(got, u.key)
		byKey[u.key] = u
	}
	// Discovered volumes are listed even when they could not be measured
	// (dufail: du failed, nomount: no mountpoint) — they are simply not
	// acted upon.
	if len(got) != 4 || got[0] != "db" || got[1] != "dufail" || got[2] != "logs" || got[3] != "nomount" {
		t.Fatalf("keys = %v, want [db dufail logs nomount]", got)
	}
	// The largest measurement of a key wins (the slot volume here).
	if u := byKey["db"]; !u.measured || u.bytes != 3000 || u.dockerName != "aiploy-shop-dev-a_db" {
		t.Fatalf("db = %+v, want the slot measurement (3000)", u)
	}
	if u := byKey["logs"]; !u.measured || u.bytes != 100 {
		t.Fatalf("logs = %+v", u)
	}
	if u := byKey["dufail"]; u.measured {
		t.Errorf("an unmeasurable volume must not be measured: %+v", u)
	}
	if u := byKey["nomount"]; u.measured {
		t.Errorf("a volume without a mountpoint must not be measured: %+v", u)
	}
}

// The gate: a volume over its quota fails the deployment with
// volume_quota_exceeded before the build and the start run.
func TestQuotaGateBlocksDeploymentBeforeBuild(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	f.writeCheckoutManifest("shop", "dev", manifestWithDBQuota)
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if d.ErrorCode != "volume_quota_exceeded" {
		t.Fatalf("error code = %q, want volume_quota_exceeded", d.ErrorCode)
	}
	for _, want := range []string{"db", "2147483648", "1073741824"} {
		if !strings.Contains(d.ErrorMessage, want) {
			t.Errorf("error message %q does not mention %q", d.ErrorMessage, want)
		}
	}
	if calls := f.runner.callsOf("build"); len(calls) != 0 {
		t.Errorf("the build ran although the volume is over its quota: %v", calls)
	}
	if calls := f.runner.callsOf("up"); len(calls) != 0 {
		t.Errorf("the start ran although the volume is over its quota: %v", calls)
	}
	env := f.environment("shop", "dev")
	if env.LastErrorCode != "volume_quota_exceeded" {
		t.Errorf("environment last error code = %q", env.LastErrorCode)
	}
}

// The gate passes a volume under its quota: the deployment runs normally.
func TestQuotaGateAllowsUnderQuota(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	f.writeCheckoutManifest("shop", "dev", manifestWithDBQuota)
	vol := overQuotaVolume()
	vol.duBytes = 500 << 20
	f.installQuotaHook("", []fakeVolume{vol})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	if calls := f.runner.callsOf("build"); len(calls) != 1 {
		t.Errorf("got %d build command(s), want 1", len(calls))
	}
	env := f.environment("shop", "dev")
	if env.LastErrorCode == "volume_quota_exceeded" {
		t.Error("the environment was marked over quota although the volume is below it")
	}
}

// Without a per-volume entry in the manifest the platform default applies.
func TestQuotaGateUsesPlatformDefault(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.seed("shop", "dev", "creating")
	// The manifest has no volumes section: only the default applies.
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed || d.ErrorCode != "volume_quota_exceeded" {
		t.Fatalf("state = %q code = %q, want failed/volume_quota_exceeded", d.State, d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "2147483648") || !strings.Contains(d.ErrorMessage, "1073741824") {
		t.Errorf("error message does not name usage and default quota: %q", d.ErrorMessage)
	}
}

// A manifest quota cannot raise the platform default: the effective quota
// is min(manifest, default) whenever the default is > 0 (a manifest quota
// may only lower the platform default — otherwise an agent over its quota
// could simply commit a larger size).
func TestQuotaManifestClampedByPlatformDefault(t *testing.T) {
	f := setupPipeline(t)
	cases := []struct {
		name         string
		manifest     int64
		defaultQuota int64
		want         int64
	}{
		{"manifest above the default is clamped", 100 << 30, 10 << 30, 10 << 30},
		{"manifest below the default applies", 1 << 30, 10 << 30, 1 << 30},
		{"manifest equal to the default applies", 10 << 30, 10 << 30, 10 << 30},
		{"manifest unlimited is clamped to the default", 0, 10 << 30, 10 << 30},
		{"manifest applies when the default is unlimited", 1 << 30, 0, 1 << 30},
		{"no manifest entry takes the default", -1, 10 << 30, 10 << 30},
	}
	for _, c := range cases {
		manifest := map[string]int64{}
		keys := []string{"db"}
		if c.manifest >= 0 {
			manifest["db"] = c.manifest
		} // c.manifest < 0 simulates a missing entry
		got := f.mgr.envVolumeQuotas(manifest, c.defaultQuota, keys)
		if got["db"] != c.want {
			t.Errorf("%s: quota = %d, want %d", c.name, got["db"], c.want)
		}
	}
}

// End to end: an agent commits a 100G quota while the platform default is
// 10G — the gate still blocks at the platform default.
func TestQuotaGateClampsManifestAboveDefault(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.VolumeDefaultQuota = "10G"
	f.seed("shop", "dev", "creating")
	// The agent tries to raise the quota to 100G.
	f.writeCheckoutManifest("shop", "dev", strings.Replace(manifestWithDBQuota, "size: 1G", "size: 100G", 1))
	vol := overQuotaVolume() // 2G used — above 10G? no: below. Use 20G.
	vol.duBytes = 20 << 30
	f.installQuotaHook("", []fakeVolume{vol})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed || d.ErrorCode != "volume_quota_exceeded" {
		t.Fatalf("state = %q code = %q, want failed/volume_quota_exceeded", d.State, d.ErrorCode)
	}
	// The message must carry the platform default (10G = 10737418240), not
	// the manifest size (100G).
	if !strings.Contains(d.ErrorMessage, "21474836480") || !strings.Contains(d.ErrorMessage, "10737418240") {
		t.Errorf("error message does not name usage and the clamped quota: %q", d.ErrorMessage)
	}
	if strings.Contains(d.ErrorMessage, "107374182400") {
		t.Errorf("the gate enforced the manifest quota instead of the platform default: %q", d.ErrorMessage)
	}
}

// An invalid size in the manifest fails the deployment closed as an
// invalid manifest (the message names the volume and the bad size).
func TestQuotaGateInvalidManifestSizeFailsClosed(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	f.writeCheckoutManifest("shop", "dev", strings.Replace(manifestWithDBQuota, "size: 1G", "size: banana", 1))
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed || d.ErrorCode != "invalid_manifest" {
		t.Fatalf("state = %q code = %q, want failed/invalid_manifest", d.State, d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "banana") {
		t.Errorf("error message does not name the invalid size: %q", d.ErrorMessage)
	}
	if calls := f.runner.callsOf("build"); len(calls) != 0 {
		t.Errorf("the build ran although the manifest size is invalid: %v", calls)
	}
}

// The quota loop reads the manifest of the current deployment with git show
// at the recorded SHA. A missing file, an unreadable deployment or a
// missing key leave only the platform default.
func TestQuotaManifestAtCurrentDeployment(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "dev", "ready")

	// No current deployment: no overrides.
	if got := f.mgr.manifestQuotasAtCurrentDeployment(&env); len(got) != 0 {
		t.Fatalf("overrides without a deployment: %v", got)
	}

	dep := f.newDeployment("shop", "dev", "main", "agent")
	dep.SHA = f.runner.sha
	dep.State = stateSucceeded
	if err := f.st.UpdateDeployment(dep); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	env.CurrentDeploymentID = dep.ID
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}

	f.installQuotaHook("version: 1\nservice: web\nvolumes:\n  db:\n    size: 512M\n  cache:\n    size: \"\"\n", nil)
	got := f.mgr.manifestQuotasAtCurrentDeployment(&env)
	if len(got) != 1 || got["db"] != 512<<20 {
		t.Fatalf("overrides = %v, want db=512M only", got)
	}

	// The manifest is missing at the SHA: the default applies.
	f.installQuotaHook("", nil)
	if got := f.mgr.manifestQuotasAtCurrentDeployment(&env); len(got) != 0 {
		t.Fatalf("overrides with a missing manifest: %v", got)
	}
	// A manifest without a volumes key: the default applies.
	f.installQuotaHook("version: 1\nservice: web\n", nil)
	if got := f.mgr.manifestQuotasAtCurrentDeployment(&env); len(got) != 0 {
		t.Fatalf("overrides without the volumes key: %v", got)
	}
	// An unparsable manifest: the default applies.
	f.installQuotaHook("\t\tbroken: [", nil)
	if got := f.mgr.manifestQuotasAtCurrentDeployment(&env); len(got) != 0 {
		t.Fatalf("overrides with an unparsable manifest: %v", got)
	}
}

// The loop: the first exceed marks the environment, audits and calls the
// webhook; the second exceed does not spam; the recovery clears the error.
func TestQuotaLoopMarksAuditsWebhooksAndRecovers(t *testing.T) {
	f := setupPipeline(t)
	env := f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"

	var mu sync.Mutex
	var payloads []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	vol := overQuotaVolume()
	// No manifest at the SHA (git show fails): the platform default (1G) applies.
	f.installQuotaHook("", []fakeVolume{vol})

	// First pass: the exceedance is new.
	n, err := f.mgr.QuotaOnce()
	if err != nil {
		t.Fatalf("quota once: %v", err)
	}
	if n != 1 {
		t.Fatalf("environments over quota = %d, want 1", n)
	}
	if got := f.auditCount("volume.quota_exceeded"); got != 1 {
		t.Fatalf("volume.quota_exceeded audit rows = %d, want 1", got)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "volume_quota_exceeded" {
		t.Fatalf("last error code = %q, want volume_quota_exceeded", e.LastErrorCode)
	}
	if !strings.Contains(e.LastErrorMessage, "db") {
		t.Errorf("last error message does not name the volume: %q", e.LastErrorMessage)
	}
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want ready (the loop must not stop the stack in block mode)", e.State)
	}
	rows, rerr := f.st.ListOverQuotaVolumes(env.ID)
	if rerr != nil || len(rows) != 1 || rows[0].VolumeKey != "db" || rows[0].LastBytes != 2<<30 || rows[0].QuotaBytes != 1<<30 {
		t.Fatalf("measurement rows: %+v err=%v", rows, rerr)
	}
	mu.Lock()
	if len(payloads) != 1 {
		t.Fatalf("webhook payloads = %d, want 1", len(payloads))
	}
	if payloads[0]["event"] != "volume.quota_exceeded" {
		t.Errorf("event = %v, want volume.quota_exceeded", payloads[0]["event"])
	}
	if vols, ok := payloads[0]["volumes"].([]any); !ok || len(vols) != 1 || vols[0] != "db" {
		t.Errorf("volumes = %v, want [db]", payloads[0]["volumes"])
	}
	mu.Unlock()

	// Second pass, same state: no new alarm.
	if n, err = f.mgr.QuotaOnce(); err != nil || n != 1 {
		t.Fatalf("second pass: n=%d err=%v", n, err)
	}
	if got := f.auditCount("volume.quota_exceeded"); got != 1 {
		t.Errorf("the second pass spammed the audit: %d rows", got)
	}
	mu.Lock()
	if len(payloads) != 1 {
		t.Errorf("the second pass called the webhook: %d payload(s)", len(payloads))
	}
	mu.Unlock()

	// Recovery: the usage is below the quota again.
	vol.duBytes = 100
	f.installQuotaHook("", []fakeVolume{vol})
	if n, err = f.mgr.QuotaOnce(); err != nil || n != 0 {
		t.Fatalf("recovery pass: n=%d err=%v", n, err)
	}
	if got := f.auditCount("volume.quota_ok"); got != 1 {
		t.Fatalf("volume.quota_ok audit rows = %d, want 1", got)
	}
	if got := f.auditCount("volume.quota_exceeded"); got != 1 {
		t.Errorf("volume.quota_exceeded audit rows changed: %d", got)
	}
	e = f.environment("shop", "dev")
	if e.LastErrorCode != "" {
		t.Errorf("last error code after the recovery = %q, want none", e.LastErrorCode)
	}
	if rows, rerr = f.st.ListOverQuotaVolumes(env.ID); rerr != nil || len(rows) != 0 {
		t.Errorf("rows after the recovery: %+v err=%v", rows, rerr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 1 {
		t.Errorf("the recovery called the webhook: %d payload(s)", len(payloads))
	}
}

// volume_quota_action: stop additionally stops the stack (base and both
// slots) with the same argument list the destroy path uses:
// --project-directory plus the compose file (and the generated override
// when it exists) — a bare `compose -p <project> stop` would abort with
// "no configuration file provided". The default block does not stop.
func TestQuotaLoopStopAction(t *testing.T) {
	f := setupPipeline(t)
	env := f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	// The generated overrides: the base and slot-a overrides exist, the
	// slot-b override does not (an environment that runs in place has no
	// slot overrides at all — the conditional attachment is part of the
	// behavior).
	f.writeGeneratedOverride("override.generated.yaml", "services: {}\n")
	f.writeGeneratedOverride("override.a.generated.yaml", "services: {}\n")

	// Default action "block": nothing is stopped.
	if _, err := f.mgr.QuotaOnce(); err != nil {
		t.Fatalf("quota once: %v", err)
	}
	if calls := f.stopCalls(); len(calls) != 0 {
		t.Fatalf("block mode stopped stacks: %v", calls)
	}

	// Action "stop": the base stack and both slots are stopped.
	f.mgr.cfg.VolumeQuotaAction = config.VolumeQuotaActionStop
	// Reset the alarm state so that the pass takes the alarm path again.
	if err := f.st.ClearVolumeQuotaExceeded(env.ID, "db"); err != nil {
		t.Fatalf("reset alarm: %v", err)
	}
	if _, err := f.mgr.QuotaOnce(); err != nil {
		t.Fatalf("quota once with stop: %v", err)
	}
	want := []string{"aiploy-shop-dev", "aiploy-shop-dev-a", "aiploy-shop-dev-b"}
	calls := f.stopCalls()
	if len(calls) != len(want) {
		t.Fatalf("stop commands = %v, want the projects %v", calls, want)
	}
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	compose := filepath.Join(repoDir, "compose.yaml")
	for _, p := range want {
		args := f.stopCallFor(p)
		// compose -p <project> --project-directory <repoDir> -f <compose> [-f <override>] stop
		if len(args) < 8 || args[0] != "compose" || args[1] != "-p" || args[2] != p ||
			args[3] != "--project-directory" || args[4] != repoDir ||
			args[5] != "-f" || args[6] != compose || args[len(args)-1] != "stop" {
			t.Errorf("stop command of %s = %v, want compose -p %s --project-directory %s -f %s … stop", p, args, p, repoDir, compose)
		}
		switch p {
		case "aiploy-shop-dev":
			// The base override is attached when it exists.
			if !hasArgAt(args, "-f", filepath.Join(envWorkDir(f.cfg, "shop", "dev", ""), "override.generated.yaml")) {
				t.Errorf("the stop of the base stack misses the generated override: %v", args)
			}
		case "aiploy-shop-dev-a":
			if !hasArgAt(args, "-f", filepath.Join(envWorkDir(f.cfg, "shop", "dev", ""), "override.a.generated.yaml")) {
				t.Errorf("the stop of slot a misses its slot override: %v", args)
			}
		case "aiploy-shop-dev-b":
			// No slot override exists for b: exactly one -f (the compose file).
			if n := countArgs(args, "-f"); n != 1 {
				t.Errorf("the stop of slot b carries %d -f arguments, want 1: %v", n, args)
			}
		}
	}
	// The overrides of the environment exist after the sweep: nothing was
	// deleted (the stop must not touch the checkout or the overrides).
	if _, err := os.Stat(filepath.Join(repoDir, "compose.yaml")); err != nil {
		t.Errorf("compose.yaml vanished: %v", err)
	}
}

// hasArgAt reports whether the value follows directly after the flag.
func hasArgAt(args []string, flag, value string) bool {
	for i, a := range args {
		if a == flag && i+1 < len(args) && args[i+1] == value {
			return true
		}
	}
	return false
}

// countArgs counts the occurrences of an argument.
func countArgs(args []string, arg string) int {
	n := 0
	for _, a := range args {
		if a == arg {
			n++
		}
	}
	return n
}

// An environment without volumes stays untouched: no rows, no audit, no
// error.
func TestQuotaLoopUntouchedWithoutVolumes(t *testing.T) {
	f := setupPipeline(t)
	f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.installQuotaHook("", nil) // no volumes for any project

	n, err := f.mgr.QuotaOnce()
	if err != nil || n != 0 {
		t.Fatalf("quota once: n=%d err=%v", n, err)
	}
	if got := f.auditCount("volume.quota_exceeded"); got != 0 {
		t.Errorf("audit rows = %d, want none", got)
	}
	if e := f.environment("shop", "dev"); e.LastErrorCode != "" {
		t.Errorf("last error code = %q, want none", e.LastErrorCode)
	}
	if rows, _ := f.st.ListVolumeQuotas(f.environment("shop", "dev").ID); len(rows) != 0 {
		t.Errorf("measurement rows = %v, want none", rows)
	}
}

// The recovery must not wipe the error of another component: when the
// monitor wrote runtime_unhealthy in the meantime, the quota loop leaves it
// alone.
func TestQuotaLoopRecoveryKeepsForeignError(t *testing.T) {
	f := setupPipeline(t)
	env := f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	if _, err := f.mgr.QuotaOnce(); err != nil {
		t.Fatalf("quota once: %v", err)
	}
	// The monitor marks the environment while the volume is over its quota.
	if _, err := f.st.SetEnvironmentLastError(env.ID, "runtime_unhealthy", "probe failed"); err != nil {
		t.Fatalf("set monitor error: %v", err)
	}
	// The volume recovers.
	vol := overQuotaVolume()
	vol.duBytes = 100
	f.installQuotaHook("", []fakeVolume{vol})
	if _, err := f.mgr.QuotaOnce(); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if got := f.auditCount("volume.quota_ok"); got != 1 {
		t.Fatalf("volume.quota_ok audit rows = %d, want 1", got)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error code = %q, want the monitor error to survive", e.LastErrorCode)
	}
}

// An unmeasurable volume keeps the alarm: "unknown" is not "recovered".
func TestQuotaLoopUnmeasurableVolumeKeepsAlarm(t *testing.T) {
	f := setupPipeline(t)
	f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	if _, err := f.mgr.QuotaOnce(); err != nil {
		t.Fatalf("quota once: %v", err)
	}
	// du starts failing.
	vol := overQuotaVolume()
	vol.duFails = true
	f.installQuotaHook("", []fakeVolume{vol})
	if n, err := f.mgr.QuotaOnce(); err != nil || n != 1 {
		t.Fatalf("pass with a failing du: n=%d err=%v", n, err)
	}
	if got := f.auditCount("volume.quota_ok"); got != 0 {
		t.Errorf("the recovery ran although the volume is unmeasurable: %d row(s)", got)
	}
	e := f.environment("shop", "dev")
	if e.LastErrorCode != "volume_quota_exceeded" {
		t.Errorf("last error code = %q, want the alarm to survive", e.LastErrorCode)
	}
	// A volume that disappeared counts as recovered.
	f.installQuotaHook("", nil)
	if n, err := f.mgr.QuotaOnce(); err != nil || n != 0 {
		t.Fatalf("pass without the volume: n=%d err=%v", n, err)
	}
	if got := f.auditCount("volume.quota_ok"); got != 1 {
		t.Errorf("volume.quota_ok audit rows = %d, want 1", got)
	}
}

// An environment with a deployment in flight is skipped: the pass must not
// race the pipeline.
func TestQuotaLoopSkipsEnvironmentWithDeploymentInFlight(t *testing.T) {
	f := setupPipeline(t)
	f.seedWithCurrentDeployment("shop", "dev")
	f.mgr.cfg.VolumeDefaultQuota = "1G"
	f.installQuotaHook("", []fakeVolume{overQuotaVolume()})

	dep := f.newDeployment("shop", "dev", "main", "agent")
	dep.State = stateRunning
	if err := f.st.UpdateDeployment(dep); err != nil {
		t.Fatalf("update deployment: %v", err)
	}

	n, err := f.mgr.QuotaOnce()
	if err != nil || n != 0 {
		t.Fatalf("quota once: n=%d err=%v", n, err)
	}
	if e := f.environment("shop", "dev"); e.LastErrorCode != "" {
		t.Errorf("last error code = %q, want the environment to be untouched", e.LastErrorCode)
	}
}

// The loop interval comes from the configuration (published by the
// manager), falls back to the environment override and to the default, and
// never goes below the minimum.
func TestVolumeCheckInterval(t *testing.T) {
	old := volumeIntervalSec.Load()
	t.Cleanup(func() { volumeIntervalSec.Store(old) })

	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "")
	volumeIntervalSec.Store(0)
	if got := volumeCheckInterval(); got != 300*time.Second {
		t.Errorf("interval = %v, want the default 300s", got)
	}
	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "45")
	if got := volumeCheckInterval(); got != 45*time.Second {
		t.Errorf("interval = %v, want 45s (environment override)", got)
	}
	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "10")
	if got := volumeCheckInterval(); got != 300*time.Second {
		t.Errorf("interval = %v, want 300s (10 is below the minimum of 30)", got)
	}
	// The published configuration wins over the environment.
	volumeIntervalSec.Store(600)
	if got := volumeCheckInterval(); got != 600*time.Second {
		t.Errorf("interval = %v, want 600s (published configuration)", got)
	}
	t.Setenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC", "999")
	if got := volumeCheckInterval(); got != 600*time.Second {
		t.Errorf("interval = %v, want 600s (the configuration wins)", got)
	}
}
