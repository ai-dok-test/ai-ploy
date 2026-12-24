package metrics

// The collector tests feed canned output through the injectable runner and
// the injectable /proc reader: no docker, no real /proc.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// fakeRunner answers the external commands of the collector with canned
// output and counts the calls (df is keyed by the queried path). The
// counter is written by the collector goroutine and read by the test, so
// it is guarded by a mutex (a data race in the fixture hides the real
// ones).
type fakeRunner struct {
	mu      sync.Mutex
	calls   []string
	stats   string
	ps      string
	info    string
	sysDF   string
	dfOut   map[string]string
	failCmd string // this command answers with an error ("" = none)
}

func (f *fakeRunner) run(name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	f.mu.Lock()
	f.calls = append(f.calls, key)
	f.mu.Unlock()
	if f.failCmd != "" && strings.HasPrefix(key, f.failCmd) {
		return nil, fmt.Errorf("command %s fails (test)", f.failCmd)
	}
	switch name {
	case "docker":
		switch args[0] {
		case "stats":
			return []byte(f.stats), nil
		case "ps":
			return []byte(f.ps), nil
		case "info":
			return []byte(f.info), nil
		case "system":
			return []byte(f.sysDF), nil
		}
	case "df":
		// The last argument is the queried path.
		if out, ok := f.dfOut[args[len(args)-1]]; ok {
			return []byte(out), nil
		}
		return nil, fmt.Errorf("df: no fixture for %s", args[len(args)-1])
	}
	return nil, fmt.Errorf("unexpected command %q", key)
}

func (f *fakeRunner) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{
		info: "/var/lib/docker\n",
		sysDF: `{"Type":"Images","TotalCount":"7","Active":"5","Size":"2.341GB","Reclaimable":"1.2GB (51%)"}
{"Type":"Containers","TotalCount":"23","Active":"20","Size":"1.03kB","Reclaimable":"0B (0%)"}
{"Type":"Local Volumes","TotalCount":"4","Active":"3","Size":"512MiB","Reclaimable":"128MiB (25%)"}
{"Type":"Build Cache","TotalCount":"19","Active":"2","Size":"12.5MB","Reclaimable":"9.4MB (75%)"}
`,
		dfOut: map[string]string{},
	}
}

func newTestCollector(t *testing.T, r *fakeRunner, proc map[string]string) (*Collector, *store.Store, config.Config) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	c := New(st, func() config.Config { return cfg })
	c.Run = r.run
	c.ReadProc = func(name string) ([]byte, error) {
		if data, ok := proc[name]; ok {
			return []byte(data), nil
		}
		return nil, fmt.Errorf("no /proc fixture for %s", name)
	}
	return c, st, cfg
}

func testEnvPair(t *testing.T, st *store.Store) (store.Environment, store.Environment) {
	t.Helper()
	dev, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create dev: %v", err)
	}
	beta, err := st.CreateEnvironment("shop", "beta", "", "lan")
	if err != nil {
		t.Fatalf("create beta: %v", err)
	}
	return dev, beta
}

// hostRow returns the collected host row (the newest when ts is empty).
func hostRow(t *testing.T, st *store.Store, ts string) store.MetricSample {
	t.Helper()
	rows, err := st.ListMetricSeries(store.MetricResolutionMinute, store.MetricScopeHost, HostKey,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("list host series: %v", err)
	}
	for i := len(rows) - 1; i >= 0; i-- {
		if ts == "" || rows[i].Ts == ts {
			return rows[i]
		}
	}
	t.Fatalf("no host row (ts %q)", ts)
	return store.MetricSample{}
}

// writeFile creates path with a file of exactly size bytes (the size the
// work-directory walk must report).
func writeFile(path string, size int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, make([]byte, size), 0o600)
}

// One pass against canned docker/df/proc output: the container values are
// summed per environment over the compose label, the disk covers quota
// rows and the work directory, the host row carries df, /proc and the
// docker system df values in extra.
func TestCollectOnceWritesEnvAndHostRows(t *testing.T) {
	r := newFakeRunner()
	fullA, fullB, fullC := fullID("a"), fullID("b"), fullID("c")
	r.stats = `{"BlockIO":"0B / 0B","CPUPerc":"0.30%","Container":"` + fullA + `","ID":"aaaaaaaaaaaa","MemPerc":"0.01%","MemUsage":"372KiB / 1GiB","Name":"shop-dev-web","NetIO":"1B / 1B","PIDs":"4"}
{"BlockIO":"0B / 0B","CPUPerc":"0.40%","Container":"` + fullB + `","ID":"bbbbbbbbbbbb","MemPerc":"0.01%","MemUsage":"14.05MiB / 1GiB","Name":"shop-beta-web","NetIO":"1B / 1B","PIDs":"5"}
{"BlockIO":"0B / 0B","CPUPerc":"broken","Container":"` + fullC + `","ID":"cccccccccccc","MemPerc":"0.01%","MemUsage":"99MiB / 1GiB","Name":"foreign","NetIO":"1B / 1B","PIDs":"9"}
`
	r.ps = fullA + "\tshop-dev-web\taiploy-shop-dev-a\n" +
		fullB + "\tshop-beta-web\taiploy-shop-beta\n" +
		fullC + "\tforeign\t\n"
	proc := map[string]string{
		"loadavg": "0.52 0.58 0.59 1/497 23477\n",
		"meminfo": "MemTotal:        4000000 kB\nMemFree:         1000000 kB\nMemAvailable:    2000000 kB\nBuffers:          100000 kB\n",
	}
	c, st, cfg := newTestCollector(t, r, proc)
	r.dfOut[cfg.StateDir] = "1B-blocks       Avail\n      100  25\n" // header + data: size 100, avail 25
	r.dfOut["/var/lib/docker"] = "1B-blocks       Avail\n200 50\n"   // size 200, avail 50
	dev, beta := testEnvPair(t, st)

	// The work directory of dev holds a file of 2048 bytes; the quota pass
	// measured a named volume with 1500 bytes.
	if err := writeFile(filepath.Join(deploy.EnvWorkDir(cfg, "shop", "dev", ""), "checkout.txt"), 2048); err != nil {
		t.Fatalf("write work file: %v", err)
	}
	if err := st.UpsertVolumeQuota(store.VolumeQuota{
		EnvironmentID: dev.ID, VolumeKey: "db", DockerName: "aiploy-shop-dev_db",
		QuotaBytes: 1 << 20, LastBytes: 1500, LastCheckedAt: "2026-06-01T00:00:00Z",
	}, false); err != nil {
		t.Fatalf("upsert quota: %v", err)
	}

	now := time.Date(2026, 12, 22, 15, 4, 23, 456000000, time.UTC) // :23.456 — the ts must land on :04:00
	if err := c.CollectOnce(now); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}

	envRows, err := st.ListMetricSeries(store.MetricResolutionMinute, store.MetricScopeEnv, "shop/dev",
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("list series: %v", err)
	}
	if len(envRows) != 1 {
		t.Fatalf("%d env rows, want 1", len(envRows))
	}
	row := envRows[0]
	if row.Ts != "2026-12-22T15:04:00Z" {
		t.Errorf("ts = %q, want 2026-12-22T15:04:00Z (truncated to the minute, UTC)", row.Ts)
	}
	if row.CPUAvg != 0.30 || row.CPUMax != 0.30 {
		t.Errorf("cpu = %v/%v, want 0.30 (one slot container)", row.CPUAvg, row.CPUMax)
	}
	if row.MemAvg != kib(372) || row.MemMax != kib(372) || row.MemLimit != gib(1) {
		t.Errorf("mem = %d/%d limit %d, want 372KiB / 1GiB", row.MemAvg, row.MemMax, row.MemLimit)
	}
	if row.Pids != 4 {
		t.Errorf("pids = %d, want 4", row.Pids)
	}
	if row.Disk != 1500+2048 {
		t.Errorf("disk = %d, want 3548 (volume 1500 + work dir 2048)", row.Disk)
	}

	// beta sums only its base project container.
	betaRows, _ := st.ListMetricSeries(store.MetricResolutionMinute, store.MetricScopeEnv, "shop/beta",
		now.Add(-time.Hour), now.Add(time.Hour))
	if len(betaRows) != 1 || betaRows[0].CPUAvg != 0.40 || betaRows[0].MemAvg != mib(14.05) || betaRows[0].Pids != 5 {
		t.Fatalf("beta rows = %+v", betaRows)
	}
	// The unparsable record was skipped, not fatal.
	if strings.Contains(fmt.Sprintf("%v", betaRows[0].MemAvg), "99") {
		t.Error("the broken record leaked into a row")
	}

	// The host row: state dir 100/25 + docker root 200/50, /proc values and
	// the docker system df numbers in extra.
	host := hostRow(t, st, "2026-12-22T15:04:00Z")
	// The state directory and the Docker root are counted once per
	// filesystem (the collector measures every device only once). Whether
	// they are two devices depends on the machine the test runs on, so the
	// expectation follows the real devices.
	wantDisk, wantLimit := int64(100-25), int64(100)
	if !sameFilesystem(cfg.StateDir, "/var/lib/docker") {
		wantDisk += 200 - 50
		wantLimit += 200
	}
	if host.Disk != wantDisk || host.DiskLimit != wantLimit {
		t.Errorf("host disk = %d/%d, want used %d of %d", host.Disk, host.DiskLimit, wantDisk, wantLimit)
	}
	if host.MemLimit != 4_000_000*1024 || host.MemAvg != 2_000_000*1024 {
		t.Errorf("host mem = %d of %d, want 2000000KiB of 4000000KiB", host.MemAvg, host.MemLimit)
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(host.Extra), &extra); err != nil {
		t.Fatalf("extra is not JSON: %v (%q)", err, host.Extra)
	}
	if extra["load1"] != 0.52 {
		t.Errorf("load1 = %v, want 0.52", extra["load1"])
	}
	if extra["images_bytes"] != 2_341_000_000.0 {
		t.Errorf("images_bytes = %v, want 2341000000 (2.341GB)", extra["images_bytes"])
	}
	if extra["build_cache_bytes"] != 12_500_000.0 {
		t.Errorf("build_cache_bytes = %v, want 12500000 (12.5MB)", extra["build_cache_bytes"])
	}
	if extra["containers"] != 23.0 {
		t.Errorf("containers = %v, want 23", extra["containers"])
	}
	if extra["volumes_bytes"] != float64(512*1048576) {
		t.Errorf("volumes_bytes = %v, want %d (512MiB)", extra["volumes_bytes"], 512*1048576)
	}
	_ = beta
}

// The docker root is asked once and cached; `docker system df` runs on the
// first pass, not again within five minutes, and again after five minutes.
func TestCollectOnceHostCaching(t *testing.T) {
	r := newFakeRunner()
	r.stats = ""
	r.ps = ""
	proc := map[string]string{
		"loadavg": "0.10 0.10 0.10 1/100 1\n",
		"meminfo": "MemTotal:        1000000 kB\nMemAvailable:     500000 kB\n",
	}
	c, st, cfg := newTestCollector(t, r, proc)
	r.dfOut[cfg.StateDir] = "1B-blocks       Avail\n100 25\n"
	r.dfOut["/var/lib/docker"] = "1B-blocks       Avail\n200 50\n"
	testEnvPair(t, st)

	base := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	if err := c.CollectOnce(base); err != nil {
		t.Fatalf("first CollectOnce: %v", err)
	}
	if got := r.count("docker info"); got != 1 {
		t.Errorf("docker info called %d times, want 1 (cached)", got)
	}
	if got := r.count("docker system df"); got != 1 {
		t.Errorf("docker system df called %d times on the first pass, want 1", got)
	}
	// Two minutes later: nothing docker-side is asked again.
	if err := c.CollectOnce(base.Add(2 * time.Minute)); err != nil {
		t.Fatalf("second CollectOnce: %v", err)
	}
	if got := r.count("docker info"); got != 1 {
		t.Errorf("docker info called %d times, want 1 (cached)", got)
	}
	if got := r.count("docker system df"); got != 1 {
		t.Errorf("docker system df called %d times within 5 min, want 1", got)
	}
	// Six minutes after the start: docker system df runs again.
	if err := c.CollectOnce(base.Add(6 * time.Minute)); err != nil {
		t.Fatalf("third CollectOnce: %v", err)
	}
	if got := r.count("docker system df"); got != 2 {
		t.Errorf("docker system df called %d times after 6 min, want 2", got)
	}
	_ = st
}

// A failing docker call is logged and tolerated: the pass still writes its
// rows (zeros without stats, disk without the Docker root df).
func TestCollectOnceToleratesExternalFailures(t *testing.T) {
	r := newFakeRunner()
	r.failCmd = "docker stats" // docker info fails with it → no Docker root df
	proc := map[string]string{
		"loadavg": "1.00 1.00 1.00 1/1 1\n",
		"meminfo": "MemTotal:        1000000 kB\nMemAvailable:     500000 kB\n",
	}
	c, st, cfg := newTestCollector(t, r, proc)
	r.dfOut[cfg.StateDir] = "1B-blocks       Avail\n100 25\n"
	testEnvPair(t, st)

	if err := c.CollectOnce(time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("CollectOnce with failing docker stats must not fail: %v", err)
	}
	rows, _ := st.ListMetricSeries(store.MetricResolutionMinute, store.MetricScopeEnv, "shop/dev",
		time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC), time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC))
	if len(rows) != 1 || rows[0].CPUAvg != 0 || rows[0].MemAvg != 0 || rows[0].Pids != 0 {
		t.Fatalf("env row with failing stats = %+v, want zeros", rows)
	}
	if rows[0].Disk != 0 {
		t.Errorf("disk = %d, want 0 (no quota rows, no work dir)", rows[0].Disk)
	}
	host := hostRow(t, st, "")
	if host.Disk != 75 || host.DiskLimit != 100 {
		t.Errorf("host disk = %d/%d, want 75/100 (state dir only)", host.Disk, host.DiskLimit)
	}
}

// Roll-up arithmetic: average and maximum over the 1m rows of the hour, a
// missing minute is not counted as zero, and an hour is rolled up only
// once even when the 1m rows change afterwards.
func TestRollUpOnceArithmetic(t *testing.T) {
	r := newFakeRunner()
	c, st, _ := newTestCollector(t, r, map[string]string{
		"loadavg": "0.00 0.00 0.00 1/1 1\n", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
	})
	hour := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mk := func(min int, cpu float64, mem, limit, pids, disk int64) store.MetricSample {
		return store.MetricSample{
			Resolution: store.MetricResolutionMinute, Scope: store.MetricScopeEnv, Key: "shop/dev",
			Ts:     hour.Add(time.Duration(min) * time.Minute).Format(time.RFC3339),
			CPUAvg: cpu, CPUMax: cpu, MemAvg: mem, MemMax: mem, MemLimit: limit, Pids: pids, Disk: disk,
		}
	}
	// Minutes :01, :02 and :04 exist — :03 is missing and counts as
	// nothing, exactly like the container was not measured.
	for _, m := range []store.MetricSample{
		mk(1, 2, 100, gib(1), 5, 10),
		mk(2, 4, 300, gib(2), 7, 20),
		mk(4, 6, 200, gib(1), 6, 30),
	} {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	// An hour that has not ended yet must not roll up.
	if err := st.UpsertMetricSample(mk(65, 9, 9, 9, 9, 9)); err != nil {
		t.Fatalf("seed next hour: %v", err)
	}
	now := hour.Add(62 * time.Minute)
	if err := c.RollUpOnce(now); err != nil {
		t.Fatalf("RollUpOnce: %v", err)
	}
	rows, err := st.ListMetricSeries(store.MetricResolutionHour, store.MetricScopeEnv, "shop/dev", hour, hour.Add(time.Hour).Add(-time.Second))
	if err != nil || len(rows) != 1 {
		t.Fatalf("hour rows = %+v err=%v, want 1", rows, err)
	}
	h := rows[0]
	if h.CPUAvg != 4 || h.CPUMax != 6 { // (2+4+6)/3 = 4, max 6 — the missing :03 is not a zero
		t.Errorf("cpu = %v/%v, want avg 4 max 6", h.CPUAvg, h.CPUMax)
	}
	if h.MemAvg != 200 || h.MemMax != 300 {
		t.Errorf("mem = %d/%d, want avg 200 max 300", h.MemAvg, h.MemMax)
	}
	if h.MemLimit != gib(2) || h.Pids != 7 || h.Disk != 30 {
		t.Errorf("mem_limit/pids/disk = %d/%d/%d, want 2GiB/7/30 (maxima)", h.MemLimit, h.Pids, h.Disk)
	}
	if h.Ts != "2026-12-22T12:00:00Z" {
		t.Errorf("1h ts = %q", h.Ts)
	}
	// The unfinished next hour is still open: no 1h row for it yet.
	next, _ := st.ListMetricSeries(store.MetricResolutionHour, store.MetricScopeEnv, "shop/dev", hour.Add(time.Hour), hour.Add(2*time.Hour))
	if len(next) != 0 {
		t.Fatalf("the open hour was rolled up too early: %+v", next)
	}

	// A second roll-up must not recompute the finished hour (rolled up
	// exactly once), even when a late 1m row arrives.
	late := mk(3, 100, 100, 100, 100, 100) // the missing minute :03, late
	if err := st.UpsertMetricSample(late); err != nil {
		t.Fatalf("seed late row: %v", err)
	}
	if err := c.RollUpOnce(now.Add(time.Hour)); err != nil {
		t.Fatalf("second RollUpOnce: %v", err)
	}
	rows, _ = st.ListMetricSeries(store.MetricResolutionHour, store.MetricScopeEnv, "shop/dev", hour, hour.Add(time.Hour).Add(-time.Second))
	if len(rows) != 1 || rows[0] != h {
		t.Errorf("the hour was recomputed: %+v, want unchanged %+v", rows[0], h)
	}
}

// Retention: 1m rows older than 7 days and 1h rows older than 90 days are
// deleted, everything younger stays.
func TestRollUpOnceRetention(t *testing.T) {
	r := newFakeRunner()
	c, st, _ := newTestCollector(t, r, map[string]string{
		"loadavg": "0.00 0.00 0.00 1/1 1\n", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
	})
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mk := func(res, scope, key string, ts time.Time) store.MetricSample {
		return store.MetricSample{Resolution: res, Scope: scope, Key: key, Ts: ts.Format(time.RFC3339)}
	}
	seeds := []store.MetricSample{
		// 1m rows: 8 days old (gone), 1 minute inside the 7 days (stays), now (stays).
		mk("1m", "env", "shop/dev", now.Add(-8*24*time.Hour)),
		mk("1m", "env", "shop/dev", now.Add(-7*24*time.Hour+time.Minute)),
		mk("1m", "env", "shop/dev", now),
		// 1h rows: 91 days old (gone), 1 hour inside the 90 days (stays), now (stays).
		mk("1h", "env", "shop/dev", now.Add(-91*24*time.Hour)),
		mk("1h", "env", "shop/dev", now.Add(-90*24*time.Hour+time.Hour)),
		mk("1h", "host", HostKey, now),
	}
	for _, m := range seeds {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := c.RollUpOnce(now); err != nil {
		t.Fatalf("RollUpOnce: %v", err)
	}
	for _, m := range seeds {
		rows, err := st.ListMetricSeries(m.Resolution, m.Scope, m.Key, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(time.Hour))
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		found := false
		for _, row := range rows {
			if row.Ts == m.Ts {
				found = true
			}
		}
		age := now.Sub(mustParse(m.Ts))
		old := (m.Resolution == "1m" && age > 7*24*time.Hour) || (m.Resolution == "1h" && age > 90*24*time.Hour)
		if old && found {
			t.Errorf("%s row %s (%s old) survived the retention", m.Resolution, m.Ts, age)
		}
		if !old && !found {
			t.Errorf("%s row %s (%s old) was pruned too early", m.Resolution, m.Ts, age)
		}
	}
}

func mustParse(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// The loop runs CollectOnce + RollUpOnce per tick with the interval from
// the function.
func TestStartLoop(t *testing.T) {
	r := newFakeRunner()
	r.stats = ""
	r.ps = ""
	proc := map[string]string{
		"loadavg": "0.00 0.00 0.00 1/1 1\n", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
	}
	c, st, cfg := newTestCollector(t, r, proc)
	r.dfOut[cfg.StateDir] = "1B-blocks       Avail\n100 25\n"
	testEnvPair(t, st)

	c.Start(func() time.Duration { return 20 * time.Millisecond })
	// The loop ends before the store is closed (the cleanups run in the
	// opposite order): a collector that keeps running against a closed
	// database only logs errors.
	t.Cleanup(c.Stop)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r.count("docker ps") >= 3 {
			return // three passes ran, the loop works
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the loop ran only %d pass(es), want at least 3", r.count("docker ps"))
	_ = st
}

// Stop ends the loop: after it returns, the collector runs no pass any
// more — the store may be closed without a "sql: database is closed" in
// the journal.
func TestStartLoopStopsCleanly(t *testing.T) {
	r := newFakeRunner()
	r.stats = ""
	r.ps = ""
	proc := map[string]string{
		"loadavg": "0.00 0.00 0.00 1/1 1\n", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
	}
	c, st, cfg := newTestCollector(t, r, proc)
	r.dfOut[cfg.StateDir] = "1B-blocks       Avail\n100 25\n"
	testEnvPair(t, st)

	c.Start(func() time.Duration { return 20 * time.Millisecond })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && r.count("docker ps") == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if r.count("docker ps") == 0 {
		t.Fatal("the loop ran no pass at all")
	}
	c.Stop()
	after := r.count("docker ps")
	time.Sleep(200 * time.Millisecond)
	if now := r.count("docker ps"); now != after {
		t.Errorf("the collector ran %d pass(es) after Stop", now-after)
	}
	// A second Stop must not block (the channel is closed once).
	c.Stop()
}

// TestHostDirsMeasureEachFilesystemOnce: the state directory and the
// Docker root usually share one filesystem; measuring both would double
// capacity and usage.
func TestHostDirsMeasureEachFilesystemOnce(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "docker-root")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	c := &Collector{dockerRoot: sub}
	cfg := config.Defaults()
	cfg.StateDir = dir
	if got := c.hostDirs(cfg); len(got) != 1 || got[0] != dir {
		t.Fatalf("two directories on one filesystem: %v, want only %s", got, dir)
	}
	c.dockerRoot = "/nonexistent-docker-root"
	if got := c.hostDirs(cfg); len(got) != 2 {
		t.Fatalf("a root that cannot be inspected must stay a second entry: %v", got)
	}
}
