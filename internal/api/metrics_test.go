package api

// The metrics endpoints (phase D, spec 07 §4.6): now, series, deployment
// statistics, exports and the range limits.

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"aiploy/internal/store"
)

// seedMetric writes one 1m sample with the given values.
func seedMetric(t *testing.T, st *store.Store, res, scope, key string, ts time.Time, cpu float64, mem int64, extra string) {
	t.Helper()
	if err := st.UpsertMetricSample(store.MetricSample{
		Resolution: res, Scope: scope, Key: key, Ts: ts.Format(time.RFC3339),
		CPUAvg: cpu, CPUMax: cpu, MemAvg: mem, MemMax: mem, MemLimit: 1 << 30, Pids: 4, Disk: 4096, Extra: extra,
	}); err != nil {
		t.Fatalf("seed metric: %v", err)
	}
}

// getRaw performs a GET and returns status, headers and body (the exports
// are streams, not JSON).
func (e testEnv) getRaw(t *testing.T, path, token string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// seedShop creates a project with a default and a branch environment.
func seedShop(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	if _, err := st.CreateEnvironment("shop", "dev", "", "lan"); err != nil {
		t.Fatalf("create dev: %v", err)
	}
	if _, err := st.CreateEnvironment("shop", "dev", "feature/x", "lan"); err != nil {
		t.Fatalf("create branch env: %v", err)
	}
}

// GET /v1/metrics/now: the latest rows within two collection intervals,
// host and environments; agents get 403; stale rows stay out.
func TestMetricsNow(t *testing.T) {
	e := setup(t)
	seedShop(t, e.st)
	now := time.Now()
	hostExtra := `{"load1":1.25,"images_bytes":500,"build_cache_bytes":600,"containers":3,"volumes_bytes":700}`
	seedMetric(t, e.st, "1m", "host", "local", now.Truncate(time.Minute), 0, 1000, hostExtra)
	seedMetric(t, e.st, "1m", "env", "shop/dev", now.Truncate(time.Minute), 1.5, 42, "")
	// A row two hours old must not appear.
	seedMetric(t, e.st, "1m", "env", "shop/dev@feature/x", now.Add(-2*time.Hour), 9, 9, "")

	code, m := e.do(t, "GET", "/v1/metrics/now", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET /v1/metrics/now code=%d m=%v", code, m)
	}
	host, _ := m["host"].(map[string]any)
	if host == nil {
		t.Fatal("the host entry is missing")
	}
	if host["load1"] != 1.25 || host["images_bytes"] != 500.0 || host["disk_bytes"] != 4096.0 {
		t.Errorf("host = %v", host)
	}
	envs, _ := m["environments"].([]any)
	if len(envs) != 1 {
		t.Fatalf("%d environments, want 1 (the stale branch row stays out): %v", len(envs), m)
	}
	env := envs[0].(map[string]any)
	if env["key"] != "shop/dev" || env["cpu_percent"] != 1.5 || env["mem_bytes"] != 42.0 ||
		env["pids"] != 4.0 || env["disk_bytes"] != 4096.0 || env["project"] != "shop" || env["env"] != "dev" {
		t.Errorf("environment entry = %v", env)
	}
	if env["branch"] != nil {
		t.Errorf("a default environment must not carry a branch: %v", env)
	}

	// Agents have no access (operator only).
	if code, _ := e.do(t, "GET", "/v1/metrics/now", e.agent, nil); code != 403 {
		t.Fatalf("agent GET /v1/metrics/now code=%d, want 403", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/now", "", nil); code != 401 {
		t.Fatalf("anonymous code=%d, want 401", code)
	}
}

// GET /v1/metrics/series: env series (default and branch environments) and
// host series with the extra values; unknown parameters are 400/404.
func TestMetricsSeries(t *testing.T) {
	e := setup(t)
	seedShop(t, e.st)
	now := time.Now()
	minute := now.Truncate(time.Minute)
	seedMetric(t, e.st, "1m", "env", "shop/dev", minute.Add(-2*time.Minute), 1, 100, "")
	seedMetric(t, e.st, "1m", "env", "shop/dev", minute.Add(-time.Minute), 2, 200, "")
	seedMetric(t, e.st, "1m", "env", "shop/dev", minute, 3, 300, "")
	seedMetric(t, e.st, "1m", "env", "shop/dev@feature/x", minute, 7, 700, "")
	seedMetric(t, e.st, "1m", "host", "local", minute, 0, 1000,
		`{"load1":0.75,"images_bytes":1234,"build_cache_bytes":5678,"containers":9,"volumes_bytes":0}`)

	from := now.Add(-time.Hour).UTC().Format(time.RFC3339)
	to := now.Add(time.Hour).UTC().Format(time.RFC3339)

	code, m := e.do(t, "GET", "/v1/metrics/series?scope=env&project=shop&env=dev&from="+from+"&to="+to, e.oper, nil)
	if code != 200 {
		t.Fatalf("series env code=%d m=%v", code, m)
	}
	if m["resolution"] != "1m" {
		t.Errorf("resolution = %v, want 1m (default)", m["resolution"])
	}
	series, _ := m["series"].([]any)
	if len(series) != 3 {
		t.Fatalf("%d rows, want 3", len(series))
	}
	first := series[0].(map[string]any)
	if first["cpu_percent"] != 1.0 || first["mem_bytes"] != 100.0 || first["mem_limit_bytes"] != 1073741824.0 ||
		first["pids"] != 4.0 || first["disk_bytes"] != 4096.0 {
		t.Errorf("first row = %v", first)
	}

	// The branch environment resolves over the env name dev-feature-x to
	// the key project/kind@branch.
	code, m = e.do(t, "GET", "/v1/metrics/series?scope=env&project=shop&env=dev-feature-x&from="+from+"&to="+to, e.oper, nil)
	if code != 200 {
		t.Fatalf("series branch code=%d m=%v", code, m)
	}
	series, _ = m["series"].([]any)
	if len(series) != 1 || series[0].(map[string]any)["cpu_percent"] != 7.0 {
		t.Fatalf("branch series = %v", series)
	}

	// The host series carries the extra values.
	code, m = e.do(t, "GET", "/v1/metrics/series?scope=host&from="+from+"&to="+to, e.oper, nil)
	if code != 200 {
		t.Fatalf("series host code=%d m=%v", code, m)
	}
	series, _ = m["series"].([]any)
	if len(series) != 1 {
		t.Fatalf("%d host rows, want 1", len(series))
	}
	host := series[0].(map[string]any)
	if host["load1"] != 0.75 || host["images_bytes"] != 1234.0 || host["build_cache_bytes"] != 5678.0 ||
		host["disk_bytes"] != 4096.0 || host["mem_bytes"] != 1000.0 {
		t.Errorf("host row = %v", host)
	}

	// The 1h resolution returns the hour rows.
	seedMetric(t, e.st, "1h", "env", "shop/dev", minute.Truncate(time.Hour), 2, 200, "")
	code, m = e.do(t, "GET", "/v1/metrics/series?scope=env&project=shop&env=dev&resolution=1h&from="+from+"&to="+to, e.oper, nil)
	if code != 200 {
		t.Fatalf("series 1h code=%d", code)
	}
	series, _ = m["series"].([]any)
	if len(series) != 1 || m["resolution"] != "1h" {
		t.Errorf("1h series = %v (resolution %v), want one row", series, m["resolution"])
	}

	// Unknown scope / missing parameters / unknown environment.
	if code, _ := e.do(t, "GET", "/v1/metrics/series?scope=all", e.oper, nil); code != 400 {
		t.Errorf("unknown scope code=%d, want 400", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/series?scope=env", e.oper, nil); code != 400 {
		t.Errorf("scope=env without project/env code=%d, want 400", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/series?scope=env&project=nope&env=dev", e.oper, nil); code != 404 {
		t.Errorf("unknown environment code=%d, want 404", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/series?scope=env&project=shop&env=gamma", e.oper, nil); code != 404 {
		t.Errorf("unknown env name code=%d, want 404", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/series?scope=env&project=shop&env=dev", e.agent, nil); code != 403 {
		t.Errorf("agent code=%d, want 403", code)
	}
}

// The range limits: 90 days at most, 1m refused beyond 7 days with a hint,
// garbage times refused. from/to are both given so that the span is exact
// (a handler-side now would add a few microseconds and flip the boundary).
func TestMetricsSeriesRangeLimits(t *testing.T) {
	e := setup(t)
	seedShop(t, e.st)
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	tcs := []struct {
		name, query string
		want        int
	}{
		{"91 days 1h", "scope=host&resolution=1h&from=" + now.Add(-91*day).Format(time.RFC3339) + "&to=" + now.Format(time.RFC3339), 400},
		{"90 days 1h", "scope=host&resolution=1h&from=" + now.Add(-90*day).Format(time.RFC3339) + "&to=" + now.Format(time.RFC3339), 200},
		{"8 days 1m", "scope=host&resolution=1m&from=" + now.Add(-8*day).Format(time.RFC3339) + "&to=" + now.Format(time.RFC3339), 400},
		{"7 days 1m", "scope=host&resolution=1m&from=" + now.Add(-7*day).Format(time.RFC3339) + "&to=" + now.Format(time.RFC3339), 200},
		{"bad from", "scope=host&from=yesterday", 400},
		{"to before from", "scope=host&from=" + now.Format(time.RFC3339) + "&to=" + now.Add(-time.Hour).Format(time.RFC3339), 400},
		{"bad resolution", "scope=host&resolution=5m", 400},
	}
	for _, tc := range tcs {
		code, m := e.do(t, "GET", "/v1/metrics/series?"+tc.query, e.oper, nil)
		if code != tc.want {
			t.Errorf("%s: code=%d, want %d (m=%v)", tc.name, code, tc.want, m)
		}
		if tc.want == 400 && tc.name == "8 days 1m" {
			if errm, _ := m["error"].(map[string]any); errm["hint"] == "" {
				t.Errorf("the 1m refusal must carry a hint: %v", m)
			}
		}
	}
}

// deploymentFixture inserts deployments with fixed durations. started_at
// is stamped by CreateDeployment with now(); the finished_at values are
// relative to it, so every deployment is inside the default 24-hour range
// and the durations are exactly 10/30/50/20 seconds.
func deploymentFixture(t *testing.T, st *store.Store) {
	t.Helper()
	dep := func(id, project, env, state, errorCode string, dur time.Duration) {
		if err := st.CreateDeployment(store.Deployment{
			ID: id, Project: project, Env: env, State: "queued", Source: "agent",
		}); err != nil {
			t.Fatalf("create deployment: %v", err)
		}
		d, _ := st.DeploymentByID(id)
		d.State = state
		d.ErrorCode = errorCode
		if errorCode != "" {
			d.ErrorMessage = "boom"
		}
		if state != "running" {
			d.FinishedAt = time.Now().Add(dur).Format(time.RFC3339)
		}
		if err := st.UpdateDeployment(d); err != nil {
			t.Fatalf("update deployment: %v", err)
		}
	}
	dep("dep_a", "shop", "beta", "succeeded", "", 10*time.Second)
	dep("dep_b", "shop", "beta", "succeeded", "", 30*time.Second)
	dep("dep_c", "shop", "dev", "succeeded", "", 50*time.Second)
	dep("dep_d", "shop", "beta", "failed", "build_failed", 20*time.Second)
	dep("dep_e", "other", "dev", "running", "", 0)
}

// GET /v1/metrics/deployments: total, by_state, p50/p95 of the succeeded
// durations, failures per code, per_day and per_environment; filters.
func TestMetricsDeployments(t *testing.T) {
	e := setup(t)
	deploymentFixture(t, e.st)

	code, m := e.do(t, "GET", "/v1/metrics/deployments", e.oper, nil)
	if code != 200 {
		t.Fatalf("deployments code=%d m=%v", code, m)
	}
	if m["total"] != 5.0 {
		t.Errorf("total = %v, want 5", m["total"])
	}
	byState, _ := m["by_state"].(map[string]any)
	if byState["succeeded"] != 3.0 || byState["failed"] != 1.0 || byState["running"] != 1.0 {
		t.Errorf("by_state = %v", byState)
	}
	// Durations 10, 30, 50 seconds: p50 = 30 (lower median), p95 = 50.
	if m["p50_seconds"] != 30.0 || m["p95_seconds"] != 50.0 {
		t.Errorf("p50 = %v p95 = %v, want 30/50", m["p50_seconds"], m["p95_seconds"])
	}
	failures, _ := m["failures"].(map[string]any)
	if failures["build_failed"] != 1.0 || len(failures) != 1 {
		t.Errorf("failures = %v", failures)
	}
	perDay, _ := m["per_day"].(map[string]any)
	if perDay[time.Now().UTC().Format("2006-01-02")] != 5.0 {
		t.Errorf("per_day = %v", perDay)
	}
	perEnv, _ := m["per_environment"].(map[string]any)
	if perEnv["shop/beta"] != 3.0 || perEnv["shop/dev"] != 1.0 || perEnv["other/dev"] != 1.0 {
		t.Errorf("per_environment = %v", perEnv)
	}

	// Filters: only the shop/beta deployments (two succeeded: 10s and 30s,
	// one failed).
	code, m = e.do(t, "GET", "/v1/metrics/deployments?project=shop&env=beta", e.oper, nil)
	if code != 200 || m["total"] != 3.0 {
		t.Fatalf("filtered deployments = %v %v, want total 3", code, m["total"])
	}
	if m["p50_seconds"] != 10.0 || m["p95_seconds"] != 30.0 {
		t.Errorf("filtered p50/p95 = %v/%v, want 10/30", m["p50_seconds"], m["p95_seconds"])
	}
	// An empty range contains nothing.
	code, m = e.do(t, "GET", "/v1/metrics/deployments?from="+time.Now().UTC().Add(-48*time.Hour).Format(time.RFC3339)+"&to="+time.Now().UTC().Add(-24*time.Hour).Format(time.RFC3339), e.oper, nil)
	if code != 200 || m["total"] != 0.0 {
		t.Errorf("empty range = %v %v, want total 0", code, m["total"])
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/deployments", e.agent, nil); code != 403 {
		t.Errorf("agent code=%d, want 403", code)
	}
}

// The exports: file download headers, CSV header + one row per sample,
// JSON payloads, deployments statistics, and the metrics.export audit row.
func TestMetricsExport(t *testing.T) {
	e := setup(t)
	seedShop(t, e.st)
	now := time.Now().UTC()
	minute := now.Truncate(time.Minute)
	seedMetric(t, e.st, "1m", "env", "shop/dev", minute, 1.5, 42, "")
	seedMetric(t, e.st, "1m", "host", "local", minute, 0, 1000, `{"load1":0.5,"images_bytes":10,"build_cache_bytes":20,"containers":1,"volumes_bytes":2}`)
	deploymentFixture(t, e.st)

	// Series CSV: header + one row per sample, download headers.
	code, hdr, body := e.getRaw(t, "/v1/metrics/export?format=csv&kind=series&scope=env&project=shop&env=dev", e.oper)
	if code != 200 {
		t.Fatalf("series csv code=%d body=%s", code, body)
	}
	if cd := hdr.Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="aiploy-metrics-series-`) || !strings.HasSuffix(cd, `.csv"`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q", ct)
	}
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d CSV lines, want header + 1 sample: %q", len(lines), body)
	}
	if lines[0] != "ts,key,cpu_percent,mem_bytes,mem_limit_bytes,pids,disk_bytes" {
		t.Errorf("CSV header = %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], minute.Format(time.RFC3339)+",shop/dev,1.5,42,") {
		t.Errorf("CSV row = %q", lines[1])
	}

	// Series JSON: the same shape as /v1/metrics/series.
	code, hdr, body = e.getRaw(t, "/v1/metrics/export?format=json&kind=series&scope=env&project=shop&env=dev", e.oper)
	if code != 200 {
		t.Fatalf("series json code=%d", code)
	}
	if !strings.HasSuffix(hdr.Get("Content-Disposition"), `.json"`) {
		t.Errorf("json Content-Disposition = %q", hdr.Get("Content-Disposition"))
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("series json body: %v (%q)", err, body)
	}
	if payload["resolution"] != "1m" || payload["series"] == nil {
		t.Errorf("series json = %v", payload)
	}

	// Deployments CSV: the statistics as metric/value rows.
	code, hdr, body = e.getRaw(t, "/v1/metrics/export?format=csv&kind=deployments", e.oper)
	if code != 200 {
		t.Fatalf("deployments csv code=%d", code)
	}
	if !strings.HasSuffix(hdr.Get("Content-Disposition"), `.csv"`) {
		t.Errorf("deployments Content-Disposition = %q", hdr.Get("Content-Disposition"))
	}
	for _, want := range []string{"metric,value", "total,5", "by_state.succeeded,3", "p50_seconds,30", "failures.build_failed,1", "per_environment.shop/beta,3"} {
		if !strings.Contains(body, want) {
			t.Errorf("deployments CSV misses %q in %q", want, body)
		}
	}

	// Deployments JSON: the statistics object.
	code, _, body = e.getRaw(t, "/v1/metrics/export?format=json&kind=deployments&project=shop&env=beta", e.oper)
	if code != 200 {
		t.Fatalf("deployments json code=%d", code)
	}
	payload = nil
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("deployments json body: %v", err)
	}
	if payload["total"] != 3.0 {
		t.Errorf("filtered deployments json = %v", payload)
	}

	// The export was audited (metrics.export), the reads were not.
	audit, _ := e.st.ListAudit(1000)
	exports := 0
	for _, entry := range audit {
		if entry["action"] == "metrics.export" {
			exports++
		}
	}
	if exports != 4 {
		t.Errorf("%d metrics.export audit rows, want 4 (one per export)", exports)
	}

	// Unknown parameters are 400; agents get 403.
	if code, _ := e.do(t, "GET", "/v1/metrics/export?format=xml&kind=series&scope=host", e.oper, nil); code != 400 {
		t.Errorf("format=xml code=%d, want 400", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/export?format=csv&kind=todos", e.oper, nil); code != 400 {
		t.Errorf("kind=todos code=%d, want 400", code)
	}
	if code, _ := e.do(t, "GET", "/v1/metrics/export?format=csv&kind=series&scope=all", e.oper, nil); code != 400 {
		t.Errorf("scope=all code=%d, want 400", code)
	}
	if code, _, _ = e.getRaw(t, "/v1/metrics/export?format=csv&kind=series&scope=host", e.agent); code != 403 {
		t.Errorf("agent export code=%d, want 403", code)
	}
}

// The exports obey the same range limits as the endpoints.
func TestMetricsExportRangeLimits(t *testing.T) {
	e := setup(t)
	seedShop(t, e.st)
	now := time.Now().UTC()
	long := now.Add(-91 * 24 * time.Hour).Format(time.RFC3339)
	if code, _, _ := e.getRaw(t, "/v1/metrics/export?format=json&kind=deployments&from="+long, e.oper); code != 400 {
		t.Errorf("91-day deployments export code=%d, want 400", code)
	}
	if code, _, _ := e.getRaw(t, "/v1/metrics/export?format=json&kind=series&scope=host&resolution=1m&from="+now.Add(-8*24*time.Hour).Format(time.RFC3339), e.oper); code != 400 {
		t.Errorf("8-day 1m export code=%d, want 400", code)
	}
}
