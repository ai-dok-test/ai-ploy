package store

// The metrics_samples methods (phase D, spec 07 §4.6/§5): round trip,
// latest-per-key window, roll-up task discovery, retention bounds and the
// deployment range query of the statistics endpoint.

import (
	"path/filepath"
	"testing"
	"time"
)

func openMetricsStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st, err := openWith(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"), migrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// The samples round-trip: upsert over the same primary key overwrites the
// minute instead of duplicating it, the series list filters by key and
// range and stays chronological.
func TestMetricSampleRoundTrip(t *testing.T) {
	st := openMetricsStore(t)
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ts := func(min int) time.Time { return base.Add(time.Duration(min) * time.Minute) }
	mk := func(min int, key string, cpu float64, mem int64) MetricSample {
		return MetricSample{
			Resolution: MetricResolutionMinute, Scope: MetricScopeEnv, Key: key,
			Ts: ts(min).Format(RFC3339UTC), CPUAvg: cpu, CPUMax: cpu, MemAvg: mem, MemMax: mem,
		}
	}
	for _, m := range []MetricSample{
		mk(0, "shop/dev", 1, 100),
		mk(1, "shop/dev", 2, 200),
		mk(2, "shop/dev", 3, 300),
		mk(1, "shop/beta", 9, 900),
	} {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	rows, err := st.ListMetricSeries(MetricResolutionMinute, MetricScopeEnv, "shop/dev", ts(0), ts(2))
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %+v err=%v, want 3", rows, err)
	}
	for i, want := range []float64{1, 2, 3} {
		if rows[i].CPUAvg != want || rows[i].Ts != ts(i).Format(RFC3339UTC) {
			t.Errorf("row %d = cpu %v ts %s, want cpu %v ts %s", i, rows[i].CPUAvg, rows[i].Ts, want, ts(i).Format(RFC3339UTC))
		}
	}
	// Another key and another resolution are not matched.
	if rows, _ := st.ListMetricSeries(MetricResolutionMinute, MetricScopeEnv, "shop/beta", ts(0), ts(2)); len(rows) != 1 {
		t.Errorf("beta rows = %d, want 1", len(rows))
	}
	if rows, _ := st.ListMetricSeries(MetricResolutionHour, MetricScopeEnv, "shop/dev", ts(0), ts(2)); len(rows) != 0 {
		t.Errorf("1h rows = %d, want 0", len(rows))
	}
	// Outside the range: excluded.
	if rows, _ := st.ListMetricSeries(MetricResolutionMinute, MetricScopeEnv, "shop/dev", ts(1), ts(2)); len(rows) != 2 {
		t.Errorf("rows in the smaller range = %d, want 2", len(rows))
	}
	// The same primary key overwrites (a repeated pass over the same minute).
	if err := st.UpsertMetricSample(mk(1, "shop/dev", 5, 500)); err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	rows, _ = st.ListMetricSeries(MetricResolutionMinute, MetricScopeEnv, "shop/dev", ts(0), ts(2))
	if len(rows) != 3 || rows[1].CPUAvg != 5 || rows[1].MemAvg != 500 {
		t.Fatalf("rows after overwrite = %+v", rows)
	}
}

// LatestMetricSamples returns the newest row per key within the window and
// leaves keys without a recent row out.
func TestLatestMetricSamples(t *testing.T) {
	st := openMetricsStore(t)
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ts := func(min int) time.Time { return base.Add(time.Duration(min) * time.Minute) }
	mk := func(min int, key string, cpu float64) MetricSample {
		return MetricSample{
			Resolution: MetricResolutionMinute, Scope: MetricScopeEnv, Key: key,
			Ts: ts(min).Format(RFC3339UTC), CPUAvg: cpu, CPUMax: cpu,
		}
	}
	for _, m := range []MetricSample{
		mk(1, "shop/dev", 1),
		mk(3, "shop/dev", 3), // the newest row of shop/dev
		mk(2, "shop/beta", 2),
		mk(-1, "old/dev", 0), // outside the window (before the cutoff)
	} {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	rows, err := st.LatestMetricSamples(MetricScopeEnv, 10*time.Minute, ts(10))
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2 (old/dev has no row in the window): %+v", len(rows), rows)
	}
	if rows[0].Key != "shop/beta" || rows[0].CPUAvg != 2 || rows[0].Ts != ts(2).Format(RFC3339UTC) {
		t.Errorf("beta row = %+v", rows[0])
	}
	if rows[1].Key != "shop/dev" || rows[1].CPUAvg != 3 || rows[1].Ts != ts(3).Format(RFC3339UTC) {
		t.Errorf("dev row = %+v", rows[1])
	}
	// A smaller window (ending at minute 4) drops shop/beta as well.
	rows, _ = st.LatestMetricSamples(MetricScopeEnv, time.Minute, ts(4))
	if len(rows) != 1 || rows[0].Key != "shop/dev" {
		t.Errorf("rows in the 1-minute window = %+v", rows)
	}
}

// MetricHoursNeedingRollUp: an hour appears when it ended at least two
// minutes ago, has 1m rows and no 1h row — per scope/key.
func TestMetricHoursNeedingRollUp(t *testing.T) {
	st := openMetricsStore(t)
	hour := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mk := func(min int) MetricSample {
		return MetricSample{Resolution: MetricResolutionMinute, Scope: MetricScopeEnv, Key: "shop/dev",
			Ts: hour.Add(time.Duration(min) * time.Minute).Format(RFC3339UTC)}
	}
	if err := st.UpsertMetricSample(mk(1)); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	// Not yet two minutes past the end of the hour.
	if tasks, _ := st.MetricHoursNeedingRollUp(hour.Add(61 * time.Minute)); len(tasks) != 0 {
		t.Fatalf("tasks 61 min after the hour start = %+v, want none", tasks)
	}
	tasks, err := st.MetricHoursNeedingRollUp(hour.Add(62 * time.Minute))
	if err != nil || len(tasks) != 1 || tasks[0].Key != "shop/dev" || !tasks[0].Hour.Equal(hour) {
		t.Fatalf("tasks = %+v err=%v, want the shop/dev hour", tasks, err)
	}
	// Once the 1h row exists the hour is done.
	if err := st.RollUpMetricHour(MetricScopeEnv, "shop/dev", hour); err != nil {
		t.Fatalf("roll up: %v", err)
	}
	if tasks, _ := st.MetricHoursNeedingRollUp(hour.Add(62 * time.Minute)); len(tasks) != 0 {
		t.Fatalf("tasks after the roll-up = %+v, want none", tasks)
	}
	// Another key with rows in the same hour still needs its roll-up: the
	// list works per scope/key, not per hour.
	if err := st.UpsertMetricSample(MetricSample{Resolution: MetricResolutionMinute, Scope: MetricScopeEnv,
		Key: "shop/beta", Ts: hour.Add(time.Minute).Format(RFC3339UTC)}); err != nil {
		t.Fatalf("upsert beta: %v", err)
	}
	if tasks, _ := st.MetricHoursNeedingRollUp(hour.Add(62 * time.Minute)); len(tasks) != 1 || tasks[0].Key != "shop/beta" {
		t.Fatalf("tasks = %+v, want only shop/beta", tasks)
	}
}

// RollUpMetricHour computes the averages/maxima of the existing minute
// rows (a missing minute counts as nothing) and writes them as upsert.
func TestRollUpMetricHour(t *testing.T) {
	st := openMetricsStore(t)
	hour := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mk := func(min int, cpu float64, mem int64, extra string) MetricSample {
		return MetricSample{Resolution: MetricResolutionMinute, Scope: MetricScopeEnv, Key: "shop/dev",
			Ts:     hour.Add(time.Duration(min) * time.Minute).Format(RFC3339UTC),
			CPUAvg: cpu, CPUMax: cpu, MemAvg: mem, MemMax: mem, MemLimit: 1 << 30, Pids: 5, Disk: mem, Extra: extra}
	}
	for _, m := range []MetricSample{mk(1, 2, 100, ""), mk(2, 4, 300, ""), mk(5, 6, 200, `{"load1":0.5}`)} {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	if err := st.RollUpMetricHour(MetricScopeEnv, "shop/dev", hour); err != nil {
		t.Fatalf("roll up: %v", err)
	}
	rows, err := st.ListMetricSeries(MetricResolutionHour, MetricScopeEnv, "shop/dev", hour, hour)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %+v err=%v, want the 1h row", rows, err)
	}
	h := rows[0]
	if h.Ts != hour.Format(RFC3339UTC) || h.CPUAvg != 4 || h.CPUMax != 6 || h.MemAvg != 200 || h.MemMax != 300 {
		t.Errorf("hour row = cpu %v/%v mem %d/%d ts %s, want 4/6 200/300", h.CPUAvg, h.CPUMax, h.MemAvg, h.MemMax, h.Ts)
	}
	if h.Pids != 5 || h.Disk != 300 || h.MemLimit != 1<<30 {
		t.Errorf("hour row = pids %d disk %d limit %d, want maxima 5/300/1GiB", h.Pids, h.Disk, h.MemLimit)
	}
	if h.Extra != `{"load1":0.5}` {
		t.Errorf("extra = %q, want the extra of the newest minute row", h.Extra)
	}
	// Rolling up an hour without rows is a no-op (the caller races a prune).
	if err := st.RollUpMetricHour(MetricScopeEnv, "shop/dev", hour.Add(time.Hour)); err != nil {
		t.Fatalf("empty hour roll-up: %v", err)
	}
}

// PruneMetricSamples deletes 1m rows older than 7 days and 1h rows older
// than 90 days; everything younger stays.
func TestPruneMetricSamples(t *testing.T) {
	st := openMetricsStore(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mk := func(res string, ts time.Time) MetricSample {
		return MetricSample{Resolution: res, Scope: MetricScopeEnv, Key: "shop/dev", Ts: ts.Format(RFC3339UTC)}
	}
	oldMinute := mk(MetricResolutionMinute, now.Add(-8*24*time.Hour))
	edgeMinute := mk(MetricResolutionMinute, now.Add(-7*24*time.Hour+time.Minute))
	oldHour := mk(MetricResolutionHour, now.Add(-91*24*time.Hour))
	edgeHour := mk(MetricResolutionHour, now.Add(-90*24*time.Hour+time.Hour))
	for _, m := range []MetricSample{oldMinute, edgeMinute, oldHour, edgeHour} {
		if err := st.UpsertMetricSample(m); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	if err := st.PruneMetricSamples(now); err != nil {
		t.Fatalf("prune: %v", err)
	}
	found := func(m MetricSample) bool {
		rows, _ := st.ListMetricSeries(m.Resolution, MetricScopeEnv, "shop/dev", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), now)
		for _, row := range rows {
			if row.Ts == m.Ts {
				return true
			}
		}
		return false
	}
	if found(oldMinute) {
		t.Error("the 1m row 8 days old survived the retention")
	}
	if !found(edgeMinute) {
		t.Error("the 1m row one minute inside the 7 days was pruned")
	}
	if found(oldHour) {
		t.Error("the 1h row 91 days old survived the retention")
	}
	if !found(edgeHour) {
		t.Error("the 1h row one hour inside the 90 days was pruned")
	}
}

// ListDeploymentsForMetrics filters the range, project and environment
// kind (the deployments table is read by the statistics endpoint).
func TestListDeploymentsForMetrics(t *testing.T) {
	st := openMetricsStore(t)
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	dep := func(id, project, env string, started time.Time) Deployment {
		return Deployment{ID: id, Project: project, Env: env, State: "succeeded", StartedAt: started.Format(RFC3339UTC)}
	}
	// CreateDeployment stamps started_at itself; the range query is tested
	// against fixed values, so the rows are inserted directly.
	insert := func(d Deployment) error {
		_, err := st.db.Exec(`INSERT INTO deployments(id,project,env,branch,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			d.ID, d.Project, d.Env, d.Branch, d.Ref, d.SHA, d.Source, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.TriggeredBy, d.StartedAt)
		return err
	}
	for _, d := range []Deployment{
		dep("dep_1", "shop", "dev", base),
		dep("dep_2", "shop", "beta", base.Add(time.Hour)),
		dep("dep_3", "other", "dev", base.Add(2*time.Hour)),
		dep("dep_4", "shop", "dev", base.Add(-time.Hour)),
	} {
		if err := insert(d); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	rows, err := st.ListDeploymentsForMetrics(base.Add(-24*time.Hour), base.Add(24*time.Hour), "", "")
	if err != nil || len(rows) != 4 {
		t.Fatalf("all rows = %d err=%v, want 4", len(rows), err)
	}
	if rows[0].ID != "dep_4" || rows[3].ID != "dep_3" {
		t.Errorf("order = %s..%s, want chronological", rows[0].ID, rows[3].ID)
	}
	if rows, _ = st.ListDeploymentsForMetrics(base, base.Add(24*time.Hour), "", ""); len(rows) != 3 {
		t.Errorf("range rows = %d, want 3", len(rows))
	}
	if rows, _ = st.ListDeploymentsForMetrics(base.Add(-24*time.Hour), base.Add(24*time.Hour), "shop", ""); len(rows) != 3 {
		t.Errorf("project rows = %d, want 3", len(rows))
	}
	if rows, _ = st.ListDeploymentsForMetrics(base.Add(-24*time.Hour), base.Add(24*time.Hour), "shop", "beta"); len(rows) != 1 || rows[0].ID != "dep_2" {
		t.Fatalf("env rows = %+v, want dep_2", rows)
	}
}
