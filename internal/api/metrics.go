package api

// The metrics endpoints (phase D, spec 07 §4.6): current values, series,
// deployment statistics and exports. All are operator only and registered
// as reads (s.auth(…, false)); only the exports are audited — they are
// downloads of platform usage data (metrics.export, spec 07 §4.5/§4.6).
//
// The responses carry numbers and names only: no secret values exist in
// metrics_samples, so nothing can leak.

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/store"
)

// metricsHostKey is the key of the local host row (the collector writes
// scope "host", key "local" — internal/metrics.HostKey).
const metricsHostKey = "local"

// Range and retention limits (spec 07 §10): ranges of at most 90 days,
// default 24 h; resolution 1m is kept for 7 days.
const (
	metricsMaxRange = 90 * 24 * time.Hour
	metrics1mKeep   = 7 * 24 * time.Hour
	metricsDefRange = 24 * time.Hour
)

// registerMetricsRoutes registers the routes of spec 07 §4.6.
func (s *Server) registerMetricsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/metrics/now", s.authRead("read.metrics.now", s.metricsNow))
	mux.HandleFunc("GET /v1/metrics/series", s.authRead("read.metrics.series", s.metricsSeries))
	mux.HandleFunc("GET /v1/metrics/deployments", s.authRead("read.metrics.deployments", s.metricsDeployments))
	mux.HandleFunc("GET /v1/metrics/export", s.authRead("read.metrics.export", s.metricsExport))
}

// metricsRange validates from/to/resolution (RFC 3339, at most 90 days,
// 1m refused beyond 7 days with a hint). The response is already written
// when ok is false.
func (s *Server) metricsRange(w http.ResponseWriter, r *http.Request) (from, to time.Time, resolution string, ok bool) {
	q := r.URL.Query()
	now := time.Now()
	from = now.Add(-metricsDefRange)
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", "from must be an RFC 3339 time", "", nil)
			return from, to, "", false
		}
		from = t
	}
	to = now
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", "to must be an RFC 3339 time", "", nil)
			return from, to, "", false
		}
		to = t
	}
	if to.Before(from) {
		writeErr(w, http.StatusBadRequest, "invalid_request", "to is before from", "", nil)
		return from, to, "", false
	}
	if to.Sub(from) > metricsMaxRange {
		writeErr(w, http.StatusBadRequest, "invalid_request", "The time range is larger than 90 days",
			"query at most 90 days per call", nil)
		return from, to, "", false
	}
	resolution = q.Get("resolution")
	if resolution == "" {
		resolution = store.MetricResolutionMinute
	}
	if resolution != store.MetricResolutionMinute && resolution != store.MetricResolutionHour {
		writeErr(w, http.StatusBadRequest, "invalid_request", "resolution must be 1m or 1h", "", nil)
		return from, to, "", false
	}
	if resolution == store.MetricResolutionMinute && to.Sub(from) > metrics1mKeep {
		writeErr(w, http.StatusBadRequest, "invalid_request", "resolution 1m is only kept for 7 days",
			"query at most 7 days with resolution=1m, or use resolution=1h", nil)
		return from, to, "", false
	}
	return from, to, resolution, true
}

// metricsEnvKey resolves project/env to the metrics key of the environment
// — exactly the audit resource format (envResource): project/kind or
// project/kind@branch.
func (s *Server) metricsEnvKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	project := r.URL.Query().Get("project")
	envParam := r.URL.Query().Get("env")
	if project == "" || envParam == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "scope=env needs the project and env parameters", "", nil)
		return "", false
	}
	env, ok := s.resolveEnv(project, envParam)
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "Environment not found", "", nil)
		return "", false
	}
	return envResource(env.Project, env.Kind, env.Branch), true
}

// metricExtraValues parses the extra JSON of a host row (load average and
// the docker system df values); an unparsable blob is zeros, not an error.
func metricExtraValues(raw string) (load1 float64, images, buildCache int64) {
	if raw == "" {
		return 0, 0, 0
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return 0, 0, 0
	}
	if v, ok := m["load1"].(float64); ok {
		load1 = v
	}
	if v, ok := m["images_bytes"].(float64); ok {
		images = int64(v)
	}
	if v, ok := m["build_cache_bytes"].(float64); ok {
		buildCache = int64(v)
	}
	return load1, images, buildCache
}

// envPointJSON is one entry of /metrics/now: project, env and branch are
// read back from the key (project/kind or project/kind@branch).
func envPointJSON(m store.MetricSample) map[string]any {
	project, rest, _ := strings.Cut(m.Key, "/")
	kind, branch, _ := strings.Cut(rest, "@")
	out := map[string]any{
		"key":             m.Key,
		"project":         project,
		"env":             kind,
		"ts":              m.Ts,
		"cpu_percent":     m.CPUAvg,
		"mem_bytes":       m.MemAvg,
		"mem_limit_bytes": m.MemLimit,
		"pids":            m.Pids,
		"disk_bytes":      m.Disk,
	}
	if branch != "" {
		out["branch"] = branch
	}
	return out
}

// hostPointJSON is one host entry (a series point of scope host; the
// load average and the docker system df numbers come from extra).
func hostPointJSON(m store.MetricSample) map[string]any {
	load1, images, buildCache := metricExtraValues(m.Extra)
	return map[string]any{
		"key":               m.Key,
		"ts":                m.Ts,
		"disk_bytes":        m.Disk,
		"disk_limit_bytes":  m.DiskLimit,
		"mem_bytes":         m.MemAvg,
		"mem_limit_bytes":   m.MemLimit,
		"load1":             load1,
		"images_bytes":      images,
		"build_cache_bytes": buildCache,
	}
}

// metricsNow answers GET /v1/metrics/now: the current values of the host
// and of every environment, read from the latest 1m rows within two
// collection intervals (a key without a recent row is currently not
// collected and stays out).
func (s *Server) metricsNow(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	within := 2 * time.Duration(s.Cfg().MetricsIntervalSec) * time.Second
	now := time.Now()
	hostRows, _ := s.st.LatestMetricSamples(store.MetricScopeHost, within, now)
	envRows, _ := s.st.LatestMetricSamples(store.MetricScopeEnv, within, now)
	var host any
	if len(hostRows) > 0 {
		host = hostPointJSON(hostRows[0])
	}
	envs := []map[string]any{}
	for _, m := range envRows {
		envs = append(envs, envPointJSON(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": host, "environments": envs})
}

// seriesEnvPoint is one env series row of the JSON shape of spec 07 §4.6.
func seriesEnvPoint(m store.MetricSample) map[string]any {
	return map[string]any{
		"ts":              m.Ts,
		"cpu_percent":     m.CPUAvg,
		"mem_bytes":       m.MemAvg,
		"mem_limit_bytes": m.MemLimit,
		"pids":            m.Pids,
		"disk_bytes":      m.Disk,
	}
}

// seriesHostPoint is one host series row of the JSON shape of spec 07 §4.6.
func seriesHostPoint(m store.MetricSample) map[string]any {
	load1, images, buildCache := metricExtraValues(m.Extra)
	return map[string]any{
		"ts":                m.Ts,
		"disk_bytes":        m.Disk,
		"disk_limit_bytes":  m.DiskLimit,
		"mem_bytes":         m.MemAvg,
		"mem_limit_bytes":   m.MemLimit,
		"load1":             load1,
		"images_bytes":      images,
		"build_cache_bytes": buildCache,
	}
}

// metricsSeriesPayload builds the series response for the query
// parameters — shared by /v1/metrics/series and the export. The response
// is already written when ok is false.
func (s *Server) metricsSeriesPayload(w http.ResponseWriter, r *http.Request) (resolution, scope string, rows []store.MetricSample, ok bool) {
	if !requireOperator(w, r) {
		return "", "", nil, false
	}
	from, to, resolution, ok := s.metricsRange(w, r)
	if !ok {
		return "", "", nil, false
	}
	scope = r.URL.Query().Get("scope")
	switch scope {
	case store.MetricScopeEnv:
		key, ok := s.metricsEnvKey(w, r)
		if !ok {
			return "", "", nil, false
		}
		rows, err := s.st.ListMetricSeries(resolution, scope, key, from, to)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
			return "", "", nil, false
		}
		return resolution, scope, rows, true
	case store.MetricScopeHost:
		rows, err := s.st.ListMetricSeries(resolution, scope, metricsHostKey, from, to)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
			return "", "", nil, false
		}
		return resolution, scope, rows, true
	default:
		writeErr(w, http.StatusBadRequest, "invalid_request", "scope must be env or host", "", nil)
		return "", "", nil, false
	}
}

// metricsSeries answers GET /v1/metrics/series.
func (s *Server) metricsSeries(w http.ResponseWriter, r *http.Request) {
	resolution, scope, rows, ok := s.metricsSeriesPayload(w, r)
	if !ok {
		return
	}
	series := []map[string]any{}
	for _, m := range rows {
		if scope == store.MetricScopeEnv {
			series = append(series, seriesEnvPoint(m))
		} else {
			series = append(series, seriesHostPoint(m))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"resolution": resolution, "series": series})
}

// percentile returns the ceil(p·n)th value of the sorted set (the lower
// median at p=0.5); 0 for an empty set.
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	idx := int(math.Ceil(p*float64(len(v)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(v) {
		idx = len(v) - 1
	}
	return v[idx]
}

// deploymentStats computes the deployment statistics of spec 07 §4.6 from
// the deployments of a range: total, by_state, durations of the succeeded
// deployments (p50/p95), failures per error code, per day and per
// environment.
func deploymentStats(deps []store.Deployment) map[string]any {
	byState := map[string]int{}
	failures := map[string]int{}
	perDay := map[string]int{}
	perEnv := map[string]int{}
	var durations []float64
	for _, d := range deps {
		byState[d.State]++
		if d.ErrorCode != "" {
			failures[d.ErrorCode]++
		}
		if d.StartedAt != "" {
			if t, err := time.Parse(time.RFC3339, d.StartedAt); err == nil {
				perDay[t.UTC().Format("2006-01-02")]++
			}
		}
		perEnv[d.Project+"/"+d.Env]++
		if d.State == "succeeded" && d.StartedAt != "" && d.FinishedAt != "" {
			start, err1 := time.Parse(time.RFC3339, d.StartedAt)
			finish, err2 := time.Parse(time.RFC3339, d.FinishedAt)
			if err1 == nil && err2 == nil && finish.After(start) {
				durations = append(durations, finish.Sub(start).Seconds())
			}
		}
	}
	return map[string]any{
		"total":           len(deps),
		"by_state":        byState,
		"p50_seconds":     percentile(durations, 0.5),
		"p95_seconds":     percentile(durations, 0.95),
		"failures":        failures,
		"per_day":         perDay,
		"per_environment": perEnv,
	}
}

// metricsDeploymentsStats builds the deployment statistics for the query
// parameters — shared by /v1/metrics/deployments and the export. The
// response is already written when ok is false.
func (s *Server) metricsDeploymentsStats(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	if !requireOperator(w, r) {
		return nil, false
	}
	from, to, _, ok := s.metricsRange(w, r)
	if !ok {
		return nil, false
	}
	deps, err := s.st.ListDeploymentsForMetrics(from, to, r.URL.Query().Get("project"), r.URL.Query().Get("env"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
		return nil, false
	}
	return deploymentStats(deps), true
}

// metricsDeployments answers GET /v1/metrics/deployments.
func (s *Server) metricsDeployments(w http.ResponseWriter, r *http.Request) {
	stats, ok := s.metricsDeploymentsStats(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// csvValue renders one CSV cell (the JSON values of the series rows are
// strings, integers or floats).
func csvValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

func csvRow(row map[string]any, cols []string) []string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = csvValue(row[c])
	}
	return out
}

// envSeriesCSVColumns / hostSeriesCSVColumns are the export columns (the
// JSON field names — the export carries the same numbers as the series).
var (
	envSeriesCSVColumns  = []string{"ts", "key", "cpu_percent", "mem_bytes", "mem_limit_bytes", "pids", "disk_bytes"}
	hostSeriesCSVColumns = []string{"ts", "key", "disk_bytes", "disk_limit_bytes", "mem_bytes", "mem_limit_bytes", "load1", "images_bytes", "build_cache_bytes"}
)

// writeSeriesCSV streams the series as CSV: a header and one row per
// sample.
func writeSeriesCSV(w http.ResponseWriter, scope string, rows []store.MetricSample) {
	cw := csv.NewWriter(w)
	if scope == store.MetricScopeEnv {
		_ = cw.Write([]string{"ts", "key", "cpu_percent", "mem_bytes", "mem_limit_bytes", "pids", "disk_bytes"})
		for _, m := range rows {
			point := seriesEnvPoint(m)
			point["key"] = m.Key
			_ = cw.Write(csvRow(point, envSeriesCSVColumns))
		}
	} else {
		_ = cw.Write([]string{"ts", "key", "disk_bytes", "disk_limit_bytes", "mem_bytes", "mem_limit_bytes", "load1", "images_bytes", "build_cache_bytes"})
		for _, m := range rows {
			point := seriesHostPoint(m)
			point["key"] = m.Key
			_ = cw.Write(csvRow(point, hostSeriesCSVColumns))
		}
	}
	cw.Flush()
}

// sortedKeys makes the deployments CSV deterministic.
func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// writeDeploymentsCSV streams the deployment statistics as CSV: a
// metric/value pair per row.
func writeDeploymentsCSV(w http.ResponseWriter, stats map[string]any) {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"metric", "value"})
	_ = cw.Write([]string{"total", csvValue(stats["total"])})
	byState, _ := stats["by_state"].(map[string]int)
	for _, state := range sortedKeys(byState) {
		_ = cw.Write([]string{"by_state." + state, strconv.Itoa(byState[state])})
	}
	_ = cw.Write([]string{"p50_seconds", csvValue(stats["p50_seconds"])})
	_ = cw.Write([]string{"p95_seconds", csvValue(stats["p95_seconds"])})
	failures, _ := stats["failures"].(map[string]int)
	for _, code := range sortedKeys(failures) {
		_ = cw.Write([]string{"failures." + code, strconv.Itoa(failures[code])})
	}
	perDay, _ := stats["per_day"].(map[string]int)
	for _, day := range sortedKeys(perDay) {
		_ = cw.Write([]string{"per_day." + day, strconv.Itoa(perDay[day])})
	}
	perEnv, _ := stats["per_environment"].(map[string]int)
	for _, env := range sortedKeys(perEnv) {
		_ = cw.Write([]string{"per_environment." + env, strconv.Itoa(perEnv[env])})
	}
	cw.Flush()
}

// metricsExport answers GET /v1/metrics/export: the same parameters as
// series and deployments, as a file download. The payload is built before
// the headers go out — a failing query must not produce a downloaded
// half-file. Every export is audited (metrics.export).
func (s *Server) metricsExport(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	format := r.URL.Query().Get("format")
	kind := r.URL.Query().Get("kind")
	if format != "csv" && format != "json" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "format must be csv or json", "", nil)
		return
	}
	if kind != "series" && kind != "deployments" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "kind must be series or deployments", "", nil)
		return
	}
	filename := fmt.Sprintf("aiploy-metrics-%s-%s.%s", kind, time.Now().UTC().Format("20060102-150405"), format)

	if kind == "series" {
		resolution, scope, rows, ok := s.metricsSeriesPayload(w, r)
		if !ok {
			return
		}
		if format == "csv" {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			s.audit(r, tok, "metrics.export", kind, http.StatusOK)
			w.WriteHeader(http.StatusOK)
			writeSeriesCSV(w, scope, rows)
			return
		}
		series := []map[string]any{}
		for _, m := range rows {
			if scope == store.MetricScopeEnv {
				series = append(series, seriesEnvPoint(m))
			} else {
				series = append(series, seriesHostPoint(m))
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		s.audit(r, tok, "metrics.export", kind, http.StatusOK)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"resolution": resolution, "series": series})
		return
	}

	// kind == deployments
	stats, ok := s.metricsDeploymentsStats(w, r)
	if !ok {
		return
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	s.audit(r, tok, "metrics.export", kind, http.StatusOK)
	w.WriteHeader(http.StatusOK)
	if format == "csv" {
		writeDeploymentsCSV(w, stats)
	} else {
		_ = json.NewEncoder(w).Encode(stats)
	}
}
