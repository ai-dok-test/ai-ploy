package store

// Metrics samples (phase D, spec 07 §4.6/§5): one table, two resolutions.
// The collector writes 1m rows (kept 7 days), the roll-up folds them into
// 1h rows (kept 90 days, average and maximum of the minute rows of the
// hour). Rows of destroyed environments stay until the retention removes
// them — the history of an environment survives its destruction.
//
// The ts values are RFC 3339 UTC truncated to the minute (1m) or the hour
// (1h); every range query compares the same fixed-length strings, so the
// lexicographic comparison of the TEXT column is a chronological one.

import (
	"math"
	"time"
)

// Resolutions and scopes of metrics_samples.
const (
	MetricResolutionMinute = "1m"
	MetricResolutionHour   = "1h"
	MetricScopeEnv         = "env"
	MetricScopeHost        = "host"
)

// MetricSample is one row of metrics_samples. Env rows use CPUAvg/CPUMax
// (a single sample writes the same value in both), host rows use
// MemAvg/MemLimit and Extra (the JSON blob with load average and the
// docker system df values); the roll-up fills the averages and maxima.
type MetricSample struct {
	Resolution string // MetricResolutionMinute | MetricResolutionHour
	Scope      string // MetricScopeEnv | MetricScopeHost
	Key        string // "project/kind", "project/kind@branch" or "local"
	Ts         string // RFC 3339 UTC
	CPUAvg     float64
	CPUMax     float64
	MemAvg     int64
	MemMax     int64
	MemLimit   int64
	Pids       int64
	Disk       int64
	DiskLimit  int64
	Extra      string // JSON (host rows)
}

const metricCols = `resolution,scope,key,ts,cpu_avg,cpu_max,mem_avg,mem_max,mem_limit,pids,disk,disk_limit,extra`

func scanMetricSample(row interface{ Scan(...any) error }) (MetricSample, bool) {
	var m MetricSample
	if err := row.Scan(&m.Resolution, &m.Scope, &m.Key, &m.Ts, &m.CPUAvg, &m.CPUMax, &m.MemAvg, &m.MemMax,
		&m.MemLimit, &m.Pids, &m.Disk, &m.DiskLimit, &m.Extra); err != nil {
		return MetricSample{}, false
	}
	return m, true
}

// UpsertMetricSample writes one sample; the primary key
// (resolution,scope,key,ts) makes the write idempotent — a repeated pass
// overwrites the same minute instead of duplicating it.
func (s *Store) UpsertMetricSample(m MetricSample) error {
	_, err := s.db.Exec(`INSERT INTO metrics_samples(`+metricCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(resolution,scope,key,ts) DO UPDATE SET
			cpu_avg=excluded.cpu_avg, cpu_max=excluded.cpu_max,
			mem_avg=excluded.mem_avg, mem_max=excluded.mem_max,
			mem_limit=excluded.mem_limit, pids=excluded.pids,
			disk=excluded.disk, disk_limit=excluded.disk_limit, extra=excluded.extra`,
		m.Resolution, m.Scope, m.Key, m.Ts, m.CPUAvg, m.CPUMax, m.MemAvg, m.MemMax,
		m.MemLimit, m.Pids, m.Disk, m.DiskLimit, m.Extra)
	return err
}

// ListMetricSeries returns the samples of one series in chronological
// order, from and to inclusive. from/to are compared as normalized UTC
// RFC 3339 strings (the caller may pass any location).
func (s *Store) ListMetricSeries(resolution, scope, key string, from, to time.Time) ([]MetricSample, error) {
	rows, err := s.db.Query(`SELECT `+metricCols+` FROM metrics_samples
		WHERE resolution=? AND scope=? AND key=? AND ts>=? AND ts<=? ORDER BY ts`,
		resolution, scope, key, from.UTC().Format(RFC3339UTC), to.UTC().Format(RFC3339UTC))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricSample
	for rows.Next() {
		if m, ok := scanMetricSample(rows); ok {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

// LatestMetricSamples returns the newest 1m row of every key of the scope
// within the window (now-within … now). GET /metrics/now reads it with a
// window of two collection intervals: a key without a row in the window is
// currently not collected and is left out.
func (s *Store) LatestMetricSamples(scope string, within time.Duration, now time.Time) ([]MetricSample, error) {
	cutoff := now.UTC().Add(-within).Format(RFC3339UTC)
	rows, err := s.db.Query(`SELECT `+metricCols+` FROM metrics_samples m
		WHERE m.resolution='1m' AND m.scope=? AND m.ts>=?
		  AND m.ts=(SELECT MAX(m2.ts) FROM metrics_samples m2
		            WHERE m2.resolution='1m' AND m2.scope=m.scope AND m2.key=m.key AND m2.ts>=?)
		ORDER BY m.key`,
		scope, cutoff, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricSample
	for rows.Next() {
		if m, ok := scanMetricSample(rows); ok {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

// MetricRollUpTask is one (scope, key, hour) whose 1m rows still need
// their 1h row.
type MetricRollUpTask struct {
	Scope string
	Key   string
	Hour  time.Time
}

// MetricHoursNeedingRollUp returns the hours that ended at least two
// minutes ago, have 1m rows and no 1h row yet — per (scope, key): a series
// that stopped mid-hour keeps rolling up its last full hour. The two
// minutes wait for the last sample of the hour: a pass that lands shortly
// after the full hour writes the ts of that minute.
func (s *Store) MetricHoursNeedingRollUp(now time.Time) ([]MetricRollUpTask, error) {
	rows, err := s.db.Query(`SELECT DISTINCT scope, key, substr(ts,1,13) FROM metrics_samples WHERE resolution='1m'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []MetricRollUpTask
	for rows.Next() {
		var scope, key, prefix string
		if err := rows.Scan(&scope, &key, &prefix); err != nil {
			return nil, err
		}
		hour, err := time.Parse("2006-01-02T15", prefix)
		if err != nil {
			continue // a ts that is not a UTC minute timestamp is never rolled up
		}
		hour = hour.UTC()
		// The hour must have ended at least two minutes ago.
		if hour.Add(time.Hour + 2*time.Minute).After(now.UTC()) {
			continue
		}
		if seen[scope+"\x00"+key+"\x00"+prefix] {
			continue
		}
		seen[scope+"\x00"+key+"\x00"+prefix] = true
		var one int
		if err := s.db.QueryRow(`SELECT 1 FROM metrics_samples WHERE resolution='1h' AND scope=? AND key=? AND ts=?`,
			scope, key, hour.Format(RFC3339UTC)).Scan(&one); err == nil {
			continue // already rolled up: an hour is rolled up exactly once
		}
		out = append(out, MetricRollUpTask{Scope: scope, Key: key, Hour: hour})
	}
	return out, rows.Err()
}

// RollUpMetricHour folds the 1m rows of one (scope, key, hour) into the 1h
// row: average and maximum over the rows that exist — a missing minute is
// not counted as zero. mem_limit, pids and disk carry the maximum of the
// hour (limits and disk grow, the peak is the interesting value); extra
// comes from the newest minute row. The write is an upsert so that the
// collector can call it without a prior existence check.
func (s *Store) RollUpMetricHour(scope, key string, hour time.Time) error {
	hour = hour.UTC()
	from := hour.Format(RFC3339UTC)
	to := hour.Add(time.Hour).Format(RFC3339UTC)
	var n int
	var cpuAvg, memAvg float64
	var cpuMax float64
	var memMax, memLimit, pids, disk, diskLimit int64
	// COALESCE for the empty hour: the aggregates over no rows are NULL
	// and the scan must not fail before the n==0 check below.
	err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(AVG(cpu_avg),0), COALESCE(MAX(cpu_max),0), COALESCE(AVG(mem_avg),0), COALESCE(MAX(mem_max),0),
		COALESCE(MAX(mem_limit),0), COALESCE(MAX(pids),0), COALESCE(MAX(disk),0), COALESCE(MAX(disk_limit),0)
		FROM metrics_samples WHERE resolution='1m' AND scope=? AND key=? AND ts>=? AND ts<?`,
		scope, key, from, to).Scan(&n, &cpuAvg, &cpuMax, &memAvg, &memMax, &memLimit, &pids, &disk, &diskLimit)
	if err != nil {
		return err
	}
	if n == 0 {
		return nil // nothing to fold (the caller races a prune)
	}
	var extra string
	if err := s.db.QueryRow(`SELECT extra FROM metrics_samples
		WHERE resolution='1m' AND scope=? AND key=? AND ts>=? AND ts<? ORDER BY ts DESC LIMIT 1`,
		scope, key, from, to).Scan(&extra); err != nil {
		extra = ""
	}
	return s.UpsertMetricSample(MetricSample{
		Resolution: MetricResolutionHour, Scope: scope, Key: key, Ts: from,
		CPUAvg: cpuAvg, CPUMax: cpuMax,
		MemAvg: int64(math.Round(memAvg)), MemMax: memMax, MemLimit: memLimit,
		Pids: pids, Disk: disk, DiskLimit: diskLimit, Extra: extra,
	})
}

// PruneMetricSamples applies the retention (spec 07 §10): 1m rows are kept
// for 7 days, 1h rows for 90 days; anything younger stays.
func (s *Store) PruneMetricSamples(now time.Time) error {
	minuteCutoff := now.UTC().Add(-7 * 24 * time.Hour).Format(RFC3339UTC)
	if _, err := s.db.Exec(`DELETE FROM metrics_samples WHERE resolution='1m' AND ts<?`, minuteCutoff); err != nil {
		return err
	}
	hourCutoff := now.UTC().Add(-90 * 24 * time.Hour).Format(RFC3339UTC)
	_, err := s.db.Exec(`DELETE FROM metrics_samples WHERE resolution='1h' AND ts<?`, hourCutoff)
	return err
}

// ListDeploymentsForMetrics returns the deployments of a time range
// (started_at), optionally filtered by project and environment kind. It
// lives in this file because the metrics feature is the only caller and
// the store files of the other Pass 2 lanes are frozen; deployments.go
// would otherwise be its home.
func (s *Store) ListDeploymentsForMetrics(from, to time.Time, project, env string) ([]Deployment, error) {
	q := `SELECT ` + depCols + ` FROM deployments WHERE started_at>=? AND started_at<=?`
	args := []any{from.UTC().Format(RFC3339UTC), to.UTC().Format(RFC3339UTC)}
	if project != "" {
		q += ` AND project=?`
		args = append(args, project)
	}
	if env != "" {
		q += ` AND env=?`
		args = append(args, env)
	}
	q += ` ORDER BY started_at`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		if d, ok := scanDeployment(rows); ok {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// RFC3339UTC is the ts format of metrics_samples and deployments: fixed
// length UTC second resolution, comparable as TEXT.
const RFC3339UTC = "2006-01-02T15:04:05Z"
