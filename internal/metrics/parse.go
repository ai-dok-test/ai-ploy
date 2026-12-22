// Package metrics collects the platform metrics (phase D, spec 07 §4.6):
// one pass runs `docker stats` and `docker ps` for the containers of all
// environments, assigns them over the compose project label, measures the
// disk of every environment and the host, and writes 1m samples. The
// roll-up to 1h rows and the retention live in the store; the loop runs
// both per tick.
//
// The stats output carries no labels (S-D2): the assignment joins the
// 64-hex container id of the stats output with the compose project label
// of the second call. External commands and /proc reads are injectable so
// that the tests feed canned output.
package metrics

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// parseDockerBytes parses the human-readable sizes of docker stats and
// `docker system df`: a decimal number with the unit attached. Docker
// writes binary units (KiB/MiB/GiB/TiB, factor 1024) and decimal units
// (kB/MB/GB/TB, factor 1000) — "372KiB / 4GiB", "12.5MB" and "1.03kB" all
// appear in real output. Plain numbers and "B" are bytes.
func parseDockerBytes(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0, false
	}
	mult := 0.0
	switch strings.TrimSpace(s[i:]) {
	case "", "B":
		mult = 1
	case "KiB":
		mult = 1024
	case "MiB":
		mult = 1024 * 1024
	case "GiB":
		mult = 1024 * 1024 * 1024
	case "TiB":
		mult = 1024 * 1024 * 1024 * 1024
	case "kB", "KB":
		mult = 1e3
	case "MB":
		mult = 1e6
	case "GB":
		mult = 1e9
	case "TB":
		mult = 1e12
	default:
		return 0, false
	}
	return int64(math.Round(v * mult)), true
}

// parsePercent parses a docker stats percentage ("12.34%", 100 = one core).
// parsePercent parses a docker percent value ("12.34%"). NaN, infinity
// and negative values are rejected: a NaN sum would break the JSON
// encoding of /metrics/now mid-response (oracle gate Pass 2), and docker
// never reports a negative share.
func parsePercent(s string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(s), "%"), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

// parseCount parses a plain non-negative integer ("5").
func parseCount(s string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// containerStat is one row of `docker stats --no-stream --format '{{json .}}'`.
type containerStat struct {
	ID       string  // full 64-hex container id (stats field "Container")
	CPU      float64 // 100 % = one core
	MemBytes int64
	MemLimit int64
	Pids     int64
}

// parseStatsOutput parses the JSON lines of one stats call. A record with
// unparsable numbers is skipped, not fatal: one broken line must not cost
// the pass its other 20 containers.
func parseStatsOutput(out []byte) []containerStat {
	var rows []containerStat
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			Container string `json:"Container"`
			CPUPerc   string `json:"CPUPerc"`
			MemUsage  string `json:"MemUsage"`
			PIDs      string `json:"PIDs"`
		}
		if err := json.Unmarshal([]byte(line), &raw); err != nil || raw.Container == "" {
			continue
		}
		cpu, ok := parsePercent(raw.CPUPerc)
		if !ok {
			continue
		}
		used, limit, ok := parseMemUsage(raw.MemUsage)
		if !ok {
			continue
		}
		pids, ok := parseCount(raw.PIDs)
		if !ok {
			continue
		}
		rows = append(rows, containerStat{ID: raw.Container, CPU: cpu, MemBytes: used, MemLimit: limit, Pids: pids})
	}
	return rows
}

// parseMemUsage splits the stats field "372KiB / 4GiB" into used bytes and
// limit bytes.
func parseMemUsage(s string) (int64, int64, bool) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	used, ok1 := parseDockerBytes(parts[0])
	limit, ok2 := parseDockerBytes(parts[1])
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return used, limit, true
}

// parsePSOutput parses
// `docker ps --no-trunc --format '{{.ID}}\t{{.Label "com.docker.compose.project"}}'`
// into container id → compose project label. The fixture of S-D2 carries a
// name column between the two, so the parser joins over the first field
// and reads the label from the last one. Containers without a label are
// dropped: they belong to no compose project and no environment.
func parsePSOutput(out []byte) map[string]string {
	labels := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		id := strings.TrimSpace(fields[0])
		label := strings.TrimSpace(fields[len(fields)-1])
		if id == "" || label == "" {
			continue
		}
		labels[id] = label
	}
	return labels
}

// EnvSample is the summed usage of one group of compose projects (the
// metrics collector groups by environment).
type EnvSample struct {
	CPU      float64
	MemBytes int64
	MemLimit int64
	Pids     int64
}

func (e *EnvSample) add(o containerStat) {
	e.CPU += o.CPU
	e.MemBytes += o.MemBytes
	e.MemLimit += o.MemLimit
	e.Pids += o.Pids
}

// AssignStats sums the container stats per result key. groups maps a
// candidate compose project label to that key; any label may be handed in
// as a candidate — the function knows no naming scheme of its own (the
// names come from internal/deploy, the tests feed the fixture labels).
// Containers without a compose label and containers whose label is no
// candidate are ignored: a foreign container on the host belongs to nobody.
func AssignStats(stats []containerStat, composeLabels map[string]string, groups map[string]string) map[string]EnvSample {
	res := map[string]EnvSample{}
	for _, cs := range stats {
		label, ok := composeLabels[cs.ID]
		if !ok {
			continue
		}
		key, ok := groups[label]
		if !ok {
			continue
		}
		s := res[key]
		s.add(cs)
		res[key] = s
	}
	return res
}
