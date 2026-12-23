package dashboard

// Metrics page (spec 07 §3, §4.6): time range with presets, resolution
// (1m refused beyond 7 days — the page disables it), the current values,
// server-rendered SVG charts (CPU/memory per environment, disk/memory/load
// of the host), the deployment statistics and the CSV/JSON exports. The
// SVG carries presentation attributes only — no style=, no script, no
// external chart library.

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/hosts"
)

// RegisterMetricsPages registers the metrics page and its export routes.
func RegisterMetricsPages(s *Server) {
	s.Page("/hosts/{id}/metrics", "metrics.html", metricsPage)
	s.Page("/hosts/{id}/metrics/export/series.csv", "metrics.html", metricsExportSeriesCSV)
	s.Page("/hosts/{id}/metrics/export/series.json", "metrics.html", metricsExportSeriesJSON)
	s.Page("/hosts/{id}/metrics/export/deployments.csv", "metrics.html", metricsExportDeploymentsCSV)
	s.Page("/hosts/{id}/metrics/export/deployments.json", "metrics.html", metricsExportDeploymentsJSON)
}

// Range limits (spec 07 §10): ranges up to 90 days, 1m kept for 7 days.
const (
	metricsMaxSpan = 90 * 24 * time.Hour
	metrics1mKeep  = 7 * 24 * time.Hour
)

// metricPresets are the range presets of the page; the label is not a Go
// duration ("30d" does not parse), so the spans live in their own table.
var metricPresets = []string{"24h", "7d", "30d", "90d"}

var metricPresetSpans = map[string]time.Duration{
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour,
	"90d": 90 * 24 * time.Hour,
}

// metricsData is the model of metrics.html.
type metricsData struct {
	Range        string // preset label ("" when from/to were given)
	From, To     string // RFC 3339, as sent to the API and shown in the form
	Resolution   string
	OneMDisabled bool // the select disables the 1m option beyond 7 days
	FormErr      string
	Err          string

	HostNow     []kvRow
	HostChart   *svgChart
	EnvCharts   []envChartView
	Stats       *deployStatsView
	ExportLinks []exportLink
}

// envChartView is one environment chart with its current values.
type envChartView struct {
	Label string
	Chart *svgChart
	CPU   string
	Mem   string
}

// exportLink is one download link of the export section.
type exportLink struct{ Label, Href string }

// parseMetricsQuery validates from/to/resolution (untrusted input). ok is
// false when a value is invalid — the caller must not call the API then.
func parseMetricsQuery(q url.Values) (metricsData, bool) {
	d := metricsData{Range: "24h", Resolution: "1m"}
	if v := q.Get("range"); v != "" {
		ok := false
		for _, p := range metricPresets {
			if p == v {
				ok, d.Range = true, v
				break
			}
		}
		if !ok {
			d.FormErr = "range muss 24h, 7d, 30d oder 90d sein."
			return d, false
		}
	}
	span, ok := metricPresetSpans[d.Range]
	if !ok {
		d.FormErr = "range ist ungültig."
		return d, false
	}
	to := time.Now()
	if v := strings.TrimSpace(q.Get("to")); v != "" {
		t, terr := time.Parse(time.RFC3339, v)
		if terr != nil {
			d.FormErr = "to muss eine RFC-3339-Zeit sein."
			return d, false
		}
		to, d.To, d.Range = t, v, ""
	}
	from := to.Add(-span)
	if v := strings.TrimSpace(q.Get("from")); v != "" {
		t, terr := time.Parse(time.RFC3339, v)
		if terr != nil {
			d.FormErr = "from muss eine RFC-3339-Zeit sein."
			return d, false
		}
		from, d.From, d.Range = t, v, ""
	}
	if to.Before(from) {
		d.FormErr = "to darf nicht vor from liegen."
		return d, false
	}
	if to.Sub(from) > metricsMaxSpan {
		d.FormErr = "Der Zeitraum darf höchstens 90 Tage umfassen."
		return d, false
	}
	d.OneMDisabled = to.Sub(from) > metrics1mKeep
	if v := q.Get("resolution"); v != "" {
		if v != "1m" && v != "1h" {
			d.FormErr = "resolution muss 1m oder 1h sein."
			return d, false
		}
		d.Resolution = v
	}
	if d.Resolution == "1m" && d.OneMDisabled {
		d.FormErr = "Auflösung 1m ist nur für Zeiträume bis 7 Tage verfügbar — bitte 1h wählen."
		return d, false
	}
	if d.From == "" {
		d.From = from.UTC().Format(time.RFC3339)
	}
	if d.To == "" {
		d.To = to.UTC().Format(time.RFC3339)
	}
	return d, true
}

// rangeQuery is the from/to/resolution part of every metrics call.
func (d metricsData) rangeQuery() url.Values {
	return url.Values{"from": {d.From}, "to": {d.To}, "resolution": {d.Resolution}}
}

// humanBytes formats a byte count compactly ("0.5 GiB" style).
func humanBytes(v float64) string {
	if v <= 0 {
		return "0 B"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	u := 0
	for v >= 1024 && u < len(units)-1 {
		v /= 1024
		u++
	}
	return fmt.Sprintf("%.1f %s", v, units[u])
}

// fmtFloat renders a number compactly.
func fmtFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// metricsPage renders the whole metrics view.
func metricsPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d, ok := parseMetricsQuery(r.URL.Query())
	if !ok {
		return d, nil
	}
	hostNow, envRows, apiErr, err := fetchMetricsNow(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	d.HostNow = hostNow

	// Host series chart: disk, memory and load (each line on its own scale,
	// the legend states it).
	hostRows, apiErr, err := fetchHostSeries(cx, d)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	d.HostChart = buildHostChart(hostRows)

	// One chart per environment (at most 8: the page stays small). An
	// environment whose row is gone (destroyed) has no resolvable series —
	// it is skipped instead of failing the whole page.
	for i, e := range envRows {
		if i >= 8 {
			break
		}
		rows, apiErr, err := fetchEnvSeries(cx, d, e.Project, e.Env)
		if err != nil {
			return nil, err
		}
		if apiErr != nil {
			if apiErr.Code == "not_found" {
				continue
			}
			d.Err = apiErrText(apiErr)
			return d, nil
		}
		d.EnvCharts = append(d.EnvCharts, envChartView{
			Label: e.Key,
			Chart: buildEnvChart(rows),
			CPU:   fmtFloat(e.CPU) + " %",
			Mem:   humanBytes(e.Mem),
		})
	}

	stats, apiErr, err := fetchDeployStats(cx, d)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	d.Stats = stats

	// Exports carry the current range explicitly.
	q := d.rangeQuery().Encode()
	base := "/hosts/" + cx.HostID() + "/metrics/export/"
	d.ExportLinks = []exportLink{
		{Label: "Serie (Host) als CSV", Href: base + "series.csv?" + q},
		{Label: "Serie (Host) als JSON", Href: base + "series.json?" + q},
		{Label: "Deployments als CSV", Href: base + "deployments.csv?" + q},
		{Label: "Deployments als JSON", Href: base + "deployments.json?" + q},
	}
	return d, nil
}

// nowRow is one entry of GET /v1/metrics/now.
type nowRow struct {
	Key, Project, Env string
	CPU, Mem, Limit   float64
	Pids              int
	Disk              float64
}

// fetchMetricsNow reads the current values (host row as key/value rows).
func fetchMetricsNow(cx *Context) ([]kvRow, []nowRow, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "metrics/now", nil, nil)
	if err != nil || apiErr != nil {
		return nil, nil, apiErr, err
	}
	var res struct {
		Host *struct {
			Disk      float64 `json:"disk_bytes"`
			DiskLimit float64 `json:"disk_limit_bytes"`
			Mem       float64 `json:"mem_bytes"`
			MemLimit  float64 `json:"mem_limit_bytes"`
			Load1     float64 `json:"load1"`
			Images    float64 `json:"images_bytes"`
			Build     float64 `json:"build_cache_bytes"`
		} `json:"host"`
		Environments []struct {
			Key     string  `json:"key"`
			Project string  `json:"project"`
			Env     string  `json:"env"`
			CPU     float64 `json:"cpu_percent"`
			Mem     float64 `json:"mem_bytes"`
			Limit   float64 `json:"mem_limit_bytes"`
			Pids    int     `json:"pids"`
			Disk    float64 `json:"disk_bytes"`
		} `json:"environments"`
	}
	if !decodeJSON(out, &res) {
		return nil, nil, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	var host []kvRow
	if res.Host != nil {
		host = []kvRow{
			{"Festplatte", humanBytes(res.Host.Disk) + " von " + humanBytes(res.Host.DiskLimit)},
			{"Arbeitsspeicher", humanBytes(res.Host.Mem) + " von " + humanBytes(res.Host.MemLimit)},
			{"Load (1 min)", fmtFloat(res.Host.Load1)},
			{"Docker-Images", humanBytes(res.Host.Images)},
			{"Build-Cache", humanBytes(res.Host.Build)},
		}
	}
	envs := make([]nowRow, 0, len(res.Environments))
	for _, e := range res.Environments {
		envs = append(envs, nowRow{Key: e.Key, Project: e.Project, Env: e.Env,
			CPU: e.CPU, Mem: e.Mem, Limit: e.Limit, Pids: e.Pids, Disk: e.Disk})
	}
	return host, envs, nil, nil
}

// envSeriesPoint is one row of an environment series.
type envSeriesPoint struct {
	TS    string  `json:"ts"`
	CPU   float64 `json:"cpu_percent"`
	Mem   float64 `json:"mem_bytes"`
	Limit float64 `json:"mem_limit_bytes"`
	Disk  float64 `json:"disk_bytes"`
}

// hostSeriesPoint is one row of the host series.
type hostSeriesPoint struct {
	TS        string  `json:"ts"`
	Disk      float64 `json:"disk_bytes"`
	DiskLimit float64 `json:"disk_limit_bytes"`
	Mem       float64 `json:"mem_bytes"`
	MemLimit  float64 `json:"mem_limit_bytes"`
	Load1     float64 `json:"load1"`
}

// fetchEnvSeries reads one environment series.
func fetchEnvSeries(cx *Context, d metricsData, project, env string) ([]envSeriesPoint, *APIError, error) {
	q := d.rangeQuery()
	q.Set("scope", "env")
	q.Set("project", project)
	q.Set("env", env)
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "metrics/series", q, nil)
	if err != nil || apiErr != nil {
		return nil, apiErr, err
	}
	var res struct {
		Series []envSeriesPoint `json:"series"`
	}
	if !decodeJSON(out, &res) {
		return nil, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	return res.Series, nil, nil
}

// fetchHostSeries reads the host series.
func fetchHostSeries(cx *Context, d metricsData) ([]hostSeriesPoint, *APIError, error) {
	q := d.rangeQuery()
	q.Set("scope", "host")
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "metrics/series", q, nil)
	if err != nil || apiErr != nil {
		return nil, apiErr, err
	}
	var res struct {
		Series []hostSeriesPoint `json:"series"`
	}
	if !decodeJSON(out, &res) {
		return nil, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	return res.Series, nil, nil
}

// deployStatsView is the decoded GET /v1/metrics/deployments as sorted
// tables.
type deployStatsView struct {
	Total    int
	ByState  []kvRow
	P50      string
	P95      string
	Failures []kvRow
	PerDay   []kvRow
	PerEnv   []kvRow
}

// fetchDeployStats reads the deployment statistics of the range.
func fetchDeployStats(cx *Context, d metricsData) (*deployStatsView, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "metrics/deployments", d.rangeQuery(), nil)
	if err != nil || apiErr != nil {
		return nil, apiErr, err
	}
	var res struct {
		Total    int            `json:"total"`
		ByState  map[string]int `json:"by_state"`
		P50      float64        `json:"p50_seconds"`
		P95      float64        `json:"p95_seconds"`
		Failures map[string]int `json:"failures"`
		PerDay   map[string]int `json:"per_day"`
		PerEnv   map[string]int `json:"per_environment"`
	}
	if !decodeJSON(out, &res) {
		return nil, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	return &deployStatsView{
		Total:    res.Total,
		ByState:  sortedIntKV(res.ByState),
		P50:      fmtFloat(res.P50) + " s",
		P95:      fmtFloat(res.P95) + " s",
		Failures: sortedIntKV(res.Failures),
		PerDay:   sortedIntKV(res.PerDay),
		PerEnv:   sortedIntKV(res.PerEnv),
	}, nil, nil
}

// sortedIntKV converts a counter map into sorted rows.
func sortedIntKV(m map[string]int) []kvRow {
	out := make([]kvRow, 0, len(m))
	for k, v := range m {
		out = append(out, kvRow{K: k, V: strconv.Itoa(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].K < out[j].K })
	return out
}

// --- exports -----------------------------------------------------------------

// metricsExport streams one export (spec 07 §4.6). The parameters are
// validated first — an invalid value never reaches the API.
func metricsExport(cx *Context, kind string) (any, error) {
	d, ok := parseMetricsQuery(cx.R.URL.Query())
	if !ok {
		return nil, cx.Fail(http.StatusBadRequest, "invalid_request", d.FormErr, "")
	}
	q := d.rangeQuery()
	if kind == "series" {
		q.Set("scope", "host") // the page exports the host series
	}
	q.Set("kind", kind)
	q.Set("format", exportFormatOf(cx))
	st, hdr, body, err := callAPIStreamLimit(cx, http.MethodGet, "metrics/export", q, nil, hosts.DefaultMaxResponse)
	if err != nil {
		return nil, downloadErr(cx, err)
	}
	if st != http.StatusOK {
		e := parseAPIError(st, body)
		return nil, cx.Fail(st, e.Code, apiErrText(&e), "")
	}
	format := exportFormatOf(cx)
	ct := "text/csv; charset=utf-8"
	if format == "json" {
		ct = "application/json"
	}
	cd := `attachment; filename="aiploy-metrics-` + kind + `-` + time.Now().UTC().Format("20060102-150405") + "." + format + `"`
	return nil, writeDownload(cx, st, hdr, body, ct, cd, nil, nil)
}

// exportFormatOf returns the format of the route (fixed per route, never a
// query parameter of the browser).
func exportFormatOf(cx *Context) string {
	if strings.HasSuffix(cx.R.URL.Path, ".json") {
		return "json"
	}
	return "csv"
}

func metricsExportSeriesCSV(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return metricsExport(cx, "series")
}

func metricsExportSeriesJSON(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return metricsExport(cx, "series")
}

func metricsExportDeploymentsCSV(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return metricsExport(cx, "deployments")
}

func metricsExportDeploymentsJSON(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return metricsExport(cx, "deployments")
}

// --- SVG chart builder -------------------------------------------------------

// svg geometry: the chart is drawn in viewBox units; the plot area has a
// left gutter for the scale label and a bottom gutter for the axis.
const (
	svgW, svgH      = 560, 170
	svgLeft, svgTop = 8, 44
	svgRight        = svgW - 8
	svgBottom       = svgH - 18
	svgMaxPoints    = 180
)

// Line classes: the stylesheet maps them to the theme's chart colours
// (presentation attributes cannot use CSS variables).
const (
	svgClassCPU  = "cpu"
	svgClassMem  = "mem"
	svgClassDisk = "disk"
	svgClassLoad = "load"
)

// svgLine is one polyline of the chart with its legend label (name and
// scale) at a precomputed position.
type svgLine struct {
	Name, Class, Points, Scale string
	LegendY                    int
}

// svgChart is the model of the chart template block.
type svgChart struct {
	Title                    string
	W, H                     int
	Left, Top, Right, Bottom int
	Lines                    []svgLine
	Empty                    bool // no data at all
}

// svgSeries is one input series of the builder.
type svgSeries struct {
	Name   string
	Class  string
	Unit   string  // " %", "" (bytes), " (Load)"
	Scale  string  // rendered byte scale ("0–3,4 GiB") when set
	Max    float64 // upper bound of the scale (<= 0: use the data max)
	Values []float64
}

// downsample keeps at most svgMaxPoints points (even stride).
func downsample(v []float64) []float64 {
	if len(v) <= svgMaxPoints {
		return v
	}
	step := (len(v) + svgMaxPoints - 1) / svgMaxPoints
	out := make([]float64, 0, svgMaxPoints)
	for i := 0; i < len(v); i += step {
		out = append(out, v[i])
	}
	return out
}

// polylinePoints maps values into the plot box (each series on its own
// scale — the legend states the scale of every line).
func polylinePoints(values []float64, maxV float64) string {
	vals := downsample(values)
	if len(vals) == 0 {
		return ""
	}
	if maxV <= 0 {
		maxV = 1
	}
	pts := make([]string, 0, len(vals))
	for i, v := range vals {
		x := svgLeft
		if len(vals) > 1 {
			x = svgLeft + (svgRight-svgLeft)*i/(len(vals)-1)
		}
		frac := v / maxV
		if frac < 0 {
			frac = 0
		}
		if frac > 1 {
			frac = 1
		}
		y := svgTop + (svgBottom-svgTop)*(1-frac)
		if len(vals) == 1 {
			// A single point renders no line: draw a two-point segment.
			pts = append(pts, fmt.Sprintf("%d,%d %d,%d", x, int(y), x+2, int(y)))
		} else {
			pts = append(pts, fmt.Sprintf("%d,%d", x, int(y)))
		}
	}
	return strings.Join(pts, " ")
}

// scaleLabel renders the upper bound of a line's scale.
func scaleLabel(s svgSeries, maxV float64) string {
	if s.Scale != "" {
		return "0–" + s.Scale + s.Unit
	}
	return "0–" + fmtFloat(maxV) + s.Unit
}

// buildChart assembles the SVG model.
func buildChart(title string, series []svgSeries) *svgChart {
	c := &svgChart{
		Title: title, W: svgW, H: svgH,
		Left: svgLeft, Top: svgTop, Right: svgRight, Bottom: svgBottom,
	}
	for i, s := range series {
		if len(s.Values) == 0 {
			continue
		}
		maxV := s.Max
		if maxV <= 0 {
			for _, v := range s.Values {
				if v > maxV {
					maxV = v
				}
			}
		}
		c.Lines = append(c.Lines, svgLine{
			Name:    s.Name,
			Class:   s.Class,
			Points:  polylinePoints(s.Values, maxV),
			Scale:   scaleLabel(s, maxV),
			LegendY: svgTop + 10 + i*11,
		})
	}
	c.Empty = len(c.Lines) == 0
	return c
}

// buildEnvChart builds the CPU/memory chart of one environment.
func buildEnvChart(rows []envSeriesPoint) *svgChart {
	cpu := make([]float64, 0, len(rows))
	mem := make([]float64, 0, len(rows))
	var memMax float64
	for _, r := range rows {
		cpu = append(cpu, r.CPU)
		mem = append(mem, r.Mem)
		if r.Limit > memMax {
			memMax = r.Limit
		}
		if r.Mem > memMax {
			memMax = r.Mem
		}
	}
	return buildChart("CPU & Arbeitsspeicher", []svgSeries{
		{Name: "CPU", Class: svgClassCPU, Unit: " %", Max: 100, Values: cpu},
		{Name: "RAM", Class: svgClassMem, Unit: "", Max: memMax,
			Scale: humanBytes(memMax), Values: mem},
	})
}

// buildHostChart builds the disk/memory/load chart of the host.
func buildHostChart(rows []hostSeriesPoint) *svgChart {
	disk := make([]float64, 0, len(rows))
	mem := make([]float64, 0, len(rows))
	load := make([]float64, 0, len(rows))
	var diskMax, memMax, loadMax float64
	for _, r := range rows {
		disk = append(disk, r.Disk)
		mem = append(mem, r.Mem)
		load = append(load, r.Load1)
		diskMax = maxF(diskMax, r.Disk, r.DiskLimit)
		memMax = maxF(memMax, r.Mem, r.MemLimit)
		loadMax = maxF(loadMax, r.Load1)
	}
	return buildChart("Host: Festplatte, RAM, Load", []svgSeries{
		{Name: "Disk", Class: svgClassDisk, Unit: "", Max: diskMax, Scale: humanBytes(diskMax), Values: disk},
		{Name: "RAM", Class: svgClassMem, Unit: "", Max: memMax, Scale: humanBytes(memMax), Values: mem},
		{Name: "Load", Class: svgClassLoad, Unit: " (Load)", Max: loadMax, Values: load},
	})
}

// maxF returns the largest of the values.
func maxF(vs ...float64) float64 {
	m := 0.0
	for _, v := range vs {
		if v > m {
			m = v
		}
	}
	return m
}
