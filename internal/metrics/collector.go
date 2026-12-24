package metrics

// The collector: one pass = CollectOnce, roll-up + retention = RollUpOnce.
// Every external command runs through c.Run and every /proc read through
// c.ReadProc — both are fields so that the tests feed canned output and
// count the calls (the loop itself never changes).

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// HostKey is the metrics key of the local host (scope "host").
const HostKey = "local"

// sysDFInterval: how often `docker system df` runs (spec 07 §4.6: every
// five minutes; the other host values are collected every pass).
const sysDFInterval = 5 * time.Minute

// commandTimeout bounds one external command of a pass (docker stats
// normally answers in about two seconds, spike S-D2).
const commandTimeout = 30 * time.Second

// systemDF holds the last `docker system df` values; they live in the
// extra JSON of the host row until the next measurement.
type systemDF struct {
	Images     int64
	BuildCache int64
	Containers int64
	Volumes    int64
}

// Collector collects the platform metrics into metrics_samples.
type Collector struct {
	st  *store.Store
	cfg func() config.Config

	// Run executes one external command (the arguments are fixed here, the
	// tests replace only the outputs). It is a field and not a package
	// variable so that parallel tests do not share it.
	Run func(name string, args ...string) ([]byte, error)
	// ReadProc reads a file below /proc (injectable for the same reason).
	ReadProc func(name string) ([]byte, error)

	mu         sync.Mutex
	dockerRoot string // cached: `docker info` costs a daemon round trip and the root does not move
	sysDFAt    time.Time
	sysDF      systemDF

	// stop ends the collection loop (Stop), done is closed when the loop
	// has ended (the loop must not write to the store after it was
	// closed).
	stop    chan struct{}
	stopOne sync.Once
	done    chan struct{}
	started bool
}

// New builds a collector. cfg is read once per pass — a changed
// metrics_interval_sec or a moved work directory is effective in the next
// pass without a restart.
func New(st *store.Store, cfg func() config.Config) *Collector {
	c := &Collector{st: st, cfg: cfg, stop: make(chan struct{}), done: make(chan struct{})}
	c.Run = func(name string, args ...string) ([]byte, error) {
		// A hung docker or df call must not stall the loop forever.
		ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
		defer cancel()
		return exec.CommandContext(ctx, name, args...).Output()
	}
	c.ReadProc = func(name string) ([]byte, error) {
		return os.ReadFile(filepath.Join("/proc", name))
	}
	return c
}

// EnvKey is the metrics key of an environment: exactly the audit resource
// format (envResource in internal/api) — "project/kind" or
// "project/kind@branch"; the branch is part of the identity of an
// environment.
func EnvKey(project, kind, branch string) string {
	if branch == "" {
		return project + "/" + kind
	}
	return project + "/" + kind + "@" + branch
}

// candidateProjects maps the compose project labels of an environment to
// its metrics key: the base project (non-web services and cache) and both
// blue-green slot projects. The label of the container decides, not the
// container name.
func candidateProjects(e store.Environment) map[string]string {
	key := EnvKey(e.Project, e.Kind, e.Branch)
	base := deploy.BaseProjectName(e.Project, e.Kind, e.Branch)
	return map[string]string{
		base: key,
		deploy.SlotProjectName(e.Project, e.Kind, e.Branch, "a"): key,
		deploy.SlotProjectName(e.Project, e.Kind, e.Branch, "b"): key,
	}
}

// CollectOnce is one pass: one `docker stats` call and one `docker ps`
// call for the containers of all environments, the disk per environment
// (named volumes of the quota pass + work directory) and the host values.
//
// A failing docker call is logged and the pass continues with what it has
// — a short docker hiccup must not stop the collection entirely; only
// store errors abort the pass.
func (c *Collector) CollectOnce(now time.Time) error {
	cfg := c.cfg()
	envs, err := c.st.ListEnvironments()
	if err != nil {
		return fmt.Errorf("metrics: listing environments: %w", err)
	}
	groups := map[string]string{}
	for _, e := range envs {
		for label, key := range candidateProjects(e) {
			groups[label] = key
		}
	}

	statsOut, serr := c.Run("docker", "stats", "--no-stream", "--format", "{{json .}}")
	if serr != nil {
		log.Printf("metrics: docker stats failed: %v", serr)
	}
	psOut, perr := c.Run("docker", "ps", "--no-trunc", "--format", `{{.ID}}\t{{.Label "com.docker.compose.project"}}`)
	if perr != nil {
		log.Printf("metrics: docker ps failed: %v", perr)
	}
	sums := AssignStats(parseStatsOutput(statsOut), parsePSOutput(psOut), groups)

	ts := now.UTC().Truncate(time.Minute).Format(time.RFC3339)
	for _, e := range envs {
		s := sums[EnvKey(e.Project, e.Kind, e.Branch)]
		sample := store.MetricSample{
			Resolution: store.MetricResolutionMinute,
			Scope:      store.MetricScopeEnv,
			Key:        EnvKey(e.Project, e.Kind, e.Branch),
			Ts:         ts,
			// One sample per pass: average and maximum are the same value;
			// the roll-up computes the real average/max over the hour.
			CPUAvg: s.CPU, CPUMax: s.CPU,
			MemAvg: s.MemBytes, MemMax: s.MemBytes, MemLimit: s.MemLimit,
			Pids: s.Pids, Disk: c.envDisk(cfg, e),
		}
		if err := c.st.UpsertMetricSample(sample); err != nil {
			return fmt.Errorf("metrics: writing the sample of %s: %w", sample.Key, err)
		}
	}

	host, extra := c.collectHost(cfg, now)
	hostRow := store.MetricSample{
		Resolution: store.MetricResolutionMinute,
		Scope:      store.MetricScopeHost,
		Key:        HostKey,
		Ts:         ts,
		MemAvg:     host.memUsed, MemMax: host.memUsed, MemLimit: host.memTotal,
		Disk: host.diskUsed, DiskLimit: host.diskSize,
		Extra: extra,
	}
	if err := c.st.UpsertMetricSample(hostRow); err != nil {
		return fmt.Errorf("metrics: writing the host sample: %w", err)
	}
	return nil
}

// envDisk is the disk usage of an environment: the measured size of its
// named volumes (volume_quotas.last_bytes of the quota pass, summed) plus
// its work directory, walked here (spec 07 §4.6).
func (c *Collector) envDisk(cfg config.Config, e store.Environment) int64 {
	var total int64
	if quotas, err := c.st.ListVolumeQuotas(e.ID); err == nil {
		for _, q := range quotas {
			total += q.LastBytes
		}
	}
	return total + dirSize(deploy.EnvWorkDir(cfg, e.Project, e.Kind, e.Branch))
}

// dirSize sums the file sizes below dir. A missing or unreadable directory
// counts as 0: an environment that has never deployed has no work
// directory, and a permission problem must not abort the pass.
func dirSize(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// hostValues are the host numbers of one pass.
type hostValues struct {
	diskUsed int64 // state directory + Docker root
	diskSize int64 // capacity of both filesystems
	memUsed  int64
	memTotal int64
	load1    float64
}

// collectHost gathers the host values: df of the state directory and of
// the Docker root, load average and memory from /proc, and — every five
// minutes — `docker system df` (its values travel in the extra JSON of the
// host row).
func (c *Collector) collectHost(cfg config.Config, now time.Time) (hostValues, string) {
	var v hostValues
	for _, dir := range c.hostDirs(cfg) {
		size, avail, err := c.df(dir)
		if err != nil {
			log.Printf("metrics: df %s failed: %v", dir, err)
			continue
		}
		v.diskSize += size
		v.diskUsed += size - avail
	}
	v.load1 = c.loadAvg()
	v.memTotal, v.memUsed = c.procMem()

	c.mu.Lock()
	if c.sysDFAt.IsZero() || now.Sub(c.sysDFAt) >= sysDFInterval {
		if df, err := c.systemDF(); err == nil {
			c.sysDF = df
			c.sysDFAt = now
		} else {
			// Keep the previous values and retry in the next pass
			// (sysDFAt stays): a failing call must not freeze the
			// docker numbers for five minutes.
			log.Printf("metrics: docker system df failed: %v", err)
		}
	}
	df := c.sysDF
	c.mu.Unlock()
	return v, hostExtraJSON(v.load1, df)
}

// hostDirs returns the measured directories: the state directory always,
// the Docker root as soon as it is known. Two directories on the same
// filesystem (the usual case: /var/lib/aiploy and /var/lib/docker) are
// measured once — their sum would double the capacity and the usage.
func (c *Collector) hostDirs(cfg config.Config) []string {
	dirs := []string{cfg.StateDir}
	if root := c.dockerRootDir(); root != "" && !sameFilesystem(cfg.StateDir, root) {
		dirs = append(dirs, root)
	}
	return dirs
}

// sameFilesystem reports whether two directories live on the same
// filesystem (same device). A directory that cannot be inspected counts as
// its own filesystem, so that nothing is dropped silently.
func sameFilesystem(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false
	}
	sa, ok := ia.Sys().(*syscall.Stat_t)
	sb, ok2 := ib.Sys().(*syscall.Stat_t)
	return ok && ok2 && sa.Dev == sb.Dev
}

// dockerRootDir asks `docker info` once and caches the answer for the
// lifetime of the process (the Docker root does not move while aiployd
// runs; a restart asks again).
func (c *Collector) dockerRootDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dockerRoot != "" {
		return c.dockerRoot
	}
	out, err := c.Run("docker", "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		log.Printf("metrics: docker info failed: %v", err)
		return ""
	}
	root := strings.TrimSpace(string(out))
	if root != "" {
		c.dockerRoot = root
	}
	return root
}

// df runs `df -B1 --output=size,avail <path>` and returns the capacity and
// the free bytes of the filesystem (byte units: the deltas are computed
// here, no 1K blocks).
func (c *Collector) df(path string) (size, avail int64, err error) {
	out, err := c.Run("df", "-B1", "--output=size,avail", path)
	if err != nil {
		return 0, 0, err
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	// The first line is the header ("1B-blocks  Avail"), the data follows.
	if len(lines) < 2 {
		return 0, 0, fmt.Errorf("df: unexpected output for %s", path)
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 2 {
		return 0, 0, fmt.Errorf("df: unexpected columns for %s", path)
	}
	size, ok1 := parseCount(fields[0])
	avail, ok2 := parseCount(fields[1])
	if !ok1 || !ok2 {
		return 0, 0, fmt.Errorf("df: unparsable numbers for %s", path)
	}
	return size, avail, nil
}

// loadAvg reads load1 from /proc/loadavg.
func (c *Collector) loadAvg() float64 {
	out, err := c.ReadProc("loadavg")
	if err != nil {
		log.Printf("metrics: reading /proc/loadavg failed: %v", err)
		return 0
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

// procMem reads MemTotal and MemAvailable from /proc/meminfo (kB values,
// multiplied to bytes); used = total − available.
func (c *Collector) procMem() (total, used int64) {
	out, err := c.ReadProc("meminfo")
	if err != nil {
		log.Printf("metrics: reading /proc/meminfo failed: %v", err)
		return 0, 0
	}
	var avail int64
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := meminfoEntry(line)
		if !ok {
			continue
		}
		switch key {
		case "MemTotal":
			total = value * 1024
		case "MemAvailable":
			avail = value * 1024
		}
	}
	used = total - avail
	if used < 0 {
		used = 0
	}
	return total, used
}

// meminfoEntry parses one "MemTotal:  123 kB" line (the kB unit is dropped;
// every Linux reports meminfo in kB).
func meminfoEntry(line string) (string, int64, bool) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return "", 0, false
	}
	fields := strings.Fields(parts[1])
	if len(fields) == 0 {
		return "", 0, false
	}
	v, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return strings.TrimSpace(parts[0]), v, true
}

// systemDF parses `docker system df --format '{{json .}}'`: rows with
// Type, TotalCount, Active, Size and Reclaimable in human units. Only the
// four numbers of spec 07 §4.6 are kept (images, containers, volumes,
// build cache).
func (c *Collector) systemDF() (systemDF, error) {
	out, err := c.Run("docker", "system", "df", "--format", "{{json .}}")
	if err != nil {
		return systemDF{}, err
	}
	var df systemDF
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		switch row["Type"] {
		case "Images":
			df.Images = jsonBytes(row["Size"])
		case "Containers":
			df.Containers = jsonInt(row["TotalCount"])
		case "Local Volumes":
			df.Volumes = jsonBytes(row["Size"])
		case "Build Cache":
			df.BuildCache = jsonBytes(row["Size"])
		}
	}
	return df, nil
}

// jsonBytes accepts the human units and (defensively) a raw number: the
// docker version decides whether a field arrives as string.
func jsonBytes(v any) int64 {
	switch t := v.(type) {
	case string:
		if n, ok := parseDockerBytes(t); ok {
			return n
		}
	case float64:
		return int64(t)
	}
	return 0
}

func jsonInt(v any) int64 {
	switch t := v.(type) {
	case string:
		if n, ok := parseCount(t); ok {
			return n
		}
	case float64:
		return int64(t)
	}
	return 0
}

// hostExtraJSON is the extra column of a host row.
func hostExtraJSON(load1 float64, df systemDF) string {
	b, err := json.Marshal(map[string]any{
		"load1":             load1,
		"images_bytes":      df.Images,
		"build_cache_bytes": df.BuildCache,
		"containers":        df.Containers,
		"volumes_bytes":     df.Volumes,
	})
	if err != nil {
		return ""
	}
	return string(b)
}

// RollUpOnce folds the finished hours into 1h rows and applies the
// retention (7 days of 1m, 90 days of 1h).
func (c *Collector) RollUpOnce(now time.Time) error {
	tasks, err := c.st.MetricHoursNeedingRollUp(now)
	if err != nil {
		return err
	}
	for _, t := range tasks {
		if err := c.st.RollUpMetricHour(t.Scope, t.Key, t.Hour); err != nil {
			return err
		}
	}
	return c.st.PruneMetricSamples(now)
}

// Start runs the collection loop: CollectOnce + RollUpOnce per tick, the
// interval read once per iteration — a changed metrics_interval_sec is
// effective in the next pass. Like the other loops the first pass runs
// after one interval and an interval change is logged once
// ("metrics: interval now 30s"; the live check greps the journal). The
// loop runs until Stop.
func (c *Collector) Start(interval func() time.Duration) {
	c.mu.Lock()
	c.started = true
	c.mu.Unlock()
	go func() {
		defer close(c.done)
		last := time.Duration(0)
		for {
			iv := interval()
			// A non-positive interval would busy-loop the collector;
			// the production wiring reads metrics_interval_sec, which
			// is normalized to at least 30 s, so this only guards a
			// misconfigured interval function.
			if iv <= 0 {
				iv = 30 * time.Second
			}
			if last != 0 && iv != last {
				log.Printf("metrics: interval now %s", iv)
			}
			last = iv
			t := time.NewTimer(iv)
			select {
			case <-c.stop:
				t.Stop()
				return
			case <-t.C:
			}
			if err := c.CollectOnce(time.Now()); err != nil {
				log.Printf("metrics: collect failed: %v", err)
			}
			if err := c.RollUpOnce(time.Now()); err != nil {
				log.Printf("metrics: roll-up failed: %v", err)
			}
		}
	}()
}

// Stop ends the collection loop and waits for the running pass to finish:
// the collector must not keep writing to a store that was closed (the
// store answers "sql: database is closed" and the pass is lost).
func (c *Collector) Stop() {
	c.stopOne.Do(func() {
		if c.stop != nil {
			close(c.stop)
		}
	})
	c.mu.Lock()
	started := c.started
	c.mu.Unlock()
	if started {
		<-c.done
	}
}
