package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// Volume quotas (phase C4) — the measurement-based size guard for the named
// volumes of an environment.
//
// How it works:
//
//   - Quotas: the aiploy.yaml of a project can set a quota per compose
//     volume key (`volumes: { db: { size: 1G } }`). Without an entry the
//     platform default applies (volume_default_quota, 0/empty = unlimited).
//     A manifest quota may only lower the platform default: the effective
//     quota is min(manifest, default) whenever the default is > 0, so an
//     agent cannot escape its quota by committing a larger size. The
//     manifest of the current deployment is authoritative for the lookup:
//     the loop reads it with `git show <sha>:aiploy.yaml` at the recorded
//     SHA, without touching the working tree. A missing manifest or a
//     missing key means "only the platform default".
//   - Volumes of an environment: `docker volume ls -q --filter
//     label=com.docker.compose.project=<project>` for the base stack and
//     both blue-green slots (<base>-a, <base>-b). The compose volume key is
//     the part after "<project>_" — volumes without that prefix (external
//     volumes) are skipped, and volumes of other projects are never looked
//     at. The mountpoint comes from `docker volume inspect`, the usage from
//     `du -sB1 <mountpoint>`.
//   - Gate: checkVolumeQuotas runs before every build; a volume over its
//     quota fails the deployment with volume_quota_exceeded before the
//     stack is touched.
//   - Loop: QuotaOnce measures every live environment every
//     volume_check_interval_sec (default 300, minimum 30). The first
//     exceedance per volume writes last_error_code
//     volume_quota_exceeded (column-scoped), an audit row
//     volume.quota_exceeded and a webhook through the monitor webhook;
//     volume_quota_action: stop additionally stops the containers of the
//     project by compose label (base and both slots — without loading the
//     compose model, so stacks with required variables stop as well).
//     Further exceedances do not repeat the alarm. When every previously
//     over-quota volume is back below its quota (or gone), the error is
//     cleared and audited as volume.quota_ok — a stopped stack is never
//     restarted automatically.
//
// Known limitation (documented in the runbook): the quota is
// measurement-based, not a filesystem cap. A volume can exceed its quota by
// whatever it writes between two checks (or between the last check and a
// deployment), and `du` only counts what the mountpoint holds. The test
// host is ZFS with the overlayfs driver, so a hard filesystem cap (XFS
// project quotas) could not be verified and stays a documented option.

// volumeQuotaErrorCode is the error code of a blocked deployment and of the
// last_error_code the loop writes.
const volumeQuotaErrorCode = "volume_quota_exceeded"

// errInvalidQuotaManifest marks a quota in aiploy.yaml that cannot be parsed.
// The pipeline reports it as invalid_manifest, not as an exceeded quota.
var errInvalidQuotaManifest = errors.New("invalid volume quota in aiploy.yaml")

// volumeIntervalSec is the loop interval in seconds as published by the
// managers (see publishVolumeInterval). The loop in cleanup.go calls the
// package-level volumeCheckInterval, which cannot reach a manager: before
// the first pass it falls back to AIPLOY_VOLUME_CHECK_INTERVAL_SEC and then
// to the default.
var volumeIntervalSec atomic.Int64

// volumeCheckInterval returns the interval of the quota loop: the
// configured volume_check_interval_sec once a manager has published it,
// otherwise the environment override, otherwise the default. Values below
// the minimum fall back to the default.
func volumeCheckInterval() time.Duration {
	secs := volumeIntervalSec.Load()
	if secs <= 0 {
		if v := os.Getenv("AIPLOY_VOLUME_CHECK_INTERVAL_SEC"); v != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				secs = int64(n)
			}
		}
	}
	if secs < config.MinVolumeCheckIntervalSec {
		secs = config.DefaultVolumeCheckIntervalSec
	}
	return time.Duration(secs) * time.Second
}

// publishVolumeInterval makes the configured interval visible to the loop
// (see volumeIntervalSec). Config changes need a restart anyway; the loop
// picks the value up at the next pass.
func (m *Manager) publishVolumeInterval() {
	if s := m.cfg.VolumeCheckIntervalSec; s > 0 {
		volumeIntervalSec.Store(int64(s))
	}
}

// parseQuotaOrDefault parses a quota string; empty means unlimited (0).
func parseQuotaOrDefault(s string) (int64, error) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	return config.ParseQuotaBytes(s)
}

// volumeUsage is one measured volume of an environment, aggregated by
// compose volume key.
type volumeUsage struct {
	key        string
	dockerName string
	bytes      int64
	// measured is false when the usage could not be determined (no
	// mountpoint, du failed). The volume is then left alone: no upsert, no
	// alarm decision.
	measured bool
}

// envVolumeProjects returns the compose projects whose named volumes belong
// to an environment: the base stack and the two blue-green slots.
func envVolumeProjects(project, kind, branch string) []string {
	base := baseProjectName(project, kind, branch)
	return []string{base, slotProjectName(project, kind, branch, slotA), slotProjectName(project, kind, branch, slotB)}
}

// composeVolumeKey maps a docker volume name to the compose volume key of
// the project that created it. Volumes without the "<project>_" prefix
// (external volumes) have no key and are skipped.
func composeVolumeKey(projectName, dockerName string) (string, bool) {
	prefix := projectName + "_"
	if strings.HasPrefix(dockerName, prefix) && len(dockerName) > len(prefix) {
		return dockerName[len(prefix):], true
	}
	return "", false
}

// listProjectVolumes lists the named volumes of one compose project by its
// label.
func listProjectVolumes(ctx context.Context, projectName string) ([]string, error) {
	out, err := runCmdC(ctx, nil, "", "docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+projectName)
	if err != nil {
		return nil, fmt.Errorf("docker volume ls %s: %v", projectName, err)
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// volumeMountpoint returns the mountpoint of a volume. A volume whose
// mountpoint cannot be determined is skipped by the caller.
func volumeMountpoint(ctx context.Context, dockerName string) (string, bool) {
	out, err := runCmdC(ctx, nil, "", "docker", "volume", "inspect", "-f", "{{.Mountpoint}}", dockerName)
	if err != nil {
		return "", false
	}
	mp := strings.TrimSpace(out)
	if mp == "" {
		return "", false
	}
	return mp, true
}

// volumeDiskUsage measures a mountpoint with du (1-byte blocks). The output
// is "<bytes>\t<path>".
func volumeDiskUsage(ctx context.Context, mountpoint string) (int64, bool) {
	out, err := runCmdC(ctx, nil, "", "du", "-sB1", mountpoint)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// measureEnvVolumes measures the named volumes of an environment: the
// volumes of the base stack and of both blue-green slots, aggregated by
// compose volume key (during a blue-green deployment both slots can hold a
// volume of the same key — the usage is the larger one, the environment is
// over its quota when either of them is).
func (m *Manager) measureEnvVolumes(ctx context.Context, proj *store.Project, env *store.Environment) ([]volumeUsage, error) {
	type agg struct {
		name     string
		bytes    int64
		measured bool
	}
	byKey := map[string]*agg{}
	var keys []string
	for _, p := range envVolumeProjects(proj.Name, env.Kind, env.Branch) {
		names, err := listProjectVolumes(ctx, p)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			key, ok := composeVolumeKey(p, name)
			if !ok {
				// External volume without a compose key: never measured
				// and never acted upon.
				continue
			}
			a, seen := byKey[key]
			if !seen {
				a = &agg{name: name}
				byKey[key] = a
				keys = append(keys, key)
			}
			mp, ok := volumeMountpoint(ctx, name)
			if !ok {
				continue // unknown mountpoint: this volume stays unmeasured
			}
			n, ok := volumeDiskUsage(ctx, mp)
			if !ok {
				continue
			}
			// The largest measurement of a key wins (base and slot can both
			// hold a volume of the same key); its docker name is kept for
			// the measurement row.
			if !a.measured || n > a.bytes {
				a.bytes = n
				a.name = name
			}
			a.measured = true
		}
	}
	sort.Strings(keys)
	out := make([]volumeUsage, 0, len(keys))
	for _, key := range keys {
		a := byKey[key]
		out = append(out, volumeUsage{key: key, dockerName: a.name, bytes: a.bytes, measured: a.measured})
	}
	return out, nil
}

// resolvedQuota is the effective quota of one volume key after the clamp,
// with the clamp decision for the message.
type resolvedQuota struct {
	// bytes is the effective quota (0 = unlimited).
	bytes int64
	// clamped reports whether the manifest asked for more than the
	// platform default allows.
	clamped bool
	// manifest is the quota the manifest asked for (meaningful when
	// clamped).
	manifest int64
}

// envVolumeQuotas resolves the quota of every volume key: the entry of the
// manifest (per-volume) or the platform default.
//
// The manifest cannot raise the platform default: the effective quota is
// min(manifest, default) whenever the default is > 0 — otherwise an agent
// over its quota could simply commit a larger size in aiploy.yaml. A
// manifest quota may only lower the platform default; an explicit "0"
// (unlimited) in the manifest is therefore also clamped to the default.
// With the default unlimited (0) the manifest applies as written.
func (m *Manager) envVolumeQuotas(manifestQuotas map[string]int64, defaultQuota int64, keys []string) map[string]resolvedQuota {
	out := make(map[string]resolvedQuota, len(keys))
	for _, key := range keys {
		n, ok := manifestQuotas[key]
		if !ok {
			out[key] = resolvedQuota{bytes: defaultQuota}
			continue
		}
		if defaultQuota > 0 && (n <= 0 || n > defaultQuota) {
			out[key] = resolvedQuota{bytes: defaultQuota, clamped: true, manifest: n}
			continue
		}
		out[key] = resolvedQuota{bytes: n}
	}
	return out
}

// manifestVolumeQuotas parses the volumes section of a manifest into
// key -> bytes. An invalid size is an error (fail closed).
func manifestVolumeQuotas(mf *Manifest) (map[string]int64, error) {
	quotas := make(map[string]int64, len(mf.Volumes))
	for key, v := range mf.Volumes {
		if strings.TrimSpace(v.Size) == "" {
			continue
		}
		n, err := config.ParseQuotaBytes(v.Size)
		if err != nil {
			return nil, fmt.Errorf("%w: volume %q: invalid size %q: %v", errInvalidQuotaManifest, key, v.Size, err)
		}
		quotas[key] = n
	}
	return quotas, nil
}

// checkVolumeQuotas is the gate before the build: a volume over its quota
// blocks the deployment with a message naming the volume, the usage and the
// quota. The manifest is passed in and authoritative for this deployment.
//
// A measurement that cannot be taken (docker unreachable, du failed) skips
// the gate for that volume: the loop alarms within one interval, the
// deployment must not fail because a read-only probe was unavailable.
func (m *Manager) checkVolumeQuotas(ctx context.Context, proj *store.Project, env *store.Environment, mf *Manifest) error {
	m.publishVolumeInterval()
	defaultQuota, err := parseQuotaOrDefault(m.cfg.VolumeDefaultQuota)
	if err != nil {
		return fmt.Errorf("volume_default_quota: %v", err)
	}
	manifestQuotas, err := manifestVolumeQuotas(mf)
	if err != nil {
		return err
	}
	usage, err := m.measureEnvVolumes(ctx, proj, env)
	if err != nil {
		log.Printf("volume quotas: %s/%s: measuring failed, the gate is skipped: %v", proj.Name, env.Kind, err)
		return nil
	}
	quotas := m.envVolumeQuotas(manifestQuotas, defaultQuota, volumeKeys(usage))
	var over []string
	for _, u := range usage {
		if !u.measured {
			continue
		}
		q := quotas[u.key]
		if q.bytes > 0 && u.bytes > q.bytes {
			over = append(over, quotaMessage(u.key, u.bytes, q))
		}
	}
	if len(over) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(over, "; "))
}

// volumeKeys returns the keys of a measurement in a stable order.
func volumeKeys(usage []volumeUsage) []string {
	keys := make([]string, 0, len(usage))
	for _, u := range usage {
		keys = append(keys, u.key)
	}
	return keys
}

// quotaMessage is the message of one over-quota volume: it names the
// volume, the usage and the quota — and, when the manifest quota was
// clamped to the platform default, the limit that reduced it.
func quotaMessage(key string, used int64, q resolvedQuota) string {
	msg := fmt.Sprintf("volume %q is over its quota: %d bytes used, quota %d bytes", key, used, q.bytes)
	if q.clamped {
		msg += fmt.Sprintf(" (the manifest quota of %d bytes is limited by the platform default volume_default_quota)", q.manifest)
	}
	return msg
}

// QuotaOnce measures every live environment with volumes and raises or
// clears the alarm per environment. It returns the number of environments
// that are over their quota.
func (m *Manager) QuotaOnce() (int, error) {
	m.publishVolumeInterval()
	if n, err := m.st.PruneVolumeQuotas(); err != nil {
		log.Printf("volume quotas: pruning: %v", err)
	} else if n > 0 {
		log.Printf("volume quotas: %d measurement row(s) of destroyed environments pruned", n)
	}
	defaultQuota, err := parseQuotaOrDefault(m.cfg.VolumeDefaultQuota)
	if err != nil {
		return 0, fmt.Errorf("volume_default_quota: %v", err)
	}
	envs, err := m.st.ListEnvironments()
	if err != nil {
		return 0, err
	}
	over := 0
	for _, e := range envs {
		proj, ok := m.st.ProjectByName(e.Project)
		if !ok {
			continue
		}
		// The pass must not race a deployment: the stop action and the
		// error columns would fight the pipeline (the gate covers the
		// deployment itself).
		if m.deploymentInFlight(e.Project, e.Kind, e.Branch) {
			continue
		}
		if m.quotaPassEnvironment(&proj, &e, defaultQuota) {
			over++
		}
	}
	return over, nil
}

// quotaPassEnvironment measures one environment and transitions its alarm
// state. It reports whether the environment is over its quota.
func (m *Manager) quotaPassEnvironment(proj *store.Project, e *store.Environment, defaultQuota int64) bool {
	usage, err := m.measureEnvVolumes(context.Background(), proj, e)
	if err != nil {
		log.Printf("volume quotas: %s/%s: measuring failed: %v", e.Project, e.Kind, err)
		return false
	}
	if len(usage) == 0 {
		// Environments without volumes stay untouched — unless they have
		// measurement rows from volumes that are gone now: that recovery
		// must still run.
		rows, rerr := m.st.ListVolumeQuotas(e.ID)
		if rerr != nil || len(rows) == 0 {
			return false
		}
	}
	manifestQuotas := m.manifestQuotasAtCurrentDeployment(e)
	quotas := m.envVolumeQuotas(manifestQuotas, defaultQuota, volumeKeys(usage))

	// The alarm state before this pass (for "first exceed" and recovery).
	prev := map[string]bool{}
	rows, err := m.st.ListOverQuotaVolumes(e.ID)
	if err != nil {
		log.Printf("volume quotas: %s/%s: reading the measurements failed: %v", e.Project, e.Kind, err)
		return false
	}
	for _, r := range rows {
		prev[r.VolumeKey] = true
	}

	stamp := nowStamp()
	overNow := map[string]volumeUsage{}
	for _, u := range usage {
		if !u.measured {
			// Unmeasurable volume: the previous state stays untouched.
			continue
		}
		exceeded := quotas[u.key].bytes > 0 && u.bytes > quotas[u.key].bytes
		if err := m.st.UpsertVolumeQuota(store.VolumeQuota{
			EnvironmentID: e.ID,
			VolumeKey:     u.key,
			DockerName:    u.dockerName,
			QuotaBytes:    quotas[u.key].bytes,
			LastBytes:     u.bytes,
			LastCheckedAt: stamp,
		}, exceeded); err != nil {
			log.Printf("volume quotas: %s/%s/%s: writing the measurement failed: %v", e.Project, e.Kind, u.key, err)
			continue
		}
		if exceeded {
			overNow[u.key] = u
		}
	}

	if len(overNow) > 0 {
		keys := make([]string, 0, len(overNow))
		for key := range overNow {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		msgs := make([]string, 0, len(keys))
		for _, key := range keys {
			msgs = append(msgs, quotaMessage(key, overNow[key].bytes, quotas[key]))
		} // The alarm is raised only on the first exceedance of a volume;
		// further passes with the same state do not spam.
		var newly []string
		for _, key := range keys {
			if !prev[key] {
				newly = append(newly, key)
			}
		}
		if len(newly) > 0 {
			resource := e.Project + "/" + e.Kind
			for _, key := range newly {
				u := overNow[key]
				m.st.Audit("system", "volume.quota_exceeded",
					fmt.Sprintf("%s#%s used=%d quota=%d", resource, key, u.bytes, quotas[key].bytes),
					http.StatusInsufficientStorage, "")
			}
			if _, err := m.st.SetEnvironmentLastError(e.ID, volumeQuotaErrorCode, strings.Join(msgs, "; ")); err != nil {
				log.Printf("volume quotas: %s: writing the last error failed: %v", resource, err)
			}
			m.quotaNotify(e, strings.Join(msgs, "; "), newly)
			if m.cfg.VolumeQuotaAction == config.VolumeQuotaActionStop {
				m.stopEnvStacks(e)
			}
			log.Printf("volume quotas: %s is over its quota (%s)", resource, strings.Join(newly, ", "))
		}
		return true
	}

	// Recovery: every previously over-quota volume is measured below its
	// quota now (or the volume is gone). A volume that could not be
	// measured this pass keeps the alarm: "unknown" is not "recovered".
	if len(prev) > 0 {
		measured := map[string]bool{}
		for _, u := range usage {
			measured[u.key] = u.measured
		}
		blocked := false
		var recovered []string
		for key := range prev {
			_, stillOver := overNow[key]
			switch {
			case stillOver:
				blocked = true
			case !measured[key] && !volumeGone(usage, key):
				blocked = true
			default:
				recovered = append(recovered, key)
			}
		}
		if blocked {
			// The alarm stands (fully or partially): the environment still
			// counts as over its quota.
			return true
		}
		for _, key := range recovered {
			if err := m.st.ClearVolumeQuotaExceeded(e.ID, key); err != nil {
				log.Printf("volume quotas: %s/%s/%s: clearing the alarm failed: %v", e.Project, e.Kind, key, err)
			}
		}
		m.st.Audit("system", "volume.quota_ok", e.Project+"/"+e.Kind, http.StatusOK, "")
		if _, err := m.st.ClearEnvironmentLastErrorIfCode(e.ID, volumeQuotaErrorCode); err != nil {
			log.Printf("volume quotas: %s/%s: clearing the last error failed: %v", e.Project, e.Kind, err)
		}
		log.Printf("volume quotas: %s/%s is back under its quota; a stopped stack is not restarted", e.Project, e.Kind)
	}
	return false
}

// volumeGone reports whether a key that was over its quota before is no
// longer among the discovered volumes (compose removed it).
func volumeGone(usage []volumeUsage, key string) bool {
	for _, u := range usage {
		if u.key == key {
			return false
		}
	}
	return true
}

// manifestQuotasAtCurrentDeployment reads the quota overrides from the
// manifest of the current deployment: `git show <sha>:aiploy.yaml` in the
// checkout, without touching the working tree. Without a readable manifest
// (no current deployment, no SHA, file or key missing at the SHA) only the
// platform default applies.
func (m *Manager) manifestQuotasAtCurrentDeployment(e *store.Environment) map[string]int64 {
	quotas := map[string]int64{}
	dep, ok := m.st.DeploymentByID(e.CurrentDeploymentID)
	if !ok || dep.SHA == "" || strings.HasPrefix(dep.SHA, "-") {
		return quotas
	}
	repoDir := m.checkoutDir(e.Project, e.Kind, e.Branch)
	out, err := m.git(context.Background(), nil, repoDir, "show", dep.SHA+":aiploy.yaml")
	if err != nil {
		return quotas
	}
	var mf Manifest
	if err := yaml.Unmarshal([]byte(out), &mf); err != nil {
		log.Printf("volume quotas: %s/%s: aiploy.yaml at %s is invalid, the platform default applies: %v",
			e.Project, e.Kind, shortSHA(dep.SHA), err)
		return quotas
	}
	parsed, err := manifestVolumeQuotas(&mf)
	if err != nil {
		log.Printf("volume quotas: %s/%s: %v (the platform default applies)", e.Project, e.Kind, err)
		return quotas
	}
	return parsed
}

// stopEnvStacks stops the stack of an environment (volume_quota_action:
// stop): the containers of the base project and both slots, best effort.
//
// The containers are looked up by compose project label, not through the
// compose model: `docker compose -p <project> stop` loads and interpolates
// the compose file, and a stack that requires a variable (`${VAR:?err}`)
// fails to load without the env file of the environment — the stop would
// then only be logged and never happen. The label lookup needs no model
// (and no compose file at all). A project without containers is skipped;
// a failing `docker ps` is logged, never fatal. A stopped stack is not
// restarted automatically — the next successful deployment starts it
// again.
func (m *Manager) stopEnvStacks(e *store.Environment) {
	for _, p := range envVolumeProjects(e.Project, e.Kind, e.Branch) {
		out, err := runCmd(nil, "", "docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+p)
		if err != nil {
			log.Printf("volume quotas: listing the containers of %s failed, the stack is not stopped: %v %s", p, err, tailLines(out, 10))
			continue
		}
		var ids []string
		for _, line := range strings.Split(out, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				ids = append(ids, line)
			}
		}
		if len(ids) == 0 {
			continue // nothing runs for this project
		}
		out, err = runCmd(nil, "", "docker", append([]string{"stop"}, ids...)...)
		if err != nil {
			log.Printf("volume quotas: stopping %s failed: %v %s", p, err, tailLines(out, 10))
			continue
		}
		log.Printf("volume quotas: stopped %d container(s) of %s (volume_quota_action: stop)", len(ids), p)
	}
}

// quotaEvent is the webhook payload of a volume quota alarm. It goes to the
// endpoint of the runtime monitor (monitor_webhook_url).
type quotaEvent struct {
	Event   string   `json:"event"`
	Project string   `json:"project"`
	Env     string   `json:"env"`
	URL     string   `json:"url"`
	Volumes []string `json:"volumes"`
	Error   string   `json:"error"`
	TS      string   `json:"ts"`
}

// quotaNotify sends the quota alarm to the configured webhook. A failing
// webhook is logged and never stops the pass.
func (m *Manager) quotaNotify(e *store.Environment, message string, volumes []string) {
	hook := m.cfg.MonitorWebhookURL
	if hook == "" {
		return
	}
	payload := quotaEvent{
		Event:   "volume.quota_exceeded",
		Project: e.Project,
		Env:     e.Kind,
		URL:     e.URL(m.cfg.Domain),
		Volumes: volumes,
		Error:   message,
		TS:      nowStamp(),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("volume quotas: %s/%s: encoding the webhook payload failed: %v", e.Project, e.Kind, err)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(hook, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("volume quotas: %s/%s: the webhook failed: %v", e.Project, e.Kind, err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("volume quotas: %s/%s: the webhook answered with HTTP %d", e.Project, e.Kind, resp.StatusCode)
	}
}
