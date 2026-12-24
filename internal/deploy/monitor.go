package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The runtime monitor is the counterpart of the health check of the
// deployment pipeline: the pipeline checks a deployment while it starts, the
// monitor checks the running application afterwards.
//
// Every pass probes all ready environments. An environment that fails the
// probe repeatedly raises an alarm (audit entry, last error of the
// environment, optional webhook) and — in preview and beta — is rolled back
// to the last good state.

// The fallbacks of the monitoring settings. They are used when the
// configuration holds a value outside of the valid range.
const (
	monitorFallbackIntervalSec = 30
	monitorFallbackThreshold   = 3

	// The bounds below which the pass falls back to the defaults (a
	// normalized configuration never has such values; ApplySetting
	// rejects them for the API).
	monitorMinIntervalSec = config.MinMonitorIntervalSec
	monitorMinThreshold   = config.MinMonitorFailThreshold
)

// monitorState keeps the number of consecutive failed probes per
// environment.
type monitorState struct {
	mu       sync.Mutex
	failures map[string]int
}

func newMonitorState() *monitorState {
	return &monitorState{failures: map[string]int{}}
}

// fail counts a failed probe and returns the number of consecutive failures.
func (s *monitorState) fail(envID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = map[string]int{}
	}
	s.failures[envID]++
	return s.failures[envID]
}

// reset forgets the failures of an environment (a healthy probe).
func (s *monitorState) reset(envID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, envID)
}

// monitorCounters holds the failure counters of a manager. Every manager has
// its own counters, so that two managers (e.g. in the tests) never share
// theirs.
func (m *Manager) counters() *monitorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.monCounters == nil {
		m.monCounters = newMonitorState()
	}
	return m.monCounters
}

// monitorInterval returns the interval of the monitoring loop from the
// current snapshot. A loaded configuration is normalized; the fallbacks
// only catch a Config literal built by hand.
func (m *Manager) monitorInterval() time.Duration {
	secs := m.Cfg().MonitorIntervalSec
	if secs < monitorMinIntervalSec {
		secs = monitorFallbackIntervalSec
	}
	return time.Duration(secs) * time.Second
}

// monitorThreshold returns the number of consecutive failed probes that
// raise an alarm.
func monitorThresholdFrom(cfg config.Config) int {
	if cfg.MonitorFailThreshold < monitorMinThreshold {
		return monitorFallbackThreshold
	}
	return cfg.MonitorFailThreshold
}

// monitorPass is the state of one monitoring pass. The pass reads the
// snapshot once at its start: threshold, automatic rollback, webhook and
// domain are fixed for the whole pass even if a setting changes in
// between.
type monitorPass struct {
	mgr       *Manager
	cfg       config.Config
	threshold int
	// autoRollback and webhook are the pass's view of the settings.
	autoRollback bool
	webhook      string
	counters     *monitorState
	// portChanged reports that at least one stored port was corrected in
	// this pass; the proxy configuration is reloaded once after the pass.
	portChanged bool
	reloaded    bool
}

// MonitorOnce runs one monitoring pass over all environments.
//
// It is synchronous: the caller decides when the pass runs. Every
// environment that is ready is probed; an environment that fails the probe
// as often as the configured threshold raises an alarm.
//
// Every environment is probed behind a panic barrier: a panic of one
// environment is logged and the pass continues with the other environments.
func (m *Manager) MonitorOnce() {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		log.Printf("monitor: reading the environments failed: %v", err)
		return
	}
	// One snapshot read per pass (phase D).
	cfg := m.Cfg()
	pass := &monitorPass{
		mgr:          m,
		cfg:          cfg,
		threshold:    monitorThresholdFrom(cfg),
		autoRollback: cfg.MonitorAutoRollback,
		webhook:      cfg.MonitorWebhookURL,
		counters:     m.counters(),
	}
	for _, e := range envs {
		guardLoop("monitor "+e.Project+"/"+e.Kind, func() { pass.environment(e) })
	}
	// One reload after the whole pass: when several ports change at once
	// (a Docker restart restarts every stack), a reload at the first change
	// would leave the routes of the other environments stale until the next
	// change — the next pass finds nothing left to update (found live on
	// test-03: dead routes after a Docker restart until aiployd was restarted).
	if pass.portChanged {
		pass.reloadProxy()
	}
}

// StartMonitor starts the runtime monitoring. The first pass runs after one
// interval, not immediately after the start. The interval is read from the
// snapshot per iteration: a changed monitor_interval_sec is effective in
// the next pass.
func (m *Manager) StartMonitor() {
	go m.runMonitorLoop()
}

// runMonitorLoop is the loop body of the runtime monitoring (started by
// StartMonitor; tests start it directly with a fake clock).
//
// The pass runs behind a panic barrier: a panic of the pass is logged and
// the loop continues with the next iteration — the daemon stays alive.
func (m *Manager) runMonitorLoop() {
	last := time.Duration(0)
	for {
		interval := m.monitorInterval()
		if last != 0 && interval != last {
			log.Printf("monitor: interval now %s", interval)
		}
		last = interval
		<-m.after(interval)
		guardLoop("monitor", func() { m.MonitorOnce() })
	}
}

// environment probes one environment of the pass.
func (p *monitorPass) environment(e store.Environment) {
	// Only a deployed environment can be probed.
	if e.State != envStateReady || e.Port <= 0 || e.WebService == "" {
		return
	}
	// A deployment that is queued or running owns the environment: the pass
	// must not race it.
	if p.mgr.deploymentInFlight(e.Project, e.Kind, e.Branch) {
		return
	}
	lock := p.mgr.envLock(e.Project + "/" + e.Kind)
	if !lock.TryLock() {
		// A deployment that just started holds the lock: the environment
		// is skipped, the next pass checks it again.
		return
	}
	defer lock.Unlock()

	// Docker assigns a new host port on every container start: the stored
	// port can be stale and the probe would hit a dead port. The proxy
	// configuration is reloaded when the port changed.
	if n, err := p.mgr.refreshEnvPort(e.Project, e.Kind, e.Branch); err != nil {
		log.Printf("monitor: %s/%s: refreshing the port failed: %v", e.Project, e.Kind, err)
	} else if n > 0 {
		// The reload follows after the pass (see MonitorOnce).
		p.portChanged = true
	}
	// The environment may have changed while the port was refreshed.
	cur, ok := p.mgr.st.EnvironmentByBranch(e.Project, e.Kind, e.Branch)
	if !ok || cur.State != envStateReady || cur.Port <= 0 || cur.WebService == "" {
		return
	}

	status, err := p.probe(cur)
	if err == nil {
		// A healthy probe resets the counter.
		p.counters.reset(cur.ID)
		return
	}
	failures := p.counters.fail(cur.ID)
	if failures < p.threshold {
		log.Printf("monitor: %s/%s: probe failed (%d/%d): %v", cur.Project, cur.Kind, failures, p.threshold, err)
		return
	}
	// The threshold is reached: the counter starts over with the next
	// failure, the environment raises the alarm.
	p.counters.reset(cur.ID)
	p.alarm(cur, failures, status, err)
}

// probe sends the health probe of the deployment pipeline to the
// environment: HTTP against the published port with the host header of the
// environment. A status below 400 is healthy.
//
// The path comes from the manifest of the checkout; without a manifest the
// root path is used.
func (p *monitorPass) probe(e store.Environment) (int, error) {
	path := "/"
	if mf, err := p.mgr.loadManifest(p.mgr.checkoutDir(e.Project, e.Kind, e.Branch)); err == nil && mf.Health.Path != "" {
		path = mf.Health.Path
	}
	host := e.Host(p.cfg.Domain)
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", e.Port, path), nil)
	if err != nil {
		return 0, err
	}
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 400 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
}

// alarm raises the alarm of a degraded environment: an audit entry, the last
// error of the environment, an optional webhook and — if the conditions hold
// — an automatic rollback to the last good state.
func (p *monitorPass) alarm(e store.Environment, failures, status int, probeErr error) {
	resource := e.Project + "/" + e.Kind
	log.Printf("monitor: %s is unhealthy: %d consecutive probe failures: %v", resource, failures, probeErr)
	p.mgr.st.Audit("system", "monitor.degraded", resource, 503, "")
	msg := fmt.Sprintf("runtime unhealthy: %d failed probes (last status %d): %v", failures, status, probeErr)
	if _, err := p.mgr.st.SetEnvironmentLastError(e.ID, "runtime_unhealthy", msg); err != nil {
		log.Printf("monitor: %s: writing the last error failed: %v", resource, err)
	}
	p.notify(e, failures, msg)
	p.rollback(e)
}

// monitorEvent is the payload of the webhook notification.
type monitorEvent struct {
	Event    string `json:"event"`
	Project  string `json:"project"`
	Env      string `json:"env"`
	URL      string `json:"url"`
	Failures int    `json:"failures"`
	Error    string `json:"error"`
	TS       string `json:"ts"`
}

// notify sends the degradation event to the configured webhook. A failing
// webhook is logged and never stops the pass.
func (p *monitorPass) notify(e store.Environment, failures int, message string) {
	hook := p.webhook
	if hook == "" {
		return
	}
	payload := monitorEvent{
		Event:    "env.degraded",
		Project:  e.Project,
		Env:      e.Kind,
		URL:      e.URL(p.cfg.Domain),
		Failures: failures,
		Error:    message,
		TS:       time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("monitor: %s/%s: encoding the webhook payload failed: %v", e.Project, e.Kind, err)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(hook, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("monitor: %s/%s: the webhook failed: %v", e.Project, e.Kind, err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("monitor: %s/%s: the webhook answered with HTTP %d", e.Project, e.Kind, resp.StatusCode)
	}
}

// rollback starts the automatic rollback to the last good state.
//
// The rollback happens only when the automatic rollback is enabled, only for
// preview and beta (never for dev) and only when the last good deployment
// differs from the current one — a rollback to the current deployment would
// only restart the same broken state and could loop.
func (p *monitorPass) rollback(e store.Environment) {
	if !p.autoRollback {
		return
	}
	if e.Kind != "preview" && e.Kind != "beta" {
		return
	}
	good, ok := p.mgr.st.LastGoodDeployment(e.Project, e.Kind, e.Branch)
	if !ok || good.ID == e.CurrentDeploymentID {
		return
	}
	id, started := p.mgr.startRollbackToLastGood(e.Project, e.Kind, e.Branch, "monitor")
	if !started {
		log.Printf("monitor: %s/%s: the rollback was not started", e.Project, e.Kind)
		return
	}
	p.mgr.st.Audit("system", "monitor.rollback", e.Project+"/"+e.Kind, 202, "")
	log.Printf("monitor: %s/%s: rollback to the last good state started (%s)", e.Project, e.Kind, id)
}

// reloadProxy reloads the proxy configuration after the pass corrected
// stored ports: the routes of all environments are written from the store.
func (p *monitorPass) reloadProxy() {
	if p.reloaded {
		return
	}
	p.reloaded = true
	if err := p.mgr.ReloadProxy(); err != nil {
		log.Printf("monitor: reloading the proxy configuration failed: %v", err)
	}
}

// deploymentInFlight reports whether a deployment of the environment is
// queued or running.
func (m *Manager) deploymentInFlight(project, kind, branch string) bool {
	deps, err := m.st.ListDeployments(project, kind, branch, 50)
	if err != nil {
		return false
	}
	for _, d := range deps {
		if d.State == stateQueued || d.State == stateRunning {
			return true
		}
	}
	return false
}
