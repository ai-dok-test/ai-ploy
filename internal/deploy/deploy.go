// Package deploy executes deployments: git fetch, policy check,
// override generation, build, start, health check and Caddy reload.
package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"aiploy/internal/config"
	"aiploy/internal/policy"
	"aiploy/internal/proxy"
	"aiploy/internal/store"
)

type Manager struct {
	cfg        config.Config
	st         *store.Store
	locks      map[string]*sync.Mutex
	mu         sync.Mutex
	reloadHook func()
	attempts   map[string]int
	cancels    *cancelRegistry
}

func NewManager(cfg config.Config, st *store.Store) *Manager {
	return &Manager{cfg: cfg, st: st, locks: map[string]*sync.Mutex{}, cancels: newCancelRegistry()}
}

func (m *Manager) envLock(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[key]
	if !ok {
		l = &sync.Mutex{}
		m.locks[key] = l
	}
	return l
}

type Manifest struct {
	Version int    `yaml:"version"`
	Service string `yaml:"service"`
	Port    int    `yaml:"port"`
	Health  struct {
		Path        string `yaml:"path"`
		Interval    string `yaml:"interval"`
		Timeout     string `yaml:"timeout"`
		Retries     int    `yaml:"retries"`
		StartPeriod string `yaml:"start_period"`
	} `yaml:"health"`
	BetaTagPattern string `yaml:"beta_tag_pattern"`
}

func parseDurationDefault(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	return def
}

var scpLikeRE = regexp.MustCompile(`^[^/@\s]+@[^/:\s]+:.+$`)

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidName(n string) bool { return nameRE.MatchString(n) }

var ReservedNames = map[string]bool{
	"ca": true, "api": true, "www": true, "admin": true, "auth": true, "login": true,
	"sso": true, "mail": true, "git": true, "registry": true, "docker": true,
	"aiploy": true, "aiploy-selfcheck": true, "dev": true, "prev": true, "beta": true,
	"preview": true, "production": true, "root": true, "localhost": true,
}

// EnsureDeployKey creates (if needed) a deploy key per project and stores
// the public key on the project record.
func (m *Manager) EnsureDeployKey(project string) (string, error) {
	p, ok := m.st.ProjectByName(project)
	if !ok {
		return "", fmt.Errorf("project %s not found", project)
	}
	dir := filepath.Join(m.cfg.KeysDir(), project)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	pubPath := keyPath + ".pub"
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		if out, err := runCmd(nil, "", "ssh-keygen", "-t", "ed25519", "-N", "", "-C", "aiploy-"+project, "-f", keyPath); err != nil {
			return "", fmt.Errorf("ssh-keygen: %v %s", err, string(out))
		}
	}
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		return "", err
	}
	pubStr := strings.TrimSpace(string(pub))
	if p.DeployKeyPub != pubStr {
		// Persist via direct update (state unchanged).
		_ = m.st.UpdateProjectState(project, p.State)
		// The field is set via a direct store update; simplest variant:
		// rewriting state does not work for the pubkey, hence the DB update via the store helper.
		m.st.SetDeployKeyPub(project, pubStr)
	}
	return pubStr, nil
}

func (m *Manager) gitEnv(project string) []string {
	env := append([]string{}, os.Environ()...)
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	repoURL := projectRepoURL(m, project)
	isSSH := scpLikeRE.MatchString(repoURL) || strings.Contains(repoURL, "ssh://")
	if isSSH {
		key := filepath.Join(m.cfg.KeysDir(), project, "id_ed25519")
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+key+" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15")
	}
	return env
}

func projectRepoURL(m *Manager, name string) string {
	if p, ok := m.st.ProjectByName(name); ok {
		return p.RepoURL
	}
	return ""
}

func (m *Manager) checkoutDir(project, env string) string {
	return filepath.Join(m.cfg.WorkDir(), project, env, "repo")
}

func (m *Manager) ensureCheckout(project, envName, repoURL string) error {
	return m.ensureCheckoutCtx(context.Background(), project, envName, repoURL)
}

// ensureCheckoutCtx clones or updates the checkout of an environment. The git
// commands stop when the context is canceled.
func (m *Manager) ensureCheckoutCtx(ctx context.Context, project, envName, repoURL string) error {
	dir := m.checkoutDir(project, envName)
	gitEnv := m.gitEnv(project)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		if out, err := runCmdC(ctx, gitEnv, dir, "git", "fetch", "origin", "--tags", "--prune"); err != nil {
			return fmt.Errorf("git fetch: %v\n%s", err, tailLines(out, 20))
		}
		// Explicitly update branches (fetch without a ref does this for remote tracking).
		_, _ = runCmdC(ctx, gitEnv, dir, "git", "fetch", "origin", "+refs/heads/*:refs/remotes/origin/*")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return err
	}
	out, err := runCmdC(ctx, gitEnv, "", "git", "clone", "--no-checkout", repoURL, dir)
	if err != nil {
		return fmt.Errorf("git clone: %v\n%s", err, tailLines(out, 20))
	}
	return nil
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (m *Manager) resolveRef(project, envName, ref string) (string, error) {
	return m.resolveRefCtx(context.Background(), project, envName, ref)
}

// resolveRefCtx resolves a ref to a commit. The git command stops when the
// context is canceled.
func (m *Manager) resolveRefCtx(ctx context.Context, project, envName, ref string) (string, error) {
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("ref must not start with -")
	}
	dir := m.checkoutDir(project, envName)
	gitEnv := m.gitEnv(project)
	// Remote first: the local branch in the checkout is a stale clone state.
	for _, cand := range []string{"origin/" + ref, ref, "refs/tags/" + ref, "refs/heads/" + ref} {
		out, err := runCmdC(ctx, gitEnv, dir, "git", "rev-parse", "--verify", cand+"^{commit}")
		if err == nil {
			return strings.TrimSpace(out), nil
		}
	}
	return "", fmt.Errorf("ref %q not found in the repository", ref)
}

func (m *Manager) loadManifest(repoDir string) (Manifest, error) {
	var mf Manifest
	data, err := os.ReadFile(filepath.Join(repoDir, "aiploy.yaml"))
	if err != nil {
		return mf, fmt.Errorf("aiploy.yaml is missing: %v", err)
	}
	if err := yaml.Unmarshal(data, &mf); err != nil {
		return mf, fmt.Errorf("aiploy.yaml is invalid: %v", err)
	}
	if mf.Port <= 0 {
		mf.Port = 80
	}
	if mf.Health.Path == "" {
		mf.Health.Path = "/"
	}
	if mf.Health.Retries <= 0 {
		mf.Health.Retries = 12
	}
	return mf, nil
}

func parseSize(v any) int64 {
	if v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return int64(t)
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		for _, suf := range []struct {
			s string
			m int64
		}{{"gb", 1 << 30}, {"mb", 1 << 20}, {"kb", 1 << 10}, {"g", 1 << 30}, {"m", 1 << 20}, {"k", 1 << 10}, {"b", 1}} {
			if strings.HasSuffix(s, suf.s) {
				num := strings.TrimSuffix(s, suf.s)
				f, err := strconv.ParseFloat(num, 64)
				if err == nil {
					return int64(f * float64(suf.m))
				}
				return 0
			}
		}
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	}
	return 0
}

func parseCPUs(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	}
	return 0
}

func fmtSize(n int64) string {
	switch {
	case n >= 1<<30:
		return strconv.FormatInt(n/(1<<30), 10) + "g"
	case n >= 1<<20:
		return strconv.FormatInt(n/(1<<20), 10) + "m"
	default:
		return strconv.FormatInt(n, 10)
	}
}

func clampLimits(svc map[string]any) (mem string, cpus string) {
	memBytes := int64(1) << 30
	cpuVal := 1.0
	if dep, ok := svc["deploy"].(map[string]any); ok {
		if res, ok := dep["resources"].(map[string]any); ok {
			if lim, ok := res["limits"].(map[string]any); ok {
				if v := parseSize(lim["memory"]); v > 0 {
					memBytes = v
				}
				if v := parseCPUs(lim["cpus"]); v > 0 {
					cpuVal = v
				}
			}
		}
	}
	if memBytes > 4<<30 {
		memBytes = 4 << 30
	}
	if cpuVal > 4 {
		cpuVal = 4
	}
	return fmtSize(memBytes), strconv.FormatFloat(cpuVal, 'f', -1, 64)
}

type resolvedService struct {
	Image string `json:"image"`
	Build any    `json:"build"`
}

func (m *Manager) composeArgs(project *store.Project, env *store.Environment, repoDir, overridePath, envFile string, withOverride bool) []string {
	args := []string{"compose", "-p", "aiploy-" + project.Name + "-" + env.Kind,
		"--project-directory", repoDir, "-f", filepath.Join(repoDir, project.ComposePath)}
	if envFile != "" {
		args = append(args, "--env-file", envFile)
	}
	if withOverride && overridePath != "" {
		args = append(args, "-f", overridePath)
	}
	return args
}

func (m *Manager) writeEnvFile(project *store.Project, env *store.Environment) (string, error) {
	dir := filepath.Join(m.cfg.WorkDir(), project.Name, env.Kind)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	secrets, err := m.st.SecretsMap(env.ID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for k, v := range secrets {
		b.WriteString(k + "=" + v + "\n")
	}
	path := filepath.Join(dir, ".aiploy.env")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (m *Manager) renderOverride(project *store.Project, env *store.Environment, mf Manifest, resolved map[string]map[string]any, sha string, imageRefs map[string]string, dnsAddr string) string {
	projName := "aiploy-" + project.Name + "-" + env.Kind
	short := sha
	if len(short) > 12 {
		short = short[:12]
	}
	var b strings.Builder
	b.WriteString("name: " + projName + "\nservices:\n")
	for svcName, svc := range resolved {
		b.WriteString("  " + svcName + ":\n")
		img, _ := svc["image"].(string)
		if _, hasBuild := svc["build"]; hasBuild && svc["build"] != nil {
			img = projName + "-" + svcName + ":" + short
		}
		if imageRefs != nil {
			if v, ok := imageRefs[svcName]; ok && v != "" {
				img = v
			}
		}
		if img != "" {
			b.WriteString("    image: " + img + "\n")
		}
		if svcName == mf.Service {
			b.WriteString(fmt.Sprintf("    ports: !override [\"127.0.0.1::%d\"]\n", mf.Port))
		}
		b.WriteString("    labels:\n")
		b.WriteString("      aiploy.project: " + project.Name + "\n")
		b.WriteString("      aiploy.env: " + env.Kind + "\n")
		b.WriteString("      aiploy.deployment: " + short + "\n")
		b.WriteString("    restart: unless-stopped\n")
		b.WriteString("    security_opt: !override [\"no-new-privileges:true\"]\n")
		b.WriteString("    cap_drop: [\"NET_RAW\"]\n")
		b.WriteString("    cap_add: !reset []\n")
		b.WriteString("    privileged: !reset null\n")
		b.WriteString("    network_mode: !reset null\n")
		b.WriteString("    devices: !reset []\n")
		b.WriteString("    sysctls: !reset null\n")
		b.WriteString("    extra_hosts: !reset []\n")
		mem, cpus := clampLimits(svc)
		b.WriteString("    mem_limit: " + mem + "\n")
		b.WriteString("    cpus: " + cpus + "\n")
		b.WriteString("    pids_limit: 256\n")
		b.WriteString("    logging: { driver: json-file, options: { max-size: \"10m\", max-file: \"3\" } }\n")
		if dnsAddr != "" {
			b.WriteString("    dns: [\"" + dnsAddr + "\"]\n")
		}
		b.WriteString("    environment:\n")
		b.WriteString("      AIPLOY_PROJECT: " + project.Name + "\n")
		b.WriteString("      AIPLOY_ENV: " + env.Kind + "\n")
		b.WriteString("      AIPLOY_URL: " + config.EnvURL(project.Name, env.Kind, m.cfg.Domain) + "\n")
		b.WriteString("      AIPLOY_COMMIT: " + sha + "\n")
	}
	return b.String()
}

// failDeployment writes the terminal failure of a deployment. The write is
// conditional: a deployment that was canceled or superseded in the meantime
// keeps its state. It reports whether the failure was written.
func failDeployment(st *store.Store, d *store.Deployment, code, msg, details string) bool {
	d.State = stateFailed
	d.ErrorCode = code
	d.ErrorMessage = msg
	d.ErrorDetails = details
	d.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if d.FinishedAt == "" {
		d.FinishedAt = d.StartedAt
	}
	n, err := st.FinishDeployment(*d, stateRunning)
	if err != nil || n == 0 {
		return false
	}
	return true
}

// RunDeployment executes a deployment (called in a goroutine).
//
// The build and the start are two separate steps, so that a cancel can stop
// the deployment between them. The deployment checks at every phase boundary
// whether it was canceled (state "canceled") or superseded (state
// "superseded"); in that case the environment goes back to the state before
// the deployment and the pipeline stops.
func (m *Manager) RunDeployment(depID string) {
	dep, ok := m.st.DeploymentByID(depID)
	if !ok {
		return
	}
	// Every interruptible command of the pipeline is bound to this context.
	ctx, cancel := context.WithCancel(context.Background())
	m.cancels.register(depID, cancel)
	defer func() {
		cancel()
		m.cancels.unregister(depID)
	}()

	lock := m.envLock(dep.Project + "/" + dep.Env)
	lock.Lock()
	defer lock.Unlock()

	// A job that was canceled or superseded while it waited for the lock
	// must not run.
	dep, ok = m.st.DeploymentByID(depID)
	if !ok {
		return
	}
	if dep.State != stateQueued {
		_, _ = m.st.SetFinishedAtIfEmpty(dep.ID, nowStamp(), stateCanceled, stateSuperseded)
		return
	}

	// The deployment runs now: queued -> running. The write is conditional,
	// a job that was canceled in the meantime does not start.
	dep.State = stateRunning
	dep.Phase = "fetching"
	n, err := m.st.UpdateDeploymentIf(dep, stateQueued)
	if err != nil {
		log.Printf("deployment %s: writing the state failed: %v", dep.ID, err)
		return
	}
	if n == 0 {
		m.abortDeployment(&dep, store.Environment{}, false)
		return
	}
	proj, ok := m.st.ProjectByName(dep.Project)
	if !ok {
		failDeployment(m.st, &dep, "project_not_found", "Project not found", "")
		return
	}
	env, ok := m.st.EnvironmentByKind(dep.Project, dep.Env)
	if !ok {
		failDeployment(m.st, &dep, "environment_not_found", "Environment not found", "")
		return
	}
	// The environment as it is before the pipeline changes it. An abort
	// restores it.
	origEnv := env
	env.State = "deploying"
	_ = m.st.UpdateEnvironment(env)

	// stackTouched reports whether the stack was already changed (the "up"
	// command was started). A canceled deployment that touched the stack
	// needs a rollback to the last good state.
	stackTouched := false

	failEnv := func(code, msg string) {
		env.State = "failed"
		env.LastErrorCode = code
		env.LastErrorMessage = msg
		_ = m.st.UpdateEnvironment(env)
		if dep.Env == "preview" || dep.Env == "beta" {
			if dep.SHA != "" {
				m.bumpAttempt(env.ID, dep.SHA)
			}
			// Auto-rollback to the last good state (phase 2), unless
			// this deployment itself was a rollback.
			if dep.Source != "rollback" {
				good, ok := m.st.LastGoodDeployment(dep.Project, dep.Env)
				if ok && good.SHA != dep.SHA {
					rb := store.Deployment{
						ID: store.RandID("dep_"), Project: dep.Project, Env: dep.Env,
						Ref: good.Ref, SHA: good.SHA, Source: "rollback",
						State: stateQueued, Phase: stateQueued, ImageRefs: good.ImageRefs, TriggeredBy: "reconciler",
					}
					if err := m.st.CreateDeployment(rb); err == nil {
						go m.RunDeployment(rb.ID)
					}
				}
			}
		}
	}

	// fail ends the deployment with an error. It reports whether the failure
	// was written: when the deployment was canceled or superseded in the
	// meantime, the abort path runs instead and nothing is reported as
	// failed. The optional envMsg is the message the environment shows; it
	// defaults to the message of the deployment.
	fail := func(code, msg, details string, envMsg ...string) bool {
		if !failDeployment(m.st, &dep, code, msg, details) {
			m.abortDeployment(&dep, origEnv, stackTouched)
			return false
		}
		em := msg
		if len(envMsg) > 0 {
			em = envMsg[0]
		}
		failEnv(code, em)
		return true
	}

	// 1. Fetch + Checkout
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	if err := m.ensureCheckoutCtx(ctx, dep.Project, dep.Env, proj.RepoURL); err != nil {
		fail("repo_unreadable", "Repository is not readable", err.Error())
		return
	}
	repoDir := m.checkoutDir(dep.Project, dep.Env)
	// A rollback targets a stored SHA; ref resolution would take the current
	// branch tip (e.g. the broken commit) and miss the target.
	sha := dep.SHA
	if dep.Source != "rollback" || sha == "" {
		resolved, rerr := m.resolveRefCtx(ctx, dep.Project, dep.Env, dep.Ref)
		if rerr != nil {
			fail("ref_not_found", rerr.Error(), "")
			return
		}
		sha = resolved
	}
	dep.SHA = sha
	if out, err := runCmdC(ctx, m.gitEnv(dep.Project), repoDir, "git", "checkout", "-f", sha); err != nil {
		fail("ref_not_found", "Checkout failed", tailLines(out, 20))
		return
	}
	_, _ = runCmdC(ctx, m.gitEnv(dep.Project), repoDir, "git", "reset", "--hard", sha)
	_, _ = runCmdC(ctx, m.gitEnv(dep.Project), repoDir, "git", "clean", "-fdx")

	// Manifest
	mf, err := m.loadManifest(repoDir)
	if err != nil {
		fail("invalid_manifest", err.Error(), "")
		return
	}
	composeAbs := filepath.Join(repoDir, proj.ComposePath)
	// Defense in depth: the compose path must stay inside the checkout (even with manipulated DB entries).
	if rel, rerr := filepath.Rel(repoDir, composeAbs); rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		fail("invalid_manifest", "compose_path leaves the repository", "", "invalid compose_path")
		return
	}
	if _, err := os.Stat(composeAbs); err != nil {
		fail("invalid_manifest", "Compose file missing: "+proj.ComposePath, "", "Compose file missing")
		return
	}

	envFile, err := m.writeEnvFile(&proj, &env)
	if err != nil {
		fail("internal", "Writing the env file failed", err.Error())
		return
	}
	defer os.Remove(envFile)

	// 2. Resolve agent config + policy (before the override)
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	dep.Phase = "validating"
	_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
	resolvedPath := filepath.Join(m.cfg.WorkDir(), dep.Project, dep.Env, "resolved-agent.json")
	agentArgs := m.composeArgs(&proj, &env, repoDir, "", envFile, false)
	confOut, err := runCmdC(ctx, nil, "", "docker", append(append([]string{}, agentArgs...), "config", "--format", "json")...)
	if err != nil {
		fail("invalid_manifest", "docker compose config failed", tailLines(confOut, 30), "Compose file invalid")
		return
	}
	if err := os.WriteFile(resolvedPath, []byte(confOut), 0o640); err != nil {
		fail("internal", "Writing the resolved config failed", err.Error(), "Internal error")
		return
	}
	// The resolved config contains interpolated secrets: remove it after the check.
	defer os.Remove(resolvedPath)
	violations, err := policy.Validate(resolvedPath, composeAbs, repoDir)
	if err != nil {
		fail("internal", "Policy check failed", err.Error())
		return
	}
	if len(violations) > 0 {
		details, _ := json.Marshal(map[string]any{"violations": violations})
		fail("policy_violation", "Compose file violates the policy", string(details))
		return
	}
	var resolved struct {
		Services map[string]map[string]any `json:"services"`
	}
	if err := json.Unmarshal([]byte(confOut), &resolved); err != nil {
		fail("internal", "Parsing the resolved config failed", err.Error(), "Internal error")
		return
	}
	if _, ok := resolved.Services[mf.Service]; !ok {
		fail("invalid_manifest", "Service "+mf.Service+" in aiploy.yaml does not exist in the compose file", "", "Web service missing")
		return
	}

	// Image references for builds and rollback
	imageRefs := map[string]string{}
	for svcName, svc := range resolved.Services {
		if _, hasBuild := svc["build"]; hasBuild && svc["build"] != nil {
			short := sha
			if len(short) > 12 {
				short = short[:12]
			}
			imageRefs[svcName] = "aiploy-" + proj.Name + "-" + env.Kind + "-" + svcName + ":" + short
		} else if img, _ := svc["image"].(string); img != "" {
			imageRefs[svcName] = img
		}
	}
	if dep.Source == "rollback" && dep.ImageRefs != "" {
		var prev map[string]string
		if err := json.Unmarshal([]byte(dep.ImageRefs), &prev); err == nil {
			for k, v := range prev {
				imageRefs[k] = v
			}
		}
	}

	// 3. Override erzeugen
	overridePath := filepath.Join(m.cfg.WorkDir(), dep.Project, dep.Env, "override.generated.yaml")
	override := m.renderOverride(&proj, &env, mf, resolved.Services, sha, imageRefs, m.cfg.DNSAddr)
	if err := os.WriteFile(overridePath, []byte(override), 0o640); err != nil {
		fail("internal", "Writing the override failed", err.Error(), "Internal error")
		return
	}
	fullArgs := m.composeArgs(&proj, &env, repoDir, overridePath, envFile, true)

	// 4. Build (phase "building")
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	if err := os.MkdirAll(m.cfg.LogsDir(), 0o750); err != nil {
		fail("internal", "Log directory is missing", err.Error(), "Internal error")
		return
	}
	logPath := filepath.Join(m.cfg.LogsDir(), dep.ID+".build.log")
	dep.BuildLogPath = logPath
	logFile, _ := os.Create(logPath)
	if logFile != nil {
		defer logFile.Close()
	}
	dep.Phase = "building"
	if dep.Source != "rollback" {
		// The images of the deployment are built here. A rollback uses the
		// stored images and builds nothing.
		_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
		buildArgs := append(append([]string{}, fullArgs...), "build", "--progress=plain")
		if _, err := runCmdCtx(ctx, nil, "", "docker", buildArgs, logFile); err != nil {
			if m.checkAbort(&dep, origEnv, stackTouched) {
				return
			}
			fail("build_failed", "Build failed", readTail(logPath, 50))
			return
		}
	}

	// 5. Start (phase "starting")
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	dep.Phase = "starting"
	_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
	upArgs := []string{"up", "-d", "--no-build", "--remove-orphans"}
	if dep.Source == "rollback" {
		upArgs = append(upArgs, "--force-recreate")
	}
	// The start must not be interrupted: a half-started stack is worse than
	// a finished one. A cancel is honored right after the command returns.
	upCtx := context.WithoutCancel(ctx)
	stackTouched = true
	if _, err := runCmdCtx(upCtx, nil, "", "docker", append(append([]string{}, fullArgs...), upArgs...), logFile); err != nil {
		if m.checkAbort(&dep, origEnv, stackTouched) {
			return
		}
		fail("start_failed", "Start failed", readTail(logPath, 50))
		return
	}

	// Port lesen
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	portOut, err := runCmdC(ctx, nil, "", "docker", append(append([]string{}, fullArgs...), "port", mf.Service, strconv.Itoa(mf.Port))...)
	if err != nil {
		fail("start_failed", "Published port not found", portOut, "No published port")
		return
	}
	portStr := strings.TrimSpace(portOut)
	idx := strings.LastIndex(portStr, ":")
	portNum, err := strconv.Atoi(strings.TrimSpace(portStr[idx+1:]))
	if err != nil || portNum <= 0 {
		fail("start_failed", "Invalid published port", portStr, "Invalid port")
		return
	}

	// 6. Health-Check
	dep.Phase = "health_checking"
	_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
	interval := parseDurationDefault(mf.Health.Interval, 5*time.Second)
	timeout := parseDurationDefault(mf.Health.Timeout, 3*time.Second)
	startPeriod := parseDurationDefault(mf.Health.StartPeriod, 10*time.Second)
	path := mf.Health.Path
	if path == "" {
		path = "/"
	}
	host := config.EnvHost(proj.Name, env.Kind, m.cfg.Domain)
	client := &http.Client{Timeout: timeout}
	healthy := false
	var lastStatus int
	var lastErr string
	deadline := time.Now().Add(startPeriod + interval*time.Duration(mf.Health.Retries) + 30*time.Second)
	attempts := 0
	sleep := startPeriod
	for time.Now().Before(deadline) {
		// A cancel is honored before every attempt.
		if m.checkAbort(&dep, origEnv, stackTouched) {
			return
		}
		if sleep > 0 {
			if !waitFor(ctx, sleep) {
				if m.checkAbort(&dep, origEnv, stackTouched) {
					return
				}
				fail("internal", "The deployment was stopped", "")
				return
			}
			sleep = 0
		}
		attempts++
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", portNum, path), nil)
		req.Host = host
		resp, rerr := client.Do(req)
		if rerr != nil {
			lastErr = rerr.Error()
		} else {
			lastStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode < 400 {
				healthy = true
				break
			}
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if attempts > mf.Health.Retries+10 {
			break
		}
		if !waitFor(ctx, interval) {
			if m.checkAbort(&dep, origEnv, stackTouched) {
				return
			}
			fail("internal", "The deployment was stopped", "")
			return
		}
	}
	if !healthy {
		// Append runtime logs as context
		diag := fmt.Sprintf("versuche=%d letzter_status=%d fehler=%s", attempts, lastStatus, lastErr)
		if logs := m.runLogs(&proj, &env, mf, "", 50); logs != "" {
			diag += "\n--- logs ---\n" + logs
		}
		if !fail("health_check_failed", "Health check failed: "+path, diag) {
			// The deployment was canceled or superseded: the abort path
			// restored the environment. The port of the unverified stack
			// must not be stored and the proxy must not be reloaded.
			return
		}
		// Port merken, damit der Fehlerstand im Dev erreichbar/debugbar bleibt
		env.Port = portNum
		env.WebService = mf.Service
		_ = m.st.UpdateEnvironment(env)
		_ = proxy.ReloadFromStore(m.cfg, m.st)
		return
	}

	// 7. Erfolg
	if m.checkAbort(&dep, origEnv, stackTouched) {
		return
	}
	refsJSON, _ := json.Marshal(imageRefs)
	dep.State = stateSucceeded
	dep.Phase = "done"
	dep.ImageRefs = string(refsJSON)
	dep.FinishedAt = nowStamp()
	// The write is conditional: a deployment that was canceled or superseded
	// in the meantime keeps its state and the abort path runs.
	rows, ferr := m.st.FinishDeployment(dep, stateRunning)
	if ferr != nil {
		fail("internal", "Writing the result failed", ferr.Error())
		return
	}
	if rows == 0 {
		m.abortDeployment(&dep, origEnv, stackTouched)
		return
	}

	env.State = "ready"
	env.CurrentDeploymentID = dep.ID
	env.LastGoodDeploymentID = dep.ID
	if dep.Source != "rollback" {
		env.DesiredRef = dep.Ref
		env.DesiredSHA = sha
		env.PinnedSHA = ""
	}
	env.Port = portNum
	env.WebService = mf.Service
	env.LastActivityAt = time.Now().UTC().Format(time.RFC3339)
	env.LastErrorCode = ""
	env.LastErrorMessage = ""
	_ = m.st.UpdateEnvironment(env)
	_ = m.st.UpdateProjectState(proj.Name, "active")
	if rerr := proxy.ReloadFromStore(m.cfg, m.st); rerr != nil {
		// Stack is running; record the Caddy reload error on the deployment, do not count it as failure.
		dep.ErrorDetails = fmt.Sprintf("proxy reload failed: %v", rerr)
		_, _ = m.st.FinishDeployment(dep, stateSucceeded)
	}
}

// waitFor waits for the given duration. It reports false when the context was
// canceled while waiting.
func waitFor(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func readTail(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return tailLines(string(data), n)
}

func (m *Manager) runLogs(proj *store.Project, env *store.Environment, mf Manifest, service string, tail int) string {
	overridePath := filepath.Join(m.cfg.WorkDir(), proj.Name, env.Kind, "override.generated.yaml")
	args := m.composeArgs(proj, env, m.checkoutDir(proj.Name, env.Kind), overridePath, "", true)
	args = append(args, "logs", "--no-color", "--timestamps", "--tail", strconv.Itoa(tail))
	if service != "" {
		args = append(args, service)
	}
	out, err := runCmd(nil, "", "docker", args...)
	if err != nil {
		return ""
	}
	return tailLines(out, tail)
}

// Logs returns runtime logs of an environment.
func (m *Manager) Logs(project, envKind, service string, tail int) (string, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return "", fmt.Errorf("project not found")
	}
	env, ok := m.st.EnvironmentByKind(project, envKind)
	if !ok {
		return "", fmt.Errorf("environment not found")
	}
	mf, err := m.loadManifest(m.checkoutDir(project, envKind))
	if err != nil {
		mf.Service = env.WebService
	}
	return m.runLogs(&proj, &env, mf, service, tail), nil
}

var netDialer = &net.Dialer{Timeout: 3 * time.Second}
