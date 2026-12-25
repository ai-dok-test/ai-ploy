// Package deploy executes deployments: git fetch, policy check,
// override generation, build, start, health check and Caddy reload.
package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"aiploy/internal/config"
	"aiploy/internal/egress"
	"aiploy/internal/policy"
	"aiploy/internal/proxy"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

type Manager struct {
	cfg config.Config
	// set holds the live configuration (phase D); nil keeps the start-up
	// copy (the tests build Manager{cfg: …} literals). Runtime settings
	// are read through Cfg(), which returns one atomically swapped
	// snapshot when a manager is attached.
	set *settings.Manager
	// after returns the wake-up channel of a loop. The default is
	// time.After; the tests replace it to drive the next pass
	// deterministically (a fake clock).
	after    func(time.Duration) <-chan time.Time
	st       *store.Store
	locks    map[string]*sync.Mutex
	mu       sync.Mutex
	attempts map[string]int
	cancels  *cancelRegistry
	// monCounters holds the failure counters of the runtime monitor.
	monCounters *monitorState
	// gitLocks serializes the git commands per checkout directory (see git).
	gitLocks map[string]*sync.Mutex
}

func NewManager(cfg config.Config, st *store.Store) *Manager {
	return &Manager{
		cfg:         cfg,
		after:       time.After,
		st:          st,
		locks:       map[string]*sync.Mutex{},
		cancels:     newCancelRegistry(),
		monCounters: newMonitorState(),
	}
}

// Cfg returns the configuration a pass uses: one atomically swapped
// snapshot when a settings manager is attached, the start-up copy
// otherwise.
func (m *Manager) Cfg() config.Config {
	if m.set != nil {
		return m.set.Get().Config()
	}
	return m.cfg
}

// UseSettings attaches the live configuration. Called once at daemon
// start, before the loops run.
func (m *Manager) UseSettings(set *settings.Manager) { m.set = set }

// ReloadProxy renders and loads the proxy configuration from the current
// snapshot. The whole operation runs under the settings manager's switch
// mutex (design review "One loader, one mutex"): with a pending guarded
// switch the render comes from the pending overlay and is loaded WITHOUT
// persisting (a route refresh inside the window must never put the
// switched configuration on disk), without one the confirmed configuration
// is loaded and persisted as before.
func (m *Manager) ReloadProxy() error {
	if m.set == nil {
		_, err := m.ReloadProxyCfg(m.cfg)
		return err
	}
	return m.set.ReloadProxyFromStore(m.st)
}

// ReloadProxyCfg renders and loads the proxy configuration for the
// blue-green switch. The settings manager decides which snapshot is
// rendered — the CURRENT confirmed snapshot plus the pending overlay, never
// the caller's copy: the caller read its snapshot before the route switch
// started, and a reachability switch confirmed in between must not be
// undone by this reload. It returns the configuration that was rendered:
// the caller (switchRoute) verifies the route against exactly it, so
// render and verification always judge the same TLS mode. The operation
// runs under the settings manager's switch mutex.
func (m *Manager) ReloadProxyCfg(cfg config.Config) (config.Config, error) {
	if m.set == nil {
		return cfg, proxy.ReloadFromStore(cfg, m.st)
	}
	return m.set.ReloadProxyCfgFromStore(m.st)
}

// gitLock returns the mutex of a checkout directory. Every git command that
// runs in a checkout holds it (see git): a fetch that starts while the clone
// of the same directory is still running fails in the half-initialized
// repository ("fatal: mismatched algorithms: client sha1; server sha256"),
// which the reconciler loop and a manual reconcile could trigger on a fresh
// environment.
func (m *Manager) gitLock(dir string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gitLocks == nil {
		m.gitLocks = map[string]*sync.Mutex{}
	}
	l, ok := m.gitLocks[dir]
	if !ok {
		l = &sync.Mutex{}
		m.gitLocks[dir] = l
	}
	return l
}

// git runs a git command in a checkout directory under that directory's lock
// (git clone is locked on its target directory). Commands outside a checkout
// (dir empty and no target) run unlocked.
func (m *Manager) git(ctx context.Context, env []string, dir string, args ...string) (string, error) {
	if dir != "" {
		lock := m.gitLock(dir)
		lock.Lock()
		defer lock.Unlock()
	}
	return runCmdC(ctx, env, dir, "git", args...)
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
		Path string `yaml:"path"`
		// Port is the port the health probe of the manifest expects. It
		// is validated with the path (a value outside 1..65535 is
		// refused with invalid_manifest); the probe itself runs against
		// the port the platform publishes for the web service.
		Port        int    `yaml:"port"`
		Interval    string `yaml:"interval"`
		Timeout     string `yaml:"timeout"`
		Retries     int    `yaml:"retries"`
		StartPeriod string `yaml:"start_period"`
	} `yaml:"health"`
	BetaTagPattern string `yaml:"beta_tag_pattern"`
	// Egress (phase C3): an optional allowlist for the outgoing traffic of
	// the whole stack. Without it the behavior is unchanged (internet allowed,
	// host/LAN/metadata blocked by the platform firewall).
	Egress struct {
		Allow []string `yaml:"allow"`
	} `yaml:"egress"`
	// Volumes (phase C4): size quotas per named volume of the compose file
	// (key = the volume key in the compose file, e.g. "db"). A volume over
	// its quota blocks new deployments of the environment.
	Volumes map[string]struct {
		Size string `yaml:"size"`
	} `yaml:"volumes"`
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
	// Platform hosts of the PKI hardening (phase C): a project must never
	// take over the enrollment host of the client certificates.
	"enroll": true, "mtls": true,
	// Phase D (spec 07 §1): the dashboard is served as ai-ploy.<domain>;
	// "dashboard" and "console" are the obvious names for it and stay free.
	"ai-ploy": true, "dashboard": true, "console": true,
	// The agent-UI (docs/plan/agent-ui.md §6.2): the web UI of the agent
	// is served as opencode.<domain>. A project of that name would shadow
	// it in production — the names stay reserved.
	"opencode": true, "agent-ui": true, "agentui": true,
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
	// Credentials for HTTPS remotes (phase C6: GitHub App installation
	// token); none for SSH, then the deploy key above is used.
	env = append(env, m.gitAuthEnv(project, repoURL)...)
	return env
}

func projectRepoURL(m *Manager, name string) string {
	if p, ok := m.st.ProjectByName(name); ok {
		return p.RepoURL
	}
	return ""
}

func (m *Manager) checkoutDir(project, kind, branch string) string {
	return filepath.Join(EnvWorkDir(m.cfg, project, kind, branch), "repo")
}

func (m *Manager) ensureCheckout(project, kind, branch, repoURL string) error {
	return m.ensureCheckoutCtx(context.Background(), project, kind, branch, repoURL)
}

// ensureCheckoutCtx clones or updates the checkout of an environment. The git
// commands stop when the context is canceled.
func (m *Manager) ensureCheckoutCtx(ctx context.Context, project, kind, branch, repoURL string) error {
	dir := m.checkoutDir(project, kind, branch)
	gitEnv := m.gitEnv(project)
	// The existence check and clone/fetch belong together under the lock of
	// the directory: otherwise a second caller sees the half-written .git of
	// a running clone and fetches in it (see gitLock).
	lock := m.gitLock(dir)
	lock.Lock()
	defer lock.Unlock()
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		// The tags of the origin are the truth — they select the beta and
		// the production version (spec 04, "Fetch": the checkout is brought
		// to the state of the ref). A tag that was moved in the origin must
		// therefore be updated in the checkout: without the force git
		// refuses it ("would clobber existing tag"), the fetch fails and
		// the environment stays broken with "repo_unreadable" until
		// somebody deletes the checkout.
		if out, err := runCmdC(ctx, gitEnv, dir, "git", "fetch", "origin", "--prune", "--force", "+refs/tags/*:refs/tags/*"); err != nil {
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

func (m *Manager) resolveRef(project, kind, branch, ref string) (string, error) {
	return m.resolveRefCtx(context.Background(), project, kind, branch, ref)
}

// resolveRefCtx resolves a ref to a commit. The git command stops when the
// context is canceled.
func (m *Manager) resolveRefCtx(ctx context.Context, project, kind, branch, ref string) (string, error) {
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("ref must not start with -")
	}
	dir := m.checkoutDir(project, kind, branch)
	gitEnv := m.gitEnv(project)
	// Remote first: the local branch in the checkout is a stale clone state.
	for _, cand := range []string{"origin/" + ref, ref, "refs/tags/" + ref, "refs/heads/" + ref} {
		out, err := m.git(ctx, gitEnv, dir, "rev-parse", "--verify", cand+"^{commit}")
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
	if mf.Health.Port <= 0 {
		mf.Health.Port = 80
	}
	if mf.Health.Retries <= 0 {
		mf.Health.Retries = 12
	}
	// The health probe is validated (spec 04 §"aiploy.yaml"): the path must
	// start with a slash and the port must be a valid TCP port. A manifest
	// that breaks the rules is refused here with invalid_manifest — a
	// broken probe would otherwise reach the health check, where the
	// probe URL cannot be built (and the deployment goroutine would
	// crash the whole daemon).
	if !strings.HasPrefix(mf.Health.Path, "/") {
		return mf, fmt.Errorf("invalid_manifest: health.path %q must start with \"/\"", mf.Health.Path)
	}
	if mf.Port < 1 || mf.Port > 65535 {
		return mf, fmt.Errorf("invalid_manifest: port %d must be between 1 and 65535", mf.Port)
	}
	if mf.Health.Port < 1 || mf.Health.Port > 65535 {
		return mf, fmt.Errorf("invalid_manifest: health.port %d must be between 1 and 65535", mf.Health.Port)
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

// composeArgs builds the compose arguments of the base stack of an
// environment.
func (m *Manager) composeArgs(project *store.Project, env *store.Environment, repoDir, overridePath, envFile string, withOverride bool) []string {
	return composeArgsNamed(BaseProjectName(project.Name, env.Kind, env.Branch), project.ComposePath, repoDir, overridePath, envFile, withOverride)
}

// composeArgsNamed builds the compose arguments of a project with a given
// name (the base stack or a blue-green slot).
func composeArgsNamed(projectName, composePath, repoDir, overridePath, envFile string, withOverride bool) []string {
	args := []string{"compose", "-p", projectName,
		"--project-directory", repoDir, "-f", filepath.Join(repoDir, composePath)}
	if envFile != "" {
		args = append(args, "--env-file", envFile)
	}
	if withOverride && overridePath != "" {
		args = append(args, "-f", overridePath)
	}
	return args
}

// slotComposeArgs builds the compose arguments of a blue-green slot.
func (m *Manager) slotComposeArgs(project *store.Project, env *store.Environment, slot, repoDir, overridePath, envFile string, withOverride bool) []string {
	return composeArgsNamed(SlotProjectName(project.Name, env.Kind, env.Branch, slot), project.ComposePath, repoDir, overridePath, envFile, withOverride)
}

func (m *Manager) writeEnvFile(project *store.Project, env *store.Environment) (string, error) {
	dir := EnvWorkDir(m.cfg, project.Name, env.Kind, env.Branch)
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

// shortSHA shortens a commit hash for the image tags and the labels.
func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// sortedServiceNames returns the names of the services in a stable order.
func sortedServiceNames(services map[string]map[string]any) []string {
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// serviceImage returns the image reference of a service. A service with a
// build section gets the image of the deployment, the other services keep
// the reference of the deployment (the image of the rollback).
func serviceImage(baseProject, svcName string, svc map[string]any, short string, imageRefs map[string]string) string {
	img, _ := svc["image"].(string)
	if _, hasBuild := svc["build"]; hasBuild && svc["build"] != nil {
		img = baseProject + "-" + svcName + ":" + short
	}
	if imageRefs != nil {
		if v, ok := imageRefs[svcName]; ok && v != "" {
			img = v
		}
	}
	return img
}

// writeServiceCommon writes the fields that every service of an override
// file shares: the restart policy, the security resets, the limits, the
// logging and the DNS server.
func writeServiceCommon(b *strings.Builder, svc map[string]any, dnsAddr string) {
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
}

// overrideOptions are the options of a generated override file.
type overrideOptions struct {
	// secretFiles maps the name of a build secret onto the path of its
	// file (phase C7). Empty without stored secrets.
	secretFiles map[string]string
	// pinImages writes "pull_policy: never" next to every image reference
	// of the file.
	//
	// It is set for the rollback only: the rollback starts the stack with
	// the stored (immutable) image references and never pulls a newer image
	// of the same tag. A pinned image that is not available locally fails
	// the rollback loudly instead of deploying a newer build silently. A
	// normal deployment must never pin the images: the first pull would be
	// skipped and the deployment would fail.
	pinImages bool
}

// renderBaseOverride renders the override file of the base stack.
//
// The web service keeps the per-deploy values (the label of the deployment
// and the commit): the in-place path starts it from the base stack. The
// other services do not get them: their configuration stays the same over
// the deployments, so Compose leaves their containers alone (an image based
// database keeps running). A service with a build section keeps its
// SHA-tagged image and is therefore recreated with every deployment: that
// is the accepted exception of the plan.
func (m *Manager) renderBaseOverride(project *store.Project, env *store.Environment, mf Manifest, resolved map[string]map[string]any, sha string, imageRefs map[string]string, dnsAddr string, opts ...overrideOptions) string {
	var o overrideOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	projName := BaseProjectName(project.Name, env.Kind, env.Branch)
	short := shortSHA(sha)
	var b strings.Builder
	b.WriteString("name: " + projName + "\n")
	// Build secrets of the project (phase C7): the top-level definitions the
	// build.secrets references of the agent's compose file resolve against.
	// Empty without stored secrets.
	writeSecretsBlock(&b, o.secretFiles)
	b.WriteString("services:\n")
	for _, svcName := range sortedServiceNames(resolved) {
		svc := resolved[svcName]
		isWeb := svcName == mf.Service
		b.WriteString("  " + svcName + ":\n")
		if img := serviceImage(projName, svcName, svc, short, imageRefs); img != "" {
			b.WriteString("    image: " + img + "\n")
			if o.pinImages {
				b.WriteString("    pull_policy: never\n")
			}
		}
		if isWeb {
			b.WriteString(fmt.Sprintf("    ports: !override [\"127.0.0.1::%d\"]\n", mf.Port))
		}
		b.WriteString("    labels:\n")
		b.WriteString("      aiploy.project: " + project.Name + "\n")
		b.WriteString("      aiploy.env: " + env.Kind + "\n")
		if slug := env.Slug(); slug != "" {
			b.WriteString("      aiploy.branch: " + slug + "\n")
		}
		if isWeb {
			b.WriteString("      aiploy.deployment: " + short + "\n")
		}
		writeServiceCommon(&b, svc, dnsAddr)
		b.WriteString("    environment:\n")
		b.WriteString("      AIPLOY_PROJECT: " + project.Name + "\n")
		b.WriteString("      AIPLOY_ENV: " + env.Kind + "\n")
		b.WriteString("      AIPLOY_URL: " + env.URL(m.cfg.Domain) + "\n")
		if isWeb {
			b.WriteString("      AIPLOY_COMMIT: " + sha + "\n")
		}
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

// failPanickedDeployment ends a deployment that panicked inside the
// pipeline.
//
// It uses the failure path of the pipeline (failFn): the deployment is
// marked failed and the environment goes to the failed state, exactly like
// a deployment that failed with an error. A panic before the pipeline built
// its failure path (the deployment is not running yet) is written directly
// with failDeployment.
//
// The failure path itself may panic; that panic is caught as well — a
// panic must never reach the process.
func (m *Manager) failPanickedDeployment(depID, msg, details string, failFn func(code, msg, details string, envMsg ...string) bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("deployment %s: the failure path of the panic panicked as well: %v", depID, r)
		}
	}()
	if failFn != nil {
		failFn("internal", msg, details)
		return
	}
	if dep, ok := m.st.DeploymentByID(depID); ok {
		failDeployment(m.st, &dep, "internal", msg, details)
	}
}

// RunDeployment executes a deployment (called in a goroutine).
//
// The build and the start are two separate steps, so that a cancel can stop
// the deployment between them. The deployment checks at every phase boundary
// whether it was canceled (state "canceled") or superseded (state
// "superseded"); in that case the environment goes back to the state before
// the deployment and the pipeline stops.
//
// A panic inside the pipeline never reaches the process: the recover at the
// top of the function turns it into a failed deployment (the same failure
// path an error of the pipeline takes). Without it a panic of the
// deployment goroutine would kill the whole daemon (the API, the
// reconciler, the monitor, the quota and the egress reconciliation with it).
func (m *Manager) RunDeployment(depID string) {
	// failFn is the failure path of the pipeline (the "fail" closure
	// below). It is filled as soon as it exists; the recover below uses
	// it to end a panicked deployment like a failed one.
	var failFn func(code, msg, details string, envMsg ...string) bool
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		stack := string(debug.Stack())
		log.Printf("deployment %s: panic in the deployment pipeline: %v\n%s", depID, r, stack)
		m.failPanickedDeployment(depID, fmt.Sprintf("The deployment panicked: %v", r), stack, failFn)
	}()
	dep, ok := m.st.DeploymentByID(depID)
	if !ok {
		return
	}
	// One deployment is one pass (phase D): the runtime settings are read
	// from the snapshot once at the start and stay fixed for the whole
	// pipeline — a setting changed while the deployment runs takes effect
	// in the next pass.
	cfg := m.Cfg()
	// Every interruptible command of the pipeline is bound to this context.
	ctx, cancel := context.WithCancel(context.Background())
	m.cancels.register(depID, cancel)
	defer func() {
		cancel()
		m.cancels.unregister(depID)
	}()

	lock := m.envLock(dep.Project + "/" + dep.Env + "/" + dep.Branch)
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
		m.abortDeployment(cfg, &dep, store.Environment{}, false, nil)
		return
	}
	proj, ok := m.st.ProjectByName(dep.Project)
	if !ok {
		failDeployment(m.st, &dep, "project_not_found", "Project not found", "")
		return
	}
	env, ok := m.st.EnvironmentByBranch(dep.Project, dep.Env, dep.Branch)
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

	// The state of the blue-green attempt. It is filled as soon as the
	// resolved configuration is known; until then the deployment runs in
	// place.
	bg := &bgContext{}

	failEnv := func(code, msg string) {
		if bg.enabled {
			// A failure after the switch: the route goes back to the old
			// slot. The new slot keeps running (it is healthy), it is
			// removed by the next deployment.
			if bg.switched {
				m.revertRoute(dep.Project, dep.Env, dep.Branch, origEnv.Port, origEnv.ActiveSlot)
				bg.keepSlot = true
			}
			// The old slot keeps serving: the environment stays ready and
			// the error is recorded. The new slot goes away, unless it is
			// the slot of a failed switch (both slots keep running then).
			if bg.started && !bg.keepSlot {
				m.removeSlotContainers(dep.Project, dep.Env, dep.Branch, bg.slot)
				if bg.ownNetwork {
					m.removeSlotNetwork(dep.Project, dep.Env, dep.Branch, bg.slot)
				}
				// Egress allowlist (phase C3): the serving slot ran under
				// the pre-health union during the deployment — after the
				// teardown it runs the old version, so the rules of the
				// last good deployment go back immediately (instead of
				// waiting for the loop pass).
				m.egressRestoreLastGood(cfg, &origEnv)
			}
			if origEnv.State == envStateReady && origEnv.Port > 0 {
				cur, ok := m.st.EnvironmentByBranch(dep.Project, dep.Env, dep.Branch)
				if ok {
					cur.State = envStateReady
					cur.Port = origEnv.Port
					cur.ActiveSlot = origEnv.ActiveSlot
					cur.LastErrorCode = code
					cur.LastErrorMessage = msg
					_ = m.st.UpdateEnvironment(cur)
				}
			} else {
				env.State = "failed"
				env.LastErrorCode = code
				env.LastErrorMessage = msg
				_ = m.st.UpdateEnvironment(env)
			}
			if dep.Env == "preview" || dep.Env == "beta" {
				if dep.SHA != "" {
					m.bumpAttempt(env.ID, dep.SHA)
				}
			}
			// No automatic rollback: the old slot is the last good state.
			return
		}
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
				good, ok := m.st.LastGoodDeployment(dep.Project, dep.Env, dep.Branch)
				if ok && good.SHA != dep.SHA {
					m.startRollbackToLastGood(dep.Project, dep.Env, dep.Branch, "reconciler")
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
			m.abortDeployment(cfg, &dep, origEnv, stackTouched, bg)
			return false
		}
		em := msg
		if len(envMsg) > 0 {
			em = envMsg[0]
		}
		failEnv(code, em)
		return true
	}
	// The failure path of the pipeline: the recover of a panic uses it, a
	// panicked deployment ends like a failed one.
	failFn = fail

	// 1. Fetch + Checkout
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
		return
	}
	if err := m.ensureCheckoutCtx(ctx, dep.Project, dep.Env, dep.Branch, proj.RepoURL); err != nil {
		fail("repo_unreadable", "Repository is not readable", err.Error())
		return
	}
	repoDir := m.checkoutDir(dep.Project, dep.Env, dep.Branch)
	// A rollback and a promote target a stored SHA: ref resolution would
	// take whatever the ref points to now, so a tag moved between the
	// validation (the promote listed it) and this checkout would deploy an
	// unvalidated commit while the pin columns describe the validated one
	// (spec 07 §4.3). An empty stored SHA resolves as before.
	sha := dep.SHA
	if sha == "" || (dep.Source != "rollback" && dep.Source != "promote") {
		resolved, rerr := m.resolveRefCtx(ctx, dep.Project, dep.Env, dep.Branch, dep.Ref)
		if rerr != nil {
			fail("ref_not_found", rerr.Error(), "")
			return
		}
		sha = resolved
	}
	dep.SHA = sha
	if out, err := m.git(ctx, m.gitEnv(dep.Project), repoDir, "checkout", "-f", sha); err != nil {
		fail("ref_not_found", "Checkout failed", tailLines(out, 20))
		return
	}
	_, _ = m.git(ctx, m.gitEnv(dep.Project), repoDir, "reset", "--hard", sha)
	_, _ = m.git(ctx, m.gitEnv(dep.Project), repoDir, "clean", "-fdx")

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

	// Registry credentials and build secrets (phase C7). The references of
	// the compose file are checked against the stored build secrets before
	// compose loads the model at all: a reference without a definition is
	// rejected by compose ("refers to undefined build secret"), and this
	// gate fails with build_secret_missing, naming the secret. The transient
	// files (the DOCKER_CONFIG directory and the 0600 secret files) are
	// created here and removed when the deployment ends — on every exit
	// path, success, failure, cancel and supersede.
	refs, rerr := composeBuildSecretReferences(composeAbs)
	if rerr != nil {
		fail("invalid_manifest", "Reading the compose file failed", rerr.Error())
		return
	}
	creds, missingSecrets, cerr := m.prepareCredentials(&proj, &env, refs)
	if cerr != nil {
		fail("internal", "Preparing the registry credentials failed", cerr.Error())
		return
	}
	defer creds.cleanup()
	if len(missingSecrets) > 0 {
		fail(buildSecretMissingCode,
			"The compose file references build secrets that are not stored: "+strings.Join(missingSecrets, ", "),
			strings.Join(missingSecrets, ", "))
		return
	}

	// 2. Resolve agent config + policy (before the override)
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
		return
	}
	dep.Phase = "validating"
	_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
	resolvedPath := filepath.Join(EnvWorkDir(m.cfg, dep.Project, dep.Env, dep.Branch), "resolved-agent.json")
	agentArgs := m.composeArgs(&proj, &env, repoDir, "", envFile, false)
	if len(refs) > 0 {
		// A compose file that references build secrets cannot be loaded
		// without definitions (compose consistency check). The stub declares
		// the referenced names as external — names only, no paths, no
		// values: the policy and the resolved JSON see nothing of the
		// secrets. The real override (with the file paths) follows from the
		// build step on.
		stubPath, serr := m.writeExternalSecretsStub(&proj, &env, refs)
		if serr != nil {
			fail("internal", "Writing the secrets stub failed", serr.Error())
			return
		}
		defer os.Remove(stubPath)
		agentArgs = m.composeArgs(&proj, &env, repoDir, stubPath, envFile, true)
	}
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
	// The registry login runs after the policy check: a deployment that
	// violates the policy must not authenticate against the operator's
	// registry. A failed login still fails the deployment before the build
	// (registry_login_failed), now with the Docker output filtered.
	if lout, lerr := creds.login(ctx); lerr != nil {
		fail(registryLoginFailedCode, "Registry login failed", lout)
		return
	}
	var resolved bgConfig
	if err := json.Unmarshal([]byte(confOut), &resolved); err != nil {
		fail("internal", "Parsing the resolved config failed", err.Error(), "Internal error")
		return
	}
	if _, ok := resolved.Services[mf.Service]; !ok {
		fail("invalid_manifest", "Service "+mf.Service+" in aiploy.yaml does not exist in the compose file", "", "Web service missing")
		return
	}

	// The blue-green decision. It is taken from the resolved configuration,
	// before the overrides are written: the overrides depend on it.
	bg.enabled, bg.reason = blueGreenEligible(resolved, mf.Service, BaseProjectName(proj.Name, env.Kind, env.Branch))
	if bg.enabled && !blueGreenEnabled() {
		bg.enabled, bg.reason = false, "blue-green is disabled (AIPLOY_BLUE_GREEN)"
	}
	if bg.enabled {
		bg.slot = slotOther(env.ActiveSlot)
		bg.oldSlot = env.ActiveSlot
		bg.ownNetwork = len(nonWebServices(resolved.Services, mf.Service)) == 0
		log.Printf("deployment %s: blue-green deployment, the new version starts in slot %s", dep.ID, bg.slot)
	} else {
		log.Printf("deployment %s: deployment in place (%s)", dep.ID, bg.reason)
	}

	// Image references for builds and rollback.
	//
	// A rollback uses the stored references of the last good deployment:
	// they are immutable (the digest of a pulled image, the ID of a locally
	// built image — see pinImageReferences), so the rollback restores the
	// last good version and not a newer build of the same tag. A normal
	// deployment collects the references of the resolved configuration and
	// resolves them to immutable ones after the start.
	imageRefs := map[string]string{}
	builtServices := map[string]bool{}
	for svcName, svc := range resolved.Services {
		if _, hasBuild := svc["build"]; hasBuild && svc["build"] != nil {
			builtServices[svcName] = true
			imageRefs[svcName] = BaseProjectName(proj.Name, env.Kind, env.Branch) + "-" + svcName + ":" + shortSHA(sha)
		} else if img, _ := svc["image"].(string); img != "" {
			imageRefs[svcName] = img
		}
	}
	isRollback := dep.Source == "rollback"
	if isRollback && dep.ImageRefs != "" {
		var prev map[string]string
		if err := json.Unmarshal([]byte(dep.ImageRefs), &prev); err == nil {
			for k, v := range prev {
				imageRefs[k] = v
			}
		}
	}

	// 3. Override erzeugen
	opts := overrideOptions{secretFiles: creds.secretFiles()}
	if isRollback {
		// The rollback starts the stack with the stored references and
		// without a pull: a pinned image that is not available locally
		// fails the rollback loudly instead of deploying a newer build of
		// the same tag silently.
		opts.pinImages = true
	}
	overridePath := baseOverridePath(m.cfg, dep.Project, dep.Env, dep.Branch)
	override := m.renderBaseOverride(&proj, &env, mf, resolved.Services, sha, imageRefs, m.cfg.DNSAddr, opts)
	if err := os.WriteFile(overridePath, []byte(override), 0o640); err != nil {
		fail("internal", "Writing the override failed", err.Error(), "Internal error")
		return
	}
	fullArgs := m.composeArgs(&proj, &env, repoDir, overridePath, envFile, true)

	// The override of the slot: the web service of the new version.
	var slotArgs []string
	if bg.enabled {
		slotPath := slotOverridePath(m.cfg, dep.Project, dep.Env, dep.Branch, bg.slot)
		slotOverride := m.renderSlotOverride(&proj, &env, mf, resolved.Services[mf.Service], sha, bg.slot, imageRefs, m.cfg.DNSAddr, resolved.Networks, resolved.Volumes, !bg.ownNetwork, opts)
		if err := os.WriteFile(slotPath, []byte(slotOverride), 0o640); err != nil {
			fail("internal", "Writing the override failed", err.Error(), "Internal error")
			return
		}
		slotArgs = m.slotComposeArgs(&proj, &env, bg.slot, repoDir, slotPath, envFile, true)
	}

	// Host resource guards (phase C): both run before anything touches the
	// stack. An environment whose named volume is over its quota gets no new
	// deployment (C4); an egress allowlist that cannot be enforced (missing
	// ipset for hostname entries) fails the deployment closed (C3).
	if qerr := m.checkVolumeQuotas(ctx, cfg, &proj, &env, &mf); qerr != nil {
		code := "volume_quota_exceeded"
		if errors.Is(qerr, errInvalidQuotaManifest) {
			code = "invalid_manifest"
		}
		fail(code, qerr.Error(), "")
		return
	}
	if eerr := m.egressPreflight(cfg, &mf); eerr != nil {
		// Allowlist problems are typed (invalid_egress_rule /
		// egress_rule_protected); everything else is tooling
		// (egress_unavailable). Both fail the deployment closed before the
		// build.
		var typed *egress.TypedError
		if errors.As(eerr, &typed) {
			fail(typed.Code, typed.Msg, "")
			return
		}
		fail("egress_unavailable", eerr.Error(), "")
		return
	}

	// 4. Build (phase "building")
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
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
		if _, err := commandRunner()(ctx, creds.dockerEnv(), "", "docker", buildArgs, logFile); err != nil {
			if m.checkAbort(&dep, origEnv, stackTouched, bg) {
				return
			}
			fail("build_failed", "Build failed", readTail(logPath, 50))
			return
		}
	}

	// 5. Start (phase "starting")
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
		return
	}
	dep.Phase = "starting"
	_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
	// The start must not be interrupted: a half-started stack is worse than
	// a finished one. A cancel is honored right after the command returns.
	upCtx := context.WithoutCancel(ctx)
	stackTouched = true
	if bg.enabled {
		// The other services stay in the base stack. They are not recreated
		// when nothing about them changed, so an image based database keeps
		// running. "--remove-orphans" would take the container that serves
		// the traffic away, it is not used here. "--no-deps" is not used
		// either: a service that waits for a healthy database would start
		// too early.
		if others := nonWebServices(resolved.Services, mf.Service); len(others) > 0 {
			upArgs := append([]string{"up", "-d", "--no-build"}, others...)
			if _, err := commandRunner()(upCtx, creds.dockerEnv(), "", "docker", append(append([]string{}, fullArgs...), upArgs...), logFile); err != nil {
				if m.checkAbort(&dep, origEnv, stackTouched, bg) {
					return
				}
				fail("start_failed", "Start failed", readTail(logPath, 50))
				return
			}
		}
		// The web service starts in the slot that does not serve yet.
		slotUp := append(append([]string{}, slotArgs...), "up", "-d", "--no-build", "--no-deps", mf.Service)
		if _, err := commandRunner()(upCtx, creds.dockerEnv(), "", "docker", slotUp, logFile); err != nil {
			if m.checkAbort(&dep, origEnv, stackTouched, bg) {
				return
			}
			fail("start_failed", "Start failed", readTail(logPath, 50))
			return
		}
		bg.started = true
	} else {
		// The deployment replaces the containers in place. A stack that ran
		// in a slot before goes away first: the in-place stack owns the
		// traffic from now on.
		if env.ActiveSlot != "" {
			for _, slot := range []string{slotA, slotB} {
				m.removeSlotContainers(dep.Project, dep.Env, dep.Branch, slot)
				m.removeSlotNetwork(dep.Project, dep.Env, dep.Branch, slot)
			}
			_, _ = m.st.SetEnvironmentSlot(env.ID, "")
			env.ActiveSlot = ""
		}
		upArgs := []string{"up", "-d", "--no-build", "--remove-orphans"}
		if isRollback {
			upArgs = append(upArgs, "--force-recreate")
		}
		if _, err := commandRunner()(upCtx, creds.dockerEnv(), "", "docker", append(append([]string{}, fullArgs...), upArgs...), logFile); err != nil {
			if m.checkAbort(&dep, origEnv, stackTouched, bg) {
				return
			}
			fail("start_failed", "Start failed", readTail(logPath, 50))
			return
		}
	}

	// The images exist locally now: their references are resolved to
	// immutable ones (the digest of a pulled image; the locally built images
	// keep their tag with the commit SHA). The stored references are the ones
	// of the rollback: it starts the stack with them and with "pull_policy:
	// never", so the last good version is restored and not a newer build of
	// the same tag (docs/spec/04-deployments.md, "Override" and "Rollback").
	//
	// A rollback keeps its stored references: they are pinned already, and
	// a resolution that fails must not replace a pinned reference with a
	// tag.
	if !isRollback {
		m.pinImageReferences(dep.ID, ctx, imageRefs, builtServices)
	}

	// Egress allowlist (phase C3): the rules follow the INCOMING deployment
	// before the health check — the first deployment of an allowlisted stack
	// must not run unfiltered until after the route switch. The applied
	// rules are the union of the incoming and the current allowlist, so the
	// serving slot of a blue-green deployment is never narrowed before the
	// switch; a failure is logged (the preflight proved the tooling exists,
	// the reconciliation loop retries within one interval).
	if eerr := m.egressReconcilePreHealth(cfg, &env, sha); eerr != nil {
		log.Printf("deployment %s: egress rules for %s/%s (pre-health): %v", dep.ID, dep.Project, dep.Env, eerr)
	}

	// Port lesen
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
		return
	}
	portArgs := fullArgs
	if bg.enabled {
		portArgs = slotArgs
	}
	portOut, err := runCmdC(ctx, nil, "", "docker", append(append([]string{}, portArgs...), "port", mf.Service, strconv.Itoa(mf.Port))...)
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
	// The host of the environment: a branch environment has its own host.
	host := env.Host(m.cfg.Domain)
	hres := m.healthCheck(ctx, &dep, origEnv, stackTouched, bg, healthParams{
		port:        portNum,
		host:        host,
		path:        path,
		interval:    interval,
		timeout:     timeout,
		startPeriod: startPeriod,
		retries:     mf.Health.Retries,
	})
	if hres.aborted {
		// The deployment was canceled or superseded: the abort path
		// restored the environment.
		return
	}
	if hres.stopped {
		fail("internal", "The deployment was stopped", "")
		return
	}
	if !hres.healthy {
		// Append runtime logs as context
		diag := fmt.Sprintf("versuche=%d letzter_status=%d fehler=%s", hres.attempts, hres.lastStatus, hres.lastErr)
		logSlot := ""
		if bg.enabled {
			logSlot = bg.slot
		}
		if logs := m.runLogs(&proj, &env, mf, logSlot, "", 50); logs != "" {
			diag += "\n--- logs ---\n" + logs
		}
		if !fail("health_check_failed", "Health check failed: "+path, diag) {
			// The deployment was canceled or superseded: the abort path
			// restored the environment. The port of the unverified stack
			// must not be stored and the proxy must not be reloaded.
			return
		}
		if !bg.enabled {
			// Port merken, damit der Fehlerstand im Dev erreichbar/debugbar bleibt
			env.Port = portNum
			env.WebService = mf.Service
			_ = m.st.UpdateEnvironment(env)
			_ = m.ReloadProxy()
		}
		// In the blue-green mode the old slot keeps serving: the route is
		// not touched and the new slot is removed by the failure path.
		return
	}

	// 7. Switch (blue-green) or success (in place)
	if bg.enabled {
		// The route goes to the new slot: the port and the slot are written,
		// the proxy is reloaded and the new route is verified.
		dep.Phase = "switching"
		_, _ = m.st.UpdateDeploymentIf(dep, stateRunning)
		reloadDur, switchDur, serr := m.switchRoute(dep.Project, dep.Env, dep.Branch, portNum, bg.slot, host, path)
		if serr != nil {
			// The route goes back to the old slot. Both slots keep running:
			// the new version is healthy, only the route is wrong.
			bg.keepSlot = true
			m.revertRoute(dep.Project, dep.Env, dep.Branch, origEnv.Port, origEnv.ActiveSlot)
			fail("proxy_switch_failed", "Switching the route failed",
				fmt.Sprintf("reload=%s switch=%s error=%v", reloadDur.Round(time.Millisecond), switchDur.Round(time.Millisecond), serr))
			return
		}
		bg.switched = true
		log.Printf("deployment %s: switched %s/%s to slot %s (port %d) in %s, the proxy was reloaded in %s",
			dep.ID, dep.Project, dep.Env, bg.slot, portNum, switchDur.Round(time.Millisecond), reloadDur.Round(time.Millisecond))
	}

	// 8. Erfolg
	if m.checkAbort(&dep, origEnv, stackTouched, bg) {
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
		m.abortDeployment(cfg, &dep, origEnv, stackTouched, bg)
		return
	}

	// The environment goes to "ready". In the blue-green mode the row is
	// read again: the switch wrote the port and the slot.
	target := env
	if bg.enabled {
		if cur, ok := m.st.EnvironmentByBranch(dep.Project, dep.Env, dep.Branch); ok {
			target = cur
		}
	}
	target.State = "ready"
	target.CurrentDeploymentID = dep.ID
	target.LastGoodDeploymentID = dep.ID
	// A promote keeps the pin as well (spec 07 §4.3): the environment stays
	// at the promoted tag until the next promote — the reconciler has no
	// say in production, so nothing would lift the pin.
	if dep.Source != "rollback" && dep.Source != "promote" {
		target.DesiredRef = dep.Ref
		target.DesiredSHA = sha
		target.PinnedSHA = ""
	}
	target.Port = portNum
	if bg.enabled {
		target.ActiveSlot = bg.slot
	}
	target.WebService = mf.Service
	target.LastActivityAt = time.Now().UTC().Format(time.RFC3339)
	target.LastErrorCode = ""
	target.LastErrorMessage = ""
	_ = m.st.UpdateEnvironment(target)
	_ = m.st.UpdateProjectState(proj.Name, "active")
	if rerr := m.ReloadProxy(); rerr != nil {
		// Stack is running; record the Caddy reload error on the deployment, do not count it as failure.
		dep.ErrorDetails = fmt.Sprintf("proxy reload failed: %v", rerr)
		_, _ = m.st.FinishDeployment(dep, stateSucceeded)
	}

	// 9. Drain and teardown of the old slot
	if bg.enabled {
		m.drainAndTearDown(ctx, &dep, bg, mf)
	}

	// Egress allowlist (phase C3): the rules follow the networks of the new
	// stack, reconciled AFTER the drain and teardown of the old slot — the
	// stale jump of the old slot's subnet goes with the teardown instead of
	// lingering for a loop interval. The preflight ran before the build, so
	// a failure here is logged and retried by the reconciliation loop.
	if eerr := m.egressReconcileEnvWith(cfg, &target); eerr != nil {
		log.Printf("deployment %s: egress rules for %s/%s: %v", dep.ID, dep.Project, dep.Env, eerr)
	}
}

// healthParams are the parameters of the health check loop.
type healthParams struct {
	port        int
	host        string
	path        string
	interval    time.Duration
	timeout     time.Duration
	startPeriod time.Duration
	retries     int
}

// healthResult is the result of the health check loop.
type healthResult struct {
	healthy    bool
	aborted    bool
	stopped    bool
	attempts   int
	lastStatus int
	lastErr    string
}

// healthCheck probes the published port of the environment until it answers
// with a status below 400 or the deadline is over.
//
// A cancel is honored before every attempt: the abort path runs and the
// result is "aborted".
func (m *Manager) healthCheck(ctx context.Context, dep *store.Deployment, origEnv store.Environment, stackTouched bool, bg *bgContext, p healthParams) healthResult {
	var res healthResult
	client := &http.Client{Timeout: p.timeout}
	deadline := time.Now().Add(p.startPeriod + p.interval*time.Duration(p.retries) + 30*time.Second)
	sleep := p.startPeriod
	for time.Now().Before(deadline) {
		// A cancel is honored before every attempt.
		if m.checkAbort(dep, origEnv, stackTouched, bg) {
			res.aborted = true
			return res
		}
		if sleep > 0 {
			if !waitFor(ctx, sleep) {
				if m.checkAbort(dep, origEnv, stackTouched, bg) {
					res.aborted = true
					return res
				}
				res.stopped = true
				return res
			}
			sleep = 0
		}
		res.attempts++
		probeURL := fmt.Sprintf("http://127.0.0.1:%d%s", p.port, p.path)
		req, rerr := http.NewRequest(http.MethodGet, probeURL, nil)
		if rerr != nil {
			// A probe URL that cannot be built (a path without a leading
			// slash, a port outside the valid range) is a failed attempt,
			// not a crash: the request is never sent and the deployment
			// ends with health_check_failed.
			res.lastErr = fmt.Sprintf("invalid health probe URL %q: %v", probeURL, rerr)
		} else {
			req.Host = p.host
			resp, derr := client.Do(req)
			if derr != nil {
				res.lastErr = derr.Error()
			} else {
				res.lastStatus = resp.StatusCode
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 400 {
					res.healthy = true
					return res
				}
				res.lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		}
		if res.attempts > p.retries+10 {
			break
		}
		if !waitFor(ctx, p.interval) {
			if m.checkAbort(dep, origEnv, stackTouched, bg) {
				res.aborted = true
				return res
			}
			res.stopped = true
			return res
		}
	}
	return res
}

// drainAndTearDown waits for the requests that were proxied to the old slot
// and removes the old slot afterwards.
func (m *Manager) drainAndTearDown(ctx context.Context, dep *store.Deployment, bg *bgContext, mf Manifest) {
	if secs := bgDrainSeconds(); secs > 0 {
		log.Printf("deployment %s: the old slot drains for %d s", dep.ID, secs)
		waitFor(ctx, time.Duration(secs)*time.Second)
	}
	if bg.oldSlot != "" {
		m.removeSlotContainers(dep.Project, dep.Env, dep.Branch, bg.oldSlot)
		if bg.ownNetwork {
			m.removeSlotNetwork(dep.Project, dep.Env, dep.Branch, bg.oldSlot)
		}
		return
	}
	// The first blue-green deployment of an environment that ran in place:
	// the web container of the base stack goes away.
	m.removeBaseWebContainer(dep.Project, dep.Env, dep.Branch, mf.Service)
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

// runLogs returns the runtime logs of a stack. The slot (the empty string)
// selects the base stack: the logs of a slot come from the project and the
// override of that slot.
func (m *Manager) runLogs(proj *store.Project, env *store.Environment, mf Manifest, slot, service string, tail int) string {
	repoDir := m.checkoutDir(proj.Name, env.Kind, env.Branch)
	overridePath := baseOverridePath(m.cfg, proj.Name, env.Kind, env.Branch)
	var args []string
	if slot != "" {
		overridePath = slotOverridePath(m.cfg, proj.Name, env.Kind, env.Branch, slot)
		args = m.slotComposeArgs(proj, env, slot, repoDir, overridePath, "", true)
	} else {
		args = m.composeArgs(proj, env, repoDir, overridePath, "", true)
	}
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
func (m *Manager) Logs(project, envKind, branch, service string, tail int) (string, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return "", fmt.Errorf("project not found")
	}
	env, ok := m.st.EnvironmentByBranch(project, envKind, branch)
	if !ok {
		return "", fmt.Errorf("environment not found")
	}
	mf, err := m.loadManifest(m.checkoutDir(project, envKind, branch))
	if err != nil {
		mf.Service = env.WebService
	}
	return m.runLogs(&proj, &env, mf, env.ActiveSlot, service, tail), nil
}

var netDialer = &net.Dialer{Timeout: 3 * time.Second}
