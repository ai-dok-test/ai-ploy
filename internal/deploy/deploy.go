// Package deploy führt Deployments aus: Git-Fetch, Policy-Prüfung,
// Override-Erzeugung, Build, Start, Health-Check und Caddy-Reload.
package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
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
}

func NewManager(cfg config.Config, st *store.Store) *Manager {
	return &Manager{cfg: cfg, st: st, locks: map[string]*sync.Mutex{}}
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

// EnsureDeployKey erzeugt (falls nötig) einen Deploy-Key je Projekt und trägt
// den öffentlichen Schlüssel in den Projekteintrag ein.
func (m *Manager) EnsureDeployKey(project string) (string, error) {
	p, ok := m.st.ProjectByName(project)
	if !ok {
		return "", fmt.Errorf("projekt %s nicht gefunden", project)
	}
	dir := filepath.Join(m.cfg.KeysDir(), project)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	pubPath := keyPath + ".pub"
	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "aiploy-"+project, "-f", keyPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("ssh-keygen: %v %s", err, string(out))
		}
	}
	pub, err := os.ReadFile(pubPath)
	if err != nil {
		return "", err
	}
	pubStr := strings.TrimSpace(string(pub))
	if p.DeployKeyPub != pubStr {
		// Persistieren über direkten Update (State bleibt unverändert).
		_ = m.st.UpdateProjectState(project, p.State)
		// Feld wird über CreateProject-Alternative gesetzt; einfachste Variante:
		// State neu schreiben geht nicht für Pubkey, daher DB-Update über Store-Helfer.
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

func runCmd(env []string, dir string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	if dir != "" {
		cmd.Dir = dir
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

func (m *Manager) checkoutDir(project, env string) string {
	return filepath.Join(m.cfg.WorkDir(), project, env, "repo")
}

func (m *Manager) ensureCheckout(project, envName, repoURL string) error {
	dir := m.checkoutDir(project, envName)
	gitEnv := m.gitEnv(project)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		if out, err := runCmd(gitEnv, dir, "git", "fetch", "origin", "--tags", "--prune"); err != nil {
			return fmt.Errorf("git fetch: %v\n%s", err, tailLines(out, 20))
		}
		// Branches explizit aktualisieren (fetch ohne Ref tut das für Remote-Tracking).
		_, _ = runCmd(gitEnv, dir, "git", "fetch", "origin", "+refs/heads/*:refs/remotes/origin/*")
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return err
	}
	out, err := runCmd(gitEnv, "", "git", "clone", "--no-checkout", repoURL, dir)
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
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("ref darf nicht mit - beginnen")
	}
	dir := m.checkoutDir(project, envName)
	gitEnv := m.gitEnv(project)
	// Remote zuerst: der lokale Branch im Checkout ist ein veralteter Klon-Stand.
	for _, cand := range []string{"origin/" + ref, ref, "refs/tags/" + ref, "refs/heads/" + ref} {
		out, err := runCmd(gitEnv, dir, "git", "rev-parse", "--verify", cand+"^{commit}")
		if err == nil {
			return strings.TrimSpace(out), nil
		}
	}
	return "", fmt.Errorf("ref %q im Repository nicht gefunden", ref)
}

func (m *Manager) loadManifest(repoDir string) (Manifest, error) {
	var mf Manifest
	data, err := os.ReadFile(filepath.Join(repoDir, "aiploy.yaml"))
	if err != nil {
		return mf, fmt.Errorf("aiploy.yaml fehlt: %v", err)
	}
	if err := yaml.Unmarshal(data, &mf); err != nil {
		return mf, fmt.Errorf("aiploy.yaml ungültig: %v", err)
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

func failDeployment(st *store.Store, d *store.Deployment, code, msg, details string) {
	d.State = "failed"
	d.ErrorCode = code
	d.ErrorMessage = msg
	d.ErrorDetails = details
	d.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if d.FinishedAt == "" {
		d.FinishedAt = d.StartedAt
	}
	_ = st.UpdateDeployment(*d)
}

// RunDeployment führt ein Deployment aus (wird in einer Goroutine aufgerufen).
func (m *Manager) RunDeployment(depID string) {
	dep, ok := m.st.DeploymentByID(depID)
	if !ok {
		return
	}
	lock := m.envLock(dep.Project + "/" + dep.Env)
	lock.Lock()
	defer lock.Unlock()

	proj, ok := m.st.ProjectByName(dep.Project)
	if !ok {
		failDeployment(m.st, &dep, "project_not_found", "Projekt nicht gefunden", "")
		return
	}
	env, ok := m.st.EnvironmentByKind(dep.Project, dep.Env)
	if !ok {
		failDeployment(m.st, &dep, "environment_not_found", "Umgebung nicht gefunden", "")
		return
	}
	dep.State = "running"
	dep.Phase = "fetching"
	_ = m.st.UpdateDeployment(dep)
	env.State = "deploying"
	_ = m.st.UpdateEnvironment(env)

	failEnv := func(code, msg string) {
		env.State = "failed"
		env.LastErrorCode = code
		env.LastErrorMessage = msg
		_ = m.st.UpdateEnvironment(env)
		if dep.Env == "preview" || dep.Env == "beta" {
			if dep.SHA != "" {
				m.bumpAttempt(env.ID, dep.SHA)
			}
			// Auto-Rollback auf den letzten guten Stand (Phase 2), außer wenn
			// dieses Deployment selbst ein Rollback war.
			if dep.Source != "rollback" {
				good, ok := m.st.LastGoodDeployment(dep.Project, dep.Env)
				if ok && good.SHA != dep.SHA {
					rb := store.Deployment{
						ID: store.RandID("dep_"), Project: dep.Project, Env: dep.Env,
						Ref: good.Ref, SHA: good.SHA, Source: "rollback",
						State: "queued", Phase: "queued", ImageRefs: good.ImageRefs, TriggeredBy: "reconciler",
					}
					if err := m.st.CreateDeployment(rb); err == nil {
						go m.RunDeployment(rb.ID)
					}
				}
			}
		}
	}

	// 1. Fetch + Checkout
	if err := m.ensureCheckout(dep.Project, dep.Env, proj.RepoURL); err != nil {
		failDeployment(m.st, &dep, "repo_unreadable", "Repository ist nicht lesbar", err.Error())
		failEnv("repo_unreadable", "Repository ist nicht lesbar")
		return
	}
	repoDir := m.checkoutDir(dep.Project, dep.Env)
	// Rollback zielt auf eine gespeicherte SHA; Ref-Auflösung würde den aktuellen
	// Branch-Tip nehmen (z. B. den kaputten Commit) und das Ziel verfehlen.
	sha := dep.SHA
	if dep.Source != "rollback" || sha == "" {
		resolved, rerr := m.resolveRef(dep.Project, dep.Env, dep.Ref)
		if rerr != nil {
			failDeployment(m.st, &dep, "ref_not_found", rerr.Error(), "")
			failEnv("ref_not_found", rerr.Error())
			return
		}
		sha = resolved
	}
	dep.SHA = sha
	if out, err := runCmd(m.gitEnv(dep.Project), repoDir, "git", "checkout", "-f", sha); err != nil {
		failDeployment(m.st, &dep, "ref_not_found", "Checkout fehlgeschlagen", tailLines(out, 20))
		failEnv("ref_not_found", "Checkout fehlgeschlagen")
		return
	}
	_, _ = runCmd(m.gitEnv(dep.Project), repoDir, "git", "reset", "--hard", sha)
	_, _ = runCmd(m.gitEnv(dep.Project), repoDir, "git", "clean", "-fdx")

	// Manifest
	mf, err := m.loadManifest(repoDir)
	if err != nil {
		failDeployment(m.st, &dep, "invalid_manifest", err.Error(), "")
		failEnv("invalid_manifest", err.Error())
		return
	}
	composeAbs := filepath.Join(repoDir, proj.ComposePath)
	// Defense-in-depth: Compose-Pfad muss im Checkout bleiben (auch bei manipulierten DB-Einträgen).
	if rel, rerr := filepath.Rel(repoDir, composeAbs); rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		failDeployment(m.st, &dep, "invalid_manifest", "compose_path verlässt das Repository", "")
		failEnv("invalid_manifest", "compose_path ungültig")
		return
	}
	if _, err := os.Stat(composeAbs); err != nil {
		failDeployment(m.st, &dep, "invalid_manifest", "Compose-Datei fehlt: "+proj.ComposePath, "")
		failEnv("invalid_manifest", "Compose-Datei fehlt")
		return
	}

	envFile, err := m.writeEnvFile(&proj, &env)
	if err != nil {
		failDeployment(m.st, &dep, "internal", "Env-Datei schreiben fehlgeschlagen", err.Error())
		failEnv("internal", "Env-Datei schreiben fehlgeschlagen")
		return
	}
	defer os.Remove(envFile)

	// 2. Agent-Config auflösen + Policy (vor dem Override)
	dep.Phase = "validating"
	_ = m.st.UpdateDeployment(dep)
	resolvedPath := filepath.Join(m.cfg.WorkDir(), dep.Project, dep.Env, "resolved-agent.json")
	agentArgs := m.composeArgs(&proj, &env, repoDir, "", envFile, false)
	cmd := exec.Command("docker", append(agentArgs, "config", "--format", "json")...)
	var confOut bytes.Buffer
	cmd.Stdout = &confOut
	cmd.Stderr = &confOut
	if err := cmd.Run(); err != nil {
		failDeployment(m.st, &dep, "invalid_manifest", "docker compose config fehlgeschlagen", tailLines(confOut.String(), 30))
		failEnv("invalid_manifest", "Compose-Datei ungültig")
		return
	}
	if err := os.WriteFile(resolvedPath, confOut.Bytes(), 0o640); err != nil {
		failDeployment(m.st, &dep, "internal", "Resolved-Config schreiben fehlgeschlagen", err.Error())
		failEnv("internal", "Interner Fehler")
		return
	}
	// Die aufgelöste Config enthält interpolierte Secrets: nach der Prüfung entfernen.
	defer os.Remove(resolvedPath)
	violations, err := policy.Validate(resolvedPath, composeAbs, repoDir)
	if err != nil {
		failDeployment(m.st, &dep, "internal", "Policy-Prüfung fehlgeschlagen", err.Error())
		failEnv("internal", "Policy-Prüfung fehlgeschlagen")
		return
	}
	if len(violations) > 0 {
		details, _ := json.Marshal(map[string]any{"violations": violations})
		failDeployment(m.st, &dep, "policy_violation", "Compose-Datei verletzt die Policy", string(details))
		failEnv("policy_violation", "Compose-Datei verletzt die Policy")
		return
	}
	var resolved struct {
		Services map[string]map[string]any `json:"services"`
	}
	if err := json.Unmarshal(confOut.Bytes(), &resolved); err != nil {
		failDeployment(m.st, &dep, "internal", "Resolved-Config parsen fehlgeschlagen", err.Error())
		failEnv("internal", "Interner Fehler")
		return
	}
	if _, ok := resolved.Services[mf.Service]; !ok {
		failDeployment(m.st, &dep, "invalid_manifest", "Service "+mf.Service+" in aiploy.yaml existiert nicht in der Compose-Datei", "")
		failEnv("invalid_manifest", "Web-Service fehlt")
		return
	}

	// Image-Referenzen für Builds und Rollback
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
		failDeployment(m.st, &dep, "internal", "Override schreiben fehlgeschlagen", err.Error())
		failEnv("internal", "Interner Fehler")
		return
	}
	fullArgs := m.composeArgs(&proj, &env, repoDir, overridePath, envFile, true)

	// 4. Build + Start
	dep.Phase = "building"
	_ = m.st.UpdateDeployment(dep)
	if err := os.MkdirAll(m.cfg.LogsDir(), 0o750); err != nil {
		failDeployment(m.st, &dep, "internal", "Log-Verzeichnis fehlt", err.Error())
		failEnv("internal", "Interner Fehler")
		return
	}
	logPath := filepath.Join(m.cfg.LogsDir(), dep.ID+".build.log")
	dep.BuildLogPath = logPath
	logFile, _ := os.Create(logPath)
	if logFile != nil {
		defer logFile.Close()
	}
	build := dep.Source != "rollback"
	var upArgs []string
	if build {
		upArgs = []string{"up", "-d", "--remove-orphans", "--build"}
	} else {
		upArgs = []string{"up", "-d", "--remove-orphans", "--force-recreate"}
	}
	upCmd := exec.Command("docker", append(fullArgs, upArgs...)...)
	if logFile != nil {
		upCmd.Stdout = logFile
		upCmd.Stderr = logFile
	}
	if build {
		dep.Phase = "building"
	} else {
		dep.Phase = "starting"
	}
	_ = m.st.UpdateDeployment(dep)
	if err := upCmd.Run(); err != nil {
		tail := readTail(logPath, 50)
		code := "start_failed"
		if build {
			code = "build_failed"
		}
		failDeployment(m.st, &dep, code, "Build/Start fehlgeschlagen", tail)
		failEnv(code, "Build/Start fehlgeschlagen")
		return
	}
	defer os.Remove(envFile)

	// Port lesen
	portCmd := exec.Command("docker", append(fullArgs, "port", mf.Service, strconv.Itoa(mf.Port))...)
	portOut, err := portCmd.Output()
	if err != nil {
		failDeployment(m.st, &dep, "start_failed", "Veröffentlichter Port nicht gefunden", string(portOut))
		failEnv("start_failed", "Kein veröffentlichter Port")
		return
	}
	portStr := strings.TrimSpace(string(portOut))
	idx := strings.LastIndex(portStr, ":")
	portNum, err := strconv.Atoi(strings.TrimSpace(portStr[idx+1:]))
	if err != nil || portNum <= 0 {
		failDeployment(m.st, &dep, "start_failed", "Ungültiger veröffentlichter Port", portStr)
		failEnv("start_failed", "Ungültiger Port")
		return
	}

	// 5. Health-Check
	dep.Phase = "health_checking"
	_ = m.st.UpdateDeployment(dep)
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
		if sleep > 0 {
			time.Sleep(sleep)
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
		time.Sleep(interval)
	}
	if !healthy {
		// Laufzeit-Logs als Hinweis anhängen
		diag := fmt.Sprintf("versuche=%d letzter_status=%d fehler=%s", attempts, lastStatus, lastErr)
		if logs := m.runLogs(&proj, &env, mf, "", 50); logs != "" {
			diag += "\n--- logs ---\n" + logs
		}
		failDeployment(m.st, &dep, "health_check_failed", "Health-Check fehlgeschlagen: "+path, diag)
		failEnv("health_check_failed", "Health-Check fehlgeschlagen")
		// Port merken, damit der Fehlerstand im Dev erreichbar/debugbar bleibt
		env.Port = portNum
		env.WebService = mf.Service
		_ = m.st.UpdateEnvironment(env)
		_ = proxy.ReloadFromStore(m.cfg, m.st)
		return
	}

	// 6. Erfolg
	refsJSON, _ := json.Marshal(imageRefs)
	dep.State = "succeeded"
	dep.Phase = "done"
	dep.ImageRefs = string(refsJSON)
	dep.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	_ = m.st.UpdateDeployment(dep)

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
		// Stack läuft; Caddy-Reload-Fehler im Deployment vermerken, nicht als Fehlschlag werten.
		dep.ErrorDetails = fmt.Sprintf("proxy reload failed: %v", rerr)
		_ = m.st.UpdateDeployment(dep)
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
	cmd := exec.Command("docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	return tailLines(string(out), tail)
}

// Logs gibt Laufzeit-Logs einer Umgebung zurück.
func (m *Manager) Logs(project, envKind, service string, tail int) (string, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return "", fmt.Errorf("projekt nicht gefunden")
	}
	env, ok := m.st.EnvironmentByKind(project, envKind)
	if !ok {
		return "", fmt.Errorf("umgebung nicht gefunden")
	}
	mf, err := m.loadManifest(m.checkoutDir(project, envKind))
	if err != nil {
		mf.Service = env.WebService
	}
	return m.runLogs(&proj, &env, mf, service, tail), nil
}

var netDialer = &net.Dialer{Timeout: 3 * time.Second}
