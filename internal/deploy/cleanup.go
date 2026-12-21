package deploy

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"aiploy/internal/proxy"
)

// Phases 3/4: cleanup (TTL), backup loop and beta volume backups with restic.

// DestroyEnvironment stops an environment (volumes are kept) and
// entfernt ihre Route.
//
// It takes the lock of the environment: a deployment that runs for the
// environment owns it until it finishes. Without the lock the deployment
// could write its state back over the destruction (or the destroy over the
// deployment) and resurrect the environment.
func (m *Manager) DestroyEnvironment(project, kind, branch string) error {
	lock := m.envLock(project + "/" + kind + "/" + branch)
	lock.Lock()
	defer lock.Unlock()

	env, ok := m.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		return fmt.Errorf("environment not found")
	}
	proj, _ := m.st.ProjectByName(project)
	// The containers of the blue-green slots go first: they are not part of
	// the compose project of the base stack and "down" would not remove
	// them.
	for _, slot := range []string{slotA, slotB} {
		m.removeSlotContainers(project, kind, branch, slot)
		m.removeSlotNetwork(project, kind, branch, slot)
	}
	overridePath := baseOverridePath(m.cfg, project, kind, branch)
	repoDir := m.checkoutDir(project, kind, branch)
	args := []string{"compose", "-p", baseProjectName(project, kind, branch), "--project-directory", repoDir, "-f", filepath.Join(repoDir, proj.ComposePath)}
	if _, err := os.Stat(overridePath); err == nil {
		args = append(args, "-f", overridePath)
	}
	args = append(args, "down", "--remove-orphans")
	_, _ = runCmd(nil, "", "docker", args...)
	// Egress allowlist (phase C3): the chains of the environment go with
	// its networks.
	if eerr := m.egressRemoveEnv(&env); eerr != nil {
		log.Printf("egress rules for %s/%s: %v", project, kind, eerr)
	}
	env.State = "destroyed"
	env.DestroyedAt = time.Now().UTC().Format(time.RFC3339)
	env.Port = 0
	env.ActiveSlot = ""
	if err := m.st.UpdateEnvironment(env); err != nil {
		return err
	}
	// Volume quotas (phase C4): the measurements of the destroyed environment
	// go with it — a re-created environment must not inherit an "exceeded"
	// state (that would suppress the alarm of a real first exceed).
	if _, err := m.st.PruneVolumeQuotas(); err != nil {
		log.Printf("volume quotas: pruning after destroy failed: %v", err)
	}
	return proxy.ReloadFromStore(m.cfg, m.st)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

// CleanupOnce: TTL for dev (7 days of inactivity) and preview (14 days),
// Log-Retention (30 Tage), Audit-Retention (180 Tage), Docker-Prune.
func (m *Manager) CleanupOnce() {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		log.Printf("cleanup: listen: %v", err)
		return
	}
	now := time.Now().UTC()
	for _, e := range envs {
		var ttl time.Duration
		switch e.Kind {
		case "dev":
			ttl = 7 * 24 * time.Hour
		case "preview":
			ttl = 14 * 24 * time.Hour
		default:
			continue // beta is never destroyed automatically
		}
		last, err := parseTime(e.LastActivityAt)
		if err != nil {
			continue
		}
		if now.Sub(last) > ttl {
			log.Printf("cleanup: destroying %s/%s (inactive since %s)", e.Project, e.Kind, e.LastActivityAt)
			if err := m.DestroyEnvironment(e.Project, e.Kind, e.Branch); err != nil {
				log.Printf("cleanup destroy %s/%s: %v", e.Project, e.Kind, err)
			}
		}
	}
	// Remove build logs older than 30 days.
	cutoff := now.Add(-30 * 24 * time.Hour)
	if entries, err := os.ReadDir(m.cfg.LogsDir()); err == nil {
		for _, en := range entries {
			info, err := en.Info()
			if err == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(filepath.Join(m.cfg.LogsDir(), en.Name()))
			}
		}
	}
	_ = m.st.DeleteAuditOlder(now.Add(-180 * 24 * time.Hour).Format(time.RFC3339))
	// Transient registry credentials and build secrets (phase C7): a crash
	// between two start-ups must not leave them on disk forever. Skips the
	// work directories of queued or running deployments.
	m.sweepTransientCredentials()
	// Prune Docker (only unused artifacts older than 7 days).
	for _, args := range [][]string{
		{"image", "prune", "-f", "--filter", "until=168h"},
		{"builder", "prune", "-f", "--filter", "until=168h"},
	} {
		_, _ = runCmd(nil, "", "docker", args...)
	}
}

// transientCredentialDirs are the directory names the deployment pipeline
// creates directly under an environment work directory for the transient
// registry credentials and build secrets (phase C7). A crash (SIGKILL,
// panic) skips the defer of the pipeline and leaves them behind — they hold
// a DOCKER_CONFIG with login credentials and 0600 build secret files.
var transientCredentialDirs = []string{"docker-config", "build-secrets"}

// sweepTransientCredentials removes leftover docker-config and
// build-secrets directories under every environment work directory. It runs
// once at start-up (a crash of the previous process is the usual reason for
// leftovers) and daily with the cleanup. Everything in them is transient:
// the next deployment recreates both directories.
//
// The sweep only touches the direct children of the environment work
// directories (<work>/<project>/<kind>[/branch-slug]) — never the checkout
// below them (repo/), so a directory of the repository with the same name
// survives.
func (m *Manager) sweepTransientCredentials() {
	root := m.cfg.WorkDir()
	projects, err := os.ReadDir(root)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("credential sweep: reading %s failed: %v", root, err)
		}
		return
	}
	removed := 0
	for _, p := range projects {
		if !p.IsDir() {
			continue
		}
		projDir := filepath.Join(root, p.Name())
		envs, err := os.ReadDir(projDir)
		if err != nil {
			continue
		}
		for _, e := range envs {
			if !e.IsDir() {
				continue
			}
			envDir := filepath.Join(projDir, e.Name())
			// The default environment of a kind (no branch) and the branch
			// environments (one directory below) both hold their
			// transient credential directories directly. A directory with
			// a queued or running deployment is skipped: its transient
			// directories are in use (DOCKER_CONFIG of the build, build
			// secret files) — sweeping them would break the deployment.
			if m.deploymentInFlight(p.Name(), e.Name(), "") {
				continue
			}
			removed += sweepCredentialDirsIn(envDir)
			branches, err := os.ReadDir(envDir)
			if err != nil {
				continue
			}
			for _, b := range branches {
				if !b.IsDir() || b.Name() == "repo" {
					// "repo" is the checkout of the environment (a fixed
					// name, see checkoutDir): the sweep must never enter
					// it — a directory of the repository with the same
					// name is not the pipeline's transient directory.
					continue
				}
				if m.deploymentInFlight(p.Name(), e.Name(), b.Name()) {
					continue
				}
				removed += sweepCredentialDirsIn(filepath.Join(envDir, b.Name()))
			}
		}
	}
	if removed > 0 {
		log.Printf("credential sweep: %d transient credential director(y/ies) removed", removed)
	}
}

// SweepTransientCredentials is the exported start-up sweep: it must run
// before RecoverOrphanedDeployments restarts queued deployments (their
// transient directories are in use from the first command on). It skips the
// work directories of queued or running deployments.
func (m *Manager) SweepTransientCredentials() { m.sweepTransientCredentials() }

// sweepCredentialDirsIn removes the transient credential directories of one
// work directory and returns how many existed.
func sweepCredentialDirsIn(dir string) int {
	removed := 0
	for _, name := range transientCredentialDirs {
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); err != nil {
			continue // not there
		}
		if err := os.RemoveAll(p); err != nil {
			log.Printf("credential sweep: removing %s failed: %v", p, err)
			continue
		}
		removed++
	}
	return removed
}

func (m *Manager) StartLoops() {
	// Transient credentials (phase C7): the sweep runs synchronously before
	// the loops — a crash of the previous process must not leave the
	// DOCKER_CONFIG or the build secret files on disk for a day.
	m.sweepTransientCredentials()
	go func() {
		m.CleanupOnce()
		time.Sleep(24 * time.Hour)
		for {
			m.CleanupOnce()
			time.Sleep(24 * time.Hour)
		}
	}()
	go func() {
		// Daily beta backups — first run only after 24 h (no spam on every restart).
		for {
			time.Sleep(24 * time.Hour)
			m.BackupAllBeta()
		}
	}()
	go func() {
		// Docker assigns a new ephemeral host port on every container start;
		// after a restart the stored port is stale and the route is dead.
		// First run only after one interval.
		interval := portRefreshInterval()
		for {
			time.Sleep(interval)
			n, err := m.RefreshPorts()
			if err != nil {
				log.Printf("port refresh: %v", err)
				continue
			}
			if n > 0 {
				log.Printf("port refresh: %d environment(s) updated", n)
			}
		}
	}()
	go func() {
		// Egress allowlist (phase C3): the rules are reconciled from the
		// actual networks, so a Docker restart that dropped or moved them is
		// repaired (the firewall script never flushes them). First run only
		// after one interval.
		for {
			time.Sleep(egressRefreshInterval())
			if n, err := m.EgressReconcileAll(); err != nil {
				log.Printf("egress reconcile: %v", err)
			} else if n > 0 {
				log.Printf("egress reconcile: %d environment(s) updated", n)
			}
		}
	}()
	go func() {
		// Volume quotas (phase C4): usage of the named volumes is measured
		// periodically; an environment over its quota is marked, alarmed and
		// gets no new deployment. First run only after one interval.
		for {
			time.Sleep(volumeCheckInterval())
			if n, err := m.QuotaOnce(); err != nil {
				log.Printf("volume quotas: %v", err)
			} else if n > 0 {
				log.Printf("volume quotas: %d environment(s) over quota", n)
			}
		}
	}()
	// Runtime monitoring: the ready environments are probed, an environment
	// that fails repeatedly raises an alarm (and is rolled back in preview
	// and beta). First run only after one interval.
	m.StartMonitor()
}

func (m *Manager) BackupAllBeta() {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		return
	}
	for _, e := range envs {
		if e.Kind != "beta" {
			continue
		}
		if _, err := m.CreateBackup(e.Project); err != nil {
			log.Printf("backup %s/beta: %v", e.Project, err)
		}
	}
}
