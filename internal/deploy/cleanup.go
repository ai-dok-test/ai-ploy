package deploy

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"aiploy/internal/proxy"
)

// Phase 3/4: Aufräumen (TTL), Backup-Loop und beta-Volume-Backups mit restic.

// DestroyEnvironment stoppt eine Umgebung (Volumes bleiben erhalten) und
// entfernt ihre Route.
func (m *Manager) DestroyEnvironment(project, kind string) error {
	env, ok := m.st.EnvironmentByKind(project, kind)
	if !ok {
		return fmt.Errorf("umgebung nicht gefunden")
	}
	proj, _ := m.st.ProjectByName(project)
	overridePath := filepath.Join(m.cfg.WorkDir(), project, kind, "override.generated.yaml")
	repoDir := m.checkoutDir(project, kind)
	args := []string{"compose", "-p", "aiploy-" + project + "-" + kind, "--project-directory", repoDir, "-f", filepath.Join(repoDir, proj.ComposePath)}
	if _, err := os.Stat(overridePath); err == nil {
		args = append(args, "-f", overridePath)
	}
	args = append(args, "down", "--remove-orphans")
	_ = exec.Command("docker", args...).Run()
	env.State = "destroyed"
	env.DestroyedAt = time.Now().UTC().Format(time.RFC3339)
	env.Port = 0
	if err := m.st.UpdateEnvironment(env); err != nil {
		return err
	}
	return proxy.ReloadFromStore(m.cfg, m.st)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

// CleanupOnce: TTL für dev (7 Tage Inaktivität) und preview (14 Tage),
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
			continue // beta wird nie automatisch zerstört
		}
		last, err := parseTime(e.LastActivityAt)
		if err != nil {
			continue
		}
		if now.Sub(last) > ttl {
			log.Printf("cleanup: zerstöre %s/%s (inaktiv seit %s)", e.Project, e.Kind, e.LastActivityAt)
			if err := m.DestroyEnvironment(e.Project, e.Kind); err != nil {
				log.Printf("cleanup destroy %s/%s: %v", e.Project, e.Kind, err)
			}
		}
	}
	// Build-Logs älter als 30 Tage entfernen.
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
	// Docker aufräumen (nur unbenutzte Artefakte älter als 7 Tage).
	for _, args := range [][]string{
		{"image", "prune", "-f", "--filter", "until=168h"},
		{"builder", "prune", "-f", "--filter", "until=168h"},
	} {
		_ = exec.Command("docker", args...).Run()
	}
}

func (m *Manager) StartLoops() {
	go func() {
		m.CleanupOnce()
		time.Sleep(24 * time.Hour)
		for {
			m.CleanupOnce()
			time.Sleep(24 * time.Hour)
		}
	}()
	go func() {
		// Täglich beta-Backups — erster Lauf erst nach 24 h (kein Spam bei jedem Neustart).
		for {
			time.Sleep(24 * time.Hour)
			m.BackupAllBeta()
		}
	}()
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
