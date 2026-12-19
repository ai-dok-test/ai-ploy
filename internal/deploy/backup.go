package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"aiploy/internal/store"
)

// beta-Volume-Backups mit restic (Phase 4).

type BackupInfo struct {
	ID        string `json:"id"`
	Volume    string `json:"volume"`
	CreatedAt string `json:"created_at"`
	SizeBytes int64  `json:"size_bytes"`
}

func (m *Manager) resticEnv() []string {
	env := append([]string{}, os.Environ()...)
	env = append(env, "RESTIC_REPOSITORY="+m.cfg.BackupRepo)
	env = append(env, "RESTIC_PASSWORD_FILE="+m.cfg.BackupPassFile)
	return env
}

func (m *Manager) ensureResticRepo() error {
	cmd := exec.Command("restic", "snapshots")
	cmd.Env = m.resticEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if strings.Contains(string(out), "repository does not exist") {
		if err := os.MkdirAll(m.cfg.BackupRepo, 0o750); err != nil {
			return err
		}
		init := exec.Command("restic", "init")
		init.Env = m.resticEnv()
		if out, err := init.CombinedOutput(); err != nil {
			return fmt.Errorf("restic init: %v %s", err, string(out))
		}
		return nil
	}
	return fmt.Errorf("restic snapshots: %v %s", err, string(out))
}

func (m *Manager) betaVolumes(project string) ([]string, error) {
	projName := "aiploy-" + project + "-beta"
	cmd := exec.Command("docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+projName)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var vols []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			vols = append(vols, line)
		}
	}
	return vols, nil
}

type resticSnapshot struct {
	ID      string   `json:"id"`
	Time    string   `json:"time"`
	Paths   []string `json:"paths"`
	Tags    []string `json:"tags"`
	Summary struct {
		TotalBytesAdded int64 `json:"total_bytes_processed"`
	} `json:"summary"`
}

func (m *Manager) listSnapshots(project string) ([]resticSnapshot, error) {
	if err := m.ensureResticRepo(); err != nil {
		return nil, err
	}
	cmd := exec.Command("restic", "snapshots", "--json", "--tag", "aiploy:"+project)
	cmd.Env = m.resticEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("restic snapshots: %v", err)
	}
	var snaps []resticSnapshot
	if err := json.Unmarshal(out, &snaps); err != nil {
		return nil, err
	}
	return snaps, nil
}

func (m *Manager) ListBackups(project string) ([]BackupInfo, error) {
	snaps, err := m.listSnapshots(project)
	if err != nil {
		return nil, err
	}
	var out []BackupInfo
	for _, s := range snaps {
		vol := ""
		for _, p := range s.Paths {
			vol = strings.TrimSuffix(strings.TrimPrefix(p, "/"), ".tar.gz")
		}
		out = append(out, BackupInfo{ID: s.ID, Volume: vol, CreatedAt: s.Time, SizeBytes: s.Summary.TotalBytesAdded})
	}
	if out == nil {
		out = []BackupInfo{}
	}
	return out, nil
}

// CreateBackup sichert alle benannten Volumes der beta-Umgebung.
func (m *Manager) CreateBackup(project string) ([]BackupInfo, error) {
	if _, ok := m.st.EnvironmentByKind(project, "beta"); !ok {
		return nil, fmt.Errorf("beta-Umgebung nicht gefunden")
	}
	if err := m.ensureResticRepo(); err != nil {
		return nil, err
	}
	vols, err := m.betaVolumes(project)
	if err != nil {
		return nil, err
	}
	if len(vols) == 0 {
		return nil, fmt.Errorf("keine benannten Volumes in beta")
	}
	for _, vol := range vols {
		tarCmd := exec.Command("docker", "run", "--rm", "-v", vol+":/data:ro", "alpine:3", "tar", "-czf", "-", "-C", "/data", ".")
		pipe, err := tarCmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		var stderr bytes.Buffer
		tarCmd.Stderr = &stderr
		resticCmd := exec.Command("restic", "backup", "--stdin", "--stdin-filename", vol+".tar.gz", "--tag", "aiploy:"+project)
		resticCmd.Env = m.resticEnv()
		resticCmd.Stdin = pipe
		var rout bytes.Buffer
		resticCmd.Stdout = &rout
		resticCmd.Stderr = &rout
		if err := tarCmd.Start(); err != nil {
			return nil, err
		}
		rerr := resticCmd.Run()
		_ = tarCmd.Wait()
		if rerr != nil {
			return nil, fmt.Errorf("restic backup %s: %v %s", vol, rerr, rout.String())
		}
	}
	return m.ListBackups(project)
}

// RestoreBackup stellt ein Volume aus einem Snapshot wieder her und startet
// danach die beta-Umgebung auf dem Soll-Stand neu.
func (m *Manager) RestoreBackup(project, snapshotID string) error {
	snaps, err := m.listSnapshots(project)
	if err != nil {
		return err
	}
	var snap *resticSnapshot
	for i := range snaps {
		if strings.HasPrefix(snaps[i].ID, snapshotID) {
			snap = &snaps[i]
		}
	}
	if snap == nil {
		return fmt.Errorf("snapshot nicht gefunden")
	}
	vol := ""
	for _, p := range snap.Paths {
		vol = strings.TrimSuffix(strings.TrimPrefix(p, "/"), ".tar.gz")
	}
	if vol == "" {
		return fmt.Errorf("volume im Snapshot nicht bestimmbar")
	}
	env, _ := m.st.EnvironmentByKind(project, "beta")
	proj, _ := m.st.ProjectByName(project)
	// Stack anhalten
	overridePath := m.cfg.WorkDir() + "/" + project + "/beta/override.generated.yaml"
	repoDir := m.checkoutDir(project, "beta")
	args := []string{"compose", "-p", "aiploy-" + project + "-beta", "--project-directory", repoDir, "-f", repoDir + "/" + proj.ComposePath}
	if _, err := os.Stat(overridePath); err == nil {
		args = append(args, "-f", overridePath)
	}
	_ = exec.Command("docker", append(args, "stop")...).Run()

	// Snapshot in das Volume entpacken: restic dump -> tar in Container
	dump := exec.Command("restic", "dump", snap.ID, "/"+vol+".tar.gz")
	dump.Env = m.resticEnv()
	pipe, err := dump.StdoutPipe()
	if err != nil {
		return err
	}
	untar := exec.Command("docker", "run", "--rm", "-i", "-v", vol+":/data", "alpine:3", "tar", "-xzf", "-", "-C", "/data")
	untar.Stdin = pipe
	var uerr bytes.Buffer
	untar.Stderr = &uerr
	if err := dump.Start(); err != nil {
		return err
	}
	if err := untar.Run(); err != nil {
		_ = dump.Wait()
		return fmt.Errorf("restore entpacken: %v %s", err, uerr.String())
	}
	_ = dump.Wait()

	// Umgebung neu deployen (Soll-Stand), Quelle rollback mit gespeicherten Images.
	good, hasGood := m.st.LastGoodDeployment(project, "beta")
	depRef := env.DesiredRef
	depSHA := env.DesiredSHA
	imageRefs := ""
	if hasGood {
		if depRef == "" {
			depRef = good.Ref
		}
		if depSHA == "" {
			depSHA = good.SHA
		}
		imageRefs = good.ImageRefs
	}
	newDep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: "beta", Ref: depRef, SHA: depSHA,
		Source: "rollback", State: "queued", Phase: "queued", ImageRefs: imageRefs, TriggeredBy: "restore",
	}
	if depRef == "" {
		newDep.Ref = "main"
	}
	if err := m.st.CreateDeployment(newDep); err != nil {
		return err
	}
	go m.RunDeployment(newDep.ID)
	return nil
}
