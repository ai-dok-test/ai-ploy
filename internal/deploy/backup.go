package deploy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// beta volume backups with restic (phase 4).

type BackupInfo struct {
	ID        string `json:"id"`
	Volume    string `json:"volume"`
	CreatedAt string `json:"created_at"`
	SizeBytes int64  `json:"size_bytes"`
}

// resticRemotePrefixes are restic's remote backends. A repository that starts
// with one of them (followed by ":") lives off-host and must not be created
// as a local directory.
var resticRemotePrefixes = []string{
	"sftp:", "rest:", "s3:", "b2:", "azure:", "gs:", "rclone:", "swift:",
}

// isRemoteRepo reports whether the given restic repository is a remote URL.
func isRemoteRepo(repo string) bool {
	for _, p := range resticRemotePrefixes {
		if strings.HasPrefix(repo, p) {
			return true
		}
	}
	return false
}

// parseEnvFile reads a KEY=VALUE file (no "export", no quoting, no spaces
// around "=") and returns the entries as environment variables. Blank lines
// and lines starting with "#" are ignored. A malformed line is reported with
// file and line number; values are never part of the message.
func parseEnvFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("restic env file %s: %v", path, err)
	}
	var out []string
	for i, line := range strings.Split(string(data), "\n") {
		lineno := i + 1
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("restic env file %s line %d: malformed entry (expected KEY=VALUE)", path, lineno)
		}
		if key == "" || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("restic env file %s line %d: malformed key", path, lineno)
		}
		out = append(out, key+"="+value)
	}
	return out, nil
}

// resticEnv builds the environment for every restic call from the given
// snapshot view. The optional env file (backup_restic_env_file) is read on
// every call, so rotated credentials take effect without a restart.
func (m *Manager) resticEnvCfg(cfg config.Config) ([]string, error) {
	env := append([]string{}, os.Environ()...)
	if path := strings.TrimSpace(cfg.BackupResticEnvFile); path != "" {
		vars, err := parseEnvFile(path)
		if err != nil {
			return nil, err
		}
		env = append(env, vars...)
	}
	env = append(env, "RESTIC_REPOSITORY="+cfg.BackupRepo)
	env = append(env, "RESTIC_PASSWORD_FILE="+cfg.BackupPassFile)
	return env, nil
}

// resticEnv reads the backup settings from the current snapshot (the tests
// call this form; the backup passes pass their own snapshot through
// resticEnvCfg).
func (m *Manager) resticEnv() ([]string, error) {
	return m.resticEnvCfg(m.Cfg())
}

func (m *Manager) ensureResticRepo() error {
	return m.ensureResticRepoCfg(m.Cfg())
}

func (m *Manager) ensureResticRepoCfg(cfg config.Config) error {
	env, err := m.resticEnvCfg(cfg)
	if err != nil {
		return err
	}
	cmd := exec.Command("restic", "snapshots")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	text := string(out)
	// restic reports a missing repository either as "repository does not exist"
	// or with the hint "Is there a repository at the following location".
	if strings.Contains(text, "repository does not exist") ||
		strings.Contains(text, "Is there a repository at the following location") {
		if !isRemoteRepo(cfg.BackupRepo) {
			// Only a local repository is a directory that we may create.
			if err := os.MkdirAll(cfg.BackupRepo, 0o750); err != nil {
				return err
			}
		}
		initEnv, err := m.resticEnvCfg(cfg)
		if err != nil {
			return err
		}
		init := exec.Command("restic", "init")
		init.Env = initEnv
		if out, err := init.CombinedOutput(); err != nil {
			return fmt.Errorf("restic init: %v %s", err, string(out))
		}
		return nil
	}
	return fmt.Errorf("restic snapshots: %v %s", err, text)
}

// EnvVolumes lists the named volumes of an environment: the volumes carry
// the compose project label of the environment (base stack, no branch —
// backups and the pre-promote backup check exist only for beta and
// production). Exported for the API, which must know whether a promote
// needs a backup (spec 07 §4.3).
func (m *Manager) EnvVolumes(project, kind string) ([]string, error) {
	projName := BaseProjectName(project, kind, "")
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
	return m.listSnapshotsCfg(m.Cfg(), project)
}

func (m *Manager) listSnapshotsCfg(cfg config.Config, project string) ([]resticSnapshot, error) {
	if err := m.ensureResticRepoCfg(cfg); err != nil {
		return nil, err
	}
	env, err := m.resticEnvCfg(cfg)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("restic", "snapshots", "--json", "--tag", "aiploy:"+project)
	cmd.Env = env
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
	return m.ListBackupsKind(project, "beta")
}

// ListBackupsKind lists the backups of one environment kind. The snapshots
// carry the kind tag (aiploy-kind:<kind>) since phase D; snapshots from
// before that have no kind tag and belong to beta, the only kind that
// backed up then. Volumes are named per compose project, so the kind tag is
// what separates the backups of beta and production of the same project.
func (m *Manager) ListBackupsKind(project, kind string) ([]BackupInfo, error) {
	return m.listBackupsKindCfg(m.Cfg(), project, kind)
}

func (m *Manager) listBackupsKindCfg(cfg config.Config, project, kind string) ([]BackupInfo, error) {
	snaps, err := m.listSnapshotsCfg(cfg, project)
	if err != nil {
		return nil, err
	}
	var out []BackupInfo
	for _, s := range snaps {
		if !snapshotOfKind(s, kind) {
			continue
		}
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

// snapshotOfKind reports whether a snapshot belongs to the environment kind.
func snapshotOfKind(s resticSnapshot, kind string) bool {
	hasOther := false
	for _, tag := range s.Tags {
		if tag == "aiploy-kind:"+kind {
			return true
		}
		if strings.HasPrefix(tag, "aiploy-kind:") {
			hasOther = true
		}
	}
	// No kind tag: a snapshot from before phase D, therefore beta.
	return kind == "beta" && !hasOther
}

// CreateBackup backs up all named volumes of the beta environment. One
// backup is one pass (phase D): the backup settings are read from the
// snapshot once at its start.
func (m *Manager) CreateBackup(project string) ([]BackupInfo, error) {
	return m.CreateBackupKind(project, "beta")
}

// CreateBackupKind backs up all named volumes of an environment kind
// (beta and production, spec 07 §4.3). One backup is one pass: the backup
// settings are read from the snapshot once at its start.
func (m *Manager) CreateBackupKind(project, kind string) ([]BackupInfo, error) {
	return m.createBackupKindCfg(m.Cfg(), project, kind)
}

func (m *Manager) createBackupKindCfg(cfg config.Config, project, kind string) ([]BackupInfo, error) {
	if _, ok := m.st.EnvironmentByKind(project, kind); !ok {
		return nil, fmt.Errorf("%s environment not found", kind)
	}
	if err := m.ensureResticRepoCfg(cfg); err != nil {
		return nil, err
	}
	vols, err := m.EnvVolumes(project, kind)
	if err != nil {
		return nil, err
	}
	if len(vols) == 0 {
		return nil, fmt.Errorf("no named volumes in %s", kind)
	}
	for _, vol := range vols {
		tarCmd := exec.Command("docker", "run", "--rm", "-v", vol+":/data:ro", "alpine:3", "tar", "-czf", "-", "-C", "/data", ".")
		pipe, err := tarCmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		var stderr bytes.Buffer
		tarCmd.Stderr = &stderr
		resticEnv, err := m.resticEnvCfg(cfg)
		if err != nil {
			return nil, err
		}
		// The project tag keeps the scheme of the beta backups; the kind
		// tag separates the environments of the same project.
		resticCmd := exec.Command("restic", "backup", "--stdin", "--stdin-filename", vol+".tar.gz",
			"--tag", "aiploy:"+project, "--tag", "aiploy-kind:"+kind)
		resticCmd.Env = resticEnv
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
	return m.listBackupsKindCfg(cfg, project, kind)
}

// RestoreBackup restores a volume from a snapshot and restarts
// danach die beta-Environment auf dem target state neu.
func (m *Manager) RestoreBackup(project, snapshotID string) error {
	return m.RestoreBackupKind(project, "beta", snapshotID)
}

// RestoreBackupKind restores a volume of a beta or production environment
// from a snapshot and redeploys the environment on its target state.
func (m *Manager) RestoreBackupKind(project, kind, snapshotID string) error {
	return m.restoreBackupKindCfg(m.Cfg(), project, kind, snapshotID)
}

func (m *Manager) restoreBackupKindCfg(cfg config.Config, project, kind, snapshotID string) error {
	snaps, err := m.listSnapshotsCfg(cfg, project)
	if err != nil {
		return err
	}
	var snap *resticSnapshot
	for i := range snaps {
		if strings.HasPrefix(snaps[i].ID, snapshotID) && snapshotOfKind(snaps[i], kind) {
			snap = &snaps[i]
		}
	}
	if snap == nil {
		return fmt.Errorf("snapshot not found")
	}
	vol := ""
	for _, p := range snap.Paths {
		vol = strings.TrimSuffix(strings.TrimPrefix(p, "/"), ".tar.gz")
	}
	if vol == "" {
		return fmt.Errorf("volume cannot be determined from the snapshot")
	}
	env, _ := m.st.EnvironmentByKind(project, kind)
	proj, _ := m.st.ProjectByName(project)
	// The containers of the blue-green slots go away: the volume belongs to
	// the base stack and the slots are replaced by the redeployment.
	for _, slot := range []string{slotA, slotB} {
		m.removeSlotContainers(project, kind, "", slot)
	}
	// Stack anhalten
	overridePath := baseOverridePath(m.cfg, project, kind, "")
	repoDir := m.checkoutDir(project, kind, "")
	args := []string{"compose", "-p", BaseProjectName(project, kind, ""), "--project-directory", repoDir, "-f", filepath.Join(repoDir, proj.ComposePath)}
	if _, err := os.Stat(overridePath); err == nil {
		args = append(args, "-f", overridePath)
	}
	_ = exec.Command("docker", append(args, "stop")...).Run()

	// Unpack the snapshot into the volume: restic dump -> tar into container
	resticEnv, err := m.resticEnvCfg(cfg)
	if err != nil {
		return err
	}
	dump := exec.Command("restic", "dump", snap.ID, "/"+vol+".tar.gz")
	dump.Env = resticEnv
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
		return fmt.Errorf("restore unpack: %v %s", err, uerr.String())
	}
	_ = dump.Wait()

	// Redeploy the environment (target state), source rollback with stored images.
	good, hasGood := m.st.LastGoodDeployment(project, kind, "")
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
		ID: store.RandID("dep_"), Project: project, Env: kind, Ref: depRef, SHA: depSHA,
		Source: "rollback", State: "queued", Phase: "queued", ImageRefs: imageRefs, TriggeredBy: "restore",
	}
	if depRef == "" {
		newDep.Ref = "main"
	}
	if err := m.st.CreateDeployment(newDep); err != nil {
		return err
	}
	// The redeployment replaces the deployments that are still active.
	if err := m.SupersedeOlder(project, kind, "", newDep.ID); err != nil {
		return err
	}
	go m.RunDeployment(newDep.ID)
	return nil
}
