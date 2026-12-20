package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
)

// stubRestic is a fake restic binary. It logs its argv and the interesting
// environment variables and behaves like the test requires (see
// STUB_RESTIC_STATE / STUB_RESTIC_MSG). No real restic and no Docker needed.
const stubRestic = `#!/bin/sh
log="$STUB_RESTIC_LOG"
{
  echo "ARGV $*"
  echo "RESTIC_REPOSITORY=${RESTIC_REPOSITORY-}"
  echo "RESTIC_PASSWORD_FILE=${RESTIC_PASSWORD_FILE-}"
  echo "AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID-}"
  echo "AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY-}"
  echo "AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION-}"
  echo "AWS_SESSION_TOKEN=${AWS_SESSION_TOKEN-}"
} >> "$log"
case "$1" in
  snapshots)
    case "${STUB_RESTIC_STATE:-present}" in
      missing)
        echo "Fatal: unable to open config file: stat: no such file or directory" >&2
        echo "${STUB_RESTIC_MSG-repository does not exist}" >&2
        exit 1 ;;
      present)
        echo "repository 1b2c3d opened"
        exit 0 ;;
    esac
    ;;
  init)
    echo "created restic repository"
    exit 0 ;;
esac
exit 0
`

// setupResticStub installs the fake restic in PATH and returns the log file.
func setupResticStub(t *testing.T, state, msg string) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "restic.log")
	script := filepath.Join(dir, "restic")
	if err := os.WriteFile(script, []byte(stubRestic), 0o755); err != nil {
		t.Fatalf("write restic stub: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_RESTIC_LOG", logPath)
	t.Setenv("STUB_RESTIC_STATE", state)
	if msg != "" {
		t.Setenv("STUB_RESTIC_MSG", msg)
	}
	return logPath
}

func logContains(t *testing.T, logPath, want string) bool {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		return false
	}
	return strings.Contains(string(data), want)
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestIsRemoteRepo(t *testing.T) {
	remote := []string{
		"sftp:user@host:/srv/restic",
		"rest:https://user:pass@host:8000/",
		"s3:s3.amazonaws.com/bucket/prefix",
		"b2:bucketname:path",
		"azure:container:/path",
		"gs:bucket:/path",
		"rclone:remote:path",
		"swift:user@auth:container",
	}
	for _, r := range remote {
		if !isRemoteRepo(r) {
			t.Errorf("isRemoteRepo(%q) = false, want true", r)
		}
	}
	local := []string{
		"/var/lib/aiploy/backups/restic",
		"backups/restic",
		"./restic",
		"https://example.com/restic",
		"s3-bucket:/path",
	}
	for _, r := range local {
		if isRemoteRepo(r) {
			t.Errorf("isRemoteRepo(%q) = true, want false", r)
		}
	}
}

func TestResticEnvWithoutEnvFile(t *testing.T) {
	m := NewManager(config.Config{
		BackupRepo:     "/var/lib/aiploy/backups/restic",
		BackupPassFile: "/etc/aiploy/restic-passphrase",
	}, nil)
	env, err := m.resticEnv()
	if err != nil {
		t.Fatalf("resticEnv: %v", err)
	}
	base := os.Environ()
	if len(env) != len(base)+2 {
		t.Fatalf("env has %d entries, want %d (environment + 2 RESTIC_* variables)", len(env), len(base)+2)
	}
	if env[len(env)-2] != "RESTIC_REPOSITORY=/var/lib/aiploy/backups/restic" {
		t.Errorf("RESTIC_REPOSITORY = %q", env[len(env)-2])
	}
	if env[len(env)-1] != "RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase" {
		t.Errorf("RESTIC_PASSWORD_FILE = %q", env[len(env)-1])
	}
	for _, e := range env[:len(env)-2] {
		if strings.HasPrefix(e, "RESTIC_") {
			t.Errorf("unexpected extra restic variable %q", e)
		}
	}
}

func TestResticEnvFileEntries(t *testing.T) {
	dir := t.TempDir()
	envFile := writeFile(t, filepath.Join(dir, "restic.env"), `# credentials for the remote repository

AWS_ACCESS_KEY_ID=AKIAEXAMPLE
AWS_SECRET_ACCESS_KEY=secret-value
AWS_DEFAULT_REGION=eu-central-1
AWS_SESSION_TOKEN=temporary-token
`)
	m := NewManager(config.Config{
		BackupRepo:          "sftp:backup@example.com:/srv/restic",
		BackupPassFile:      "/etc/aiploy/restic-passphrase",
		BackupResticEnvFile: envFile,
	}, nil)
	env, err := m.resticEnv()
	if err != nil {
		t.Fatalf("resticEnv: %v", err)
	}
	want := []string{
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLE",
		"AWS_SECRET_ACCESS_KEY=secret-value",
		"AWS_DEFAULT_REGION=eu-central-1",
		"AWS_SESSION_TOKEN=temporary-token",
		"RESTIC_REPOSITORY=sftp:backup@example.com:/srv/restic",
		"RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase",
	}
	for _, w := range want {
		if !containsEnv(env, w) {
			t.Errorf("resticEnv() does not contain %q", w)
		}
	}
	for _, e := range env {
		if strings.HasPrefix(e, "#") {
			t.Errorf("comment leaked into environment: %q", e)
		}
	}
}

func TestResticEnvFileMalformedLine(t *testing.T) {
	dir := t.TempDir()
	envFile := writeFile(t, filepath.Join(dir, "restic.env"), "AWS_ACCESS_KEY_ID=AKIAEXAMPLE\nthis-is-not-an-assignment\nAWS_SECRET_ACCESS_KEY=shhh\n")
	m := NewManager(config.Config{
		BackupRepo:          "s3:s3.amazonaws.com/bucket",
		BackupPassFile:      "/etc/aiploy/restic-passphrase",
		BackupResticEnvFile: envFile,
	}, nil)
	_, err := m.resticEnv()
	if err == nil {
		t.Fatal("resticEnv() = nil error, want error for malformed line")
	}
	msg := err.Error()
	if !strings.Contains(msg, envFile) {
		t.Errorf("error %q does not name the file %q", msg, envFile)
	}
	if !strings.Contains(msg, "line 2") {
		t.Errorf("error %q does not name the line number", msg)
	}
	if strings.Contains(msg, "shhh") || strings.Contains(msg, "AKIAEXAMPLE") {
		t.Errorf("error %q contains a value", msg)
	}
}

func TestResticEnvFileUnreadable(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.env")
	m := NewManager(config.Config{
		BackupRepo:          "s3:s3.amazonaws.com/bucket",
		BackupPassFile:      "/etc/aiploy/restic-passphrase",
		BackupResticEnvFile: missing,
	}, nil)
	_, err := m.resticEnv()
	if err == nil {
		t.Fatal("resticEnv() = nil error, want error for unreadable file")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Errorf("error %q does not name the file %q", err, missing)
	}
}

// ensureResticRepo must not create a local directory for a remote repository
// and must initialize the repository with the credentials from the env file.
func TestEnsureResticRepoRemoteMissing(t *testing.T) {
	logPath := setupResticStub(t, "missing", "")
	dir := t.TempDir()
	envFile := writeFile(t, filepath.Join(dir, "restic.env"), "AWS_ACCESS_KEY_ID=AKIAEXAMPLE\nAWS_SECRET_ACCESS_KEY=secret-value\nAWS_DEFAULT_REGION=eu-central-1\n")
	workDir := t.TempDir()
	t.Chdir(workDir)

	m := NewManager(config.Config{
		BackupRepo:          "sftp:backup@example.com:/srv/restic",
		BackupPassFile:      "/etc/aiploy/restic-passphrase",
		BackupResticEnvFile: envFile,
	}, nil)
	if err := m.ensureResticRepo(); err != nil {
		t.Fatalf("ensureResticRepo: %v", err)
	}
	if !logContains(t, logPath, "ARGV init") {
		t.Error("restic init was not called")
	}
	if !logContains(t, logPath, "AWS_ACCESS_KEY_ID=AKIAEXAMPLE") {
		t.Error("init was not called with the env file variables")
	}
	if !logContains(t, logPath, "RESTIC_REPOSITORY=sftp:backup@example.com:/srv/restic") {
		t.Error("init was not called with the remote repository")
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("directories were created for a remote repository: %v", entries)
	}
}

// restic may report a missing repository with a hint line instead of
// "repository does not exist".
func TestEnsureResticRepoRemoteMissingHint(t *testing.T) {
	logPath := setupResticStub(t, "missing", "Is there a repository at the following location?")
	m := NewManager(config.Config{
		BackupRepo:     "s3:s3.amazonaws.com/bucket/prefix",
		BackupPassFile: "/etc/aiploy/restic-passphrase",
	}, nil)
	if err := m.ensureResticRepo(); err != nil {
		t.Fatalf("ensureResticRepo: %v", err)
	}
	if !logContains(t, logPath, "ARGV init") {
		t.Error("restic init was not called for the hint message")
	}
}

func TestEnsureResticRepoRemotePresent(t *testing.T) {
	logPath := setupResticStub(t, "present", "")
	m := NewManager(config.Config{
		BackupRepo:     "sftp:backup@example.com:/srv/restic",
		BackupPassFile: "/etc/aiploy/restic-passphrase",
	}, nil)
	if err := m.ensureResticRepo(); err != nil {
		t.Fatalf("ensureResticRepo: %v", err)
	}
	if logContains(t, logPath, "ARGV init") {
		t.Error("restic init was called although the repository exists")
	}
}

func TestEnsureResticRepoLocalMissing(t *testing.T) {
	logPath := setupResticStub(t, "missing", "")
	repo := filepath.Join(t.TempDir(), "backups", "restic")
	m := NewManager(config.Config{
		BackupRepo:     repo,
		BackupPassFile: "/etc/aiploy/restic-passphrase",
	}, nil)
	if err := m.ensureResticRepo(); err != nil {
		t.Fatalf("ensureResticRepo: %v", err)
	}
	if !logContains(t, logPath, "ARGV init") {
		t.Error("restic init was not called")
	}
	info, err := os.Stat(repo)
	if err != nil {
		t.Fatalf("local repository directory was not created: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("%s is not a directory", repo)
	}
}

// A broken env file must stop the restic call instead of running it without
// the credentials.
func TestEnsureResticRepoEnvFileError(t *testing.T) {
	logPath := setupResticStub(t, "present", "")
	dir := t.TempDir()
	envFile := writeFile(t, filepath.Join(dir, "restic.env"), "broken-line\n")
	m := NewManager(config.Config{
		BackupRepo:          "sftp:backup@example.com:/srv/restic",
		BackupPassFile:      "/etc/aiploy/restic-passphrase",
		BackupResticEnvFile: envFile,
	}, nil)
	err := m.ensureResticRepo()
	if err == nil {
		t.Fatal("ensureResticRepo() = nil error, want error")
	}
	if !strings.Contains(err.Error(), envFile) {
		t.Errorf("error %q does not name the env file", err)
	}
	if _, statErr := os.Stat(logPath); statErr == nil {
		if logContains(t, logPath, "ARGV snapshots") {
			t.Error("restic was called although the env file is broken")
		}
	}
}

func containsEnv(env []string, want string) bool {
	for _, e := range env {
		if e == want {
			return true
		}
	}
	return false
}
