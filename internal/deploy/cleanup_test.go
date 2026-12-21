package deploy

import (
	"os"
	"path/filepath"
	"testing"
)

// The cleanup tests: the sweep of the transient registry credentials and
// build secrets (phase C7) with a fake work tree, plus the wiring of the
// sweep into the start-up and the daily cleanup. Everything runs through
// the fake command runner — no real docker is touched.

// leftoverCredentials creates the tree a crashed pipeline leaves behind:
// docker-config and build-secrets in the work directory of a default
// environment and of a branch environment, next to files that must survive.
// It returns the paths of the leftover directories.
func leftoverCredentials(t *testing.T, f *pipelineFixture) (envDockerCfg, envSecrets, brSecrets string) {
	t.Helper()
	work := f.cfg.WorkDir()
	envDir := filepath.Join(work, "shop", "dev")
	brDir := filepath.Join(envDir, "feature-x")

	envDockerCfg = filepath.Join(envDir, "docker-config")
	envSecrets = filepath.Join(envDir, "build-secrets")
	brSecrets = filepath.Join(brDir, "build-secrets")
	for _, dir := range []string{envDockerCfg, filepath.Join(envDockerCfg, "scopes"), envSecrets, brSecrets} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	// The transient material of a crashed deployment.
	write(filepath.Join(envDockerCfg, "config.json"), `{"auths":{"registry.example.com":{}}}`)
	write(filepath.Join(envDockerCfg, "scopes", "storage.json"), "{}")
	write(filepath.Join(envSecrets, "db_pass"), "s3cr3t")
	write(filepath.Join(brSecrets, "api_key"), "s3cr3t")
	// Files of the environment that must survive the sweep.
	write(filepath.Join(envDir, ".aiploy.env"), "A=1\n")
	if err := os.MkdirAll(filepath.Join(envDir, "repo"), 0o750); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	write(filepath.Join(envDir, "repo", "compose.yaml"), "services: {}\n")
	// A repository directory with the same name is not the pipeline's
	// transient directory: the sweep must not touch the checkout.
	repoSecrets := filepath.Join(envDir, "repo", "build-secrets")
	if err := os.MkdirAll(repoSecrets, 0o750); err != nil {
		t.Fatalf("mkdir repo build-secrets: %v", err)
	}
	write(filepath.Join(repoSecrets, "keep.txt"), "x")
	return envDockerCfg, envSecrets, brSecrets
}

// mustNotExist fails when the path still exists.
func mustNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("%s still exists after the sweep (err=%v)", path, err)
	}
}

// mustExist fails when the path is gone or unreadable.
func mustExist(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s vanished (the sweep must keep it): %v", path, err)
	}
	if want != "" && string(data) != want {
		t.Fatalf("%s = %q, want %q", path, data, want)
	}
}

// The sweep removes the transient credential directories of every
// environment work directory (branch environments included), keeps
// everything else and is idempotent. A missing work directory is not an
// error.
func TestSweepTransientCredentials(t *testing.T) {
	f := setupPipeline(t)
	envDockerCfg, envSecrets, brSecrets := leftoverCredentials(t, f)

	f.mgr.sweepTransientCredentials()

	mustNotExist(t, envDockerCfg)
	mustNotExist(t, envSecrets)
	mustNotExist(t, brSecrets)
	envDir := filepath.Join(f.cfg.WorkDir(), "shop", "dev")
	mustExist(t, filepath.Join(envDir, ".aiploy.env"), "A=1\n")
	mustExist(t, filepath.Join(envDir, "repo", "compose.yaml"), "services: {}\n")
	mustExist(t, filepath.Join(envDir, "repo", "build-secrets", "keep.txt"), "x")

	// Idempotent: a second sweep changes nothing and does not fail.
	f.mgr.sweepTransientCredentials()
	mustExist(t, filepath.Join(envDir, ".aiploy.env"), "A=1\n")

	// A missing work directory is fine (a fresh installation).
	f.mgr.cfg.StateDir = filepath.Join(f.cfg.StateDir, "empty")
	f.mgr.sweepTransientCredentials()
}

// StartLoops sweeps synchronously before the loops start: leftovers of a
// crashed previous process are gone when it returns.
func TestStartLoopsSweepsBeforeLoops(t *testing.T) {
	f := setupPipeline(t)
	envDockerCfg, _, _ := leftoverCredentials(t, f)

	f.mgr.StartLoops()

	mustNotExist(t, envDockerCfg)
	mustExist(t, filepath.Join(f.cfg.WorkDir(), "shop", "dev", "repo", "compose.yaml"), "services: {}\n")
}

// CleanupOnce sweeps as well: a crash between two start-ups is cleaned at
// the latest with the daily run.
func TestCleanupOnceSweepsCredentials(t *testing.T) {
	f := setupPipeline(t)
	envDockerCfg, _, _ := leftoverCredentials(t, f)

	f.mgr.CleanupOnce()

	mustNotExist(t, envDockerCfg)
	mustExist(t, filepath.Join(f.cfg.WorkDir(), "shop", "dev", "repo", "compose.yaml"), "services: {}\n")
}
