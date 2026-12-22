package deploy

// Production as the fourth environment (phase D, spec 07 §4.3): the
// exclusions (reconciler, TTL, automatic rollback) and the kind
// parameterized backups. The pipeline fixture of pipeline_test.go is
// reused: fake runner, fake health endpoint, store in a temporary
// directory.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The reconciler must refuse production: nothing is deployed there without
// a promote or a rollback of the operator.
func TestReconcileEnvRefusesProduction(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "production", envStateReady)
	id, created, err := f.mgr.ReconcileEnv("shop", "production")
	if err == nil {
		t.Fatal("ReconcileEnv accepted production")
	}
	if created || id != "" {
		t.Errorf("a deployment was created (%q) although production is never reconciled", id)
	}
	if deps := f.deployments("shop", "production"); len(deps) != 0 {
		t.Errorf("got %d deployment(s), want none", len(deps))
	}
}

// ReconcileAll skips production environments entirely.
func TestReconcileAllSkipsProduction(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "production", envStateReady)

	f.mgr.ReconcileAll()

	if deps := f.deployments("shop", "production"); len(deps) != 0 {
		t.Errorf("ReconcileAll created %d deployment(s) for production, want none", len(deps))
	}
}

// initTagRepo builds a real local git repository with stable, annotated and
// unstable tags. The map returns the commit of every tag ("v1.2.3" holds
// the commit the annotated tag points to).
func initTagRepo(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	run := func(date string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commits := map[string]string{}
	run("", "init", "-b", "main")
	commit := func(date string) string {
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte(date), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		run(date, "add", ".")
		run(date, "commit", "-m", date)
		return run(date, "rev-parse", "HEAD")
	}
	commits["c1"] = commit("2023-11-14T10:00:00Z")
	run("", "tag", "v1.0.0")     // lightweight, stable
	run("", "tag", "v1.2.3-rc1") // pre-release suffix
	run("", "tag", "1.2.3")      // no "v"
	run("", "tag", "vv1")        // not a version
	commits["c2"] = commit("2023-11-14T11:00:00Z")
	run("2023-11-14T12:00:00Z", "tag", "-a", "-m", "release", "v1.2.3") // annotated, peeled
	commits["c3"] = commit("2023-11-14T13:00:00Z")
	run("", "tag", "v10")           // lightweight, stable, newest
	run("", "tag", "v1.2.3-beta.1") // pre-release suffix
	return dir, commits
}

// The stable tags come from the production checkout: annotated tags are
// peeled to the commit, non-stable tags stay out, newest creation date
// first. This runs against a real local git repository (no network).
func TestReleasesForLocalRepo(t *testing.T) {
	repo, commits := initTagRepo(t)
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test.local"
	cfg.StateDir = filepath.Join(dir, "state")
	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: repo, DefaultBranch: "main"}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	mgr := NewManager(cfg, st)

	releases, err := mgr.ReleasesFor("shop")
	if err != nil {
		t.Fatalf("ReleasesFor: %v", err)
	}
	var tags []string
	for _, r := range releases {
		tags = append(tags, r.Tag)
	}
	if strings.Join(tags, ",") != "v10,v1.2.3,v1.0.0" {
		t.Fatalf("tags = %v, want v10,v1.2.3,v1.0.0 (newest first, stable only)", tags)
	}
	if releases[0].SHA != commits["c3"] {
		t.Errorf("sha of v10 = %v, want %v", releases[0].SHA, commits["c3"])
	}
	if releases[1].SHA != commits["c2"] {
		t.Errorf("sha of v1.2.3 = %v, want the peeled commit %v of the annotated tag", releases[1].SHA, commits["c2"])
	}
	if releases[2].SHA != commits["c1"] {
		t.Errorf("sha of v1.0.0 = %v, want %v", releases[2].SHA, commits["c1"])
	}
	if _, err := time.Parse(time.RFC3339, releases[0].CreatedAt); err != nil {
		t.Errorf("created_at = %q is not RFC 3339: %v", releases[0].CreatedAt, err)
	}
}

// A failed production deployment (in place) creates no rollback deployment
// and no attempt: the operator decides about the next promote or rollback.
func TestFailedProductionDeploymentDoesNotRollBack(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "production", envStateReady)
	env.CurrentDeploymentID = "dep_good01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "production", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "docker" && c.sub() == "build" {
			return "build exploded", errors.New("exit status 1"), true
		}
		return "", nil, false
	})
	dep := f.newDeployment("shop", "production", "v1.2.3", "promote")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error %s)", d.State, d.ErrorCode)
	}
	if rb := f.rollbackDeployment("shop", "production"); rb != nil {
		t.Errorf("a rollback was started for production: %s", rb.ID)
	}
	e := f.environment("shop", "production")
	if e.State != envStateFailed {
		t.Errorf("environment state = %q, want failed (no previous slot serves in place)", e.State)
	}
	if e.CurrentDeploymentID != "dep_good01" {
		t.Errorf("current deployment = %q, want the serving deployment", e.CurrentDeploymentID)
	}
	if e.LastErrorCode == "" || e.LastErrorMessage == "" {
		t.Errorf("last error = %q / %q, want the failure", e.LastErrorCode, e.LastErrorMessage)
	}
	// bumpAttempt is not used for production: the reconciler has no say
	// there, a blocked SHA would be meaningless.
	if n := f.mgr.attemptCount(env.ID, d.SHA); n != 0 {
		t.Errorf("attempt count = %d, want 0 (production is never counted)", n)
	}
}

// Blue-green: a failed promote keeps the previous release serving — the
// environment stays ready on the old slot and carries the failure, nothing
// rolls back.
func TestFailedPromoteKeepsPreviousReleaseServing(t *testing.T) {
	f := setupPipeline(t)
	// The fixture disables blue-green; this test needs it (the old slot is
	// what keeps serving).
	os.Unsetenv("AIPLOY_BLUE_GREEN")
	env := f.seed("shop", "production", envStateReady)
	env.Port = f.health.port()
	env.WebService = "web"
	env.CurrentDeploymentID = "dep_good01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "production", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "docker" && c.sub() == "build" {
			return "build exploded", errors.New("exit status 1"), true
		}
		return "", nil, false
	})
	dep := f.newDeployment("shop", "production", "v1.2.3", "promote")

	f.mgr.RunDeployment(dep.ID)

	if d := f.deployment(dep.ID); d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if rb := f.rollbackDeployment("shop", "production"); rb != nil {
		t.Errorf("a rollback was started for production: %s", rb.ID)
	}
	e := f.environment("shop", "production")
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want ready (the old slot serves)", e.State)
	}
	if e.CurrentDeploymentID != "dep_good01" {
		t.Errorf("current deployment = %q, want the serving deployment", e.CurrentDeploymentID)
	}
	if e.LastErrorCode == "" {
		t.Error("the failure is not recorded on the environment")
	}
}

// A canceled promote never pins the environment to the SHA that never ran
// and never queues a rollback: the columns are restored, that is all.
func TestCanceledPromoteDoesNotRollBackOrPin(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "production", envStateReady)
	env.CurrentDeploymentID = "dep_good01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "production", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	buildStarted := make(chan struct{})
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name == "docker" && c.sub() == "build" {
			close(buildStarted)
			<-ctx.Done() // the build runs until the deployment is canceled
			return "", ctx.Err(), true
		}
		return "", nil, false
	})
	dep := f.newDeployment("shop", "production", "v1.2.3", "promote")
	done := make(chan struct{})
	go func() {
		f.mgr.RunDeployment(dep.ID)
		close(done)
	}()
	<-buildStarted
	if _, err := f.mgr.CancelDeployment(dep.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	<-done

	if d := f.deployment(dep.ID); d.State != stateCanceled {
		t.Fatalf("state = %q, want canceled", d.State)
	}
	if rb := f.rollbackDeployment("shop", "production"); rb != nil {
		t.Errorf("a rollback was queued after the cancel: %s", rb.ID)
	}
	e := f.environment("shop", "production")
	if e.PinnedSHA != "" {
		t.Errorf("pinned_sha = %q, want empty (a SHA that never ran is never pinned)", e.PinnedSHA)
	}
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want the restored %q", e.State, envStateReady)
	}
	if e.CurrentDeploymentID != "dep_good01" {
		t.Errorf("current deployment = %q, want the restored one", e.CurrentDeploymentID)
	}
}

// The monitor alarms for a degraded production environment but never rolls
// it back — even with the automatic rollback enabled and a differing last
// good deployment.
func TestMonitorProductionAlarmsWithoutRollback(t *testing.T) {
	f := setupPipeline(t)
	f.mgr.cfg.MonitorFailThreshold = 1
	env := f.seedMonitorEnv("shop", "production", f.health.port())
	env.CurrentDeploymentID = "dep_current01"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	f.seedGoodDeployment("shop", "production", "dep_good01", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.health.setStatus(http.StatusInternalServerError)

	f.mgr.MonitorOnce()

	if n := f.auditCount("monitor.degraded"); n != 1 {
		t.Fatalf("got %d monitor.degraded audit rows, want 1", n)
	}
	e := f.environment("shop", "production")
	if e.LastErrorCode != "runtime_unhealthy" {
		t.Errorf("last error code = %q, want runtime_unhealthy", e.LastErrorCode)
	}
	if e.State != envStateReady {
		t.Errorf("environment state = %q, want %q (nothing rolled back)", e.State, envStateReady)
	}
	if rb := f.rollbackDeployment("shop", "production"); rb != nil {
		t.Errorf("the monitor rolled production back: %s", rb.ID)
	}
	if n := f.auditCount("monitor.rollback"); n != 0 {
		t.Errorf("got %d monitor.rollback audit rows, want none", n)
	}
}

// seedKindOnly creates an additional environment kind for a project seed()
// already created (seed always creates the project, so it cannot be called
// twice for one project).
func (f *pipelineFixture) seedKindOnly(project, kind string) store.Environment {
	f.t.Helper()
	env, err := f.st.CreateEnvironment(project, kind, "", "lan")
	if err != nil {
		f.t.Fatalf("create environment: %v", err)
	}
	return env
}

// stubProductionRestic is a fake restic for the backup tests: `snapshots`
// answers with the JSON in STUB_RESTIC_SNAPSHOTS, everything else exits 0
// and logs its argv.
const stubProductionRestic = `#!/bin/sh
log="$STUB_RESTIC_LOG"
{ echo "ARGV $*"; } >> "$log"
if [ "$1" = "snapshots" ]; then
  printf '%s' "$STUB_RESTIC_SNAPSHOTS"
fi
exit 0
`

// stubProductionDocker is a fake docker: `volume ls -q` answers with one
// volume per compose project of the fixture, everything else exits 0.
const stubProductionDocker = `#!/bin/sh
log="$STUB_DOCKER_LOG"
{ echo "ARGV $*"; } >> "$log"
proj=""
for a in "$@"; do
  case "$a" in
    label=com.docker.compose.project=*) proj="${a#label=com.docker.compose.project=}" ;;
  esac
done
case "$proj" in
  aiploy-shop-production) echo "shopprod_data" ;;
  aiploy-shop-beta) echo "shopbeta_data" ;;
esac
exit 0
`

// setupBackupStubs installs the fake restic and docker in PATH. The
// restic snapshots answer is the JSON list the tests pass in.
func setupBackupStubs(t *testing.T, snapshotsJSON string) (resticLog, dockerLog string) {
	t.Helper()
	dir := t.TempDir()
	resticLog = filepath.Join(dir, "restic.log")
	dockerLog = filepath.Join(dir, "docker.log")
	for _, s := range []struct {
		name    string
		content string
	}{
		{"restic", stubProductionRestic},
		{"docker", stubProductionDocker},
	} {
		p := filepath.Join(dir, s.name)
		if err := os.WriteFile(p, []byte(s.content), 0o755); err != nil {
			t.Fatalf("write %s stub: %v", s.name, err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_RESTIC_LOG", resticLog)
	t.Setenv("STUB_DOCKER_LOG", dockerLog)
	t.Setenv("STUB_RESTIC_SNAPSHOTS", snapshotsJSON)
	return resticLog, dockerLog
}

// backupSnapshotsFixture is the snapshot list the stub answers with: one
// production snapshot (with the kind tag) and one legacy beta snapshot
// (without any kind tag).
func backupSnapshotsFixture() string {
	snaps := []map[string]any{
		{
			"id":    "snap_prod01",
			"time":  "2026-12-21T00:00:00Z",
			"paths": []string{"/shopprod_data.tar.gz"},
			"tags":  []string{"aiploy:shop", "aiploy-kind:production"},
			"summary": map[string]int64{
				"total_bytes_processed": 123,
			},
		},
		{
			"id":    "snap_beta01",
			"time":  "2026-12-20T00:00:00Z",
			"paths": []string{"/shopbeta_data.tar.gz"},
			"tags":  []string{"aiploy:shop"},
			"summary": map[string]int64{
				"total_bytes_processed": 456,
			},
		},
	}
	data, err := json.Marshal(snaps)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// The kind parameterized backups: production snapshots carry the kind tag,
// the listing separates the kinds and the legacy snapshots (without a kind
// tag) stay beta.
func TestProductionBackupsWithKind(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "beta", envStateReady)
	f.seedKindOnly("shop", "production")
	_, dockerLog := setupBackupStubs(t, backupSnapshotsFixture())

	created, err := f.mgr.CreateBackupKind("shop", "production")
	if err != nil {
		t.Fatalf("CreateBackupKind: %v", err)
	}
	// The create answers with the fresh list of the kind.
	if len(created) != 1 || created[0].ID != "snap_prod01" || created[0].Volume != "shopprod_data" {
		t.Errorf("created = %v, want the production snapshot", created)
	}
	// The volume came from the production compose project.
	data, err := os.ReadFile(dockerLog)
	if err != nil {
		t.Fatalf("read docker log: %v", err)
	}
	if !strings.Contains(string(data), "aiploy-shop-production") {
		t.Errorf("the volumes of the production project were not asked: %s", data)
	}

	prod, err := f.mgr.ListBackupsKind("shop", "production")
	if err != nil {
		t.Fatalf("ListBackupsKind: %v", err)
	}
	if len(prod) != 1 || prod[0].ID != "snap_prod01" {
		t.Errorf("production backups = %v, want snap_prod01 only", prod)
	}
	beta, err := f.mgr.ListBackupsKind("shop", "beta")
	if err != nil {
		t.Fatalf("ListBackupsKind beta: %v", err)
	}
	if len(beta) != 1 || beta[0].ID != "snap_beta01" {
		t.Errorf("beta backups = %v, want the legacy snapshot only", beta)
	}
	// The old beta signature keeps working.
	legacy, err := f.mgr.ListBackups("shop")
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(legacy) != 1 || legacy[0].ID != "snap_beta01" {
		t.Errorf("ListBackups = %v, want the beta snapshot only", legacy)
	}
	// A restore only accepts a snapshot of its own kind.
	if err := f.mgr.RestoreBackupKind("shop", "production", "snap_beta01"); err == nil {
		t.Error("the beta snapshot was accepted for production")
	}
	if err := f.mgr.RestoreBackupKind("shop", "production", "snap_unknown"); err == nil {
		t.Error("an unknown snapshot was accepted")
	}
}

// The daily loop covers beta and production: both kinds are backed up with
// their own kind tag.
func TestBackupAllCoversBetaAndProduction(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "beta", envStateReady)
	f.seedKindOnly("shop", "production")
	resticLog, _ := setupBackupStubs(t, backupSnapshotsFixture())

	f.mgr.BackupAll()

	data, err := os.ReadFile(resticLog)
	if err != nil {
		t.Fatalf("read restic log: %v", err)
	}
	if !strings.Contains(string(data), "aiploy-kind:beta") {
		t.Errorf("beta was not backed up: %s", data)
	}
	if !strings.Contains(string(data), "aiploy-kind:production") {
		t.Errorf("production was not backed up: %s", data)
	}
}

// The cleanup sweep never destroys production: production has no TTL.
func TestCleanupOnceNeverDestroysProduction(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "production", envStateReady)
	env.LastActivityAt = "2020-01-01T00:00:00Z"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	setupBackupStubs(t, backupSnapshotsFixture()) // stub docker: no real prune calls

	f.mgr.CleanupOnce()

	stored, ok := f.st.EnvironmentByKind("shop", "production")
	if !ok {
		t.Fatal("production was destroyed by the cleanup")
	}
	if stored.DestroyedAt != "" || stored.State != envStateReady {
		t.Errorf("production was touched by the cleanup: state=%q destroyed_at=%q", stored.State, stored.DestroyedAt)
	}
}

// gitCheckoutTargets returns the target of every git checkout the runner
// saw (git checkout -f <sha>).
func (f *pipelineFixture) gitCheckoutTargets() []string {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	var out []string
	for _, c := range f.runner.calls {
		if c.name == "git" && len(c.args) >= 3 && c.args[0] == "checkout" && c.args[1] == "-f" {
			out = append(out, c.args[2])
		}
	}
	return out
}

// A promote deployment checks out the stored SHA, not whatever the ref
// points to now: a tag moved between the validation of the promote and the
// checkout must not deploy an unvalidated commit while the pin columns
// describe the validated one. A successful promote also keeps the pin:
// the environment stays at the promoted tag until the next promote.
func TestPromoteDeploysStoredSHAAndKeepsPin(t *testing.T) {
	f := setupPipeline(t)
	env := f.seed("shop", "production", envStateReady)
	stored := "1111111111111111111111111111111111111111"
	// What the promote handler writes before the deployment exists.
	env.DesiredRef = "v1.2.3"
	env.DesiredSHA = stored
	env.PinnedSHA = stored
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	// The ref points somewhere else than the stored SHA (the fake runner
	// would resolve every ref to f.runner.sha).
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: "shop", Env: "production", Ref: "v1.2.3",
		SHA: stored, Source: "promote", State: stateQueued, Phase: stateQueued,
	}
	if err := f.st.CreateDeployment(dep); err != nil {
		t.Fatalf("create deployment: %v", err)
	}

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error %s)", d.State, d.ErrorCode)
	}
	if d.SHA != stored {
		t.Errorf("deployed sha = %q, want the stored %q (the ref must not be re-resolved)", d.SHA, stored)
	}
	targets := f.gitCheckoutTargets()
	if len(targets) == 0 || targets[len(targets)-1] != stored {
		t.Errorf("checkouts = %v, want the stored sha %q", targets, stored)
	}
	e := f.environment("shop", "production")
	if e.PinnedSHA != stored {
		t.Errorf("pinned_sha = %q, want %q (a successful promote keeps the pin)", e.PinnedSHA, stored)
	}
	if e.DesiredRef != "v1.2.3" || e.DesiredSHA != stored {
		t.Errorf("desired = %q/%q, want the promoted tag and its commit", e.DesiredRef, e.DesiredSHA)
	}
	if e.CurrentDeploymentID != dep.ID {
		t.Errorf("current deployment = %q, want %q", e.CurrentDeploymentID, dep.ID)
	}
}
