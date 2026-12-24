package api

// Production as the fourth environment and the project extensions (phase D,
// spec 07 §4.2/§4.3): rights, visibility, releases, promote, rollback,
// PATCH. The local git repositories make the tag resolution hermetic.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// stubDockerVolumes puts a fake docker in PATH: `volume ls -q` answers
// with the given volume names, everything else exits 0. The promote asks
// for the volumes of the environment; in the test environment there is no
// docker, and the check refuses the promote when it cannot be answered.
func stubDockerVolumes(t *testing.T, volumes ...string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "docker")
	content := `#!/bin/sh
case "$1 $2" in
  "volume ls")
    for v in $STUB_DOCKER_VOLUMES; do echo "$v"; done
    ;;
esac
exit 0
`
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatalf("write docker stub: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_DOCKER_VOLUMES", strings.Join(volumes, " "))
}

// callHandler invokes a handler directly with path values and a token in
// the context — for the guards behind the ServeMux precedence, where the
// dedicated routes shadow the generic ones over HTTP.
func callHandler(t *testing.T, e testEnv, h http.HandlerFunc, method, path string, vals map[string]string, tok store.Token, body any) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rdr = bytes.NewReader(data)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	for k, v := range vals {
		req.SetPathValue(k, v)
	}
	req = req.WithContext(reqWithToken(req, tok))
	rec := httptest.NewRecorder()
	h(rec, req)
	var m map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&m)
	return rec.Code, m
}

// initTagRepo builds a local git repository with stable, annotated and
// unstable tags; the map holds the commit of every tag (for the annotated
// tag the commit it points to).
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
	run("", "tag", "v1.0.0")
	run("", "tag", "v1.2.3-rc1")
	run("", "tag", "1.2.3")
	run("", "tag", "vv1")
	commits["c2"] = commit("2023-11-14T11:00:00Z")
	run("2023-11-14T12:00:00Z", "tag", "-a", "-m", "release", "v1.2.3")
	commits["c3"] = commit("2023-11-14T13:00:00Z")
	run("", "tag", "v10")
	run("", "tag", "v1.2.3-beta.1")
	return dir, commits
}

// seedProjectAndProduction creates the project and its production
// environment through the API.
func seedProjectAndProduction(t *testing.T, e testEnv, project, repoURL string) {
	t.Helper()
	if code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": project, "repo_url": repoURL}); code != 201 {
		t.Fatalf("create project code=%d m=%v", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/projects/"+project+"/environments/production", e.oper, map[string]any{}); code != 201 {
		t.Fatalf("create production code=%d m=%v", code, m)
	}
}

// envNames extracts the "env" values of a project JSON's environments.
func envNames(t *testing.T, project map[string]any) map[string]bool {
	t.Helper()
	envs, _ := project["environments"].([]any)
	out := map[string]bool{}
	for _, x := range envs {
		obj, _ := x.(map[string]any)
		k, _ := obj["env"].(string)
		out[k] = true
	}
	return out
}

// waitForTerminal waits until the deployment is in a terminal state (the
// promote starts the pipeline in the background).
func waitForTerminal(t *testing.T, st *store.Store, id string) store.Deployment {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		d, ok := st.DeploymentByID(id)
		if ok {
			switch d.State {
			case "succeeded", "failed", "canceled", "superseded":
				return d
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("deployment %s did not finish", id)
	return store.Deployment{}
}

// hasAudit reports whether an audit row with the action exists.
func hasAudit(t *testing.T, st *store.Store, action string) bool {
	t.Helper()
	rows, err := st.ListAudit(500)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, r := range rows {
		if a, ok := r["action"].(string); ok && a == action {
			return true
		}
	}
	return false
}

// errCode extracts the error code of a response.
func errCode(t *testing.T, m map[string]any) string {
	t.Helper()
	obj, _ := m["error"].(map[string]any)
	if obj == nil {
		return ""
	}
	code, _ := obj["code"].(string)
	return code
}

// Agents have no access to production at all: every route answers 403 and
// production is left out of every list. The operator has full access.
func TestProductionRightsAndVisibility(t *testing.T) {
	e := setup(t)
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/production", e.agent, map[string]any{}); code != 403 {
		t.Fatalf("agent creates production code=%d, want 403", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/production", e.scoped, map[string]any{}); code != 403 {
		t.Fatalf("scoped agent creates production code=%d, want 403", code)
	}
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("create dev code=%d", code)
	}
	// A production deployment the tests can address directly.
	dep := store.Deployment{ID: "dep_prod0001", Project: "shop", Env: "production", Ref: "v1.2.3",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "promote", State: "queued", Phase: "queued"}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}

	// The production URL is the project URL (spec 07 §4.3).
	code, m := e.do(t, "GET", "/v1/projects/shop/environments/production", e.oper, nil)
	if code != 200 {
		t.Fatalf("operator reads production code=%d m=%v", code, m)
	}
	env, _ := m["environment"].(map[string]any)
	if env["url"] != "https://shop.test-03.lan" {
		t.Errorf("production url = %v, want https://shop.test-03.lan", env["url"])
	}

	// Every production route refuses agents and project-scoped agents.
	for _, tok := range []string{e.agent, e.scoped} {
		for _, tc := range []struct {
			method, path string
			body         any
		}{
			{"GET", "/v1/projects/shop/environments/production", nil},
			{"GET", "/v1/projects/shop/environments/production/deployments", nil},
			{"GET", "/v1/deployments/dep_prod0001", nil},
			{"POST", "/v1/deployments/dep_prod0001/cancel", map[string]any{}},
			{"POST", "/v1/projects/shop/environments/production/rollback", map[string]any{}},
			{"DELETE", "/v1/projects/shop/environments/production", nil},
			{"GET", "/v1/projects/shop/environments/production/secrets", nil},
			{"PUT", "/v1/projects/shop/environments/production/secrets", map[string]any{"secrets": map[string]any{"K": "v"}}},
			{"GET", "/v1/projects/shop/environments/production/backups", nil},
			{"POST", "/v1/projects/shop/environments/production/backups", map[string]any{}},
			{"POST", "/v1/projects/shop/environments/production/backups/abc/restore", map[string]any{}},
			{"PATCH", "/v1/projects/shop/environments/production", map[string]any{}},
		} {
			if code, _ := e.do(t, tc.method, tc.path, tok, tc.body); code != 403 {
				t.Errorf("%s %s as agent code=%d, want 403", tc.method, tc.path, code)
			}
		}
	}
	// The operator can cancel a production deployment.
	if code, _ := e.do(t, "POST", "/v1/deployments/dep_prod0001/cancel", e.oper, map[string]any{}); code != 202 {
		t.Errorf("operator cancels production deployment code=%d, want 202", code)
	}

	// production is omitted from the project lists for agents, visible for
	// the operator.
	code, m = e.do(t, "GET", "/v1/projects/shop", e.agent, nil)
	if code != 200 {
		t.Fatalf("agent reads project code=%d", code)
	}
	proj, _ := m["project"].(map[string]any)
	if names := envNames(t, proj); names["production"] {
		t.Errorf("agent sees production in GET /projects/{p}: %v", names)
	}
	if !names2Has(t, proj, "dev") {
		t.Error("agent no longer sees dev in GET /projects/{p}")
	}
	code, m = e.do(t, "GET", "/v1/projects/shop", e.scoped, nil)
	if code != 200 {
		t.Fatalf("scoped agent reads project code=%d", code)
	}
	proj, _ = m["project"].(map[string]any)
	if names := envNames(t, proj); names["production"] {
		t.Errorf("scoped agent sees production in GET /projects/{p}: %v", names)
	}
	code, m = e.do(t, "GET", "/v1/projects", e.agent, nil)
	if code != 200 {
		t.Fatalf("agent lists projects code=%d", code)
	}
	projects, _ := m["projects"].([]any)
	if len(projects) != 1 {
		t.Fatalf("agent sees %d projects, want 1 (the scope hides nothing else)", len(projects))
	}
	proj, _ = projects[0].(map[string]any)
	if names := envNames(t, proj); names["production"] {
		t.Errorf("agent sees production in GET /projects: %v", names)
	}
	code, m = e.do(t, "GET", "/v1/projects/shop", e.oper, nil)
	if code != 200 {
		t.Fatalf("operator reads project code=%d", code)
	}
	proj, _ = m["project"].(map[string]any)
	if !names2Has(t, proj, "production") {
		t.Error("operator does not see production in GET /projects/{p}")
	}
	// /overview stays operator only: agents have no access at all.
	if code, _ := e.do(t, "GET", "/v1/overview", e.agent, nil); code != 403 {
		t.Errorf("agent reads overview code=%d, want 403", code)
	}
	if code, _ := e.do(t, "GET", "/v1/overview", e.oper, nil); code != 200 {
		t.Errorf("operator reads overview code=%d, want 200", code)
	}
}

// names2Has reports whether the project JSON lists an environment kind.
func names2Has(t *testing.T, project map[string]any, kind string) bool {
	t.Helper()
	return envNames(t, project)[kind]
}

// POST deployments and POST reconcile on production: agents (global and
// project-scoped) get 403 — they have no access to production at all and
// must not learn that it exists; the operator gets 409 ref_not_allowed
// with the hint to use promote.
func TestProductionDeployAndReconcileRefused(t *testing.T) {
	e := setup(t)
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")
	for _, path := range []string{
		"/v1/projects/shop/environments/production/deployments",
		"/v1/projects/shop/environments/production/reconcile",
	} {
		for _, tok := range []string{e.agent, e.scoped} {
			code, m := e.do(t, "POST", path, tok, map[string]any{})
			if code != 403 {
				t.Errorf("POST %s as agent code=%d m=%v, want 403", path, code, m)
				continue
			}
			if errCode(t, m) != "forbidden" {
				t.Errorf("error code = %v, want forbidden", errCode(t, m))
			}
		}
		code, m := e.do(t, "POST", path, e.oper, map[string]any{})
		if code != 409 {
			t.Errorf("POST %s as operator code=%d m=%v, want 409", path, code, m)
			continue
		}
		if errCode(t, m) != "ref_not_allowed" {
			t.Errorf("error code = %v, want ref_not_allowed", errCode(t, m))
		}
		obj, _ := m["error"].(map[string]any)
		if hint, _ := obj["hint"].(string); !strings.Contains(hint, "promote") {
			t.Errorf("hint = %q, want a hint to use promote", hint)
		}
	}
}

// A project with a reserved name gets no production environment: its URL
// would be a platform host. The project is inserted directly, the API
// refuses such names at creation already.
func TestProductionReservedName(t *testing.T) {
	e := setup(t)
	if err := e.st.CreateProject(store.Project{Name: "dev", RepoURL: "/tmp/dev", DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	code, m := e.do(t, "POST", "/v1/projects/dev/environments/production", e.oper, map[string]any{})
	if code != 409 {
		t.Fatalf("production on a reserved name code=%d m=%v, want 409", code, m)
	}
	if errCode(t, m) != "reserved_name" {
		t.Errorf("error code = %v, want reserved_name", errCode(t, m))
	}
	if _, ok := e.st.EnvironmentByKind("dev", "production"); ok {
		t.Error("the production environment was created nevertheless")
	}
}

// The promote flow: releases are listed newest first, a promote pins the
// environment to the tag and supersedes older active deployments, a second
// promote of the running tag answers the existing deployment, unknown tags
// and a failing backup are refused.
func TestPromoteLifecycle(t *testing.T) {
	e := setup(t)
	repo, commits := initTagRepo(t)
	seedProjectAndProduction(t, e, "shop", repo)
	// The promote asks for the volumes of the environment and refuses when
	// it cannot answer; the stub docker has none (no backup runs).
	stubDockerVolumes(t)

	// Releases: agents may read them, newest first, stable only.
	code, m := e.do(t, "GET", "/v1/projects/shop/releases", e.agent, nil)
	if code != 200 {
		t.Fatalf("agent lists releases code=%d m=%v", code, m)
	}
	releases, _ := m["releases"].([]any)
	var tags []string
	for _, r := range releases {
		obj, _ := r.(map[string]any)
		tag, _ := obj["tag"].(string)
		tags = append(tags, tag)
	}
	if strings.Join(tags, ",") != "v10,v1.2.3,v1.0.0" {
		t.Fatalf("releases = %v, want v10,v1.2.3,v1.0.0", tags)
	}
	if code, m := e.do(t, "GET", "/v1/projects/shop/releases?limit=1", e.oper, nil); code != 200 {
		t.Fatalf("releases with limit code=%d m=%v", code, m)
	} else if ls, _ := m["releases"].([]any); len(ls) != 1 {
		t.Errorf("limit=1 returned %d releases, want 1", len(ls))
	}
	// limit is capped at 100 and never becomes an error.
	if code, _ := e.do(t, "GET", "/v1/projects/shop/releases?limit=500", e.oper, nil); code != 200 {
		t.Errorf("releases with a huge limit code=%d, want 200", code)
	}
	if code, _ := e.do(t, "GET", "/v1/projects/unknown/releases", e.oper, nil); code != 404 {
		t.Errorf("releases of an unknown project code=%d, want 404", code)
	}

	// The promote is operator only.
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.agent, map[string]any{"tag": "v1.2.3"}); code != 403 {
		t.Fatalf("agent promotes code=%d, want 403", code)
	}
	// An unknown tag is refused.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v9.9.9"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Fatalf("promote of an unknown tag code=%d m=%v, want 400 invalid_request", code, m)
	}

	// The promote pins the environment to the tag.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v1.2.3"})
	if code != 202 {
		t.Fatalf("promote code=%d m=%v, want 202", code, m)
	}
	dep, _ := m["deployment"].(map[string]any)
	depID, _ := dep["id"].(string)
	if dep["source"] != "promote" || dep["ref"] != "v1.2.3" {
		t.Errorf("deployment = %v, want source promote and ref v1.2.3", dep)
	}
	if dep["sha"] != commits["c2"] {
		t.Errorf("sha = %v, want the peeled commit %v of the annotated tag", dep["sha"], commits["c2"])
	}
	env, _ := e.st.EnvironmentByKind("shop", "production")
	if env.DesiredRef != "v1.2.3" || env.DesiredSHA != commits["c2"] || env.PinnedSHA != commits["c2"] {
		t.Errorf("environment = ref %q sha %q pinned %q, want the tag and its commit", env.DesiredRef, env.DesiredSHA, env.PinnedSHA)
	}
	if !hasAudit(t, e.st, "production.promote") {
		t.Error("the promote is not in the audit log")
	}
	// The pipeline runs in the background (and fails on the empty repo —
	// the tags are all this test repository has); wait for it to settle.
	waitForTerminal(t, e.st, depID)

	// An older active deployment is superseded by the next promote.
	old := store.Deployment{ID: "dep_old00001", Project: "shop", Env: "production", Ref: "v1.0.0",
		Source: "promote", State: "queued", Phase: "queued"}
	if err := e.st.CreateDeployment(old); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v1.0.0"})
	if code != 202 {
		t.Fatalf("second promote code=%d m=%v, want 202", code, m)
	}
	dep, _ = m["deployment"].(map[string]any)
	dep2ID, _ := dep["id"].(string)
	if d := deploymentMust(t, e.st, "dep_old00001"); d.State != "superseded" {
		t.Errorf("old deployment state = %q, want superseded", d.State)
	}
	// Wait for the background pipeline of this promote: it must not write
	// the environment behind the next assertions.
	waitForTerminal(t, e.st, dep2ID)

	// Already running at that SHA: 200 with the existing deployment, no
	// new deployment. The current deployment is seeded at the tag SHA.
	env, _ = e.st.EnvironmentByKind("shop", "production")
	cur := store.Deployment{ID: "dep_cur00001", Project: "shop", Env: "production", Ref: "v1.0.0",
		SHA: commits["c1"], Source: "promote", State: "succeeded", FinishedAt: "2026-12-21T00:00:00Z"}
	if err := e.st.CreateDeployment(cur); err != nil {
		t.Fatal(err)
	}
	env.CurrentDeploymentID = cur.ID
	if err := e.st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	before := len(mustDeployments(t, e.st, "shop", "production"))
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v1.0.0"})
	if code != 200 {
		t.Fatalf("promote of the running tag code=%d m=%v, want 200", code, m)
	}
	dep, _ = m["deployment"].(map[string]any)
	if dep["id"] != cur.ID {
		t.Errorf("deployment id = %v, want the existing %v", dep["id"], cur.ID)
	}
	if after := len(mustDeployments(t, e.st, "shop", "production")); after != before {
		t.Errorf("the 200 promote created %d deployment(s), want none", after-before)
	}

	// A failing backup refuses the promote with 409 backup_failed and
	// creates no deployment (the backup is injected).
	oldBackup := backupBeforePromote
	backupBeforePromote = func(s *Server, project string, volumes []string, requested bool) error {
		return errors.New("restic exploded")
	}
	t.Cleanup(func() { backupBeforePromote = oldBackup })
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v10"})
	if code != 409 || errCode(t, m) != "backup_failed" {
		t.Fatalf("promote with a failing backup code=%d m=%v, want 409 backup_failed", code, m)
	}
	if after := len(mustDeployments(t, e.st, "shop", "production")); after != before {
		t.Errorf("the refused promote created %d deployment(s), want none", after-before)
	}
}

// mustDeployments lists the deployments of an environment kind.
func mustDeployments(t *testing.T, st *store.Store, project, kind string) []store.Deployment {
	t.Helper()
	deps, err := st.ListDeployments(project, kind, "", 100)
	if err != nil {
		t.Fatalf("list deployments: %v", err)
	}
	return deps
}

// deploymentMust fails the test when the deployment is missing.
func deploymentMust(t *testing.T, st *store.Store, id string) store.Deployment {
	t.Helper()
	d, ok := st.DeploymentByID(id)
	if !ok {
		t.Fatalf("deployment %s is missing", id)
	}
	return d
}

// The production rollback: operator only, only to a deployment that
// succeeded in this environment, and the environment stays pinned there.
func TestProductionRollbackRules(t *testing.T) {
	e := setup(t)
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")
	a := store.Deployment{ID: "dep_proda001", Project: "shop", Env: "production", Ref: "v1.0.0",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "promote", State: "succeeded", FinishedAt: "2026-12-20T00:00:00Z"}
	b := store.Deployment{ID: "dep_prodb001", Project: "shop", Env: "production", Ref: "v1.2.3",
		SHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Source: "promote", State: "succeeded", FinishedAt: "2026-12-21T00:00:00Z"}
	failed := store.Deployment{ID: "dep_prod5001", Project: "shop", Env: "production", Ref: "v9.9.9",
		SHA: "cccccccccccccccccccccccccccccccccccccccc", Source: "promote", State: "failed", FinishedAt: "2026-12-21T01:00:00Z"}
	for _, d := range []store.Deployment{a, b, failed} {
		if err := e.st.CreateDeployment(d); err != nil {
			t.Fatal(err)
		}
	}
	env, _ := e.st.EnvironmentByKind("shop", "production")
	env.CurrentDeploymentID = b.ID
	env.DesiredRef = "v1.2.3"
	env.DesiredSHA = b.SHA
	env.PinnedSHA = ""
	if err := e.st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}

	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.agent, map[string]any{"to": "previous"}); code != 403 {
		t.Fatalf("agent rolls back production code=%d, want 403", code)
	}
	// previous: the newest succeeded deployment that is not the current one.
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.oper, map[string]any{"to": "previous"})
	if code != 202 {
		t.Fatalf("rollback previous code=%d m=%v, want 202", code, m)
	}
	dep, _ := m["deployment"].(map[string]any)
	depID, _ := dep["id"].(string)
	if dep["sha"] != a.SHA || dep["source"] != "rollback" {
		t.Errorf("rollback = %v, want %v (source rollback)", dep["sha"], a.SHA)
	}
	// Wait for the background pipeline: it must not write the environment
	// behind the next assertions (it fails on the empty repo).
	waitForTerminal(t, e.st, depID)
	env, _ = e.st.EnvironmentByKind("shop", "production")
	if env.PinnedSHA != a.SHA {
		t.Errorf("pinned_sha = %q, want %v (the environment stays there)", env.PinnedSHA, a.SHA)
	}
	if env.DesiredRef != "v1.2.3" {
		t.Errorf("desired_ref = %q, want the last promoted tag v1.2.3", env.DesiredRef)
	}
	// A deployment id must have succeeded in production.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.oper, map[string]any{"to": failed.ID})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("rollback to a failed deployment code=%d m=%v, want 400 invalid_request", code, m)
	}
	// A free SHA that never ran is refused.
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.oper, map[string]any{"to": "ddddddd"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("rollback to a free SHA code=%d m=%v, want 400 invalid_request", code, m)
	}
	// Not a SHA and no deployment id.
	code, _ = e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.oper, map[string]any{"to": "--upload-pack=touch"})
	if code != 400 {
		t.Errorf("injection rollback code=%d, want 400", code)
	}
	// A short prefix of a succeeded SHA is accepted (the deployment wins).
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/production/rollback", e.oper, map[string]any{"to": "bbbbbbb"})
	if code != 202 {
		t.Fatalf("rollback to a SHA prefix code=%d m=%v, want 202", code, m)
	}
	if dep, ok := m["deployment"].(map[string]any); ok {
		if id, _ := dep["id"].(string); id != "" {
			waitForTerminal(t, e.st, id)
		}
	}
	// The environment is pinned at the second target now.
	env, _ = e.st.EnvironmentByKind("shop", "production")
	if env.PinnedSHA != b.SHA {
		t.Errorf("pinned_sha = %q, want %v after the second rollback", env.PinnedSHA, b.SHA)
	}
	// previous with no succeeded deployment besides the current one: a
	// second project with exactly one successful promotion has none.
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "solo", "repo_url": "/tmp/solo"}); code != 201 {
		t.Fatalf("create solo code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/solo/environments/production", e.oper, map[string]any{}); code != 201 {
		t.Fatalf("create solo production code=%d", code)
	}
	only := store.Deployment{ID: "dep_solo0001", Project: "solo", Env: "production", Ref: "v1.0.0",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "promote", State: "succeeded", FinishedAt: "2026-12-21T00:00:00Z"}
	if err := e.st.CreateDeployment(only); err != nil {
		t.Fatal(err)
	}
	soloEnv, _ := e.st.EnvironmentByKind("solo", "production")
	soloEnv.CurrentDeploymentID = only.ID
	if err := e.st.UpdateEnvironment(soloEnv); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "POST", "/v1/projects/solo/environments/production/rollback", e.oper, map[string]any{"to": "previous"})
	if code != 409 || errCode(t, m) != "conflict" {
		t.Errorf("rollback without a previous state code=%d m=%v, want 409 conflict", code, m)
	}
	if !hasAudit(t, e.st, "deployment.rollback") {
		t.Error("the rollback is not in the audit log")
	}
}

// PATCH /v1/projects/{p}: validation as on create, name cannot change, a
// new repo_url puts the project back to pending_key unless a GitHub
// installation covers it.
func TestProjectPatch(t *testing.T) {
	e := setup(t)
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")

	// Permission as on create — with the exception of spec 02: the role
	// "agent (project)" is "like global, but only for one project", so the
	// project agent may PATCH its OWN project (the scoped token of the
	// test is scoped to "shop"). A foreign project stays 403.
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop", e.scoped, map[string]any{"repo_url": "https://x/y.git"}); code != 200 {
		t.Errorf("scoped agent patches its own project code=%d, want 200", code)
	}
	if code, _ := e.do(t, "PATCH", "/v1/projects/other", e.scoped, map[string]any{"repo_url": "https://x/y.git"}); code != 403 {
		t.Errorf("scoped agent patches a foreign project code=%d, want 403", code)
	}
	// Validation as on create.
	code, m := e.do(t, "PATCH", "/v1/projects/shop", e.agent, map[string]any{"repo_url": "-evil"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("patch with a bad repo_url code=%d m=%v, want 400 invalid_request", code, m)
	}
	code, m = e.do(t, "PATCH", "/v1/projects/shop", e.agent, map[string]any{"compose_path": "../escape.yaml"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("patch with a bad compose_path code=%d m=%v, want 400 invalid_request", code, m)
	}
	code, m = e.do(t, "PATCH", "/v1/projects/shop", e.agent, map[string]any{"name": "other"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("patch of the name code=%d m=%v, want 400 invalid_request", code, m)
	}
	// A new repo_url puts the project back to pending_key.
	code, m = e.do(t, "PATCH", "/v1/projects/shop", e.agent, map[string]any{"repo_url": "https://github.com/org/shop.git", "compose_path": "deploy/compose.yaml"})
	if code != 200 {
		t.Fatalf("patch code=%d m=%v, want 200", code, m)
	}
	proj, _ := m["project"].(map[string]any)
	if proj["state"] != "pending_key" {
		t.Errorf("state = %v, want pending_key after a new repo_url", proj["state"])
	}
	if proj["repo_url"] != "https://github.com/org/shop.git" || proj["compose_path"] != "deploy/compose.yaml" {
		t.Errorf("project = %v, want the new repo_url and compose_path", proj)
	}
	if !hasAudit(t, e.st, "project.update") {
		t.Error("the patch is not in the audit log")
	}
	// A GitHub installation covers the repository: no pending_key.
	if err := e.st.SetGitHubInstallation("shop", 42); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpdateProjectState("shop", "active"); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "PATCH", "/v1/projects/shop", e.agent, map[string]any{"repo_url": "git@github.com:org/shop2.git"})
	if code != 200 {
		t.Fatalf("patch with installation code=%d m=%v, want 200", code, m)
	}
	proj, _ = m["project"].(map[string]any)
	if proj["state"] != "active" {
		t.Errorf("state = %v, want active (the installation covers the repo)", proj["state"])
	}
}

// setupWithExposure is setup with another exposure (the access-mode rules
// depend on it).
func setupWithExposure(t *testing.T, exposure string) testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.AllowLocalRepos = true
	cfg.Exposure = exposure
	cfg.CaddyAdminSock = filepath.Join(dir, "caddy.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	startFakeCaddy(t, cfg.CaddyAdminSock)
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mgr := deploy.NewManager(cfg, st)
	srv := NewServer(cfg, st, mgr)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	agent, _, _ := st.NewToken("agent", "agent", "")
	oper, _, _ := st.NewToken("operator", "operator", "")
	scoped, _, _ := st.NewToken("scoped", "agent", "shop")
	return testEnv{srv: ts, agent: agent, oper: oper, scoped: scoped, st: st, api: srv}
}

// PATCH /v1/projects/{p}/environments/{env}: permission, password rules and
// the public access mode.
func TestEnvironmentPatch(t *testing.T) {
	e := setup(t)
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/beta", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("create beta code=%d", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("create dev code=%d", code)
	}

	// beta is operator only, production has no agent access at all.
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop/environments/beta", e.agent, map[string]any{}); code != 403 {
		t.Errorf("agent patches beta code=%d, want 403", code)
	}
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop/environments/production", e.agent, map[string]any{}); code != 403 {
		t.Errorf("agent patches production code=%d, want 403", code)
	}
	// public on a lan instance is refused — even for the operator.
	code, m := e.do(t, "PATCH", "/v1/projects/shop/environments/beta", e.oper, map[string]any{"access_mode": "public"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("public for beta code=%d m=%v, want 400 invalid_request", code, m)
	}
	code, m = e.do(t, "PATCH", "/v1/projects/shop/environments/production", e.oper, map[string]any{"access_mode": "public"})
	if code != 400 || errCode(t, m) != "invalid_request" {
		t.Errorf("public for production on lan code=%d m=%v, want 400 invalid_request", code, m)
	}
	// An agent may patch dev (as on create); an empty password generates
	// one and returns it exactly once.
	code, m = e.do(t, "PATCH", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"access_mode": "token"})
	if code != 200 {
		t.Fatalf("agent patches dev code=%d m=%v, want 200", code, m)
	}
	if pw, ok := m["access_password"].(string); !ok || pw == "" {
		t.Fatalf("no generated password in the answer: %v", m)
	}
	envObj, _ := m["environment"].(map[string]any)
	access, _ := envObj["access"].(map[string]any)
	if access["mode"] != "token" {
		t.Errorf("mode = %v, want token", access["mode"])
	}
	// The password is never returned again.
	code, m = e.do(t, "GET", "/v1/projects/shop/environments/dev", e.agent, nil)
	if code != 200 {
		t.Fatalf("get dev code=%d", code)
	}
	if _, ok := m["access_password"]; ok {
		t.Error("the access_password is returned by GET")
	}
	if raw, err := json.Marshal(m); err == nil && strings.Contains(string(raw), "access_password") {
		t.Errorf("the response contains access_password: %s", raw)
	}
	// A given password is stored, never returned.
	code, m = e.do(t, "PATCH", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"access_password": "s3cret-pw"})
	if code != 200 {
		t.Fatalf("patch with password code=%d m=%v, want 200", code, m)
	}
	if _, ok := m["access_password"]; ok {
		t.Error("a given password was returned")
	}
	env, _ := e.st.EnvironmentByKind("shop", "dev")
	if env.AccessHash == "" {
		t.Error("the password was not stored")
	}
	// Back to lan: the hash goes away.
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"access_mode": "lan"}); code != 200 {
		t.Fatalf("patch back to lan code=%d", code)
	}
	env, _ = e.st.EnvironmentByKind("shop", "dev")
	if env.AccessMode != "lan" || env.AccessHash != "" {
		t.Errorf("mode=%q hash=%q, want lan without hash", env.AccessMode, env.AccessHash)
	}
	if !hasAudit(t, e.st, "env.update") {
		t.Error("the patch is not in the audit log")
	}
	// The operator sets the production access like on create.
	code, _ = e.do(t, "PATCH", "/v1/projects/shop/environments/production", e.oper, map[string]any{"access_mode": "token", "access_password": "prod-secret"})
	if code != 200 {
		t.Fatalf("operator patches production code=%d", code)
	}
	env, _ = e.st.EnvironmentByKind("shop", "production")
	if env.AccessMode != "token" || env.AccessHash == "" {
		t.Errorf("production mode=%q hash=%q, want token with a hash", env.AccessMode, env.AccessHash)
	}
}

// On a public instance public exists only for production: the create and
// the patch of the operator.
func TestPublicAccessModeOnlyForProduction(t *testing.T) {
	e := setupWithExposure(t, "public")
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("create project code=%d", code)
	}
	// production with public: allowed for the operator, unprotected.
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/production", e.oper, map[string]any{"access_mode": "public"})
	if code != 201 {
		t.Fatalf("create production public code=%d m=%v, want 201", code, m)
	}
	envObj, _ := m["environment"].(map[string]any)
	access, _ := envObj["access"].(map[string]any)
	if access["mode"] != "public" {
		t.Errorf("mode = %v, want public", access["mode"])
	}
	if _, ok := m["access_password"]; ok {
		t.Error("a public environment must not have a password")
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/beta", e.oper, map[string]any{"access_mode": "public"}); code != 400 {
		t.Errorf("create beta public code=%d, want 400", code)
	}
	if code, _ := e.do(t, "POST", "/v1/projects/shop/environments/beta", e.oper, map[string]any{}); code != 201 {
		t.Fatalf("create beta code=%d", code)
	}
	code, m = e.do(t, "GET", "/v1/projects/shop/environments/beta", e.oper, nil)
	if code != 200 {
		t.Fatalf("get beta code=%d", code)
	}
	envObj, _ = m["environment"].(map[string]any)
	access, _ = envObj["access"].(map[string]any)
	if access["mode"] != "token" {
		t.Errorf("beta mode = %v, want token (forced on a public instance)", access["mode"])
	}
	// The patch keeps the rule: public only for production.
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop/environments/beta", e.oper, map[string]any{"access_mode": "public"}); code != 400 {
		t.Errorf("patch beta to public code=%d, want 400", code)
	}
	if code, _ := e.do(t, "PATCH", "/v1/projects/shop/environments/production", e.oper, map[string]any{"access_mode": "token"}); code != 200 {
		t.Errorf("patch production to token code=%d, want 200", code)
	}
	if code, m := e.do(t, "PATCH", "/v1/projects/shop/environments/production", e.oper, map[string]any{"access_mode": "public"}); code != 200 {
		t.Errorf("patch production to public code=%d m=%v, want 200", code, m)
	} else {
		envObj, _ := m["environment"].(map[string]any)
		access, _ := envObj["access"].(map[string]any)
		if access["mode"] != "public" {
			t.Errorf("mode = %v, want public", access["mode"])
		}
	}
}

// The pre-promote backup fails closed: an environment whose volumes cannot
// be determined (docker or store hiccup) refuses the promote with 409
// backup_failed instead of silently skipping the mandatory backup.
func TestPromoteVolumeCheckFailsClosed(t *testing.T) {
	e := setup(t)
	repo, _ := initTagRepo(t)
	seedProjectAndProduction(t, e, "shop", repo)
	oldVolumes := productionVolumes
	productionVolumes = func(s *Server, project string) ([]string, error) {
		return nil, errors.New("docker is down")
	}
	t.Cleanup(func() { productionVolumes = oldVolumes })

	before := len(mustDeployments(t, e.st, "shop", "production"))
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/production/promote", e.oper, map[string]any{"tag": "v1.2.3"})
	if code != 409 || errCode(t, m) != "backup_failed" {
		t.Fatalf("promote with a broken volume check code=%d m=%v, want 409 backup_failed", code, m)
	}
	if after := len(mustDeployments(t, e.st, "shop", "production")); after != before {
		t.Errorf("the refused promote created %d deployment(s), want none", after-before)
	}
}

// A failed pin write answers 500 and creates no deployment: the promote
// steps are ordered so a failure before the start cannot leave an orphaned
// queued promote that restart recovery would run.
func TestPromoteEnvWriteFailureCreatesNoDeployment(t *testing.T) {
	e := setup(t)
	repo, commits := initTagRepo(t)
	seedProjectAndProduction(t, e, "shop", repo)
	stubDockerVolumes(t)
	oldWrite := updatePromotedEnv
	updatePromotedEnv = func(s *Server, env store.Environment) error {
		return errors.New("disk on fire")
	}
	t.Cleanup(func() { updatePromotedEnv = oldWrite })
	promote := "/v1/projects/shop/environments/production/promote"

	// The create path (202): the pin write fails, nothing else happens.
	before := len(mustDeployments(t, e.st, "shop", "production"))
	code, m := e.do(t, "POST", promote, e.oper, map[string]any{"tag": "v1.2.3"})
	if code != 500 {
		t.Fatalf("promote with a failing pin write code=%d m=%v, want 500", code, m)
	}
	if after := len(mustDeployments(t, e.st, "shop", "production")); after != before {
		t.Errorf("the failed promote left %d deployment(s) behind, want none", after-before)
	}
	env, _ := e.st.EnvironmentByKind("shop", "production")
	if env.DesiredRef != "" || env.DesiredSHA != "" || env.PinnedSHA != "" {
		t.Errorf("the pin columns were written: ref=%q sha=%q pinned=%q", env.DesiredRef, env.DesiredSHA, env.PinnedSHA)
	}

	// The already-at-SHA path (200) answers 500 as well and creates
	// nothing.
	cur := store.Deployment{ID: "dep_cur00101", Project: "shop", Env: "production", Ref: "v1.0.0",
		SHA: commits["c1"], Source: "promote", State: "succeeded", FinishedAt: "2026-12-21T00:00:00Z"}
	if err := e.st.CreateDeployment(cur); err != nil {
		t.Fatal(err)
	}
	env, _ = e.st.EnvironmentByKind("shop", "production")
	env.CurrentDeploymentID = cur.ID
	if err := e.st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	code, m = e.do(t, "POST", promote, e.oper, map[string]any{"tag": "v1.0.0"})
	if code != 500 {
		t.Fatalf("200 promote with a failing pin write code=%d m=%v, want 500", code, m)
	}
	if after := len(mustDeployments(t, e.st, "shop", "production")); after != before+1 {
		t.Errorf("the failed 200 promote changed the deployments: %d, want %d", after, before+1)
	}
}

// verifyProject answers with the visibility-filtered project: an agent
// verifying its project must not learn the production environment or the
// deployment id of it.
func TestVerifyProjectHidesProduction(t *testing.T) {
	e := setup(t)
	repo, _ := initTagRepo(t)
	if code, m := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": repo}); code != 201 {
		t.Fatalf("create project code=%d m=%v", code, m)
	}
	if code, m := e.do(t, "POST", "/v1/projects/shop/environments/production", e.oper, map[string]any{}); code != 201 {
		t.Fatalf("create production code=%d m=%v", code, m)
	}
	dep := store.Deployment{ID: "dep_prodle01", Project: "shop", Env: "production", Ref: "v1.2.3",
		SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: "promote", State: "succeeded", FinishedAt: "2026-12-21T00:00:00Z"}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	env, _ := e.st.EnvironmentByKind("shop", "production")
	env.CurrentDeploymentID = dep.ID
	if err := e.st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}

	code, m := e.do(t, "POST", "/v1/projects/shop/verify", e.agent, nil)
	if code != 200 {
		t.Fatalf("agent verifies code=%d m=%v, want 200 (the repo is readable)", code, m)
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "production") || strings.Contains(string(raw), dep.ID) {
		t.Errorf("the verify answer leaks production to the agent: %s", raw)
	}
	// The operator sees everything as before.
	code, m = e.do(t, "POST", "/v1/projects/shop/verify", e.oper, nil)
	if code != 200 {
		t.Fatalf("operator verifies code=%d m=%v, want 200", code, m)
	}
	if raw, _ := json.Marshal(m); !strings.Contains(string(raw), "production") {
		t.Error("the operator no longer sees production in the verify answer")
	}
}

// The generic handlers keep their production guards even though the
// dedicated routes shadow them over HTTP: a future route refactor must not
// reopen them. The handlers are invoked directly here.
func TestProductionGenericHandlerGuards(t *testing.T) {
	e := setup(t)
	seedProjectAndProduction(t, e, "shop", "/tmp/shop")
	agent := store.Token{ID: "tok_agent1", Role: "agent"}
	oper := store.Token{ID: "tok_oper01", Role: "operator"}

	// The generic rollback refuses production for everyone.
	code, m := callHandler(t, e, e.api.rollback, "POST",
		"/v1/projects/shop/environments/production/rollback",
		map[string]string{"p": "shop", "env": "production"}, agent, map[string]any{"to": "previous"})
	if code != 403 || errCode(t, m) != "forbidden" {
		t.Errorf("generic rollback as agent code=%d m=%v, want 403 forbidden", code, m)
	}
	code, m = callHandler(t, e, e.api.rollback, "POST",
		"/v1/projects/shop/environments/production/rollback",
		map[string]string{"p": "shop", "env": "production"}, oper, map[string]any{"to": "previous"})
	if code != 409 || errCode(t, m) != "ref_not_allowed" {
		t.Errorf("generic rollback as operator code=%d m=%v, want 409 ref_not_allowed", code, m)
	}
	if obj, _ := m["error"].(map[string]any); obj != nil {
		if hint, _ := obj["hint"].(string); !strings.Contains(hint, "production/rollback") {
			t.Errorf("hint = %q, want a hint to the production route", hint)
		}
	}

	// The generic createEnv refuses production for everyone.
	code, m = callHandler(t, e, e.api.createEnv, "POST",
		"/v1/projects/shop/environments/production",
		map[string]string{"p": "shop", "env": "production"}, agent, map[string]any{})
	if code != 403 || errCode(t, m) != "forbidden" {
		t.Errorf("generic createEnv as agent code=%d m=%v, want 403 forbidden", code, m)
	}
	code, m = callHandler(t, e, e.api.createEnv, "POST",
		"/v1/projects/shop/environments/production",
		map[string]string{"p": "shop", "env": "production"}, oper, map[string]any{})
	if code != 409 || errCode(t, m) != "ref_not_allowed" {
		t.Errorf("generic createEnv as operator code=%d m=%v, want 409 ref_not_allowed", code, m)
	}
	if obj, _ := m["error"].(map[string]any); obj != nil {
		if hint, _ := obj["hint"].(string); !strings.Contains(hint, "environments/production") {
			t.Errorf("hint = %q, want a hint to the dedicated production route", hint)
		}
	}
}
