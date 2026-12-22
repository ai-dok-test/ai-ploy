package api

// Tests of the log feature (phase D, spec 07 §4.4): masking with a marker
// as in SEC-08, the line and size caps, the exact journalctl arguments and
// the audited downloads. Everything runs hermetic: the compose log source
// and the journal runner of internal/deploy are replaced for the duration
// of every test.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// Unique secret markers (SEC-08): the values must never appear in any log
// response, file name or audit row.
const (
	logTestMarker1 = "sec8-environment-marker-3f19c2"
	logTestMarker2 = "sec8-second-marker-b7d4e8"
)

// logTestRaw performs a request and returns status, headers and body
// (downloads are text, the JSON helper of api_test.go cannot carry them).
func logTestRaw(t *testing.T, e testEnv, method, rawURL, token string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+rawURL, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// logTestSeedEnv creates a project with one default environment and sets a
// secret with the given marker value on it.
func logTestSeedEnv(t *testing.T, e testEnv, project, marker string) store.Environment {
	t.Helper()
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": project, "repo_url": "/tmp/" + project}); code != 201 {
		t.Fatalf("create project %s code=%d", project, code)
	}
	if code, m := e.do(t, "POST", "/v1/projects/"+project+"/environments/dev", e.agent, map[string]any{}); code != 201 {
		t.Fatalf("create env code=%d m=%v", code, m)
	}
	if code, _ := e.do(t, "PUT", "/v1/projects/"+project+"/environments/dev/secrets", e.agent,
		map[string]any{"secrets": map[string]any{"API_KEY": marker}}); code != 200 {
		t.Fatalf("set secret code=%d", code)
	}
	env, ok := e.st.EnvironmentByKind(project, "dev")
	if !ok {
		t.Fatal("environment not found after creation")
	}
	return env
}

// logTestEnvLogs returns the JSON answer of the environment logs endpoint.
func logTestEnvLogs(t *testing.T, e testEnv, token, query string) (int, map[string]any) {
	t.Helper()
	code, _, body := logTestRaw(t, e, "GET", "/v1/projects/shop/environments/dev/logs"+query, token)
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	return code, m
}

// TestEnvLogsMaskedDownloadAudited: the environment logs mask the values of
// the environment's secrets (SEC-08), the download carries the exact file
// name and is audited, and no marker appears anywhere.
func TestEnvLogsMaskedDownloadAudited(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)

	old := deploy.EnvLogText
	deploy.EnvLogText = func(m *deploy.Manager, project, envKind, branch, service string, tail int) (string, error) {
		return "up: starting web\nerr: connect " + logTestMarker1 + " refused\nfinal line\n", nil
	}
	t.Cleanup(func() { deploy.EnvLogText = old })

	code, m := logTestEnvLogs(t, e, e.oper, "")
	if code != 200 {
		t.Fatalf("env logs code=%d m=%v", code, m)
	}
	logs, _ := m["logs"].(string)
	if strings.Contains(logs, logTestMarker1) {
		t.Error("the secret value appears in the environment logs")
	}
	if !strings.Contains(logs, "***") {
		t.Errorf("the secret is not masked: %q", logs)
	}
	if m["source"] != "shop/dev" {
		t.Errorf("source = %v, want shop/dev", m["source"])
	}
	if int(m["tail"].(float64)) != 500 {
		t.Errorf("tail = %v, want the default 500", m["tail"])
	}
	if m["truncated"] != false {
		t.Errorf("truncated = %v, want false", m["truncated"])
	}

	// The download carries the exact headers and is audited.
	code, hdr, body := logTestRaw(t, e, "GET", "/v1/projects/shop/environments/dev/logs?download=1", e.oper)
	if code != 200 {
		t.Fatalf("download code=%d", code)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	cd := hdr.Get("Content-Disposition")
	if !regexpLogDisposition("shop-dev-logs", ".txt").MatchString(cd) {
		t.Errorf("Content-Disposition = %q, want attachment with shop-dev-logs-<timestamp>.txt", cd)
	}
	if strings.Contains(cd, logTestMarker1) {
		t.Error("the secret value appears in the file name")
	}
	if strings.Contains(body, logTestMarker1) {
		t.Error("the secret value appears in the downloaded file")
	}
	if !strings.Contains(body, "***") {
		t.Errorf("the downloaded file is not masked: %q", body)
	}
	// The download is audited as log.export with the source as resource,
	// and no audit row carries the secret value.
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "log.export" && entry["resource"] == "shop/dev" && entry["status"] == 200 {
			found = true
		}
		if strings.Contains(fmt.Sprint(entry["resource"]), logTestMarker1) {
			t.Error("the secret value appears in an audit row")
		}
	}
	if !found {
		t.Error("the download is not audited as log.export shop/dev 200")
	}
}

// TestEnvLogsTailCapsAndScope: the tail parameter caps the output (newest
// lines win, truncated reports the cut) and is clamped to 5000; the
// permission is the one of the deployment logs.
func TestEnvLogsTailCapsAndScope(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)

	old := deploy.EnvLogText
	deploy.EnvLogText = func(m *deploy.Manager, project, envKind, branch, service string, tail int) (string, error) {
		var b strings.Builder
		for i := 1; i <= 6; i++ {
			fmt.Fprintf(&b, "line-%d\n", i)
		}
		return b.String(), nil
	}
	t.Cleanup(func() { deploy.EnvLogText = old })

	// tail=2 keeps the newest two lines and reports the cut.
	code, m := logTestEnvLogs(t, e, e.oper, "?tail=2")
	if code != 200 {
		t.Fatalf("tail=2 code=%d", code)
	}
	logs := m["logs"].(string)
	if strings.Contains(logs, "line-4") || !strings.Contains(logs, "line-6") {
		t.Errorf("logs = %q, want the newest two lines", logs)
	}
	if m["truncated"] != true {
		t.Errorf("truncated = %v, want true (the line cap cut the output)", m["truncated"])
	}
	// A tail beyond the maximum is clamped, not passed through.
	code, m = logTestEnvLogs(t, e, e.oper, "?tail=99999")
	if code != 200 || int(m["tail"].(float64)) != 5000 {
		t.Fatalf("tail clamp: code=%d tail=%v, want 200/5000", code, m["tail"])
	}

	// A project-scoped agent of the project may read the logs, a scoped
	// agent of another project may not (404, like the deployment logs).
	scoped, _, _ := e.st.NewToken("shopagent", "agent", "shop")
	if code, m := logTestEnvLogs(t, e, scoped, ""); code != 200 {
		t.Fatalf("scoped agent code=%d m=%v", code, m)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "blog", "repo_url": "/tmp/blog"}); code != 201 {
		t.Fatal("create blog project failed")
	}
	foreign, _, _ := e.st.NewToken("blogagent", "agent", "blog")
	if code, _ := logTestEnvLogs(t, e, foreign, ""); code != 404 {
		t.Fatalf("foreign scoped agent code=%d, want 404", code)
	}
}

// TestDeploymentLogsTruncatedMaskedDownload: the deployment logs keep their
// response fields, gain truncated, mask the environment's secrets and
// download as build or runtime log with the exact file names.
func TestDeploymentLogsTruncatedMaskedDownload(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)

	// A build log of ten lines, the secret value is on line 8.
	buildLog := filepath.Join(t.TempDir(), "build.log")
	var b strings.Builder
	for i := 1; i <= 10; i++ {
		if i == 8 {
			b.WriteString("step: push with " + logTestMarker1 + "\n")
		} else {
			fmt.Fprintf(&b, "step %d done\n", i)
		}
	}
	if err := os.WriteFile(buildLog, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := store.Deployment{ID: "dep_log0001", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "succeeded", BuildLogPath: buildLog}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}

	code, hdr, body := logTestRaw(t, e, "GET", "/v1/deployments/dep_log0001/logs?stream=build&tail=3", e.oper)
	if code != 200 {
		t.Fatalf("deployment build logs code=%d body=%s", code, body)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode response: %v %s", err, body)
	}
	// The existing fields stay.
	if resp["deployment_id"] != "dep_log0001" || resp["stream"] != "build" {
		t.Errorf("response fields changed: %v", resp)
	}
	logs := resp["logs"].(string)
	if !strings.Contains(logs, "step 10 done") || strings.Contains(logs, "step 7 done") {
		t.Errorf("logs = %q, want the newest three lines", logs)
	}
	if strings.Contains(logs, logTestMarker1) || !strings.Contains(logs, "***") {
		t.Errorf("the build log is not masked: %q", logs)
	}
	if resp["truncated"] != true {
		t.Errorf("truncated = %v, want true", resp["truncated"])
	}

	// The build download: <project>-<env>-build-<timestamp>.txt.
	code, hdr, body = logTestRaw(t, e, "GET", "/v1/deployments/dep_log0001/logs?stream=build&download=1", e.oper)
	if code != 200 {
		t.Fatalf("build download code=%d", code)
	}
	cd := hdr.Get("Content-Disposition")
	if !regexpLogDisposition("shop-dev-build", ".txt").MatchString(cd) {
		t.Errorf("build Content-Disposition = %q", cd)
	}
	if strings.Contains(cd, logTestMarker1) || strings.Contains(body, logTestMarker1) {
		t.Error("the secret value appears in the build download")
	}

	// The runtime download: <project>-<env>-logs-<timestamp>.txt.
	old := deploy.EnvLogText
	deploy.EnvLogText = func(mgr *deploy.Manager, project, envKind, branch, service string, tail int) (string, error) {
		return "runtime line " + logTestMarker1 + "\n", nil
	}
	t.Cleanup(func() { deploy.EnvLogText = old })
	code, hdr, body = logTestRaw(t, e, "GET", "/v1/deployments/dep_log0001/logs?download=1", e.oper)
	if code != 200 {
		t.Fatalf("runtime download code=%d", code)
	}
	cd = hdr.Get("Content-Disposition")
	if !regexpLogDisposition("shop-dev-logs", ".txt").MatchString(cd) {
		t.Errorf("runtime Content-Disposition = %q", cd)
	}
	if strings.Contains(cd, logTestMarker1) || strings.Contains(body, logTestMarker1) {
		t.Error("the secret value appears in the runtime download")
	}
	if !strings.Contains(body, "***") {
		t.Errorf("the runtime download is not masked: %q", body)
	}
	// Both downloads are audited with the environment as resource.
	entries, _ := e.st.ListAudit(100)
	exports := 0
	for _, entry := range entries {
		if entry["action"] == "log.export" && entry["resource"] == "shop/dev" && entry["status"] == 200 {
			exports++
		}
	}
	if exports != 2 {
		t.Errorf("%d log.export rows, want 2 (build and runtime download)", exports)
	}

	// A scoped agent of another project does not see the deployment.
	foreign, _, _ := e.st.NewToken("blogagent", "agent", "blog")
	if code, _, _ := logTestRaw(t, e, "GET", "/v1/deployments/dep_log0001/logs", foreign); code != 404 {
		t.Errorf("foreign scoped agent code=%d, want 404", code)
	}
}

// regexpLogDisposition builds the pattern of the Content-Disposition value
// of a log download: attachment; filename="<name>-<timestamp><ext>".
func regexpLogDisposition(name, ext string) *regexp.Regexp {
	return regexp.MustCompile(`^attachment; filename="` + regexp.QuoteMeta(name) + `-\d{8}-\d{6}` + regexp.QuoteMeta(ext) + `"$`)
}

// TestPlatformLogsArgumentGuard: the endpoint is operator only, the source
// set and the since value are validated before any command runs, and the
// argument vector the runner receives carries only the validated values.
func TestPlatformLogsArgumentGuard(t *testing.T) {
	e := setup(t)

	var calls [][]string
	var names []string
	old := deploy.JournalRunner
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		names = append(names, name)
		calls = append(calls, append([]string{}, args...))
		return "2026-12-22T12:00:00+01:00 test-03 aiployd[7]: started\n", nil
	}
	t.Cleanup(func() { deploy.JournalRunner = old })

	// An agent gets 403 and no command runs.
	if code, m := e.do(t, "GET", "/v1/platform/logs", e.agent, nil); code != 403 {
		t.Fatalf("agent code=%d m=%v, want 403", code, m)
	}
	if len(calls) != 0 {
		t.Fatalf("the agent request ran %d commands", len(calls))
	}

	// A source outside the fixed set is refused without a command.
	if code, m := e.do(t, "GET", "/v1/platform/logs?source=evil", e.oper, nil); code != 400 {
		t.Fatalf("bad source code=%d m=%v, want 400", code, m)
	}
	if len(calls) != 0 {
		t.Fatalf("the bad source ran %d commands", len(calls))
	}

	// Injection attempts in since are refused without a command.
	bad := url.Values{"since": {"24h; rm -rf /"}}
	if code, _ := e.do(t, "GET", "/v1/platform/logs?"+bad.Encode(), e.oper, nil); code != 400 {
		t.Fatalf("injection since=%q code=%d, want 400", bad.Get("since"), code)
	}
	bad = url.Values{"since": {"2026-01-01T00:00:00Z --output=evil"}}
	if code, _ := e.do(t, "GET", "/v1/platform/logs?"+bad.Encode(), e.oper, nil); code != 400 {
		t.Fatalf("injection since=%q code=%d, want 400", bad.Get("since"), code)
	}
	if len(calls) != 0 {
		t.Fatalf("the injection attempts ran %d commands", len(calls))
	}

	// The defaults: source aiployd, the last 24 hours, 500 lines.
	if code, m := e.do(t, "GET", "/v1/platform/logs", e.oper, nil); code != 200 {
		t.Fatalf("default code=%d m=%v", code, m)
	}
	if len(calls) != 1 {
		t.Fatalf("got %d commands, want exactly 1", len(calls))
	}
	if names[0] != "journalctl" {
		t.Errorf("command = %q, want journalctl", names[0])
	}
	args := calls[0]
	if len(args) != 9 {
		t.Fatalf("args = %v, want 9 elements", args)
	}
	if args[0] != "-u" || args[1] != "aiployd.service" || args[2] != "--since" ||
		args[4] != "-n" || args[5] != "500" || args[6] != "--no-pager" || args[7] != "-o" || args[8] != "short-iso" {
		t.Fatalf("args = %v, want the fixed vector", args)
	}
	start, err := time.Parse(time.RFC3339, args[3])
	if err != nil {
		t.Fatalf("--since value %q is not RFC 3339", args[3])
	}
	if d := time.Since(start); d < 24*time.Hour-time.Minute || d > 24*time.Hour+5*time.Minute {
		t.Errorf("--since = %v, want about now-24h", start)
	}

	// A validated RFC 3339 time passes through unchanged, the tail clamps
	// to 5000 and the source maps to its fixed unit.
	q := url.Values{"source": {"caddy"}, "since": {"2026-01-01T00:00:00Z"}, "tail": {"99999"}}
	if code, _ := e.do(t, "GET", "/v1/platform/logs?"+q.Encode(), e.oper, nil); code != 200 {
		t.Fatalf("explicit query code=%d", code)
	}
	args = calls[1]
	want := []string{"-u", "caddy.service", "--since", "2026-01-01T00:00:00Z", "-n", "5000", "--no-pager", "-o", "short-iso"}
	if !reflect.DeepEqual(args, want) {
		t.Errorf("args = %v, want %v", args, want)
	}

	// A garbage tail falls back to the default of 500.
	if code, _ := e.do(t, "GET", "/v1/platform/logs?tail=abc", e.oper, nil); code != 200 {
		t.Fatalf("tail=abc code=%d", code)
	}
	if got := calls[2][5]; got != "500" {
		t.Errorf("-n = %q, want the default 500", got)
	}

	// The agent is refused on the download as well.
	q = url.Values{"download": {"1"}}
	if code, _, _ := logTestRaw(t, e, "GET", "/v1/platform/logs?"+q.Encode(), e.agent); code != 403 {
		t.Errorf("agent download code=%d, want 403", code)
	}
}

// TestPlatformLogsMaskedCappedDownload: platform logs mask the secret
// values of ALL environments, are capped at 2 MiB and download with the
// exact file name, audited as log.export.
func TestPlatformLogsMaskedCappedDownload(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)
	logTestSeedEnv(t, e, "blog", logTestMarker2)

	old := deploy.JournalRunner
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		// Both markers in one journal: both must be masked.
		return "line " + logTestMarker1 + " from shop\nline " + logTestMarker2 + " from blog\n", nil
	}
	t.Cleanup(func() { deploy.JournalRunner = old })

	code, m := e.do(t, "GET", "/v1/platform/logs", e.oper, nil)
	if code != 200 {
		t.Fatalf("platform logs code=%d m=%v", code, m)
	}
	logs := m["logs"].(string)
	if strings.Contains(logs, logTestMarker1) || strings.Contains(logs, logTestMarker2) {
		t.Error("a secret value of an environment appears in the platform logs")
	}
	if strings.Count(logs, "***") < 2 {
		t.Errorf("the journal is not fully masked: %q", logs)
	}
	if m["source"] != "aiployd" {
		t.Errorf("source = %v, want aiployd", m["source"])
	}

	// The size cap: an output of about 4 MiB is cut to 2 MiB, the newest
	// line stays.
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		var b strings.Builder
		for i := 1; i <= 4000; i++ {
			b.WriteString(strings.Repeat("a", 999) + "\n")
		}
		b.WriteString("journal-last-line\n")
		return b.String(), nil
	}
	code, m = e.do(t, "GET", "/v1/platform/logs?tail=5000", e.oper, nil)
	if code != 200 {
		t.Fatalf("capped call code=%d", code)
	}
	logs = m["logs"].(string)
	if len(logs) > deploy.MaxLogBytes {
		t.Errorf("logs are %d bytes, want at most %d", len(logs), deploy.MaxLogBytes)
	}
	if m["truncated"] != true {
		t.Error("truncated = false, want true")
	}
	if !strings.HasSuffix(logs, "journal-last-line") {
		t.Error("the newest journal line is not kept")
	}

	// The download: aiploy-<source>-<timestamp>.log, audited, no secret in
	// the file name.
	code, hdr, body := logTestRaw(t, e, "GET", "/v1/platform/logs?source=caddy&download=1", e.oper)
	if code != 200 {
		t.Fatalf("download code=%d", code)
	}
	if strings.Contains(body, logTestMarker1) || strings.Contains(body, logTestMarker2) {
		t.Error("a secret value appears in the platform log download")
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	cd := hdr.Get("Content-Disposition")
	if !regexpLogDisposition("aiploy-caddy", ".log").MatchString(cd) {
		t.Errorf("Content-Disposition = %q, want attachment with aiploy-caddy-<timestamp>.log", cd)
	}
	if strings.Contains(cd, logTestMarker1) || strings.Contains(cd, logTestMarker2) {
		t.Error("a secret value appears in the file name")
	}
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "log.export" && entry["resource"] == "caddy" && entry["status"] == 200 {
			found = true
		}
	}
	if !found {
		t.Error("the platform log download is not audited as log.export caddy 200")
	}
}

// TestSecretSplitByCapIsNeverVisible: the byte cap cuts in the middle of a
// line. The handler masks before it caps, so a secret value is never split
// into two visible halves — whatever the cut position is.
func TestSecretSplitByCapIsNeverVisible(t *testing.T) {
	const secret = "geheim-wert-1234567890"
	filler := strings.Repeat(strings.Repeat("x", 524)+"\n", 4000) // 2,100,000 bytes
	check := func(name, raw string) {
		t.Helper()
		out, truncated := deploy.CapLogText(maskSecretValues(raw, []string{secret}), deploy.MaxLogLines, deploy.MaxLogBytes)
		if !truncated {
			t.Fatalf("%s: the fixture must exceed the byte cap", name)
		}
		for _, part := range []string{secret, secret[:10], secret[10:]} {
			if strings.Contains(out, part) {
				t.Fatalf("%s: a part of the secret value is visible: %q", name, part)
			}
		}
		if strings.Contains(out, "***") != strings.Contains(raw, secret) {
			t.Fatalf("%s: the masked value must be visible exactly when the secret line survives the cut", name)
		}
	}
	// The cut falls in the filler before the secret line: it survives masked.
	check("cut before the line", filler+strings.Repeat("y", 500)+"\n"+"A"+secret+"B\n")
	// The cut falls inside the secret line (10 bytes into the value), a
	// 2 MiB line follows: the partial line is dropped, nothing of the value
	// is visible.
	check("cut inside the line", filler+"A"+secret+"B\n"+strings.Repeat("z", 2097139)+"\n")
}

// TestDeploymentLogsProductionForbidden: production logs are operator only,
// also by deployment id (plain, download and build stream). A global agent
// and a project-scoped agent of the same project are refused; the operator
// reads the logs.
func TestDeploymentLogsProductionForbidden(t *testing.T) {
	e := setup(t)
	buildLog := filepath.Join(t.TempDir(), "build.log")
	if err := os.WriteFile(buildLog, []byte("prod build line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := store.Deployment{ID: "dep_prod001", Project: "shop", Env: "production", Ref: "v1.0.0",
		Source: "promote", State: "succeeded", BuildLogPath: buildLog}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	scoped, _, _ := e.st.NewToken("prodscoped", "agent", "shop")
	for _, tok := range []string{e.agent, scoped} {
		for _, q := range []string{"", "?download=1", "?stream=build", "?stream=build&download=1"} {
			code, _, body := logTestRaw(t, e, "GET", "/v1/deployments/dep_prod001/logs"+q, tok)
			if code != 403 {
				t.Errorf("agent query %q: code=%d, want 403", q, code)
			}
			if strings.Contains(body, "prod build line") {
				t.Errorf("agent query %q: the production log text is in the body", q)
			}
		}
	}
	// The operator succeeds.
	code, _, body := logTestRaw(t, e, "GET", "/v1/deployments/dep_prod001/logs?stream=build", e.oper)
	if code != 200 || !strings.Contains(body, "prod build line") {
		t.Errorf("operator code=%d body=%.60s, want 200 with the log text", code, body)
	}
}

// TestLogServiceValidation: the service parameter reaches the docker compose
// argument list — a leading-dash value would be parsed as a compose flag.
// Invalid values answer 400 before the log source runs; a valid one passes.
func TestLogServiceValidation(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)
	calls := 0
	old := deploy.EnvLogText
	deploy.EnvLogText = func(m *deploy.Manager, project, envKind, branch, service string, tail int) (string, error) {
		calls++
		return "canned line\n", nil
	}
	t.Cleanup(func() { deploy.EnvLogText = old })

	for _, svc := range []string{"-f", "--tail=9", "a b", "a;rm"} {
		q := url.Values{"service": {svc}}
		code, m := logTestEnvLogs(t, e, e.oper, "?"+q.Encode())
		if code != 400 {
			t.Errorf("service %q: code=%d m=%v, want 400 invalid_request", svc, code, m)
		}
	}
	if calls != 0 {
		t.Errorf("the invalid service values reached the log source %d times", calls)
	}
	// A valid service passes and reaches the source.
	if code, m := logTestEnvLogs(t, e, e.oper, "?"+url.Values{"service": {"web_1"}}.Encode()); code != 200 {
		t.Fatalf("valid service code=%d m=%v, want 200", code, m)
	}
	if calls != 1 {
		t.Errorf("calls = %d, want exactly 1", calls)
	}
	// The deployment logs endpoint validates the service as well.
	dep := store.Deployment{ID: "dep_svc0001", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "succeeded"}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	before := calls
	if code, _, _ := logTestRaw(t, e, "GET", "/v1/deployments/dep_svc0001/logs?service=--follow", e.oper); code != 400 {
		t.Errorf("deployment service validation code=%d, want 400", code)
	}
	if calls != before {
		t.Errorf("the invalid deployment service reached the log source (%d extra calls)", calls-before)
	}
}

// TestLogMaskingFailsClosed: when the store read for the masking values
// fails, the handlers answer 500 and no log text leaves them — masking
// never fails open.
func TestLogMaskingFailsClosed(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)
	oldSrc := deploy.EnvLogText
	deploy.EnvLogText = func(m *deploy.Manager, project, envKind, branch, service string, tail int) (string, error) {
		return "final line\nsecret " + logTestMarker1 + "\n", nil
	}
	t.Cleanup(func() { deploy.EnvLogText = oldSrc })

	oldVals := envMaskingValues
	envMaskingValues = func(st *store.Store, env store.Environment) ([]string, error) {
		return nil, fmt.Errorf("secrets read failed (test)")
	}
	t.Cleanup(func() { envMaskingValues = oldVals })

	code, _, body := logTestRaw(t, e, "GET", "/v1/projects/shop/environments/dev/logs", e.oper)
	if code != 500 {
		t.Fatalf("env logs code=%d, want 500", code)
	}
	if strings.Contains(body, "final line") || strings.Contains(body, logTestMarker1) {
		t.Error("the log text is in the body although the masking read failed")
	}
	// The download fails closed as well.
	code, _, body = logTestRaw(t, e, "GET", "/v1/projects/shop/environments/dev/logs?download=1", e.oper)
	if code != 500 || strings.Contains(body, "final line") {
		t.Errorf("download code=%d, want 500 without log text", code)
	}
	// A deployment's logs fail closed the same way (the environment exists,
	// so the per-environment read is the one that fails).
	buildLog := filepath.Join(t.TempDir(), "build.log")
	if err := os.WriteFile(buildLog, []byte("build marker "+logTestMarker1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := store.Deployment{ID: "dep_mask001", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "succeeded", BuildLogPath: buildLog}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	code, _, body = logTestRaw(t, e, "GET", "/v1/deployments/dep_mask001/logs?stream=build", e.oper)
	if code != 500 || strings.Contains(body, "build marker") {
		t.Errorf("deployment logs code=%d, want 500 without log text", code)
	}
	// The platform logs fail closed when the all-values read fails.
	envMaskingValues = oldVals
	oldAll := allMaskingValues
	allMaskingValues = func(st *store.Store) ([]string, error) {
		return nil, fmt.Errorf("all secrets read failed (test)")
	}
	t.Cleanup(func() { allMaskingValues = oldAll })
	oldJR := deploy.JournalRunner
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		return "journal line that must not appear\n", nil
	}
	t.Cleanup(func() { deploy.JournalRunner = oldJR })
	code, _, body = logTestRaw(t, e, "GET", "/v1/platform/logs", e.oper)
	if code != 500 {
		t.Fatalf("platform logs code=%d, want 500", code)
	}
	if strings.Contains(body, "journal line") {
		t.Error("the journal text is in the body although the masking read failed")
	}
}

// TestDestroyedEnvironmentSecretsMasked: a deployment of a destroyed
// environment has no environment row anymore — its logs are masked with the
// secret values of ALL environments; the platform journal masks them too.
func TestDestroyedEnvironmentSecretsMasked(t *testing.T) {
	e := setup(t)
	env := logTestSeedEnv(t, e, "shop", logTestMarker1)
	// Destroy the environment: the row leaves the live lists, its secret
	// rows stay in the database.
	env.DestroyedAt = time.Now().UTC().Format(time.RFC3339)
	if err := e.st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.st.EnvironmentByKind("shop", "dev"); ok {
		t.Fatal("the destroyed environment is still in the live list")
	}
	buildLog := filepath.Join(t.TempDir(), "build.log")
	if err := os.WriteFile(buildLog, []byte("step: push "+logTestMarker1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dep := store.Deployment{ID: "dep_dead001", Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: "succeeded", BuildLogPath: buildLog}
	if err := e.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	code, _, body := logTestRaw(t, e, "GET", "/v1/deployments/dep_dead001/logs?stream=build", e.oper)
	if code != 200 {
		t.Fatalf("destroyed env logs code=%d body=%.80s, want 200", code, body)
	}
	if strings.Contains(body, logTestMarker1) {
		t.Error("the secret value of the destroyed environment is not masked")
	}
	if !strings.Contains(body, "***") {
		t.Errorf("the build log is not masked: %.80s", body)
	}
	// The platform journal masks the destroyed environment's secret as well.
	old := deploy.JournalRunner
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		return "journal mentions " + logTestMarker1 + "\n", nil
	}
	t.Cleanup(func() { deploy.JournalRunner = old })
	code, m := e.do(t, "GET", "/v1/platform/logs", e.oper, nil)
	if code != 200 {
		t.Fatalf("platform logs code=%d m=%v", code, m)
	}
	logs := m["logs"].(string)
	if strings.Contains(logs, logTestMarker1) || !strings.Contains(logs, "***") {
		t.Errorf("the platform journal does not mask the destroyed environment's secret: %q", logs)
	}
}

// TestLogSecretCutByCapNeverVisible pins the order of masking and capping
// in the handlers: the byte cap can cut inside a line, and the tail of that
// line becomes the head of the output. The value is masked BEFORE the cut,
// so no part of it can survive; masked after the cut, the partial tail
// would be visible.
func TestLogSecretCutByCapNeverVisible(t *testing.T) {
	e := setup(t)
	const marker = "sec8-cut-marker-value-aa11"
	old := deploy.JournalRunner
	// 2,100,000 bytes of filler, the secret line, then a line that pushes
	// the byte boundary into the middle of the secret line.
	deploy.JournalRunner = func(name string, args ...string) (string, error) {
		var b strings.Builder
		for i := 0; i < 4000; i++ {
			b.WriteString(strings.Repeat("x", 524) + "\n")
		}
		b.WriteString("A" + marker + "B\n")
		b.WriteString(strings.Repeat("z", 2097139) + "\n")
		return b.String(), nil
	}
	t.Cleanup(func() { deploy.JournalRunner = old })

	// A secret of an environment so the masking read has a value to mask.
	logTestSeedEnv(t, e, "shop", marker)

	code, m := e.do(t, "GET", "/v1/platform/logs?tail=5000", e.oper, nil)
	if code != 200 {
		t.Fatalf("platform logs code=%d m=%v", code, m)
	}
	logs := m["logs"].(string)
	if len(logs) > deploy.MaxLogBytes {
		t.Fatalf("logs are %d bytes, want at most %d", len(logs), deploy.MaxLogBytes)
	}
	for _, part := range []string{marker, marker[:10], marker[10:]} {
		if strings.Contains(logs, part) {
			t.Errorf("a part of the secret value survived the cut: %q", part)
		}
	}
}

// TestBuildLogMasksProjectCredentials: the build log is authored by the
// repository's Dockerfile. A build secret or registry password (operator
// only) echoed into it must never reach an agent who downloads the log.
func TestBuildLogMasksProjectCredentials(t *testing.T) {
	env := setup(t)
	if err := env.st.CreateProject(store.Project{Name: "leaky", RepoURL: "/srv/x", DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetBuildSecret("leaky", "DB_PASSWORD", "buildsecret-value-XYZ"); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetRegistryCredential("leaky", "registry.example", "ci", "registrysecret-value-XYZ"); err != nil {
		t.Fatal(err)
	}
	dep := store.Deployment{ID: "dep_build1", Project: "leaky", Env: "dev", Ref: "main", Source: "agent", State: "failed", BuildLogPath: filepath.Join(t.TempDir(), "dep.build.log")}
	if err := os.WriteFile(dep.BuildLogPath, []byte("RUN cat /run/secrets/DB_PASSWORD\nbuildsecret-value-XYZ\nlogin registrysecret-value-XYZ ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.st.CreateDeployment(dep); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/deployments/dep_build1/logs?stream=build&download=1", nil)
	req.Header.Set("Authorization", "Bearer "+env.agent)
	env.srv.Config.Handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("code %d", rec.Code)
	}
	for _, secret := range []string{"buildsecret-value-XYZ", "registrysecret-value-XYZ"} {
		if strings.Contains(body, secret) {
			t.Fatalf("the project credential %q is visible in the build log download", secret)
		}
	}
	for _, want := range []string{"RUN cat /run/secrets/DB_PASSWORD", "login *** ok"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the masked build log lost %q:\n%s", want, body)
		}
	}
}
