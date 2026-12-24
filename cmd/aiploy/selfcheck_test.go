package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// selfcheckFixture is a fake platform for the self-test: it answers the
// checks of the self-test and records the requests.
type selfcheckFixture struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
}

func newSelfcheckFixture(t *testing.T) *selfcheckFixture {
	t.Helper()
	f := &selfcheckFixture{}
	mux := http.NewServeMux()
	record := func(r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, recordedRequest{method: r.Method, path: r.URL.Path})
	}
	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"name": "operator", "role": "operator", "scope_project": ""})
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"ok": true, "checks": map[string]any{"docker": "ok", "caddy": "ok", "disk": "12%"}})
	})
	mux.HandleFunc("GET /v1/projects/{p}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusNotFound)
		writeTestJSON(w, map[string]any{"error": map[string]any{"code": "not_found", "message": "Project not found"}})
	})
	mux.HandleFunc("POST /v1/projects", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusCreated)
		writeTestJSON(w, map[string]any{"project": map[string]any{"name": "aiploy-selfcheck-probe"}})
	})
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"environment": map[string]any{"env": "dev", "url": f.server.URL}})
	})
	mux.HandleFunc("DELETE /v1/projects/{p}/environments/{env}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusCreated)
		writeTestJSON(w, map[string]any{"environment": map[string]any{"env": "dev"}})
	})
	mux.HandleFunc("POST /v1/projects/{p}/environments/{env}/deployments", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusAccepted)
		writeTestJSON(w, map[string]any{"deployment": map[string]any{"id": "dep_1", "state": "queued"}})
	})
	mux.HandleFunc("GET /v1/deployments/{id}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		writeTestJSON(w, map[string]any{"deployment": map[string]any{"id": "dep_1", "state": "succeeded"}})
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// writeTestJSON writes a JSON answer.
func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// paths returns the recorded requests as "METHOD path" strings.
func (f *selfcheckFixture) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for _, r := range f.requests {
		out = append(out, r.method+" "+r.path)
	}
	return out
}

// hasRequest reports whether the fixture saw the given request.
func (f *selfcheckFixture) hasRequest(want string) bool {
	for _, p := range f.paths() {
		if p == want {
			return true
		}
	}
	return false
}

// selfcheckClient builds a client against the fixture (the CA file holds
// the certificate of the test server).
func selfcheckClient(t *testing.T, f *selfcheckFixture, repo string) *Client {
	t.Helper()
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := newClient(ClientConfig{API: f.server.URL, Token: "tok", CAFile: caPath, SelfcheckRepo: repo})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSelfcheckRunsTheWholeCycle: the self-test creates the test project,
// deploys it, checks the URL of the environment against the CA and destroys
// the environment again.
func TestSelfcheckRunsTheWholeCycle(t *testing.T) {
	f := newSelfcheckFixture(t)
	c := selfcheckClient(t, f, "https://git.example.org/aiploy-selfcheck.git")

	out := captureStdout(t, func() {
		if err := selfcheckCLI(c, nil); err != nil {
			t.Errorf("selfcheck: %v", err)
		}
	})
	if !strings.Contains(out, "Selbsttest: OK") {
		t.Errorf("the self-test did not succeed:\n%s", out)
	}
	for _, want := range []string{
		"POST /v1/projects",
		"POST /v1/projects/aiploy-selfcheck-probe/environments/dev",
		"POST /v1/projects/aiploy-selfcheck-probe/environments/dev/deployments",
		"GET /v1/deployments/dep_1",
		"DELETE /v1/projects/aiploy-selfcheck-probe/environments/dev",
	} {
		if !f.hasRequest(want) {
			t.Errorf("the self-test did not send %q\nrequests: %v", want, f.paths())
		}
	}
}

// TestSelfcheckWithoutRepositorySkipsTheDeployment: without a test
// repository the deployment part cannot run — the command says so.
func TestSelfcheckWithoutRepositorySkipsTheDeployment(t *testing.T) {
	f := newSelfcheckFixture(t)
	c := selfcheckClient(t, f, "")

	out := captureStdout(t, func() {
		if err := selfcheckCLI(c, nil); err != nil {
			t.Errorf("selfcheck: %v", err)
		}
	})
	if !strings.Contains(out, "übersprungen") {
		t.Errorf("the skipped deployment is not reported:\n%s", out)
	}
	if !strings.Contains(out, "Selbsttest: OK") {
		t.Errorf("the self-test did not succeed:\n%s", out)
	}
	if f.hasRequest("POST /v1/projects") {
		t.Error("a project was created without a repository")
	}
}

// TestSelfcheckRequireDeploy: --require-deploy turns the skipped deployment
// into an error.
func TestSelfcheckRequireDeploy(t *testing.T) {
	f := newSelfcheckFixture(t)
	c := selfcheckClient(t, f, "")

	var err error
	captureStdout(t, func() {
		err = selfcheckCLI(c, []string{"--require-deploy"})
	})
	if err == nil {
		t.Fatal("the skipped deployment must be an error with --require-deploy")
	}
}

// TestSelfcheckFailingDeploymentIsAnError: a failed deployment is reported
// with the error of the platform.
func TestSelfcheckFailingDeploymentIsAnError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/ping":
			writeTestJSON(w, map[string]any{"ok": true})
		case r.URL.Path == "/v1/whoami":
			writeTestJSON(w, map[string]any{"name": "operator", "role": "operator"})
		case r.URL.Path == "/v1/health":
			writeTestJSON(w, map[string]any{"ok": true, "checks": map[string]any{"docker": "ok"}})
		case r.URL.Path == "/v1/projects/aiploy-selfcheck-probe/environments/dev/deployments":
			writeTestJSON(w, map[string]any{"deployment": map[string]any{"id": "dep_1", "state": "queued"}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/aiploy-selfcheck-probe/environments/dev":
			writeTestJSON(w, map[string]any{"environment": map[string]any{"env": "dev"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/aiploy-selfcheck-probe/environments/dev":
			w.WriteHeader(http.StatusNotFound)
			writeTestJSON(w, map[string]any{"error": map[string]any{"code": "not_found", "message": "not found"}})
		case r.URL.Path == "/v1/deployments/dep_1":
			writeTestJSON(w, map[string]any{"deployment": map[string]any{
				"id": "dep_1", "state": "failed",
				"error": map[string]any{"code": "build_failed", "message": "the build failed", "details": map[string]any{"log": "boom"}},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects":
			writeTestJSON(w, map[string]any{"project": map[string]any{"name": "aiploy-selfcheck-probe"}})
		default:
			w.WriteHeader(http.StatusNotFound)
			writeTestJSON(w, map[string]any{"error": map[string]any{"code": "not_found", "message": "not found"}})
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := newClient(ClientConfig{API: srv.URL, Token: "tok", CAFile: caPath, SelfcheckRepo: "https://git.example.org/x.git"})
	if err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() {
		runErr = selfcheckCLI(c, nil)
	})
	if runErr == nil {
		t.Fatalf("a failed deployment must be an error:\n%s", out)
	}
	if !strings.Contains(out, "build_failed") {
		t.Errorf("the error of the platform is missing:\n%s", out)
	}
}
