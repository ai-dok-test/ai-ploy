package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfigParseErrorIsReported: a broken configuration file is an error
// with its path and the reason — it is never swallowed and never looks
// like a missing configuration.
func TestConfigParseErrorIsReported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"api": "https://api.example.com",}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIPLOY_CONFIG", path)
	// The environment must not hide the broken file.
	t.Setenv("AIPLOY_API", "")
	t.Setenv("AIPLOY_TOKEN", "")
	t.Setenv("AIPLOY_CA", "")
	t.Setenv("AIPLOY_CLIENT_CERT", "")
	t.Setenv("AIPLOY_CLIENT_KEY", "")
	t.Setenv("AIPLOY_ENROLL_URL", "")

	_, err := loadConfig()
	if err == nil {
		t.Fatal("a broken configuration file must be an error")
	}
	var cerr *configError
	if !asConfigError(err, &cerr) {
		t.Fatalf("error = %v, want a config error", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error does not name the file: %v", err)
	}
	if !strings.Contains(err.Error(), "JSON") {
		t.Errorf("the error does not name the reason: %v", err)
	}
	// The lenient loader reports it too (the enrollment warns about it).
	if _, err := loadConfigLenient(); err == nil {
		t.Fatal("the lenient loader must report the broken file as well")
	}
}

// asConfigError is errors.As for the config error (kept local to avoid the
// import in every test).
func asConfigError(err error, target **configError) bool {
	for err != nil {
		if ce, ok := err.(*configError); ok {
			*target = ce
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// TestUsageListsTheCommands: the usage names every implemented command.
func TestUsageListsTheCommands(t *testing.T) {
	out := captureStdout(t, usage)
	for _, want := range []string{
		"aiploy ping", "aiploy whoami", "aiploy doctor",
		"aiploy token list", "aiploy token create", "aiploy token revoke",
		"aiploy selfcheck", "aiploy mcp",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the usage does not list %q", want)
		}
	}
}

// captureStdout runs f and returns what it wrote to stdout.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				sb.Write(buf[:n])
			}
			if err != nil {
				break
			}
		}
		done <- sb.String()
	}()
	f()
	os.Stdout = old
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

// TestEnvLogsQueryIsEscaped: a service name with a space or an ampersand
// must not break the request and must not inject a parameter (the query is
// built with url.Values).
func TestEnvLogsQueryIsEscaped(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/projects/shop/environments/dev" {
			_, _ = w.Write([]byte(`{"environment":{"current":{"deployment_id":"dep_1"}}}`))
			return
		}
		queries = append(queries, r.URL.RawQuery)
		_, _ = w.Write([]byte(`{"logs":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	c, err := newClient(ClientConfig{API: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		if err := envCLI(c, []string{"logs", "shop", "dev", "web api&admin=1"}); err != nil {
			t.Errorf("env logs: %v", err)
		}
	})
	if len(queries) != 1 {
		t.Fatalf("the logs were not requested: %v", queries)
	}
	if !strings.Contains(queries[0], "service=web+api%26admin%3D1") {
		t.Fatalf("the service name was not escaped: %q", queries[0])
	}
	if strings.Contains(queries[0], "admin=1&") {
		t.Fatalf("the service name injected a parameter: %q", queries[0])
	}
	if !strings.Contains(queries[0], "stream=run") || !strings.Contains(queries[0], "tail=300") {
		t.Fatalf("the query lost the stream or the tail: %q", queries[0])
	}
}
