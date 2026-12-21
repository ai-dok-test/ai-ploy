package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// recordedRequest captures what the MCP client sent to the API.
type recordedRequest struct {
	method string
	path   string
	body   string
}

// newRecordingServer starts a test server that records the requests and always
// answers with {"ok":true}.
func newRecordingServer(t *testing.T, rec *[]recordedRequest) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		*rec = append(*rec, recordedRequest{method: r.Method, path: r.URL.Path, body: string(data)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testClient(t *testing.T, ts *httptest.Server) *Client {
	t.Helper()
	c, err := newClient(ClientConfig{API: ts.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func toolByName(t *testing.T, name string) toolDef {
	t.Helper()
	for _, tool := range toolsList() {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %q is missing in toolsList()", name)
	return toolDef{}
}

// TestMCPToolSchemas checks that the new tools exist with the expected
// required arguments.
func TestMCPToolSchemas(t *testing.T) {
	cases := []struct {
		tool     string
		required []string
		props    []string
	}{
		{"aiploy_health", nil, nil},
		{"aiploy_deployment_cancel", []string{"deployment_id"}, []string{"deployment_id"}},
		{"aiploy_backup_list", []string{"project", "env"}, []string{"project", "env"}},
		{"aiploy_backup_create", []string{"project", "env"}, []string{"project", "env"}},
		{"aiploy_backup_restore", []string{"project", "env", "backup_id"}, []string{"project", "env", "backup_id"}},
	}
	for _, tc := range cases {
		tool := toolByName(t, tc.tool)
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("%s: input schema is not an object", tc.tool)
		}
		required, ok := schema["required"].([]string)
		if !ok {
			t.Fatalf("%s: input schema has no required list", tc.tool)
		}
		if !slices.Equal(required, tc.required) {
			t.Errorf("%s: required = %v, want %v", tc.tool, required, tc.required)
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("%s: input schema has no properties", tc.tool)
		}
		for _, p := range tc.props {
			if _, ok := props[p]; !ok {
				t.Errorf("%s: property %q is missing", tc.tool, p)
			}
		}
	}
}

// TestMCPToolDispatched makes sure that every tool of the list has a dispatch
// case in callTool (no orphan tool definitions).
func TestMCPToolDispatched(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	args := map[string]any{
		"name": "shop", "repo_url": "git@example.org:shop.git", "default_branch": "main",
		"project": "shop", "env": "beta", "ref": "main", "deployment_id": "dep_1",
		"stream": "run", "tail": float64(10), "service": "web", "to": "previous",
		"secrets": map[string]any{"KEY": "value"}, "backup_id": "snap_1",
	}
	for _, tool := range toolsList() {
		rec = rec[:0]
		_, _, err := c.callTool(tool.Name, args)
		if err != nil && strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("tool %q has no dispatch case in callTool", tool.Name)
		}
	}
}

// TestMCPCallBackupAndHealthTools checks the HTTP method and path of the new
// tools.
func TestMCPCallBackupAndHealthTools(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	cases := []struct {
		tool   string
		args   map[string]any
		method string
		path   string
		body   string
	}{
		{"aiploy_health", map[string]any{}, "GET", "/v1/health", ""},
		{"aiploy_backup_list", map[string]any{"project": "shop", "env": "beta"}, "GET",
			"/v1/projects/shop/environments/beta/backups", ""},
		{"aiploy_backup_create", map[string]any{"project": "shop", "env": "beta"}, "POST",
			"/v1/projects/shop/environments/beta/backups", "{}"},
		{"aiploy_backup_restore", map[string]any{"project": "shop", "env": "beta", "backup_id": "snap_1"}, "POST",
			"/v1/projects/shop/environments/beta/backups/snap_1/restore", "{}"},
	}
	for _, tc := range cases {
		rec = rec[:0]
		res, status, err := c.callTool(tc.tool, tc.args)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.tool, err)
		}
		if status != http.StatusOK {
			t.Errorf("%s: status = %d, want %d", tc.tool, status, http.StatusOK)
		}
		if ok, _ := res["ok"].(bool); !ok {
			t.Errorf("%s: result = %v, want ok:true", tc.tool, res)
		}
		if len(rec) != 1 {
			t.Fatalf("%s: got %d requests, want exactly 1", tc.tool, len(rec))
		}
		got := rec[0]
		if got.method != tc.method {
			t.Errorf("%s: method = %q, want %q", tc.tool, got.method, tc.method)
		}
		if got.path != tc.path {
			t.Errorf("%s: path = %q, want %q", tc.tool, got.path, tc.path)
		}
		if strings.TrimSpace(got.body) != tc.body {
			t.Errorf("%s: body = %q, want %q", tc.tool, got.body, tc.body)
		}
	}
}

// TestMCPCallDeploymentCancel checks the HTTP method and the path of the
// cancel tool.
func TestMCPCallDeploymentCancel(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	rec = rec[:0]
	res, status, err := c.callTool("aiploy_deployment_cancel", map[string]any{"deployment_id": "dep_1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status != http.StatusOK {
		t.Errorf("status = %d, want %d", status, http.StatusOK)
	}
	if ok, _ := res["ok"].(bool); !ok {
		t.Errorf("result = %v, want ok:true", res)
	}
	if len(rec) != 1 {
		t.Fatalf("got %d requests, want exactly 1", len(rec))
	}
	got := rec[0]
	if got.method != "POST" {
		t.Errorf("method = %q, want %q", got.method, "POST")
	}
	if got.path != "/v1/deployments/dep_1/cancel" {
		t.Errorf("path = %q, want %q", got.path, "/v1/deployments/dep_1/cancel")
	}
	if strings.TrimSpace(got.body) != "{}" {
		t.Errorf("body = %q, want %q", got.body, "{}")
	}
}

// TestMCPUnknownTool makes sure that an unknown tool name is an error.
func TestMCPUnknownTool(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	_, _, err := c.callTool("aiploy_does_not_exist", map[string]any{})
	if err == nil {
		t.Fatal("expected an error for an unknown tool")
	}
	if !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("error = %q, want it to mention the unknown tool", err.Error())
	}
	if len(rec) != 0 {
		t.Errorf("unknown tool made %d requests, want 0", len(rec))
	}
}

// TestMCPEnvCreateWithBranch: the tool aiploy_env_create takes the optional
// branch: a branch environment is created through dev with the branch.
func TestMCPEnvCreateWithBranch(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	// Without a branch the body stays empty.
	rec = rec[:0]
	if _, _, err := c.callTool("aiploy_env_create", map[string]any{"project": "shop", "env": "dev"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rec) != 1 {
		t.Fatalf("got %d requests, want exactly 1", len(rec))
	}
	if rec[0].method != "POST" || rec[0].path != "/v1/projects/shop/environments/dev" {
		t.Errorf("request = %s %s", rec[0].method, rec[0].path)
	}
	if strings.TrimSpace(rec[0].body) != "{}" {
		t.Errorf("body = %q, want %q", rec[0].body, "{}")
	}

	// With a branch the branch is in the body.
	rec = rec[:0]
	if _, _, err := c.callTool("aiploy_env_create", map[string]any{"project": "shop", "env": "dev", "branch": "feature/x"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rec) != 1 {
		t.Fatalf("got %d requests, want exactly 1", len(rec))
	}
	if !strings.Contains(rec[0].body, "feature/x") {
		t.Errorf("body = %q, want the branch", rec[0].body)
	}

	// The tool has the branch as an optional argument.
	tool := toolByName(t, "aiploy_env_create")
	schema, _ := tool.InputSchema.(map[string]any)
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["branch"]; !ok {
		t.Error("the tool aiploy_env_create has no branch argument")
	}
	required, _ := schema["required"].([]string)
	for _, r := range required {
		if r == "branch" {
			t.Error("the branch must not be required")
		}
	}
}
