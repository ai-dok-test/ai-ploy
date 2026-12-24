package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mcpCall runs one tools/call through the server and returns the result.
func mcpCall(t *testing.T, c *Client, name string, args map[string]any) map[string]any {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	}
	line, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if _, err := serveMCP(c, strings.NewReader(string(line)+"\n"), &out); err != nil {
		t.Fatalf("serveMCP: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &resp); err != nil {
		t.Fatalf("the answer is no JSON: %v (%q)", err, out.String())
	}
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("the answer has no result: %v", resp)
	}
	return result
}

// mcpContent returns the texts of the content array.
func mcpContent(result map[string]any) []string {
	out := []string{}
	content, _ := result["content"].([]any)
	for _, item := range content {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, ok := m["text"].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// TestMCPToolErrorKeepsDetails: an error of the platform keeps its details
// — the agent must know what to do without a second call (spec 02).
func TestMCPToolErrorKeepsDetails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":{"code":"policy_violation","message":"the compose file violates the policy","hint":"remove the privileged service","details":{"violations":[{"service":"db","rule":"no_privileged"}]}}}`))
	}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv)

	result := mcpCall(t, c, "aiploy_project_create", map[string]any{"name": "shop", "repo_url": "git@example.org:shop.git"})
	if isErr, _ := result["isError"].(bool); !isErr {
		t.Fatalf("the result is not an error: %v", result)
	}
	texts := mcpContent(result)
	if len(texts) < 2 {
		t.Fatalf("the error has no structured content: %v", texts)
	}
	// The readable message is there.
	if !strings.Contains(texts[0], "policy_violation") {
		t.Errorf("the readable message is missing: %q", texts[0])
	}
	// The details survived.
	joined := strings.Join(texts, "\n")
	for _, want := range []string{"policy_violation", "the compose file violates the policy", "remove the privileged service", "violations", "no_privileged"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the error object lost %q: %q", want, joined)
		}
	}
	// The structured part is a JSON object with the members of the error.
	var obj map[string]any
	if err := json.Unmarshal([]byte(texts[1]), &obj); err != nil {
		t.Fatalf("the structured content is no JSON object: %v", err)
	}
	if obj["code"] != "policy_violation" {
		t.Errorf("the structured content has no code: %v", obj)
	}
	if _, ok := obj["details"].(map[string]any); !ok {
		t.Errorf("the structured content has no details: %v", obj)
	}
}

// TestMCPEnvLogsStreamIsRequired: the stream is required (spec 02) and only
// build or run are valid.
func TestMCPEnvLogsStreamIsRequired(t *testing.T) {
	tool := toolByName(t, "aiploy_env_logs")
	schema, _ := tool.InputSchema.(map[string]any)
	required, _ := schema["required"].([]string)
	found := false
	for _, r := range required {
		if r == "stream" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the stream is not required: %v", required)
	}

	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	// Without a stream the call is an error — and no request is made.
	rec = rec[:0]
	if _, _, err := c.callTool("aiploy_env_logs", map[string]any{"project": "shop", "env": "dev"}); err == nil {
		t.Error("a call without a stream must be an error")
	} else if !strings.Contains(err.Error(), "stream") {
		t.Errorf("the error does not mention the stream: %v", err)
	}
	if len(rec) != 0 {
		t.Errorf("the invalid call made %d requests, want 0", len(rec))
	}
	// An unknown stream is an error too.
	rec = rec[:0]
	if _, _, err := c.callTool("aiploy_env_logs", map[string]any{"project": "shop", "env": "dev", "stream": "logs"}); err == nil {
		t.Error("an unknown stream must be an error")
	} else if !strings.Contains(err.Error(), "logs") {
		t.Errorf("the error does not name the value: %v", err)
	}
	if len(rec) != 0 {
		t.Errorf("the invalid call made %d requests, want 0", len(rec))
	}
}

// TestMCPEnvLogsQueryIsEscaped: a service name with a space or an
// ampersand cannot break the request and cannot inject a parameter.
func TestMCPEnvLogsQueryIsEscaped(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/projects/shop/environments/dev" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"environment":{"current":{"deployment_id":"dep_1"}}}`))
			return
		}
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"logs":"ok"}`))
	}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv)

	_, _, err := c.callTool("aiploy_env_logs", map[string]any{
		"project": "shop", "env": "dev", "stream": "run", "service": "web api&admin=1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotQuery, "service=web+api%26admin%3D1") {
		t.Fatalf("the service name was not escaped: %q", gotQuery)
	}
	if strings.Contains(gotQuery, "admin=1&") {
		t.Fatalf("the service name injected a parameter: %q", gotQuery)
	}
}

// failingReader fails after the first read — the scanner must report it.
type failingReader struct{ done bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.done {
		return 0, errors.New("the input broke")
	}
	f.done = true
	return 0, errors.New("the input broke")
}

// TestMCPServeReportsScannerError: an input that cannot be read is an error
// — the server must not end silently with the exit code 0.
func TestMCPServeReportsScannerError(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	var out strings.Builder
	_, err := serveMCP(c, &failingReader{}, &out)
	if err == nil {
		t.Fatal("the broken input must be an error")
	}
	if !strings.Contains(err.Error(), "the input broke") {
		t.Errorf("the error does not name the reason: %v", err)
	}
}
