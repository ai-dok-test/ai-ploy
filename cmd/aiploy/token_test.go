package main

import (
	"net/http"
	"strings"
	"testing"
)

// TestTokenCommands: the token command uses the API endpoints of the
// platform (POST /v1/tokens, GET /v1/tokens, DELETE /v1/tokens/{id}).
func TestTokenCommands(t *testing.T) {
	var rec []recordedRequest
	ts := newRecordingServer(t, &rec)
	c := testClient(t, ts)

	// list
	rec = rec[:0]
	out := captureStdout(t, func() {
		if err := tokenCLI(c, []string{"list"}); err != nil {
			t.Errorf("token list: %v", err)
		}
	})
	if len(rec) != 1 || rec[0].method != "GET" || rec[0].path != "/v1/tokens" {
		t.Fatalf("token list sent %v", rec)
	}
	if !strings.Contains(out, "ok") {
		t.Errorf("token list printed nothing: %q", out)
	}

	// create
	rec = rec[:0]
	out = captureStdout(t, func() {
		if err := tokenCLI(c, []string{"create", "laptop", "--role", "operator", "--scope-project", "shop"}); err != nil {
			t.Errorf("token create: %v", err)
		}
	})
	if len(rec) != 1 || rec[0].method != "POST" || rec[0].path != "/v1/tokens" {
		t.Fatalf("token create sent %v", rec)
	}
	body := rec[0].body
	for _, want := range []string{`"name":"laptop"`, `"role":"operator"`, `"scope_project":"shop"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the body %q does not contain %q", body, want)
		}
	}
	if !strings.Contains(out, "ok") {
		t.Errorf("token create printed nothing: %q", out)
	}

	// revoke
	rec = rec[:0]
	out = captureStdout(t, func() {
		if err := tokenCLI(c, []string{"revoke", "tok_1"}); err != nil {
			t.Errorf("token revoke: %v", err)
		}
	})
	if len(rec) != 1 || rec[0].method != "DELETE" || rec[0].path != "/v1/tokens/tok_1" {
		t.Fatalf("token revoke sent %v", rec)
	}
	if !strings.Contains(out, "ok") {
		t.Errorf("token revoke printed nothing: %q", out)
	}

	// An unknown role is refused before the request.
	rec = rec[:0]
	if err := tokenCLI(c, []string{"create", "laptop", "--role", "root"}); err == nil {
		t.Error("an unknown role must be an error")
	}
	if len(rec) != 0 {
		t.Errorf("an unknown role made %d requests, want 0", len(rec))
	}
	// A missing name is an error.
	if err := tokenCLI(c, []string{"create"}); err == nil {
		t.Error("token create without a name must be an error")
	}
	// An unknown sub-command is an error.
	if err := tokenCLI(c, []string{"rotate", "tok_1"}); err == nil {
		t.Error("an unknown token command must be an error")
	}
	// The revoke of an unknown token answers 404 — the error is reported.
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"Token not found"}}`))
	})
	if err := tokenCLI(c, []string{"revoke", "tok_unknown"}); err == nil {
		t.Error("the revoke of an unknown token must be an error")
	}
}
