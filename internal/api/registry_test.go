package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

// The endpoints of phase C7 (registry credentials and build secrets per
// project): operator only, values never returned, validation and audit.

func setupRegistryProject(t *testing.T, e *testEnv) {
	t.Helper()
	if code, m := e.do(t, "POST", "/v1/projects", e.oper, map[string]any{"name": "shop", "repo_url": "https://example.com/shop.git"}); code != 201 {
		t.Fatalf("create project code=%d m=%v", code, m)
	}
}

// auditCount counts the audit rows of one action.
func auditCount(t *testing.T, e *testEnv, action string) int {
	t.Helper()
	entries, err := e.st.ListAudit(200)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	n := 0
	for _, entry := range entries {
		if entry["action"] == action {
			n++
		}
	}
	return n
}

func TestRegistryOperatorOnly(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)

	body := map[string]any{"host": "registry.example.com", "username": "bot", "password": "pw"}
	for _, token := range []string{e.agent, e.scoped} {
		if code, _ := e.do(t, "PUT", "/v1/projects/shop/registry", token, body); code != 403 {
			t.Fatalf("agent PUT registry code=%d, erwartet 403", code)
		}
		if code, _ := e.do(t, "DELETE", "/v1/projects/shop/registry/registry.example.com", token, nil); code != 403 {
			t.Fatalf("agent DELETE registry code=%d, erwartet 403", code)
		}
		if code, _ := e.do(t, "GET", "/v1/projects/shop/registry", token, nil); code != 403 {
			t.Fatalf("agent GET registry code=%d, erwartet 403", code)
		}
		if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", token, map[string]any{"X": "y"}); code != 403 {
			t.Fatalf("agent PUT build-secrets code=%d, erwartet 403", code)
		}
		if code, _ := e.do(t, "DELETE", "/v1/projects/shop/build-secrets/X", token, nil); code != 403 {
			t.Fatalf("agent DELETE build-secrets code=%d, erwartet 403", code)
		}
		if code, _ := e.do(t, "GET", "/v1/projects/shop/build-secrets", token, nil); code != 403 {
			t.Fatalf("agent GET build-secrets code=%d, erwartet 403", code)
		}
	}
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, body); code != 200 {
		t.Fatalf("operator PUT registry code=%d", code)
	}
}

func TestRegistryGetNeverReturnsPassword(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)
	password := "top-s3cret-password-42"
	if code, m := e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{
		"host": "registry.example.com:5000", "username": "bot", "password": password,
	}); code != 200 {
		t.Fatalf("PUT code=%d m=%v", code, m)
	}

	code, body := e.do(t, "GET", "/v1/projects/shop/registry", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET code=%d", code)
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), password) {
		t.Fatalf("the GET response contains the password: %s", raw)
	}
	list, _ := body["registries"].([]any)
	if len(list) != 1 {
		t.Fatalf("registries = %v", body["registries"])
	}
	entry, _ := list[0].(map[string]any)
	if entry["host"] != "registry.example.com:5000" || entry["username"] != "bot" {
		t.Fatalf("registry entry = %v", entry)
	}
	if _, has := entry["password"]; has {
		t.Fatalf("registry entry carries a password field: %v", entry)
	}

	// The encrypted value in the store decrypts correctly (the pipeline path).
	user, pass, ok, err := e.st.RegistryCredential("shop", "registry.example.com:5000")
	if err != nil || !ok || user != "bot" || pass != password {
		t.Fatalf("stored credential: %q/%q ok=%v err=%v", user, pass, ok, err)
	}
	// Upsert: one entry per host after a second PUT for the same host.
	e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{
		"host": "registry.example.com:5000", "username": "bot2", "password": password,
	})
	_, body = e.do(t, "GET", "/v1/projects/shop/registry", e.oper, nil)
	if list, _ := body["registries"].([]any); len(list) != 1 {
		t.Fatalf("upsert produced %d entries, want 1", len(list))
	}
}

func TestRegistryValidationAndAudit(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)

	// Bad hosts: scheme, whitespace, path, empty host, missing username, bad port.
	for _, body := range []map[string]any{
		{"host": "https://registry.example.com", "username": "bot", "password": "pw"},
		{"host": "registry example.com", "username": "bot", "password": "pw"},
		{"host": "registry.example.com/path", "username": "bot", "password": "pw"},
		{"host": "registry.example.com:99999", "username": "bot", "password": "pw"},
		{"host": "", "username": "bot", "password": "pw"},
		{"host": "registry.example.com", "username": "", "password": "pw"},
	} {
		if code, _ := e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, body); code != 400 {
			t.Fatalf("invalid registry host accepted: %v (code=%d)", body, code)
		}
	}
	// Valid: hostname with port, plain hostname.
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{"host": "registry.example.com:5000", "username": "bot", "password": "pw"}); code != 200 {
		t.Fatal("hostname with port rejected")
	}
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{"host": "ghcr.io", "username": "bot", "password": "pw"}); code != 200 {
		t.Fatal("plain hostname rejected")
	}
	// Unknown project: 404.
	if code, _ := e.do(t, "PUT", "/v1/projects/other/registry", e.oper, map[string]any{"host": "ghcr.io", "username": "b", "password": "p"}); code != 404 {
		t.Fatalf("unknown project code=%d, erwartet 404", code)
	}
	// Delete with a malformed host: 400; a stored host deletes (idempotent).
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/registry/not%20a%20host", e.oper, nil); code != 400 {
		t.Fatalf("malformed host delete code=%d, erwartet 400", code)
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/registry/ghcr.io", e.oper, nil); code != 200 {
		t.Fatal("delete stored host failed")
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/registry/ghcr.io", e.oper, nil); code != 200 {
		t.Fatal("delete absent host is not idempotent")
	}

	// Audit rows.
	if n := auditCount(t, &e, "registry.set"); n != 2 {
		t.Fatalf("registry.set audited %d times, want 2", n)
	}
	if n := auditCount(t, &e, "registry.delete"); n != 2 {
		t.Fatalf("registry.delete audited %d times, want 2", n)
	}
}

func TestBuildSecretsOperatorOnlyAndNamesOnly(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)

	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"npm_token": "npm-s3cret", "GH_TOKEN": "gh-s3cret"}); code != 200 {
		t.Fatal("PUT build secrets failed")
	}
	for _, token := range []string{e.agent, e.scoped} {
		if code, _ := e.do(t, "GET", "/v1/projects/shop/build-secrets", token, nil); code != 403 {
			t.Fatalf("agent GET build-secrets code=%d, erwartet 403", code)
		}
	}
	code, body := e.do(t, "GET", "/v1/projects/shop/build-secrets", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET code=%d", code)
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "npm-s3cret") || strings.Contains(string(raw), "gh-s3cret") {
		t.Fatalf("the GET response contains secret values: %s", raw)
	}
	keys, _ := body["keys"].([]any)
	if len(keys) != 2 || keys[0] != "GH_TOKEN" || keys[1] != "npm_token" {
		t.Fatalf("keys = %v", body["keys"])
	}

	// Upsert keeps one entry per name.
	e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"npm_token": "rotated"})
	_, body = e.do(t, "GET", "/v1/projects/shop/build-secrets", e.oper, nil)
	if keys, _ := body["keys"].([]any); len(keys) != 2 {
		t.Fatalf("upsert produced %d keys, want 2", len(keys))
	}
	if v, ok, _ := e.st.BuildSecret("shop", "npm_token"); !ok || v != "rotated" {
		t.Fatalf("stored value = %q %v", v, ok)
	}

	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/build-secrets/npm_token", e.oper, nil); code != 200 {
		t.Fatal("DELETE failed")
	}
	if code, _ := e.do(t, "DELETE", "/v1/projects/shop/build-secrets/npm_token", e.oper, nil); code != 200 {
		t.Fatal("DELETE of an absent secret is not idempotent")
	}
	if n := auditCount(t, &e, "build_secret.set"); n != 2 {
		t.Fatalf("build_secret.set audited %d times, want 2", n)
	}
	if n := auditCount(t, &e, "build_secret.delete"); n != 2 {
		t.Fatalf("build_secret.delete audited %d times, want 2", n)
	}
}

func TestBuildSecretsValidation(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)

	// Bad names.
	for _, name := range []string{"1abc", "-abc", ".abc", "a b", "", strings.Repeat("a", 65)} {
		body := map[string]any{name: "v"}
		if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, body); code != 400 {
			t.Fatalf("invalid name %q accepted (code=%d)", name, code)
		}
	}
	// Value too large (> 64 KiB).
	big := strings.Repeat("x", 64<<10+1)
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"big": big}); code != 400 {
		t.Fatalf("oversized value accepted (code=%d)", code)
	}
	// Exactly 64 KiB is fine.
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"ok64k": strings.Repeat("x", 64<<10)}); code != 200 {
		t.Fatal("64 KiB value rejected")
	}
	// null is not a value (deletion runs over DELETE).
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"nul": nil}); code != 400 {
		t.Fatalf("null value accepted (code=%d)", code)
	}

	// Too many secrets: 20 stored ("ok64k" plus the seed) + 2 new = 22 > 20.
	// The seed writes through the store (the API rate limit of 20 writes per
	// minute would kick in).
	for i := 0; i < 18; i++ {
		if err := e.st.SetBuildSecret("shop", fmt.Sprintf("sec_%02d", i), "v"); err != nil {
			t.Fatalf("seed secret: %v", err)
		}
	}
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"new1": "v", "new2": "v"}); code != 400 {
		t.Fatalf("21 secrets accepted (code=%d)", code)
	}
	// 20 in total are fine.
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"new1": "v"}); code != 200 {
		t.Fatal("the 20th secret was rejected")
	}
	keys, _ := e.st.BuildSecretNames("shop")
	if len(keys) != 20 {
		t.Fatalf("%d secrets stored, want 20", len(keys))
	}
	// Replacing an existing secret never counts as growth.
	if code, _ := e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"ok64k": "rotated"}); code != 200 {
		t.Fatal("upsert within the limit rejected")
	}
}

// The values of the build secrets and registry passwords never reach any API
// response — checked over the whole project JSON as well.
func TestC7ValuesNeverInResponses(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)
	e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{"host": "ghcr.io", "username": "bot", "password": "registry-pw-1234"})
	e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"npm_token": "npm-s3cret-value"})

	code, body := e.do(t, "GET", "/v1/projects/shop", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET project code=%d", code)
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "registry-pw-1234") || strings.Contains(string(raw), "npm-s3cret-value") {
		t.Fatalf("the project JSON leaks credential values: %s", raw)
	}
}

// Fix pass: PUT /v1/projects/{p}/github reports the real App state, not a
// hardcoded true — an installation can be stored before any App is
// configured. (Hosted here because github_test.go belongs to lane H.)
func TestGitHubInstallationReportsAppConfigured(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	e := setup(t)
	setupRegistryProject(t, &e)

	if code, m := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{"installation_id": 42}); code != 200 {
		t.Fatalf("PUT github code=%d m=%v", code, m)
	} else if m["app_configured"] != false {
		t.Fatalf("app_configured = %v, want false (no App configured yet)", m["app_configured"])
	}
	if err := e.st.SetGitHubApp("12345", keyPEM); err != nil {
		t.Fatalf("set app: %v", err)
	}
	code, m := e.do(t, "PUT", "/v1/projects/shop/github", e.oper, map[string]any{"installation_id": 42})
	if code != 200 || m["app_configured"] != true {
		t.Fatalf("app_configured = %v (code=%d), want true after the App was configured", m["app_configured"], code)
	}
}

// Fix pass: deleting a project removes its credentials (registry, build
// secrets) — and does so before the project is gone, so a failure can still
// be reported.
func TestDeleteProjectRemovesCredentials(t *testing.T) {
	e := setup(t)
	setupRegistryProject(t, &e)
	e.do(t, "PUT", "/v1/projects/shop/registry", e.oper, map[string]any{"host": "ghcr.io", "username": "bot", "password": "pw"})
	e.do(t, "PUT", "/v1/projects/shop/build-secrets", e.oper, map[string]any{"npm_token": "v"})

	if code, _ := e.do(t, "DELETE", "/v1/projects/shop", e.oper, nil); code != 200 {
		t.Fatalf("delete project code=%d", code)
	}
	if auths, _ := e.st.RegistryCredentials("shop"); len(auths) != 0 {
		t.Fatalf("registry credentials survived the project: %v", auths)
	}
	if secrets, _ := e.st.BuildSecrets("shop"); len(secrets) != 0 {
		t.Fatalf("build secrets survived the project: %v", secrets)
	}
}
