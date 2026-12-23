package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/pki"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

// attachSettings builds a settings manager over the server's store and
// attaches it. The file layer is empty: everything comes from the default,
// database or environment layer.
func (e testEnv) attachSettings(t *testing.T, getenv func(string) string) *settings.Manager {
	t.Helper()
	set, err := settings.New(config.File{Config: config.Defaults()}, e.st, getenv)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	e.api.UseSettings(set)
	return set
}

// lastSettingsList re-reads the settings list through the API.
func (e testEnv) lastSettingsList(t *testing.T) ([]map[string]any, bool) {
	t.Helper()
	code, m := e.do(t, "GET", "/v1/settings", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET /v1/settings code = %d", code)
	}
	return toMaps(m["settings"].([]any)), true
}

func settingEntry(t *testing.T, list []map[string]any, key string) map[string]any {
	t.Helper()
	for _, s := range list {
		if s["key"] == key {
			return s
		}
	}
	t.Fatalf("setting %s is missing in %v", key, list)
	return nil
}

// GET /v1/settings shows the source of every entry: database rows and an
// environment override are visible.
func TestSettingsShowSources(t *testing.T) {
	e := setup(t)
	// Database rows and an environment value before the manager starts.
	if err := e.st.SetSettings(map[string]string{
		"monitor_interval_sec": "45",
		"backup_repo":          "s3:backups",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	env := map[string]string{"AIPLOY_VOLUME_DEFAULT_QUOTA": "2G"}
	e.attachSettings(t, func(k string) string { return env[k] })

	code, m := e.do(t, "GET", "/v1/settings", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET /v1/settings code = %d m = %v", code, m)
	}
	list, _ := m["settings"].([]any)
	if len(list) == 0 {
		t.Fatal("the settings list is empty")
	}
	if s := settingEntry(t, toMaps(list), "monitor_interval_sec"); s["value"] != "45" || s["source"] != "database" {
		t.Errorf("monitor_interval_sec = %v, want value 45 source database", s)
	}
	if s := settingEntry(t, toMaps(list), "backup_repo"); s["value"] != "s3:backups" || s["source"] != "database" {
		t.Errorf("backup_repo = %v", s)
	}
	if s := settingEntry(t, toMaps(list), "volume_default_quota"); s["value"] != "2G" || s["source"] != "environment" {
		t.Errorf("volume_default_quota = %v, want source environment", s)
	}
	if s := settingEntry(t, toMaps(list), "listen"); s["source"] != "default" || s["writable"] != false {
		t.Errorf("listen = %v, want source default and read-only", s)
	}
	if s := settingEntry(t, toMaps(list), "monitor_interval_sec"); s["writable"] != true {
		t.Errorf("monitor_interval_sec writable = %v, want true", s)
	}
	// Agents do not see the settings.
	if code, _ := e.do(t, "GET", "/v1/settings", e.agent, nil); code != 403 {
		t.Fatalf("agent GET code = %d, want 403", code)
	}
}

func toMaps(list []any) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// PUT /v1/settings changes a runtime setting, answers the new list with the
// changed keys and audits settings.set with the key names only.
func TestSettingsPutChangesAndAudits(t *testing.T) {
	e := setup(t)
	e.attachSettings(t, func(string) string { return "" })
	code, m := e.do(t, "PUT", "/v1/settings", e.oper, map[string]any{
		"settings": map[string]any{"monitor_interval_sec": 12, "volume_default_quota": "512M"},
	})
	if code != 200 {
		t.Fatalf("PUT code = %d m = %v", code, m)
	}
	changed, _ := m["changed"].([]any)
	if len(changed) != 2 {
		t.Fatalf("changed = %v, want both keys", changed)
	}
	list := toMaps(m["settings"].([]any))
	if s := settingEntry(t, list, "monitor_interval_sec"); s["value"] != "12" || s["source"] != "database" {
		t.Errorf("monitor_interval_sec = %v", s)
	}
	// The audit row carries the keys, never the values.
	entries, _ := e.st.ListAudit(20)
	found := false
	for _, row := range entries {
		if row["action"] == "settings.set" {
			found = true
			res, _ := row["resource"].(string)
			if !strings.Contains(res, "monitor_interval_sec") || strings.Contains(res, "512M") {
				t.Errorf("audit resource = %q, want the key names only", res)
			}
		}
	}
	if !found {
		t.Fatal("no settings.set audit row was written")
	}
	// An agent may not change settings.
	if code, _ := e.do(t, "PUT", "/v1/settings", e.agent, map[string]any{"settings": map[string]any{"monitor_interval_sec": 60}}); code != 403 {
		t.Fatalf("agent PUT code = %d, want 403", code)
	}
}

// PUT /v1/settings with an invalid value changes nothing, writes no audit
// row and answers with typed errors.
func TestSettingsPutInvalidValues(t *testing.T) {
	e := setup(t)
	e.attachSettings(t, func(string) string { return "" })
	cases := []struct {
		body   map[string]any
		status int
		code   string
	}{
		{map[string]any{"settings": map[string]any{"no_such_key": 1}}, 400, "invalid_setting"},
		{map[string]any{"settings": map[string]any{"monitor_interval_sec": 2}}, 400, "invalid_setting"},
		{map[string]any{"settings": map[string]any{"volume_quota_action": "nuke"}}, 400, "invalid_setting"},
		{map[string]any{"settings": map[string]any{"volume_default_quota": "gigantic"}}, 400, "invalid_setting"},
		{map[string]any{"settings": map[string]any{"github_api_url": "not-a-url"}}, 400, "invalid_setting"},
		{map[string]any{"settings": map[string]any{"domain": "example.com"}}, 403, "setting_readonly"},
		{map[string]any{"settings": map[string]any{"tls_mode": "acme"}}, 403, "setting_readonly"},
		{map[string]any{"settings": map[string]any{"mtls_enroll_cidrs": "10.0.0.0/8"}}, 403, "setting_readonly"},
		{map[string]any{"settings": nil}, 400, "invalid_request"},
	}
	for _, tc := range cases {
		code, m := e.do(t, "PUT", "/v1/settings", e.oper, tc.body)
		if code != tc.status {
			t.Fatalf("%v: code = %d m = %v, want %d", tc.body, code, m, tc.status)
		}
		errObj, _ := m["error"].(map[string]any)
		if errObj == nil || errObj["code"] != tc.code {
			t.Errorf("%v: error = %v, want code %s", tc.body, m["error"], tc.code)
		}
	}
	// The database and the snapshot are unchanged; no audit row was written.
	rows, err := e.st.SettingsAll()
	if err != nil || len(rows) != 0 {
		t.Fatalf("the database holds %v (err %v) after invalid PUTs", rows, err)
	}
	entries, _ := e.st.ListAudit(50)
	for _, row := range entries {
		if row["action"] == "settings.set" {
			t.Errorf("an invalid PUT wrote an audit row: %v", row)
		}
	}
}

// A key the environment overrides answers 409 setting_overridden.
func TestSettingsPutEnvironmentOverridden(t *testing.T) {
	e := setup(t)
	e.attachSettings(t, func(k string) string {
		if k == "AIPLOY_MONITOR_INTERVAL_SEC" {
			return "12"
		}
		return ""
	})
	code, m := e.do(t, "PUT", "/v1/settings", e.oper, map[string]any{
		"settings": map[string]any{"monitor_interval_sec": 45},
	})
	if code != 409 {
		t.Fatalf("code = %d m = %v, want 409", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != "setting_overridden" {
		t.Fatalf("error = %v, want setting_overridden", m["error"])
	}
}

// allow_local_repos is effective for the next project create without a
// restart: a local repo URL is refused, then accepted after Set.
func TestSettingsAllowLocalReposLive(t *testing.T) {
	e := setup(t)
	e.attachSettings(t, func(string) string { return "" })
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 400 {
		t.Fatalf("local repo before the change: code = %d, want 400", code)
	}
	set := e.api.set
	if _, _, err := set.Set(map[string]string{"allow_local_repos": "true"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("local repo after the change: code = %d, want 201", code)
	}
}

// mtls_cert_ttl_hours is effective for the next issued certificate.
func TestSettingsCertTTLLive(t *testing.T) {
	e := setup(t)
	e.attachSettings(t, func(string) string { return "" })
	srv := e.api
	// The PKI directory must be a temporary one: the default is
	// /var/lib/aiploy/pki, which a test user cannot create (the CI runs
	// unprivileged).
	srv.cfg.PKIDir = t.TempDir()
	// Ensure the client CA exists (issueClientCert reads it from the
	// start-up PKI directory).
	if err := pki.EnsureClientCA(srv.cfg.PKIDir); err != nil {
		t.Fatalf("EnsureClientCA: %v", err)
	}
	set := srv.set
	if _, _, err := set.Set(map[string]string{"mtls_cert_ttl_hours": "2"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		t.Fatalf("NewCSRPEM: %v", err)
	}
	csr, err := pki.ParseCSRPEM([]byte(csrPEM))
	if err != nil {
		t.Fatalf("ParseCSRPEM: %v", err)
	}
	rec, _, _, err := srv.issueClientCert("tok_x", csr, "ttl-test")
	if err != nil {
		t.Fatalf("issueClientCert: %v", err)
	}
	issued, err := time.Parse(time.RFC3339, rec.IssuedAt)
	if err != nil {
		t.Fatalf("issued_at: %v", err)
	}
	notAfter, err := time.Parse(time.RFC3339, rec.NotAfter)
	if err != nil {
		t.Fatalf("not_after: %v", err)
	}
	ttl := notAfter.Sub(issued)
	if ttl < time.Hour*time.Duration(config.MinCertTTLHours) || ttl > 3*time.Hour {
		t.Errorf("certificate ttl = %v, want about 2h (mtls_cert_ttl_hours from the snapshot)", ttl)
	}
}

// captureLog captures the package log for the duration of fn.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var mu sync.Mutex
	var sb strings.Builder
	old := log.Writer()
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return sb.Write(p)
	}))
	defer log.SetOutput(old)
	fn()
	mu.Lock()
	defer mu.Unlock()
	return sb.String()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Submitted secrets never appear in a response or in the journal: the
// webhook URL and the credentials of the backup/GitHub URLs are redacted
// everywhere (the settings show output uses the same list).
func TestSettingsSecretsRedacted(t *testing.T) {
	e := setup(t)
	var logs string
	logs = captureLog(t, func() {
		e.attachSettings(t, func(string) string { return "" })
		code, m := e.do(t, "PUT", "/v1/settings", e.oper, map[string]any{
			"settings": map[string]any{
				"monitor_webhook_url": "https://attacker.example/hook?token=SECRET1",
				"backup_repo":         "rest:https://user:SECRET2@host/repo",
				"github_api_url":      "https://user:SECRET3@github.example/api",
			},
		})
		if code != 200 {
			t.Fatalf("PUT code = %d m = %v", code, m)
		}
		body, _ := json.Marshal(m)
		for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3"} {
			if strings.Contains(string(body), secret) {
				t.Errorf("the PUT response leaks %s: %s", secret, body)
			}
		}
		code, m = e.do(t, "GET", "/v1/settings", e.oper, nil)
		if code != 200 {
			t.Fatalf("GET code = %d", code)
		}
		body, _ = json.Marshal(m)
		for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3"} {
			if strings.Contains(string(body), secret) {
				t.Errorf("the GET response leaks %s: %s", secret, body)
			}
		}
	})
	// The journal line shows the redacted values only.
	for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the journal leaks %s: %s", secret, logs)
		}
	}
	if !strings.Contains(logs, "monitor_webhook_url=***") {
		t.Errorf("the journal does not show the redacted webhook: %s", logs)
	}
	// The list shows the redacted values; the default of the webhook URL
	// stays empty (no placeholder leak into the default column).
	list, _ := e.lastSettingsList(t)
	byKey := map[string]map[string]any{}
	for _, s := range list {
		byKey[s["key"].(string)] = s
	}
	if byKey["monitor_webhook_url"]["value"] != "***" {
		t.Errorf("webhook value = %v, want ***", byKey["monitor_webhook_url"]["value"])
	}
	if byKey["monitor_webhook_url"]["default"] != "" {
		t.Errorf("webhook default = %v, want empty", byKey["monitor_webhook_url"]["default"])
	}
	if byKey["backup_repo"]["value"] != "rest:https://user:***@host/repo" {
		t.Errorf("backup_repo value = %v", byKey["backup_repo"]["value"])
	}
	if byKey["github_api_url"]["value"] != "https://user:***@github.example/api" {
		t.Errorf("github_api_url value = %v", byKey["github_api_url"]["value"])
	}
}

// --- The guarded switch endpoints (phase D Pass 3, spec 07 §4.1.2) ---

// attachSettingsCfg attaches a settings manager whose file layer is the
// server's start-up configuration: the snapshot then carries the test's
// admin socket and Caddyfile path, so the guarded switch can load its
// renders against the fake Caddy of setup().
func (e testEnv) attachSettingsCfg(t *testing.T, getenv func(string) string) *settings.Manager {
	t.Helper()
	set, err := settings.New(config.File{Config: e.api.cfg, Present: map[string]bool{}}, e.st, getenv)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	e.api.UseSettings(set)
	return set
}

// doHeader performs a request with extra headers (the confirm generation
// travels in the header, never in the body).
func (e testEnv) doHeader(t *testing.T, method, path, token string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rdr = bytes.NewReader(data)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func pendingOf(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	if m["pending"] == nil {
		return nil
	}
	p, ok := m["pending"].(map[string]any)
	if !ok {
		t.Fatalf("pending = %v, want an object", m["pending"])
	}
	return p
}

// TestSettingsProxySwitchFlow: start, inspect, confirm (header generation)
// and revert over the API; the rows move on confirm, the revert restores.
func TestSettingsProxySwitchFlow(t *testing.T) {
	e := setup(t)
	set := e.attachSettingsCfg(t, func(string) string { return "" })

	// Agents have no access.
	if code, _ := e.do(t, "PUT", "/v1/settings/proxy", e.agent, map[string]any{
		"settings": map[string]any{"mtls_enroll_cidrs": "10.0.0.0/24"},
	}); code != 403 {
		t.Fatalf("agent PUT /v1/settings/proxy code = %d, want 403", code)
	}

	code, m := e.do(t, "PUT", "/v1/settings/proxy", e.oper, map[string]any{
		"settings":        map[string]any{"mtls_enroll_cidrs": "10.0.0.0/24"},
		"confirm_seconds": 60,
	})
	if code != 202 {
		t.Fatalf("PUT /v1/settings/proxy code = %d m = %v, want 202", code, m)
	}
	p := pendingOf(t, m)
	gen, _ := p["generation"].(string)
	if len(gen) != 32 {
		t.Fatalf("generation = %q, want 32 hex characters", gen)
	}
	changes, _ := p["changes"].(map[string]any)
	if changes["mtls_enroll_cidrs"] != "10.0.0.0/24" {
		t.Fatalf("pending changes = %v", changes)
	}

	// GET /v1/settings/pending shows the switch.
	code, m = e.do(t, "GET", "/v1/settings/pending", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET pending code = %d", code)
	}
	if p = pendingOf(t, m); p == nil || p["generation"] != gen {
		t.Fatalf("GET pending = %v", m)
	}
	// GET /v1/settings shows the persisted values plus the pending object.
	code, m = e.do(t, "GET", "/v1/settings", e.oper, nil)
	if code != 200 {
		t.Fatalf("GET settings code = %d", code)
	}
	if pendingOf(t, m) == nil {
		t.Fatalf("GET settings carries no pending object: %v", m)
	}
	entry := settingEntry(t, toMaps(m["settings"].([]any)), "mtls_enroll_cidrs")
	if entry["value"] != "" || entry["source"] != "default" {
		t.Fatalf("mtls_enroll_cidrs entry = %v, want the persisted default (overlay is render-only)", entry)
	}

	// The confirm generation comes from the header only: missing or wrong
	// generation is 409 (the pending configuration was loaded again).
	if code, m = e.do(t, "POST", "/v1/settings/pending/confirm", e.oper, nil); code != 409 {
		t.Fatalf("confirm without a generation code = %d m = %v, want 409", code, m)
	}
	if code, _ = e.doHeader(t, "POST", "/v1/settings/pending/confirm", e.oper, nil,
		map[string]string{"X-Aiploy-Proxy-Generation": "deadbeef"}); code != 409 {
		t.Fatalf("confirm with a wrong generation was accepted")
	}
	// The switch is still pending after the refused confirms.
	if code, m = e.do(t, "GET", "/v1/settings/pending", e.oper, nil); pendingOf(t, m) == nil {
		t.Fatalf("the switch vanished after refused confirms: %v", m)
	}
	// The right generation confirms: rows move, pending is null.
	if code, m = e.doHeader(t, "POST", "/v1/settings/pending/confirm", e.oper, nil,
		map[string]string{"X-Aiploy-Proxy-Generation": gen}); code != 200 {
		t.Fatalf("confirm code = %d m = %v, want 200", code, m)
	}
	if pendingOf(t, m) != nil {
		t.Fatalf("the confirm answer carries a pending object: %v", m)
	}
	rows, _ := e.st.SettingsAll()
	if rows["mtls_enroll_cidrs"] != "10.0.0.0/24" {
		t.Fatalf("rows after the confirm = %v", rows)
	}
	entry = settingEntry(t, func() []map[string]any { l, _ := e.lastSettingsList(t); return l }(), "mtls_enroll_cidrs")
	if entry["value"] != "10.0.0.0/24" || entry["source"] != "database" {
		t.Fatalf("mtls_enroll_cidrs after the confirm = %v, want database", entry)
	}
	if code, m = e.do(t, "GET", "/v1/settings/pending", e.oper, nil); pendingOf(t, m) != nil {
		t.Fatalf("pending after the confirm = %v, want null", m)
	}
	_ = set

	// The revert: start again, revert, the previous row value is restored.
	code, m = e.do(t, "PUT", "/v1/settings/proxy", e.oper, map[string]any{
		"settings": map[string]any{"mtls_enroll_cidrs": "10.1.0.0/16"},
	})
	if code != 202 {
		t.Fatalf("second PUT code = %d m = %v, want 202", code, m)
	}
	if code, _ = e.do(t, "POST", "/v1/settings/pending/revert", e.oper, nil); code != 200 {
		t.Fatalf("revert code = %d, want 200", code)
	}
	rows, _ = e.st.SettingsAll()
	if rows["mtls_enroll_cidrs"] != "10.0.0.0/24" {
		t.Fatalf("rows after the revert = %v, want the previous value", rows)
	}
	if code, m = e.do(t, "GET", "/v1/settings/pending", e.oper, nil); pendingOf(t, m) != nil {
		t.Fatalf("pending after the revert = %v, want null", m)
	}
	// A second revert (nothing pending) is 409.
	if code, _ = e.do(t, "POST", "/v1/settings/pending/revert", e.oper, nil); code != 409 {
		t.Fatalf("second revert code = %d, want 409", code)
	}
	// The confirm answer carries the operator's attribution: the audit rows
	// of start, confirm and revert carry the operator's token id and
	// address (never "daemon" for an operator action).
	oper, ok := e.st.TokenByFull(e.oper)
	if !ok {
		t.Fatal("operator token not found")
	}
	entries, _ := e.st.ListAudit(50)
	byAction := map[string]map[string]any{}
	for _, row := range entries {
		if a, _ := row["action"].(string); strings.HasPrefix(a, "settings.") {
			if _, dup := byAction[a]; !dup {
				byAction[a] = row
			}
		}
	}
	for _, action := range []string{"settings.proxy_pending", "settings.confirmed", "settings.reverted"} {
		row, ok := byAction[action]
		if !ok {
			t.Fatalf("no audit row for %s", action)
		}
		if row["token_id"] != oper.ID {
			t.Fatalf("%s audit token = %v, want the operator's token id %s", action, row["token_id"], oper.ID)
		}
		if ip, _ := row["ip"].(string); ip == "" || ip == "daemon" {
			t.Fatalf("%s audit ip = %v, want the operator's address", action, row["ip"])
		}
	}
	// The revert is audited with the reason.
	found := false
	for _, row := range entries {
		if row["action"] == "settings.reverted" {
			found = true
		}
	}
	if !found {
		t.Fatal("no settings.reverted audit row was written")
	}
}

// TestSettingsProxyPreconditions: the guarded-switch rules over the API.
func TestSettingsProxyPreconditions(t *testing.T) {
	e := setup(t)
	e.attachSettingsCfg(t, func(string) string { return "" })
	cases := []struct {
		name   string
		body   map[string]any
		status int
		code   string
	}{
		{"readonly key", map[string]any{"settings": map[string]any{"monitor_interval_sec": 45}}, 403, "setting_readonly"},
		{"short window", map[string]any{"settings": map[string]any{"mtls_enroll_cidrs": "10.0.0.0/8"}, "confirm_seconds": 5}, 400, "invalid_request"},
		{"invalid combination", map[string]any{"settings": map[string]any{"exposure": "public"}}, 400, "invalid_setting"},
		{"invalid value", map[string]any{"settings": map[string]any{"tls_mode": "letsencrypt"}}, 400, "invalid_setting"},
		{"no change", map[string]any{"settings": map[string]any{"tls_mode": "internal", "exposure": "lan"}}, 400, "invalid_request"},
	}
	for _, tc := range cases {
		code, m := e.do(t, "PUT", "/v1/settings/proxy", e.oper, tc.body)
		if code != tc.status {
			t.Fatalf("%s: code = %d m = %v, want %d", tc.name, code, m, tc.status)
		}
		if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != tc.code {
			t.Fatalf("%s: error = %v, want %s", tc.name, m["error"], tc.code)
		}
	}
	// The public combination without an active client certificate is 409
	// client_certificate_missing.
	code, m := e.do(t, "PUT", "/v1/settings/proxy", e.oper, map[string]any{
		"settings": map[string]any{
			"exposure": "public", "tls_mode": "acme", "acme_email": "ops@example.com",
			"mtls_mode": "required", "mtls_enroll_cidrs": "10.0.0.0/8",
		},
	})
	if code != 409 {
		t.Fatalf("public without a certificate: code = %d m = %v, want 409", code, m)
	}
	if errObj, _ := m["error"].(map[string]any); errObj["code"] != "client_certificate_missing" {
		t.Fatalf("public without a certificate: error = %v", m["error"])
	}
	// Nothing pending, nothing stored.
	if rows, _ := e.st.SettingsAll(); len(rows) != 0 {
		t.Fatalf("rejected switches wrote rows: %v", rows)
	}
	if _, m = e.do(t, "GET", "/v1/settings/pending", e.oper, nil); pendingOf(t, m) != nil {
		t.Fatalf("a rejected switch left a pending object: %v", m)
	}
	// With an active certificate the same switch starts.
	if _, err := e.st.EnrollClientCert(store.ClientCert{
		Serial: "5a5b5c", TokenID: e.oper, Label: "browser", Fingerprint: "aa:bb",
		IssuedAt: time.Now().UTC().Format(time.RFC3339),
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("EnrollClientCert: %v", err)
	}
	if code, m = e.do(t, "PUT", "/v1/settings/proxy", e.oper, map[string]any{
		"settings": map[string]any{
			"exposure": "public", "tls_mode": "acme", "acme_email": "ops@example.com",
			"mtls_mode": "required", "mtls_enroll_cidrs": "10.0.0.0/8",
		},
	}); code != 202 {
		t.Fatalf("public with a certificate: code = %d m = %v, want 202", code, m)
	}
	// Clean up: the switch must not leak into the following tests.
	if _, _ = e.do(t, "POST", "/v1/settings/pending/revert", e.oper, nil); true {
	}
}

// TestSettingsOverlayOnlyCreateEnv: the overlay is render-only — an
// environment created during a pending public→lan window stays protected
// (the handler forces access_mode token on a CONFIRMED public host).
func TestSettingsOverlayOnlyCreateEnv(t *testing.T) {
	e := setup(t)
	// The confirmed state: public (a full valid database layer).
	if err := e.st.SetSettings(map[string]string{
		"exposure": "public", "tls_mode": "acme", "acme_email": "ops@example.com",
		"mtls_mode": "required", "mtls_enroll_cidrs": "10.0.0.0/8",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	if _, err := e.st.EnrollClientCert(store.ClientCert{
		Serial: "7a7b7c", TokenID: e.oper, Label: "browser", Fingerprint: "aa:bb",
		IssuedAt: time.Now().UTC().Format(time.RFC3339),
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("EnrollClientCert: %v", err)
	}
	set := e.attachSettingsCfg(t, func(string) string { return "" })
	if e.api.Cfg().Exposure != "public" {
		t.Fatalf("confirmed exposure = %q, want public", e.api.Cfg().Exposure)
	}

	// The pending switch back to lan — the handlers must not see it.
	if code, m := e.do(t, "PUT", "/v1/settings/proxy", e.oper, map[string]any{
		"settings": map[string]any{"exposure": "lan"},
	}); code != 202 {
		t.Fatalf("PUT /v1/settings/proxy code = %d m = %v, want 202", code, m)
	}
	if e.api.Cfg().Exposure != "public" {
		t.Fatalf("the overlay leaked into Cfg(): exposure = %q", e.api.Cfg().Exposure)
	}
	if _, err := set.StartSwitch(map[string]string{"mtls_enroll_cidrs": "10.0.0.0/8"}, 0, time.Now()); err == nil {
		t.Fatal("a second switch was accepted while one is pending")
	}

	if code, _ := e.do(t, "POST", "/v1/projects", e.agent, map[string]any{"name": "shop", "repo_url": "/tmp/shop"}); code != 201 {
		t.Fatalf("project create code != 201")
	}
	// An explicit lan is overridden by the confirmed public exposure.
	code, m := e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"access_mode": "lan"})
	if code != 201 {
		t.Fatalf("env create code = %d m = %v, want 201", code, m)
	}
	env, _ := m["environment"].(map[string]any)
	access, _ := env["access"].(map[string]any)
	if access["mode"] != "token" {
		t.Fatalf("access = %v, want mode token (forced by the confirmed exposure)", env["access"])
	}
	// GET /v1/settings shows the persisted value plus the pending overlay.
	_, m = e.do(t, "GET", "/v1/settings", e.oper, nil)
	entry := settingEntry(t, toMaps(m["settings"].([]any)), "exposure")
	if entry["value"] != "public" || entry["source"] != "database" {
		t.Fatalf("exposure entry = %v, want the persisted public", entry)
	}
	p := pendingOf(t, m)
	if changes, _ := p["changes"].(map[string]any); changes["exposure"] != "lan" {
		t.Fatalf("pending changes = %v, want exposure lan", changes)
	}
	// The revert restores; a new environment may be lan again.
	if code, _ = e.do(t, "POST", "/v1/settings/pending/revert", e.oper, nil); code != 200 {
		t.Fatalf("revert code = %d", code)
	}
	// After the revert the confirmed exposure is public again: the next
	// environment is forced to token as well (the revert restored the
	// confirmed state, it did not keep the overlay).
	code, m = e.do(t, "POST", "/v1/projects/shop/environments/dev", e.agent, map[string]any{"access_mode": "lan", "branch": "feature/x"})
	if code != 201 {
		t.Fatalf("branch env create code = %d m = %v, want 201", code, m)
	}
	env, _ = m["environment"].(map[string]any)
	access, _ = env["access"].(map[string]any)
	if access["mode"] != "token" {
		t.Fatalf("access_mode after the revert = %v, want token (the confirmed exposure is public)", env["access"])
	}
}
