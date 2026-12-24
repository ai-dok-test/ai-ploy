package settings

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// openStore opens a store in a temporary directory.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// newManager builds a settings manager over a fresh store. The file layer
// comes from the given config (keys marked present) — like the file the
// installer wrote.
func newManager(t *testing.T, fileCfg config.Config, present []string, getenv func(string) string) *Manager {
	t.Helper()
	m, st := newManagerWithStore(t, fileCfg, present, getenv)
	_ = st
	return m
}

// newManagerWithStore additionally returns the store (for the tests that
// seed rows behind the manager's back).
func newManagerWithStore(t *testing.T, fileCfg config.Config, present []string, getenv func(string) string) (*Manager, *store.Store) {
	t.Helper()
	pres := map[string]bool{}
	for _, k := range present {
		pres[k] = true
	}
	st := openStore(t)
	m, err := New(config.File{Config: fileCfg, Present: pres}, st, getenv)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	return m, st
}

// sourceOf returns the effective value (raw, from the snapshot's
// configuration) and the source of one setting. The entry values of the
// list are redacted; the layer tests need the raw value.
func sourceOf(t *testing.T, snap *Snapshot, key string) (string, Source) {
	t.Helper()
	entry, ok := snap.Get(key)
	if !ok {
		t.Fatalf("%s is not registered", key)
	}
	value, _ := config.ReadSetting(snap.Config(), key)
	return value, entry.Source
}

// TestPrecedenceMatrix: for a representative key of every kind and value
// type, each layer alone and every combination. The precedence is
// environment > database > file > default.
func TestPrecedenceMatrix(t *testing.T) {
	clearEnv := func(string) string { return "" }
	keys := []struct {
		key      string
		fileVal  string
		dbVal    string
		envVal   string
		envKey   string
		wantFile string // effective value with only the file layer set
		guarded  bool   // the database layer is seeded directly (no Set)
	}{
		// int (runtime)
		{"monitor_interval_sec", "45", "60", "90", "AIPLOY_MONITOR_INTERVAL_SEC", "45", false},
		// bool (runtime): file true (= the default), database and
		// environment false — the source shows which layer wins even when
		// the values repeat
		{"monitor_auto_rollback", "true", "false", "false", "AIPLOY_MONITOR_AUTO_ROLLBACK", "true", false},
		// string (runtime)
		{"monitor_webhook_url", "http://127.0.0.1:9000/a", "http://127.0.0.1:9000/b", "http://127.0.0.1:9000/c", "AIPLOY_MONITOR_WEBHOOK_URL", "http://127.0.0.1:9000/a", false},
		// enum (guarded — the database layer is seeded directly, the value
		// is only changeable through the guarded switch)
		{"mtls_mode", "optional", "optional", "required", "AIPLOY_MTLS_MODE", "optional", true},
		// quota (runtime)
		{"volume_default_quota", "1G", "2G", "3G", "AIPLOY_VOLUME_DEFAULT_QUOTA", "1G", false},
		// URL (runtime)
		{"github_api_url", "http://127.0.0.1:9101", "http://127.0.0.1:9102", "http://127.0.0.1:9103", "AIPLOY_GITHUB_API_URL", "http://127.0.0.1:9101", false},
	}
	for _, tc := range keys {
		t.Run(tc.key, func(t *testing.T) {
			env := map[string]string{tc.envKey: tc.envVal}
			getenv := func(k string) string { return env[k] }

			fileCfg := config.Defaults()
			if err := config.ApplySetting(&fileCfg, tc.key, tc.fileVal); err != nil {
				t.Fatalf("file value: %v", err)
			}
			// tls_mode acme requires an acme_email (whole-config rule).
			fileCfg.ACMEEmail = "ops@example.com"

			// default alone
			m := newManager(t, config.Defaults(), nil, clearEnv)
			if _, src := sourceOf(t, m.Get(), tc.key); src != SourceDefault {
				t.Errorf("default alone: source=%v, want default", src)
			}

			// file alone
			m = newManager(t, fileCfg, []string{tc.key}, clearEnv)
			if v, src := sourceOf(t, m.Get(), tc.key); v != tc.wantFile || src != SourceFile {
				t.Errorf("file alone: value=%q source=%v, want %q/file", v, src, tc.wantFile)
			}

			// database alone (a guarded key is seeded directly — Set
			// rejects it with setting_readonly; runtime keys are seeded
			// here as well, Set is covered by the tests below)
			m2 := seededManager(t, config.Defaults(), nil, clearEnv, map[string]string{tc.key: tc.dbVal})
			if v, src := sourceOf(t, m2.Get(), tc.key); v != tc.dbVal || src != SourceDatabase {
				t.Errorf("database alone: value=%q source=%v, want %q/database", v, src, tc.dbVal)
			}

			// environment alone
			m = newManager(t, config.Defaults(), nil, getenv)
			if v, src := sourceOf(t, m.Get(), tc.key); v != tc.envVal || src != SourceEnvironment {
				t.Errorf("environment alone: value=%q source=%v, want %q/environment", v, src, tc.envVal)
			}

			// file + database: the database wins
			m2 = seededManager(t, fileCfg, []string{tc.key}, clearEnv, map[string]string{tc.key: tc.dbVal})
			if v, src := sourceOf(t, m2.Get(), tc.key); src != SourceDatabase {
				t.Errorf("file+database: value=%q source=%v, want database", v, src)
			}

			// database + environment: the environment wins over a stored row
			m2 = seededManager(t, config.Defaults(), nil, getenv, map[string]string{tc.key: tc.dbVal})
			if _, src := sourceOf(t, m2.Get(), tc.key); src != SourceEnvironment {
				t.Errorf("database+environment: source=%v, want environment", src)
			}

			// file + database + environment: the environment wins
			m3 := seededManager(t, fileCfg, []string{tc.key}, getenv, map[string]string{tc.key: tc.dbVal})
			if v, src := sourceOf(t, m3.Get(), tc.key); v != tc.envVal || src != SourceEnvironment {
				t.Errorf("all layers: value=%q source=%v, want %q/environment", v, src, tc.envVal)
			}
		})
	}
}

// seededManager builds a manager whose store holds the given rows (the
// database layer as an older binary or the guarded switch would have
// written it).
func seededManager(t *testing.T, fileCfg config.Config, present []string, getenv func(string) string, rows map[string]string) *Manager {
	t.Helper()
	st := openStore(t)
	if err := st.SetSettings(rows); err != nil {
		t.Fatalf("seed database rows: %v", err)
	}
	pres := map[string]bool{}
	for _, k := range present {
		pres[k] = true
	}
	m, err := New(config.File{Config: fileCfg, Present: pres}, st, getenv)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	return m
}

// An invalid database value is skipped with the lower layer effective; the
// manager still starts.
func TestNewSkipsInvalidDatabaseValue(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	if _, _, err := m.Set(map[string]string{"monitor_interval_sec": "45"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	// A row written behind the manager's back: out of range.
	if err := st.SetSettings(map[string]string{"monitor_interval_sec": "1"}); err != nil {
		t.Fatalf("seed invalid row: %v", err)
	}
	m2, err := New(config.File{Config: config.Defaults(), Present: map[string]bool{}}, st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("New with an invalid database value must succeed: %v", err)
	}
	if v, src := sourceOf(t, m2.Get(), "monitor_interval_sec"); v != "30" || src != SourceDefault {
		t.Errorf("after skipping the invalid row: value=%q source=%v, want 30/default", v, src)
	}
}

// An invalid environment value fails like today (Load semantics).
func TestNewInvalidEnvironmentFails(t *testing.T) {
	env := map[string]string{"AIPLOY_TLS_MODE": "letsencrypt"}
	if _, err := New(config.File{Config: config.Defaults(), Present: map[string]bool{}}, openStore(t), func(k string) string { return env[k] }); err == nil {
		t.Fatal("an invalid environment enum must fail New")
	}
}

// Set: an unknown key, a startup key and a guarded key are rejected and
// change nothing.
func TestSetRejectsUnknownReadonlyAndGuarded(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	before := m.Get()
	cases := []struct {
		changes map[string]string
		status  int
		code    string
		hintHas string
	}{
		{map[string]string{"no_such_key": "1"}, 400, "invalid_setting", ""},
		{map[string]string{"domain": "example.com"}, 403, "setting_readonly", ""},
		{map[string]string{"state_dir": "/tmp"}, 403, "setting_readonly", ""},
		{map[string]string{"tls_mode": "acme"}, 403, "setting_readonly", "PUT /v1/settings/proxy"},
		{map[string]string{"exposure": "public"}, 403, "setting_readonly", "PUT /v1/settings/proxy"},
		{map[string]string{"mtls_mode": "required"}, 403, "setting_readonly", ""},
	}
	for _, tc := range cases {
		snap, changed, err := m.Set(tc.changes)
		if err == nil {
			t.Fatalf("%v: accepted, want an error", tc.changes)
		}
		se, ok := err.(*Error)
		if !ok {
			t.Fatalf("%v: error is %T, want *Error", tc.changes, err)
		}
		if se.Status != tc.status || se.Code != tc.code {
			t.Errorf("%v: status=%d code=%q, want %d/%q", tc.changes, se.Status, se.Code, tc.status, tc.code)
		}
		if tc.hintHas != "" && !strings.Contains(se.Hint, tc.hintHas) {
			t.Errorf("%v: hint = %q, want it to contain %q", tc.changes, se.Hint, tc.hintHas)
		}
		if snap != nil || len(changed) != 0 {
			t.Errorf("%v: snapshot/changed returned on error", tc.changes)
		}
	}
	// Nothing was written and the snapshot is unchanged.
	if rows, _ := st.SettingsAll(); len(rows) != 0 {
		t.Errorf("the database holds %v after rejected changes", rows)
	}
	if m.Get() != before {
		t.Error("the snapshot changed on a rejected Set")
	}
}

// Set: an invalid value (out of range, bad enum, bad quota, bad URL)
// changes nothing — not the snapshot, not the database.
func TestSetInvalidValueChangesNothing(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	// One valid change first: the snapshot holds a database row.
	if _, _, err := m.Set(map[string]string{"monitor_fail_threshold": "5"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	before := m.Get()
	bad := []map[string]string{
		{"monitor_interval_sec": "3"},
		{"volume_default_quota": "garbage"},
		{"volume_quota_action": "explode"},
		{"github_api_url": "no-url"},
		{"egress_allow_private": "maybe"},
		{"reconcile_interval_sec": "0"},
	}
	for _, changes := range bad {
		snap, changed, err := m.Set(changes)
		if err == nil {
			t.Fatalf("%v: accepted", changes)
		}
		if se, ok := err.(*Error); !ok || se.Status != 400 || se.Code != "invalid_setting" {
			t.Errorf("%v: error = %v, want 400 invalid_setting", changes, err)
		}
		if snap != nil || len(changed) != 0 {
			t.Errorf("%v: returned a snapshot on error", changes)
		}
	}
	if rows, _ := st.SettingsAll(); len(rows) != 1 {
		t.Errorf("the database holds %v, want only the first change", rows)
	}
	if m.Get() != before {
		t.Error("the snapshot changed on an invalid value")
	}
}

// A key the environment overrides is 409 setting_overridden.
func TestSetEnvironmentOverridden(t *testing.T) {
	env := map[string]string{"AIPLOY_MONITOR_INTERVAL_SEC": "12"}
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(k string) string { return env[k] })
	if _, src := sourceOf(t, m.Get(), "monitor_interval_sec"); src != SourceEnvironment {
		t.Fatalf("source = %v, want environment", src)
	}
	_, _, err := m.Set(map[string]string{"monitor_interval_sec": "45"})
	se, ok := err.(*Error)
	if !ok || se.Status != 409 || se.Code != "setting_overridden" {
		t.Fatalf("error = %v, want 409 setting_overridden", err)
	}
	if rows, _ := st.SettingsAll(); len(rows) != 0 {
		t.Errorf("the database holds %v after the 409", rows)
	}
	// Another key is still changeable while this one is overridden.
	if _, changed, err := m.Set(map[string]string{"monitor_fail_threshold": "4"}); err != nil || len(changed) != 1 {
		t.Errorf("Set of an unaffected key failed: changed=%v err=%v", changed, err)
	}
}

// Set: all-or-nothing — one bad entry rejects the whole batch.
func TestSetAllOrNothing(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	_, _, err := m.Set(map[string]string{
		"monitor_fail_threshold": "5",
		"monitor_interval_sec":   "2", // invalid: the batch must be rejected
	})
	if err == nil {
		t.Fatal("the batch was accepted")
	}
	if rows, _ := st.SettingsAll(); len(rows) != 0 {
		t.Errorf("the database holds %v, want nothing (all-or-nothing)", rows)
	}
	if v, _ := sourceOf(t, m.Get(), "monitor_fail_threshold"); v != "3" {
		t.Errorf("monitor_fail_threshold = %q, want the default 3", v)
	}
}

// Set returns the keys whose value really changed; a repeated identical
// value changes nothing and writes no row.
func TestSetReportsRealChanges(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	snap, changed, err := m.Set(map[string]string{"monitor_interval_sec": "45"})
	if err != nil || len(changed) != 1 || changed[0] != "monitor_interval_sec" {
		t.Fatalf("changed = %v err = %v", changed, err)
	}
	if v, src := sourceOf(t, snap, "monitor_interval_sec"); v != "45" || src != SourceDatabase {
		t.Errorf("value=%q source=%v, want 45/database", v, src)
	}
	// Same value again: no change, no write.
	_, changed, err = m.Set(map[string]string{"monitor_interval_sec": "45"})
	if err != nil || len(changed) != 0 {
		t.Fatalf("identical value: changed = %v err = %v, want none", changed, err)
	}
	if rows, _ := st.SettingsAll(); len(rows) != 1 {
		t.Errorf("the database holds %d row(s), want 1", len(rows))
	}
}

// The snapshot is immutable: mutating the returned list does not change
// the manager's view.
func TestSnapshotImmutable(t *testing.T) {
	m, _ := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	list := m.Get().List()
	for i := range list {
		if list[i].Key == "monitor_interval_sec" {
			list[i].Value = "999"
		}
	}
	if v, _ := sourceOf(t, m.Get(), "monitor_interval_sec"); v == "999" {
		t.Error("the snapshot was mutated through List()")
	}
}

// captureLog captures the package log for the duration of fn.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf syncBuffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	fn()
	return buf.String()
}

type syncBuffer struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

// The confirmed reachability switch is one database layer: all five rows
// are only valid together and must survive a restart as a whole (row-by-row
// validation would drop exposure and tls_mode against the file's
// lan/internal and the daemon would start on the old reachability).
func TestNewAppliesDatabaseCombination(t *testing.T) {
	rows := map[string]string{
		"exposure":          "public",
		"tls_mode":          "acme",
		"acme_email":        "ops@example.com",
		"mtls_mode":         "required",
		"mtls_enroll_cidrs": "10.0.0.0/24",
	}
	m := seededManager(t, config.Defaults(), nil, func(string) string { return "" }, rows)
	cfg := m.Get().Config()
	if cfg.Exposure != "public" || cfg.TLSMode != "acme" || cfg.ACMEEmail != "ops@example.com" ||
		cfg.MTLSMode != "required" || cfg.MTLSEnrollCIDRs != "10.0.0.0/24" {
		t.Fatalf("effective configuration does not carry the switch: public=%q tls=%q email=%q mtls=%q cidrs=%q",
			cfg.Exposure, cfg.TLSMode, cfg.ACMEEmail, cfg.MTLSMode, cfg.MTLSEnrollCIDRs)
	}
	for _, key := range []string{"exposure", "tls_mode", "acme_email", "mtls_mode", "mtls_enroll_cidrs"} {
		entry, ok := m.Get().Get(key)
		if !ok || entry.Source != SourceDatabase || entry.Ignored {
			t.Errorf("%s: entry = %+v, want source database and not ignored", key, entry)
		}
	}
}

// A database layer that is invalid as a whole drops the offending key with
// one warning line; the lower layer stays effective.
func TestNewDropsInvalidDatabaseRow(t *testing.T) {
	logs := captureLog(t, func() {
		m := seededManager(t, config.Defaults(), nil, func(string) string { return "" },
			map[string]string{"exposure": "public"})
		_ = m
		entry, _ := m.Get().Get("exposure")
		if !entry.Ignored {
			t.Errorf("exposure entry is not marked ignored: %+v", entry)
		}
		if v, _ := sourceOf(t, m.Get(), "exposure"); v != "lan" {
			t.Errorf("exposure = %q, want the default lan (lower layer)", v)
		}
		// The other rows of the layer stay effective: only the offending
		// key is dropped.
		m3 := seededManager(t, config.Defaults(), nil, func(string) string { return "" },
			map[string]string{"exposure": "public", "monitor_interval_sec": "45"})
		entry, _ = m3.Get().Get("monitor_interval_sec")
		if entry.Ignored || entry.Source != SourceDatabase {
			t.Errorf("monitor_interval_sec entry = %+v, want database and not ignored", entry)
		}
		entry, _ = m3.Get().Get("exposure")
		if !entry.Ignored {
			t.Errorf("exposure entry is not marked ignored: %+v", entry)
		}
		// A row that does not even parse is dropped as well.
		m2 := seededManager(t, config.Defaults(), nil, func(string) string { return "" },
			map[string]string{"monitor_interval_sec": "garbage"})
		entry, _ = m2.Get().Get("monitor_interval_sec")
		if !entry.Ignored {
			t.Errorf("monitor_interval_sec entry is not marked ignored: %+v", entry)
		}
	})
	if !strings.Contains(logs, "ignoring database row(s)") || !strings.Contains(logs, "exposure") {
		t.Errorf("the warning does not name the dropped key: %s", logs)
	}
	if !strings.Contains(logs, "monitor_interval_sec") {
		t.Errorf("the warning does not name the unparsable row: %s", logs)
	}
}

// A hand-written row for a start-up key is skipped: the daemon keeps its
// start-up copy and the entry is not shown as database.
func TestNewSkipsStartupDatabaseRows(t *testing.T) {
	logs := captureLog(t, func() {
		m := seededManager(t, config.Defaults(), nil, func(string) string { return "" },
			map[string]string{"state_dir": "/tmp/elsewhere", "pki_dir": "/tmp/otherpki"})
		if cfg := m.Get().Config(); cfg.StateDir == "/tmp/elsewhere" || cfg.PKIDir == "/tmp/otherpki" {
			t.Errorf("a start-up row changed the snapshot: state=%q pki=%q", cfg.StateDir, cfg.PKIDir)
		}
		for _, key := range []string{"state_dir", "pki_dir"} {
			entry, _ := m.Get().Get(key)
			if entry.Source == SourceDatabase {
				t.Errorf("%s is shown as database although the row is ignored: %+v", key, entry)
			}
			if !entry.Ignored {
				t.Errorf("%s is not marked ignored: %+v", key, entry)
			}
		}
	})
	if !strings.Contains(logs, "start-up key state_dir") || !strings.Contains(logs, "start-up key pki_dir") {
		t.Errorf("the start-up rows are not warned about: %s", logs)
	}
}

// A Set for a key with an ignored (rejected) database row counts as
// changed even when the effective value stays the same: the stale row is
// overwritten and the ignored flag disappears.
func TestSetOverwritesIgnoredRow(t *testing.T) {
	_, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	// Seed a stale row behind the manager's back and rebuild.
	if err := st.SetSettings(map[string]string{"monitor_interval_sec": "1"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	m2, err := New(config.File{Config: config.Defaults(), Present: map[string]bool{}}, st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	entry, _ := m2.Get().Get("monitor_interval_sec")
	if !entry.Ignored {
		t.Fatalf("the stale row is not ignored: %+v", entry)
	}
	// The same value as the effective one: still counts as changed, the
	// row is repaired.
	snap, changed, err := m2.Set(map[string]string{"monitor_interval_sec": "30"})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if len(changed) != 1 || changed[0] != "monitor_interval_sec" {
		t.Fatalf("changed = %v, want the ignored key", changed)
	}
	rows, _ := st.SettingsAll()
	if rows["monitor_interval_sec"] != "30" {
		t.Errorf("stored row = %q, want 30", rows["monitor_interval_sec"])
	}
	entry, _ = snap.Get("monitor_interval_sec")
	if entry.Ignored || entry.Source != SourceDatabase {
		t.Errorf("entry after the repair = %+v, want database and not ignored", entry)
	}
}

// The canonical value is stored, not the raw submission ("030" is stored
// as "30" and read back as "30").
func TestSetStoresCanonicalValue(t *testing.T) {
	fileCfg := config.Defaults()
	fileCfg.MonitorIntervalSec = 45
	m, st := newManagerWithStore(t, fileCfg, []string{"monitor_interval_sec"}, func(string) string { return "" })
	if _, _, err := m.Set(map[string]string{"monitor_interval_sec": "030"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	rows, _ := st.SettingsAll()
	if rows["monitor_interval_sec"] != "30" {
		t.Errorf("stored row = %q, want the canonical 30", rows["monitor_interval_sec"])
	}
	if v, _ := sourceOf(t, m.Get(), "monitor_interval_sec"); v != "30" {
		t.Errorf("effective value = %q, want 30", v)
	}
}

// Redact masks the values that can embed credentials.
func TestRedact(t *testing.T) {
	cases := []struct{ key, in, want string }{
		{"monitor_webhook_url", "", ""},
		{"monitor_webhook_url", "https://hook.example/x?token=secret", "***"},
		{"backup_repo", "rest:https://user:pass@host/repo", "rest:https://user:***@host/repo"},
		{"backup_repo", "https://user:pass@host/repo", "https://user:***@host/repo"},
		{"backup_repo", "/var/lib/aiploy/backups/restic", "/var/lib/aiploy/backups/restic"},
		{"backup_repo", "s3:s3.amazonaws.com/bucket", "s3:s3.amazonaws.com/bucket"},
		{"backup_repo", "rest:https://user@host/repo", "rest:https://user@host/repo"},
		{"github_api_url", "https://user:pass@github.example/api", "https://user:***@github.example/api"},
		{"github_api_url", "https://api.github.com", "https://api.github.com"},
		{"monitor_interval_sec", "30", "30"},
		{"allow_local_repos", "true", "true"},
	}
	for _, tc := range cases {
		if got := Redact(tc.key, tc.in); got != tc.want {
			t.Errorf("Redact(%s, %q) = %q, want %q", tc.key, tc.in, got, tc.want)
		}
	}
}

// The redaction must cover every URL form a repository URL can take: the
// restic host form (sftp:user:pass@host:/path) and the wrapped URL of the
// S3 backend (s3:https://key:secret@host/bucket) carry the password in an
// opaque URL — a form url.Parse does not expose as a userinfo (oracle gate
// Pass 2: the old code returned the value unchanged and the password
// reached stdout, the API answer and the journal).
func TestRedactMasksEveryRepositoryURLForm(t *testing.T) {
	cases := []struct{ in, want, pw string }{
		// The authority form.
		{"https://user:pass@host/repo", "https://user:***@host/repo", "pass"},
		{"https://user:pass@host:8000/repo", "https://user:***@host:8000/repo", "pass"},
		{"https://user:pass@host/repo?x=1#f", "https://user:***@host/repo?x=1#f", "pass"},
		// The rest: backend wraps a URL.
		{"rest:https://user:pass@host/repo", "rest:https://user:***@host/repo", "pass"},
		// The restic host form (an opaque URL).
		{"sftp:user:secret@host:/srv/restic", "sftp:user:***@host:/srv/restic", "secret"},
		{"sftp:user:secret@host:2222/srv/restic", "sftp:user:***@host:2222/srv/restic", "secret"},
		{"sftp:user:secret@host:/srv/with@sign", "sftp:user:***@host:/srv/with@sign", "secret"},
		// The S3 backend wraps a URL as well.
		{"s3:https://key:secret@host/bucket", "s3:https://key:***@host/bucket", "secret"},
		{"s3:https://key:secret@host/bucket/prefix", "s3:https://key:***@host/bucket/prefix", "secret"},
		// Values without a password pass unchanged.
		{"s3:s3.amazonaws.com/bucket", "s3:s3.amazonaws.com/bucket", ""},
		{"sftp:user@host:/srv/restic", "sftp:user@host:/srv/restic", ""},
		{"s3:https://host/bucket", "s3:https://host/bucket", ""},
		{"b2:bucket:/path", "b2:bucket:/path", ""},
		{"azure:container:/path", "azure:container:/path", ""},
		{"rclone:remote:path", "rclone:remote:path", ""},
		{"swift:container:path", "swift:container:path", ""},
		{"/var/lib/aiploy/backups/restic", "/var/lib/aiploy/backups/restic", ""},
	}
	for _, tc := range cases {
		got := Redact("backup_repo", tc.in)
		if got != tc.want {
			t.Errorf("Redact(backup_repo, %q) = %q, want %q", tc.in, got, tc.want)
		}
		if tc.pw != "" && strings.Contains(got, tc.pw) {
			t.Errorf("Redact(backup_repo, %q) leaks the password: %q", tc.in, got)
		}
	}
}

// The journal line of a change carries the redacted value — also for the
// restic host form, whose password no url.Parse exposes.
func TestSetRedactsJournalOpaqueURL(t *testing.T) {
	m, _ := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	var logs string
	logs = captureLog(t, func() {
		if _, _, err := m.Set(map[string]string{"backup_repo": "sftp:user:secret@host:/srv/restic"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
	})
	if strings.Contains(logs, "secret") {
		t.Errorf("the journal leaks the password: %s", logs)
	}
	if !strings.Contains(logs, "backup_repo=sftp:user:***@host:/srv/restic") {
		t.Errorf("the journal does not show the redacted value: %s", logs)
	}
}

// The redacted host form must round-trip: submitting what GET showed keeps
// the stored value, a changed host splices the stored password back in (the
// change takes effect, the secret is kept).
func TestSetPlaceholderKeepsStoredOpaqueURL(t *testing.T) {
	const stored = "sftp:user:secret@host:/srv/restic"
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	if _, _, err := m.Set(map[string]string{"backup_repo": stored}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	// The value as GET shows it: the stored value is kept.
	if _, changed, err := m.Set(map[string]string{"backup_repo": "sftp:user:***@host:/srv/restic"}); err != nil || len(changed) != 0 {
		t.Fatalf("exact round trip: changed = %v err = %v, want none", changed, err)
	}
	rows, _ := st.SettingsAll()
	if rows["backup_repo"] != stored {
		t.Errorf("stored row = %q, want the real URL", rows["backup_repo"])
	}
	// A changed host with the placeholder splices the stored password.
	if _, changed, err := m.Set(map[string]string{"backup_repo": "sftp:user:***@otherhost:/srv/restic"}); err != nil || len(changed) != 1 {
		t.Fatalf("host change: changed = %v err = %v, want the key", changed, err)
	}
	rows, _ = st.SettingsAll()
	if rows["backup_repo"] != "sftp:user:secret@otherhost:/srv/restic" {
		t.Errorf("stored row = %q, want the new host with the stored password", rows["backup_repo"])
	}
	// The bare placeholder is rejected and changes nothing.
	if _, _, err := m.Set(map[string]string{"backup_repo": "***"}); err == nil {
		t.Error("Set (bare placeholder): want an error")
	}
	if rows, _ = st.SettingsAll(); rows["backup_repo"] != "sftp:user:secret@otherhost:/srv/restic" {
		t.Errorf("stored row changed by a rejected value: %q", rows["backup_repo"])
	}
}

// The error message of a rejected value must not carry the raw value: the
// config layer quotes it (a backup_repo with a password).
func TestSetErrorMessageRedactsValue(t *testing.T) {
	m, _ := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	_, _, err := m.Set(map[string]string{"backup_repo": "sftp:user:secret@host:/srv restic"})
	if err == nil {
		t.Fatal("Set (whitespace in backup_repo): want an error")
	}
	msg := err.Error()
	if strings.Contains(msg, "secret") {
		t.Errorf("the error message leaks the password: %s", msg)
	}
	if !strings.Contains(msg, "backup_repo") {
		t.Errorf("the error message does not name the key: %s", msg)
	}
}

// The journal line of a change carries the redacted value.
func TestSetRedactsJournal(t *testing.T) {
	m, _ := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	var logs string
	logs = captureLog(t, func() {
		if _, _, err := m.Set(map[string]string{
			"monitor_webhook_url": "https://hook.example/x?token=secret",
			"backup_repo":         "rest:https://user:pass@host/repo",
		}); err != nil {
			t.Fatalf("Set: %v", err)
		}
	})
	if strings.Contains(logs, "secret") || strings.Contains(logs, "pass@host") {
		t.Errorf("the journal leaks a credential: %s", logs)
	}
	if !strings.Contains(logs, "monitor_webhook_url=***") ||
		!strings.Contains(logs, "backup_repo=rest:https://user:***@host/repo") {
		t.Errorf("the journal does not show the redacted values: %s", logs)
	}
}

// A submitted redaction placeholder means "keep what is stored": the form
// round trip of GET/PUT must not overwrite a secret with "***".
func TestSetPlaceholderKeepsStored(t *testing.T) {
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	if _, _, err := m.Set(map[string]string{"monitor_webhook_url": "https://hook.example/x?token=secret"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	_, changed, err := m.Set(map[string]string{"monitor_webhook_url": "***"})
	if err != nil {
		t.Fatalf("Set (***): %v", err)
	}
	if len(changed) != 0 {
		t.Fatalf("changed = %v, want none (the stored value is kept)", changed)
	}
	rows, _ := st.SettingsAll()
	if rows["monitor_webhook_url"] != "https://hook.example/x?token=secret" {
		t.Errorf("stored row = %q, want the real URL", rows["monitor_webhook_url"])
	}
	// The password of a URL: submitting the value exactly as shown keeps
	// it; changing the host while keeping the placeholder splices the
	// stored password into the new URL (the change takes effect, the
	// secret is kept — oracle gate Pass 2: silently keeping the whole
	// stored value would swallow the host change).
	if _, _, err := m.Set(map[string]string{"backup_repo": "rest:https://user:pass@host/repo"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	_, changed, err = m.Set(map[string]string{"backup_repo": "rest:https://user:***@host/repo"})
	if err != nil || len(changed) != 0 {
		t.Fatalf("Set (exact round trip): changed = %v err = %v, want none", changed, err)
	}
	_, changed, err = m.Set(map[string]string{"backup_repo": "rest:https://user:***@otherhost/repo"})
	if err != nil || len(changed) != 1 || changed[0] != "backup_repo" {
		t.Fatalf("Set (host change with placeholder): changed = %v err = %v, want [backup_repo]", changed, err)
	}
	rows, _ = st.SettingsAll()
	if rows["backup_repo"] != "rest:https://user:pass@otherhost/repo" {
		t.Errorf("stored row = %q, want the new host with the stored password spliced in", rows["backup_repo"])
	}
	// The placeholder anywhere else is rejected and changes nothing.
	if _, _, err := m.Set(map[string]string{"backup_repo": "***"}); err == nil {
		t.Fatal("Set (bare placeholder): want an error")
	}
	if rows, _ = st.SettingsAll(); rows["backup_repo"] != "rest:https://user:pass@otherhost/repo" {
		t.Errorf("stored row changed by a rejected value: %q", rows["backup_repo"])
	}
	// An empty webhook URL clears it.
	_, changed, err = m.Set(map[string]string{"monitor_webhook_url": ""})
	if err != nil || len(changed) != 1 {
		t.Fatalf("Set (clear): changed = %v err = %v, want the key", changed, err)
	}
}

// An environment variable that changes nothing does not claim the layer:
// the key stays writable.
func TestNewEnvironmentWithoutEffectKeepsLayer(t *testing.T) {
	env := map[string]string{
		"AIPLOY_ALLOW_LOCAL_REPOS":    "yes", // lenient file parse: ignored
		"AIPLOY_MONITOR_INTERVAL_SEC": "abc", // normalizes back to the default
	}
	m := seededManager(t, config.Defaults(), nil, func(k string) string { return env[k] }, nil)
	for _, key := range []string{"allow_local_repos", "monitor_interval_sec"} {
		entry, _ := m.Get().Get(key)
		if entry.Source == SourceEnvironment {
			t.Errorf("%s claims source environment although the variable has no effect: %+v", key, entry)
		}
		if !entry.Writable {
			t.Errorf("%s is not writable although nothing is overridden", key)
		}
	}
	// With an effect the key stays locked.
	if _, _, err := m.Set(map[string]string{"allow_local_repos": "true"}); err != nil {
		t.Fatalf("Set of the unaffected key failed: %v", err)
	}
	env2 := map[string]string{"AIPLOY_VOLUME_DEFAULT_QUOTA": "2G"}
	m2 := seededManager(t, config.Defaults(), nil, func(k string) string { return env2[k] }, nil)
	if _, _, err := m2.Set(map[string]string{"volume_default_quota": "3G"}); err == nil {
		t.Error("a key with an effective environment variable was changeable")
	}
}

// TestRedactRoundTripEncodedPassword: a password with characters that
// percent-encoding changes must round-trip through Redact → Set (exact
// match keeps it, a host change splices it) and must never appear in the
// redacted form (oracle gate Pass 2: the old string replacement could
// miss the raw userinfo and leak the password into every display path).
func TestRedactRoundTripEncodedPassword(t *testing.T) {
	const stored = "https://user:p%40ss%3Aword%2Fwith@host.example/repo"
	redacted := Redact("github_api_url", stored)
	if strings.Contains(redacted, "p%40ss") || strings.Contains(redacted, "p@ss") {
		t.Fatalf("Redact leaks the password: %q", redacted)
	}
	m, st := newManagerWithStore(t, config.Defaults(), nil, func(string) string { return "" })
	if _, _, err := m.Set(map[string]string{"github_api_url": stored}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	_, changed, err := m.Set(map[string]string{"github_api_url": redacted})
	if err != nil || len(changed) != 0 {
		t.Fatalf("exact round trip: changed = %v err = %v, want none", changed, err)
	}
	// Host change with the placeholder splices the stored password.
	changedURL := strings.Replace(redacted, "host.example", "other.example", 1)
	_, changed, err = m.Set(map[string]string{"github_api_url": changedURL})
	if err != nil || len(changed) != 1 {
		t.Fatalf("host change: changed = %v err = %v", changed, err)
	}
	rows, _ := st.SettingsAll()
	got := rows["github_api_url"]
	if !strings.Contains(got, "other.example") {
		t.Fatalf("stored row %q does not carry the new host", got)
	}
	if pw, ok := urlPassword(got); !ok || pw != "p@ss:word/with" {
		t.Fatalf("spliced password = %q (%v), want the stored one", pw, ok)
	}
	if strings.Contains(Redact("github_api_url", got), "ss%3A") || strings.Contains(Redact("github_api_url", got), "p@ss") {
		t.Fatal("Redact of the spliced value leaks the password")
	}
}

// --- The guarded switch (phase D Pass 3, spec 07 §4.1.2) ---

// switchFixture builds a settings manager whose proxy loads go to a fake
// Caddy admin API on a Unix socket. The fake records every load (the body
// and begin/end events, so interleaving is visible) and answers with the
// given status. The revert timer is manual: the test fires it.
type switchFixture struct {
	t         *testing.T
	m         *Manager
	st        *store.Store
	cfg       config.Config
	admin     *fakeAdminAPI
	stopAdmin func() // closes the fake admin API (Caddy down)
	fireNow   func() // fires the armed revert timer (fake clock)
}

type fakeAdminAPI struct {
	mu     sync.Mutex
	bodies []string
	events []string // "begin" and "end" alternate for a serialized loader
	status int
}

func (a *fakeAdminAPI) record(ev string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
}

func (a *fakeAdminAPI) load(body []byte, status int) {
	a.record("begin")
	time.Sleep(5 * time.Millisecond) // an overlap would show in the events
	a.mu.Lock()
	a.bodies = append(a.bodies, string(body))
	a.status = status
	a.mu.Unlock()
	a.record("end")
}

func (a *fakeAdminAPI) loadCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.bodies)
}

func (a *fakeAdminAPI) lastBody() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.bodies) == 0 {
		return ""
	}
	return a.bodies[len(a.bodies)-1]
}

// newSwitchFixture builds the fixture over a fresh store. seed holds the
// settings rows the store starts with (the confirmed database layer).
func newSwitchFixture(t *testing.T, seed map[string]string, getenv func(string) string) *switchFixture {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "caddy.sock")
	cfg := config.Defaults()
	cfg.Domain = "switch.example.com"
	cfg.CaddyAdminSock = sock
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	cfg.PKIDir = "/var/lib/aiploy/pki"

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on the fake admin socket: %v", err)
	}
	admin := &fakeAdminAPI{status: http.StatusOK}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		status := adminStatus(admin)
		admin.load(body, status)
		w.WriteHeader(status)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	st := openStore(t)
	if len(seed) > 0 {
		if err := st.SetSettings(seed); err != nil {
			t.Fatalf("seed rows: %v", err)
		}
	}
	m, err := New(config.File{Config: cfg, Present: map[string]bool{}}, st, getenv)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f := &switchFixture{t: t, m: m, st: st, cfg: cfg, admin: admin}
	f.stopAdmin = func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(sock)
	}
	// The manual revert timer: the test fires the deadline itself.
	fired := func() {}
	f.fireNow = func() { fired() }
	m.timerStart = func(d time.Duration, fn func()) func() {
		fired = fn
		return func() {}
	}
	t.Cleanup(func() { _ = m.Revert("timeout", time.Now()) })
	return f
}

// adminStatus reads the current status of the fake (the handler needs it
// without a lock of its own).
func adminStatus(a *fakeAdminAPI) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

// setStatus switches the answer of the fake admin API.
func (f *switchFixture) setStatus(status int) {
	f.admin.mu.Lock()
	f.admin.status = status
	f.admin.mu.Unlock()
}

// start starts a switch and fails the test on an error.
func (f *switchFixture) start(changes map[string]string, confirmSeconds int, now time.Time) *Pending {
	f.t.Helper()
	p, err := f.m.StartSwitch(changes, confirmSeconds, now)
	if err != nil {
		f.t.Fatalf("StartSwitch(%v): %v", changes, err)
	}
	return p
}

func (f *switchFixture) caddyfile() string {
	f.t.Helper()
	data, err := os.ReadFile(f.cfg.CaddyConfigPath)
	if err != nil {
		f.t.Fatalf("reading the Caddyfile: %v", err)
	}
	return string(data)
}

func (f *switchFixture) row() *store.PendingSwitch {
	f.t.Helper()
	p, err := f.st.PendingSettings()
	if err != nil {
		f.t.Fatalf("PendingSettings: %v", err)
	}
	return p
}

func (f *switchFixture) auditActions() []string {
	f.t.Helper()
	entries, err := f.st.ListAudit(100)
	if err != nil {
		f.t.Fatalf("ListAudit: %v", err)
	}
	out := []string{}
	for _, row := range entries {
		if a, _ := row["action"].(string); strings.HasPrefix(a, "settings.") {
			out = append(out, a)
		}
	}
	return out
}

// auditRow returns the newest audit row of the given action (or nil).
func (f *switchFixture) auditRow(action string) map[string]any {
	f.t.Helper()
	entries, err := f.st.ListAudit(100)
	if err != nil {
		f.t.Fatalf("ListAudit: %v", err)
	}
	for _, row := range entries {
		if a, _ := row["action"].(string); a == action {
			return row
		}
	}
	return nil
}

// seedClientCert inserts an active client certificate (the precondition of
// a switch to required/public).
func seedClientCert(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := st.EnrollClientCert(store.ClientCert{
		Serial: "1a2b3c", TokenID: "tok_operator", Label: "browser",
		Fingerprint: "aa:bb", IssuedAt: time.Now().UTC().Format(time.RFC3339),
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("EnrollClientCert: %v", err)
	}
}

// TestSwitchConfirmFlow: the pending render is loaded but NOT persisted;
// the confirm loads and persists the file without a generation marker and
// moves the rows into the settings table (source database afterwards).
func TestSwitchConfirmFlow(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	now := time.Now().UTC()

	p := f.start(map[string]string{"mtls_mode": "optional"}, 60, now)
	if p.Generation == "" || len(p.Generation) != 32 {
		t.Fatalf("generation = %q, want 32 hex characters", p.Generation)
	}
	if p.ConfirmUntil == "" || p.CreatedAt == "" || p.Changes["mtls_mode"] != "optional" {
		t.Fatalf("pending object = %+v", p)
	}
	if p.Previous["mtls_mode"].HadRow {
		t.Fatalf("previous[mtls_mode] claims a row that was never stored: %+v", p.Previous)
	}
	// The file is written only on confirm: nothing on disk yet.
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("the pending render was persisted: %v", err)
	}
	// The load carries the generation marker on both operator sites.
	body := f.admin.lastBody()
	for _, host := range []string{"api.switch.example.com", "ai-ploy.switch.example.com"} {
		if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") {
			t.Fatalf("the pending render does not stamp the generation on %s\n%s", host, body)
		}
	}
	// The overlay is render-only: Get() keeps the confirmed value.
	if got := f.m.Get().Config().MTLSMode; got != config.MTLSOff {
		t.Fatalf("Get().MTLSMode = %q, want the confirmed %q", got, config.MTLSOff)
	}
	cfgRender, generation, pending := f.m.ProxySnapshot()
	if !pending || generation != p.Generation || cfgRender.MTLSMode != config.MTLSOptional {
		t.Fatalf("ProxySnapshot = mtls %q generation %q pending %v", cfgRender.MTLSMode, generation, pending)
	}
	if got := f.m.Pending(); got == nil || got.Generation != p.Generation {
		t.Fatalf("Pending() = %+v", got)
	}

	// Confirm through the switched configuration (the generation header).
	snap, err := f.m.Confirm(p.Generation, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if v, src := sourceOf(t, snap, "mtls_mode"); v != "optional" || src != SourceDatabase {
		t.Fatalf("mtls_mode after the confirm = %q/%v, want optional/database", v, src)
	}
	if f.m.Get().Config().MTLSMode != config.MTLSOptional {
		t.Fatalf("the confirmed value did not reach the snapshot")
	}
	if f.m.Pending() != nil {
		t.Fatal("the pending state survived the confirm")
	}
	if p := f.row(); p != nil {
		t.Fatalf("the pending row survived the confirm: %v", p)
	}
	// The file is persisted now, without a generation marker.
	file := f.caddyfile()
	if strings.Contains(file, "header_up X-Aiploy-Proxy-Generation \"") {
		t.Fatalf("the persisted Caddyfile carries a generation marker\n%s", file)
	}
	if !strings.Contains(file, "header_up -X-Aiploy-Proxy-Generation") {
		t.Fatalf("the persisted Caddyfile misses the deletion rule\n%s", file)
	}
	// The values are in the settings table.
	rows, _ := f.st.SettingsAll()
	if rows["mtls_mode"] != "optional" {
		t.Fatalf("rows after the confirm = %v", rows)
	}
	actions := f.auditActions()
	if !contains(actions, "settings.proxy_pending") || !contains(actions, "settings.confirmed") {
		t.Fatalf("audit actions = %v, want proxy_pending and confirmed", actions)
	}
	if f.admin.loadCount() != 2 {
		t.Fatalf("loads = %d, want 2 (pending + confirm)", f.admin.loadCount())
	}
}

// TestSwitchRevertByOperator: the revert restores the previous source
// (created rows deleted, old values restored), loads and persists the
// confirmed render and audits settings.reverted with the reason.
func TestSwitchRevertByOperator(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "optional", "tls_mode": "internal"}, func(string) string { return "" })
	now := time.Now().UTC()

	p := f.start(map[string]string{"mtls_mode": "off", "acme_email": "ops@example.com"}, 60, now)
	if pv := p.Previous["acme_email"]; pv.HadRow {
		t.Fatalf("previous[acme_email] claims a row: %+v", pv)
	}
	if pv := p.Previous["mtls_mode"]; !pv.HadRow || pv.Value != "optional" {
		t.Fatalf("previous[mtls_mode] = %+v, want {optional, true}", pv)
	}
	if err := f.m.Revert("operator", now.Add(5*time.Second)); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	rows, _ := f.st.SettingsAll()
	if rows["mtls_mode"] != "optional" {
		t.Fatalf("rows after the revert = %v, want mtls_mode optional restored", rows)
	}
	if _, has := rows["acme_email"]; has {
		t.Fatalf("the row the switch created survived the revert: %v", rows)
	}
	// tls_mode keeps its seeded value: the revert touches the changed keys only.
	if f.m.Pending() != nil || f.row() != nil {
		t.Fatal("the pending state/row survived the revert")
	}
	// The confirmed render was loaded and persisted (no marker).
	file := f.caddyfile()
	if strings.Contains(file, "header_up X-Aiploy-Proxy-Generation \"") {
		t.Fatalf("the persisted Caddyfile carries a generation marker\n%s", file)
	}
	if !contains(f.auditActions(), "settings.reverted") {
		t.Fatalf("audit actions = %v, want settings.reverted", f.auditActions())
	}
	// A Get() never saw the pending values (overlay only): the confirmed
	// values are unchanged from the start.
	if got := f.m.Get().Config().MTLSMode; got != config.MTLSOptional {
		t.Fatalf("Get().MTLSMode = %q, want the confirmed optional", got)
	}
	// An operator-attributed revert carries the actor's token id and
	// address in the audit row (the daemon keeps "daemon").
	f.start(map[string]string{"mtls_mode": "off"}, 60, now)
	if err := f.m.Revert("operator", now.Add(time.Second), Actor{TokenID: "tok_op", IP: "10.1.2.3"}); err != nil {
		t.Fatalf("Revert (operator): %v", err)
	}
	if row := f.auditRow("settings.reverted"); row == nil || row["token_id"] != "tok_op" || row["ip"] != "10.1.2.3" {
		t.Fatalf("the operator's revert audit = %v, want token tok_op and ip 10.1.2.3", row)
	}
}

// TestSwitchRevertByTimer: the revert timer fires at the deadline (fake
// clock), reverts and rewrites the file; a confirm after the timer is 409.
// The timer's audit row carries no token id and the IP "daemon".
func TestSwitchRevertByTimer(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "optional"}, func(string) string { return "" })
	now := time.Now().UTC()

	f.start(map[string]string{"mtls_mode": "off"}, 30, now)
	f.fireNow() // the deadline is reached
	if f.m.Pending() != nil || f.row() != nil {
		t.Fatal("the timer did not revert the switch")
	}
	rows, _ := f.st.SettingsAll()
	if rows["mtls_mode"] != "optional" {
		t.Fatalf("rows after the timed revert = %v", rows)
	}
	if !strings.Contains(f.caddyfile(), "header_up -X-Aiploy-Proxy-Generation") {
		t.Fatal("the timed revert did not persist the confirmed render")
	}
	if !contains(f.auditActions(), "settings.reverted") {
		t.Fatalf("audit actions = %v, want settings.reverted", f.auditActions())
	}
	if row := f.auditRow("settings.reverted"); row == nil || row["ip"] != "daemon" || row["token_id"] != "" {
		t.Fatalf("the timer's revert audit = %v, want ip daemon and no token id", row)
	}
	// A confirm after the timer won is 409.
	if _, err := f.m.Confirm("whatever", now.Add(time.Minute)); err == nil {
		t.Fatal("a confirm after the timer was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "pending_settings" {
		t.Fatalf("confirm after the timer: %v", err)
	}
}

// TestSwitchSecondPendingRejected: only one switch can be pending.
func TestSwitchSecondPendingRejected(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	now := time.Now().UTC()
	f.start(map[string]string{"mtls_mode": "optional"}, 60, now)
	_, err := f.m.StartSwitch(map[string]string{"tls_mode": "internal"}, 60, now.Add(time.Second))
	if se, ok := err.(*Error); !ok || se.Status != 409 || se.Code != "pending_settings" {
		t.Fatalf("second switch: %v, want 409 pending_settings", err)
	}
	// The pending state of the first switch is untouched.
	if got := f.m.Pending(); got == nil || got.Changes["mtls_mode"] != "optional" {
		t.Fatalf("the first switch was disturbed: %+v", got)
	}
}

// TestConfirmAfterDeadline: a confirm at or after the deadline is 409; the
// timer still reverts afterwards.
func TestConfirmAfterDeadline(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	now := time.Now().UTC()
	p := f.start(map[string]string{"mtls_mode": "optional"}, 30, now)
	if _, err := f.m.Confirm(p.Generation, now.Add(30*time.Second)); err == nil {
		t.Fatal("a confirm at the deadline was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "pending_settings" {
		t.Fatalf("confirm at the deadline: %v", err)
	}
	// The switch is still pending; the timer reverts it.
	if f.m.Pending() == nil {
		t.Fatal("the switch vanished before the timer ran")
	}
	f.fireNow()
	if f.m.Pending() != nil {
		t.Fatal("the timer did not revert after the refused confirm")
	}
}

// TestConfirmWrongGenerationReloads: a confirm with a wrong or missing
// generation (Caddy was restarted in between) is 409, loads the pending
// render again and audits settings.pending_reloaded; the switch stays
// pending and a correct confirm succeeds afterwards.
func TestConfirmWrongGenerationReloads(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	now := time.Now().UTC()
	p := f.start(map[string]string{"mtls_mode": "optional"}, 120, now)
	loads := f.admin.loadCount()

	for _, gen := range []string{"", "deadbeef"} {
		if _, err := f.m.Confirm(gen, now.Add(time.Second)); err == nil {
			t.Fatalf("confirm with generation %q was accepted", gen)
		} else if se := err.(*Error); se.Status != 409 || se.Code != "pending_settings" {
			t.Fatalf("confirm with generation %q: %v", gen, err)
		}
	}
	if f.admin.loadCount() != loads+2 {
		t.Fatalf("loads = %d, want %d (the pending render was loaded again per refused confirm)", f.admin.loadCount(), loads+2)
	}
	if !contains(f.auditActions(), "settings.pending_reloaded") {
		t.Fatalf("audit actions = %v, want settings.pending_reloaded", f.auditActions())
	}
	if f.m.Pending() == nil {
		t.Fatal("the switch did not stay pending")
	}
	// A correct confirm still works.
	if _, err := f.m.Confirm(p.Generation, now.Add(2*time.Second)); err != nil {
		t.Fatalf("Confirm after the reload: %v", err)
	}
}

// TestSwitchRejectedLoad: a rejected load deletes the row and answers 502
// proxy_reload_failed — nothing changed (no row, no pending state, no
// file).
func TestSwitchRejectedLoad(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	f.setStatus(http.StatusBadRequest)
	_, err := f.m.StartSwitch(map[string]string{"mtls_mode": "optional"}, 60, time.Now().UTC())
	if se, ok := err.(*Error); !ok || se.Status != 502 || se.Code != "proxy_reload_failed" {
		t.Fatalf("StartSwitch with a rejected load: %v, want 502 proxy_reload_failed", err)
	}
	if f.row() != nil || f.m.Pending() != nil {
		t.Fatal("a rejected load left a row or a pending state behind")
	}
	if _, serr := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(serr) {
		t.Fatalf("a rejected load wrote the Caddyfile: %v", serr)
	}
	// Caddy down is a load error as well (LoadOnly never persists).
	f2 := newSwitchFixture(t, nil, func(string) string { return "" })
	f2.stopAdmin()
	_, err = f2.m.StartSwitch(map[string]string{"mtls_mode": "optional"}, 60, time.Now().UTC())
	if se, ok := err.(*Error); !ok || se.Status != 502 {
		t.Fatalf("StartSwitch with Caddy down: %v, want 502 proxy_reload_failed", err)
	}
	if f2.row() != nil {
		t.Fatal("a load error with Caddy down left a row behind")
	}
	if _, serr := os.Stat(f2.cfg.CaddyConfigPath); !os.IsNotExist(serr) {
		t.Fatalf("a load error with Caddy down persisted the Caddyfile: %v", serr)
	}
}

// TestConfirmWhenTimerWon: the pending row is gone when the confirm
// arrives (the timer already deleted it) — the confirm answers 409, clears
// the state and loads the confirmed render.
func TestConfirmWhenTimerWon(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "optional"}, func(string) string { return "" })
	now := time.Now().UTC()
	p := f.start(map[string]string{"mtls_mode": "off"}, 120, now)
	// The timer won between the deadline check and the transaction
	// (simulated: the row is deleted behind the manager's back).
	if err := f.st.DeletePendingSettings(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Confirm(p.Generation, now.Add(time.Second)); err == nil {
		t.Fatal("a confirm against a lost pending row was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "pending_settings" {
		t.Fatalf("confirm against a lost row: %v", err)
	}
	if f.m.Pending() != nil {
		t.Fatal("the pending state survived the lost race")
	}
	// The last load is the confirmed render (no marker).
	if strings.Contains(f.admin.lastBody(), "header_up X-Aiploy-Proxy-Generation \"") {
		t.Fatalf("the confirmed render carries a marker\n%s", f.admin.lastBody())
	}
	rows, _ := f.st.SettingsAll()
	if rows["mtls_mode"] != "optional" {
		t.Fatalf("rows after the lost race = %v, want the previous value", rows)
	}
}

// TestDiscardPendingAtStart: a leftover row is audited as
// settings.reverted (daemon_restart); it is deleted when the first reload
// succeeded and kept when it failed (a later start retries).
func TestDiscardPendingAtStart(t *testing.T) {
	f := newSwitchFixture(t, nil, func(string) string { return "" })
	now := time.Now().UTC()

	// No row: nothing happens.
	if err := f.m.DiscardPendingAtStart(now, nil); err != nil {
		t.Fatalf("DiscardPendingAtStart without a row: %v", err)
	}
	if got := f.auditActions(); contains(got, "settings.reverted") {
		t.Fatalf("a revert was audited without a row: %v", got)
	}

	// A row exists, the first reload succeeded: audited and deleted.
	if err := f.st.PutPendingSettings(store.PendingSwitch{
		Generation: "abcdef01", Changes: map[string]string{"mtls_mode": "optional"},
		Previous:     map[string]store.PreviousValue{"mtls_mode": {Value: "", HadRow: false}},
		ConfirmUntil: now.Add(time.Minute).Format(time.RFC3339), CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.m.DiscardPendingAtStart(now, nil); err != nil {
		t.Fatalf("DiscardPendingAtStart: %v", err)
	}
	if f.row() != nil {
		t.Fatal("the row survived a successful first reload")
	}
	if !contains(f.auditActions(), "settings.reverted") {
		t.Fatalf("audit actions = %v, want settings.reverted", f.auditActions())
	}
	if f.m.Pending() != nil {
		t.Fatal("DiscardPendingAtStart published a pending state")
	}

	// A row exists, the first reload failed: KEPT and NOT audited (the
	// switch was not reverted; a later start retries).
	if err := f.st.PutPendingSettings(store.PendingSwitch{
		Generation: "abcdef02", Changes: map[string]string{"mtls_mode": "optional"},
		Previous:     map[string]store.PreviousValue{},
		ConfirmUntil: now.Add(time.Minute).Format(time.RFC3339), CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.m.DiscardPendingAtStart(now, errors.New("caddy admin: dial failed")); err != nil {
		t.Fatalf("DiscardPendingAtStart with a reload error: %v", err)
	}
	if f.row() == nil {
		t.Fatal("the row was deleted although the first reload failed")
	}
	// No NEW revert was audited: only the discard of a deleted row is one
	// (the audit rows from the successful discard above stay).
	before := len(f.auditActions())
	if err := f.m.DiscardPendingAtStart(now, errors.New("caddy admin: dial failed")); err != nil {
		t.Fatalf("second DiscardPendingAtStart with a reload error: %v", err)
	}
	if after := len(f.auditActions()); after != before {
		t.Fatalf("a revert was audited although the row was kept: %d -> %d rows", before, after)
	}
}

// TestSwitchPreconditions: every rule of spec 07 §4.1.2 with its code.
func TestSwitchPreconditions(t *testing.T) {
	getenv := func(string) string { return "" }
	newF := func() *switchFixture { return newSwitchFixture(t, nil, getenv) }
	now := time.Now().UTC()

	// A key that is not guarded is read-only here.
	f := newF()
	if _, err := f.m.StartSwitch(map[string]string{"monitor_interval_sec": "45"}, 0, now); err == nil {
		t.Fatal("a runtime key was accepted")
	} else if se := err.(*Error); se.Status != 403 || se.Code != "setting_readonly" {
		t.Fatalf("runtime key: %v", err)
	}
	// An unknown key is read-only here as well.
	if _, err := f.m.StartSwitch(map[string]string{"no_such_key": "x"}, 0, now); err == nil {
		t.Fatal("an unknown key was accepted")
	} else if se := err.(*Error); se.Status != 403 || se.Code != "setting_readonly" {
		t.Fatalf("unknown key: %v", err)
	}

	// An environment override is 409 setting_overridden.
	f = newSwitchFixture(t, nil, func(k string) string {
		if k == "AIPLOY_MTLS_MODE" {
			return "required"
		}
		return ""
	})
	seedClientCert(t, f.st)
	if _, err := f.m.StartSwitch(map[string]string{"mtls_mode": "optional"}, 0, now); err == nil {
		t.Fatal("an overridden key was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "setting_overridden" {
		t.Fatalf("overridden key: %v", err)
	}

	// An invalid value is 400 invalid_setting.
	f = newF()
	if _, err := f.m.StartSwitch(map[string]string{"tls_mode": "letsencrypt"}, 0, now); err == nil {
		t.Fatal("an invalid value was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_setting" {
		t.Fatalf("invalid value: %v", err)
	}

	// The combination rules come from config.Validate: exposure public
	// needs acme + required + CIDRs.
	f = newF()
	if _, err := f.m.StartSwitch(map[string]string{"exposure": "public"}, 0, now); err == nil {
		t.Fatal("exposure public alone was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_setting" {
		t.Fatalf("exposure public alone: %v", err)
	}
	// acme without an email is invalid as well.
	if _, err := f.m.StartSwitch(map[string]string{"tls_mode": "acme"}, 0, now); err == nil {
		t.Fatal("tls_mode acme without an email was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_setting" {
		t.Fatalf("acme without an email: %v", err)
	}

	// The full public combination without an active client certificate is
	// 409 client_certificate_missing.
	pub := map[string]string{
		"exposure": "public", "tls_mode": "acme", "acme_email": "ops@example.com",
		"mtls_mode": "required", "mtls_enroll_cidrs": "10.0.0.0/8",
	}
	f = newF()
	if _, err := f.m.StartSwitch(pub, 0, now); err == nil {
		t.Fatal("the public combination without a certificate was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "client_certificate_missing" {
		t.Fatalf("public without a certificate: %v", err)
	} else if !strings.Contains(se.Hint, "enroll") {
		t.Fatalf("the hint does not tell the operator to enroll: %q", se.Hint)
	}
	// With an active certificate the switch starts; CountActiveClientCertificates
	// is consulted (an expired certificate does not count).
	f = newF()
	seedClientCert(t, f.st)
	if _, err := f.m.StartSwitch(pub, 0, now); err != nil {
		t.Fatalf("the public combination with a certificate: %v", err)
	}
	f2 := newSwitchFixture(t, nil, getenv)
	if _, err := f2.st.EnrollClientCert(store.ClientCert{
		Serial: "dead", TokenID: "tok", Label: "expired", Fingerprint: "ff",
		IssuedAt: now.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
		NotAfter: now.Add(-24 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f2.m.StartSwitch(pub, 0, now); err == nil {
		t.Fatal("the public combination with an expired certificate was accepted")
	} else if se := err.(*Error); se.Status != 409 || se.Code != "client_certificate_missing" {
		t.Fatalf("public with an expired certificate: %v", err)
	}

	// confirm_seconds: out of range is 400 invalid_request, 0 is the
	// default 180.
	f = newF()
	if _, err := f.m.StartSwitch(map[string]string{"mtls_mode": "optional"}, 5, now); err == nil {
		t.Fatal("confirm_seconds 5 was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_request" {
		t.Fatalf("confirm_seconds 5: %v", err)
	}
	if _, err := f.m.StartSwitch(map[string]string{"mtls_mode": "optional"}, 601, now); err == nil {
		t.Fatal("confirm_seconds 601 was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_request" {
		t.Fatalf("confirm_seconds 601: %v", err)
	}
	p := f.start(map[string]string{"mtls_mode": "optional"}, 0, now)
	until, err := time.Parse(time.RFC3339, p.ConfirmUntil)
	if err != nil {
		t.Fatalf("confirm_until: %v", err)
	}
	if d := until.Sub(now); d < 179*time.Second || d > 181*time.Second {
		t.Fatalf("the default window is %v, want about 180s", d)
	}

	// Values that change nothing are 400 invalid_request.
	f = newF()
	if _, err := f.m.StartSwitch(map[string]string{"tls_mode": "internal", "exposure": "lan"}, 0, now); err == nil {
		t.Fatal("a no-change switch was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_request" {
		t.Fatalf("no-change switch: %v", err)
	}
	if _, err := f.m.StartSwitch(map[string]string{}, 0, now); err == nil {
		t.Fatal("an empty switch was accepted")
	} else if se := err.(*Error); se.Status != 400 || se.Code != "invalid_request" {
		t.Fatalf("empty switch: %v", err)
	}
}

// TestOverlayOnlyRenderOverlay: handlers and loops keep the confirmed
// values while a switch is pending; only the render snapshot sees the
// overlay; GET-style views show the persisted values plus pending.
func TestOverlayOnlyRenderOverlay(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{
		"exposure": "public", "tls_mode": "acme", "acme_email": "ops@example.com",
		"mtls_mode": "required", "mtls_enroll_cidrs": "10.0.0.0/8",
	}, func(string) string { return "" })
	seedClientCert(t, f.st)
	now := time.Now().UTC()

	// A confirmed-public host with a pending lan: the handlers keep public.
	p := f.start(map[string]string{"exposure": "lan"}, 60, now)
	cfg := f.m.Get().Config()
	if cfg.Exposure != "public" {
		t.Fatalf("Get().Exposure = %q, want the confirmed public", cfg.Exposure)
	}
	cfgRender, generation, pending := f.m.ProxySnapshot()
	if !pending || generation != p.Generation {
		t.Fatalf("ProxySnapshot pending=%v generation=%q", pending, generation)
	}
	if cfgRender.Exposure != "lan" {
		t.Fatalf("the render snapshot does not carry the overlay: %q", cfgRender.Exposure)
	}
	// The pending object shows the persisted values plus the overlay.
	got := f.m.Pending()
	if got.Changes["exposure"] != "lan" || got.Previous["exposure"].Value != "public" || !got.Previous["exposure"].HadRow {
		t.Fatalf("pending object = %+v", got)
	}
	// Redacted passes the guarded values through (they carry no secrets).
	red := got.Redacted()
	if red["changes"].(map[string]string)["exposure"] != "lan" {
		t.Fatalf("Redacted changes = %v", red["changes"])
	}
	// The revert restores the confirmed state everywhere.
	if err := f.m.Revert("operator", now.Add(time.Second)); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if f.m.Get().Config().Exposure != "public" || f.m.Pending() != nil {
		t.Fatal("the revert did not restore the confirmed state")
	}
}

// TestLoaderSerialization: a route refresh (ReloadProxyFromStore — the
// path deploy.Manager.ReloadProxy delegates to) during a pending switch
// loads the overlay and leaves the Caddyfile byte-identical; after the
// revert the confirmed render is loaded last; concurrent reloads do not
// interleave.
func TestLoaderSerialization(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "optional"}, func(string) string { return "" })
	now := time.Now().UTC()

	p := f.start(map[string]string{"mtls_mode": "off"}, 120, now)
	// The Caddyfile does not exist yet (the pending render is not
	// persisted): a route refresh must not create it.
	if err := f.m.ReloadProxyFromStore(f.st); err != nil {
		t.Fatalf("route refresh during the switch: %v", err)
	}
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("the route refresh persisted the pending render: %v", err)
	}
	// The refresh loaded the overlay (marker + off mode: no client_auth at
	// all in one body).
	body := f.admin.lastBody()
	if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") ||
		strings.Contains(body, "client_auth") {
		t.Fatalf("the route refresh did not load the overlay\n%s", body)
	}

	// After the revert the confirmed render is loaded last (no marker,
	// the seeded optional mode again).
	if err := f.m.Revert("operator", now.Add(time.Second)); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if err := f.m.ReloadProxyFromStore(f.st); err != nil {
		t.Fatalf("route refresh after the revert: %v", err)
	}
	body = f.admin.lastBody()
	if strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \"") ||
		!strings.Contains(body, "verify_if_given") {
		t.Fatalf("the route refresh after the revert did not load the confirmed render\n%s", body)
	}

	// Two concurrent reloads do not interleave: the fake records begin/end
	// per load, and the events alternate.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.m.ReloadProxyFromStore(f.st); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent reload: %v", err)
	}
	f.admin.mu.Lock()
	events := append([]string{}, f.admin.events...)
	f.admin.mu.Unlock()
	// The last four events must be begin,end,begin,end in some pairing —
	// strictly alternating, never begin,begin.
	tail := events[len(events)-4:]
	if !reflect.DeepEqual(tail, []string{"begin", "end", "begin", "end"}) {
		t.Fatalf("the loads interleaved: %v", events)
	}
}

// TestReloadProxyCfgOverlayWins: the blue-green switch reload renders from
// the CURRENT confirmed snapshot plus the pending overlay — the caller's
// (possibly stale) snapshot is never used, with and without a pending
// switch (loading it would undo a confirmed switch).
func TestReloadProxyCfgOverlayWins(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "optional"}, func(string) string { return "" })
	now := time.Now().UTC()
	p := f.start(map[string]string{"mtls_mode": "off"}, 120, now)

	// The caller's snapshot still carries optional; the render (confirmed
	// optional + overlay off) wins: marker, no client_auth at all.
	caller := f.m.Get().Config()
	if caller.MTLSMode != config.MTLSOptional {
		t.Fatalf("the caller's snapshot = %q, want optional", caller.MTLSMode)
	}
	used, err := f.m.ReloadProxyCfgFromStore(f.st)
	if err != nil {
		t.Fatalf("ReloadProxyCfgFromStore: %v", err)
	}
	body := f.admin.lastBody()
	if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") ||
		strings.Contains(body, "client_auth") {
		t.Fatalf("the overlay did not win over the caller's snapshot\n%s", body)
	}
	if used.MTLSMode != config.MTLSOff {
		t.Fatalf("the returned configuration = %q, want the rendered overlay (off)", used.MTLSMode)
	}
	// Without a pending switch the CURRENT confirmed snapshot is rendered —
	// a stale caller snapshot (here: the optional copy taken before the
	// confirm) is ignored. Confirm to off first: the caller keeps its old
	// optional copy.
	caller2 := f.m.Get().Config() // optional (before the confirm)
	if _, err := f.m.Confirm(p.Generation, now.Add(time.Second)); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	used, err = f.m.ReloadProxyCfgFromStore(f.st)
	if err != nil {
		t.Fatalf("ReloadProxyCfgFromStore after the confirm: %v", err)
	}
	if body = f.admin.lastBody(); strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \"") ||
		strings.Contains(body, "verify_if_given") {
		t.Fatalf("after the confirm the stale snapshot was rendered\n%s", body)
	}
	if used.MTLSMode != config.MTLSOff || caller2.MTLSMode != config.MTLSOptional {
		t.Fatalf("used = %q caller = %q, want off/optional (the stale copy must be ignored)", used.MTLSMode, caller2.MTLSMode)
	}
	// Nothing was persisted from the stale snapshot: the file carries the
	// confirmed off mode (no client_auth anywhere).
	if file := f.caddyfile(); strings.Contains(file, "client_auth") {
		t.Fatalf("the persisted Caddyfile carries the stale optional mode\n%s", file)
	}
	_ = caller
}

// TestReloadProxyCfgUsesCurrentConfirmedSnapshot (blocker regression): a
// caller with a stale snapshot (mtls_mode off) while the confirmed snapshot
// says required gets the required render loaded and persisted — never the
// off render (which, persisted after a confirmed required switch, would
// make the next daemon start fail VerifyMTLSRendered).
func TestReloadProxyCfgUsesCurrentConfirmedSnapshot(t *testing.T) {
	f := newSwitchFixture(t, map[string]string{"mtls_mode": "required"}, func(string) string { return "" })
	// The caller's stale snapshot: off (e.g. read before the confirmed
	// switch), with the fixture's paths.
	caller := f.cfg
	caller.MTLSMode = config.MTLSOff

	used, err := f.m.ReloadProxyCfgFromStore(f.st)
	if err != nil {
		t.Fatalf("ReloadProxyCfgFromStore: %v", err)
	}
	if used.MTLSMode != config.MTLSRequired {
		t.Fatalf("used = %q, want the current confirmed required", used.MTLSMode)
	}
	body := f.admin.lastBody()
	if !strings.Contains(body, "require_and_verify") {
		t.Fatalf("the loaded render does not carry the confirmed required mode\n%s", body)
	}
	// Nothing was persisted with the stale off mode: the file carries the
	// client_auth block (an off render would not).
	file := f.caddyfile()
	if !strings.Contains(file, "client_auth") || !strings.Contains(file, "require_and_verify") {
		t.Fatalf("the stale off render was persisted\n%s", file)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
