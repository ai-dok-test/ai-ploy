package settings

import (
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
