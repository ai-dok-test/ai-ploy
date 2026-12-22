package settings

import (
	"path/filepath"
	"strings"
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

// sourceOf returns the value and the source of one setting in the
// snapshot.
func sourceOf(t *testing.T, snap *Snapshot, key string) (string, Source) {
	t.Helper()
	entry, ok := snap.Get(key)
	if !ok {
		t.Fatalf("%s is not registered", key)
	}
	return entry.Value, entry.Source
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
		// bool (runtime): file false, database false, environment true —
		// the source shows which layer wins even when the values repeat
		{"monitor_auto_rollback", "false", "false", "true", "AIPLOY_MONITOR_AUTO_ROLLBACK", "false", false},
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
