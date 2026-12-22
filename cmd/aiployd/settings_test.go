package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"aiploy/internal/store"
)

// runSettingsShowTest seeds a store with one row, runs `settings show` and
// returns its stdout.
func runSettingsShowTest(t *testing.T, args []string, rows map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AIPLOY_STATE_DIR", dir)
	t.Setenv("AIPLOY_DOMAIN", "demo.test")
	st, err := store.Open(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if len(rows) > 0 {
		if err := st.SetSettings(rows); err != nil {
			t.Fatalf("SetSettings: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	runSettings(args)
	w.Close()
	os.Stdout = old
	buf := make([]byte, 64<<10)
	n, _ := r.Read(buf)
	return string(buf[:n])
}

// `aiployd settings show` prints every setting with its layer: the
// database row, the environment override (the generic rule) and the
// defaults.
func TestRunSettingsShowLayers(t *testing.T) {
	t.Setenv("AIPLOY_RECONCILE_INTERVAL_SEC", "30")
	out := runSettingsShowTest(t, nil, map[string]string{"monitor_interval_sec": "45"})
	if !strings.Contains(out, "monitor_interval_sec  45  database") {
		t.Errorf("output does not show the database row: %q", out)
	}
	if !strings.Contains(out, "reconcile_interval_sec  30  environment") {
		t.Errorf("output does not show the environment layer: %q", out)
	}
	if !strings.Contains(out, "monitor_fail_threshold  3  default") {
		t.Errorf("output does not show the default layer: %q", out)
	}
}

// The --json form prints the Setting list; values that can embed
// credentials are redacted.
func TestRunSettingsShowJSON(t *testing.T) {
	out := runSettingsShowTest(t, []string{"--json"}, map[string]string{
		"backup_repo": "rest:https://user:secretpass@host/repo",
	})
	if !strings.Contains(out, `"key": "backup_repo"`) ||
		!strings.Contains(out, `"source": "database"`) {
		t.Errorf("the JSON output is not the setting list: %q", out)
	}
	if strings.Contains(out, "secretpass") {
		t.Errorf("the JSON output leaks the repository credential: %q", out)
	}
	if !strings.Contains(out, `rest:https://user:***@host/repo`) {
		t.Errorf("the JSON output does not show the redacted value: %q", out)
	}
}

// downgradeBelow simulates a database of an older binary: the schema rows
// above version are removed and the settings tables are dropped.
func downgradeBelow(t *testing.T, dbPath string, version int) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= ?`, version); err != nil {
		t.Fatalf("delete schema rows: %v", err)
	}
	for _, table := range []string{"settings", "settings_pending"} {
		if _, err := db.Exec(`DROP TABLE IF EXISTS ` + table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
}

// schemaVersions returns the recorded schema versions.
func schemaVersions(t *testing.T, dbPath string) []int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// `settings show` against a database of an older schema: it answers the
// error and writes NOTHING — the version rows are untouched and no schema
// backup or migration happens.
func TestRunSettingsShowLeavesOlderSchemaUntouched(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIPLOY_STATE_DIR", dir)
	t.Setenv("AIPLOY_DOMAIN", "demo.test")
	dbPath := filepath.Join(dir, "aiploy.db")
	st, err := store.Open(dbPath, filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	downgradeBelow(t, dbPath, 8)

	if err := runSettingsE(nil); err == nil {
		t.Fatal("settings show against the older schema succeeded, want an error")
	}
	// Nothing was written: the version rows still end below 8, the
	// settings tables were not recreated, no backup files exist.
	got := schemaVersions(t, dbPath)
	for _, v := range got {
		if v >= 8 {
			t.Errorf("schema_migrations gained version %d: settings show migrated the database", v)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='settings'`).Scan(&name); err == nil {
		t.Error("the settings table was recreated by settings show")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak-") {
			t.Errorf("settings show wrote a migration backup: %s", e.Name())
		}
	}
}

// A database of a newer binary is refused with a clear message.
func TestRunSettingsShowRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIPLOY_STATE_DIR", dir)
	t.Setenv("AIPLOY_DOMAIN", "demo.test")
	dbPath := filepath.Join(dir, "aiploy.db")
	st, err := store.Open(dbPath, filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE schema_migrations SET version = 99999
		WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	err = runSettingsE(nil)
	if err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("error = %v, want the binary-too-old message", err)
	}
}

// A missing database is an error and nothing is created (no database file,
// the master key is untouched).
func TestRunSettingsShowMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIPLOY_STATE_DIR", dir)
	t.Setenv("AIPLOY_DOMAIN", "demo.test")
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	st, err := store.Open(dbPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	keyBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dbPath); err != nil {
		t.Fatal(err)
	}
	err = runSettingsE(nil)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("error = %v, want the missing-database message", err)
	}
	if _, err := os.Stat(dbPath); err == nil {
		t.Error("settings show created the database file")
	}
	keyAfter, err := os.ReadFile(keyPath)
	if err != nil || string(keyAfter) != string(keyBefore) {
		t.Error("settings show touched the master key")
	}
}

// TestRunSettingsAcceptsTheWordShow: the documented form is
// `aiployd settings show` (spec 07 §9); the word is optional.
func TestRunSettingsAcceptsTheWordShow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIPLOY_STATE_DIR", dir)
	t.Setenv("AIPLOY_DOMAIN", "demo.test")
	st, err := store.Open(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := runSettingsE([]string{"show", "--json"}); err != nil {
		t.Fatalf("settings show --json: %v", err)
	}
	if err := runSettingsE([]string{"show"}); err != nil {
		t.Fatalf("settings show: %v", err)
	}
}
