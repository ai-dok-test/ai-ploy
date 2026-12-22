package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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

// The --json form prints the Setting list.
func TestRunSettingsShowJSON(t *testing.T) {
	out := runSettingsShowTest(t, []string{"--json"}, map[string]string{"backup_repo": "s3:bucket"})
	if !strings.Contains(out, `"key": "backup_repo"`) ||
		!strings.Contains(out, `"value": "s3:bucket"`) ||
		!strings.Contains(out, `"source": "database"`) {
		t.Errorf("the JSON output is not the setting list: %q", out)
	}
}
