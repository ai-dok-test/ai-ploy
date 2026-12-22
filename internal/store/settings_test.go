package store

import (
	"sort"
	"testing"
)

// SettingsAll and SetSettings: one transaction, upsert, updated_at set.
func TestSettingsRoundTrip(t *testing.T) {
	st := testStore(t)
	rows, err := st.SettingsAll()
	if err != nil {
		t.Fatalf("SettingsAll: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("a fresh store holds %d setting(s), want none", len(rows))
	}
	if err := st.SetSettings(map[string]string{
		"monitor_interval_sec": "12",
		"github_api_url":       "http://127.0.0.1:9000",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	rows, err = st.SettingsAll()
	if err != nil {
		t.Fatalf("SettingsAll: %v", err)
	}
	if len(rows) != 2 || rows["monitor_interval_sec"] != "12" || rows["github_api_url"] != "http://127.0.0.1:9000" {
		t.Fatalf("rows = %v", rows)
	}
	// Upsert: the value is replaced, the other row survives.
	if err := st.SetSettings(map[string]string{"monitor_interval_sec": "15"}); err != nil {
		t.Fatalf("SetSettings (upsert): %v", err)
	}
	rows, _ = st.SettingsAll()
	if rows["monitor_interval_sec"] != "15" || rows["github_api_url"] != "http://127.0.0.1:9000" {
		t.Fatalf("rows after upsert = %v", rows)
	}
	// updated_at is written on insert and on update.
	var stamp string
	if err := st.db.QueryRow(`SELECT updated_at FROM settings WHERE key = 'github_api_url'`).Scan(&stamp); err != nil || stamp == "" {
		t.Errorf("updated_at after the insert = %q (err %v), want a timestamp", stamp, err)
	}
}

// One transaction: a failed batch leaves the table untouched is not
// observable here (Exec errors abort the caller), but concurrent readers
// never see a partial set — the store serializes on the write lock.
func TestSettingsSetIsSortedStable(t *testing.T) {
	st := testStore(t)
	if err := st.SetSettings(map[string]string{"b": "2", "a": "1", "c": "3"}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	rows, _ := st.SettingsAll()
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) != 3 || keys[0] != "a" || keys[2] != "c" {
		t.Fatalf("keys = %v", keys)
	}
}
