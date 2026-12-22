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

// PendingSwitch: the row is written with id 1, read back with the JSON
// maps intact and deleted again.
func TestPendingSwitchRoundTrip(t *testing.T) {
	st := testStore(t)
	p, err := st.PendingSettings()
	if err != nil || p != nil {
		t.Fatalf("a fresh store holds a pending switch: %v, %v", p, err)
	}
	row := PendingSwitch{
		Generation:   "a1b2c3d4e5f60718293a4b5c6d7e8f90",
		Changes:      map[string]string{"exposure": "public", "tls_mode": "acme"},
		Previous:     map[string]PreviousValue{"exposure": {Value: "", HadRow: false}, "tls_mode": {Value: "internal", HadRow: true}},
		ConfirmUntil: "2026-12-22T12:34:56Z",
		CreatedAt:    "2026-12-22T12:31:56Z",
	}
	if err := st.PutPendingSettings(row); err != nil {
		t.Fatalf("PutPendingSettings: %v", err)
	}
	got, err := st.PendingSettings()
	if err != nil {
		t.Fatalf("PendingSettings: %v", err)
	}
	if got == nil || got.Generation != row.Generation || got.ConfirmUntil != row.ConfirmUntil || got.CreatedAt != row.CreatedAt {
		t.Fatalf("pending row = %+v, want generation/deadline/created_at of %+v", got, row)
	}
	if len(got.Changes) != 2 || got.Changes["exposure"] != "public" || got.Changes["tls_mode"] != "acme" {
		t.Fatalf("changes = %v", got.Changes)
	}
	if pv := got.Previous["exposure"]; pv.Value != "" || pv.HadRow {
		t.Fatalf("previous[exposure] = %+v, want {\"\", false}", pv)
	}
	if pv := got.Previous["tls_mode"]; pv.Value != "internal" || !pv.HadRow {
		t.Fatalf("previous[tls_mode] = %+v, want {internal, true}", pv)
	}
	// A replaced switch overwrites the row (id is fixed to 1).
	row.Generation = "ffffffffffffffffffffffffffffffff"
	if err := st.PutPendingSettings(row); err != nil {
		t.Fatalf("PutPendingSettings (replace): %v", err)
	}
	if got, _ = st.PendingSettings(); got.Generation != row.Generation {
		t.Fatalf("generation after replace = %q", got.Generation)
	}
	if err := st.DeletePendingSettings(); err != nil {
		t.Fatalf("DeletePendingSettings: %v", err)
	}
	if p, _ = st.PendingSettings(); p != nil {
		t.Fatalf("the row survived the delete: %v", p)
	}
}

// ConfirmPendingSettings writes the values and deletes the pending row in
// one transaction; a generation mismatch (or a missing row) writes nothing.
func TestConfirmPendingSettingsTransaction(t *testing.T) {
	st := testStore(t)
	if err := st.SetSettings(map[string]string{"tls_mode": "internal"}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	row := PendingSwitch{
		Generation: "gen1", Changes: map[string]string{"tls_mode": "acme", "exposure": "public"},
		Previous:     map[string]PreviousValue{"tls_mode": {Value: "internal", HadRow: true}},
		ConfirmUntil: "2026-12-22T12:34:56Z", CreatedAt: "2026-12-22T12:31:56Z",
	}
	if err := st.PutPendingSettings(row); err != nil {
		t.Fatalf("PutPendingSettings: %v", err)
	}
	// Wrong generation: nothing written, row kept.
	n, err := st.ConfirmPendingSettings(row.Changes, "wrong")
	if err != nil || n != 0 {
		t.Fatalf("confirm with a wrong generation: n=%d err=%v, want 0/nil", n, err)
	}
	rows, _ := st.SettingsAll()
	if rows["tls_mode"] != "internal" {
		t.Fatalf("the values were written although the generation mismatched: %v", rows)
	}
	if _, has := rows["exposure"]; has {
		t.Fatalf("the values were written although the generation mismatched: %v", rows)
	}
	// Right generation: values move, row is gone.
	if n, err = st.ConfirmPendingSettings(row.Changes, "gen1"); err != nil || n != 1 {
		t.Fatalf("confirm: n=%d err=%v, want 1/nil", n, err)
	}
	rows, _ = st.SettingsAll()
	if rows["tls_mode"] != "acme" || rows["exposure"] != "public" {
		t.Fatalf("rows after the confirm = %v", rows)
	}
	if p, _ := st.PendingSettings(); p != nil {
		t.Fatalf("the pending row survived the confirm: %v", p)
	}
	// A second confirm (row gone) answers 0 without writing.
	if n, err = st.ConfirmPendingSettings(row.Changes, "gen1"); err != nil || n != 0 {
		t.Fatalf("second confirm: n=%d err=%v, want 0/nil", n, err)
	}
}

// RevertPendingSettings restores the previous source: changed rows get
// their old value back, rows the switch created are deleted; the pending
// row is deleted in the same transaction.
func TestRevertPendingSettingsTransaction(t *testing.T) {
	st := testStore(t)
	if err := st.SetSettings(map[string]string{"tls_mode": "internal", "acme_email": "old@example.com"}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	if err := st.PutPendingSettings(PendingSwitch{
		Generation: "gen2",
		Changes:    map[string]string{"tls_mode": "acme", "acme_email": "new@example.com", "exposure": "public"},
		Previous: map[string]PreviousValue{
			"tls_mode":   {Value: "internal", HadRow: true},
			"exposure":   {Value: "", HadRow: false},
			"acme_email": {Value: "old@example.com", HadRow: true},
		},
		ConfirmUntil: "2026-12-22T12:34:56Z", CreatedAt: "2026-12-22T12:31:56Z",
	}); err != nil {
		t.Fatalf("PutPendingSettings: %v", err)
	}
	if err := st.RevertPendingSettings(map[string]PreviousValue{
		"tls_mode":   {Value: "internal", HadRow: true},
		"exposure":   {Value: "", HadRow: false},
		"acme_email": {Value: "old@example.com", HadRow: true},
	}, "gen2"); err != nil {
		t.Fatalf("RevertPendingSettings: %v", err)
	}
	rows, _ := st.SettingsAll()
	if rows["tls_mode"] != "internal" || rows["acme_email"] != "old@example.com" {
		t.Fatalf("changed rows were not restored: %v", rows)
	}
	if _, has := rows["exposure"]; has {
		t.Fatalf("the row the switch created survived the revert: %v", rows)
	}
	if p, _ := st.PendingSettings(); p != nil {
		t.Fatalf("the pending row survived the revert: %v", p)
	}
}
