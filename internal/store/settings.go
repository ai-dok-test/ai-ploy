package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// The settings table (phase D, spec 07 §4.1, migration v8): the values set
// over the API. Precedence: AIPLOY_* environment variable > this table >
// config file > default — the layering itself lives in internal/settings.

// SettingsAll returns every stored setting as key -> value. Unknown keys
// are returned as they are: the settings manager ignores what it does not
// know (a database of a newer binary).
func (s *Store) SettingsAll() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetSettings upserts the given values in one transaction (all or
// nothing): the caller has validated the whole resulting configuration
// before, so a partial write could never be observed with a stale
// snapshot. updated_at is set on every row.
func (s *Store) SetSettings(values map[string]string) error {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stamp := now()
	for _, k := range keys {
		if _, err := stmt.Exec(k, values[k], stamp); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PreviousValue is one entry of the `previous` map of a pending guarded
// switch (spec 07 §4.1.2, design review "State machine"): the value the
// settings table held for the key before the switch. had_row is false when
// the switch created the row — the revert deletes it again instead of
// restoring a value that was never stored (the previous source is
// restored, not the previous value alone).
type PreviousValue struct {
	Value  string `json:"value"`
	HadRow bool   `json:"had_row"`
}

// PendingSwitch is the row settings_pending (the id is fixed to 1, at most
// one switch is pending): the guarded switch that is loaded into Caddy but
// not yet confirmed. generation is the random value the switched
// configuration stamps on the operator sites — the proof that a
// confirmation came through the switched configuration.
type PendingSwitch struct {
	Generation   string
	Changes      map[string]string
	Previous     map[string]PreviousValue
	ConfirmUntil string
	CreatedAt    string
}

// PendingSettings returns the pending guarded switch, or nil when none is
// pending. A row with unparsable JSON is an error: the daemon must not
// silently drop a switch it may have loaded into Caddy.
func (s *Store) PendingSettings() (*PendingSwitch, error) {
	var generation, changes, previous, confirmUntil, createdAt string
	err := s.db.QueryRow(`SELECT generation, changes, previous, confirm_until, created_at
		FROM settings_pending WHERE id = 1`).
		Scan(&generation, &changes, &previous, &confirmUntil, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p := &PendingSwitch{Generation: generation, ConfirmUntil: confirmUntil, CreatedAt: createdAt}
	if err := json.Unmarshal([]byte(changes), &p.Changes); err != nil {
		return nil, fmt.Errorf("settings_pending.changes is not valid JSON: %w", err)
	}
	if err := json.Unmarshal([]byte(previous), &p.Previous); err != nil {
		return nil, fmt.Errorf("settings_pending.previous is not valid JSON: %w", err)
	}
	return p, nil
}

// PutPendingSettings writes the pending switch row (id = 1): an existing
// row is replaced. The caller holds the switch mutex and has already
// validated that at most one switch is pending.
func (s *Store) PutPendingSettings(p PendingSwitch) error {
	changes, err := json.Marshal(p.Changes)
	if err != nil {
		return err
	}
	previous, err := json.Marshal(p.Previous)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings_pending(id, generation, changes, previous, confirm_until, created_at)
		VALUES(1, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET generation = excluded.generation, changes = excluded.changes,
			previous = excluded.previous, confirm_until = excluded.confirm_until, created_at = excluded.created_at`,
		p.Generation, string(changes), string(previous), p.ConfirmUntil, p.CreatedAt)
	return err
}

// DeletePendingSettings removes the pending switch row.
func (s *Store) DeletePendingSettings() error {
	_, err := s.db.Exec(`DELETE FROM settings_pending WHERE id = 1`)
	return err
}

// ConfirmPendingSettings moves the confirmed values into the settings table
// and deletes the pending row in ONE transaction (the confirm is atomic:
// a reader never sees the rows without the pending row gone). It returns
// the number of deleted pending rows — 0 means the pending row is gone or
// carries another generation (the revert timer won the race) and NOTHING
// was written; the caller must answer 409 instead of swapping the
// snapshot.
func (s *Store) ConfirmPendingSettings(values map[string]string, generation string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// The row is checked first: 0 rows (gone, or a replaced switch) means
	// the timer won — the confirmed values must not be written then.
	var gen string
	err = tx.QueryRow(`SELECT generation FROM settings_pending WHERE id = 1`).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if gen != generation {
		return 0, nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	stmt, err := tx.Prepare(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	stamp := now()
	for _, k := range keys {
		if _, err := stmt.Exec(k, values[k], stamp); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`DELETE FROM settings_pending WHERE id = 1 AND generation = ?`, generation)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		// The row vanished between the SELECT and the DELETE (impossible
		// for a caller that holds the switch mutex): roll back so the
		// values are not written half-confirmed.
		return 0, fmt.Errorf("settings_pending row vanished during the confirm")
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// RevertPendingSettings restores the previous source and deletes the
// pending row in ONE transaction: rows the switch created are deleted,
// rows it changed get their stored value back. generation guards the
// pending-row delete against a replaced switch.
func (s *Store) RevertPendingSettings(previous map[string]PreviousValue, generation string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	keys := make([]string, 0, len(previous))
	for k := range previous {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		pv := previous[k]
		if pv.HadRow {
			if _, err := tx.Exec(`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
				k, pv.Value, now()); err != nil {
				return err
			}
			continue
		}
		// The switch created the row: the previous source is "not stored".
		if _, err := tx.Exec(`DELETE FROM settings WHERE key = ?`, k); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM settings_pending WHERE id = 1 AND generation = ?`, generation); err != nil {
		return err
	}
	return tx.Commit()
}
