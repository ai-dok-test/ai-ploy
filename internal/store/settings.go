package store

import (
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
