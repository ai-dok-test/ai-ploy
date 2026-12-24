package store

import (
	"database/sql"
	"errors"
	"time"
)

// Credential kinds of phase C6/C7 (table credentials, migration v6). The
// scope is a project name or CredentialScopePlatform.
const (
	CredentialScopePlatform = "platform"

	CredentialKindRegistry           = "registry"            // name: registry host; value: JSON {"username","password"}
	CredentialKindBuildSecret        = "build_secret"        // name: secret name;     value: the secret
	CredentialKindGitHubApp          = "github_app"          // scope platform; name: app_id | private_key
	CredentialKindGitHubInstallation = "github_installation" // scope project;   name: installation
	CredentialKindDashboardTOTP      = "dashboard_totp"      // scope platform;  name: operator; value: JSON {"secret","last_step"}
)

// dashboardTOTPCredentialName is the name of the operator's TOTP row
// (scope platform, kind dashboard_totp).
const dashboardTOTPCredentialName = "operator"

// ErrCredentialNotFound is returned by Credential when no row exists.
var ErrCredentialNotFound = errors.New("credential not found")

// SetCredential stores a credential encrypted (AES-GCM, master key) and
// upserts it. Values never appear in logs; callers must not log the value.
func (s *Store) SetCredential(scope, kind, name, value string) error {
	enc, err := s.encrypt(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO credentials(scope, kind, name, value_enc, updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(scope, kind, name) DO UPDATE SET value_enc=excluded.value_enc, updated_at=excluded.updated_at`,
		scope, kind, name, enc, time.Now().UTC().Format(time.RFC3339))
	return err
}

// SetCredentialIfAbsent stores a credential encrypted (AES-GCM, master
// key) ONLY when no row exists yet. It reports whether the row was
// written.
//
// The conditional write is atomic (one INSERT with a NOT EXISTS guard),
// not a read-then-write: two processes (the dashboard's sign-in and the
// gate of the agent-UI) must not be able to enroll two different seeds
// for the same account — the second would break the authenticator of the
// first.
func (s *Store) SetCredentialIfAbsent(scope, kind, name, value string) (bool, error) {
	enc, err := s.encrypt(value)
	if err != nil {
		return false, err
	}
	res, err := s.db.Exec(`INSERT INTO credentials(scope, kind, name, value_enc, updated_at) SELECT ?,?,?,?,?
		WHERE NOT EXISTS(SELECT 1 FROM credentials WHERE scope=? AND kind=? AND name=?)`,
		scope, kind, name, enc, time.Now().UTC().Format(time.RFC3339),
		scope, kind, name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// Credential returns the decrypted value; ok is false when none is stored.
func (s *Store) Credential(scope, kind, name string) (value string, ok bool, err error) {
	var enc []byte
	err = s.db.QueryRow(`SELECT value_enc FROM credentials WHERE scope=? AND kind=? AND name=?`, scope, kind, name).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	plain, err := s.decrypt(enc)
	if err != nil {
		return "", false, err
	}
	return plain, true, nil
}

// DeleteCredential removes one credential; it is no error when none exists.
func (s *Store) DeleteCredential(scope, kind, name string) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE scope=? AND kind=? AND name=?`, scope, kind, name)
	return err
}

// CredentialNames lists the names of the credentials of a scope and kind.
func (s *Store) CredentialNames(scope, kind string) ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM credentials WHERE scope=? AND kind=? ORDER BY name`, scope, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// DeleteCredentialsOfProject removes every credential of a project (all
// kinds) — used when a project is deleted.
func (s *Store) DeleteCredentialsOfProject(project string) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE scope=?`, project)
	return err
}
