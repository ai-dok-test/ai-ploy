package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"
)

// migration is a single, numbered schema change.
//
// Every schema change that ships with a new binary gets the next free version
// number. Existing entries must never be modified: databases in the field have
// already applied them.
type migration struct {
	Version int
	Name    string
	Stmts   []string
}

// migrations is the ordered list of schema migrations contained in this
// binary. Version 1 is the baseline schema (the tables of the first release);
// every schema change is appended with the next free version number. The
// versions must stay contiguous (1..len(migrations)): the framework compares
// the database version with len(list), and the backup files (<db>.bak-<n>)
// are named after the version they contain. The versions of spec 07
// (docs/spec/07-dashboard.md §5) are therefore added in their fixed order —
// a pass that implements a later version adds the DDL of the versions before
// it as well, so that an empty table exists at most one pass early.
var migrations = []migration{
	{
		Version: 1,
		Name:    "baseline",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, name TEXT, hash TEXT, role TEXT, scope_project TEXT DEFAULT '', created_at TEXT, expires_at TEXT DEFAULT '', revoked_at TEXT DEFAULT '', last_used_at TEXT DEFAULT '')`,
			`CREATE TABLE IF NOT EXISTS projects(name TEXT PRIMARY KEY, repo_url TEXT, default_branch TEXT, compose_path TEXT, state TEXT, deploy_key_pub TEXT DEFAULT '', created_at TEXT, deleted_at TEXT DEFAULT '')`,
			`CREATE TABLE IF NOT EXISTS environments(id TEXT PRIMARY KEY, project TEXT, kind TEXT, state TEXT, current_deployment_id TEXT DEFAULT '', last_good_deployment_id TEXT DEFAULT '', desired_ref TEXT DEFAULT '', desired_sha TEXT DEFAULT '', pinned_sha TEXT DEFAULT '', port INTEGER DEFAULT 0, web_service TEXT DEFAULT '', access_mode TEXT DEFAULT 'lan', access_hash TEXT DEFAULT '', created_at TEXT, destroyed_at TEXT DEFAULT '', last_activity_at TEXT DEFAULT '', last_error_code TEXT DEFAULT '', last_error_message TEXT DEFAULT '', UNIQUE(project, kind))`,
			`CREATE TABLE IF NOT EXISTS deployments(id TEXT PRIMARY KEY, project TEXT, env TEXT, ref TEXT, sha TEXT DEFAULT '', source TEXT, state TEXT, phase TEXT DEFAULT '', error_code TEXT DEFAULT '', error_message TEXT DEFAULT '', error_details TEXT DEFAULT '', build_log_path TEXT DEFAULT '', image_refs TEXT DEFAULT '', triggered_by TEXT DEFAULT '', started_at TEXT, finished_at TEXT DEFAULT '')`,
			`CREATE TABLE IF NOT EXISTS secrets(environment_id TEXT, key TEXT, value_enc BLOB, PRIMARY KEY(environment_id, key))`,
			`CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, token_id TEXT, action TEXT, resource TEXT, status INTEGER, ip TEXT)`,
		},
	},
	{
		// The blue-green slot that serves an environment. The empty string
		// means that the environment runs in place (the stack of the base
		// compose project).
		Version: 2,
		Name:    "environment-active-slot",
		Stmts: []string{
			`ALTER TABLE environments ADD COLUMN active_slot TEXT DEFAULT ''`,
		},
	},
	{
		// The branch of an environment. The constraint of the table
		// becomes (project, kind, branch): a project can have several dev
		// environments at the same time, one per branch. SQLite cannot
		// change a constraint, so the table is rebuilt.
		Version: 3,
		Name:    "environment-branch",
		Stmts: []string{
			`CREATE TABLE environments_branch(id TEXT PRIMARY KEY, project TEXT, kind TEXT, branch TEXT DEFAULT '', state TEXT, current_deployment_id TEXT DEFAULT '', last_good_deployment_id TEXT DEFAULT '', desired_ref TEXT DEFAULT '', desired_sha TEXT DEFAULT '', pinned_sha TEXT DEFAULT '', port INTEGER DEFAULT 0, active_slot TEXT DEFAULT '', web_service TEXT DEFAULT '', access_mode TEXT DEFAULT 'lan', access_hash TEXT DEFAULT '', created_at TEXT, destroyed_at TEXT DEFAULT '', last_activity_at TEXT DEFAULT '', last_error_code TEXT DEFAULT '', last_error_message TEXT DEFAULT '', UNIQUE(project, kind, branch))`,
			`INSERT INTO environments_branch(id,project,kind,branch,state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,active_slot,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message) SELECT id,project,kind,'',state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,active_slot,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message FROM environments`,
			`DROP TABLE environments`,
			`ALTER TABLE environments_branch RENAME TO environments`,
			`ALTER TABLE deployments ADD COLUMN branch TEXT DEFAULT ''`,
		},
	},
	{
		// mTLS as a second factor (phase C2): the issued client
		// certificates (bound to an API token) and the one-time enrollment
		// tokens (only their SHA-256 hash is stored).
		Version: 4,
		Name:    "mtls-client-certs",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS client_certs(serial TEXT PRIMARY KEY, token_id TEXT, label TEXT, fingerprint TEXT, issued_at TEXT, not_after TEXT, revoked_at TEXT)`,
			`CREATE INDEX IF NOT EXISTS idx_client_certs_token ON client_certs(token_id)`,
			`CREATE TABLE IF NOT EXISTS mtls_enroll_tokens(id TEXT PRIMARY KEY, token_id TEXT, label TEXT, hash TEXT, created_at TEXT, expires_at TEXT, used_at TEXT)`,
			`CREATE INDEX IF NOT EXISTS idx_mtls_enroll_tokens_token ON mtls_enroll_tokens(token_id)`,
		},
	},
	{
		// Volume quotas (phase C4): the last measurement and the quota of
		// every named volume of an environment. exceeded_at is the alarm
		// state of the quota loop: set on the first measurement over the
		// quota, cleared when the usage is back below it.
		Version: 5,
		Name:    "volume-quotas",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS volume_quotas(environment_id TEXT, volume_key TEXT, docker_name TEXT, quota_bytes INTEGER, last_bytes INTEGER, last_checked_at TEXT, exceeded_at TEXT, PRIMARY KEY(environment_id, volume_key))`,
		},
	},
	{
		Version: 6,
		Name:    "credentials",
		Stmts: []string{
			// Encrypted credentials of phase C6/C7: scope is a project name or
			// "platform"; kind is registry, build_secret, github_app or
			// github_installation; name is the host, the secret name or the
			// credential field. Only value_enc holds a secret (AES-GCM).
			`CREATE TABLE IF NOT EXISTS credentials(scope TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, value_enc BLOB NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(scope, kind, name))`,
		},
	},
	{
		// The operator account of the dashboard (phase D, spec 07 §2):
		// exactly one account (id = 1), its sessions (only the SHA-256 of
		// the session id) and the one-time setup codes (only their SHA-256).
		Version: 7,
		Name:    "dashboard",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS dashboard_operator(id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT UNIQUE, password_hash TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS dashboard_sessions(id_hash TEXT PRIMARY KEY, operator_id INTEGER NOT NULL, csrf TEXT NOT NULL, ip TEXT DEFAULT '', created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT DEFAULT '')`,
			`CREATE TABLE IF NOT EXISTS dashboard_setup_codes(id TEXT PRIMARY KEY, hash TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT DEFAULT '')`,
		},
	},
	{
		// Live configuration (phase D, spec 07 §4.1): the settings set over
		// the API (precedence: AIPLOY_* environment variable > this table >
		// config file > default) and the pending guarded switch of the proxy
		// configuration (changes, previous values with their previous
		// source, deadline). At most one switch is pending at a time (the
		// id is fixed to 1); generation is a random value the switched
		// Caddy configuration stamps on the operator-facing sites, so that
		// a confirmation provably came through the switched configuration
		// (design review of 2026-12-22).
		Version: 8,
		Name:    "settings",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS settings_pending(id INTEGER PRIMARY KEY CHECK (id = 1), generation TEXT NOT NULL, changes TEXT NOT NULL, previous TEXT NOT NULL, confirm_until TEXT NOT NULL, created_at TEXT NOT NULL)`,
		},
	},
	{
		// Attached hosts (phase D, spec 07 §4.7): every further host is an
		// independent installation; the dashboard reaches it over its own
		// root (ca_pem) with a dedicated operator token (token_enc,
		// encrypted) and — when that host requires a client certificate —
		// with a certificate bound to that token (client_key_enc,
		// encrypted). The DDL is added together with version 10 so that the
		// versions stay contiguous; the code that uses it follows in
		// Pass 3.
		Version: 9,
		Name:    "hosts",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS hosts(id TEXT PRIMARY KEY, name TEXT UNIQUE, domain TEXT, ca_pem TEXT, token_enc BLOB, remote_token_id TEXT, client_cert TEXT DEFAULT '', client_key_enc BLOB, mtls INTEGER DEFAULT 0, created_at TEXT, last_check_at TEXT DEFAULT '', last_error TEXT DEFAULT '')`,
		},
	},
	{
		// Metrics (phase D, spec 07 §4.6): samples per environment (scope
		// env, key <project>/<kind>[@branch]) and per host (scope host, key
		// "local") at 1m resolution for 7 days, rolled up to 1h for 90 days
		// (average and maximum). extra is JSON for the host-only values.
		Version: 10,
		Name:    "metrics",
		Stmts: []string{
			`CREATE TABLE IF NOT EXISTS metrics_samples(resolution TEXT, scope TEXT, key TEXT, ts TEXT, cpu_avg REAL, cpu_max REAL, mem_avg INTEGER, mem_max INTEGER, mem_limit INTEGER, pids INTEGER, disk INTEGER, disk_limit INTEGER, extra TEXT, PRIMARY KEY(resolution, scope, key, ts))`,
		},
	},
	{
		// The scope of a session (docs/plan/agent-ui.md §6.3): the gate in
		// front of the OpenCode container uses its own session population
		// ("agentui"), the dashboard keeps "dashboard". The two stay
		// separate even when the same operator account signs in: a cookie
		// of one scope is not a session of the other. The default of the
		// existing rows is "dashboard" — they were created before the
		// agent-UI existed.
		Version: 11,
		Name:    "dashboard-session-scope",
		Stmts: []string{
			`ALTER TABLE dashboard_sessions ADD COLUMN scope TEXT NOT NULL DEFAULT 'dashboard'`,
			`CREATE INDEX IF NOT EXISTS idx_dashboard_sessions_scope ON dashboard_sessions(scope)`,
		},
	},
	{
		// The creator of a project: the id of the token that created it.
		// The quota of spec 02 ("at most 50 projects per token") counts the
		// projects of the token — without the creator the quota cannot be
		// enforced. The projects of the databases that exist before this
		// migration have no creator (the empty string) and count for
		// nobody.
		Version: 12,
		Name:    "project-created-by",
		Stmts: []string{
			`ALTER TABLE projects ADD COLUMN created_by TEXT DEFAULT ''`,
			`CREATE INDEX IF NOT EXISTS idx_projects_created_by ON projects(created_by)`,
		},
	},
}

// schemaMigrationsDDL creates the bookkeeping table that records which
// migration versions have been applied to a database.
const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`

// legacyTables are the tables of schema version 1. A database that has at
// least one of them but no schema_migrations table comes from a binary without
// the migration framework and is stamped as version 1.
var legacyTables = []string{"tokens", "projects", "environments", "deployments", "secrets", "audit"}

// migrate brings the database up to the newest schema version of list.
//
// The rules are:
//
//   - The current version is MAX(version) of schema_migrations (0 if the
//     table is empty or does not exist).
//   - A database without schema_migrations but with at least one legacy table
//     is a database from before the migration framework: it is stamped as
//     version 1 (baseline) without running the baseline DDL again.
//   - A database whose version is higher than the newest migration of this
//     binary is refused ("binary too old"): nothing is written and no backup
//     is taken.
//   - Every pending migration first writes a backup of the current state to
//     <dbPath>.bak-<version> (the version the backup contains) and is then
//     applied in a single transaction that holds the write lock from the
//     start.
func (s *Store) migrate(list []migration) error {
	ctx := context.Background()

	// One dedicated connection for the whole run: the migration transaction
	// must not be interleaved with other statements of the pool.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	defer conn.Close()

	current, tracked, err := schemaVersion(ctx, conn)
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	// A database without schema_migrations and without any legacy table was
	// just created by this binary: it has nothing worth a backup.
	fresh := !tracked
	if !tracked {
		legacy, err := hasLegacyTables(ctx, conn)
		if err != nil {
			return fmt.Errorf("migration: %w", err)
		}
		if legacy {
			// The tables of the database are the baseline schema, only the
			// bookkeeping table is missing.
			current = 1
			fresh = false
		}
	}

	// The versions of list are 1..len(list); a database above that was
	// written by a newer binary. Nothing may be written in this case.
	if current > len(list) {
		return fmt.Errorf("migration: database schema version %d is newer than this binary supports (version %d): binary too old, upgrade aiployd", current, len(list))
	}

	if !tracked {
		if _, err := conn.ExecContext(ctx, schemaMigrationsDDL); err != nil {
			return fmt.Errorf("migration: %w", err)
		}
		if current == 1 {
			// Legacy database: record the baseline version, the DDL of the
			// baseline migration is not needed, the tables are already there.
			// The stamp goes through applyMigration, so that a concurrent
			// start does not stamp the version twice.
			if _, err := applyMigration(ctx, conn, migration{Version: 1, Name: "baseline-stamp"}); err != nil {
				return err
			}
		}
	}

	for _, m := range list {
		if m.Version <= current {
			continue
		}
		if current >= 1 && !fresh {
			// The backup contains the schema version the database has right
			// now, i.e. the version before this migration.
			if err := s.backupBeforeMigration(current); err != nil {
				return err
			}
		}
		applied, err := applyMigration(ctx, conn, m)
		if err != nil {
			return err
		}
		if applied || m.Version > current {
			current = m.Version
		}
	}
	return nil
}

// backupBeforeMigration writes a consistent copy of the current database to
// <dbPath>.bak-<version>.
//
// VACUUM INTO fails if its target exists, so the copy is written to a
// temporary file first and then moved into place. That replaces a backup of
// an earlier run and does not collide with a second process that writes a
// backup of the same version at the same time.
func (s *Store) backupBeforeMigration(version int) error {
	dest := fmt.Sprintf("%s.bak-%d", s.dbPath, version)
	tmp := fmt.Sprintf("%s.tmp-bak-%d-%d-%s", s.dbPath, version, os.Getpid(), uniqueSuffix())
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("migration backup %s: %w", dest, err)
	}
	if err := s.BackupTo(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("migration backup %s: %w", dest, err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("migration backup %s: %w", dest, err)
	}
	return nil
}

// uniqueSuffix returns a short random suffix for temporary file names.
func uniqueSuffix() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return hex.EncodeToString(b[:])
}

// applyMigration applies one migration in a single transaction that takes the
// write lock up front (BEGIN IMMEDIATE). If another process applied the same
// migration in the meantime, it is skipped.
func applyMigration(ctx context.Context, conn *sql.Conn, m migration) (bool, error) {
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
	}
	committed := false
	defer func() {
		if !committed {
			// A failed statement rolls back the whole migration, including
			// the version row. The backup taken before stays on disk.
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()

	// Re-read the version inside the transaction: another process may have
	// applied this migration while we waited for the write lock.
	var v sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
	}
	if v.Valid && int(v.Int64) >= m.Version {
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
		}
		committed = true
		return false, nil
	}

	for _, q := range m.Stmts {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, m.Version, now()); err != nil {
		return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return false, fmt.Errorf("migration %d (%s): %w", m.Version, m.Name, err)
	}
	committed = true
	return true, nil
}

// schemaVersion returns the current schema version of the database and
// whether it is tracked at all (i.e. whether schema_migrations exists).
func schemaVersion(ctx context.Context, conn *sql.Conn) (int, bool, error) {
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&n); err != nil {
		return 0, false, err
	}
	if n == 0 {
		return 0, false, nil
	}
	var v sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, true, err
	}
	if !v.Valid {
		return 0, true, nil
	}
	return int(v.Int64), true, nil
}

// hasLegacyTables reports whether the database contains at least one table of
// the baseline schema.
func hasLegacyTables(ctx context.Context, conn *sql.Conn) (bool, error) {
	for _, t := range legacyTables {
		var n int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, t).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}
