package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func RandID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

type Token struct {
	ID           string
	Name         string
	Role         string // operator | agent
	ScopeProject string
	Hash         string
	RevokedAt    string
	ExpiresAt    string
}

type Project struct {
	Name          string
	RepoURL       string
	DefaultBranch string
	ComposePath   string
	State         string
	DeployKeyPub  string
	CreatedAt     string
	DeletedAt     string
	// CreatedBy is the id of the token that created the project. It is the
	// basis of the quota "at most 50 projects per token" (spec 02). The
	// projects that existed before the column was added have the empty
	// string and count for nobody.
	CreatedBy string
}

type Environment struct {
	ID      string
	Project string
	Kind    string // dev | preview | beta
	// Branch is the branch of a branch environment. The empty string is the
	// default environment of the kind.
	Branch               string
	State                string
	CurrentDeploymentID  string
	LastGoodDeploymentID string
	DesiredRef           string
	DesiredSHA           string
	PinnedSHA            string
	Port                 int
	// ActiveSlot is the blue-green slot that serves the environment:
	// "a", "b" or "" (an environment that runs in place).
	ActiveSlot       string
	WebService       string
	AccessMode       string // lan | token
	AccessHash       string
	CreatedAt        string
	DestroyedAt      string
	LastActivityAt   string
	LastErrorCode    string
	LastErrorMessage string
}

type Deployment struct {
	ID      string
	Project string
	Env     string
	// Branch is the branch of the environment the deployment belongs to.
	// The empty string is the default environment of the kind.
	Branch       string
	Ref          string
	SHA          string
	Source       string // agent | reconciler | rollback | selfcheck
	State        string // queued|running|succeeded|failed|canceled|superseded
	Phase        string
	ErrorCode    string
	ErrorMessage string
	ErrorDetails string // JSON
	BuildLogPath string
	ImageRefs    string // JSON map service->image
	TriggeredBy  string
	StartedAt    string
	FinishedAt   string
}

type Store struct {
	db     *sql.DB
	key    []byte // 32 byte AES key
	dbPath string // path of the database file (for migration backups)
	// hasProjectCreator reports whether the projects table has the column
	// created_by (migration v12). A legacy database that is opened WITHOUT
	// the migrations (OpenNoMigrate — the backup command) does not have it:
	// the queries of the projects must not name the column there.
	hasProjectCreator bool
}

// detectProjectCreator checks whether the projects table has the column
// created_by (migration v12).
func (s *Store) detectProjectCreator() {
	rows, err := s.db.Query(`PRAGMA table_info(projects)`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return
		}
		if name == "created_by" {
			s.hasProjectCreator = true
			return
		}
	}
}

func Open(dbPath, masterKeyPath string) (*Store, error) {
	return openWith(dbPath, masterKeyPath, migrations)
}

// OpenNoMigrate opens the store without applying pending migrations and
// without writing schema or key material:
//
//   - A missing master key is an error — it is never created (a backup must
//     not grow key files).
//   - The DSN sets busy_timeout only: it is a per-connection pragma that
//     writes nothing and keeps the backup from failing on SQLITE_BUSY while
//     a live aiployd holds the write lock (backup-state treats any error as
//     fatal, so a transient busy must not kill it). There is deliberately no
//     journal_mode pragma: that one is persistent for SQLite, so opening
//     with _pragma=journal_mode(WAL) would convert a DELETE-mode database.
//     The backup command works on any journal mode.
//
// It still refuses a database whose schema version is newer than this
// binary knows (nothing is written, no backup is taken), and it never
// stamps a legacy database. backup-state uses it, because a backup has to
// be a rollback point for the previous binary — an opened backup must carry
// exactly the schema version the running system has.
func OpenNoMigrate(dbPath, masterKeyPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, dbPath: dbPath}
	if err := s.loadKeyExisting(masterKeyPath); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.refuseNewerSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	// A legacy database (opened without the migrations) has no created_by
	// column: the queries of the projects must not name the column there.
	s.detectProjectCreator()
	return s, nil
}

// loadKeyExisting reads an existing master key. Unlike loadKey it never
// creates key material: a no-migrate open (backup-state) must not leave a
// new master.key behind.
func (s *Store) loadKeyExisting(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("master key %s is missing: a no-migrate open must not create key material (%w)", path, err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("master key %s is invalid (want 32 base64 bytes)", path)
	}
	s.key = key
	return nil
}

// refuseNewerSchema refuses a database whose schema version is newer than
// this binary supports. It is the read-only variant of the check that
// migrate performs before its first write.
func (s *Store) refuseNewerSchema() error {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	defer conn.Close()
	current, tracked, err := schemaVersion(ctx, conn)
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	if !tracked {
		// A database without schema_migrations but with a legacy table is a
		// version-1 database of a binary before the migration framework.
		legacy, err := hasLegacyTables(ctx, conn)
		if err != nil {
			return fmt.Errorf("migration: %w", err)
		}
		if legacy {
			current = 1
		}
	}
	if current > len(migrations) {
		return fmt.Errorf("migration: database schema version %d is newer than this binary supports (version %d): binary too old, upgrade aiployd", current, len(migrations))
	}
	return nil
}

// openWith opens the store and applies the given migration list. Production
// always uses the migrations of this binary, tests use it to simulate a newer
// binary.
func openWith(dbPath, masterKeyPath string, list []migration) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, dbPath: dbPath}
	if err := s.loadKey(masterKeyPath); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(list); err != nil {
		_ = db.Close()
		return nil, err
	}
	// The creator of a project (the quota of spec 02) exists from
	// migration v12 on: a database that was opened with an older migration
	// list (the tests simulate an older binary) does not have the column.
	s.detectProjectCreator()
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) loadKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if data, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(key) == 32 {
			s.key = key
			return nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return err
	}
	s.key = key
	return nil
}

// --- Tokens ---

func HashToken(full string) string {
	h := sha256.Sum256([]byte(full))
	return hex.EncodeToString(h[:])
}

// NewToken creates a new token and returns the plaintext token exactly once.
func (s *Store) NewToken(name, role, scopeProject string) (string, Token, error) {
	id := RandID("tok_")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", Token{}, err
	}
	full := "aip_" + id + "_" + hex.EncodeToString(secret)
	// id already contains the prefix; token format aip_<id>_<secret>:
	full = "aip_" + strings.TrimPrefix(id, "tok_") + "_" + hex.EncodeToString(secret)
	tokID := "tok_" + strings.TrimPrefix(id, "tok_")
	_, err := s.db.Exec(`INSERT INTO tokens(id,name,hash,role,scope_project,created_at) VALUES(?,?,?,?,?,?)`,
		tokID, name, HashToken(full), role, scopeProject, now())
	if err != nil {
		return "", Token{}, err
	}
	return full, Token{ID: tokID, Name: name, Role: role, ScopeProject: scopeProject}, nil
}

func (s *Store) TokenByFull(full string) (Token, bool) {
	parts := strings.Split(full, "_")
	if len(parts) < 3 || parts[0] != "aip" {
		return Token{}, false
	}
	id := "tok_" + parts[1]
	var t Token
	row := s.db.QueryRow(`SELECT id,name,hash,role,scope_project,revoked_at,expires_at FROM tokens WHERE id=?`, id)
	if err := row.Scan(&t.ID, &t.Name, &t.Hash, &t.Role, &t.ScopeProject, &t.RevokedAt, &t.ExpiresAt); err != nil {
		return Token{}, false
	}
	if t.Hash != HashToken(full) || t.RevokedAt != "" {
		return Token{}, false
	}
	if t.ExpiresAt != "" && t.ExpiresAt < now() {
		return Token{}, false
	}
	// last_used_at is informational (the API does not return it). Writing
	// it at most once a minute keeps a polling client — the dashboard
	// polls every few seconds — from turning every read into a write.
	cutoff := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	_, _ = s.db.Exec(`UPDATE tokens SET last_used_at=? WHERE id=? AND (last_used_at='' OR last_used_at < ?)`, now(), id, cutoff)
	return t, true
}

func (s *Store) RevokeToken(id string) error {
	// The cascade runs in one transaction: a token is revoked together with
	// its certificates and its unused enrollment tokens, never half-way.
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if _, err := conn.ExecContext(ctx, `UPDATE tokens SET revoked_at=? WHERE id=?`, now(), id); err != nil {
		return err
	}
	// The certificates of a revoked token lose their binding target, and its
	// unused enrollment tokens must not survive a revocation (a stolen
	// enrollment token must not outlive its token).
	if _, err := conn.ExecContext(ctx, `UPDATE client_certs SET revoked_at=? WHERE token_id=? AND revoked_at=''`, now(), id); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM mtls_enroll_tokens WHERE token_id=? AND used_at=''`, id); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) ListTokens() ([]Token, error) {
	rows, err := s.db.Query(`SELECT id,name,role,scope_project,revoked_at,expires_at FROM tokens ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.Role, &t.ScopeProject, &t.RevokedAt, &t.ExpiresAt); err == nil {
			out = append(out, t)
		}
	}
	return out, rows.Err()
}

func (s *Store) CountTokens() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM tokens`).Scan(&n)
	return n
}

// --- Projects ---

func (s *Store) CreateProject(p Project) error {
	if p.DefaultBranch == "" {
		p.DefaultBranch = "main"
	}
	if p.ComposePath == "" {
		p.ComposePath = "compose.yaml"
	}
	if p.State == "" {
		p.State = "pending_key"
	}
	p.CreatedAt = now()
	// A database that was opened WITHOUT the migrations (OpenNoMigrate, the
	// backup command) has no created_by column (migration v12): the insert
	// must not name it there.
	if !s.hasProjectCreator {
		_, err := s.db.Exec(`INSERT INTO projects(name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at) VALUES(?,?,?,?,?,?,?)`,
			p.Name, p.RepoURL, p.DefaultBranch, p.ComposePath, p.State, p.DeployKeyPub, p.CreatedAt)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO projects(name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)`,
		p.Name, p.RepoURL, p.DefaultBranch, p.ComposePath, p.State, p.DeployKeyPub, p.CreatedAt, p.CreatedBy)
	return err
}

// projectCols are the columns of a project row without the creator.
const projectCols = `name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at,deleted_at`

// projectColsWithCreator are the columns of a project row with the creator
// (the quota of spec 02 counts the projects of a token).
const projectColsWithCreator = projectCols + `,created_by`

// scanProject reads a project row. The creator is read only when the
// database has the column (migration v12): a legacy database that is
// opened without the migrations must stay readable.
func scanProject(row interface{ Scan(...any) error }, withCreator bool) (Project, bool) {
	var p Project
	if withCreator {
		if err := row.Scan(&p.Name, &p.RepoURL, &p.DefaultBranch, &p.ComposePath, &p.State, &p.DeployKeyPub, &p.CreatedAt, &p.DeletedAt, &p.CreatedBy); err != nil {
			return Project{}, false
		}
		return p, true
	}
	if err := row.Scan(&p.Name, &p.RepoURL, &p.DefaultBranch, &p.ComposePath, &p.State, &p.DeployKeyPub, &p.CreatedAt, &p.DeletedAt); err != nil {
		return Project{}, false
	}
	return p, true
}

// projectSelect returns the SELECT list of the projects that fits the
// schema of the opened database.
func (s *Store) projectSelect() string {
	if s.hasProjectCreator {
		return projectColsWithCreator
	}
	return projectCols
}

func (s *Store) ProjectByName(name string) (Project, bool) {
	return scanProject(s.db.QueryRow(`SELECT `+s.projectSelect()+` FROM projects WHERE name=?`, name), s.hasProjectCreator)
}

func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.db.Query(`SELECT ` + s.projectSelect() + ` FROM projects WHERE deleted_at='' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		if p, ok := scanProject(rows, s.hasProjectCreator); ok {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// CountProjectsOfToken counts the projects that the token created and that
// are not deleted (a deleted project frees the quota again). It is the
// basis of the quota "at most 50 projects per token" (spec 02).
func (s *Store) CountProjectsOfToken(tokenID string) (int, error) {
	var n int
	if tokenID == "" || !s.hasProjectCreator {
		// A database without the column (a legacy database opened without
		// the migrations) has no creator: the projects count for nobody.
		return 0, nil
	}
	err := s.db.QueryRow(`SELECT COUNT(*) FROM projects WHERE created_by=? AND deleted_at=''`, tokenID).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) UpdateProjectState(name, state string) error {
	_, err := s.db.Exec(`UPDATE projects SET state=? WHERE name=?`, state, name)
	return err
}

func (s *Store) SetDeployKeyPub(name, pub string) error {
	_, err := s.db.Exec(`UPDATE projects SET deploy_key_pub=? WHERE name=?`, pub, name)
	return err
}

func (s *Store) SoftDeleteProject(name string) error {
	_, err := s.db.Exec(`UPDATE projects SET deleted_at=?, state='deleted' WHERE name=?`, now(), name)
	return err
}

// --- Environments ---

func scanEnv(row interface{ Scan(...any) error }) (Environment, bool) {
	var e Environment
	if err := row.Scan(&e.ID, &e.Project, &e.Kind, &e.Branch, &e.State, &e.CurrentDeploymentID, &e.LastGoodDeploymentID,
		&e.DesiredRef, &e.DesiredSHA, &e.PinnedSHA, &e.Port, &e.ActiveSlot, &e.WebService, &e.AccessMode, &e.AccessHash,
		&e.CreatedAt, &e.DestroyedAt, &e.LastActivityAt, &e.LastErrorCode, &e.LastErrorMessage); err != nil {
		return Environment{}, false
	}
	return e, true
}

const envCols = `id,project,kind,branch,state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,active_slot,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message`

// CreateEnvironment creates an environment of a project. The branch is part
// of the identity of an environment: the row of a branch environment is
// separate from the row of the default environment.
//
// A destroyed environment with the same identity is revived (secrets and
// history stay associated); the UNIQUE(project,kind,branch) constraint
// applies across all rows.
func (s *Store) CreateEnvironment(project, kind, branch, accessMode string) (Environment, error) {
	if accessMode == "" {
		accessMode = "lan"
	}
	// Revive a destroyed environment with the same ID (secrets and history stay associated);
	// the UNIQUE(project,kind,branch) constraint applies across all rows.
	var existingID string
	err := s.db.QueryRow(`SELECT id FROM environments WHERE project=? AND kind=? AND branch=?`, project, kind, branch).Scan(&existingID)
	if err == nil && existingID != "" {
		e := Environment{ID: existingID, Project: project, Kind: kind, Branch: branch, State: "creating", AccessMode: accessMode, CreatedAt: now(), LastActivityAt: now()}
		_, uerr := s.db.Exec(`UPDATE environments SET state='creating', destroyed_at='', current_deployment_id='', last_good_deployment_id='', desired_ref='', desired_sha='', pinned_sha='', port=0, active_slot='', web_service='', access_mode=?, access_hash='', created_at=?, last_activity_at=?, last_error_code='', last_error_message='' WHERE id=?`,
			accessMode, e.CreatedAt, e.LastActivityAt, existingID)
		return e, uerr
	}
	e := Environment{ID: RandID("env_"), Project: project, Kind: kind, Branch: branch, State: "creating", AccessMode: accessMode, CreatedAt: now(), LastActivityAt: now()}
	_, err = s.db.Exec(`INSERT INTO environments(id,project,kind,branch,state,access_mode,created_at,last_activity_at) VALUES(?,?,?,?,?,?,?,?)`,
		e.ID, e.Project, e.Kind, e.Branch, e.State, e.AccessMode, e.CreatedAt, e.LastActivityAt)
	return e, err
}

// EnvironmentByKind returns the default environment of a kind (the
// environment without a branch).
func (s *Store) EnvironmentByKind(project, kind string) (Environment, bool) {
	return s.EnvironmentByBranch(project, kind, "")
}

// EnvironmentByBranch returns the environment of a project with the given
// branch.
func (s *Store) EnvironmentByBranch(project, kind, branch string) (Environment, bool) {
	return scanEnv(s.db.QueryRow(`SELECT `+envCols+` FROM environments WHERE project=? AND kind=? AND branch=? AND destroyed_at=''`, project, kind, branch))
}

// EnvironmentBySlug returns the branch environment of a project with the
// given slug (the name of the branch in the URL).
func (s *Store) EnvironmentBySlug(project, kind, slug string) (Environment, bool) {
	if slug == "" {
		return Environment{}, false
	}
	envs, err := s.ListEnvironments()
	if err != nil {
		return Environment{}, false
	}
	for _, e := range envs {
		if e.Project == project && e.Kind == kind && e.Branch != "" && e.Slug() == slug {
			return e, true
		}
	}
	return Environment{}, false
}

func (s *Store) ListEnvironments() ([]Environment, error) {
	rows, err := s.db.Query(`SELECT ` + envCols + ` FROM environments WHERE destroyed_at='' ORDER BY project,kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Environment
	for rows.Next() {
		if e, ok := scanEnv(rows); ok {
			out = append(out, e)
		}
	}
	return out, rows.Err()
}

// CountEnvironmentsOfKind counts the environments of a project of one kind
// that are not destroyed — the branch environments of the kind included (a
// branch environment IS an environment of that kind). It is the basis of
// the quota "at most 3 environments of a kind per project" (spec 02).
func (s *Store) CountEnvironmentsOfKind(project, kind string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM environments WHERE project=? AND kind=? AND destroyed_at=''`, project, kind).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// UpdateEnvironment writes the columns of an environment that the
// deployment pipeline owns.
//
// The access columns (access_mode, access_hash) are NOT part of it: they
// are written exclusively by SetEnvironmentAccess. A caller that works with
// a snapshot of the row (the reconciler, the rollback of an environment)
// would otherwise write back the access data of an older snapshot — a
// token environment whose hash is empty in the snapshot would lose its
// password and its route would be published without one.
func (s *Store) UpdateEnvironment(e Environment) error {
	_, err := s.db.Exec(`UPDATE environments SET state=?,current_deployment_id=?,last_good_deployment_id=?,desired_ref=?,desired_sha=?,pinned_sha=?,port=?,active_slot=?,web_service=?,destroyed_at=?,last_activity_at=?,last_error_code=?,last_error_message=? WHERE id=?`,
		e.State, e.CurrentDeploymentID, e.LastGoodDeploymentID, e.DesiredRef, e.DesiredSHA, e.PinnedSHA, e.Port, e.ActiveSlot, e.WebService, e.DestroyedAt, e.LastActivityAt, e.LastErrorCode, e.LastErrorMessage, e.ID)
	return err
}

// SetEnvironmentAccess writes the access mode and the access hash of an
// environment in ONE statement: the two can never get out of sync — a
// token mode without a hash would publish the route of the environment
// without a password.
//
// It is the only writer of these two columns (besides the insert of
// CreateEnvironment): the password of an environment is therefore never
// touched by a writer that works with an older snapshot of the row.
//
// An empty hash means "no password" (the modes lan and public).
func (s *Store) SetEnvironmentAccess(id, mode, hash string) error {
	_, err := s.db.Exec(`UPDATE environments SET access_mode=?, access_hash=? WHERE id=?`, mode, hash, id)
	return err
}

// SetEnvironmentDesired writes only the desired state of an environment:
// the target ref, the target SHA and the pin.
//
// The writers that own a part of the desired state (the reconciler, the
// create of a deployment, the promote and the rollback) use it: the other
// columns (state, port, active_slot, the access data) belong to the
// deployment pipeline and to the API and must not be overwritten with an
// older snapshot.
func (s *Store) SetEnvironmentDesired(id, ref, sha, pinnedSHA string) error {
	_, err := s.db.Exec(`UPDATE environments SET desired_ref=?, desired_sha=?, pinned_sha=? WHERE id=?`, ref, sha, pinnedSHA, id)
	return err
}

// RestoreEnvironmentIfDeploying writes back the columns the deployment
// pipeline owns, but only if the environment is still in the state
// "deploying" that the pipeline set at the start of the deployment.
//
// The desired state, the access data and the destruction of the environment
// are never touched: a newer job or a destroy in the meantime wins.
//
// It returns the number of affected rows: 0 means that the environment was
// changed in the meantime.
func (s *Store) RestoreEnvironmentIfDeploying(e Environment) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET state=?,current_deployment_id=?,last_good_deployment_id=?,port=?,active_slot=?,web_service=?,last_error_code=?,last_error_message=?,last_activity_at=? WHERE id=? AND state='deploying'`,
		e.State, e.CurrentDeploymentID, e.LastGoodDeploymentID, e.Port, e.ActiveSlot, e.WebService, e.LastErrorCode, e.LastErrorMessage, e.LastActivityAt, e.ID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetEnvironmentPort writes only the port column of an environment.
//
// The blue-green switch and the port refresh use it: the other columns
// (state, last error, access data) belong to the deployment pipeline and
// must not be overwritten.
//
// It returns the number of affected rows: 0 means that the environment does
// not exist.
func (s *Store) SetEnvironmentPort(envID string, port int) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET port=? WHERE id=?`, port, envID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetEnvironmentSlot writes only the active_slot column of an environment.
//
// It returns the number of affected rows: 0 means that the environment does
// not exist.
func (s *Store) SetEnvironmentSlot(envID, slot string) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET active_slot=? WHERE id=?`, slot, envID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetEnvironmentPortAndSlot writes only the port and the active_slot column
// of an environment. The blue-green switch uses it: the switch changes the
// upstream of the route, nothing else.
//
// It returns the number of affected rows: 0 means that the environment does
// not exist.
func (s *Store) SetEnvironmentPortAndSlot(envID string, port int, slot string) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET port=?, active_slot=? WHERE id=?`, port, slot, envID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetEnvironmentLastError writes only the last error columns of an
// environment.
//
// The runtime monitor uses it to record a degradation: the other columns
// (state, port, access data, desired state) belong to the deployment
// pipeline and the API and must not be overwritten by the monitor.
//
// It returns the number of affected rows: 0 means that the environment does
// not exist.
func (s *Store) SetEnvironmentLastError(envID, code, message string) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET last_error_code=?, last_error_message=? WHERE id=?`, code, message, envID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Deployments ---

func scanDeployment(row interface{ Scan(...any) error }) (Deployment, bool) {
	var d Deployment
	if err := row.Scan(&d.ID, &d.Project, &d.Env, &d.Branch, &d.Ref, &d.SHA, &d.Source, &d.State, &d.Phase,
		&d.ErrorCode, &d.ErrorMessage, &d.ErrorDetails, &d.BuildLogPath, &d.ImageRefs, &d.TriggeredBy, &d.StartedAt, &d.FinishedAt); err != nil {
		return Deployment{}, false
	}
	return d, true
}

const depCols = `id,project,env,branch,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at,finished_at`

func (s *Store) CreateDeployment(d Deployment) error {
	if d.State == "" {
		d.State = "queued"
	}
	d.StartedAt = now()
	_, err := s.db.Exec(`INSERT INTO deployments(id,project,env,branch,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Project, d.Env, d.Branch, d.Ref, d.SHA, d.Source, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.TriggeredBy, d.StartedAt)
	return err
}

func (s *Store) DeploymentByID(id string) (Deployment, bool) {
	return scanDeployment(s.db.QueryRow(`SELECT `+depCols+` FROM deployments WHERE id=?`, id))
}

// ListDeployments returns the deployments of an environment. The branch is
// part of the identity of an environment: the deployments of the branch
// environments are separate.
func (s *Store) ListDeployments(project, env, branch string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT `+depCols+` FROM deployments WHERE project=? AND env=? AND branch=? ORDER BY started_at DESC LIMIT ?`, project, env, branch, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		if d, ok := scanDeployment(rows); ok {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// ListDeploymentsByState returns the deployments in the given state,
// newest first. The startup recovery uses it to find the deployments of a
// previous process.
func (s *Store) ListDeploymentsByState(state string) ([]Deployment, error) {
	rows, err := s.db.Query(`SELECT `+depCols+` FROM deployments WHERE state=? ORDER BY started_at DESC`, state)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		if d, ok := scanDeployment(rows); ok {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// FailInterruptedDeployment marks a running deployment as failed because
// the process that ran it is gone (restart or crash). The write is
// conditional on the deployment still being running. It returns the number
// of affected rows.
func (s *Store) FailInterruptedDeployment(id, finishedAt string) (int64, error) {
	res, err := s.db.Exec(`UPDATE deployments SET state='failed', phase='interrupted', error_code='interrupted', error_message='interrupted by an aiployd restart', finished_at=? WHERE id=? AND state='running'`, finishedAt, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LastGoodDeployment returns the last successful deployment of an
// environment (of its branch).
//
// finished_at has second resolution: two deployments can finish within the
// same second. The rowid breaks the tie in favour of the later row.
func (s *Store) LastGoodDeployment(project, env, branch string) (Deployment, bool) {
	return scanDeployment(s.db.QueryRow(`SELECT `+depCols+` FROM deployments WHERE project=? AND env=? AND branch=? AND state='succeeded' ORDER BY finished_at DESC, rowid DESC LIMIT 1`, project, env, branch))
}

func (s *Store) UpdateDeployment(d Deployment) error {
	_, err := s.db.Exec(`UPDATE deployments SET sha=?,state=?,phase=?,error_code=?,error_message=?,error_details=?,build_log_path=?,image_refs=?,finished_at=? WHERE id=?`,
		d.SHA, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.FinishedAt, d.ID)
	return err
}

// placeholders returns the SQL placeholders of an IN clause.
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// UpdateDeploymentIf writes the fields of a deployment, but only if its
// current state is one of the allowed states.
//
// It returns the number of affected rows: 0 means that the precondition did
// not hold, e.g. because the deployment was canceled in the meantime.
func (s *Store) UpdateDeploymentIf(d Deployment, allowed ...string) (int64, error) {
	q := `UPDATE deployments SET sha=?,state=?,phase=?,error_code=?,error_message=?,error_details=?,build_log_path=?,image_refs=?,finished_at=? WHERE id=?`
	args := []any{d.SHA, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.FinishedAt, d.ID}
	if len(allowed) > 0 {
		q += ` AND state IN (` + placeholders(len(allowed)) + `)`
		for _, a := range allowed {
			args = append(args, a)
		}
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetDeploymentState sets the state of a deployment, but only if its current
// state is one of the allowed states. An empty finishedAt leaves the column
// unchanged.
//
// It returns the number of affected rows: 0 means that the precondition did
// not hold.
func (s *Store) SetDeploymentState(id, state, finishedAt string, allowed ...string) (int64, error) {
	q := `UPDATE deployments SET state=?`
	args := []any{state}
	if finishedAt != "" {
		q += `, finished_at=?`
		args = append(args, finishedAt)
	}
	q += ` WHERE id=?`
	args = append(args, id)
	if len(allowed) > 0 {
		q += ` AND state IN (` + placeholders(len(allowed)) + `)`
		for _, a := range allowed {
			args = append(args, a)
		}
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FinishDeployment writes the terminal state of a deployment, but only if the
// deployment is still in the given state. It returns the number of affected
// rows: 0 means that the deployment was canceled or superseded in the
// meantime.
func (s *Store) FinishDeployment(d Deployment, from string) (int64, error) {
	res, err := s.db.Exec(`UPDATE deployments SET sha=?,state=?,phase=?,error_code=?,error_message=?,error_details=?,build_log_path=?,image_refs=?,finished_at=? WHERE id=? AND state=?`,
		d.SHA, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.FinishedAt, d.ID, from)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFinishedAtIfEmpty sets the end time of a deployment if it is still empty
// and the deployment is in one of the allowed states. It returns the number of
// affected rows.
func (s *Store) SetFinishedAtIfEmpty(id, finishedAt string, allowed ...string) (int64, error) {
	q := `UPDATE deployments SET finished_at=? WHERE id=? AND (finished_at='' OR finished_at IS NULL)`
	args := []any{finishedAt, id}
	if len(allowed) > 0 {
		q += ` AND state IN (` + placeholders(len(allowed)) + `)`
		for _, a := range allowed {
			args = append(args, a)
		}
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Secrets (AES-GCM) ---

func (s *Store) encrypt(plain string) ([]byte, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plain), nil), nil
}

func (s *Store) decrypt(data []byte) (string, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return "", fmt.Errorf("ciphertext too short")
	}
	out, err := gcm.Open(nil, data[:ns], data[ns:], nil)
	return string(out), err
}

func (s *Store) SetSecret(envID, key, value string) error {
	enc, err := s.encrypt(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO secrets(environment_id,key,value_enc) VALUES(?,?,?) ON CONFLICT(environment_id,key) DO UPDATE SET value_enc=excluded.value_enc`, envID, key, enc)
	return err
}

func (s *Store) DeleteSecret(envID, key string) error {
	_, err := s.db.Exec(`DELETE FROM secrets WHERE environment_id=? AND key=?`, envID, key)
	return err
}

// DeleteSecretsOfEnvironment removes every secret of an environment. It
// runs when the environment is destroyed for good (the deletion of a
// project): the secrets of a destroyed environment would otherwise stay in
// the database and would belong to a re-created environment of the same
// name.
func (s *Store) DeleteSecretsOfEnvironment(envID string) error {
	_, err := s.db.Exec(`DELETE FROM secrets WHERE environment_id=?`, envID)
	return err
}

func (s *Store) SecretNames(envID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT key FROM secrets WHERE environment_id=? ORDER BY key`, envID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err == nil {
			out = append(out, k)
		}
	}
	return out, rows.Err()
}

func (s *Store) SecretsMap(envID string) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key,value_enc FROM secrets WHERE environment_id=?`, envID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k string
		var enc []byte
		if err := rows.Scan(&k, &enc); err != nil {
			continue
		}
		if v, err := s.decrypt(enc); err == nil {
			out[k] = v
		}
	}
	return out, rows.Err()
}

// --- Audit ---

// Audit writes one row of the audit log. The error of the insert is
// returned and never swallowed: the caller decides what a lost audit entry
// means (the API logs it, the write path of the platform ignores it).
func (s *Store) Audit(tokenID, action, resource string, status int, ip string) error {
	_, err := s.db.Exec(`INSERT INTO audit(ts,token_id,action,resource,status,ip) VALUES(?,?,?,?,?,?)`, now(), tokenID, action, resource, status, ip)
	return err
}

func (s *Store) CountDeploymentsToday(project string) int {
	today := time.Now().UTC().Format("2006-01-02")
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deployments WHERE project=? AND substr(started_at,1,10)=?`, project, today).Scan(&n)
	return n
}

func (s *Store) DeleteAuditOlder(cutoff string) error {
	_, err := s.db.Exec(`DELETE FROM audit WHERE ts<?`, cutoff)
	return err
}

// DeleteAuditReadOlder removes the read events (the actions with the
// prefix "read.") that are older than the cutoff and returns the number of
// removed rows.
//
// The read events have their own, shorter retention than the write events:
// they are written by the polling clients (the dashboard polls every few
// seconds) and would otherwise fill the table with rows that nobody reads.
// The write events keep the retention of the daily cleanup (180 days).
func (s *Store) DeleteAuditReadOlder(cutoff string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM audit WHERE ts<? AND action LIKE 'read.%'`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// BackupTo writes a consistent SQLite backup to dest (VACUUM INTO).
func (s *Store) BackupTo(dest string) error {
	_, err := s.db.Exec(`VACUUM INTO '` + strings.ReplaceAll(dest, "'", "''") + `'`)
	return err
}

func (s *Store) ListAudit(limit int) ([]map[string]any, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT ts,token_id,action,resource,status,ip FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var ts, tok, act, res, ip string
		var st int
		if err := rows.Scan(&ts, &tok, &act, &res, &st, &ip); err == nil {
			out = append(out, map[string]any{"ts": ts, "token_id": tok, "action": act, "resource": res, "status": st, "ip": ip})
		}
	}
	return out, rows.Err()
}
