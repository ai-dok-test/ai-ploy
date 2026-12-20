package store

import (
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
}

type Environment struct {
	ID                   string
	Project              string
	Kind                 string // dev | preview | beta
	State                string
	CurrentDeploymentID  string
	LastGoodDeploymentID string
	DesiredRef           string
	DesiredSHA           string
	PinnedSHA            string
	Port                 int
	WebService           string
	AccessMode           string // lan | token
	AccessHash           string
	CreatedAt            string
	DestroyedAt          string
	LastActivityAt       string
	LastErrorCode        string
	LastErrorMessage     string
}

type Deployment struct {
	ID           string
	Project      string
	Env          string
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
	db  *sql.DB
	key []byte // 32 byte AES key
}

func Open(dbPath, masterKeyPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.loadKey(masterKeyPath); err != nil {
		return nil, err
	}
	if err := s.migrate(); err != nil {
		return nil, err
	}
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

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, name TEXT, hash TEXT, role TEXT, scope_project TEXT DEFAULT '', created_at TEXT, expires_at TEXT DEFAULT '', revoked_at TEXT DEFAULT '', last_used_at TEXT DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS projects(name TEXT PRIMARY KEY, repo_url TEXT, default_branch TEXT, compose_path TEXT, state TEXT, deploy_key_pub TEXT DEFAULT '', created_at TEXT, deleted_at TEXT DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS environments(id TEXT PRIMARY KEY, project TEXT, kind TEXT, state TEXT, current_deployment_id TEXT DEFAULT '', last_good_deployment_id TEXT DEFAULT '', desired_ref TEXT DEFAULT '', desired_sha TEXT DEFAULT '', pinned_sha TEXT DEFAULT '', port INTEGER DEFAULT 0, web_service TEXT DEFAULT '', access_mode TEXT DEFAULT 'lan', access_hash TEXT DEFAULT '', created_at TEXT, destroyed_at TEXT DEFAULT '', last_activity_at TEXT DEFAULT '', last_error_code TEXT DEFAULT '', last_error_message TEXT DEFAULT '', UNIQUE(project, kind))`,
		`CREATE TABLE IF NOT EXISTS deployments(id TEXT PRIMARY KEY, project TEXT, env TEXT, ref TEXT, sha TEXT DEFAULT '', source TEXT, state TEXT, phase TEXT DEFAULT '', error_code TEXT DEFAULT '', error_message TEXT DEFAULT '', error_details TEXT DEFAULT '', build_log_path TEXT DEFAULT '', image_refs TEXT DEFAULT '', triggered_by TEXT DEFAULT '', started_at TEXT, finished_at TEXT DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS secrets(environment_id TEXT, key TEXT, value_enc BLOB, PRIMARY KEY(environment_id, key))`,
		`CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, token_id TEXT, action TEXT, resource TEXT, status INTEGER, ip TEXT)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migration: %w", err)
		}
	}
	return nil
}

// --- Tokens ---

func HashToken(full string) string {
	h := sha256.Sum256([]byte(full))
	return hex.EncodeToString(h[:])
}

// NewToken erzeugt ein neues Token und gibt das Klartext-Token einmalig zurück.
func (s *Store) NewToken(name, role, scopeProject string) (string, Token, error) {
	id := RandID("tok_")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", Token{}, err
	}
	full := "aip_" + id + "_" + hex.EncodeToString(secret)
	// id enthält bereits Prefix; Tokenformat aip_<id>_<secret>:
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
	_, _ = s.db.Exec(`UPDATE tokens SET last_used_at=? WHERE id=?`, now(), id)
	return t, true
}

func (s *Store) RevokeToken(id string) error {
	_, err := s.db.Exec(`UPDATE tokens SET revoked_at=? WHERE id=?`, now(), id)
	return err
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
	_, err := s.db.Exec(`INSERT INTO projects(name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at) VALUES(?,?,?,?,?,?,?)`,
		p.Name, p.RepoURL, p.DefaultBranch, p.ComposePath, p.State, p.DeployKeyPub, p.CreatedAt)
	return err
}

func scanProject(row interface{ Scan(...any) error }) (Project, bool) {
	var p Project
	if err := row.Scan(&p.Name, &p.RepoURL, &p.DefaultBranch, &p.ComposePath, &p.State, &p.DeployKeyPub, &p.CreatedAt, &p.DeletedAt); err != nil {
		return Project{}, false
	}
	return p, true
}

func (s *Store) ProjectByName(name string) (Project, bool) {
	return scanProject(s.db.QueryRow(`SELECT name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at,deleted_at FROM projects WHERE name=?`, name))
}

func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.db.Query(`SELECT name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at,deleted_at FROM projects WHERE deleted_at='' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		if p, ok := scanProject(rows); ok {
			out = append(out, p)
		}
	}
	return out, rows.Err()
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
	if err := row.Scan(&e.ID, &e.Project, &e.Kind, &e.State, &e.CurrentDeploymentID, &e.LastGoodDeploymentID,
		&e.DesiredRef, &e.DesiredSHA, &e.PinnedSHA, &e.Port, &e.WebService, &e.AccessMode, &e.AccessHash,
		&e.CreatedAt, &e.DestroyedAt, &e.LastActivityAt, &e.LastErrorCode, &e.LastErrorMessage); err != nil {
		return Environment{}, false
	}
	return e, true
}

const envCols = `id,project,kind,state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message`

func (s *Store) CreateEnvironment(project, kind, accessMode string) (Environment, error) {
	if accessMode == "" {
		accessMode = "lan"
	}
	// Zerstörte Umgebung mit gleicher ID reaktivieren (Secrets und Historie bleiben zugeordnet);
	// die UNIQUE(project,kind)-Constraint gilt über alle Zeilen.
	var existingID string
	err := s.db.QueryRow(`SELECT id FROM environments WHERE project=? AND kind=?`, project, kind).Scan(&existingID)
	if err == nil && existingID != "" {
		e := Environment{ID: existingID, Project: project, Kind: kind, State: "creating", AccessMode: accessMode, CreatedAt: now(), LastActivityAt: now()}
		_, uerr := s.db.Exec(`UPDATE environments SET state='creating', destroyed_at='', current_deployment_id='', last_good_deployment_id='', desired_ref='', desired_sha='', pinned_sha='', port=0, web_service='', access_mode=?, access_hash='', created_at=?, last_activity_at=?, last_error_code='', last_error_message='' WHERE id=?`,
			accessMode, e.CreatedAt, e.LastActivityAt, existingID)
		return e, uerr
	}
	e := Environment{ID: RandID("env_"), Project: project, Kind: kind, State: "creating", AccessMode: accessMode, CreatedAt: now(), LastActivityAt: now()}
	_, err = s.db.Exec(`INSERT INTO environments(id,project,kind,state,access_mode,created_at,last_activity_at) VALUES(?,?,?,?,?,?,?)`,
		e.ID, e.Project, e.Kind, e.State, e.AccessMode, e.CreatedAt, e.LastActivityAt)
	return e, err
}

func (s *Store) EnvironmentByKind(project, kind string) (Environment, bool) {
	return scanEnv(s.db.QueryRow(`SELECT `+envCols+` FROM environments WHERE project=? AND kind=? AND destroyed_at=''`, project, kind))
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

func (s *Store) UpdateEnvironment(e Environment) error {
	_, err := s.db.Exec(`UPDATE environments SET state=?,current_deployment_id=?,last_good_deployment_id=?,desired_ref=?,desired_sha=?,pinned_sha=?,port=?,web_service=?,access_mode=?,access_hash=?,destroyed_at=?,last_activity_at=?,last_error_code=?,last_error_message=? WHERE id=?`,
		e.State, e.CurrentDeploymentID, e.LastGoodDeploymentID, e.DesiredRef, e.DesiredSHA, e.PinnedSHA, e.Port, e.WebService, e.AccessMode, e.AccessHash, e.DestroyedAt, e.LastActivityAt, e.LastErrorCode, e.LastErrorMessage, e.ID)
	return err
}

// --- Deployments ---

func scanDeployment(row interface{ Scan(...any) error }) (Deployment, bool) {
	var d Deployment
	if err := row.Scan(&d.ID, &d.Project, &d.Env, &d.Ref, &d.SHA, &d.Source, &d.State, &d.Phase,
		&d.ErrorCode, &d.ErrorMessage, &d.ErrorDetails, &d.BuildLogPath, &d.ImageRefs, &d.TriggeredBy, &d.StartedAt, &d.FinishedAt); err != nil {
		return Deployment{}, false
	}
	return d, true
}

const depCols = `id,project,env,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at,finished_at`

func (s *Store) CreateDeployment(d Deployment) error {
	if d.State == "" {
		d.State = "queued"
	}
	d.StartedAt = now()
	_, err := s.db.Exec(`INSERT INTO deployments(id,project,env,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.Project, d.Env, d.Ref, d.SHA, d.Source, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.TriggeredBy, d.StartedAt)
	return err
}

func (s *Store) DeploymentByID(id string) (Deployment, bool) {
	return scanDeployment(s.db.QueryRow(`SELECT `+depCols+` FROM deployments WHERE id=?`, id))
}

func (s *Store) ListDeployments(project, env string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT `+depCols+` FROM deployments WHERE project=? AND env=? ORDER BY started_at DESC LIMIT ?`, project, env, limit)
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

func (s *Store) LastGoodDeployment(project, env string) (Deployment, bool) {
	return scanDeployment(s.db.QueryRow(`SELECT `+depCols+` FROM deployments WHERE project=? AND env=? AND state='succeeded' ORDER BY finished_at DESC LIMIT 1`, project, env))
}

func (s *Store) UpdateDeployment(d Deployment) error {
	_, err := s.db.Exec(`UPDATE deployments SET sha=?,state=?,phase=?,error_code=?,error_message=?,error_details=?,build_log_path=?,image_refs=?,finished_at=? WHERE id=?`,
		d.SHA, d.State, d.Phase, d.ErrorCode, d.ErrorMessage, d.ErrorDetails, d.BuildLogPath, d.ImageRefs, d.FinishedAt, d.ID)
	return err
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
		return "", fmt.Errorf("ciphertext zu kurz")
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

func (s *Store) Audit(tokenID, action, resource string, status int, ip string) {
	_, _ = s.db.Exec(`INSERT INTO audit(ts,token_id,action,resource,status,ip) VALUES(?,?,?,?,?,?)`, now(), tokenID, action, resource, status, ip)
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

// BackupTo schreibt ein konsistentes SQLite-Backup nach dest (VACUUM INTO).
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
