package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testDSN is the DSN of the store, so that fixtures live in the same journal
// mode as a real database.
const testDSN = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"

// testTokenFull is the plaintext of the token in the v1 fixture.
const testTokenFull = "aip_abc123_d0odbeef"

// testExtraMigration is a test-only migration that really changes the
// schema. Its version is always the next free one after the production
// migrations, and extendedMigrations copies the production list instead of
// indexing it: the tests keep working when a real version 4 is added (C2).
var testExtraMigration = migration{
	Version: len(migrations) + 1,
	Name:    "test-project-notes",
	Stmts: []string{
		`ALTER TABLE projects ADD COLUMN notes TEXT DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS project_notes(id INTEGER PRIMARY KEY, note TEXT NOT NULL DEFAULT '')`,
	},
}

// extendedMigrations is a copy of the production list plus the test-only
// migration with the next free version.
func extendedMigrations() []migration {
	list := make([]migration, len(migrations), len(migrations)+1)
	copy(list, migrations)
	return append(list, testExtraMigration)
}

// expectVersionRows asserts that the database records exactly the versions
// 1..n, in order and each with an applied_at.
func expectVersionRows(t *testing.T, dbPath string, n int) {
	t.Helper()
	rows := versionRows(t, dbPath)
	if len(rows) != n {
		t.Fatalf("expected %d version rows, got %+v", n, rows)
	}
	for i, r := range rows {
		if r.version != i+1 {
			t.Fatalf("unexpected version rows: %+v", rows)
		}
		if r.appliedAt == "" {
			t.Fatalf("missing applied_at: %+v", rows)
		}
	}
}

type versionRow struct {
	version   int
	appliedAt string
}

// versionRows reads the applied schema versions of a database.
func versionRows(t *testing.T, dbPath string) []versionRow {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT version, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	defer rows.Close()
	var out []versionRow
	for rows.Next() {
		var v versionRow
		if err := rows.Scan(&v.version, &v.appliedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// backups returns the migration backup files of a directory.
func backups(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*.bak-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// hasTable reports whether a table exists in a database.
func hasTable(t *testing.T, dbPath, table string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// hasColumn reports whether a column exists in a table of a database.
func hasColumn(t *testing.T, dbPath, table, column string) bool {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == column {
			return true
		}
	}
	return rows.Err() != nil
}

// writeMasterKey writes a master key file and returns the raw key.
func writeMasterKey(t *testing.T, path string) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

// v1Fixture creates a database as a binary without the migration framework
// would have left it: the six baseline tables, no schema_migrations, with rows
// in projects, environments, deployments, tokens and secrets.
func v1Fixture(t *testing.T, dbPath, keyPath string) []byte {
	t.Helper()
	key := writeMasterKey(t, keyPath)

	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range migrations[0].Stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("fixture ddl: %v", err)
		}
	}
	ts := "2026-01-01T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO projects(name,repo_url,default_branch,compose_path,state,deploy_key_pub,created_at,deleted_at) VALUES('shop','/tmp/shop','main','compose.yaml','ready','',?,'')`, ts); err != nil {
		t.Fatalf("fixture projects: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO environments(id,project,kind,state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message) VALUES('env_1','shop','dev','ready','dep_1','dep_1','main','sha1','',8080,'web','token','',?,'',?,'','')`, ts, ts); err != nil {
		t.Fatalf("fixture environments: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO deployments(id,project,env,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at,finished_at) VALUES('dep_1','shop','dev','main','sha1','agent','succeeded','','','','','','','tok_abc123',?,?)`, ts, ts); err != nil {
		t.Fatalf("fixture deployments: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO tokens(id,name,hash,role,scope_project,created_at,expires_at,revoked_at,last_used_at) VALUES('tok_abc123','agent',?,'agent','',?,'','','')`, HashToken(testTokenFull), ts); err != nil {
		t.Fatalf("fixture tokens: %v", err)
	}
	enc, err := (&Store{key: key}).encrypt("s3cr3t-marker")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO secrets(environment_id,key,value_enc) VALUES('env_1','DB_PASS',?)`, enc); err != nil {
		t.Fatalf("fixture secrets: %v", err)
	}
	return key
}

// checkFixtureData verifies that the rows of the v1 fixture are readable
// through the store API.
func checkFixtureData(t *testing.T, st *Store) {
	t.Helper()
	p, ok := st.ProjectByName("shop")
	if !ok || p.RepoURL != "/tmp/shop" || p.State != "ready" {
		t.Fatalf("project lost: %+v ok=%v", p, ok)
	}
	e, ok := st.EnvironmentByKind("shop", "dev")
	if !ok || e.ID != "env_1" || e.Port != 8080 || e.CurrentDeploymentID != "dep_1" {
		t.Fatalf("environment lost: %+v ok=%v", e, ok)
	}
	d, ok := st.DeploymentByID("dep_1")
	if !ok || d.SHA != "sha1" || d.State != "succeeded" {
		t.Fatalf("deployment lost: %+v ok=%v", d, ok)
	}
	if _, ok := st.TokenByFull(testTokenFull); !ok {
		t.Fatal("token lost")
	}
	m, err := st.SecretsMap("env_1")
	if err != nil {
		t.Fatal(err)
	}
	if m["DB_PASS"] != "s3cr3t-marker" {
		t.Fatalf("secret lost: %v", m)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestMigrationV1ToV2KeepsData: a v1 database opened by a binary that knows
// version 2 keeps its data, records version 2 and leaves a backup of the v1
// state behind.
func TestMigrationV1ToV2KeepsData(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, extendedMigrations())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	checkFixtureData(t, st)

	// all versions up to the test migration are recorded, version 1 (the
	// legacy stamp) as well
	expectVersionRows(t, dbPath, len(extendedMigrations()))

	// the schema change of version 2 is visible
	if !hasColumn(t, dbPath, "environments", "active_slot") {
		t.Fatal("column active_slot of migration 2 is missing")
	}
	// the schema change of version 3 is visible
	if !hasColumn(t, dbPath, "environments", "branch") {
		t.Fatal("column branch of migration 3 is missing")
	}
	// the schema change of the test migration is visible
	if !hasColumn(t, dbPath, "projects", "notes") {
		t.Fatal("column notes of the test migration is missing")
	}
	if !hasTable(t, dbPath, "project_notes") {
		t.Fatal("table project_notes of the test migration is missing")
	}

	// the backup holds the state before the migration
	bakPath := dbPath + ".bak-1"
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	copyPath := filepath.Join(dir, "backup-copy.db")
	copyFile(t, bakPath, copyPath)
	bak, err := openWith(copyPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer bak.Close()
	expectVersionRows(t, copyPath, len(migrations))
	checkFixtureData(t, bak)
}

// TestMigrationSecondStartIsNoop: a second start with the same binary changes
// nothing: no new backup, same version rows (including applied_at).
func TestMigrationSecondStartIsNoop(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, extendedMigrations())
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	st.Close()

	before := backups(t, dir)
	rowsBefore := versionRows(t, dbPath)
	// every pending migration after the legacy stamp takes a backup
	if len(before) != len(extendedMigrations())-1 {
		t.Fatalf("expected exactly %d backups, got %v", len(extendedMigrations())-1, before)
	}

	st2, err := openWith(dbPath, keyPath, extendedMigrations())
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st2.Close()

	after := backups(t, dir)
	if len(after) != len(before) {
		t.Fatalf("second start created a backup: %v -> %v", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("backup set changed: %v -> %v", before, after)
		}
	}
	rowsAfter := versionRows(t, dbPath)
	if len(rowsAfter) != len(rowsBefore) {
		t.Fatalf("version rows changed: %+v -> %+v", rowsBefore, rowsAfter)
	}
	for i := range rowsBefore {
		if rowsBefore[i] != rowsAfter[i] {
			t.Fatalf("version row changed: %+v -> %+v", rowsBefore[i], rowsAfter[i])
		}
	}
}

// TestMigrationRefusesNewerSchema: a database of a newer binary is refused
// without any write and without a backup. The inserted versions and the
// expected message are derived from the migration list, so the test keeps
// working when a real version 4 is added.
func TestMigrationRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	writeMasterKey(t, keyPath)

	known := len(extendedMigrations())
	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaMigrationsDDL); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= known+1; v++ {
		if _, err := db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, v, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	before := versionRows(t, dbPath)

	st, err := openWith(dbPath, keyPath, extendedMigrations())
	if err == nil {
		st.Close()
		t.Fatal("expected an error for a newer schema")
	}
	msg := err.Error()
	if !strings.Contains(msg, fmt.Sprintf("version %d", known+1)) || !strings.Contains(msg, fmt.Sprintf("version %d", known)) {
		t.Fatalf("error does not name both versions: %v", err)
	}
	if !strings.Contains(msg, "too old") {
		t.Fatalf("error does not say that the binary is too old: %v", err)
	}

	after := versionRows(t, dbPath)
	if len(after) != len(before) {
		t.Fatalf("version rows changed: %+v -> %+v", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("version row changed: %+v -> %+v", before[i], after[i])
		}
	}
	if b := backups(t, dir); len(b) != 0 {
		t.Fatalf("a backup was created: %v", b)
	}
}

// TestMigrationFreshDatabase: a fresh database gets version 1 and no backup.
func TestMigrationFreshDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")

	st, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	expectVersionRows(t, dbPath, len(migrations))
	if b := backups(t, dir); len(b) != 0 {
		t.Fatalf("a fresh database must not create a backup: %v", b)
	}
	if _, err := os.Stat(dbPath + ".bak-0"); !os.IsNotExist(err) {
		t.Fatalf("bak-0 exists: %v", err)
	}
	// the bookkeeping table has exactly the expected shape
	var ddl string
	if err := st.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&ddl); err != nil {
		t.Fatal(err)
	}
	if ddl != "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)" {
		t.Fatalf("unexpected schema_migrations DDL: %q", ddl)
	}
}

// v2Fixture creates a database as a binary with the migration framework and
// the version 2 (the active slot) would have left it: the tables of the
// baseline, the column of the active slot and the bookkeeping table with the
// versions 1 and 2.
func v2Fixture(t *testing.T, dbPath, keyPath string) []byte {
	t.Helper()
	key := writeMasterKey(t, keyPath)

	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range migrations[0].Stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("fixture ddl: %v", err)
		}
	}
	if _, err := db.Exec(`ALTER TABLE environments ADD COLUMN active_slot TEXT DEFAULT ''`); err != nil {
		t.Fatalf("fixture active_slot: %v", err)
	}
	ts := "2026-02-01T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO environments(id,project,kind,state,current_deployment_id,last_good_deployment_id,desired_ref,desired_sha,pinned_sha,port,active_slot,web_service,access_mode,access_hash,created_at,destroyed_at,last_activity_at,last_error_code,last_error_message) VALUES('env_2','shop','dev','ready','dep_2','dep_2','main','sha2','',8080,'a','web','token','',?,'',?,'','')`, ts, ts); err != nil {
		t.Fatalf("fixture environments: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO deployments(id,project,env,ref,sha,source,state,phase,error_code,error_message,error_details,build_log_path,image_refs,triggered_by,started_at,finished_at) VALUES('dep_2','shop','dev','main','sha2','agent','succeeded','','','','','','','tok_abc123',?,?)`, ts, ts); err != nil {
		t.Fatalf("fixture deployments: %v", err)
	}
	if _, err := db.Exec(schemaMigrationsDDL); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= 2; v++ {
		if _, err := db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, v, ts); err != nil {
			t.Fatal(err)
		}
	}
	return key
}

// TestMigrationV2ToV3AddsBranch: the migration to version 3 rebuilds the
// table of the environments with the branch. The data stays intact, two dev
// environments of a project with different branches are possible and a
// duplicate is not.
func TestMigrationV2ToV3AddsBranch(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v2Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// The column exists and the data is intact.
	if !hasColumn(t, dbPath, "environments", "branch") {
		t.Fatal("column branch of migration 3 is missing")
	}
	e, ok := st.EnvironmentByKind("shop", "dev")
	if !ok {
		t.Fatal("the environment of the v2 database is lost")
	}
	if e.ID != "env_2" || e.Port != 8080 || e.ActiveSlot != "a" || e.Branch != "" {
		t.Fatalf("the environment lost a column: %+v", e)
	}
	d, ok := st.DeploymentByID("dep_2")
	if !ok || d.SHA != "sha2" || d.Branch != "" {
		t.Fatalf("the deployment is lost: %+v ok=%v", d, ok)
	}
	// The backups of the migrations to the current version are there, the
	// stamp itself did not create one.
	if _, err := os.Stat(dbPath + ".bak-2"); err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	// The versions 1, 2 and 3 are recorded.
	expectVersionRows(t, dbPath, len(migrations))

	// Two dev environments of the project with different branches are
	// possible, a duplicate is not.
	if _, err := st.CreateEnvironment("shop", "dev", "feature/x", "lan"); err != nil {
		t.Fatalf("create branch environment: %v", err)
	}
	if _, err := st.CreateEnvironment("shop", "dev", "feature/y", "lan"); err != nil {
		t.Fatalf("create second branch environment: %v", err)
	}
	// The constraint of the table is (project, kind, branch): a second row
	// with the same identity is not possible.
	if _, err := st.db.Exec(`INSERT INTO environments(id,project,kind,branch,state) VALUES('env_dup','shop','dev','feature/x','creating')`); err == nil {
		t.Error("a duplicate (project, kind, branch) was accepted")
	}
	// The default environment is still there.
	if _, ok := st.EnvironmentByKind("shop", "dev"); !ok {
		t.Error("the default environment is gone")
	}
	// The branch environments are found by their branch and by their slug.
	br, ok := st.EnvironmentByBranch("shop", "dev", "feature/x")
	if !ok || br.Branch != "feature/x" {
		t.Fatalf("the branch environment is not found: %+v ok=%v", br, ok)
	}
	sl, ok := st.EnvironmentBySlug("shop", "dev", "feature-y")
	if !ok || sl.Branch != "feature/y" {
		t.Fatalf("the branch environment is not found by its slug: %+v ok=%v", sl, ok)
	}
	// The deployments of the branches are separate.
	deps, err := st.ListDeployments("shop", "dev", "feature/x", 10)
	if err != nil {
		t.Fatalf("list deployments: %v", err)
	}
	if len(deps) != 0 {
		t.Errorf("the branch environment has %d deployment(s), want none", len(deps))
	}
	deps, err = st.ListDeployments("shop", "dev", "", 10)
	if err != nil {
		t.Fatalf("list deployments: %v", err)
	}
	if len(deps) != 1 {
		t.Errorf("the default environment has %d deployment(s), want 1", len(deps))
	}

	// A second start is a no-op.
	before := backups(t, dir)
	rowsBefore := versionRows(t, dbPath)
	st.Close()
	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st2.Close()
	after := backups(t, dir)
	if len(after) != len(before) {
		t.Fatalf("second start created a backup: %v -> %v", before, after)
	}
	rowsAfter := versionRows(t, dbPath)
	if len(rowsAfter) != len(rowsBefore) {
		t.Fatalf("version rows changed: %+v -> %+v", rowsBefore, rowsAfter)
	}
}

// TestMigrationV1ToV2AddsActiveSlot: the migration to version 2 adds the
// column of the blue-green slot. The column exists with the default "", the
// data of the database stays readable and a second start changes nothing.
func TestMigrationV1ToV2AddsActiveSlot(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	if !hasColumn(t, dbPath, "environments", "active_slot") {
		t.Fatal("column active_slot of migration 2 is missing")
	}
	// The data of the v1 database is intact and the new column is empty.
	checkFixtureData(t, st)
	e, ok := st.EnvironmentByKind("shop", "dev")
	if !ok {
		t.Fatal("environment lost")
	}
	if e.ActiveSlot != "" {
		t.Fatalf("active slot = %q, want the empty default", e.ActiveSlot)
	}
	// The column can be written and read again.
	e.ActiveSlot = "a"
	if err := st.UpdateEnvironment(e); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	e2, _ := st.EnvironmentByKind("shop", "dev")
	if e2.ActiveSlot != "a" {
		t.Fatalf("active slot = %q, want a", e2.ActiveSlot)
	}
	expectVersionRows(t, dbPath, len(migrations))
	// A second start is a no-op: no new backup, same version rows.
	before := backups(t, dir)
	rowsBefore := versionRows(t, dbPath)
	st.Close()
	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st2.Close()
	after := backups(t, dir)
	if len(after) != len(before) {
		t.Fatalf("second start created a backup: %v -> %v", before, after)
	}
	rowsAfter := versionRows(t, dbPath)
	if len(rowsAfter) != len(rowsBefore) {
		t.Fatalf("version rows changed: %+v -> %+v", rowsBefore, rowsAfter)
	}
	for i := range rowsBefore {
		if rowsBefore[i] != rowsAfter[i] {
			t.Fatalf("version row changed: %+v -> %+v", rowsBefore, rowsAfter)
		}
	}
}

// TestMigrationV5VolumeQuotas: the migration to version 5 creates the table
// of the volume quotas, the data of the v4 database (mTLS client
// certificates) stays intact, the quota rows round-trip through the store
// methods and a second start is a no-op.
func TestMigrationV5VolumeQuotas(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")

	// A database at version 4: the schema of this binary up to the mTLS
	// migration, with one client certificate as v4 data.
	first4 := append([]migration{}, migrations[:4]...)
	st, err := openWith(dbPath, keyPath, first4)
	if err != nil {
		t.Fatalf("open at v4: %v", err)
	}
	ts := "2026-03-01T00:00:00Z"
	if _, err := st.db.Exec(`INSERT INTO client_certs(serial, token_id, label, fingerprint, issued_at, not_after, revoked_at) VALUES('ABC123', 'tok_abc123', 'agent', 'fp', ?, ?, '')`, ts, ts); err != nil {
		t.Fatalf("v4 fixture client_certs: %v", err)
	}
	st.Close()

	// The current binary migrates to version 5.
	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open at v5: %v", err)
	}
	defer st2.Close()

	if !hasTable(t, dbPath, "volume_quotas") {
		t.Fatal("table volume_quotas of migration 5 is missing")
	}
	// The data of the v4 database is intact.
	var serial, tokenID string
	if err := st2.db.QueryRow(`SELECT serial, token_id FROM client_certs WHERE serial='ABC123'`).Scan(&serial, &tokenID); err != nil {
		t.Fatalf("v4 data lost: %v", err)
	}
	if tokenID != "tok_abc123" {
		t.Fatalf("v4 data changed: %+v", tokenID)
	}
	expectVersionRows(t, dbPath, len(migrations))
	if _, err := os.Stat(dbPath + ".bak-4"); err != nil {
		t.Fatalf("backup of the v4 state missing: %v", err)
	}

	// The quota rows round-trip through the store methods.
	env, err := st2.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	row := VolumeQuota{
		EnvironmentID: env.ID, VolumeKey: "db", DockerName: "aiploy-shop-dev_db",
		QuotaBytes: 1 << 30, LastBytes: 2000, LastCheckedAt: ts,
	}
	if err := st2.UpsertVolumeQuota(row, true); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	over, err := st2.ListOverQuotaVolumes(env.ID)
	if err != nil || len(over) != 1 || over[0].VolumeKey != "db" || over[0].LastBytes != 2000 {
		t.Fatalf("over-quota rows: %+v err=%v", over, err)
	}
	if err := st2.ClearVolumeQuotaExceeded(env.ID, "db"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if over, err = st2.ListOverQuotaVolumes(env.ID); err != nil || len(over) != 0 {
		t.Fatalf("rows after the clear: %+v err=%v", over, err)
	}

	// A second start is a no-op.
	before := backups(t, dir)
	rowsBefore := versionRows(t, dbPath)
	st2.Close()
	st3, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st3.Close()
	after := backups(t, dir)
	if len(after) != len(before) {
		t.Fatalf("second start created a backup: %v -> %v", before, after)
	}
	rowsAfter := versionRows(t, dbPath)
	if len(rowsAfter) != len(rowsBefore) {
		t.Fatalf("version rows changed: %+v -> %+v", rowsBefore, rowsAfter)
	}
	for i := range rowsBefore {
		if rowsBefore[i] != rowsAfter[i] {
			t.Fatalf("version row changed: %+v -> %+v", rowsBefore[i], rowsAfter[i])
		}
	}
}

// TestMigrationV7V8DashboardSettings: the migrations to versions 7 and 8
// (phase D) create the tables of the dashboard account and of the live
// configuration, the data of the v6 database stays intact, a backup is taken
// before each of the two migrations and the versions stay contiguous.
func TestMigrationV7V8DashboardSettings(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")

	// A database at version 6 with one project as data.
	first6 := append([]migration{}, migrations[:6]...)
	st, err := openWith(dbPath, keyPath, first6)
	if err != nil {
		t.Fatalf("open at v6: %v", err)
	}
	if err := st.CreateProject(Project{Name: "shop", RepoURL: "https://github.com/a/shop", DefaultBranch: "main"}); err != nil {
		t.Fatalf("v6 fixture project: %v", err)
	}
	st.Close()

	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open at %d: %v", len(migrations), err)
	}
	defer st2.Close()

	for _, table := range []string{"dashboard_operator", "dashboard_sessions", "dashboard_setup_codes", "settings", "settings_pending"} {
		if !hasTable(t, dbPath, table) {
			t.Fatalf("table %s is missing", table)
		}
	}
	if p, ok := st2.ProjectByName("shop"); !ok || p.Name != "shop" {
		t.Fatalf("v6 data lost: %+v %v", p, ok)
	}
	expectVersionRows(t, dbPath, len(migrations))
	for _, v := range []int{6, 7} {
		if _, err := os.Stat(fmt.Sprintf("%s.bak-%d", dbPath, v)); err != nil {
			t.Fatalf("backup of the v%d state missing: %v", v, err)
		}
	}
	// The single-account constraint: only the row with id 1 fits.
	if _, err := st2.db.Exec(`INSERT INTO dashboard_operator(id, username, password_hash, created_at, updated_at) VALUES(2, 'second', 'x', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err == nil {
		t.Fatal("a second operator account must be refused by the schema")
	}
	// At most one pending guarded switch (the id is fixed to 1).
	if _, err := st2.db.Exec(`INSERT INTO settings_pending(id, generation, changes, previous, confirm_until, created_at) VALUES(1, 'g', '{}', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("pending row: %v", err)
	}
	if _, err := st2.db.Exec(`INSERT INTO settings_pending(id, generation, changes, previous, confirm_until, created_at) VALUES(2, 'g', '{}', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err == nil {
		t.Fatal("a second pending switch must be refused by the schema")
	}
	// The versions are contiguous 1..n in order.
	for i, m := range migrations {
		if m.Version != i+1 {
			t.Fatalf("migration %d has version %d; the versions must stay contiguous", i, m.Version)
		}
	}
}

// TestMigrationV9V10HostsMetrics: the migrations to versions 9 and 10
// create the tables of the attached hosts and of the metrics; the versions
// stay contiguous and a backup is taken before each migration.
func TestMigrationV9V10HostsMetrics(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")

	first8 := append([]migration{}, migrations[:8]...)
	st, err := openWith(dbPath, keyPath, first8)
	if err != nil {
		t.Fatalf("open at v8: %v", err)
	}
	if err := st.SetSettings(map[string]string{"monitor_interval_sec": "45"}); err != nil {
		t.Fatalf("v8 fixture: %v", err)
	}
	st.Close()

	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open at %d: %v", len(migrations), err)
	}
	defer st2.Close()
	for _, table := range []string{"hosts", "metrics_samples"} {
		if !hasTable(t, dbPath, table) {
			t.Fatalf("table %s is missing", table)
		}
	}
	rows, err := st2.SettingsAll()
	if err != nil || rows["monitor_interval_sec"] != "45" {
		t.Fatalf("v8 data lost: %+v %v", rows, err)
	}
	expectVersionRows(t, dbPath, len(migrations))
	for _, v := range []int{8, 9} {
		if _, err := os.Stat(fmt.Sprintf("%s.bak-%d", dbPath, v)); err != nil {
			t.Fatalf("backup of the v%d state missing: %v", v, err)
		}
	}
	for i, m := range migrations {
		if m.Version != i+1 {
			t.Fatalf("migration %d has version %d; the versions must stay contiguous", i, m.Version)
		}
	}
}

// TestMigrationFailureRollsBack: a failing statement rolls the whole
// migration back, the version stays and the backup stays.
func TestMigrationFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	broken := []migration{migrations[0], {
		Version: 2,
		Name:    "broken",
		Stmts: []string{
			`ALTER TABLE projects ADD COLUMN notes TEXT DEFAULT ''`,
			`THIS IS NOT VALID SQL`,
		},
	}}
	st, err := openWith(dbPath, keyPath, broken)
	if err == nil {
		st.Close()
		t.Fatal("expected an error for the broken migration")
	}

	rows := versionRows(t, dbPath)
	if len(rows) != 1 || rows[0].version != 1 {
		t.Fatalf("version changed: %+v", rows)
	}
	if hasColumn(t, dbPath, "projects", "notes") {
		t.Fatal("the first statement of the broken migration was not rolled back")
	}
	if _, err := os.Stat(dbPath + ".bak-1"); err != nil {
		t.Fatalf("backup missing after the failed migration: %v", err)
	}
}

// TestMigrationConcurrentOpen: two starts at the same time apply a pending
// migration exactly once.
func TestMigrationConcurrentOpen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := openWith(dbPath, keyPath, extendedMigrations())
			if err == nil {
				st.Close()
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("start %d failed: %v", i, err)
		}
	}
	expectVersionRows(t, dbPath, len(extendedMigrations()))
	if b := backups(t, dir); len(b) != len(extendedMigrations())-1 {
		t.Fatalf("unexpected backups: %v", b)
	}
}

// TestLegacyDatabaseStampedWithoutBackup: a database without
// schema_migrations is stamped as version 1 without a backup and keeps its
// data; a second start is a no-op.
//
// The migration to version 2 (the active slot of the blue-green deployment)
// takes a backup of the state before it, like every pending migration.
func TestLegacyDatabaseStampedWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	expectVersionRows(t, dbPath, len(migrations))
	// Every migration after the legacy stamp takes a backup, the stamp
	// itself did not create one.
	if b := backups(t, dir); len(b) != len(migrations)-1 {
		t.Fatalf("unexpected backups: %v", b)
	}
	checkFixtureData(t, st)
	st.Close()

	rows := versionRows(t, dbPath)
	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st2.Close()
	rows2 := versionRows(t, dbPath)
	if len(rows2) != len(rows) || rows2[0] != rows[0] {
		t.Fatalf("second start changed the version rows: %+v -> %+v", rows, rows2)
	}
	if b := backups(t, dir); len(b) != len(migrations)-1 {
		t.Fatalf("the second start created a backup: %v", b)
	}
}

// TestOpenNoMigrateKeepsSchemaVersion: backup-state opens the store without
// migrating: a database at the current version stays exactly there (no new
// version rows, no backup) and the data stays readable.
func TestOpenNoMigrateKeepsSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st.Close()
	before := versionRows(t, dbPath)
	backupsBefore := backups(t, dir)

	st2, err := OpenNoMigrate(dbPath, keyPath)
	if err != nil {
		t.Fatalf("OpenNoMigrate: %v", err)
	}
	defer st2.Close()
	checkFixtureData(t, st2)

	after := versionRows(t, dbPath)
	if len(after) != len(before) {
		t.Fatalf("OpenNoMigrate changed the version rows: %+v -> %+v", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("version row changed: %+v -> %+v", before[i], after[i])
		}
	}
	if b := backups(t, dir); len(b) != len(backupsBefore) {
		t.Fatalf("OpenNoMigrate created a backup: %v -> %v", backupsBefore, b)
	}
	// The database is still at the current version.
	expectVersionRows(t, dbPath, len(migrations))
	// A normal open afterwards still works (and migrates nothing).
	st3, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open after OpenNoMigrate: %v", err)
	}
	defer st3.Close()
	checkFixtureData(t, st3)
}

// TestOpenNoMigrateLeavesLegacyDatabaseUntouched: a database from before
// the migration framework (version 1, no schema_migrations) is not stamped
// and not migrated: the backup must stay a rollback point for the old
// binary.
func TestOpenNoMigrateLeavesLegacyDatabaseUntouched(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := OpenNoMigrate(dbPath, keyPath)
	if err != nil {
		t.Fatalf("OpenNoMigrate: %v", err)
	}
	defer st.Close()
	// The data is readable through the store (the legacy tables are the
	// baseline schema).
	if _, ok := st.ProjectByName("shop"); !ok {
		t.Fatal("project lost")
	}
	// No schema_migrations table was created and no backup was taken.
	if hasTable(t, dbPath, "schema_migrations") {
		t.Fatal("OpenNoMigrate created the schema_migrations table")
	}
	if b := backups(t, dir); len(b) != 0 {
		t.Fatalf("OpenNoMigrate created a backup: %v", b)
	}
	// A normal open afterwards migrates the legacy database as usual.
	st2, err := openWith(dbPath, keyPath, migrations)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st2.Close()
	expectVersionRows(t, dbPath, len(migrations))
}

// TestOpenNoMigrateRefusesNewerSchema: like a normal open, the no-migrate
// open refuses a database of a newer binary — without any write.
func TestOpenNoMigrateRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	writeMasterKey(t, keyPath)

	known := len(migrations)
	db, err := sql.Open("sqlite", dbPath+testDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaMigrationsDDL); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= known+1; v++ {
		if _, err := db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, v, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	before := versionRows(t, dbPath)

	st, err := OpenNoMigrate(dbPath, keyPath)
	if err == nil {
		st.Close()
		t.Fatal("expected an error for a newer schema")
	}
	msg := err.Error()
	if !strings.Contains(msg, fmt.Sprintf("version %d", known+1)) || !strings.Contains(msg, fmt.Sprintf("version %d", known)) {
		t.Fatalf("error does not name both versions: %v", err)
	}
	if !strings.Contains(msg, "too old") {
		t.Fatalf("error does not say that the binary is too old: %v", err)
	}

	after := versionRows(t, dbPath)
	if len(after) != len(before) {
		t.Fatalf("version rows changed: %+v -> %+v", before, after)
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("version row changed: %+v -> %+v", before[i], after[i])
		}
	}
	if b := backups(t, dir); len(b) != 0 {
		t.Fatalf("a backup was created: %v", b)
	}
}
