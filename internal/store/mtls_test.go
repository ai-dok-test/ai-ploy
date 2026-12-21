package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// certFixture builds a client certificate row for a token.
func certFixture(serial, tokenID string, notAfter time.Time, label string) ClientCert {
	return ClientCert{
		Serial:      serial,
		TokenID:     tokenID,
		Label:       label,
		Fingerprint: "sha256:" + strings.Repeat("a", 64-len(serial)) + serial,
		IssuedAt:    time.Now().UTC().Format(time.RFC3339),
		NotAfter:    notAfter.UTC().Format(time.RFC3339),
	}
}

// certFixtureWithIssued builds a row with an explicit issued_at (the cap
// orders by it).
func certFixtureWithIssued(serial, tokenID string, issuedAt time.Time, notAfter time.Time) ClientCert {
	c := certFixture(serial, tokenID, notAfter, "cap-test")
	c.IssuedAt = issuedAt.UTC().Format(time.RFC3339)
	return c
}

// TestEnrollTokenLifecycle: mint, validate, redeem, single use, expiry.
func TestEnrollTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	full, apiTok, err := st.NewToken("agent", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = full

	secret, rec, err := st.NewEnrollToken(apiTok.ID, "laptop", 60*time.Minute)
	if err != nil {
		t.Fatalf("NewEnrollToken: %v", err)
	}
	// Secret format enr_<12hex>_<48hex>.
	if len(secret) != len("enr_")+12+1+48 {
		t.Fatalf("secret = %q (len %d), want enr_<12hex>_<48hex>", secret, len(secret))
	}
	if !strings.HasPrefix(secret, "enr_") {
		t.Fatalf("secret prefix wrong: %q", secret)
	}
	// The secret validates.
	got, ok := st.CheckEnrollToken(secret)
	if !ok || got.ID != rec.ID || got.TokenID != apiTok.ID || got.Label != "laptop" {
		t.Fatalf("CheckEnrollToken = %v ok=%v", got, ok)
	}
	// A wrong secret does not validate (and is constant-time compared): the
	// last character is flipped to a DIFFERENT value deterministically (the
	// real secret ends in '0' every ~16 runs, so "+0" would be no-op).
	last := secret[len(secret)-1]
	wrongLast := byte('0')
	if last == '0' {
		wrongLast = '1'
	}
	if _, ok := st.CheckEnrollToken(secret[:len(secret)-1] + string(wrongLast)); ok {
		t.Fatal("a wrong secret validated")
	}
	if _, ok := st.CheckEnrollToken("enr_000000000000_" + strings.Repeat("0", 48)); ok {
		t.Fatal("an unknown id validated")
	}
	if _, ok := st.CheckEnrollToken("garbage"); ok {
		t.Fatal("garbage validated")
	}
	// Redeeming works and consumes the token.
	cert := certFixture("aa01", apiTok.ID, time.Now().Add(time.Hour), "laptop")
	if _, err := st.RedeemEnrollToken(rec, cert); err != nil {
		t.Fatalf("RedeemEnrollToken: %v", err)
	}
	if _, ok := st.CheckEnrollToken(secret); ok {
		t.Fatal("a used token validated")
	}
	// A second redemption loses.
	if _, err := st.RedeemEnrollToken(rec, cert); !errors.Is(err, ErrEnrollTokenUsed) {
		t.Fatalf("second redemption = %v, want ErrEnrollTokenUsed", err)
	}
}

// TestEnrollTokenExpiryCheckedDirectly mints a token and back-dates its
// expiry via the store; CheckEnrollToken must refuse it.
func TestEnrollTokenExpiryCheckedDirectly(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, apiTok, _ := st.NewToken("agent", "agent", "")
	secret, rec, err := st.NewEnrollToken(apiTok.ID, "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE mtls_enroll_tokens SET expires_at=? WHERE id=?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.CheckEnrollToken(secret); ok {
		t.Fatal("an expired token validated")
	}
}

// TestRedeemEnrollTokenAtomicUnderConcurrency: exactly one of N concurrent
// redemptions of the same token wins.
func TestRedeemEnrollTokenAtomicUnderConcurrency(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, apiTok, _ := st.NewToken("agent", "agent", "")
	_, rec, err := st.NewEnrollToken(apiTok.ID, "race", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cert := certFixture(serialHex(i+1), apiTok.ID, time.Now().Add(time.Hour), "race")
			_, errs[i] = st.RedeemEnrollToken(rec, cert)
		}(i)
	}
	wg.Wait()
	wins, losses := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrEnrollTokenUsed):
			losses++
		default:
			t.Fatalf("redemption %d: %v", i, err)
		}
	}
	if wins != 1 || losses != n-1 {
		t.Fatalf("wins=%d losses=%d, want 1/%d", wins, losses, n-1)
	}
}

// serialHex builds a lowercase-hex serial with no leading zeros.
func serialHex(i int) string {
	const digits = "0123456789abcdef"
	if i == 0 {
		return "0"
	}
	var out []byte
	for ; i > 0; i /= 16 {
		out = append([]byte{digits[i%16]}, out...)
	}
	return string(out)
}

// TestClientCertCapEvictsOldest: the 11th certificate revokes the oldest
// active one; the count stays at the cap.
func TestClientCertCapEvictsOldest(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, apiTok, _ := st.NewToken("agent", "agent", "")

	base := time.Now().Add(-24 * time.Hour)
	for i := 1; i <= MaxActiveClientCerts; i++ {
		c := certFixtureWithIssued(serialHex(i), apiTok.ID, base.Add(time.Duration(i)*time.Second), time.Now().Add(time.Hour))
		if _, err := st.EnrollClientCert(c); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if n, _ := st.CountActiveClientCerts(apiTok.ID); n != MaxActiveClientCerts {
		t.Fatalf("active = %d, want %d", n, MaxActiveClientCerts)
	}
	// The 11th evicts the oldest (serial "1", issued first).
	newest := certFixtureWithIssued(serialHex(MaxActiveClientCerts+1), apiTok.ID, base.Add(time.Duration(MaxActiveClientCerts+1)*time.Second), time.Now().Add(time.Hour))
	evicted, err := st.EnrollClientCert(newest)
	if err != nil {
		t.Fatalf("insert %d: %v", MaxActiveClientCerts+1, err)
	}
	if len(evicted) != 1 || evicted[0] != serialHex(1) {
		t.Fatalf("evicted = %v, want [%s]", evicted, serialHex(1))
	}
	if n, _ := st.CountActiveClientCerts(apiTok.ID); n != MaxActiveClientCerts {
		t.Fatalf("active after eviction = %d, want %d", n, MaxActiveClientCerts)
	}
	if c, ok := st.ClientCertBySerial(serialHex(1)); !ok || c.RevokedAt == "" {
		t.Fatalf("the oldest certificate was not revoked: %+v ok=%v", c, ok)
	}
	if c, ok := st.ClientCertBySerial(serialHex(2)); !ok || c.RevokedAt != "" {
		t.Fatalf("a non-oldest certificate was revoked: %+v", c)
	}
	// Another token is unaffected.
	_, other, _ := st.NewToken("other", "agent", "")
	c := certFixtureWithIssued(serialHex(99), other.ID, base, time.Now().Add(time.Hour))
	if ev, err := st.EnrollClientCert(c); err != nil || len(ev) != 0 {
		t.Fatalf("other token: ev=%v err=%v", ev, err)
	}
}

// TestRevokeClientCertAndList: revoke is idempotent, listing is newest
// first.
func TestRevokeClientCertAndList(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, apiTok, _ := st.NewToken("agent", "agent", "")
	base := time.Now().Add(-time.Hour)
	for i := 1; i <= 3; i++ {
		c := certFixtureWithIssued(serialHex(i), apiTok.ID, base.Add(time.Duration(i)*time.Minute), time.Now().Add(time.Hour))
		if _, err := st.EnrollClientCert(c); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.ListClientCerts(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Serial != serialHex(3) || list[2].Serial != serialHex(1) {
		t.Fatalf("list order wrong: %v", list)
	}
	// Revocation.
	if ok, err := st.RevokeClientCert(serialHex(2)); err != nil || !ok {
		t.Fatalf("revoke ok=%v err=%v", ok, err)
	}
	if ok, err := st.RevokeClientCert(serialHex(2)); err != nil || ok {
		t.Fatalf("second revoke ok=%v err=%v (want false/nil)", ok, err)
	}
	if _, ok := st.ClientCertBySerial(serialHex(2)); !ok {
		t.Fatal("revoked certificate lost (rows are kept)")
	}
	if _, ok := st.ClientCertBySerial("doesnotexist"); ok {
		t.Fatal("an unknown serial was found")
	}
}

// TestRevokeTokenCascades: revoking an API token revokes its certificates
// and removes its unused enrollment tokens (used ones stay for the audit).
func TestRevokeTokenCascades(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	full, apiTok, err := st.NewToken("agent", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = full
	for i := 1; i <= 2; i++ {
		if _, err := st.EnrollClientCert(certFixture(serialHex(i), apiTok.ID, time.Now().Add(time.Hour), "")); err != nil {
			t.Fatal(err)
		}
	}
	usedSecret, usedRec, err := st.NewEnrollToken(apiTok.ID, "used", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RedeemEnrollToken(usedRec, certFixture("aabb", apiTok.ID, time.Now().Add(time.Hour), "")); err != nil {
		t.Fatal(err)
	}
	_ = usedSecret
	freshSecret, freshRec, err := st.NewEnrollToken(apiTok.ID, "fresh", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.CheckEnrollToken(freshSecret); !ok {
		t.Fatal("fresh token does not validate")
	}

	if err := st.RevokeToken(apiTok.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	for _, serial := range []string{serialHex(1), serialHex(2), "aabb"} {
		c, ok := st.ClientCertBySerial(serial)
		if !ok || c.RevokedAt == "" {
			t.Fatalf("certificate %s not revoked by the cascade: %+v", serial, c)
		}
	}
	if _, ok := st.EnrollTokenByID(freshRec.ID); ok {
		t.Fatal("the unused enrollment token survived the cascade")
	}
	if _, ok := st.EnrollTokenByID(usedRec.ID); !ok {
		t.Fatal("the used enrollment token was removed (history lost)")
	}
}

// TestPruneClientCertsAndEnrollTokens: expired certificate rows and
// used/expired enrollment tokens are pruned, fresh ones stay.
func TestPruneClientCertsAndEnrollTokens(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, apiTok, _ := st.NewToken("agent", "agent", "")
	// An active and an expired certificate.
	if _, err := st.EnrollClientCert(certFixture("aa01", apiTok.ID, time.Now().Add(time.Hour), "")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnrollClientCert(certFixture("bb02", apiTok.ID, time.Now().Add(-time.Hour), "")); err != nil {
		t.Fatal(err)
	}
	// Fresh, used and expired enrollment tokens.
	_, freshRec, err := st.NewEnrollToken(apiTok.ID, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, usedRec, err := st.NewEnrollToken(apiTok.ID, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RedeemEnrollToken(usedRec, certFixture("cc03", apiTok.ID, time.Now().Add(time.Hour), "")); err != nil {
		t.Fatal(err)
	}
	_, expRec, err := st.NewEnrollToken(apiTok.ID, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE mtls_enroll_tokens SET expires_at=? WHERE id=?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), expRec.ID); err != nil {
		t.Fatal(err)
	}

	if n, err := st.PruneClientCerts(); err != nil || n != 1 {
		t.Fatalf("PruneClientCerts = %d, %v; want 1", n, err)
	}
	if _, ok := st.ClientCertBySerial("aa01"); !ok {
		t.Fatal("the active certificate was pruned")
	}
	if _, ok := st.ClientCertBySerial("bb02"); ok {
		t.Fatal("the expired certificate survived the prune")
	}
	if n, err := st.PruneEnrollTokens(); err != nil || n != 2 {
		t.Fatalf("PruneEnrollTokens = %d, %v; want 2", n, err)
	}
	if _, ok := st.EnrollTokenByID(freshRec.ID); !ok {
		t.Fatal("the fresh enrollment token was pruned")
	}
	if _, ok := st.EnrollTokenByID(usedRec.ID); ok {
		t.Fatal("the used enrollment token survived the prune")
	}
	if _, ok := st.EnrollTokenByID(expRec.ID); ok {
		t.Fatal("the expired enrollment token survived the prune")
	}
}

// TestMigrationV4CreatesMTLSTables: migration v4 is a real migration now —
// the tables exist after a normal open and the test-only migration has the
// next version.
func TestMigrationV4CreatesMTLSTables(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	v1Fixture(t, dbPath, keyPath)

	st, err := openWith(dbPath, keyPath, extendedMigrations())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if !hasTable(t, dbPath, "client_certs") {
		t.Fatal("client_certs is missing after migration v4")
	}
	if !hasTable(t, dbPath, "mtls_enroll_tokens") {
		t.Fatal("mtls_enroll_tokens is missing after migration v4")
	}
	// The tables are usable through the store API.
	_, apiTok, _ := st.NewToken("agent", "agent", "")
	secret, rec, err := st.NewEnrollToken(apiTok.ID, "v4", time.Hour)
	if err != nil {
		t.Fatalf("NewEnrollToken on the migrated database: %v", err)
	}
	if _, ok := st.CheckEnrollToken(secret); !ok {
		t.Fatal("the enrollment token does not validate on the migrated database")
	}
	if _, err := st.RedeemEnrollToken(rec, certFixture("abcd", apiTok.ID, time.Now().Add(time.Hour), "")); err != nil {
		t.Fatalf("RedeemEnrollToken on the migrated database: %v", err)
	}
	// The recorded versions are 1..N with the test migration last.
	expectVersionRows(t, dbPath, len(extendedMigrations()))
}

// TestRedeemChecksTokenLiveness: a redemption whose API token was revoked
// (or deleted) in the meantime is refused — even though the enrollment
// token itself is still fresh.
func TestRedeemChecksTokenLiveness(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	full, apiTok, err := st.NewToken("agent", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = full
	secret, rec, err := st.NewEnrollToken(apiTok.ID, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.CheckEnrollToken(secret); !ok {
		t.Fatal("the fresh token must validate")
	}
	// The API token is revoked after the enrollment token was minted.
	if err := st.RevokeToken(apiTok.ID); err != nil {
		t.Fatal(err)
	}
	cert := certFixture("beef", apiTok.ID, time.Now().Add(time.Hour), "")
	if _, err := st.RedeemEnrollToken(rec, cert); !errors.Is(err, ErrEnrollTokenUsed) {
		t.Fatalf("redemption with a revoked API token = %v, want ErrEnrollTokenUsed", err)
	}
	// The enrollment token was not consumed by the failed redemption (it is
	// deleted by the cascade anyway — the point is: no certificate exists).
	if _, ok := st.ClientCertBySerial("beef"); ok {
		t.Fatal("a certificate was issued for a revoked token")
	}
	// The same for an expired API token.
	_, expTok, err := st.NewToken("expiring", "agent", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE tokens SET expires_at=? WHERE id=?`, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), expTok.ID); err != nil {
		t.Fatal(err)
	}
	secret2, rec2, err := st.NewEnrollToken(expTok.ID, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert2 := certFixture("cafe", expTok.ID, time.Now().Add(time.Hour), "")
	if _, err := st.RedeemEnrollToken(rec2, cert2); !errors.Is(err, ErrEnrollTokenUsed) {
		t.Fatalf("redemption with an expired API token = %v, want ErrEnrollTokenUsed", err)
	}
	_ = secret2
}

// TestOpenNoMigrateDoesNotWrite: a missing master key is an error (nothing
// is created) and the journal mode of the database is left untouched.
func TestOpenNoMigrateDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aiploy.db")
	keyPath := filepath.Join(dir, "master.key")
	// A database in the default journal mode (delete) at schema v3 — built
	// directly (no WAL pragma in the DSN).
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range migrations[0].Stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("fixture ddl: %v", err)
		}
	}
	if _, err := db.Exec(`ALTER TABLE environments ADD COLUMN branch TEXT DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaMigrationsDDL); err != nil {
		t.Fatal(err)
	}
	for v := 1; v <= len(migrations); v++ {
		if _, err := db.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, v, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	// Missing master key: error and no file created.
	os.Remove(keyPath)
	if st, err := OpenNoMigrate(dbPath, keyPath); err == nil {
		st.Close()
		t.Fatal("OpenNoMigrate without a master key must fail")
	} else if !strings.Contains(err.Error(), "must not create") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("OpenNoMigrate created a master key")
	}
	// With the key restored, the journal mode must be unchanged.
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenNoMigrate(dbPath, keyPath)
	if err != nil {
		t.Fatalf("OpenNoMigrate: %v", err)
	}
	defer st.Close()
	var mode string
	if err := st.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "delete" {
		t.Fatalf("journal mode = %q, want delete (OpenNoMigrate must not change it)", mode)
	}
}
