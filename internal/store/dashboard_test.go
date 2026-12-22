package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestDashboardOperatorUpsert: exactly one account row (id = 1); a reset
// updates the row and keeps created_at.
func TestDashboardOperatorUpsert(t *testing.T) {
	st := testStore(t)
	if _, ok, err := st.DashboardOperator(); ok || err != nil {
		t.Fatalf("empty store: ok=%v err=%v", ok, err)
	}
	if err := st.SetDashboardOperator("op", "$argon2id$hash1"); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.DashboardOperator()
	if !ok || err != nil {
		t.Fatalf("after set: ok=%v err=%v", ok, err)
	}
	if row.Username != "op" || row.PasswordHash != "$argon2id$hash1" {
		t.Fatalf("unexpected row: %+v", row)
	}
	time.Sleep(1100 * time.Millisecond) // RFC3339 has second resolution
	if err := st.SetDashboardOperator("op", "$argon2id$hash2"); err != nil {
		t.Fatal(err)
	}
	row, _, _ = st.DashboardOperator()
	if row.PasswordHash != "$argon2id$hash2" {
		t.Fatalf("reset did not update the hash: %+v", row)
	}
	if row.CreatedAt != "" && row.CreatedAt >= row.UpdatedAt {
		t.Fatalf("created_at must survive an update: %+v", row)
	}
	if err := st.DeleteDashboardOperator(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.DashboardOperator(); ok {
		t.Fatal("account still there after delete")
	}
}

// TestDashboardSessions: touch threshold, revoke one/all, prune of ended
// rows older than 24 h.
func TestDashboardSessions(t *testing.T) {
	st := testStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	if err := st.CreateDashboardSession("h1", "csrf1", 1, "10.0.0.1", rfc(t0), rfc(t0), rfc(t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.DashboardSessionByIDHash("h1")
	if !ok || err != nil {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if row.OperatorID != 1 || row.CSRF != "csrf1" || row.IP != "10.0.0.1" || row.RevokedAt != "" {
		t.Fatalf("unexpected row: %+v", row)
	}
	// The touch writes only when the stored last_seen_at is older than the
	// threshold (at-60s).
	if n, err := st.TouchDashboardSession("h1", rfc(t0.Add(30*time.Second)), rfc(t0.Add(-30*time.Second))); err != nil || n != 0 {
		t.Fatalf("touch below threshold: n=%d err=%v", n, err)
	}
	if n, err := st.TouchDashboardSession("h1", rfc(t0.Add(90*time.Second)), rfc(t0.Add(30*time.Second))); err != nil || n != 1 {
		t.Fatalf("touch above threshold: n=%d err=%v", n, err)
	}
	row, _, _ = st.DashboardSessionByIDHash("h1")
	if row.LastSeenAt != rfc(t0.Add(90*time.Second)) {
		t.Fatalf("last_seen_at: %q", row.LastSeenAt)
	}
	// Revoke one of two sessions, except the other.
	if err := st.CreateDashboardSession("h2", "csrf2", 1, "", rfc(t0), rfc(t0), rfc(t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if n, err := st.RevokeDashboardSessions(1, "h2"); err != nil || n != 1 {
		t.Fatalf("revoke except: n=%d err=%v", n, err)
	}
	if row, _, _ := st.DashboardSessionByIDHash("h2"); row.RevokedAt != "" {
		t.Fatalf("excepted session revoked: %+v", row)
	}
	if err := st.RevokeDashboardSession("h2"); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.DashboardSessionByIDHash("h2"); row.RevokedAt == "" {
		t.Fatal("h2 not revoked")
	}
	// Prune: ended rows older than 24 h go, recent ones and live ones stay.
	old := t0.Add(-25 * time.Hour)
	if err := st.CreateDashboardSession("h3", "c", 1, "", rfc(old), rfc(old), rfc(old.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE dashboard_sessions SET revoked_at=? WHERE id_hash='h3'`, rfc(old)); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDashboardSession("h4", "c", 1, "", rfc(t0), rfc(t0), rfc(old)); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneDashboardSessions(rfc(t0)); err != nil || n != 2 {
		t.Fatalf("prune: n=%d err=%v", n, err)
	}
	for _, h := range []string{"h3", "h4"} {
		if _, ok, _ := st.DashboardSessionByIDHash(h); ok {
			t.Fatalf("%s survived the prune", h)
		}
	}
	if _, ok, _ := st.DashboardSessionByIDHash("h2"); !ok {
		t.Fatal("recently revoked session was pruned")
	}
}

// TestDashboardSetupCodes: a mint invalidates the earlier unused codes, a
// code is consumable exactly once before its expiry, the hash is checked.
func TestDashboardSetupCodes(t *testing.T) {
	st := testStore(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	expires := rfc(t0.Add(24 * time.Hour))
	if err := st.InsertDashboardSetupCode("dsc_111111111111", "hash1", rfc(t0), expires); err != nil {
		t.Fatal(err)
	}
	// Minting the second code invalidates the first.
	if err := st.InsertDashboardSetupCode("dsc_222222222222", "hash2", rfc(t0), expires); err != nil {
		t.Fatal(err)
	}
	var usedAt string
	if err := st.db.QueryRow(`SELECT used_at FROM dashboard_setup_codes WHERE id='dsc_111111111111'`).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt == "" {
		t.Fatal("earlier code was not invalidated by the mint")
	}
	// Wrong hash: no consume.
	if ok, err := st.ConsumeDashboardSetupCode("dsc_222222222222", "wrong", rfc(t0)); ok || err != nil {
		t.Fatalf("wrong hash consumed: ok=%v err=%v", ok, err)
	}
	// Unknown id: no consume.
	if ok, err := st.ConsumeDashboardSetupCode("dsc_333333333333", "hash2", rfc(t0)); ok || err != nil {
		t.Fatalf("unknown id consumed: ok=%v err=%v", ok, err)
	}
	// Consume exactly once.
	if ok, err := st.ConsumeDashboardSetupCode("dsc_222222222222", "hash2", rfc(t0)); !ok || err != nil {
		t.Fatalf("first consume: ok=%v err=%v", ok, err)
	}
	if ok, err := st.ConsumeDashboardSetupCode("dsc_222222222222", "hash2", rfc(t0)); ok || err != nil {
		t.Fatalf("second consume: ok=%v err=%v", ok, err)
	}
	// Expiry: expires_at > at is required.
	if err := st.InsertDashboardSetupCode("dsc_444444444444", "hash4", rfc(t0), rfc(t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ConsumeDashboardSetupCode("dsc_444444444444", "hash4", rfc(t0.Add(2*time.Hour))); ok || err != nil {
		t.Fatalf("expired code consumed: ok=%v err=%v", ok, err)
	}
	// Prune: used and expired rows go.
	if n, err := st.PruneDashboardSetupCodes(rfc(t0.Add(2 * time.Hour))); err != nil || n != 3 {
		t.Fatalf("prune codes: n=%d err=%v", n, err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM dashboard_setup_codes`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("codes left: n=%d err=%v", n, err)
	}
}

// TestDashboardTokenRotation: the rotation revokes the old token and
// invalidates the old secret, at most one active token is named
// "dashboard", and the lookup fails closed after a revocation.
func TestDashboardTokenRotation(t *testing.T) {
	st := testStore(t)
	if _, err := st.DashboardToken(); !errors.Is(err, ErrDashboardToken) {
		t.Fatalf("empty store: err=%v, want ErrDashboardToken", err)
	}
	full1, err := st.RotateDashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(full1, "aip_") {
		t.Fatalf("token format: %q", full1[:12])
	}
	got, err := st.DashboardToken()
	if err != nil || got != full1 {
		t.Fatalf("DashboardToken: %q err=%v", got, err)
	}
	tok, ok := st.TokenByFull(full1)
	if !ok || tok.Name != DashboardTokenName || tok.Role != "operator" {
		t.Fatalf("token row: %+v ok=%v", tok, ok)
	}
	full2, err := st.RotateDashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	if full2 == full1 {
		t.Fatal("rotation returned the same secret")
	}
	if _, ok := st.TokenByFull(full1); ok {
		t.Fatal("old secret still valid after rotation")
	}
	active := 0
	for _, tk := range func() []Token { l, _ := st.ListTokens(); return l }() {
		if tk.Name == DashboardTokenName && tk.RevokedAt == "" {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("%d active dashboard tokens", active)
	}
	// Fail closed after a revocation: the dashboard must not act. The row
	// id of aip_<id>_<secret> is tok_<id>.
	if err := st.RevokeToken("tok_" + strings.Split(full2, "_")[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DashboardToken(); !errors.Is(err, ErrDashboardToken) {
		t.Fatalf("after revoke: err=%v, want ErrDashboardToken", err)
	}
}

// rfc formats a time like the store's now().
func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }
