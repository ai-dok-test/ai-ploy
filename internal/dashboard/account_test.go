package dashboard

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"aiploy/internal/store"
)

const testPassword = "correct horse battery staple" // 28 characters, valid

// newAccounts builds an Accounts on a fresh store with a fake clock: the
// returned pointer is the clock — advance it to travel in time.
func newAccounts(t *testing.T) (*Accounts, *store.Store, *time.Time) {
	t.Helper()
	a, st, clock, _ := newAccountsWithPath(t)
	return a, st, clock
}

// newAccountsWithPath is newAccounts with the path of the database file
// (a test that needs a second connection to it).
func newAccountsWithPath(t *testing.T) (*Accounts, *store.Store, *time.Time, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db.sqlite")
	st, err := store.Open(dbPath, filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	a := New(st)
	now := time.Now().UTC().Truncate(time.Second)
	a.SetClock(func() time.Time { return now })
	return a, st, &now, dbPath
}

// testHash is the argon2id hash of testPassword, computed once for the
// whole test binary (64 MiB per computation).
var (
	testHashOnce  sync.Once
	testHashValue string
)

func testHash(t *testing.T) string {
	t.Helper()
	testHashOnce.Do(func() {
		h, err := hashPassword(testPassword)
		if err != nil {
			t.Fatal(err)
		}
		testHashValue = h
	})
	return testHashValue
}

// seedAccount creates the account directly through the store (no setup
// code, no dashboard token rotation) for tests that only need a password
// to verify against.
func seedAccount(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.SetDashboardOperator("operator", testHash(t)); err != nil {
		t.Fatal(err)
	}
}

// TestPasswordHashRoundTrip: the PHC string parses, the parameters are
// read from the hash (a hash with deviating parameters still verifies),
// and a wrong password fails.
func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := hashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=2,p=1$") {
		t.Fatalf("PHC prefix: %q", hash[:32])
	}
	if !verifyPassword(hash, testPassword) {
		t.Fatal("correct password rejected")
	}
	if verifyPassword(hash, testPassword+"x") {
		t.Fatal("wrong password accepted")
	}
	if verifyPassword(hash, "") {
		t.Fatal("empty password accepted")
	}
	if verifyPassword("garbage", testPassword) {
		t.Fatal("malformed hash accepted")
	}
	if verifyPassword(hash[:len(hash)-4]+"AAAA", testPassword) {
		t.Fatal("tampered hash accepted")
	}
	// Parameters from the hash: a hash with other parameters (small and
	// fast on purpose) must verify — with the release parameters hardcoded
	// in the verifier it would compute a different key and fail.
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(testPassword), salt, 1, 8*1024, 1, 32)
	other := encodePHC(salt, key, 1, 8*1024, 1)
	if !verifyPassword(other, testPassword) {
		t.Fatal("hash with deviating parameters rejected (parameters not read from the hash)")
	}
	if verifyPassword(other, testPassword+"x") {
		t.Fatal("wrong password accepted for deviating parameters")
	}
}

// TestPasswordPolicy: 12–256 characters (runes).
func TestPasswordPolicy(t *testing.T) {
	cases := []struct {
		pw   string
		want bool
	}{
		{strings.Repeat("a", 11), false},
		{strings.Repeat("a", 12), true},
		{strings.Repeat("ä", 12), true}, // 12 runes, 24 bytes
		{strings.Repeat("a", 256), true},
		{strings.Repeat("a", 257), false},
		{"", false},
	}
	for _, c := range cases {
		if got := validPassword(c.pw); got != c.want {
			t.Errorf("validPassword(%d runes) = %v, want %v", len([]rune(c.pw)), got, c.want)
		}
	}
}

// TestUsernamePolicy: 3–64 characters from [A-Za-z0-9_.@-].
func TestUsernamePolicy(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"ab", false},
		{"abc", true},
		{"a_b.c-d@e", true},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 65), false},
		{"a b", false},
		{"a/b", false},
		{"äöü", false},
		{"", false},
	}
	for _, c := range cases {
		if got := validUsername(c.name); got != c.want {
			t.Errorf("validUsername(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestSetupCreatesAccountAndResets: the first setup creates the account
// and the dashboard token, a reset keeps the username, rotates the token
// and revokes every session. A reset with a different username is refused
// without burning the code.
func TestSetupCreatesAccountAndResets(t *testing.T) {
	a, _, _ := newAccounts(t)
	if ok, err := a.Exists(); ok || err != nil {
		t.Fatalf("Exists before setup: %v %v", ok, err)
	}
	code, expires, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "dsc_") || len(strings.Split(code, "_")[1]) != 12 || len(strings.Split(code, "_")[2]) != 48 {
		t.Fatalf("code format: %q", code)
	}
	if expires.IsZero() {
		t.Fatal("no expiry returned")
	}
	s1, err := a.Setup(code, "operator", testPassword, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := a.Exists(); !ok || err != nil {
		t.Fatalf("Exists after setup: %v %v", ok, err)
	}
	if s1.Username != "operator" || s1.ID == "" || s1.CSRF == "" || s1.IP != "10.0.0.1" {
		t.Fatalf("session: %+v", s1)
	}
	if _, err := a.DashboardToken(); err != nil {
		t.Fatalf("dashboard token after setup: %v", err)
	}
	tok1, err := a.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}

	// Reset: same username, new password — a fresh session, no old session,
	// no old token.
	code2, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "a different but valid passphrase"
	s2, err := a.Setup(code2, "operator", newPassword, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if s2.ID == s1.ID {
		t.Fatal("session id reused")
	}
	if _, err := a.Lookup(s1.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("old session survived the reset: %v", err)
	}
	if _, err := a.Lookup(s2.ID); err != nil {
		t.Fatalf("new session invalid: %v", err)
	}
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still valid after reset: %v", err)
	}
	tok2, err := a.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	if tok1 == tok2 {
		t.Fatal("dashboard token was not rotated by the reset")
	}

	// Reset with a different username: refused, and the code is not burned
	// (the username check reads before the consume).
	code3, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code3, "intruder", newPassword, ""); !errors.Is(err, ErrUsernamePolicy) {
		t.Fatalf("reset with a different username: %v", err)
	}
	if _, err := a.Setup(code3, "operator", newPassword, ""); err != nil {
		t.Fatalf("code burned by the refused reset: %v", err)
	}

	// Policy failures on Setup.
	code4, _, _ := a.MintSetupCode(0)
	if _, err := a.Setup(code4, "operator", "short", ""); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("short password: %v", err)
	}
	if _, err := a.Setup(code4, "x", newPassword, ""); !errors.Is(err, ErrUsernamePolicy) {
		t.Fatalf("short username: %v", err)
	}
	// The code above is still unused (policy checks run before the consume).
	if _, err := a.Setup(code4, "operator", newPassword, ""); err != nil {
		t.Fatalf("code burned by a refused policy check: %v", err)
	}
}

// TestSetupCodeSingleUse: a second setup with the same code fails.
func TestSetupCodeSingleUse(t *testing.T) {
	a, _, _ := newAccounts(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code, "operator", testPassword, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code, "operator", testPassword, ""); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("second setup with the same code: %v", err)
	}
}

// TestSetupCodeExpiry: a code past its TTL is invalid.
func TestSetupCodeExpiry(t *testing.T) {
	a, _, clock := newAccounts(t)
	code, _, err := a.MintSetupCode(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(2 * time.Hour)
	if _, err := a.Setup(code, "operator", testPassword, ""); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("expired code accepted: %v", err)
	}
}

// TestSetupCodeWrongSecret: a valid id with a wrong secret is invalid.
func TestSetupCodeWrongSecret(t *testing.T) {
	a, _, _ := newAccounts(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(code, "_", 3)
	forged := parts[0] + "_" + parts[1] + "_" + strings.Repeat("ab", 24)
	if forged == code {
		t.Fatal("forgery equals the original")
	}
	if _, err := a.Setup(forged, "operator", testPassword, ""); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("forged code accepted: %v", err)
	}
}

// TestSetupCodeInvalidatedByNewerMint: minting a code invalidates the
// earlier unused one.
func TestSetupCodeInvalidatedByNewerMint(t *testing.T) {
	a, _, _ := newAccounts(t)
	code1, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	code2, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code1, "operator", testPassword, ""); !errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("earlier code still valid: %v", err)
	}
	if _, err := a.Setup(code2, "operator", testPassword, ""); err != nil {
		t.Fatalf("newest code refused: %v", err)
	}
}

// TestSetupCodeConcurrentSingleWinner: two concurrent setups with one code
// let exactly one win (the consume changes exactly one row).
func TestSetupCodeConcurrentSingleWinner(t *testing.T) {
	a, _, _ := newAccounts(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	const n = 2
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = a.Setup(code, "operator", testPassword, "10.0.0.9")
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrSetupCodeInvalid):
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d setups won, want exactly 1 (errors: %v)", wins, errs)
	}
}

// TestLockout: five failures lock the username for 15 minutes — even the
// correct password is refused without a hash computation — and the lock
// lifts after the window.
func TestLockout(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	for i := 0; i < LockoutFailures; i++ {
		if _, err := a.Login("operator", "wrong password indeed", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("correct password while locked: %v", err)
	}
	if _, err := a.Login("operator", "wrong password indeed", ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("locked login: %v", err)
	}
	*clock = clock.Add(LockoutDuration)
	if _, err := a.Login("operator", testPassword, ""); err != nil {
		t.Fatalf("after the lock window: %v", err)
	}
	// A successful login resets the counters: the next failures start from
	// zero again and do not lock at once.
	for i := 0; i < LockoutFailures-1; i++ {
		if _, err := a.Login("operator", "wrong password indeed", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure after unlock: %v", err)
		}
	}
	if _, err := a.Login("operator", testPassword, ""); err != nil {
		t.Fatalf("counters were not reset by the successful login: %v", err)
	}
}

// TestUnknownUsername: an unknown username answers like a wrong password
// and runs a verification against the fixed dummy hash (same parameters —
// no timing oracle for the account name).
func TestUnknownUsername(t *testing.T) {
	a, st, _ := newAccounts(t)
	seedAccount(t, st)
	if _, err := a.Login("nobody", testPassword, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown username: %v", err)
	}
	// The dummy hash carries the release parameters and verifies like a
	// real hash (the verification-shaped path).
	tt, m, p, salt, key, ok := decodePHC(dummyHash)
	if !ok || m != argonMemory || tt != argonTime || p != argonThreads || len(salt) != argonSaltLen || len(key) != argonKeyLen {
		t.Fatalf("dummy hash parameters: ok=%v m=%d t=%d p=%d", ok, m, tt, p)
	}
	if !verifyPassword(dummyHash, "aiploy dashboard dummy verification password") {
		t.Fatal("dummy hash does not verify")
	}
	// The failures are counted for the ACCOUNT: five of them lock it (the
	// login above was already the first failure).
	for i := 0; i < LockoutFailures-1; i++ {
		if _, err := a.Login("nobody", testPassword, ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, err := a.Login("nobody", testPassword, ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("the account was not locked: %v", err)
	}
}

// TestGate: at most two slots; the third acquire fails after its timeout
// and succeeds after a release.
func TestGate(t *testing.T) {
	g := newGate(2)
	r1, ok := g.acquire(time.Second)
	if !ok {
		t.Fatal("first acquire failed")
	}
	r2, ok := g.acquire(time.Second)
	if !ok {
		t.Fatal("second acquire failed")
	}
	if r3, ok := g.acquire(20 * time.Millisecond); ok {
		r3()
		t.Fatal("third acquire succeeded above the limit")
	}
	r1()
	r3, ok := g.acquire(20 * time.Millisecond)
	if !ok {
		t.Fatal("no slot after a release")
	}
	r3()
	r2()
}

// TestLoginErrBusyWhenGateSaturated: a login whose verification cannot get
// a gate slot answers ErrBusy (never a bogus invalid-credentials).
func TestLoginErrBusyWhenGateSaturated(t *testing.T) {
	a, st, _ := newAccounts(t)
	seedAccount(t, st)
	old := gateTimeout
	gateTimeout = 20 * time.Millisecond
	t.Cleanup(func() { gateTimeout = old })
	r1, ok := hashGate.acquire(time.Second)
	if !ok {
		t.Fatal("acquire 1 failed")
	}
	r2, ok := hashGate.acquire(time.Second)
	if !ok {
		r1()
		t.Fatal("acquire 2 failed")
	}
	_, err := a.Login("operator", testPassword, "")
	r1()
	r2()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("login with a saturated gate: %v", err)
	}
}

// TestSet: the host-side account without a code — creates and updates,
// revokes every session and rotates the dashboard token.
func TestSet(t *testing.T) {
	a, _, _ := newAccounts(t)
	if err := a.Set("operator1", testPassword); err != nil {
		t.Fatal(err)
	}
	tok1, err := a.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.Login("operator1", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Set("operator1", testPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(s.ID); !errors.Is(err, ErrSession) {
		t.Fatalf("session survived the update: %v", err)
	}
	tok2, err := a.DashboardToken()
	if err != nil {
		t.Fatal(err)
	}
	if tok1 == tok2 {
		t.Fatal("dashboard token was not rotated")
	}
	// Root on the host may change the username.
	if err := a.Set("operator2", testPassword); err != nil {
		t.Fatal(err)
	}
	row, ok, err := a.st.DashboardOperator()
	if err != nil || !ok || row.Username != "operator2" {
		t.Fatalf("username change: %+v ok=%v err=%v", row, ok, err)
	}
	// Policy.
	if err := a.Set("operator2", "short"); !errors.Is(err, ErrPasswordPolicy) {
		t.Fatalf("short password: %v", err)
	}
	if err := a.Set("bad name!", testPassword); !errors.Is(err, ErrUsernamePolicy) {
		t.Fatalf("bad username: %v", err)
	}
}

// TestDashboardTokenFailsClosed: after the token is revoked the account
// service refuses to hand out a token (store.ErrDashboardToken).
func TestDashboardTokenFailsClosed(t *testing.T) {
	a, st, _ := newAccounts(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code, "operator", testPassword, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DashboardToken(); err != nil {
		t.Fatal(err)
	}
	tokens, err := st.ListTokens()
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range tokens {
		if tok.Name == store.DashboardTokenName {
			if err := st.RevokeToken(tok.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := a.DashboardToken(); !errors.Is(err, store.ErrDashboardToken) {
		t.Fatalf("after revocation: %v", err)
	}
}

// TestLoginNeverAuthenticatesOnTheDummyHash: the dummy hash (the fixed
// hash of a password that is in the repository) must never authenticate:
// the verification against it exists only to give the same-shaped answer
// for an unknown name. Neither the dummy password with a wrong name nor
// the correct password with a wrong name may create a session.
func TestLoginNeverAuthenticatesOnTheDummyHash(t *testing.T) {
	a, st, _ := newAccounts(t)
	seedAccount(t, st)
	before, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Login("intruder", "aiploy dashboard dummy verification password", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login with the dummy password: %v", err)
	}
	if _, err := a.Login("Operator", testPassword, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login with a wrong name and the correct password: %v", err)
	}
	after, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("a refused login created %d session(s)", after-before)
	}
	// The real credentials still work.
	s, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatalf("the real login failed: %v", err)
	}
	if s.ID == "" || s.Username != "operator" {
		t.Fatalf("session: %+v", s)
	}
}

// TestLockoutCountsEveryName: the lockout belongs to the account, not to
// a spelling of its name: failures with different names count together.
func TestLockoutCountsEveryName(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	for _, name := range []string{"admin", "Admin", "admin ", "ADMIN"} {
		if _, err := a.Login(name, "wrong password indeed", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("login with the name %q: %v", name, err)
		}
	}
	// The fifth failure (with the correct name this time) locks the
	// account — even the correct password is refused afterwards.
	if _, err := a.Login("operator", "wrong password indeed", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("the fifth failure: %v", err)
	}
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("the correct password while locked: %v", err)
	}
	// The lock lifts after 15 minutes.
	*clock = clock.Add(LockoutDuration)
	if _, err := a.Login("operator", testPassword, ""); err != nil {
		t.Fatalf("after the lock window: %v", err)
	}
}

// TestChangePasswordRespectsLockout: a stolen session must not be able to
// brute-force the old password without limit.
func TestChangePasswordRespectsLockout(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	s, err := a.Login("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "a new valid passphrase of the operator"
	for i := 0; i < LockoutFailures; i++ {
		if err := a.ChangePassword(s, "wrong old password", newPassword); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("wrong old password %d: %v", i, err)
		}
	}
	// The account is locked now: even the correct old password is refused.
	if err := a.ChangePassword(s, testPassword, newPassword); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("the correct old password while locked: %v", err)
	}
	// The lock lifts after 15 minutes.
	*clock = clock.Add(LockoutDuration)
	if err := a.ChangePassword(s, testPassword, newPassword); err != nil {
		t.Fatalf("after the lock window: %v", err)
	}
}

// TestSetupDoesNotBurnTheCodeWhenTheGateIsBusy: the argon2id gate is
// saturated — the setup fails with ErrBusy and the one-time code stays
// unused, so the operator can simply try again.
func TestSetupDoesNotBurnTheCodeWhenTheGateIsBusy(t *testing.T) {
	a, _, _ := newAccounts(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	old := gateTimeout
	gateTimeout = 20 * time.Millisecond
	t.Cleanup(func() { gateTimeout = old })
	r1, ok := hashGate.acquire(time.Second)
	if !ok {
		t.Fatal("acquire 1 failed")
	}
	r2, ok := hashGate.acquire(time.Second)
	if !ok {
		r1()
		t.Fatal("acquire 2 failed")
	}
	_, err = a.Setup(code, "operator", testPassword, "")
	r1()
	r2()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("setup with a saturated gate: %v", err)
	}
	// The code is still usable.
	if _, err := a.Setup(code, "operator", testPassword, ""); err != nil {
		t.Fatalf("the setup code was burnt by the busy gate: %v", err)
	}
}

// TestSetupWithFailingResetDoesNotBurnTheCode: the rotation of the
// dashboard token fails — the transaction of the reset rolls back, the
// setup code stays unused and the account is not written.
func TestSetupWithFailingResetDoesNotBurnTheCode(t *testing.T) {
	a, _, _, dbPath := newAccountsWithPath(t)
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	// A second connection breaks the rotation: without the credentials
	// table the transaction of the reset fails.
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP TABLE credentials`); err != nil {
		t.Fatal(err)
	}
	_, err = a.Setup(code, "operator", testPassword, "")
	if err == nil {
		t.Fatal("the setup succeeded although the rotation must fail")
	}
	if errors.Is(err, ErrSetupCodeInvalid) {
		t.Fatalf("the code was reported as invalid: %v", err)
	}
	// The code is still unused.
	parts := strings.SplitN(code, "_", 3)
	var usedAt string
	if err := db.QueryRow(`SELECT used_at FROM dashboard_setup_codes WHERE id=?`, parts[0]+"_"+parts[1]).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt != "" {
		t.Fatalf("the setup code was burnt by the failed reset: %q", usedAt)
	}
	// The account was not written.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM dashboard_operator`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("the account was written by the failed reset: %d row(s)", n)
	}
}

// TestCreateSessionRejectsStalePassword: the session of a login is
// inserted only while the operator row still carries the hash the login
// verified against — a reset between verify and insert writes nothing
// (the in-flight login must not survive the reset meant to defeat it).
func TestCreateSessionRejectsStalePassword(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	row, ok, err := st.DashboardOperator()
	if err != nil || !ok {
		t.Fatalf("account: ok=%v err=%v", ok, err)
	}
	now := *clock
	// The matching hash inserts exactly one session.
	s, err := a.createSession(row, "10.0.0.1", now, row.PasswordHash)
	if err != nil {
		t.Fatalf("matching hash: %v", err)
	}
	if _, _, err := st.DashboardSessionByIDHash(store.HashToken(s.ID)); err != nil {
		t.Fatalf("the session is missing: %v", err)
	}
	// A stale hash (the reset changed the stored hash after the
	// verification) writes nothing.
	before, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.createSession(row, "10.0.0.1", now, "stale-hash"); !errors.Is(err, errStalePassword) {
		t.Fatalf("stale hash: %v", err)
	}
	after, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("the stale insert wrote %d session(s)", after-before)
	}
}

// TestSetupClearsTheLockout: a successful setup-code reset clears the
// lockout of the account (the code comes from the host), so the operator
// logs in with the new password at once — not after the 15 minutes.
func TestSetupClearsTheLockout(t *testing.T) {
	a, st, _ := newAccounts(t)
	seedAccount(t, st)
	newPassword := "the passphrase set by the reset"
	for i := 0; i < LockoutFailures; i++ {
		if _, err := a.Login("operator", "wrong password indeed", ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("the account is not locked: %v", err)
	}
	code, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Setup(code, "operator", newPassword, ""); err != nil {
		t.Fatalf("setup while locked: %v", err)
	}
	s, err := a.Login("operator", newPassword, "")
	if err != nil {
		t.Fatalf("login immediately after the reset: %v", err)
	}
	if s.ID == "" || s.Username != "operator" {
		t.Fatalf("session: %+v", s)
	}
}

// TestLoginLosesAgainstAConcurrentReset: a login whose session insert
// races a reset answers ErrInvalidCredentials — the verified password is
// no longer the account's, and no session of the old password survives
// the reset.
func TestLoginLosesAgainstAConcurrentReset(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	row, ok, err := st.DashboardOperator()
	if err != nil || !ok {
		t.Fatalf("account: ok=%v err=%v", ok, err)
	}
	// The reset between the verification and the insert: the stored hash
	// no longer matches what the login verified.
	if err := st.ResetOperator("operator", "the-new-hash-of-the-reset"); err != nil {
		t.Fatal(err)
	}
	before, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	// The in-flight login: the insert with the hash it verified against
	// (row.PasswordHash) must write nothing.
	s, err := a.createSession(row, "10.0.0.1", *clock, row.PasswordHash)
	if !errors.Is(err, errStalePassword) {
		t.Fatalf("the in-flight login created a session: s=%+v err=%v", s, err)
	}
	after, err := st.CountDashboardSessions()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("the in-flight login wrote %d session(s)", after-before)
	}
}
