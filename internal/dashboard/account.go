// Package dashboard implements the operator account of the dashboard
// (phase D, spec 07 §2): one account, one-time setup codes from the host,
// argon2id password hashing behind a concurrency gate, account lockout and
// the session model (idle and absolute timeout, revocation).
//
// There is no HTTP here — the pages and their handlers come in Pass 4 and
// build on exactly these names. No method in this package logs passwords,
// hashes, session ids, CSRF tokens, setup codes or the dashboard token.
package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"aiploy/internal/store"
)

// Sentinels (checked with errors.Is by the HTTP layer of Pass 4).
var (
	ErrSetupCodeInvalid   = errors.New("setup code unknown, used or expired")
	ErrNoAccount          = errors.New("no dashboard account exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountLocked      = errors.New("account locked")
	ErrPasswordPolicy     = errors.New("password does not meet the policy")
	ErrUsernamePolicy     = errors.New("username does not meet the policy")
	ErrWrongPassword      = errors.New("wrong password")
	ErrSession            = errors.New("session unknown, expired or revoked")
	ErrBusy               = errors.New("too many concurrent verifications")
	// ErrConcurrentReset is returned by Setup when a reset of the account
	// ran between the reset this call made and the insert of its session
	// (an `operator set` in another process, a second setup with a newer
	// code). Nothing is broken: the caller repeats the setup with a fresh
	// code. The HTTP layer of Pass 4 answers 409 conflict.
	ErrConcurrentReset = errors.New("the account was reset in between; repeat the setup with a fresh code")
)

// operatorRowID is the id of the single dashboard account row; sessions
// reference it.
const operatorRowID = 1

// Password policy (spec 07 §2.1): 12–256 characters. The length counts
// runes, so the characters themselves stay unrestricted.
const (
	MinPasswordLen = 12
	MaxPasswordLen = 256
	// Username policy: 3–64 characters from [A-Za-z0-9_.@-], compared
	// case-sensitively.
	MinUsernameLen = 3
	MaxUsernameLen = 64
)

// argon2id parameters (spec 07 §2.1). They are part of every stored hash,
// so they can be raised later without invalidating the account.
const (
	argonKeyLen  = 32
	argonSaltLen = 16
	argonTime    = 2
	argonMemory  = 64 * 1024 // KiB (64 MiB)
	argonThreads = 1
)

// Session is a live dashboard session. ID is the raw session id: it exists
// in memory and in the cookie only — the database keeps its SHA-256.
type Session struct {
	ID, CSRF, Username, IP           string
	CreatedAt, LastSeenAt, ExpiresAt time.Time
}

// validPassword reports whether the password meets the policy.
func validPassword(pw string) bool {
	n := utf8.RuneCountInString(pw)
	return n >= MinPasswordLen && n <= MaxPasswordLen
}

// validUsername reports whether the username meets the policy.
func validUsername(name string) bool {
	if n := utf8.RuneCountInString(name); n < MinUsernameLen || n > MaxUsernameLen {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '@' || c == '-':
		default:
			return false
		}
	}
	return true
}

// hashPassword hashes a password as a PHC string with the parameters of
// this release: $argon2id$v=19$m=65536,t=2,p=1$<salt b64>$<key b64>
// (std base64 without padding). Never logged.
func hashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return encodePHC(salt, key, argonTime, argonMemory, argonThreads), nil
}

// encodePHC renders salt and key as a PHC string.
func encodePHC(salt, key []byte, t, m uint32, p uint8) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, m, t, p,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

// verifyPassword verifies a password against a stored PHC hash. The
// parameters are read from the hash itself, so they can be raised later
// without invalidating existing accounts. Any malformed hash fails closed.
func verifyPassword(hash, password string) bool {
	t, m, p, salt, want, ok := decodePHC(hash)
	if !ok {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// decodePHC parses an argon2id PHC string into its parameters and material.
func decodePHC(hash string) (t, m uint32, p uint8, salt, key []byte, ok bool) {
	parts := strings.Split(hash, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return 0, 0, 0, nil, nil, false
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return 0, 0, 0, nil, nil, false
	}
	v, err := strconv.Atoi(parts[2][2:])
	if err != nil || v != argon2.Version {
		return 0, 0, 0, nil, nil, false
	}
	for _, kv := range strings.Split(parts[3], ",") {
		k, val, found := strings.Cut(kv, "=")
		if !found {
			return 0, 0, 0, nil, nil, false
		}
		switch k {
		case "m":
			if m, err = parseUint32(val); err != nil {
				return 0, 0, 0, nil, nil, false
			}
		case "t":
			if t, err = parseUint32(val); err != nil {
				return 0, 0, 0, nil, nil, false
			}
		case "p":
			n, perr := parseUint32(val)
			if perr != nil || n > 255 {
				return 0, 0, 0, nil, nil, false
			}
			p = uint8(n)
		default:
			return 0, 0, 0, nil, nil, false
		}
	}
	if m == 0 || t == 0 || p == 0 {
		return 0, 0, 0, nil, nil, false
	}
	if salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil || len(salt) == 0 {
		return 0, 0, 0, nil, nil, false
	}
	if key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(key) < 16 {
		return 0, 0, 0, nil, nil, false
	}
	return t, m, p, salt, key, true
}

func parseUint32(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(n), nil
}

// hashGate bounds the concurrent argon2id computations to two. It is
// global on purpose: one process (daemon or CLI command) has one memory
// budget, and 64 MiB per verification must not add up to an out-of-memory
// kill under a burst of logins.
var hashGate = newGate(2)

// gateTimeout is how long a computation waits for a free slot before it
// fails with ErrBusy. A variable so tests can shorten it.
var gateTimeout = 2 * time.Second

// gate is a simple counting semaphore with a bounded wait.
type gate struct{ sem chan struct{} }

func newGate(n int) *gate { return &gate{sem: make(chan struct{}, n)} }

// acquire takes a slot, waiting at most timeout. It returns the release
// function; ok is false when no slot became free in time.
func (g *gate) acquire(timeout time.Duration) (release func(), ok bool) {
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, true
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, true
	case <-timer.C:
		return nil, false
	}
}

// hashPasswordGated hashes under the gate.
func hashPasswordGated(password string) (string, error) {
	release, ok := hashGate.acquire(gateTimeout)
	if !ok {
		return "", ErrBusy
	}
	defer release()
	return hashPassword(password)
}

// verifyPasswordGated verifies under the gate.
func verifyPasswordGated(hash, password string) (bool, error) {
	release, ok := hashGate.acquire(gateTimeout)
	if !ok {
		return false, ErrBusy
	}
	defer release()
	return verifyPassword(hash, password), nil
}

// dummyHash is a fixed argon2id PHC string with the standard parameters.
// A login for an unknown username verifies against it — the result of that
// verification is discarded and must never authenticate, the submitted
// name decides whether the account is addressed at all. The verification
// only gives the answer the same shape (and roughly the same time) as a
// wrong password: no timing oracle for the account name.
const dummyHash = "$argon2id$v=19$m=65536,t=2,p=1$v64rWBqZthEiQ4RFiV/M1g$dGeYaELojYpT3g9y66PGVLVfQ4MPFsh5hUq7iIBUFYs"

// Lockout (spec 07 §2.2): 5 failed logins within 15 minutes lock the
// account for 15 minutes. There is exactly one account, so the lockout
// belongs to the account and not to a spelling of its name: every failed
// login counts, whatever name and whatever source address was submitted —
// otherwise "admin", "Admin" and "admin " would each get their own set of
// attempts. In memory: it resets with the daemon, like the rate limits of
// the API.
const (
	LockoutFailures = 5
	LockoutWindow   = 15 * time.Minute
	LockoutDuration = 15 * time.Minute
)

// lockout is the in-memory lockout state of the account.
type lockout struct {
	mu    sync.Mutex
	fails []time.Time
	until time.Time
}

func newLockout() *lockout { return &lockout{} }

// locked reports whether the account is locked at now. No hash is computed
// while locked (checked before any verification).
func (l *lockout) locked(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.until.After(now)
}

// recordFailure counts one failed login. Failures outside the window do not
// count.
func (l *lockout) recordFailure(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-LockoutWindow)
	kept := l.fails[:0]
	for _, t := range l.fails {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	l.fails = append(kept, now)
	if len(l.fails) >= LockoutFailures {
		l.until = now.Add(LockoutDuration)
	}
}

// reset clears the counters (after a successful login).
func (l *lockout) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails = nil
	l.until = time.Time{}
}

// Accounts is the dashboard account service: the store, the clock (tests
// inject a fake) and the in-memory lockout counters.
type Accounts struct {
	st    *store.Store
	clock func() time.Time
	lock  *lockout
	// scope names the session population this instance owns: the
	// dashboard's own sessions or the sessions of the agent-UI gate
	// (docs/plan/agent-ui.md §6.3). A session of another scope is not
	// found by Lookup and is not ended by Logout/RevokeAll — even when
	// the cookie value is copied.
	scope string
}

// New builds an Accounts on a store. One instance per process (the daemon
// and each CLI command create their own; the lockout counters are not
// shared between processes). The instance owns the dashboard's session
// scope.
func New(st *store.Store) *Accounts {
	return NewScoped(st, store.SessionScopeDashboard)
}

// NewScoped builds an Accounts for a session scope. The gate of the
// agent-UI uses its own instance (scope "agentui"): the password and the
// TOTP seed come from the same store (the same operator account), but the
// lockout and the session population are separate — a brute-force attack
// against the gate never locks the dashboard account.
func NewScoped(st *store.Store, scope string) *Accounts {
	if scope == "" {
		scope = store.SessionScopeDashboard
	}
	return &Accounts{st: st, clock: time.Now, lock: newLockout(), scope: scope}
}

// Scope returns the session scope of this instance.
func (a *Accounts) Scope() string { return a.scope }

// SetClock replaces the clock (tests).
func (a *Accounts) SetClock(now func() time.Time) { a.clock = now }

// Exists reports whether an operator account exists (GET /health reports
// it; the installer prints a setup code only while it does not).
func (a *Accounts) Exists() (bool, error) {
	_, ok, err := a.st.DashboardOperator()
	return ok, err
}

// OperatorRow returns the operator account row (the name and the password
// hash). The gate of the agent-UI needs it to finish a sign-in: the
// session belongs to the account, and the hash it carries is the one the
// login verified against.
func (a *Accounts) OperatorRow() (store.DashboardOperatorRow, bool, error) {
	return a.st.DashboardOperator()
}

// DefaultSetupCodeTTL is the lifetime of a setup code (spec 07 §2.1).
const DefaultSetupCodeTTL = 24 * time.Hour

// MintSetupCode mints a one-time code dsc_<12hex>_<48hex> and returns it
// exactly once — the store keeps only its SHA-256. Minting invalidates
// every earlier unused code. ttl <= 0 means the default of 24 h.
func (a *Accounts) MintSetupCode(ttl time.Duration) (code string, expires time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultSetupCodeTTL
	}
	id := store.RandID("dsc_")
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", time.Time{}, err
	}
	code = id + "_" + hex.EncodeToString(secret)
	now := a.clock()
	expires = now.Add(ttl)
	if err := a.st.InsertDashboardSetupCode(id, store.HashToken(code), rfc3339(now), rfc3339(expires)); err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

// setupCodeID validates the format dsc_<12hex>_<48hex> and returns the id
// part (dsc_<12hex>), which is the primary key of the store row.
func setupCodeID(code string) (string, bool) {
	parts := strings.Split(code, "_")
	if len(parts) != 3 || parts[0] != "dsc" {
		return "", false
	}
	if len(parts[1]) != 12 || len(parts[2]) != 48 || !isHex(parts[1]) || !isHex(parts[2]) {
		return "", false
	}
	return parts[0] + "_" + parts[1], true
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// Setup consumes a one-time code and creates or resets the account
// (POST /setup of Pass 4). The reset also clears the TOTP seed (phase E,
// in the same transaction): the next login enrolls a fresh one — that is
// the recovery path when the authenticator is lost (the code comes from
// the host). The code is consumed atomically before the
// account is touched — exactly one row, so a second setup with the same
// code fails — and the whole reset (account, sessions, dashboard token)
// runs in ONE transaction: a failure changes nothing, not even the
// consumption of the code. A reset revokes every session and rotates the
// dashboard token, and always returns a fresh session.
func (a *Accounts) Setup(code, username, password, ip string) (Session, error) {
	now := a.clock()
	if !validUsername(username) {
		return Session{}, ErrUsernamePolicy
	}
	if !validPassword(password) {
		return Session{}, ErrPasswordPolicy
	}
	id, ok := setupCodeID(code)
	if !ok {
		return Session{}, ErrSetupCodeInvalid
	}
	// A reset keeps the username (design review): the check only reads.
	row, exists, err := a.st.DashboardOperator()
	if err != nil {
		return Session{}, err
	}
	if exists && row.Username != username {
		return Session{}, ErrUsernamePolicy
	}
	// The hash is computed BEFORE the code is consumed: a busy gate (the
	// argon2id concurrency limit) must not burn the one-time code — the
	// operator can simply try again.
	hash, err := hashPasswordGated(password)
	if err != nil {
		return Session{}, err
	}
	// One transaction: the code is consumed, the account is written, every
	// session is revoked and the dashboard token is rotated. A failure
	// rolls all of it back — the code stays usable and the old token
	// stays valid.
	if err := a.st.ResetOperatorWithSetupCode(id, store.HashToken(code), rfc3339(now), username, hash); err != nil {
		if errors.Is(err, store.ErrDashboardSetupCode) {
			return Session{}, ErrSetupCodeInvalid
		}
		return Session{}, err
	}
	// The setup code comes from the host: a successful reset clears the
	// lockout of the account, so the operator can log in with the new
	// password at once. (The CLI `operator set` runs in its own process
	// and cannot clear a running daemon's in-memory lock — recovery: a
	// setup-code session, wait out the 15 minutes, or restart.)
	a.lock.reset()
	row, exists, err = a.st.DashboardOperator()
	if err != nil {
		return Session{}, err
	}
	if !exists {
		return Session{}, ErrNoAccount
	}
	s, err := a.createSession(row, ip, now, hash)
	if err != nil {
		if errors.Is(err, errStalePassword) {
			// The reset this call made was superseded in between (another
			// reset wrote a different hash). Nothing is broken: the
			// caller repeats the setup with a fresh code.
			return Session{}, ErrConcurrentReset
		}
		return Session{}, err
	}
	return s, nil
}

// Set creates or updates the account without a code (root on the host:
// `aiployd operator set`, installer flags). Unlike Setup it may change the
// username; like Setup it revokes every session and rotates the dashboard
// token — in one transaction, so a failure changes nothing.
func (a *Accounts) Set(username, password string) error {
	if !validUsername(username) {
		return ErrUsernamePolicy
	}
	if !validPassword(password) {
		return ErrPasswordPolicy
	}
	hash, err := hashPasswordGated(password)
	if err != nil {
		return err
	}
	if err := a.st.ResetOperator(username, hash); err != nil {
		return err
	}
	// Phase E: like a setup-code reset, `operator set` clears the seed.
	return a.ClearTOTP()
}

// SetupAccount is Setup without issuing a session: it consumes the code,
// sets the password and clears the TOTP seed. The HTTP setup flow uses
// it and continues into TOTP enrollment (phase E); the session Setup
// would create is revoked again at once.
func (a *Accounts) SetupAccount(code, username, password string) error {
	sess, err := a.Setup(code, username, password, "")
	if err != nil {
		return err
	}
	_ = a.Logout(sess.ID)
	return nil
}

// VerifyCredentials verifies the password only; it creates NO session
// and does not reset the lockout (that happens in FinishLogin, after the
// TOTP step). The HTTP login uses it for the first of the two steps
// (phase E). Failures are counted for the ACCOUNT, whatever name and
// whatever source address was submitted; the ip is stored for
// information only.
func (a *Accounts) VerifyCredentials(username, password, ip string) (store.DashboardOperatorRow, error) {
	now := a.clock()
	// The lockout check comes first: no hash is computed while locked.
	if a.lock.locked(now) {
		return store.DashboardOperatorRow{}, ErrAccountLocked
	}
	row, exists, err := a.st.DashboardOperator()
	if err != nil {
		return store.DashboardOperatorRow{}, err
	}
	if !exists {
		return store.DashboardOperatorRow{}, ErrNoAccount
	}
	// The verification runs under the gate; an unknown username runs the
	// same-shaped verification against the fixed dummy hash, so that the
	// answer takes the same path as a wrong password.
	//
	// The result of the dummy verification must never authenticate: the
	// session belongs to the account row, and the submitted name decides
	// whether the account is addressed at all. (The first implementation
	// only compared the password and created a session for whoever knew
	// the dummy password — found by the oracle gate of Pass 1.) The name
	// comparison is constant time; a different length answers 0 at once,
	// which reveals nothing but the length of the account name.
	match := subtle.ConstantTimeCompare([]byte(row.Username), []byte(username)) == 1
	hash := dummyHash
	if match {
		hash = row.PasswordHash
	}
	ok, err := verifyPasswordGated(hash, password)
	if err != nil {
		return store.DashboardOperatorRow{}, err // ErrBusy
	}
	if !ok || !match {
		a.lock.recordFailure(now)
		return store.DashboardOperatorRow{}, ErrInvalidCredentials
	}
	return row, nil
}

// FinishLogin creates the session after the password (and, when enrolled,
// the TOTP code) has passed. expectedPasswordHash guards against a reset
// that ran in between: only a session of the verified hash is created.
func (a *Accounts) FinishLogin(row store.DashboardOperatorRow, ip, expectedPasswordHash string) (Session, error) {
	now := a.clock()
	if expectedPasswordHash == "" {
		expectedPasswordHash = row.PasswordHash
	}
	s, err := a.createSession(row, ip, now, expectedPasswordHash)
	if err != nil {
		if errors.Is(err, errStalePassword) {
			return Session{}, ErrInvalidCredentials
		}
		return Session{}, err
	}
	a.lock.reset()
	return s, nil
}

// Login verifies the credentials and always creates a new session (an id
// is never reused). Since phase E it refuses with ErrTOTPRequired when a
// TOTP seed is enrolled — the two-step HTTP login (VerifyCredentials,
// then VerifyTOTP / enrollment, then FinishLogin) is the supported path;
// Login stays for the not-yet-enrolled account and for tests.
func (a *Accounts) Login(username, password, ip string) (Session, error) {
	row, err := a.VerifyCredentials(username, password, ip)
	if err != nil {
		return Session{}, err
	}
	enrolled, err := a.TOTPEnrolled()
	if err != nil {
		return Session{}, err
	}
	if enrolled {
		return Session{}, ErrTOTPRequired
	}
	return a.FinishLogin(row, ip, row.PasswordHash)
}

// ChangePassword verifies the old password, sets the new one and ends
// every other session (the current one stays, spec 07 §2.2).
//
// The lockout applies here as well: a stolen session must not be able to
// brute-force the old password without limit. A wrong old password counts
// as a failed login, a successful change resets the counters.
func (a *Accounts) ChangePassword(s Session, oldPassword, newPassword string) error {
	now := a.clock()
	// The lockout comes first: no hash is computed while the account is
	// locked.
	if a.lock.locked(now) {
		return ErrAccountLocked
	}
	// The session must still be valid: an expired or revoked session
	// cannot change the password (Lookup fails closed).
	cur, err := a.Lookup(s.ID)
	if err != nil {
		return err
	}
	if !validPassword(newPassword) {
		return ErrPasswordPolicy
	}
	row, exists, err := a.st.DashboardOperator()
	if err != nil {
		return err
	}
	if !exists {
		return ErrNoAccount
	}
	ok, err := verifyPasswordGated(row.PasswordHash, oldPassword)
	if err != nil {
		return err
	}
	if !ok {
		a.lock.recordFailure(now)
		return ErrWrongPassword
	}
	hash, err := hashPasswordGated(newPassword)
	if err != nil {
		return err
	}
	// One transaction: the new hash and the end of the other sessions.
	if err := a.st.ChangeOperatorPassword(store.HashToken(cur.ID), hash); err != nil {
		return err
	}
	a.lock.reset()
	return nil
}

// Logout ends one session (of this instance's scope).
func (a *Accounts) Logout(id string) error {
	return a.st.RevokeDashboardSession(store.HashToken(id), a.scope)
}

// RevokeAll ends every session of the account — of this instance's scope
// only ("log out everywhere" on the dashboard does not end the sessions
// of the agent-UI gate and the other way round). The current session is
// ended as well: the caller decides whether it keeps working.
func (a *Accounts) RevokeAll() error {
	_, err := a.st.RevokeDashboardSessions(operatorRowID, "", a.scope)
	return err
}

// DashboardToken returns the active token the dashboard acts through
// (fails closed with store.ErrDashboardToken when it is missing or
// revoked — the HTTP layer answers the setup page in that state).
func (a *Accounts) DashboardToken() (string, error) {
	return a.st.DashboardToken()
}

// Prune deletes ended sessions and used/expired setup codes (older than
// 24 h for sessions). The daemon calls it with its daily sweep.
func (a *Accounts) Prune() error {
	now := rfc3339(a.clock())
	if _, err := a.st.PruneDashboardSessions(now); err != nil {
		return err
	}
	_, err := a.st.PruneDashboardSetupCodes(now)
	return err
}

// rfc3339 formats a time the way every store timestamp is written.
func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }
