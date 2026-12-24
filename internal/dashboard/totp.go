// TOTP second factor of the dashboard sign-in (phase E, RFC 6238):
// HMAC-SHA1, 6 digits, 30 s period, +/-1 step tolerance. The seed is
// stored encrypted at rest through the store's credential helpers (no
// new key management) together with the last accepted step, so a code
// cannot be replayed. The seed is displayed exactly once, as base32 text
// and as an otpauth:// URI — no QR code, no dependency. It never appears
// in a log or an audit row.
//
// Enrollment keeps a *candidate* seed server-side (in memory, keyed by
// the pending login or the session) until the operator proves possession
// with a valid code; only then is the seed persisted. A setup-code reset
// clears the seed: that is the recovery path when the authenticator is
// lost.
package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"sync"
	"time"

	"aiploy/internal/store"
)

// Sentinels for the TOTP step (checked with errors.Is by the HTTP layer).
var (
	ErrTOTPRequired    = errors.New("a TOTP code is required")
	ErrTOTPInvalid     = errors.New("invalid TOTP code")
	ErrTOTPNotEnrolled = errors.New("no TOTP seed is enrolled")
)

const (
	totpPeriod    = 30 * time.Second
	totpDigits    = 6
	totpSeedBytes = 20
	totpTolerance = 1 // steps before/after the current one
	pendingTTL    = 5 * time.Minute
	pendingCookie = "__Host-aiploy_pending"
)

// totpRecord is what is stored (encrypted) for the operator.
type totpRecord struct {
	Secret   string `json:"secret"`    // base32, no padding
	LastStep int64  `json:"last_step"` // highest accepted step (replay guard)
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a fresh seed in base32 (no padding).
func newTOTPSecret() (string, error) {
	b := make([]byte, totpSeedBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

// NewTOTPSecret returns a fresh seed in base32 (no padding). It is the
// exported form of newTOTPSecret: the gate of the agent-UI runs its own
// enrollment (with its own candidate store) and needs a seed of the same
// shape.
func NewTOTPSecret() (string, error) { return newTOTPSecret() }

// TOTPURI returns the otpauth:// URI of a seed for an authenticator app.
// It is the exported form of totpURI.
func TOTPURI(username, secretB32 string) string { return totpURI(username, secretB32) }

// TOTPSetupSVG renders an otpauth:// URI as an SVG QR code. It is the
// exported form of totpQRSVG.
func TOTPSetupSVG(uri string) (template.HTML, error) { return totpQRSVG(uri) }

// totpURI builds the otpauth:// URI for authenticator apps (Bitwarden,
// KeePassXC, Vaultwarden and any RFC 6238 app import it from the text).
func totpURI(username, secretB32 string) string {
	return fmt.Sprintf("otpauth://totp/aiploy:%s?secret=%s&issuer=aiploy&algorithm=SHA1&digits=%d&period=%d",
		username, secretB32, totpDigits, int(totpPeriod/time.Second))
}

// totpCode computes the 6-digit code of one step for a base32 secret.
func totpCode(secretB32 string, step int64) (string, bool) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secretB32)))
	if err != nil || len(key) == 0 {
		return "", false
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | (uint32(sum[off+1])&0xff)<<16 |
		(uint32(sum[off+2])&0xff)<<8 | (uint32(sum[off+3]) & 0xff)
	return fmt.Sprintf("%06d", v%1000000), true
}

// totpStepAt is the step of a moment.
func totpStepAt(t time.Time) int64 { return t.Unix() / int64(totpPeriod/time.Second) }

// matchTOTPStep reports whether code is valid for step within tolerance
// and > afterStep (replay guard), returning the matched step.
func matchTOTPStep(secretB32, code string, now time.Time, afterStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	cur := totpStepAt(now)
	for s := cur - totpTolerance; s <= cur+totpTolerance; s++ {
		if s <= afterStep {
			continue
		}
		want, ok := totpCode(secretB32, s)
		if ok && subtle.ConstantTimeCompare([]byte(code), []byte(want)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// normalizeTOTPCode accepts the common "123 456" / "123-456" typing.
func normalizeTOTPCode(code string) string {
	code = strings.TrimSpace(code)
	code = strings.NewReplacer(" ", "", "-", "").Replace(code)
	return code
}

func (a *Accounts) loadTOTP() (totpRecord, bool, error) {
	v, ok, err := a.st.Credential(store.CredentialScopePlatform, store.CredentialKindDashboardTOTP, "operator")
	if err != nil || !ok {
		return totpRecord{}, ok, err
	}
	var rec totpRecord
	if err := json.Unmarshal([]byte(v), &rec); err != nil || rec.Secret == "" {
		return totpRecord{}, false, nil // corrupt row: treat as not enrolled (fail closed at login: enrollment required)
	}
	return rec, true, nil
}

func (a *Accounts) saveTOTP(rec totpRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return a.st.SetCredential(store.CredentialScopePlatform, store.CredentialKindDashboardTOTP, "operator", string(b))
}

// ClearTOTP removes the enrolled seed (setup-code reset / operator set).
func (a *Accounts) ClearTOTP() error {
	return a.st.DeleteCredential(store.CredentialScopePlatform, store.CredentialKindDashboardTOTP, "operator")
}

// TOTPEnrolled reports whether a seed is persisted.
func (a *Accounts) TOTPEnrolled() (bool, error) {
	_, ok, err := a.loadTOTP()
	return ok, err
}

// totpMu serializes verify-and-update of the replay guard.
var totpMu sync.Mutex

// VerifyTOTP checks a code against the enrolled seed. On success the
// last accepted step is persisted (replay guard). A failure records a
// lockout failure and returns ErrTOTPInvalid.
func (a *Accounts) VerifyTOTP(code string) error {
	now := a.clock()
	if a.lock.locked(now) {
		return ErrAccountLocked
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	rec, ok, err := a.loadTOTP()
	if err != nil {
		return err
	}
	if !ok {
		return ErrTOTPNotEnrolled
	}
	step, valid := matchTOTPStep(rec.Secret, normalizeTOTPCode(code), now, rec.LastStep)
	if !valid {
		a.lock.recordFailure(now)
		return ErrTOTPInvalid
	}
	rec.LastStep = step
	if err := a.saveTOTP(rec); err != nil {
		return err
	}
	return nil
}

// ActivateTOTP proves possession of a candidate seed and persists it.
func (a *Accounts) ActivateTOTP(secretB32, code string) error {
	now := a.clock()
	if a.lock.locked(now) {
		return ErrAccountLocked
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	step, valid := matchTOTPStep(secretB32, normalizeTOTPCode(code), now, -1)
	if !valid {
		a.lock.recordFailure(now)
		return ErrTOTPInvalid
	}
	return a.saveTOTP(totpRecord{Secret: secretB32, LastStep: step})
}

// ActivateTOTPIfUnenrolled proves possession of a candidate seed and
// persists it ONLY when no seed is enrolled yet. It reports false when a
// seed exists (the enrollment of another surface won the race).
//
// The dashboard and the gate of the agent-UI share ONE seed (one
// credential row). Without the conditional write, a sign-in that opened
// the enrollment page before the other surface enrolled a seed would
// overwrite it — and the authenticator of the operator would stop
// working. The explicit "replace the authenticator" of the account page
// keeps the unconditional ActivateTOTP.
func (a *Accounts) ActivateTOTPIfUnenrolled(secretB32, code string) (bool, error) {
	now := a.clock()
	if a.lock.locked(now) {
		return false, ErrAccountLocked
	}
	totpMu.Lock()
	defer totpMu.Unlock()
	step, valid := matchTOTPStep(secretB32, normalizeTOTPCode(code), now, -1)
	if !valid {
		a.lock.recordFailure(now)
		return false, ErrTOTPInvalid
	}
	rec := totpRecord{Secret: secretB32, LastStep: step}
	b, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	written, err := a.st.SetCredentialIfAbsent(store.CredentialScopePlatform, store.CredentialKindDashboardTOTP, "operator", string(b))
	if err != nil {
		return false, err
	}
	return written, nil
}

// Candidate seeds kept in memory until activation (never persisted, never
// logged). Keys are pending-login ids or "sess:<session id>".
var (
	candidateMu sync.Mutex
	candidates  = map[string]string{}
)

func putCandidate(key, secretB32 string) {
	candidateMu.Lock()
	defer candidateMu.Unlock()
	candidates[key] = secretB32
}

func takeCandidate(key string) (string, bool) {
	candidateMu.Lock()
	defer candidateMu.Unlock()
	v, ok := candidates[key]
	if ok {
		delete(candidates, key)
	}
	return v, ok
}

func peekCandidate(key string) (string, bool) {
	candidateMu.Lock()
	defer candidateMu.Unlock()
	v, ok := candidates[key]
	return v, ok
}

// bindCandidateSeed records the candidate seed of a pending login and
// stamps its key into the pending entry.
func bindCandidateSeed(pendingID, seed string) {
	key := "pend:" + pendingID
	putCandidate(key, seed)
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if p, ok := pending[pendingID]; ok {
		p.candidateKey = key
		pending[pendingID] = p
	}
}

func dropCandidate(key string) {
	candidateMu.Lock()
	defer candidateMu.Unlock()
	delete(candidates, key)
}

// --- pending login state (server-side, in memory) ---

type pendingLogin struct {
	username     string
	ip           string
	enrolled     bool
	candidateKey string // Accounts candidate key, "" when enrolled
	expires      time.Time
	passwordHash string // verified hash the finish must match (stale-reset guard)
}

var (
	pendingMu sync.Mutex
	pending   = map[string]pendingLogin{}
)

func putPending(p pendingLogin) (string, error) {
	id, err := randomToken()
	if err != nil {
		return "", err
	}
	pendingMu.Lock()
	// Opportunistic sweep so abandoned pendings do not accumulate.
	now := time.Now()
	var stale []string
	for k, v := range pending {
		if now.After(v.expires) {
			delete(pending, k)
			if v.candidateKey != "" {
				stale = append(stale, v.candidateKey)
			}
		}
	}
	pending[id] = p
	pendingMu.Unlock()
	// The candidate seeds die outside the lock.
	for _, key := range stale {
		dropCandidate(key)
	}
	return id, nil
}

// reloadPendingRow re-reads the operator row a pending login belongs to.
func (a *Accounts) reloadPendingRow() (store.DashboardOperatorRow, bool, error) {
	row, ok, err := a.st.DashboardOperator()
	return row, ok, err
}

func getPending(id string) (pendingLogin, bool) {
	if id == "" {
		return pendingLogin{}, false
	}
	pendingMu.Lock()
	defer pendingMu.Unlock()
	p, ok := pending[id]
	if !ok {
		return pendingLogin{}, false
	}
	if time.Now().After(p.expires) {
		delete(pending, id)
		return pendingLogin{}, false
	}
	return p, true
}

func dropPending(id string) {
	pendingMu.Lock()
	p, ok := pending[id]
	if ok {
		delete(pending, id)
	}
	pendingMu.Unlock()
	if ok && p.candidateKey != "" {
		dropCandidate(p.candidateKey)
	}
}
