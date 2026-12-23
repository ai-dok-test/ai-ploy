package dashboard

import (
	"errors"
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (SHA-1, 8 digits); the 6-digit code is
// the low 6 digits of the truncated value.
func TestTOTPRFCVectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // ASCII "12345678901234567890"
	cases := []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, c := range cases {
		step := c.unix / 30
		got, ok := totpCode(secret, step)
		if !ok || got != c.code {
			t.Errorf("T=%d: got %q ok=%v, want %q", c.unix, got, ok, c.code)
		}
	}
}

func TestTOTPEnrollVerifyReplay(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.ActivateTOTP(secret, code); err != nil {
		t.Fatal(err)
	}
	// The same code again is a replay.
	if err := a.VerifyTOTP(code); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("replay: %v", err)
	}
	// The next step verifies.
	*clock = clock.Add(30 * time.Second)
	code2, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.VerifyTOTP(code2); err != nil {
		t.Fatalf("next step: %v", err)
	}
	// A wrong code is invalid (and counts for the lockout).
	if err := a.VerifyTOTP("000000"); !errors.Is(err, ErrTOTPInvalid) {
		if code2 == "000000" {
			t.Skip("coincidence")
		}
		t.Fatalf("wrong code: %v", err)
	}
	// The URI carries the secret and the parameters.
	uri := totpURI("operator", secret)
	for _, want := range []string{"otpauth://totp/aiploy:operator", "secret=" + secret, "issuer=aiploy", "digits=6", "period=30"} {
		if !contains(uri, want) {
			t.Errorf("URI lacks %q: %s", want, uri)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestLoginRequiresTOTPWhenEnrolled(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	secret, _ := newTOTPSecret()
	code, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.ActivateTOTP(secret, code); err != nil {
		t.Fatal(err)
	}
	// Password-only Login refuses once a seed is enrolled.
	if _, err := a.Login("operator", testPassword, ""); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("password-only login: %v", err)
	}
	// The two-step path works.
	row, err := a.VerifyCredentials("operator", testPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(30 * time.Second)
	code2, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.VerifyTOTP(code2); err != nil {
		t.Fatal(err)
	}
	if _, err := a.FinishLogin(row, "", row.PasswordHash); err != nil {
		t.Fatal(err)
	}
}

func TestSetupClearsTOTP(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	secret, _ := newTOTPSecret()
	code2, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.ActivateTOTP(secret, code2); err != nil {
		t.Fatal(err)
	}
	if enrolled, _ := a.TOTPEnrolled(); !enrolled {
		t.Fatal("seed not enrolled")
	}
	// Recovery: a setup code resets the password AND clears the seed.
	setupCode, _, err := a.MintSetupCode(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetupAccount(setupCode, "operator", "a brand new passphrase"); err != nil {
		t.Fatal(err)
	}
	if enrolled, _ := a.TOTPEnrolled(); enrolled {
		t.Fatal("seed survived the setup-code reset")
	}
}

func TestOperatorSetClearsTOTP(t *testing.T) {
	a, st, clock := newAccounts(t)
	seedAccount(t, st)
	secret, _ := newTOTPSecret()
	code, _ := totpCode(secret, totpStepAt(*clock))
	if err := a.ActivateTOTP(secret, code); err != nil {
		t.Fatal(err)
	}
	// `aiployd operator set` (host side, no setup code) clears the seed
	// too — the operator recovers without the authenticator.
	if err := a.Set("operator", "a brand new passphrase"); err != nil {
		t.Fatal(err)
	}
	if enrolled, _ := a.TOTPEnrolled(); enrolled {
		t.Fatal("seed survived `operator set`")
	}
}
