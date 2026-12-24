package dashboard

// The TOTP re-enrollment of the account page (spec 07 §7.2): the enroll
// action stores the candidate seed for the session and points to the page
// /account/totp — the page shows the seed as the secret, the otpauth:// URI
// and the QR code (like the enrollment of the first login).
//
// The seed stays on the server: it never travels through a URL or a cookie.

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// fixSecretRE reads the Base32 secret out of the enrollment page (the same
// shape the login enrollment shows).
var fixSecretRE = regexp.MustCompile(`<strong>([A-Z2-7]{16,})</strong>`)

// TestFixTOTPReenrollmentPageShowsTheCandidateSeed: the page needs a
// session, shows the candidate seed of that session and the seed is gone
// after the confirmation.
func TestFixTOTPReenrollmentPageShowsTheCandidateSeed(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()

	// Without a session the page is not reachable (the pipeline redirects
	// to the login): the seed belongs to a session.
	anon := newTestClient(t, env.base)
	if st, hdr, _ := anon.get("/account/totp", nil); st != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("the page without a session: %d %q", st, hdr.Get("Location"))
	}

	// The enroll action verifies the password, stores the candidate seed
	// and points to the page.
	st, hdr, _ := fixPostFrom(env, "/account", "/account/totp/enroll", url.Values{"totp_password": {testPassword}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/account/totp" {
		t.Fatalf("enroll: %d %q", st, hdr.Get("Location"))
	}
	enrollHeaders := hdr.Clone()

	// The page shows the seed as the secret, the otpauth:// URI and the QR
	// code, with the form that confirms it.
	st, pageHeaders, body := env.c.get("/account/totp", nil)
	if st != http.StatusOK {
		t.Fatalf("the enrollment page: %d %s", st, body)
	}
	m := fixSecretRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the page shows no secret:\n%s", body)
	}
	secret := m[1]
	for _, want := range []string{
		"otpauth://totp/aiploy:",
		`<svg class="totp-qr"`,
		`action="/account/totp/confirm"`,
		`name="_csrf"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the enrollment page misses %q", want)
		}
	}

	// The seed never travels through the redirect or a cookie (the flash
	// cookie of the enroll action carries no seed either).
	if strings.Contains(enrollHeaders.Get("Location"), secret) {
		t.Error("the seed is in the redirect target")
	}
	for _, sc := range enrollHeaders.Values("Set-Cookie") {
		if strings.Contains(sc, secret) {
			t.Errorf("the seed is in a cookie: %s", sc)
		}
	}
	for _, sc := range pageHeaders.Values("Set-Cookie") {
		if strings.Contains(sc, secret) {
			t.Errorf("the seed is in a cookie: %s", sc)
		}
	}
	// The body of the page carries the seed in the secret and in the
	// otpauth:// URI — nowhere else (no cookie, no URL).
	if !strings.Contains(body, "secret="+secret) {
		t.Error("the otpauth:// URI does not carry the seed")
	}

	// A wrong code does not consume the candidate: the operator can try
	// again.
	st, _, _ = fixPostFrom(env, "/account/totp", "/account/totp/confirm", url.Values{"code": {"000000"}})
	if st != http.StatusSeeOther {
		t.Fatalf("confirm with a wrong code: %d", st)
	}
	_, _, body = env.c.get("/account/totp", nil)
	if !strings.Contains(body, `action="/account/totp/confirm"`) {
		t.Errorf("the confirmation form is gone after a wrong code: %s", body)
	}

	// The confirm step proves the possession of the seed.
	code, ok := totpCode(secret, totpStepAt(*env.clock))
	if !ok {
		t.Fatal("the test code")
	}
	st, hdr, _ = fixPostFrom(env, "/account/totp", "/account/totp/confirm", url.Values{"code": {code}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/account" {
		t.Fatalf("confirm: %d %q", st, hdr.Get("Location"))
	}
	// After the confirmation the page shows no seed any more.
	_, _, body = env.c.get("/account/totp", nil)
	if strings.Contains(body, secret) {
		t.Error("the seed is shown after the confirmation")
	}
	if !strings.Contains(body, "kein neuer Schlüssel") {
		t.Errorf("the page does not say that no key is open: %s", body)
	}
}

// TestFixTOTPReenrollmentNeedsThePassword: the enroll action asks for the
// current password — a wrong one changes nothing.
func TestFixTOTPReenrollmentNeedsThePassword(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()

	st, hdr, _ := fixPostFrom(env, "/account", "/account/totp/enroll", url.Values{"totp_password": {"falsch"}})
	if st != http.StatusSeeOther {
		t.Fatalf("enroll with a wrong password: %d", st)
	}
	if hdr.Get("Location") != "/account" {
		t.Errorf("the redirect target of a refused enroll: %q", hdr.Get("Location"))
	}
	// No candidate seed was stored: the page shows no secret.
	_, _, body := env.c.get("/account/totp", nil)
	if fixSecretRE.MatchString(body) {
		t.Error("a refused enroll stored a candidate seed")
	}
}
