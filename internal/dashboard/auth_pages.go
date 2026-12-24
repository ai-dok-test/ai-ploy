// The routes without a host in the path (phase D, spec 07 §2): setup and
// password reset with the one-time code, login and logout, the account page
// (change password, "überall abmelden"). Login/setup/reset always create a
// NEW session; the pre-session CSRF cookie is rotated on every form render
// and deleted after a success.
package dashboard

import (
	"errors"
	"html/template"
	"net/http"
	"time"

	"aiploy/internal/store"
)

// registerAuthPages wires the fixed routes. Called from NewServer.
func (s *Server) registerAuthPages() {
	s.mux.HandleFunc("GET /login", s.loginForm)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("GET /login/totp", s.totpForm)
	s.mux.HandleFunc("POST /login/totp", s.totpSubmit)
	s.mux.HandleFunc("GET /login/totp-setup", s.totpSetupForm)
	s.mux.HandleFunc("POST /login/totp-setup", s.totpSetupSubmit)
	s.mux.HandleFunc("GET /setup", s.setupForm)
	s.mux.HandleFunc("POST /setup", s.setupSubmit)
	s.mux.HandleFunc("POST /logout", s.logoutSubmit)
	s.Page("/account", "account.html", s.accountPage)
	s.Action("/account/password", s.accountPassword)
	s.Action("/account/logout-all", s.accountLogoutAll)
	s.Action("/account/totp/enroll", s.accountTOTPEnroll)
	s.Action("/account/totp/confirm", s.accountTOTPConfirm)
	// The re-enrollment page (the target of the enroll action): it shows the
	// candidate seed of the session as the secret, the otpauth:// URI and
	// the QR code.
	s.Page("/account/totp", "account-totp.html", s.accountTOTPPage)
}

// Messages of the login form: exactly ONE generic message — unknown name,
// wrong password and a locked account are indistinguishable (nothing can be
// enumerated, spec 07 §2.2).
const loginFailedMessage = "Anmeldung fehlgeschlagen."

// loginForm renders the login page and rotates the pre-session CSRF token.
func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := sessionFrom(r); ok {
		// Already signed in: to the projects of the local host.
		http.Redirect(w, r, "/hosts/local", http.StatusSeeOther)
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/login"), tok)
	s.renderStandalone(w, "login.html", http.StatusOK, authPageData{CSRF: tok, Flash: s.takeFlash(w, r), Theme: themeOf(r)})
}

// loginSubmit verifies the password (step 1 of phase E). It creates NO
// session: with an enrolled seed it hands over to /login/totp, without
// one to /login/totp-setup (enrollment). The per-IP limit runs BEFORE any
// password hash.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, timeNow()) {
		s.plainError(w, r, 429, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	row, err := s.accounts().VerifyCredentials(username, password, ip)
	switch {
	case err == nil:
		target, perr := s.startPending(w, row, ip)
		if perr != nil {
			s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
			return
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case errors.Is(err, ErrNoAccount):
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	case errors.Is(err, ErrInvalidCredentials), errors.Is(err, ErrAccountLocked), errors.Is(err, ErrBusy):
		s.audit("dashboard.login_failed", http.StatusUnauthorized, ip)
		s.retryLoginForm(w, r, loginFailedMessage)
	default:
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
	}
}

// startPending opens the server-side pending login (phase E) and sets its
// cookie. Without an enrolled seed it also mints the candidate seed the
// enrollment step will prove and persist.
func (s *Server) startPending(w http.ResponseWriter, row store.DashboardOperatorRow, ip string) (string, error) {
	enrolled, err := s.accounts().TOTPEnrolled()
	if err != nil {
		return "", err
	}
	id, err := putPending(pendingLogin{
		username:     row.Username,
		ip:           ip,
		enrolled:     enrolled,
		passwordHash: row.PasswordHash,
		expires:      time.Now().Add(pendingTTL),
	})
	if err != nil {
		return "", err
	}
	setPendingCookie(w, id)
	if enrolled {
		return "/login/totp", nil
	}
	seed, err := newTOTPSecret()
	if err != nil {
		return "", err
	}
	bindCandidateSeed(id, seed)
	return "/login/totp-setup", nil
}

func (s *Server) pendingRow(id string) (pendingLogin, store.DashboardOperatorRow, bool) {
	p, ok := getPending(id)
	if !ok {
		return pendingLogin{}, store.DashboardOperatorRow{}, false
	}
	row, exists, err := s.accounts().st.DashboardOperator()
	if err != nil || !exists {
		return pendingLogin{}, store.DashboardOperatorRow{}, false
	}
	return p, row, true
}

// pendingFor returns the pending login of the request. It answers false
// when there is none, when it expired or when it belongs to another source
// address: the pending state is bound to the address that verified the
// password (a cookie copied elsewhere must not complete the login).
func (s *Server) pendingFor(r *http.Request) (pendingLogin, store.DashboardOperatorRow, string, bool) {
	id := pendingFrom(r)
	p, row, ok := s.pendingRow(id)
	if !ok {
		return pendingLogin{}, store.DashboardOperatorRow{}, "", false
	}
	if ip, _ := sourceIP(r); ip != p.ip {
		dropPending(id)
		return pendingLogin{}, store.DashboardOperatorRow{}, "", false
	}
	return p, row, id, true
}

func (s *Server) totpForm(w http.ResponseWriter, r *http.Request) {
	p, _, _, ok := s.pendingFor(r)
	if !ok || !p.enrolled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/login/totp"), tok)
	s.renderStandalone(w, "login-totp.html", http.StatusOK, authPageData{CSRF: tok, Theme: themeOf(r)})
}

func (s *Server) retryTOTPForm(w http.ResponseWriter, r *http.Request, message string) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/login/totp"), tok)
	s.renderStandalone(w, "login-totp.html", http.StatusOK, authPageData{CSRF: tok, Message: message, Theme: themeOf(r)})
}

func (s *Server) totpSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, timeNow()) {
		s.plainError(w, r, 429, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	p, row, id, ok := s.pendingFor(r)
	if !ok || !p.enrolled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := s.accounts().VerifyTOTP(r.PostForm.Get("code")); err != nil {
		s.audit("dashboard.totp_failed", http.StatusUnauthorized, ip)
		if errors.Is(err, ErrAccountLocked) || errors.Is(err, ErrTOTPInvalid) || errors.Is(err, ErrTOTPNotEnrolled) {
			s.retryTOTPForm(w, r, loginFailedMessage)
			return
		}
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	sess, err := s.accounts().FinishLogin(row, p.ip, p.passwordHash)
	if err != nil {
		s.audit("dashboard.login_failed", http.StatusUnauthorized, ip)
		s.retryTOTPForm(w, r, loginFailedMessage)
		return
	}
	dropPending(id)
	s.audit("dashboard.login", http.StatusOK, ip)
	deletePreSessionCookies(w)
	deleteCookie(w, pendingCookie)
	setSessionCookie(w, sess.ID)
	http.Redirect(w, r, "/hosts/local", http.StatusSeeOther)
}

func (s *Server) totpSetupForm(w http.ResponseWriter, r *http.Request) {
	p, row, id, ok := s.pendingFor(r)
	if !ok || p.enrolled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	seed, ok := peekCandidate("pend:" + id)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/login/totp-setup"), tok)
	_ = row
	uri := totpURI(p.username, seed)
	qrSVG, qerr := totpQRSVG(uri)
	if qerr != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	s.renderStandalone(w, "login-totp-setup.html", http.StatusOK, authPageData{CSRF: tok, Theme: themeOf(r), TOTPSecret: seed, TOTPURI: uri, TOTPQR: qrSVG})
}

func (s *Server) totpSetupSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, timeNow()) {
		s.plainError(w, r, 429, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	p, row, id, ok := s.pendingFor(r)
	if !ok || p.enrolled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	seed, ok := peekCandidate("pend:" + id)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// The enrollment writes the seed ONLY when none exists yet: the gate
	// of the agent-UI shares this credential, and a second surface must
	// not overwrite the seed the operator has already scanned.
	written, aerr := s.accounts().ActivateTOTPIfUnenrolled(seed, r.PostForm.Get("code"))
	if aerr != nil {
		s.audit("dashboard.totp_failed", http.StatusUnauthorized, ip)
		if errors.Is(aerr, ErrAccountLocked) || errors.Is(aerr, ErrTOTPInvalid) {
			tok, terr := randomToken()
			if terr != nil {
				s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
			tok = setPreSessionCSRF(w, r, csrfCookieFor("/login/totp-setup"), tok)
			uri := totpURI(p.username, seed)
			qrSVG, qerr := totpQRSVG(uri)
			if qerr != nil {
				s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
			s.renderStandalone(w, "login-totp-setup.html", http.StatusOK, authPageData{CSRF: tok, Message: loginFailedMessage, Theme: themeOf(r), TOTPSecret: seed, TOTPURI: uri, TOTPQR: qrSVG})
			return
		}
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	if !written {
		// A seed was enrolled in the meantime (the gate of the agent-UI
		// shares the account): the operator signs in with the current seed.
		dropPending(id)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	sess, err := s.accounts().FinishLogin(row, p.ip, p.passwordHash)
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	dropPending(id)
	s.audit("dashboard.totp_enrolled", http.StatusOK, ip)
	s.audit("dashboard.login", http.StatusOK, ip)
	deletePreSessionCookies(w)
	deleteCookie(w, pendingCookie)
	setSessionCookie(w, sess.ID)
	http.Redirect(w, r, "/hosts/local", http.StatusSeeOther)
}

// accountPageData carries the TOTP state to account.html.
type accountPageData struct {
	TOTPEnrolled bool
}

func (s *Server) accountTOTPEnroll(cx *Context) (string, error) {
	password := cx.R.PostForm.Get("totp_password")
	ip, _ := sourceIP(cx.R)
	if _, err := cx.srv.accounts().VerifyCredentials(cx.Session.Username, password, ip); err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Das Passwort ist falsch.", "")
		}
		if errors.Is(err, ErrAccountLocked) {
			return "", cx.Fail(http.StatusTooManyRequests, "rate_limited", "Der Account ist kurz gesperrt.", "")
		}
		return "", err
	}
	seed, err := newTOTPSecret()
	if err != nil {
		return "", err
	}
	putCandidate("sess:"+cx.Session.ID, seed)
	cx.Flash("info", "Scannen Sie den QR-Code in Ihren Authenticator und bestätigen Sie dort den ersten Code.")
	return "/account/totp", nil
}

func (s *Server) accountTOTPConfirm(cx *Context) (string, error) {
	seed, ok := peekCandidate("sess:" + cx.Session.ID)
	if !ok {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Keine TOTP-Einrichtung offen — bitte zuerst einen neuen Schlüssel erzeugen.", "")
	}
	if err := cx.srv.accounts().ActivateTOTP(seed, cx.R.PostForm.Get("code")); err != nil {
		if errors.Is(err, ErrTOTPInvalid) || errors.Is(err, ErrAccountLocked) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Der Code ist ungültig.", "")
		}
		return "", err
	}
	dropCandidate("sess:" + cx.Session.ID)
	cx.srv.audit("dashboard.totp_enrolled", http.StatusOK, cx.Session.IP)
	cx.Flash("ok", "Zwei-Faktor-Authentifizierung ist aktiv.")
	return "/account", nil
}

// accountTOTPData is the model of account-totp.html: the candidate seed of
// the session (the secret, the otpauth:// URI and the QR code of it).
type accountTOTPData struct {
	// Pending is true while a candidate seed waits for its confirmation.
	Pending bool
	// TOTPSecret is the seed in base32 (never rendered anywhere else).
	TOTPSecret string
	// TOTPURI is the otpauth:// URI of the seed.
	TOTPURI string
	// TOTPQR is the QR code of the URI (server-rendered SVG).
	TOTPQR template.HTML
}

// accountTOTPPage renders the re-enrollment of the authenticator (GET
// /account/totp, session required): the candidate seed the enroll action
// stored for this session, as the secret, the otpauth:// URI and the QR
// code — like the enrollment of the first login (spec 07 §7.2: the seed is
// shown once, at the enrollment).
//
// The seed never travels through a URL or a cookie: it stays on the server
// (the confirm step needs it) and the page shows it. After the confirmation
// the candidate is dropped and the page shows no seed any more.
func (s *Server) accountTOTPPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	seed, ok := peekCandidate("sess:" + cx.Session.ID)
	if !ok {
		// No open enrollment: the page says so instead of showing an empty
		// form (the operator starts a new key on the account page).
		return accountTOTPData{}, nil
	}
	uri := totpURI(cx.Session.Username, seed)
	qrSVG, err := totpQRSVG(uri)
	if err != nil {
		return nil, err
	}
	return accountTOTPData{Pending: true, TOTPSecret: seed, TOTPURI: uri, TOTPQR: qrSVG}, nil
}

// retryLoginForm re-renders the login form with a rotated CSRF token.
func (s *Server) retryLoginForm(w http.ResponseWriter, r *http.Request, message string) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/login"), tok)
	s.renderStandalone(w, "login.html", http.StatusOK, authPageData{CSRF: tok, Message: message, Theme: themeOf(r)})
}

// setupForm renders the first-run form (no account) or the reset form
// (with an account: code + new password, the username is kept).
func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	exists, err := s.accounts().Exists()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/setup"), tok)
	data := authPageData{CSRF: tok, Flash: s.takeFlash(w, r), Reset: exists, Theme: themeOf(r)}
	if exists {
		// The reset keeps the username; the form shows it and submits it.
		if row, ok, err := s.accounts().st.DashboardOperator(); err == nil && ok {
			data.Username = row.Username
		}
	}
	s.renderStandalone(w, "setup.html", http.StatusOK, data)
}

// setupSubmit consumes the one-time code and creates or resets the account.
// Error mapping (spec 07 §2.1): code invalid → 401 in the form, policy →
// 400 in the form, busy → 429, concurrent reset → 409 "erneut versuchen".
func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, timeNow()) {
		s.plainError(w, r, 429, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	code := r.PostForm.Get("code")
	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	err := s.accounts().SetupAccount(code, username, password)
	switch {
	case err == nil:
		// Phase E: no session yet — the TOTP enrollment comes first.
		row, ok, rerr := s.accounts().st.DashboardOperator()
		if rerr != nil || !ok {
			s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
			return
		}
		target, perr := s.startPending(w, row, ip)
		if perr != nil {
			s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
			return
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case errors.Is(err, ErrSetupCodeInvalid):
		s.retrySetupForm(w, r, http.StatusUnauthorized, "Code ungültig, bereits benutzt oder abgelaufen.")
	case errors.Is(err, ErrUsernamePolicy):
		s.retrySetupForm(w, r, http.StatusBadRequest, "Der Benutzername muss 3–64 Zeichen aus A–Z, a–z, 0–9, _, ., @, - haben.")
	case errors.Is(err, ErrPasswordPolicy):
		s.retrySetupForm(w, r, http.StatusBadRequest, "Das Passwort muss 12–256 Zeichen lang sein.")
	case errors.Is(err, ErrBusy):
		s.plainError(w, r, 429, "Zu viele Versuche", "zu viele Versuche, kurz warten")
	case errors.Is(err, ErrConcurrentReset):
		s.retrySetupForm(w, r, http.StatusConflict, "Der Account wurde zwischenzeitlich geändert — bitte erneut versuchen.")
	default:
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
	}
}

// retrySetupForm re-renders the setup/reset form with a rotated CSRF token.
func (s *Server) retrySetupForm(w http.ResponseWriter, r *http.Request, status int, message string) {
	exists, err := s.accounts().Exists()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor("/setup"), tok)
	data := authPageData{CSRF: tok, Message: message, Reset: exists, Theme: themeOf(r)}
	if exists {
		if row, ok, err := s.accounts().st.DashboardOperator(); err == nil && ok {
			data.Username = row.Username
		}
	}
	s.renderStandalone(w, "setup.html", status, data)
}

// logoutSubmit ends the session and deletes both cookies.
func (s *Server) logoutSubmit(w http.ResponseWriter, r *http.Request) {
	if sess, ok := sessionFrom(r); ok {
		_ = s.accounts().Logout(sess.ID)
		// The pending one-time values die with the session.
		s.dropOneShots(sess.ID, sess.Username)
	}
	deleteCookie(w, sessionCookie)
	deletePreSessionCookies(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// accountPage is the account page (GET /account, session required).
func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	enrolled, err := s.accounts().TOTPEnrolled()
	if err != nil {
		return nil, err
	}
	return accountPageData{TOTPEnrolled: enrolled}, nil
}

// accountPassword changes the password (POST /account/password).
func (s *Server) accountPassword(cx *Context) (string, error) {
	oldPassword := cx.R.PostForm.Get("old_password")
	newPassword := cx.R.PostForm.Get("new_password")
	err := cx.srv.accounts().ChangePassword(cx.Session, oldPassword, newPassword)
	switch {
	case err == nil:
		cx.Flash("ok", "Passwort geändert.")
		return "/account", nil
	case errors.Is(err, ErrWrongPassword):
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Das alte Passwort ist falsch.", "")
	case errors.Is(err, ErrAccountLocked):
		return "", cx.Fail(http.StatusTooManyRequests, "rate_limited", "Der Account ist kurz gesperrt — bitte später erneut versuchen.", "")
	case errors.Is(err, ErrPasswordPolicy):
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Das neue Passwort muss 12–256 Zeichen lang sein.", "")
	case errors.Is(err, ErrBusy):
		return "", cx.Fail(http.StatusTooManyRequests, "rate_limited", "zu viele Versuche, kurz warten", "")
	case errors.Is(err, ErrSession):
		// The session ended under us (revoke-all elsewhere): clear cookies,
		// back to the login.
		deleteCookie(cx.W, sessionCookie)
		deleteCookie(cx.W, csrfCookie)
		return "/login", nil
	case errors.Is(err, ErrNoAccount):
		deleteCookie(cx.W, sessionCookie)
		deleteCookie(cx.W, csrfCookie)
		return "/setup", nil
	default:
		return "", err
	}
}

// accountLogoutAll ends every session (POST /account/logout-all), including
// the current one.
func (s *Server) accountLogoutAll(cx *Context) (string, error) {
	if err := cx.srv.accounts().RevokeAll(); err != nil {
		return "", err
	}
	deleteCookie(cx.W, sessionCookie)
	deleteCookie(cx.W, csrfCookie)
	// Every pending one-time value of this operator dies with the sessions.
	cx.srv.dropOneShots(cx.Session.ID, cx.Session.Username)
	cx.Flash("ok", "Überall abgemeldet.")
	return "/login", nil
}

// timeNow is the wall clock of the rate limiters (a variable so a test can
// keep the limiter deterministic).
var timeNow = func() time.Time { return time.Now() }
