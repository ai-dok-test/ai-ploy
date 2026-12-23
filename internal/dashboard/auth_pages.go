// The routes without a host in the path (phase D, spec 07 §2): setup and
// password reset with the one-time code, login and logout, the account page
// (change password, "überall abmelden"). Login/setup/reset always create a
// NEW session; the pre-session CSRF cookie is rotated on every form render
// and deleted after a success.
package dashboard

import (
	"errors"
	"net/http"
	"time"
)

// registerAuthPages wires the fixed routes. Called from NewServer.
func (s *Server) registerAuthPages() {
	s.mux.HandleFunc("GET /login", s.loginForm)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("GET /setup", s.setupForm)
	s.mux.HandleFunc("POST /setup", s.setupSubmit)
	s.mux.HandleFunc("POST /logout", s.logoutSubmit)
	s.Page("/account", "account.html", s.accountPage)
	s.Action("/account/password", s.accountPassword)
	s.Action("/account/logout-all", s.accountLogoutAll)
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
	setPreSessionCSRF(w, tok)
	s.renderStandalone(w, "login.html", http.StatusOK, authPageData{CSRF: tok, Flash: s.takeFlash(w, r), Theme: themeOf(r)})
}

// loginSubmit verifies the credentials. The per-IP limit (checked in the
// accounts service too) runs here BEFORE any password hash.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, timeNow()) {
		s.plainError(w, r, 429, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	sess, err := s.accounts().Login(username, password, ip)
	switch {
	case err == nil:
		s.audit("dashboard.login", http.StatusOK, ip)
		deleteCookie(w, csrfCookie) // the pre-session token is consumed
		setSessionCookie(w, sess.ID)
		http.Redirect(w, r, "/hosts/local", http.StatusSeeOther)
	case errors.Is(err, ErrNoAccount):
		// No account exists: to the setup form (public knowledge anyway).
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	case errors.Is(err, ErrInvalidCredentials), errors.Is(err, ErrAccountLocked), errors.Is(err, ErrBusy):
		// One generic message for unknown, wrong, locked and busy — the
		// status stays 200, nothing is enumerable.
		s.audit("dashboard.login_failed", http.StatusUnauthorized, ip)
		s.retryLoginForm(w, r, loginFailedMessage)
	default:
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
	}
}

// retryLoginForm re-renders the login form with a rotated CSRF token.
func (s *Server) retryLoginForm(w http.ResponseWriter, r *http.Request, message string) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	setPreSessionCSRF(w, tok)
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
	setPreSessionCSRF(w, tok)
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
	sess, err := s.accounts().Setup(code, username, password, ip)
	switch {
	case err == nil:
		setSessionCookie(w, sess.ID)
		deleteCookie(w, csrfCookie)
		http.Redirect(w, r, "/hosts/local", http.StatusSeeOther)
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
	setPreSessionCSRF(w, tok)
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
	deleteCookie(w, csrfCookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// accountPage is the account page (GET /account, session required).
func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return nil, nil // the layout renders username and both forms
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
