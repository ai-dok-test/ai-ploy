// The sign-in of the gate (docs/plan/agent-ui.md §6.3): the password, the
// TOTP code and the enrollment of the authenticator. The flow is the one
// of the dashboard (phase E), but with its own cookies, its own pending
// state and its own lockout instance.
package agentui

import (
	"errors"
	"net/http"
	"time"

	"aiploy/internal/dashboard"
	"aiploy/internal/store"
)

// expiredHint is the message of a form that was too old: the CSRF token
// of the form no longer matches the cookie (the page was loaded before a
// reset of the account or before a restart of the gate). The form is
// rendered anew — the operator only has to try again.
func expiredHint(r *http.Request) string {
	if r.URL.Query().Get("expired") == "1" {
		return "Die Anmeldung ist abgelaufen — bitte erneut versuchen."
	}
	return ""
}

// loginFailedMessage is the one generic message of a refused sign-in:
// an unknown name, a wrong password and a locked account are
// indistinguishable (nothing can be enumerated).
const loginFailedMessage = "Anmeldung fehlgeschlagen."

// retryLoginForm re-renders the sign-in form with a rotated CSRF token.
func (s *Server) retryLoginForm(w http.ResponseWriter, r *http.Request, message string) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLogin), tok)
	s.render(w, r, "login.html", http.StatusUnauthorized, pageData{CSRF: tok, Message: message})
}

// loginForm renders the sign-in form and rotates the pre-session CSRF
// token.
func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLogin), tok)
	s.render(w, r, "login.html", http.StatusOK, pageData{CSRF: tok, Message: expiredHint(r)})
}

// loginSubmit verifies the password (step 1). It creates NO session: with
// an enrolled seed it hands over to the TOTP step, without one to the
// enrollment. The per-IP limit runs BEFORE any password hash.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, time.Now()) {
		s.plainError(w, r, http.StatusTooManyRequests, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	row, err := s.accounts().VerifyCredentials(username, password, ip)
	switch {
	case err == nil:
		target, perr := s.startPending(w, row, ip)
		if perr != nil {
			s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
			return
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	case errors.Is(err, dashboard.ErrNoAccount):
		// No operator account exists yet: the setup code comes from the
		// host (aiployd operator setup-code). The gate never sets up an
		// account itself — it points to the dashboard.
		s.plainError(w, r, http.StatusServiceUnavailable, "Kein Konto vorhanden",
			"Es ist noch kein Operator-Konto eingerichtet. Bitte richten Sie das Dashboard auf dem Host ein (aiployd operator setup-code).")
	case errors.Is(err, dashboard.ErrInvalidCredentials), errors.Is(err, dashboard.ErrAccountLocked):
		s.audit("agent_ui.login_failed", http.StatusUnauthorized, ip)
		s.retryLoginForm(w, r, loginFailedMessage)
	case errors.Is(err, dashboard.ErrBusy):
		// The argon2id concurrency gate is momentarily saturated — that is
		// not a wrong password.
		s.plainError(w, r, http.StatusServiceUnavailable, "Bitte warten", "Zu viele Anmeldungen gleichzeitig — bitte erneut versuchen.")
	default:
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
	}
}

// startPending opens the server-side pending login and sets its cookie.
// Without an enrolled seed it also mints the candidate seed the
// enrollment step will prove and persist.
func (s *Server) startPending(w http.ResponseWriter, row store.DashboardOperatorRow, ip string) (string, error) {
	enrolled, err := s.accounts().TOTPEnrolled()
	if err != nil {
		return "", err
	}
	p := pendingLogin{
		username:     row.Username,
		ip:           ip,
		enrolled:     enrolled,
		passwordHash: row.PasswordHash,
		expires:      time.Now().Add(pendingTTL),
	}
	// The id of the pending login is the key of the candidate seed: two
	// open sign-ins of the same account never share a seed.
	id, err := randomToken()
	if err != nil {
		return "", err
	}
	if !enrolled {
		seed, serr := newCandidateSeed()
		if serr != nil {
			return "", serr
		}
		p.candidateKey = "pend:" + id
		s.cands.put(p.candidateKey, seed)
	}
	// The seeds of abandoned logins are dropped with them.
	for _, key := range s.pending.putWithID(id, p) {
		s.cands.drop(key)
	}
	setPendingCookie(w, id)
	if enrolled {
		return PathLoginTOTP, nil
	}
	return PathLoginTOTPSe, nil
}

// pendingFor returns the pending login of the request. It answers false
// when there is none, when it expired or when it belongs to another
// source address: the pending state is bound to the address that verified
// the password (a cookie copied elsewhere must not complete the sign-in).
func (s *Server) pendingFor(r *http.Request) (pendingLogin, bool) {
	p, ok, stale := s.pending.get(pendingFrom(r))
	if stale != "" {
		s.cands.drop(stale)
	}
	if !ok {
		return pendingLogin{}, false
	}
	if ip, _ := sourceIP(r); ip != p.ip {
		s.dropPending(pendingFrom(r))
		return pendingLogin{}, false
	}
	return p, true
}

// dropPending removes the pending login and its candidate seed.
func (s *Server) dropPending(id string) {
	if p, ok, stale := s.pending.get(id); ok && p.candidateKey != "" {
		s.cands.drop(p.candidateKey)
	} else if stale != "" {
		s.cands.drop(stale)
	}
	s.pending.drop(id)
}

// totpForm renders the TOTP form.
func (s *Server) totpForm(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pendingFor(r)
	if !ok || !p.enrolled {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLoginTOTP), tok)
	s.render(w, r, "login-totp.html", http.StatusOK, pageData{CSRF: tok, Message: expiredHint(r)})
}

// retryTOTPForm re-renders the TOTP form with a rotated CSRF token.
func (s *Server) retryTOTPForm(w http.ResponseWriter, r *http.Request, message string) {
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLoginTOTP), tok)
	s.render(w, r, "login-totp.html", http.StatusUnauthorized, pageData{CSRF: tok, Message: message})
}

// totpSubmit verifies the TOTP code and creates the session.
func (s *Server) totpSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, time.Now()) {
		s.plainError(w, r, http.StatusTooManyRequests, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	p, ok := s.pendingFor(r)
	if !ok || !p.enrolled {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	if err := s.accounts().VerifyTOTP(r.PostForm.Get("code")); err != nil {
		s.audit("agent_ui.totp_failed", http.StatusUnauthorized, ip)
		if errors.Is(err, dashboard.ErrAccountLocked) || errors.Is(err, dashboard.ErrTOTPInvalid) || errors.Is(err, dashboard.ErrTOTPNotEnrolled) {
			s.retryTOTPForm(w, r, loginFailedMessage)
			return
		}
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	row, exists, err := s.accounts().OperatorRow()
	if err != nil || !exists {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	sess, err := s.accounts().FinishLogin(row, p.ip, p.passwordHash)
	if err != nil {
		s.audit("agent_ui.login_failed", http.StatusUnauthorized, ip)
		s.retryTOTPForm(w, r, loginFailedMessage)
		return
	}
	s.dropPending(pendingFrom(r))
	s.audit("agent_ui.login", http.StatusOK, ip)
	deletePreSessionCookies(w)
	setSessionCookie(w, sess.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// totpSetupForm renders the enrollment: the seed, the otpauth URI and the
// QR code.
func (s *Server) totpSetupForm(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pendingFor(r)
	if !ok || p.enrolled {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	seed, ok := s.cands.peek(p.candidateKey)
	if !ok {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	tok, err := randomToken()
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLoginTOTPSe), tok)
	uri := dashboard.TOTPURI(p.username, seed)
	qr, qerr := dashboard.TOTPSetupSVG(uri)
	if qerr != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	s.render(w, r, "login-totp-setup.html", http.StatusOK, pageData{
		CSRF: tok, Message: expiredHint(r), TOTPSecret: seed, TOTPURI: uri, TOTPQR: qr,
	})
}

// totpSetupSubmit proves possession of the candidate seed and persists it.
func (s *Server) totpSetupSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if !s.loginRate.allow(ip, time.Now()) {
		s.plainError(w, r, http.StatusTooManyRequests, "Zu viele Versuche", "Bitte kurz warten und es erneut versuchen.")
		return
	}
	p, ok := s.pendingFor(r)
	if !ok || p.enrolled {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	seed, ok := s.cands.peek(p.candidateKey)
	if !ok {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	// The enrollment writes the seed ONLY when none exists yet: the
	// dashboard shares this credential, and the authenticator of the
	// operator must not be broken by a parallel sign-in on the other
	// surface.
	written, aerr := s.accounts().ActivateTOTPIfUnenrolled(seed, r.PostForm.Get("code"))
	if aerr != nil {
		s.audit("agent_ui.totp_failed", http.StatusUnauthorized, ip)
		if errors.Is(aerr, dashboard.ErrAccountLocked) || errors.Is(aerr, dashboard.ErrTOTPInvalid) {
			tok, terr := randomToken()
			if terr != nil {
				s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
			tok = setPreSessionCSRF(w, r, csrfCookieFor(PathLoginTOTPSe), tok)
			uri := dashboard.TOTPURI(p.username, seed)
			qr, qerr := dashboard.TOTPSetupSVG(uri)
			if qerr != nil {
				s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
			s.render(w, r, "login-totp-setup.html", http.StatusUnauthorized, pageData{
				CSRF: tok, Message: loginFailedMessage, TOTPSecret: seed, TOTPURI: uri, TOTPQR: qr,
			})
			return
		}
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	if !written {
		// A seed was enrolled in the meantime (on the dashboard): the
		// operator signs in with the current seed.
		s.dropPending(pendingFrom(r))
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	row, exists, err := s.accounts().OperatorRow()
	if err != nil || !exists {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	sess, err := s.accounts().FinishLogin(row, p.ip, p.passwordHash)
	if err != nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	s.dropPending(pendingFrom(r))
	s.audit("agent_ui.login", http.StatusOK, ip)
	deletePreSessionCookies(w)
	setSessionCookie(w, sess.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// logoutForm renders the page that ends the session. The web UI of the
// agent is a third-party application and knows no form of the gate — the
// operator opens this page to end the session.
func (s *Server) logoutForm(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFrom(r)
	if !ok {
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
		return
	}
	s.render(w, r, "logout.html", http.StatusOK, pageData{CSRF: sess.CSRF})
}

// logoutSubmit ends the session of the gate and deletes its cookies.
func (s *Server) logoutSubmit(w http.ResponseWriter, r *http.Request) {
	ip, _ := sourceIP(r)
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		_ = s.accounts().Logout(c.Value)
	}
	deleteCookie(w, sessionCookie)
	deletePreSessionCookies(w)
	s.audit("agent_ui.logout", http.StatusOK, ip)
	http.Redirect(w, r, PathLogin, http.StatusSeeOther)
}

// authEndpoint is the forward_auth endpoint of Caddy: a valid session
// answers 204 (the request continues), everything else sends the browser
// to the sign-in with a 302 (the Location header is absolute — the
// subrequest runs against the loopback listener of the gate).
func (s *Server) authEndpoint(w http.ResponseWriter, r *http.Request) {
	if _, ok := sessionFrom(r); ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Location", s.loginURL())
	w.WriteHeader(http.StatusFound)
}
