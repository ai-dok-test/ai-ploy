// Package agentui implements the gate in front of the agent-UI: the web UI
// of the OpenCode container that runs on the hosting host
// (docs/plan/agent-ui.md §6.3).
//
// The gate is a password + TOTP sign-in (the same operator account as the
// dashboard, but with its own session scope, its own cookies and its own
// in-memory lockout). Caddy asks it before it proxies a request to the
// container (forward_auth): a valid session answers 204, everything else
// sends the browser to the sign-in.
//
// The gate holds no privileges of its own: it never talks to the platform
// API. The access of the agent itself stays the API (token + mTLS) — the
// gate protects the web UI, not the agent.
package agentui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"aiploy/internal/dashboard"
)

// The paths of the gate (docs/plan/agent-ui.md §6.3). They live under one
// prefix: Caddy routes the whole prefix to the gate, everything else to
// the OpenCode container (behind the forward_auth).
const (
	PathLogin       = "/__aiploy/login"
	PathLoginTOTP   = "/__aiploy/login/totp"
	PathLoginTOTPSe = "/__aiploy/login/totp-setup"
	PathLogout      = "/__aiploy/logout"
	// PathAuth is the forward_auth endpoint: Caddy asks it before it
	// proxies a request to the container.
	PathAuth = "/__aiploy/auth"
	// PathStatic serves the stylesheet of the gate.
	PathStatic = "/__aiploy/static/gate.css"
)

// The cookies of the gate. They carry the __Host- prefix like the ones of
// the dashboard: Secure, Path=/, no Domain — the browser refuses such a
// cookie without them. The names are separate from the dashboard's, so a
// copy of a cookie value can never cross the two sign-ins.
const (
	sessionCookie    = "__Host-opencode_session"
	pendingCookie    = "__Host-opencode_pending"
	csrfCookieLogin  = "__Host-opencode_csrf_login"
	csrfCookieTOTP   = "__Host-opencode_csrf_totp"
	csrfCookieTOTPSe = "__Host-opencode_csrf_totp_setup"
)

// The security measures of the gate (spec 07 §7.1, reused for the gate).
const (
	// CSPHeader: no script at all, the stylesheet comes from the gate
	// itself, the forms post to the gate.
	CSPHeader = "default-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	// maxBodyBytes caps every request body (1 MiB).
	maxBodyBytes = 1 << 20
	// loginIPLimit is the number of sign-in attempts per minute and
	// source address (password, TOTP code, enrollment).
	loginIPLimit = 10
	rateWindow   = time.Minute
	rateMaxKeys  = 4096
	// csrfGraceSeconds is the lifetime of a pre-session CSRF token: a
	// second tab must not invalidate the first one.
	csrfGraceSeconds = 300
	// pendingTTL is the lifetime of the server-side pending login (the
	// password step before the TOTP step).
	pendingTTL = 5 * time.Minute
)

// Config of the gate.
type Config struct {
	// Domain is the platform domain.
	Domain string
	// Host is the hostname of the web UI (opencode.<domain>). It is the
	// origin the Origin check compares against.
	Host string
	// Accounts is the account service of the gate: its own instance with
	// the scope "agentui" (its own lockout, its own sessions).
	Accounts *dashboard.Accounts
	// Audit receives the sign-in audits (agent_ui.login, …). nil means no
	// audit.
	Audit func(action string, status int, ip string)
}

// Server is the gate.
type Server struct {
	cfg       Config
	mux       *http.ServeMux
	tmpl      map[string]*template.Template
	handler   http.Handler
	once      sync.Once
	loginRate *rateLimiter
	pending   *pendingStore
	cands     *candidateStore
}

// New builds the gate.
func New(cfg Config) (*Server, error) {
	if cfg.Accounts == nil {
		return nil, errors.New("agentui: no account service configured")
	}
	if cfg.Domain == "" {
		return nil, errors.New("agentui: no domain configured")
	}
	if cfg.Host == "" {
		return nil, errors.New("agentui: no host configured")
	}
	tmpl, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		mux:       http.NewServeMux(),
		tmpl:      tmpl,
		loginRate: newRateLimiter(loginIPLimit, rateWindow, rateMaxKeys),
		pending:   newPendingStore(),
		cands:     newCandidateStore(),
	}
	s.register()
	return s, nil
}

// register wires the routes of the gate.
func (s *Server) register() {
	s.mux.HandleFunc("GET "+PathLogin, s.loginForm)
	s.mux.HandleFunc("POST "+PathLogin, s.loginSubmit)
	s.mux.HandleFunc("GET "+PathLoginTOTP, s.totpForm)
	s.mux.HandleFunc("POST "+PathLoginTOTP, s.totpSubmit)
	s.mux.HandleFunc("GET "+PathLoginTOTPSe, s.totpSetupForm)
	s.mux.HandleFunc("POST "+PathLoginTOTPSe, s.totpSetupSubmit)
	s.mux.HandleFunc("GET "+PathLogout, s.logoutForm)
	s.mux.HandleFunc("POST "+PathLogout, s.logoutSubmit)
	// The forward_auth endpoint is registered for every method: Caddy asks
	// with a GET today, but a change of the block (for example the
	// expanded form with the original method) must not break the gate
	// with a 404 or 403.
	s.mux.HandleFunc(PathAuth, s.authEndpoint)
	s.mux.HandleFunc("GET "+PathStatic, s.staticHandler)
	s.mux.HandleFunc("/", s.notFound)
}

// Handler returns the complete handler including the security pipeline.
func (s *Server) Handler() http.Handler {
	s.once.Do(func() { s.handler = s.pipeline(s.mux) })
	return s.handler
}

// origin is the exact value the Origin/Referer check compares against.
func (s *Server) origin() string { return "https://" + s.cfg.Host }

// loginURL is the absolute URL of the sign-in (the forward_auth redirects
// there; the Location header must be absolute — the subrequest of the
// forward_auth runs against the loopback listener of the gate).
func (s *Server) loginURL() string { return s.origin() + PathLogin }

// accounts exposes the account service.
func (s *Server) accounts() *dashboard.Accounts { return s.cfg.Accounts }

// audit forwards an audit row to the orchestrator's hook.
func (s *Server) audit(action string, status int, ip string) {
	if s.cfg.Audit != nil {
		s.cfg.Audit(action, status, ip)
	}
}

// pipeline wraps every request of the gate: security headers, body cap,
// source address, the session resolution, the CSRF and Origin check of the
// state-changing requests. One wrapper, so no route can forget a measure.
func (s *Server) pipeline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", CSPHeader)
		h.Set("X-Frame-Options", "DENY")
		// same-origin (NOT no-referrer): a page with no-referrer sends
		// "Origin: null" on every form post, and the Origin check below
		// would refuse the sign-in of a real browser.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")

		// A browser credential must never reach the gate: the Basic
		// header of the OpenCode server is injected by Caddy, not by the
		// browser.
		r.Header.Del("Authorization")

		// The source address comes from the X-Real-IP Caddy stamps. Two
		// values (or a folded list) would forge the audit address and the
		// per-IP limit — refused before anything else runs.
		if _, err := sourceIP(r); err != nil {
			s.plainError(w, r, http.StatusBadRequest, "Ungültige Anfrage", "Es darf nur eine X-Real-IP-Adresse gesetzt sein.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

		// The session of the gate: its own scope, so a dashboard session
		// is not a session here.
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			sess, serr := s.accounts().Lookup(c.Value)
			switch {
			case serr == nil:
				r = r.WithContext(withSession(r.Context(), sess))
			case errors.Is(serr, dashboard.ErrSession):
				// Unknown, revoked, idle or expired: the cookie is
				// forgotten, the request runs unauthenticated.
				deleteCookie(w, sessionCookie)
			case errors.Is(serr, dashboard.ErrNoAccount):
				// The account vanished (a purge): unauthenticated, but
				// the cookie is not deleted (the store may recover).
			default:
				// A database error must NOT end the session of the
				// operator: the request fails with 500, the cookie
				// stays. A transient busy database would otherwise sign
				// the operator out on every busy moment.
				s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
		}

		// The forward_auth endpoint of Caddy is always a GET and carries
		// no form: it must not be held up by the CSRF check (the check
		// would answer 403 for a POST — harmless today, fatal if the
		// Caddy block ever asks for the original method).
		if r.URL.Path != PathAuth && stateChanging(r) && !s.preState(w, r) {
			return // 400/403 already written
		}
		next.ServeHTTP(w, r)
	})
}

// preState runs the checks every state-changing request must pass: the
// body must parse, the Origin must be the origin of the gate and the
// CSRF token must match.
//
// The Origin comes first: a request from a foreign origin is refused with
// 403 in every case (nothing about the token is disclosed). The CSRF
// check answers with the page again (see csrfExpired) — a form that is
// older than the token must not lock the operator out.
func (s *Server) preState(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.plainError(w, r, http.StatusBadRequest, "Anfrage zu groß", "Der Anfragekörper darf 1 MiB nicht überschreiten.")
		} else {
			s.plainError(w, r, http.StatusBadRequest, "Ungültige Anfrage", "Der Anfragekörper konnte nicht gelesen werden.")
		}
		return false
	}
	if !s.checkOrigin(w, r) {
		return false
	}
	want := ""
	if name := csrfCookieFor(r.URL.Path); name != "" {
		c, err := r.Cookie(name)
		if err != nil || c.Value == "" {
			log.Printf("agentui: CSRF refused on %s: the cookie %s is missing (no cookie sent?)", r.URL.Path, name)
			s.csrfExpired(w, r)
			return false
		}
		want = csrfTokenOf(c.Value)
	} else if sess, ok := sessionFrom(r); ok {
		want = sess.CSRF
	} else {
		// No session and no pre-session form: there is nothing to
		// protect (the logout of a session that does not exist).
		return true
	}
	got := r.PostForm.Get("_csrf")
	if got == "" {
		got = r.Header.Get("X-CSRF-Token")
	}
	if got == "" || want == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		log.Printf("agentui: CSRF refused on %s: the submitted token does not match the cookie (%s: %d Zeichen uebermittelt, %d erwartet)", r.URL.Path, csrfCookieFor(r.URL.Path), len(got), len(want))
		s.csrfExpired(w, r)
		return false
	}
	return true
}

// csrfExpired answers a refused CSRF check with the SAME page again: the
// form is rendered anew with a fresh token (and a fresh cookie), so the
// operator can simply try once more.
//
// The usual cause is a form that is older than the token: the page was
// loaded before the account was reset (setup code) or before the gate was
// restarted, and the token of the form no longer matches the cookie. A
// bare error page would leave the operator stuck on a form that can never
// succeed.
func (s *Server) csrfExpired(w http.ResponseWriter, r *http.Request) {
	target := PathLogin
	switch r.URL.Path {
	case PathLoginTOTP:
		target = PathLoginTOTP
	case PathLoginTOTPSe:
		target = PathLoginTOTPSe
	}
	http.Redirect(w, r, target+"?expired=1", http.StatusSeeOther)
}

// checkOrigin enforces that the state-changing request was initiated by
// the origin of the gate itself: Origin must be exactly
// https://<agent_ui_host>. A request without an Origin header must carry
// a same-origin Referer; a request with neither is refused.
func (s *Server) checkOrigin(w http.ResponseWriter, r *http.Request) bool {
	want := s.origin()
	ok := false
	for _, o := range r.Header.Values("Origin") {
		if o != want {
			ok = false
			break
		}
		ok = true
	}
	if ok {
		return true
	}
	if len(r.Header.Values("Origin")) > 0 {
		s.plainError(w, r, http.StatusForbidden, "Zugriff verweigert", "Fremder Origin.")
		return false
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Scheme == "https" && u.Host == s.cfg.Host {
			return true
		}
	}
	s.plainError(w, r, http.StatusForbidden, "Zugriff verweigert", "Origin fehlt oder ist fremd.")
	return false
}

// sourceIP returns the source address of the request: the X-Real-IP
// stamped by Caddy, otherwise the host part of RemoteAddr (the listener
// is loopback-only). More than one value is refused.
func sourceIP(r *http.Request) (string, error) {
	if vs := r.Header.Values("X-Real-IP"); len(vs) > 1 {
		return "", errors.New("more than one X-Real-IP header")
	}
	if vs := r.Header.Values("X-Real-IP"); len(vs) == 1 {
		v := strings.TrimSpace(vs[0])
		if strings.Contains(v, ",") {
			return "", errors.New("folded X-Real-IP header")
		}
		if v != "" {
			return v, nil
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host, nil
	}
	return r.RemoteAddr, nil
}

// stateChanging reports whether the request may change state: everything
// except GET and HEAD.
func stateChanging(r *http.Request) bool {
	return r.Method != http.MethodGet && r.Method != http.MethodHead
}

// rateLimiter is a bounded in-memory limiter: per key the hits of one
// window; at most maxKeys keys, the oldest insertion evicted first.
type rateLimiter struct {
	mu      sync.Mutex
	hits    map[string][]time.Time
	order   []string
	limit   int
	window  time.Duration
	maxKeys int
}

func newRateLimiter(limit int, window time.Duration, maxKeys int) *rateLimiter {
	return &rateLimiter{hits: map[string][]time.Time{}, limit: limit, window: window, maxKeys: maxKeys}
}

// allow records one hit and reports whether key stays below the limit.
func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-l.window)
	hits := l.hits[key]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.hits[key] = kept
		return false
	}
	if _, exists := l.hits[key]; !exists {
		l.order = append(l.order, key)
		for len(l.order) > l.maxKeys {
			delete(l.hits, l.order[0])
			l.order = l.order[1:]
		}
	}
	l.hits[key] = append(kept, now)
	return true
}

// Cookies.

// setPendingCookie carries the id of the server-side pending login
// between the password step and the TOTP step. It holds no secret by
// itself: the state lives in memory.
func setPendingCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: pendingCookie, Value: value, Path: "/",
		MaxAge: int(pendingTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// pendingFrom reads the id of the pending login from the cookie.
func pendingFrom(r *http.Request) string {
	c, err := r.Cookie(pendingCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// setSessionCookie sets the session cookie of the gate.
func setSessionCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/",
		MaxAge: int(dashboard.SessionLifetime.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// deleteCookie deletes a cookie (MaxAge -1).
func deleteCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// deletePreSessionCookies removes every pre-session cookie of the gate.
func deletePreSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{csrfCookieLogin, csrfCookieTOTP, csrfCookieTOTPSe, pendingCookie} {
		deleteCookie(w, name)
	}
}

// CSRF.

// csrfCookieFor names the pre-session CSRF cookie of a path.
func csrfCookieFor(p string) string {
	switch p {
	case PathLogin:
		return csrfCookieLogin
	case PathLoginTOTP:
		return csrfCookieTOTP
	case PathLoginTOTPSe:
		return csrfCookieTOTPSe
	}
	return ""
}

// csrfTokenOf returns the token part of a pre-session CSRF cookie value
// ("<issued>-<token>").
func csrfTokenOf(value string) string {
	if i := strings.IndexByte(value, '-'); i >= 0 {
		return value[i+1:]
	}
	return ""
}

// csrfCookieValue builds the cookie value of a pre-session CSRF token.
func csrfCookieValue(token string, now time.Time) string {
	return strconv.FormatInt(now.Unix(), 10) + "-" + token
}

// setPreSessionCSRF keeps or rotates the pre-session token of a form and
// returns the token the page must carry. Inside the grace period the token
// of the cookie stays valid (a second tab must not invalidate the first
// one).
func setPreSessionCSRF(w http.ResponseWriter, r *http.Request, name, token string) string {
	if name == "" {
		name = csrfCookieLogin
	}
	if c, err := r.Cookie(name); err == nil {
		if v := c.Value; v != "" {
			if i := strings.IndexByte(v, '-'); i > 0 {
				// The grace period counts from the ISSUE time: a token
				// with a timestamp in the future is refused (the client
				// must not be able to pin its own token).
				if issued, perr := strconv.ParseInt(v[:i], 10, 64); perr == nil {
					age := time.Since(time.Unix(issued, 0))
					if age >= 0 && age < csrfGraceSeconds*time.Second {
						setCSRFCookie(w, name, v)
						return v[i+1:]
					}
				}
			}
		}
	}
	setCSRFCookie(w, name, csrfCookieValue(token, time.Now()))
	return token
}

func setCSRFCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// randomToken returns 32 random bytes as base64url without padding — the
// shape of a session id and of a CSRF token.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// The request context: the resolved session travels to the handlers.
type ctxKey int

const sessionCtxKey ctxKey = 1

func withSession(ctx context.Context, sess dashboard.Session) context.Context {
	return context.WithValue(ctx, sessionCtxKey, sess)
}

func sessionFrom(r *http.Request) (dashboard.Session, bool) {
	s, ok := r.Context().Value(sessionCtxKey).(dashboard.Session)
	return s, ok
}
