// HTTP skeleton of the dashboard (phase D, spec 07 §1, §2, §3, §7): one
// security pipeline for every request (security headers, body cap, source
// address, session resolution, per-session rate limit, CSRF + Origin check),
// the routes without a host in the path (login, setup, logout, account) and
// the registration API for the page lanes (Page/Action/JSON).
//
// The dashboard is reachable at https://ai-ploy.<domain>, served by Caddy on
// the loopback listener dashboard_listen. Everything the pages do runs over
// the REST API (in-process dispatch for local, hosts.Do for attached hosts);
// the dashboard holds no privileges of its own.
//
// No method here logs passwords, codes, tokens, session ids or CSRF tokens.
package dashboard

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"aiploy/internal/hosts"
)

// Security headers (spec 07 §7.1, design review "Pages"). The CSP is exact —
// the design review pinned it; a test compares it byte for byte.
//
// The frame-src 'self' is the frame of the agent cockpit (spec 08 §3.2): the
// embedded interface of the agent needs it — with default-src 'none' the
// browser blocks the frame. frame-ancestors 'none' stays: the dashboard
// itself is not embedded anywhere.
const CSPHeader = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com; connect-src 'self'; frame-src 'self'"

// Limits (spec 07 §7.1, §10).
const (
	// maxBodyBytes caps every request body (1 MiB).
	maxBodyBytes = 1 << 20
	// perSessionLimit / loginIPLimit are the dashboard's own rate limits:
	// 300 requests per minute and session; at most 10 login/setup attempts
	// per source address per minute.
	perSessionLimit = 300
	loginIPLimit    = 10
	rateWindow      = time.Minute
	// rateMaxKeys bounds both in-memory limiter maps; the oldest entry is
	// evicted above it.
	rateMaxKeys = 4096
	// remoteMaxResponse caps answers of attached hosts (the dashboard
	// renders summaries, it never needs the full 64 MiB the client allows).
	remoteMaxResponse = 8 << 20
)

// Cookie names (spec 07 §2.2). __Host- prefixes: Secure, Path=/, no Domain —
// the browser refuses such a cookie without them. The flash cookie (one
// message shown once on the next rendered page) and the theme cookie (the
// colour scheme of the browser) carry no secrets and use the same prefix for
// the same hardening.
const (
	sessionCookie = "__Host-aiploy_session"
	csrfCookie    = "__Host-aiploy_csrf"
	flashCookie   = "__Host-aiploy_flash"
	themeCookie   = "__Host-aiploy_theme"
)

// The pre-session forms (login, setup, the TOTP steps) have their own
// CSRF cookie each: two open tabs must not invalidate each other (a
// shared cookie would rotate under the older tab, and its form would then
// be refused with 403).
const (
	csrfCookieLogin = "__Host-aiploy_csrf_login"
	csrfCookieSetup = "__Host-aiploy_csrf_setup"
	csrfCookieTOTP  = "__Host-aiploy_csrf_totp"
	// The enrollment page has its own cookie: it follows the code page
	// and must not rotate its token.
	csrfCookieTOTPSetup = "__Host-aiploy_csrf_totp_setup"
)

// csrfCookieFor names the pre-session CSRF cookie of a path ("" for paths
// that do not use one).
func csrfCookieFor(p string) string {
	switch p {
	case "/login":
		return csrfCookieLogin
	case "/setup":
		return csrfCookieSetup
	case "/login/totp":
		return csrfCookieTOTP
	case "/login/totp-setup":
		return csrfCookieTOTPSetup
	}
	return ""
}

// csrfGraceSeconds is the time a pre-session CSRF token stays valid. The
// cookie holds the issue time and the token; a render inside the grace
// period keeps the token, so a second tab does not invalidate the first
// one; after it a render mints a new one.
const csrfGraceSeconds = 300

// ErrSkipRender is returned by a Page handler that wrote its own response
// (a download, a stream): the renderer writes nothing afterwards.
var ErrSkipRender = errors.New("skip render")

// errNoDashboardToken marks the fail-closed state of Context.API: the
// dashboard token is missing, revoked or roleless (or the inner auth() of a
// local dispatch answered 401). The UI shows the setup instructions, never
// "session expired" (spec 07 §1, design review "Account").
var errNoDashboardToken = errors.New("the dashboard token is missing, revoked or has no operator role")

// API is the in-process dispatch of the local REST API (*api.Server
// satisfies it). The dashboard never talks to the loopback listener over
// HTTP for the local host.
type API interface {
	Dispatch(w http.ResponseWriter, r *http.Request, token string)
}

// Config of the dashboard server.
type Config struct {
	// Domain is the platform domain (a start-up setting, read-only): the
	// Origin check compares against https://ai-ploy.<domain> and the pages
	// link relative paths only.
	Domain string
	// Accounts is the operator account service (sessions, setup, tokens).
	Accounts *Accounts
	// API dispatches in-process for the local host. nil is allowed while no
	// page dispatches (tests of the pure pages); a dispatch then fails
	// closed.
	API API
	// Hosts is the manager of the attached hosts; nil means only "local"
	// works (tests without attached hosts).
	Hosts *hosts.Manager
	// Pending reports the pending guarded switch for the layout banner
	// (settings.Pending().Redacted()); nil means none.
	Pending func() map[string]any
	// Audit receives the login audits (dashboard.login / dashboard.login_failed).
	// The orchestrator provides it: it writes through st.Audit with the
	// dashboard token's id when one exists, else the empty token id.
	Audit func(action string, status int, ip string)
}

// hostsIface is the part of *hosts.Manager the dashboard uses. The Config
// carries the concrete manager; the field keeps the interface so tests can
// substitute a fake for the remote path.
type hostsIface interface {
	Do(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, []byte, error)
	List() ([]hosts.Entry, error)
}

// Server is the dashboard HTTP server.
type Server struct {
	// registered holds the mux patterns that are already claimed
	// (Page/Action/JSON register once).
	registered map[string]bool
	cfg        Config
	mux        *http.ServeMux
	tmpl       map[string]*template.Template
	tmplMu     sync.Mutex
	static     map[string]staticAsset
	// hosts is cfg.Hosts (nil: only "local" works); tests may substitute it.
	hosts hostsIface
	// oneShots keeps the pending one-time secrets (server-side, keyed by
	// the session): a new token or a generated password is shown exactly
	// once — never through a cookie.
	oneShots *oneShotStore
	// forms keeps the non-secret inputs of the last failed submission per
	// session (server-side, shown once on the redirect target, form.go).
	forms *formStore
	// handler wraps the mux with the security pipeline, built once —
	// Page/Action/JSON register before Handler() is called.
	handler     http.Handler
	handlerOnce sync.Once

	sessionRate *rateLimiter // 300/min per session
	loginRate   *rateLimiter // 10/min per source address (login + setup)
}

// NewServer builds the dashboard server: fixed routes, embedded templates
// and assets. The page lanes register their routes with Page/Action/JSON
// before Handler() is called.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Accounts == nil {
		return nil, errors.New("dashboard: no account service configured")
	}
	if cfg.Domain == "" {
		return nil, errors.New("dashboard: no domain configured")
	}
	sets, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:         cfg,
		mux:         http.NewServeMux(),
		tmpl:        sets,
		static:      loadStatic(),
		oneShots:    newOneShotStore(),
		forms:       newFormStore(),
		sessionRate: newRateLimiter(perSessionLimit, rateWindow, rateMaxKeys),
		loginRate:   newRateLimiter(loginIPLimit, rateWindow, rateMaxKeys),
	}
	// A typed-nil *hosts.Manager must not become a non-nil interface (it
	// would panic on the first List call).
	if cfg.Hosts != nil {
		s.hosts = cfg.Hosts
	}
	s.registerAuthPages()
	s.registerTheme()
	// The pages of spec 07 §3 (Pass 4): every group registers its routes
	// here, before Handler() builds the pipeline.
	RegisterHostPages(s)
	RegisterProjectPages(s)
	RegisterProductionPages(s)
	RegisterTokenPages(s)
	RegisterGitHubAppPages(s)
	RegisterAgentPages(s)
	RegisterSettingsPages(s)
	RegisterLogPages(s)
	RegisterAuditPages(s)
	RegisterMetricsPages(s)
	s.mux.HandleFunc("GET /static/{name}", s.staticHandler)
	s.mux.HandleFunc("/", s.notFound)
	return s, nil
}

// Handler returns the complete handler including the security pipeline.
// Register all routes before the first call.
func (s *Server) Handler() http.Handler {
	s.handlerOnce.Do(func() { s.handler = s.pipeline(s.mux) })
	return s.handler
}

// origin is the exact value the Origin/Referer check compares against.
func (s *Server) origin() string { return "https://ai-ploy." + s.cfg.Domain }

// publicPath reports whether the path is reachable without a session.
func publicPath(p string) bool {
	return p == "/login" || p == "/setup" || p == "/login/totp" || p == "/login/totp-setup" ||
		strings.HasPrefix(p, "/static/") || p == agentAuthPath
}

// authFormPath reports whether the path belongs to the pre-session forms
// (login/setup and the phase-E TOTP steps). For them the CSRF token comes
// from the pre-session cookie and the Origin check accepts a Referer
// fallback (see checkOrigin).
func authFormPath(p string) bool {
	return p == "/login" || p == "/setup" || p == "/login/totp" || p == "/login/totp-setup"
}

// stateChanging reports whether the request may change state: everything
// except GET and HEAD (spec 07 §2.2: no GET changes state).
func stateChanging(r *http.Request) bool {
	return r.Method != http.MethodGet && r.Method != http.MethodHead
}

// pipeline wraps every request: security headers, body cap, source address,
// session resolution, per-session rate limit, CSRF + Origin check. One
// wrapper, so no route can forget a measure.
func (s *Server) pipeline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", CSPHeader)
		h.Set("X-Frame-Options", "DENY")
		// same-origin, NOT no-referrer: the Fetch Standard makes a page
		// with no-referrer send "Origin: null" on every HTML form POST
		// (navigate mode) — the login form of a real browser then fails the
		// Origin check below with "Fremder Origin" (operator report of
		// 2026-12-23; the curl-based suites always set Origin themselves and
		// never saw it). same-origin sends the real Origin to this host and
		// no Referer to anyone else.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")

		// The dashboard authenticates by session cookie only. A client
		// supplied Authorization can only be a forgery (Caddy stamps the
		// real identity headers for its site); drop it so no handler and no
		// in-process dispatch ever sees a browser credential.
		r.Header.Del("Authorization")

		// The source address comes from the X-Real-IP Caddy stamps. Two
		// values (or a folded list) would forge audit addresses and the
		// per-IP login limit — refused before anything else runs.
		if _, err := sourceIP(r); err != nil {
			s.plainError(w, r, 400, "Ungültige Anfrage", "Es darf nur eine X-Real-IP-Adresse gesetzt sein.")
			return
		}
		// Every body is capped; handlers that read it answer 400 on overflow.
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

		var sess Session
		hasSession := false
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			// The raw session id never comes from a query parameter or a
			// header — only from this cookie.
			s2, err := s.accounts().Lookup(c.Value)
			switch {
			case err == nil:
				sess, hasSession = s2, true
			case errors.Is(err, ErrSession):
				// Unknown, revoked, idle or absolute-expired: forget the
				// cookie (a login issues a fresh session), then behave like
				// unauthenticated. The pending one-time values of that
				// session die with it.
				deleteCookie(w, sessionCookie)
				s.dropOneShots(c.Value, "")
			case errors.Is(err, ErrNoAccount):
				// The account vanished (purge); treat as unauthenticated.
			default:
				s.plainError(w, r, 500, "Interner Fehler", "Bitte erneut versuchen.")
				return
			}
		}

		if hasSession {
			// Dashboard's own rate limit (spec 07 §10): 300/min per session.
			if !s.sessionRate.allow(sess.ID, time.Now()) {
				s.plainError(w, r, 429, "Zu viele Anfragen", "Bitte eine Minute warten.")
				return
			}
			r = r.WithContext(withSession(r.Context(), sess))
		}

		if !publicPath(r.URL.Path) && !hasSession {
			// Unauthenticated: to /setup while no account exists (the
			// installer printed a code), otherwise to /login. 303 keeps the
			// browser method on the follow-up GET.
			target := "/login"
			if ok, err := s.accounts().Exists(); err == nil && !ok {
				target = "/setup"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}

		if stateChanging(r) && !s.preState(w, r, sess, hasSession) {
			return // 400/403 already written
		}
		next.ServeHTTP(w, r)
	})
}

// accounts exposes the account service (shorthand).
func (s *Server) accounts() *Accounts { return s.cfg.Accounts }

// audit forwards a login audit to the orchestrator's hook (st.Audit with the
// dashboard token's id when one exists).
func (s *Server) audit(action string, status int, ip string) {
	if s.cfg.Audit != nil {
		s.cfg.Audit(action, status, ip)
	}
}

// preState runs the checks every state-changing request must pass: the body
// must parse, the CSRF token must match and the Origin must be the platform
// origin. Returns false when the answer (400/403) is already written.
func (s *Server) preState(w http.ResponseWriter, r *http.Request, sess Session, hasSession bool) bool {
	// The body cap surfaces here: a form larger than 1 MiB fails to parse.
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.plainError(w, r, 400, "Anfrage zu groß", "Der Anfragekörper darf 1 MiB nicht überschreiten.")
		} else {
			s.plainError(w, r, 400, "Ungültige Anfrage", "Der Anfragekörper konnte nicht gelesen werden.")
		}
		return false
	}
	// CSRF token source: the pre-session cookie for the login/setup forms,
	// the session's token for everything else. Constant-time comparison.
	var want string
	if authFormPath(r.URL.Path) {
		name := csrfCookieFor(r.URL.Path)
		c, err := r.Cookie(name)
		if err != nil || c.Value == "" {
			log.Printf("dashboard: CSRF refused on %s: the cookie %s is missing (no cookie sent?)", r.URL.Path, name)
			s.plainError(w, r, 403, "Zugriff verweigert", "CSRF-Token fehlt.")
			return false
		}
		want = csrfTokenOf(c.Value)
		if want == "" {
			log.Printf("dashboard: CSRF refused on %s: the cookie %s carries no token", r.URL.Path, name)
			s.plainError(w, r, 403, "Zugriff verweigert", "CSRF-Token ungültig.")
			return false
		}
	} else {
		if !hasSession {
			// No session, nothing to protect (e.g. POST /logout clears the
			// cookies); the handler runs without one.
			return s.checkOrigin(w, r)
		}
		want = sess.CSRF
	}
	got := r.PostForm.Get("_csrf")
	if got == "" {
		got = r.Header.Get("X-CSRF-Token")
	}
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		log.Printf("dashboard: CSRF refused on %s: the submitted token does not match the cookie", r.URL.Path)
		s.plainError(w, r, 403, "Zugriff verweigert", "CSRF-Token ungültig.")
		return false
	}
	return s.checkOrigin(w, r)
}

// checkOrigin enforces that the state-changing request was initiated by the
// platform origin itself.
//
// Rule: Origin must be exactly https://ai-ploy.<domain> (all values — a
// mixed Origin list fails). "Origin: null" is a foreign Origin: it is what
// a sandboxed frame or a page under Referrer-Policy: no-referrer sends. When
// the browser sent no Origin at all, a Referer of exactly this origin
// (scheme and host) is accepted for every state-changing request — browsers
// that omit Origin on same-site form posts still send the Referer under
// same-origin, and the session-bound CSRF token is the primary defense. A
// request with neither header is treated as an attack and answered 403.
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
		log.Printf("dashboard: Origin refused on %s: %q (expected %q)", r.URL.Path, r.Header.Values("Origin"), want)
		s.plainError(w, r, 403, "Zugriff verweigert", "Fremder Origin.")
		return false
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Scheme == "https" && u.Host == "ai-ploy."+s.cfg.Domain {
			return true
		}
	}
	log.Printf("dashboard: Origin refused on %s: neither Origin nor a same-origin Referer was sent", r.URL.Path)
	s.plainError(w, r, 403, "Zugriff verweigert", "Origin fehlt oder ist fremd.")
	return false
}

// sourceIP returns the source address of the request: the X-Real-IP stamped
// by Caddy for the dashboard site, otherwise the host part of RemoteAddr
// (the listener is loopback-only). More than one value is refused.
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

// rateLimiter is a bounded in-memory limiter: per key the hits of one
// window; at most maxKeys keys, the oldest insertion evicted first. Like
// the rate limits of the API it lives in memory and resets with the daemon.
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
		// New key: remember the insertion order for the bounded-map eviction.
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
// (phase E) between the password step and the TOTP step. It holds no
// secret by itself: the state (and any candidate seed) lives in memory.
func setPendingCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: pendingCookie, Value: value, Path: "/",
		MaxAge: int(pendingTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func pendingFrom(r *http.Request) string {
	c, err := r.Cookie(pendingCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

func setSessionCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/",
		MaxAge: int(SessionLifetime.Seconds()), // matches the absolute lifetime
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// deletePreSessionCookies removes every pre-session CSRF cookie (the
// forms of the login, the setup and the TOTP steps).
func deletePreSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{csrfCookieLogin, csrfCookieSetup, csrfCookieTOTP, csrfCookieTOTPSetup, csrfCookie} {
		deleteCookie(w, name)
	}
}

func deleteCookie(w http.ResponseWriter, name string) {
	// MaxAge -1 sends "Max-Age=0": the browser deletes the cookie at once.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// csrfTokenOf returns the token part of a pre-session CSRF cookie value
// ("<issued>-<token>"); "" when the value carries none.
func csrfTokenOf(value string) string {
	if i := strings.IndexByte(value, '-'); i >= 0 {
		return value[i+1:]
	}
	return ""
}

// csrfCookieValue builds the cookie value of a pre-session CSRF token:
// the issue time (seconds) and the token.
func csrfCookieValue(token string, now time.Time) string {
	return strconv.FormatInt(now.Unix(), 10) + "-" + token
}

// setPreSessionCSRF keeps or rotates the pre-session token of a form and
// returns the token the page must carry: a render inside the grace period
// keeps the token of the cookie (a second tab does not invalidate the
// first one), after it the new token is minted. The cookie name is the one
// of the path — every form has its own.
func setPreSessionCSRF(w http.ResponseWriter, r *http.Request, name, token string) string {
	if name == "" {
		name = csrfCookie
	}
	if c, err := r.Cookie(name); err == nil {
		if v := c.Value; v != "" {
			if i := strings.IndexByte(v, '-'); i > 0 {
				if issued, perr := strconv.ParseInt(v[:i], 10, 64); perr == nil &&
					time.Since(time.Unix(issued, 0)) < csrfGraceSeconds*time.Second {
					// Inside the grace period: the token of the cookie
					// stays valid and the form carries it again.
					setCSRFCookie(w, name, v)
					return v[i+1:]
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

// Flash messages (one message shown once on the next rendered page).

// FlashMsg is one message; Level is ok, error or info.
type FlashMsg struct{ Level, Message string }

func setFlash(w http.ResponseWriter, level, message string) {
	if r := []rune(message); len(r) > 500 {
		message = string(r[:500])
	}
	raw, err := json.Marshal(FlashMsg{Level: level, Message: message})
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: flashCookie, Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// takeFlash reads and deletes the flash cookie of the current response.
func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request) *FlashMsg {
	c, err := r.Cookie(flashCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	deleteCookie(w, flashCookie)
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil
	}
	var f FlashMsg
	if err := json.Unmarshal(raw, &f); err != nil || f.Message == "" {
		return nil
	}
	switch f.Level {
	case "ok", "error", "info":
	default:
		f.Level = "info"
	}
	return &f
}

// Error and 404 pages.

// plainError renders the standalone error page (used for 400, 403, 404,
// 429, 500 and the setup hint). Security headers are already set by the
// pipeline; the page carries no state.
func (s *Server) plainError(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	set := s.templateSet("error.html")
	if set == nil {
		return
	}
	_ = set.ExecuteTemplate(w, "error.html", errorPageData{Status: status, Title: title, Message: message, Theme: themeOf(r)})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	// Unauthenticated requests never reach the mux (the pipeline redirects
	// them); a 404 here leaks nothing.
	s.plainError(w, r, 404, "Seite nicht gefunden", "Dieser Pfad existiert nicht.")
}

// renderSetupRequired shows the setup instructions (the dashboard token is
// missing, revoked or roleless) — never a "session expired" message.
func (s *Server) renderSetupRequired(w http.ResponseWriter, r *http.Request) {
	s.plainError(w, r, http.StatusOK, "Einrichtung erforderlich", setupHintText)
}

// setupHintText tells the operator how to get a working dashboard token
// back (spec 07 §1: the setup code comes from the host).
const setupHintText = "Das Dashboard kann die Plattform-API nicht benutzen: der Operator-Token „dashboard“ fehlt, wurde widerrufen oder hat keine Operator-Rolle. Minten Sie auf dem Host einen neuen Setup-Code (aiployd operator setup-code) und richten Sie das Dashboard über /setup neu ein."

type errorPageData struct {
	Status  int
	Title   string
	Message string
	Theme   string
}

// templates.

// templateSet returns the parsed set of a view (layout + partials + page).
func (s *Server) templateSet(view string) *template.Template {
	s.tmplMu.Lock()
	defer s.tmplMu.Unlock()
	return s.tmpl[view]
}

// setTemplate parses an additional view from text (tests register their
// example pages this way; nothing ships in the binary).
func (s *Server) setTemplate(name, text string) error {
	t := template.New("layout.html").Funcs(templateFuncs)
	var err error
	if _, err = t.ParseFS(templateRoot, "layout.html", "partials/*.html"); err != nil {
		return err
	}
	if _, err := t.New(name).Parse(text); err != nil {
		return err
	}
	s.tmplMu.Lock()
	s.tmpl[name] = t
	s.tmplMu.Unlock()
	return nil
}

// loadTemplates parses one set per top-level template (layout + partials +
// the page), so the block defines of the pages cannot collide.
func loadTemplates() (map[string]*template.Template, error) {
	names, err := fs.Glob(templateRoot, "*.html")
	if err != nil {
		return nil, err
	}
	sets := map[string]*template.Template{}
	for _, name := range names {
		if name == "layout.html" {
			continue // the base is parsed together with every page
		}
		t := template.New("layout.html").Funcs(templateFuncs)
		if _, err := t.ParseFS(templateRoot, "layout.html", "partials/*.html", name); err != nil {
			return nil, err
		}
		sets[name] = t
	}
	return sets, nil
}

// Static assets: exactly the two embedded files, Content-Type set, caching
// allowed only here (max-age=3600 instead of no-store).
type staticAsset struct {
	body        []byte
	contentType string
}

func loadStatic() map[string]staticAsset {
	m := map[string]staticAsset{}
	if b, err := fs.ReadFile(assetsRoot, "static.css"); err == nil {
		m["static.css"] = staticAsset{body: b, contentType: "text/css; charset=utf-8"}
	}
	if b, err := fs.ReadFile(assetsRoot, "app.js"); err == nil {
		m["app.js"] = staticAsset{body: b, contentType: "text/javascript; charset=utf-8"}
	}
	// The component layer of the design system has its own stylesheet
	// (the token layer and the shell live in static.css).
	for _, name := range []string{"components.css"} {
		if b, err := fs.ReadFile(assetsRoot, name); err == nil {
			m[name] = staticAsset{body: b, contentType: "text/css; charset=utf-8"}
		}
	}
	return m
}

func (s *Server) staticHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	a, ok := s.static[name]
	if !ok {
		s.plainError(w, r, 404, "Nicht gefunden", "Unbekannte Datei.")
		return
	}
	// The pipeline set Cache-Control: no-store; the two assets may cache.
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
	_, _ = w.Write(a.body)
}

// Request context: the resolved session travels to the handlers.

type ctxKey int

const sessionCtxKey ctxKey = 1

func withSession(ctx context.Context, s Session) context.Context {
	return context.WithValue(ctx, sessionCtxKey, s)
}

func sessionFrom(r *http.Request) (Session, bool) {
	s, ok := r.Context().Value(sessionCtxKey).(Session)
	return s, ok
}

// Route params.

var paramNames = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// paramsOf collects the path values of a route pattern and rejects values
// that could change the shape of a path: the dispatch and the host
// allowlist fail closed anyway — this keeps the pages from ever building a
// crossed path.
//
// Refused inside a segment: the separators "/" and "\", the query and
// fragment introducers "?" and "#" (the local dispatch would treat them as
// path characters, the remote client as separators), the dot segments and
// control characters.
func paramsOf(r *http.Request, route string) (map[string]string, bool) {
	names := paramNames.FindAllStringSubmatch(route, -1)
	if len(names) == 0 {
		return map[string]string{}, true
	}
	out := make(map[string]string, len(names))
	for _, m := range names {
		v := r.PathValue(m[1])
		if v == "" || v == "." || v == ".." || strings.ContainsAny(v, "/\\?#") {
			return nil, false
		}
		for i := 0; i < len(v); i++ {
			if c := v[i]; c < 0x20 || c == 0x7f {
				return nil, false
			}
		}
		out[m[1]] = v
	}
	return out, true
}

// pending returns the pending guarded switch for the layout banner.
func (s *Server) pending() map[string]any {
	if s.cfg.Pending == nil {
		return nil
	}
	return s.cfg.Pending()
}

// hostLinks returns the host switcher entries: local plus the attached
// hosts (without a manager only local).
func (s *Server) hostLinks() []HostLink {
	out := []HostLink{{ID: "local", Name: "local"}}
	if s.hosts == nil {
		return out
	}
	entries, err := s.hosts.List()
	if err != nil {
		return out
	}
	for _, e := range entries {
		out = append(out, HostLink{ID: e.ID, Name: e.Name})
	}
	return out
}

// actionFallback returns the redirect target for a failed action: the page
// the browser came from (same-origin Referer only) or the host overview.
func (s *Server) actionFallback(r *http.Request, hostID string) string {
	if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Host == "ai-ploy."+s.cfg.Domain && strings.HasPrefix(u.Path, "/") {
			target := path.Clean(u.Path)
			if target == "." || !strings.HasPrefix(target, "/") {
				target = "/"
			}
			if u.RawQuery != "" {
				target += "?" + u.RawQuery
			}
			return target
		}
	}
	return "/hosts/" + hostID
}

// assetsRoot and templateRoot are the embedded trees (declared in assets.go).
