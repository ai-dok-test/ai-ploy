// The page/action/JSON registration API of the dashboard (phase D, spec 07
// §1, §3): every page is a client of the REST API — in-process dispatch for
// the local host (Config.API.Dispatch, marked in the request context, never
// over HTTP), hosts.Do with the allowlist for attached hosts. The Context
// is what the page lanes receive; the contract is frozen here.
package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// PageFunc renders an authenticated HTML page; view is a template name of
// templates/ (the returned value lands in PageData.Data). Returning
// ErrSkipRender means the handler wrote its own response (a download).
type PageFunc func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error)

// ActionFunc is a state-changing form endpoint (POST only, CSRF + Origin
// enforced by the pipeline). It returns the path to redirect to (303) or an
// error — the message lands in the flash of the redirect target.
type ActionFunc func(cx *Context) (string, error)

// JSONFunc is an authenticated read endpoint for polling (GET only).
type JSONFunc func(cx *Context) (any, error)

// methodNotAllowed answers 405 with the allowed method (a GET must never
// change state — and it must never fall through to the 404 of the catch-all
// pattern either).
func methodNotAllowed(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		writeJSONBody(w, http.StatusMethodNotAllowed, map[string]any{
			"error": map[string]any{"code": "method_not_allowed", "message": "Diese Route nimmt nur " + allow + " an.", "hint": ""},
		})
	}
}

// claim registers a mux pattern once: NewServer registers every page group,
// and a test that calls a Register function again must not panic on the
// duplicate pattern (ServeMux refuses it).
func (s *Server) claim(pattern string) bool {
	if s.registered == nil {
		s.registered = map[string]bool{}
	}
	if s.registered[pattern] {
		return false
	}
	s.registered[pattern] = true
	return true
}

// Page registers an authenticated HTML page.
func (s *Server) Page(route, view string, fn PageFunc) {
	if !s.claim("GET " + route) {
		return
	}
	s.mux.HandleFunc("GET "+route, s.wrapPage(route, view, fn))
}

// Action registers a state-changing form endpoint (POST only). GET answers
// 405 — no GET changes state (spec 07 §2.2).
func (s *Server) Action(route string, fn ActionFunc) {
	if !s.claim("POST " + route) {
		return
	}
	s.claim("GET " + route)
	s.mux.HandleFunc("POST "+route, s.wrapAction(route, fn))
	s.mux.HandleFunc("GET "+route, methodNotAllowed(http.MethodPost))
}

// JSON registers an authenticated read endpoint for polling (GET only; no
// state, so no CSRF token is needed).
func (s *Server) JSON(route string, fn JSONFunc) {
	if !s.claim("GET " + route) {
		return
	}
	s.claim("POST " + route)
	s.mux.HandleFunc("GET "+route, s.wrapJSON(route, fn))
	s.mux.HandleFunc("POST "+route, methodNotAllowed(http.MethodGet))
}

// Context is one request of a registered page, action or JSON endpoint.
type Context struct {
	W       http.ResponseWriter
	R       *http.Request
	Session Session
	// Params holds the {name} placeholders of the route ({id}, {p}, {env}).
	// Values are untrusted input; the API() paths are validated downstream.
	Params map[string]string
	flash  func(level, message string)
	srv    *Server
	// tokenRevoked marks the fail-closed state of API() (see errNoDashboardToken).
	tokenRevoked bool
}

// HostID is "local" or the id of an attached host — the {id} parameter of
// the host-scoped routes, "local" for hostless routes.
func (cx *Context) HostID() string {
	if id := cx.Params["id"]; id != "" {
		return id
	}
	return "local"
}

// Flash queues a message that is shown once on the next rendered page
// (levels ok, error, info).
func (cx *Context) Flash(level, message string) { cx.flash(level, message) }

// APIError is the error shape of the platform API
// ({"error":{"code","message","hint"}}).
type APIError struct {
	Status              int
	Code, Message, Hint string
}

func (e APIError) Error() string { return e.Code + ": " + e.Message }

// Fail builds an error for Action/JSON handlers: a JSON endpoint answers it
// as {"error":{…}} with the given status, an action flashes the message on
// the redirect target.
func (cx *Context) Fail(status int, code, message, hint string) error {
	return &failError{status: status, code: code, message: message, hint: hint}
}

type failError struct {
	status              int
	code, message, hint string
}

func (e *failError) Error() string { return e.code + ": " + e.message }

// certError marks an API answer about the browser certificate (the code
// client_certificate_required or client_certificate_invalid): the session
// stays, a dedicated page asks for a new certificate.
type certError struct{ code, message string }

func (e *certError) Error() string { return e.code + ": " + e.message }

// parseAPIError decodes the API error shape; unknown shapes keep the status
// and a generic message.
func parseAPIError(status int, body []byte) APIError {
	e := APIError{Status: status, Code: "api_error", Message: "Die API hat einen Fehler gemeldet."}
	var wire struct {
		Error struct {
			Code, Message, Hint string
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &wire); err == nil && wire.Error.Code != "" {
		e.Code, e.Message, e.Hint = wire.Error.Code, wire.Error.Message, wire.Error.Hint
	}
	return e
}

// API calls the platform API of the host of the request — the {id} of the
// route ("local" for the hostless routes). Use APIOn when the target is
// not the host of the route (the local-only actions on /hosts).
func (cx *Context) API(method, path string, query url.Values, body []byte) (int, []byte, error) {
	return cx.APIOn(cx.HostID(), method, path, query, body)
}

// APIOn calls the platform API of an explicit host.
//
//   - "local": in-process — Config.API.Dispatch into a recorder; a recover
//     answers 500 when a handler panicked before writing.
//   - every other id: an attached host — hosts.Do (fixed target, pinned
//     root, path allowlist, 30 s timeout). No browser-supplied address is
//     ever a target: the host id comes from the route or from the code.
//
// The path is relative to /v1 ("projects/shop").
//
// The local-only actions (Prüfen, Ablösen, Einschreiben of an attached
// host) must call APIOn("local", …): their paths belong to the local
// subtree /v1/hosts, which the allowlist refuses on an attached host —
// there the call would answer "host_unreachable" instead of doing the
// work here.
//
// The dashboard token comes from Accounts.DashboardToken — a missing,
// revoked or roleless token fails closed BEFORE any dispatch.
// It returns status and body.
func (cx *Context) APIOn(hostID, method, path string, query url.Values, body []byte) (int, []byte, error) {
	st, _, out, err := cx.apiOn(hostID, method, path, query, body, remoteMaxResponse)
	return st, out, err
}

// apiOn is APIOn with the response headers (the download routes forward
// Content-Type and Content-Disposition) and the size cap of the answer.
func (cx *Context) apiOn(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, http.Header, []byte, error) {
	rel := strings.TrimPrefix(path, "/")
	full := "/v1/" + rel
	if hostID == "local" {
		if cx.srv.cfg.API == nil {
			return 0, nil, nil, errors.New("no API configured for the dashboard")
		}
		token, err := cx.srv.accounts().DashboardToken()
		if err != nil {
			// Fail closed BEFORE any dispatch: the session ends and the
			// setup instructions are shown.
			cx.endSession()
			cx.tokenRevoked = true
			return 0, nil, nil, errNoDashboardToken
		}
		req, err := dispatchRequest(cx.R, method, full, query, body)
		if err != nil {
			return 0, nil, nil, err
		}
		rec := &dispatchRecorder{header: http.Header{}}
		func() {
			// A panicking API handler must not take the whole daemon down:
			// answer 500 when nothing was written yet.
			defer func() {
				if p := recover(); p != nil {
					if rec.status == 0 {
						rec.header.Set("Content-Type", "application/json")
						rec.status = http.StatusInternalServerError
						rec.wrote = true
						rec.body.WriteString(`{"error":{"code":"internal","message":"the API handler panicked"}}`)
					}
				}
			}()
			cx.srv.cfg.API.Dispatch(rec, req, token)
		}()
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		out := make([]byte, rec.body.Len())
		copy(out, rec.body.Bytes())
		if status == http.StatusUnauthorized {
			// Not every 401 means a revoked token: the certificate codes
			// keep the session (see handleUnauthorized).
			return status, rec.header, out, cx.handleUnauthorized(status, out)
		}
		return status, rec.header, out, nil
	}
	if cx.srv.hosts == nil {
		return 0, nil, nil, errors.New("no hosts manager configured")
	}
	st, b, err := cx.srv.hosts.Do(hostID, method, full, query, body, maxBytes)
	if err != nil {
		return 0, nil, nil, err
	}
	return st, nil, b, nil
}

// handleUnauthorized classifies a 401 of the API.
//
// Only the code "unauthorized" means the dashboard token is gone (revoked,
// expired or without the operator role): the session ends and the setup
// instructions are shown. The certificate codes mean the browser
// certificate is missing or invalid — the session stays and a dedicated
// page asks for a new certificate (an expired browser certificate must
// not look like a revoked token).
func (cx *Context) handleUnauthorized(status int, body []byte) error {
	e := parseAPIError(status, body)
	switch e.Code {
	case "client_certificate_required":
		return &certError{code: e.Code, message: "Client-Zertifikat erforderlich — bitte erneut anmelden oder ein neues Zertifikat ausstellen."}
	case "client_certificate_invalid":
		return &certError{code: e.Code, message: "Client-Zertifikat ungültig — bitte erneut anmelden oder ein neues Zertifikat ausstellen."}
	}
	// The token is gone: the session ends, the setup hint is shown.
	cx.endSession()
	cx.tokenRevoked = true
	return errNoDashboardToken
}

// endSession ends the browser session of the request (the cookie is
// deleted) and drops the pending one-time values of that session.
func (cx *Context) endSession() {
	_ = cx.srv.accounts().Logout(cx.Session.ID)
	deleteCookie(cx.W, sessionCookie)
	deleteCookie(cx.W, csrfCookie)
	cx.srv.dropOneShots(cx.Session.ID, cx.Session.Username)
}

// APIJSON calls API and decodes a JSON answer into v; ok is false for a
// non-2xx answer (the body stays available via API/parseAPIError).
func (cx *Context) APIJSON(method, path string, query url.Values, body any, v any) (bool, error) {
	var raw []byte
	if body != nil {
		enc, err := json.Marshal(body)
		if err != nil {
			return false, err
		}
		raw = enc
	}
	status, out, err := cx.API(method, path, query, raw)
	if err != nil {
		return false, err
	}
	if status < 200 || status > 299 {
		return false, nil
	}
	if v != nil && len(out) > 0 {
		if err := json.Unmarshal(out, v); err != nil {
			return false, err
		}
	}
	return true, nil
}

// dispatchRequest builds the inner request of one in-process dispatch: it
// carries the browser's context (cancellation) and, when a body exists, a
// JSON content type — nothing else of the browser request (Dispatch builds
// the real inner request from scratch).
func dispatchRequest(outer *http.Request, method, path string, query url.Values, body []byte) (*http.Request, error) {
	u := &url.URL{Path: path, RawQuery: query.Encode()}
	req := &http.Request{
		Method:     method,
		URL:        u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
	}
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Body = http.NoBody
	}
	// The stamps Caddy put on the browser request travel with the
	// programmatic call: the operator's address (audit rows of dashboard
	// actions) and the client-certificate identity. Without the serial
	// stamp the in-process dispatch marks the request "no certificate
	// presented", and on a host with mtls_mode required the binding
	// answers 401 — which the dashboard rightly treats as a revoked token
	// and ends the session (found live on test-03: every second page
	// redirected to the login). The dashboard listener is loopback-only
	// and Caddy overwrites these headers on its site (verified at start),
	// so they are trusted exactly like on the loopback API listener.
	for _, h := range []string{"X-Real-IP", "X-Aiploy-Client-Serial", "X-Aiploy-Client-Fingerprint", "X-Aiploy-Proxy-Generation"} {
		if v := outer.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	req.RemoteAddr = outer.RemoteAddr
	return req.WithContext(outer.Context()), nil
}

// dispatchRecorder collects one in-process dispatch answer.
type dispatchRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
	wrote  bool
}

func (d *dispatchRecorder) Header() http.Header { return d.header }

func (d *dispatchRecorder) Write(p []byte) (int, error) {
	if d.status == 0 {
		d.status = http.StatusOK
	}
	d.wrote = true
	return d.body.Write(p)
}

func (d *dispatchRecorder) WriteHeader(code int) {
	if d.status == 0 {
		d.status = code
	}
	d.wrote = true
}

// contextOf builds the Context of a registered route; ok is false when the
// answer is already written (no session — defensive, the pipeline redirects
// first — or a rejected path parameter).
func (s *Server) contextOf(w http.ResponseWriter, r *http.Request, route string) (*Context, bool) {
	sess, ok := sessionFrom(r)
	if !ok {
		s.plainError(w, r, http.StatusForbidden, "Zugriff verweigert", "Keine Sitzung.")
		return nil, false
	}
	params, ok := paramsOf(r, route)
	if !ok {
		s.plainError(w, r, http.StatusBadRequest, "Ungültige Anfrage", "Der Pfad enthält ungültige Zeichen.")
		return nil, false
	}
	cx := &Context{W: w, R: r, Session: sess, Params: params, srv: s}
	cx.flash = func(level, message string) { setFlash(w, level, message) }
	return cx, true
}

func (s *Server) wrapPage(route, view string, fn PageFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cx, ok := s.contextOf(w, r, route)
		if !ok {
			return
		}
		data, err := fn(w, r, cx)
		if err != nil {
			if errors.Is(err, ErrSkipRender) {
				return // the handler wrote its own response
			}
			s.renderHandlerError(cx, err)
			return
		}
		if cx.tokenRevoked {
			s.renderSetupRequired(w, r)
			return
		}
		s.renderPage(cx, view, data)
	}
}

func (s *Server) wrapAction(route string, fn ActionFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cx, ok := s.contextOf(w, r, route)
		if !ok {
			return
		}
		target, err := fn(cx)
		if err != nil {
			if cx.tokenRevoked {
				// The token died during the action: show the setup hint
				// instead of a redirect that would loop.
				s.renderSetupRequired(w, r)
				return
			}
			var ce *certError
			if errors.As(err, &ce) {
				// The browser certificate is missing or invalid: the
				// session stays, the page asks for a new certificate.
				s.renderCertRequired(w, r, ce.code, ce.message)
				return
			}
			message := "Aktion fehlgeschlagen."
			var fe *failError
			if errors.As(err, &fe) && fe.message != "" {
				message = fe.message
			}
			setFlash(w, "error", message)
			if target == "" {
				target = s.actionFallback(r, cx.HostID())
			}
			// The typed (non-secret) inputs survive on the server and are
			// shown once on the redirect target (form.go).
			s.saveForm(cx.Session.ID, target, cx.R.PostForm)
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		if target == "" {
			target = s.actionFallback(r, cx.HostID())
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

func (s *Server) wrapJSON(route string, fn JSONFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cx, ok := s.contextOf(w, r, route)
		if !ok {
			return
		}
		v, err := fn(cx)
		if err == nil && cx.tokenRevoked {
			err = errNoDashboardToken
		}
		if err != nil {
			var fe *failError
			var ce *certError
			switch {
			case errors.As(err, &fe):
				writeJSONBody(w, fe.status, map[string]any{
					"error": map[string]any{"code": fe.code, "message": fe.message, "hint": fe.hint},
				})
			case errors.As(err, &ce):
				writeJSONBody(w, http.StatusUnauthorized, map[string]any{
					"error": map[string]any{"code": ce.code, "message": ce.message, "hint": ""},
				})
			case errors.Is(err, errNoDashboardToken):
				writeJSONBody(w, http.StatusUnauthorized, map[string]any{
					"error": map[string]any{"code": "setup_required", "message": setupHintText, "hint": ""},
				})
			default:
				writeJSONBody(w, http.StatusInternalServerError, map[string]any{
					"error": map[string]any{"code": "internal", "message": "Interner Fehler.", "hint": ""},
				})
			}
			return
		}
		writeJSONBody(w, http.StatusOK, v)
	}
}

func writeJSONBody(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// renderHandlerError renders a failed page handler: Fail errors with their
// status and message, a certificate problem with the dedicated page,
// everything else as a plain 500 (no internals leak).
func (s *Server) renderHandlerError(cx *Context, err error) {
	var fe *failError
	if errors.As(err, &fe) {
		s.plainError(cx.W, cx.R, fe.status, "Fehler", fe.message)
		return
	}
	var ce *certError
	if errors.As(err, &ce) {
		s.renderCertRequired(cx.W, cx.R, ce.code, ce.message)
		return
	}
	if errors.Is(err, errNoDashboardToken) {
		s.renderSetupRequired(cx.W, cx.R)
		return
	}
	s.plainError(cx.W, cx.R, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
}
