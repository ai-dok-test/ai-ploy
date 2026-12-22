package api

import (
	"context"
	"mime"
	"net/http"
	"path"
	"strings"

	"aiploy/internal/config"
)

// In-process dispatch of the dashboard (phase D, spec 07 §1 and §2.2).
//
// The dashboard is a client of the REST API: for the local host its requests
// are executed on the same multiplexer as api.<domain> — same auth(), role
// checks and audit — instead of taking a detour over the loopback listener.
// Such a request carries a marker in its request CONTEXT. The marker is never
// read from a header, so no HTTP client can set it: a request that reaches
// the API over HTTP always goes through the per-token rate limits of spec 02.
//
// dispatchKey is the context key of the marker.
type dispatchKey struct{}

// DispatchContext returns ctx with the marker of an in-process dispatch.
// Only the dashboard's dispatcher may call it (it builds the inner request
// from scratch; see Dispatch).
func DispatchContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, dispatchKey{}, struct{}{})
}

// inProcessDispatched reports whether the request was dispatched in-process
// by the dashboard.
func inProcessDispatched(r *http.Request) bool {
	_, ok := r.Context().Value(dispatchKey{}).(struct{})
	return ok
}

// Limits of the in-process dispatch (spec 07 §7.1: request bodies at most
// 1 MiB; the query cap bounds work before any handler runs).
const (
	dispatchBodyLimit   = 1 << 20
	dispatchMaxQueryLen = 4096
)

// dispatchMethods is the method set of the API. Everything else — OPTIONS,
// TRACE, CONNECT — is refused before any handler runs.
var dispatchMethods = map[string]bool{
	http.MethodGet:    true,
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

// Dispatch executes one API request in-process on the server's multiplexer.
//
// outer supplies the method, the URL and the body. It is validated BEFORE
// anything is executed — method in the API's method set, path under /v1/,
// a clean path (path.Clean(p) == p, no "//" or ".." segments, no trailing
// slash), no control characters, no encoded slash or backslash
// (%2f/%2F/%5c) in RawPath or RawQuery, and a query of at most 4096
// characters; a violation answers 400 invalid_request and reaches no
// handler. The body is capped at 1 MiB with http.MaxBytesReader before the
// inner request is built (handlers decode with readJSON and answer 400 on
// the cut stream).
//
// The inner request is built from scratch — no header of the browser
// request is copied, except what Caddy stamped for the dashboard site:
//
//   - Authorization: Bearer <token> (the dashboard's own operator token; the
//     request fails with 401 like any other request when it was revoked);
//   - X-Real-IP: the browser's address, taken from outer's X-Real-IP (stamped
//     by Caddy for the dashboard site) or, when absent, from outer's
//     RemoteAddr — so audit entries of dashboard actions show the operator's
//     address and never an address the browser sent;
//   - X-Aiploy-Client-Serial (always, "<nil>" when Caddy stamped none),
//     X-Aiploy-Client-Fingerprint and X-Aiploy-Proxy-Generation when Caddy
//     stamped them on the outer request: the dashboard listener is
//     loopback-only and Caddy overwrites
//     these headers for its site, so the values are trusted exactly like on
//     the loopback API listener (client certificate binding and the
//     generation marker of a pending guarded switch). The binding then
//     decides on the stamp (401 client_certificate_required in the required
//     mode when the browser presented none); only the equality of
//     certificate and token is not checked for a dispatched request (the
//     browser certificate belongs to one of the operator's API tokens, see
//     mtlsBindingOK);
//   - Content-Type of outer, but only when it parses (mime.ParseMediaType)
//     as application/json — the original string is copied, so a
//     "; charset=utf-8" suffix is kept;
//   - Host "api."+domain, the virtual host the dispatched request acts on;
//   - the dispatch marker in the context.
//
// Cookies, a client-sent Authorization or X-Real-IP and the CSRF header
// never reach a handler this way. The response is written straight to w.
// The caller has already checked the browser session, the CSRF token and
// the Origin (spec 07 §2.2, §7.1).
func (s *Server) Dispatch(w http.ResponseWriter, outer *http.Request, token string) {
	if !dispatchRequestOK(w, outer) {
		return
	}
	// One snapshot for the whole dispatch: the mTLS mode must not change
	// between the build of the inner request and the binding check. With
	// two reads a switch in between could leave the inner request without
	// a serial stamp — it would then be treated as a direct loopback
	// request and skip the binding.
	cfg := s.Cfg()
	// Applied to the OUTER request before the clone: the inner request
	// shares the body reader.
	outer.Body = http.MaxBytesReader(w, outer.Body, dispatchBodyLimit)
	s.Handler().ServeHTTP(w, s.innerRequestCfg(outer, token, cfg))
}

// dispatchRequestOK validates one dispatch request. It returns false and
// has written 400 invalid_request when the request must not be executed.
func dispatchRequestOK(w http.ResponseWriter, r *http.Request) bool {
	bad := func(msg string) bool {
		writeErr(w, 400, "invalid_request", msg, "", nil)
		return false
	}
	if !dispatchMethods[r.Method] {
		return bad("Method not allowed")
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/v1/") {
		return bad("Path must start with /v1/")
	}
	if path.Clean(p) != p {
		return bad("Path must be clean (no //, .. or trailing slash)")
	}
	if hasControlChars(p) || hasControlChars(r.URL.RawQuery) {
		return bad("Path and query must not contain control characters")
	}
	if hasEncodedSeparator(r.URL.RawPath) || hasEncodedSeparator(r.URL.RawQuery) {
		return bad("Encoded slash or backslash is not allowed")
	}
	// The address of the operator comes from the X-Real-IP that Caddy
	// stamped. A second value would let a browser smuggle an address in
	// (the audit log and the per-IP limit would see the wrong one), so a
	// duplicated header is refused.
	if v := r.Header.Values("X-Real-IP"); len(v) > 1 || (len(v) == 1 && strings.Contains(v[0], ",")) {
		return bad("More than one X-Real-IP header is not allowed")
	}
	if len(r.URL.RawQuery) > dispatchMaxQueryLen {
		return bad("Query too long")
	}
	return true
}

// hasControlChars reports ASCII control characters (a decoded %0a/%01 in
// the path, or a raw one in the query).
func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// hasEncodedSeparator reports %2f, %2F or %5c (an encoded slash or
// backslash): a handler that decodes them would merge or escape path
// segments behind the router's back.
func hasEncodedSeparator(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

// innerRequest builds the request of an in-process dispatch (see Dispatch).
// It reads the configuration itself; Dispatch passes one snapshot to
// innerRequestCfg.
func (s *Server) innerRequest(outer *http.Request, token string) *http.Request {
	return s.innerRequestCfg(outer, token, s.Cfg())
}

// innerRequestCfg builds the request of an in-process dispatch with the
// given configuration snapshot (see Dispatch).
func (s *Server) innerRequestCfg(outer *http.Request, token string, cfg config.Config) *http.Request {
	ctx := DispatchContext(outer.Context())
	inner := outer.Clone(ctx)
	inner.Header = make(http.Header)
	inner.Trailer = nil
	inner.Host = "api." + cfg.Domain
	inner.Header.Set("Authorization", "Bearer "+token)
	ip := outer.Header.Get("X-Real-IP")
	if ip == "" {
		ip = clientIP(outer)
	}
	inner.Header.Set("X-Real-IP", ip)
	// The identity headers Caddy stamped on the dashboard site (see the
	// Dispatch comment): copied only when present, so a direct call without
	// a certificate keeps the header absent (the mtls binding treats a
	// missing header as a direct/loopback request).
	for _, h := range []string{"X-Aiploy-Client-Serial", "X-Aiploy-Client-Fingerprint", "X-Aiploy-Proxy-Generation"} {
		if v := outer.Header.Get(h); v != "" {
			inner.Header.Set(h, v)
		}
	}
	// A dispatch always stands for a browser request, so it always carries
	// the serial stamp: "<nil>" when the browser presented no certificate.
	// Unconditional on purpose: the snapshot read here and the one
	// mtlsBindingOK reads in auth() can differ (a guarded switch confirmed
	// in between), and an absent header would be treated there as a direct
	// loopback request and allowed (oracle gate Pass 2). With mTLS off the
	// binding returns before it ever looks at the header.
	if _, present := outer.Header["X-Aiploy-Client-Serial"]; !present {
		inner.Header.Set("X-Aiploy-Client-Serial", "<nil>")
	}
	// Parsed, not compared as a string: only a JSON body is forwarded, with
	// its original parameter suffix (charset=utf-8) kept — the handlers
	// re-parse the header.
	if ct := outer.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mt == "application/json" {
			inner.Header.Set("Content-Type", ct)
		}
	}
	return inner
}
