package api

import (
	"context"
	"net/http"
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

// Dispatch executes one API request in-process on the server's multiplexer.
//
// outer supplies the method, the URL (path and query, the path must start
// with /v1/), the content type and the body. The inner request is built from
// scratch — no header of the browser request is copied:
//
//   - Authorization: Bearer <token> (the dashboard's own operator token; the
//     request fails with 401 like any other request when it was revoked);
//   - X-Real-IP: the browser's address, taken from outer's X-Real-IP (stamped
//     by Caddy for the dashboard site) or, when absent, from outer's
//     RemoteAddr — so audit entries of dashboard actions show the operator's
//     address and never an address the browser sent;
//   - Content-Type of outer, when it is application/json;
//   - the dispatch marker in the context.
//
// Cookies, a client-sent Authorization or X-Real-IP and the identity headers
// of the mTLS binding (X-Aiploy-Client-*) never reach a handler this way.
//
// The response is written straight to w. The caller has already checked the
// browser session, the CSRF token and the Origin (spec 07 §2.2, §7.1).
func (s *Server) Dispatch(w http.ResponseWriter, outer *http.Request, token string) {
	s.Handler().ServeHTTP(w, s.innerRequest(outer, token))
}

// innerRequest builds the request of an in-process dispatch (see Dispatch).
func (s *Server) innerRequest(outer *http.Request, token string) *http.Request {
	ctx := DispatchContext(outer.Context())
	inner := outer.Clone(ctx)
	inner.Header = make(http.Header)
	inner.Trailer = nil
	inner.Header.Set("Authorization", "Bearer "+token)
	ip := outer.Header.Get("X-Real-IP")
	if ip == "" {
		ip = clientIP(outer)
	}
	inner.Header.Set("X-Real-IP", ip)
	if ct := outer.Header.Get("Content-Type"); ct == "application/json" {
		inner.Header.Set("Content-Type", ct)
	}
	return inner
}
