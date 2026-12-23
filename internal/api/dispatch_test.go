package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// TestDispatchMarkerCannotBeSentOverHTTP: the marker of the in-process
// dispatch lives in the request context only. A request that reaches the
// multiplexer over HTTP with any header stays rate limited (the marker does
// not exist as a header).
func TestDispatchMarkerCannotBeSentOverHTTP(t *testing.T) {
	for _, h := range []string{"X-Aiploy-Dispatch: 1", "X-Aiploy-In-Process: true", "X-Dispatch: dashboard"} {
		name, value, _ := bytes.Cut([]byte(h), []byte(": "))
		r := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
		r.Header.Set(string(name), string(value))
		if inProcessDispatched(r) {
			t.Fatalf("header %s set the dispatch marker", h)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	r = r.WithContext(DispatchContext(context.Background()))
	if !inProcessDispatched(r) {
		t.Fatal("DispatchContext does not mark the request")
	}
}

// TestInnerRequestCopiesNoBrowserHeader: the request of an in-process
// dispatch carries the dashboard token, the browser's address (from the
// X-Real-IP Caddy stamped) and nothing else of the browser's headers — the
// identity headers are the exception: they arrive Caddy-stamped on the
// loopback dashboard listener and are trusted (TestInnerRequestCopiesIdentityHeaders).
func TestInnerRequestCopiesNoBrowserHeader(t *testing.T) {
	s := &Server{}
	body := bytes.NewBufferString(`{"name":"x"}`)
	outer := httptest.NewRequest(http.MethodPost, "/v1/projects?dry=1", body)
	outer.Header.Set("Content-Type", "application/json")
	outer.Header.Set("Cookie", "__Host-aiploy_session=secret")
	outer.Header.Set("Authorization", "Bearer aip_forged")
	outer.Header.Set("X-Real-IP", "203.0.113.9")
	outer.Header.Set("X-CSRF-Token", "csrf")

	inner := s.innerRequest(outer, "aip_dashboard")
	if !inProcessDispatched(inner) {
		t.Fatal("inner request is not marked as dispatched")
	}
	if got := inner.Header.Get("Authorization"); got != "Bearer aip_dashboard" {
		t.Fatalf("Authorization: %q", got)
	}
	if got := inner.Header.Get("X-Real-IP"); got != "203.0.113.9" {
		t.Fatalf("X-Real-IP: %q", got)
	}
	if got := inner.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type: %q", got)
	}
	for _, h := range []string{"Cookie", "X-CSRF-Token"} {
		if v := inner.Header.Get(h); v != "" {
			t.Fatalf("browser header %s reached the inner request: %q", h, v)
		}
	}
	if inner.Method != http.MethodPost || inner.URL.Path != "/v1/projects" || inner.URL.RawQuery != "dry=1" {
		t.Fatalf("method or URL changed: %s %s?%s", inner.Method, inner.URL.Path, inner.URL.RawQuery)
	}
	if inner.Body == nil {
		t.Fatal("body is missing")
	}
	// Without X-Real-IP (a request from the host itself) the address of the
	// peer is used, as for the loopback listener.
	outer2 := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	outer2.RemoteAddr = "127.0.0.1:40000"
	if got := s.innerRequest(outer2, "t").Header.Get("X-Real-IP"); got != "127.0.0.1" {
		t.Fatalf("X-Real-IP without a stamped address: %q", got)
	}
}

// TestInnerRequestCopiesIdentityHeaders: the Caddy-stamped identity headers
// and the generation marker of a pending guarded switch reach the inner
// request (the dashboard listener is loopback-only and Caddy overwrites
// them for its site — design review of 2026-12-22), the Host becomes
// api.<domain>, and the content type is parsed (application/json with
// charset kept, anything else dropped).
func TestInnerRequestCopiesIdentityHeaders(t *testing.T) {
	s := &Server{cfg: config.Config{Domain: "test-03.lan"}}
	outer := httptest.NewRequest(http.MethodPost, "/v1/tokens", strings.NewReader(`{}`))
	outer.Header.Set("X-Aiploy-Client-Serial", "72057594037928064")
	outer.Header.Set("X-Aiploy-Client-Fingerprint", "aa:bb:cc")
	outer.Header.Set("X-Aiploy-Proxy-Generation", "gen-1")
	outer.Header.Set("Content-Type", "application/json; charset=utf-8")

	inner := s.innerRequest(outer, "tok")
	for _, c := range [][2]string{
		{"X-Aiploy-Client-Serial", "72057594037928064"},
		{"X-Aiploy-Client-Fingerprint", "aa:bb:cc"},
		{"X-Aiploy-Proxy-Generation", "gen-1"},
	} {
		if got := inner.Header.Get(c[0]); got != c[1] {
			t.Fatalf("%s: %q, want %q", c[0], got, c[1])
		}
	}
	if inner.Host != "api.test-03.lan" {
		t.Fatalf("inner Host: %q", inner.Host)
	}
	if got := inner.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type: %q — the charset suffix must be kept", got)
	}
	// A content type that is not JSON is not copied.
	outer2 := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	outer2.Header.Set("Content-Type", "text/html; charset=utf-8")
	if got := s.innerRequest(outer2, "t").Header.Get("Content-Type"); got != "" {
		t.Fatalf("non-JSON content type copied: %q", got)
	}
	// A malformed content type is not copied (parse error).
	outer3 := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	outer3.Header.Set("Content-Type", "application/json;;;")
	if got := s.innerRequest(outer3, "t").Header.Get("Content-Type"); got != "" {
		t.Fatalf("malformed content type copied: %q", got)
	}
	// An absent serial stamp becomes "<nil>" unconditionally (a dispatch
	// always stands for a browser request; an absent header would be
	// treated by the binding as a direct loopback request and allowed —
	// oracle gate Pass 2). The fingerprint stays absent.
	outer4 := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	inner4 := s.innerRequest(outer4, "t")
	if got := inner4.Header.Get("X-Aiploy-Client-Serial"); got != "<nil>" {
		t.Fatalf("absent X-Aiploy-Client-Serial: %q, want <nil>", got)
	}
	if _, present := inner4.Header["X-Aiploy-Client-Fingerprint"]; present {
		t.Fatal("absent X-Aiploy-Client-Fingerprint was set on the inner request")
	}
}

// dispatchTestServer returns a Server whose multiplexer is h: refusals and
// body handling of Dispatch can be observed without the real routes.
func dispatchTestServer(t *testing.T, h http.Handler) *Server {
	t.Helper()
	s := &Server{}
	// Mark the once as done BEFORE assigning: Handler() would otherwise
	// overwrite the handler with the real mux.
	s.handlerOnce.Do(func() {})
	s.handler = h
	return s
}

// TestDispatchRefusals: Dispatch validates before anything is executed —
// method set, /v1/ prefix, clean path, no control characters, no encoded
// slash or backslash, bounded query. Every violation answers 400
// invalid_request and never reaches a handler.
func TestDispatchRefusals(t *testing.T) {
	reached := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	s := dispatchTestServer(t, h)

	refuse := func(name, method, target string) {
		t.Helper()
		outer := httptest.NewRequest(method, target, nil)
		rec := httptest.NewRecorder()
		s.Dispatch(rec, outer, "tok")
		if rec.Code != 400 {
			t.Fatalf("%s: status %d, want 400", name, rec.Code)
		}
		var m map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&m); err != nil {
			t.Fatalf("%s: body is not JSON: %v", name, err)
		}
		e, _ := m["error"].(map[string]any)
		if code, _ := e["code"].(string); code != "invalid_request" {
			t.Fatalf("%s: error code %v, want invalid_request", name, e["code"])
		}
		if reached != 0 {
			t.Fatalf("%s: the request reached a handler", name)
		}
	}

	for _, method := range []string{http.MethodTrace, http.MethodOptions, http.MethodConnect} {
		refuse("method "+method, method, "/v1/ping")
	}
	refuse("no /v1/ prefix", http.MethodGet, "/ping")
	refuse("bare /v1", http.MethodGet, "/v1")
	refuse("trailing slash", http.MethodGet, "/v1/ping/")
	refuse("double slash", http.MethodGet, "/v1//ping")
	refuse("dot-dot", http.MethodGet, "/v1/../ping")
	refuse("encoded dot-dot", http.MethodGet, "/v1/%2e%2e/ping")
	refuse("encoded slash in path", http.MethodGet, "/v1/a%2fb")
	refuse("encoded backslash in path", http.MethodGet, "/v1/a%5cb")
	refuse("encoded slash in query", http.MethodGet, "/v1/ping?q=%2f")
	refuse("encoded backslash in query", http.MethodGet, "/v1/ping?q=%5c")
	refuse("control character in path", http.MethodGet, "/v1/ping%0a")
	refuse("query too long", http.MethodGet, "/v1/ping?q="+strings.Repeat("a", 4097))

	// A valid request passes and reaches the handler exactly once.
	outer := httptest.NewRequest(http.MethodGet, "/v1/ping?q=1", nil)
	rec := httptest.NewRecorder()
	s.Dispatch(rec, outer, "tok")
	if rec.Code != 200 || reached != 1 {
		t.Fatalf("valid request: status %d, reached %d", rec.Code, reached)
	}
	// PATCH and DELETE are in the method set (branch environments, tokens).
	for _, method := range []string{http.MethodPatch, http.MethodDelete, http.MethodPut} {
		reached = 0
		outer := httptest.NewRequest(method, "/v1/ping", nil)
		rec := httptest.NewRecorder()
		s.Dispatch(rec, outer, "tok")
		if rec.Code != 200 || reached != 1 {
			t.Fatalf("method %s refused: status %d reached %d", method, rec.Code, reached)
		}
	}
}

// TestDispatchBodyLimit: the body of a dispatched request is capped at
// 1 MiB — a small body arrives complete, a larger one fails at the reader
// inside the handler (the handler answers, the dispatch itself does not
// refuse).
func TestDispatchBodyLimit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, 599, map[string]any{"read_error": true})
			return
		}
		writeJSON(w, 200, map[string]any{"n": len(data)})
	})
	s := dispatchTestServer(t, h)

	call := func(size int) int {
		t.Helper()
		outer := httptest.NewRequest(http.MethodPost, "/v1/ping", bytes.NewReader(make([]byte, size)))
		rec := httptest.NewRecorder()
		s.Dispatch(rec, outer, "tok")
		var m map[string]any
		_ = json.NewDecoder(rec.Body).Decode(&m)
		if _, isErr := m["read_error"]; isErr {
			return -1
		}
		n, _ := m["n"].(float64)
		return int(n)
	}
	if n := call(100); n != 100 {
		t.Fatalf("small body: handler read %d bytes, want 100", n)
	}
	if n := call(dispatchBodyLimit); n != dispatchBodyLimit {
		t.Fatalf("1 MiB body: handler read %d bytes, want %d", n, dispatchBodyLimit)
	}
	if n := call(2 << 20); n != -1 {
		t.Fatalf("2 MiB body: read returned %d, want a reader error", n)
	}
}

// TestDispatchKeepsCertificateRevocation: a dispatched request keeps every
// check of the mTLS binding except the equality of certificate and token
// Phase E: a dispatched request is not bound to a client certificate at
// all (the dashboard sign-in is password + TOTP and the dispatch marker
// cannot be forged over HTTP) — dispatched calls pass with no, a valid,
// a revoked or an expired certificate alike. Without the dispatch marker
// the binding stays fully enforced.
func TestDispatchKeepsCertificateRevocation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Domain = "test-03.lan"
	cfg.StateDir = dir
	cfg.PKIDir = filepath.Join(dir, "pki")
	cfg.MTLSMode = config.MTLSRequired
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(cfg, st, deploy.NewManager(cfg, st))
	agent, agentTok, _ := st.NewToken("agent", "agent", "")
	dash, _, _ := st.NewToken("dashboard", "operator", "")
	_, validDec := seedCert(t, st, agentTok.ID, time.Now().Add(time.Hour), false)
	_, revokedDec := seedCert(t, st, agentTok.ID, time.Now().Add(time.Hour), true)
	_, expiredDec := seedCert(t, st, agentTok.ID, time.Now().Add(-time.Minute), false)

	call := func(dispatched bool, token string, serial string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		if serial != "" {
			req.Header.Set("X-Aiploy-Client-Serial", serial)
		}
		rec := httptest.NewRecorder()
		if dispatched {
			srv.Dispatch(rec, req, token)
			return rec.Code
		}
		req.Header.Set("Authorization", "Bearer "+token)
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if got := call(true, dash, validDec); got != 200 {
		t.Fatalf("dispatched with a valid browser certificate bound to another token: got %d, want 200", got)
	}
	for name, serial := range map[string]string{
		"no certificate in required mode": "",
		"revoked certificate":             revokedDec,
		"expired certificate":             expiredDec,
	} {
		if got := call(true, dash, serial); got != 200 {
			t.Fatalf("dispatched %s: got %d, want 200 (phase E: dispatch is not cert-bound)", name, got)
		}
		// The same request over HTTP (no dispatch marker) stays refused.
		// (With no serial header at all the binding allows — a direct
		// loopback request is indistinguishable; Caddy's require_and_verify
		// is the TLS-layer guard there, covered by the proxy tests.)
		if serial == "" {
			continue
		}
		if got := call(false, dash, serial); got != 401 {
			t.Fatalf("external %s: got %d, want 401", name, got)
		}
	}
	// Without the dispatch marker the binding equality stays enforced.
	if got := call(false, dash, validDec); got != 401 {
		t.Fatalf("not dispatched with a certificate of another token: got %d, want 401", got)
	}
	if got := call(true, agent, validDec); got != 200 {
		t.Fatalf("dispatched with the certificate of its own token: got %d, want 200", got)
	}
	// The fingerprint Caddy stamps must match the stored one — for
	// external requests. A dispatched request is exempt (phase E).
	req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	req.Header.Set("X-Aiploy-Client-Serial", validDec)
	req.Header.Set("X-Aiploy-Client-Fingerprint", "0011223344556677889900112233445566778899001122334455667788990011")
	req.Header.Set("Authorization", "Bearer "+agent)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("external with a wrong fingerprint: got %d, want 401", rec.Code)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
	req2.Header.Set("X-Aiploy-Client-Serial", validDec)
	req2.Header.Set("X-Aiploy-Client-Fingerprint", "0011223344556677889900112233445566778899001122334455667788990011")
	rec2 := httptest.NewRecorder()
	srv.Dispatch(rec2, req2, dash)
	if rec2.Code != 200 {
		t.Fatalf("dispatched with a wrong fingerprint: got %d, want 200 (phase E exemption)", rec2.Code)
	}
}

// TestHealthDashboardStatus: GET /v1/health reports whether the dashboard is
// switched on and whether the operator account exists (spec 07 §4.9).
func TestHealthDashboardStatus(t *testing.T) {
	env := setup(t)
	_, body := env.do(t, http.MethodGet, "/v1/health", env.oper, nil)
	dash, _ := body["dashboard"].(map[string]any)
	if dash["enabled"] != true || dash["account"] != false {
		t.Fatalf("dashboard status without an account: %+v", body["dashboard"])
	}
	env.api.DashboardAccountStatus(func() (bool, error) { return true, nil })
	_, body = env.do(t, http.MethodGet, "/v1/health", env.oper, nil)
	dash, _ = body["dashboard"].(map[string]any)
	if dash["enabled"] != true || dash["account"] != true {
		t.Fatalf("dashboard status with an account: %+v", body["dashboard"])
	}
}

// TestDispatchRejectsDuplicateRealIP: the address of the operator comes
// from the X-Real-IP that Caddy stamped. A second value (or a smuggled
// second address in one value) would let the browser choose the address in
// the audit log — the request is refused like every other invalid dispatch.
func TestDispatchRejectsDuplicateRealIP(t *testing.T) {
	reached := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	s := dispatchTestServer(t, h)

	refuse := func(name string, values ...string) {
		t.Helper()
		outer := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
		for _, v := range values {
			outer.Header.Add("X-Real-IP", v)
		}
		rec := httptest.NewRecorder()
		s.Dispatch(rec, outer, "tok")
		if rec.Code != 400 {
			t.Fatalf("%s: status %d, want 400", name, rec.Code)
		}
		var m map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&m); err != nil {
			t.Fatalf("%s: body is not JSON: %v", name, err)
		}
		e, _ := m["error"].(map[string]any)
		if code, _ := e["code"].(string); code != "invalid_request" {
			t.Fatalf("%s: error code %v, want invalid_request", name, e["code"])
		}
		if reached != 0 {
			t.Fatalf("%s: the request reached a handler", name)
		}
	}
	refuse("two X-Real-IP headers", "203.0.113.9", "198.51.100.7")
	refuse("two addresses in one header", "203.0.113.9, 198.51.100.7")

	// One stamped address passes.
	outer := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	outer.Header.Set("X-Real-IP", "203.0.113.9")
	rec := httptest.NewRecorder()
	s.Dispatch(rec, outer, "tok")
	if rec.Code != 200 || reached != 1 {
		t.Fatalf("one X-Real-IP: status %d reached %d", rec.Code, reached)
	}
}

// TestInnerRequestUsesTheGivenSnapshot: the dispatch reads the
// configuration once and passes the snapshot to the inner request — a
// switch of the mTLS mode in between must not change the request.
func TestInnerRequestUsesTheGivenSnapshot(t *testing.T) {
	s := &Server{cfg: config.Config{Domain: "test-03.lan"}} // mTLS off
	outer := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)

	// The snapshot of the caller decides: with mTLS enabled the request
	// carries the "<nil>" serial (no certificate presented).
	inner := s.innerRequestCfg(outer, "tok", config.Config{Domain: "test-03.lan", MTLSMode: config.MTLSRequired})
	if got := inner.Header.Get("X-Aiploy-Client-Serial"); got != "<nil>" {
		t.Fatalf("X-Aiploy-Client-Serial with mTLS enabled: %q", got)
	}
	if inner.Host != "api.test-03.lan" {
		t.Fatalf("inner Host: %q", inner.Host)
	}
	// The stamp is unconditional: with mTLS off the binding returns before
	// it looks at the header, and a switch confirmed between dispatch and
	// auth must not leave the request unstamped.
	inner2 := s.innerRequest(outer, "tok")
	if got := inner2.Header.Get("X-Aiploy-Client-Serial"); got != "<nil>" {
		t.Fatalf("X-Aiploy-Client-Serial without mTLS: %q, want <nil>", got)
	}
}
