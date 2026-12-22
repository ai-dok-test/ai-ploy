package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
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
// X-Real-IP Caddy stamped) and nothing else of the browser's headers.
func TestInnerRequestCopiesNoBrowserHeader(t *testing.T) {
	s := &Server{}
	body := bytes.NewBufferString(`{"name":"x"}`)
	outer := httptest.NewRequest(http.MethodPost, "/v1/projects?dry=1", body)
	outer.Header.Set("Content-Type", "application/json")
	outer.Header.Set("Cookie", "__Host-aiploy_session=secret")
	outer.Header.Set("Authorization", "Bearer aip_forged")
	outer.Header.Set("X-Aiploy-Client-Serial", "DEADBEEF")
	outer.Header.Set("X-Aiploy-Client-Fingerprint", "aa")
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
	for _, h := range []string{"Cookie", "X-Aiploy-Client-Serial", "X-Aiploy-Client-Fingerprint", "X-CSRF-Token"} {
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
