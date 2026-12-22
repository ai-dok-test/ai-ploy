package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDispatchRequestCarriesTheStamps: the programmatic API call of a page
// carries the operator's address and the client-certificate stamps of the
// browser request (found live on test-03 with mtls_mode required: without
// the serial the in-process dispatch answered 401 and every page ended the
// session).
func TestDispatchRequestCarriesTheStamps(t *testing.T) {
	outer := httptest.NewRequest(http.MethodGet, "/hosts/local", nil)
	outer.Header.Set("X-Real-IP", "203.0.113.9")
	outer.Header.Set("X-Aiploy-Client-Serial", "12345")
	outer.Header.Set("X-Aiploy-Client-Fingerprint", "aabb")
	outer.Header.Set("X-Aiploy-Proxy-Generation", "gen1")
	outer.Header.Set("Cookie", "session=secret")
	outer.Header.Set("Authorization", "Bearer forged")
	outer.RemoteAddr = "127.0.0.1:40000"
	req, err := dispatchRequest(outer, http.MethodGet, "/v1/whoami", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]string{
		"X-Real-IP": "203.0.113.9", "X-Aiploy-Client-Serial": "12345",
		"X-Aiploy-Client-Fingerprint": "aabb", "X-Aiploy-Proxy-Generation": "gen1",
	} {
		if got := req.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
	for _, h := range []string{"Cookie", "Authorization"} {
		if got := req.Header.Get(h); got != "" {
			t.Errorf("%s reached the dispatch request: %q", h, got)
		}
	}
	if req.RemoteAddr != "127.0.0.1:40000" {
		t.Errorf("RemoteAddr = %q", req.RemoteAddr)
	}
	// Without a stamped address the peer address is what the API uses.
	plain := httptest.NewRequest(http.MethodGet, "/hosts/local", nil)
	plain.RemoteAddr = "127.0.0.1:40001"
	req2, _ := dispatchRequest(plain, http.MethodGet, "/v1/whoami", nil, nil)
	if req2.Header.Get("X-Real-IP") != "" || req2.RemoteAddr != "127.0.0.1:40001" {
		t.Errorf("unstamped request: X-Real-IP=%q RemoteAddr=%q", req2.Header.Get("X-Real-IP"), req2.RemoteAddr)
	}
	_ = strings.TrimSpace
}
