package dashboard

// Tests of the page/action/JSON registration API (phase D, spec 07 §3) with
// tiny example pages. The examples live ONLY in the tests: they are
// registered on the test server and removed again with it — the production
// binary carries no example page; the page lanes register the real pages.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aiploy/internal/hosts"
)

const exampleTmpl = `{{define "page-title"}}Beispiel{{end}}
{{define "content"}}<h1>Beispiel</h1>
<p id="name">{{.Data.Name}}</p>
<p id="host">{{.Data.Host}}</p>{{end}}`

const hostpageTmpl = `{{define "page-title"}}Hostseite{{end}}
{{define "content"}}<p id="hostid">{{.Data.Host}}</p>{{end}}`

// fakeHosts stands in for the attached-host manager in the tests. It
// records the target and refuses paths like the real allowlist does.
type fakeHosts struct {
	lastPath  string
	lastQuery string
}

func (f *fakeHosts) Do(hostID, method, path string, query url.Values, body []byte, maxBytes int64) (int, []byte, error) {
	f.lastPath = path
	f.lastQuery = query.Encode()
	if strings.Contains(path, "/refused") {
		return 0, nil, hosts.ErrNotAllowed
	}
	return http.StatusOK, []byte(`{"overview":true}`), nil
}

func (f *fakeHosts) List() ([]hosts.Entry, error) {
	return []hosts.Entry{{ID: "edge-1", Name: "edge"}}, nil
}

// TestRegistrationAPIPageActionJSON exercises the whole contract: params,
// HostID, redirects, flashes, JSON and the method set.
func TestRegistrationAPIPageActionJSON(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.srv.setTemplate("example.html", exampleTmpl); err != nil {
		t.Fatal(err)
	}
	if err := env.srv.setTemplate("hostpage.html", hostpageTmpl); err != nil {
		t.Fatal(err)
	}
	env.srv.Page("/example/{name}", "example.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		return map[string]any{"Name": cx.Params["name"], "Host": cx.HostID()}, nil
	})
	env.srv.Page("/hostpages/{id}", "hostpage.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		return map[string]any{"Host": cx.HostID()}, nil
	})
	env.srv.Action("/example/{name}/touch", func(cx *Context) (string, error) {
		return "/example/" + cx.Params["name"], nil
	})
	env.srv.Action("/example/{name}/break", func(cx *Context) (string, error) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Das ging schief.", "")
	})
	env.srv.JSON("/example/{name}/poll", func(cx *Context) (any, error) {
		return map[string]any{"state": "run"}, nil
	})
	env.srv.JSON("/example/{name}/fail", func(cx *Context) (any, error) {
		return nil, cx.Fail(http.StatusServiceUnavailable, "busy", "Warte.", "gleich nochmal")
	})
	env.start()
	env.seedAndLogin()

	// Page: the params arrive, HostID falls back to "local" for hostless
	// routes.
	st, _, body := env.c.get("/example/werk", nil)
	if st != http.StatusOK {
		t.Fatalf("example page: %d", st)
	}
	if !strings.Contains(body, "werk") || !strings.Contains(body, ">local<") {
		t.Errorf("example page wrong: %s", body)
	}
	// A host-scoped route: HostID is the {id} parameter.
	st, _, body = env.c.get("/hostpages/edge-1", nil)
	if st != http.StatusOK || !strings.Contains(body, "edge-1") {
		t.Fatalf("host page: %d %s", st, body)
	}
	// A parameter that could change a path shape is refused.
	if st, _, _ = env.c.get("/example/a%2Fb", nil); st != http.StatusBadRequest {
		t.Errorf("path-crossing parameter: %d, want 400", st)
	}

	csrf := env.c.sessionCSRF()

	// Action success: 303 to the returned path.
	st, hdr, _ := env.c.post("/example/werk/touch", url.Values{"_csrf": {csrf}}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/example/werk" {
		t.Fatalf("action: %d %q", st, hdr.Get("Location"))
	}
	// A GET on an action route never changes state: 405.
	if st, _, _ = env.c.get("/example/werk/touch", nil); st != http.StatusMethodNotAllowed {
		t.Fatalf("GET on action: %d", st)
	}

	// Action failure: the message becomes the flash of the redirect target
	// (the same-origin Referer selects the target page).
	st, hdr, _ = env.c.post("/example/werk/break", url.Values{"_csrf": {csrf}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/example/werk"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/example/werk" {
		t.Fatalf("failing action: %d %q", st, hdr.Get("Location"))
	}
	st, _, body = env.c.get("/example/werk", nil)
	if st != http.StatusOK || !strings.Contains(body, "Das ging schief.") {
		t.Errorf("the flash of the failed action is missing: %d %s", st, body)
	}
	if !strings.Contains(body, `class="flash error"`) {
		t.Errorf("the flash is not rendered with the error level: %s", body)
	}

	// JSON endpoints: GET only, the Fail error keeps its status and shape.
	st, hdr, body = env.c.get("/example/werk/poll", nil)
	if st != http.StatusOK || !strings.Contains(body, `"state":"run"`) {
		t.Errorf("poll: %d %s", st, body)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Errorf("poll content type: %q", hdr.Get("Content-Type"))
	}
	st, _, body = env.c.get("/example/werk/fail", nil)
	if st != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"busy"`) || !strings.Contains(body, "Warte.") {
		t.Errorf("failing poll: %d %s", st, body)
	}
}

// TestPendingBannerAndNav: the layout shows the nav, the flash area and the
// pending-switch banner (when the orchestrator wires Pending).
func TestPendingBannerAndNav(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Pending = func() map[string]any {
			return map[string]any{"changes": map[string]string{"tls_mode": "acme"}, "generation": "g1"}
		}
	})
	env.srv.hosts = &fakeHosts{} // the switcher lists local + attached
	env.start()
	env.seedAndLogin()
	_, _, body := env.c.get("/account", nil)
	for _, want := range []string{
		"Ungesicherte Konfigurationsänderung",
		"/hosts/local/settings/pending",
		"Projekte", "Token &amp; mTLS", "GitHub-App", "Einstellungen", "Logs", "Audit", "Metriken", "Konto", "Abmelden",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the layout misses %q", want)
		}
	}
	// Host switcher: local plus the attached hosts (from List()).
	if !strings.Contains(body, "/hosts/local") || !strings.Contains(body, "/hosts/edge-1") {
		t.Errorf("the host switcher misses an entry: %s", body)
	}
	// Without a pending switch the banner is absent.
	env.srv.cfg.Pending = nil
	_, _, body = env.c.get("/account", nil)
	if strings.Contains(body, "Ungesicherte Konfigurationsänderung") {
		t.Error("the banner shows without a pending switch")
	}
}

// TestUnauthenticatedRedirects: every non-public path redirects — to /setup
// while no account exists, to /login afterwards.
func TestUnauthenticatedRedirects(t *testing.T) {
	env := newTestEnv(t, nil).start()
	if st, hdr, _ := env.c.get("/account", nil); st != http.StatusSeeOther || hdr.Get("Location") != "/setup" {
		t.Fatalf("no account: %d %q", st, hdr.Get("Location"))
	}
	seedAccount(env.t, env.st)
	if st, hdr, _ := env.c.get("/account", nil); st != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("with account: %d %q", st, hdr.Get("Location"))
	}
	// POSTs redirect the same way (no 403 for the missing CSRF).
	if st, hdr, _ := env.c.post("/account/password", nil, nil); st != http.StatusSeeOther || hdr.Get("Location") != "/login" {
		t.Fatalf("unauthenticated POST: %d %q", st, hdr.Get("Location"))
	}
	// Static and the form pages are public.
	if st, _, _ := env.c.get("/static/static.css", nil); st != http.StatusOK {
		t.Fatalf("static: %d", st)
	}
}

// TestHostSwitcherWithoutManager: without a hosts manager only local is
// offered.
func TestHostSwitcherWithoutManager(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	_, _, body := env.c.get("/account", nil)
	if strings.Contains(body, "/hosts/edge-1") {
		t.Error("the switcher offers a host without a manager")
	}
	if !strings.Contains(body, "/hosts/local") {
		t.Error("the switcher misses local")
	}
}

// TestRemoteHostDispatchViaAllowlist: cx.API for an attached host goes
// through hosts.Do (the fake records the path), a refused path is an error.
func TestRemoteHostDispatchViaAllowlist(t *testing.T) {
	env := newTestEnv(t, nil)
	fh := &fakeHosts{}
	env.srv.hosts = fh
	env.srv.JSON("/remote/{id}/poll", func(cx *Context) (any, error) {
		ok, err := cx.APIJSON(http.MethodGet, "overview", url.Values{"a": {"1"}}, nil, &map[string]any{})
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": ok}, nil
	})
	env.srv.JSON("/remote/{id}/bad", func(cx *Context) (any, error) {
		_, _, err := cx.API(http.MethodGet, "refused/path", nil, nil)
		return nil, err
	})
	env.start()
	env.seedAndLogin()

	st, _, body := env.c.get("/remote/edge-1/poll", nil)
	if st != http.StatusOK {
		t.Fatalf("remote poll: %d %s", st, body)
	}
	if fh.lastPath != "/v1/overview" || fh.lastQuery != "a=1" {
		t.Fatalf("remote path: %q?%q", fh.lastPath, fh.lastQuery)
	}
	// A path the allowlist refuses: fail closed, the endpoint answers an
	// error (500-shaped, never a silent success).
	st, _, body = env.c.get("/remote/edge-1/bad", nil)
	if st == http.StatusOK {
		t.Fatalf("a refused path succeeded: %d %s", st, body)
	}
}
