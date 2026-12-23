package dashboard

// The preserved inputs of a failed submission (form.go): shown once on the
// redirect target, secrets never.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestValPrefersPreservedInput(t *testing.T) {
	pd := PageData{Form: map[string]string{"name": "typed"}}
	if got := pd.Val("name", "from-data"); got != "typed" {
		t.Errorf("Val = %q, want the preserved input", got)
	}
	if got := pd.Val("other", "from-data"); got != "from-data" {
		t.Errorf("Val(other) = %q, want the fallback", got)
	}
	if got := (PageData{}).Val("name", "from-data"); got != "from-data" {
		t.Errorf("Val without preserved inputs = %q, want the fallback", got)
	}
}

func TestFormFieldSkip(t *testing.T) {
	for _, name := range []string{"_csrf", "code", "confirm", "private_key", "value",
		"password", "old_password", "new_password", "access_password",
		"enroll_token", "operator_token"} {
		if !formFieldSkip(name) {
			t.Errorf("%s must never be preserved", name)
		}
	}
	for _, name := range []string{"name", "repo_url", "default_branch", "compose_path",
		"host", "username", "key", "label", "ttl_minutes", "scope_project", "token_id",
		"acme_email", "mtls_enroll_cidrs", "confirm_seconds", "app_id", "ref", "set_monitor_interval_sec"} {
		if formFieldSkip(name) {
			t.Errorf("%s should be preserved", name)
		}
	}
}

// TestFailedActionPreservesInputsOnce: a refused action redirects back with
// the flash; the target page refills the non-secret inputs exactly once and
// never the password.
func TestFailedActionPreservesInputsOnce(t *testing.T) {
	env := newTestEnv(t, nil)
	if err := env.srv.setTemplate("heim.html", `{{define "page-title"}}Heim{{end}}
{{define "content"}}<form method="post" action="/example/heim/touch"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><label>Name <input name="name" value="{{$.Val "name" ""}}"></label><label>Passwort <input type="password" name="password" value="{{$.Val "password" ""}}"></label><button type="submit">Los</button></form>{{end}}`); err != nil {
		t.Fatal(err)
	}
	env.srv.Page("/example/heim", "heim.html", func(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
		return nil, nil
	})
	env.srv.Action("/example/heim/touch", func(cx *Context) (string, error) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Abgelehnt.", "")
	})
	env.start()
	env.seedAndLogin()

	st, hdr, _ := env.c.post("/example/heim/touch", url.Values{
		"_csrf": {env.c.sessionCSRF()}, "name": {"meinname"}, "password": {"geheim123"},
	}, map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/example/heim"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/example/heim" {
		t.Fatalf("refused action: %d %q", st, hdr.Get("Location"))
	}
	_, _, body := env.c.get("/example/heim", nil)
	if !strings.Contains(body, `value="meinname"`) {
		t.Error("the typed name is not refilled on the redirect target")
	}
	if strings.Contains(body, "geheim123") {
		t.Error("the password was preserved and rendered — secrets never travel back")
	}
	_, _, body = env.c.get("/example/heim", nil)
	if strings.Contains(body, "meinname") {
		t.Error("the preserved input is shown twice")
	}
}
