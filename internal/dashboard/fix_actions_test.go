package dashboard

// The fixes of the audit (dashboard lane): the missing project actions
// (verify repository, GitHub connect and disconnect), the polling of the
// overview, the actions the API always refuses in the production
// environment and the GitHub check that only the local host can do.
//
// The harness is a routing fake for the API ("METHOD /v1/path" is mapped to
// an answer, everything else answers 404 — an unintended call is visible)
// and a routing fake for the manager of the attached hosts.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"aiploy/internal/hosts"
)

// fixAnswer is one canned answer of the routing fakes.
type fixAnswer struct {
	status int
	body   string
}

// fixAPI is the Config.API fake of these tests.
type fixAPI struct {
	mu     sync.Mutex
	routes map[string]fixAnswer
	calls  []recordedDispatch
}

func newFixAPI() *fixAPI { return &fixAPI{routes: map[string]fixAnswer{}} }

func (f *fixAPI) set(method, path string, status int, body string) *fixAPI {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[method+" "+path] = fixAnswer{status, body}
	return f
}

func (f *fixAPI) Dispatch(w http.ResponseWriter, r *http.Request, token string) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, recordedDispatch{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
		Token: token, Body: string(raw),
	})
	ans, ok := f.routes[r.Method+" "+r.URL.Path]
	f.mu.Unlock()
	if !ok {
		ans = fixAnswer{http.StatusNotFound, `{"error":{"code":"not_found","message":"no test answer registered","hint":""}}`}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(ans.status)
	_, _ = io.WriteString(w, ans.body)
}

func (f *fixAPI) recorded() []recordedDispatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedDispatch{}, f.calls...)
}

func (f *fixAPI) count(method, path string) int {
	n := 0
	for _, c := range f.recorded() {
		if c.Method == method && c.Path == path {
			n++
		}
	}
	return n
}

// fixHosts is the manager fake of the attached hosts: the same routing table
// as the API fake, plus the list of the hosts.
type fixHosts struct {
	mu     sync.Mutex
	routes map[string]fixAnswer
	calls  []string
}

func newFixHosts() *fixHosts { return &fixHosts{routes: map[string]fixAnswer{}} }

func (f *fixHosts) set(method, path string, status int, body string) *fixHosts {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[method+" "+path] = fixAnswer{status, body}
	return f
}

func (f *fixHosts) Do(hostID, method, path string, _ url.Values, _ []byte, _ int64) (int, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, method+" "+path)
	ans, ok := f.routes[method+" "+path]
	f.mu.Unlock()
	if !ok {
		ans = fixAnswer{http.StatusNotFound, `{"error":{"code":"not_found","message":"no test answer registered","hint":""}}`}
	}
	return ans.status, []byte(ans.body), nil
}

func (f *fixHosts) List() ([]hosts.Entry, error) {
	return []hosts.Entry{{ID: "edge-1", Name: "edge", Domain: "edge.example.net"}}, nil
}

func (f *fixHosts) count(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == method+" "+path {
			n++
		}
	}
	return n
}

// newFixEnv builds the dashboard in front of the routing fake and logs in.
func newFixEnv(t *testing.T, prepare func(*fixAPI)) (*testEnv, *fixAPI) {
	t.Helper()
	fake := newFixAPI()
	env := newTestEnv(t, func(cfg *Config) { cfg.API = fake })
	if prepare != nil {
		prepare(fake)
	}
	env.start()
	env.seedAndLogin()
	// The in-process dispatch fails closed without a dashboard token.
	if _, err := env.st.RotateDashboardToken(); err != nil {
		t.Fatalf("dashboard token: %v", err)
	}
	return env, fake
}

// fixPost posts one form with the session CSRF and the platform Origin.
func fixPost(env *testEnv, target string, form url.Values) (int, http.Header, string) {
	return fixPostFrom(env, target, target, form)
}

// fixPostFrom posts one form with the session CSRF, the platform Origin and
// the given page as the origin of the request (the redirect target of a
// failed action).
func fixPostFrom(env *testEnv, from, target string, form url.Values) (int, http.Header, string) {
	hdr := map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + from}}
	return env.c.post(target, withCSRF(form, env.c.sessionCSRF()), hdr)
}

// fixProjectJSON is the answer of GET /v1/projects/{p} of the tests.
const fixProjectJSON = `{"project":{"name":"shop","repo_url":"https://github.com/acme/shop.git","default_branch":"main","compose_path":"docker-compose.yml","state":"active","environments":[]}}`

// TestFixProjectVerifyAndGitHubActions: the project page offers "verify
// repository" and the GitHub connection (installations-id and disconnect
// with a confirmation); the actions run over the API and flash their result.
func TestFixProjectVerifyAndGitHubActions(t *testing.T) {
	env, fake := newFixEnv(t, func(f *fixAPI) {
		f.set(http.MethodGet, "/v1/projects/shop", 200, fixProjectJSON)
		f.set(http.MethodGet, "/v1/projects/shop/github", 200, `{"installation_id":42,"app_configured":true}`)
		f.set(http.MethodGet, "/v1/projects/shop/registry", 200, `{"registries":[]}`)
		f.set(http.MethodGet, "/v1/projects/shop/build-secrets", 200, `{"keys":[]}`)
		f.set(http.MethodPost, "/v1/projects/shop/verify", 200,
			`{"ok":true,"head":"1111111111111111111111111111111111111111\trefs/heads/HEAD"}`)
		f.set(http.MethodPut, "/v1/projects/shop/github", 200,
			`{"ok":true,"installation_id":42,"app_configured":true}`)
		f.set(http.MethodDelete, "/v1/projects/shop/github", 200, `{"ok":true}`)
	})

	// The page carries the three actions.
	st, _, body := env.c.get("/hosts/local/projects/shop", nil)
	if st != http.StatusOK {
		t.Fatalf("the project page: %d %s", st, body)
	}
	for _, want := range []string{
		`action="/hosts/local/projects/shop/verify"`,
		`action="/hosts/local/projects/shop/github"`,
		`action="/hosts/local/projects/shop/github/delete"`,
		`name="installation_id"`,
		"Repository prüfen",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the project page misses %q", want)
		}
	}

	// Verify repository: the API is called, the flash says it worked.
	st, hdr, _ := fixPost(env, "/hosts/local/projects/shop/verify", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop" {
		t.Fatalf("verify: %d %q", st, hdr.Get("Location"))
	}
	if n := fake.count(http.MethodPost, "/v1/projects/shop/verify"); n != 1 {
		t.Fatalf("verify reached the API %d time(s)", n)
	}
	_, _, body = env.c.get("/hosts/local/projects/shop", nil)
	if !strings.Contains(body, "Repository geprüft") {
		t.Errorf("the flash of the verification is missing: %s", body)
	}

	// Connect: the installation id goes into the body of the PUT.
	st, hdr, _ = fixPost(env, "/hosts/local/projects/shop/github", url.Values{"installation_id": {"42"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop" {
		t.Fatalf("connect: %d %q", st, hdr.Get("Location"))
	}
	calls := fake.recorded()
	last := calls[len(calls)-1]
	if last.Method != http.MethodPut || last.Path != "/v1/projects/shop/github" ||
		!strings.Contains(last.Body, "42") {
		t.Fatalf("connect sent %s %s %s", last.Method, last.Path, last.Body)
	}
	_, _, body = env.c.get("/hosts/local/projects/shop", nil)
	if !strings.Contains(body, "GitHub-Verbindung gesetzt") {
		t.Errorf("the flash of the connection is missing: %s", body)
	}

	// An invalid installation id never reaches the API.
	before := fake.count(http.MethodPut, "/v1/projects/shop/github")
	fixPost(env, "/hosts/local/projects/shop/github", url.Values{"installation_id": {"keine-zahl"}})
	if n := fake.count(http.MethodPut, "/v1/projects/shop/github"); n != before {
		t.Errorf("an invalid installation id reached the API")
	}

	// Disconnect: without the confirmation nothing happens.
	before = fake.count(http.MethodDelete, "/v1/projects/shop/github")
	st, _, _ = fixPost(env, "/hosts/local/projects/shop/github/delete", nil)
	if st != http.StatusSeeOther {
		t.Fatalf("disconnect without the confirmation: %d", st)
	}
	if n := fake.count(http.MethodDelete, "/v1/projects/shop/github"); n != before {
		t.Errorf("the disconnect without the confirmation reached the API")
	}
	_, _, body = env.c.get("/hosts/local/projects/shop", nil)
	if !strings.Contains(body, "bestätigen") {
		t.Errorf("the flash of the missing confirmation is missing: %s", body)
	}

	// With the confirmation the connection is deleted.
	st, hdr, _ = fixPost(env, "/hosts/local/projects/shop/github/delete", url.Values{"confirm": {"on"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop" {
		t.Fatalf("disconnect: %d %q", st, hdr.Get("Location"))
	}
	if n := fake.count(http.MethodDelete, "/v1/projects/shop/github"); n != before+1 {
		t.Errorf("the disconnect did not reach the API")
	}
	_, _, body = env.c.get("/hosts/local/projects/shop", nil)
	if !strings.Contains(body, "GitHub-Verbindung getrennt") {
		t.Errorf("the flash of the disconnect is missing: %s", body)
	}
}

// fixOverviewJSON is the answer of GET /v1/overview of the tests.
const fixOverviewJSON = `{"projects":[{"name":"shop","repo_url":"https://github.com/acme/shop.git","default_branch":"main","compose_path":"docker-compose.yml","state":"active","environments":[{"project":"shop","env":"dev","state":"active","url":"https://shop.test.local","access":{"mode":"lan"},"current":{"deployment_id":"dep_1","sha":"1111111111111111111111111111111111111111","ref":"main","state":"succeeded","phase":"done"},"desired":{"sha":"2222222222222222222222222222222222222222","ref":"main"},"drift":true,"last_error":{"code":"repo_unreadable","message":"nicht lesbar"}}]}]}`

// TestFixOverviewPollsItsStatus: the overview polls the state of its
// environments over the JSON endpoint of the dashboard (the same mechanism
// as the environment page).
func TestFixOverviewPollsItsStatus(t *testing.T) {
	env, fake := newFixEnv(t, func(f *fixAPI) {
		f.set(http.MethodGet, "/v1/overview", 200, fixOverviewJSON)
	})

	st, _, body := env.c.get("/hosts/local", nil)
	if st != http.StatusOK {
		t.Fatalf("the overview: %d %s", st, body)
	}
	for _, want := range []string{
		`data-poll="/hosts/local/json/overview"`,
		`data-poll-text="shop/dev/state"`,
		`data-poll-text="shop/dev/sha"`,
		`data-poll-text="shop/dev/drift"`,
		`data-poll-text="shop/dev/error_code"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview does not poll %q", want)
		}
	}

	// The endpoint answers the fields of every environment.
	st, _, body = env.c.get("/hosts/local/json/overview", nil)
	if st != http.StatusOK {
		t.Fatalf("the overview json: %d %s", st, body)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatalf("the overview json: %v (%s)", err, body)
	}
	for key, want := range map[string]string{
		"shop/dev/state":         "active",
		"shop/dev/ref":           "main",
		"shop/dev/sha":           "111111111111",
		"shop/dev/drift":         "Drift",
		"shop/dev/error_code":    "repo_unreadable",
		"shop/dev/error_message": "nicht lesbar",
	} {
		if got, _ := fields[key].(string); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	// The endpoint is a GET route: it never changes state.
	if st, _, _ = env.c.post("/hosts/local/json/overview", nil, nil); st == http.StatusOK {
		t.Errorf("POST on the poll endpoint: %d, want no success", st)
	}
	if n := fake.count(http.MethodGet, "/v1/overview"); n < 2 {
		t.Errorf("the poll endpoint did not read the overview (%d call(s))", n)
	}
}

// TestFixProductionEnvironmentHidesTheRefusedActions: in the production
// environment the API refuses deploy and rollback (409 ref_not_allowed) —
// the page must not offer them.
func TestFixProductionEnvironmentHidesTheRefusedActions(t *testing.T) {
	env, _ := newFixEnv(t, func(f *fixAPI) {
		f.set(http.MethodGet, "/v1/projects/shop/environments/production", 200,
			`{"environment":{"project":"shop","env":"production","state":"active","url":"https://shop.test.local","access":{"mode":"lan"},"current":{"deployment_id":"dep_1","sha":"1111111111111111111111111111111111111111","ref":"v1.2.3","state":"succeeded","phase":"done"}}}`)
		f.set(http.MethodGet, "/v1/projects/shop/environments/dev", 200,
			`{"environment":{"project":"shop","env":"dev","state":"active","url":"https://shop.test.local","access":{"mode":"lan"},"current":{"deployment_id":"dep_2","sha":"1111111111111111111111111111111111111111","ref":"main","state":"succeeded","phase":"done"}}}`)
	})

	st, _, body := env.c.get("/hosts/local/projects/shop/environments/production", nil)
	if st != http.StatusOK {
		t.Fatalf("the production environment page: %d %s", st, body)
	}
	for _, bad := range []string{
		`action="/hosts/local/projects/shop/environments/production/deploy"`,
		`action="/hosts/local/projects/shop/environments/production/rollback"`,
	} {
		if strings.Contains(body, bad) {
			t.Errorf("the production page offers %q — the API refuses it", bad)
		}
	}
	// The production page keeps the way to the production page (promote and
	// rollback live there).
	if !strings.Contains(body, "/hosts/local/projects/shop/production") {
		t.Error("the production page lost the link to the production page")
	}

	// A dev environment still offers both actions.
	st, _, body = env.c.get("/hosts/local/projects/shop/environments/dev", nil)
	if st != http.StatusOK {
		t.Fatalf("the dev environment page: %d %s", st, body)
	}
	for _, want := range []string{
		`action="/hosts/local/projects/shop/environments/dev/deploy"`,
		`action="/hosts/local/projects/shop/environments/dev/rollback"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the dev page misses %q", want)
		}
	}
}

// TestFixGitHubCheckOnlyOnTheLocalHost: the allowlist of an attached host
// refuses every write below /github — the check button is hidden there and
// the action refuses itself (no misleading "host_unreachable").
func TestFixGitHubCheckOnlyOnTheLocalHost(t *testing.T) {
	env, fake := newFixEnv(t, func(f *fixAPI) {
		f.set(http.MethodGet, "/v1/projects/shop", 200, fixProjectJSON)
		f.set(http.MethodGet, "/v1/projects/shop/github", 200, `{"installation_id":42,"app_configured":true}`)
		f.set(http.MethodGet, "/v1/projects/shop/registry", 200, `{"registries":[]}`)
		f.set(http.MethodGet, "/v1/projects/shop/build-secrets", 200, `{"keys":[]}`)
		f.set(http.MethodPost, "/v1/projects/shop/github/check", 200, `{"installed":true,"installation_id":42}`)
	})
	rh := newFixHosts()
	rh.set(http.MethodGet, "/v1/projects/shop", 200, fixProjectJSON)
	rh.set(http.MethodGet, "/v1/projects/shop/github", 200, `{"installation_id":42,"app_configured":true}`)
	rh.set(http.MethodGet, "/v1/projects/shop/registry", 200, `{"registries":[]}`)
	rh.set(http.MethodGet, "/v1/projects/shop/build-secrets", 200, `{"keys":[]}`)
	env.srv.hosts = rh

	// On the local host the button is there.
	st, _, body := env.c.get("/hosts/local/projects/shop", nil)
	if st != http.StatusOK {
		t.Fatalf("the local project page: %d %s", st, body)
	}
	if !strings.Contains(body, `action="/hosts/local/projects/shop/github/check"`) {
		t.Error("the local project page misses the GitHub check")
	}

	// On an attached host the button is gone and the page says why.
	st, _, body = env.c.get("/hosts/edge-1/projects/shop", nil)
	if st != http.StatusOK {
		t.Fatalf("the attached project page: %d %s", st, body)
	}
	if strings.Contains(body, `action="/hosts/edge-1/projects/shop/github/check"`) {
		t.Error("the attached host offers the GitHub check — the allowlist refuses it")
	}
	if !strings.Contains(body, "nur für Projekte des lokalen Hosts") {
		t.Errorf("the attached page misses the hint: %s", body)
	}

	// The action itself refuses (no call, no misleading 502).
	before := rh.count(http.MethodPost, "/v1/projects/shop/github/check")
	st, hdr, _ := fixPostFrom(env, "/hosts/edge-1/projects/shop", "/hosts/edge-1/projects/shop/github/check", nil)
	if st != http.StatusSeeOther {
		t.Fatalf("the check on an attached host: %d", st)
	}
	if hdr.Get("Location") != "/hosts/edge-1/projects/shop" {
		t.Errorf("the redirect target: %q", hdr.Get("Location"))
	}
	if n := rh.count(http.MethodPost, "/v1/projects/shop/github/check"); n != before {
		t.Error("the check on an attached host reached the host")
	}
	_, _, body = env.c.get("/hosts/edge-1/projects/shop", nil)
	if !strings.Contains(body, "nur auf dem lokalen Host geprüft werden") {
		t.Errorf("the flash of the refusal is missing: %s", body)
	}
	// The local check still works.
	st, hdr, _ = fixPostFrom(env, "/hosts/local/projects/shop", "/hosts/local/projects/shop/github/check", nil)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/projects/shop" {
		t.Fatalf("the local check: %d %q", st, hdr.Get("Location"))
	}
	if n := fake.count(http.MethodPost, "/v1/projects/shop/github/check"); n != 1 {
		t.Errorf("the local check reached the API %d time(s)", n)
	}
}
