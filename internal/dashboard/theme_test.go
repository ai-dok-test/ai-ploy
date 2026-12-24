package dashboard

// The theme switch (POST /theme) and the token discipline of the
// stylesheets: the cookie, the rendered data-theme, the hardened redirect
// target, versioned asset URLs — and tests that keep colour literals inside
// the token blocks.

import (
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestThemeSwitchSetsCookieAndRendersChoice(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	origin := map[string][]string{"Origin": {testOrigin}}

	// No cookie yet: the page follows the system.
	st, _, body := env.c.get("/account", nil)
	if st != http.StatusOK {
		t.Fatalf("account page: %d", st)
	}
	if !strings.Contains(body, `<html lang="de" data-theme="system">`) {
		t.Errorf("the layout does not render the system default")
	}
	for _, want := range []string{
		`action="/theme"`,
		`name="theme" value="light"`,
		`name="theme" value="dark"`,
		`name="theme" value="system"`,
		`aria-pressed="true">System</button>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the theme switch misses %q", want)
		}
	}

	// Switch to dark: 303 back to the page, cookie with the full flag set.
	csrf := env.c.sessionCSRF()
	st, hdr, _ := env.c.post("/theme", url.Values{
		"_csrf": {csrf}, "theme": {"dark"}, "return_to": {"/hosts/local/logs?tail=50"},
	}, origin)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local/logs?tail=50" {
		t.Fatalf("theme switch: %d %q", st, hdr.Get("Location"))
	}
	sc := setCookieOf(t, hdr, themeCookie)
	if sc == "" {
		t.Fatal("no theme cookie")
	}
	for _, want := range []string{"Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=" + strconv.Itoa(themeMaxAge)} {
		if !strings.Contains(sc, want) {
			t.Errorf("theme cookie lacks %s: %s", want, sc)
		}
	}
	if strings.Contains(sc, "Domain=") {
		t.Errorf("theme cookie carries a Domain: %s", sc)
	}
	_, _, body = env.c.get("/account", nil)
	if !strings.Contains(body, `<html lang="de" data-theme="dark">`) || !strings.Contains(body, `aria-pressed="true">Dunkel</button>`) {
		t.Errorf("the dark choice is not rendered")
	}

	// The login page of the same browser follows the choice as well.
	c2 := newTestClient(t, env.base)
	c2.cookies[themeCookie] = "dark"
	if st, _, body = c2.get("/login", nil); st != http.StatusOK || !strings.Contains(body, `<html lang="de" data-theme="dark">`) {
		t.Errorf("the login page does not follow the choice: %d", st)
	}

	// Back to the system.
	st, _, _ = env.c.post("/theme", url.Values{"_csrf": {csrf}, "theme": {"system"}, "return_to": {"/account"}}, origin)
	if st != http.StatusSeeOther || env.c.cookies[themeCookie] != "system" {
		t.Errorf("back to the system: %d %q", st, env.c.cookies[themeCookie])
	}
}

func TestThemeSwitchRefusesForeignTargetsAndValues(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	csrf := env.c.sessionCSRF()
	origin := map[string][]string{"Origin": {testOrigin}}

	// The switch returns to a local path only.
	for _, bad := range []string{
		"https://evil.example/steal",
		"//evil.example",
		`/\evil.example`,
		"http:/evil.example",
		"/ok\r\nX-Injected: 1",
		"",
	} {
		st, hdr, _ := env.c.post("/theme", url.Values{"_csrf": {csrf}, "theme": {"dark"}, "return_to": {bad}}, origin)
		if st != http.StatusSeeOther || hdr.Get("Location") != "/" {
			t.Errorf("return_to %q: %d %q, want 303 /", bad, st, hdr.Get("Location"))
		}
	}
	// A local path stays local, query and fragment included.
	st, hdr, _ := env.c.post("/theme", url.Values{"_csrf": {csrf}, "theme": {"light"}, "return_to": {"/hosts/local?x=1#top"}}, origin)
	if st != http.StatusSeeOther || hdr.Get("Location") != "/hosts/local?x=1#top" {
		t.Errorf("local return_to: %d %q", st, hdr.Get("Location"))
	}

	// An unknown state is refused: no cookie, the flash carries the reason.
	delete(env.c.cookies, themeCookie)
	st, hdr, _ = env.c.post("/theme", url.Values{"_csrf": {csrf}, "theme": {"neon"}, "return_to": {"/account"}},
		map[string][]string{"Origin": {testOrigin}, "Referer": {testOrigin + "/account"}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/account" || setCookieOf(t, hdr, themeCookie) != "" {
		t.Errorf("unknown theme: %d %q, cookie %q", st, hdr.Get("Location"), setCookieOf(t, hdr, themeCookie))
	}
	_, _, body := env.c.get("/account", nil)
	if !strings.Contains(body, `<p class="flash error" role="alert">Unbekanntes Farbschema.</p>`) {
		t.Errorf("the refusal is not shown as an alert on the redirect target")
	}
}

func TestThemeSwitchNeedsSessionAndCSRF(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	csrf := env.c.sessionCSRF()

	// Without the token: 403, no cookie.
	st, hdr, _ := env.c.post("/theme", url.Values{"theme": {"dark"}, "return_to": {"/account"}}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusForbidden || setCookieOf(t, hdr, themeCookie) != "" {
		t.Errorf("POST without CSRF: %d, cookie %q", st, setCookieOf(t, hdr, themeCookie))
	}
	// With a wrong token: 403.
	st, _, _ = env.c.post("/theme", url.Values{"_csrf": {"wrong"}, "theme": {"dark"}}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusForbidden {
		t.Errorf("POST with a wrong CSRF token: %d", st)
	}
	// A foreign Origin: 403.
	st, _, _ = env.c.post("/theme", url.Values{"_csrf": {csrf}, "theme": {"dark"}}, map[string][]string{"Origin": {"https://evil.example"}})
	if st != http.StatusForbidden {
		t.Errorf("POST with a foreign Origin: %d", st)
	}
	// GET never changes state.
	if st, _, _ := env.c.get("/theme", nil); st != http.StatusMethodNotAllowed {
		t.Errorf("GET /theme: %d, want 405", st)
	}
	if env.c.cookies[themeCookie] != "" {
		t.Errorf("a refused request set the theme cookie: %q", env.c.cookies[themeCookie])
	}
	// Without a session the pipeline redirects to the login.
	c2 := newTestClient(t, env.base)
	st, hdr, _ = c2.post("/theme", url.Values{"theme": {"dark"}}, map[string][]string{"Origin": {testOrigin}})
	if st != http.StatusSeeOther || hdr.Get("Location") != "/login" || setCookieOf(t, hdr, themeCookie) != "" {
		t.Errorf("POST without a session: %d %q", st, hdr.Get("Location"))
	}
}

func TestAssetsAreVersionedAndStillServed(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	_, _, body := env.c.get("/account", nil)
	m := regexp.MustCompile(`href="(/static/static\.css\?v=[0-9a-f]{8})"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the layout does not link a versioned stylesheet")
	}
	if st, hdr, _ := env.c.get(m[1], nil); st != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/css") {
		t.Errorf("versioned stylesheet: %d %q", st, hdr.Get("Content-Type"))
	}
	// Every embedded asset has its own version; an unknown name stays plain.
	for _, name := range []string{"static.css", "components.css", "app.js"} {
		if assetVersions[name] == "" {
			t.Errorf("%s has no version", name)
		}
	}
	if assetVersions["static.css"] == assetVersions["app.js"] {
		t.Errorf("two assets share a version: %v", assetVersions)
	}
	if got := assetURL("nope.css"); got != "/static/nope.css" {
		t.Errorf("assetURL(unknown) = %q", got)
	}
}

// --- Token discipline --------------------------------------------------------

var (
	// hexColor finds a colour literal (#rgb … #rrggbbaa).
	hexColor = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	// tokenDecl is a line that declares a token with a colour literal.
	tokenDecl = regexp.MustCompile(`^\s*--[a-z0-9-]+:\s*#[0-9a-fA-F]{3,8}\s*;`)
	// goColor is a colour literal in a Go string.
	goColor = regexp.MustCompile(`"#[0-9a-fA-F]{3,8}"`)
	// cssVarUse and cssVarDef are a var(--token) reference and a declaration.
	cssVarUse = regexp.MustCompile(`var\((--[a-z0-9-]+)\)`)
	cssVarDef = regexp.MustCompile(`^\s*(--[a-z0-9-]+):`)
	// tokenLine is a token declaration with a six-digit colour (the blocks
	// of static.css).
	tokenLine = regexp.MustCompile(`^(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6});$`)
)

var stylesheets = []string{"static.css", "components.css"}

// TestColorsOnlyInTokenDeclarations: no colour literal outside the token
// blocks — not in a stylesheet rule, not in a template, not in Go code.
func TestColorsOnlyInTokenDeclarations(t *testing.T) {
	for _, name := range stylesheets {
		raw, err := fs.ReadFile(assetsRoot, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if hexColor.MatchString(line) && !tokenDecl.MatchString(line) {
				t.Errorf("%s:%d: colour literal outside a token declaration: %s", name, i+1, strings.TrimSpace(line))
			}
		}
	}
	err := fs.WalkDir(templatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(templatesFS, p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if hexColor.MatchString(line) {
				t.Errorf("%s:%d: colour literal in a template: %s", p, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if goColor.MatchString(line) {
				t.Errorf("%s:%d: colour literal in Go code: %s", name, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// TestEveryUsedTokenIsDefined: every var(--token) of the stylesheets is
// declared in static.css.
func TestEveryUsedTokenIsDefined(t *testing.T) {
	defined := map[string]bool{}
	used := map[string]string{} // token → first place
	for _, name := range stylesheets {
		raw, err := fs.ReadFile(assetsRoot, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if m := cssVarDef.FindStringSubmatch(line); m != nil {
				defined[m[1]] = true
			}
			for _, m := range cssVarUse.FindAllStringSubmatch(line, -1) {
				if _, ok := used[m[1]]; !ok {
					used[m[1]] = name + ":" + strconv.Itoa(i+1)
				}
			}
		}
	}
	if len(used) == 0 {
		t.Fatal("no token is used at all")
	}
	for token, place := range used {
		if !defined[token] {
			t.Errorf("%s: var(%s) is not declared", place, token)
		}
	}
}

// tokenBlocks parses the three token blocks of static.css: the light one,
// the explicit dark one and the dark one of the system setting.
func tokenBlocks(t *testing.T) map[string]map[string]string {
	t.Helper()
	raw, err := fs.ReadFile(assetsRoot, "static.css")
	if err != nil {
		t.Fatalf("static.css: %v", err)
	}
	blocks := map[string]map[string]string{}
	mode := ""
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		switch {
		case strings.Contains(s, `:root[data-theme="dark"]`):
			mode = "dark"
		case strings.Contains(s, `:root:not([data-theme="light"])`):
			mode = "system-dark"
		case s == ":root {":
			mode = "light"
		case s == "}":
			mode = ""
		}
		if m := tokenLine.FindStringSubmatch(s); m != nil && mode != "" {
			if blocks[mode] == nil {
				blocks[mode] = map[string]string{}
			}
			blocks[mode][strings.TrimPrefix(m[1], "--")] = m[2]
		}
	}
	return blocks
}

// TestDarkTokenBlocksAreIdenticalAndComplete: the dark block stands twice
// (explicit choice and system setting) — the copies must not drift, and
// both define every token of the light block.
func TestDarkTokenBlocksAreIdenticalAndComplete(t *testing.T) {
	b := tokenBlocks(t)
	light, dark, sys := b["light"], b["dark"], b["system-dark"]
	if len(light) == 0 || len(dark) == 0 || len(sys) == 0 {
		t.Fatalf("a token block is missing: light %d, dark %d, system-dark %d", len(light), len(dark), len(sys))
	}
	for name := range light {
		if dark[name] == "" {
			t.Errorf("the dark block misses the token %s", name)
		}
		if sys[name] == "" {
			t.Errorf("the system-dark block misses the token %s", name)
		}
	}
	for name, v := range dark {
		if _, ok := light[name]; !ok {
			t.Errorf("the dark block declares an unknown token %s", name)
		}
		if sys[name] != v {
			t.Errorf("%s: explicit dark %s, system dark %s", name, v, sys[name])
		}
	}
}

// TestSidebarUsesOnlySidebarTokens: the sidebar is dark in both themes, so
// its text may only come from the sidebar tokens. A surface token there —
// the accent of the light surface — is unreadable on the dark background
// (2.8:1, caught by the browser scan); the rules of the sidebar therefore
// use --sidebar-* only, and a link-like button inside the sidebar is
// covered by a sidebar rule of its own.
func TestSidebarUsesOnlySidebarTokens(t *testing.T) {
	raw, err := fs.ReadFile(assetsRoot, "static.css")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{"--accent", "--accent-hover", "--accent-fg", "--text", "--text-muted", "--focus-ring", "--ring"}
	// The rules of the sidebar, in the order of the file.
	type rule struct {
		selector string
		body     string
	}
	var rules []rule
	selector, body := "", ""
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "/*") || strings.HasPrefix(s, "*") {
			continue
		}
		if strings.HasSuffix(s, "{") {
			selector = strings.TrimSuffix(s, "{")
			body = ""
			continue
		}
		if s == "}" {
			if selector != "" {
				rules = append(rules, rule{selector: selector, body: body})
			}
			selector, body = "", ""
			continue
		}
		if selector != "" {
			body += " " + s
		}
	}
	sidebarRules, linkRules := 0, 0
	for _, r := range rules {
		if !strings.Contains(r.selector, ".sidebar") {
			continue
		}
		sidebarRules++
		for _, bad := range forbidden {
			if strings.Contains(r.body, "var("+bad+")") {
				t.Errorf("%s: the sidebar uses the surface token %s: %s", r.selector, bad, r.body)
			}
		}
		if strings.Contains(r.selector, ".linklike") {
			linkRules++
			if !strings.Contains(r.body, "var(--sidebar-") {
				t.Errorf("%s: the link-like button in the sidebar does not use a sidebar token: %s", r.selector, r.body)
			}
		}
	}
	if sidebarRules == 0 {
		t.Error("no rule of the sidebar found")
	}
	if linkRules == 0 {
		t.Error("no rule for the link-like button in the sidebar (it would take the accent of the light surface)")
	}
}

// relLuminance is the relative luminance of a #rrggbb colour (WCAG 2.x); a
// malformed value returns -1.
func relLuminance(hex string) float64 {
	if len(hex) != 7 || hex[0] != '#' {
		return -1
	}
	var lin [3]float64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			return -1
		}
		c := float64(v) / 255
		if c <= 0.04045 {
			lin[i] = c / 12.92
		} else {
			lin[i] = math.Pow((c+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*lin[0] + 0.7152*lin[1] + 0.0722*lin[2]
}

func contrastRatio(a, b string) float64 {
	la, lb := relLuminance(a), relLuminance(b)
	if la < 0 || lb < 0 {
		return 0
	}
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestTokenContrastMeetsWCAGAA: text pairs reach 4.5:1, control borders and
// chart lines 3:1 — in the light block and in the dark one.
func TestTokenContrastMeetsWCAGAA(t *testing.T) {
	b := tokenBlocks(t)
	pairs := []struct {
		fg, bg string
		min    float64
	}{
		{"text", "bg", 4.5}, {"text", "surface", 4.5},
		{"text-muted", "bg", 4.5}, {"text-muted", "surface", 4.5}, {"text-muted", "surface-2", 4.5},
		{"accent", "bg", 4.5}, {"accent", "surface", 4.5}, {"accent-fg", "accent", 4.5},
		{"ok-fg", "ok-bg", 4.5}, {"warn-fg", "warn-bg", 4.5}, {"err-fg", "err-bg", 4.5}, {"info-fg", "info-bg", 4.5},
		{"pre-fg", "pre-bg", 4.5},
		{"accent-fg", "accent-hover", 4.5}, {"err-fg", "surface-2", 4.5},
		{"border-strong", "bg", 3}, {"border-strong", "surface", 3},
		{"focus-ring", "bg", 3}, {"focus-ring", "surface", 3},
		{"chart-cpu", "surface", 3}, {"chart-mem", "surface", 3}, {"chart-disk", "surface", 3}, {"chart-load", "surface", 3},
		// The sidebar (dark in both themes) and the focus ring of the
		// component layer.
		{"sidebar-fg", "sidebar-bg", 4.5},
		{"sidebar-muted", "sidebar-bg", 4.5},
		{"sidebar-active-fg", "sidebar-active-bg", 4.5},
		{"ring", "surface", 3},
	}
	for _, mode := range []string{"light", "dark"} {
		for _, p := range pairs {
			fg, okFG := b[mode][p.fg]
			bg, okBG := b[mode][p.bg]
			if !okFG || !okBG {
				t.Errorf("%s: the token %s or %s is missing", mode, p.fg, p.bg)
				continue
			}
			if got := contrastRatio(fg, bg); got < p.min {
				t.Errorf("%s: %s on %s = %.2f:1, want %.1f:1", mode, p.fg, p.bg, got, p.min)
			}
		}
	}
}
