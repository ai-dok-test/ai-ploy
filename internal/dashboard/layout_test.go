package dashboard

// Structure and semantics of the layout and of the page templates: the
// landmarks, the skip link, the current navigation entry, the menu button
// of narrow viewports, the structure of every table and the variants of
// the buttons.

import (
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestNavForMarksTheCurrentPage(t *testing.T) {
	cases := []struct{ host, path, want string }{
		{"local", "/hosts", "Hosts"},
		{"local", "/hosts/local", "Projekte"},
		{"local", "/hosts/local/projects/shop", "Projekte"},
		{"local", "/hosts/local/projects/shop/environments/dev", "Projekte"},
		{"local", "/hosts/local/projects/shop/production", "Projekte"},
		{"local", "/hosts/local/tokens", "Token & mTLS"},
		{"local", "/hosts/local/mtls", "Token & mTLS"},
		{"local", "/hosts/local/github-app", "GitHub-App"},
		{"local", "/hosts/local/settings", "Einstellungen"},
		{"local", "/hosts/local/settings/pending", "Einstellungen"},
		{"local", "/hosts/local/logs", "Logs"},
		{"local", "/hosts/local/audit", "Audit"},
		{"local", "/hosts/local/metrics", "Metriken"},
		{"local", "/account", "Konto"},
		{"edge-1", "/hosts/edge-1", "Projekte"},
		{"edge-1", "/hosts/edge-1/tokens", "Token & mTLS"},
		{"edge-1", "/hosts/edge-1/logs", "Logs"},
		{"local", "/nowhere", ""},
		{"local", "/hosts/edge-1/logs", ""},
	}
	for _, c := range cases {
		got, marked := "", 0
		for _, item := range navFor(c.host, c.path) {
			if item.Current {
				got = item.Label
				marked++
			}
		}
		if marked > 1 {
			t.Errorf("navFor(%q, %q): %d entries are current", c.host, c.path, marked)
		}
		if got != c.want {
			t.Errorf("navFor(%q, %q): current %q, want %q", c.host, c.path, got, c.want)
		}
	}
}

func TestLayoutLandmarksSkipLinkAndMenuButton(t *testing.T) {
	env := newTestEnv(t, nil).start()
	env.seedAndLogin()
	st, _, body := env.c.get("/account", nil)
	if st != http.StatusOK {
		t.Fatalf("account page: %d", st)
	}
	for _, want := range []string{
		`<a class="skip" href="#main">Zum Inhalt</a>`,
		`<nav class="hosts" aria-label="Hosts">`,
		`<nav class="main" id="main-nav" aria-label="Hauptnavigation">`,
		`<main id="main" tabindex="-1">`,
		`<button type="button" class="menu-toggle" aria-expanded="false" aria-controls="main-nav" hidden>Menü</button>`,
		`<a href="/account" aria-current="page">Konto</a>`,
		// The shell of the redesign: the dark sidebar with the navigation
		// and the theme switch, the content column beside it.
		`<div class="app">`,
		`<aside class="sidebar">`,
		`<p class="sidebar-brand">ai-ploy</p>`,
		`<form method="post" action="/theme" class="theme" role="group" aria-label="Farbschema">`,
		`href="/static/components.css`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the layout misses %s", want)
		}
	}
	if strings.Contains(body, `aria-current="page">Hosts</a>`) {
		t.Errorf("an entry other than Konto is current on /account")
	}
}

var (
	// tableOpen is a table (optionally a card table) directly inside its
	// scroll wrapper.
	tableOpen = regexp.MustCompile(`<div class="table-scroll"[^>]*>\s*<table[\s>]`)
	// tableParts is a table and its wrapper; group 1 is the table body.
	tableParts = regexp.MustCompile(`(?s)<table[^>]*>(.*?)</table>\s*</div>`)
	// thTag is a header cell with its attributes.
	thTag = regexp.MustCompile(`<th\b[^>]*>`)
	// destructiveButton is a button whose label destroys, deletes or revokes.
	destructiveButton = regexp.MustCompile(`<button\b[^>]*>(?:Zerstören|Projekt löschen|Löschen|Widerrufen|Ablösen|Entfernen|Wiederherstellen)</button>`)
)

// walkTemplates calls fn for every template file.
func walkTemplates(t *testing.T, fn func(path, source string)) {
	t.Helper()
	err := fs.WalkDir(templatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(templatesFS, p)
		if err != nil {
			return err
		}
		fn(p, string(raw))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestTablesAreStructured: every table of the templates is wrapped for
// sideways scrolling, named by a caption and split into head and body —
// and every header cell carries scope="col".
func TestTablesAreStructured(t *testing.T) {
	tables, cards := 0, 0
	walkTemplates(t, func(p, s string) {
		n := len(regexp.MustCompile(`<table[\s>]`).FindAllString(s, -1))
		tables += n
		cards += strings.Count(s, `<table class="cards">`)
		if got := len(tableOpen.FindAllString(s, -1)); got != n {
			t.Errorf("%s: %d tables, %d with a table-scroll wrapper directly before them", p, n, got)
		}
		if got := len(tableParts.FindAllString(s, -1)); got != n {
			t.Errorf("%s: %d tables, %d closed by </table> and </div>", p, n, got)
		}
		for _, m := range tableParts.FindAllStringSubmatch(s, -1) {
			for _, want := range []string{"<caption>", "<thead>", "<tbody>"} {
				if !strings.Contains(m[1], want) {
					t.Errorf("%s: a table lacks %s", p, want)
				}
			}
			for _, th := range thTag.FindAllString(m[1], -1) {
				if !strings.Contains(th, `scope="col"`) {
					t.Errorf("%s: header cell without scope: %s", p, th)
				}
			}
		}
	})
	if tables != 19 {
		t.Errorf("%d tables in the templates, want 19 (update the count when a table is added or removed)", tables)
	}
	if cards != 7 {
		t.Errorf("%d card tables in the templates, want 6", cards)
	}
}

// TestDestructiveButtonsAreMarked: a button that destroys, deletes or
// revokes carries class="danger".
func TestDestructiveButtonsAreMarked(t *testing.T) {
	found := 0
	walkTemplates(t, func(p, s string) {
		for _, b := range destructiveButton.FindAllString(s, -1) {
			found++
			if !strings.Contains(b, `class="danger"`) {
				t.Errorf("%s: destructive button without class=\"danger\": %s", p, b)
			}
		}
	})
	if found == 0 {
		t.Error("no destructive button found")
	}
}

// TestSettingsInputsAndScrollRegions: the findings of the axe run — the
// runtime inputs of the settings page carry a label, the wide scroll
// wrappers are focusable regions, and the deploy-key output of the project
// page can be reached with the keyboard.
func TestSettingsInputsAndScrollRegions(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		raw, err := fs.ReadFile(templatesFS, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return string(raw)
	}
	settings := read("templates/settings.html")
	for _, want := range []string{
		`<input name="set_{{.Key}}" value="{{$.Val (printf "set_%s" .Key) .Value}}" maxlength="2000" aria-label="{{.Key}}">`,
		`<div class="table-scroll" tabindex="0" role="region" aria-label="Laufzeit-Einstellungen">`,
		`<div class="table-scroll" tabindex="0" role="region" aria-label="Start-up-Einstellungen">`,
	} {
		if !strings.Contains(settings, want) {
			t.Errorf("settings.html misses %s", want)
		}
	}
	if project := read("templates/project.html"); !strings.Contains(project, `<pre tabindex="0" role="region" aria-label="Deploy-Key">`) {
		t.Error("project.html: the deploy key is not a focusable region")
	}
}

// TestLogOutputScrollWrapper: the log output keeps its plain <pre> (pinned
// by the page tests) inside a wrapper that scrolls; app.js turns every
// overflowing wrapper into a focusable region.
func TestLogOutputScrollWrapper(t *testing.T) {
	for _, path := range []string{"templates/logs.html", "templates/environment.html"} {
		raw, err := fs.ReadFile(templatesFS, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !strings.Contains(string(raw), `<div class="log-scroll"><pre>`) {
			t.Errorf("%s: the log output is not wrapped in .log-scroll", path)
		}
	}
	js, err := fs.ReadFile(assetsFS, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"setupScrollRegions", "scrollWidth", `".table-scroll, .log-scroll"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js misses %s", want)
		}
	}
}

// TestCrumbsForPaths: the breadcrumb trail of the layout — hosts, host,
// project and environment by name, sections by their navigation label, the
// last entry current.
func TestCrumbsForPaths(t *testing.T) {
	cases := map[string]string{
		"/hosts":                     "Hosts",
		"/hosts/local":               "Hosts|local",
		"/hosts/local/projects/shop": "Hosts|local|shop",
		"/hosts/local/projects/shop/environments/beta":      "Hosts|local|shop|beta",
		"/hosts/local/projects/shop/production":             "Hosts|local|shop|Produktion",
		"/hosts/local/tokens":                               "Hosts|local|Token & mTLS",
		"/hosts/local/mtls":                                 "Hosts|local|Token & mTLS",
		"/hosts/local/github-app":                           "Hosts|local|GitHub-App",
		"/hosts/local/settings":                             "Hosts|local|Einstellungen",
		"/hosts/local/settings/pending":                     "Hosts|local|Einstellungen|Bestätigen",
		"/hosts/edge-1/logs":                                "Hosts|edge-1|Logs",
		"/hosts/local/audit":                                "Hosts|local|Audit",
		"/hosts/local/metrics":                              "Hosts|local|Metriken",
		"/account":                                          "Konto",
		"/login":                                            "",
		"/static/static.css":                                "",
		"/hosts/local/json/projects/shop/environments/beta": "Hosts|local|json|shop|beta",
	}
	for path, want := range cases {
		crumbs := crumbsFor(path)
		labels := make([]string, len(crumbs))
		for i, c := range crumbs {
			labels[i] = c.Label
			if c.Current != (i == len(crumbs)-1) {
				t.Errorf("%s: crumb %q Current=%v", path, c.Label, c.Current)
			}
		}
		if got := strings.Join(labels, "|"); got != want {
			t.Errorf("crumbsFor(%q) = %q, want %q", path, got, want)
		}
	}
	// The project crumb links to the project page.
	crumbs := crumbsFor("/hosts/local/projects/shop/environments/beta")
	if len(crumbs) != 4 || crumbs[2].Path != "/hosts/local/projects/shop" {
		t.Errorf("project crumb path: %+v", crumbs)
	}
}
