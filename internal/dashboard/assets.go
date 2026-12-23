// Embedded templates and static assets of the dashboard (spec 07 §3: no
// external assets, no CDN, no build step — everything ships in the binary
// and is served from /static/ with the content type set).
package dashboard

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed templates
var templatesFS embed.FS

//go:embed assets/static.css assets/components.css assets/app.js assets/pages-a.css assets/pages-b.css
var assetsFS embed.FS

// templateRoot is the templates tree without its directory prefix.
var templateRoot, _ = fs.Sub(templatesFS, "templates")

// assetsRoot likewise for the static files.
var assetsRoot, _ = fs.Sub(assetsFS, "assets")

// assetVersions is the content hash of every embedded asset (the first
// eight hex digits of its SHA-256). The templates append it as ?v= so a
// changed file gets a new URL: the hour-long cache of /static/ can then
// never serve a stale stylesheet next to fresh markup.
var assetVersions = func() map[string]string {
	out := map[string]string{}
	entries, err := fs.ReadDir(assetsRoot, ".")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body, err := fs.ReadFile(assetsRoot, e.Name())
		if err != nil {
			continue
		}
		sum := sha256.Sum256(body)
		out[e.Name()] = hex.EncodeToString(sum[:4])
	}
	return out
}()

// assetURL is the template function {{asset "static.css"}}: the path of an
// embedded asset with its version.
func assetURL(name string) string {
	if v, ok := assetVersions[name]; ok {
		return "/static/" + name + "?v=" + v
	}
	return "/static/" + name
}

// templateFuncs are the functions every template may call (registered
// before the templates are parsed).
var templateFuncs = template.FuncMap{"asset": assetURL}

// NavItem is one navigation entry of the layout. Current marks the entry
// of the page that is shown (the layout renders aria-current="page").
type NavItem struct {
	Label, Path string
	Current     bool
}

// HostLink is one entry of the host switcher.
type HostLink struct{ ID, Name string }

// Crumb is one entry of the breadcrumb trail of the layout (the last entry
// is the current page: Current, rendered without a link).
type Crumb struct {
	Label, Path string
	Current     bool
}

// PageData is everything a rendered page receives (the page's own value is
// Data). No secret value is ever part of it.
type PageData struct {
	// HostID is the current host ("local" or an attached host id).
	HostID string
	// Username is the signed-in operator.
	Username string
	// CSRF is the session's CSRF token (the forms embed it as _csrf).
	CSRF string
	// Auth is true when a session is present (layout renders nav + logout).
	Auth bool
	// Nav holds the navigation for the current host.
	Nav []NavItem
	// Hosts holds the host switcher (local + attached hosts).
	Hosts []HostLink
	// Flash is the one message shown once (ok, error, info).
	Flash *FlashMsg
	// Pending is the pending guarded switch (nil: none) — the layout shows
	// the confirmation banner with a link to /hosts/local/settings/pending.
	Pending map[string]any
	// OneShot is a one-time secret (a new token, an enrollment token, a
	// generated access password) that is shown exactly once, in the page of
	// the redirect target. It never travels through a cookie.
	OneShot *OneShotData
	// Theme is the colour scheme of this browser: "light", "dark" or
	// "system" (the stylesheet then follows prefers-color-scheme).
	Theme string
	// ReturnTo is the path (with query) of the current page: the theme
	// switch posts it to come back to the same page.
	ReturnTo string
	// Breadcrumb is the trail from the host overview to this page (the
	// layout renders it as a named navigation; nil on pages without one).
	Breadcrumb []Crumb
	// Tab is the tab of the page that is shown (the ?tab= parameter). The
	// templates mark the matching tab as the selected one; an empty value
	// leaves the choice to the page (the first tab).
	Tab string
	// Form holds the non-secret inputs of the last failed submission of
	// this session, shown once on the redirect target (form.go). The
	// templates read them through Val.
	Form map[string]string
	// Data is the page-specific value the handler returned.
	Data any
}

// Val returns the preserved input of the named field of the last failed
// submission, or the fallback (the value the page data carries) when there
// is none. Templates use it to refill a form after an error without losing
// what the operator typed.
func (pd PageData) Val(name, fallback string) string {
	if v, ok := pd.Form[name]; ok {
		return v
	}
	return fallback
}

// renderPage renders a view (layout + the page's content block).
func (s *Server) renderPage(cx *Context, view string, data any) {
	if cx.tokenRevoked {
		s.renderSetupRequired(cx.W, cx.R)
		return
	}
	set := s.templateSet(view)
	if set == nil {
		s.plainError(cx.W, cx.R, 500, "Interner Fehler", "Unbekannte Seite.")
		return
	}
	pd := PageData{
		HostID:   cx.HostID(),
		Username: cx.Session.Username,
		CSRF:     cx.Session.CSRF,
		Auth:     true,
		Nav:      navFor(cx.HostID(), cx.R.URL.Path),
		Hosts:    s.hostLinks(),
		Flash:    s.takeFlash(cx.W, cx.R),
		Pending:  s.pending(),
		// The one-time value of this session belongs to the page that was
		// the redirect target: it is consumed by the first render of that
		// page and never shown again.
		OneShot:    s.takeOneShot(cx.Session.ID, cx.R.URL.Path),
		Theme:      themeOf(cx.R),
		ReturnTo:   cx.R.URL.RequestURI(),
		Breadcrumb: crumbsFor(cx.R.URL.Path),
		Tab:        cx.R.URL.Query().Get("tab"),
		Form:       s.takeForm(cx.Session.ID, cx.R.URL.Path),
		Data:       data,
	}
	cx.W.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := set.ExecuteTemplate(cx.W, "layout.html", pd); err != nil {
		// Headers may already be written; nothing sensible is left to do.
		_ = err
	}
}

// authPageData is the data of the standalone pages (login, setup): no nav,
// no session — the CSRF value is the pre-session token.
type authPageData struct {
	CSRF     string
	Message  string
	Flash    *FlashMsg
	Reset    bool
	Username string
	// TOTP (phase E): shown once during enrollment, never after activation.
	TOTPSecret string
	TOTPURI    string
	// TOTPQR is the QR code of the otpauth:// URI (SVG markup).
	TOTPQR template.HTML
	// Theme is the colour scheme of this browser ("light", "dark" or
	// "system"), as on every page.
	Theme string
}

// renderStandalone renders a full-document template (login, setup, error).
func (s *Server) renderStandalone(w http.ResponseWriter, view string, status int, data authPageData) {
	set := s.templateSet(view)
	if set == nil {
		s.plainError(w, nil, 500, "Interner Fehler", "Unbekannte Seite.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = set.ExecuteTemplate(w, view, data)
}

// navFor builds the navigation of the layout for the current host (the
// labels are the ones the design pins; GitHub-App and settings exist only
// on the local host and always link there). current is the path of the
// request: it marks the entry of the page that is shown.
func navFor(host, current string) []NavItem {
	h := host
	items := []NavItem{
		{Label: "Hosts", Path: "/hosts"},
		{Label: "Projekte", Path: "/hosts/" + h},
		{Label: "Token & mTLS", Path: "/hosts/" + h + "/tokens"},
		{Label: "GitHub-App", Path: "/hosts/local/github-app"},
		{Label: "Einstellungen", Path: "/hosts/local/settings"},
		{Label: "Logs", Path: "/hosts/" + h + "/logs"},
		{Label: "Audit", Path: "/hosts/" + h + "/audit"},
		{Label: "Metriken", Path: "/hosts/" + h + "/metrics"},
		{Label: "Konto", Path: "/account"},
	}
	// The entry of the page shown (at most one): the project pages belong
	// to "Projekte", the mTLS page to "Token & mTLS"; "Hosts" is the
	// overview of all hosts alone.
	active := ""
	switch {
	case current == "/hosts":
		active = "/hosts"
	case current == "/hosts/"+h, pathUnder(current, "/hosts/"+h+"/projects"):
		active = "/hosts/" + h
	case pathUnder(current, "/hosts/"+h+"/tokens"), pathUnder(current, "/hosts/"+h+"/mtls"):
		active = "/hosts/" + h + "/tokens"
	case pathUnder(current, "/hosts/local/github-app"):
		active = "/hosts/local/github-app"
	case pathUnder(current, "/hosts/local/settings"):
		active = "/hosts/local/settings"
	case pathUnder(current, "/hosts/"+h+"/logs"):
		active = "/hosts/" + h + "/logs"
	case pathUnder(current, "/hosts/"+h+"/audit"):
		active = "/hosts/" + h + "/audit"
	case pathUnder(current, "/hosts/"+h+"/metrics"):
		active = "/hosts/" + h + "/metrics"
	case pathUnder(current, "/account"):
		active = "/account"
	}
	for i := range items {
		items[i].Current = items[i].Path == active
	}
	return items
}

// pathUnder reports whether path is prefix itself or a path below it (at
// a segment boundary).
func pathUnder(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// crumbsFor builds the breadcrumb trail of a page path: the host overview,
// the host, then project and environment by their names and the section by
// its navigation label. The static segments "projects" and "environments"
// carry no label of their own. Pages without a trail (login, setup, the
// JSON and static routes) return nil.
func crumbsFor(path string) []Crumb {
	if path == "/account" {
		return []Crumb{{Label: "Konto", Current: true}}
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] != "hosts" {
		return nil
	}
	label := func(seg string) string {
		switch seg {
		case "tokens", "mtls":
			return "Token & mTLS"
		case "github-app":
			return "GitHub-App"
		case "settings":
			return "Einstellungen"
		case "logs":
			return "Logs"
		case "audit":
			return "Audit"
		case "metrics":
			return "Metriken"
		case "production":
			return "Produktion"
		case "pending":
			return "Bestätigen"
		default:
			return seg
		}
	}
	out := []Crumb{{Label: "Hosts", Path: "/hosts", Current: len(parts) == 1}}
	if len(parts) == 1 {
		return out
	}
	id := parts[1]
	out = append(out, Crumb{Label: id, Path: "/hosts/" + id, Current: len(parts) == 2})
	cum := "/hosts/" + id
	for i := 2; i < len(parts); i++ {
		seg := parts[i]
		cum += "/" + seg
		if seg == "projects" || seg == "environments" {
			continue
		}
		out = append(out, Crumb{Label: label(seg), Path: cum, Current: i == len(parts)-1})
	}
	return out
}
