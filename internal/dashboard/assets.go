// Embedded templates and static assets of the dashboard (spec 07 §3: no
// external assets, no CDN, no build step — everything ships in the binary
// and is served from /static/ with the content type set).
package dashboard

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed templates
var templatesFS embed.FS

//go:embed assets/static.css assets/app.js assets/pages-a.css assets/pages-b.css
var assetsFS embed.FS

// templateRoot is the templates tree without its directory prefix.
var templateRoot, _ = fs.Sub(templatesFS, "templates")

// assetsRoot likewise for the static files.
var assetsRoot, _ = fs.Sub(assetsFS, "assets")

// NavItem is one navigation entry of the layout.
type NavItem struct{ Label, Path string }

// HostLink is one entry of the host switcher.
type HostLink struct{ ID, Name string }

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
	// Data is the page-specific value the handler returned.
	Data any
}

// renderPage renders a view (layout + the page's content block).
func (s *Server) renderPage(cx *Context, view string, data any) {
	if cx.tokenRevoked {
		s.renderSetupRequired(cx.W)
		return
	}
	set := s.templateSet(view)
	if set == nil {
		s.plainError(cx.W, 500, "Interner Fehler", "Unbekannte Seite.")
		return
	}
	pd := PageData{
		HostID:   cx.HostID(),
		Username: cx.Session.Username,
		CSRF:     cx.Session.CSRF,
		Auth:     true,
		Nav:      navFor(cx.HostID()),
		Hosts:    s.hostLinks(),
		Flash:    s.takeFlash(cx.W, cx.R),
		Pending:  s.pending(),
		// The one-time value of this session belongs to the page that was
		// the redirect target: it is consumed by the first render of that
		// page and never shown again.
		OneShot: s.takeOneShot(cx.Session.ID, cx.R.URL.Path),
		Data:    data,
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
}

// renderStandalone renders a full-document template (login, setup, error).
func (s *Server) renderStandalone(w http.ResponseWriter, view string, status int, data authPageData) {
	set := s.templateSet(view)
	if set == nil {
		s.plainError(w, 500, "Interner Fehler", "Unbekannte Seite.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = set.ExecuteTemplate(w, view, data)
}

// navFor builds the navigation of the layout for the current host (the
// labels are the ones the design pins; GitHub-App and settings exist only
// on the local host and always link there).
func navFor(host string) []NavItem {
	h := host
	return []NavItem{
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
}
