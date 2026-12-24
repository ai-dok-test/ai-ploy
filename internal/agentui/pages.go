// The pages of the gate: the sign-in form, the TOTP form, the enrollment
// and the error page. They are standalone documents with their own
// stylesheet — the gate is not the dashboard and shares none of its
// chrome (and none of its session).
package agentui

import (
	"html/template"
	"net/http"
	"strconv"
)

// pageData carries the values of the pages.
type pageData struct {
	// CSRF is the token of the form (the pre-session cookie holds the
	// same value).
	CSRF string
	// Message is the generic message of a refused attempt.
	Message string
	// TOTPSecret, TOTPURI and TOTPQR are the enrollment data (the seed as
	// text, the otpauth URI and the QR code).
	TOTPSecret string
	TOTPURI    string
	TOTPQR     template.HTML
}

// render writes a page of the gate.
func (s *Server) render(w http.ResponseWriter, r *http.Request, view string, status int, data pageData) {
	t := s.tmpl[view]
	if t == nil {
		s.plainError(w, r, http.StatusInternalServerError, "Interner Fehler", "Bitte erneut versuchen.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.Execute(w, data); err != nil {
		// The header is already written: nothing left to do but stop.
		return
	}
}

// plainError renders the standalone error page.
func (s *Server) plainError(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	t := s.tmpl["error.html"]
	if t == nil {
		return
	}
	_ = t.Execute(w, struct {
		Status  int
		Title   string
		Message string
	}{Status: status, Title: title, Message: message})
}

// notFound answers an unknown path of the gate.
func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.plainError(w, r, http.StatusNotFound, "Seite nicht gefunden", "Dieser Pfad existiert nicht.")
}

// staticHandler serves the stylesheet of the gate. It is the only static
// resource; the CSP allows no other one.
func (s *Server) staticHandler(w http.ResponseWriter, r *http.Request) {
	body, err := gateCSS()
	if err != nil {
		s.plainError(w, r, http.StatusNotFound, "Nicht gefunden", "Unbekannte Datei.")
		return
	}
	// The pipeline set Cache-Control: no-store; the stylesheet may cache.
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
