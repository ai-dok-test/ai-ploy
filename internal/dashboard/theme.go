// The colour-scheme preference of the operator (light, dark or the system
// default). The choice lives in a cookie of the browser and is rendered into
// the <html> element as data-theme; without a cookie the stylesheet follows
// prefers-color-scheme. The switch is a plain form POST — CSRF and Origin
// come from the pipeline, no script and no inline code are involved.
package dashboard

import (
	"net/http"
	"net/url"
	"strings"
)

// The three states of the switch (the cookie carries the same words).
const (
	themeLight  = "light"
	themeDark   = "dark"
	themeSystem = "system"
)

// themeMaxAge keeps the choice for a year; every switch renews it.
const themeMaxAge = 365 * 24 * 3600

// themeOf returns the state to render for a request: "light", "dark" or
// "system" (no cookie, or a value that is none of the three).
func themeOf(r *http.Request) string {
	if r == nil {
		return themeSystem
	}
	if c, err := r.Cookie(themeCookie); err == nil {
		switch c.Value {
		case themeLight, themeDark, themeSystem:
			return c.Value
		}
	}
	return themeSystem
}

// setThemeCookie stores the choice with the hardening of the other cookies
// (__Host- prefix: Secure, Path=/, no Domain).
func setThemeCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: themeCookie, Value: value, Path: "/",
		MaxAge: themeMaxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// themeReturnTo validates the page the switch returns to: a local path only.
// Everything else falls back to "/": absolute URLs, protocol-relative
// "//host", backslashes (browsers read "/\host" as "//host"), control
// characters, anything that does not parse.
func themeReturnTo(raw string) string {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c < 0x20 || c == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "/"
	}
	return u.String()
}

// registerTheme wires POST /theme (GET answers 405 like every action). The
// form carries the CSRF token, the wanted state and the page to return to.
func (s *Server) registerTheme() {
	s.Action("/theme", func(cx *Context) (string, error) {
		value := cx.R.PostForm.Get("theme")
		if value != themeLight && value != themeDark && value != themeSystem {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", "Unbekanntes Farbschema.", "")
		}
		setThemeCookie(cx.W, value)
		return themeReturnTo(cx.R.PostForm.Get("return_to")), nil
	})
}
