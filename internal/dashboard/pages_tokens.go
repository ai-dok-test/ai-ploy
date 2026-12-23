package dashboard

// Token & mTLS pages (spec 07 §3): API tokens, enrollment tokens and
// client certificates, per host. New token secrets and enrollment tokens
// are shown exactly once — in the flash of the redirect target; no page
// ever renders them again (spec 07 §7.1).
//
// The browser certificate (spec 07 §7.2, command-free browser setup) also
// lives here: the platform issues the operator's browser certificate itself
// and hands it out as a ready PKCS#12 download; the enrollment token for the
// very first device is shown exactly once through the server-side one-shot
// store.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RegisterTokenPages registers the token and mTLS pages of spec 07 §3.
func RegisterTokenPages(s *Server) {
	s.Page("/hosts/{id}/tokens", "tokens.html", tokensPage)
	s.Action("/hosts/{id}/tokens/create", tokenCreate)
	s.Action("/hosts/{id}/tokens/revoke", tokenRevoke)
	s.Action("/hosts/{id}/tokens/enroll", enrollTokenMint)
	s.Page("/hosts/{id}/mtls", "mtls.html", mtlsPage)
	s.Action("/hosts/{id}/mtls/revoke-cert", clientCertRevoke)
	// Browser certificate (local host only): the routes are literal, so an
	// attached host id never reaches them — an attached host's mTLS page
	// stays read-only for the browser forms.
	registerStreamAction(s, "/hosts/local/mtls/browser-cert", browserCertCreate)
	s.Action("/hosts/local/mtls/browser-enroll-token", browserEnrollToken)
}

// registerStreamAction registers a POST-only route whose success answer is a
// download: the handler writes its own response and returns ErrSkipRender
// (like a page download), a failure lands as the flash of the redirect
// target exactly like a normal action. The pipeline (session, CSRF, Origin,
// body cap) wraps the mux, so the stream action passes the same checks.
func registerStreamAction(s *Server, route string, fn PageFunc) {
	if !s.claim("POST " + route) {
		return
	}
	s.claim("GET " + route)
	s.mux.HandleFunc("POST "+route, s.wrapStreamAction(route, fn))
	s.mux.HandleFunc("GET "+route, methodNotAllowed(http.MethodPost))
}

// wrapStreamAction is wrapAction for a download endpoint: ErrSkipRender and
// a nil error mean the response was written, everything else behaves like a
// failing action (flash on the redirect target).
func (s *Server) wrapStreamAction(route string, fn PageFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cx, ok := s.contextOf(w, r, route)
		if !ok {
			return
		}
		_, err := fn(w, r, cx)
		if err == nil || errors.Is(err, ErrSkipRender) {
			return // the handler wrote its own response (the download)
		}
		if cx.tokenRevoked {
			s.renderSetupRequired(w, r)
			return
		}
		var ce *certError
		if errors.As(err, &ce) {
			s.renderCertRequired(w, r, ce.code, ce.message)
			return
		}
		message := "Aktion fehlgeschlagen."
		var fe *failError
		if errors.As(err, &fe) && fe.message != "" {
			message = fe.message
		}
		setFlash(w, "error", message)
		http.Redirect(w, r, "/hosts/local/mtls", http.StatusSeeOther)
	}
}

// enrollHint is the operator-side usage of an enrollment token.
const enrollHint = "aiploy mtls enroll --enroll-token-file <datei>"

// tokensPageData is the model of tokens.html.
type tokensPageData struct {
	Tokens     []tokenRow
	Enrollable []tokenRow // active tokens an enrollment token can be minted for
	MtlsOff    bool       // mtls_mode: off — the API refuses enrollments
	Err        string
}

type tokenRow struct {
	ID, Name, Role, Scope, Revoked string
	Active                         bool
	Dashboard                      bool // the token the dashboard itself acts through
}

// fetchTokens reads GET /v1/tokens.
func fetchTokens(cx *Context) ([]tokenRow, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "tokens", nil, nil)
	if err != nil || apiErr != nil {
		return nil, apiErr, err
	}
	var res struct {
		Tokens []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Role         string `json:"role"`
			ScopeProject string `json:"scope_project"`
			RevokedAt    string `json:"revoked_at"`
		} `json:"tokens"`
	}
	if !decodeJSON(out, &res) {
		return nil, &APIError{Code: "api_error"}, fmt.Errorf("broken token list")
	}
	rows := make([]tokenRow, 0, len(res.Tokens))
	for _, t := range res.Tokens {
		rows = append(rows, tokenRow{
			ID: t.ID, Name: t.Name, Role: t.Role, Scope: t.ScopeProject,
			Revoked: t.RevokedAt, Active: t.RevokedAt == "",
			Dashboard: t.Name == "dashboard",
		})
	}
	return rows, nil, nil
}

// tokensPage renders the API tokens and the enrollment-token form.
func tokensPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := tokensPageData{}
	rows, apiErr, err := fetchTokens(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	d.Tokens = rows
	for _, t := range rows {
		if t.Active {
			d.Enrollable = append(d.Enrollable, t)
		}
	}
	// mtls_mode: off hides the mint form — the API refuses every enrollment
	// while it is off (409 mtls_disabled).
	if h, _, herr := fetchMTLSHealth(cx); herr != nil {
		return nil, herr
	} else if h.Mode == "off" {
		d.MtlsOff = true
	}
	return d, nil
}

// formValue reads and trims one form field.
func formValue(cx *Context, name string) string {
	return strings.TrimSpace(cx.R.PostForm.Get(name))
}

// jsonString encodes one string as a JSON string value.
func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// tokenCreate answers the "Erstellen" form (POST /v1/tokens). The new
// secret is shown exactly once: as the flash message of the redirect
// target.
func tokenCreate(cx *Context) (string, error) {
	back := "/hosts/" + cx.HostID() + "/tokens"
	name := formValue(cx, "name")
	role := formValue(cx, "role")
	scope := formValue(cx, "scope_project")
	if name == "" || len(name) > 128 {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Der Token-Name ist erforderlich (höchstens 128 Zeichen).", "")
	}
	if role != "agent" && role != "operator" {
		role = "agent"
	}
	if role != "agent" {
		scope = ""
	}
	st, out, apiErr, err := callAPI(cx, http.MethodPost, "tokens", nil,
		[]byte(`{"name":`+jsonString(name)+`,"role":`+jsonString(role)+`,"scope_project":`+jsonString(scope)+`}`))
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	var res struct {
		Token string `json:"token"`
	}
	if !decodeJSON(out, &res) || res.Token == "" {
		return back, cx.Fail(http.StatusInternalServerError, "internal", "Die Antwort der API konnte nicht gelesen werden.", "")
	}
	// The secret is shown exactly once: it is kept on the server (keyed by
	// the session) and rendered in the page of the redirect target — never
	// in a cookie (a cookie is readable by every tab and stays in the
	// browser).
	cx.OneShot(back, "Neuer API-Token", res.Token)
	cx.Flash("ok", "Neuer API-Token erstellt — bitte jetzt kopieren, er wird nur einmal angezeigt.")
	return back, nil
}

// tokenRevoke answers the per-token "Widerrufen" confirmation form
// (DELETE /v1/tokens/{id}). Revoking the dashboard token cuts every
// dashboard action until a new setup — the page warns in advance.
func tokenRevoke(cx *Context) (string, error) {
	back := "/hosts/" + cx.HostID() + "/tokens"
	id := formValue(cx, "id")
	if id == "" || len(id) > 128 || strings.ContainsAny(id, "/\\") {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Die Token-Kennung fehlt oder ist ungültig.", "")
	}
	rows, apiErr, err := fetchTokens(cx)
	if err != nil {
		return back, err
	}
	name := ""
	if apiErr == nil {
		for _, t := range rows {
			if t.ID == id {
				name = t.Name
			}
		}
	}
	_, _, rerr, err := callAPI(cx, http.MethodDelete, "tokens/"+url.PathEscape(id), nil, nil)
	if err != nil {
		return back, err
	}
	if rerr != nil {
		return back, cx.Fail(http.StatusBadGateway, rerr.Code, apiErrText(rerr), "")
	}
	if name == "dashboard" {
		cx.Flash("error", "Das Token „dashboard“ wurde widerrufen: jede Dashboard-Aktion ist jetzt blockiert, bis über /setup ein neuer Token eingerichtet ist (aiployd operator setup-code).")
	} else {
		cx.Flash("ok", "Token widerrufen.")
	}
	return back, nil
}

// tokenIDRE bounds an API token id as submitted by a form (ids are
// tok_<hex>; anything longer or with separators is refused before the call).
var tokenIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// enrollTokenMint answers the "Ausstellen" form (POST
// /v1/mtls/enroll-tokens {token_id, label, ttl_minutes}). The enrollment
// secret is shown exactly once, with the enroll command hint.
func enrollTokenMint(cx *Context) (string, error) {
	back := "/hosts/" + cx.HostID() + "/tokens"
	tokenID := formValue(cx, "token_id")
	label := formValue(cx, "label")
	ttlRaw := formValue(cx, "ttl_minutes")
	if !tokenIDRE.MatchString(tokenID) {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Es muss ein gültiger API-Token ausgewählt sein.", "")
	}
	if len(label) > 200 {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Das Label darf höchstens 200 Zeichen haben.", "")
	}
	ttl := 60
	if ttlRaw != "" {
		n, err := strconv.Atoi(ttlRaw)
		if err != nil || n <= 0 || n > 60*24*7 {
			return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Die TTL muss eine Anzahl von Minuten sein (höchstens 7 Tage).", "")
		}
		ttl = n
	}
	st, out, apiErr, err := callAPI(cx, http.MethodPost, "mtls/enroll-tokens", nil,
		[]byte(`{"token_id":`+jsonString(tokenID)+`,"label":`+jsonString(label)+`,"ttl_minutes":`+strconv.Itoa(ttl)+`}`))
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	var res struct {
		EnrollToken string `json:"enroll_token"`
		ExpiresAt   string `json:"expires_at"`
	}
	if !decodeJSON(out, &res) || res.EnrollToken == "" {
		return back, cx.Fail(http.StatusInternalServerError, "internal", "Die Antwort der API konnte nicht gelesen werden.", "")
	}
	// The enrollment secret is shown exactly once (server-side, in the page
	// of the redirect target — never in a cookie).
	cx.OneShot(back, "Enrollment-Token", res.EnrollToken)
	cx.Flash("ok", "Enrollment-Token erstellt — bitte jetzt kopieren, er wird nur einmal angezeigt. Einsatz: "+
		enrollHint+" (gültig bis "+res.ExpiresAt+")")
	return back, nil
}

// --- mTLS page ---------------------------------------------------------------

// certRow is one client certificate of the table.
type certRow struct {
	Serial, Label, Fingerprint, Issued, Expires string
	Revoked                                     bool
}

// browserCertRow is one browser certificate of the browser table (spec 07
// §7.2): the platform issued it for the dedicated `browser` token, the
// operator imported the PKCS#12 bundle into their browser.
type browserCertRow struct {
	Serial, Label, Fingerprint, Issued, Expires string
	Revoked                                     bool
}

// mtlsPageData is the model of mtls.html.
type mtlsPageData struct {
	Mode          string
	CAFingerprint string
	HealthErr     string
	Certs         []certRow
	Disabled      bool // mtls_mode: off — the API answers mtls_disabled
	Err           string
	// Browser certificate section (spec 07 §7.2, local host only — the
	// page of an attached host stays read-only for the browser forms).
	Local          bool
	Domain         string
	BrowserCerts   []browserCertRow
	BrowserTokenID string
	BrowserErr     string
}

// mtlsHealth is the mtls block of GET /v1/health (mode and client CA
// fingerprint; a 503 of the health checks still carries it).
type mtlsHealth struct {
	Mode        string
	Fingerprint string
	Note        string // the health answer reports an unreadable client CA
}

// fetchMTLSHealth reads the mtls block of GET /v1/health. The health
// handler answers 503 when a check fails but still carries the mtls block —
// both 200 and 503 are parsed; other statuses come back as APIError.
func fetchMTLSHealth(cx *Context) (mtlsHealth, *APIError, error) {
	st, out, apiErr, err := callAPI(cx, http.MethodGet, "health", nil, nil)
	if err != nil || apiErr != nil {
		if st == http.StatusServiceUnavailable {
			var res struct {
				Mtls struct {
					Mode                string `json:"mode"`
					ClientCAFingerprint string `json:"client_ca_fingerprint"`
					Error               string `json:"error"`
				} `json:"mtls"`
			}
			if decodeJSON(out, &res) {
				return mtlsHealth{Mode: res.Mtls.Mode, Fingerprint: res.Mtls.ClientCAFingerprint, Note: res.Mtls.Error}, nil, nil
			}
		}
		return mtlsHealth{}, apiErr, err
	}
	var res struct {
		Mtls struct {
			Mode                string `json:"mode"`
			ClientCAFingerprint string `json:"client_ca_fingerprint"`
			Error               string `json:"error"`
		} `json:"mtls"`
	}
	if !decodeJSON(out, &res) {
		return mtlsHealth{}, &APIError{Status: st, Code: "api_error"}, nil
	}
	return mtlsHealth{Mode: res.Mtls.Mode, Fingerprint: res.Mtls.ClientCAFingerprint, Note: res.Mtls.Error}, nil, nil
}

// fetchBrowserCerts reads GET /v1/mtls/browser-certs: the browser
// certificates of the dedicated `browser` token.
func fetchBrowserCerts(cx *Context) ([]browserCertRow, string, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "mtls/browser-certs", nil, nil)
	if err != nil || apiErr != nil {
		return nil, "", apiErr, err
	}
	var res struct {
		TokenID      string `json:"token_id"`
		Certificates []struct {
			Serial      string `json:"serial"`
			Label       string `json:"label"`
			Fingerprint string `json:"fingerprint"`
			IssuedAt    string `json:"issued_at"`
			NotAfter    string `json:"not_after"`
			RevokedAt   string `json:"revoked_at"`
		} `json:"certificates"`
	}
	if !decodeJSON(out, &res) {
		return nil, "", &APIError{Code: "api_error"}, fmt.Errorf("broken browser certificate list")
	}
	rows := make([]browserCertRow, 0, len(res.Certificates))
	for _, c := range res.Certificates {
		rows = append(rows, browserCertRow{
			Serial: c.Serial, Label: c.Label, Fingerprint: c.Fingerprint,
			Issued: c.IssuedAt, Expires: c.NotAfter, Revoked: c.RevokedAt != "",
		})
	}
	return rows, res.TokenID, nil, nil
}

// mtlsPage renders mode, client CA fingerprint, the certificate table and —
// on the local host — the browser certificate section (three steps, create
// form, browser table, enrollment-token button).
func mtlsPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := mtlsPageData{Local: cx.HostID() == "local", Domain: cx.srv.cfg.Domain}
	h, apiErr, err := fetchMTLSHealth(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
	} else {
		d.Mode = h.Mode
		d.CAFingerprint = h.Fingerprint
		if h.Note != "" {
			d.HealthErr = h.Note + " (Client-CA nicht lesbar)"
		}
	}
	_, out, certsErr, err := callAPI(cx, http.MethodGet, "mtls/certs", nil, nil)
	if err != nil {
		return nil, err
	}
	if certsErr != nil {
		if certsErr.Code == "mtls_disabled" {
			d.Disabled = true
		} else {
			d.Err = apiErrText(certsErr)
		}
	} else {
		var res struct {
			Certs []struct {
				Serial      string `json:"serial"`
				TokenID     string `json:"token_id"`
				Label       string `json:"label"`
				Fingerprint string `json:"fingerprint"`
				IssuedAt    string `json:"issued_at"`
				NotAfter    string `json:"not_after"`
				RevokedAt   string `json:"revoked_at"`
			} `json:"certs"`
		}
		if !decodeJSON(out, &res) {
			d.Err = "Die Antwort der API konnte nicht gelesen werden."
		}
		for _, c := range res.Certs {
			d.Certs = append(d.Certs, certRow{
				Serial: c.Serial, Label: c.Label, Fingerprint: c.Fingerprint,
				Issued: c.IssuedAt, Expires: c.NotAfter, Revoked: c.RevokedAt != "",
			})
		}
	}
	// The browser certificates exist only on the local host; with mTLS off
	// the API answers mtls_disabled — the template shows the note instead
	// of the forms.
	if d.Local && !d.Disabled && h.Mode != "off" {
		rows, tokenID, bapiErr, berr := fetchBrowserCerts(cx)
		if berr != nil {
			return nil, berr
		}
		if bapiErr != nil {
			d.BrowserErr = apiErrText(bapiErr)
		}
		d.BrowserCerts, d.BrowserTokenID = rows, tokenID
	}
	return d, nil
}

// certSerialRE bounds a serial as the form submits it (decimal or hex, as
// Caddy stamps or the table shows).
var certSerialRE = regexp.MustCompile(`^(?:0x)?[0-9a-fA-F]{1,40}$`)

// clientCertRevoke answers the per-certificate confirmation form
// (DELETE /v1/mtls/certs/{serial}).
func clientCertRevoke(cx *Context) (string, error) {
	back := "/hosts/" + cx.HostID() + "/mtls"
	serial := formValue(cx, "serial")
	if !certSerialRE.MatchString(serial) {
		return back, cx.Fail(http.StatusBadRequest, "invalid_serial", "Die Seriennummer muss eine positive Dezimal- oder Hexadezimalzahl sein.", "")
	}
	st, _, apiErr, err := callAPI(cx, http.MethodDelete, "mtls/certs/"+url.PathEscape(serial), nil, nil)
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	cx.Flash("ok", "Zertifikat widerrufen (die Anwendungsprüfung greift sofort; der TLS-Handshake läuft bis zum Ablauf des Zertifikats oder bis Caddy neu startet weiter).")
	return back, nil
}

// --- Browser-Zertifikat (spec 07 §7.2, command-free browser setup) -----------

// browserCertLabelRE bounds the device name as the form submits it — the
// same charset and length the API accepts (1–64 characters).
var browserCertLabelRE = regexp.MustCompile(`^[A-Za-z0-9_.@ -]{1,64}$`)

// browserCertCreate answers the "Browser-Zertifikat erstellen" form (POST
// /v1/mtls/browser-certs {label, password}): the API issues the certificate,
// builds the PKCS#12 bundle and this route streams it to the browser with
// the API's Content-Type and Content-Disposition. The password is used once
// for the bundle and never stored, flashed or logged — it never appears in
// the response or a cookie (only inside the encrypted bundle, which the
// operator imports and deletes).
func browserCertCreate(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	label := formValue(cx, "label")
	// The password is never trimmed: the operator chose it, byte for byte.
	password := cx.R.PostForm.Get("password")
	if !browserCertLabelRE.MatchString(label) {
		return nil, cx.Fail(http.StatusBadRequest, "invalid_request",
			"Der Gerätename muss 1–64 Zeichen aus A-Z, a-z, 0-9, Punkt, Unterstrich, @, Bindestrich oder Leerzeichen sein.", "")
	}
	if len(password) < 4 || len(password) > 256 {
		return nil, cx.Fail(http.StatusBadRequest, "invalid_request",
			"Das Import-Passwort muss 4 bis 256 Zeichen lang sein.", "")
	}
	st, hdr, body, err := callAPIStream(cx, http.MethodPost, "mtls/browser-certs", nil,
		[]byte(`{"label":`+jsonString(label)+`,"password":`+jsonString(password)+`}`))
	if err != nil {
		return nil, err
	}
	if st < 200 || st > 299 {
		e := parseAPIError(st, body)
		return nil, cx.Fail(st, e.Code, apiErrText(&e), "")
	}
	// Fallback headers for an API answer without them (the API sets both;
	// the label charset makes the file name safe).
	fallbackCD := `attachment; filename="aiploy-browser-` + label + `-` + time.Now().UTC().Format("20060102") + `.p12"`
	return nil, writeDownload(cx, st, hdr, body, "application/x-pkcs12", fallbackCD, nil, nil)
}

// browserEnrollToken answers the "Einrichtungs-Token für die Ersteinrichtung
// ausstellen" button (POST /v1/mtls/browser-enroll-tokens {label?, ttl_minutes?}):
// the token is shown exactly once through the server-side one-shot store,
// on the page next to the https://enroll.<domain>/ link — never in a cookie
// and never again afterwards. Default TTL 60 minutes, at most 1440.
func browserEnrollToken(cx *Context) (string, error) {
	back := "/hosts/local/mtls"
	label := formValue(cx, "label")
	ttlRaw := formValue(cx, "ttl_minutes")
	ttl := 60
	if ttlRaw != "" {
		n, terr := strconv.Atoi(ttlRaw)
		if terr != nil || n <= 0 || n > 1440 {
			return back, cx.Fail(http.StatusBadRequest, "invalid_request",
				"Die TTL muss eine Anzahl von Minuten sein (höchstens 1440).", "")
		}
		ttl = n
	}
	body := `{"ttl_minutes":` + strconv.Itoa(ttl) + `}`
	if label != "" {
		body = `{"label":` + jsonString(label) + `,"ttl_minutes":` + strconv.Itoa(ttl) + `}`
	}
	st, out, apiErr, err := callAPI(cx, http.MethodPost, "mtls/browser-enroll-tokens", nil, []byte(body))
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	var res struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if !decodeJSON(out, &res) || res.Token == "" {
		return back, cx.Fail(http.StatusInternalServerError, "internal", "Die Antwort der API konnte nicht gelesen werden.", "")
	}
	// Shown exactly once, server-side (like every secret of this surface).
	cx.OneShot(back, "Einrichtungs-Token (Browser-Ersteinrichtung)", res.Token)
	flash := "Einrichtungs-Token erstellt — er wird nur einmal angezeigt (oben) und ist genau einmal auf https://enroll." +
		cx.srv.cfg.Domain + "/ benutzbar"
	if res.ExpiresAt != "" {
		flash += " (gültig bis " + res.ExpiresAt + ")"
	}
	cx.Flash("ok", flash+".")
	return back, nil
}
