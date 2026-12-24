package dashboard

// Token & mTLS pages (spec 07 §3): API tokens, enrollment tokens and
// client certificates, per host. New token secrets and enrollment tokens
// are shown exactly once — in the flash of the redirect target; no page
// ever renders them again (spec 07 §7.1).
//
// Phase E: the browser PKCS#12 path is gone (the dashboard sign-in is
// password + TOTP); this page keeps API tokens, enrollment tokens and
// the agent/client certificates.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// RegisterTokenPages registers the token and mTLS pages of spec 07 §3.
func RegisterTokenPages(s *Server) {
	s.Page("/hosts/{id}/tokens", "tokens.html", tokensPage)
	s.Action("/hosts/{id}/tokens/create", tokenCreate)
	s.Action("/hosts/{id}/tokens/revoke", tokenRevoke)
	s.Action("/hosts/{id}/tokens/enroll", enrollTokenMint)
	s.Action("/hosts/{id}/tokens/setup", tokenSetupMint)
	s.Page("/hosts/{id}/mtls", "mtls.html", mtlsPage)
	s.Action("/hosts/{id}/mtls/revoke-cert", clientCertRevoke)
	// Phase E: no browser-certificate routes any more.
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

// formValueAny returns the first non-empty value of the named fields.
//
// The three forms of the tokens page carry a prefix per form (token_, setup_
// enroll_): they share no key, so a failed submission of one form refills
// only that form. The unprefixed name is still accepted (a form posted by
// an older page or by a script).
func formValueAny(cx *Context, names ...string) string {
	for _, name := range names {
		if v := formValue(cx, name); v != "" {
			return v
		}
	}
	return ""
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
	name := formValueAny(cx, "token_name", "name")
	role := formValueAny(cx, "token_role", "role")
	scope := formValueAny(cx, "token_scope_project", "scope_project")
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
	label := formValueAny(cx, "enroll_label", "label")
	ttlRaw := formValueAny(cx, "enroll_ttl_minutes", "ttl_minutes")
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

// tokenSetupMint is the bundled agent setup (phase E, Hebel 1): one form
// mints the agent API token AND its one-time mTLS enrollment token and
// shows both once, together with a ready setup file and installer line.
// If the enrollment call fails, the just-created token is revoked again
// (no half-ready agent). With mtls_mode off only the token is minted.
func tokenSetupMint(cx *Context) (string, error) {
	back := "/hosts/" + cx.HostID() + "/tokens"
	name := formValueAny(cx, "setup_name", "name")
	scope := formValueAny(cx, "setup_scope_project", "scope_project")
	label := formValueAny(cx, "setup_label", "label")
	ttlRaw := formValueAny(cx, "setup_ttl_minutes", "ttl_minutes")
	if name == "" || len(name) > 128 {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Der Token-Name ist erforderlich (höchstens 128 Zeichen).", "")
	}
	if label == "" {
		label = name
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
	st, out, apiErr, err := callAPI(cx, http.MethodPost, "tokens", nil,
		[]byte(`{"name":`+jsonString(name)+`,"role":"agent","scope_project":`+jsonString(scope)+`}`))
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	var created struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	if !decodeJSON(out, &created) || created.Token == "" || created.ID == "" {
		return back, cx.Fail(http.StatusInternalServerError, "internal", "Die Antwort der API konnte nicht gelesen werden.", "")
	}
	enrollBody := fmt.Sprintf(`{"token_id":%s,"label":%s,"ttl_minutes":%d}`,
		jsonString(created.ID), jsonString(label), ttl)
	st, out, apiErr, err = callAPI(cx, http.MethodPost, "mtls/enroll-tokens", nil, []byte(enrollBody))
	if err != nil {
		return back, err
	}
	if apiErr != nil && apiErr.Code == "mtls_disabled" {
		// mTLS off: the token alone is the (documented) state — say so in
		// the one-time block instead of failing the whole setup.
		value := "API-Token: " + created.Token + "\n" +
			"(mTLS ist aus — kein Enrollment-Token; der Agent läuft nur mit diesem Token.)\n" +
			"Einrichtung auf dem Agent-Rechner (Datei mit Modus 0600, --setup-file des Agent-Installers):\n" +
			"token=" + created.Token + "\n" +
			agentSetupInstallLine(cx)
		cx.OneShot(back, "Agent-Token (mTLS aus)", value)
		cx.Flash("ok", "Agent-Token erstellt — er wird nur einmal angezeigt. mTLS ist aus, daher ohne Enrollment.")
		return back, nil
	}
	if apiErr != nil {
		// Roll back: an agent token without its enrollment token would be
		// a half-ready credential lying around.
		_, _, _, _ = callAPI(cx, http.MethodDelete, "tokens/"+url.PathEscape(created.ID), nil, nil)
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr)+
			" Der neu erstellte Agent-Token wurde wieder widerrufen.", "")
	}
	var enrolled struct {
		EnrollToken string `json:"enroll_token"`
		ExpiresAt   string `json:"expires_at"`
	}
	if !decodeJSON(out, &enrolled) || enrolled.EnrollToken == "" {
		_, _, _, _ = callAPI(cx, http.MethodDelete, "tokens/"+url.PathEscape(created.ID), nil, nil)
		return back, cx.Fail(http.StatusInternalServerError, "internal",
			"Die Antwort der API konnte nicht gelesen werden. Der Agent-Token wurde wieder widerrufen.", "")
	}
	value := "API-Token: " + created.Token + "\n" +
		"Enrollment-Token: " + enrolled.EnrollToken + " (gültig bis " + enrolled.ExpiresAt + ")\n" +
		"Einrichtung auf dem Agent-Rechner (Datei mit Modus 0600, --setup-file des Agent-Installers):\n" +
		"token=" + created.Token + "\n" +
		"enroll_token=" + enrolled.EnrollToken + "\n" +
		agentSetupInstallLine(cx)
	cx.OneShot(back, "Agent-Setup (Token + Enrollment)", value)
	cx.Flash("ok", "Agent-Token und Enrollment-Token erstellt — beide werden nur einmal angezeigt. Der Schlüssel bleibt auf dem Agent-Rechner.")
	return back, nil
}

// agentSetupInstallLine is the ready installer line of the bundled setup
// (the CA fingerprint comes from the host installer's output).
func agentSetupInstallLine(cx *Context) string {
	return "Installer: install-agent.sh --api https://api." + cx.srv.cfg.Domain +
		" --ca-fingerprint sha256:<Fingerabdruck aus der Installer-Ausgabe> --setup-file <datei>"
}

// --- mTLS page ---------------------------------------------------------------

// certRow is one client certificate of the table.
type certRow struct {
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
	Local         bool
	Domain        string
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

// mtlsPage renders mode, client CA fingerprint and the certificate table.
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
