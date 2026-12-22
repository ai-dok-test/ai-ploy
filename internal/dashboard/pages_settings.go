package dashboard

// Settings pages (spec 07 §3, §4.1, §4.1.2): the grouped settings view with
// the runtime forms, the guarded switch of the reachability settings and
// the pending view with confirm and revert. Local host only. The generation
// of a pending switch is never sent by the page — only Caddy's stamp on the
// browser request counts (the dispatch forwards it, see callAPIStream).

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RegisterSettingsPages registers the settings pages, the guarded-switch
// action and the pending endpoints (local host only; another {id} finds no
// route and answers 404).
func RegisterSettingsPages(s *Server) {
	s.Page("/hosts/local/settings", "settings.html", settingsPage)
	s.Action("/hosts/local/settings/save", settingsSave)
	s.Action("/hosts/local/settings/proxy", settingsProxy)
	s.Page("/hosts/local/settings/pending", "settings_pending.html", pendingPage)
	s.Action("/hosts/local/settings/pending/confirm", pendingConfirm)
	s.Action("/hosts/local/settings/pending/revert", pendingRevert)
	s.JSON("/hosts/local/json/settings/pending", pendingJSON)
}

// settingRow is one entry of the settings list as GET /v1/settings returns
// it (the values are the ones the API shows — already redacted).
type settingRow struct {
	Key, Value, Source string
	Env                bool // overridden by an AIPLOY_* variable
	Ignored            bool // rejected database row (shown, not changeable)
}

// reachValues carries the current values and sources of the five guarded
// keys.
type reachValues struct {
	TLSMode, Exposure, ACMEEmail, MTLSMode, CIDRs                 string
	TLSSource, ExposureSource, ACMESource, MTLSSource, CIDRSource string
}

// settingsPageData is the model of settings.html.
type settingsPageData struct {
	Runtime []settingRow
	Startup []settingRow
	Reach   reachValues
	Err     string
}

// settingsPageName is the redirect target of the settings actions.
const settingsPageName = "/hosts/local/settings"

// fetchSettings reads GET /v1/settings and splits the list into the three
// groups of the page: runtime (writable), reachability (guarded) and the
// read-only start-up keys.
func fetchSettings(cx *Context) (settingsPageData, *APIError, error) {
	var d settingsPageData
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "settings", nil, nil)
	if err != nil || apiErr != nil {
		return d, apiErr, err
	}
	var res struct {
		Settings []struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			Source   string `json:"source"`
			Writable bool   `json:"writable"`
			Group    string `json:"group"`
			Ignored  bool   `json:"ignored"`
		} `json:"settings"`
	}
	if !decodeJSON(out, &res) {
		return d, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	for _, e := range res.Settings {
		row := settingRow{Key: e.Key, Value: e.Value, Source: e.Source, Env: e.Source == "environment", Ignored: e.Ignored}
		switch {
		case e.Writable:
			d.Runtime = append(d.Runtime, row)
		case e.Group == "reachability":
			switch e.Key {
			case "tls_mode":
				d.Reach.TLSMode, d.Reach.TLSSource = e.Value, e.Source
			case "exposure":
				d.Reach.Exposure, d.Reach.ExposureSource = e.Value, e.Source
			case "acme_email":
				d.Reach.ACMEEmail, d.Reach.ACMESource = e.Value, e.Source
			case "mtls_mode":
				d.Reach.MTLSMode, d.Reach.MTLSSource = e.Value, e.Source
			case "mtls_enroll_cidrs":
				d.Reach.CIDRs, d.Reach.CIDRSource = e.Value, e.Source
			}
		default:
			// Start-up settings (domain, listeners, paths) and everything
			// else read-only: shown, no inputs.
			d.Startup = append(d.Startup, row)
		}
	}
	return d, nil, nil
}

// errBrokenAPIBody marks an undecodable API answer.
var errBrokenAPIBody = errors.New("the API answer could not be decoded")

// settingsPage renders the grouped settings view.
func settingsPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d, apiErr, err := fetchSettings(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
	}
	return d, nil
}

// settingsSave answers the runtime form (PUT /v1/settings {settings: {…}}).
// Only fields whose value differs from the value the API currently shows
// are sent; a submitted redaction placeholder ("***") is forwarded exactly
// as shown — the API keeps the stored value then.
func settingsSave(cx *Context) (string, error) {
	cur, apiErr, err := fetchSettings(cx)
	if err != nil {
		return settingsPageName, err
	}
	if apiErr != nil {
		return settingsPageName, cx.Fail(apiErr.Status, apiErr.Code, apiErrText(apiErr), "")
	}
	current := map[string]string{}
	for _, row := range cur.Runtime {
		current[row.Key] = row.Value
	}
	changes := map[string]string{}
	for key, vals := range cx.R.PostForm {
		if !strings.HasPrefix(key, "set_") || len(vals) == 0 {
			continue
		}
		name := strings.TrimPrefix(key, "set_")
		stored, known := current[name]
		if !known {
			continue // never inject keys the API does not list
		}
		v := strings.TrimSpace(vals[0])
		if len(v) > 4096 {
			v = v[:4096]
		}
		if v == stored {
			continue // unchanged
		}
		changes[name] = v // sent as is — "***" keeps the stored value (API)
	}
	if len(changes) == 0 {
		cx.Flash("info", "Keine Änderungen.")
		return settingsPageName, nil
	}
	body, err := json.Marshal(map[string]any{"settings": changes})
	if err != nil {
		return settingsPageName, err
	}
	st, _, rerr, err := callAPI(cx, http.MethodPut, "settings", nil, body)
	if err != nil {
		return settingsPageName, err
	}
	if rerr != nil {
		return settingsPageName, cx.Fail(st, rerr.Code, apiErrText(rerr), "")
	}
	cx.Flash("ok", "Einstellungen gespeichert ("+strconv.Itoa(len(changes))+" geändert).")
	return settingsPageName, nil
}

// The enumerations of the guarded keys (spec 07 §4.1.2).
var (
	tlsModes  = []string{"internal", "acme"}
	exposures = []string{"lan", "public"}
	mtlsModes = []string{"off", "optional", "required"}
)

// settingsProxy answers the "Wechsel starten" form (PUT /v1/settings/proxy
// {settings, confirm_seconds}): only values that differ from the current
// ones are submitted; confirm_seconds must be 30–600.
func settingsProxy(cx *Context) (string, error) {
	back := settingsPageName
	cur, apiErr, err := fetchSettings(cx)
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(apiErr.Status, apiErr.Code, apiErrText(apiErr), "")
	}
	one := func(name, current string, allowed []string) (string, bool) {
		v := formValue(cx, name)
		if v == current {
			return "", true
		}
		for _, a := range allowed {
			if a == v {
				return v, true
			}
		}
		return "", false
	}
	changes := map[string]string{}
	if v, ok := one("tls_mode", cur.Reach.TLSMode, tlsModes); !ok {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "tls_mode muss internal oder acme sein.", "")
	} else if v != "" {
		changes["tls_mode"] = v
	}
	if v, ok := one("exposure", cur.Reach.Exposure, exposures); !ok {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "exposure muss lan oder public sein.", "")
	} else if v != "" {
		changes["exposure"] = v
	}
	if v := formValue(cx, "acme_email"); v != cur.Reach.ACMEEmail {
		if len(v) > 254 {
			return back, cx.Fail(http.StatusBadRequest, "invalid_request", "acme_email ist zu lang.", "")
		}
		changes["acme_email"] = v
	}
	if v, ok := one("mtls_mode", cur.Reach.MTLSMode, mtlsModes); !ok {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "mtls_mode muss off, optional oder required sein.", "")
	} else if v != "" {
		changes["mtls_mode"] = v
	}
	if v := formValue(cx, "mtls_enroll_cidrs"); v != cur.Reach.CIDRs {
		if len(v) > 2048 {
			return back, cx.Fail(http.StatusBadRequest, "invalid_request", "mtls_enroll_cidrs ist zu lang.", "")
		}
		changes["mtls_enroll_cidrs"] = v
	}
	if len(changes) == 0 {
		cx.Flash("info", "Die eingereichten Werte ändern nichts — kein Wechsel gestartet.")
		return back, nil
	}
	confirmSeconds := 180
	if v := formValue(cx, "confirm_seconds"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 30 || n > 600 {
			return back, cx.Fail(http.StatusBadRequest, "invalid_request", "confirm_seconds muss zwischen 30 und 600 Sekunden liegen.", "")
		}
		confirmSeconds = n
	}
	body, err := json.Marshal(map[string]any{"settings": changes, "confirm_seconds": confirmSeconds})
	if err != nil {
		return back, err
	}
	st, _, rerr, err := callAPI(cx, http.MethodPut, "settings/proxy", nil, body)
	if err != nil {
		return back, err
	}
	if rerr != nil {
		return back, cx.Fail(st, rerr.Code, apiErrText(rerr), "")
	}
	cx.Flash("ok", "Ungesicherte Umstellung läuft — bitte jetzt bestätigen oder zurücksetzen, bevor der Timer abläuft.")
	return "/hosts/local/settings/pending", nil
}

// pendingData is the model of settings_pending.html.
type pendingData struct {
	Changes      []kvRow
	ConfirmUntil string
	SecondsLeft  int
}

// kvRow is one key/value pair of a table (sorted by key).
type kvRow struct{ K, V string }

// sortedKV converts a map to sorted rows.
func sortedKV(m map[string]string) []kvRow {
	out := make([]kvRow, 0, len(m))
	for k, v := range m {
		out = append(out, kvRow{K: k, V: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].K < out[j].K })
	return out
}

// fetchPending reads GET /v1/settings/pending (nil when nothing is pending)
// and computes the seconds left of the confirmation window.
func fetchPending(cx *Context) (map[string]any, int, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "settings/pending", nil, nil)
	if err != nil || apiErr != nil {
		return nil, 0, apiErr, err
	}
	var res struct {
		Pending map[string]any `json:"pending"`
	}
	if !decodeJSON(out, &res) {
		return nil, 0, &APIError{Code: "api_error"}, errBrokenAPIBody
	}
	secs := 0
	if res.Pending != nil {
		if untilS, _ := res.Pending["confirm_until"].(string); untilS != "" {
			if until, perr := time.Parse(time.RFC3339, untilS); perr == nil {
				secs = int(time.Until(until).Seconds())
				if secs < 0 {
					secs = 0
				}
			}
		}
	}
	return res.Pending, secs, nil, nil
}

// pendingPage renders the pending guarded switch. Without one the page
// redirects to the settings page (server side, no auto-reload by script).
func pendingPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	pending, secs, apiErr, err := fetchPending(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		return nil, cx.Fail(apiErr.Status, apiErr.Code, apiErrText(apiErr), "")
	}
	if pending == nil {
		// Nothing pending: back to the settings page (server-side redirect,
		// no auto-reload by script; no flash — the confirm/revert flash of
		// the action must survive this hop).
		http.Redirect(cx.W, cx.R, settingsPageName, http.StatusSeeOther)
		return nil, ErrSkipRender
	}
	d := pendingData{SecondsLeft: secs}
	if until, _ := pending["confirm_until"].(string); until != "" {
		d.ConfirmUntil = until
	}
	if changes, _ := pending["changes"].(map[string]any); changes != nil {
		m := map[string]string{}
		for k, v := range changes {
			m[k], _ = v.(string)
		}
		d.Changes = sortedKV(m)
	}
	return d, nil
}

// pendingConfirm answers "Bestätigen" (in-process POST
// /v1/settings/pending/confirm): no body and no generation — the header
// comes from Caddy via the dispatch. A 409 (Caddy was restarted in between)
// asks the operator to confirm again.
func pendingConfirm(cx *Context) (string, error) {
	st, _, apiErr, err := callAPI(cx, http.MethodPost, "settings/pending/confirm", nil, nil)
	if err != nil {
		return settingsPageName, err
	}
	if apiErr != nil {
		text := apiErrText(apiErr)
		if apiErr.Code == "pending_settings" {
			text = "die Generation stimmt nicht (Caddy wurde vermutlich neu gestartet) oder das Bestätigungsfenster ist abgelaufen"
		}
		return "/hosts/local/settings/pending", cx.Fail(st, apiErr.Code,
			"Bestätigung abgelehnt: "+text+" Wenn Caddy zwischenzeitlich neu gestartet wurde, ist die ausstehende Konfiguration neu geladen — bitte erneut bestätigen.", "")
	}
	cx.Flash("ok", "Konfiguration bestätigt — die neuen Werte sind jetzt dauerhaft.")
	return settingsPageName, nil
}

// pendingRevert answers "Zurücksetzen" (in-process POST
// /v1/settings/pending/revert): the previous configuration is restored at
// once.
func pendingRevert(cx *Context) (string, error) {
	st, _, apiErr, err := callAPI(cx, http.MethodPost, "settings/pending/revert", nil, nil)
	if err != nil {
		return settingsPageName, err
	}
	if apiErr != nil {
		return settingsPageName, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	cx.Flash("ok", "Zurückgesetzt — die vorherige Konfiguration ist wieder aktiv.")
	return settingsPageName, nil
}

// pendingJSON is the poll endpoint of the pending page: the pending object
// (or null) and the seconds left of the window.
func pendingJSON(cx *Context) (any, error) {
	pending, secs, apiErr, err := fetchPending(cx)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		return nil, cx.Fail(apiErr.Status, apiErr.Code, apiErrText(apiErr), "")
	}
	return map[string]any{"pending": pending, "seconds_left": secs}, nil
}
