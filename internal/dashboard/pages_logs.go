package dashboard

// Platform logs page (spec 07 §4.4): source select, since/tail filters,
// output in <pre>, download through the API's own download. Per host: local
// dispatches in process, an attached host answers through hosts.Do.
//
// This file also carries the shared helpers of this page lane (callAPI,
// callAPIStream, apiErrText): thin wrappers around Context.API with the
// response headers kept for the download routes and the mapping of API
// error codes to short German texts.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// --- shared helpers of the page lane ----------------------------------------

// callAPI performs one API call on the request's host. A non-2xx answer
// comes back as APIError (the pages map the code to a short German text);
// err is a transport-level failure (no dispatch, revoked dashboard token) —
// the caller returns it unchanged so the pipeline renders the right error
// page.
func callAPI(cx *Context, method, rel string, query url.Values, body []byte) (int, []byte, *APIError, error) {
	st, _, out, err := callAPIStream(cx, method, rel, query, body)
	if err != nil {
		return 0, nil, nil, err
	}
	if st < 200 || st > 299 {
		e := parseAPIError(st, out)
		return st, out, &e, nil
	}
	return st, out, nil, nil
}

// callAPIStream performs one API call and keeps the response headers: the
// download routes forward Content-Type and Content-Disposition, and the
// Caddy stamp of the browser request (X-Aiploy-Proxy-Generation) travels to
// the API. The local host dispatches in process like Context.API — fail
// closed BEFORE any dispatch, session end on a 401. An attached host
// answers through hosts.Do, which transports no headers; the caller then
// sets the download headers itself from the requested format.
func callAPIStream(cx *Context, method, rel string, query url.Values, body []byte) (int, http.Header, []byte, error) {
	if cx.HostID() == "local" {
		if cx.srv.cfg.API == nil {
			return 0, nil, nil, errors.New("no API configured for the dashboard")
		}
		token, err := cx.srv.accounts().DashboardToken()
		if err != nil {
			_ = cx.srv.accounts().Logout(cx.Session.ID)
			deleteCookie(cx.W, sessionCookie)
			deleteCookie(cx.W, csrfCookie)
			cx.tokenRevoked = true
			return 0, nil, nil, errNoDashboardToken
		}
		req, err := dispatchRequest(cx.R, method, "/v1/"+strings.TrimPrefix(rel, "/"), query, body)
		if err != nil {
			return 0, nil, nil, err
		}
		// The generation of a pending switch is Caddy's stamp on the
		// dashboard site; the dispatch copies it (api.Dispatch does the same
		// for its inner request). Copied here as well so the value reaches
		// the API exactly as the browser request carried it — the page
		// itself never sends a generation in a body.
		if gen := cx.R.Header.Get("X-Aiploy-Proxy-Generation"); gen != "" {
			req.Header.Set("X-Aiploy-Proxy-Generation", gen)
		}
		rec := &dispatchRecorder{header: http.Header{}}
		func() {
			defer func() {
				if p := recover(); p != nil && rec.status == 0 {
					rec.header.Set("Content-Type", "application/json")
					rec.status = http.StatusInternalServerError
					rec.wrote = true
					rec.body.WriteString(`{"error":{"code":"internal","message":"the API handler panicked"}}`)
				}
			}()
			cx.srv.cfg.API.Dispatch(rec, req, token)
		}()
		st := rec.status
		if st == 0 {
			st = http.StatusOK
		}
		out := make([]byte, rec.body.Len())
		copy(out, rec.body.Bytes())
		if st == http.StatusUnauthorized {
			_ = cx.srv.accounts().Logout(cx.Session.ID)
			deleteCookie(cx.W, sessionCookie)
			deleteCookie(cx.W, csrfCookie)
			cx.tokenRevoked = true
			return st, rec.header, out, errNoDashboardToken
		}
		return st, rec.header, out, nil
	}
	if cx.srv.hosts == nil {
		return 0, nil, nil, errors.New("no hosts manager configured")
	}
	st, b, err := cx.srv.hosts.Do(cx.HostID(), method, "/v1/"+strings.TrimPrefix(rel, "/"), query, body, remoteMaxResponse)
	if err != nil {
		return 0, nil, nil, err
	}
	return st, nil, b, nil
}

// writeDownload streams an API download answer (spec 07 §4.4/§4.5/§4.6):
// Content-Type and Content-Disposition come from the API when the call kept
// the headers, otherwise from the fallbacks the route computed for its
// format. Failures answer with the plain error page instead of a half file.
func writeDownload(cx *Context, st int, hdr http.Header, body []byte, fallbackCT, fallbackCD string, apiErr *APIError, err error) error {
	if err != nil {
		return err
	}
	if apiErr != nil {
		return cx.Fail(apiErr.Status, apiErr.Code, apiErrText(apiErr), "")
	}
	ct, cd := fallbackCT, fallbackCD
	if hdr != nil {
		if v := hdr.Get("Content-Type"); v != "" {
			ct = v
		}
		if v := hdr.Get("Content-Disposition"); v != "" {
			cd = v
		}
	}
	w := cx.W
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", cd)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(st)
	_, _ = w.Write(body)
	return ErrSkipRender
}

// apiErrText maps an API error code to a short German text (spec 07 §3:
// German surface, identifiers as in the API). Unknown codes fall back to
// the code itself.
func apiErrText(e *APIError) string {
	switch e.Code {
	case "invalid_setting":
		return "Ungültiger Wert für eine Einstellung."
	case "setting_readonly":
		return "Diese Einstellung ist über das Dashboard nicht änderbar."
	case "setting_overridden":
		return "Diese Einstellung wird von einer Umgebungsvariablen gesetzt und ist hier nicht änderbar."
	case "pending_settings":
		return "Es läuft bereits eine ungesicherte Konfigurationsänderung."
	case "proxy_reload_failed":
		return "Caddy hat die geänderte Konfiguration abgelehnt; es wurde nichts geändert."
	case "client_certificate_missing":
		return "Es gibt kein aktives Client-Zertifikat — zuerst eines ausstellen und im Browser installieren."
	case "invalid_request":
		return "Ungültige Anfrage."
	case "invalid_name":
		return "Ungültiger Name."
	case "reserved_name":
		return "Dieser Name ist reserviert."
	case "forbidden":
		return "Nicht erlaubt."
	case "not_found":
		return "Nicht gefunden."
	case "unauthorized":
		return "Nicht autorisiert."
	case "mtls_disabled":
		return "mTLS ist aus (mtls_mode: off)."
	case "invalid_enroll_token":
		return "Enrollment-Token ist ungültig, benutzt oder abgelaufen."
	case "invalid_serial":
		return "Ungültige Seriennummer."
	case "mtls_cert_limit":
		return "Das Zertifikatslimit für diesen Token ist erreicht."
	case "rate_limited":
		return "Zu viele Anfragen — bitte kurz warten."
	case "internal":
		return "Interner Fehler in der Plattform-API."
	case "api_error":
		return "Die API hat einen Fehler gemeldet."
	default:
		return e.Code
	}
}

// decodeJSON decodes an API answer body into v (false on a broken body).
func decodeJSON(out []byte, v any) bool {
	return json.Unmarshal(out, v) == nil
}

// --- logs page ---------------------------------------------------------------

// RegisterLogPages registers the platform logs page and its download route
// (spec 07 §3, §4.4). The page exists per host; an attached host answers
// through cx.API (hosts.Do with the allowlist).
func RegisterLogPages(s *Server) {
	s.Page("/hosts/{id}/logs", "logs.html", logsPage)
	s.Page("/hosts/{id}/logs/download", "logs.html", logsDownload)
}

// logSources are the fixed sources of GET /v1/platform/logs.
var logSources = []string{"aiployd", "caddy", "aiploy-firewall"}

// logsData is the model of logs.html.
type logsData struct {
	Sources   []string
	Source    string
	Since     string
	Tail      string
	Logs      string
	Truncated bool
	Err       string // API error (mapped, shown above the output)
	FormErr   string // invalid query parameter — the API is never called
}

// parseLogsQuery validates source/since/tail of the query (untrusted
// input). FormErr is set when a value is invalid — the caller must not call
// the API then.
func parseLogsQuery(q url.Values) logsData {
	d := logsData{Sources: logSources, Source: "aiployd", Tail: "500"}
	if v := strings.TrimSpace(q.Get("source")); v != "" {
		ok := false
		for _, s := range logSources {
			if s == v {
				ok, d.Source = true, v
				break
			}
		}
		if !ok {
			d.FormErr = "source muss aiployd, caddy oder aiploy-firewall sein."
			return d
		}
	}
	d.Since = strings.TrimSpace(q.Get("since"))
	if d.Since != "" {
		if _, err := time.Parse(time.RFC3339, d.Since); err != nil {
			if dur, derr := time.ParseDuration(d.Since); derr != nil || dur <= 0 {
				d.FormErr = "since muss eine Dauer (z. B. 24h) oder eine RFC-3339-Zeit sein."
				return d
			}
		}
	}
	if v := strings.TrimSpace(q.Get("tail")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			d.FormErr = "tail muss eine positive Zahl sein."
			return d
		}
		if n > 5000 {
			n = 5000
		}
		d.Tail = strconv.Itoa(n)
	}
	return d
}

// logsQuery is the validated query for the API call.
func (d logsData) logsQuery() url.Values {
	q := url.Values{"source": {d.Source}, "tail": {d.Tail}}
	if d.Since != "" {
		q.Set("since", d.Since)
	}
	return q
}

// logsPage renders logs.html.
func logsPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := parseLogsQuery(r.URL.Query())
	if d.FormErr == "" {
		_, out, apiErr, err := callAPI(cx, http.MethodGet, "platform/logs", d.logsQuery(), nil)
		switch {
		case err != nil:
			return nil, err
		case apiErr != nil:
			d.Err = apiErrText(apiErr) + " (" + apiErr.Code + ")"
		default:
			var res struct {
				Logs      string `json:"logs"`
				Truncated bool   `json:"truncated"`
			}
			if !decodeJSON(out, &res) {
				d.Err = "Die Antwort der API konnte nicht gelesen werden."
			} else {
				d.Logs, d.Truncated = res.Logs, res.Truncated
			}
		}
	}
	return d, nil
}

// logsDownload streams GET /v1/platform/logs?…&download=1 with the API's
// Content-Type/Content-Disposition (for an attached host the fallback
// headers are set — hosts.Do transports none).
func logsDownload(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := parseLogsQuery(r.URL.Query())
	if d.FormErr != "" {
		return nil, cx.Fail(http.StatusBadRequest, "invalid_request", d.FormErr, "")
	}
	q := d.logsQuery()
	q.Set("download", "1")
	st, hdr, body, err := callAPIStream(cx, http.MethodGet, "platform/logs", q, nil)
	if err != nil {
		return nil, err
	}
	if st != http.StatusOK {
		e := parseAPIError(st, body)
		return nil, cx.Fail(st, e.Code, apiErrText(&e), "")
	}
	cd := `attachment; filename="aiploy-` + d.Source + `-` + time.Now().UTC().Format("20060102-150405") + `.log"`
	return nil, writeDownload(cx, st, hdr, body, "text/plain; charset=utf-8", cd, nil, nil)
}
