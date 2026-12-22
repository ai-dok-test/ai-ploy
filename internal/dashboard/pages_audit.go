package dashboard

// Audit page (spec 07 §3, §4.5): filter form, table with ids, pagination
// via after, and the CSV/JSON downloads streamed from the API. Per host.

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/hosts"
)

// RegisterAuditPages registers the audit page and its two download routes.
func RegisterAuditPages(s *Server) {
	s.Page("/hosts/{id}/audit", "audit.html", auditPage)
	s.Page("/hosts/{id}/audit/download.csv", "audit.html", auditDownloadCSV)
	s.Page("/hosts/{id}/audit/download.json", "audit.html", auditDownloadJSON)
}

// auditLimit is the page size of the table (§4.5: a filtered call defaults
// to 200).
const auditLimit = 200

// auditData is the model of audit.html.
type auditData struct {
	Action, Resource, From, To string
	Rows                       []auditEntry
	NextAfter                  string // id of the oldest entry in the page ("" = no link)
	DownloadQuery              string // filter query for the download links
	OlderLink                  string // complete "Ältere" link
	Err                        string
	FormErr                    string
}

// auditEntry is one row of the table.
type auditEntry struct {
	ID       int64
	TS       string
	TokenID  string
	Action   string
	Resource string
	Status   int
	IP       string
}

// parseAuditQuery validates the filter parameters (untrusted input); the
// API is never called with an invalid value.
func parseAuditQuery(q url.Values) auditData {
	d := auditData{
		Action:   strings.TrimSpace(q.Get("action")),
		Resource: strings.TrimSpace(q.Get("resource")),
		From:     strings.TrimSpace(q.Get("from")),
		To:       strings.TrimSpace(q.Get("to")),
	}
	if len(d.Action) > 200 || len(d.Resource) > 200 {
		d.FormErr = "Die Filter sind zu lang."
		return d
	}
	if d.From != "" {
		if _, err := time.Parse(time.RFC3339, d.From); err != nil {
			d.FormErr = "from muss eine RFC-3339-Zeit sein."
			return d
		}
	}
	if d.To != "" {
		if _, err := time.Parse(time.RFC3339, d.To); err != nil {
			d.FormErr = "to muss eine RFC-3339-Zeit sein."
			return d
		}
	}
	return d
}

// apiQuery builds the query for GET /v1/audit; after (pagination) is
// appended when non-empty.
func (d auditData) apiQuery(after string) url.Values {
	q := url.Values{"limit": {strconv.Itoa(auditLimit)}}
	if d.Action != "" {
		q.Set("action", d.Action)
	}
	if d.Resource != "" {
		q.Set("resource", d.Resource)
	}
	if d.From != "" {
		q.Set("from", d.From)
	}
	if d.To != "" {
		q.Set("to", d.To)
	}
	if after != "" {
		q.Set("after", after)
	}
	return q
}

// olderLink builds the "Ältere" link: the current filters plus after.
func (d auditData) olderLink(hostID, after string) string {
	q := d.apiQuery(after)
	q.Del("limit")
	return "/hosts/" + hostID + "/audit?" + q.Encode()
}

// fetchAudit reads the filtered audit list and decodes the rows.
func fetchAudit(cx *Context, d auditData, after string) ([]auditEntry, *APIError, error) {
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "audit", d.apiQuery(after), nil)
	if err != nil || apiErr != nil {
		return nil, apiErr, err
	}
	var res struct {
		Audit []struct {
			ID       int64  `json:"id"`
			TS       string `json:"ts"`
			TokenID  string `json:"token_id"`
			Action   string `json:"action"`
			Resource string `json:"resource"`
			Status   int    `json:"status"`
			IP       string `json:"ip"`
		} `json:"audit"`
	}
	if !decodeJSON(out, &res) {
		return nil, &APIError{Code: "api_error"}, fmt.Errorf("broken audit list")
	}
	rows := make([]auditEntry, 0, len(res.Audit))
	for _, e := range res.Audit {
		rows = append(rows, auditEntry{
			ID: e.ID, TS: e.TS, TokenID: e.TokenID, Action: e.Action,
			Resource: e.Resource, Status: e.Status, IP: e.IP,
		})
	}
	return rows, nil, nil
}

// auditPage renders the filter form and the table.
func auditPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := parseAuditQuery(r.URL.Query())
	if d.FormErr != "" {
		return d, nil
	}
	// after continues after an entry id (pagination).
	after := strings.TrimSpace(r.URL.Query().Get("after"))
	if after != "" {
		if n, err := strconv.ParseInt(after, 10, 64); err != nil || n <= 0 {
			d.FormErr = "after muss eine Audit-Eintrags-ID sein."
			return d, nil
		}
	}
	rows, apiErr, err := fetchAudit(cx, d, after)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	d.Rows = rows
	// The download links carry the filters without the pagination.
	fq := d.apiQuery("")
	fq.Del("limit")
	d.DownloadQuery = fq.Encode()
	if len(rows) == auditLimit {
		// A full page may have more: continue after the oldest id shown.
		d.NextAfter = strconv.FormatInt(rows[len(rows)-1].ID, 10)
		d.OlderLink = d.olderLink(cx.HostID(), d.NextAfter)
	}
	return d, nil
}

// auditDownload streams the filtered list as a file (format csv or json) —
// the API's Content-Disposition goes through (spec 07 §4.5).
func auditDownload(cx *Context, format string) (any, error) {
	d := parseAuditQuery(cx.R.URL.Query())
	if d.FormErr != "" {
		return nil, cx.Fail(http.StatusBadRequest, "invalid_request", d.FormErr, "")
	}
	q := d.apiQuery("")
	q.Set("download", format)
	st, hdr, body, err := callAPIStreamLimit(cx, http.MethodGet, "audit", q, nil, hosts.DefaultMaxResponse)
	if err != nil {
		return nil, downloadErr(cx, err)
	}
	if st != http.StatusOK {
		e := parseAPIError(st, body)
		return nil, cx.Fail(st, e.Code, apiErrText(&e), "")
	}
	ct := "text/csv; charset=utf-8"
	if format == "json" {
		ct = "application/json"
	}
	cd := `attachment; filename="aiploy-audit-` + time.Now().UTC().Format("20060102-150405") + "." + format + `"`
	return nil, writeDownload(cx, st, hdr, body, ct, cd, nil, nil)
}

func auditDownloadCSV(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return auditDownload(cx, "csv")
}

func auditDownloadJSON(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	return auditDownload(cx, "json")
}
