package api

// The audit log of the platform with filters and export (phase D, spec 07
// §4.5).

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"aiploy/internal/store"
)

// registerAuditRoutes is empty today: GET /v1/audit is registered in
// Handler() since the first release. The filters of spec 07 §4.5 extend
// auditList below.
func (s *Server) registerAuditRoutes(mux *http.ServeMux) {}

// auditList serves GET /v1/audit (operator only). Without any query
// parameter the behaviour of the first release stays: the newest 100
// entries. With parameters it filters (action exact, resource prefix,
// from/to as RFC 3339, after an entry id) and can export the result as CSV
// or JSON; the CSV has the header id,ts,token_id,action,resource,status,ip.
func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	tok, _ := tokenFrom(r)
	q := r.URL.Query()
	format := q.Get("download")
	if format != "" && format != "csv" && format != "json" {
		writeErr(w, 400, "invalid_request", "download must be csv or json", "", nil)
		return
	}
	f, ok := parseAuditFilter(w, q)
	if !ok {
		return
	}
	entries, err := s.st.ListAuditFiltered(f)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if format != "" {
		s.writeAuditDownload(w, r, tok, format, entries)
		return
	}
	writeJSON(w, 200, map[string]any{"audit": entries})
}

// parseAuditFilter reads and validates the filter parameters of §4.5. Times
// are normalized to UTC RFC 3339: the audit writes store UTC, so the store
// compares the strings lexically. Invalid values answer 400 invalid_request
// (§6: an invalid time range is an invalid_request) — including an empty or
// negative limit and after, and an inverted range, so a mistyped filter
// never silently degrades to a default or an empty result. Absent
// parameters keep the defaults: newest 100 without any parameter, 200 with
// filters.
func parseAuditFilter(w http.ResponseWriter, q url.Values) (store.AuditFilter, bool) {
	bad := func(msg string) bool {
		writeErr(w, 400, "invalid_request", msg, "", nil)
		return false
	}
	f := store.AuditFilter{
		Action:         q.Get("action"),
		ResourcePrefix: q.Get("resource"),
	}
	var fromT, toT time.Time
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			bad("from must be an RFC 3339 time")
			return store.AuditFilter{}, false
		}
		fromT = t
		f.From = t.UTC().Format(time.RFC3339)
	}
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			bad("to must be an RFC 3339 time")
			return store.AuditFilter{}, false
		}
		toT = t
		f.To = t.UTC().Format(time.RFC3339)
	}
	// An inverted range would be an empty result that looks like "nothing
	// happened": refuse it instead.
	if !fromT.IsZero() && !toT.IsZero() && fromT.After(toT) {
		bad("from must not be after to")
		return store.AuditFilter{}, false
	}
	if v := q.Get("after"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			bad("after must be an audit entry id")
			return store.AuditFilter{}, false
		}
		f.AfterID = id
	}
	// Any filter parameter switches to the filtered read with its default
	// limit of 200; without parameters the newest 100 stay (§4.5).
	filtered := f.Action != "" || f.ResourcePrefix != "" || f.From != "" ||
		f.To != "" || f.AfterID > 0 || q.Get("limit") != ""
	f.Limit = 100
	if filtered {
		f.Limit = 200
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				bad("limit must be a positive number")
				return store.AuditFilter{}, false
			}
			f.Limit = n
		}
	}
	return f, true
}

// csvSafeCell neutralizes spreadsheet formula injection: a cell that begins
// (after a leading tab or CR) with one of = + - @ is prefixed with a single
// quote, so Excel and LibreOffice do not evaluate it as a formula when the
// exported CSV is opened. Applied to the free-text columns of the audit
// export (action, resource, ip — and the id for symmetry).
func csvSafeCell(s string) string {
	i := 0
	for i < len(s) && (s[i] == '\t' || s[i] == '\r') {
		i++
	}
	if i < len(s) {
		switch s[i] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

// writeAuditDownload streams the filtered entries as a file (§4.5). The
// file name carries only the format and the timestamp. The CSV is written
// with encoding/csv: fields that contain commas or quotes are quoted
// automatically.
func (s *Server) writeAuditDownload(w http.ResponseWriter, r *http.Request, tok store.Token, format string, entries []map[string]any) {
	w.Header().Set("Content-Disposition", `attachment; filename="aiploy-audit-`+logStamp()+"."+format+`"`)
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "ts", "token_id", "action", "resource", "status", "ip"})
		for _, e := range entries {
			_ = cw.Write([]string{
				csvSafeCell(fmt.Sprint(e["id"])), fmt.Sprint(e["ts"]), fmt.Sprint(e["token_id"]),
				csvSafeCell(fmt.Sprint(e["action"])), csvSafeCell(fmt.Sprint(e["resource"])), fmt.Sprint(e["status"]),
				csvSafeCell(fmt.Sprint(e["ip"])),
			})
		}
		cw.Flush()
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"audit": entries})
	}
	// The download of the audit log is itself audited (§7.1: data
	// exfiltration). The resource is the requested format.
	s.audit(r, tok, "audit.export", format, http.StatusOK)
}
