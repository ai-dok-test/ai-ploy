package api

// Tests of the audit extensions (phase D, spec 07 §4.5): without parameters
// the newest 100 stay, the filters filter, the export carries the exact
// file names and is audited, and agents are refused.

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// TestAuditDefaultStaysNewest100: without any query parameter the behaviour
// of the first release stays (newest 100), and every entry carries its id.
func TestAuditDefaultStaysNewest100(t *testing.T) {
	e := setup(t)
	for i := 0; i < 150; i++ {
		e.st.Audit("tok_seed", "seed.action", fmt.Sprintf("res-%03d", i), 200, "10.0.0.9")
	}
	code, m := e.do(t, "GET", "/v1/audit", e.oper, nil)
	if code != 200 {
		t.Fatalf("audit code=%d", code)
	}
	entries, _ := m["audit"].([]any)
	if len(entries) != 100 {
		t.Fatalf("got %d entries, want the newest 100", len(entries))
	}
	first, _ := entries[0].(map[string]any)
	if first["resource"] != "res-149" {
		t.Errorf("newest entry = %v, want res-149", first["resource"])
	}
	for i, raw := range entries {
		entry, _ := raw.(map[string]any)
		if _, ok := entry["id"]; !ok {
			t.Fatalf("entry %d has no id: %v", i, entry)
		}
	}
	// An agent gets 403 (as today).
	if code, _ := e.do(t, "GET", "/v1/audit", e.agent, nil); code != 403 {
		t.Fatalf("agent audit code=%d, want 403", code)
	}
}

// TestAuditFiltersAndPagination: action exact, resource prefix, from/to,
// the limit cap of 1000 and the pagination after an entry id.
func TestAuditFiltersAndPagination(t *testing.T) {
	e := setup(t)
	e.st.Audit("tok_a", "project.create", "shop", 201, "10.0.0.1")
	for i := 0; i < 24; i++ {
		e.st.Audit("tok_a", "walk.action", fmt.Sprintf("walk-%02d", i), 200, "10.0.0.1")
	}
	e.st.Audit("tok_b", "secret.set", "blog/dev", 200, "10.0.0.2")

	// Exact action match.
	q := url.Values{"action": {"secret.set"}}
	code, m := e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("action filter code=%d", code)
	}
	entries, _ := m["audit"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["resource"] != "blog/dev" {
		t.Fatalf("action filter: %v, want only the blog/dev entry", entries)
	}

	// Prefix match on the resource.
	q = url.Values{"resource": {"walk"}}
	code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("resource filter code=%d", code)
	}
	entries, _ = m["audit"].([]any)
	if len(entries) != 24 {
		t.Fatalf("resource filter: got %d entries, want 24", len(entries))
	}

	// With a filter the default limit is 200 (all 26 entries come back).
	q = url.Values{"action": {"walk.action"}}
	code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("default limit code=%d", code)
	}
	entries, _ = m["audit"].([]any)
	if len(entries) != 24 {
		t.Fatalf("default limit: got %d entries, want 24", len(entries))
	}

	// The limit caps at 1000.
	q = url.Values{"limit": {"5000"}}
	code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("limit code=%d", code)
	}
	entries, _ = m["audit"].([]any)
	if len(entries) != 26 {
		t.Fatalf("limit=5000: got %d entries, want all 26 (cap applies only to the SQL limit)", len(entries))
	}

	// A time range: the seeded entries are all "now", an empty range
	// returns nothing, a wide one everything.
	q = url.Values{"from": {"2030-01-01T00:00:00Z"}}
	if code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil); code != 200 {
		t.Fatalf("from filter code=%d m=%v", code, m)
	}
	if entries, _ = m["audit"].([]any); len(entries) != 0 {
		t.Fatalf("from in the future: %d entries, want 0", len(entries))
	}
	q = url.Values{"from": {"2020-01-01T00:00:00Z"}, "to": {"2030-01-01T00:00:00Z"}}
	if code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil); code != 200 {
		t.Fatalf("range filter code=%d m=%v", code, m)
	}
	if entries, _ = m["audit"].([]any); len(entries) != 26 {
		t.Fatalf("range filter: %d entries, want 26", len(entries))
	}

	// Pagination: two pages walk the whole walk.action log without gaps or
	// duplicates.
	q = url.Values{"action": {"walk.action"}, "limit": {"12"}}
	code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("page 1 code=%d", code)
	}
	page1, _ := m["audit"].([]any)
	if len(page1) != 12 {
		t.Fatalf("page 1 has %d entries, want 12", len(page1))
	}
	after := page1[len(page1)-1].(map[string]any)["id"]
	q = url.Values{"action": {"walk.action"}, "limit": {"12"}, "after": {fmt.Sprint(after)}}
	code, m = e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil)
	if code != 200 {
		t.Fatalf("page 2 code=%d", code)
	}
	page2, _ := m["audit"].([]any)
	if len(page2) != 12 {
		t.Fatalf("page 2 has %d entries, want 12", len(page2))
	}
	seen := map[string]bool{}
	for _, raw := range append(append([]any{}, page1...), page2...) {
		id := fmt.Sprint(raw.(map[string]any)["id"])
		if seen[id] {
			t.Fatalf("id %s appears twice", id)
		}
		seen[id] = true
	}
	if len(seen) != 24 {
		t.Fatalf("the two pages cover %d entries, want all 24", len(seen))
	}
}

// TestAuditInvalidParams: invalid filter values answer 400 invalid_request.
func TestAuditInvalidParams(t *testing.T) {
	e := setup(t)
	for _, q := range []string{
		"from=garbage", "to=garbage", "after=abc", "limit=abc", "download=xml",
	} {
		code, m := e.do(t, "GET", "/v1/audit?"+q, e.oper, nil)
		if code != 400 {
			t.Errorf("%s: code=%d m=%v, want 400 invalid_request", q, code, m)
			continue
		}
		errObj, _ := m["error"].(map[string]any)
		if errObj == nil || errObj["code"] != "invalid_request" {
			t.Errorf("%s: error = %v, want invalid_request", q, m["error"])
		}
	}
}

// TestAuditDownloadCSV: the CSV has the exact header, quotes resources with
// commas and quotes, carries the exact file name and is audited; agents are
// refused.
func TestAuditDownloadCSV(t *testing.T) {
	e := setup(t)
	logTestSeedEnv(t, e, "shop", logTestMarker1)
	// A resource with a comma and a quote: the CSV must quote it.
	e.st.Audit("tok_x", "test.action", `weird,res"ource`, 200, "10.0.0.7")
	e.st.Audit("tok_x", "plain.action", "plain", 404, "10.0.0.7")

	code, _, body := logTestRaw(t, e, "GET", "/v1/audit?download=csv", e.oper)
	if code != 200 {
		t.Fatalf("csv download code=%d body=%s", code, body)
	}
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v %s", err, body)
	}
	if len(rows) == 0 || strings.Join(rows[0], ",") != "id,ts,token_id,action,resource,status,ip" {
		t.Fatalf("header = %v, want id,ts,token_id,action,resource,status,ip", rows)
	}
	var weird []string
	for _, row := range rows[1:] {
		if row[4] == `weird,res"ource` {
			weird = row
		}
	}
	if weird == nil {
		t.Fatalf("the quoted resource is not in the csv:\n%s", body)
	}
	if weird[3] != "test.action" || weird[5] != "200" || weird[6] != "10.0.0.7" {
		t.Errorf("weird row = %v", weird)
	}
	if _, err := strconv.Atoi(weird[0]); err != nil {
		t.Errorf("id %q is not a number", weird[0])
	}
	// The file name and the audit row.
	code, hdr, body := logTestRaw(t, e, "GET", "/v1/audit?download=csv", e.oper)
	cd := hdr.Get("Content-Disposition")
	if !regexpLogDisposition("aiploy-audit", ".csv").MatchString(cd) {
		t.Errorf("Content-Disposition = %q, want attachment with aiploy-audit-<timestamp>.csv", cd)
	}
	if strings.Contains(cd, logTestMarker1) {
		t.Error("the secret value appears in the audit file name")
	}
	if strings.Contains(body, logTestMarker1) {
		t.Error("the secret value appears in the audit download")
	}
	entries, _ := e.st.ListAudit(100)
	found := false
	for _, entry := range entries {
		if entry["action"] == "audit.export" && entry["resource"] == "csv" && entry["status"] == 200 {
			found = true
		}
	}
	if !found {
		t.Error("the audit download is not audited as audit.export csv 200")
	}
	// The download is operator only.
	if code, _, _ := logTestRaw(t, e, "GET", "/v1/audit?download=csv", e.agent); code != 403 {
		t.Errorf("agent csv download code=%d, want 403", code)
	}
}

// TestAuditDownloadJSON: the JSON export carries the file name .json and
// the filtered entries.
func TestAuditDownloadJSON(t *testing.T) {
	e := setup(t)
	e.st.Audit("tok_j", "json.action", "json-res", 200, "10.0.0.8")
	q := url.Values{"download": {"json"}, "action": {"json.action"}}
	code, hdr, body := logTestRaw(t, e, "GET", "/v1/audit?"+q.Encode(), e.oper)
	if code != 200 {
		t.Fatalf("json download code=%d", code)
	}
	if cd := hdr.Get("Content-Disposition"); !regexpLogDisposition("aiploy-audit", ".json").MatchString(cd) {
		t.Errorf("Content-Disposition = %q, want attachment with aiploy-audit-<timestamp>.json", cd)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("decode json: %v %s", err, body)
	}
	entries, _ := m["audit"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["resource"] != "json-res" {
		t.Fatalf("json entries = %v, want the filtered entry", entries)
	}
}

// TestAuditExplicitInvalidLimitAfterRange: an explicitly invalid limit or
// after, and an inverted range, answer 400 invalid_request instead of
// silently degrading to a default or an empty result. Absent parameters
// keep the defaults (newest 100 / 200).
func TestAuditExplicitInvalidLimitAfterRange(t *testing.T) {
	e := setup(t)
	for _, q := range []string{
		"limit=0", "limit=-5",
		"after=0", "after=-1",
		"from=2026-01-02T00%3A00%3A00Z&to=2026-01-01T00%3A00%3A00Z",
	} {
		code, m := e.do(t, "GET", "/v1/audit?"+q, e.oper, nil)
		if code != 400 {
			t.Errorf("%s: code=%d m=%v, want 400 invalid_request", q, code, m)
			continue
		}
		errObj, _ := m["error"].(map[string]any)
		if errObj == nil || errObj["code"] != "invalid_request" {
			t.Errorf("%s: error = %v, want invalid_request", q, m["error"])
		}
	}
	// from == to stays a valid (single point) range.
	q := url.Values{"from": {"2026-01-01T00:00:00Z"}, "to": {"2026-01-01T00:00:00Z"}}
	if code, m := e.do(t, "GET", "/v1/audit?"+q.Encode(), e.oper, nil); code != 200 {
		t.Errorf("from==to code=%d m=%v, want 200", code, m)
	}
}

// TestAuditDownloadCSVFormulaInjection: cells whose first character (after
// a leading tab or CR) is one of = + - @ are prefixed with a single quote,
// so opening the export in a spreadsheet does not evaluate them as
// formulas. Plain cells stay unchanged.
func TestAuditDownloadCSVFormulaInjection(t *testing.T) {
	e := setup(t)
	e.st.Audit("tok_f", `=HYPERLINK("http://evil")`, "=1+1", 200, `=cmd|' /C calc'!A0`)
	e.st.Audit("tok_f", "plain.action", "plain-res", 200, "10.0.0.5")
	e.st.Audit("tok_f", "tab.action", "\t=evil", 200, "\t-suffix")

	code, _, body := logTestRaw(t, e, "GET", "/v1/audit?download=csv", e.oper)
	if code != 200 {
		t.Fatalf("csv download code=%d", code)
	}
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v %s", err, body)
	}
	byResource := map[string][]string{}
	for _, row := range rows[1:] {
		byResource[row[4]] = row
	}
	// The formula-looking cells carry the neutralizing quote (id, action,
	// resource and ip columns).
	row := byResource["'=1+1"]
	if row == nil {
		t.Fatalf("the =1+1 resource is not neutralized:\n%s", body)
	}
	if row[3] != `'=HYPERLINK("http://evil")` {
		t.Errorf("action cell = %q, want the quoted formula", row[3])
	}
	if row[6] != `'=cmd|' /C calc'!A0` {
		t.Errorf("ip cell = %q, want the quoted formula", row[6])
	}
	// A tab before the formula character is neutralized as well.
	if row := byResource["'\t=evil"]; row == nil {
		t.Errorf("the tab-prefixed resource is not neutralized:\n%s", body)
	} else if row[6] != "'\t-suffix" {
		t.Errorf("the tab-prefixed ip is not neutralized: %q", row[6])
	}
	// Plain cells stay unchanged.
	if row := byResource["plain-res"]; row == nil || row[3] != "plain.action" || row[6] != "10.0.0.5" {
		t.Errorf("the plain row changed: %v", row)
	}
}
