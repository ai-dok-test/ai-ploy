package store

// Tests of the filtered audit read (phase D, spec 07 §4.5): the WHERE clause
// is built from fixed fragments with bound values, the prefix match is
// literal (LIKE wildcards escaped) and the pagination walks the log without
// gaps or duplicates.

import (
	"fmt"
	"testing"
)

// auditTestSetTS overwrites the timestamp of an audit row: the write path
// stamps "now", but the from/to filter needs controlled values.
func auditTestSetTS(t *testing.T, st *Store, id int64, ts string) {
	t.Helper()
	if _, err := st.db.Exec(`UPDATE audit SET ts=? WHERE id=?`, ts, id); err != nil {
		t.Fatalf("set ts: %v", err)
	}
}

// auditTestIDs returns the ids of the entries in the order they came back.
func auditTestIDs(entries []map[string]any) []int64 {
	out := make([]int64, 0, len(entries))
	for _, e := range entries {
		out = append(out, e["id"].(int64))
	}
	return out
}

// TestListAuditFilteredActionAndResource checks the exact action match and
// the literal prefix match on the resource.
func TestListAuditFilteredActionAndResource(t *testing.T) {
	st := testStore(t)
	st.Audit("tok_a", "project.create", "shop", 201, "10.0.0.1")
	st.Audit("tok_a", "secret.set", "shop/dev", 200, "10.0.0.1")
	st.Audit("tok_b", "secret.set", "shop/preview", 200, "10.0.0.2")
	st.Audit("tok_b", "token.create", "tok_x", 201, "10.0.0.2")
	// A resource that contains LIKE wildcards: the prefix match must treat
	// them literally.
	st.Audit("tok_c", "test.action", "50%branch_env", 200, "10.0.0.3")
	st.Audit("tok_c", "test.action", "50axb cenv", 200, "10.0.0.3")

	got, err := st.ListAuditFiltered(AuditFilter{Action: "secret.set", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d entries, want the 2 secret.set entries", len(got))
	}

	got, err = st.ListAuditFiltered(AuditFilter{ResourcePrefix: "shop", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("prefix shop: got %d entries, want 3", len(got))
	}

	got, err = st.ListAuditFiltered(AuditFilter{ResourcePrefix: "50%", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 1 || got[0]["resource"] != "50%branch_env" {
		t.Fatalf("prefix 50%%: got %v, want only the literal match", got)
	}

	got, err = st.ListAuditFiltered(AuditFilter{ResourcePrefix: "50_branch", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("prefix 50_branch matched %v, want nothing (underscore is literal)", got)
	}

	// Combined filters AND together.
	got, err = st.ListAuditFiltered(AuditFilter{Action: "secret.set", ResourcePrefix: "shop/preview", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 1 || got[0]["token_id"] != "tok_b" {
		t.Fatalf("combined filter: got %v, want the shop/preview entry", got)
	}
}

// TestListAuditFilteredTimeRange checks from/to against controlled
// timestamps; the times are compared as stored (UTC RFC 3339).
func TestListAuditFilteredTimeRange(t *testing.T) {
	st := testStore(t)
	st.Audit("tok_a", "old.action", "res-1", 200, "10.0.0.1")
	st.Audit("tok_a", "mid.action", "res-2", 200, "10.0.0.1")
	st.Audit("tok_a", "new.action", "res-3", 200, "10.0.0.1")
	entries, _ := st.ListAuditFiltered(AuditFilter{Limit: 100})
	auditTestSetTS(t, st, entries[2]["id"].(int64), "2026-01-01T10:00:00Z")
	auditTestSetTS(t, st, entries[1]["id"].(int64), "2026-01-02T10:00:00Z")
	auditTestSetTS(t, st, entries[0]["id"].(int64), "2026-01-03T10:00:00Z")

	got, err := st.ListAuditFiltered(AuditFilter{From: "2026-01-02T00:00:00Z", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("from: got %d entries, want 2", len(got))
	}

	got, err = st.ListAuditFiltered(AuditFilter{To: "2026-01-02T10:00:00Z", Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 2 || got[0]["action"] != "mid.action" {
		t.Fatalf("to: got %v, want the two oldest entries", got)
	}

	got, _ = st.ListAuditFiltered(AuditFilter{From: "2026-01-02T00:00:00Z", To: "2026-01-02T23:59:59Z", Limit: 100})
	if len(got) != 1 || got[0]["action"] != "mid.action" {
		t.Fatalf("from+to: got %v, want only the middle entry", got)
	}
}

// TestListAuditFilteredPagination walks the whole log in two pages without
// gaps or duplicates, and checks the limit clamp of §10 (at most 1000).
func TestListAuditFilteredPagination(t *testing.T) {
	st := testStore(t)
	const n = 24
	for i := 0; i < n; i++ {
		st.Audit("tok_a", "walk.action", fmt.Sprintf("res-%02d", i), 200, "10.0.0.1")
	}
	// First page: the newest 12.
	page1, err := st.ListAuditFiltered(AuditFilter{Limit: 12})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	if len(page1) != 12 {
		t.Fatalf("page 1 has %d entries, want 12", len(page1))
	}
	// Second page continues after the last id of the first page and is
	// exactly the older half.
	after := page1[len(page1)-1]["id"].(int64)
	page2, err := st.ListAuditFiltered(AuditFilter{Limit: 12, AfterID: after})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if len(page2) != 12 {
		t.Fatalf("page 2 has %d entries, want 12", len(page2))
	}
	seen := map[int64]bool{}
	for _, e := range append(append([]map[string]any{}, page1...), page2...) {
		id := e["id"].(int64)
		if seen[id] {
			t.Fatalf("id %d appears twice", id)
		}
		seen[id] = true
	}
	if len(seen) != n {
		t.Fatalf("the two pages cover %d entries, want all %d without gaps", len(seen), n)
	}
	// The pages are newest first and do not overlap.
	ids := auditTestIDs(append(append([]map[string]any{}, page1...), page2...))
	for i := 1; i < len(ids); i++ {
		if ids[i-1] <= ids[i] {
			t.Fatalf("ids not strictly decreasing: %v", ids)
		}
	}
}

// TestListAuditFilteredLimit checks the defaults and the cap of §10: a
// filtered call defaults to 200 entries, at most 1000.
func TestListAuditFilteredLimit(t *testing.T) {
	st := testStore(t)
	for i := 0; i < 1010; i++ {
		st.Audit("tok_a", "bulk.action", fmt.Sprintf("res-%04d", i), 200, "10.0.0.1")
	}
	got, err := st.ListAuditFiltered(AuditFilter{Limit: 5000})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 1000 {
		t.Fatalf("got %d entries, want the cap of 1000", len(got))
	}
	got, err = st.ListAuditFiltered(AuditFilter{})
	if err != nil {
		t.Fatalf("ListAuditFiltered: %v", err)
	}
	if len(got) != 200 {
		t.Fatalf("got %d entries, want the default of 200", len(got))
	}
	// Every entry carries its id (§4.5).
	if _, ok := got[0]["id"].(int64); !ok {
		t.Fatalf("entry without id: %v", got[0])
	}
}
