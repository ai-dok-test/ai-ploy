package store

// Reading the audit log with filters (phase D, spec 07 §4.5). The write
// path (Audit) and the plain newest-N read of the first release live in
// store.go.

import (
	"strings"
)

// AuditFilter selects the entries of ListAuditFiltered (spec 07 §4.5).
type AuditFilter struct {
	Action         string // exact match on action
	ResourcePrefix string // prefix match on resource
	From, To       string // RFC 3339 in UTC, compared lexically against ts (the writes store UTC)
	Limit          int
	AfterID        int64 // pagination: entries with a smaller id
}

// Limits of the filtered read (spec 07 §10): the default of a filtered call
// is 200 entries, at most 1000.
const (
	auditLimitDefault = 200
	auditLimitMax     = 1000
)

// escapeLikePattern escapes the LIKE wildcards of a prefix filter, so that a
// resource containing % or _ is matched literally (a prefix match, not a
// pattern match).
func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	return strings.ReplaceAll(s, `_`, `\_`)
}

// ListAuditFiltered returns the audit entries that match the filter, newest
// first, every entry with its id. The WHERE clause is built from fixed
// fragments with placeholders only — the filter values are bound, never
// interpolated into the SQL text.
func (s *Store) ListAuditFiltered(f AuditFilter) ([]map[string]any, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = auditLimitDefault
	}
	if limit > auditLimitMax {
		limit = auditLimitMax
	}
	where := []string{}
	args := []any{}
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if f.ResourcePrefix != "" {
		where = append(where, `resource LIKE ? ESCAPE '\'`)
		args = append(args, escapeLikePattern(f.ResourcePrefix)+"%")
	}
	if f.From != "" {
		where = append(where, "ts >= ?")
		args = append(args, f.From)
	}
	if f.To != "" {
		where = append(where, "ts <= ?")
		args = append(args, f.To)
	}
	if f.AfterID > 0 {
		where = append(where, "id < ?")
		args = append(args, f.AfterID)
	}
	q := `SELECT id,ts,token_id,action,resource,status,ip FROM audit`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var ts, tok, act, res, ip string
		var st int
		if err := rows.Scan(&id, &ts, &tok, &act, &res, &st, &ip); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": id, "ts": ts, "token_id": tok, "action": act, "resource": res, "status": st, "ip": ip})
	}
	return out, rows.Err()
}
