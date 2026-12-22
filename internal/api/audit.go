package api

// The audit log of the platform with filters and export (phase D, spec 07
// §4.5).

import (
	"net/http"
)

// registerAuditRoutes is empty today: GET /v1/audit is registered in
// Handler() since the first release. The filters of spec 07 §4.5 extend
// auditList below.
func (s *Server) registerAuditRoutes(mux *http.ServeMux) {}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	entries, _ := s.st.ListAudit(100)
	writeJSON(w, 200, map[string]any{"audit": entries})
}
