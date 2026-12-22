package api

// Production as the fourth environment and the project extensions (phase D,
// spec 07 §4.2 and §4.3): stable tags, promote, rollback, backups, rights.

import (
	"net/http"
)

// registerProductionRoutes registers the routes of spec 07 §4.2/§4.3 (filled
// in by Pass 2, lane C).
func (s *Server) registerProductionRoutes(mux *http.ServeMux) {}
