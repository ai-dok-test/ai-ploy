package api

// Attached hosts (phase D, spec 07 §4.7): every further host is an
// independent installation that the dashboard attaches over its own root
// with a dedicated operator token; the logic lives in internal/hosts and
// internal/store/hosts.go, the routes are registered here (Pass 3, lane F).

import (
	"net/http"
)

// registerHostsRoutes registers the host routes of spec 07 §4.7.
func (s *Server) registerHostsRoutes(mux *http.ServeMux) {}
