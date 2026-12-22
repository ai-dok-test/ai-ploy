package api

// Metrics of the platform: current values, series, deployment statistics
// and exports (phase D, spec 07 §4.6).

import (
	"net/http"
)

// registerMetricsRoutes registers the routes of spec 07 §4.6 (filled in by
// Pass 2, lane E).
func (s *Server) registerMetricsRoutes(mux *http.ServeMux) {}
