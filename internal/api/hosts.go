package api

// Attached hosts (phase D, spec 07 §4.7): every further host is an
// independent installation that the dashboard attaches over its own root
// with a dedicated operator token. The logic lives in internal/hosts and
// internal/store/hosts.go; this file registers the operator routes and maps
// the manager errors to the codes of spec 07 §6.

import (
	"errors"
	"net/http"

	"aiploy/internal/client"
	"aiploy/internal/hosts"
)

// UseHosts attaches the host manager; called once at daemon start before
// the first Handler() call (the routes are registered only when wired).
func (s *Server) UseHosts(m *hosts.Manager) { s.hosts = m }

// hostsManager returns the wired manager (nil when not wired).
func (s *Server) hostsManager() *hosts.Manager { return s.hosts }

// registerHostsRoutes registers the host routes of spec 07 §4.7 (operator
// only). Without a wired manager the routes do not exist — an
// attached-hosts API without a manager would only answer lies.
func (s *Server) registerHostsRoutes(mux *http.ServeMux) {
	if s.hostsManager() == nil {
		return
	}
	mux.HandleFunc("GET /v1/hosts", s.authRead("read.host.list", s.listHosts))
	mux.HandleFunc("POST /v1/hosts", s.auth(s.attachHost, true))
	mux.HandleFunc("POST /v1/hosts/{id}/enroll", s.auth(s.enrollHost, true))
	mux.HandleFunc("POST /v1/hosts/{id}/check", s.auth(s.checkHost, true))
	mux.HandleFunc("DELETE /v1/hosts/{id}", s.auth(s.detachHost, true))
}

// writeHostErr maps a manager error to the HTTP answer of spec 07 §6 and
// returns the status (for the audit row).
func writeHostErr(w http.ResponseWriter, err error) int {
	status := 500
	switch {
	case errors.Is(err, hosts.ErrInvalidName):
		status = 400
		writeErr(w, status, "invalid_name", "Name must comply with RFC1123 (a-z,0-9,-)", "", nil)
	case errors.Is(err, hosts.ErrInvalidRequest):
		status = 400
		writeErr(w, status, "invalid_request", err.Error(), "", nil)
	case errors.Is(err, hosts.ErrNotAllowed):
		status = 400
		writeErr(w, status, "invalid_request", err.Error(), "", nil)
	case errors.Is(err, hosts.ErrReservedName):
		status = 409
		writeErr(w, status, "reserved_name", "Name is reserved", "choose another name", nil)
	case errors.Is(err, hosts.ErrConflict):
		status = 409
		writeErr(w, status, "conflict", "A host with this name or domain is already attached", "", nil)
	case errors.Is(err, hosts.ErrHostLimit):
		status = 409
		writeErr(w, status, "host_limit", "At most 32 hosts can be attached", "", nil)
	case errors.Is(err, hosts.ErrUnreachable):
		status = 502
		writeErr(w, status, "host_unreachable", "The host does not answer", err.Error(), nil)
	case errors.Is(err, hosts.ErrTooLarge):
		status = 502
		writeErr(w, status, "host_unreachable", err.Error(), "", nil)
	case errors.Is(err, hosts.ErrFingerprintMismatch):
		status = 502
		writeErr(w, status, "ca_fingerprint_mismatch", "The served root does not match the fingerprint",
			"compare aiploy ca fingerprint with the host line", nil)
	case errors.Is(err, hosts.ErrUnauthorized):
		status = 401
		writeErr(w, status, "unauthorized", "The token is not an operator token of that host", "", nil)
	case errors.Is(err, hosts.ErrCertRequired):
		status = 401
		writeErr(w, status, "client_certificate_required", "The host requires a client certificate",
			"mint an enrollment token on that host for the pasted operator token and pass it as enroll_token", nil)
	case errors.Is(err, hosts.ErrNotFound):
		status = 404
		writeErr(w, status, "not_found", "Host not found", "", nil)
	default:
		// A refusal of the remote host: its status and error code are passed
		// through (never its body verbatim).
		var rerr *client.Error
		if errors.As(err, &rerr) && rerr.Status >= 400 && rerr.Status < 600 {
			status = rerr.Status
			writeErr(w, status, rerr.Code, "The host refused the request", "", nil)
			return status
		}
		writeErr(w, status, "internal", err.Error(), "", nil)
	}
	return status
}

// listHosts lists the attached hosts with reachability (the local host is
// not a row, it is the id "local").
func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	mgr := s.hostsManager()
	if mgr == nil {
		writeErr(w, 500, "internal", "the host manager is not wired", "", nil)
		return
	}
	entries, err := mgr.List()
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": entries})
}

// attachHost attaches a host (spec 07 §4.7): one flow, nothing is stored on
// failure; the pasted operator token is not kept.
func (s *Server) attachHost(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	mgr := s.hostsManager()
	if mgr == nil {
		writeErr(w, 500, "internal", "the host manager is not wired", "", nil)
		return
	}
	var body struct {
		Name          string `json:"name"`
		Domain        string `json:"domain"`
		CAFingerprint string `json:"ca_fingerprint"`
		OperatorToken string `json:"operator_token"`
		EnrollToken   string `json:"enroll_token"`
		Line          string `json:"line"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON body", "", nil)
		return
	}
	h, err := mgr.Attach(hosts.AttachInput{
		Name:          body.Name,
		Domain:        body.Domain,
		CAFingerprint: body.CAFingerprint,
		OperatorToken: body.OperatorToken,
		EnrollToken:   body.EnrollToken,
		Line:          body.Line,
	})
	if err != nil {
		s.audit(r, tok, "host.attach", body.Name, writeHostErr(w, err))
		return
	}
	s.audit(r, tok, "host.attach", h.Name+"@"+h.Domain, 201)
	writeJSON(w, 201, map[string]any{
		"host": hosts.EntryOf(h),
		"hint": "The pasted operator token was not stored — revoke it on the host.",
	})
}

// enrollHost enrolls a client certificate later (the host switched to
// mtls_mode: required).
func (s *Server) enrollHost(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	mgr := s.hostsManager()
	if mgr == nil {
		writeErr(w, 500, "internal", "the host manager is not wired", "", nil)
		return
	}
	var body struct {
		EnrollToken string `json:"enroll_token"`
	}
	if err := readJSON(w, r, &body); err != nil || body.EnrollToken == "" {
		writeErr(w, 400, "invalid_request", "enroll_token is required", "", nil)
		return
	}
	h, err := mgr.Enroll(r.PathValue("id"), body.EnrollToken)
	if err != nil {
		s.audit(r, tok, "host.enroll", r.PathValue("id"), writeHostErr(w, err))
		return
	}
	s.audit(r, tok, "host.enroll", h.Name+"@"+h.Domain, 200)
	writeJSON(w, 200, map[string]any{"ok": true, "host": hosts.EntryOf(h)})
}

// checkHost probes reachability and health now and answers the host JSON.
func (s *Server) checkHost(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	mgr := s.hostsManager()
	if mgr == nil {
		writeErr(w, 500, "internal", "the host manager is not wired", "", nil)
		return
	}
	health, err := mgr.Check(r.PathValue("id"))
	if err != nil {
		writeHostErr(w, err)
		return
	}
	writeJSON(w, 200, health)
}

// detachHost detaches a host: the dedicated token is revoked on the host
// when it is reachable, the credentials are forgotten locally in any case.
func (s *Server) detachHost(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	mgr := s.hostsManager()
	if mgr == nil {
		writeErr(w, 500, "internal", "the host manager is not wired", "", nil)
		return
	}
	id := r.PathValue("id")
	revoked, err := mgr.Detach(id)
	if err != nil {
		s.audit(r, tok, "host.detach", id, writeHostErr(w, err))
		return
	}
	s.audit(r, tok, "host.detach", id, 200)
	writeJSON(w, 200, map[string]any{"ok": true, "revoked_remote": revoked})
}
