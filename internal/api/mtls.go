package api

// The mTLS endpoints (phase C2). Enroll-tokens, renew, list and revoke live
// on the main listener (operator, or renewal with token + certificate); the
// enrollment itself is served by the separate enroll listener (EnrollHandler)
// and needs no API token — the enrollment record carries the token binding.

import (
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// EnrollHandler is the mux of the enrollment listener. Besides the JSON
// enrollment endpoint it serves the browser enrollment page (`/`,
// `/style.css`, `POST /browser-enroll` — the operator cannot reach the
// dashboard before having a certificate, so the enroll host, which is
// reachable without one, hands out the first one). Every other path (and
// every other method on it) answers 404 — the enroll host must never be a
// second door to the API.
func (s *Server) EnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "not_found", "Not found", "", nil)
	})
	mux.HandleFunc("POST /v1/mtls/enroll", s.enroll)
	s.registerBrowserEnrollRoutes(mux)
	return mux
}

// maxEnrollRequestsPerMinute is the per-IP rate limit of the unauthenticated
// enrollment endpoint.
const maxEnrollRequestsPerMinute = 10

// enrollRateOK limits enrollment attempts to maxEnrollRequestsPerMinute per
// source IP and minute (429 rate_limited). The listener is loopback-only and
// Caddy stamps X-Real-IP, so the key is the real source.
func (s *Server) enrollRateOK(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	min := time.Now().UTC().Format("2006-01-02T15:04")
	if s.lastMin != min {
		s.rate = map[string]map[string]int{}
		s.lastMin = min
	}
	ip := clientIP(r)
	m := s.rate["enroll:"+ip]
	if m == nil {
		m = map[string]int{}
		s.rate["enroll:"+ip] = m
	}
	m[min]++
	if m[min] > maxEnrollRequestsPerMinute {
		writeErr(w, 429, "rate_limited", "Too many enrollment attempts from this source", "wait a minute", nil)
		return false
	}
	return true
}

// requireMTLS answers 409 mtls_disabled while mtls_mode is off: no mTLS
// endpoint is live then, not even read-only ones.
func requireMTLS(w http.ResponseWriter, s *Server) bool {
	if !s.Cfg().MTLSEnabled() {
		writeErr(w, 409, "mtls_disabled", "mTLS is disabled on this platform (mtls_mode: off)", "", nil)
		return false
	}
	return true
}

// issueClientCert ensures the client CA exists and issues a certificate for
// the token. The certificate is not yet stored — the caller decides how
// (enrollment consumes the enrollment token, renewal does not).
func (s *Server) issueClientCert(tokenID string, csr *x509.CertificateRequest, label string) (store.ClientCert, []byte, []byte, error) {
	return s.issueClientCertTTL(tokenID, csr, label, s.Cfg().CertTTL())
}

// issueClientCertTTL is issueClientCert with an explicit lifetime. The
// browser certificates (mtls_browser.go) use it with their own TTL — they
// cannot renew themselves, so they live a year and are revoked instead.
func (s *Server) issueClientCertTTL(tokenID string, csr *x509.CertificateRequest, label string, ttl time.Duration) (store.ClientCert, []byte, []byte, error) {
	if err := pki.EnsureClientCA(s.cfg.PKIDir); err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	caCertPEM, err := os.ReadFile(filepath.Join(s.cfg.PKIDir, pki.ClientCACertFile))
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(s.cfg.PKIDir, pki.ClientCAKeyFile))
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	// The PKI directory is a start-up setting; the certificate lifetime is
	// runtime (mtls_cert_ttl_hours, phase D) and comes from the snapshot.
	cert, certPEM, err := pki.IssueClientCertificate(caCertPEM, caKeyPEM, csr, tokenID, ttl)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	rec := store.ClientCert{
		Serial:      pki.SerialHex(cert),
		TokenID:     tokenID,
		Label:       label,
		Fingerprint: pki.FingerprintCert(cert),
		IssuedAt:    time.Now().UTC().Format(time.RFC3339),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339),
	}
	return rec, certPEM, caCertPEM, nil
}

// createEnrollToken mints a one-time enrollment credential (operator only).
// The secret is shown exactly once; only its SHA-256 is stored.
func (s *Server) createEnrollToken(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role != "operator" {
		var probe struct {
			TokenID string `json:"token_id"`
		}
		_ = readJSONLimit(w, r, &probe, maxEnrollJSONBytes)
		s.audit(r, tok, "mtls.enroll_token.create", probe.TokenID, 403)
		writeErr(w, 403, "forbidden", "Only the operator may mint enrollment tokens", "", nil)
		return
	}
	var body struct {
		TokenID    string `json:"token_id"`
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := readJSONLimit(w, r, &body, maxEnrollJSONBytes); err != nil || body.TokenID == "" {
		writeErr(w, 400, "invalid_request", "token_id is required", "", nil)
		return
	}
	target, ok := s.st.TokenByID(body.TokenID)
	if !ok || target.RevokedAt != "" {
		s.audit(r, tok, "mtls.enroll_token.create", body.TokenID, 404)
		writeErr(w, 404, "not_found", "API token does not exist or is revoked", "", nil)
		return
	}
	ttl := 60 * time.Minute
	if body.TTLMinutes > 0 {
		ttl = time.Duration(body.TTLMinutes) * time.Minute
	}
	secret, rec, err := s.st.NewEnrollToken(body.TokenID, body.Label, ttl)
	if err != nil {
		s.audit(r, tok, "mtls.enroll_token.create", body.TokenID, 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "mtls.enroll_token.create", body.TokenID, 201)
	writeJSON(w, 201, map[string]any{
		"enroll_token": secret,
		"id":           rec.ID,
		"token_id":     rec.TokenID,
		"label":        rec.Label,
		"expires_at":   rec.ExpiresAt,
		"hint":         "Shown once. Hand it to the agent installer or aiploy mtls enroll.",
	})
}

// enroll is the endpoint of the enrollment listener. Checks in order: mTLS
// enabled, enrollment secret valid/unused/unexpired (constant-time), CSR
// valid, certificate cap. The token is consumed atomically together with the
// insert; a concurrent second use loses.
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	if !s.enrollRateOK(w, r) {
		return
	}
	var body struct {
		EnrollToken string `json:"enroll_token"`
		CSR         string `json:"csr"`
		Label       string `json:"label"`
	}
	if err := readJSONLimit(w, r, &body, maxEnrollJSONBytes); err != nil || body.EnrollToken == "" || body.CSR == "" {
		writeErr(w, 400, "invalid_request", "enroll_token and csr are required (body limited to 16 KiB)", "", nil)
		return
	}
	rec, ok := s.st.CheckEnrollToken(body.EnrollToken)
	if !ok {
		s.st.Audit("", "mtls.enroll", "invalid_enroll_token", 401, clientIP(r))
		writeErr(w, 401, "invalid_enroll_token",
			"Enrollment token is invalid, already used or expired",
			"ask the operator to mint a new enrollment token", nil)
		return
	}
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		s.st.Audit(rec.TokenID, "mtls.enroll", "invalid_csr", 400, clientIP(r))
		writeErr(w, 400, "invalid_csr", "The CSR does not parse", "", nil)
		return
	}
	if err := pki.ValidateClientCSR(csr); err != nil {
		s.st.Audit(rec.TokenID, "mtls.enroll", "invalid_csr", 400, clientIP(r))
		writeErr(w, 400, "invalid_csr", err.Error(), "", nil)
		return
	}
	certRec, certPEM, caPEM, err := s.issueClientCert(rec.TokenID, csr, body.Label)
	if err != nil {
		s.st.Audit(rec.TokenID, "mtls.enroll", "issue_failed", 500, clientIP(r))
		writeErr(w, 500, "internal", "The certificate could not be issued", err.Error(), nil)
		return
	}
	evicted, err := s.st.RedeemEnrollToken(rec, certRec)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEnrollTokenUsed):
			s.st.Audit(rec.TokenID, "mtls.enroll", "enroll_token_used", 401, clientIP(r))
			writeErr(w, 401, "invalid_enroll_token",
				"Enrollment token is invalid, already used or expired",
				"ask the operator to mint a new enrollment token", nil)
		case errors.Is(err, store.ErrClientCertLimit):
			s.st.Audit(rec.TokenID, "mtls.enroll", "cert_limit", 429, clientIP(r))
			writeErr(w, 429, "mtls_cert_limit",
				"The certificate limit for this token is exhausted and the oldest certificates could not be revoked", "", nil)
		default:
			writeErr(w, 500, "internal", err.Error(), "", nil)
		}
		return
	}
	// The cap may have revoked the oldest certificates of the token — that
	// is an audited event, not a silent side effect.
	if len(evicted) > 0 {
		s.st.Audit(rec.TokenID, "mtls.evict", strings.Join(evicted, ","), 200, clientIP(r))
	}
	s.st.Audit(rec.TokenID, "mtls.enroll", certRec.Serial, 201, clientIP(r))
	writeJSON(w, 201, map[string]any{
		"certificate":    string(certPEM),
		"ca_certificate": string(caPEM),
		"serial":         certRec.Serial,
		"expires_at":     certRec.NotAfter,
		"token_id":       certRec.TokenID,
		"label":          certRec.Label,
	})
}

// renewClientCert issues a new certificate for the same token. It needs the
// normal authentication (bearer token) plus a valid bound certificate: in
// required mode the binding in auth() already enforced it, in optional mode
// (and for a direct loopback request) the certificate header is required
// here. The old certificate stays valid — a long-running MCP process and a
// CLI call may hold different certificates.
func (s *Server) renewClientCert(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	tok, _ := tokenFrom(r)
	serial := clientSerialHeader(r)
	if serial == "" {
		writeErr(w, 401, "client_certificate_required",
			"Renewal requires the current client certificate",
			"send the request through api.<domain> with the certificate, then retry", nil)
		return
	}
	cert, ok := s.lookupClientCert(serial)
	if !ok {
		writeErr(w, 401, "client_certificate_invalid",
			"The presented certificate is unknown, revoked or expired",
			"enroll again with a new enrollment token (aiploy mtls enroll)", nil)
		return
	}
	var body struct {
		CSR   string `json:"csr"`
		Label string `json:"label"`
	}
	if err := readJSONLimit(w, r, &body, maxEnrollJSONBytes); err != nil || body.CSR == "" {
		writeErr(w, 400, "invalid_request", "csr is required", "", nil)
		return
	}
	csr, err := pki.ParseCSRPEM([]byte(body.CSR))
	if err != nil {
		writeErr(w, 400, "invalid_csr", "The CSR does not parse", "", nil)
		return
	}
	if err := pki.ValidateClientCSR(csr); err != nil {
		writeErr(w, 400, "invalid_csr", err.Error(), "", nil)
		return
	}
	label := body.Label
	if label == "" {
		label = cert.Label
	}
	newCert, certPEM, _, err := s.issueClientCert(tok.ID, csr, label)
	if err != nil {
		writeErr(w, 500, "internal", "The certificate could not be issued", err.Error(), nil)
		return
	}
	evicted, err := s.st.EnrollClientCert(newCert)
	if err != nil {
		if errors.Is(err, store.ErrClientCertLimit) {
			writeErr(w, 429, "mtls_cert_limit", "The certificate limit for this token is exhausted", "", nil)
			return
		}
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	// The cap may have revoked the oldest certificates of the token — an
	// audited event, not a silent side effect.
	if len(evicted) > 0 {
		s.st.Audit(tok.ID, "mtls.evict", strings.Join(evicted, ","), 200, clientIP(r))
	}
	s.audit(r, tok, "mtls.renew", newCert.Serial, 201)
	writeJSON(w, 201, map[string]any{
		"certificate": string(certPEM),
		"serial":      newCert.Serial,
		"expires_at":  newCert.NotAfter,
		"token_id":    newCert.TokenID,
		"label":       newCert.Label,
	})
}

// clientSerialHeader returns the stamped serial of the presented
// certificate, or "" when none was presented (header absent, "<nil>" or
// empty).
func clientSerialHeader(r *http.Request) string {
	values, present := r.Header["X-Aiploy-Client-Serial"]
	if !present {
		return ""
	}
	v := strings.TrimSpace(strings.Join(values, ","))
	if v == "" || v == "<nil>" {
		return ""
	}
	return v
}

// canonicalSerial converts a serial (decimal or hex, as delivered by the
// Caddy placeholder or by an operator) to the stored lowercase-hex form. It
// returns "" for anything that is not a positive number.
func canonicalSerial(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	base := 10
	if strings.HasPrefix(raw, "0x") {
		raw, base = strings.TrimPrefix(raw, "0x"), 16
	} else if strings.ContainsFunc(raw, func(c rune) bool { return c >= 'a' && c <= 'f' }) {
		base = 16
	}
	n, ok := new(big.Int).SetString(raw, base)
	if !ok || n.Sign() <= 0 {
		return ""
	}
	return n.Text(16)
}

// listClientCerts returns the newest certificates (operator only). No key
// material exists in this table — only serials, labels and fingerprints.
func (s *Server) listClientCerts(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	if !requireOperator(w, r) {
		return
	}
	certs, err := s.st.ListClientCerts(100)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	out := []map[string]any{}
	for _, c := range certs {
		out = append(out, map[string]any{
			"serial":      c.Serial,
			"token_id":    c.TokenID,
			"label":       c.Label,
			"fingerprint": c.Fingerprint,
			"issued_at":   c.IssuedAt,
			"not_after":   c.NotAfter,
			"revoked_at":  c.RevokedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"certs": out})
}

// revokeClientCert revokes one certificate (operator only). An unknown
// serial is 404, an already-revoked certificate is an idempotent 200. The
// revocation is effective immediately at the application layer (binding
// check); the TLS handshake itself still succeeds until the certificate
// expires or Caddy restarts.
func (s *Server) revokeClientCert(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	serial := canonicalSerial(r.PathValue("serial"))
	if serial == "" {
		writeErr(w, 400, "invalid_serial", "The serial must be a positive decimal or hexadecimal number", "", nil)
		return
	}
	cert, ok := s.st.ClientCertBySerial(serial)
	if !ok {
		writeErr(w, 404, "not_found", "Certificate not found", "", nil)
		return
	}
	alreadyRevoked := cert.RevokedAt != ""
	if !alreadyRevoked {
		if _, err := s.st.RevokeClientCert(serial); err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
			return
		}
	}
	s.audit(r, tok, "mtls.revoke", serial, 200)
	writeJSON(w, 200, map[string]any{"ok": true, "serial": serial, "already_revoked": alreadyRevoked})
}
