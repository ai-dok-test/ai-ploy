package api

// Browser certificates (operator requirement of 2026-12-23, spec 07 §7.2):
// browsers import a client certificate only as PKCS#12 (key + certificate);
// they cannot generate one from a page, and the operator must not need
// `aiploy mtls enroll` or openssl on their own machine. The key is therefore
// generated on the host, the certificate is issued by the client CA for the
// dedicated "browser" operator token (store.EnsureBrowserToken), and both
// are handed out exactly once as a password-protected PKCS#12.
//
// Two listeners:
//   - the main listener (operator only): list and create browser
//     certificates, mint browser enrollment tokens;
//   - the enroll listener: the German enrollment page for the FIRST browser
//     certificate (the operator cannot reach the dashboard before having a
//     certificate, so the enroll host — reachable without one — serves the
//     form).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/pki"
	"aiploy/internal/store"
)

// BrowserCertTTLHours is the lifetime of a browser certificate: one year,
// the maximum of the existing range. Browser certificates cannot renew
// themselves (the browser has no CSR endpoint); they are revoked any time
// over DELETE /v1/mtls/certs/{serial} instead.
const BrowserCertTTLHours = 8760

// browserLabelRE is the label rule: 1–64 characters [A-Za-z0-9_.@ -].
var browserLabelRE = regexp.MustCompile(`^[A-Za-z0-9_.@ -]{1,64}$`)

func validBrowserLabel(label string) bool { return browserLabelRE.MatchString(label) }

// validBrowserPassword checks the import password: 4–256 characters. The
// bundle must carry a password at all (iOS and Windows refuse one without).
func validBrowserPassword(pw string) bool { return len(pw) >= 4 && len(pw) <= 256 }

// registerBrowserCertRoutes registers the operator-only browser certificate
// endpoints on the main listener.
func (s *Server) registerBrowserCertRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/mtls/browser-certs", s.auth(s.listBrowserCerts, false))
	mux.HandleFunc("POST /v1/mtls/browser-certs", s.auth(s.createBrowserCert, true))
	mux.HandleFunc("POST /v1/mtls/browser-enroll-tokens", s.auth(s.createBrowserEnrollToken, true))
}

// listBrowserCerts returns the certificates of the browser token (operator
// only). No key material exists in this table — only serials, labels and
// fingerprints.
func (s *Server) listBrowserCerts(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	if !requireOperator(w, r) {
		return
	}
	browserToken, err := s.st.EnsureBrowserToken()
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	certs, err := s.st.ListClientCertsForToken(browserToken.ID, 100)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	out := []map[string]any{}
	for _, c := range certs {
		out = append(out, map[string]any{
			"serial":      c.Serial,
			"label":       c.Label,
			"fingerprint": c.Fingerprint,
			"issued_at":   c.IssuedAt,
			"not_after":   c.NotAfter,
			"revoked_at":  c.RevokedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"token_id": browserToken.ID, "certificates": out})
}

// createBrowserCert issues a browser certificate and answers with the
// ready PKCS#12 bundle (201, application/x-pkcs12). The private key exists
// in memory only.
func (s *Server) createBrowserCert(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role != "operator" {
		s.audit(r, tok, "mtls.browser_cert", "forbidden", 403)
		writeErr(w, 403, "forbidden", "Only the operator may create browser certificates", "", nil)
		return
	}
	var body struct {
		Label    string `json:"label"`
		Password string `json:"password"`
	}
	if err := readJSON(w, r, &body); err != nil || !validBrowserLabel(body.Label) || !validBrowserPassword(body.Password) {
		s.audit(r, tok, "mtls.browser_cert", "invalid_request", 400)
		writeErr(w, 400, "invalid_request",
			"label (1-64 characters [A-Za-z0-9_.@ -]) and password (4-256 characters) are required", "", nil)
		return
	}
	browserToken, err := s.st.EnsureBrowserToken()
	if err != nil {
		s.audit(r, tok, "mtls.browser_cert", "browser_token_failed", 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	certRec, certPEM, keyPEM, err := s.issueBrowserCert(browserToken.ID, body.Label)
	if err != nil {
		log.Printf("browser certificate: issue: %v", err)
		s.audit(r, tok, "mtls.browser_cert", "issue_failed", 500)
		writeErr(w, 500, "internal", "The certificate could not be issued", err.Error(), nil)
		return
	}
	evicted, err := s.st.EnrollClientCert(certRec)
	if err != nil {
		if errors.Is(err, store.ErrClientCertLimit) {
			s.audit(r, tok, "mtls.browser_cert", "cert_limit", 429)
			writeErr(w, 429, "mtls_cert_limit", "The certificate limit for this token is exhausted", "", nil)
			return
		}
		s.audit(r, tok, "mtls.browser_cert", "store_failed", 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if len(evicted) > 0 {
		s.st.Audit(tok.ID, "mtls.evict", strings.Join(evicted, ","), 200, clientIP(r))
	}
	bundle, err := pki.PKCS12(keyPEM, certPEM, body.Password, "ai-ploy browser "+body.Label)
	if err != nil {
		log.Printf("browser certificate: pkcs12: %v", err)
		s.audit(r, tok, "mtls.browser_cert", "pkcs12_failed", 500)
		writeErr(w, 500, "internal", "The PKCS#12 bundle could not be built (openssl is required on the host)", err.Error(), nil)
		return
	}
	s.audit(r, tok, "mtls.browser_cert", certRec.Serial, 201)
	writePKCS12Download(w, 201, bundle, browserCertFilename(body.Label))
}

// createBrowserEnrollToken mints a one-time enrollment token for the
// browser token (operator only). The secret is shown exactly once; it is
// entered on the enrollment page of the enroll host.
func (s *Server) createBrowserEnrollToken(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role != "operator" {
		s.audit(r, tok, "mtls.browser_enroll_token", "forbidden", 403)
		writeErr(w, 403, "forbidden", "Only the operator may mint browser enrollment tokens", "", nil)
		return
	}
	var body struct {
		Label      string `json:"label"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := readJSON(w, r, &body); err != nil {
		s.audit(r, tok, "mtls.browser_enroll_token", "invalid_request", 400)
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	if body.TTLMinutes < 0 || body.TTLMinutes > 1440 {
		s.audit(r, tok, "mtls.browser_enroll_token", "invalid_ttl", 400)
		writeErr(w, 400, "invalid_request", "ttl_minutes must be between 0 and 1440 (default 60)", "", nil)
		return
	}
	ttl := 60 * time.Minute
	if body.TTLMinutes > 0 {
		ttl = time.Duration(body.TTLMinutes) * time.Minute
	}
	browserToken, err := s.st.EnsureBrowserToken()
	if err != nil {
		s.audit(r, tok, "mtls.browser_enroll_token", "browser_token_failed", 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	secret, rec, err := s.st.NewEnrollToken(browserToken.ID, body.Label, ttl)
	if err != nil {
		s.audit(r, tok, "mtls.browser_enroll_token", "mint_failed", 500)
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "mtls.browser_enroll_token", rec.ID, 201)
	writeJSON(w, 201, map[string]any{
		"token":      secret,
		"expires_at": rec.ExpiresAt,
		"token_id":   rec.TokenID,
		"label":      rec.Label,
		"hint":       "Shown once. Enter it on the enrollment page of the enroll host (step 2 of the first-run page).",
	})
}

// issueBrowserCert generates an ECDSA P-256 key in memory, builds the CSR
// and issues the certificate for the browser token with the browser TTL.
// The key never touches the disk — it is returned for the PKCS#12 bundle.
func (s *Server) issueBrowserCert(browserTokenID, label string) (store.ClientCert, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	csrPEM, err := pki.NewCSRPEM(key)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	csr, err := pki.ParseCSRPEM(csrPEM)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	rec, certPEM, _, err := s.issueClientCertTTL(browserTokenID, csr, label, BrowserCertTTLHours*time.Hour)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return store.ClientCert{}, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return rec, certPEM, keyPEM, nil
}

// browserCertSlug reduces a label to the slug part of the download file
// name: lowercase letters, digits and hyphens (nothing that could confuse a
// Content-Disposition parser).
func browserCertSlug(label string) string {
	var b strings.Builder
	prevDash := true
	for _, c := range strings.ToLower(label) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
			prevDash = false
			continue
		}
		if !prevDash {
			b.WriteRune('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		return "device"
	}
	return out
}

// browserCertFilename is the download file name:
// aiploy-browser-<label slug>-<yyyymmdd>.p12.
func browserCertFilename(label string) string {
	return fmt.Sprintf("aiploy-browser-%s-%s.p12", browserCertSlug(label), time.Now().UTC().Format("20060102"))
}

// writePKCS12Download answers with the bundle as a file download.
func writePKCS12Download(w http.ResponseWriter, status int, bundle []byte, filename string) {
	w.Header().Set("Content-Type", "application/x-pkcs12")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(bundle)))
	w.WriteHeader(status)
	_, _ = w.Write(bundle)
}

// --- Enrollment page on the enroll listener ---

// registerBrowserEnrollRoutes registers the browser enrollment page on the
// enroll listener. It keeps the listener's discipline: exactly three routes
// besides the 404 catch-all, the same per-IP rate limit as the JSON
// endpoint, bodies capped at 16 KiB and requireMTLS on the POST.
func (s *Server) registerBrowserEnrollRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /", s.browserEnrollPage)
	mux.HandleFunc("GET /style.css", s.browserEnrollStyle)
	mux.HandleFunc("POST /browser-enroll", s.browserEnrollForm)
}

// browserPageData is the template data of the enrollment page. Nothing is
// dynamic except the domain (and the error line after a failed submit).
type browserPageData struct {
	Domain string
	Error  string
}

// browserEnrollPageSrc is the German enrollment page. It is a Go template
// with html/template auto-escaping: a hostile Domain value cannot inject
// markup. No inline script, no inline style (CSP style-src 'self').
const browserEnrollPageSrc = `<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ai-ploy — Browser-Zertifikat einrichten</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
<h1>ai-ploy — Browser-Zertifikat einrichten</h1>
<ol>
<li><strong>Plattform-Wurzel installieren:</strong> Laden Sie das Wurzelzertifikat der Plattform herunter und installieren Sie es als vertrauenswürdige Zertifizierungsstelle: <a href="http://ca.{{.Domain}}/root.cer">http://ca.{{.Domain}}/root.cer</a></li>
<li><strong>Zertifikat beantragen:</strong> Füllen Sie das Formular auf dieser Seite (<code>https://enroll.{{.Domain}}/</code>) mit dem Einrichtungs-Token, dem Namen des Geräts und einem Import-Passwort (mindestens 4 Zeichen) aus. Sie erhalten eine PKCS#12-Datei, die Sie in den Browser bzw. die Schlüsselverwaltung importieren.</li>
<li><strong>Dashboard öffnen:</strong> Rufen Sie danach <a href="https://ai-ploy.{{.Domain}}/">https://ai-ploy.{{.Domain}}/</a> auf.</li>
</ol>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
<form method="post" action="/browser-enroll">
<label for="enroll_token">Einrichtungs-Token</label>
<input id="enroll_token" name="enroll_token" type="text" autocomplete="off" required>
<label for="label">Name des Geräts</label>
<input id="label" name="label" type="text" maxlength="64" autocomplete="off" required>
<label for="password">Import-Passwort (mindestens 4 Zeichen)</label>
<input id="password" name="password" type="password" minlength="4" required>
<button type="submit">Zertifikat erzeugen und herunterladen</button>
</form>
<p>Das einmalige Einrichtungs-Token stammt aus der Ausgabe des Installers oder aus dem Dashboard. Es ist nach der ersten Benutzung ungültig.</p>
</main>
</body>
</html>
`

// browserEnrollCSS is the stylesheet of the page: one column, labels above
// the inputs, a button — plain and readable.
const browserEnrollCSS = `body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f5f6f8; color: #1c1e21; }
main { max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.35rem; }
ol { padding-left: 1.3rem; }
li { margin-bottom: 0.8rem; line-height: 1.5; }
label { display: block; margin-top: 1rem; font-weight: 600; }
input { display: block; width: 100%; box-sizing: border-box; padding: 0.5rem; margin-top: 0.25rem; border: 1px solid #9aa0a6; border-radius: 4px; font-size: 1rem; }
button { margin-top: 1.25rem; padding: 0.6rem 1.2rem; font-size: 1rem; border: none; border-radius: 4px; background: #0b57d0; color: #fff; cursor: pointer; }
button:hover { background: #0a49b8; }
.error { color: #b3261e; font-weight: 600; }
`

var browserEnrollTemplate = template.Must(template.New("browserEnroll").Parse(browserEnrollPageSrc))

// browserEnrollHeaders sets the hardening headers of the page.
func browserEnrollHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

// renderBrowserEnrollPage renders the page with a status and (optionally) a
// German error line above the form. Only the domain and the error line are
// dynamic; openssl and store errors are logged, never rendered.
func (s *Server) renderBrowserEnrollPage(w http.ResponseWriter, status int, message string) {
	browserEnrollHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = browserEnrollTemplate.Execute(w, browserPageData{Domain: s.Cfg().Domain, Error: message})
}

// browserEnrollPage serves the static page (step 1–3 for the first browser
// certificate) — only on exactly "/": every other path of the enroll host
// stays a 404, the listener must never become a second door to the API.
// The enroll vhost exists only while mTLS is enabled, so the page needs no
// mode check.
func (s *Server) browserEnrollPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeErr(w, 404, "not_found", "Not found", "", nil)
		return
	}
	s.renderBrowserEnrollPage(w, 200, "")
}

// browserEnrollStyle serves the stylesheet.
func (s *Server) browserEnrollStyle(w http.ResponseWriter, r *http.Request) {
	browserEnrollHeaders(w)
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(browserEnrollCSS))
}

// browserEnrollRateOK limits form attempts with the same counter and the
// same per-IP limit as the JSON enrollment endpoint (enrollRateOK: 10 per
// IP and minute, key "enroll:<ip>"), but renders the German page on 429.
func (s *Server) browserEnrollRateOK(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	minute := time.Now().UTC().Format("2006-01-02T15:04")
	if s.lastMin != minute {
		s.rate = map[string]map[string]int{}
		s.lastMin = minute
	}
	ip := clientIP(r)
	m := s.rate["enroll:"+ip]
	if m == nil {
		m = map[string]int{}
		s.rate["enroll:"+ip] = m
	}
	m[minute]++
	if m[minute] > maxEnrollRequestsPerMinute {
		s.renderBrowserEnrollPage(w, 429, "Zu viele Versuche. Bitte eine Minute warten und dann erneut versuchen.")
		return false
	}
	return true
}

// browserEnrollForm consumes an enrollment token and answers with the
// ready PKCS#12 bundle (200, download). Checks in order: mTLS enabled,
// rate limit, 16 KiB body, input rules, enrollment secret valid/unused/
// unexpired (constant-time), browser-token binding, issue, atomic
// redemption, bundle. Errors render the page again with a German line; the
// raw openssl/store error text is logged, never rendered.
func (s *Server) browserEnrollForm(w http.ResponseWriter, r *http.Request) {
	if !requireMTLS(w, s) {
		return
	}
	if !s.browserEnrollRateOK(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEnrollJSONBytes)
	if err := r.ParseForm(); err != nil {
		s.st.Audit("", "mtls.browser_enroll", "invalid_form", 400, clientIP(r))
		s.renderBrowserEnrollPage(w, 400, "Ungültige Eingabe. Bitte alle Felder prüfen und erneut versuchen.")
		return
	}
	enrollToken := strings.TrimSpace(r.FormValue("enroll_token"))
	label := strings.TrimSpace(r.FormValue("label"))
	password := r.FormValue("password")
	if enrollToken == "" || !validBrowserLabel(label) || !validBrowserPassword(password) {
		s.st.Audit("", "mtls.browser_enroll", "invalid_request", 400, clientIP(r))
		s.renderBrowserEnrollPage(w, 400, "Ungültige Eingabe: Der Name darf 1–64 Zeichen (Buchstaben, Zahlen, _.@ und Leerzeichen) lang sein, das Passwort mindestens 4 Zeichen.")
		return
	}
	rec, ok := s.st.CheckEnrollToken(enrollToken)
	if !ok {
		s.st.Audit("", "mtls.browser_enroll", "invalid_enroll_token", 401, clientIP(r))
		s.renderBrowserEnrollPage(w, 401, "Einrichtungs-Token ungültig, bereits benutzt oder abgelaufen.")
		return
	}
	browserToken, err := s.st.EnsureBrowserToken()
	if err != nil {
		log.Printf("browser enroll: browser token: %v", err)
		s.st.Audit(rec.TokenID, "mtls.browser_enroll", "browser_token_failed", 500, clientIP(r))
		s.renderBrowserEnrollPage(w, 500, "Interner Fehler. Bitte später erneut versuchen.")
		return
	}
	if rec.TokenID != browserToken.ID {
		// A token of another API token (e.g. of an agent) never enrolls a
		// browser certificate — same generic answer as an unknown token.
		s.st.Audit(rec.TokenID, "mtls.browser_enroll", "wrong_token_binding", 401, clientIP(r))
		s.renderBrowserEnrollPage(w, 401, "Einrichtungs-Token ungültig, bereits benutzt oder abgelaufen.")
		return
	}
	certRec, certPEM, keyPEM, err := s.issueBrowserCert(browserToken.ID, label)
	if err != nil {
		log.Printf("browser enroll: issue: %v", err)
		s.st.Audit(rec.TokenID, "mtls.browser_enroll", "issue_failed", 500, clientIP(r))
		s.renderBrowserEnrollPage(w, 500, "Das Zertifikat konnte nicht erzeugt werden. Bitte später erneut versuchen.")
		return
	}
	evicted, err := s.st.RedeemEnrollToken(rec, certRec)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEnrollTokenUsed):
			s.st.Audit(rec.TokenID, "mtls.browser_enroll", "enroll_token_used", 401, clientIP(r))
			s.renderBrowserEnrollPage(w, 401, "Einrichtungs-Token ungültig, bereits benutzt oder abgelaufen.")
		case errors.Is(err, store.ErrClientCertLimit):
			s.st.Audit(rec.TokenID, "mtls.browser_enroll", "cert_limit", 429, clientIP(r))
			s.renderBrowserEnrollPage(w, 429, "Das Zertifikatslimit für diesen Token ist erreicht. Bitte zuerst ein älteres Zertifikat entfernen.")
		default:
			log.Printf("browser enroll: redeem: %v", err)
			s.st.Audit(rec.TokenID, "mtls.browser_enroll", "redeem_failed", 500, clientIP(r))
			s.renderBrowserEnrollPage(w, 500, "Interner Fehler. Bitte später erneut versuchen.")
		}
		return
	}
	// The cap may have revoked the oldest certificates of the browser token
	// — an audited event, not a silent side effect.
	if len(evicted) > 0 {
		s.st.Audit(rec.TokenID, "mtls.evict", strings.Join(evicted, ","), 200, clientIP(r))
	}
	bundle, err := pki.PKCS12(keyPEM, certPEM, password, "ai-ploy browser "+label)
	if err != nil {
		log.Printf("browser enroll: pkcs12: %v", err)
		s.st.Audit(rec.TokenID, "mtls.browser_enroll", "pkcs12_failed", 500, clientIP(r))
		s.renderBrowserEnrollPage(w, 500, "Das Zertifikatsbündel konnte nicht erzeugt werden. Bitte später erneut versuchen.")
		return
	}
	s.st.Audit(rec.TokenID, "mtls.browser_enroll", certRec.Serial, 201, clientIP(r))
	writePKCS12Download(w, 200, bundle, browserCertFilename(label))
}
