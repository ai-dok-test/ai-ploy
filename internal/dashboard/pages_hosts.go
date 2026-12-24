package dashboard

// Hosts page (phase D, lane H-a; spec 07 §3 and §4.7): the attached hosts
// with reachability, the attach form (host line or the single fields) and
// the actions Prüfen and Ablösen. Every state change runs over the REST API
// (in-process dispatch for local, hosts.Do for an attached host); the page
// holds no privileges of its own. The pasted operator token goes into the
// API body and nowhere else — it is never rendered again.

import (
	"encoding/json"
	"net/http"
	"strings"

	"aiploy/internal/deploy"
	"aiploy/internal/hosts"
)

// RegisterHostPages registers the hosts page and its actions. Called once
// from NewServer before the first Handler() call.
func RegisterHostPages(s *Server) {
	s.Page("/hosts", "hosts.html", pageHosts)
	s.Action("/hosts/attach", actionAttachHost)
	s.Action("/hosts/{id}/check", actionCheckHost)
	s.Action("/hosts/{id}/detach", actionDetachHost)
	s.Action("/hosts/{id}/enroll", actionEnrollHost)
}

// hostRow is one row of the hosts table.
type hostRow struct {
	ID, Name, Domain, Fingerprint, LastCheckAt, Error string
	Reachable, MTLS                                   bool
}

// hostsPage is the model of /hosts.
type hostsPage struct {
	Hosts       []hostRow
	Warning     string // the warning of spec 07 §4.7 above the attach form
	ManagerNote string // set when the API offers no host routes (not wired)
	Error       string // the mapped error of a failed host list
}

// apiHostsList is the answer of GET /v1/hosts.
type apiHostsList struct {
	Hosts []hosts.Entry `json:"hosts"`
}

// hostsNotWired reports whether the API answered that its host manager is
// not wired (the API's own message — the code is the generic "internal").
// Every other error is a real error and gets its mapped message.
func hostsNotWired(e APIError) bool {
	return e.Status == http.StatusInternalServerError &&
		strings.Contains(strings.ToLower(e.Message), "host manager is not wired")
}

func pageHosts(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	p := hostsPage{
		Warning: "Dieser Host hält ein Operatortoken für jeden angebundenen Host — eine Kompromittierung dieses Hosts ist eine Kompromittierung aller angebundenen Hosts.",
	}
	status, out, aerr := cx.API(http.MethodGet, "hosts", nil, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		e := parseAPIError(status, out)
		if hostsNotWired(e) {
			p.ManagerNote = "Die Host-Verwaltung ist auf diesem Host nicht aktiv (kein Host-Manager an die API angebunden)."
		} else {
			// Every other error is shown as it is — the page must not claim
			// a missing host manager for a failing API.
			p.Error = errFlash(e.Code, e.Message)
		}
		return p, nil
	}
	var list apiHostsList
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, err
	}
	for _, e := range list.Hosts {
		p.Hosts = append(p.Hosts, hostRow{
			ID: e.ID, Name: e.Name, Domain: e.Domain, Fingerprint: e.CAFingerprint,
			LastCheckAt: e.LastCheckAt, Error: e.Error, Reachable: e.Reachable, MTLS: e.MTLS,
		})
	}
	return p, nil
}

// actionAttachHost attaches a host: with the host line, or with the single
// fields (name, domain, CA fingerprint, operator token and an optional
// enrollment token). The API's hint (the pasted token was not stored) is
// flashed on the redirect target.
func actionAttachHost(cx *Context) (string, error) {
	f := cx.R.PostForm
	var body map[string]any
	if line := strings.TrimSpace(f.Get("line")); line != "" {
		body = map[string]any{"line": line}
	} else {
		name := strings.TrimSpace(f.Get("name"))
		domain := strings.ToLower(strings.TrimSpace(f.Get("domain")))
		fp := strings.TrimSpace(f.Get("ca_fingerprint"))
		token := strings.TrimSpace(f.Get("operator_token"))
		enroll := strings.TrimSpace(f.Get("enroll_token"))
		if !deploy.ValidName(name) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_name", failFlash("invalid_name", "Der Name muss RFC 1123 entsprechen (a-z, 0-9, -)."), "")
		}
		if !validDomainValue(domain) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Die Domain ist kein gültiger Hostname."), "")
		}
		if !sha256FPRE.MatchString(fp) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Der CA-Fingerabdruck muss die Form sha256:<64 hex-Zeichen> haben."), "")
		}
		if token == "" {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ein Operatortoken wird benötigt (oder die Host-Zeile)."), "")
		}
		body = map[string]any{"name": name, "domain": domain, "ca_fingerprint": fp, "operator_token": token}
		if enroll != "" {
			body["enroll_token"] = enroll
		}
	}
	status, out, err := cx.API(http.MethodPost, "hosts", nil, jsonBody(body))
	if err != nil || status >= 300 {
		return "", actionFail(cx, status, out, err)
	}
	cx.Flash("ok", "Host angehängt. Das eingefügte Operatortoken wurde nicht gespeichert — bitte auf dem Host widerrufen.")
	return "/hosts", nil
}

// actionCheckHost probes reachability and health now (POST /v1/hosts/{id}/check).
//
// The call belongs to the LOCAL API: the host rows live here, the subtree
// /v1/hosts is local-only and the allowlist refuses it on an attached host
// (there the call would answer "host_unreachable" instead of doing the
// work). The probe of the health itself is the manager's business.
func actionCheckHost(cx *Context) (string, error) {
	id := cx.Params["id"]
	if !validOpaqueID(id) {
		return "", cx.Fail(http.StatusNotFound, "not_found", failFlash("not_found", "Unbekannter Host."), "")
	}
	status, out, err := cx.APIOn("local", http.MethodPost, "hosts/"+id+"/check", nil, nil)
	if err != nil || status >= 300 {
		return "", actionFail(cx, status, out, err)
	}
	cx.Flash("ok", "Erreichbarkeit geprüft: der Host antwortet.")
	return "/hosts", nil
}

// actionDetachHost detaches a host after the operator typed its name. The
// name is looked up in the LOCAL manager (the row lives here, not on the
// host being detached); the detach itself revokes the dedicated token on
// the host and the flash says whether that succeeded (revoked_remote).
func actionDetachHost(cx *Context) (string, error) {
	id := cx.Params["id"]
	if !validOpaqueID(id) || id == "local" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "local kann nicht abgekoppelt werden."), "")
	}
	confirm := strings.TrimSpace(cx.R.PostForm.Get("confirm"))
	name := ""
	if cx.srv.hosts != nil {
		if entries, err := cx.srv.hosts.List(); err == nil {
			for _, e := range entries {
				if e.ID == id {
					name = e.Name
				}
			}
		}
	}
	if name == "" {
		return "", cx.Fail(http.StatusNotFound, "not_found", failFlash("not_found", "Unbekannter Host."), "")
	}
	if confirm != name {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Bitte den Host-Namen exakt eintippen, um abzukoppeln."), "")
	}
	status, out, err := cx.APIOn("local", http.MethodDelete, "hosts/"+id, nil, nil)
	if err != nil || status >= 300 {
		return "", actionFail(cx, status, out, err)
	}
	var resp struct {
		RevokedRemote bool `json:"revoked_remote"`
	}
	_ = json.Unmarshal(out, &resp)
	if resp.RevokedRemote {
		cx.Flash("ok", "Host abgekoppelt. Das zugeordnete Token wurde auf dem Host widerrufen.")
	} else {
		cx.Flash("info", "Host abgekoppelt. Das Token konnte auf dem Host nicht widerrufen werden — dort von Hand löschen (DELETE /v1/tokens/{id}).")
	}
	return "/hosts", nil
}

// actionEnrollHost enrolls a client certificate for an attached host (POST
// /v1/hosts/{id}/enroll, spec 07 §4.7). Like check and detach the call
// belongs to the LOCAL API: the enrollment token is minted on that host
// and redeemed by the manager here — the subtree /v1/hosts is local-only.
func actionEnrollHost(cx *Context) (string, error) {
	id := cx.Params["id"]
	if !validOpaqueID(id) || id == "local" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Unbekannter Host."), "")
	}
	token := strings.TrimSpace(cx.R.PostForm.Get("enroll_token"))
	if token == "" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Es wird ein Enrollment-Token des Hosts benötigt."), "")
	}
	body := map[string]any{"enroll_token": token}
	status, out, err := cx.APIOn("local", http.MethodPost, "hosts/"+id+"/enroll", nil, jsonBody(body))
	if err != nil || status >= 300 {
		return "", actionFail(cx, status, out, err)
	}
	cx.Flash("ok", "Client-Zertifikat für den Host eingeschrieben.")
	return "/hosts", nil
}
