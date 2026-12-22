package dashboard

// Production page (phase D, lane H-a; spec 07 §3 and §4.3): the current
// release, the newest stable tag with the update badge, the stable tag
// list, promote and rollback with their backups. When the production
// environment does not exist yet the page shows the create form; the
// access mode public is offered only when the exposure setting of the
// instance is public.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// RegisterProductionPages registers the production page and its actions.
// Called once from NewServer before the first Handler() call.
func RegisterProductionPages(s *Server) {
	s.Page("/hosts/{id}/projects/{p}/production", "production.html", pageProduction)
	s.Action("/hosts/{id}/projects/{p}/production/create", actionProductionCreate)
	s.Action("/hosts/{id}/projects/{p}/production/promote", actionProductionPromote)
	s.Action("/hosts/{id}/projects/{p}/production/rollback", actionProductionRollback)
	s.Action("/hosts/{id}/projects/{p}/production/backup", actionProductionBackup)
	s.Action("/hosts/{id}/projects/{p}/production/backup/restore", actionProductionBackupRestore)
}

type prodMode struct{ Value, Label string }

type releaseRow struct{ Tag, SHA, CreatedAt string }

type productionPage struct {
	Host, Base, EnvPath, Path string
	Project                   string
	Exists                    bool
	ExposurePublic            bool
	AccessModes               []prodMode
	// when the environment exists:
	State, StateClass, URL     string
	CurrentTag, CurrentSHA     string
	CurrentState, CurrentSince string
	Slot                       string
	NewestTag, NewestSHA       string
	UpdateAvailable            bool
	Releases                   []releaseRow
	Deployments                []depRow // succeeded deployments as rollback targets
	Backups                    []backupRow
}

func pageProduction(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	host, err := hostParam(cx)
	if err != nil {
		return nil, err
	}
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	p := productionPage{
		Host: host, Base: projectPath(host, name), EnvPath: envPath(host, name, "production"),
		Path: prodPath(host, name), Project: name,
	}
	p.ExposurePublic = exposurePublic(cx)
	p.AccessModes = []prodMode{
		{"lan", "lan (nur LAN, kein Passwort)"},
		{"token", "token (Passwort)"},
	}
	if p.ExposurePublic {
		p.AccessModes = append(p.AccessModes, prodMode{"public", "public (ohne Schutz — nur für eine öffentliche Instanz)"})
	}
	status, out, aerr := cx.API(http.MethodGet, "projects/"+name+"/environments/production", nil, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		e := parseAPIError(status, out)
		if status != http.StatusNotFound {
			return nil, cx.Fail(status, e.Code, failFlash(e.Code, e.Message), "")
		}
		return p, nil // not created yet: the create form
	}
	var er apiEnvResp
	if err := json.Unmarshal(out, &er); err != nil {
		return nil, err
	}
	p.Exists = true
	ae := er.Environment
	p.State, p.StateClass, p.URL, p.Slot = ae.State, stateClass(ae.State), ae.URL, ae.Slot
	if ae.Current != nil {
		p.CurrentTag, p.CurrentState = ae.Current.Ref, ae.Current.State
		p.CurrentSHA = shortSHA(ae.Current.SHA)
		p.CurrentSince = ae.Current.FinishedAt
		if p.CurrentSince == "" {
			p.CurrentSince = ae.Current.StartedAt
		}
	}
	// Stable tags (best effort: a non-GitHub repository has none).
	var rel apiReleases
	q := url.Values{"limit": {"20"}}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/releases", q, nil, &rel); ok && len(rel.Releases) > 0 {
		for _, rl := range rel.Releases {
			p.Releases = append(p.Releases, releaseRow{Tag: rl.Tag, SHA: shortSHA(rl.SHA), CreatedAt: rl.CreatedAt})
		}
		p.NewestTag, p.NewestSHA = rel.Releases[0].Tag, shortSHA(rel.Releases[0].SHA)
		running := ""
		if ae.Current != nil {
			running = ae.Current.SHA
		}
		p.UpdateAvailable = rel.Releases[0].SHA != running
	}
	// Rollback targets: the deployments that succeeded here.
	var deps apiDeployments
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/production/deployments", nil, nil, &deps); ok {
		for _, d := range deps.Deployments {
			if d.State == "succeeded" {
				p.Deployments = append(p.Deployments, newDepRow(d))
			}
		}
	}
	// Backups.
	var bks apiBackups
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/production/backups", nil, nil, &bks); ok {
		for _, b := range bks.Backups {
			p.Backups = append(p.Backups, backupRow{ID: b.ID, Volume: b.Volume, CreatedAt: b.CreatedAt, Size: strconv.FormatInt(b.SizeBytes, 10)})
		}
	}
	return p, nil
}

// actionProductionCreate creates the production environment (POST
// /v1/projects/{p}/environments/production). A generated access password
// is flashed exactly once.
func actionProductionCreate(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	mode := strings.TrimSpace(cx.R.PostForm.Get("access_mode"))
	switch mode {
	case "lan", "token", "public":
	case "":
		mode = "lan"
	default:
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "access_mode muss lan, token oder public sein."), "")
	}
	if mode == "public" && !exposurePublic(cx) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "public gibt es nur auf einer Instanz mit exposure: public."), "")
	}
	body := map[string]any{"access_mode": mode}
	if pw := cx.R.PostForm.Get("access_password"); pw != "" {
		body["access_password"] = pw
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/production", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	target := prodPath(host, name)
	if !flashGeneratedPassword(cx, out, "production", target) {
		cx.Flash("info", "Produktion angelegt. Sie wird nie automatisch deployment — einen Tag promoten.")
	}
	return target, nil
}

// actionProductionPromote rolls a stable tag out (POST …/production/promote).
func actionProductionPromote(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	tag := strings.TrimSpace(cx.R.PostForm.Get("tag"))
	if !stableTagRE.MatchString(tag) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "tag muss ein stabiler Tag sein (v1, v1.2, v1.2.3 …)."), "")
	}
	body := map[string]any{"tag": tag, "backup": cx.R.PostForm.Get("backup") == "on"}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/production/promote", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Promote ausgelöst (Tag "+tag+").")
	return prodPath(host, name), nil
}

// actionProductionRollback rolls production back to "previous" or to a
// deployment that succeeded there (POST …/production/rollback).
func actionProductionRollback(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	to := strings.TrimSpace(cx.R.PostForm.Get("to"))
	if to == "" {
		to = "previous"
	}
	if to != "previous" && !validOpaqueID(to) && !hexSHARe.MatchString(to) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_sha", failFlash("invalid_sha", ""), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/production/rollback", nil, jsonBody(map[string]any{"to": to}))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Zurücksetzen ausgelöst.")
	return prodPath(host, name), nil
}

func actionProductionBackup(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/production/backups", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Backup erstellt.")
	return prodPath(host, name), nil
}

func actionProductionBackupRestore(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	if cx.R.PostForm.Get("confirm") != "on" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Bitte die Wiederherstellung bestätigen."), "")
	}
	id := strings.TrimSpace(cx.R.PostForm.Get("id"))
	if !validOpaqueID(id) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ungültige Backup-ID."), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/production/backups/"+id+"/restore", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Backup wird wiederhergestellt.")
	return prodPath(host, name), nil
}
