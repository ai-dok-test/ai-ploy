package dashboard

// Project pages (phase D, lane H-a; spec 07 §3, §4.2): the host overview
// (projects with their environments), the project page (settings, deploy
// key, GitHub connection, registry credentials, build secrets) and the
// environment page (status, deployments, logs, secrets, access protection,
// backups) plus the JSON polling endpoint and the log download. Everything
// runs over the REST API through cx.API; page models are built in Go and
// the templates stay dumb. No secret value is ever part of a model.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// --- Shared helpers of the page lanes H-a ------------------------------------

var (
	sha256FPRE        = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	stableTagRE       = regexp.MustCompile(`^v[0-9]+(\.[0-9]+)*$`)
	hexSHARe          = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	dashboardDomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// The same rules the API enforces (mirrored here so a bad form value
	// fails on the dashboard before any call): environment secret keys,
	// build secret names, registry hosts, compose service names.
	secretKeyRE       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	buildSecretNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,63}$`)
	registryHostRE    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
	logServiceRE      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// errFlash renders one API error as the flash text: the code plus a German
// short text for mapped codes (spec 07 §6 and the API codes), otherwise the
// code plus the API message — text only, never HTML.
func errFlash(code, apiMessage string) string {
	if text, ok := apiErrorTexts[code]; ok {
		return code + " — " + text
	}
	msg := apiMessage
	if msg == "" {
		msg = "Aktion fehlgeschlagen."
	}
	if r := []rune(msg); len(r) > 200 {
		msg = string(r[:200]) + "…"
	}
	return code + " — " + msg
}

// failFlash is the flash text of a handler-side validation failure: the
// code plus the specific German text (the code mapping of errFlash is for
// API answers, which this text never comes from).
func failFlash(code, text string) string { return code + " — " + text }

// apiErrorTexts maps the most common API error codes to German short texts.
var apiErrorTexts = map[string]string{
	"invalid_request":             "Ungültige Eingabe.",
	"invalid_setting":             "Unbekannter Schlüssel oder ungültiger Wert.",
	"setting_readonly":            "Diese Einstellung wird auf dem Host gesetzt, nicht hier.",
	"setting_overridden":          "Eine AIPLOY_-Umgebungsvariable überschreibt diese Einstellung.",
	"pending_settings":            "Es läuft bereits eine gesicherte Umschaltung.",
	"proxy_reload_failed":         "Caddy hat die neue Konfiguration abgelehnt (nichts geändert).",
	"client_certificate_missing":  "Für den öffentlichen Betrieb wird ein Client-Zertifikat benötigt.",
	"invalid_name":                "Ungültiger Name (a-z, 0-9, -).",
	"invalid_env":                 "Unbekannte Umgebung.",
	"invalid_branch":              "Ungültiger Branch-Name.",
	"branch_not_allowed":          "Nur eine dev-Umgebung kann einen Branch haben.",
	"branch_conflict":             "Der Slug dieses Branches ist bereits belegt.",
	"invalid_secret_key":          "Ungültiger oder reservierter Schlüsselname.",
	"invalid_secret_value":        "Ungültiger Wert (keine Zeilenumbrüche).",
	"invalid_secret_name":         "Ungültiger Name.",
	"invalid_registry_host":       "Ungültiger Registry-Host (Hostname, optional Port).",
	"invalid_sha":                 "Ziel muss eine Deployment-ID oder ein hex-SHA sein.",
	"too_many_secrets":            "Zu viele Build-Secrets für das Projekt.",
	"reserved_name":               "Dieser Name ist reserviert.",
	"project_exists":              "Das Projekt existiert bereits.",
	"conflict":                    "Konflikt: existiert bereits oder der Zustand passt nicht.",
	"not_found":                   "Nicht gefunden.",
	"forbidden":                   "Nicht erlaubt.",
	"unauthorized":                "Nicht berechtigt.",
	"ref_not_allowed":             "Dieser Ref ist in dieser Umgebung nicht erlaubt.",
	"repo_unreadable":             "Repository nicht lesbar — Deploy-Key bzw. GitHub-Verbindung prüfen.",
	"backup_failed":               "Backup fehlgeschlagen.",
	"restore_failed":              "Wiederherstellung fehlgeschlagen.",
	"quota_exceeded":              "Limit erreicht (Platte oder Tageslimit der Deployments).",
	"volume_quota_exceeded":       "Volume-Limit erreicht.",
	"policy_violation":            "Verboten durch die Platform-Policy (aiploy.yaml prüfen).",
	"rate_limited":                "Zu viele Anfragen — bitte kurz warten.",
	"github_app_missing":          "Keine GitHub-App konfiguriert.",
	"github_unavailable":          "GitHub ist nicht erreichbar oder hat die Anfrage abgelehnt.",
	"host_limit":                  "Es können höchstens 32 Hosts angehängt sein.",
	"host_unreachable":            "Der Host antwortet nicht.",
	"ca_fingerprint_mismatch":     "Der Fingerabdruck stimmt nicht mit dem ausgelieferten Root überein.",
	"client_certificate_required": "Der Host verlangt ein Client-Zertifikat (Enrollment-Token mitgeben).",
	"internal":                    "Interner Fehler.",
	"api_error":                   "Die API hat einen Fehler gemeldet.",
}

// pageFail turns a non-2xx API answer into the error of a page handler
// (the renderer shows it as the plain error page with the status).
func pageFail(cx *Context, status int, body []byte) error {
	e := parseAPIError(status, body)
	return cx.Fail(status, e.Code, errFlash(e.Code, e.Message), "")
}

// actionFail turns a failed API call into the error of an action (the
// message lands in the flash of the redirect target).
func actionFail(cx *Context, status int, body []byte, err error) error {
	if err != nil {
		return cx.Fail(http.StatusBadGateway, "host_unreachable", errFlash("host_unreachable", ""), "")
	}
	e := parseAPIError(status, body)
	return cx.Fail(status, e.Code, errFlash(e.Code, e.Message), "")
}

// jsonBody marshals an action body (nil for values that cannot marshal —
// plain maps and structs never fail).
func jsonBody(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// validOpaqueID is the charset of ids in path segments (host, deployment,
// backup, secret identifiers): letters, digits, dash, underscore, dot.
func validOpaqueID(s string) bool {
	if s == "" || len(s) > 80 || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// validDomainValue mirrors the host manager's domain rule (RFC 1123
// hostname with at least two labels).
func validDomainValue(d string) bool {
	return len(d) <= 253 && dashboardDomainRE.MatchString(d)
}

// validProjectParam applies the project name rule to the {p} parameter
// before anything is built from it (the API validates again).
func validProjectParam(p string) bool { return p != "" && deploy.ValidName(p) }

// validEnvParam applies the environment name rule to the {env} parameter:
// a kind, or "dev-<slug>" for a branch environment.
func validEnvParam(name string) bool {
	switch name {
	case "dev", "preview", "beta", "production":
		return true
	}
	rest, ok := strings.CutPrefix(name, "dev-")
	if !ok || rest == "" || len(rest) > 40 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// validRef checks a git ref the dev deploy form may send (no whitespace,
// no control characters, none of the characters with a meaning in a
// reference; an empty value means the default branch).
func validRef(ref string) bool {
	if ref == "" {
		return true
	}
	if len(ref) > 200 || strings.HasPrefix(ref, "-") {
		return false
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	for _, bad := range []string{"..", "~", "^", ":", "?", "*", "[", "\\", "@{"} {
		if strings.Contains(ref, bad) {
			return false
		}
	}
	return true
}

// validSecretKey mirrors the API's environment secret key rule.
func validSecretKey(k string) bool { return secretKeyRE.MatchString(k) }

// validBuildSecretName mirrors the API's build secret name rule.
func validBuildSecretName(n string) bool { return buildSecretNameRE.MatchString(n) }

// validRegistryHostValue mirrors the API's registry host rule.
func validRegistryHostValue(h string) bool { return registryHostRE.MatchString(h) }

// validLogService mirrors the API's compose service rule.
func validLogService(s string) bool { return logServiceRE.MatchString(s) }

// logTailValue parses the tail form/query value: default 500, at most
// 5000, at least 1 — the raw value never reaches the API beyond the caps.
func logTailValue(raw string) int {
	tail := 500
	if v, err := strconv.Atoi(raw); err == nil && v > 0 {
		tail = v
	}
	if tail > 5000 {
		tail = 5000
	}
	return tail
}

// shortSHA renders a SHA for display (first 12 characters).
func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// stateClass maps a state to a badge class (styled in static.css; without
// it the plain badge shows).
func stateClass(state string) string {
	switch state {
	case "active", "succeeded", "reachable":
		return "ok"
	case "failed", "error":
		return "err"
	case "queued", "running", "deploying", "creating":
		return "warn"
	}
	return ""
}

// envKindOf derives the kind from an {env} path value (validated before).
func envKindOf(env string) string {
	switch env {
	case "dev", "preview", "beta", "production":
		return env
	}
	if _, ok := strings.CutPrefix(env, "dev-"); ok {
		return "dev"
	}
	return ""
}

// envLabel is the display name of an environment path value.
func envLabel(env string) string {
	if slug, ok := strings.CutPrefix(env, "dev-"); ok {
		return "dev-" + slug
	}
	return env
}

// hostPath/projectPath/envPath/prodPath build the dashboard paths of the
// pages (all parameters validated by the callers).
func hostPath(host string) string        { return "/hosts/" + host }
func projectPath(host, p string) string  { return "/hosts/" + host + "/projects/" + p }
func envPath(host, p, env string) string { return projectPath(host, p) + "/environments/" + env }
func prodPath(host, p string) string     { return projectPath(host, p) + "/production" }
func envPollPath(host, p, env string) string {
	return "/hosts/" + host + "/json/projects/" + p + "/environments/" + env
}
func envLogsPath(host, p, env string) string { return envPath(host, p, env) + "/logs" }

func projectParam(cx *Context) (string, error) {
	p := cx.Params["p"]
	if !validProjectParam(p) {
		return "", cx.Fail(http.StatusNotFound, "not_found", failFlash("not_found", "Projekt nicht gefunden."), "")
	}
	return p, nil
}

func envParam(cx *Context) (string, error) {
	env := cx.Params["env"]
	if !validEnvParam(env) {
		return "", cx.Fail(http.StatusNotFound, "not_found", failFlash("not_found", "Umgebung nicht gefunden."), "")
	}
	return env, nil
}

func hostParam(cx *Context) (string, error) {
	id := cx.HostID()
	if !validOpaqueID(id) {
		return "", cx.Fail(http.StatusNotFound, "not_found", failFlash("not_found", "Host nicht gefunden."), "")
	}
	return id, nil
}

// --- API answer shapes (only the fields the pages show) ----------------------

type apiOverview struct {
	Projects []apiProject `json:"projects"`
}

type apiProject struct {
	Name          string `json:"name"`
	RepoURL       string `json:"repo_url"`
	DefaultBranch string `json:"default_branch"`
	ComposePath   string `json:"compose_path"`
	State         string `json:"state"`
	DeployKey     *struct {
		PublicKey string `json:"public_key"`
	} `json:"deploy_key"`
	GithubInstallation any      `json:"github_installation"`
	Environments       []apiEnv `json:"environments"`
}

type apiEnv struct {
	Project string `json:"project"`
	Env     string `json:"env"`
	Branch  string `json:"branch"`
	Slug    string `json:"slug"`
	State   string `json:"state"`
	URL     string `json:"url"`
	Access  *struct {
		Mode string `json:"mode"`
	} `json:"access"`
	Pinned  bool   `json:"pinned"`
	Drift   bool   `json:"drift"`
	Slot    string `json:"slot"`
	Desired *struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"desired"`
	Current *struct {
		DeploymentID string `json:"deployment_id"`
		SHA          string `json:"sha"`
		Ref          string `json:"ref"`
		State        string `json:"state"`
		Phase        string `json:"phase"`
		StartedAt    string `json:"started_at"`
		FinishedAt   string `json:"finished_at"`
	} `json:"current"`
	CurrentError *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"current_error"`
	LastError *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"last_error"`
}

// pathName is the {env} name of the environment in dashboard paths: the
// kind, or "dev-<slug>" for a branch environment (the API resolves it).
func (e apiEnv) pathName() string {
	if e.Branch != "" && e.Slug != "" {
		return "dev-" + e.Slug
	}
	return e.Env
}

func (e apiEnv) accessMode() string {
	if e.Access != nil {
		return e.Access.Mode
	}
	return ""
}

type apiDeployment struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Phase     string `json:"phase"`
	Ref       string `json:"ref"`
	SHA       string `json:"sha"`
	StartedAt string `json:"started_at"`
	Error     *struct {
		Code string `json:"code"`
	} `json:"error"`
}

type apiDeployments struct {
	Deployments []apiDeployment `json:"deployments"`
}

type apiEnvResp struct {
	Environment apiEnv `json:"environment"`
}

type apiReleases struct {
	Releases []struct {
		Tag       string `json:"tag"`
		SHA       string `json:"sha"`
		CreatedAt string `json:"created_at"`
	} `json:"releases"`
}

type apiSecretKeys struct {
	Keys []string `json:"keys"`
}

type apiRegistries struct {
	Registries []struct {
		Host     string `json:"host"`
		Username string `json:"username"`
	} `json:"registries"`
}

type apiBackups struct {
	Backups []struct {
		ID        string `json:"id"`
		Volume    string `json:"volume"`
		CreatedAt string `json:"created_at"`
		SizeBytes int64  `json:"size_bytes"`
	} `json:"backups"`
}

type apiSettingsList struct {
	Settings []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"settings"`
}

// exposurePublic reads the exposure setting (best effort): public is only
// offered as an access mode when the instance itself is public.
func exposurePublic(cx *Context) bool {
	var resp apiSettingsList
	if ok, _ := cx.APIJSON(http.MethodGet, "settings", nil, nil, &resp); ok {
		for _, s := range resp.Settings {
			if s.Key == "exposure" && s.Value == "public" {
				return true
			}
		}
	}
	return false
}

// depRow is one row of a deployments table.
type depRow struct {
	ID, State, Phase, Ref, SHA, StartedAt, Error string
	StateClass                                   string
}

func newDepRow(d apiDeployment) depRow {
	row := depRow{
		ID: d.ID, State: d.State, Phase: d.Phase, Ref: d.Ref, SHA: shortSHA(d.SHA),
		StartedAt: d.StartedAt, StateClass: stateClass(d.State),
	}
	if d.Error != nil {
		row.Error = d.Error.Code
	}
	return row
}

// --- RegisterProjectPages ----------------------------------------------------

// RegisterProjectPages registers the host overview, the project page, the
// environment page, the polling JSON endpoint, the log download and their
// actions. Called once from NewServer before the first Handler() call.
func RegisterProjectPages(s *Server) {
	s.Page("/hosts/{id}", "overview.html", pageOverview)
	s.Page("/hosts/{id}/projects/{p}", "project.html", pageProject)
	s.Page("/hosts/{id}/projects/{p}/environments/{env}", "environment.html", pageEnvironment)
	s.JSON("/hosts/{id}/json/projects/{p}/environments/{env}", jsonEnvStatus)
	// The polling endpoint of the overview (the landing page): one answer
	// for every environment of the host.
	s.JSON("/hosts/{id}/json/overview", jsonOverviewStatus)
	s.Page("/hosts/{id}/projects/{p}/environments/{env}/logs", "environment.html", pageEnvLogsDownload)

	s.Action("/hosts/{id}/projects", actionCreateProject)
	s.Action("/hosts/{id}/projects/{p}/save", actionSaveProject)
	s.Action("/hosts/{id}/projects/{p}/delete", actionDeleteProject)
	s.Action("/hosts/{id}/projects/{p}/verify", actionVerifyProject)
	s.Action("/hosts/{id}/projects/{p}/github/check", actionCheckProjectGitHub)
	s.Action("/hosts/{id}/projects/{p}/github", actionPutProjectGitHub)
	s.Action("/hosts/{id}/projects/{p}/github/delete", actionDeleteProjectGitHub)
	s.Action("/hosts/{id}/projects/{p}/registry", actionPutRegistry)
	s.Action("/hosts/{id}/projects/{p}/registry/delete", actionDeleteRegistry)
	s.Action("/hosts/{id}/projects/{p}/build-secrets", actionPutBuildSecret)
	s.Action("/hosts/{id}/projects/{p}/build-secrets/delete", actionDeleteBuildSecret)
	s.Action("/hosts/{id}/projects/{p}/environments", actionCreateEnv)

	s.Action("/hosts/{id}/projects/{p}/environments/{env}/deploy", actionEnvDeploy)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/rollback", actionEnvRollback)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/cancel", actionEnvCancel)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/destroy", actionEnvDestroy)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/secrets", actionPutEnvSecret)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/secrets/delete", actionDeleteEnvSecret)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/access", actionEnvAccess)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/backup", actionEnvBackup)
	s.Action("/hosts/{id}/projects/{p}/environments/{env}/backup/restore", actionEnvBackupRestore)
}

// --- Host overview -----------------------------------------------------------

type ovEnv struct {
	Base, Project, Name, Label, Kind, Branch string
	State, StateClass, URL, AccessMode, Slot string
	CurrentRef, CurrentSHA, CurrentState     string
	DesiredRef, DesiredSHA                   string
	Drift                                    bool
	LastErrorCode, LastErrorMessage          string
	IsProduction, UpdateAvailable            bool
	CanDeploy, CanTrigger                    bool
	DestroyConfirm                           bool
	RunningDeployment                        string
}

type ovProject struct {
	Base                                      string
	Name, RepoURL, DefaultBranch, ComposePath string
	State, StateClass                         string
	Envs                                      []ovEnv
}

type overviewPage struct {
	Base string
	// PollPath is the JSON endpoint of the polling (the state of every
	// environment of the host).
	PollPath string
	Projects []ovProject
	Note     string
}

// overviewPollPath is the JSON endpoint of the overview.
func overviewPollPath(host string) string { return "/hosts/" + host + "/json/overview" }

// pageOverview renders the projects of one host with their environments.
// For a production environment the newest stable tag is compared with the
// running SHA (the call is skipped gracefully when it fails, e.g. for a
// non-GitHub repository).
func pageOverview(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	host, err := hostParam(cx)
	if err != nil {
		return nil, err
	}
	p := overviewPage{Base: hostPath(host), PollPath: overviewPollPath(host)}
	status, out, aerr := cx.API(http.MethodGet, "overview", nil, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		return nil, pageFail(cx, status, out)
	}
	var ov apiOverview
	if err := json.Unmarshal(out, &ov); err != nil {
		return nil, err
	}
	for _, ap := range ov.Projects {
		op := ovProject{
			Base: p.Base, Name: ap.Name, RepoURL: ap.RepoURL, DefaultBranch: ap.DefaultBranch,
			ComposePath: ap.ComposePath, State: ap.State, StateClass: stateClass(ap.State),
		}
		for _, ae := range ap.Environments {
			oe := ovEnv{
				Base: p.Base, Project: ap.Name, Name: ae.pathName(), Label: envLabel(ae.pathName()),
				Kind: ae.Env, Branch: ae.Branch, State: ae.State, StateClass: stateClass(ae.State),
				URL: ae.URL, AccessMode: ae.accessMode(), Slot: ae.Slot, Drift: ae.Drift,
				IsProduction: ae.Env == "production",
			}
			if ae.Current != nil {
				oe.CurrentRef, oe.CurrentSHA, oe.CurrentState = ae.Current.Ref, shortSHA(ae.Current.SHA), ae.Current.State
				oe.RunningDeployment = ae.Current.DeploymentID
			}
			if ae.Desired != nil {
				oe.DesiredRef, oe.DesiredSHA = ae.Desired.Ref, shortSHA(ae.Desired.SHA)
			}
			if ae.LastError != nil {
				oe.LastErrorCode, oe.LastErrorMessage = ae.LastError.Code, ae.LastError.Message
			}
			switch ae.Env {
			case "dev":
				oe.CanDeploy = true
			case "preview", "beta":
				oe.CanTrigger = true
				oe.DestroyConfirm = true
			case "production":
				oe.DestroyConfirm = true
				oe.UpdateAvailable = updateAvailable(cx, ap.Name, ae)
			}
			op.Envs = append(op.Envs, oe)
		}
		p.Projects = append(p.Projects, op)
	}
	return p, nil
}

// updateAvailable reports whether the newest stable tag differs from the
// running SHA of a production environment. The releases call is best
// effort: a failure (non-GitHub repository, no git) means no badge.
func updateAvailable(cx *Context, project string, ae apiEnv) bool {
	var rel apiReleases
	q := url.Values{"limit": {"20"}}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+project+"/releases", q, nil, &rel); !ok {
		return false
	}
	if len(rel.Releases) == 0 {
		return false
	}
	running := ""
	if ae.Current != nil {
		running = ae.Current.SHA
	}
	return rel.Releases[0].SHA != running
}

// actionCreateProject creates a project (POST /v1/projects) and redirects
// to its page.
func actionCreateProject(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	f := cx.R.PostForm
	name := strings.TrimSpace(f.Get("name"))
	if !validProjectParam(name) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_name", failFlash("invalid_name", ""), "")
	}
	repo := strings.TrimSpace(f.Get("repo_url"))
	if repo == "" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "repo_url wird benötigt."), "")
	}
	body := map[string]any{"name": name, "repo_url": repo}
	if v := strings.TrimSpace(f.Get("default_branch")); v != "" {
		body["default_branch"] = v
	}
	if v := strings.TrimSpace(f.Get("compose_path")); v != "" {
		body["compose_path"] = v
	}
	status, out, aerr := cx.API(http.MethodPost, "projects", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Projekt angelegt. Deploy-Key registrieren, dann Repository prüfen.")
	return projectPath(host, name), nil
}

// --- Project page ------------------------------------------------------------

type regRow struct{ Host, Username string }

type projectPage struct {
	Host, Base, Path string
	// AgentPath is the page of the agent cockpit (spec 08 §2.3): the
	// embedded interface of the agent beside the state of the project.
	AgentPath                                 string
	Name, RepoURL, DefaultBranch, ComposePath string
	State, StateClass                         string
	DeployKey                                 string
	GHInstalled                               bool
	GHInstallLabel                            string
	// GHInstallationID is the stored installation id (the form of the
	// connection shows it as the value to keep or to change).
	GHInstallationID string
	GHAppLink        bool
	// GHLocal is true on the local host: the GitHub registration of a
	// project (check, connect, disconnect) is operator-only there — the
	// allowlist of an attached host refuses every write below /github.
	GHLocal      bool
	Registries   []regRow
	BuildSecrets []string
	EnvWarning   string
}

func pageProject(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	host, err := hostParam(cx)
	if err != nil {
		return nil, err
	}
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	status, out, aerr := cx.API(http.MethodGet, "projects/"+name, nil, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		return nil, pageFail(cx, status, out)
	}
	var pr struct {
		Project apiProject `json:"project"`
	}
	if err := json.Unmarshal(out, &pr); err != nil {
		return nil, err
	}
	ap := pr.Project
	p := projectPage{
		Host: host, Base: hostPath(host), Path: projectPath(host, name),
		AgentPath: projectPath(host, name) + "/agent",
		Name:      ap.Name, RepoURL: ap.RepoURL, DefaultBranch: ap.DefaultBranch,
		ComposePath: ap.ComposePath, State: ap.State, StateClass: stateClass(ap.State),
		GHAppLink: host == "local",
		GHLocal:   host == "local",
	}
	if ap.DeployKey != nil {
		p.DeployKey = ap.DeployKey.PublicKey
	}
	// GitHub connection (best effort: without the endpoint the section
	// stays empty).
	var gh struct {
		InstallationID *int64 `json:"installation_id"`
	}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/github", nil, nil, &gh); ok && gh.InstallationID != nil {
		p.GHInstalled = true
		p.GHInstallLabel = "Installation " + strconv.FormatInt(*gh.InstallationID, 10)
		p.GHInstallationID = strconv.FormatInt(*gh.InstallationID, 10)
	}
	var regs apiRegistries
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/registry", nil, nil, &regs); ok {
		for _, rg := range regs.Registries {
			p.Registries = append(p.Registries, regRow{Host: rg.Host, Username: rg.Username})
		}
	}
	var sec apiSecretKeys
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/build-secrets", nil, nil, &sec); ok {
		p.BuildSecrets = sec.Keys
	}
	// The environments a project delete would destroy (beta and production
	// included — the operator may delete, the page says what goes away).
	var labels []string
	for _, ae := range ap.Environments {
		labels = append(labels, envLabel(ae.pathName()))
	}
	if len(labels) > 0 {
		p.EnvWarning = "Beim Löschen werden diese Umgebungen zerstört: " + strings.Join(labels, ", ") + "."
	}
	return p, nil
}

func actionSaveProject(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	f := cx.R.PostForm
	body := map[string]any{}
	if v := strings.TrimSpace(f.Get("repo_url")); v != "" {
		body["repo_url"] = v
	}
	if v := strings.TrimSpace(f.Get("default_branch")); v != "" {
		body["default_branch"] = v
	}
	if v := strings.TrimSpace(f.Get("compose_path")); v != "" {
		body["compose_path"] = v
	}
	if len(body) == 0 {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Nichts zu speichern."), "")
	}
	status, out, aerr := cx.API(http.MethodPatch, "projects/"+name, nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Projekt gespeichert.")
	return projectPath(host, name), nil
}

func actionDeleteProject(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(cx.R.PostForm.Get("confirm")) != name {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Bitte den Projektnamen exakt eintippen, um zu löschen."), "")
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name, nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Projekt gelöscht.")
	return hostPath(host), nil
}

// actionVerifyProject verifies the repository of a project (POST
// /v1/projects/{p}/verify): the deploy key (or the GitHub App) must be able
// to read it. The answer of the API carries the head it found.
func actionVerifyProject(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/verify", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	var resp struct {
		Head string `json:"head"`
	}
	_ = json.Unmarshal(out, &resp)
	head := strings.TrimSpace(resp.Head)
	if head == "" {
		head = "HEAD"
	}
	if r := []rune(head); len(r) > 80 {
		head = string(r[:80]) + "…"
	}
	cx.Flash("ok", "Repository geprüft: "+head+" ist lesbar.")
	return projectPath(host, name), nil
}

// actionPutProjectGitHub connects the GitHub App with the project (PUT
// /v1/projects/{p}/github): the installation id of the repository.
//
// The write belongs to the local host: the installation is operator-only
// there and the allowlist of an attached host refuses every write below
// /github (the dashboard only reads it there).
func actionPutProjectGitHub(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	if !githubWritable(cx.HostID()) {
		return "", cx.Fail(http.StatusConflict, "invalid_request",
			failFlash("invalid_request", "Die GitHub-Verbindung kann nur für Projekte des lokalen Hosts geändert werden."), "")
	}
	raw := strings.TrimSpace(cx.R.PostForm.Get("installation_id"))
	if raw == "" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request",
			failFlash("invalid_request", "Die Installations-ID wird benötigt (die Nummer unter github.com/settings/installations)."), "")
	}
	id, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil || id <= 0 {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request",
			failFlash("invalid_request", "Die Installations-ID muss eine positive Zahl sein."), "")
	}
	body := map[string]any{"installation_id": id}
	status, out, aerr := cx.API(http.MethodPut, "projects/"+name+"/github", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "GitHub-Verbindung gesetzt (Installation "+strconv.FormatInt(id, 10)+").")
	return projectPath(host, name), nil
}

// actionDeleteProjectGitHub disconnects the GitHub App from the project
// (DELETE /v1/projects/{p}/github): a destructive action, so the form must
// carry the confirmation.
func actionDeleteProjectGitHub(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	if !githubWritable(cx.HostID()) {
		return "", cx.Fail(http.StatusConflict, "invalid_request",
			failFlash("invalid_request", "Die GitHub-Verbindung kann nur für Projekte des lokalen Hosts geändert werden."), "")
	}
	if cx.R.PostForm.Get("confirm") != "on" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request",
			failFlash("invalid_request", "Bitte das Trennen der GitHub-Verbindung bestätigen."), "")
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name+"/github", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "GitHub-Verbindung getrennt — das Projekt nutzt wieder den Deploy-Key.")
	return projectPath(host, name), nil
}

// githubWritable reports whether the GitHub registration of a project may
// be written: only on the local host (the installation is operator-only
// there, the allowlist of an attached host refuses the write).
func githubWritable(hostID string) bool { return hostID == "local" }

// actionCheckProjectGitHub runs "Verbindung prüfen" (POST
// /v1/projects/{p}/github/check) and flashes the result.
//
// The check belongs to the local host: the allowlist of an attached host
// refuses every write below /github — there the call would answer
// "host_unreachable" instead of checking anything.
func actionCheckProjectGitHub(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	if !githubWritable(cx.HostID()) {
		return "", cx.Fail(http.StatusConflict, "invalid_request",
			failFlash("invalid_request", "Die GitHub-Verbindung kann nur auf dem lokalen Host geprüft werden."), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/github/check", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	var resp struct {
		Installed      bool   `json:"installed"`
		InstallationID *int64 `json:"installation_id"`
		Error          string `json:"error"`
	}
	_ = json.Unmarshal(out, &resp)
	switch {
	case resp.Installed && resp.InstallationID != nil:
		cx.Flash("ok", "GitHub-Verbindung geprüft: "+strconv.FormatInt(*resp.InstallationID, 10)+" ist hinterlegt.")
	case resp.Error != "":
		cx.Flash("error", "GitHub-Verbindung: "+resp.Error)
	default:
		cx.Flash("info", "Keine GitHub-Installation hinterlegt — das Projekt bleibt auf dem Deploy-Key.")
	}
	return projectPath(host, name), nil
}

func actionPutRegistry(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	f := cx.R.PostForm
	rhost := strings.TrimSpace(f.Get("host"))
	user := strings.TrimSpace(f.Get("username"))
	password := f.Get("password")
	if !validRegistryHostValue(rhost) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_registry_host", failFlash("invalid_registry_host", ""), "")
	}
	if user == "" || password == "" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Benutzer und Passwort werden benötigt."), "")
	}
	body := map[string]any{"host": rhost, "username": user, "password": password}
	status, out, aerr := cx.API(http.MethodPut, "projects/"+name+"/registry", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Registry-Zugang für "+rhost+" gespeichert (das Passwort wird nie wieder angezeigt).")
	return projectPath(host, name), nil
}

func actionDeleteRegistry(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	rhost := strings.TrimSpace(cx.R.PostForm.Get("host"))
	if !validRegistryHostValue(rhost) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_registry_host", failFlash("invalid_registry_host", ""), "")
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name+"/registry/"+rhost, nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Registry-Zugang für "+rhost+" gelöscht.")
	return projectPath(host, name), nil
}

func actionPutBuildSecret(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	f := cx.R.PostForm
	sname := strings.TrimSpace(f.Get("name"))
	value := f.Get("value")
	if !validBuildSecretName(sname) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_secret_name", failFlash("invalid_secret_name", ""), "")
	}
	if value == "" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ein Wert wird benötigt (löschen über die Tabelle)."), "")
	}
	body := map[string]any{sname: value}
	status, out, aerr := cx.API(http.MethodPut, "projects/"+name+"/build-secrets", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Build-Secret "+sname+" gespeichert (der Wert wird nie wieder angezeigt).")
	return projectPath(host, name), nil
}

func actionDeleteBuildSecret(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	sname := strings.TrimSpace(cx.R.PostForm.Get("name"))
	if !validBuildSecretName(sname) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_secret_name", failFlash("invalid_secret_name", ""), "")
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name+"/build-secrets/"+sname, nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Build-Secret "+sname+" gelöscht.")
	return projectPath(host, name), nil
}

// --- Environment create and per-environment actions --------------------------

func actionCreateEnv(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	f := cx.R.PostForm
	kind := strings.TrimSpace(f.Get("kind"))
	if kind == "" {
		kind = "dev"
	}
	switch kind {
	case "dev", "preview", "beta":
	case "production":
		return "", cx.Fail(http.StatusConflict, "ref_not_allowed",
			failFlash("ref_not_allowed", "Produktion wird über die Produktionsseite angelegt."), "")
	default:
		return "", cx.Fail(http.StatusBadRequest, "invalid_env", failFlash("invalid_env", ""), "")
	}
	branch := strings.TrimSpace(f.Get("branch"))
	if branch != "" {
		if kind != "dev" {
			return "", cx.Fail(http.StatusBadRequest, "branch_not_allowed", failFlash("branch_not_allowed", ""), "")
		}
		if verr := store.ValidBranch(branch); verr != nil {
			return "", cx.Fail(http.StatusBadRequest, "invalid_branch", failFlash("invalid_branch", verr.Error()), "")
		}
	}
	body := map[string]any{}
	if branch != "" {
		body["branch"] = branch
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/"+kind, nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	// A generated access password (public instance) is shown exactly once.
	target := envPath(host, name, kind)
	if slug, _ := envSlugOf(out); slug != "" {
		target = envPath(host, name, "dev-"+slug)
	}
	flashGeneratedPassword(cx, out, kind, target)
	return target, nil
}

// envSlugOf reads the slug of a created branch environment from the API
// answer ({"environment": {"slug": …}}).
func envSlugOf(out []byte) (string, bool) {
	var resp apiEnvResp
	if err := json.Unmarshal(out, &resp); err != nil {
		return "", false
	}
	if resp.Environment.Slug == "" {
		return "", false
	}
	return resp.Environment.Slug, true
}

// flashGeneratedPassword shows a generated access password exactly once: the
// value is kept on the server (keyed by the session) and rendered in the
// page of the redirect target — never in a cookie. It reports whether one
// was stored.
func flashGeneratedPassword(cx *Context, out []byte, label, target string) bool {
	var resp struct {
		AccessPassword string `json:"access_password"`
	}
	_ = json.Unmarshal(out, &resp)
	if resp.AccessPassword == "" {
		return false
	}
	cx.OneShot(target, "Neues Zugriffs-Passwort für "+label, resp.AccessPassword)
	cx.Flash("ok", "Zugriffsschutz gesetzt — das neue Passwort wird nur einmal angezeigt, bitte jetzt kopieren.")
	return true
}

func actionEnvDeploy(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	kind := envKindOf(env)
	if kind == "production" {
		return "", cx.Fail(http.StatusConflict, "ref_not_allowed", failFlash("ref_not_allowed", "Produktion wird über Promote bedient (Produktionsseite)."), "")
	}
	body := map[string]any{}
	if kind == "dev" {
		ref := strings.TrimSpace(cx.R.PostForm.Get("ref"))
		if !validRef(ref) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ungültiger Ref."), "")
		}
		if ref != "" {
			body["ref"] = ref
		}
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/"+env+"/deployments", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Deployment für "+envLabel(env)+" ausgelöst.")
	return envPath(host, name, env), nil
}

func actionEnvRollback(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	if envKindOf(env) == "production" {
		return "", cx.Fail(http.StatusConflict, "ref_not_allowed", failFlash("ref_not_allowed", "Produktion wird über die Produktionsseite zurückgesetzt."), "")
	}
	to := strings.TrimSpace(cx.R.PostForm.Get("to"))
	if to != "" && to != "previous" && !validOpaqueID(to) && !hexSHARe.MatchString(to) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_sha", failFlash("invalid_sha", ""), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/"+env+"/rollback", nil, jsonBody(map[string]any{"to": to}))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Zurücksetzen ausgelöst.")
	return envPath(host, name, env), nil
}

// actionEnvCancel cancels the running deployment: the id comes from the
// form (validated), otherwise it is resolved from the environment.
func actionEnvCancel(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	dep := strings.TrimSpace(cx.R.PostForm.Get("deployment"))
	if dep == "" {
		var er apiEnvResp
		if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/"+env, nil, nil, &er); ok && er.Environment.Current != nil {
			dep = er.Environment.Current.DeploymentID
		}
	}
	if dep == "" {
		return "", cx.Fail(http.StatusConflict, "conflict", failFlash("conflict", "Es läuft kein Deployment."), "")
	}
	if !validOpaqueID(dep) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ungültige Deployment-ID."), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "deployments/"+dep+"/cancel", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Deployment abgebrochen.")
	return envPath(host, name, env), nil
}

func actionEnvDestroy(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	// Destroying beta or production requires the typed name (server-side
	// check; without it nothing happens).
	if kind := envKindOf(env); kind == "beta" || kind == "production" {
		if strings.TrimSpace(cx.R.PostForm.Get("confirm")) != envLabel(env) {
			return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Bitte den Namen der Umgebung exakt eintippen, um zu zerstören."), "")
		}
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name+"/environments/"+env, nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Umgebung "+envLabel(env)+" zerstört.")
	return projectPath(host, name), nil
}

func actionPutEnvSecret(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(cx.R.PostForm.Get("key"))
	value := cx.R.PostForm.Get("value")
	if !validSecretKey(key) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_secret_key", failFlash("invalid_secret_key", ""), "")
	}
	if value == "" || strings.Contains(value, "\n") {
		return "", cx.Fail(http.StatusBadRequest, "invalid_secret_value", failFlash("invalid_secret_value", ""), "")
	}
	body := map[string]any{"secrets": map[string]any{key: value}}
	status, out, aerr := cx.API(http.MethodPut, "projects/"+name+"/environments/"+env+"/secrets", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Secret "+key+" gespeichert (der Wert wird nie wieder angezeigt).")
	return envPath(host, name, env), nil
}

func actionDeleteEnvSecret(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(cx.R.PostForm.Get("key"))
	if !validSecretKey(key) {
		return "", cx.Fail(http.StatusBadRequest, "invalid_secret_key", failFlash("invalid_secret_key", ""), "")
	}
	body := map[string]any{"secrets": map[string]any{key: nil}}
	status, out, aerr := cx.API(http.MethodPut, "projects/"+name+"/environments/"+env+"/secrets", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Secret "+key+" gelöscht.")
	return envPath(host, name, env), nil
}

func actionEnvAccess(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	mode := strings.TrimSpace(cx.R.PostForm.Get("access_mode"))
	switch mode {
	case "lan", "token", "public":
	case "":
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Ein Zugriffsmodus wird benötigt."), "")
	default:
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "access_mode muss lan, token oder public sein."), "")
	}
	body := map[string]any{"access_mode": mode}
	if pw := cx.R.PostForm.Get("access_password"); pw != "" {
		body["access_password"] = pw
	}
	status, out, aerr := cx.API(http.MethodPatch, "projects/"+name+"/environments/"+env, nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	target := envPath(host, name, env)
	if !flashGeneratedPassword(cx, out, envLabel(env), target) {
		cx.Flash("ok", "Zugriffsschutz gesetzt ("+mode+").")
	}
	return target, nil
}

func actionEnvBackup(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
	if err != nil {
		return "", err
	}
	if kind := envKindOf(env); kind != "beta" && kind != "production" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Backups gibt es nur für beta und production."), "")
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/"+env+"/backups", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Backup erstellt.")
	return envPath(host, name, env), nil
}

// actionEnvBackupRestore restores a backup — a destructive action, only
// with the confirmation checkbox.
func actionEnvBackupRestore(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env, err := envParam(cx)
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
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/environments/"+env+"/backups/"+id+"/restore", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Backup wird wiederhergestellt.")
	return envPath(host, name, env), nil
}

// --- Environment page --------------------------------------------------------

type envLogs struct {
	Service, Tail, Text, Note string
	DownloadURL               string
}

type backupRow struct{ ID, Volume, CreatedAt, Size string }

type envPage struct {
	Host, Base, Path, PollPath      string
	Project, EnvPath, Label         string
	Kind, Branch                    string
	State, StateClass               string
	URL, AccessMode, Slot           string
	CurrentPhase                    string
	Pinned                          bool
	LastErrorCode, LastErrorMessage string
	IsProduction, IsDev             bool
	DestroyConfirm                  bool
	RunningDeployment               string
	Deployments                     []depRow
	Logs                            envLogs
	Secrets                         []string
	Backups                         []backupRow
	BackupsAvailable                bool
}

func pageEnvironment(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	host, err := hostParam(cx)
	if err != nil {
		return nil, err
	}
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	env, err := envParam(cx)
	if err != nil {
		return nil, err
	}
	er, ferr := fetchEnv(cx, name, env)
	if ferr != nil {
		return nil, ferr
	}
	ae := er.Environment
	kind := envKindOf(env)
	p := envPage{
		Host: host, Base: hostPath(host), Path: envPath(host, name, env),
		PollPath: envPollPath(host, name, env),
		Project:  name, EnvPath: env, Label: envLabel(env),
		Kind: ae.Env, Branch: ae.Branch,
		State: ae.State, StateClass: stateClass(ae.State),
		URL: ae.URL, AccessMode: ae.accessMode(), Slot: ae.Slot,
		Pinned: ae.Pinned, IsProduction: kind == "production", IsDev: kind == "dev",
		DestroyConfirm: kind == "beta" || kind == "production",
	}
	if ae.Current != nil {
		p.CurrentPhase = ae.Current.Phase
		p.RunningDeployment = ae.Current.DeploymentID
	}
	if ae.LastError != nil {
		p.LastErrorCode, p.LastErrorMessage = ae.LastError.Code, ae.LastError.Message
	}
	// Deployments (the API answers the newest 20).
	var deps apiDeployments
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/"+env+"/deployments", nil, nil, &deps); ok {
		for _, d := range deps.Deployments {
			p.Deployments = append(p.Deployments, newDepRow(d))
		}
	}
	// Secrets: names only, never values.
	var sec apiSecretKeys
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/"+env+"/secrets", nil, nil, &sec); ok {
		p.Secrets = sec.Keys
	}
	// Backups exist for beta and production.
	if kind == "beta" || kind == "production" {
		p.BackupsAvailable = true
		var bks apiBackups
		if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/"+env+"/backups", nil, nil, &bks); ok {
			for _, b := range bks.Backups {
				p.Backups = append(p.Backups, backupRow{ID: b.ID, Volume: b.Volume, CreatedAt: b.CreatedAt, Size: strconv.FormatInt(b.SizeBytes, 10)})
			}
		}
	}
	// Logs: text for the pre block only. A failure is a note, never a hard
	// page error (a stopped environment has no logs).
	q := r.URL.Query()
	svc := strings.TrimSpace(q.Get("service"))
	tail := logTailValue(q.Get("tail"))
	lq := url.Values{}
	if svc != "" {
		if !validLogService(svc) {
			p.Logs.Note = failFlash("invalid_request", "Der Dienst-Name ist kein gültiger Compose-Service.")
		} else {
			lq.Set("service", svc)
		}
	}
	lq.Set("tail", strconv.Itoa(tail))
	lq.Set("download", "1")
	p.Logs.Service, p.Logs.Tail = svc, strconv.Itoa(tail)
	p.Logs.DownloadURL = envLogsPath(host, name, env) + "?" + lq.Encode()
	if p.Logs.Note == "" {
		gq := url.Values{}
		if svc != "" {
			gq.Set("service", svc)
		}
		gq.Set("tail", strconv.Itoa(tail))
		if st, out, lerr := cx.API(http.MethodGet, "projects/"+name+"/environments/"+env+"/logs", gq, nil); lerr == nil && st < 300 {
			var lg struct {
				Logs      string `json:"logs"`
				Truncated bool   `json:"truncated"`
			}
			if jerr := json.Unmarshal(out, &lg); jerr == nil {
				p.Logs.Text = lg.Logs
				if lg.Truncated {
					p.Logs.Note = "Die Ausgabe war größer als das Limit und wurde gekürzt."
				}
			}
		} else if lerr == nil {
			e := parseAPIError(st, out)
			p.Logs.Note = failFlash(e.Code, "Logs sind nicht verfügbar (läuft die Umgebung?).")
		} else {
			p.Logs.Note = errFlash("host_unreachable", "")
		}
	}
	return p, nil
}

// fetchEnv loads one environment ({"environment": …}) or fails the page.
func fetchEnv(cx *Context, name, env string) (apiEnvResp, error) {
	var er apiEnvResp
	status, out, err := cx.API(http.MethodGet, "projects/"+name+"/environments/"+env, nil, nil)
	if err != nil {
		return er, err
	}
	if status >= 300 {
		return er, pageFail(cx, status, out)
	}
	if uerr := json.Unmarshal(out, &er); uerr != nil {
		return er, uerr
	}
	return er, nil
}

// pageEnvLogsDownload streams the environment logs as a download: it calls
// the API with download=1 and writes the body with an attachment
// Content-Disposition (the in-process dispatch exposes no response header,
// so the header is set here in the API's exact shape) and skips the render.
func pageEnvLogsDownload(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	if _, err := hostParam(cx); err != nil {
		return nil, err
	}
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	env, err := envParam(cx)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if svc := strings.TrimSpace(r.URL.Query().Get("service")); svc != "" {
		if !validLogService(svc) {
			return nil, cx.Fail(http.StatusBadRequest, "invalid_request", failFlash("invalid_request", "Der Dienst-Name ist kein gültiger Compose-Service."), "")
		}
		q.Set("service", svc)
	}
	q.Set("tail", strconv.Itoa(logTailValue(r.URL.Query().Get("tail"))))
	q.Set("download", "1")
	status, out, aerr := cx.API(http.MethodGet, "projects/"+name+"/environments/"+env+"/logs", q, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		return nil, pageFail(cx, status, out)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+"-"+env+"-logs-"+time.Now().UTC().Format("20060102-150405")+`.txt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
	return nil, ErrSkipRender
}

// --- JSON polling endpoint ---------------------------------------------------

// jsonOverviewStatus answers the polling data of the overview (the landing
// page): one flat map with a key per environment and field
// ("<project>/<env>/state"). The page's data-poll attributes address the
// values with that key, so the existing polling mechanism (app.js writes the
// named field as text) serves the overview without a second mechanism.
//
// The answer carries no secret: state, ref, SHA, drift and the last error
// of every environment of the host.
func jsonOverviewStatus(cx *Context) (any, error) {
	if _, err := hostParam(cx); err != nil {
		return nil, err
	}
	status, out, aerr := cx.API(http.MethodGet, "overview", nil, nil)
	if aerr != nil {
		return nil, aerr
	}
	if status >= 300 {
		return nil, pageFail(cx, status, out)
	}
	var ov apiOverview
	if err := json.Unmarshal(out, &ov); err != nil {
		return nil, err
	}
	fields := map[string]any{}
	for _, ap := range ov.Projects {
		for _, ae := range ap.Environments {
			key := ap.Name + "/" + ae.pathName()
			fields[key+"/state"] = ae.State
			fields[key+"/ref"] = ""
			fields[key+"/sha"] = ""
			if ae.Current != nil {
				fields[key+"/ref"] = ae.Current.Ref
				fields[key+"/sha"] = shortSHA(ae.Current.SHA)
			}
			fields[key+"/drift"] = ""
			if ae.Drift {
				fields[key+"/drift"] = "Drift"
			}
			fields[key+"/error_code"] = ""
			fields[key+"/error_message"] = ""
			if ae.LastError != nil {
				fields[key+"/error_code"] = ae.LastError.Code
				fields[key+"/error_message"] = ae.LastError.Message
			}
		}
	}
	return fields, nil
}

// jsonEnvStatus answers {state, phase, error_code, error_message,
// current: {ref, sha, state}, deployments: […]}. The page's data-poll
// attributes use it; app.js writes textContent only.
func jsonEnvStatus(cx *Context) (any, error) {
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	env, err := envParam(cx)
	if err != nil {
		return nil, err
	}
	er, ferr := fetchEnv(cx, name, env)
	if ferr != nil {
		return nil, ferr
	}
	ae := er.Environment
	phase := ""
	cur := map[string]any{"ref": "", "sha": "", "state": ""}
	if ae.Current != nil {
		phase = ae.Current.Phase
		cur["ref"], cur["sha"], cur["state"] = ae.Current.Ref, ae.Current.SHA, ae.Current.State
	}
	errCode, errMsg := "", ""
	if ae.CurrentError != nil {
		errCode, errMsg = ae.CurrentError.Code, ae.CurrentError.Message
	} else if ae.LastError != nil {
		errCode, errMsg = ae.LastError.Code, ae.LastError.Message
	}
	deps := []map[string]any{}
	var list apiDeployments
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/environments/"+env+"/deployments", nil, nil, &list); ok {
		for _, d := range list.Deployments {
			deps = append(deps, map[string]any{
				"id": d.ID, "state": d.State, "phase": d.Phase,
				"ref": d.Ref, "sha": d.SHA, "started_at": d.StartedAt,
			})
		}
	}
	return map[string]any{
		"state": ae.State, "phase": phase,
		"error_code": errCode, "error_message": errMsg,
		"current":     cur,
		"deployments": deps,
	}, nil
}
