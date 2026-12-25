package dashboard

// The agent cockpit (spec 08 "Agent-Cockpit", ADR 0005): the page of a
// project that embeds the interface of the agent and shows the state of the
// project beside it.
//
// The chat itself is the interface of OpenCode — embedded, not rebuilt. The
// sidebar is rendered by the dashboard (server-side, like every other page)
// and shows what OpenCode cannot know: the state of the project, the URL,
// the running deployment, the stable tag waiting to be promoted, the
// sessions of the project and the GitHub connection.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// --- RegisterAgentPages -----------------------------------------------------

// agentAuthPath is the endpoint of the forward_auth of Caddy for the
// embedded agent interface: Caddy asks it before it proxies a request to
// the OpenCode server (spec 08 §3.1 and §7.1).
//
// The own gate of the agent-UI is gone — the interface inherits the session
// of the operator. The endpoint answers 204 when the session is valid and
// redirects to the sign-in otherwise.
const agentAuthPath = "/__aiploy/agent-auth"

// RegisterAgentPages registers the page of the agent cockpit, its polling
// endpoint and its actions. Called once from NewServer before the first
// Handler() call.
func RegisterAgentPages(s *Server) {
	s.Page("/hosts/{id}/projects/{p}/agent", "agent.html", pageAgent)
	s.JSON("/hosts/{id}/json/projects/{p}/agent", jsonAgentStatus)
	s.Action("/hosts/{id}/projects/{p}/agent/session", actionAgentSession)
	s.Action("/hosts/{id}/projects/{p}/agent/token", actionAgentToken)
	s.Action("/hosts/{id}/projects/{p}/agent/promote", actionAgentPromote)
	s.Action("/hosts/{id}/projects/{p}/agent/reconcile", actionAgentReconcile)
	s.Action("/hosts/{id}/projects/{p}/agent/github/delete", actionAgentGitHubDisconnect)
	// The forward_auth endpoint of Caddy: it is not a page and not an
	// action — it answers the question of Caddy whether the session of the
	// operator is valid.
	if s.claim("GET " + agentAuthPath) {
		s.mux.HandleFunc("GET "+agentAuthPath, s.agentAuth)
	}
}

// agentAuth answers the question of Caddy: is the session of the operator
// valid? 204 means yes, a redirect to the sign-in means no.
//
// The check is the session of the dashboard (spec 07 §2) — the interface
// inherits it, the own session scope of the old gate is gone (ADR 0005).
func (s *Server) agentAuth(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if _, err := s.accounts().Lookup(c.Value); err != nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- The page ----------------------------------------------------------------

// agentTag is one stable tag of the project.
type agentTag struct {
	Tag string
	SHA string
}

// agentSession is one session of the project (the sessions of the
// container are filtered by the directory of the project).
type agentSession struct {
	ID      string
	Title   string
	Updated string
	Link    string
}

// agentEnv is one environment of the ladder (preview or beta) in the
// sidebar of the cockpit.
type agentEnv struct {
	Kind  string
	Path  string
	URL   string
	State string
	// CanReconcile is true for preview and beta: the reconciler of the
	// host resolves their tags, the operator can trigger it.
	CanReconcile bool
}

// agentPage is the model of the cockpit page.
type agentPage struct {
	Host, Base, Path string
	// ProjectPath is the page of the project (the link in the header).
	ProjectPath string
	// PollPath is the JSON endpoint of the polling (the state of the
	// cockpit).
	PollPath string
	Project  string
	// AgentURL is the source of the embedded interface: /agent/ with the
	// session of the page.
	AgentURL   string
	Available  bool
	Reason     string
	Directory  string
	State      string
	StateClass string
	URL        string
	Deployment string
	Ref        string
	SHA        string
	Tags       []agentTag
	Sessions   []agentSession
	// Envs are the environments of the ladder (preview and beta): the
	// operator can trigger their reconciliation from here.
	Envs []agentEnv
	// the GitHub connection
	Owner, Repo, DefaultBranch string
	InstallID                  string
	AppConfigured              bool
	WriteCredential            string
	TokenState                 string
	Branches                   int
	PullRequests               int
	Truncated                  bool
	// the actions
	PromotePath string
	Reconcile   string
}

// pageAgent renders the cockpit of a project: the embedded interface beside
// the state of the project.
func pageAgent(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	host, err := hostParam(cx)
	if err != nil {
		return nil, err
	}
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	path := projectPath(host, name) + "/agent"
	p := agentPage{
		Host: host, Base: hostPath(host), Path: path,
		ProjectPath: projectPath(host, name),
		PollPath:    agentPollPath(host, name),
		Project:     name, PromotePath: path,
	}
	// The project itself (the state, the environments).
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
	p.Project = ap.Name
	p.State = ap.State
	p.StateClass = stateClass(ap.State)
	for _, ae := range ap.Environments {
		switch ae.Env {
		case "dev":
			p.URL = ae.URL
			if ae.Current != nil {
				p.Deployment = ae.Current.DeploymentID
				p.Ref = ae.Current.Ref
				p.SHA = shortSHA(ae.Current.SHA)
			}
		case "preview", "beta":
			p.Envs = append(p.Envs, agentEnv{
				Kind:  ae.Env,
				Path:  envPath(host, name, ae.pathName()),
				URL:   ae.URL,
				State: ae.State,
				// The reconciler of the host resolves the tags of preview
				// and beta; the operator can trigger it.
				CanReconcile: true,
			})
		}
	}
	// The stable tags (the one to promote is the newest).
	var rel apiReleases
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/releases", url.Values{"limit": {"20"}}, nil, &rel); ok {
		for _, r := range rel.Releases {
			p.Tags = append(p.Tags, agentTag{Tag: r.Tag, SHA: shortSHA(r.SHA)})
		}
	}
	// The agent interface (the sessions, the directory, the token state and
	// the GitHub connection).
	var ag struct {
		Agent struct {
			Available bool   `json:"available"`
			Directory string `json:"directory"`
			Sessions  []struct {
				ID      string `json:"id"`
				Title   string `json:"title"`
				Updated string `json:"updated"`
			} `json:"sessions"`
			Token struct {
				Configured bool   `json:"configured"`
				ID         string `json:"id"`
			} `json:"token"`
			Github struct {
				InstallationID  *int64 `json:"installation_id"`
				AppConfigured   bool   `json:"app_configured"`
				WriteCredential struct {
					Available bool   `json:"available"`
					ExpiresAt string `json:"expires_at"`
				} `json:"write_credential"`
			} `json:"github"`
		} `json:"agent"`
	}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/agent", nil, nil, &ag); ok {
		p.Available = ag.Agent.Available
		p.Directory = ag.Agent.Directory
		if !p.Available {
			p.Reason = "Der Agent-Container läuft nicht (oder die Schnittstelle antwortet nicht)."
		}
		for _, sess := range ag.Agent.Sessions {
			title := sess.Title
			if title == "" {
				title = sess.ID
			}
			p.Sessions = append(p.Sessions, agentSession{
				ID: sess.ID, Title: title, Updated: sess.Updated,
				Link: path + "?session=" + sess.ID,
			})
		}
		if ag.Agent.Token.Configured {
			p.TokenState = "projektspezifischer Token vorhanden (" + ag.Agent.Token.ID + ")"
		} else {
			p.TokenState = "kein projektspezifischer Token"
		}
		if ag.Agent.Github.InstallationID != nil {
			p.InstallID = formatInt(*ag.Agent.Github.InstallationID)
		}
		p.AppConfigured = ag.Agent.Github.AppConfigured
		if ag.Agent.Github.WriteCredential.Available {
			p.WriteCredential = "kurzlebig, bis " + ag.Agent.Github.WriteCredential.ExpiresAt
		} else {
			p.WriteCredential = "noch keine erzeugt"
		}
	} else {
		p.Reason = "Der Zustand der Agent-Schnittstelle ist nicht abrufbar."
	}
	// The state of the repository (the facts of the platform).
	var repo struct {
		Repository struct {
			Owner         string `json:"owner"`
			Name          string `json:"name"`
			DefaultBranch string `json:"default_branch"`
			Branches      []struct {
				Name string `json:"name"`
			} `json:"branches"`
			PullRequests []struct {
				Number int `json:"number"`
			} `json:"pull_requests"`
			Truncated bool `json:"truncated"`
		} `json:"repository"`
	}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/github/repo", nil, nil, &repo); ok {
		p.Owner = repo.Repository.Owner
		p.Repo = repo.Repository.Name
		p.DefaultBranch = repo.Repository.DefaultBranch
		p.Branches = len(repo.Repository.Branches)
		p.PullRequests = len(repo.Repository.PullRequests)
		p.Truncated = repo.Repository.Truncated
	}
	// The embedded interface: the session of the page (if the operator
	// opened a session of the project).
	session := cx.R.URL.Query().Get("session")
	if !validSessionID(session) {
		session = ""
	}
	if session != "" {
		p.AgentURL = "/agent/?session=" + url.QueryEscape(session)
	} else {
		p.AgentURL = "/agent/"
	}
	return p, nil
}

// agentPollPath is the JSON endpoint of the polling of the cockpit.
func agentPollPath(host, p string) string {
	return "/hosts/" + host + "/json/projects/" + p + "/agent"
}

// validSessionID reports whether a value looks like the id of a session of
// the OpenCode server (ses_…).
func validSessionID(id string) bool {
	if !strings.HasPrefix(id, "ses_") || len(id) > 128 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
		default:
			return false
		}
	}
	return true
}

// formatInt renders an integer without a locale.
func formatInt(v int64) string {
	return strconv.FormatInt(v, 10)
}

// --- The polling endpoint ----------------------------------------------------

// jsonAgentStatus answers the state of the cockpit as a flat map of text
// fields: the page's data-poll attributes use it; app.js writes
// textContent only.
func jsonAgentStatus(cx *Context) (any, error) {
	name, err := projectParam(cx)
	if err != nil {
		return nil, err
	}
	fields := map[string]any{
		"available":        "nein",
		"directory":        "–",
		"state":            "–",
		"deployment":       "–",
		"ref":              "–",
		"sha":              "–",
		"url":              "–",
		"tag":              "–",
		"write_credential": "–",
		"token":            "–",
		"sessions":         "0",
		"branches":         "0",
		"pull_requests":    "0",
	}
	status, out, aerr := cx.API(http.MethodGet, "projects/"+name, nil, nil)
	if aerr != nil || status >= 300 {
		return fields, nil
	}
	var pr struct {
		Project apiProject `json:"project"`
	}
	if err := json.Unmarshal(out, &pr); err != nil {
		return fields, nil
	}
	fields["state"] = pr.Project.State
	for _, ae := range pr.Project.Environments {
		if ae.Env != "dev" {
			continue
		}
		if ae.URL != "" {
			fields["url"] = ae.URL
		}
		if ae.Current != nil {
			fields["deployment"] = ae.Current.DeploymentID
			fields["ref"] = ae.Current.Ref
			fields["sha"] = shortSHA(ae.Current.SHA)
		}
	}
	var rel apiReleases
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/releases", url.Values{"limit": {"1"}}, nil, &rel); ok && len(rel.Releases) > 0 {
		fields["tag"] = rel.Releases[0].Tag
	}
	var ag struct {
		Agent struct {
			Available bool   `json:"available"`
			Directory string `json:"directory"`
			Sessions  []struct {
				ID string `json:"id"`
			} `json:"sessions"`
			Token struct {
				Configured bool   `json:"configured"`
				ID         string `json:"id"`
			} `json:"token"`
			Github struct {
				WriteCredential struct {
					Available bool   `json:"available"`
					ExpiresAt string `json:"expires_at"`
				} `json:"write_credential"`
			} `json:"github"`
		} `json:"agent"`
	}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/agent", nil, nil, &ag); ok {
		if ag.Agent.Available {
			fields["available"] = "ja"
		}
		fields["directory"] = ag.Agent.Directory
		fields["sessions"] = len(ag.Agent.Sessions)
		if ag.Agent.Token.Configured {
			fields["token"] = ag.Agent.Token.ID
		}
		if ag.Agent.Github.WriteCredential.Available {
			fields["write_credential"] = "bis " + ag.Agent.Github.WriteCredential.ExpiresAt
		}
	}
	var repo struct {
		Repository struct {
			Branches []struct {
				Name string `json:"name"`
			} `json:"branches"`
			PullRequests []struct {
				Number int `json:"number"`
			} `json:"pull_requests"`
		} `json:"repository"`
	}
	if ok, _ := cx.APIJSON(http.MethodGet, "projects/"+name+"/github/repo", nil, nil, &repo); ok {
		fields["branches"] = len(repo.Repository.Branches)
		fields["pull_requests"] = len(repo.Repository.PullRequests)
	}
	return fields, nil
}

// --- The actions -------------------------------------------------------------

// actionAgentSession starts a session in the directory of the project and
// links into it: the page of the session carries the id, the embedded
// interface opens it.
func actionAgentSession(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/agent/session", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	var s struct {
		Session struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if err := json.Unmarshal(out, &s); err != nil || s.Session.ID == "" {
		return "", cx.Fail(http.StatusBadGateway, "agent_ui_unavailable",
			failFlash("agent_ui_unavailable", "Die Agent-Schnittstelle hat keine Sitzung geliefert."), "")
	}
	cx.Flash("ok", "Sitzung "+s.Session.ID+" gestartet.")
	return projectPath(host, name) + "/agent?session=" + url.QueryEscape(s.Session.ID), nil
}

// actionAgentToken creates (or reuses) the project-scoped token of the
// agent and writes the configuration of the directory of the project into
// the container.
func actionAgentToken(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	status, out, aerr := cx.API(http.MethodPost, "projects/"+name+"/agent-token", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	var a struct {
		AgentToken struct {
			Created bool   `json:"created"`
			ID      string `json:"id"`
		} `json:"agent_token"`
		ClientCertificate string `json:"client_certificate"`
	}
	_ = json.Unmarshal(out, &a)
	msg := "Der Agent ist eingerichtet (Token " + a.AgentToken.ID + ")."
	if !a.AgentToken.Created {
		msg = "Der vorhandene Token wurde wiederverwendet (" + a.AgentToken.ID + ")."
	}
	if a.ClientCertificate == "failed" {
		msg += " Das Client-Zertifikat konnte nicht ausgestellt werden."
	}
	cx.Flash("ok", msg)
	return projectPath(host, name) + "/agent", nil
}

// actionAgentPromote rolls a stable tag out into production. The promotion
// stays a click of the operator — the agent tags, the operator promotes.
func actionAgentPromote(cx *Context) (string, error) {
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
		return "", cx.Fail(http.StatusBadRequest, "invalid_request",
			failFlash("invalid_request", "tag muss ein stabiler Tag sein (v1, v1.2, v1.2.3 …)."), "")
	}
	body := map[string]any{"tag": tag, "backup": cx.R.PostForm.Get("backup") == "on"}
	status, out, aerr := cx.API(http.MethodPost,
		"projects/"+name+"/environments/production/promote", nil, jsonBody(body))
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Promote ausgelöst (Tag "+tag+").")
	return projectPath(host, name) + "/agent", nil
}

// actionAgentReconcile triggers the reconciliation of an environment of the
// ladder (preview or beta): the reconciler of the host resolves their tags.
func actionAgentReconcile(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	env := strings.TrimSpace(cx.R.PostForm.Get("env"))
	if env != "preview" && env != "beta" {
		return "", cx.Fail(http.StatusBadRequest, "invalid_request",
			failFlash("invalid_request", "nur preview und beta lassen sich anstossen."), "")
	}
	status, out, aerr := cx.API(http.MethodPost,
		"projects/"+name+"/environments/"+env+"/reconcile", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Reconciliation von "+env+" angestossen.")
	return projectPath(host, name) + "/agent", nil
}

// actionAgentGitHubDisconnect removes the installation of the project.
func actionAgentGitHubDisconnect(cx *Context) (string, error) {
	host, err := hostParam(cx)
	if err != nil {
		return "", err
	}
	name, err := projectParam(cx)
	if err != nil {
		return "", err
	}
	status, out, aerr := cx.API(http.MethodDelete, "projects/"+name+"/github", nil, nil)
	if aerr != nil || status >= 300 {
		return "", actionFail(cx, status, out, aerr)
	}
	cx.Flash("ok", "Die GitHub-Verbindung wurde getrennt.")
	return projectPath(host, name) + "/agent", nil
}
