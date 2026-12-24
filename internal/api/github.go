package api

// The GitHub App endpoints of phase C6 (GitHub App instead of deploy keys).
//
//   - Platform-level App credentials: PUT/GET/DELETE /v1/github-app
//     (operator only). The private key is stored encrypted, never returned —
//     GET reports the app id, whether a key is set and its SHA-256
//     fingerprint.
//   - Per project: PUT/GET/DELETE /v1/projects/{p}/github. PUT carries the
//     installation id; without one it is resolved through the App JWT for
//     github.com repositories. GET is readable by a project-scoped agent for
//     its own project (installation id and whether the App is configured).
//   - POST /v1/projects/{p}/github/check ("check GitHub connection", phase
//     D lane H1): reports the stored installation and resolves a missing
//     one on demand (spec 07 §4.8).
//
// Conventions like everywhere else: s.auth(h, write), requireOperator,
// scopeOK, writeErr, s.audit. No private key and no token reach a response.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"aiploy/internal/github"
	"aiploy/internal/store"
)

// autoResolveTimeout bounds one installation resolution. A hung GitHub API
// must not stall a project create, a verify or a check indefinitely.
const autoResolveTimeout = 15 * time.Second

// registerGitHubRoutes registers the endpoints of phase C6 (GitHub App
// instead of deploy keys).
func (s *Server) registerGitHubRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /v1/github-app", s.auth(s.putGitHubApp, true))
	mux.HandleFunc("GET /v1/github-app", s.authRead("read.github_app.get", s.getGitHubApp))
	mux.HandleFunc("DELETE /v1/github-app", s.auth(s.deleteGitHubApp, true))
	mux.HandleFunc("PUT /v1/projects/{p}/github", s.auth(s.putProjectGitHub, true))
	mux.HandleFunc("GET /v1/projects/{p}/github", s.authRead("read.github_installation.get", s.getProjectGitHub))
	mux.HandleFunc("DELETE /v1/projects/{p}/github", s.auth(s.deleteProjectGitHub, true))
	// Operator only like PUT/DELETE (spec 07 §4.1): the check stores an
	// installation and reads its id (see checkProjectGitHub).
	mux.HandleFunc("POST /v1/projects/{p}/github/check", s.auth(s.checkProjectGitHub, true))
}

// githubAppIDRE validates the app id: GitHub App ids are numeric.
var githubAppIDRE = regexp.MustCompile(`^[0-9]{1,20}$`)

// githubAppJSON builds the operator view of the App credentials: the app id,
// whether a key is set and its fingerprint — never the key itself.
func (s *Server) githubAppJSON() map[string]any {
	out := map[string]any{"app_id": nil, "key_set": false}
	appID, keyPEM, ok, err := s.st.GitHubApp()
	if err != nil || !ok {
		return out
	}
	out["app_id"] = appID
	out["key_set"] = true
	if fp := github.PublicKeyFingerprint(keyPEM); fp != "" {
		out["key_fingerprint"] = fp
	}
	return out
}

// putGitHubApp stores the platform App credentials (operator only).
func (s *Server) putGitHubApp(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	var body struct {
		AppID      string `json:"app_id"`
		PrivateKey string `json:"private_key"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	appID := strings.TrimSpace(body.AppID)
	if !githubAppIDRE.MatchString(appID) {
		writeErr(w, 400, "invalid_request", "app_id must be the numeric id of the GitHub App", "", nil)
		return
	}
	key := strings.TrimSpace(body.PrivateKey)
	if _, err := github.ParsePrivateKey(key); err != nil {
		writeErr(w, 400, "invalid_request",
			"private_key is not a usable RSA private key (PEM, PKCS#1 or PKCS#8)", err.Error(), nil)
		return
	}
	if err := s.st.SetGitHubApp(appID, key); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "github_app.set", "github-app", 200)
	writeJSON(w, 200, map[string]any{"ok": true, "github_app": s.githubAppJSON()})
}

// getGitHubApp reports the App credential state (operator only).
func (s *Server) getGitHubApp(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	writeJSON(w, 200, map[string]any{"github_app": s.githubAppJSON()})
}

// deleteGitHubApp removes the platform App credentials (operator only).
func (s *Server) deleteGitHubApp(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	if err := s.st.DeleteGitHubApp(); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "github_app.delete", "github-app", 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// githubClient builds a client from the stored App credentials.
func (s *Server) githubClient() (*github.Client, error) {
	appID, keyPEM, ok, err := s.st.GitHubApp()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, github.ErrNotConfigured
	}
	// github_api_url is a runtime setting (phase D): the snapshot decides
	// per call.
	return github.ForApp(appID, keyPEM, s.Cfg().GitHubAPI())
}

// githubOwnerRepo extracts owner and repo from an https://github.com/<owner>/
// <repo>(.git) URL; everything else (SSH remotes, other hosts, local paths)
// is never resolved through the App — the automatic resolution of phase D
// (spec 07 §4.8) only applies to github.com https URLs.
func githubOwnerRepo(repoURL string) (owner, repo string, ok bool) {
	u, err := url.Parse(repoURL)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
}

// autoResolveInstallation returns the stored installation of the project or
// resolves a missing one through the App ("configure once", phase D lane H1,
// spec 07 §4.8). It is a no-op — (0, false) — when the project already has
// a stored installation, when the App is not configured or when the
// repo_url is not a github.com https URL. A newly resolved installation is
// stored and audited as github_installation.auto; a failure audits nothing,
// is only logged (with the project name, never key material) and is not
// fatal: the project stays on the deploy-key path.
func (s *Server) autoResolveInstallation(r *http.Request, tok store.Token, project string) (int64, bool) {
	if inst, ok, _ := s.st.GitHubInstallation(project); ok {
		return inst, false
	}
	p, exists := s.st.ProjectByName(project)
	if !exists {
		return 0, false
	}
	owner, repo, ok := githubOwnerRepo(p.RepoURL)
	if !ok {
		return 0, false
	}
	if cfgd, err := s.st.GitHubAppConfigured(); err != nil || !cfgd {
		return 0, false
	}
	client, err := s.githubClient()
	if err != nil {
		log.Printf("github installation auto-resolve for %s: %v", project, err)
		return 0, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), autoResolveTimeout)
	defer cancel()
	inst, err := client.ResolveInstallation(ctx, owner, repo)
	if err != nil {
		log.Printf("github installation auto-resolve for %s: %v (staying on the deploy key)", project, err)
		return 0, false
	}
	if err := s.st.SetGitHubInstallation(project, inst); err != nil {
		log.Printf("github installation auto-resolve for %s: storing failed: %v", project, err)
		return 0, false
	}
	s.audit(r, tok, "github_installation.auto", project, 200)
	return inst, true
}

// putProjectGitHub stores or resolves the installation of a project
// (operator only).
func (s *Server) putProjectGitHub(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	name := r.PathValue("p")
	if _, exists := s.st.ProjectByName(name); !exists {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	var body struct {
		InstallationID *int64 `json:"installation_id"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "installation_id must be a positive integer", "", nil)
		return
	}
	var inst int64
	if body.InstallationID != nil {
		inst = *body.InstallationID
		if inst <= 0 {
			writeErr(w, 400, "invalid_request", "installation_id must be a positive integer", "", nil)
			return
		}
	} else {
		// Resolve through the App JWT — only for github.com repositories.
		p, exists := s.st.ProjectByName(name)
		if !exists {
			writeErr(w, 404, "not_found", "Project not found", "", nil)
			return
		}
		owner, repo, ok := githubOwnerRepo(p.RepoURL)
		if !ok {
			writeErr(w, 400, "invalid_request",
				"installation_id is required: the repository URL is not a github.com https URL",
				"find the installation id under https://github.com/settings/installations", nil)
			return
		}
		client, err := s.githubClient()
		if err != nil {
			if errors.Is(err, github.ErrNotConfigured) {
				writeErr(w, 409, "github_app_missing", "No GitHub App is configured (PUT /v1/github-app first)", "", nil)
				return
			}
			writeErr(w, 400, "invalid_request", "The stored private key is not usable", "", nil)
			return
		}
		resolved, rerr := client.ResolveInstallation(context.Background(), owner, repo)
		if rerr != nil {
			writeErr(w, 502, "github_unavailable", "Resolving the installation failed", rerr.Error(), nil)
			return
		}
		inst = resolved
	}
	if err := s.st.SetGitHubInstallation(name, inst); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "github_installation.set", name, 200)
	// The installation can exist without an App credential set (set later):
	// report the real state, not a hardcoded true.
	appCfg, aerr := s.st.GitHubAppConfigured()
	if aerr != nil {
		writeErr(w, 500, "internal", aerr.Error(), "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "installation_id": inst, "app_configured": appCfg})
}

// getProjectGitHub reports the GitHub connection of a project: the
// installation id (or null) and whether the App is configured. A
// project-scoped agent may read its own project only (scopeOK answers 404
// for everything else).
func (s *Server) getProjectGitHub(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	if _, exists := s.st.ProjectByName(name); !exists {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	appCfg, err := s.st.GitHubAppConfigured()
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	out := map[string]any{"installation_id": nil, "app_configured": appCfg}
	if inst, ok, _ := s.st.GitHubInstallation(name); ok {
		out["installation_id"] = inst
	}
	writeJSON(w, 200, out)
}

// deleteProjectGitHub removes the installation of a project (operator only).
func (s *Server) deleteProjectGitHub(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	name := r.PathValue("p")
	if _, exists := s.st.ProjectByName(name); !exists {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	if err := s.st.DeleteGitHubInstallation(name); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "github_installation.delete", name, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// checkProjectGitHub is the "check GitHub connection" action of the project
// page (phase D lane H1, spec 07 §4.8): it reports the stored installation
// or resolves a missing one on demand. The answer never contains credentials;
// a failed resolution is reported in "error" and is not fatal.
//
// Operator only (spec 07 §4.1: new endpoints are operator only unless
// stated otherwise): the check resolves and STORES an installation and
// exposes its id — exactly what PUT/DELETE of the same resource demand the
// operator for. An agent would be able to write the installation mapping
// (and read its id) with a project-scoped token.
func (s *Server) checkProjectGitHub(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	name := r.PathValue("p")
	if !scopeOK(w, r, name) {
		return
	}
	p, ok := s.st.ProjectByName(name)
	if !ok {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return
	}
	appCfg, err := s.st.GitHubAppConfigured()
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	_, _, isGH := githubOwnerRepo(p.RepoURL)
	out := map[string]any{
		"installed": false, "installation_id": nil,
		"repo_url_is_github": isGH, "app_configured": appCfg, "error": "",
	}
	if inst, stored, _ := s.st.GitHubInstallation(name); stored {
		out["installed"] = true
		out["installation_id"] = inst
		writeJSON(w, 200, out)
		return
	}
	// Nothing stored: resolve on demand. The helper audits only when it
	// newly resolved; here it additionally fills "error" — the journal
	// carries the reason (never key material).
	inst, resolved := s.autoResolveInstallation(r, tok, name)
	if resolved {
		out["installed"] = true
		out["installation_id"] = inst
	} else if appCfg && isGH {
		out["error"] = "resolving the installation failed (is the App installed on the repository? see the journal)"
	}
	writeJSON(w, 200, out)
}
