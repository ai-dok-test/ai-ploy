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
//
// Conventions like everywhere else: s.auth(h, write), requireOperator,
// scopeOK, writeErr, s.audit. No private key and no token reach a response.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"aiploy/internal/github"
)

// registerGitHubRoutes registers the endpoints of phase C6 (GitHub App
// instead of deploy keys).
func (s *Server) registerGitHubRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /v1/github-app", s.auth(s.putGitHubApp, true))
	mux.HandleFunc("GET /v1/github-app", s.auth(s.getGitHubApp, false))
	mux.HandleFunc("DELETE /v1/github-app", s.auth(s.deleteGitHubApp, true))
	mux.HandleFunc("PUT /v1/projects/{p}/github", s.auth(s.putProjectGitHub, true))
	mux.HandleFunc("GET /v1/projects/{p}/github", s.auth(s.getProjectGitHub, false))
	mux.HandleFunc("DELETE /v1/projects/{p}/github", s.auth(s.deleteProjectGitHub, true))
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

// githubOwnerRepo extracts owner and repo from an https github.com URL;
// everything else (SSH remotes, other hosts) is not resolved.
func githubOwnerRepo(repoURL string) (owner, repo string, ok bool) {
	u, err := url.Parse(repoURL)
	if err != nil || u.Host != "github.com" {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], strings.TrimSuffix(parts[1], ".git"), true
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
