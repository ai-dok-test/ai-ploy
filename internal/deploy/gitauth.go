package deploy

import (
	"context"
	"encoding/base64"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/github"
	"aiploy/internal/store"
)

// GitCredentialEnv returns additional environment variables for git
// processes that read a project's repository (clone, fetch, ls-remote) —
// today the GitHub App installation token of phase C6 (lane H implements
// it in this file). The token travels only through the environment
// (GIT_CONFIG_COUNT/KEY/VALUE with an http.extraheader), never in argv, in
// a file or in a log.
//
// For a project with an installation id whose repo_url is an https URL (or
// a plain http URL on a loopback host — that is what the hermetic mock and
// the local git drill use) it returns
//
//	GIT_CONFIG_COUNT=1
//	GIT_CONFIG_KEY_0=http.<origin>/.extraheader
//	GIT_CONFIG_VALUE_0=Authorization: Basic base64("x-access-token:<token>")
//
// where <origin> is scheme and host of the repo URL, so git applies the
// header to exactly that remote and nothing else. SSH remotes and projects
// without an installation return nil, nil (deploy key path unchanged); an
// error fetching the token is returned (the pipeline then reports
// repo_unreadable as today).
func GitCredentialEnv(cfg config.Config, st *store.Store, project, repoURL string) ([]string, error) {
	origin, ok := gitCredentialOrigin(repoURL)
	if !ok {
		// SSH, scp-like, plain http on a public host, local paths: the
		// deploy key path stays responsible.
		return nil, nil
	}
	inst, ok, err := st.GitHubInstallation(project)
	if err != nil || !ok {
		return nil, nil
	}
	appID, keyPEM, ok, err := st.GitHubApp()
	if err != nil || !ok {
		return nil, nil
	}
	client, err := github.ForApp(appID, keyPEM, cfg.GitHubAPI())
	if err != nil {
		return nil, err
	}
	tok, err := client.InstallationToken(context.Background(), inst)
	if err != nil {
		return nil, err
	}
	header := "Authorization: Basic " +
		base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http." + origin + "/.extraheader",
		"GIT_CONFIG_VALUE_0=" + header,
	}, nil
}

// gitCredentialOrigin validates the repo URL for the credential path and
// returns scheme://host. Only https counts in production; plain http is
// accepted for loopback hosts only (mock server and local git drill).
func gitCredentialOrigin(repoURL string) (string, bool) {
	u, err := url.Parse(repoURL)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); !(ip != nil && ip.IsLoopback()) && host != "localhost" {
			return "", false
		}
	default:
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

// gitAuthEnv is GitCredentialEnv for the manager's configuration and store.
// An error means "no credentials" here: the caller then runs the plain
// command (deploy key or anonymous HTTPS) and git answers the failure —
// the pipeline reports repo_unreadable as before. The fallback is logged:
// a wrong or rotated App key, a missing installation or an unreachable API
// must not look exactly like a broken repository.
func (m *Manager) gitAuthEnv(project, repoURL string) []string {
	// Phase D lane H1 (spec 07 §4.8): a deployment that finds no stored
	// installation resolves it through the App first ("configure once") —
	// best effort, on any failure today's behaviour below stays.
	m.autoResolveInstallation(project, repoURL)
	// github_api_url is read from the snapshot per call (phase D): the
	// next git command uses the current setting.
	env, err := GitCredentialEnv(m.Cfg(), m.st, project, repoURL)
	if err != nil {
		log.Printf("github app credentials for %s: %v (falling back to the deploy key / anonymous HTTPS)", project, err)
		return nil
	}
	return env
}

// githubHTTPSRepo reports whether repoURL is an https://github.com/<owner>/
// <repo>(.git) URL and returns owner and repo. Everything else (SSH
// remotes, other hosts, local paths) is never resolved through the App —
// the same rule as the API side (internal/api githubOwnerRepo).
func githubHTTPSRepo(repoURL string) (owner, repo string, ok bool) {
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

// autoResolveTimeout bounds one installation resolution on the deployment
// path: a hung GitHub API must not block the pipeline for long.
const autoResolveTimeout = 15 * time.Second

// autoResolveInstallation resolves a missing installation through the App on
// the deployment path (phase D lane H1, spec 07 §4.8): when the project has
// no stored installation, the App is configured and the URL is a github.com
// https URL, the installation is resolved (15 s timeout), stored and audited
// as github_installation.auto with the token id "system" — the deployment
// acts as the system, not on behalf of a token. On any failure it stays
// silent for the caller: today's behaviour (deploy key / anonymous HTTPS
// with the existing log line) remains responsible.
func (m *Manager) autoResolveInstallation(project, repoURL string) {
	// Cheap checks first: this runs before every git command, so a project
	// that simply is not on GitHub must never touch the network or decrypt
	// the App key.
	owner, repo, ok := githubHTTPSRepo(repoURL)
	if !ok {
		return
	}
	if _, stored, _ := m.st.GitHubInstallation(project); stored {
		return
	}
	appID, keyPEM, ok, err := m.st.GitHubApp()
	if err != nil || !ok {
		return
	}
	client, err := github.ForApp(appID, keyPEM, m.Cfg().GitHubAPI())
	if err != nil {
		log.Printf("github installation auto-resolve for %s: %v (staying on the deploy key)", project, err)
		return
	}
	// A hung GitHub API must not block the deployment pipeline forever.
	ctx, cancel := context.WithTimeout(context.Background(), autoResolveTimeout)
	defer cancel()
	inst, err := client.ResolveInstallation(ctx, owner, repo)
	if err != nil {
		log.Printf("github installation auto-resolve for %s: %v (staying on the deploy key)", project, err)
		return
	}
	// A plain store write: gitEnv builds the environment before the
	// per-checkout git lock is taken (and reconcile runs without a
	// checkout), so there is no lock to reuse here; the store write is
	// atomic and a rare duplicate resolution is only an idempotent lookup.
	if err := m.st.SetGitHubInstallation(project, inst); err != nil {
		log.Printf("github installation auto-resolve for %s: storing failed: %v", project, err)
		return
	}
	m.st.Audit("system", "github_installation.auto", project, 200, "")
}
