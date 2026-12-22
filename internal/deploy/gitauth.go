package deploy

import (
	"context"
	"encoding/base64"
	"log"
	"net"
	"net/url"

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
	// github_api_url is read from the snapshot per call (phase D): the
	// next git command uses the current setting.
	env, err := GitCredentialEnv(m.Cfg(), m.st, project, repoURL)
	if err != nil {
		log.Printf("github app credentials for %s: %v (falling back to the deploy key / anonymous HTTPS)", project, err)
		return nil
	}
	return env
}
