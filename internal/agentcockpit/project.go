package agentcockpit

// The configuration of a project directory (spec 08 §2.1 and §2.2).
//
// Every project that has an agent interface gets one directory in the
// workspace volume of the container: /workspace/<project>/. The platform
// writes two files into it:
//
//   - opencode.json — the aiploy MCP server with its **own** environment
//     (AIPLOY_CONFIG points at the configuration of the project). Local MCP
//     servers run once per directory, so the differing environment is what
//     separates the projects.
//   - aiploy.json — the client configuration of the aiploy client: the
//     project-scoped token, the CA of the platform and the paths of the
//     client certificate.
//
// The platform does not clone into the directory — the agent does, with the
// credential it receives. The platform only writes the two configuration
// files and keeps the directory present.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
)

// The paths of the agent container that the platform writes into.
const (
	// GitConfigPath is the global git configuration of the container. Git
	// reads $XDG_CONFIG_HOME/git/config and falls back to
	// $HOME/.config/git/config — the directory is a volume of the
	// container, so the platform can write it.
	GitConfigPath = "/home/opencode/.config/git/config"
	// GitHelperPath is the credential helper of the agent path. It lives
	// in the data volume of the container and asks the platform for a
	// short-lived write credential when git needs one.
	GitHelperPath = "/home/opencode/.local/share/opencode/aiploy/git-credential.sh"
	// ClientBinary is the aiploy client inside the container.
	ClientBinary = "/usr/local/bin/aiploy"
)

// ProjectConfig describes the configuration of the directory of a project.
type ProjectConfig struct {
	// API is the base URL of the platform API (https://api.<domain>).
	API string
	// Token is the project-scoped token of the project.
	Token string
	// CAFile is the CA of the platform inside the container.
	CAFile string
	// EnrollURL is the enrollment endpoint of the platform.
	EnrollURL string
	// ClientCert and ClientKey are the paths of the client certificate of
	// the project inside the container. They are empty when the project
	// has no certificate (mTLS is off).
	ClientCert string
	ClientKey  string
}

// OpenCodeJSON is the opencode.json of the project directory: the aiploy
// MCP server with its own environment.
func (c ProjectConfig) OpenCodeJSON(configPath string) ([]byte, error) {
	doc := map[string]any{
		"$schema": "https://opencode.ai/config.json",
		"mcp": map[string]any{
			"servers": map[string]any{
				"aiploy": map[string]any{
					"type":    "local",
					"command": []string{ClientBinary, "mcp"},
					"environment": map[string]string{
						"AIPLOY_CONFIG": configPath,
					},
				},
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// ClientJSON is the aiploy.json of the project directory: the client
// configuration of the aiploy client. It carries the project-scoped token,
// the CA of the platform and the paths of the client certificate.
func (c ProjectConfig) ClientJSON() ([]byte, error) {
	doc := map[string]any{
		"api":        c.API,
		"token":      c.Token,
		"ca_file":    c.CAFile,
		"enroll_url": c.EnrollURL,
	}
	if c.ClientCert != "" {
		doc["client_cert"] = c.ClientCert
		doc["client_key"] = c.ClientKey
	}
	return json.MarshalIndent(doc, "", "  ")
}

// WriteProject writes the configuration of a project into the workspace of
// the container: the directory, the opencode.json and the aiploy.json.
//
// The token travels through stdin — never through argv and never through a
// log line. The files belong to uid 1000 (the agent); the configuration of
// the client carries the token and is therefore readable by the agent only.
func (m *Manager) WriteProject(ctx context.Context, project string, cfg ProjectConfig) error {
	directory := m.Directory(project)
	if err := m.MakeDir(ctx, directory); err != nil {
		return err
	}
	openCode, err := cfg.OpenCodeJSON(m.ClientConfigPath(project))
	if err != nil {
		return err
	}
	client, err := cfg.ClientJSON()
	if err != nil {
		return err
	}
	if err := m.WriteFile(ctx, m.OpenCodePath(project), openCode, "0644"); err != nil {
		return err
	}
	return m.WriteFile(ctx, m.ClientConfigPath(project), client, "0600")
}

// OpenCodePath is the path of the opencode.json of a project.
func (m *Manager) OpenCodePath(project string) string {
	return m.Directory(project) + "/opencode.json"
}

// ClientConfigPath is the path of the aiploy.json of a project.
func (m *Manager) ClientConfigPath(project string) string {
	return m.Directory(project) + "/aiploy.json"
}

// InstallGitCredential writes the credential helper of the agent path and
// the global git configuration that registers it.
//
// The helper asks the platform for a short-lived write credential when git
// needs one and answers git's credential protocol. The credential itself
// never reaches a file, an argument list or a log line: it lives in the
// memory of the git process (spec 08 §4.2).
//
// The directories are created first: the container makes them (the
// entrypoint), but the platform must not depend on that — a rebuilt
// container has the volume, not the directory.
func (m *Manager) InstallGitCredential(ctx context.Context) error {
	for _, dir := range []string{filepath.Dir(GitHelperPath), filepath.Dir(GitConfigPath)} {
		if err := m.MakeDir(ctx, dir); err != nil {
			return err
		}
	}
	if err := m.WriteFile(ctx, GitHelperPath, GitHelperScript(), "0700"); err != nil {
		return err
	}
	return m.WriteFile(ctx, GitConfigPath, GitConfig(), "0600")
}

// GitConfig is the global git configuration of the container: the
// credential helper of the agent path for the GitHub host.
func GitConfig() []byte {
	return []byte(fmt.Sprintf(`# ai-ploy: the credential helper of the agent path (spec 08 §4.2).
# It asks the platform for a short-lived, repository-scoped write credential.
# The credential never reaches a file — it lives in the memory of the git
# process.
[credential "https://github.com"]
	helper = %s
`, GitHelperPath))
}

// GitHelperScript is the credential helper of the agent path.
//
// It derives the project from the working directory of the git process
// (/workspace/<project>/…), reads the project-scoped token from the
// configuration of the project and asks the platform for a write credential.
// Only "get" is answered; "store" and "erase" do nothing (the platform is
// the only place where the credential lives).
func GitHelperScript() []byte {
	return []byte(`#!/bin/sh
# ai-ploy: credential helper of the agent path (spec 08 §4.2).
#
# It answers git's credential protocol with a short-lived, repository-scoped
# write credential of the platform. The credential is never written to a
# file and never stands in an argument list.
set -u

op="${1:-get}"
[ "$op" = "get" ] || exit 0

# Git schreibt die Felder des Aufrufs in stdin; der Helfer liest sie bis zum
# Ende (sonst bricht der Schreibvorgang mit einem Fehler ab) und wertet sie
# nicht aus — der Helfer kennt das Repository nicht, er fragt die Plattform.
cat >/dev/null 2>&1 || true

dir=$(pwd)
case "$dir" in
	/workspace/*) ;;
	*) exit 0 ;;
esac
project=$(printf '%s' "$dir" | sed 's#^/workspace/##; s#/.*##')
[ -n "$project" ] || exit 0

config="/workspace/$project/aiploy.json"
[ -r "$config" ] || exit 0

read_field() {
	sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$config" | head -1
}

token=$(read_field token)
api=$(read_field api)
ca=$(read_field ca_file)
cert=$(read_field client_cert)
key=$(read_field client_key)
[ -n "$token" ] || exit 0
[ -n "$api" ] || exit 0

set -- --silent --show-error --fail --max-time 30 \
	--request POST "$api/v1/projects/$project/github/credential" \
	--header "Authorization: Bearer $token" \
	--header "Accept: application/json"
[ -n "$ca" ] && set -- "$@" --cacert "$ca"
[ -n "$cert" ] && set -- "$@" --cert "$cert"
[ -n "$key" ] && set -- "$@" --key "$key"

cred=$(curl "$@" | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
[ -n "$cred" ] || exit 0

printf 'username=x-access-token\npassword=%s\n' "$cred"
exit 0
`)
}
