// Package agentcockpit is the platform side of the agent cockpit
// (docs/spec/08-agent-cockpit.md, ADR 0005): the OpenCode server of the
// agent container, the directory of a project with its own MCP
// configuration and the client certificate of the project.
//
// The container of ADR 0004 stays as it is — one container, no Docker
// socket, no host path, uid 1000, read-only root filesystem, published on
// the loopback only. This package adds no container and no channel: it
// talks to the OpenCode server over the loopback of the host and writes the
// two configuration files of a project into the workspace volume of the
// container with `docker exec`.
//
// Security invariants:
//
//   - The OpenCode password never leaves the host: it is read from the
//     environment file of Caddy (0600, root) and used for the loopback
//     calls only. It never reaches the browser and never reaches a log.
//   - The project token travels through stdin into the container — never
//     through argv and never through a log line.
package agentcockpit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The defaults of the cockpit. They describe the installation of
// install/install-agent-ui.sh — the container name, the workspace volume
// and the published port of the OpenCode server.
const (
	// DefaultContainer is the name of the agent container.
	DefaultContainer = "aiploy-agent-ui"
	// DefaultWorkspace is the workspace root inside the container; every
	// project gets a directory below it.
	DefaultWorkspace = "/workspace"
	// DefaultUpstream is the loopback address of the OpenCode server
	// (the published port of the container).
	DefaultUpstream = "127.0.0.1:4097"
	// DefaultBasicFile is the environment file of Caddy. It carries the
	// Basic header of the OpenCode server (AIPLOY_AGENTUI_BASIC).
	DefaultBasicFile = "/etc/aiploy/agent-ui.env"
	// BasicEnvVar is the name of the Basic header inside the environment
	// file of Caddy.
	BasicEnvVar = "AIPLOY_AGENTUI_BASIC"
	// CAPath is the CA of the platform inside the container (the secrets
	// volume, read-only).
	CAPath = "/home/opencode/.config/aiploy/ca.crt"
)

// ErrUnavailable is returned when the agent container does not run or the
// OpenCode server does not answer.
var ErrUnavailable = errors.New("the agent interface is not available")

// Runner executes a command. It is the seam for the tests: the production
// runner calls the docker CLI of the host.
type Runner func(ctx context.Context, stdin io.Reader, args ...string) (string, error)

// Session is one session of the OpenCode server (the chat of a project).
type Session struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Updated string `json:"updated"`
	Created string `json:"created"`
}

// Config describes the cockpit of the local host.
type Config struct {
	// Domain is the domain of the platform (the API is
	// https://api.<domain>).
	Domain string
	// Container is the name of the agent container.
	Container string
	// Workspace is the workspace root inside the container.
	Workspace string
	// Upstream is the loopback address of the OpenCode server.
	Upstream string
	// BasicFile is the environment file of Caddy with the Basic header.
	BasicFile string
	// Basic overrides BasicFile (the header itself). It is used by the
	// tests.
	Basic string
	// Runner overrides the docker CLI.
	Runner Runner
	// Timeout is the timeout of a call to the OpenCode server.
	Timeout time.Duration
}

// Manager owns the cockpit of the local host.
type Manager struct {
	cfg Config
	hc  *http.Client
}

// New builds a manager. The zero values of the configuration fall back to
// the defaults of the installation.
func New(cfg Config) *Manager {
	if cfg.Container == "" {
		cfg.Container = DefaultContainer
	}
	if cfg.Workspace == "" {
		cfg.Workspace = DefaultWorkspace
	}
	if cfg.Upstream == "" {
		cfg.Upstream = DefaultUpstream
	}
	if cfg.BasicFile == "" {
		cfg.BasicFile = DefaultBasicFile
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.Runner == nil {
		cfg.Runner = runDocker
	}
	return &Manager{cfg: cfg, hc: &http.Client{Timeout: cfg.Timeout}}
}

// runDocker runs a command of the host and returns its output.
func runDocker(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return string(out), fmt.Errorf("docker %s: %s", strings.Join(args, " "), strings.TrimSpace(string(exitErr.Stderr)))
		}
		return string(out), err
	}
	return string(out), nil
}

// ContainerRunning reports whether the agent container runs.
func (m *Manager) ContainerRunning(ctx context.Context) bool {
	out, err := m.cfg.Runner(ctx, nil, "inspect", "-f", "{{.State.Running}}", m.cfg.Container)
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) == "true"
}

// Directory is the directory of a project inside the container.
func (m *Manager) Directory(project string) string {
	return m.cfg.Workspace + "/" + project
}

// basicHeader returns the Basic header of the OpenCode server. It comes
// from the environment of Caddy — the same file, so there is only one
// source of truth. The value never leaves the host.
func (m *Manager) basicHeader() string {
	if m.cfg.Basic != "" {
		return m.cfg.Basic
	}
	data, err := os.ReadFile(m.cfg.BasicFile)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) != BasicEnvVar {
			continue
		}
		return strings.TrimSpace(value)
	}
	return ""
}

// call performs a request against the OpenCode server on the loopback of
// the host. The Basic header is added — the browser never sees it.
func (m *Manager) call(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	basic := m.basicHeader()
	if basic == "" {
		return nil, 0, ErrUnavailable
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reader = strings.NewReader(string(encoded))
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+m.cfg.Upstream+path, reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", basic)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.hc.Do(req)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return data, resp.StatusCode, fmt.Errorf("the agent interface answered HTTP %d", resp.StatusCode)
	}
	return data, resp.StatusCode, nil
}

// Available reports whether the agent interface can be used: the container
// runs and the OpenCode server answers.
func (m *Manager) Available(ctx context.Context) bool {
	if !m.ContainerRunning(ctx) {
		return false
	}
	_, _, err := m.call(ctx, http.MethodGet, "/api/info", nil)
	return err == nil
}

// Sessions lists the sessions of one directory of the container. The
// OpenCode server filters by the exact directory (GET /api/session?directory=…).
func (m *Manager) Sessions(ctx context.Context, directory string) ([]Session, error) {
	query := "/api/session?directory=" + urlQueryEscape(directory) + "&limit=50"
	data, _, err := m.call(ctx, http.MethodGet, query, nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Time  struct {
				Created int64 `json:"created"`
				Updated int64 `json:"updated"`
			} `json:"time"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("the answer of the agent interface does not fit the expected shape")
	}
	sessions := make([]Session, 0, len(out.Data))
	for _, s := range out.Data {
		sessions = append(sessions, Session{
			ID:      s.ID,
			Title:   s.Title,
			Created: unixMillis(s.Time.Created),
			Updated: unixMillis(s.Time.Updated),
		})
	}
	return sessions, nil
}

// unixMillis formats a Unix time in milliseconds as RFC 3339.
func unixMillis(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

// CreateSession starts a session in the directory of a project. The
// directory is bound in the body of the request — the query parameter and
// the header are ignored by the OpenCode server at the creation.
func (m *Manager) CreateSession(ctx context.Context, directory string) (Session, error) {
	body := map[string]any{"location": map[string]string{"directory": directory}}
	data, _, err := m.call(ctx, http.MethodPost, "/api/session", body)
	if err != nil {
		return Session{}, err
	}
	var out struct {
		Data struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Time  struct {
				Created int64 `json:"created"`
				Updated int64 `json:"updated"`
			} `json:"time"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Data.ID == "" {
		return Session{}, fmt.Errorf("the answer of the agent interface does not carry a session")
	}
	return Session{
		ID:      out.Data.ID,
		Title:   out.Data.Title,
		Created: unixMillis(out.Data.Time.Created),
		Updated: unixMillis(out.Data.Time.Updated),
	}, nil
}

// ReloadLocation makes the OpenCode server rebuild its locations — a
// changed configuration takes effect without a restart of the container.
func (m *Manager) ReloadLocation(ctx context.Context) error {
	_, _, err := m.call(ctx, http.MethodPost, "/api/location/reload", nil)
	return err
}

// WriteFile writes one file into the workspace of the container. The
// content travels through stdin — never through argv and never through a
// log line. The file belongs to uid 1000 (the agent).
func (m *Manager) WriteFile(ctx context.Context, path string, content []byte, mode string) error {
	if !validProjectPath(path) {
		return fmt.Errorf("the path %q is not a path of the workspace", path)
	}
	shell := "cat > " + path
	if mode != "" {
		shell += " && chmod " + mode + " " + path
	}
	_, err := m.cfg.Runner(ctx, strings.NewReader(string(content)),
		"exec", "-i", "-u", "1000:1000", m.cfg.Container, "sh", "-c", shell)
	return err
}

// MakeDir creates the directory of a project in the workspace.
func (m *Manager) MakeDir(ctx context.Context, directory string) error {
	if !validProjectPath(directory) {
		return fmt.Errorf("the path %q is not a path of the workspace", directory)
	}
	_, err := m.cfg.Runner(ctx, nil,
		"exec", "-u", "1000:1000", m.cfg.Container, "sh", "-c", "mkdir -p "+directory)
	return err
}

// Exec runs a command inside the container with the environment of the
// agent. It is used for the enrollment of the client certificate of a
// project: the private key is created in the container and never leaves it.
func (m *Manager) Exec(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	full := append([]string{"exec", "-i", "-u", "1000:1000", m.cfg.Container}, args...)
	return m.cfg.Runner(ctx, stdin, full...)
}

// EnrollClientCert enrolls a client certificate for the project inside the
// container. The private key is created there and never leaves it; the
// certificate lands next to the configuration of the project
// (<project>/aiploy.crt and <project>/aiploy.key).
//
// The enrollment token is a one-time credential: it travels through stdin
// into a file of the tmpfs of the container, is consumed by the enrollment
// and is deleted afterwards.
func (m *Manager) EnrollClientCert(ctx context.Context, project, enrollToken, label string) error {
	if !validProjectName(project) {
		return fmt.Errorf("the project name %q is not a valid name", project)
	}
	tmp := "/tmp/aiploy-enroll-" + project + ".token"
	// The token into the tmpfs of the container — never into argv.
	if _, err := m.cfg.Runner(ctx, strings.NewReader(enrollToken+"\n"),
		"exec", "-i", "-u", "1000:1000", m.cfg.Container, "sh", "-c",
		"umask 077; cat > "+tmp); err != nil {
		return err
	}
	shell := "AIPLOY_CONFIG=" + m.ClientConfigPath(project) + " " + ClientBinary +
		" mtls enroll --enroll-token-file " + tmp + " --label " + label +
		"; rc=$?; rm -f " + tmp + "; exit $rc"
	_, err := m.cfg.Runner(ctx, nil,
		"exec", "-u", "1000:1000", m.cfg.Container, "sh", "-c", shell)
	return err
}

// validProjectName reports whether a name is a valid project name (RFC
// 1123, as everywhere in the platform).
func validProjectName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-':
		default:
			return false
		}
	}
	return true
}

// writableRoots are the paths of the container that the platform may write
// into: the workspace of the projects, the data volume (the credential
// helper) and the git configuration of the container. A root itself counts
// (the directory is created with it).
var writableRoots = []string{
	DefaultWorkspace,
	"/home/opencode/.local/share/opencode",
	"/home/opencode/.config/git",
}

// validProjectPath reports whether a path lies inside one of the writable
// roots of the container and carries no character that a shell would
// interpret. The project name is RFC 1123 (the platform validates it), the
// check here is the second line of defence.
func validProjectPath(path string) bool {
	if path == "" {
		return false
	}
	allowed := false
	for _, root := range writableRoots {
		if path == root || strings.HasPrefix(path, root+"/") {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, r := range path {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == '/':
		default:
			return false
		}
	}
	return true
}

// urlQueryEscape escapes a value for a query string.
func urlQueryEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~':
			b.WriteRune(r)
		default:
			for _, c := range []byte(fmt.Sprintf("%%%02X", r)) {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}
