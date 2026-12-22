package deploy

// Private registry credentials and build secrets per project (phase C7).
//
// During a deployment the credential material lives in transient files under
// the work directory of the environment:
//
//   - docker-config/ (0700): the DOCKER_CONFIG of every build and up
//     command. `docker login <host> --username <user> --password-stdin`
//     writes Docker's own config.json there; the password travels over
//     stdin — never in argv, never in a file aiployd writes itself.
//   - build-secrets/ (0700): one 0600 file per build secret. The generated
//     overrides carry a top-level `secrets:` block that maps the names onto
//     the files, so the compose file of the agent can reference them with
//     `build.secrets` (short form and long form). The values never reach
//     the env file, the resolved configuration, a log or the API.
//
// Everything is removed when the deployment ends — on success, on failure
// and on the abort paths (defer in RunDeployment). Without stored
// credentials nothing changes: no directories, no login, no DOCKER_CONFIG,
// no override block.
//
// The policy step (`docker compose config` before the override) would reject
// a compose file that references build secrets ("refers to undefined build
// secret", compose consistency check). It therefore carries a stub override
// that declares exactly the referenced names as `external: true` — names
// only, no paths, no values. The real override (with the file paths) exists
// from the build step on; the files it points to exist only during the
// deployment.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"aiploy/internal/store"
)

// Error codes of the credential gates of the pipeline (before the build).
const (
	// registryLoginFailedCode: docker login failed for a stored host.
	registryLoginFailedCode = "registry_login_failed"
	// buildSecretMissingCode: the compose file references a build secret
	// that the operator never stored for this project.
	buildSecretMissingCode = "build_secret_missing"
)

// loginRunner runs one command with a stdin reader: the docker login of the
// registry credentials. It is the only pipeline command that carries input on
// stdin (runCmdCtx has no stdin seam), so it owns its own seam — and the
// tests record it like every other command.
var loginRunner = func(ctx context.Context, env []string, dir, name string, args []string, stdin io.Reader) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = env
	}
	if dir != "" {
		cmd.Dir = dir
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// deployCredentials is the transient credential material of one deployment.
// The passwords live in memory only, for the duration of the deployment. A
// nil *deployCredentials means "nothing stored": every method is a no-op and
// dockerEnv inherits the process environment, exactly like before C7.
type deployCredentials struct {
	project string
	kind    string
	branch  string

	dockerConfigDir string
	secretDir       string
	secretPaths     map[string]string // secret name -> file path
	auths           []store.RegistryAuth
}

// prepareCredentials loads the stored credentials of a project and sets the
// transient files up. refs are the build secret references of the agent's
// compose file; the returned missing list names every reference the operator
// never stored (the deployment fails with build_secret_missing before the
// build). Only the referenced secrets are written as files — a stored secret
// the compose file does not reference gets no file and no entry in the
// override (final gate). The credentials return value is nil when the
// project stores neither referenced build secrets nor registry credentials
// and nothing is missing — then the deployment behaves exactly as before C7.
// On error the partial directories are removed again.
func (m *Manager) prepareCredentials(project *store.Project, env *store.Environment, refs []string) (*deployCredentials, []string, error) {
	secrets, err := m.st.BuildSecrets(project.Name)
	if err != nil {
		return nil, nil, err
	}
	auths, err := m.st.RegistryCredentials(project.Name)
	if err != nil {
		return nil, nil, err
	}
	refSet := make(map[string]bool, len(refs))
	for _, ref := range refs {
		refSet[ref] = true
	}
	var missing []string
	for _, ref := range refs {
		if _, ok := secrets[ref]; !ok {
			missing = append(missing, ref)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return nil, missing, nil
	}
	referencedStored := false
	for _, ref := range refs {
		if _, ok := secrets[ref]; ok {
			referencedStored = true
			break
		}
	}
	if !referencedStored && len(auths) == 0 {
		return nil, nil, nil
	}
	c := &deployCredentials{
		project:     project.Name,
		kind:        env.Kind,
		branch:      env.Branch,
		secretPaths: map[string]string{},
		auths:       auths,
	}
	workDir := EnvWorkDir(m.cfg, project.Name, env.Kind, env.Branch)
	c.dockerConfigDir = filepath.Join(workDir, "docker-config")
	c.secretDir = filepath.Join(workDir, "build-secrets")
	if err := os.MkdirAll(c.dockerConfigDir, 0o700); err != nil {
		c.cleanup()
		return nil, nil, err
	}
	if referencedStored {
		if err := os.MkdirAll(c.secretDir, 0o700); err != nil {
			c.cleanup()
			return nil, nil, err
		}
	}
	for name, value := range secrets {
		if !refSet[name] {
			continue
		}
		path := filepath.Join(c.secretDir, name)
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			c.cleanup()
			return nil, nil, err
		}
		c.secretPaths[name] = path
	}
	return c, nil, nil
}

// login logs in to every stored registry host with the transient
// DOCKER_CONFIG (docker login writes its credential state into config.json
// there). The password travels over stdin. The returned string is the
// filtered output of the failed login (every stored value replaced), so it
// can safely be attached to an error detail; docker does not echo the
// password, aiployd does not rely on it.
func (c *deployCredentials) login(ctx context.Context) (string, error) {
	if c == nil || len(c.auths) == 0 {
		return "", nil
	}
	env := c.dockerEnv()
	passwords := make([]string, 0, len(c.auths))
	for _, auth := range c.auths {
		passwords = append(passwords, auth.Password)
	}
	for _, auth := range c.auths {
		out, err := loginRunner(ctx, env, "", "docker",
			[]string{"login", auth.Host, "--username", auth.Username, "--password-stdin"},
			strings.NewReader(auth.Password+"\n"))
		out = strings.TrimSpace(filterSecrets(out, passwords))
		if err != nil {
			if out != "" {
				out = fmt.Sprintf("docker login %s: %v\n%s", auth.Host, err, out)
			} else {
				out = fmt.Sprintf("docker login %s: %v", auth.Host, err)
			}
			return out, err
		}
	}
	return "", nil
}

// dockerEnv is the environment of the build and up commands: the full
// environment plus DOCKER_CONFIG. nil inherits the environment of the
// process — the case without credentials (and the reason a nil receiver is
// allowed everywhere).
func (c *deployCredentials) dockerEnv() []string {
	if c == nil {
		return nil
	}
	env := append([]string{}, os.Environ()...)
	return append(env, "DOCKER_CONFIG="+c.dockerConfigDir)
}

// secretFiles returns the build secret files for the override renderers
// (name -> path). nil without credentials: no secrets block is rendered.
func (c *deployCredentials) secretFiles() map[string]string {
	if c == nil {
		return nil
	}
	return c.secretPaths
}

// cleanup removes the transient credential material. It is nil-safe and
// idempotent; RunDeployment defers it, so every exit path (success, failure,
// cancel, supersede) removes the directories.
func (c *deployCredentials) cleanup() {
	if c == nil {
		return
	}
	_ = os.RemoveAll(c.dockerConfigDir)
	_ = os.RemoveAll(c.secretDir)
	c.secretPaths = nil
}

// filterSecrets removes known secret values from a command output before it
// is attached to an error. Defense in depth: docker does not echo the
// password, aiployd does not rely on it.
func filterSecrets(out string, values []string) string {
	for _, v := range values {
		if v != "" {
			out = strings.ReplaceAll(out, v, "***")
		}
	}
	return out
}

// composeBuildSecretReferences reads the build.secrets references of the
// agent's compose file: the short form (a plain name) and the long form
// (source/target plus uid/gid/mode). The file is parsed as plain YAML —
// interpolation is left to compose, a reference that only resolves at load
// time counts as a name of its own and fails closed. The scan runs before
// the config step: compose itself rejects a reference without a definition,
// and the missing check must name the secret.
func composeBuildSecretReferences(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Plain YAML into a generic tree: the compose file may shape build as a
	// string ("build: .") or as a mapping — anything the scan cannot
	// interpret simply yields no references.
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	services, _ := doc["services"].(map[string]any)
	seen := map[string]bool{}
	var names []string
	for _, svcAny := range services {
		svc, ok := svcAny.(map[string]any)
		if !ok {
			continue
		}
		build, ok := svc["build"].(map[string]any)
		if !ok {
			continue
		}
		list, ok := build["secrets"].([]any)
		if !ok {
			continue
		}
		for _, entry := range list {
			name := ""
			switch v := entry.(type) {
			case string:
				name = v
			case map[string]any:
				for _, key := range []string{"source", "target", "secret"} {
					if s, ok := v[key].(string); ok && s != "" {
						name = s
						break
					}
				}
			}
			if name != "" && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

// writeExternalSecretsStub writes the stub override of the policy step: the
// referenced build secret names declared as external — no paths, no values.
// It is removed right after the config step ran (defer in the pipeline).
func (m *Manager) writeExternalSecretsStub(project *store.Project, env *store.Environment, refs []string) (string, error) {
	dir := EnvWorkDir(m.cfg, project.Name, env.Kind, env.Branch)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("secrets:\n")
	for _, ref := range refs { // sorted by composeBuildSecretReferences
		b.WriteString("  " + ref + ":\n    external: true\n")
	}
	path := filepath.Join(dir, "secrets.external.generated.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o640); err != nil {
		return "", err
	}
	return path, nil
}

// writeSecretsBlock renders the top-level secrets block of a generated
// override: every build secret the map carries as a file source (phase C7).
// The pipeline writes files only for the secrets the compose file actually
// references, so only those names appear here. The compose file references
// them with build.secrets — the short form and the long form ({source,
// target, uid, gid, mode}) both resolve against this block, Compose mounts
// the file contents during the build. The values live only in the 0600
// files the paths point to. An empty map renders no block at all.
func writeSecretsBlock(b *strings.Builder, secretFiles map[string]string) {
	if len(secretFiles) == 0 {
		return
	}
	names := make([]string, 0, len(secretFiles))
	for name := range secretFiles {
		names = append(names, name)
	}
	sort.Strings(names)
	b.WriteString("secrets:\n")
	for _, name := range names {
		b.WriteString("  " + name + ":\n")
		b.WriteString("    file: " + strconv.Quote(secretFiles[name]) + "\n")
	}
}
