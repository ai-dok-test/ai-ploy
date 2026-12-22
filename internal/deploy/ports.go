package deploy

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The web service is published on an ephemeral host port (the generated
// override contains "127.0.0.1::<port>"). Docker assigns a new host port on
// every container start, so after a restart (or a host reboot) the port stored
// in the database is stale and the Caddy route points to a dead port.
//
// RefreshPorts re-reads the published port of every deployed environment and
// writes it back to the database when it changed.

// portRefreshInterval returns the interval of the periodic port refresh
// from the current snapshot (default 60, minimum 10; the API rejects
// values below the minimum, a Config literal built by hand falls back).
func (m *Manager) portRefreshInterval() time.Duration {
	secs := m.Cfg().PortRefreshIntervalSec
	if secs < MinPortRefreshIntervalSec {
		secs = DefaultPortRefreshIntervalSec
	}
	return time.Duration(secs) * time.Second
}

// Loop interval bounds for the port refresh fallback (mirror of the config
// constants; a normalized configuration never needs them).
const (
	DefaultPortRefreshIntervalSec = config.DefaultPortRefreshIntervalSec
	MinPortRefreshIntervalSec     = config.MinPortRefreshIntervalSec
)

// portRefreshEligible reports whether the port of an environment is refreshed.
// Environments that are currently deployed write their port themselves.
func portRefreshEligible(state string) bool {
	switch state {
	case "ready", "failed":
		return true
	}
	return false
}

// RefreshPorts compares the stored port of every deployed environment with the
// port Docker currently publishes and updates the database when they differ.
// It returns the number of updated environments.
//
// Environments that cannot be inspected (stack not running, service gone,
// ambiguous published ports) are skipped silently. The proxy configuration is
// reloaded when at least one port changed. The function does not log, the
// caller does.
func (m *Manager) RefreshPorts() (int, error) {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, e := range envs {
		if e.WebService == "" || !portRefreshEligible(e.State) {
			continue
		}
		// The deployment pipeline holds this lock for a whole deployment and
		// writes the port itself.
		lock := m.envLock(e.Project + "/" + e.Kind + "/" + e.Branch)
		lock.Lock()
		n, err := m.refreshEnvPort(e.Project, e.Kind, e.Branch)
		lock.Unlock()
		if err != nil {
			return updated, err
		}
		updated += n
	}
	if updated > 0 {
		if err := m.ReloadProxy(); err != nil {
			return updated, err
		}
	}
	return updated, nil
}

// refreshEnvPort updates the stored port of one environment. The environment
// is read again (it may have changed while we waited for the lock). It returns
// 1 when the port was changed.
func (m *Manager) refreshEnvPort(project, kind, branch string) (int, error) {
	e, ok := m.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		return 0, nil
	}
	if e.WebService == "" || !portRefreshEligible(e.State) {
		return 0, nil
	}
	port, ok := m.publishedPort(project, kind, branch, e.WebService, e.ActiveSlot)
	if !ok {
		// Stack not running or service gone: keep the stored port.
		return 0, nil
	}
	if port == e.Port {
		return 0, nil
	}
	// Only the port column is written: the last error of the environment
	// belongs to the deployment pipeline and to the monitor.
	if _, err := m.st.SetEnvironmentPort(e.ID, port); err != nil {
		return 0, err
	}
	return 1, nil
}

// portMapping is one published port of a container.
type portMapping struct {
	containerPort int
	proto         string
	hostPort      int
}

// portMappingRE matches a line of "docker port <id>":
// "<containerPort>/<proto> -> <host>:<hostPort>".
var portMappingRE = regexp.MustCompile(`^(\d+)/(\S+)\s*->\s*(.+)$`)

// containerIDRE matches a container id. The output of "docker ps -q" is
// filtered with it, so that a warning on stderr does not become the id.
var containerIDRE = regexp.MustCompile(`^[a-f0-9]{12,}$`)

// publishedPort reads the host port of the web service from the running
// container. The container is found via its compose labels, so no checkout and
// no compose file are needed.
//
// The second return value is false when the port cannot be determined (stack
// not running, service gone, unparsable output, ambiguous mappings).
func (m *Manager) publishedPort(project, kind, branch, service, slot string) (int, bool) {
	id, ok := m.containerID(project, kind, branch, service, slot)
	if !ok {
		return 0, false
	}
	mappings, ok := m.containerPorts(id)
	if !ok {
		return 0, false
	}
	// The manifest knows the container port of the web service. It is only
	// needed to pick the right mapping when several ports are published.
	if mf, err := m.loadManifest(m.checkoutDir(project, kind, branch)); err == nil {
		for _, mp := range mappings {
			if mp.containerPort == mf.Port && mp.proto == "tcp" {
				return mp.hostPort, true
			}
		}
		for _, mp := range mappings {
			if mp.containerPort == mf.Port {
				return mp.hostPort, true
			}
		}
	}
	if len(mappings) == 1 {
		return mappings[0].hostPort, true
	}
	// Several published ports and no manifest to tell them apart.
	return 0, false
}

// containerID returns the id of the running container of a service. The
// containers carry the compose labels of the project and the service.
//
// An environment that runs in a blue-green slot is found by the labels of
// the platform (project, environment and slot): the compose project of the
// slot is not the project of the environment. A slot serves with one
// container: more than one match is ambiguous (during the drain window two
// web containers exist) and the container is not found.
//
// A stack that runs in place keeps the old behaviour: the first container of
// the service is used (the policy allows up to three replicas).
func (m *Manager) containerID(project, kind, branch, service, slot string) (string, bool) {
	args := []string{"ps", "-q"}
	if slot != "" {
		args = append(args,
			"--filter", "label=aiploy.project="+project,
			"--filter", "label=aiploy.env="+kind,
			"--filter", "label=aiploy.slot="+slot,
			"--filter", "label=com.docker.compose.service="+service)
		if slug := store.BranchSlug(branch); slug != "" {
			// The slots of the branches of a project are separate
			// containers.
			args = append(args, "--filter", "label=aiploy.branch="+slug)
		}
	} else {
		args = append(args,
			"--filter", "label=com.docker.compose.project="+BaseProjectName(project, kind, branch),
			"--filter", "label=com.docker.compose.service="+service)
	}
	out, err := runCmd(nil, "", "docker", args...)
	if err != nil {
		return "", false
	}
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		if id := strings.TrimSpace(line); containerIDRE.MatchString(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", false
	}
	if slot != "" && len(ids) != 1 {
		// More than one container of the slot: the container is ambiguous.
		return "", false
	}
	return ids[0], true
}

// containerPorts returns the published ports of a container.
func (m *Manager) containerPorts(id string) ([]portMapping, bool) {
	out, err := runCmd(nil, "", "docker", "port", id)
	if err != nil {
		return nil, false
	}
	mappings := parsePortMappings(out)
	return mappings, len(mappings) > 0
}

// parsePortMappings parses the output of "docker port <id>": one mapping per
// line, "<containerPort>/<proto> -> <host>:<hostPort>". The host port is the
// text after the last colon. Lines that do not match are ignored.
func parsePortMappings(out string) []portMapping {
	var mappings []portMapping
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		mm := portMappingRE.FindStringSubmatch(line)
		if mm == nil {
			continue
		}
		containerPort, err := strconv.Atoi(mm[1])
		if err != nil {
			continue
		}
		idx := strings.LastIndex(mm[3], ":")
		if idx < 0 {
			continue
		}
		hostPort, err := strconv.Atoi(strings.TrimSpace(mm[3][idx+1:]))
		if err != nil || hostPort <= 0 {
			continue
		}
		mappings = append(mappings, portMapping{
			containerPort: containerPort,
			proto:         mm[2],
			hostPort:      hostPort,
		})
	}
	return mappings
}
