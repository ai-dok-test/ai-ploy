package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The blue-green deployment rolls out a new version of the web service
// without an interruption: the new version starts in the slot that does not
// serve the traffic, it is checked, the route is switched and the old slot
// goes away.
//
// Only the web service (the "service" of aiploy.yaml) runs in a slot. The
// other services stay in the base stack and are not recreated when nothing
// about them changed — an image based database keeps running. A service with
// a "build:" section is recreated with every deployment; that is the
// accepted exception of the plan.

const (
	// slotA and slotB are the two slots of an environment.
	slotA = "a"
	slotB = "b"
)

// bgConfig is the part of the resolved compose configuration that the
// blue-green decision needs.
type bgConfig struct {
	Services map[string]map[string]any `json:"services"`
	Networks map[string]map[string]any `json:"networks"`
	Volumes  map[string]map[string]any `json:"volumes"`
}

// bgContext is the state of a blue-green attempt. It travels with the
// deployment: the abort path and the failure path need to know whether the
// new slot was started and whether the route was already switched.
type bgContext struct {
	// enabled reports whether the deployment runs blue-green.
	enabled bool
	// reason explains why it does not (empty when it does).
	reason string
	// slot is the slot the new version starts in.
	slot string
	// oldSlot is the slot that served the traffic before. The empty string
	// means that the environment ran in place (the base stack).
	oldSlot string
	// ownNetwork reports whether the slot has its own network. That is the
	// case when the web service is the only service of the stack: the base
	// stack is never started and has no network.
	ownNetwork bool
	// started reports whether the container of the new slot was started.
	started bool
	// switched reports whether the route points to the new slot.
	switched bool
	// keepSlot reports whether the new slot survives a failure of the
	// deployment (the case of a failed switch: both slots keep running).
	keepSlot bool
}

// blueGreenEnabled reports whether the blue-green deployment is enabled.
// The kill switch AIPLOY_BLUE_GREEN=false turns it off; the deployment then
// replaces the containers in place, like before.
func blueGreenEnabled() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("AIPLOY_BLUE_GREEN")), "false")
}

// blueGreenEligible reports whether the web service of the environment can
// run in a blue-green slot. The second return value is the reason (empty
// when the deployment may run blue-green).
//
// The checks are made against the resolved compose configuration: the
// resolved result is the truth about volumes, networks and dependencies.
func blueGreenEligible(cfg bgConfig, webService, baseProject string) (bool, string) {
	svc, ok := cfg.Services[webService]
	if !ok {
		return false, "the web service does not exist"
	}
	// The web service must not own data: the slot and the old slot would
	// write to different volumes.
	if serviceHasVolumes(svc) {
		return false, "the web service mounts volumes"
	}
	// The slot joins the default network of the base stack. A service on a
	// custom network would not reach the other services.
	if names, ok := svc["networks"].(map[string]any); ok {
		for name := range names {
			if name != "default" {
				return false, "the web service uses the network " + name
			}
		}
	}
	// More than one replica of the web service would need more than one
	// port: the platform publishes exactly one.
	if dep, ok := svc["deploy"].(map[string]any); ok {
		if replicas, ok := deployReplicas(dep); ok && replicas > 1 {
			return false, "the web service has more than one replica"
		}
	}
	// A service that depends on the web service would be started with the
	// old web service in the base stack.
	for name, other := range cfg.Services {
		if name == webService {
			continue
		}
		if serviceDependsOn(other, webService) {
			return false, "the service " + name + " depends on the web service"
		}
	}
	// The slot joins the default network of the base stack as an external
	// network. A network with a name of its own is not the default network
	// of the base stack: the slot would attach to a network that does not
	// exist. A configuration without a networks section — and a default
	// network without a name — uses the implicit default network of the
	// base project, which is exactly the network the slot attaches to.
	if net, ok := cfg.Networks["default"]; ok {
		if name, _ := net["name"].(string); name != "" && name != baseProject+"_default" {
			return false, "the default network has the name " + name
		}
	}
	// The service names are passed as arguments to compose: a name that
	// starts with a dash would be read as an option.
	for name := range cfg.Services {
		if strings.HasPrefix(name, "-") {
			return false, "the service name " + name + " starts with a dash"
		}
	}
	return true, ""
}

// serviceHasVolumes reports whether the service mounts volumes. The resolved
// configuration uses the long syntax: every entry has a "type".
func serviceHasVolumes(svc map[string]any) bool {
	v, ok := svc["volumes"]
	if !ok || v == nil {
		return false
	}
	list, ok := v.([]any)
	if !ok {
		return true
	}
	return len(list) > 0
}

// deployReplicas returns the number of replicas of a service.
func deployReplicas(dep map[string]any) (int, bool) {
	switch v := dep["replicas"].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	case int64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// serviceDependsOn reports whether the service depends on the given service.
func serviceDependsOn(svc map[string]any, target string) bool {
	switch v := svc["depends_on"].(type) {
	case []any:
		for _, entry := range v {
			if name, ok := entry.(string); ok && name == target {
				return true
			}
		}
	case map[string]any:
		if _, ok := v[target]; ok {
			return true
		}
	}
	return false
}

// nonWebServices returns the names of the services that are not the web
// service. The order is stable.
func nonWebServices(services map[string]map[string]any, webService string) []string {
	var out []string
	for _, name := range sortedServiceNames(services) {
		if name == webService {
			continue
		}
		out = append(out, name)
	}
	return out
}

// renderSlotOverride renders the override file of a blue-green slot.
//
// The file contains the web service only: the other services stay in the
// base stack. The slot joins the default network of the base stack as an
// external network (the base stack is not started at all when the web
// service is the only service: then the slot has its own network).
// actualResourceName returns the name a top-level network or volume of the
// base stack really has: its explicit name, or the implicit name of the
// base project.
func actualResourceName(base, key string, def map[string]any) string {
	if def != nil {
		if name, _ := def["name"].(string); name != "" {
			return name
		}
	}
	return base + "_" + key
}

// externalResourceDefs renders the top-level networks or volumes of the
// base stack as external references of the slot project, in stable order.
//
// The definitions must stay in the override of the slot: Compose validates
// the whole model when the slot loads it, and a service of the base stack
// that refers to a volume or network whose definition was stripped behind
// ("!override {}") makes the slot project invalid ("service ... refers to
// undefined volume ...") although the slot never starts that service.
// External references never create or remove the resource, so the slot
// cannot claim (or delete) the volume of a database. The name must be the
// actual name of the base stack: an external resource without a name would
// be resolved with the project name of the slot.
func externalResourceDefs(base string, defs map[string]map[string]any) string {
	keys := make([]string, 0, len(defs))
	for key := range defs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+": {name: "+actualResourceName(base, key, defs[key])+", external: true}")
	}
	return strings.Join(parts, ", ")
}

// renderSlotOverride renders the override file of a blue-green slot.
//
// The file contains the web service only: the other services stay in the
// base stack. The slot joins the default network of the base stack as an
// external network (the base stack is not started at all when the web
// service is the only service: then the slot has its own network).
//
// The options carry the build secrets of the project (phase C7): when the
// web service builds in the slot, its build.secrets references resolve
// against the same top-level secrets block as in the base override.
// Existing callers may omit them.
func (m *Manager) renderSlotOverride(project *store.Project, env *store.Environment, mf Manifest, webSvc map[string]any, sha, slot string, imageRefs map[string]string, dnsAddr string, networks, volumes map[string]map[string]any, otherServices bool, opts ...overrideOptions) string {
	var o overrideOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	base := BaseProjectName(project.Name, env.Kind, env.Branch)
	projName := SlotProjectName(project.Name, env.Kind, env.Branch, slot)
	short := shortSHA(sha)
	var b strings.Builder
	b.WriteString("name: " + projName + "\n")
	writeSecretsBlock(&b, o.secretFiles)
	b.WriteString("services:\n")
	b.WriteString("  " + mf.Service + ":\n")
	if img := serviceImage(base, mf.Service, webSvc, short, imageRefs); img != "" {
		b.WriteString("    image: " + img + "\n")
		if o.pinImages {
			b.WriteString("    pull_policy: never\n")
		}
	}
	b.WriteString(fmt.Sprintf("    ports: !override [\"127.0.0.1::%d\"]\n", mf.Port))
	b.WriteString("    labels:\n")
	b.WriteString("      aiploy.project: " + project.Name + "\n")
	b.WriteString("      aiploy.env: " + env.Kind + "\n")
	b.WriteString("      aiploy.slot: " + slot + "\n")
	if slug := env.Slug(); slug != "" {
		b.WriteString("      aiploy.branch: " + slug + "\n")
	}
	b.WriteString("      aiploy.deployment: " + short + "\n")
	writeServiceCommon(&b, webSvc, dnsAddr)
	b.WriteString("    environment:\n")
	b.WriteString("      AIPLOY_PROJECT: " + project.Name + "\n")
	b.WriteString("      AIPLOY_ENV: " + env.Kind + "\n")
	b.WriteString("      AIPLOY_URL: " + env.URL(m.cfg.Domain) + "\n")
	b.WriteString("      AIPLOY_COMMIT: " + sha + "\n")
	if otherServices {
		// The default network of the base stack: the slot reaches the other
		// services of the stack. The other networks of the stack follow as
		// external references, so that the model of the slot stays valid.
		defs := externalResourceDefs(base, networks)
		if defs == "" {
			defs = "default: {name: " + base + "_default, external: true}"
		}
		b.WriteString("networks: !override {" + defs + "}\n")
	} else {
		// The base stack is never started: the slot has its own network.
		b.WriteString("networks: !override {default: {name: " + projName + "_default}}\n")
	}
	// The slot never claims the volumes of the stack. Their definitions stay
	// as external references (see externalResourceDefs).
	if defs := externalResourceDefs(base, volumes); defs != "" {
		b.WriteString("volumes: !override {" + defs + "}\n")
	} else {
		b.WriteString("volumes: !override {}\n")
	}
	return b.String()
}

// containersByLabel returns the ids of the running containers that carry the
// given labels.
func (m *Manager) containersByLabel(labels ...string) []string {
	args := []string{"ps", "-q"}
	for _, l := range labels {
		args = append(args, "--filter", "label="+l)
	}
	out, err := runCmd(nil, "", "docker", args...)
	if err != nil {
		return nil
	}
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		if id := strings.TrimSpace(line); containerIDRE.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// removeSlotContainers removes the containers of a blue-green slot.
func (m *Manager) removeSlotContainers(project, kind, branch, slot string) {
	labels := []string{"aiploy.project=" + project, "aiploy.env=" + kind, "aiploy.slot=" + slot}
	if slug := store.BranchSlug(branch); slug != "" {
		labels = append(labels, "aiploy.branch="+slug)
	}
	ids := m.containersByLabel(labels...)
	if len(ids) == 0 {
		return
	}
	_, _ = runCmd(nil, "", "docker", append([]string{"rm", "-f"}, ids...)...)
}

// removeSlotNetwork removes the own network of a slot. It is best effort:
// the network may still be in use.
func (m *Manager) removeSlotNetwork(project, kind, branch, slot string) {
	_, _ = runCmd(nil, "", "docker", "network", "rm", SlotProjectName(project, kind, branch, slot)+"_default")
}

// removeBaseWebContainer removes the web container of the base stack. It is
// the container of the first blue-green deployment of an environment that
// ran in place before.
func (m *Manager) removeBaseWebContainer(project, kind, branch, service string) {
	ids := m.containersByLabel("com.docker.compose.project="+BaseProjectName(project, kind, branch),
		"com.docker.compose.service="+service)
	if len(ids) == 0 {
		return
	}
	_, _ = runCmd(nil, "", "docker", append([]string{"rm", "-f"}, ids...)...)
}

// bgDrainSeconds returns the time the old slot serves the requests that were
// proxied to it before the switch. AIPLOY_BG_DRAIN_SEC overrides it, 0 turns
// the drain off.
func bgDrainSeconds() int {
	secs := 3
	if v := strings.TrimSpace(os.Getenv("AIPLOY_BG_DRAIN_SEC")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			secs = n
		}
	}
	return secs
}

// verifyRoute checks that the environment is reachable through the proxy.
// The check runs after the switch: a route that points to a port that does
// not answer is a failed deployment.
//
// It is a package-level variable so that the tests can replace it.
var verifyRoute = defaultVerifyRoute

// The route verification of a switch is retried: right after the reload of
// the proxy the new configuration (and, for a host that is served for the
// first time, its certificate) is still being set up by Caddy, and a single
// request in that window fails inside the TLS handshake although the route
// is correct. The attempts and the delay are variables so that the tests
// can shrink them.
var (
	verifyRouteAttempts = 25
	verifyRouteDelay    = 200 * time.Millisecond
)

// verifyRouteWithRetry probes the route until it answers or the attempts
// are exhausted. The last error is returned.
func verifyRouteWithRetry(cfg config.Config, host, path string) error {
	attempts := verifyRouteAttempts
	if attempts < 1 {
		attempts = 1
	}
	var err error
	for i := 0; i < attempts; i++ {
		if err = verifyRoute(cfg, host, path); err == nil {
			return nil
		}
		if i+1 < attempts && verifyRouteDelay > 0 {
			time.Sleep(verifyRouteDelay)
		}
	}
	return err
}

// verifyDialAddr is the address of the proxy on this host. The verification
// dials it directly instead of resolving the host name: the resolver of the
// host does not have to know the local zone (it may point at a public
// resolver, which resolves the name to something else entirely, or not at
// all). The TLS ServerName stays the host name of the URL.
var verifyDialAddr = "127.0.0.1:443"

func verifyDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", verifyDialAddr)
}

// defaultVerifyRoute sends a request to the environment URL with a client
// that trusts the certificate of the platform. A status below 400 counts as
// reachable.
func defaultVerifyRoute(cfg config.Config, host, path string) error {
	tlsCfg := &tls.Config{}
	if cfg.TLSMode != "acme" {
		pool, err := caCertPool(cfg.CADir)
		if err != nil {
			// The client falls back to the system roots: the request against
			// the internal authority fails with a confusing TLS error.
			log.Printf("blue-green: the root certificate %s could not be used: %v (the system roots are used)",
				filepath.Join(cfg.CADir, "root.crt"), err)
		} else {
			tlsCfg.RootCAs = pool
		}
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext:     verifyDial,
		},
	}
	url := "https://" + host + path
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("the route %s is not reachable: %w", url, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("the route %s answered with HTTP %d", url, resp.StatusCode)
	}
	return nil
}

// caCertPool returns the certificate pool of the platform: the root
// certificate of the local authority.
func caCertPool(caDir string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(filepath.Join(caDir, "root.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("the CA file %s is not a certificate", filepath.Join(caDir, "root.crt"))
	}
	return pool, nil
}

// switchRoute points the route of the environment to the new slot: the port
// and the slot are written, the proxy is reloaded and the new route is
// verified.
//
// It returns the duration of the reload and the duration of the whole
// switch. An error means that the route was switched back.
func (m *Manager) switchRoute(project, kind, branch string, portNum int, slot string, host, path string) (time.Duration, time.Duration, error) {
	// The verification branches on the guarded tls_mode (phase D): the
	// snapshot is read once at the start of the switch and handed to the
	// reload — but the reload renders from the CURRENT confirmed
	// snapshot plus the pending overlay (settings decides; a reachability
	// switch confirmed in between must not be undone by this reload), and
	// it RETURNS the configuration it rendered. The route verification
	// judges exactly that returned snapshot, so render and verification
	// cannot judge different TLS modes even when a switch was confirmed
	// while this deployment ran.
	cfg := m.Cfg()
	start := time.Now()
	env, ok := m.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		return 0, 0, fmt.Errorf("environment not found")
	}
	if _, err := m.st.SetEnvironmentPortAndSlot(env.ID, portNum, slot); err != nil {
		return 0, 0, err
	}
	reloadStart := time.Now()
	used, reloadErr := m.ReloadProxyCfg(cfg)
	reloadDur := time.Since(reloadStart)
	if reloadErr != nil {
		return reloadDur, time.Since(start), reloadErr
	}
	if err := verifyRouteWithRetry(used, host, path); err != nil {
		return reloadDur, time.Since(start), err
	}
	return reloadDur, time.Since(start), nil
}

// revertRoute points the route of the environment back to the old slot.
func (m *Manager) revertRoute(project, kind, branch string, portNum int, slot string) {
	env, ok := m.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		return
	}
	if _, err := m.st.SetEnvironmentPortAndSlot(env.ID, portNum, slot); err != nil {
		log.Printf("blue-green: %s/%s: writing the old route back failed: %v", project, kind, err)
	}
	if err := m.ReloadProxy(); err != nil {
		log.Printf("blue-green: %s/%s: reloading the proxy failed: %v", project, kind, err)
	}
}
