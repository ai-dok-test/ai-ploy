package deploy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/egress"
	"aiploy/internal/store"
)

// Egress reconciliation tests (phase C3): a hermetic iptables/ipset (just
// enough state semantics for the reconciliation), fake network discovery
// through the fake runner and injectable hostname resolution. No real
// firewall, no Docker, no DNS.

// Manifests of the fake repository (answered by the fake `git show`).
const (
	// egressManifestAllow is a manifest with an allowlist: a CIDR, a
	// hostname restricted to TCP 443 and a CIDR restricted to TCP 5432. The
	// health timings are the fast ones of the fake repository.
	egressManifestAllow = `version: 1
service: web
port: 8080
health:
  path: /healthz
  interval: 10ms
  timeout: 1s
  retries: 3
  start_period: 10ms
egress:
  allow:
    - "10.20.0.0/16"
    - "github.com:443"
    - "10.0.0.0/8:5432"
`
	// egressManifestHosts swaps the port CIDR for a hostname (the changed
	// allowlist of the reconciliation test).
	egressManifestHosts = `version: 1
service: web
port: 8080
egress:
  allow:
    - "10.20.0.0/16"
    - "github.com"
`
)

// egressState is the hermetic iptables/ipset of the reconciliation tests.
type egressState struct {
	mu     sync.Mutex
	chains map[string][]string        // chain -> rules ("-m conntrack …")
	jumps  map[string][]string        // parent chain -> jump specs ("-s net -j target")
	sets   map[string]map[string]bool // set -> members

	// Answers of the fakes. The manifest is answered per checkout directory
	// (manifestByDir) with a fallback (manifest) — several environments of
	// one fixture read different manifests.
	manifest      string
	manifestByDir map[string]string
	networks      map[string][]string // compose project -> network ids
	subnetOf      map[string]string   // network id -> inspect output
	hosts         map[string][]string // hostname -> resolved addresses

	// log records every iptables/ipset command line (for the exactness
	// assertions and the acceptance report).
	log []string
}

func newEgressState(manifest string) *egressState {
	return &egressState{
		chains:        map[string][]string{},
		jumps:         map[string][]string{},
		sets:          map[string]map[string]bool{},
		manifest:      manifest,
		manifestByDir: map[string]string{},
		networks:      map[string][]string{},
		subnetOf:      map[string]string{},
		hosts:         map[string][]string{},
	}
}

// hook answers the commands of the egress reconciliation; everything else
// falls through to the fake runner's own answers.
func (s *egressState) hook(ctx context.Context, c fakeCall) (string, error, bool) {
	switch c.name {
	case "iptables":
		return s.iptables(c.args)
	case "ipset":
		return s.ipset(c.args)
	case "git":
		if len(c.args) >= 2 && c.args[0] == "show" && strings.HasSuffix(c.args[1], ":aiploy.yaml") {
			s.mu.Lock()
			defer s.mu.Unlock()
			if m, ok := s.manifestByDir[c.dir]; ok {
				return m, nil, true
			}
			return s.manifest, nil, true
		}
		return "", nil, false
	case "docker":
		if len(c.args) >= 2 && c.args[0] == "network" {
			return s.dockerNetwork(c.args)
		}
		return "", nil, false
	}
	return "", nil, false
}

// iptablesOp finds the operation and its arguments (behind the "-w"/"-n"
// options).
func iptablesOp(args []string) (string, []string, bool) {
	for i, a := range args {
		switch a {
		case "-w", "-n":
			continue
		case "-N", "-F", "-A", "-C", "-D", "-I", "-S", "-L", "-X":
			if i+1 >= len(args) {
				return "", nil, false
			}
			return a, args[i+1:], true
		default:
			return "", nil, false
		}
	}
	return "", nil, false
}

func (s *egressState) iptables(args []string) (string, error, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, rest, ok := iptablesOp(args)
	if !ok {
		return "", fmt.Errorf("egressState: unhandled iptables args %v", args), true
	}
	line := "iptables " + strings.Join(args, " ")
	s.log = append(s.log, line)
	switch op {
	case "-N":
		chain := rest[0]
		if _, exists := s.chains[chain]; exists {
			return "", fmt.Errorf("iptables: Chain already exists"), true
		}
		s.chains[chain] = nil
		return "", nil, true
	case "-F":
		chain := rest[0]
		if _, exists := s.chains[chain]; !exists {
			return "", fmt.Errorf("iptables: No chain/target/match by that name"), true
		}
		s.chains[chain] = nil
		return "", nil, true
	case "-A":
		chain := rest[0]
		if _, exists := s.chains[chain]; !exists {
			return "", fmt.Errorf("iptables: No chain/target/match by that name"), true
		}
		s.chains[chain] = append(s.chains[chain], strings.Join(rest[1:], " "))
		return "", nil, true
	case "-C", "-D":
		parent, spec := rest[0], strings.Join(rest[1:], " ")
		jumps := s.jumps[parent]
		for i, j := range jumps {
			if j != spec {
				continue
			}
			if op == "-D" {
				s.jumps[parent] = append(jumps[:i], jumps[i+1:]...)
			}
			return "", nil, true
		}
		return "", fmt.Errorf("iptables: Bad rule (wrong spec)"), true
	case "-I":
		// -I <chain> <position> <spec>
		if len(rest) < 3 {
			return "", fmt.Errorf("egressState: bad -I args %v", args), true
		}
		parent, spec := rest[0], strings.Join(rest[2:], " ")
		s.jumps[parent] = append([]string{spec}, s.jumps[parent]...)
		return "", nil, true
	case "-S":
		var b strings.Builder
		for _, j := range s.jumps[rest[0]] {
			fmt.Fprintf(&b, "-A %s %s\n", rest[0], j)
		}
		return b.String(), nil, true
	case "-L":
		if _, exists := s.chains[rest[len(rest)-1]]; !exists {
			return "", fmt.Errorf("iptables: No chain/target/match by that name"), true
		}
		return "", nil, true
	case "-X":
		chain := rest[0]
		if _, exists := s.chains[chain]; !exists {
			return "", fmt.Errorf("iptables: No chain/target/match by that name"), true
		}
		delete(s.chains, chain)
		return "", nil, true
	}
	return "", fmt.Errorf("egressState: unhandled iptables op %s", op), true
}

func (s *egressState) ipset(args []string) (string, error, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(args) == 0 {
		return "", fmt.Errorf("egressState: empty ipset args"), true
	}
	line := "ipset " + strings.Join(args, " ")
	s.log = append(s.log, line)
	switch args[0] {
	case "create": // create -exist NAME hash:net timeout 600
		if len(args) < 3 {
			return "", fmt.Errorf("egressState: bad create args %v", args), true
		}
		if _, exists := s.sets[args[2]]; !exists {
			s.sets[args[2]] = map[string]bool{}
		}
		return "", nil, true
	case "add": // add -exist SET MEMBER timeout 600
		if len(args) < 4 {
			return "", fmt.Errorf("egressState: bad add args %v", args), true
		}
		set, exists := s.sets[args[2]]
		if !exists {
			return "", fmt.Errorf("ipset: the set %s does not exist", args[2]), true
		}
		set[args[3]] = true
		return "", nil, true
	case "destroy":
		if _, exists := s.sets[args[1]]; !exists {
			return "", fmt.Errorf("ipset: the set %s does not exist", args[1]), true
		}
		delete(s.sets, args[1])
		return "", nil, true
	case "list":
		names := make([]string, 0, len(s.sets))
		for name := range s.sets {
			names = append(names, name)
		}
		for i := 1; i < len(names); i++ {
			for j := i; j > 0 && names[j] < names[j-1]; j-- {
				names[j], names[j-1] = names[j-1], names[j]
			}
		}
		if len(names) == 0 {
			return "", nil, true
		}
		return strings.Join(names, "\n") + "\n", nil, true
	}
	return "", fmt.Errorf("egressState: unhandled ipset op %s", args[0]), true
}

func (s *egressState) dockerNetwork(args []string) (string, error, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch args[1] {
	case "ls":
		for _, a := range args {
			if proj, found := strings.CutPrefix(a, "label=com.docker.compose.project="); found {
				return strings.Join(s.networks[proj], "\n"), nil, true
			}
		}
	case "inspect":
		id := args[len(args)-1]
		return s.subnetOf[id], nil, true
	}
	return "", fmt.Errorf("egressState: unhandled docker network args %v", args), true
}

// countOp counts the commands with the given iptables/ipset op.
func (s *egressState) countOp(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, line := range s.log {
		for _, a := range strings.Fields(line) {
			if a == op {
				n++
				break
			}
		}
	}
	return n
}

// mutateFree asserts that the log contains no state-changing command.
func (s *egressState) mutateFree(t *testing.T, where string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, line := range s.log {
		for _, op := range []string{" -I ", " -D ", " -N ", " -X ", "destroy ", " -A "} {
			if strings.Contains(line, op) {
				t.Fatalf("%s: the log contains a state-changing command: %s", where, line)
			}
		}
	}
}

// setupEgress wires the egress fakes into the pipeline fixture: the state
// machine as the runner hook, iptables/ipset found, hostnames resolved from
// st.hosts (a stub resolver — the real resolution path through dns_addr is
// covered by TestEgressResolveHostsUsesDNSAddr).
func setupEgress(t *testing.T, f *pipelineFixture, st *egressState) {
	t.Helper()
	setupEgressTools(t, f, st)
	oldResolver := egressResolverFor
	egressResolverFor = func(string) egressResolver {
		return stateResolver{st: st}
	}
	t.Cleanup(func() { egressResolverFor = oldResolver })
}

// setupEgressTools wires the runner hook and the binary lookup only; the
// resolver stays the production one (used by the fake-DNS test).
func setupEgressTools(t *testing.T, f *pipelineFixture, st *egressState) {
	t.Helper()
	f.runner.setHook(st.hook)
	oldLook := egressLookPath
	egressLookPath = func(bin string) (string, error) {
		if bin == "iptables" || bin == "ipset" {
			return "/usr/sbin/" + bin, nil
		}
		return oldLook(bin)
	}
	t.Cleanup(func() { egressLookPath = oldLook })
}

// stateResolver resolves through the answers of the egress state.
type stateResolver struct{ st *egressState }

func (r stateResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	if addrs, ok := r.st.hosts[host]; ok {
		return addrs, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// sampleNetworks wires the sample network discovery: the base project has
// two networks (a 172.x and a 192.168.x — the base-match finding), the
// slots have none.
func (s *egressState) sampleNetworks(baseProject string) {
	s.networks[baseProject] = []string{"net-base-1", "net-base-2"}
	s.subnetOf["net-base-1"] = "172.18.0.0/16"
	s.subnetOf["net-base-2"] = "192.168.16.0/20"
	s.networks[baseProject+"-a"] = nil
	s.networks[baseProject+"-b"] = nil
}

// seedEgress seeds a project and an environment whose current deployment is
// a finished deployment with the given SHA (the manifest the reconciliation
// reads with git show).
func (f *pipelineFixture) seedEgress(project, kind, sha string) store.Environment {
	f.t.Helper()
	if err := f.st.CreateProject(store.Project{
		Name: project, RepoURL: "/tmp/" + project, DefaultBranch: "main",
		ComposePath: "compose.yaml", State: "active",
	}); err != nil {
		f.t.Fatalf("create project: %v", err)
	}
	env, err := f.st.CreateEnvironment(project, kind, "", "lan")
	if err != nil {
		f.t.Fatalf("create environment: %v", err)
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Ref: "main",
		SHA: sha, Source: "agent", State: stateSucceeded,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := f.st.CreateDeployment(dep); err != nil {
		f.t.Fatalf("create deployment: %v", err)
	}
	env.CurrentDeploymentID = dep.ID
	env.State = "ready"
	if err := f.st.UpdateEnvironment(env); err != nil {
		f.t.Fatalf("update environment: %v", err)
	}
	return env
}

// setupEgressPipeline is the pipeline fixture with a configured DNS address
// (the Manager copies the config, so the address must be set before the
// manager is created — the reconciliation writes the DNS exception from it).
func setupEgressPipeline(t *testing.T, dnsAddr string) *pipelineFixture {
	t.Helper()
	f := setupPipeline(t)
	f.cfg.DNSAddr = dnsAddr
	f.mgr = NewManager(f.cfg, f.st)
	return f
}

// The sample environment of the acceptance evidence: two networks, the
// exact command lines of one reconciliation.
func TestEgressReconcileSampleCommandLines(t *testing.T) {
	f := setupEgressPipeline(t, "10.10.10.5")
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "beta", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(baseProjectName("shop", "beta", ""))
	st.hosts["github.com"] = []string{"140.82.112.3", "2606:50de:0:1::1"}
	setupEgress(t, f, st)

	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if changed == 0 {
		t.Fatal("the first reconciliation must report a change")
	}
	if n := st.countOp("-I"); n != 2 {
		t.Errorf("%d -I commands in the first run, want exactly 2 (one per subnet)", n)
	}

	chain := egress.EnvChain("shop", "beta", "")
	base := egress.SetBase("shop", "beta", "")
	// The chain rules in the exact order: conntrack, DNS (udp+tcp), base
	// set, two port sets, DROP.
	wantRules := []string{
		"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-d 10.10.10.5 -p udp --dport 53 -j ACCEPT",
		"-d 10.10.10.5 -p tcp --dport 53 -j ACCEPT",
		"-m set --match-set " + base + " dst -j ACCEPT",
		"-m set --match-set " + base + "-p443 dst -p tcp --dport 443 -j ACCEPT",
		"-m set --match-set " + base + "-p5432 dst -p tcp --dport 5432 -j ACCEPT",
		"-j DROP",
	}
	got := st.chains[chain]
	if strings.Join(got, "\n") != strings.Join(wantRules, "\n") {
		t.Fatalf("chain rules differ:\n--- got ---\n%s\n--- want ---\n%s", strings.Join(got, "\n"), strings.Join(wantRules, "\n"))
	}
	// The jumps: one per subnet of every network of the stack. The -I runs
	// at position 1, so the last inserted subnet is first.
	if got, want := strings.Join(st.jumps[egress.BaseChain], "|"),
		"-s 192.168.16.0/20 -j "+chain+"|-s 172.18.0.0/16 -j "+chain; got != want {
		t.Errorf("jumps = %q, want %q", got, want)
	}
	// The sets: the base set carries the CIDR, the port sets their entries;
	// the resolved IPv6 address is nowhere.
	if !st.sets[base]["10.20.0.0/16"] {
		t.Errorf("the base set does not contain 10.20.0.0/16: %v", st.sets[base])
	}
	if !st.sets[base+"-p443"]["140.82.112.3/32"] {
		t.Errorf("the p443 set does not contain the resolved address: %v", st.sets[base+"-p443"])
	}
	if !st.sets[base+"-p5432"]["10.0.0.0/8"] {
		t.Errorf("the p5432 set does not contain 10.0.0.0/8: %v", st.sets[base+"-p5432"])
	}
	for name, set := range st.sets {
		for member := range set {
			if strings.Contains(member, ":") {
				t.Errorf("set %s contains an IPv6 member: %s", name, member)
			}
		}
	}
	// The exact command lines of the reconciliation (acceptance evidence).
	st.mu.Lock()
	executed := append([]string{}, st.log...)
	st.mu.Unlock()
	t.Logf("executed commands of the sample reconciliation:\n  %s", strings.Join(executed, "\n  "))

	// The second run is idempotent: no duplicate jumps, no new state.
	st.log = nil
	changed2, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if changed2 != 0 {
		t.Errorf("the second reconciliation changed %d, want 0", changed2)
	}
	if got := len(st.jumps[egress.BaseChain]); got != 2 {
		t.Errorf("the second run duplicated the jumps: %d, want 2", got)
	}
	if n := st.countOp("-I"); n != 0 {
		t.Errorf("the second run inserted %d jumps, want 0", n)
	}
	// Nothing outside the environment's own rules is touched.
	for _, line := range executed {
		if strings.Contains(line, "AIPLOY-INPUT") || strings.Contains(line, "AIPLOY-FWD ") {
			t.Errorf("the reconciliation touches a platform chain: %s", line)
		}
	}
}

// A changed allowlist removes the port set that is no longer needed and
// updates the chain rules; the jumps stay (the networks did not change).
func TestEgressReconcileChangedAllowlist(t *testing.T) {
	f := setupEgressPipeline(t, "10.10.10.5")
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	base := egress.SetBase("shop", "dev", "")
	chain := egress.EnvChain("shop", "dev", "")
	if _, ok := st.sets[base+"-p5432"]; !ok {
		t.Fatal("the p5432 set is missing after the first reconcile")
	}

	st.manifest = egressManifestHosts // github.com instead of the 10.0.0.0/8:5432 entry
	st.hosts["github.com"] = []string{"140.82.112.3"}
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if changed == 0 {
		t.Error("the changed allowlist must report a change (the port set is destroyed)")
	}
	if _, still := st.sets[base+"-p5432"]; still {
		t.Error("the p5432 set survived the changed allowlist")
	}
	for _, rule := range st.chains[chain] {
		if strings.Contains(rule, "--dport 5432") {
			t.Errorf("the p5432 rule survived: %s", rule)
		}
	}
	if !st.sets[base]["140.82.112.3/32"] {
		t.Errorf("the base set does not contain the resolved host: %v", st.sets[base])
	}
	// The jumps are untouched (no duplicate inserts, nothing deleted).
	if got := len(st.jumps[egress.BaseChain]); got != 2 {
		t.Errorf("jumps = %d, want 2", got)
	}
}

// Without an allowlist the chains of the environment are removed; a second
// removal is command-free (nothing left to do).
func TestEgressReconcileRemovesEnvironment(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	if _, ok := st.chains[chain]; !ok {
		t.Fatal("the chain is missing after the reconcile")
	}

	st.manifest = fakeManifest // no egress key
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if changed == 0 {
		t.Error("the removal must report a change")
	}
	if _, ok := st.chains[chain]; ok {
		t.Error("the chain survived the removal")
	}
	if len(st.jumps[egress.BaseChain]) != 0 {
		t.Errorf("jumps survived the removal: %v", st.jumps[egress.BaseChain])
	}
	if len(st.sets) != 0 {
		t.Errorf("sets survived the removal: %v", st.sets)
	}

	// The second removal finds nothing and mutates nothing.
	st.log = nil
	changed2, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("second remove: %v", err)
	}
	if changed2 != 0 {
		t.Errorf("the second removal changed %d, want 0", changed2)
	}
	st.mutateFree(t, "second removal")
}

// An environment without an allowlist never gets a chain: the
// reconciliation is a probe and two queries, nothing else.
func TestEgressEnvWithoutAllowlistNeverGetsChain(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(fakeManifest) // no egress key
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if changed != 0 {
		t.Errorf("changed = %d, want 0", changed)
	}
	if len(st.chains) != 0 || len(st.jumps[egress.BaseChain]) != 0 || len(st.sets) != 0 {
		t.Errorf("the environment got rules without an allowlist: chains=%v jumps=%v sets=%v",
			st.chains, st.jumps, st.sets)
	}
	st.mutateFree(t, "environment without allowlist")
}

// An unknown manifest (no current deployment / unreadable at the SHA) also
// removes the chains — fail closed.
func TestEgressUnknownManifestRemovesChains(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	// git show fails from now on (the hook answers only while the manifest
	// is set; an empty manifest is a manifest without an allowlist, so the
	// error path needs the deployment to be gone).
	env.CurrentDeploymentID = "dep_does_not_exist"
	chain := egress.EnvChain("shop", "dev", "")
	if _, err := f.mgr.egressReconcileEnvCount(&env); err != nil {
		t.Fatalf("reconcile without deployment: %v", err)
	}
	if _, ok := st.chains[chain]; ok {
		t.Error("the chain survived the unknown manifest (fail closed)")
	}
}

// The kill switch skips everything: no commands, no changes, no preflight
// checks — and it removes nothing.
func TestEgressKillSwitch(t *testing.T) {
	t.Setenv("AIPLOY_EGRESS", "false")
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)
	// Even without the tools the preflight must stay silent.
	oldLook := egressLookPath
	egressLookPath = func(string) (string, error) { return "", fmt.Errorf("not found") }
	t.Cleanup(func() { egressLookPath = oldLook })

	mf := Manifest{}
	mf.Egress.Allow = []string{"10.20.0.0/16", "github.com:443"}
	if err := f.mgr.egressPreflight(&mf); err != nil {
		t.Errorf("preflight with kill switch = %v, want nil", err)
	}
	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Errorf("reconcile with kill switch = %v, want nil", err)
	}
	if changed != 0 {
		t.Errorf("reconcile changed %d, want 0", changed)
	}
	if len(st.log) != 0 {
		t.Errorf("the kill switch ran commands: %v", st.log)
	}
	n, err := f.mgr.EgressReconcileAll()
	if err != nil || n != 0 {
		t.Errorf("EgressReconcileAll = %d, %v, want 0, nil", n, err)
	}
}

// The preflight requires iptables AND ipset when an allowlist is present;
// without an allowlist a missing tool is not an error.
func TestEgressPreflightTools(t *testing.T) {
	f := setupPipeline(t)
	oldLook := egressLookPath
	t.Cleanup(func() { egressLookPath = oldLook })
	egressLookPath = func(bin string) (string, error) {
		switch bin {
		case "ipset":
			return "", fmt.Errorf("exec: %s: not found", bin)
		case "iptables":
			return "/usr/sbin/iptables", nil
		}
		return oldLook(bin)
	}
	mf := Manifest{}
	mf.Egress.Allow = []string{"1.1.1.1", "github.com:443"}
	err := f.mgr.egressPreflight(&mf)
	if err == nil {
		t.Fatal("the preflight must fail without ipset")
	}
	if !strings.Contains(err.Error(), "ipset") {
		t.Errorf("the error does not name the missing tool: %v", err)
	}
	// An invalid entry fails with invalid_egress_rule.
	mf.Egress.Allow = []string{"fe80::1"}
	if err := f.mgr.egressPreflight(&mf); err == nil || !strings.Contains(err.Error(), "invalid_egress_rule") {
		t.Errorf("preflight with an invalid entry = %v, want invalid_egress_rule", err)
	}
	// Without an allowlist the tools do not matter.
	mf.Egress.Allow = nil
	if err := f.mgr.egressPreflight(&mf); err != nil {
		t.Errorf("preflight without allowlist = %v, want nil", err)
	}
}

// EgressReconcileAll counts the changed environments, leaves environments
// without an allowlist alone and skips destroyed ones.
func TestEgressReconcileAllCountsAndSkips(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	f.seedEgress("alpha", "dev", sha)
	f.seedEgress("bravo", "dev", sha) // no allowlist, no chain
	gamma := f.seedEgress("gamma", "dev", sha)
	gamma.DestroyedAt = time.Now().UTC().Format(time.RFC3339)
	if err := f.st.UpdateEnvironment(gamma); err != nil {
		t.Fatalf("destroy gamma: %v", err)
	}

	st := newEgressState("") // every project starts without an allowlist
	st.manifestByDir[f.mgr.checkoutDir("alpha", "dev", "")] = egressManifestAllow
	st.sampleNetworks(baseProjectName("alpha", "dev", ""))
	st.sampleNetworks(baseProjectName("bravo", "dev", ""))
	st.sampleNetworks(baseProjectName("gamma", "dev", ""))
	setupEgress(t, f, st)

	n, err := f.mgr.EgressReconcileAll()
	if err != nil {
		t.Fatalf("reconcile all: %v", err)
	}
	if n != 1 {
		t.Errorf("changed = %d, want 1 (alpha creates, bravo has no chain, gamma is destroyed)", n)
	}
	if _, ok := st.chains[egress.EnvChain("alpha", "dev", "")]; !ok {
		t.Error("alpha has no chain")
	}
	if _, ok := st.chains[egress.EnvChain("gamma", "dev", "")]; ok {
		t.Error("the destroyed environment got a chain")
	}
	// bravo (no allowlist) got nothing.
	if _, ok := st.chains[egress.EnvChain("bravo", "dev", "")]; ok {
		t.Error("bravo got a chain without an allowlist")
	}
	// The second pass is a no-op everywhere.
	n2, err := f.mgr.EgressReconcileAll()
	if err != nil {
		t.Fatalf("second reconcile all: %v", err)
	}
	if n2 != 0 {
		t.Errorf("second pass changed %d, want 0", n2)
	}
}

// Pipeline: a deployment whose allowlist cannot be enforced fails with
// egress_unavailable BEFORE any build/up command.
func TestPipelineEgressUnavailableFailsBeforeBuild(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	// The fake repository carries an allowlist.
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.WriteFile(repoDir+"/aiploy.yaml", []byte(egressManifestAllow), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	// ipset is missing: the enforcement is impossible. iptables is present.
	oldLook := egressLookPath
	egressLookPath = func(bin string) (string, error) {
		if bin == "ipset" {
			return "", fmt.Errorf("exec: %s: not found", bin)
		}
		if bin == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return oldLook(bin)
	}
	t.Cleanup(func() { egressLookPath = oldLook })

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if d.ErrorCode != "egress_unavailable" {
		t.Errorf("error code = %q, want egress_unavailable", d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "ipset") {
		t.Errorf("error message = %q, want the missing tool", d.ErrorMessage)
	}
	// Nothing touched the stack: no build, no up, no port read.
	if calls := f.runner.callsOf("build"); len(calls) != 0 {
		t.Errorf("the deployment built although the preflight failed: %v", calls)
	}
	if calls := f.runner.callsOf("up"); len(calls) != 0 {
		t.Errorf("the deployment started although the preflight failed: %v", calls)
	}
	env := f.environment("shop", "dev")
	if env.State == "ready" {
		t.Error("the environment is ready although the preflight failed")
	}
}

// A deployment WITH an enforceable allowlist succeeds and reconciles after
// the success (the hook points of the pipeline).
func TestPipelineEgressReconcilesAfterSuccess(t *testing.T) {
	f := setupEgressPipeline(t, "10.10.10.5")
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.WriteFile(repoDir+"/aiploy.yaml", []byte(egressManifestAllow), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	st := newEgressState("")
	// The reconciliation after the deployment reads the manifest at the new
	// SHA out of git: the state machine answers it.
	st.manifest = egressManifestAllow
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	st.hosts["github.com"] = []string{"140.82.112.3"}
	setupEgress(t, f, st)

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The reconciliation after the success built the chain for the new
	// stack (the environment carries the current deployment now).
	chain := egress.EnvChain("shop", "dev", "")
	if rules := st.chains[chain]; len(rules) == 0 || rules[len(rules)-1] != "-j DROP" {
		t.Errorf("the chain was not reconciled after the deployment: %v", rules)
	}
	if got := len(st.jumps[egress.BaseChain]); got != 2 {
		t.Errorf("jumps = %d, want 2", got)
	}
}

// fakeDNS is a minimal UDP DNS server: A questions for a known name are
// answered with all configured records, an AAAA question for a known name
// with no records (NODATA), everything else with NXDOMAIN. It records every
// question as "name/type" — the only way a test can prove WHERE the resolver
// went: the addresses below are from TEST-NET-2, no public resolver returns
// them for a real name.
type fakeDNS struct {
	pc        net.PacketConn
	mu        sync.Mutex
	questions []string
}

func newFakeDNS(t *testing.T, aRecords map[string][]string) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake dns listen: %v", err)
	}
	s := &fakeDNS{pc: pc}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return // closed by the cleanup
			}
			resp := s.response(buf[:n], aRecords)
			if resp == nil {
				continue
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return s
}

// addr is the "dns_addr" of the fake ("127.0.0.1:<port>").
func (s *fakeDNS) addr() string {
	return s.pc.LocalAddr().(*net.UDPAddr).String()
}

// asked returns the recorded questions.
func (s *fakeDNS) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.questions...)
}

func (s *fakeDNS) response(query []byte, aRecords map[string][]string) []byte {
	if len(query) < 12 {
		return nil
	}
	name, off := dnsQuestionName(query, 12)
	if off+4 > len(query) {
		return nil
	}
	qtype := int(query[off])<<8 | int(query[off+1])
	s.mu.Lock()
	s.questions = append(s.questions, fmt.Sprintf("%s/%d", name, qtype))
	s.mu.Unlock()

	ips, known := aRecords[name]
	records := []string{}
	if known && qtype == 1 { // A
		records = ips
	}
	// Header: id echoed, QR=1, RD=1 (echoed), RA=1, rcode 0 or 3 (NXDOMAIN).
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	if known {
		binary.BigEndian.PutUint16(resp[2:], 0x8180)
	} else {
		binary.BigEndian.PutUint16(resp[2:], 0x8183)
	}
	binary.BigEndian.PutUint16(resp[4:], 1)                    // qdcount
	binary.BigEndian.PutUint16(resp[6:], uint16(len(records))) // ancount
	resp = append(resp, query[12:off+4]...)                    // question echo
	for _, ip := range records {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			continue
		}
		// Answer: name pointer to the question, type A, class IN, ttl 60,
		// rdlength 4, the address.
		resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 60, 0x00, 0x04)
		resp = append(resp, parsed.To4()...)
	}
	return resp
}

// dnsQuestionName parses the QNAME starting at off and returns the name and
// the offset after it (before QTYPE/QCLASS).
func dnsQuestionName(buf []byte, off int) (string, int) {
	var b strings.Builder
	for {
		if off >= len(buf) {
			return strings.TrimSuffix(b.String(), "."), len(buf)
		}
		l := int(buf[off])
		if l == 0 {
			off++
			break
		}
		off++
		if off+l > len(buf) {
			break
		}
		b.Write(buf[off : off+l])
		b.WriteByte('.')
		off += l
	}
	return strings.TrimSuffix(b.String(), "."), off
}

// The reconciliation resolves hostname entries through the resolver the
// containers use: a Go resolver dialing <dns_addr>:53. The fake DNS server
// proves the queries reach dns_addr, and every A record of the answer lands
// in the environment's ipset.
func TestEgressResolveHostsUsesDNSAddr(t *testing.T) {
	dns := newFakeDNS(t, map[string][]string{
		"github.com": {"192.0.2.10", "192.0.2.11"},
	})
	f := setupEgressPipeline(t, dns.addr()) // the manager resolves through dns_addr
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestHosts) // 10.20.0.0/16 + github.com
	st.sampleNetworks(baseProjectName("shop", "dev", ""))
	setupEgressTools(t, f, st) // no resolver stub: the real resolver against the fake

	changed, err := f.mgr.egressReconcileEnvCount(&env)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if changed == 0 {
		t.Fatal("the first reconciliation must report a change")
	}

	// The A query for github.com went to dns_addr (the fake; the addresses
	// are from TEST-NET-2 and cannot come from any other resolver).
	asked := dns.asked()
	foundA := false
	for _, q := range asked {
		if q == "github.com/1" {
			foundA = true
		}
	}
	if !foundA {
		t.Errorf("no A query for github.com reached dns_addr; questions: %v", asked)
	}
	// Every A record of the answer is in the base set (all records, /32).
	base := egress.SetBase("shop", "dev", "")
	for _, ip := range []string{"192.0.2.10/32", "192.0.2.11/32"} {
		if !st.sets[base][ip] {
			t.Errorf("the set does not contain the resolved address %s: %v", ip, st.sets[base])
		}
	}
	if len(st.sets[base]) != 3 {
		t.Errorf("the set holds %d members, want 3 (CIDR + both A records): %v", len(st.sets[base]), st.sets[base])
	}
}
