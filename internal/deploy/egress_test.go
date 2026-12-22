package deploy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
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
    - "203.0.113.0/24"
    - "github.com:443"
    - "198.51.100.0/24:5432"
`
	// egressManifestHosts swaps the port CIDR for a hostname (the changed
	// allowlist of the reconciliation test).
	egressManifestHosts = `version: 1
service: web
port: 8080
egress:
  allow:
    - "203.0.113.0/24"
    - "github.com"
`
)

// egressState is the hermetic iptables/ipset of the reconciliation tests.
type egressState struct {
	mu     sync.Mutex
	chains map[string][]string        // chain -> rules ("-m conntrack …")
	jumps  map[string][]string        // parent chain -> jump specs ("-s net -j target")
	sets   map[string]map[string]bool // set -> members

	// Answers of the fakes. The manifest is answered per commit
	// (manifestBySHA), per checkout directory (manifestByDir) and as a
	// fallback (manifest) — several environments of one fixture read
	// different manifests. gitShowFails makes `git show` fail (the
	// rules-unknown path).
	manifest      string
	manifestByDir map[string]string
	manifestBySHA map[string]string
	gitShowFails  bool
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
		manifestBySHA: map[string]string{},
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
			sha, _ := strings.CutSuffix(c.args[1], ":aiploy.yaml")
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.gitShowFails {
				return "", fmt.Errorf("fatal: bad object %s", c.args[1]), true
			}
			if m, ok := s.manifestBySHA[sha]; ok {
				return m, nil, true
			}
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
		if len(args) >= 2 && args[1] != "-name" {
			// ipset list <set>: the members of one set.
			set, ok := s.sets[args[1]]
			if !ok {
				return "", fmt.Errorf("ipset: the set %s does not exist", args[1]), true
			}
			members := make([]string, 0, len(set))
			for m := range set {
				members = append(members, m)
			}
			sort.Strings(members)
			return "Name: " + args[1] + "\nType: hash:net\nMembers:\n" + strings.Join(members, "\n") + "\n", nil, true
		}
		names := make([]string, 0, len(s.sets))
		for name := range s.sets {
			names = append(names, name)
		}
		sort.Strings(names)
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

// mark appends a marker line to the command log (order assertions).
func (s *egressState) mark(label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, label)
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
	f.runner.setHook(st.hook)
	setupEgressLookPath(t)
	oldResolver := egressResolverFor
	egressResolverFor = func(string) egressResolver {
		return stateResolver{st: st}
	}
	t.Cleanup(func() { egressResolverFor = oldResolver })
}

// setupEgressLookPath wires only the binary lookup (the runner hook and the
// resolver stay free for fixtures that combine hooks, e.g. the blue-green
// tests).
func setupEgressLookPath(t *testing.T) {
	t.Helper()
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
	st.sampleNetworks(BaseProjectName("shop", "beta", ""))
	st.hosts["github.com"] = []string{"140.82.112.3", "2606:50de:0:1::1"}
	setupEgress(t, f, st)

	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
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
	if !st.sets[base]["203.0.113.0/24"] {
		t.Errorf("the base set does not contain 203.0.113.0/24: %v", st.sets[base])
	}
	if !st.sets[base+"-p443"]["140.82.112.3/32"] {
		t.Errorf("the p443 set does not contain the resolved address: %v", st.sets[base+"-p443"])
	}
	if !st.sets[base+"-p5432"]["198.51.100.0/24"] {
		t.Errorf("the p5432 set does not contain 198.51.100.0/24: %v", st.sets[base+"-p5432"])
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
	changed2, err := f.mgr.egressReconcileEnvCount(&env, "")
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
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	base := egress.SetBase("shop", "dev", "")
	chain := egress.EnvChain("shop", "dev", "")
	if _, ok := st.sets[base+"-p5432"]; !ok {
		t.Fatal("the p5432 set is missing after the first reconcile")
	}

	st.manifest = egressManifestHosts // github.com instead of the 198.51.100.0/24:5432 entry
	st.hosts["github.com"] = []string{"140.82.112.3"}
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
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
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	if _, ok := st.chains[chain]; !ok {
		t.Fatal("the chain is missing after the reconcile")
	}

	st.manifest = fakeManifest // no egress key
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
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
	changed2, err := f.mgr.egressReconcileEnvCount(&env, "")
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
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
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

// An unknown manifest (git error, unparsable file, invalid allowlist, no
// current deployment) keeps the CURRENT rules untouched — a transient
// failure must not silently disable filtering — and audits
// egress.rules_unknown (see the four-cause test below).
func TestEgressUnknownManifestKeepsChains(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	// The deployment is gone: the manifest is not determinable, the rules
	// stay.
	env.CurrentDeploymentID = "dep_does_not_exist"
	chain := egress.EnvChain("shop", "dev", "")
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
	if err != nil {
		t.Fatalf("reconcile without deployment: %v", err)
	}
	if changed != 0 {
		t.Errorf("an unknown manifest must not change the rules, changed=%d", changed)
	}
	if _, ok := st.chains[chain]; !ok {
		t.Error("the chain was removed although the manifest is not determinable")
	}
	st.mutateFree(t, "unknown manifest")
}

// The four causes of "rules unknown" (IMPORTANT 6): no current deployment,
// git show failure, unparsable manifest, invalid allowlist — each keeps the
// rules in place and writes one egress.rules_unknown audit row per
// reconcile. A manifest WITHOUT an egress key stays the removal case.
func TestEgressRulesUnknownCauses(t *testing.T) {
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	chain := func(project string) string { return egress.EnvChain(project, "dev", "") }
	auditRows := func(f *pipelineFixture) []map[string]any {
		rows, err := f.st.ListAudit(100)
		if err != nil {
			f.t.Fatalf("ListAudit: %v", err)
		}
		var out []map[string]any
		for _, row := range rows {
			if row["action"] == "egress.rules_unknown" {
				out = append(out, row)
			}
		}
		return out
	}

	t.Run("no current deployment", func(t *testing.T) {
		f := setupPipeline(t)
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestAllow)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		env.CurrentDeploymentID = "dep_gone"
		st.log = nil
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if _, ok := st.chains[chain("shop")]; !ok {
			t.Error("the chain was removed although the rules are unknown")
		}
		if rows := auditRows(f); len(rows) != 1 {
			t.Errorf("audit rows = %d, want 1", len(rows))
		}
	})

	t.Run("git show fails", func(t *testing.T) {
		f := setupPipeline(t)
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestAllow)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		st.gitShowFails = true
		st.log = nil
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if _, ok := st.chains[chain("shop")]; !ok {
			t.Error("the chain was removed although git show failed")
		}
		if rows := auditRows(f); len(rows) != 1 {
			t.Errorf("audit rows = %d, want 1", len(rows))
		}
	})

	t.Run("unparsable manifest", func(t *testing.T) {
		f := setupPipeline(t)
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestAllow)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		st.manifest = "egress: [broken"
		st.log = nil
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if _, ok := st.chains[chain("shop")]; !ok {
			t.Error("the chain was removed although the manifest is unparsable")
		}
		if rows := auditRows(f); len(rows) != 1 {
			t.Errorf("audit rows = %d, want 1", len(rows))
		}
	})

	t.Run("invalid allowlist", func(t *testing.T) {
		f := setupPipeline(t)
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestAllow)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		st.manifest = "version: 1\nservice: web\negress:\n  allow:\n    - \"not a hostname!\"\n"
		st.log = nil
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if _, ok := st.chains[chain("shop")]; !ok {
			t.Error("the chain was removed although the allowlist is invalid")
		}
		if rows := auditRows(f); len(rows) != 1 {
			t.Errorf("audit rows = %d, want 1", len(rows))
		}
	})

	// The contrast case: a manifest without an egress key is DETERMINED —
	// the chains go (existing behavior), no audit row.
	t.Run("no egress key removes", func(t *testing.T) {
		f := setupPipeline(t)
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestAllow)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		st.manifest = fakeManifest
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if _, ok := st.chains[chain("shop")]; ok {
			t.Error("the chain survived the manifest without an egress key")
		}
		if rows := auditRows(f); len(rows) != 0 {
			t.Errorf("audit rows = %d, want 0 (the manifest is determined)", len(rows))
		}
	})
}

// The kill switch (IMPORTANT 3): the enforcement is off and the environment
// rules are REMOVED (chains, jumps, sets) — leaving them would blackhole the
// allowlisted stack within ten minutes (the chain's DROP stays, the ipset
// entries expire). Afterwards the pass is command-free and the platform
// default applies. The preflight stays silent.
func TestEgressKillSwitchRemovesRules(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	// Phase 1: enforcement on, the rules exist.
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	if _, ok := st.chains[chain]; !ok {
		t.Fatal("the chain is missing after the reconcile")
	}

	// Phase 2: kill switch — the reconcile removes the rules.
	t.Setenv("AIPLOY_EGRESS", "false")
	// The preflight stays silent even with broken tooling (it short-circuits
	// before the tool check); the removal itself needs iptables.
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
	mf := Manifest{}
	mf.Egress.Allow = []string{"203.0.113.0/24", "github.com:443"}
	if err := f.mgr.egressPreflight(f.cfg, &mf); err != nil {
		t.Errorf("preflight with kill switch = %v, want nil", err)
	}
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
	if err != nil {
		t.Errorf("reconcile with kill switch = %v, want nil", err)
	}
	if changed == 0 {
		t.Error("the kill-switch reconcile must report the removal")
	}
	if _, ok := st.chains[chain]; ok {
		t.Error("the chain survived the kill switch")
	}
	if len(st.jumps[egress.BaseChain]) != 0 {
		t.Errorf("jumps survived the kill switch: %v", st.jumps[egress.BaseChain])
	}
	if len(st.sets) != 0 {
		t.Errorf("sets survived the kill switch: %v", st.sets)
	}

	// Phase 3: the next pass finds nothing and mutates nothing.
	st.log = nil
	changed2, err := f.mgr.egressReconcileEnvCount(&env, "")
	if err != nil {
		t.Fatalf("second kill-switch reconcile: %v", err)
	}
	if changed2 != 0 {
		t.Errorf("second pass changed %d, want 0", changed2)
	}
	st.mutateFree(t, "kill switch steady state")

	// EgressReconcileAll removes for every live environment (this one has
	// nothing left: no change).
	n, err := f.mgr.EgressReconcileAll()
	if err != nil || n != 0 {
		t.Errorf("EgressReconcileAll = %d, %v, want 0, nil", n, err)
	}
	st.mutateFree(t, "kill switch reconcile all")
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
	err := f.mgr.egressPreflight(f.cfg, &mf)
	if err == nil {
		t.Fatal("the preflight must fail without ipset")
	}
	if !strings.Contains(err.Error(), "ipset") {
		t.Errorf("the error does not name the missing tool: %v", err)
	}
	// An invalid entry fails with invalid_egress_rule.
	mf.Egress.Allow = []string{"fe80::1"}
	if err := f.mgr.egressPreflight(f.cfg, &mf); err == nil || !strings.Contains(err.Error(), "invalid_egress_rule") {
		t.Errorf("preflight with an invalid entry = %v, want invalid_egress_rule", err)
	}
	// Without an allowlist the tools do not matter.
	mf.Egress.Allow = nil
	if err := f.mgr.egressPreflight(f.cfg, &mf); err != nil {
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
	st.sampleNetworks(BaseProjectName("alpha", "dev", ""))
	st.sampleNetworks(BaseProjectName("bravo", "dev", ""))
	st.sampleNetworks(BaseProjectName("gamma", "dev", ""))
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
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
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
	st := newEgressState(egressManifestHosts) // 203.0.113.0/24 + github.com
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	// The state machine answers the runner (but not resolution); the
	// resolver stays the production one — it queries the fake DNS server.
	f.runner.setHook(st.hook)
	setupEgressLookPath(t)
	egressResetTestState()

	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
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

// egressManifestPrivate is a manifest whose hostname entry resolves into a
// protected range (the resolved addresses are what the preflight cannot
// know).
const egressManifestPrivate = `version: 1
service: web
port: 8080
egress:
  allow:
    - "metadata.internal.example"
`

// Protected-range hostnames (BLOCKER, resolution half): an address inside a
// protected range is dropped from the set with a log line — an ACCEPT for it
// would open LAN/metadata/foreign stacks again (AIPLOY-ENV is evaluated
// before AIPLOY-FWD and Docker's isolation). With the platform opt-in
// (egress_allow_private) it is kept and audited as egress.private_allowed
// (system token, <project>/<kind>#<entry>) the first time the environment
// uses it.
func TestEgressProtectedHostnameResolution(t *testing.T) {
	t.Run("dropped without opt-in", func(t *testing.T) {
		f := setupPipeline(t)
		sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestPrivate)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		st.hosts["metadata.internal.example"] = []string{"169.254.169.254", "203.0.113.9"}
		setupEgress(t, f, st)

		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		base := egress.SetBase("shop", "dev", "")
		if st.sets[base]["169.254.169.254/32"] {
			t.Error("the protected address entered the set")
		}
		if !st.sets[base]["203.0.113.9/32"] {
			t.Errorf("the unprotected address is missing: %v", st.sets[base])
		}
		// No opt-in, no audit row.
		rows, err := f.st.ListAudit(100)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		for _, row := range rows {
			if row["action"] == "egress.private_allowed" {
				t.Errorf("private_allowed audited without the opt-in: %v", row)
			}
		}
	})

	t.Run("kept and audited with opt-in", func(t *testing.T) {
		f := setupPipeline(t)
		f.cfg.EgressAllowPrivate = "true"
		f.mgr = NewManager(f.cfg, f.st) // the Manager copies the config
		sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState(egressManifestPrivate)
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		st.hosts["metadata.internal.example"] = []string{"169.254.169.254"}
		setupEgress(t, f, st)

		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		base := egress.SetBase("shop", "dev", "")
		if !st.sets[base]["169.254.169.254/32"] {
			t.Errorf("the opt-in did not keep the protected address: %v", st.sets[base])
		}
		// The audit row: once per environment and entry.
		rows, err := f.st.ListAudit(100)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		var found []map[string]any
		for _, row := range rows {
			if row["action"] == "egress.private_allowed" {
				found = append(found, row)
			}
		}
		if len(found) != 1 {
			t.Fatalf("private_allowed rows = %d, want 1", len(found))
		}
		if got := fmt.Sprint(found[0]["resource"]); got != "shop/dev#metadata.internal.example" {
			t.Errorf("resource = %q, want shop/dev#metadata.internal.example", got)
		}
		if got := fmt.Sprint(found[0]["token_id"]); got != "system" {
			t.Errorf("token = %q, want system", got)
		}
		// The second reconcile is not audited again.
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("second reconcile: %v", err)
		}
		rows, err = f.st.ListAudit(100)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		n := 0
		for _, row := range rows {
			if row["action"] == "egress.private_allowed" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("private_allowed rows after the second reconcile = %d, want 1", n)
		}
	})

	t.Run("private CIDR entry audited with opt-in", func(t *testing.T) {
		f := setupPipeline(t)
		f.cfg.EgressAllowPrivate = "true"
		f.mgr = NewManager(f.cfg, f.st)
		sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		env := f.seedEgress("shop", "dev", sha)
		st := newEgressState("version: 1\nservice: web\nport: 8080\negress:\n  allow:\n    - \"192.168.50.0/24\"\n")
		st.sampleNetworks(BaseProjectName("shop", "dev", ""))
		setupEgress(t, f, st)
		if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		base := egress.SetBase("shop", "dev", "")
		if !st.sets[base]["192.168.50.0/24"] {
			t.Errorf("the opt-in did not keep the private CIDR: %v", st.sets[base])
		}
		rows, err := f.st.ListAudit(100)
		if err != nil {
			t.Fatalf("ListAudit: %v", err)
		}
		for _, row := range rows {
			if row["action"] == "egress.private_allowed" && fmt.Sprint(row["resource"]) == "shop/dev#192.168.50.0/24" {
				return
			}
		}
		t.Error("no private_allowed audit row for the private CIDR entry")
	})
}

// The preflight reports allowlist problems as typed errors: the pipeline
// maps invalid_egress_rule / egress_rule_protected 1:1 and keeps
// egress_unavailable for tooling.
func TestEgressPreflightTypedErrors(t *testing.T) {
	f := setupPipeline(t)
	oldLook := egressLookPath
	t.Cleanup(func() { egressLookPath = oldLook })
	egressLookPath = func(bin string) (string, error) {
		if bin == "ipset" {
			return "", fmt.Errorf("exec: %s: not found", bin)
		}
		if bin == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return oldLook(bin)
	}

	// A protected entry is typed egress_rule_protected (a missing ipset
	// does not matter: the parse error wins).
	mf := Manifest{}
	mf.Egress.Allow = []string{"169.254.169.254/32"}
	err := f.mgr.egressPreflight(f.cfg, &mf)
	var typed *egress.TypedError
	if !errors.As(err, &typed) || typed.Code != "egress_rule_protected" {
		t.Errorf("protected entry: error %v, want typed egress_rule_protected", err)
	}
	// A malformed entry is typed invalid_egress_rule.
	mf.Egress.Allow = []string{"fe80::1"}
	err = f.mgr.egressPreflight(f.cfg, &mf)
	if !errors.As(err, &typed) || typed.Code != "invalid_egress_rule" {
		t.Errorf("malformed entry: error %v, want typed invalid_egress_rule", err)
	}
	// A valid allowlist with a missing tool stays tooling.
	mf.Egress.Allow = []string{"203.0.113.0/24", "github.com:443"}
	err = f.mgr.egressPreflight(f.cfg, &mf)
	if err == nil || errors.As(err, &typed) {
		t.Errorf("missing tool: error %v, want untyped (egress_unavailable)", err)
	}
}

// The pre-health reconcile (IMPORTANT 7): the iptables/ipset commands of the
// INCOMING deployment's allowlist run right after the up commands, BEFORE
// the first health probe — the first deployment of an allowlisted stack is
// never unfiltered.
func TestPipelineEgressReconcilesBeforeHealthCheck(t *testing.T) {
	f := setupEgressPipeline(t, "10.10.10.5")
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.WriteFile(repoDir+"/aiploy.yaml", []byte(egressManifestAllow), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	st := newEgressState("")
	// The reconciliation reads the manifest at the incoming SHA out of git.
	st.manifest = egressManifestAllow
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	st.hosts["github.com"] = []string{"140.82.112.3"}
	setupEgress(t, f, st)
	// The health probe marks the log, so the order is provable.
	f.health.setHook(func() { st.mark("health-probe") })

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	st.mu.Lock()
	log := append([]string{}, st.log...)
	st.mu.Unlock()
	firstChainCmd, firstProbe := -1, -1
	for i, line := range log {
		if firstChainCmd < 0 && (strings.Contains(line, "ipset create -exist "+egress.SetBase("shop", "dev", "")) ||
			strings.Contains(line, "iptables -w -N "+egress.EnvChain("shop", "dev", ""))) {
			firstChainCmd = i
		}
		if firstProbe < 0 && line == "health-probe" {
			firstProbe = i
		}
	}
	if firstChainCmd < 0 {
		t.Fatalf("no chain command in the log:\n%s", strings.Join(log, "\n"))
	}
	if firstProbe < 0 {
		t.Fatalf("no health probe in the log:\n%s", strings.Join(log, "\n"))
	}
	if firstChainCmd > firstProbe {
		t.Errorf("the allowlist was applied AFTER the first health probe (chain at %d, probe at %d)", firstChainCmd, firstProbe)
	}
	// The chain exists with the incoming rules already.
	chainRules := st.chains[egress.EnvChain("shop", "dev", "")]
	if len(chainRules) == 0 || chainRules[len(chainRules)-1] != "-j DROP" {
		t.Errorf("the chain is not built: %v", chainRules)
	}
}

// Pipeline (BLOCKER, parse half): an agent-authored entry that overlaps a
// protected range fails the deployment with egress_rule_protected before any
// build/up — the stack never starts unfiltered.
func TestPipelineEgressProtectedEntryFailsBeforeBuild(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	protected := "version: 1\nservice: web\nport: 8080\negress:\n  allow:\n    - \"169.254.169.254/32\"\n    - \"10.20.0.0/16\"\n"
	if err := os.WriteFile(repoDir+"/aiploy.yaml", []byte(protected), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	if d.ErrorCode != "egress_rule_protected" {
		t.Errorf("error code = %q, want egress_rule_protected", d.ErrorCode)
	}
	if !strings.Contains(d.ErrorMessage, "169.254.0.0/16") {
		t.Errorf("error message does not name the protected range: %q", d.ErrorMessage)
	}
	if calls := f.runner.callsOf("build"); len(calls) != 0 {
		t.Errorf("the deployment built although the allowlist is protected: %v", calls)
	}
	if calls := f.runner.callsOf("up"); len(calls) != 0 {
		t.Errorf("the deployment started although the allowlist is protected: %v", calls)
	}
}

// egressResetTestState clears the package-level egress memories (running
// SHA, unknown-audit throttle) so tests start deterministic.
func egressResetTestState() {
	egressRunningSHAMu.Lock()
	egressRunningSHAs = map[string]string{}
	egressRunningSHAMu.Unlock()
	egressUnknownAuditMu.Lock()
	egressUnknownAuditAt = map[string]time.Time{}
	egressUnknownAuditMu.Unlock()
}

// auditRowsOf returns the audit rows of one action, newest first.
func auditRowsOf(f *pipelineFixture, action string) []map[string]any {
	f.t.Helper()
	rows, err := f.st.ListAudit(200)
	if err != nil {
		f.t.Fatalf("ListAudit: %v", err)
	}
	var out []map[string]any
	for _, row := range rows {
		if row["action"] == action {
			out = append(out, row)
		}
	}
	return out
}

// The unknown branch (I-4) refreshes the installed members of the
// environment's existing sets — without the refresh they would expire after
// ten minutes and a persistent unknown would degrade to drop-everything.
// Chains and jumps are not touched.
func TestEgressUnknownRefreshesSetMembers(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	st.hosts["github.com"] = []string{"140.82.112.3"}
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	base := egress.SetBase("shop", "dev", "")
	rulesBefore := append([]string{}, st.chains[chain]...)

	// git show fails from now on: the rules are unknown.
	st.gitShowFails = true
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
	if err != nil {
		t.Fatalf("reconcile unknown: %v", err)
	}
	if changed != 0 {
		t.Errorf("a member refresh is maintenance and must not count as change, got %d", changed)
	}
	// Every installed member was refreshed with the timeout.
	wantRefresh := []string{
		"ipset add -exist " + base + " 203.0.113.0/24 timeout 600",
		"ipset add -exist " + base + "-p443 140.82.112.3/32 timeout 600",
		"ipset add -exist " + base + "-p5432 198.51.100.0/24 timeout 600",
	}
	for _, w := range wantRefresh {
		found := false
		for _, line := range st.log {
			if strings.Contains(line, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing member refresh %q in:\n%s", w, strings.Join(st.log, "\n"))
		}
	}
	// Chains and jumps untouched: no mutating iptables op (the -S/-L queries
	// of the discovery are fine).
	for _, line := range st.log {
		if !strings.HasPrefix(line, "iptables") {
			continue
		}
		for _, op := range []string{" -A ", " -F ", " -I ", " -N ", " -X ", " -D "} {
			if strings.Contains(line, op) {
				t.Errorf("the refresh mutated iptables: %s", line)
			}
		}
	}
	if strings.Join(st.chains[chain], "\n") != strings.Join(rulesBefore, "\n") {
		t.Error("the chain rules changed during the unknown refresh")
	}
	// A set that no longer exists is not an error: remove one set from the
	// fake and reconcile again.
	delete(st.sets, base+"-p5432")
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile with a vanished set: %v", err)
	}
}

// LATER 11: a manifest with a protected entry while the opt-in is off must
// not keep the installed rules via the unknown path — the rules are removed
// (logged and audited as egress.rules_protected).
func TestEgressProtectedManifestRemovesRules(t *testing.T) {
	f := setupPipeline(t)
	f.cfg.EgressAllowPrivate = "true"
	f.mgr = NewManager(f.cfg, f.st) // the Manager copies the config
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState("version: 1\nservice: web\nport: 8080\negress:\n  allow:\n    - \"192.168.50.0/24\"\n")
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile with opt-in: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	if len(st.chains[chain]) == 0 {
		t.Fatal("the chain is missing after the opt-in reconcile")
	}

	// The opt-in goes away (platform-side config change): the loop now sees
	// a protected entry in the manifest.
	f.cfg.EgressAllowPrivate = ""
	f.mgr = NewManager(f.cfg, f.st)
	egressResetTestState()
	st.log = nil
	changed, err := f.mgr.egressReconcileEnvCount(&env, "")
	if err != nil {
		t.Fatalf("reconcile without opt-in: %v", err)
	}
	if changed == 0 {
		t.Error("the removal must be reported as a change")
	}
	if _, ok := st.chains[chain]; ok {
		t.Error("the chain survived the protected manifest (opt-in off)")
	}
	if len(st.jumps[egress.BaseChain]) != 0 || len(st.sets) != 0 {
		t.Errorf("jumps/sets survived: %v / %v", st.jumps[egress.BaseChain], st.sets)
	}
	rows := auditRowsOf(f, "egress.rules_protected")
	if len(rows) != 1 {
		t.Fatalf("egress.rules_protected rows = %d, want 1", len(rows))
	}
	if got := fmt.Sprint(rows[0]["resource"]); got != "shop/dev" {
		t.Errorf("resource = %q, want shop/dev", got)
	}
	if got := int(rows[0]["status"].(int)); got != http.StatusForbidden {
		t.Errorf("status = %d, want 403", got)
	}
}

// LATER 5: the egress.rules_unknown audit is throttled to once per ten
// minutes per environment — the log line runs every pass.
func TestEgressRulesUnknownAuditThrottle(t *testing.T) {
	f := setupPipeline(t)
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	env := f.seedEgress("shop", "dev", sha)
	st := newEgressState(egressManifestAllow)
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	egressResetTestState()
	st.gitShowFails = true

	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("first unknown reconcile: %v", err)
	}
	if n := len(auditRowsOf(f, "egress.rules_unknown")); n != 1 {
		t.Fatalf("rows after the first unknown = %d, want 1", n)
	}
	// The second pass within ten minutes logs but does not audit again.
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("second unknown reconcile: %v", err)
	}
	if n := len(auditRowsOf(f, "egress.rules_unknown")); n != 1 {
		t.Errorf("rows after the second unknown = %d, want 1 (throttled)", n)
	}
}

// LATER 4: the loop reconciles the RUNNING stack — the commit whose up last
// started (remembered at the pre-health reconcile) wins over the last good
// deployment; after a restart the memory is empty and the last good
// deployment applies.
func TestEgressLoopReconcilesRunningSHA(t *testing.T) {
	f := setupPipeline(t)
	shaA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	env := f.seedEgress("shop", "dev", shaA)
	st := newEgressState("")
	st.manifestBySHA[shaA] = "version: 1\nservice: web\nport: 8080\negress:\n  allow:\n    - \"203.0.113.0/24\"\n"
	st.manifestBySHA[shaB] = "version: 1\nservice: web\nport: 8080\negress:\n  allow:\n    - \"198.51.100.0/24:8443\"\n"
	st.sampleNetworks(BaseProjectName("shop", "dev", ""))
	setupEgress(t, f, st)
	egressResetTestState()

	if _, err := f.mgr.egressReconcileEnvCount(&env, shaA); err != nil {
		t.Fatalf("reconcile A: %v", err)
	}
	// The new deployment started its up (pre-health) — the memory holds B;
	// B's manifest has a port entry, A's does not.
	if err := f.mgr.egressReconcilePreHealth(f.cfg, &env, shaB); err != nil {
		t.Fatalf("pre-health: %v", err)
	}
	chain := st.chains[egress.EnvChain("shop", "dev", "")]
	has8443 := false
	for _, r := range chain {
		if strings.Contains(r, "--dport 8443") {
			has8443 = true
		}
	}
	if !has8443 {
		t.Fatalf("the union after the pre-health misses B's port rule: %v", chain)
	}

	// The loop (empty sha) reconciles the running stack: B's rules win over
	// the last good deployment A.
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("loop reconcile: %v", err)
	}
	chain = st.chains[egress.EnvChain("shop", "dev", "")]
	has8443 = false
	for _, r := range chain {
		if strings.Contains(r, "--dport 8443") {
			has8443 = true
		}
	}
	if !has8443 {
		t.Errorf("the loop reconciled A's manifest although B's stack is running: %v", chain)
	}

	// After a restart the memory is empty: the last good deployment applies.
	egressResetTestState()
	if _, err := f.mgr.egressReconcileEnvCount(&env, ""); err != nil {
		t.Fatalf("restart reconcile: %v", err)
	}
	chain = st.chains[egress.EnvChain("shop", "dev", "")]
	has8443 = false
	for _, r := range chain {
		if strings.Contains(r, "--dport 8443") {
			has8443 = true
		}
	}
	if has8443 {
		t.Errorf("after the restart the loop must reconcile the last good deployment: %v", chain)
	}
}

// I-3 (union + restore): a blue-green deployment whose incoming allowlist
// does not contain the old entry (a narrowed allowlist) fails its health
// check — the pre-health union never removed the old entries during the
// window, and the failure teardown restores the old rules immediately (the
// new port set is destroyed, the old port rule is back, the base accept is
// gone).
func TestPipelineEgressBlueGreenFailureRestoresRules(t *testing.T) {
	bg := setupBlueGreen(t)
	f := bg.pipelineFixture
	bg.resolved = bgResolvedWebOnly // web-only: the slot gets its own network
	shaA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB := bg.runner.sha
	oldManifest := "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  interval: 10ms\n  timeout: 1s\n  retries: 3\n  start_period: 10ms\negress:\n  allow:\n    - \"203.0.113.0/24:8443\"\n"
	newManifest := "version: 1\nservice: web\nport: 8080\nhealth:\n  path: /healthz\n  interval: 10ms\n  timeout: 1s\n  retries: 3\n  start_period: 10ms\negress:\n  allow:\n    - \"198.51.100.0/24\"\n"
	st := newEgressState(oldManifest)
	st.manifestBySHA[shaB] = newManifest
	base := BaseProjectName("shop", "dev", "")
	st.networks[base] = []string{"net-base"}
	st.subnetOf["net-base"] = "172.18.0.0/16"
	st.networks[base+"-a"] = []string{"net-slot-a"}
	st.subnetOf["net-slot-a"] = "172.19.0.0/16"
	setupEgressLookPath(t)
	oldResolver := egressResolverFor
	egressResolverFor = func(string) egressResolver { return stateResolver{st: st} }
	t.Cleanup(func() { egressResolverFor = oldResolver })
	// Combined hook: the egress state answers first, the bg fixture next.
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if out, err, handled := st.hook(ctx, c); handled {
			return out, err, handled
		}
		return bg.hook(ctx, c)
	})
	egressResetTestState()

	// Project + environment + the last good deployment A (shaA). The seed
	// creates the checkout (compose.yaml, .git, aiploy.yaml).
	f.seed("shop", "dev", "ready")
	depA := store.Deployment{
		ID: store.RandID("dep_"), Project: "shop", Env: "dev", Ref: "main",
		SHA: shaA, Source: "agent", State: stateSucceeded,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := f.st.CreateDeployment(depA); err != nil {
		t.Fatalf("create deployment A: %v", err)
	}
	env := f.environment("shop", "dev")
	env.CurrentDeploymentID = depA.ID
	env.State = "ready"
	if err := f.st.UpdateEnvironment(env); err != nil {
		t.Fatalf("update environment: %v", err)
	}
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.WriteFile(repoDir+"/aiploy.yaml", []byte(newManifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	// The rules of A are installed.
	if _, err := f.mgr.egressReconcileEnvCount(&env, shaA); err != nil {
		t.Fatalf("reconcile A: %v", err)
	}
	chain := egress.EnvChain("shop", "dev", "")
	setOld := egress.SetBase("shop", "dev", "") + "-p8443"
	if !st.sets[setOld]["203.0.113.0/24"] {
		t.Fatalf("the old port set is missing after the reconcile of A: %v", st.sets)
	}

	// The blue-green deployment B with the narrowed allowlist fails its
	// health check.
	f.health.setStatus(http.StatusInternalServerError)
	dep := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateFailed {
		t.Fatalf("state = %q, want failed (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// Restored: the old rules are back, the new entries are gone.
	if _, ok := st.sets[egress.SetBase("shop", "dev", "")]; ok {
		t.Error("the base set (the new entry) survived the restore")
	}
	if !st.sets[setOld]["203.0.113.0/24"] {
		t.Errorf("the old entry is missing after the restore: %v", st.sets[setOld])
	}
	chainRules := st.chains[chain]
	has8443, hasBaseAccept := false, false
	for _, r := range chainRules {
		if strings.Contains(r, "--dport 8443") {
			has8443 = true
		}
		if strings.Contains(r, "--match-set "+egress.SetBase("shop", "dev", "")+" dst") {
			hasBaseAccept = true
		}
	}
	if !has8443 {
		t.Errorf("the old port rule is missing after the restore: %v", chainRules)
	}
	if hasBaseAccept {
		t.Errorf("the base accept (the new entry) survived the restore: %v", chainRules)
	}
	// The running-SHA memory points at the restored commit.
	if got, _ := egressRunningSHA(env.ID); got != shaA {
		t.Errorf("running sha = %q, want the last good %q", got, shaA)
	}
}

// LATER 1: the transient-credential sweep skips the work directories of
// environments with a queued or running deployment — the directories hold
// the DOCKER_CONFIG and the build secret files the deployment is using.
func TestSweepSkipsInFlightWorkDirs(t *testing.T) {
	f := setupPipeline(t)
	work := f.cfg.WorkDir()
	mkInFlight := func(parts ...string) string {
		t.Helper()
		dir := filepath.Join(work, filepath.Join(parts...))
		if err := os.MkdirAll(filepath.Join(dir, "docker-config"), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docker-config", "config.json"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		return dir
	}
	// shop/dev: queued deployment → skipped.
	if err := f.st.CreateProject(store.Project{
		Name: "shop", RepoURL: "/tmp/shop", DefaultBranch: "main",
		ComposePath: "compose.yaml", State: "active",
	}); err != nil {
		t.Fatalf("create project: %v", err)
	}
	envShop, err := f.st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	_ = envShop
	depQueued := store.Deployment{
		ID: store.RandID("dep_"), Project: "shop", Env: "dev", Ref: "main",
		Source: "agent", State: stateQueued, Phase: stateQueued,
	}
	if err := f.st.CreateDeployment(depQueued); err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	inFlightDir := mkInFlight("shop", "dev")
	// A branch environment in flight: the branch directory is skipped, the
	// kind-level directory (the default env) is swept.
	envBranch, err := f.st.CreateEnvironment("shop", "dev", "feature-x", "lan")
	if err != nil {
		t.Fatalf("create branch environment: %v", err)
	}
	_ = envBranch
	depBranch := store.Deployment{
		ID: store.RandID("dep_"), Project: "shop", Env: "dev", Branch: "feature-x",
		Ref: "feature-x", Source: "agent", State: stateRunning, Phase: stateRunning,
	}
	if err := f.st.CreateDeployment(depBranch); err != nil {
		t.Fatalf("create branch deployment: %v", err)
	}
	branchDir := mkInFlight("shop", "dev", "feature-x")
	// other/preview: nothing in flight → swept.
	idleDir := mkInFlight("other", "preview")

	f.mgr.sweepTransientCredentials()

	if _, err := os.Stat(filepath.Join(inFlightDir, "docker-config")); err != nil {
		t.Error("the docker-config of the environment with the queued deployment was swept")
	}
	if _, err := os.Stat(filepath.Join(branchDir, "docker-config")); err != nil {
		t.Error("the docker-config of the branch environment with the running deployment was swept")
	}
	if _, err := os.Stat(filepath.Join(idleDir, "docker-config")); !os.IsNotExist(err) {
		t.Error("the idle environment's docker-config was not swept")
	}
}
