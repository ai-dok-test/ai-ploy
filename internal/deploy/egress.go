package deploy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"aiploy/internal/egress"
	"aiploy/internal/store"
)

// Egress allowlist (phase C3) — the rules themselves live in
// internal/egress; these hooks keep the pipeline free of iptables details.
//
// Contract:
//
//   - egressPreflight validates the allowlist of a manifest and checks that
//     the platform can enforce it (iptables AND ipset when an allowlist is
//     present); an error fails the deployment closed with egress_unavailable
//     before the build.
//   - egressReconcileEnv brings the chains of one environment in line with
//     the allowlist of its current deployment — the aiploy.yaml of that
//     commit, read with `git show <sha>:aiploy.yaml` without touching the
//     working tree — and the networks Docker actually has for the stack.
//     No allowlist (or one that cannot be determined: fail closed) removes
//     the chains of the environment.
//   - egressRemoveEnv drops the chains of a destroyed environment.
//   - EgressReconcileAll reconciles every live environment and returns the
//     number of environments whose rules changed. Called by the 60 s loop;
//     the startup reconciliation is covered by its first iteration (within
//     one interval after a restart).
//
// AIPLOY_EGRESS=false is a kill switch (like AIPLOY_BLUE_GREEN): it skips
// ALL enforcement — validation, tool checks, reconciliation and removal.
// Nothing is removed: an environment with an allowlist simply runs with the
// platform default rules (internet allowed, host/LAN/metadata blocked) and
// keeps its chains exactly as they are. Validation is skipped too, because
// the point of the switch is to get deployments through while the egress
// tooling is broken.
//
// Ownership: aiployd only ever touches AIPLOY-ENV (jumps for its own
// subnets), its own AIPLOY-ENV-<hash> sub-chains and its own
// aiploy-egress-<hash>* sets. install/firewall.sh creates AIPLOY-ENV only
// when it is missing and never flushes it (AIPLOY-ENV itself or any
// AIPLOY-ENV-* chain) and never destroys aiploy-egress-* sets — the jumps
// survive re-runs of the firewall script and restarts of the firewall unit
// (the timer runs it every ten minutes). The reconciliation loop repairs
// what Docker actually changes within one interval: moved or removed
// networks, changed subnets.
//
// Known limitations (docs/plan/phaseC.md §2.4): DNS tunneling through the
// platform resolver remains possible, the build phase is not filtered,
// hostname entries follow DNS with up to 60 s delay (the ipset timeout of
// 600 s keeps stale resolutions at most ten minutes), and port entries are
// TCP only (DNS needs UDP+TCP 53 and is covered by the dns_addr exception).
// Hostname entries are resolved through dns_addr — the same resolver the
// containers use — but answers can still differ between resolves for CDN
// hostnames (DNS variance, short TTLs): the container may get a different
// address than the last resolution aiployd put into the set. For such
// destinations CIDR entries are the reliable form.

// egressEnabled reports whether the kill switch is off.
func egressEnabled() bool { return os.Getenv("AIPLOY_EGRESS") != "false" }

// egressResolver is the hostname-resolution seam of the reconciliation.
type egressResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// egressLookupTimeout bounds a single hostname lookup: a resolver that does
// not answer must not hang the reconciliation loop.
const egressLookupTimeout = 5 * time.Second

// egressResolverFor returns the resolver the containers use: a Go resolver
// (PreferGo) whose Dial speaks to <dns_addr>:53 — the same resolver the
// containers reach through their `dns:` setting, so the ipset holds what the
// containers can actually resolve. Without a configured dns_addr the system
// resolver is used. Injectable for the tests.
var egressResolverFor = func(dnsAddr string) egressResolver {
	if dnsAddr == "" {
		return net.DefaultResolver
	}
	// An explicit port in dns_addr is kept (tests point the resolver at a
	// fake DNS server); a bare address gets port 53.
	server := dnsAddr
	if _, _, err := net.SplitHostPort(dnsAddr); err != nil {
		server = net.JoinHostPort(dnsAddr, "53")
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// The address argument is the system resolver from
			// /etc/resolv.conf — ignored: the containers resolve through
			// dns_addr, so the allowlist must too.
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		},
	}
}

// Seams for hermetic tests: the binary lookup of the preflight.
var egressLookPath = exec.LookPath

// egressToolsAvailable checks that the enforcement tools exist.
func egressToolsAvailable() error {
	for _, bin := range []string{"iptables", "ipset"} {
		if _, err := egressLookPath(bin); err != nil {
			return fmt.Errorf("%s is required to enforce egress.allow (%v)", bin, err)
		}
	}
	return nil
}

// egressPreflight validates the allowlist and checks the enforcement tools.
// A missing tool fails the deployment closed (egress_unavailable) before the
// build: a stack that asked for an allowlist must not start unfiltered.
func (m *Manager) egressPreflight(mf *Manifest) error {
	if !egressEnabled() {
		return nil
	}
	if len(mf.Egress.Allow) == 0 {
		return nil
	}
	if _, err := egress.ParseRules(mf.Egress.Allow); err != nil {
		return err
	}
	return egressToolsAvailable()
}

func (m *Manager) egressReconcileEnv(env *store.Environment) error {
	_, err := m.egressReconcileEnvCount(env)
	return err
}

// egressReconcileEnvCount reconciles one environment and reports whether
// its rules changed (see egress.Apply).
func (m *Manager) egressReconcileEnvCount(env *store.Environment) (int, error) {
	if !egressEnabled() {
		return 0, nil
	}
	if _, err := egressLookPath("iptables"); err != nil {
		return 0, fmt.Errorf("iptables is required for the egress reconciliation (%v)", err)
	}
	rules, err := m.egressRules(env)
	if err != nil {
		return 0, err
	}
	if len(rules) == 0 {
		// No allowlist (or none determinable): the chains of the environment
		// go — fail closed.
		return m.egressRemoveEnvCount(env)
	}
	if err := egressToolsAvailable(); err != nil {
		return 0, err
	}
	subnets, err := m.egressSubnets(env)
	if err != nil {
		return 0, err
	}
	if err := m.egressResolveHosts(rules); err != nil {
		// A hostname that does not resolve contributes no entries; its old
		// entries expire via the ipset timeout (that destination is blocked
		// — fail closed). The rest of the allowlist stays enforced.
		log.Printf("egress %s/%s: resolving hostnames: %v", env.Project, env.Kind, err)
	}
	chain := egress.EnvChain(env.Project, env.Kind, env.Branch)
	needed := egress.NeededSets(rules, env.Project, env.Kind, env.Branch)
	jumps, setNames := m.egressCurrentRules(env)
	plan := egress.PlanEnv(egress.EnvPlan{
		Project: env.Project,
		Kind:    env.Kind,
		Branch:  env.Branch,
		DNSAddr: m.cfg.DNSAddr,
		Rules:   rules,
		Subnets: subnets,
	})
	plan = append(plan, egress.PlanRemoveStaleJumps(chain, jumps, subnets)...)
	plan = append(plan, egress.PlanDestroySets(egress.StaleSets(setNames, needed))...)
	return egress.Apply(context.Background(), egress.RunnerFunc(egressRunner), plan)
}

// egressRunner adapts the pipeline runner (replaceable in tests) to the
// egress executor.
func egressRunner(ctx context.Context, bin string, args []string) (string, error) {
	return runCmdC(ctx, nil, "", bin, args...)
}

// egressRules reads the allowlist of the environment's current deployment:
// the aiploy.yaml of that commit, read out of git without touching the
// working tree (same pattern as the quota loop). Anything undeterminable —
// no current deployment, no SHA, unreadable manifest, unparsable allowlist —
// yields no rules, which makes the caller remove the chains (fail closed).
func (m *Manager) egressRules(env *store.Environment) ([]egress.Rule, error) {
	dep, ok := m.st.DeploymentByID(env.CurrentDeploymentID)
	if !ok || dep.SHA == "" || strings.HasPrefix(dep.SHA, "-") {
		return nil, nil
	}
	repoDir := m.checkoutDir(env.Project, env.Kind, env.Branch)
	out, err := runCmd(nil, repoDir, "git", "show", dep.SHA+":aiploy.yaml")
	if err != nil {
		return nil, nil
	}
	var mf Manifest
	if err := yaml.Unmarshal([]byte(out), &mf); err != nil {
		log.Printf("egress %s/%s: aiploy.yaml at %s is invalid, the chains are removed: %v",
			env.Project, env.Kind, shortSHA(dep.SHA), err)
		return nil, nil
	}
	if len(mf.Egress.Allow) == 0 {
		return nil, nil
	}
	rules, err := egress.ParseRules(mf.Egress.Allow)
	if err != nil {
		log.Printf("egress %s/%s: %v (the chains are removed)", env.Project, env.Kind, err)
		return nil, nil
	}
	return rules, nil
}

// egressSubnets discovers the subnets of every Docker network of the stack
// (the base project and both blue-green slots), by the compose project
// label. Networks without a subnet are an error: traffic on them would not
// be matched — and therefore not filtered.
func (m *Manager) egressSubnets(env *store.Environment) ([]string, error) {
	var subnets []string
	for _, name := range envVolumeProjects(env.Project, env.Kind, env.Branch) {
		out, err := runCmd(nil, "", "docker", "network", "ls",
			"--filter", "label=com.docker.compose.project="+name, "-q")
		if err != nil {
			return nil, fmt.Errorf("docker network ls (%s): %v", name, err)
		}
		for _, id := range strings.Fields(out) {
			inspected, err := runCmd(nil, "", "docker", "network", "inspect",
				"-f", "{{range .IPAM.Config}}{{.Subnet}}{{end}}", id)
			if err != nil {
				return nil, fmt.Errorf("docker network inspect %s: %v", id, err)
			}
			subnets = append(subnets, egress.ParseSubnets(inspected)...)
		}
	}
	return subnets, nil
}

// egressResolveHosts fills the resolved IPv4 addresses of the hostname
// rules, through the resolver the containers use (dns_addr, see
// egressResolverFor). Every A record is kept — the set holds all addresses
// the resolver returns. The errors of single names are collected and
// returned together; only the caller decides how to proceed (see
// egressReconcileEnvCount).
func (m *Manager) egressResolveHosts(rules []egress.Rule) error {
	resolver := egressResolverFor(m.cfg.DNSAddr)
	var errs []error
	for i := range rules {
		r := &rules[i]
		if r.Kind != egress.KindHost {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), egressLookupTimeout)
		addrs, err := resolver.LookupHost(ctx, r.Host)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Host, err))
			continue
		}
		for _, a := range addrs {
			if ip := net.ParseIP(strings.TrimSpace(a)); ip != nil && ip.To4() != nil {
				r.Resolved = append(r.Resolved, ip.String())
			}
		}
	}
	return errors.Join(errs...)
}

// egressCurrentRules reads the jumps of the environment's chain and the set
// names that exist right now — the inputs for the stale removals. A missing
// base chain (firewall.sh not run yet) yields nothing.
func (m *Manager) egressCurrentRules(env *store.Environment) ([][]string, []string) {
	chain := egress.EnvChain(env.Project, env.Kind, env.Branch)
	out, err := runCmd(nil, "", "iptables", "-w", "-S", egress.BaseChain)
	if err != nil {
		return nil, nil
	}
	jumps := egress.ParseJumpSpecs(out, egress.BaseChain, chain)
	names, err := runCmd(nil, "", "ipset", "list", "-name")
	if err != nil {
		return jumps, nil
	}
	return jumps, egress.SetsOfEnv(egress.ParseSetNames(names), env.Project, env.Kind, env.Branch)
}

func (m *Manager) egressRemoveEnv(env *store.Environment) error {
	_, err := m.egressRemoveEnvCount(env)
	return err
}

// egressRemoveEnvCount removes the rules of one environment and reports
// whether something was removed. The chain probe keeps environments without
// a chain command-free (the steady state of every stack without an
// allowlist: one -L probe, then nothing).
func (m *Manager) egressRemoveEnvCount(env *store.Environment) (int, error) {
	if !egressEnabled() {
		return 0, nil
	}
	if _, err := egressLookPath("iptables"); err != nil {
		return 0, fmt.Errorf("iptables is required for the egress reconciliation (%v)", err)
	}
	chain := egress.EnvChain(env.Project, env.Kind, env.Branch)
	if _, err := runCmd(nil, "", "iptables", "-w", "-n", "-L", chain); err != nil {
		// The chain does not exist. Orphaned sets (a crash between the
		// operations) are still destroyed; without names the call stays
		// command-free.
		_, setNames := m.egressCurrentRules(env)
		if len(setNames) == 0 {
			return 0, nil
		}
		return egress.Apply(context.Background(), egress.RunnerFunc(egressRunner), egress.PlanDestroySets(setNames))
	}
	jumps, setNames := m.egressCurrentRules(env)
	cmds := egress.PlanRemoveEnv(chain, jumps, setNames)
	return egress.Apply(context.Background(), egress.RunnerFunc(egressRunner), cmds)
}

// EgressReconcileAll reconciles every live environment and returns how many
// of them changed their rules. It takes the environment lock per
// environment (a deployment or a destroy holds it while it touches the same
// rules) and collects errors: one broken environment must not stop the
// others.
func (m *Manager) EgressReconcileAll() (int, error) {
	if !egressEnabled() {
		return 0, nil
	}
	envs, err := m.st.ListEnvironments()
	if err != nil {
		return 0, err
	}
	changed := 0
	var errs []error
	for i := range envs {
		env := envs[i]
		if env.DestroyedAt != "" {
			continue
		}
		lock := m.envLock(env.Project + "/" + env.Kind + "/" + env.Branch)
		lock.Lock()
		n, err := m.egressReconcileEnvCount(&env)
		lock.Unlock()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s/%s: %w", env.Project, env.Kind, err))
			continue
		}
		if n > 0 {
			changed++ // one environment whose rules changed
		}
	}
	return changed, errors.Join(errs...)
}

func egressRefreshInterval() time.Duration { return 60 * time.Second }
