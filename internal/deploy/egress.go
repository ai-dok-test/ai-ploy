package deploy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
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
// AIPLOY_EGRESS=false is a kill switch (like AIPLOY_BLUE_GREEN): the
// enforcement is off and every environment's egress rules are REMOVED —
// chains, jumps and sets, once (leaving them in place would blackhole the
// allowlisted stacks within ten minutes: the chain's final DROP stays while
// the ipset entries expire). The platform default applies afterwards:
// internet allowed, host/LAN/metadata blocked. Validation is skipped too,
// because the point of the switch is to get deployments through while the
// egress tooling is broken.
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
//
// Protected ranges (phase C3 fix pass): an allowlist entry whose network
// overlaps 10/8, 172.16/12, 192.168/16 or 169.254/16 is rejected with
// egress_rule_protected — an ACCEPT in the environment chain (evaluated
// before AIPLOY-FWD and before Docker's isolation) would make the LAN, the
// cloud metadata endpoint and foreign stacks reachable again. Resolved
// hostname addresses inside a protected range are dropped from the set.
// The platform-side opt-in is egress_allow_private (default false, env
// AIPLOY_EGRESS_ALLOW_PRIVATE); the reconciliation audits the use of such
// entries as egress.private_allowed the first time an environment uses one.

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
// An allowlist problem is a typed error (invalid_egress_rule /
// egress_rule_protected — the pipeline fails the deployment with that code);
// a missing tool is plain tooling (egress_unavailable). Either way the
// deployment fails closed before the build: a stack that asked for an
// allowlist must not start unfiltered.
func (m *Manager) egressPreflight(mf *Manifest) error {
	if !egressEnabled() {
		return nil
	}
	if len(mf.Egress.Allow) == 0 {
		return nil
	}
	if _, err := egress.ParseRules(mf.Egress.Allow, m.cfg.EgressAllowPrivateEnabled()); err != nil {
		return err
	}
	return egressToolsAvailable()
}

func (m *Manager) egressReconcileEnv(env *store.Environment) error {
	_, err := m.egressReconcileEnvCount(env, "")
	return err
}

// egressReconcileSHA reconciles an environment against the allowlist of a
// specific commit (the incoming deployment, before the health check — the
// first deployment of an allowlisted stack must not run unfiltered until
// after the switch).
func (m *Manager) egressReconcileSHA(env *store.Environment, sha string) error {
	_, err := m.egressReconcileEnvCount(env, sha)
	return err
}

// egressReconcileEnvCount reconciles one environment against the allowlist
// of sha (or of its current deployment when sha is empty) and reports
// whether its rules changed (see egress.Apply). With the kill switch on it
// removes the environment's rules instead: the platform default applies.
func (m *Manager) egressReconcileEnvCount(env *store.Environment, sha string) (int, error) {
	if !egressEnabled() {
		// Kill switch: the rules go (chains, jumps, sets — once; the
		// steady state after removal is command-free).
		return m.egressRemoveEnvCount(env)
	}
	if _, err := egressLookPath("iptables"); err != nil {
		return 0, fmt.Errorf("iptables is required for the egress reconciliation (%v)", err)
	}
	rules, known := m.egressRules(env, sha)
	if !known {
		// The manifest is not determinable (no current deployment, no SHA,
		// git error, unparsable file): keep the current rules untouched —
		// a transient failure must not silently disable filtering. Logged
		// and audited by egressRules.
		return 0, nil
	}
	if len(rules) == 0 {
		// Determined: no egress key (or an empty allowlist) — the chains of
		// the environment go.
		return m.egressRemoveEnvCount(env)
	}
	if err := egressToolsAvailable(); err != nil {
		return 0, err
	}
	// Protected-range entries are only possible with the platform opt-in —
	// audit their use the first time this environment uses one.
	m.egressAuditPrivateOnce(env, egressPrivateEntries(rules))
	subnets, err := m.egressSubnets(env)
	if err != nil {
		return 0, err
	}
	privateUsed, rerr := m.egressResolveHosts(env, rules)
	if rerr != nil {
		// A hostname that does not resolve contributes no entries; its old
		// entries expire via the ipset timeout (that destination is blocked
		// — fail closed). The rest of the allowlist stays enforced.
		log.Printf("egress %s/%s: resolving hostnames: %v", env.Project, env.Kind, err)
	}
	m.egressAuditPrivateOnce(env, privateUsed)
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

// egressRules reads the allowlist the environment's rules must follow: the
// aiploy.yaml of the incoming commit sha — or, with an empty sha, of the
// current deployment's commit — read out of git without touching the working
// tree (same pattern as the quota loop).
//
// The bool reports whether the manifest was determinable:
//
//   - read, no egress key (or an empty allowlist) → (nil, true): the caller
//     removes the chains.
//   - no current deployment / no SHA / git error / unparsable manifest /
//     unparsable allowlist → (nil, false): the caller keeps the CURRENT
//     rules untouched — a transient git failure or a corrupted manifest
//     must not silently disable filtering. Logged loudly and audited as
//     egress.rules_unknown (system token, <project>/<kind>, 503) once per
//     reconcile.
func (m *Manager) egressRules(env *store.Environment, sha string) ([]egress.Rule, bool) {
	resource := env.Project + "/" + env.Kind
	unknown := func(why string, detail string) ([]egress.Rule, bool) {
		log.Printf("egress %s: the rules are UNKNOWN (%s: %s) — the current rules stay in place", resource, why, detail)
		m.st.Audit("system", "egress.rules_unknown", resource, http.StatusServiceUnavailable, why+": "+detail)
		return nil, false
	}
	target := sha
	if target == "" {
		dep, ok := m.st.DeploymentByID(env.CurrentDeploymentID)
		if !ok {
			return unknown("no current deployment", env.CurrentDeploymentID)
		}
		target = dep.SHA
	}
	if target == "" || strings.HasPrefix(target, "-") {
		return unknown("no commit", target)
	}
	repoDir := m.checkoutDir(env.Project, env.Kind, env.Branch)
	out, err := runCmd(nil, repoDir, "git", "show", target+":aiploy.yaml")
	if err != nil {
		return unknown("git show failed", target)
	}
	var mf Manifest
	if err := yaml.Unmarshal([]byte(out), &mf); err != nil {
		return unknown("aiploy.yaml is invalid", fmt.Sprintf("%s: %v", shortSHA(target), err))
	}
	if len(mf.Egress.Allow) == 0 {
		return nil, true
	}
	rules, err := egress.ParseRules(mf.Egress.Allow, m.cfg.EgressAllowPrivateEnabled())
	if err != nil {
		return unknown("the allowlist is invalid", fmt.Sprintf("%s: %v", shortSHA(target), err))
	}
	return rules, true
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
// the resolver returns — except addresses inside a protected range: they are
// DROPPED with a log line (an ACCEPT for them would open the LAN, the cloud
// metadata endpoint or foreign stacks again). With the platform opt-in
// (egress_allow_private) such addresses are kept and their entry identities
// are returned for the egress.private_allowed audit. The errors of single
// names are collected and returned together; only the caller decides how to
// proceed (see egressReconcileEnvCount).
func (m *Manager) egressResolveHosts(env *store.Environment, rules []egress.Rule) ([]string, error) {
	allowPrivate := m.cfg.EgressAllowPrivateEnabled()
	resolver := egressResolverFor(m.cfg.DNSAddr)
	var errs []error
	var privateUsed []string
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
		private := false
		for _, a := range addrs {
			ip := net.ParseIP(strings.TrimSpace(a))
			if ip == nil || ip.To4() == nil {
				continue
			}
			rng, prot := egress.IPProtected(ip.String())
			switch {
			case prot && !allowPrivate:
				log.Printf("egress %s/%s: %s resolved to %s inside the protected range %s — dropped from the set (egress_allow_private=false)",
					env.Project, env.Kind, r.Host, ip, rng)
				continue
			case prot:
				private = true
			}
			r.Resolved = append(r.Resolved, ip.String())
		}
		if private {
			privateUsed = append(privateUsed, egressRuleIdentity(*r))
		}
	}
	return privateUsed, errors.Join(errs...)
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
// allowlist — and of the kill switch after the removal: one -L probe, then
// nothing).
func (m *Manager) egressRemoveEnvCount(env *store.Environment) (int, error) {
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
// of them changed their rules. With the kill switch on it removes every
// environment's rules instead (once — afterwards the pass is command-free).
// It takes the environment lock per environment (a deployment or a destroy
// holds it while it touches the same rules) and collects errors: one broken
// environment must not stop the others.
func (m *Manager) EgressReconcileAll() (int, error) {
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
		var n int
		var err error
		if egressEnabled() {
			n, err = m.egressReconcileEnvCount(&env, "")
		} else {
			n, err = m.egressRemoveEnvCount(&env)
		}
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

// egressRuleIdentity is the stable identity of an allowlist entry for the
// audit resource: the normalized network or hostname, with the port when
// restricted.
func egressRuleIdentity(r egress.Rule) string {
	id := r.CIDR
	if r.Kind == egress.KindHost {
		id = r.Host
	}
	if r.Port > 0 {
		id += ":" + strconv.Itoa(r.Port)
	}
	return id
}

// egressPrivateEntries returns the identities of the CIDR entries whose
// network overlaps a protected range (possible only with the platform
// opt-in; ParseRules rejects them otherwise).
func egressPrivateEntries(rules []egress.Rule) []string {
	var out []string
	for _, r := range rules {
		if r.Kind != egress.KindCIDR {
			continue
		}
		if _, prot := egress.OverlapsProtectedCIDR(r.CIDR); prot {
			out = append(out, egressRuleIdentity(r))
		}
	}
	return out
}

// egressPrivateAudited remembers the (environment, entry) pairs whose
// egress.private_allowed audit row was already written, so the opt-in use is
// audited once — "the first time an environment uses such an entry" — and
// not on every 60 s pass. In-memory: after a restart the next use of the
// entry is audited once again.
var (
	egressPrivateAuditMu sync.Mutex
	egressPrivateAudited = map[string]bool{}
)

// egressAuditPrivateOnce writes the egress.private_allowed audit rows
// (system token, resource <project>/<kind>#<entry>) for the entries an
// environment uses that overlap a protected range — once per environment
// and entry.
func (m *Manager) egressAuditPrivateOnce(env *store.Environment, entries []string) {
	if len(entries) == 0 {
		return
	}
	sort.Strings(entries)
	resource := env.Project + "/" + env.Kind
	egressPrivateAuditMu.Lock()
	defer egressPrivateAuditMu.Unlock()
	for _, entry := range entries {
		key := env.ID + "|" + entry
		if egressPrivateAudited[key] {
			continue
		}
		egressPrivateAudited[key] = true
		m.st.Audit("system", "egress.private_allowed", resource+"#"+entry, http.StatusOK, "")
		log.Printf("egress %s: entry %s overlaps a protected range (egress_allow_private=true)", resource, entry)
	}
}
