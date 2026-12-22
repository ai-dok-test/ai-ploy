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

	"aiploy/internal/config"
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
// egressPreflight validates the allowlist of the incoming deployment
// against the pass's snapshot view of egress_allow_private.
func (m *Manager) egressPreflight(cfg config.Config, mf *Manifest) error {
	if !egressEnabled() {
		return nil
	}
	if len(mf.Egress.Allow) == 0 {
		return nil
	}
	if _, err := egress.ParseRules(mf.Egress.Allow, cfg.EgressAllowPrivateEnabled()); err != nil {
		return err
	}
	return egressToolsAvailable()
}

// egressReconcileEnv reconciles one environment against its current
// snapshot view (destroy path; the deployment thread passes its pass
// config through egressReconcileEnvWith).
func (m *Manager) egressReconcileEnv(env *store.Environment) error {
	return m.egressReconcileEnvWith(m.Cfg(), env)
}

// egressReconcileEnvWith is egressReconcileEnv with the pass's snapshot.
func (m *Manager) egressReconcileEnvWith(cfg config.Config, env *store.Environment) error {
	_, err := m.egressReconcileEnvCountWith(cfg, env, "")
	return err
}

// The state of the manifest read (see egressRules).
type egressRulesState int

const (
	// egressRulesKnown: the manifest was read; the rules carry the
	// allowlist (possibly empty = "no allowlist").
	egressRulesKnown egressRulesState = iota
	// egressRulesUnknown: not determinable (no current deployment, no SHA,
	// git error, unparsable manifest or allowlist) — the current rules stay
	// in place, their members are refreshed; logged and audited.
	egressRulesUnknown
	// egressRulesProtected: the manifest's allowlist contains an entry
	// overlapping a protected range and the opt-in is off — the installed
	// rules must not survive; the caller removes them (audited).
	egressRulesProtected
)

// egressReconcileEnvCount reconciles one environment against the allowlist
// of sha (or of its current deployment when sha is empty) and reports
// whether its rules changed (see egress.Apply). With the kill switch on it
// removes the environment's rules instead: the platform default applies.
// egressReconcileEnvCount reconciles against the current snapshot (the
// tests and the wrappers call this form).
func (m *Manager) egressReconcileEnvCount(env *store.Environment, sha string) (int, error) {
	return m.egressReconcileEnvCountWith(m.Cfg(), env, sha)
}

// egressReconcileEnvCountWith is egressReconcileEnvCount with the pass's
// snapshot view of egress_allow_private: one egress pass reconciles every
// environment against the configuration it started with.
func (m *Manager) egressReconcileEnvCountWith(cfg config.Config, env *store.Environment, sha string) (int, error) {
	if !egressEnabled() {
		// Kill switch: the rules go (chains, jumps, sets — once; the
		// steady state after removal is command-free).
		return m.egressRemoveEnvCount(env)
	}
	if _, err := egressLookPath("iptables"); err != nil {
		return 0, fmt.Errorf("iptables is required for the egress reconciliation (%v)", err)
	}
	rules, state := m.egressRules(cfg, env, sha)
	switch state {
	case egressRulesKnown:
		if len(rules) == 0 {
			// Determined: no egress key (or an empty allowlist) — the
			// chains of the environment go.
			return m.egressRemoveEnvCount(env)
		}
		return m.egressApplyRules(cfg, env, rules)
	case egressRulesProtected:
		// The opt-in is off and the manifest carries a protected entry: the
		// installed rules must not survive (they were built under the
		// opt-in) — removed, audited in egressRules.
		return m.egressRemoveEnvCount(env)
	default:
		// Unknown (git error, unparsable file, no current deployment): keep
		// the current rules untouched and REFRESH their installed members —
		// without the refresh they would expire after ten minutes and a
		// persistent unknown would degrade to drop-everything.
		return m.egressRefreshSetMembers(env)
	}
}

// egressReconcilePreHealth reconciles the environment for the INCOMING
// deployment right after its up commands, before the health check: the
// first deployment of an allowlisted stack must not run unfiltered until
// after the switch. The applied rules are the UNION of the incoming and the
// current allowlist (merge by entry identity) — the serving slot is never
// narrowed by the pre-health reconcile. With an incoming allowlist that is
// empty or not determinable, it does nothing: the current rules keep
// serving until the post-success reconcile applies the new state. It also
// records the commit whose up last started (the loop reconciles the running
// stack; the memory falls back to the last good deployment after a restart).
func (m *Manager) egressReconcilePreHealth(cfg config.Config, env *store.Environment, sha string) error {
	egressSetRunningSHA(env.ID, sha)
	newRules, state := m.egressRules(cfg, env, sha)
	if state != egressRulesKnown || len(newRules) == 0 {
		return nil
	}
	rules := newRules
	oldRules, oldState := m.egressRules(cfg, env, "")
	if oldState == egressRulesKnown && len(oldRules) > 0 {
		rules = egress.MergeRules(newRules, oldRules)
	}
	// Old state unknown/protected/no current deployment: the incoming rules
	// are applied as they are (a first deployment has no old rules; a
	// failing restore is covered by the failure and abort paths).
	_, err := m.egressApplyRules(cfg, env, rules)
	return err
}

// egressApplyRules brings the environment's rules in line with the given
// (already validated) rules: sets, chain, jumps, stale removals.
func (m *Manager) egressApplyRules(cfg config.Config, env *store.Environment, rules []egress.Rule) (int, error) {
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
	privateUsed, rerr := m.egressResolveHosts(cfg, env, rules)
	if rerr != nil {
		// A hostname that does not resolve contributes no entries; its old
		// entries expire via the ipset timeout (that destination is blocked
		// — fail closed). The rest of the allowlist stays enforced.
		log.Printf("egress %s/%s: resolving hostnames: %v", env.Project, env.Kind, rerr)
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

// egressRefreshSetMembers refreshes the installed members of the
// environment's existing sets (entry timeout 600): the rules-unknown path
// does not run a plan through the executor, so without the refresh the
// members would expire and a persistent unknown would degrade to
// drop-everything after ten minutes. A set that no longer exists is not an
// error; chains and jumps are not touched.
func (m *Manager) egressRefreshSetMembers(env *store.Environment) (int, error) {
	_, setNames := m.egressCurrentRules(env)
	if len(setNames) == 0 {
		return 0, nil
	}
	var cmds []egress.Command
	for _, set := range setNames {
		out, err := runCmd(nil, "", "ipset", "list", set)
		if err != nil {
			continue
		}
		cmds = append(cmds, egress.PlanRefreshMembers(set, egress.ParseSetMembers(out))...)
	}
	if len(cmds) == 0 {
		return 0, nil
	}
	return egress.Apply(context.Background(), egress.RunnerFunc(egressRunner), cmds)
}

// egressRestoreLastGood reconciles the environment against the allowlist of
// its last good deployment (the one that served before the failed one) and
// resets the running-SHA memory to it: after a blue-green failure teardown
// the serving slot runs the old version, and the loop must not re-apply the
// failed deployment's rules. Used by the blue-green failure path and the
// abort path.
func (m *Manager) egressRestoreLastGood(cfg config.Config, env *store.Environment) {
	dep, ok := m.st.DeploymentByID(env.CurrentDeploymentID)
	if !ok || dep.SHA == "" {
		return // nothing determinable: the loop keeps refreshing the members
	}
	egressSetRunningSHA(env.ID, dep.SHA)
	if _, err := m.egressReconcileEnvCountWith(cfg, env, dep.SHA); err != nil {
		log.Printf("egress %s/%s: restoring the rules of %s: %v", env.Project, env.Kind, shortSHA(dep.SHA), err)
	}
}

// egressRunner adapts the pipeline runner (replaceable in tests) to the
// egress executor.
func egressRunner(ctx context.Context, bin string, args []string) (string, error) {
	return runCmdC(ctx, nil, "", bin, args...)
}

// egressRules reads the allowlist the environment's rules must follow: the
// aiploy.yaml of the incoming commit sha — or, with an empty sha, of the
// commit whose up last started (the running stack; the memory falls back to
// the current deployment's commit after a restart) — read out of git without
// touching the working tree (same pattern as the quota loop).
//
// The state tells the caller what to do:
//
//   - egressRulesKnown: the manifest was read; the rules carry the allowlist
//     (possibly empty = "remove the chains").
//   - egressRulesUnknown: not determinable (no current deployment, no SHA,
//     git error, unparsable manifest or allowlist) — the caller keeps the
//     CURRENT rules and refreshes their members; a transient git failure or
//     a corrupted manifest must not silently disable filtering. Logged
//     loudly every pass; audited as egress.rules_unknown (system token,
//     <project>/<kind>, 503) at most once per ten minutes per environment.
//   - egressRulesProtected: the allowlist contains an entry overlapping a
//     protected range and the opt-in is off — the installed rules must not
//     survive; the caller removes them. Audited as egress.rules_protected
//     (403).
func (m *Manager) egressRules(cfg config.Config, env *store.Environment, sha string) ([]egress.Rule, egressRulesState) {
	resource := env.Project + "/" + env.Kind
	unknown := func(why, detail string) ([]egress.Rule, egressRulesState) {
		return nil, m.egressAuditRulesUnknown(env, why, detail)
	}
	target := sha
	if target == "" {
		if running, ok := egressRunningSHA(env.ID); ok {
			target = running
		} else {
			dep, ok := m.st.DeploymentByID(env.CurrentDeploymentID)
			if !ok {
				return unknown("no current deployment", env.CurrentDeploymentID)
			}
			target = dep.SHA
		}
	}
	if target == "" || strings.HasPrefix(target, "-") {
		return unknown("no commit", target)
	}
	repoDir := m.checkoutDir(env.Project, env.Kind, env.Branch)
	out, err := m.git(context.Background(), nil, repoDir, "show", target+":aiploy.yaml")
	if err != nil {
		return unknown("git show failed", target)
	}
	var mf Manifest
	if err := yaml.Unmarshal([]byte(out), &mf); err != nil {
		return unknown("aiploy.yaml is invalid", fmt.Sprintf("%s: %v", shortSHA(target), err))
	}
	if len(mf.Egress.Allow) == 0 {
		return nil, egressRulesKnown
	}
	rules, err := egress.ParseRules(mf.Egress.Allow, cfg.EgressAllowPrivateEnabled())
	if err != nil {
		var typed *egress.TypedError
		if errors.As(err, &typed) && typed.Code == "egress_rule_protected" {
			// The opt-in is off and the manifest carries a protected entry:
			// the rules must not survive via the unknown path — the caller
			// removes them.
			log.Printf("egress %s: the manifest carries a protected entry and the opt-in is off — the rules are removed (%s)", resource, typed.Msg)
			m.st.Audit("system", "egress.rules_protected", resource, http.StatusForbidden, typed.Msg)
			return nil, egressRulesProtected
		}
		return unknown("the allowlist is invalid", fmt.Sprintf("%s: %v", shortSHA(target), err))
	}
	return rules, egressRulesKnown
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
func (m *Manager) egressResolveHosts(cfg config.Config, env *store.Environment, rules []egress.Rule) ([]string, error) {
	allowPrivate := cfg.EgressAllowPrivateEnabled()
	resolver := egressResolverFor(cfg.DNSAddr)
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
	// One egress pass reads the snapshot once at its start (phase D):
	// every environment of this pass is reconciled against the same view
	// of egress_allow_private.
	cfg := m.Cfg()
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
			n, err = m.egressReconcileEnvCountWith(cfg, &env, "")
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

// The running-SHA memory (LATER 4 of the fix pass): the commit whose up
// last started per environment. The loop reconciles the RUNNING stack —
// after a failed in-place deployment the new containers keep running while
// the current deployment is still the last good one. In-memory: after a
// restart the memory is empty and the last good deployment applies.
var (
	egressRunningSHAMu sync.Mutex
	egressRunningSHAs  = map[string]string{} // environment id -> commit
)

func egressSetRunningSHA(envID, sha string) {
	egressRunningSHAMu.Lock()
	defer egressRunningSHAMu.Unlock()
	egressRunningSHAs[envID] = sha
}

func egressRunningSHA(envID string) (string, bool) {
	egressRunningSHAMu.Lock()
	defer egressRunningSHAMu.Unlock()
	sha, ok := egressRunningSHAs[envID]
	return sha, ok
}

// The audit throttle of egress.rules_unknown (LATER 5): a persistent
// unknown would otherwise write an audit row on every 60 s pass (1440 rows
// a day per environment) — at most one row per ten minutes and environment,
// the log line runs every pass.
var (
	egressUnknownAuditMu sync.Mutex
	egressUnknownAuditAt = map[string]time.Time{} // environment id -> last audit
)

// egressAuditRulesUnknown logs loudly and writes the egress.rules_unknown
// audit row, throttled to once per ten minutes per environment.
func (m *Manager) egressAuditRulesUnknown(env *store.Environment, why, detail string) egressRulesState {
	resource := env.Project + "/" + env.Kind
	log.Printf("egress %s: the rules are UNKNOWN (%s: %s) — the current rules stay in place, their members are refreshed", resource, why, detail)
	egressUnknownAuditMu.Lock()
	last, seen := egressUnknownAuditAt[env.ID]
	now := time.Now()
	if !seen || now.Sub(last) >= 10*time.Minute {
		egressUnknownAuditAt[env.ID] = now
		egressUnknownAuditMu.Unlock()
		m.st.Audit("system", "egress.rules_unknown", resource, http.StatusServiceUnavailable, why+": "+detail)
		return egressRulesUnknown
	}
	egressUnknownAuditMu.Unlock()
	return egressRulesUnknown
}
