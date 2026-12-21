package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Naming and planning of the per-environment egress rules (phase C3).
//
// Ownership: aiployd owns the base chain AIPLOY-ENV (created by
// install/firewall.sh, which never flushes AIPLOY-ENV-* chains or destroys
// aiploy-egress-* sets) and — per environment — the sub-chain
// AIPLOY-ENV-<hash> and the sets aiploy-egress-<hash>[…]. The hash is the
// SHA-256 of "project/kind/branch" cut to 10 hex characters: long enough to
// make collisions irrelevant at platform scale, short enough to keep every
// name inside its limit (iptables chain ≤ 28 characters, ipset name ≤ 31
// characters, even with the "-p<port>" suffix).

const (
	// BaseChain is the environment dispatch chain inside DOCKER-USER.
	BaseChain = "AIPLOY-ENV"
	// ipTimeout is the timeout (seconds) of every ipset entry: entries that
	// are not refreshed by a reconciliation expire by themselves (fail
	// closed after at most ten minutes).
	ipTimeout = "600"
)

// EnvHash is the stable short hash of an environment identity.
func EnvHash(project, kind, branch string) string {
	sum := sha256.Sum256([]byte(project + "/" + kind + "/" + branch))
	return hex.EncodeToString(sum[:])[:10]
}

// EnvChain is the sub-chain of one environment.
func EnvChain(project, kind, branch string) string {
	return BaseChain + "-" + EnvHash(project, kind, branch)
}

// SetBase is the base ipset of one environment (entries without a port).
func SetBase(project, kind, branch string) string {
	return "aiploy-egress-" + EnvHash(project, kind, branch)
}

// PortSetName is the ipset of the entries restricted to TCP <port>.
func PortSetName(base string, port int) string {
	return base + "-p" + strconv.Itoa(port)
}

// SetsOfEnv filters existing set names (as printed by `ipset list -name`) to
// those of one environment: its base set and its "-p<port>" sets. Sets of
// other hashes are never returned — removal is scoped per environment.
func SetsOfEnv(existing []string, project, kind, branch string) []string {
	base := SetBase(project, kind, branch)
	var out []string
	for _, name := range existing {
		if name == base {
			out = append(out, name)
			continue
		}
		rest, found := strings.CutPrefix(name, base)
		if !found || !strings.HasPrefix(rest, "-p") {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(rest, "-p")); err == nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// NeededSets returns the ipset names an allowlist needs: the base set only
// when entries without a port exist, and one set per restricted port.
// Environments with entries but no usable resolutions still need their sets
// (the entries expire, the sets stay).
func NeededSets(rules []Rule, project, kind, branch string) []string {
	base := SetBase(project, kind, branch)
	baseUsed := false
	ports := map[int]bool{}
	for _, r := range rules {
		if r.Port == 0 {
			baseUsed = true
			continue
		}
		ports[r.Port] = true
	}
	var out []string
	if baseUsed {
		out = append(out, base)
	}
	for p := range ports {
		out = append(out, PortSetName(base, p))
	}
	sort.Strings(out)
	return out
}

// StaleSets returns the environment's sets that the new plan does not need
// anymore (both inputs come from SetsOfEnv / NeededSets).
func StaleSets(existing, needed []string) []string {
	keep := map[string]bool{}
	for _, n := range needed {
		keep[n] = true
	}
	var out []string
	for _, n := range existing {
		if !keep[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// Command is one planned iptables/ipset invocation. Args never contain
// whitespace (every value is parsed or validated), so String() renders the
// exact command line.
type Command struct {
	Bin  string
	Args []string
	// IgnoreError marks commands that are expected to fail in the steady
	// state (a -N for an existing chain, a destroy for an already deleted
	// set). Their failure is not an error of the plan.
	IgnoreError bool
	// Fallback runs when the command fails. It implements the "-C … || -I …"
	// idempotency of the jumps: the check failing means the jump is absent.
	Fallback *Command
}

// String renders the command line (for logs and tests).
func (c Command) String() string {
	return strings.TrimSpace(c.Bin + " " + strings.Join(c.Args, " "))
}

// EnvPlan is the planning input for one environment: the parsed allowlist
// (host rules with resolved addresses) and the subnets of every Docker
// network of the stack (base project and both blue-green slots).
type EnvPlan struct {
	Project string
	Kind    string
	Branch  string
	// DNSAddr is the resolver the DNS exception accepts (UDP and TCP 53)
	// and — as <dns_addr>:53 — the resolver the hostname entries are
	// resolved through, so the sets hold what the containers can actually
	// resolve. Empty means: no DNS exception inside the chain.
	DNSAddr string
	Rules   []Rule
	Subnets []string
}

// PlanEnv produces the complete command sequence that brings one
// environment's egress rules in line with the input. The sequence is
// idempotent: the same input yields the same commands, jumps are checked
// before they are inserted and every ipset operation carries -exist. Only
// the base chain's jumps for this environment's subnets, this environment's
// sub-chain and this environment's sets are touched — never AIPLOY-INPUT,
// never AIPLOY-FWD, never another environment's chains or sets.
//
// Order inside the sub-chain (fixed): conntrack established/related, DNS to
// dns_addr (UDP+TCP 53), the base set, one rule per port set (TCP), DROP.
func PlanEnv(p EnvPlan) []Command {
	chain := EnvChain(p.Project, p.Kind, p.Branch)
	base := SetBase(p.Project, p.Kind, p.Branch)

	// The entries per set (base set = entries without a port).
	entriesBySet := map[string][]string{}
	for _, r := range p.Rules {
		entries := r.Entries()
		if len(entries) == 0 {
			continue
		}
		set := base
		if r.Port != 0 {
			set = PortSetName(base, r.Port)
		}
		entriesBySet[set] = append(entriesBySet[set], entries...)
	}
	for set, entries := range entriesBySet {
		sort.Strings(entries)
		entriesBySet[set] = entries
	}
	needed := NeededSets(p.Rules, p.Project, p.Kind, p.Branch)

	var cmds []Command
	// Sets first: the chain rules reference them.
	for _, set := range needed {
		cmds = append(cmds, createSet(set))
		cmds = append(cmds, addEntries(set, entriesBySet[set])...)
	}

	// The sub-chain: create-or-flush, then the rules in fixed order.
	cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-N", chain}, IgnoreError: true})
	cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-F", chain}})
	cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-A", chain,
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}})
	if p.DNSAddr != "" {
		cmds = append(cmds,
			Command{Bin: "iptables", Args: []string{"-w", "-A", chain, "-d", p.DNSAddr, "-p", "udp", "--dport", "53", "-j", "ACCEPT"}},
			Command{Bin: "iptables", Args: []string{"-w", "-A", chain, "-d", p.DNSAddr, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"}},
		)
	}
	if entries := entriesBySet[base]; len(entries) > 0 {
		cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-A", chain,
			"-m", "set", "--match-set", base, "dst", "-j", "ACCEPT"}})
	}
	var ports []int
	for _, set := range needed {
		if set == base {
			continue
		}
		rest, _ := strings.CutPrefix(set, base)
		if n, err := strconv.Atoi(strings.TrimPrefix(rest, "-p")); err == nil {
			ports = append(ports, n)
		}
	}
	sort.Ints(ports)
	for _, port := range ports {
		cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-A", chain,
			"-m", "set", "--match-set", PortSetName(base, port), "dst",
			"-p", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT"}})
	}
	cmds = append(cmds, Command{Bin: "iptables", Args: []string{"-w", "-A", chain, "-j", "DROP"}})

	// The jumps: one per subnet of the stack, at the top of AIPLOY-ENV, so
	// the environment chain is evaluated before AIPLOY-FWD.
	for _, subnet := range dedupeSorted(p.Subnets) {
		check := Command{Bin: "iptables", Args: []string{"-w", "-C", BaseChain, "-s", subnet, "-j", chain}}
		insert := Command{Bin: "iptables", Args: []string{"-w", "-I", BaseChain, "1", "-s", subnet, "-j", chain}}
		check.Fallback = &insert
		cmds = append(cmds, check)
	}
	return cmds
}

// PlanRemoveEnv produces the commands that remove one environment's rules
// completely (destroy, or an allowlist that is gone): the subnet jumps out
// of the base chain, the sub-chain itself and the given sets. Every command
// tolerates absence — a removal that runs twice must not fail.
func PlanRemoveEnv(chain string, jumpSpecs [][]string, setNames []string) []Command {
	cmds := PlanRemoveStaleJumps(chain, jumpSpecs, nil)
	cmds = append(cmds,
		Command{Bin: "iptables", Args: []string{"-w", "-F", chain}, IgnoreError: true},
		Command{Bin: "iptables", Args: []string{"-w", "-X", chain}, IgnoreError: true},
	)
	return append(cmds, PlanDestroySets(setNames)...)
}

// PlanRemoveStaleJumps removes the jumps of one environment whose subnet is
// no longer among the stack's networks (a Docker restart can change
// subnets). With empty subnets every jump of the environment is stale.
func PlanRemoveStaleJumps(chain string, jumpSpecs [][]string, subnets []string) []Command {
	current := map[string]bool{}
	for _, s := range subnets {
		current[s] = true
	}
	var cmds []Command
	for _, spec := range jumpSpecs {
		if len(spec) >= 2 && spec[0] == "-s" && !current[spec[1]] {
			cmds = append(cmds, Command{Bin: "iptables", Args: append([]string{"-w", "-D", BaseChain}, spec...)})
		}
	}
	return cmds
}

// PlanDestroySets destroys the given sets. Absence is tolerated: a second
// destroy (or a destroyed set after a crash) is not an error.
func PlanDestroySets(setNames []string) []Command {
	cmds := make([]Command, 0, len(setNames))
	for _, name := range setNames {
		cmds = append(cmds, Command{Bin: "ipset", Args: []string{"destroy", name}, IgnoreError: true})
	}
	return cmds
}

// ParseJumpSpecs extracts from `iptables -S <chain>` output every rule of
// <chain> that jumps to <target>, as the argument list for `iptables -D`
// (e.g. ["-s","172.18.0.0/16","-j","AIPLOY-ENV-x"]). Rules of other targets
// are ignored: the reconciliation never deletes another environment's jump.
func ParseJumpSpecs(output, chain, target string) [][]string {
	var out [][]string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		rest, found := strings.CutPrefix(line, "-A ")
		if !found {
			continue
		}
		chainName, rule, found := strings.Cut(rest, " ")
		if !found || chainName != chain {
			continue
		}
		fields := strings.Fields(rule)
		if len(fields) >= 2 && fields[len(fields)-2] == "-j" && fields[len(fields)-1] == target {
			out = append(out, fields)
		}
	}
	return out
}

// ParseSetNames parses `ipset list -name` output (one set name per line).
func ParseSetNames(output string) []string {
	var out []string
	for _, line := range strings.Split(output, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// subnetRE matches IPv4 CIDRs (see ParseSubnets).
var subnetRE = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}`)

// ParseSubnets extracts the IPv4 subnets from a `docker network inspect`
// output. The -f template of the reconciliation concatenates the subnets of
// several IPAM configs without a separator, so the parser scans instead of
// splitting on whitespace.
func ParseSubnets(output string) []string {
	return subnetRE.FindAllString(output, -1)
}

// MergeRules merges two rule lists by entry identity (network or hostname
// plus port): the union, the first list wins on duplicates. It is the
// planning input of the pre-health reconcile: the union of the incoming and
// the current allowlist is never narrower than the rules the serving slot
// currently runs under.
func MergeRules(a, b []Rule) []Rule {
	seen := map[string]bool{}
	var out []Rule
	for _, list := range [][]Rule{a, b} {
		for _, r := range list {
			id := r.CIDR
			if r.Kind == KindHost {
				id = r.Host
			}
			key := fmt.Sprintf("%d|%d|%s", r.Kind, r.Port, id)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}

// ParseSetMembers parses `ipset list <set>` output: the members are the
// non-empty lines after the "Members:" header.
func ParseSetMembers(output string) []string {
	var out []string
	inMembers := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "Members:" {
			inMembers = true
			continue
		}
		if inMembers && line != "" {
			out = append(out, line)
		}
	}
	return out
}

// PlanRefreshMembers plans the (re-)add of every installed member with the
// entry timeout — the refresh of an environment whose allowlist cannot be
// determined (the members must not expire while the rules stay in place).
func PlanRefreshMembers(set string, members []string) []Command {
	return addEntries(set, members)
}

// createSet plans the create of one hash:net set with the entry timeout.
// -exist makes the create idempotent (an existing set keeps its members).
func createSet(name string) Command {
	return Command{Bin: "ipset", Args: []string{"create", "-exist", name, "hash:net", "timeout", ipTimeout}}
}

// addEntries plans the (re-)add of every entry with the timeout: -exist
// refreshes the timeout of an existing member, so entries that are not
// refreshed by a reconciliation expire by themselves.
func addEntries(set string, entries []string) []Command {
	cmds := make([]Command, 0, len(entries))
	for _, e := range entries {
		cmds = append(cmds, Command{Bin: "ipset", Args: []string{"add", "-exist", set, e, "timeout", ipTimeout}})
	}
	return cmds
}

// dedupeSorted removes empty strings and duplicates and sorts (the order of
// the jumps and entries must be stable).
func dedupeSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
