package egress

import (
	"strings"
	"testing"
)

// Planning (phase C3): the exact iptables/ipset command lines for a sample
// environment (two networks, a CIDR entry, a hostname entry, two
// port-specific entries), the DNS exception, the conntrack rule, the final
// DROP — and proof that nothing outside the environment's own chains and
// sets is touched.

// sampleRules is the sample allowlist: a CIDR, a hostname (any port), a
// hostname restricted to TCP 443 and a CIDR restricted to TCP 5432.
func sampleRules() []Rule {
	rules, err := ParseRules([]string{"203.0.113.0/24", "github.com", "github.com:443", "198.51.100.0/24:5432"}, false)
	if err != nil {
		panic(err)
	}
	for i := range rules {
		if rules[i].Kind == KindHost {
			// As resolved by aiployd: two IPv4 addresses and one IPv6
			// address (which must never reach a set).
			rules[i].Resolved = []string{"140.82.112.3", "140.82.113.3", "2606:50de:0:1::1"}
		}
	}
	return rules
}

// sampleLines are the exact command lines of the sample environment
// (shop/beta, no branch, DNS 10.10.10.5, subnets of two networks).
func sampleLines() []string {
	h := EnvHash("shop", "beta", "")
	return []string{
		// The base set (the entries without a port: the resolved IPv4
		// addresses of github.com and the CIDR, sorted; the IPv6 address is
		// gone).
		"ipset create -exist aiploy-egress-" + h + " hash:net timeout 600",
		"ipset add -exist aiploy-egress-" + h + " 140.82.112.3/32 timeout 600",
		"ipset add -exist aiploy-egress-" + h + " 140.82.113.3/32 timeout 600",
		"ipset add -exist aiploy-egress-" + h + " 203.0.113.0/24 timeout 600",
		// The port sets (443 for github.com, 5432 for the CIDR).
		"ipset create -exist aiploy-egress-" + h + "-p443 hash:net timeout 600",
		"ipset add -exist aiploy-egress-" + h + "-p443 140.82.112.3/32 timeout 600",
		"ipset add -exist aiploy-egress-" + h + "-p443 140.82.113.3/32 timeout 600",
		"ipset create -exist aiploy-egress-" + h + "-p5432 hash:net timeout 600",
		"ipset add -exist aiploy-egress-" + h + "-p5432 198.51.100.0/24 timeout 600",
		// The sub-chain: create-or-flush, conntrack, DNS, entries, DROP.
		"iptables -w -N AIPLOY-ENV-" + h,
		"iptables -w -F AIPLOY-ENV-" + h,
		"iptables -w -A AIPLOY-ENV-" + h + " -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -d 10.10.10.5 -p udp --dport 53 -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -d 10.10.10.5 -p tcp --dport 53 -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -m set --match-set aiploy-egress-" + h + " dst -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -m set --match-set aiploy-egress-" + h + "-p443 dst -p tcp --dport 443 -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -m set --match-set aiploy-egress-" + h + "-p5432 dst -p tcp --dport 5432 -j ACCEPT",
		"iptables -w -A AIPLOY-ENV-" + h + " -j DROP",
		// One jump per subnet (checked first, inserted at position 1 when
		// absent — the fallback carries the -I).
		"iptables -w -C AIPLOY-ENV -s 172.18.0.0/16 -j AIPLOY-ENV-" + h,
		"iptables -w -C AIPLOY-ENV -s 192.168.16.0/20 -j AIPLOY-ENV-" + h,
	}
}

func TestPlanEnvSampleEnvironment(t *testing.T) {
	cmds := PlanEnv(EnvPlan{
		Project: "shop",
		Kind:    "beta",
		Branch:  "",
		DNSAddr: "10.10.10.5",
		Rules:   sampleRules(),
		Subnets: []string{"192.168.16.0/20", "172.18.0.0/16"},
	})
	var lines []string
	for _, c := range cmds {
		lines = append(lines, c.String())
	}
	want := sampleLines()
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("planned commands differ from the expected sequence:\n--- got ---\n%s\n--- want ---\n%s",
			strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	// The two -C checks carry the -I fallback at position 1 of AIPLOY-ENV.
	fallbacks := 0
	for _, c := range cmds {
		if c.Fallback == nil {
			continue
		}
		fallbacks++
		if got, want := c.Fallback.String(),
			"iptables -w -I AIPLOY-ENV 1 -s "+subnetOf(c.String())+" -j "+EnvChain("shop", "beta", ""); got != want {
			t.Errorf("fallback = %q, want %q", got, want)
		}
	}
	if fallbacks != 2 {
		t.Errorf("got %d jump checks with fallback, want 2", fallbacks)
	}
}

// subnetOf extracts the -s subnet of a -C jump line (test helper).
func subnetOf(line string) string {
	for i, a := range strings.Fields(line) {
		if a == "-s" {
			return strings.Fields(line)[i+1]
		}
	}
	return ""
}

// Nothing outside the environment's own chain, its jumps and its sets is
// touched: no AIPLOY-INPUT, no AIPLOY-FWD rules, no flush of AIPLOY-ENV
// itself, no sets of another hash, and the only mutating op on the base
// chain is the (-C with) -I fallback.
func TestPlanEnvTouchesOnlyItsOwnRules(t *testing.T) {
	other := EnvChain("other", "dev", "feature-x")
	cmds := PlanEnv(EnvPlan{
		Project: "shop", Kind: "beta", Branch: "",
		DNSAddr: "10.10.10.5",
		Rules:   sampleRules(),
		Subnets: []string{"172.18.0.0/16"},
	})
	own := EnvChain("shop", "beta", "")
	for _, c := range cmds {
		line := c.String()
		switch {
		case strings.Contains(line, "AIPLOY-INPUT"), strings.Contains(line, "AIPLOY-FWD"):
			t.Errorf("plan touches a platform chain: %s", line)
		case strings.Contains(line, " -X "), strings.Contains(line, " -D "):
			t.Errorf("plan deletes something: %s", line)
		case strings.Contains(line, "ipset") && !strings.Contains(line, "aiploy-egress-"+EnvHash("shop", "beta", "")):
			t.Errorf("plan touches a foreign ipset: %s", line)
		case strings.Contains(line, other):
			t.Errorf("plan touches another environment's chain: %s", line)
		}
	}
	// The flush targets the sub-chain only, never the base chain.
	for _, c := range cmds {
		if len(c.Args) > 2 && c.Args[1] == "-F" && c.Args[2] != own {
			t.Errorf("plan flushes %s instead of only %s", c.Args[2], own)
		}
	}
}

// Without a DNS address there is no DNS exception; without portless entries
// the base set and its rule are absent.
func TestPlanEnvOptionalParts(t *testing.T) {
	h := EnvHash("shop", "beta", "")
	rules, err := ParseRules([]string{"github.com:443"}, false)
	if err != nil {
		t.Fatalf("ParseRules: %v", err)
	}
	rules[0].Resolved = []string{"140.82.112.3"}
	cmds := PlanEnv(EnvPlan{Project: "shop", Kind: "beta", Rules: rules, Subnets: []string{"172.18.0.0/16"}})
	var lines []string
	for _, c := range cmds {
		lines = append(lines, c.String())
	}
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "--dport 53") {
		t.Error("without a DNS address the plan must not contain a DNS exception")
	}
	if strings.Contains(joined, "aiploy-egress-"+h+" ") && !strings.Contains(joined, "aiploy-egress-"+h+"-p443 ") {
		t.Error("without portless entries the plan must not use the base set")
	}
	if strings.Contains(joined, "--match-set aiploy-egress-"+h+" dst -j ACCEPT") {
		t.Error("without portless entries the plan must not contain the base accept rule")
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "iptables -w -A") && strings.HasSuffix(line, "dst -j ACCEPT") {
			t.Errorf("a rule without a port set accepted everything: %s", line)
		}
	}
	// The conntrack rule and the final DROP are always there.
	conntrack, drop := false, false
	for _, line := range lines {
		if strings.Contains(line, "--ctstate ESTABLISHED,RELATED") {
			conntrack = true
		}
		if strings.HasSuffix(line, " -j DROP") {
			drop = true
		}
	}
	if !conntrack || !drop {
		t.Errorf("conntrack rule (%v) or DROP (%v) missing:\n%s", conntrack, drop, joined)
	}
	// The DROP is the last chain rule (before the jumps).
	for i, line := range lines {
		if strings.HasSuffix(line, " -j DROP") {
			for _, later := range lines[i+1:] {
				if strings.HasPrefix(later, "iptables -w -A") {
					t.Errorf("a rule follows the DROP: %s", later)
				}
			}
			break
		}
	}
}

// Naming: the hash is deterministic and distinct per identity, the chain and
// set names stay inside the iptables/ipset length limits (chain ≤ 28, ipset
// ≤ 31 — even with the "-p65535" suffix).
func TestNames(t *testing.T) {
	a := EnvHash("shop", "beta", "")
	b := EnvHash("shop", "beta", "feature-x")
	if a == b {
		t.Fatalf("hash collision between shop/beta and shop/beta@feature-x: %s", a)
	}
	if a != EnvHash("shop", "beta", "") {
		t.Error("the hash is not deterministic")
	}
	chain := EnvChain("shop", "beta", "feature-x")
	if chain != "AIPLOY-ENV-"+b {
		t.Errorf("EnvChain = %q, want AIPLOY-ENV-%s", chain, b)
	}
	if len(chain) > 28 {
		t.Errorf("chain name %q is longer than 28 characters", chain)
	}
	base := SetBase("shop", "beta", "feature-x")
	if base != "aiploy-egress-"+b {
		t.Errorf("SetBase = %q, want aiploy-egress-%s", base, b)
	}
	if got := PortSetName(base, 65535); got != base+"-p65535" {
		t.Errorf("PortSetName = %q", got)
	}
	if len(PortSetName(base, 65535)) > 31 {
		t.Errorf("set name %q is longer than 31 characters", PortSetName(base, 65535))
	}
}

// SetsOfEnv/StaleSets scope removal per environment.
func TestSetScoping(t *testing.T) {
	base := SetBase("shop", "beta", "")
	foreign := []string{"aiploy-egress-ffffffffffff", "aiploy-egress-ffffffffffff-p443", "unrelated"}
	existing := append([]string{base, base + "-p443", base + "-p5432"}, foreign...)
	got := SetsOfEnv(existing, "shop", "beta", "")
	want := []string{base, base + "-p443", base + "-p5432"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("SetsOfEnv = %v, want %v", got, want)
	}
	// A name that only shares the prefix (no numeric port) is not ours.
	if got := SetsOfEnv([]string{base + "-pxyz", base + "-extra"}, "shop", "beta", ""); len(got) != 0 {
		t.Errorf("SetsOfEnv returned non-port names: %v", got)
	}
	rules, err := ParseRules([]string{"203.0.113.0/24"}, false)
	if err != nil {
		t.Fatalf("ParseRules: %v", err)
	}
	if got := StaleSets(want, NeededSets(rules, "shop", "beta", "")); strings.Join(got, ",") != strings.Join([]string{base + "-p443", base + "-p5432"}, ",") {
		t.Errorf("StaleSets = %v, want the two port sets", got)
	}
}

func TestParseJumpSpecs(t *testing.T) {
	out := `-P INPUT ACCEPT
-A AIPLOY-ENV -s 172.18.0.0/16 -j AIPLOY-ENV-aaaaaaaaaa
-A AIPLOY-ENV -s 10.99.0.0/24 -j AIPLOY-ENV-bbbbbbbbbb
-A AIPLOY-ENV -s 172.19.0.0/16 -j AIPLOY-ENV-cccccccccc
-A DOCKER-USER -i br-+ -j AIPLOY-FWD
`
	got := ParseJumpSpecs(out, "AIPLOY-ENV", "AIPLOY-ENV-aaaaaaaaaa")
	if len(got) != 1 {
		t.Fatalf("got %d specs, want 1", len(got))
	}
	if strings.Join(got[0], " ") != "-s 172.18.0.0/16 -j AIPLOY-ENV-aaaaaaaaaa" {
		t.Errorf("spec = %v", got[0])
	}
	if got := ParseJumpSpecs(out, "AIPLOY-ENV", "AIPLOY-ENV-zzzzzzzzzz"); len(got) != 0 {
		t.Errorf("unknown target returned specs: %v", got)
	}
}

func TestParseSubnets(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"172.18.0.0/16\n", []string{"172.18.0.0/16"}},
		{"172.18.0.0/16", []string{"172.18.0.0/16"}},
		// Several IPAM configs are concatenated without a separator.
		{"172.18.0.0/16192.168.16.0/20", []string{"172.18.0.0/16", "192.168.16.0/20"}},
		{"", nil},
		{"no subnets here", nil},
	}
	for _, c := range cases {
		got := ParseSubnets(c.in)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("ParseSubnets(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// Removal planning: jumps first, then flush + delete of the chain, then the
// sets; everything tolerates absence.
func TestPlanRemoveEnv(t *testing.T) {
	chain := EnvChain("shop", "beta", "")
	specs := [][]string{
		{"-s", "172.18.0.0/16", "-j", chain},
		{"-s", "192.168.16.0/20", "-j", chain},
	}
	cmds := PlanRemoveEnv(chain, specs, []string{SetBase("shop", "beta", ""), PortSetName(SetBase("shop", "beta", ""), 443)})
	var lines []string
	for _, c := range cmds {
		line := c.String()
		lines = append(lines, line)
		op := c.Args[0]
		if op == "-w" && len(c.Args) > 1 {
			op = c.Args[1]
		}
		// The -D of a jump we just read from -S is strict (a failing -D
		// means the state changed under us); everything else tolerates
		// absence, a removal that runs twice must not fail.
		if !c.IgnoreError && op != "-D" {
			t.Errorf("removal command %q must tolerate absence", line)
		}
	}
	want := []string{
		"iptables -w -D AIPLOY-ENV -s 172.18.0.0/16 -j " + chain,
		"iptables -w -D AIPLOY-ENV -s 192.168.16.0/20 -j " + chain,
		"iptables -w -F " + chain,
		"iptables -w -X " + chain,
		"ipset destroy aiploy-egress-" + EnvHash("shop", "beta", ""),
		"ipset destroy aiploy-egress-" + EnvHash("shop", "beta", "") + "-p443",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("removal plan differs:\n--- got ---\n%s\n--- want ---\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// Stale jump removal keeps jumps whose subnet still exists.
func TestPlanRemoveStaleJumps(t *testing.T) {
	chain := EnvChain("shop", "beta", "")
	specs := [][]string{
		{"-s", "172.18.0.0/16", "-j", chain},
		{"-s", "10.99.0.0/24", "-j", chain},
	}
	cmds := PlanRemoveStaleJumps(chain, specs, []string{"172.18.0.0/16", "172.19.0.0/16"})
	if len(cmds) != 1 {
		t.Fatalf("got %d removals, want 1", len(cmds))
	}
	if got := cmds[0].String(); got != "iptables -w -D AIPLOY-ENV -s 10.99.0.0/24 -j "+chain {
		t.Errorf("removal = %q", got)
	}
}

// ParseSetMembers reads the members of `ipset list <set>` output (the lines
// after the "Members:" header) — the input of the member refresh in the
// rules-unknown path.
func TestParseSetMembers(t *testing.T) {
	out := `Name: aiploy-egress-x
Type: hash:net
Revision: 5
Header: family inet hashsize 1024 maxelem 65536 timeout 600
Size in memory: 1234
References: 1
Members:
1.2.3.4
203.0.113.0/24
`
	got := ParseSetMembers(out)
	if strings.Join(got, "|") != "1.2.3.4|203.0.113.0/24" {
		t.Errorf("members = %v", got)
	}
	if got := ParseSetMembers("Name: x\nMembers:\n"); len(got) != 0 {
		t.Errorf("empty member list parsed to %v", got)
	}
}

// PlanRefreshMembers plans the timeout refresh of installed members.
func TestPlanRefreshMembers(t *testing.T) {
	cmds := PlanRefreshMembers("aiploy-egress-x", []string{"1.2.3.4", "203.0.113.0/24"})
	var lines []string
	for _, c := range cmds {
		lines = append(lines, c.String())
	}
	want := []string{
		"ipset add -exist aiploy-egress-x 1.2.3.4 timeout 600",
		"ipset add -exist aiploy-egress-x 203.0.113.0/24 timeout 600",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("refresh commands:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
