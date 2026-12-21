package egress

import (
	"errors"
	"strings"
	"testing"
)

// Parsing of the egress.allow entries (phase C3): every accepted form, every
// rejected form, duplicates, the port range and the IPv6 refusal.

func TestParseRulesAcceptsEveryForm(t *testing.T) {
	rules, err := ParseRules([]string{
		"1.1.1.1/32",          // CIDR /32
		"203.0.113.0/24",      // CIDR
		"203.0.113.0/24:5432", // CIDR with TCP port
		"1.2.3.4",             // bare IP (= /32)
		"1.2.3.4:443",         // bare IP with TCP port
		"github.com",          // hostname
		"GitHub.COM:443",      // hostname (normalized to lower case) with port
		"api.example.com:8443",
		"  github.io  ", // whitespace around the entry
	}, false)
	if err != nil {
		t.Fatalf("ParseRules: %v", err)
	}
	if len(rules) != 9 {
		t.Fatalf("got %d rules, want 9", len(rules))
	}
	type want struct {
		kind RuleKind
		cidr string
		host string
		port int
	}
	cases := []want{
		{KindCIDR, "1.1.1.1/32", "", 0},
		{KindCIDR, "203.0.113.0/24", "", 0},
		{KindCIDR, "203.0.113.0/24", "", 5432},
		{KindCIDR, "1.2.3.4/32", "", 0},
		{KindCIDR, "1.2.3.4/32", "", 443},
		{KindHost, "", "github.com", 0},
		{KindHost, "", "github.com", 443},
		{KindHost, "", "api.example.com", 8443},
		{KindHost, "", "github.io", 0},
	}
	for i, w := range cases {
		r := rules[i]
		if r.Kind != w.kind {
			t.Errorf("rule %d (%q): kind = %d, want %d", i, r.Raw, r.Kind, w.kind)
		}
		if r.CIDR != w.cidr {
			t.Errorf("rule %d (%q): cidr = %q, want %q", i, r.Raw, r.CIDR, w.cidr)
		}
		if r.Host != w.host {
			t.Errorf("rule %d (%q): host = %q, want %q", i, r.Raw, r.Host, w.host)
		}
		if r.Port != w.port {
			t.Errorf("rule %d (%q): port = %d, want %d", i, r.Raw, r.Port, w.port)
		}
	}
}

// The full port range 1–65535 is accepted; 0 and 65536 are rejected.
func TestParseRulesPortRange(t *testing.T) {
	for _, port := range []string{"1", "80", "65535"} {
		if _, err := ParseRules([]string{"github.com:" + port}, false); err != nil {
			t.Errorf("port %s must be accepted: %v", port, err)
		}
	}
	for _, port := range []string{"0", "65536", "99999", "-1", "abc", ""} {
		_, err := ParseRules([]string{"github.com:" + port}, false)
		if err == nil {
			t.Errorf("port %q must be rejected", port)
			continue
		}
		if !strings.Contains(err.Error(), "invalid_egress_rule") {
			t.Errorf("port %q: error %v does not name invalid_egress_rule", port, err)
		}
	}
}

func TestParseRulesRejections(t *testing.T) {
	cases := []struct {
		entry string
		want  string // a substring the error must contain
	}{
		{"", "empty entry"},
		{"   ", "empty entry"},
		{"https://github.com", "URL"},
		{"http://10.0.0.0/8", "URL"},
		{"github.com/api", "not a valid CIDR"},
		{"1.2.3.4/33", "not a valid CIDR"},
		{"1.2.3.4/24x", "not a valid CIDR"},
		{"10.0.0.0//8", "not a valid CIDR"},
		{"fe80::1", "IPv6 is not supported"},
		{"2001:db8::5", "IPv6 is not supported"},
		{"2001:db8::5:443", "IPv6 is not supported"},
		{"fe80::/64", "IPv6 is not supported"},
		{"::/0", "IPv6 is not supported"},
		{"*.example.com", "not a valid hostname"},
		{"github_com", "not a valid hostname"},
		{"a..b.com", "not a valid hostname"},
		{"-bad.com", "not a valid hostname"},
		{"bad-.com", "not a valid hostname"},
		{"localhost", "not a valid hostname"},
		{"git hub.com", "not a valid hostname"},
		{"github.com;", "not a valid hostname"},
		{"github.com:", "colons are only allowed"},
	}
	for _, c := range cases {
		_, err := ParseRules([]string{c.entry}, false)
		if err == nil {
			t.Errorf("%q must be rejected", c.entry)
			continue
		}
		if !strings.Contains(err.Error(), "invalid_egress_rule") {
			t.Errorf("%q: error does not name invalid_egress_rule: %v", c.entry, err)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %q does not contain %q", c.entry, err, c.want)
		}
	}
}

// Duplicates (after normalization) are rejected with a precise error.
func TestParseRulesRejectsDuplicates(t *testing.T) {
	cases := [][]string{
		{"1.1.1.1", "1.1.1.1/32"}, // a bare IP normalizes to the same /32
		{"203.0.113.0/24", "203.0.113.0/24"},
		{"github.com", "github.com"},
		{"GitHub.com", "github.com"}, // host names are case-insensitive
		{"github.com:443", "github.com:443"},
		{"198.51.100.0/24:5432", "198.51.100.0/24:5432"},
	}
	for _, entries := range cases {
		_, err := ParseRules(entries, false)
		if err == nil {
			t.Errorf("%v must be rejected as duplicate", entries)
			continue
		}
		if !strings.Contains(err.Error(), "duplicate of") {
			t.Errorf("%v: error %v does not name the duplicate", entries, err)
		}
	}
	// The same host with different ports is not a duplicate.
	if _, err := ParseRules([]string{"github.com:443", "github.com:8443"}, false); err != nil {
		t.Errorf("github.com:443 and github.com:8443 must both be accepted: %v", err)
	}
	// The same CIDR with and without a port is not a duplicate.
	if _, err := ParseRules([]string{"203.0.113.0/24", "203.0.113.0/24:5432"}, false); err != nil {
		t.Errorf("203.0.113.0/24 and 203.0.113.0/24:5432 must both be accepted: %v", err)
	}
}

// Protected ranges (BLOCKER of the fix pass): an entry whose network
// overlaps 10/8, 172.16/12, 192.168/16 or 169.254/16 would open the LAN,
// the cloud metadata endpoint or foreign stacks again (AIPLOY-ENV is
// evaluated before AIPLOY-FWD and before Docker's isolation) — rejected
// with egress_rule_protected naming the entry and the range. The
// platform-side opt-in accepts them.
func TestParseRulesProtectedRanges(t *testing.T) {
	protected := []struct {
		entry string
		rng   string
	}{
		{"0.0.0.0/0", "10.0.0.0/8"},
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"10.20.0.0/16", "10.0.0.0/8"},
		{"10.1.2.3", "10.0.0.0/8"},
		{"10.1.2.3:5432", "10.0.0.0/8"},
		{"172.16.5.0/24", "172.16.0.0/12"},
		{"172.31.255.255/32", "172.16.0.0/12"},
		{"192.168.1.1", "192.168.0.0/16"},
		{"192.168.0.0/16", "192.168.0.0/16"},
		{"169.254.169.254", "169.254.0.0/16"},
		{"169.254.169.254/32", "169.254.0.0/16"},
	}
	for _, c := range protected {
		_, err := ParseRules([]string{c.entry}, false)
		if err == nil {
			t.Errorf("%q must be rejected (protected range)", c.entry)
			continue
		}
		var typed *TypedError
		if !errors.As(err, &typed) || typed.Code != "egress_rule_protected" {
			t.Errorf("%q: error %v is not egress_rule_protected", c.entry, err)
			continue
		}
		if !strings.Contains(err.Error(), c.rng) {
			t.Errorf("%q: error does not name the range %s: %v", c.entry, c.rng, err)
		}
		if !strings.Contains(err.Error(), c.entry) {
			t.Errorf("%q: error does not name the entry: %v", c.entry, err)
		}
	}
	// IPv6 entries keep their own distinct message (not protected).
	_, err := ParseRules([]string{"fe80::1"}, false)
	var typed *TypedError
	if !errors.As(err, &typed) || typed.Code != "invalid_egress_rule" {
		t.Errorf("fe80::1: error %v, want invalid_egress_rule (IPv6)", err)
	}
	// Non-overlapping entries are accepted.
	for _, entry := range []string{"1.1.1.1/32", "8.8.8.0/24", "203.0.113.7", "1.0.0.0/8", "9.9.9.9:443", "github.com"} {
		if _, err := ParseRules([]string{entry}, false); err != nil {
			t.Errorf("%q must be accepted: %v", entry, err)
		}
	}
	// A protected entry right NEXT to a range does not overlap.
	for _, entry := range []string{"9.0.0.0/8", "172.32.0.0/16", "192.169.0.0/16", "169.255.0.0/16", "11.0.0.0/8"} {
		if _, err := ParseRules([]string{entry}, false); err != nil {
			t.Errorf("%q (adjacent to a protected range) must be accepted: %v", entry, err)
		}
	}
	// The platform opt-in accepts protected entries.
	rules, err := ParseRules([]string{"10.20.0.0/16", "169.254.169.254/32", "192.168.1.1"}, true)
	if err != nil {
		t.Fatalf("opt-in must accept protected entries: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("opt-in rules = %d, want 3", len(rules))
	}
	// Generic parse errors stay invalid_egress_rule (typed).
	_, err = ParseRules([]string{"not a hostname!"}, false)
	if !errors.As(err, &typed) || typed.Code != "invalid_egress_rule" {
		t.Errorf("parse error %v is not typed invalid_egress_rule", err)
	}
}

func TestRuleEntries(t *testing.T) {
	cidr := Rule{Kind: KindCIDR, CIDR: "10.20.0.0/16"}
	if got := cidr.Entries(); len(got) != 1 || got[0] != "10.20.0.0/16" {
		t.Errorf("CIDR entries = %v, want [10.20.0.0/16]", got)
	}
	host := Rule{Kind: KindHost, Resolved: []string{"140.82.112.3", "140.82.112.3", "2606:4700::1", "not-an-ip"}}
	got := host.Entries()
	if len(got) != 1 || got[0] != "140.82.112.3/32" {
		t.Errorf("host entries = %v, want [140.82.112.3/32] (dedup, IPv4 only)", got)
	}
	unresolved := Rule{Kind: KindHost}
	if got := unresolved.Entries(); len(got) != 0 {
		t.Errorf("unresolved host entries = %v, want none", got)
	}
}
