package egress

import (
	"strings"
	"testing"
)

// Parsing of the egress.allow entries (phase C3): every accepted form, every
// rejected form, duplicates, the port range and the IPv6 refusal.

func TestParseRulesAcceptsEveryForm(t *testing.T) {
	rules, err := ParseRules([]string{
		"1.1.1.1/32",        // CIDR /32
		"10.20.0.0/16",      // CIDR
		"10.20.0.0/16:5432", // CIDR with TCP port
		"1.2.3.4",           // bare IP (= /32)
		"1.2.3.4:443",       // bare IP with TCP port
		"github.com",        // hostname
		"GitHub.COM:443",    // hostname (normalized to lower case) with port
		"api.example.com:8443",
		"  github.io  ", // whitespace around the entry
	})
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
		{KindCIDR, "10.20.0.0/16", "", 0},
		{KindCIDR, "10.20.0.0/16", "", 5432},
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
		if _, err := ParseRules([]string{"github.com:" + port}); err != nil {
			t.Errorf("port %s must be accepted: %v", port, err)
		}
	}
	for _, port := range []string{"0", "65536", "99999", "-1", "abc", ""} {
		_, err := ParseRules([]string{"github.com:" + port})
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
		_, err := ParseRules([]string{c.entry})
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
		{"10.20.0.0/16", "10.20.0.0/16"},
		{"github.com", "github.com"},
		{"GitHub.com", "github.com"}, // host names are case-insensitive
		{"github.com:443", "github.com:443"},
		{"10.0.0.0/8:5432", "10.0.0.0/8:5432"},
	}
	for _, entries := range cases {
		_, err := ParseRules(entries)
		if err == nil {
			t.Errorf("%v must be rejected as duplicate", entries)
			continue
		}
		if !strings.Contains(err.Error(), "duplicate of") {
			t.Errorf("%v: error %v does not name the duplicate", entries, err)
		}
	}
	// The same host with different ports is not a duplicate.
	if _, err := ParseRules([]string{"github.com:443", "github.com:8443"}); err != nil {
		t.Errorf("github.com:443 and github.com:8443 must both be accepted: %v", err)
	}
	// The same CIDR with and without a port is not a duplicate.
	if _, err := ParseRules([]string{"10.20.0.0/16", "10.20.0.0/16:5432"}); err != nil {
		t.Errorf("10.20.0.0/16 and 10.20.0.0/16:5432 must both be accepted: %v", err)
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
