// Package egress implements the per-environment egress allowlist (phase C3):
// the parsing of the aiploy.yaml `egress.allow` entries, the pure planning
// of the iptables/ipset command lines and a small executor behind an
// interface, so tests run against a fake instead of a real firewall.
//
// Enforcement model: aiployd owns the dispatch chain AIPLOY-ENV (jumped from
// DOCKER-USER before AIPLOY-FWD; bootstrapped by install/firewall.sh, which
// never touches anything else of this scheme) and — per environment — the
// sub-chain AIPLOY-ENV-<hash> plus the ipset sets aiploy-egress-<hash>*.
// Inside the sub-chain: established/related accept, DNS to dns_addr, the
// allow entries, then DROP. IPv4 only: the platform runs Docker with
// ipv6:false, IPv6 entries are rejected at parse time.
//
// Known limitations (docs/plan/phaseC.md §2.4): DNS tunneling through the
// platform resolver remains possible, the build phase is not filtered,
// hostname entries follow DNS with up to 60 s delay (entries carry an ipset
// timeout, so stale resolutions expire by themselves). Port entries are TCP
// only; DNS needs UDP and TCP 53 and is covered by the dns_addr exception.
// aiployd resolves hostname entries through dns_addr — the same resolver the
// containers use (a Go resolver dialing <dns_addr>:53; the system resolver
// when no dns_addr is configured) — but answers can still differ between
// resolves for CDN hostnames (DNS variance, short TTLs): a container may get
// an address other than the last one aiployd put into the set. For such
// destinations CIDR entries are the reliable form.
package egress

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// RuleKind distinguishes the two allowlist entry forms.
type RuleKind int

const (
	// KindCIDR is an IPv4 address or CIDR ("1.1.1.1/32", "10.20.0.0/16",
	// "1.2.3.4"). A bare address is stored as a /32.
	KindCIDR RuleKind = iota
	// KindHost is a fully qualified hostname ("github.com") that aiployd
	// resolves into the ipset at reconciliation time.
	KindHost
)

// Rule is one parsed egress.allow entry.
type Rule struct {
	// Raw is the entry as written in aiploy.yaml.
	Raw string
	// Kind selects how the entry is enforced.
	Kind RuleKind
	// CIDR is the normalized network for KindCIDR ("10.20.0.0/16",
	// "1.2.3.4/32").
	CIDR string
	// Host is the lower-case hostname for KindHost (without the port).
	Host string
	// Port restricts the entry to TCP <Port> (0 = every port; these entries
	// live in the base set and are accepted without a port match).
	Port int
	// Resolved carries the IPv4 addresses a hostname resolved to. It is
	// filled by the reconciliation and is planning input only.
	Resolved []string
}

// ParseRules parses and validates the egress.allow entries of a manifest.
// A rejected entry aborts with invalid_egress_rule and a precise reason —
// the caller (egressPreflight) turns that into a failed deployment, so a
// typo never silently enforces less than the author wrote. Duplicates (after
// normalization) are rejected too: a repeated entry is a configuration
// mistake the author should see, not noise to drop quietly.
func ParseRules(entries []string) ([]Rule, error) {
	var out []Rule
	seen := map[string]string{} // normalized identity -> first raw entry
	for _, raw := range entries {
		r, err := parseRule(raw)
		if err != nil {
			return nil, err
		}
		id := r.CIDR
		if r.Kind == KindHost {
			id = r.Host
		}
		id = fmt.Sprintf("%d|%d|%s", r.Kind, r.Port, id)
		if prev, dup := seen[id]; dup {
			return nil, invalidRule(raw, fmt.Sprintf("duplicate of %q", prev))
		}
		seen[id] = raw
		out = append(out, r)
	}
	return out, nil
}

// parseRule parses one entry:
//
//	IPv4 CIDR          10.20.0.0/16          (optionally :port for TCP)
//	IPv4 address       1.2.3.4               (a /32, optionally :port)
//	hostname           github.com            (optionally :port for TCP)
//
// Anything else is rejected. A trailing ":port" counts only when the entry
// has exactly one colon and the suffix is purely digits — an IPv6 literal
// always has several colons and must not lose its tail — and the port must
// be in 1–65535.
func parseRule(raw string) (Rule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Rule{}, invalidRule(raw, "empty entry")
	}
	hostPart, port := s, 0
	if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Count(s, ":") == 1 {
		if p, err := strconv.Atoi(s[i+1:]); err == nil {
			if p < 1 || p > 65535 {
				return Rule{}, invalidRule(raw, fmt.Sprintf("port %d out of range (1-65535)", p))
			}
			hostPart, port = s[:i], p
		}
	}
	if ip := net.ParseIP(hostPart); ip != nil {
		if ip.To4() == nil {
			return Rule{}, ipv6Rule(raw)
		}
		return Rule{Raw: raw, Kind: KindCIDR, CIDR: ip.String() + "/32", Port: port}, nil
	}
	if strings.Contains(hostPart, "://") {
		return Rule{}, invalidRule(raw, "looks like a URL — write a hostname (github.com) or a CIDR (10.20.0.0/16)")
	}
	if strings.Contains(hostPart, "/") {
		ip, ipnet, err := net.ParseCIDR(hostPart)
		if err != nil {
			return Rule{}, invalidRule(raw, "not a valid CIDR (example: 10.20.0.0/16)")
		}
		if ip.To4() == nil {
			return Rule{}, ipv6Rule(raw)
		}
		return Rule{Raw: raw, Kind: KindCIDR, CIDR: ipnet.String(), Port: port}, nil
	}
	if strings.Contains(hostPart, ":") {
		// Not an IP, not a CIDR: an IPv6 fragment the parser could not split
		// (or garbage).
		return Rule{}, invalidRule(raw, "not an IPv4 address or CIDR (colons are only allowed before a :port suffix)")
	}
	if !validHostname(hostPart) {
		return Rule{}, invalidRule(raw, "not a valid hostname (labels of letters, digits and hyphens, fully qualified with at least one dot)")
	}
	return Rule{Raw: raw, Kind: KindHost, Host: strings.ToLower(strings.TrimSuffix(hostPart, ".")), Port: port}, nil
}

// validHostname checks the hostname charset of an allowlist entry: labels of
// letters, digits and hyphens, and at least one dot — a single label would be
// resolved over the search domains of the host, which the allowlist must not
// depend on.
func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Entries returns the ipset members of the rule. A host rule contributes its
// resolved IPv4 addresses (normalized to /32, duplicates removed); a host
// without resolutions contributes nothing — its old entries expire via the
// ipset timeout, which is exactly the fail-closed behavior.
func (r Rule) Entries() []string {
	if r.Kind == KindCIDR {
		return []string{r.CIDR}
	}
	seen := map[string]bool{}
	var out []string
	for _, ip := range r.Resolved {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil || p.To4() == nil {
			continue // IPv6 addresses never enter the sets (ipv6:false)
		}
		s := p.String() + "/32"
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// invalidRule is the parse error for a rejected entry.
func invalidRule(raw, why string) error {
	return fmt.Errorf("invalid_egress_rule: %q — %s (allowed: an IPv4 CIDR like 10.20.0.0/16, a bare IPv4 address, or a fully qualified hostname like github.com, each with an optional :port for TCP)", raw, why)
}

// ipv6Rule is the parse error for IPv6 entries.
func ipv6Rule(raw string) error {
	return fmt.Errorf("invalid_egress_rule: %q — IPv6 is not supported (the platform runs Docker with ipv6:false); use an IPv4 address or CIDR", raw)
}
