package policy

import (
	"net/netip"
	"strings"
)

// isLocalImage mirrors the reference implementation's semantics, including
// the Python ipaddress module's notion of "local": is_private,
// is_loopback, is_link_local or is_unspecified. The network lists below are
// taken verbatim from the ipaddress constants of the Python version on the
// target machine (3.13), because is_private covers more ranges than Go's
// netip.Addr.IsPrivate (e.g. 0.0.0.0/8, 240.0.0.0/4, 192.0.2.0/24 and the
// special-use IPv6 ranges), with documented exceptions.
func isLocalImage(image any) bool {
	ref, ok := image.(string)
	if !ok || ref == "" {
		return false
	}
	if strings.Contains(strings.ToLower(ref), "host.docker.internal") {
		return true
	}
	if !strings.Contains(ref, "/") {
		return false
	}
	first := strings.SplitN(ref, "/", 2)[0]
	if !strings.ContainsAny(first, ".:") && first != "localhost" {
		return false
	}
	var host string
	if strings.HasPrefix(first, "[") {
		host = strings.SplitN(first[1:], "]", 2)[0]
	} else {
		host = strings.SplitN(first, ":", 2)[0]
	}
	if host == "localhost" {
		return true
	}
	return isLocalHostAddress(host)
}

func isLocalHostAddress(host string) bool {
	if strings.Contains(host, "%") {
		// The reference address parser rejects scope zones.
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if addr.Is4In6() {
		// The reference delegates IPv4-mapped IPv6 addresses to the
		// embedded IPv4 address.
		return isLocalIPv4(netip.AddrFrom4(addr.As4()))
	}
	if addr.Is4() {
		return isLocalIPv4(addr)
	}
	return isLocalIPv6(addr)
}

var (
	v4PrivateNetworks    = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32")
	v4PrivateExceptions  = mustPrefixes("192.0.0.9/32", "192.0.0.10/32")
	v4LoopbackNetworks   = mustPrefixes("127.0.0.0/8")
	v4LinkLocalNetworks  = mustPrefixes("169.254.0.0/16")
	v4UnspecifiedAddress = netip.MustParseAddr("0.0.0.0")
)

func isLocalIPv4(addr netip.Addr) bool {
	private := containsAnyPrefix(v4PrivateNetworks, addr) && !containsAnyPrefix(v4PrivateExceptions, addr)
	loopback := containsAnyPrefix(v4LoopbackNetworks, addr)
	linkLocal := containsAnyPrefix(v4LinkLocalNetworks, addr)
	unspecified := addr == v4UnspecifiedAddress
	return private || loopback || linkLocal || unspecified
}

var (
	v6PrivateNetworks   = mustPrefixes("::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10")
	v6PrivateExceptions = mustPrefixes("2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28")
	v6LinkLocalNetworks = mustPrefixes("fe80::/10")
	v6LoopbackAddress   = netip.MustParseAddr("::1")
	v6Unspecified       = netip.MustParseAddr("::")
)

func isLocalIPv6(addr netip.Addr) bool {
	private := containsAnyPrefix(v6PrivateNetworks, addr) && !containsAnyPrefix(v6PrivateExceptions, addr)
	loopback := addr == v6LoopbackAddress
	linkLocal := containsAnyPrefix(v6LinkLocalNetworks, addr)
	unspecified := addr == v6Unspecified
	return private || loopback || linkLocal || unspecified
}

func mustPrefixes(literals ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(literals))
	for _, literal := range literals {
		prefixes = append(prefixes, netip.MustParsePrefix(literal))
	}
	return prefixes
}

func containsAnyPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
