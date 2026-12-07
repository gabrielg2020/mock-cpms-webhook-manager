package webhook

import "net/netip"

// Every IPv6 address handed out for use on the internet is in this range. Anything outside
// it is loopback, link-local, private, multicast or reserved, so IPv6 is checked by what is
// allowed and not by a list of what is refused.
var globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

// reserved lists the ranges that look like ordinary addresses but do not lead to a host on
// the public internet. They are the entries of IANA's special-purpose address registries
// that are not globally reachable.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"; 0.0.0.0 reaches the machine itself
	netip.MustParsePrefix("10.0.0.0/8"),      // private
	netip.MustParsePrefix("100.64.0.0/10"),   // shared by internet providers behind their own NAT
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local, where a cloud server's metadata service is
	netip.MustParsePrefix("172.16.0.0/12"),   // private, and where Docker puts its networks
	netip.MustParsePrefix("192.0.0.0/24"),    // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relays, no longer used
	netip.MustParsePrefix("192.168.0.0/16"),  // private
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and broadcast
	netip.MustParsePrefix("2001::/23"),       // protocol assignments, among them Teredo tunnels
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, which carries an IPv4 address inside it
	netip.MustParsePrefix("3fff::/20"),       // documentation
}

// IsPublicAddress reports whether an address is one a webhook may be sent to: a host on the
// public internet, and not this server, its network or anything reserved.
func IsPublicAddress(address netip.Addr) bool {
	// An address tied to one network interface, such as fe80::1%eth0, is not an address on
	// the internet. This is asked first, because Unmap forgets the interface.
	if address.Zone() != "" {
		return false
	}
	// ::ffff:127.0.0.1 is 127.0.0.1 written as IPv6, and must be judged as 127.0.0.1.
	address = address.Unmap()

	if !address.IsValid() {
		return false
	}
	if address.Is6() && !globalUnicastIPv6.Contains(address) {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
