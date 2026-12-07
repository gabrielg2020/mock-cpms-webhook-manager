package webhook

import (
	"net/netip"
	"testing"
)

// publicAddresses and notPublicAddresses are the tables of the two tests below, and also
// the addresses FuzzIsPublicAddress starts from.
var publicAddresses = map[string]string{
	"a public IPv4 address":                 "8.8.8.8",
	"another":                               "93.184.215.14",
	"a public IPv6 address":                 "2606:4700:4700::1111",
	"another, close to a reserved range":    "2001:4860:4860::8888",
	"a public IPv4 address written as IPv6": "::ffff:8.8.8.8",
	"just below 10.0.0.0/8":                 "9.255.255.255",
	"just above 10.0.0.0/8":                 "11.0.0.0",
	"just below the shared range":           "100.63.255.255",
	"just above the shared range":           "100.128.0.0",
	"just below link-local":                 "169.253.255.255",
	"just above link-local":                 "169.255.0.0",
	"just below 172.16.0.0/12":              "172.15.255.255",
	"just above 172.16.0.0/12":              "172.32.0.0",
	"just below 192.168.0.0/16":             "192.167.255.255",
	"just above 192.168.0.0/16":             "192.169.0.0",
	"just below benchmarking":               "198.17.255.255",
	"just above benchmarking":               "198.20.0.0",
	"the last address before multicast":     "223.255.255.255",
}

func TestIsPublicAddressAllowsHostsOnTheInternet(t *testing.T) {
	for name, address := range publicAddresses {
		if !IsPublicAddress(netip.MustParseAddr(address)) {
			t.Errorf("%s (%s) was refused", name, address)
		}
	}
}

var notPublicAddresses = map[string]string{
	"the unspecified address":                 "0.0.0.0",
	"this network":                            "0.1.2.3",
	"this network, the last one":              "0.255.255.255",
	"private, 10":                             "10.0.0.1",
	"private, 10, the last one":               "10.255.255.255",
	"shared by providers":                     "100.64.0.1",
	"shared by providers, the last one":       "100.127.255.255",
	"loopback":                                "127.0.0.1",
	"loopback, another":                       "127.1.2.3",
	"loopback, the last one":                  "127.255.255.255",
	"the cloud metadata service":              "169.254.169.254",
	"link-local":                              "169.254.0.1",
	"private, 172":                            "172.16.0.1",
	"private, 172, where Docker networks are": "172.18.0.2",
	"private, 172, the last one":              "172.31.255.255",
	"protocol assignments":                    "192.0.0.1",
	"protocol assignments, the last one":      "192.0.0.255",
	"documentation 1":                         "192.0.2.1",
	"documentation 1, the last one":           "192.0.2.255",
	"6to4 relays":                             "192.88.99.1",
	"6to4 relays, the last one":               "192.88.99.255",
	"private, 192.168":                        "192.168.1.1",
	"private, 192.168, the last one":          "192.168.255.255",
	"benchmarking":                            "198.18.0.1",
	"benchmarking, the last one":              "198.19.255.255",
	"documentation 2":                         "198.51.100.1",
	"documentation 2, the last one":           "198.51.100.255",
	"documentation 3":                         "203.0.113.1",
	"documentation 3, the last one":           "203.0.113.255",
	"multicast":                               "224.0.0.1",
	"multicast, the last one":                 "239.255.255.255",
	"reserved":                                "240.0.0.1",
	"broadcast":                               "255.255.255.255",
	"IPv6 unspecified":                        "::",
	"IPv6 loopback":                           "::1",
	"loopback written as IPv6":                "::ffff:127.0.0.1",
	"private written as IPv6":                 "::ffff:10.0.0.1",
	"the metadata service written as IPv6":    "::ffff:169.254.169.254",
	"loopback in the old compatible form":     "::127.0.0.1",
	"loopback through a NAT64 gateway":        "64:ff9b::7f00:1",
	"local NAT64":                             "64:ff9b:1::1",
	"discard":                                 "100::1",
	"Teredo":                                  "2001::1",
	"IPv6 protocol assignments, the last one": "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
	"IPv6 documentation":                      "2001:db8::1",
	"IPv6 documentation, the last one":        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
	"loopback inside a 6to4 address":          "2002:7f00:1::1",
	"6to4, the last one":                      "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	"newer IPv6 documentation":                "3fff::1",
	"newer IPv6 documentation, the last one":  "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
	"unique local":                            "fc00::1",
	"the IPv6 metadata service":               "fd00:ec2::254",
	"IPv6 link-local":                         "fe80::1",
	"IPv6 link-local on a named interface":    "fe80::1%eth0",
	"IPv6 multicast":                          "ff02::1",
	"IPv6 outside the global range":           "4000::1",
	"a public IPv6 address on an interface":   "2606:4700:4700::1111%eth0",
	"a public IPv4 address on an interface":   "::ffff:8.8.8.8%eth0",
}

func TestIsPublicAddressRefusesEverythingElse(t *testing.T) {
	for name, address := range notPublicAddresses {
		if IsPublicAddress(netip.MustParseAddr(address)) {
			t.Errorf("%s (%s) was allowed", name, address)
		}
	}
	if IsPublicAddress(netip.Addr{}) {
		t.Error("an address that is not an address was allowed")
	}
}
