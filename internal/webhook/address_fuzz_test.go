package webhook

import (
	"net"
	"net/netip"
	"net/url"
	"testing"
)

// FuzzIsPublicAddress gives IsPublicAddress any address at all: four bytes are an IPv4
// address and sixteen are an IPv6 one. The table tests can only hold examples. This checks
// what must be true of every address: Go's own description of it agrees, the answer does
// not change with how the address is written, and the guard gives the same answer when the
// address is the host of a URL.
//
// Run as an ordinary test, it tries the addresses in the table tests. To let it make up
// new ones:
//
//	go test -run='^$' -fuzz='^FuzzIsPublicAddress$' -fuzztime=10m ./internal/webhook/
func FuzzIsPublicAddress(f *testing.F) {
	for _, address := range publicAddresses {
		f.Add(netip.MustParseAddr(address).AsSlice())
	}
	for _, address := range notPublicAddresses {
		f.Add(netip.MustParseAddr(address).AsSlice())
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		address, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		public := IsPublicAddress(address)

		// Go's descriptions were written by someone else, from the same standards, so they
		// check the list of ranges in address.go against a second opinion. Go has no word
		// for the documentation, benchmarking and other reserved ranges: the ends of those
		// are in the table tests.
		plain := address.Unmap()
		described := []struct {
			applies bool
			as      string
		}{
			{plain.IsUnspecified(), "the unspecified address"},
			{plain.IsLoopback(), "loopback"},
			{plain.IsPrivate(), "private"},
			{plain.IsLinkLocalUnicast(), "link-local"},
			{plain.IsMulticast(), "multicast"},
		}
		for _, description := range described {
			if public && description.applies {
				t.Errorf("%v was called public, and Go calls it %s", address, description.as)
			}
		}

		// ::ffff:10.0.0.1 is 10.0.0.1, so it gets the answer 10.0.0.1 gets.
		asIPv6 := netip.AddrFrom16(address.As16())
		for _, written := range []netip.Addr{plain, asIPv6} {
			if IsPublicAddress(written) != public {
				t.Errorf("%v is public = %t, but written as %v it is public = %t", address, public, written, !public)
			}
		}

		// An address tied to one network interface is not an address on the internet.
		onAnInterface := asIPv6.WithZone("eth0")
		if IsPublicAddress(onAnInterface) {
			t.Errorf("%v was called public", onAnInterface)
		}

		// As the host of a URL, an address gets the same answer from the guard.
		for _, written := range []netip.Addr{address, asIPv6, onAnInterface} {
			destination := url.URL{Scheme: "https", Host: net.JoinHostPort(written.String(), "443"), Path: "/hook"}
			accepted := NewGuard(&fakeResolver{}).Check(t.Context(), destination.String()) == ""
			if accepted != IsPublicAddress(written) {
				t.Errorf("%v is public = %t, but the guard accepted %s = %t", written, IsPublicAddress(written), destination.String(), accepted)
			}
		}
	})
}
