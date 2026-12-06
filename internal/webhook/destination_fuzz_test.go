package webhook

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// everyProblem is each thing ParseDestination may say when it refuses a URL.
var everyProblem = []string{problemMissing, problemTooLong, problemFormat, problemNotHTTPS, problemUser, problemPort}

// awkwardDestinations are URLs that two programs have been known to read in two ways.
// Nothing is claimed about any one of them here: they are starting points, and the checks
// in FuzzParseDestination apply to each of them and to everything made from them.
var awkwardDestinations = []string{
	// Where the host ends. A browser reads a backslash as a slash.
	`https://example.com\evil.example/`,
	`https://example.com\\evil.example/`,
	`https://evil.example\@example.com/`,
	`https:\\example.com/`,
	"https:/example.com/",
	"https:///example.com/",
	"https://example.com#@evil.example/",
	"https://example.com?@evil.example/",
	"https://example.com/@evil.example",
	"https://example.com:443@evil.example/",
	"https://example.com%40evil.example/",
	"https://example.com%2Fevil.example/",
	"https://example.com%23@evil.example/",
	"https://example.com;evil.example/",
	"https://example.com//evil.example/",

	// A browser removes tabs and new lines before it reads the rest.
	"https://exam\tple.com/",
	"https://example.com/hook\r\nHost: evil.example",
	"ht\ntps://example.com/",
	"https://example.com/hook\u2028",
	"https://example.com/hook\u00a0",
	"https://example.com/hook?a b",
	"https://example.com/hook#a b",

	// The scheme in other capitals, and near misses.
	"hTtPs://example.com/",
	"HTTP://example.com/",
	"httpss://example.com/",
	"https+http://example.com/",

	// Percent-encoding in the host.
	"https://exa%6dple.com/",
	"https://127.0.0.%31/",
	"https://example.com%25/",
	"https://example.com%00.evil.example/",
	"https://%E4%BE%8B.example/",

	// Ports: none after the colon, two of them, and 443 written in other ways.
	"https://[2606:4700:4700::1111]:/",
	"https://example.com:443:443/",
	"https://example.com:+443/",
	"https://example.com:４４３/",
	"https://example.com:00443/",
	"https://example.com:65979/",
	"https://example.com:4294967739/",

	// Dots at the end, and numbers that some programs read as an address.
	"https://example.com./",
	"https://127.0.0.1./",
	"https://127.1/",
	"https://0x7f.0.0.1/",
	"https://0177.0.0.1/",
	"https://2130706433/",

	// Addresses, in every way they can be written in a URL.
	"https://8.8.8.8/",
	"https://127.0.0.1:443/",
	"https://169.254.169.254/latest/meta-data/",
	"https://[2606:4700:4700::1111]:443/",
	"https://[::1]/",
	"https://[::ffff:127.0.0.1]/",
	"https://[::ffff:7f00:1]/",
	"https://[::ffff:8.8.8.8]/",
	"https://[0:0:0:0:0:ffff:808:808]/",
	"https://[fe80::1%25eth0]/",
	"https://[2606:4700:4700::1111%25eth0]/",
	"https://[::ffff:8.8.8.8%25eth0]/",
	"https://[fe80::1%eth0]/",
	"https://[::1",
	"https://::1]/",
	"https://[127.0.0.1]/",
	"https://[example.com]/",
	"https://[::1]evil.example/",

	// Names outside ASCII, which net/http rewrites before it connects.
	"https://BÜCHER.example/",
	"https://127。0。0。1/",
	"https://①②⑦.0.0.1/",
	"https://169.254.169.254%E3%80%82/",
	"https://example.com%E3%80%82evil.example/",
	"https://exa\u200bmple.com/",
	"https://exa\u00admple.com/",
	"https://example.com/\xff",
}

var errNothingIsDialled = errors.New("the test stops before a connection is made")

// wouldConnectTo returns the host and port net/http would open a connection to for a URL.
// The transport is net/http's own. Its dial function writes the address down and refuses,
// so nothing leaves this machine.
func wouldConnectTo(t *testing.T, raw string) string {
	t.Helper()
	var address string
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, dialled string) (net.Conn, error) {
			address = dialled
			return nil, errNothingIsDialled
		},
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, raw, nil)
	if err != nil {
		t.Fatalf("%q was accepted, but net/http cannot make a request for it: %v", raw, err)
	}
	response, err := transport.RoundTrip(request)
	if err == nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, errNothingIsDialled) {
		t.Fatalf("%q was accepted, but net/http did not get as far as connecting: %v", raw, err)
	}
	return address
}

// FuzzParseDestination gives ParseDestination any text at all and checks what must be true
// of every URL it accepts. A destination is somewhere this server will send a request, so
// the danger is a URL that reads as one host here and as another host to whatever sends
// the request. The checks come in three parts: how the URL is written, that it is the same
// URL when written out and read again, and that net/http would connect to the host that
// was checked and to no other.
//
// Run as an ordinary test, it tries the URLs added below and the ones kept in
// testdata/fuzz, which are inputs it once failed on. To let it make up new ones:
//
//	go test -run='^$' -fuzz='^FuzzParseDestination$' -fuzztime=10m ./internal/webhook/
func FuzzParseDestination(f *testing.F) {
	for _, testCase := range acceptedDestinations {
		f.Add(testCase.raw)
	}
	for _, testCase := range refusedDestinations {
		f.Add(testCase.raw)
	}
	for _, raw := range awkwardDestinations {
		f.Add(raw)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		destination, problem := ParseDestination(raw)

		if destination == nil {
			// A fixed sentence cannot repeat what was typed.
			if !slices.Contains(everyProblem, problem) {
				t.Errorf("%q was refused with %q, which is not one of the fixed messages", raw, problem)
			}
			return
		}
		if problem != "" {
			t.Fatalf("%q was accepted and also given the problem %q", raw, problem)
		}

		// The rules are written out again here, numbers included, and not taken from the
		// code they check.
		host, port := destination.Hostname(), destination.Port()
		_, notAnAddress := netip.ParseAddr(host)
		rules := []struct {
			broken bool
			how    string
		}{
			{utf8.RuneCountInString(raw) > 2048, "it is longer than 2,048 characters"},
			{strings.ContainsFunc(raw, unicode.IsSpace), "it has a space in it"},
			{strings.ContainsFunc(raw, unicode.IsControl), "it has a control character in it"},
			{destination.Scheme != "https", "its scheme is not https"},
			{destination.User != nil, "it has a user name or a password"},
			{host == "", "it has no host"},
			{port != "" && port != "443", "it names a port other than 443"},
			{strings.HasSuffix(destination.Host, ":"), "it has a colon with no port after it"},
			{strings.ContainsFunc(host, func(character rune) bool { return character > unicode.MaxASCII }), "its host is not plain ASCII"},
			{strings.ContainsAny(host, `/\?#@`), "its host has a character in it that ends the host for a browser"},
			{strings.Contains(host, ":") && notAnAddress != nil, "its host has a colon in it and is not an IPv6 address"},
		}
		for _, rule := range rules {
			if rule.broken {
				t.Errorf("%q was accepted, but %s", raw, rule.how)
			}
		}

		// Writing a URL out escapes what was typed unescaped (é becomes %C3%A9), which can
		// take it past the length limit. That is the only reason it may be refused.
		written := destination.String()
		if utf8.RuneCountInString(written) <= MaxURLLength {
			again, refusal := ParseDestination(written)
			switch {
			case refusal != "":
				t.Errorf("%q was accepted, but written back out as %q it is refused: %s", raw, written, refusal)
			case again.String() != written || again.Host != destination.Host || again.Path != destination.Path || again.RawQuery != destination.RawQuery:
				t.Errorf("%q written back out is %q, which reads as another URL: %q", raw, written, again)
			}
		}

		connects := wouldConnectTo(t, raw)
		if connects != net.JoinHostPort(host, "443") {
			t.Errorf("%q was accepted with the host %q, but net/http would connect to %q", raw, host, connects)
		}

		// The guard knows no names here, so all it can judge is an address written in the
		// URL. It must accept exactly the addresses the client is allowed to connect to.
		accepted := NewGuard(&fakeResolver{}).Check(t.Context(), raw) == ""
		if address, err := netip.ParseAddrPort(connects); err == nil && accepted != publicHTTPS(address) {
			t.Errorf("%q: the guard accepted it = %t, but the client may connect to %v = %t", raw, accepted, address, publicHTTPS(address))
		}
	})
}
