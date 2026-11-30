package webhook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver answers from a list and remembers what it was asked, with no network.
type fakeResolver struct {
	addresses map[string][]string
	failure   error
	asked     []string
	deadline  time.Duration
}

func (resolver *fakeResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	resolver.asked = append(resolver.asked, host)
	if deadline, ok := ctx.Deadline(); ok {
		resolver.deadline = time.Until(deadline)
	}
	if resolver.failure != nil {
		return nil, resolver.failure
	}
	listed, ok := resolver.addresses[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var addresses []netip.Addr
	for _, address := range listed {
		addresses = append(addresses, netip.MustParseAddr(address))
	}
	return addresses, nil
}

func TestGuardChecksWhereAHostNameLeads(t *testing.T) {
	names := map[string][]string{
		"public.example":          {"8.8.8.8"},
		"public-both.example":     {"8.8.8.8", "2606:4700:4700::1111"},
		"intranet.example":        {"10.1.2.3"},
		"loopback.example":        {"127.0.0.1"},
		"metadata.example":        {"169.254.169.254"},
		"one-of-each.example":     {"8.8.8.8", "10.1.2.3"},
		"private-ipv6.example":    {"8.8.8.8", "fd00:ec2::254"},
		"loopback-as-ipv6.exampl": {"::ffff:127.0.0.1"},
	}
	testCases := map[string]struct {
		url  string
		want string
	}{
		"a name with a public address":              {url: "https://public.example/hook"},
		"a name with public IPv4 and IPv6":          {url: "https://public-both.example/hook"},
		"a name that cannot be found":               {url: "https://not-registered-yet.example/hook"},
		"a public address":                          {url: "https://8.8.8.8/hook"},
		"a public IPv6 address":                     {url: "https://[2606:4700:4700::1111]/hook"},
		"a name with a private address":             {url: "https://intranet.example/hook", want: problemNotPublic},
		"a name for this machine":                   {url: "https://loopback.example/hook", want: problemNotPublic},
		"a name for the metadata service":           {url: "https://metadata.example/latest/meta-data/", want: problemNotPublic},
		"a name with one public and one private":    {url: "https://one-of-each.example/hook", want: problemNotPublic},
		"a name with a private IPv6 address":        {url: "https://private-ipv6.example/hook", want: problemNotPublic},
		"a name for loopback written as IPv6":       {url: "https://loopback-as-ipv6.exampl/hook", want: problemNotPublic},
		"this machine":                              {url: "https://127.0.0.1/hook", want: problemNotPublic},
		"this machine, IPv6":                        {url: "https://[::1]/hook", want: problemNotPublic},
		"this machine, IPv4 written as IPv6":        {url: "https://[::ffff:127.0.0.1]/hook", want: problemNotPublic},
		"the metadata service":                      {url: "https://169.254.169.254/latest/meta-data/", want: problemNotPublic},
		"a private address":                         {url: "https://10.0.0.5/hook", want: problemNotPublic},
		"a private address on port 443":             {url: "https://192.168.1.1:443/hook", want: problemNotPublic},
		"the unspecified address":                   {url: "https://0.0.0.0/hook", want: problemNotPublic},
		"what is wrong with how the URL is written": {url: "http://public.example/hook", want: problemNotHTTPS},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			guard := NewGuard(&fakeResolver{addresses: names})

			if got := guard.Check(t.Context(), testCase.url); got != testCase.want {
				t.Errorf("problem = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestGuardAsksAboutTheHostAndNothingElse(t *testing.T) {
	resolver := &fakeResolver{addresses: map[string][]string{"public.example": {"8.8.8.8"}}}
	guard := NewGuard(resolver)

	guard.Check(t.Context(), "https://public.example:443/hook?token=hunter2")
	guard.Check(t.Context(), "https://8.8.8.8/hook")
	guard.Check(t.Context(), "https://127.0.0.1/hook")
	guard.Check(t.Context(), "http://not-https.example/hook")
	guard.Check(t.Context(), "")

	if len(resolver.asked) != 1 || resolver.asked[0] != "public.example" {
		t.Errorf("looked up %q, want only the one host name, with no port or path", resolver.asked)
	}
	if resolver.deadline <= 0 || resolver.deadline > lookupTimeout {
		t.Errorf("the lookup was given %v, want a limit of at most %v", resolver.deadline, lookupTimeout)
	}
}

// A lookup that fails says nothing about where the name leads, so saving goes ahead and
// the check at send time decides.
func TestGuardDoesNotRefuseANameItCannotLookUp(t *testing.T) {
	for name, failure := range map[string]error{
		"the lookup timed out":          context.DeadlineExceeded,
		"the name server is not there":  &net.DNSError{Err: "server misbehaving", IsTemporary: true},
		"the name has not been created": &net.DNSError{Err: "no such host", IsNotFound: true},
	} {
		guard := NewGuard(&fakeResolver{failure: failure})

		if problem := guard.Check(t.Context(), "https://later.example/hook"); problem != "" {
			t.Errorf("%s: refused with %q", name, problem)
		}
	}
}

func TestDialControlAllowsOnlyPublicAddressesOnPort443(t *testing.T) {
	control := dialControl(publicHTTPS)

	allowed := []string{"8.8.8.8:443", "[2606:4700:4700::1111]:443", "[::ffff:8.8.8.8]:443"}
	for _, address := range allowed {
		if err := control("tcp", address, nil); err != nil {
			t.Errorf("%s was refused: %v", address, err)
		}
	}

	refused := map[string]string{
		"another port":                   "8.8.8.8:80",
		"another port, 8443":             "8.8.8.8:8443",
		"this machine":                   "127.0.0.1:443",
		"this machine, IPv6":             "[::1]:443",
		"this machine written as IPv6":   "[::ffff:127.0.0.1]:443",
		"the metadata service":           "169.254.169.254:443",
		"the metadata service's port":    "169.254.169.254:80",
		"a private address":              "10.0.0.5:443",
		"a Docker network":               "172.18.0.2:443",
		"link-local on an interface":     "[fe80::1%eth0]:443",
		"a name where an address should": "example.com:443",
		"no port":                        "8.8.8.8",
		"nothing":                        "",
	}
	for name, address := range refused {
		if err := control("tcp", address, nil); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("%s (%s): error = %v, want the refusal", name, address, err)
		}
	}
}

func allowThisMachine(destination netip.AddrPort) bool {
	return destination.Addr().IsLoopback()
}

// trusting makes a client accept a test server's certificate. Everything else about the
// client stays as newClient made it.
func trusting(t *testing.T, client *http.Client, server *httptest.Server) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return client
}

func countingServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func ok(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

// The test server is on this machine, which is exactly what the guarded client must not reach.
func TestGuardedClientRefusesToConnectToThisMachine(t *testing.T) {
	server, requests := countingServer(t, ok)
	client := NewGuardedClient()

	targets := map[string]string{
		"by address": server.URL,
		// The URL holds a name. The refusal comes from the address the name leads to.
		"by name": strings.Replace(server.URL, "127.0.0.1", "localhost", 1),
	}
	for name, target := range targets {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
		if err != nil {
			t.Fatalf("%s: build the request: %v", name, err)
		}

		response, err := client.Do(request)

		if err == nil {
			_ = response.Body.Close()
			t.Fatalf("%s: the request was sent", name)
		}
		if !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("%s: error = %v, want the refusal", name, err)
		}
	}
	if requests.Load() != 0 {
		t.Errorf("the server received %d requests, want none", requests.Load())
	}
}

func TestClientDoesNotFollowARedirect(t *testing.T) {
	inside, insideRequests := countingServer(t, ok)
	outside, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inside.URL+"/internal", http.StatusFound)
	})
	client := trusting(t, newClient(allowThisMachine), outside)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, outside.URL, nil)
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send the request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want the redirect itself, 302", response.StatusCode)
	}
	if insideRequests.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// A connection kept open would carry a second request without the address being checked again.
func TestClientChecksTheAddressForEveryRequest(t *testing.T) {
	server, _ := countingServer(t, ok)
	var checks atomic.Int32
	client := trusting(t, newClient(func(destination netip.AddrPort) bool {
		checks.Add(1)
		return allowThisMachine(destination)
	}), server)

	for range 3 {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, nil)
		if err != nil {
			t.Fatalf("build the request: %v", err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("send the request: %v", err)
		}
		_ = response.Body.Close()
	}

	if checks.Load() != 3 {
		t.Errorf("the address was checked %d times for 3 requests", checks.Load())
	}
}

// These cannot be seen from outside by a test on one machine: Go never uses a proxy for an
// address on this machine, and a test server answers at once.
func TestGuardedClientHasLimitsAndNoProxy(t *testing.T) {
	client := NewGuardedClient()
	transport := client.Transport.(*http.Transport)

	if transport.Proxy != nil {
		t.Error("the client would use a proxy, which connects to addresses the guard never sees")
	}
	if client.Timeout != requestTimeout || transport.TLSHandshakeTimeout == 0 || transport.ResponseHeaderTimeout == 0 {
		t.Error("the client can wait for ever")
	}
	if transport.MaxResponseHeaderBytes != maxResponseHeaderBytes {
		t.Error("the client accepts response headers of any size")
	}
}
