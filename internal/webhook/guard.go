package webhook

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

const (
	httpsPort = 443

	lookupTimeout = 2 * time.Second

	// The whole of a request has to fit inside the web server's 10 second limit on writing
	// its own response, with time left to draw the page.
	connectTimeout = 3 * time.Second
	requestTimeout = 6 * time.Second

	maxResponseHeaderBytes = 16 << 10
)

// ErrDestinationNotAllowed is why a connection was refused before it was made.
var ErrDestinationNotAllowed = errors.New("destination is not a public address on port 443")

const problemNotPublic = "Destination URL must not be a private or internal address"

// A Resolver looks a host name up. *net.Resolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Guard checks a destination URL when it is saved. It is the early, polite check: it
// refuses a URL it can already see leads somewhere internal, so the person typing it is
// told why. It is not what stops a request. A name can point somewhere else a second
// later, so the client from NewGuardedClient checks again every time it connects.
type Guard struct {
	resolver Resolver
}

func NewGuard(resolver Resolver) *Guard {
	return &Guard{resolver: resolver}
}

// Check returns what is wrong with a destination URL, in words for the person who typed
// it, or "" when it may be saved.
func (guard *Guard) Check(ctx context.Context, raw string) (problem string) {
	destination, problem := ParseDestination(raw)
	if problem != "" {
		return problem
	}

	host := destination.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		if !IsPublicAddress(address) {
			return problemNotPublic
		}
		return ""
	}

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addresses, err := guard.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		// A name that cannot be looked up now leads nowhere now, so there is nothing to
		// refuse. Wherever it leads later is checked when a request is sent.
		return ""
	}
	for _, address := range addresses {
		if !IsPublicAddress(address) {
			return problemNotPublic
		}
	}
	return ""
}

// publicHTTPS is the rule for every outbound connection.
func publicHTTPS(destination netip.AddrPort) bool {
	return destination.Port() == httpsPort && IsPublicAddress(destination.Addr())
}

// dialControl makes the function a net.Dialer calls after a host name has been looked up
// and immediately before it connects. The address it is given is the one the connection
// will really go to, whatever the URL said and whatever the name pointed to earlier.
func dialControl(permitted func(netip.AddrPort) bool) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		destination, err := netip.ParseAddrPort(address)
		if err != nil || !permitted(destination) {
			return ErrDestinationNotAllowed
		}
		return nil
	}
}

// NewGuardedClient returns the only HTTP client that may send to an address a user chose.
func NewGuardedClient() *http.Client {
	return newClient(publicHTTPS)
}

func newClient(permitted func(netip.AddrPort) bool) *http.Client {
	dialer := &net.Dialer{Timeout: connectTimeout, Control: dialControl(permitted)}
	return &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			// A proxy named in the environment would make the connection for us, to an
			// address this code never sees.
			Proxy:                  nil,
			DialContext:            dialer.DialContext,
			TLSHandshakeTimeout:    connectTimeout,
			ResponseHeaderTimeout:  connectTimeout,
			MaxResponseHeaderBytes: maxResponseHeaderBytes,
			// Every request makes its own connection, so every request is checked.
			DisableKeepAlives: true,
		},
		// A redirect is the destination choosing a new address for us. It is not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
