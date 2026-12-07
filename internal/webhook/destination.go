package webhook

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxURLLength matches the length check on the url column.
const MaxURLLength = 2048

// ParseDestination checks how a destination URL is written: https only, no user name or
// password, a host in plain ASCII, port 443 or none, and no spaces or control characters.
// It does not look the host up, so it cannot say where the URL leads.
//
// When the URL is refused, the second result says what to change, in words for the person
// who typed it. The parser's own error is never passed on, because it repeats the input.
func ParseDestination(raw string) (destination *url.URL, problem string) {
	if raw == "" {
		return nil, "Enter a destination URL"
	}
	if utf8.RuneCountInString(raw) > MaxURLLength {
		return nil, "Destination URL must be 2,048 characters or fewer"
	}

	// A URL has no spaces or control characters in it. url.Parse refuses the control
	// characters of ASCII, but only before the "#". It allows a space anywhere after the
	// host, and the spaces and control characters outside ASCII everywhere. net/http would
	// put a space in the query into the request line as it is.
	parsed, err := url.Parse(raw)
	if err != nil || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return nil, "Enter a destination URL in the correct format, like https://example.com/webhooks"
	}
	if parsed.Scheme != "https" {
		return nil, "Destination URL must start with https://"
	}
	if parsed.User != nil {
		return nil, "Destination URL must not include a user name or password"
	}
	// net/http rewrites a host that is not plain ASCII before it connects. Full-width digits
	// become ordinary ones, so a host that is a name here can be an address there. A name
	// in another alphabet is accepted in its ASCII form, the one that starts with "xn--".
	if host := parsed.Hostname(); host == "" || !isASCII(host) {
		return nil, "Enter a destination URL in the correct format, like https://example.com/webhooks"
	}
	// "example.com:" has a colon and no port. Port() reports that as no port at all.
	if port := parsed.Port(); (port != "" && port != "443") || strings.HasSuffix(parsed.Host, ":") {
		return nil, "Destination URL must use port 443 or no port"
	}
	return parsed, ""
}

func isASCII(text string) bool {
	for i := range len(text) {
		if text[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}
