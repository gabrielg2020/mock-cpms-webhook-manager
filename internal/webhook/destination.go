package webhook

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// MaxURLLength matches the length check on the url column.
const MaxURLLength = 2048

// ParseDestination checks how a destination URL is written: https only, no user name or
// password, a host, and port 443 or none. It does not look the host up, so it cannot say
// where the URL leads.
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

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, "Enter a destination URL in the correct format, like https://example.com/webhooks"
	}
	if parsed.Scheme != "https" {
		return nil, "Destination URL must start with https://"
	}
	if parsed.User != nil {
		return nil, "Destination URL must not include a user name or password"
	}
	if parsed.Hostname() == "" {
		return nil, "Enter a destination URL in the correct format, like https://example.com/webhooks"
	}
	// "example.com:" has a colon and no port. Port() reports that as no port at all.
	if port := parsed.Port(); (port != "" && port != "443") || strings.HasSuffix(parsed.Host, ":") {
		return nil, "Destination URL must use port 443 or no port"
	}
	return parsed, ""
}
