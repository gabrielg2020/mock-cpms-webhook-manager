package webhook

import (
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	problemMissing  = "Enter a destination URL"
	problemTooLong  = "Destination URL must be 2,048 characters or fewer"
	problemFormat   = "Enter a destination URL in the correct format, like https://example.com/webhooks"
	problemNotHTTPS = "Destination URL must start with https://"
	problemUser     = "Destination URL must not include a user name or password"
	problemPort     = "Destination URL must use port 443 or no port"
)

// withPassword is built here so that no address with a password in it is written in the source.
var withPassword = (&url.URL{Scheme: "https", User: url.UserPassword("mot", "example"), Host: "example.com", Path: "/"}).String()

// urlOfLength returns an https URL that is exactly that many characters long.
func urlOfLength(characters int, filler string) string {
	const start = "https://example.com/"
	return start + strings.Repeat(filler, characters-len(start))
}

func TestParseDestinationAcceptsAnHTTPSAddress(t *testing.T) {
	testCases := map[string]struct {
		raw      string
		wantHost string
	}{
		"a path":                    {raw: "https://example.com/cpms/webhooks", wantHost: "example.com"},
		"no path":                   {raw: "https://example.com", wantHost: "example.com"},
		"port 443":                  {raw: "https://example.com:443/hook", wantHost: "example.com"},
		"capital letters":           {raw: "HTTPS://Example.com/hook", wantHost: "Example.com"},
		"a query string":            {raw: "https://example.com/hook?team=mot&env=dev01", wantHost: "example.com"},
		"an IPv6 address":           {raw: "https://[2001:db8::1]/hook", wantHost: "2001:db8::1"},
		"the longest allowed":       {raw: urlOfLength(MaxURLLength, "a"), wantHost: "example.com"},
		"the longest, in two bytes": {raw: urlOfLength(MaxURLLength, "é"), wantHost: "example.com"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			destination, problem := ParseDestination(testCase.raw)

			if problem != "" {
				t.Fatalf("refused with %q", problem)
			}
			if destination.Hostname() != testCase.wantHost {
				t.Errorf("host = %q, want %q", destination.Hostname(), testCase.wantHost)
			}
		})
	}
}

func TestParseDestinationRefusesEverythingElse(t *testing.T) {
	testCases := map[string]struct {
		raw  string
		want string
	}{
		"nothing":                         {raw: "", want: problemMissing},
		"one character too long":          {raw: urlOfLength(MaxURLLength+1, "a"), want: problemTooLong},
		"http":                            {raw: "http://example.com/hook", want: problemNotHTTPS},
		"no scheme":                       {raw: "example.com/hook", want: problemNotHTTPS},
		"no scheme, two slashes":          {raw: "//example.com/hook", want: problemNotHTTPS},
		"a script":                        {raw: "javascript:alert(1)", want: problemNotHTTPS},
		"a file":                          {raw: "file:///etc/passwd", want: problemNotHTTPS},
		"another protocol":                {raw: "gopher://example.com/", want: problemNotHTTPS},
		"a user name and password":        {raw: withPassword, want: problemUser},
		"a user name":                     {raw: "https://user@example.com/", want: problemUser},
		"an empty user name":              {raw: "https://@example.com/", want: problemUser},
		"a host dressed as a user name":   {raw: "https://example.com%2f@evil.example/", want: problemUser},
		"another port":                    {raw: "https://example.com:8443/hook", want: problemPort},
		"the http port":                   {raw: "https://example.com:80/hook", want: problemPort},
		"port 443 written another way":    {raw: "https://example.com:0443/hook", want: problemPort},
		"a colon and no port":             {raw: "https://example.com:/hook", want: problemPort},
		"no slashes":                      {raw: "https:example.com", want: problemFormat},
		"no host":                         {raw: "https:///hook", want: problemFormat},
		"only the scheme":                 {raw: "https://", want: problemFormat},
		"a port and no host":              {raw: "https://:443/hook", want: problemFormat},
		"a space in the host":             {raw: "https://exa mple.com/", want: problemFormat},
		"a new line":                      {raw: "https://example.com/\n", want: problemFormat},
		"a zero byte":                     {raw: "https://example.com/\x00", want: problemFormat},
		"a backslash before an at sign":   {raw: `https://example.com\@evil.example/`, want: problemFormat},
		"two ports":                       {raw: "https://example.com:80:80/", want: problemFormat},
		"an IPv6 address with no bracket": {raw: "https://::1/", want: problemFormat},
		"a space in front":                {raw: " https://example.com/", want: problemFormat},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			destination, problem := ParseDestination(testCase.raw)

			if problem != testCase.want {
				t.Errorf("problem = %q, want %q", problem, testCase.want)
			}
			if destination != nil {
				t.Error("a refused URL was still returned")
			}
		})
	}
}

// A URL can carry a password or a token, and the message goes onto a page and into
// the error summary, so it must be a fixed sentence.
func TestParseDestinationNeverRepeatsWhatWasTyped(t *testing.T) {
	const marker = "hunter2"
	refused := []string{
		"http://example.com/" + marker,
		"https://user:" + marker + "@example.com/",
		"https://example.com:8443/" + marker,
		"https:///" + marker,
		"https://exa mple.com/" + marker,
		urlOfLength(MaxURLLength, "a") + marker,
	}

	for _, raw := range refused {
		_, problem := ParseDestination(raw)

		if problem == "" {
			t.Errorf("%q was accepted", raw)
		}
		if strings.Contains(problem, marker) {
			t.Errorf("the message for %q repeats what was typed: %q", raw, problem)
		}
	}
}

// The database counts characters, so the limit here must too, or a URL this accepts could
// be refused when it is stored.
func TestParseDestinationCountsCharactersNotBytes(t *testing.T) {
	raw := urlOfLength(MaxURLLength, "é")

	if utf8.RuneCountInString(raw) != MaxURLLength || len(raw) <= MaxURLLength {
		t.Fatalf("the test URL is %d characters in %d bytes, want %d characters in more bytes", utf8.RuneCountInString(raw), len(raw), MaxURLLength)
	}
	if _, problem := ParseDestination(raw); problem != "" {
		t.Errorf("refused with %q", problem)
	}
	if _, problem := ParseDestination(raw + "é"); problem != problemTooLong {
		t.Errorf("one character more: problem = %q, want %q", problem, problemTooLong)
	}
}
