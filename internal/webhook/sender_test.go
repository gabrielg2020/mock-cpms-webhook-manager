package webhook

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("a demo signing secret")

func TestSignMatchesAKnownSignature(t *testing.T) {
	// From: printf '%s' '1700000000.{"id":"evt_1"}' | openssl dgst -sha256 -hmac 'a demo signing secret'
	const want = "sha256=f56106a209c1841e7aadf6c23b80d5e7869c168c1626f3ad142216b724bce7f0"
	body := []byte(`{"id":"evt_1"}`)

	if got := Sign(testSecret, "1700000000", body); got != want {
		t.Errorf("signature = %s, want %s", got, want)
	}
	for what, other := range map[string]string{
		"another secret":    Sign([]byte("another signing secret"), "1700000000", body),
		"another timestamp": Sign(testSecret, "1700000001", body),
		"another body":      Sign(testSecret, "1700000000", []byte(`{"id":"evt_2"}`)),
	} {
		if other == want {
			t.Errorf("%s gives the same signature", what)
		}
	}
}

// received is what a test destination was sent.
type received struct {
	method    string
	header    http.Header
	body      []byte
	requested chan struct{}
}

func destination(t *testing.T, status int) (*httptest.Server, *received) {
	t.Helper()
	got := &received{requested: make(chan struct{}, 10)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method = r.Method
		got.header = r.Header.Clone()
		got.body, _ = io.ReadAll(r.Body)
		got.requested <- struct{}{}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server, got
}

// anyPort reads a URL without the rule that the port must be 443. A test server listens on
// a port of its own choosing.
func anyPort(raw string) (*url.URL, string) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, "the test URL does not parse"
	}
	return parsed, ""
}

// testSender sends with the client the app uses, except that it may reach this machine on
// any port and trusts the test server's certificate.
func testSender(t *testing.T, server *httptest.Server) *Sender {
	t.Helper()
	return senderWith(trusting(t, newClient(allowThisMachine), server))
}

func senderWith(client *http.Client) *Sender {
	sender := NewSender(client)
	sender.parse = anyPort
	return sender
}

func TestSendTestEventPostsASignedEvent(t *testing.T) {
	server, got := destination(t, http.StatusOK)
	sender := testSender(t, server)

	delivery := sender.SendTestEvent(t.Context(), server.URL+"/cpms/webhooks", testSecret)

	if delivery.Outcome != Delivered || delivery.Status != http.StatusOK || delivery.Err != nil {
		t.Fatalf("outcome %d, status %d, error %v; want delivered with 200", delivery.Outcome, delivery.Status, delivery.Err)
	}
	if got.method != http.MethodPost || got.header.Get("Content-Type") != "application/json" {
		t.Errorf("sent %s with content type %q, want a POST of JSON", got.method, got.header.Get("Content-Type"))
	}

	timestamp := got.header.Get(TimestampHeader)
	if got.header.Get(SignatureHeader) != Sign(testSecret, timestamp, got.body) {
		t.Error("the signature does not match the timestamp and body that were sent")
	}
	if delivery.Timestamp != timestamp || delivery.Signature != got.header.Get(SignatureHeader) || delivery.Body != string(got.body) {
		t.Error("what the delivery reports is not what was sent")
	}

	var event struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		CreatedAt string `json:"created_at"`
		Test      bool   `json:"test"`
	}
	if err := json.Unmarshal(got.body, &event); err != nil {
		t.Fatalf("the body is not JSON: %v", err)
	}
	if event.Type != "webhook.test" || !event.Test || !strings.HasPrefix(event.ID, "evt_") || event.ID != delivery.EventID {
		t.Errorf("event = %+v, want a test event with the reported ID", event)
	}
	created, err := time.Parse(time.RFC3339, event.CreatedAt)
	if err != nil || time.Since(created) > time.Minute {
		t.Errorf("created_at = %q, want the time it was sent", event.CreatedAt)
	}
	if fmt.Sprint(created.Unix()) != timestamp {
		t.Errorf("the timestamp header %s is not the event's own time %d", timestamp, created.Unix())
	}
}

func TestSendTestEventGivesEachEventItsOwnID(t *testing.T) {
	server, _ := destination(t, http.StatusOK)
	sender := testSender(t, server)

	first := sender.SendTestEvent(t.Context(), server.URL, testSecret)
	second := sender.SendTestEvent(t.Context(), server.URL, testSecret)

	if first.EventID == second.EventID {
		t.Error("two events have the same ID")
	}
}

func TestSendTestEventReportsWhatTheDestinationAnswered(t *testing.T) {
	testCases := map[int]Outcome{
		http.StatusOK:                  Delivered,
		http.StatusNoContent:           Delivered,
		http.StatusAccepted:            Delivered,
		http.StatusFound:               Rejected,
		http.StatusBadRequest:          Rejected,
		http.StatusUnauthorized:        Rejected,
		http.StatusInternalServerError: Rejected,
	}

	for status, want := range testCases {
		server, _ := destination(t, status)

		delivery := testSender(t, server).SendTestEvent(t.Context(), server.URL, testSecret)

		if delivery.Outcome != want || delivery.Status != status {
			t.Errorf("status %d: outcome %d with status %d, want outcome %d", status, delivery.Outcome, delivery.Status, want)
		}
	}
}

// The real client, pointed at a server on this machine: nothing may arrive.
func TestSendTestEventSendsNothingToAnAddressThatIsNotPublic(t *testing.T) {
	server, got := destination(t, http.StatusOK)
	sender := senderWith(NewGuardedClient())

	delivery := sender.SendTestEvent(t.Context(), server.URL, testSecret)

	if delivery.Outcome != NotAllowed || delivery.Status != 0 {
		t.Errorf("outcome %d with status %d, want not allowed and no status", delivery.Outcome, delivery.Status)
	}
	if !errors.Is(delivery.Err, ErrDestinationNotAllowed) {
		t.Errorf("error = %v, want the refusal made as the connection was about to be opened", delivery.Err)
	}
	select {
	case <-got.requested:
		t.Error("the destination received the event")
	default:
	}
}

type failTheTest struct{ t *testing.T }

func (transport failTheTest) RoundTrip(*http.Request) (*http.Response, error) {
	transport.t.Error("a request was sent")
	return nil, errors.New("no request should be sent")
}

// A URL that was stored before a rule existed, or changed in the database, is read by
// the same rules again before anything is sent.
func TestSendTestEventSendsNothingToAURLTheRulesRefuse(t *testing.T) {
	sender := NewSender(&http.Client{Transport: failTheTest{t}})

	for _, stored := range []string{"http://example.com/hook", "https://example.com:8443/hook", "", "https://"} {
		delivery := sender.SendTestEvent(t.Context(), stored, testSecret)

		if delivery.Outcome != NotAllowed {
			t.Errorf("%q: outcome %d, want not allowed", stored, delivery.Outcome)
		}
	}
}

func TestSendTestEventGivesUpOnADestinationThatDoesNotAnswer(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	client := trusting(t, newClient(allowThisMachine), server)
	client.Timeout = 100 * time.Millisecond

	delivery := senderWith(client).SendTestEvent(t.Context(), server.URL, testSecret)

	if delivery.Outcome != TimedOut || delivery.Status != 0 {
		t.Errorf("outcome %d with status %d, want timed out", delivery.Outcome, delivery.Status)
	}
	if delivery.Duration < 100*time.Millisecond || delivery.Duration > 3*time.Second {
		t.Errorf("gave up after %v, want about the time limit", delivery.Duration)
	}
}

func TestSendTestEventDoesNotTrustAnUnknownCertificate(t *testing.T) {
	server, got := destination(t, http.StatusOK)
	// The same client, without being told to trust the test server's certificate.
	sender := senderWith(newClient(allowThisMachine))

	delivery := sender.SendTestEvent(t.Context(), server.URL, testSecret)

	if delivery.Outcome != CertificateNotTrusted {
		t.Errorf("outcome %d (error %v), want certificate not trusted", delivery.Outcome, delivery.Err)
	}
	select {
	case <-got.requested:
		t.Error("the event was sent over a connection that was not trusted")
	default:
	}
}

func TestSendTestEventReportsADestinationThatIsNotThere(t *testing.T) {
	server, _ := destination(t, http.StatusOK)
	sender := testSender(t, server)
	target := server.URL
	server.Close()

	delivery := sender.SendTestEvent(t.Context(), target, testSecret)

	if delivery.Outcome != Unreachable || delivery.Err == nil {
		t.Errorf("outcome %d (error %v), want unreachable with the error kept for the log", delivery.Outcome, delivery.Err)
	}
}

// A destination URL can carry a token in its query string. The error kept for the log
// must say what went wrong without repeating the URL.
func TestSendTestEventKeepsTheURLOutOfTheError(t *testing.T) {
	server, _ := destination(t, http.StatusOK)
	sender := testSender(t, server)
	target := server.URL + "/hook?token=hunter2"
	server.Close()

	delivery := sender.SendTestEvent(t.Context(), target, testSecret)

	if delivery.Err == nil || strings.Contains(delivery.Err.Error(), "hunter2") {
		t.Errorf("error = %v, want one that does not repeat the URL", delivery.Err)
	}
}

func TestSendTestEventSaysWhoIsCalling(t *testing.T) {
	server, got := destination(t, http.StatusOK)

	testSender(t, server).SendTestEvent(t.Context(), server.URL, testSecret)

	if got.header.Get("User-Agent") != "mock-cpms-webhook-manager" {
		t.Errorf("User-Agent = %q, want the service's name", got.header.Get("User-Agent"))
	}
}

// Only the start of an answer is read, however much the destination sends.
func TestSendTestEventDoesNotReadAllOfALongAnswer(t *testing.T) {
	wrote := make(chan int, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat("x", 64<<10))
		total := 0
		for range 1024 {
			written, err := w.Write(chunk)
			total += written
			if err != nil {
				break
			}
		}
		wrote <- total
	}))
	t.Cleanup(server.Close)

	delivery := testSender(t, server).SendTestEvent(t.Context(), server.URL, testSecret)

	if delivery.Outcome != Delivered {
		t.Fatalf("outcome %d, want delivered", delivery.Outcome)
	}
	if total := <-wrote; total >= 64<<20 {
		t.Errorf("the destination was able to send all %d bytes", total)
	}
}

func TestEveryOutcomeHasItsOwnNameForTheLog(t *testing.T) {
	names := map[string]Outcome{}
	for _, outcome := range []Outcome{Delivered, Rejected, NotAllowed, TimedOut, HostNotFound, CertificateNotTrusted, Unreachable} {
		name := outcome.String()
		if earlier, taken := names[name]; taken || name == "" {
			t.Errorf("outcomes %d and %d are both called %q", earlier, outcome, name)
		}
		names[name] = outcome
	}
	if Delivered.String() != "delivered" || NotAllowed.String() != "not_allowed" {
		t.Error("the names the log is searched for have changed")
	}
}

func TestFailureOutcomeSortsErrorsIntoKinds(t *testing.T) {
	wrapped := func(err error) error {
		return &url.Error{Op: "Post", URL: "https://example.com/hook", Err: &net.OpError{Op: "dial", Net: "tcp", Err: err}}
	}
	testCases := map[string]struct {
		err  error
		want Outcome
	}{
		"refused by the guard":           {err: wrapped(ErrDestinationNotAllowed), want: NotAllowed},
		"a name that does not exist":     {err: wrapped(&net.DNSError{Err: "no such host", IsNotFound: true}), want: HostNotFound},
		"a name server that timed out":   {err: wrapped(&net.DNSError{Err: "i/o timeout", IsTimeout: true}), want: TimedOut},
		"a deadline":                     {err: wrapped(context.DeadlineExceeded), want: TimedOut},
		"a certificate for another name": {err: wrapped(x509.HostnameError{Host: "example.com"}), want: CertificateNotTrusted},
		"a certificate nobody vouches":   {err: wrapped(x509.UnknownAuthorityError{}), want: CertificateNotTrusted},
		"an expired certificate":         {err: wrapped(x509.CertificateInvalidError{Reason: x509.Expired}), want: CertificateNotTrusted},
		"a connection that was refused":  {err: wrapped(errors.New("connection refused")), want: Unreachable},
		"anything else":                  {err: errors.New("something unexpected"), want: Unreachable},
	}

	for name, testCase := range testCases {
		if got := failureOutcome(testCase.err); got != testCase.want {
			t.Errorf("%s: outcome %d, want %d", name, got, testCase.want)
		}
	}
}
