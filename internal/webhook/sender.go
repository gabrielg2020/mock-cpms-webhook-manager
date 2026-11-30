package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	TimestampHeader = "X-Webhook-Timestamp"
	SignatureHeader = "X-Webhook-Signature"

	// What a destination says back is not shown to anyone, so only enough of it is read
	// to let the connection finish cleanly.
	maxResponseBytes = 1 << 10
)

// Sign returns the signature a receiver checks: HMAC-SHA256, keyed with the signing secret,
// over the timestamp, a full stop and the body. Signing the timestamp with the body means
// a copied request cannot be given a new time and sent again later.
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Outcome is what became of a test event.
type Outcome int

const (
	// Delivered: the destination answered with a 2xx status.
	Delivered Outcome = iota
	// Rejected: the destination answered with any other status, a redirect included.
	Rejected
	// NotAllowed: nothing was sent, because the destination is not a public address.
	NotAllowed
	TimedOut
	HostNotFound
	CertificateNotTrusted
	Unreachable
)

// String names an outcome for the log.
func (outcome Outcome) String() string {
	switch outcome {
	case Delivered:
		return "delivered"
	case Rejected:
		return "rejected"
	case NotAllowed:
		return "not_allowed"
	case TimedOut:
		return "timed_out"
	case HostNotFound:
		return "host_not_found"
	case CertificateNotTrusted:
		return "certificate_not_trusted"
	default:
		return "unreachable"
	}
}

// Delivery describes one test event: what was sent and what came back.
type Delivery struct {
	Outcome   Outcome
	Status    int
	Duration  time.Duration
	EventID   string
	Timestamp string
	Signature string
	Body      string
	// Err is for the log. It can name addresses, so it is never shown to the user.
	Err error
}

type testEvent struct {
	ID        string        `json:"id"`
	Type      string        `json:"type"`
	CreatedAt string        `json:"created_at"`
	Test      bool          `json:"test"`
	Data      testEventData `json:"data"`
}

type testEventData struct {
	Message string `json:"message"`
}

// Sender sends events to webhooks.
type Sender struct {
	client *http.Client
	now    func() time.Time
	// parse reads a stored URL again before anything is sent to it. It is ParseDestination,
	// except in this package's tests, whose servers cannot listen on port 443.
	parse func(raw string) (*url.URL, string)
}

// NewSender returns a sender that uses the client it is given for every request. Outside
// tests that client is the one from NewGuardedClient.
func NewSender(client *http.Client) *Sender {
	return &Sender{client: client, now: time.Now, parse: ParseDestination}
}

// SendTestEvent posts one signed test event to the destination and reports what happened.
// It does not return an error: a destination that cannot be reached is a result, not a fault.
func (sender *Sender) SendTestEvent(ctx context.Context, destination string, secret []byte) Delivery {
	started := sender.now()
	event := testEvent{
		ID:        "evt_" + rand.Text(),
		Type:      "webhook.test",
		CreatedAt: started.UTC().Format(time.RFC3339),
		Test:      true,
		Data:      testEventData{Message: "This is a test event from the Mock CPMS Webhook Manager."},
	}
	// Encoding a struct of strings and a boolean cannot fail.
	body, _ := json.Marshal(event)
	timestamp := strconv.FormatInt(started.Unix(), 10)

	delivery := Delivery{
		EventID:   event.ID,
		Timestamp: timestamp,
		Signature: Sign(secret, timestamp, body),
		Body:      string(body),
	}

	// The stored URL is read again by the same rules that accepted it.
	if _, problem := sender.parse(destination); problem != "" {
		delivery.Outcome = NotAllowed
		delivery.Err = errors.New(problem)
		return delivery
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, destination, bytes.NewReader(body))
	if err != nil {
		delivery.Outcome = NotAllowed
		delivery.Err = err
		return delivery
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "mock-cpms-webhook-manager")
	request.Header.Set(TimestampHeader, delivery.Timestamp)
	request.Header.Set(SignatureHeader, delivery.Signature)

	response, err := sender.client.Do(request)
	delivery.Duration = sender.now().Sub(started)
	if err != nil {
		delivery.Outcome = failureOutcome(err)
		// The client's error repeats the whole URL, which can carry a token in its query
		// string. What it wraps says what went wrong without it.
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		delivery.Err = err
		return delivery
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes))

	delivery.Status = response.StatusCode
	delivery.Outcome = Rejected
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		delivery.Outcome = Delivered
	}
	return delivery
}

// failureOutcome sorts an error from the HTTP client into the few kinds a user can act on.
func failureOutcome(err error) Outcome {
	var timeout net.Error
	var lookup *net.DNSError
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError

	switch {
	case errors.Is(err, ErrDestinationNotAllowed):
		return NotAllowed
	case errors.As(err, &lookup) && lookup.IsNotFound:
		return HostNotFound
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return TimedOut
	case errors.As(err, &certificate), errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &invalid):
		return CertificateNotTrusted
	default:
		return Unreachable
	}
}
