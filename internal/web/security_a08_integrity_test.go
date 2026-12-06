package web

// A08:2025 Software or Data Integrity Failures: the signature that lets a receiver tell
// that an event came from here and was not altered on the way.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// keepsTheRequest stands where the network would be. It keeps what the sender was about
// to send, and answers as a destination that accepted it.
type keepsTheRequest struct {
	address string
	headers http.Header
	body    []byte
}

func (kept *keepsTheRequest) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	kept.address, kept.headers, kept.body = request.URL.String(), request.Header.Clone(), body
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
}

// signedBy works the signature out here, without the application's own function, the way
// a receiver would from the documentation: HMAC-SHA256 of the timestamp, a full stop and
// the body, with the signing secret as the key.
func signedBy(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// The real sender is used, from the button on the page to the request that would leave
// the server.
func TestSecurityATestEventIsSignedWithItsOwnWebhooksSecret(t *testing.T) {
	fixture := newSecurityFixture(t)
	kept := &keepsTheRequest{}
	fixture.app.sender = webhook.NewSender(&http.Client{Transport: kept})
	path := webhookPath(t, fixture.db, memberTeam, "dev01")
	secret := storedSecret(t, fixture.db, path)

	response := send(t, fixture.routes, http.MethodPost, path+"/test", url.Values{}, fixture.member)
	page := response.Body.String()

	if response.Code != http.StatusOK || !strings.Contains(page, "Test event delivered</h1>") {
		t.Fatalf("status = %d, want the page saying the event was delivered", response.Code)
	}
	if kept.address != memberTeamURLs[0] {
		t.Errorf("the event was sent to %q, want the webhook's own URL", kept.address)
	}
	timestamp, signature := kept.headers.Get(webhook.TimestampHeader), kept.headers.Get(webhook.SignatureHeader)
	if signature != signedBy(secret, timestamp, kept.body) {
		t.Errorf("the signature %q is not the one the webhook's secret gives for the timestamp and body that were sent", signature)
	}

	// The time is part of what is signed, so a copy of the request cannot be given a new
	// time and sent again later.
	sentAt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || time.Since(time.Unix(sentAt, 0)).Abs() > time.Minute {
		t.Errorf("the timestamp is %q, want the time the event was sent", timestamp)
	}
	later := strconv.FormatInt(sentAt+600, 10)
	altered := append([]byte{}, kept.body...)
	altered[len(altered)/2] ^= 1
	if signature == signedBy(secret, later, kept.body) || signature == signedBy(secret, timestamp, altered) {
		t.Error("the signature still matches after the timestamp or the body is changed")
	}

	for _, other := range fixture.signingSecrets(t) {
		if other != secret && signature == signedBy(other, timestamp, kept.body) {
			t.Error("another webhook's secret gives the same signature")
		}
	}

	// The page shows what was sent, so its owner can check the signature by hand, and
	// never the secret it was made with.
	for what, shown := range map[string]string{"the timestamp": timestamp, "the signature": signature} {
		if !strings.Contains(page, shown) {
			t.Errorf("the page does not show %s that was sent", what)
		}
	}
	if strings.Contains(page, secret) || strings.Contains(fixture.logs.String(), secret) {
		t.Error("the signing secret is on the page or in the log")
	}
}
