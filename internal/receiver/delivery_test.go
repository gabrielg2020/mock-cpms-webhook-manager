package receiver

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// The address a test server's certificate is issued for.
const receiverURL = "https://example.com/events"

// startReceiver runs a receiver behind TLS and returns a client that reaches it at
// receiverURL. The manager's sender only sends to port 443, which a test cannot listen
// on, so the client connects to the test server whatever address it is asked for.
func startReceiver(t *testing.T, key []byte) (*Receiver, *http.Client) {
	t.Helper()
	receiver, err := New(Options{Logger: slog.New(slog.DiscardHandler), Secret: key})
	if err != nil {
		t.Fatalf("create receiver: %v", err)
	}
	server := httptest.NewTLSServer(receiver.Routes())
	t.Cleanup(server.Close)

	transport, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("the test server's client has no transport to copy")
	}
	transport = transport.Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return receiver, &http.Client{Transport: transport}
}

func TestAcceptsATestEventFromTheManagersSender(t *testing.T) {
	receiver, client := startReceiver(t, signingKey)

	delivery := webhook.NewSender(client).SendTestEvent(t.Context(), receiverURL, signingKey)
	if delivery.Outcome != webhook.Delivered || delivery.Status != http.StatusNoContent {
		t.Fatalf("outcome = %s with status %d (%v), want delivered with 204", delivery.Outcome, delivery.Status, delivery.Err)
	}

	accepted, _, _ := receiver.kept.snapshot()
	if len(accepted) != 1 {
		t.Fatalf("the receiver holds %d events, want 1", len(accepted))
	}
	got := accepted[0]
	if got.ID != delivery.EventID || got.Type != "webhook.test" || !got.Test || got.Body != delivery.Body {
		t.Errorf("the receiver holds %+v, which is not the event that was sent (%s)", got, delivery.Body)
	}
}

func TestRefusesATestEventSignedWithAnotherSecret(t *testing.T) {
	receiver, client := startReceiver(t, signingKey)

	// What a receiver sees after the webhook's secret is rotated and before it is told the new one.
	rotated := bytes.Repeat([]byte{'r'}, 43)
	delivery := webhook.NewSender(client).SendTestEvent(t.Context(), receiverURL, rotated)
	if delivery.Outcome != webhook.Rejected || delivery.Status != http.StatusUnauthorized {
		t.Fatalf("outcome = %s with status %d (%v), want rejected with 401", delivery.Outcome, delivery.Status, delivery.Err)
	}

	accepted, refused, _ := receiver.kept.snapshot()
	if len(accepted) != 0 || len(refused) != 1 || refused[0].Reason != signatureWrong {
		t.Errorf("accepted %d, refused %+v; want nothing accepted and one wrong signature", len(accepted), refused)
	}
}

// send repeats a delivery exactly: the same body, timestamp and signature.
func send(t *testing.T, client *http.Client, delivery webhook.Delivery, body string) int {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, receiverURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set(webhook.TimestampHeader, delivery.Timestamp)
	request.Header.Set(webhook.SignatureHeader, delivery.Signature)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode
}

func TestACopiedDeliveryCannotBeUsedAgain(t *testing.T) {
	receiver, client := startReceiver(t, signingKey)

	delivery := webhook.NewSender(client).SendTestEvent(t.Context(), receiverURL, signingKey)
	if delivery.Outcome != webhook.Delivered {
		t.Fatalf("outcome = %s (%v), want delivered", delivery.Outcome, delivery.Err)
	}

	// Sent again at once, it is recognised as the same event and not listed again.
	if status := send(t, client, delivery, delivery.Body); status != http.StatusNoContent {
		t.Errorf("sent again at once: status = %d, want 204", status)
	}
	// With its body changed, its signature no longer matches.
	changed := strings.Replace(delivery.Body, "test event", "real event", 1)
	if changed == delivery.Body {
		t.Fatal("the body was not changed")
	}
	if status := send(t, client, delivery, changed); status != http.StatusUnauthorized {
		t.Errorf("sent again with another body: status = %d, want 401", status)
	}
	// Six minutes later its signature still matches, and its timestamp is too old.
	receiver.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if status := send(t, client, delivery, delivery.Body); status != http.StatusUnauthorized {
		t.Errorf("sent again six minutes later: status = %d, want 401", status)
	}

	accepted, refused, counted := receiver.kept.snapshot()
	if len(accepted) != 1 || counted != (totals{Accepted: 1, Repeats: 1, Refused: 2}) {
		t.Errorf("accepted %d, totals %+v; want one event, one repeat and two refusals", len(accepted), counted)
	}
	if len(refused) != 2 || refused[0].Reason != timestampStale || refused[1].Reason != signatureWrong {
		t.Errorf("refusals = %+v, want a stale timestamp and, before it, a wrong signature", refused)
	}
}
