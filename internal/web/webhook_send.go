package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

const tooManyTestEvents = "You have sent too many test events. Wait a minute, then try again."

type webhookTestEventPage struct {
	Webhook      webhookSummary
	Delivered    bool
	Explanation  string
	Status       int
	Milliseconds int64
	EventID      string
	Timestamp    string
	Signature    string
	Body         string
}

// limitTestEvents counts by user. A test event is a request this server makes to an
// address the user chose, so without a limit an account could use the server to hammer
// someone else's.
func (app *Application) limitTestEvents(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFrom(r.Context())
		allowed, retryAfter := app.testEventLimiter.Allow(strconv.FormatInt(user.ID, 10))
		if !allowed {
			app.testEventRefused(w, r, retryAfter)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// testEventRefused answers someone over the limit on the page they sent from: the
// webhook's page with the problem at the top or, for htmx, the problem alone, to go where
// the result would have gone. The webhook is loaded as it would be for sending, so being
// over the limit shows nothing of a webhook the user could not otherwise see.
func (app *Application) testEventRefused(w http.ResponseWriter, r *http.Request, retryAfter time.Duration) {
	row, ok := app.webhookFor(w, r, authz.SendTestEvent)
	if !ok {
		return
	}

	w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
	if isHTMX(r) {
		app.renderFragment(w, r, http.StatusTooManyRequests, "webhook", "test-event-problem", tooManyTestEvents)
		return
	}
	var problems validation.Errors
	problems.Add("send-test-event", tooManyTestEvents)
	app.showWebhook(w, r, http.StatusTooManyRequests, row, problems)
}

func (app *Application) webhookTestEvent(w http.ResponseWriter, r *http.Request) {
	row, ok := app.webhookFor(w, r, authz.SendTestEvent)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	secret, err := app.openSecret(r.Context(), row)
	if errors.Is(err, errWebhookNotFound) {
		app.notFound(w, r)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	// Recorded before anything is sent: if who asked cannot be recorded, nothing goes out.
	if err := app.queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditTestEventSent, audited(row))); err != nil {
		app.serverError(w, r, fmt.Errorf("record the test event in the audit log: %w", err))
		return
	}

	delivery := app.sender.SendTestEvent(r.Context(), row.URL, secret)

	attributes := []any{
		"request_id", requestIDFrom(r.Context()),
		"user_id", user.ID,
		"webhook_id", row.ID,
		"outcome", delivery.Outcome.String(),
		"status", delivery.Status,
		"duration_ms", delivery.Duration.Milliseconds(),
	}
	if delivery.Outcome == webhook.Delivered {
		app.logger.Info("test event delivered", attributes...)
	} else {
		// A destination that answered and refused the event leaves no error, only a status.
		if delivery.Err != nil {
			// The error can name the address a host led to. It goes to the log and not to the page.
			attributes = append(attributes, "error", delivery.Err.Error())
		}
		app.logger.Warn("test event not delivered", attributes...)
	}

	app.renderPageOrFragment(w, r, http.StatusOK, "webhook-test-event", "test-event-result", webhookTestEventPage{
		Webhook:      summaryOf(row),
		Delivered:    delivery.Outcome == webhook.Delivered,
		Explanation:  explainDelivery(delivery),
		Status:       delivery.Status,
		Milliseconds: delivery.Duration.Milliseconds(),
		EventID:      delivery.EventID,
		Timestamp:    delivery.Timestamp,
		Signature:    delivery.Signature,
		Body:         delivery.Body,
	})
}

// explainDelivery says what happened in words the destination's owner can act on. It
// never repeats the underlying error.
func explainDelivery(delivery webhook.Delivery) string {
	switch delivery.Outcome {
	case webhook.Delivered:
		return "The destination accepted the test event."
	case webhook.Rejected:
		if delivery.Status >= 300 && delivery.Status < 400 {
			return "The destination answered with a redirect. CPMS does not follow redirects, so the event was not delivered."
		}
		if delivery.Status == http.StatusUnauthorized || delivery.Status == http.StatusForbidden {
			return "The destination received the test event and refused it. That usually means the signature did not match. If the signing secret has been rotated, your service needs the new one."
		}
		return "The destination received the test event and did not accept it."
	case webhook.NotAllowed:
		return "Nothing was sent. CPMS only sends events to public internet addresses, over HTTPS on port 443."
	case webhook.TimedOut:
		return "The destination did not answer in time."
	case webhook.HostNotFound:
		return "Nothing was sent, because the destination's host name could not be found."
	case webhook.CertificateNotTrusted:
		return "Nothing was sent, because the destination's certificate could not be verified."
	default:
		return "The destination could not be reached."
	}
}
