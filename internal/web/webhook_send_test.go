package web

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/ratelimit"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

const (
	intranetURL      = "https://intranet.example.com/cpms/webhooks"
	problemNotPublic = "Destination URL must not be a private or internal address"
)

// testResolver answers for the few names the tests need, with no network. Any other name
// cannot be found, which is what example.com hosts are in real life too.
type testResolver map[string]string

func (resolver testResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	address, ok := resolver[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(address)}, nil
}

func testGuard() *webhook.Guard {
	return webhook.NewGuard(testResolver{
		"intranet.example.com": "10.1.2.3",
		"public.example.com":   "8.8.8.8",
	})
}

// fakeSender stands in for the part that makes real requests. It remembers what it was
// asked to send and answers with whatever the test prepared.
type fakeSender struct {
	delivery     webhook.Delivery
	destinations []string
	secrets      []string
}

func (sender *fakeSender) SendTestEvent(_ context.Context, destination string, secret []byte) webhook.Delivery {
	sender.destinations = append(sender.destinations, destination)
	sender.secrets = append(sender.secrets, string(secret))
	return sender.delivery
}

func delivered() webhook.Delivery {
	return webhook.Delivery{
		Outcome:   webhook.Delivered,
		Status:    http.StatusOK,
		Duration:  42 * time.Millisecond,
		EventID:   "evt_TESTEVENT",
		Timestamp: "1700000000",
		Signature: "sha256=0123456789abcdef",
		Body:      `{"id":"evt_TESTEVENT","type":"webhook.test"}`,
	}
}

func testEvents(t *testing.T, app *Application) int {
	t.Helper()
	return count(t, app.db, "SELECT COUNT(*) FROM audit_log WHERE action = 'webhook.test_event_sent'")
}

func TestApplicationNeedsAGuardAndASender(t *testing.T) {
	db := newTestDatabase(t)
	base := Options{Logger: slog.New(slog.DiscardHandler), HealthCheck: healthy, Database: db, Secrets: testSecrets(t)}

	withoutGuard := base
	withoutGuard.Sender = &fakeSender{}
	withoutSender := base
	withoutSender.Guard = testGuard()

	for name, options := range map[string]Options{"no guard": withoutGuard, "no sender": withoutSender} {
		if _, err := New(options); err == nil {
			t.Errorf("%s: the application was created", name)
		}
	}
}

func TestSendingATestEvent(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	secret := storedSecret(t, db, path)

	page := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	if !strings.Contains(page, `<form method="post" action="`+path+`/test"`) {
		t.Error("the webhook's page has no button for sending a test event")
	}

	response := send(t, routes, http.MethodPost, path+"/test", url.Values{}, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if len(sender.destinations) != 1 || sender.destinations[0] != memberTeamURLs[0] {
		t.Errorf("sent to %q, want the webhook's own URL once", sender.destinations)
	}
	if len(sender.secrets) != 1 || sender.secrets[0] != secret {
		t.Error("the event was not signed with the webhook's own secret")
	}
	for what, want := range map[string]string{
		"that it was delivered": "Test event delivered</h1>",
		"which webhook":         "MOT webhook for dev01",
		"the explanation":       "The destination accepted the test event.",
		"the status":            `<strong class="govuk-tag govuk-tag--green">Status 200</strong>`,
		"the time taken":        "42 milliseconds",
		"the event's ID":        "evt_TESTEVENT",
		"the timestamp":         "1700000000",
		"the signature":         "sha256=0123456789abcdef",
		"the body, escaped":     "{&#34;id&#34;:&#34;evt_TESTEVENT&#34;,&#34;type&#34;:&#34;webhook.test&#34;}",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, secret) || strings.Contains(logs.String(), secret) {
		t.Error("the signing secret is on the page or in the log")
	}

	var detail, sentBy, requestID string
	audit := db.QueryRowContext(t.Context(), `
		SELECT audit_log.detail, users.email, audit_log.request_id
		FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.action = 'webhook.test_event_sent' AND audit_log.entity_id = ?`, strings.TrimPrefix(path, "/webhooks/"))
	if err := audit.Scan(&detail, &sentBy, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if detail != `{"team":"MOT","environment":"dev01"}` || sentBy != seed.MemberEmail || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry = %s by %s for request %s", detail, sentBy, requestID)
	}

	lines := logLines(t, logs, "test event delivered")
	if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["outcome"] != "delivered" || lines[0]["status"] != float64(200) {
		t.Fatalf("logged %v, want one line saying it was delivered with status 200", lines)
	}
	if lines[0]["user_id"] == nil || lines[0]["webhook_id"] == nil || lines[0]["duration_ms"] != float64(42) {
		t.Errorf("the log line %v does not name the user, the webhook and the time taken", lines[0])
	}
}

func TestATestEventThatIsNotDelivered(t *testing.T) {
	testCases := map[string]struct {
		delivery webhook.Delivery
		want     string
		answer   string
	}{
		"refused by the destination": {
			delivery: webhook.Delivery{Outcome: webhook.Rejected, Status: 500},
			want:     "The destination received the test event and did not accept it.",
			answer:   `<strong class="govuk-tag govuk-tag--red">Status 500</strong>`,
		},
		"refused as unauthorised": {
			delivery: webhook.Delivery{Outcome: webhook.Rejected, Status: 401},
			want:     "That usually means the signature did not match. If the signing secret has been rotated, your service needs the new one.",
			answer:   `<strong class="govuk-tag govuk-tag--red">Status 401</strong>`,
		},
		"refused as forbidden": {
			delivery: webhook.Delivery{Outcome: webhook.Rejected, Status: 403},
			want:     "That usually means the signature did not match.",
			answer:   `<strong class="govuk-tag govuk-tag--red">Status 403</strong>`,
		},
		"a redirect": {
			delivery: webhook.Delivery{Outcome: webhook.Rejected, Status: 302},
			want:     "CPMS does not follow redirects",
			answer:   `<strong class="govuk-tag govuk-tag--red">Status 302</strong>`,
		},
		"a private address": {
			delivery: webhook.Delivery{Outcome: webhook.NotAllowed, Err: errors.New("dial tcp 10.1.2.3:443: destination is not a public address on port 443")},
			want:     "Nothing was sent. CPMS only sends events to public internet addresses",
			answer:   "No answer",
		},
		"no answer in time": {
			delivery: webhook.Delivery{Outcome: webhook.TimedOut, Err: context.DeadlineExceeded},
			want:     "The destination did not answer in time.",
			answer:   "No answer",
		},
		"a name that does not exist": {
			delivery: webhook.Delivery{Outcome: webhook.HostNotFound, Err: errors.New("lookup mot-dev01.example.com: no such host")},
			want:     "the destination&#39;s host name could not be found",
			answer:   "No answer",
		},
		"a certificate that is not trusted": {
			delivery: webhook.Delivery{Outcome: webhook.CertificateNotTrusted, Err: errors.New("x509: certificate signed by unknown authority")},
			want:     "the destination&#39;s certificate could not be verified",
			answer:   "No answer",
		},
		"nothing listening": {
			delivery: webhook.Delivery{Outcome: webhook.Unreachable, Err: errors.New("dial tcp 203.0.113.9:443: connect: connection refused")},
			want:     "The destination could not be reached.",
			answer:   "No answer",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			app.sender = &fakeSender{delivery: testCase.delivery}
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

			response := send(t, routes, http.MethodPost, webhookPath(t, db, memberTeam, "dev01")+"/test", url.Values{}, member)
			body := response.Body.String()

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			if !strings.Contains(body, "Test event not delivered</h1>") || !strings.Contains(body, testCase.want) || !strings.Contains(body, testCase.answer) {
				t.Error("the page does not say what happened")
			}
			// The error can name an address the host led to. That is for the log only.
			if testCase.delivery.Err != nil && strings.Contains(body, testCase.delivery.Err.Error()) {
				t.Error("the page shows the underlying error")
			}
			lines := logLines(t, logs, "test event not delivered")
			if len(lines) != 1 || lines[0]["level"] != "WARN" || lines[0]["outcome"] != testCase.delivery.Outcome.String() {
				t.Fatalf("logged %v, want one warning naming the outcome", lines)
			}
			logged, hasError := lines[0]["error"]
			if testCase.delivery.Err != nil && logged != testCase.delivery.Err.Error() {
				t.Errorf("the log has error %v, want %v", logged, testCase.delivery.Err)
			}
			if testCase.delivery.Err == nil && hasError {
				t.Errorf("the log has error %v, although the destination answered and there was none", logged)
			}
			if testEvents(t, app) != 1 {
				t.Error("the attempt was not recorded")
			}
		})
	}
}

// The permission matrix lets a member test their team's webhooks in every environment,
// production included, and an inactive webhook can be tested before it is switched on.
func TestWhoMaySendATestEvent(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	allowed := map[string]struct {
		cookie *http.Cookie
		path   string
	}{
		"a member, in production":        {cookie: member, path: webhookPath(t, db, memberTeam, "prod")},
		"a member, an inactive webhook":  {cookie: member, path: webhookPath(t, db, memberTeam, "preprod")},
		"an admin, another team's":       {cookie: admin, path: webhookPath(t, db, otherTeam, "dev01")},
		"an admin, a team's production":  {cookie: admin, path: webhookPath(t, db, otherTeam, "prod")},
		"a member, outside production":   {cookie: member, path: webhookPath(t, db, memberTeam, "dev01")},
		"an admin, the member's webhook": {cookie: admin, path: webhookPath(t, db, memberTeam, "dev01")},
	}
	for name, testCase := range allowed {
		if response := send(t, routes, http.MethodPost, testCase.path+"/test", url.Values{}, testCase.cookie); response.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", name, response.Code)
		}
	}
	sentSoFar := len(sender.destinations)
	if sentSoFar != len(allowed) {
		t.Fatalf("sent %d events, want %d", sentSoFar, len(allowed))
	}

	missing := send(t, routes, http.MethodPost, "/webhooks/999999/test", url.Values{}, admin)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("a webhook that does not exist: status = %d, want 404", missing.Code)
	}
	// The member has nearly used up a minute's allowance, so the count starts again here.
	app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
	for _, target := range []string{webhookPath(t, db, otherTeam, "dev01") + "/test", "/webhooks/0/test", "/webhooks/abc/test"} {
		response := send(t, routes, http.MethodPost, target, url.Values{}, member)
		if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "Page not found") {
			t.Errorf("%s: status = %d, want the 404 page", target, response.Code)
		}
	}
	if len(sender.destinations) != sentSoFar || testEvents(t, app) != sentSoFar {
		t.Error("an event was sent or recorded for a webhook the user may not see")
	}
	if len(logLines(t, logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal, which shows it exists")
	}
}

func TestTestEventsAreLimitedForEachUser(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	target := webhookPath(t, db, memberTeam, "dev01") + "/test"

	for attempt := 1; attempt <= testEventsPerMinute; attempt++ {
		if response := send(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusOK {
			t.Fatalf("attempt %d: status = %d, want 200", attempt, response.Code)
		}
	}

	refused := send(t, routes, http.MethodPost, target, url.Values{}, member)
	if refused.Code != http.StatusTooManyRequests || !strings.Contains(refused.Body.String(), tooManyTestEvents) {
		t.Errorf("one more: status = %d, want 429 saying there have been too many", refused.Code)
	}
	if wait, err := strconv.Atoi(refused.Header().Get("Retry-After")); err != nil || wait < 1 || wait > 61 {
		t.Errorf("Retry-After = %q, want up to a minute", refused.Header().Get("Retry-After"))
	}
	if len(sender.destinations) != testEventsPerMinute || testEvents(t, app) != testEventsPerMinute {
		t.Errorf("sent %d and recorded %d, want %d of each", len(sender.destinations), testEvents(t, app), testEventsPerMinute)
	}

	// The limit follows the account, not the address the request came from.
	again := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if response := send(t, routes, http.MethodPost, target, url.Values{}, again); response.Code != http.StatusTooManyRequests {
		t.Errorf("the same account signed in again: status = %d, want 429", response.Code)
	}
	if response := send(t, routes, http.MethodPost, target, url.Values{}, admin); response.Code != http.StatusOK {
		t.Errorf("another account from the same address: status = %d, want 200", response.Code)
	}
}

// Someone over the limit is answered on the webhook's own page, with the problem at the
// top where an error summary goes, and not on a page that says nothing else.
func TestTooManyTestEventsIsShownOnTheWebhooksPage(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	app.testEventLimiter = ratelimit.New(1, time.Minute)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if response := send(t, routes, http.MethodPost, path+"/test", url.Values{}, member); response.Code != http.StatusOK {
		t.Fatalf("the first test event: status = %d, want 200", response.Code)
	}

	refused := send(t, routes, http.MethodPost, path+"/test", url.Values{}, member)
	body := refused.Body.String()

	if refused.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", refused.Code)
	}
	for what, want := range map[string]string{
		"the problem, linked to the button":     `<li><a href="#send-test-event">` + tooManyTestEvents + `</a></li>`,
		"an error summary that takes the focus": `<div class="govuk-error-summary" data-module="govuk-error-summary">`,
		"Error at the start of the title":       `<title>Error: MOT webhook for dev01`,
		"the webhook":                           memberTeamURLs[0],
		"the button, to try again later":        `id="send-test-event"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "Test event delivered") || strings.Contains(body, "evt_TESTEVENT") {
		t.Error("the page shows a result, although nothing was sent")
	}
	if wait, err := strconv.Atoi(refused.Header().Get("Retry-After")); err != nil || wait < 1 || wait > 61 {
		t.Errorf("Retry-After = %q, want up to a minute", refused.Header().Get("Retry-After"))
	}
	if len(sender.destinations) != 1 || testEvents(t, app) != 1 {
		t.Errorf("sent %d and recorded %d, want only the first", len(sender.destinations), testEvents(t, app))
	}

	// The page is the ordinary one when nothing has been refused.
	ordinary := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	if strings.Contains(ordinary, "govuk-error-summary") || strings.Contains(ordinary, "<title>Error: ") {
		t.Error("the webhook's page shows a problem when there is none")
	}
}

// htmx puts the same problem where the result would have gone. That place is already read
// out by screen readers, so the answer has no alert of its own inside it.
func TestTooManyTestEventsIsSentToHtmxAsTheProblemAlone(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	app.testEventLimiter = ratelimit.New(1, time.Minute)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	target := webhookPath(t, db, memberTeam, "dev01") + "/test"
	if response := sendHTMX(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusOK {
		t.Fatalf("the first test event: status = %d, want 200", response.Code)
	}

	refused := sendHTMX(t, routes, http.MethodPost, target, url.Values{}, member)

	const want = `<div class="govuk-error-summary">
  <h3 class="govuk-error-summary__title">There is a problem</h3>
  <div class="govuk-error-summary__body">
    <p>` + tooManyTestEvents + `</p>
  </div>
</div>`
	if refused.Code != http.StatusTooManyRequests || strings.TrimSpace(refused.Body.String()) != want {
		t.Errorf("status = %d with %q, want 429 with the problem and nothing else", refused.Code, refused.Body.String())
	}
	if wait, err := strconv.Atoi(refused.Header().Get("Retry-After")); err != nil || wait < 1 || wait > 61 {
		t.Errorf("Retry-After = %q, want up to a minute", refused.Header().Get("Retry-After"))
	}
	if len(sender.destinations) != 1 || testEvents(t, app) != 1 {
		t.Errorf("sent %d and recorded %d, want only the first", len(sender.destinations), testEvents(t, app))
	}
}

// The limit is one count for an account, however its requests are sent.
func TestTheTestEventLimitCountsRequestsWithAndWithoutHtmxTogether(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	target := webhookPath(t, db, memberTeam, "dev01") + "/test"

	for attempt := 1; attempt <= testEventsPerMinute; attempt++ {
		request := send
		if attempt%2 == 0 {
			request = sendHTMX
		}
		if response := request(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusOK {
			t.Fatalf("attempt %d: status = %d, want 200", attempt, response.Code)
		}
	}

	for name, request := range map[string]func(*testing.T, http.Handler, string, string, url.Values, ...*http.Cookie) *httptest.ResponseRecorder{"without htmx": send, "with htmx": sendHTMX} {
		if response := request(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusTooManyRequests {
			t.Errorf("one more %s: status = %d, want 429", name, response.Code)
		}
	}
	if len(sender.destinations) != testEventsPerMinute || testEvents(t, app) != testEventsPerMinute {
		t.Errorf("sent %d and recorded %d, want %d of each", len(sender.destinations), testEvents(t, app), testEventsPerMinute)
	}
}

// Being over the limit must not show anything of a webhook the user could not otherwise see.
func TestTooManyTestEventsShowsNothingOfAWebhookTheUserMayNotSee(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	app.testEventLimiter = ratelimit.New(1, time.Minute)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	missing := send(t, routes, http.MethodGet, "/webhooks/999999", nil, member)
	if response := send(t, routes, http.MethodPost, webhookPath(t, db, memberTeam, "dev01")+"/test", url.Values{}, member); response.Code != http.StatusOK {
		t.Fatalf("the member's one test event: status = %d, want 200", response.Code)
	}

	for _, target := range []string{webhookPath(t, db, otherTeam, "dev01") + "/test", "/webhooks/999999/test", "/webhooks/abc/test"} {
		for name, response := range map[string]*httptest.ResponseRecorder{
			"without htmx": send(t, routes, http.MethodPost, target, url.Values{}, member),
			"with htmx":    sendHTMX(t, routes, http.MethodPost, target, url.Values{}, member),
		} {
			if response.Code != http.StatusNotFound || response.Body.String() != missing.Body.String() {
				t.Errorf("%s %s: status = %d, want the same 404 page as a webhook that does not exist", target, name, response.Code)
			}
			if response.Header().Get("Retry-After") != "" {
				t.Errorf("%s %s: the answer says when to try again, which shows the request was understood", target, name)
			}
		}
	}
	if len(sender.destinations) != 1 || len(logLines(t, logs, "access denied")) != 0 {
		t.Error("an event was sent, or another team's webhook was answered as a refusal")
	}
}

func TestATestEventSentByHtmxIsAnsweredWithTheResultAlone(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	secret := storedSecret(t, db, path)

	page := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	for what, want := range map[string]string{
		"a form htmx sends in place":    `action="` + path + `/test" novalidate hx-post="` + path + `/test" hx-target="#test-event-result" hx-sync="this:drop"`,
		"somewhere to put the result":   `<div id="test-event-result" role="status"></div>`,
		"a line to show while it waits": `<p class="govuk-body htmx-indicator">Sending the test event…</p>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the webhook's page does not have %s", what)
		}
	}

	response := sendHTMX(t, routes, http.MethodPost, path+"/test", url.Values{}, member)
	body := response.Body.String()

	if response.Code != http.StatusOK || wholePage(response) {
		t.Fatalf("status = %d, want 200 with the result and no page around it", response.Code)
	}
	for what, want := range map[string]string{
		"that it was delivered": `<h3 class="govuk-heading-s">Test event delivered</h3>`,
		"the explanation":       "The destination accepted the test event.",
		"the status":            `<strong class="govuk-tag govuk-tag--green">Status 200</strong>`,
		"the time taken":        "42 milliseconds",
		"the event's ID":        "evt_TESTEVENT",
		"the signature":         "sha256=0123456789abcdef",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the result does not show %s", what)
		}
	}
	for _, unwanted := range []string{"<h1", "<title>", "govuk-back-link", "Send another test event", "<form", secret} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the result contains %q", unwanted)
		}
	}

	// Sent the ordinary way as well, the two leave the same behind them.
	if plain := send(t, routes, http.MethodPost, path+"/test", url.Values{}, member); plain.Code != http.StatusOK || !wholePage(plain) {
		t.Fatalf("without htmx: status = %d, want 200 with the whole page", plain.Code)
	}
	if len(sender.destinations) != 2 || sender.destinations[0] != memberTeamURLs[0] || sender.secrets[0] != secret || sender.secrets[1] != secret {
		t.Errorf("sent to %q, want the webhook's own URL twice, signed with its secret", sender.destinations)
	}
	const recorded = `
		SELECT COUNT(*) FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.action = 'webhook.test_event_sent' AND audit_log.entity_id = ?
		  AND audit_log.detail = '{"team":"MOT","environment":"dev01"}' AND users.email = ?`
	if count(t, db, recorded, strings.TrimPrefix(path, "/webhooks/"), seed.MemberEmail) != 2 {
		t.Error("the two test events were not recorded alike")
	}
	if len(logLines(t, logs, "test event delivered")) != 2 {
		t.Error("the two test events were not logged alike")
	}
}

func TestATestEventSentByHtmxThatIsNotDelivered(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	failure := errors.New("dial tcp 10.1.2.3:443: destination is not a public address on port 443")
	app.sender = &fakeSender{delivery: webhook.Delivery{Outcome: webhook.NotAllowed, Err: failure}}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := sendHTMX(t, routes, http.MethodPost, webhookPath(t, db, memberTeam, "dev01")+"/test", url.Values{}, member)
	body := response.Body.String()

	if response.Code != http.StatusOK || wholePage(response) {
		t.Fatalf("status = %d, want 200 with the result and no page around it", response.Code)
	}
	if !strings.Contains(body, `<h3 class="govuk-heading-s">Test event not delivered</h3>`) || !strings.Contains(body, "Nothing was sent. CPMS only sends events to public internet addresses") || !strings.Contains(body, "No answer") {
		t.Error("the result does not say what happened")
	}
	if strings.Contains(body, failure.Error()) || strings.Contains(body, "10.1.2.3") {
		t.Error("the result shows the underlying error")
	}
	if lines := logLines(t, logs, "test event not delivered"); len(lines) != 1 || lines[0]["error"] != failure.Error() {
		t.Errorf("logged %v, want one warning with the error", lines)
	}
	if testEvents(t, app) != 1 {
		t.Error("the attempt was not recorded")
	}
}

// If who asked cannot be recorded, or the secret cannot be opened, nothing leaves the server.
func TestNothingIsSentWhenATestEventCannotBeRecordedOrSigned(t *testing.T) {
	testCases := map[string]string{
		"the audit log is broken":     "DROP TABLE audit_log",
		"the secret does not decrypt": "UPDATE webhooks SET secret_ciphertext = x'0102030405'",
	}

	for name, breakIt := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			sender := &fakeSender{delivery: delivered()}
			app.sender = sender
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			target := webhookPath(t, db, memberTeam, "dev01") + "/test"
			if _, err := db.ExecContext(t.Context(), breakIt); err != nil {
				t.Fatalf("break it: %v", err)
			}

			response := send(t, routes, http.MethodPost, target, url.Values{}, member)

			if response.Code != http.StatusInternalServerError || len(logLines(t, logs, "request failed")) != 1 {
				t.Errorf("status = %d, want 500 with the failure logged once", response.Code)
			}
			if len(sender.destinations) != 0 {
				t.Error("the event was sent")
			}
		})
	}
}

func TestATestEventForAWebhookThatHasGone(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	working := app.queries
	app.queries = failingQueries{Querier: working, webhookSecret: errors.New("the database is not answering")}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	target := webhookPath(t, db, memberTeam, "dev01") + "/test"

	if response := send(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusInternalServerError {
		t.Errorf("the database failed: status = %d, want 500", response.Code)
	}

	app.queries = failingQueries{Querier: working, webhookSecret: sql.ErrNoRows}
	if response := send(t, routes, http.MethodPost, target, url.Values{}, member); response.Code != http.StatusNotFound {
		t.Errorf("the webhook had gone: status = %d, want 404", response.Code)
	}
	if len(sender.destinations) != 0 || testEvents(t, app) != 0 {
		t.Error("an event was sent or recorded")
	}
}

func TestATestEventFromAnotherSiteIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := postFromAnotherSite(t, routes, webhookPath(t, db, memberTeam, "dev01")+"/test", url.Values{}, member)

	if response.Code != http.StatusForbidden || len(sender.destinations) != 0 {
		t.Errorf("status = %d, want 403 with nothing sent", response.Code)
	}
}

// A destination that is, or leads to, a private address is refused when it is typed in.
func TestAPrivateDestinationIsRefusedWhenItIsSaved(t *testing.T) {
	destinations := map[string]string{
		"this machine":                  "https://127.0.0.1/hook",
		"this machine, IPv6":            "https://[::1]/hook",
		"the cloud metadata service":    "https://169.254.169.254/latest/meta-data/",
		"a private address":             "https://10.0.0.5/hook",
		"a Docker network":              "https://172.18.0.2/hook",
		"a name with a private address": intranetURL,
	}

	for name, destination := range destinations {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			existing := webhookPath(t, db, memberTeam, "dev01")
			before := readWebhook(t, db, existing)

			added := newWebhookRequest(t, db)
			added.Set("url", destination)
			create := send(t, routes, http.MethodPost, "/webhooks/new", added, member)

			changed := changeRequest(t, db)
			changed.Set("url", destination)
			change := send(t, routes, http.MethodPost, existing+"/edit", changed, member)

			for what, response := range map[string]int{"adding": create.Code, "changing": change.Code} {
				if response != http.StatusUnprocessableEntity {
					t.Errorf("%s: status = %d, want 422", what, response)
				}
			}
			if !strings.Contains(create.Body.String(), `<li><a href="#url">`+problemNotPublic+`</a></li>`) || !strings.Contains(change.Body.String(), problemNotPublic) {
				t.Error("the page does not say the address is private or internal")
			}
			if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || !sameWebhook(before, readWebhook(t, db, existing)) {
				t.Error("the destination was stored")
			}
		})
	}
}

func TestAPublicDestinationIsAccepted(t *testing.T) {
	for name, destination := range map[string]string{
		"a name with a public address":      "https://public.example.com/cpms/webhooks",
		"a name that cannot be looked up":   newWebhookURL,
		"a public address":                  "https://8.8.8.8/cpms/webhooks",
		"a public address with port 443":    "https://8.8.8.8:443/cpms/webhooks",
		"a name with a public IPv6 literal": "https://[2606:4700:4700::1111]/cpms/webhooks",
	} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			form := newWebhookRequest(t, db)
			form.Set("url", destination)

			if response := send(t, routes, http.MethodPost, "/webhooks/new", form, member); response.Code != http.StatusSeeOther {
				t.Errorf("status = %d, want 303", response.Code)
			}
		})
	}
}
