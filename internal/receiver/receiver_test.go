package receiver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// The manager's secrets are 43 characters long.
var signingKey = bytes.Repeat([]byte{'k'}, 43)

var arrival = time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)

func newTestReceiver(t *testing.T) *Receiver {
	t.Helper()
	return newLoggingReceiver(t, io.Discard)
}

func newLoggingReceiver(t *testing.T, log io.Writer) *Receiver {
	t.Helper()
	receiver, err := New(Options{Logger: slog.New(slog.NewJSONHandler(log, nil)), Secret: signingKey})
	if err != nil {
		t.Fatalf("create receiver: %v", err)
	}
	receiver.now = func() time.Time { return arrival }
	return receiver
}

func eventBody(id string) string {
	return `{"id":"` + id + `","type":"webhook.test","created_at":"2026-11-30T12:00:00Z","test":true,"data":{"message":"hello"}}`
}

func post(t *testing.T, handler http.Handler, timestamp, signature string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/events", body)
	if timestamp != "" {
		request.Header.Set(timestampHeader, timestamp)
	}
	if signature != "" {
		request.Header.Set(signatureHeader, signature)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// deliver posts a body the way the manager would: signed by the manager's own code.
func deliver(t *testing.T, handler http.Handler, key []byte, body string) *httptest.ResponseRecorder {
	t.Helper()
	timestamp := strconv.FormatInt(arrival.Unix(), 10)
	return post(t, handler, timestamp, webhook.Sign(key, timestamp, []byte(body)), strings.NewReader(body))
}

func get(t *testing.T, handler http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	return recorder
}

func TestAcceptsADeliveryTheManagerSigned(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	response := deliver(t, routes, signingKey, eventBody("evt_ACCEPTED"))
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}

	page := get(t, routes, "/").Body.String()
	for _, want := range []string{"evt_ACCEPTED", "webhook.test", "30 November 2026 at 12:00:00 UTC", "&#34;message&#34;:&#34;hello&#34;"} {
		if !strings.Contains(page, want) {
			t.Errorf("page does not contain %q", want)
		}
	}
	if _, _, counted := receiver.kept.snapshot(); counted != (totals{Accepted: 1}) {
		t.Errorf("totals = %+v, want one accepted and nothing else", counted)
	}
}

func TestKeepsNothingFromADeliveryItRefuses(t *testing.T) {
	now := strconv.FormatInt(arrival.Unix(), 10)
	body := eventBody("evt_MARKER")
	otherKey := bytes.Repeat([]byte{'x'}, 43)

	testCases := []struct {
		name       string
		timestamp  string
		signature  string
		wantStatus int
		wantWhy    string
	}{
		{name: "signed with another secret", timestamp: now, signature: webhook.Sign(otherKey, now, []byte(body)), wantStatus: http.StatusUnauthorized, wantWhy: "The signature did not match"},
		{name: "signed for another body", timestamp: now, signature: webhook.Sign(signingKey, now, []byte(eventBody("evt_OTHER"))), wantStatus: http.StatusUnauthorized, wantWhy: "The signature did not match"},
		{name: "no headers at all", wantStatus: http.StatusBadRequest, wantWhy: "missing or not in the expected form"},
		{name: "old", timestamp: "1", signature: webhook.Sign(signingKey, "1", []byte(body)), wantStatus: http.StatusUnauthorized, wantWhy: "more than 5 minutes"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var log bytes.Buffer
			receiver := newLoggingReceiver(t, &log)
			routes := receiver.Routes()

			response := post(t, routes, testCase.timestamp, testCase.signature, strings.NewReader(body))
			if response.Code != testCase.wantStatus {
				t.Errorf("status = %d, want %d", response.Code, testCase.wantStatus)
			}
			if strings.Contains(response.Body.String(), "evt_MARKER") {
				t.Error("the answer repeats what was sent")
			}

			page := get(t, routes, "/").Body.String()
			if strings.Contains(page, "evt_MARKER") {
				t.Error("the page shows something from a delivery that was refused")
			}
			if !strings.Contains(page, testCase.wantWhy) {
				t.Errorf("the page does not say why: want %q", testCase.wantWhy)
			}
			if !strings.Contains(page, fmt.Sprintf("Answered with status %d.", testCase.wantStatus)) {
				t.Errorf("the page does not show status %d", testCase.wantStatus)
			}
			unwanted := []string{"evt_MARKER", string(signingKey)}
			if claimed, found := strings.CutPrefix(testCase.signature, signaturePrefix); found {
				unwanted = append(unwanted, claimed)
			}
			for _, text := range unwanted {
				if strings.Contains(log.String(), text) {
					t.Errorf("the log of a refused delivery contains %q", text)
				}
			}
			if _, _, counted := receiver.kept.snapshot(); counted != (totals{Refused: 1}) {
				t.Errorf("totals = %+v, want one refused and nothing else", counted)
			}
		})
	}
}

func TestARepeatIsAnsweredTheSameAndListedOnce(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	for attempt := range 3 {
		if response := deliver(t, routes, signingKey, eventBody("evt_REPEATED")); response.Code != http.StatusNoContent {
			t.Errorf("attempt %d: status = %d, want 204", attempt+1, response.Code)
		}
	}

	page := get(t, routes, "/").Body.String()
	if got := strings.Count(page, "<code>evt_REPEATED</code>"); got != 1 {
		t.Errorf("the event is listed %d times, want once", got)
	}
	if _, _, counted := receiver.kept.snapshot(); counted != (totals{Accepted: 1, Repeats: 2}) {
		t.Errorf("totals = %+v, want one accepted and two repeats", counted)
	}
}

func TestReadsTheBodyOnlyAfterTheSignatureIsChecked(t *testing.T) {
	testCases := []struct {
		name string
		body string
	}{
		{name: "not JSON", body: "this is not JSON"},
		{name: "JSON that is not an object", body: `["evt_LIST"]`},
		{name: "no ID", body: `{"type":"webhook.test"}`},
		{name: "empty", body: ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			receiver := newTestReceiver(t)
			routes := receiver.Routes()

			if response := deliver(t, routes, signingKey, testCase.body); response.Code != http.StatusBadRequest {
				t.Errorf("signed: status = %d, want 400", response.Code)
			}
			// Unsigned, the same body is refused for its signature and never read.
			if response := post(t, routes, "1796040000", signaturePrefix+"00", strings.NewReader(testCase.body)); response.Code != http.StatusUnauthorized {
				t.Errorf("unsigned: status = %d, want 401", response.Code)
			}

			_, refused, _ := receiver.kept.snapshot()
			if len(refused) != 2 || refused[1].Reason != notAnEvent || refused[0].Reason != signatureWrong {
				t.Errorf("refusals = %+v, want not an event and then a wrong signature", refused)
			}
		})
	}
}

func paddedEvent(id string, length int) string {
	start := `{"id":"` + id + `","type":"webhook.test","test":true,"data":{"message":"`
	end := `"}}`
	return start + strings.Repeat("a", length-len(start)-len(end)) + end
}

func TestRefusesABodyOverTheLimit(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	if response := deliver(t, routes, signingKey, paddedEvent("evt_FULL", maxBodyBytes)); response.Code != http.StatusNoContent {
		t.Errorf("a body of exactly the limit: status = %d, want 204", response.Code)
	}
	if response := deliver(t, routes, signingKey, paddedEvent("evt_OVER", maxBodyBytes+1)); response.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body one byte over the limit: status = %d, want 413", response.Code)
	}

	page := get(t, routes, "/").Body.String()
	if !strings.Contains(page, "evt_FULL") || strings.Contains(page, "evt_OVER") {
		t.Error("the page should list the event that fitted and not the one that did not")
	}
	if !strings.Contains(page, "The body was too large") {
		t.Error("the page does not say a body was too large")
	}
}

func TestASenderThatStopsPartWayIsNotCounted(t *testing.T) {
	receiver := newTestReceiver(t)

	response := post(t, receiver.Routes(), "1796040000", knownSignature, iotest.ErrReader(errors.New("connection lost")))
	if response.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.Code)
	}
	if _, _, counted := receiver.kept.snapshot(); counted != (totals{}) {
		t.Errorf("totals = %+v, want nothing counted", counted)
	}
}

func TestKeepsOnlyTheNewest(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	for number := 1; number <= maxAccepted+5; number++ {
		deliver(t, routes, signingKey, eventBody(fmt.Sprintf("evt_%03d", number)))
	}
	for range maxRefused + 5 {
		post(t, routes, "", "", strings.NewReader("unsigned"))
	}

	accepted, refused, counted := receiver.kept.snapshot()
	if len(accepted) != maxAccepted || len(refused) != maxRefused {
		t.Errorf("kept %d events and %d refusals, want %d and %d", len(accepted), len(refused), maxAccepted, maxRefused)
	}
	if counted != (totals{Accepted: maxAccepted + 5, Refused: maxRefused + 5}) {
		t.Errorf("totals = %+v, want every delivery counted", counted)
	}

	page := get(t, routes, "/").Body.String()
	if strings.Contains(page, "evt_005") || !strings.Contains(page, "evt_006") {
		t.Error("the five oldest events should have gone and the sixth should still be listed")
	}
	if strings.Index(page, "evt_055") > strings.Index(page, "evt_054") {
		t.Error("the newest event should be listed first")
	}

	// An event that has dropped off the list is no longer known, so it is taken as new.
	deliver(t, routes, signingKey, eventBody("evt_001"))
	if _, _, counted := receiver.kept.snapshot(); counted.Repeats != 0 {
		t.Errorf("repeats = %d, want 0", counted.Repeats)
	}
}

func TestThePageEscapesWhatAnAcceptedEventContains(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	body := `{"id":"<script>alert(1)</script>","type":"<img src=x onerror=alert(2)>","test":true}`
	if response := deliver(t, routes, signingKey, body); response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}

	page := get(t, routes, "/").Body.String()
	for _, unwanted := range []string{"<script", "<img"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the page contains %q unescaped", unwanted)
		}
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("the page does not show the event ID escaped")
	}
}

func TestAnEmptyPageSaysSo(t *testing.T) {
	page := get(t, newTestReceiver(t).Routes(), "/").Body.String()
	for _, want := range []string{"Demo webhook receiver", "not a government service", "No events have been accepted yet.", "No deliveries have been refused yet."} {
		if !strings.Contains(page, want) {
			t.Errorf("page does not contain %q", want)
		}
	}
}

func TestResponseHeaders(t *testing.T) {
	routes := newTestReceiver(t).Routes()

	page := get(t, routes, "/")
	wantHeaders := map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
	}
	for name, want := range wantHeaders {
		if got := page.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	// http.Error sets nosniff by itself, so the policy is the header that shows the
	// receiver's own headers are on every answer and not only on the page.
	others := map[string]*httptest.ResponseRecorder{
		"a refusal":          post(t, routes, "", "", strings.NewReader("unsigned")),
		"an unknown address": get(t, routes, "/no-such-page"),
		"the health check":   get(t, routes, "/healthz"),
	}
	for name, response := range others {
		if got := response.Header().Get("Content-Security-Policy"); got != wantHeaders["Content-Security-Policy"] {
			t.Errorf("%s has Content-Security-Policy = %q", name, got)
		}
	}
}

func TestRoutes(t *testing.T) {
	routes := newTestReceiver(t).Routes()

	testCases := []struct {
		name       string
		method     string
		target     string
		wantStatus int
	}{
		{name: "health check", method: http.MethodGet, target: "/healthz", wantStatus: http.StatusNoContent},
		{name: "page", method: http.MethodGet, target: "/", wantStatus: http.StatusOK},
		{name: "stylesheet", method: http.MethodGet, target: "/static/receiver.css", wantStatus: http.StatusOK},
		{name: "folder of static files", method: http.MethodGet, target: "/static/", wantStatus: http.StatusNotFound},
		{name: "the page template", method: http.MethodGet, target: "/templates/page.html", wantStatus: http.StatusNotFound},
		{name: "reading the events address", method: http.MethodGet, target: "/events", wantStatus: http.StatusMethodNotAllowed},
		{name: "posting to the page", method: http.MethodPost, target: "/", wantStatus: http.StatusMethodNotAllowed},
		{name: "deleting the events", method: http.MethodDelete, target: "/events", wantStatus: http.StatusMethodNotAllowed},
		{name: "unknown address", method: http.MethodGet, target: "/no-such-page", wantStatus: http.StatusNotFound},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			routes.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), testCase.method, testCase.target, nil))
			if recorder.Code != testCase.wantStatus {
				t.Errorf("status = %d, want %d", recorder.Code, testCase.wantStatus)
			}
		})
	}

	stylesheet := get(t, routes, "/static/receiver.css")
	if got := stylesheet.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/css") {
		t.Errorf("stylesheet Content-Type = %q, want text/css", got)
	}
}

func TestTheLogNeverHoldsASignatureOrABody(t *testing.T) {
	var log bytes.Buffer
	routes := newLoggingReceiver(t, &log).Routes()

	timestamp := strconv.FormatInt(arrival.Unix(), 10)
	body := `{"id":"evt_LOGGED","type":"webhook.test","test":true,"data":{"message":"body-marker"}}`
	signature := webhook.Sign(signingKey, timestamp, []byte(body))
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/events?token=query-marker", strings.NewReader(body))
	request.Header.Set(timestampHeader, timestamp)
	request.Header.Set(signatureHeader, signature)
	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", recorder.Code)
	}

	logged := log.String()
	for _, want := range []string{`"msg":"delivery accepted"`, `"event_id":"evt_LOGGED"`, `"msg":"request completed"`, `"path":"/events"`, `"status":204`} {
		if !strings.Contains(logged, want) {
			t.Errorf("log does not contain %s", want)
		}
	}
	for _, unwanted := range []string{"body-marker", "query-marker", strings.TrimPrefix(signature, signaturePrefix), string(signingKey)} {
		if strings.Contains(logged, unwanted) {
			t.Errorf("log contains %q", unwanted)
		}
	}
}

func TestDeliveriesArrivingTogether(t *testing.T) {
	receiver := newTestReceiver(t)
	routes := receiver.Routes()

	var senders sync.WaitGroup
	for number := range 20 {
		senders.Go(func() {
			deliver(t, routes, signingKey, eventBody(fmt.Sprintf("evt_TOGETHER_%02d", number)))
			post(t, routes, "", "", strings.NewReader("unsigned"))
			get(t, routes, "/")
		})
	}
	senders.Wait()

	if _, _, counted := receiver.kept.snapshot(); counted != (totals{Accepted: 20, Refused: 20}) {
		t.Errorf("totals = %+v, want 20 accepted and 20 refused", counted)
	}
}

func TestWillNotStartWithAShortSecret(t *testing.T) {
	for _, length := range []int{0, 1, 31} {
		if _, err := New(Options{Logger: slog.New(slog.DiscardHandler), Secret: bytes.Repeat([]byte{'k'}, length)}); err == nil {
			t.Errorf("a secret of %d characters was accepted", length)
		}
	}
	if _, err := New(Options{Logger: slog.New(slog.DiscardHandler), Secret: bytes.Repeat([]byte{'k'}, 32)}); err != nil {
		t.Errorf("a secret of 32 characters was refused: %v", err)
	}
}
