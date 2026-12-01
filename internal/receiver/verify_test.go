package receiver

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// Worked out with OpenSSL, which shares no code with the receiver or the manager:
//
//	printf '%s.%s' 1796040000 "$body" | openssl dgst -sha256 -hmac "$key" -hex
//
// where the key is the letter k 43 times.
const (
	knownTimestamp = "1796040000"
	knownBody      = `{"id":"evt_KNOWNANSWER","type":"webhook.test","created_at":"2026-11-30T12:00:00Z","test":true,"data":{"message":"known answer"}}`
	knownSignature = "sha256=d2200f4c82bdb2507ed712620f990c982379b2cc516e9cf2fed9f15810922df6"
)

func TestVerifyAgreesWithOpenSSL(t *testing.T) {
	if got := verify(signingKey, knownTimestamp, knownSignature, []byte(knownBody), arrival); got != notRefused {
		t.Errorf("verify = %s, want the delivery accepted", got)
	}
}

func TestTheManagerSignsTheWayTheReceiverChecks(t *testing.T) {
	if got := webhook.Sign(signingKey, knownTimestamp, []byte(knownBody)); got != knownSignature {
		t.Errorf("the manager signs %q, OpenSSL gives %q", got, knownSignature)
	}
	if webhook.TimestampHeader != timestampHeader || webhook.SignatureHeader != signatureHeader {
		t.Errorf("the manager sends %s and %s, the receiver reads %s and %s",
			webhook.TimestampHeader, webhook.SignatureHeader, timestampHeader, signatureHeader)
	}
}

func TestVerify(t *testing.T) {
	// Written out, so that changing the receiver's tolerance fails a test.
	const fiveMinutes = 5 * time.Minute
	otherKey := []byte(strings.Repeat("x", 43))
	stamp := func(sent time.Time) string { return strconv.FormatInt(sent.Unix(), 10) }
	signed := func(key []byte, timestamp, body string) string {
		return webhook.Sign(key, timestamp, []byte(body))
	}
	body := eventBody("evt_VERIFY")
	now := stamp(arrival)

	testCases := []struct {
		name      string
		timestamp string
		signature string
		body      string
		want      refusal
	}{
		{name: "signed with the right secret, just now", timestamp: now, signature: signed(signingKey, now, body), body: body, want: notRefused},
		{name: "signed with another secret", timestamp: now, signature: signed(otherKey, now, body), body: body, want: signatureWrong},
		{name: "signed with no secret at all", timestamp: now, signature: signed(nil, now, body), body: body, want: signatureWrong},
		{name: "body changed after signing", timestamp: now, signature: signed(signingKey, now, body), body: body + " ", want: signatureWrong},
		{name: "timestamp changed after signing", timestamp: stamp(arrival.Add(time.Second)), signature: signed(signingKey, now, body), body: body, want: signatureWrong},
		{name: "timestamp written another way after signing", timestamp: "+" + now, signature: signed(signingKey, now, body), body: body, want: signatureWrong},
		{name: "last character of the signature changed", timestamp: knownTimestamp, signature: knownSignature[:len(knownSignature)-1] + "7", body: knownBody, want: signatureWrong},
		{name: "signature cut short", timestamp: knownTimestamp, signature: knownSignature[:len(knownSignature)-2], body: knownBody, want: signatureWrong},
		{name: "nothing after the prefix", timestamp: now, signature: signaturePrefix, body: body, want: signatureWrong},

		{name: "no signature", timestamp: now, signature: "", body: body, want: headersMalformed},
		{name: "no timestamp", timestamp: "", signature: signed(signingKey, "", body), body: body, want: headersMalformed},
		{name: "signature without its prefix", timestamp: now, signature: strings.TrimPrefix(signed(signingKey, now, body), signaturePrefix), body: body, want: headersMalformed},
		{name: "signature that is not hexadecimal", timestamp: now, signature: signaturePrefix + "not-hexadecimal", body: body, want: headersMalformed},
		{name: "timestamp that is not a number", timestamp: "today", signature: signed(signingKey, "today", body), body: body, want: headersMalformed},
		{name: "timestamp with a space", timestamp: now + " ", signature: signed(signingKey, now+" ", body), body: body, want: headersMalformed},

		{name: "exactly five minutes old", timestamp: stamp(arrival.Add(-fiveMinutes)), signature: signed(signingKey, stamp(arrival.Add(-fiveMinutes)), body), body: body, want: notRefused},
		{name: "a second more than five minutes old", timestamp: stamp(arrival.Add(-fiveMinutes - time.Second)), signature: signed(signingKey, stamp(arrival.Add(-fiveMinutes-time.Second)), body), body: body, want: timestampStale},
		{name: "exactly five minutes ahead", timestamp: stamp(arrival.Add(fiveMinutes)), signature: signed(signingKey, stamp(arrival.Add(fiveMinutes)), body), body: body, want: notRefused},
		{name: "a second more than five minutes ahead", timestamp: stamp(arrival.Add(fiveMinutes + time.Second)), signature: signed(signingKey, stamp(arrival.Add(fiveMinutes+time.Second)), body), body: body, want: timestampStale},
		{name: "a timestamp before 1970", timestamp: "-1", signature: signed(signingKey, "-1", body), body: body, want: timestampStale},
		{name: "the largest timestamp there is", timestamp: "9223372036854775807", signature: signed(signingKey, "9223372036854775807", body), body: body, want: timestampStale},
		{name: "old and wrongly signed is reported as wrongly signed", timestamp: "1", signature: signed(otherKey, "1", body), body: body, want: signatureWrong},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := verify(signingKey, testCase.timestamp, testCase.signature, []byte(testCase.body), arrival)
			if got != testCase.want {
				t.Errorf("verify = %s, want %s", got, testCase.want)
			}
		})
	}
}

func TestEveryRefusalHasItsOwnNameAndSentence(t *testing.T) {
	reasons := []refusal{notRefused, tooLarge, headersMalformed, signatureWrong, timestampStale, notAnEvent}
	names := map[string]bool{}
	sentences := map[string]bool{}
	for _, reason := range reasons {
		names[reason.String()] = true
		sentences[reason.explain()] = true
	}
	if len(names) != len(reasons) {
		t.Errorf("%d names for %d refusals", len(names), len(reasons))
	}
	if len(sentences) != len(reasons) {
		t.Errorf("%d sentences for %d refusals", len(sentences), len(reasons))
	}
}

func TestOnlyAnAcceptedDeliveryIsAnsweredWithSuccess(t *testing.T) {
	want := map[refusal]int{
		notRefused:       http.StatusNoContent,
		tooLarge:         http.StatusRequestEntityTooLarge,
		headersMalformed: http.StatusBadRequest,
		signatureWrong:   http.StatusUnauthorized,
		timestampStale:   http.StatusUnauthorized,
		notAnEvent:       http.StatusBadRequest,
	}
	for reason, status := range want {
		if got := reason.status(); got != status {
			t.Errorf("%s is answered with %d, want %d", reason, got, status)
		}
	}
}
