package receiver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The header names and the way a signature is worked out are written again here, and not
// taken from the manager's own package, because a real receiver is another team's code
// with only the documentation to go on. The tests sign with the manager's code, so the
// two cannot drift apart unnoticed.
const (
	timestampHeader = "X-Webhook-Timestamp"
	signatureHeader = "X-Webhook-Signature"
	signaturePrefix = "sha256="

	// A copied delivery stops being accepted once its timestamp is this far from now.
	tolerance = 5 * time.Minute
)

// refusal is why a delivery was turned away.
type refusal int

const (
	notRefused refusal = iota
	tooLarge
	headersMalformed
	signatureWrong
	timestampStale
	notAnEvent
)

// String names a refusal for the log.
func (reason refusal) String() string {
	switch reason {
	case notRefused:
		return "not_refused"
	case tooLarge:
		return "too_large"
	case headersMalformed:
		return "headers_malformed"
	case signatureWrong:
		return "signature_wrong"
	case timestampStale:
		return "timestamp_stale"
	default:
		return "not_an_event"
	}
}

// explain says why in words for the page.
func (reason refusal) explain() string {
	switch reason {
	case notRefused:
		return "The delivery was accepted"
	case tooLarge:
		return "The body was too large"
	case headersMalformed:
		return "The timestamp or signature header was missing or not in the expected form"
	case signatureWrong:
		return "The signature did not match"
	case timestampStale:
		return "The signature matched, but the timestamp was more than 5 minutes from the time it arrived"
	default:
		return "The signature matched, but the body was not an event"
	}
}

func (reason refusal) status() int {
	switch reason {
	case notRefused:
		return http.StatusNoContent
	case tooLarge:
		return http.StatusRequestEntityTooLarge
	case signatureWrong, timestampStale:
		return http.StatusUnauthorized
	default:
		return http.StatusBadRequest
	}
}

// verify decides whether a delivery was made by someone who holds the signing secret, and
// made recently. Nothing in the body is to be read until it says so.
func verify(secret []byte, timestamp, signature string, body []byte, now time.Time) refusal {
	claimed, hasPrefix := strings.CutPrefix(signature, signaturePrefix)
	sent, err := strconv.ParseInt(timestamp, 10, 64)
	if !hasPrefix || err != nil {
		return headersMalformed
	}
	given, err := hex.DecodeString(claimed)
	if err != nil {
		return headersMalformed
	}

	// The timestamp is signed exactly as it was sent, not as the number it was read as.
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	// hmac.Equal takes the same time wherever the two first differ, so how long a wrong
	// signature takes to refuse says nothing about how close it was.
	if !hmac.Equal(given, mac.Sum(nil)) {
		return signatureWrong
	}

	// Only now is the timestamp believed, because the signature covers it.
	age := now.Sub(time.Unix(sent, 0))
	if age > tolerance || age < -tolerance {
		return timestampStale
	}
	return notRefused
}
