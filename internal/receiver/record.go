package receiver

import (
	"slices"
	"sync"
	"time"
)

// Everything is held in memory and the lists have a fixed length, so nobody sending to a
// public address can make the receiver use more memory than this.
const (
	maxAccepted = 50
	maxRefused  = 20
)

type acceptedEvent struct {
	Received time.Time
	ID       string
	Type     string
	Test     bool
	Body     string
}

// refusedDelivery holds nothing that came from the request: none of it can be trusted.
type refusedDelivery struct {
	Received time.Time
	Reason   refusal
}

type totals struct {
	Accepted int
	Repeats  int
	Refused  int
}

// record is what the receiver remembers, newest first.
type record struct {
	mu       sync.Mutex
	accepted []acceptedEvent
	refused  []refusedDelivery
	totals   totals
}

// accept keeps an event unless one with the same ID is already held, and reports whether
// it was new. A sender repeats a delivery when it did not hear the answer to the first, so
// a repeat is expected and must not count twice.
func (kept *record) accept(event acceptedEvent) (isNew bool) {
	kept.mu.Lock()
	defer kept.mu.Unlock()

	if slices.ContainsFunc(kept.accepted, func(held acceptedEvent) bool { return held.ID == event.ID }) {
		kept.totals.Repeats++
		return false
	}
	kept.totals.Accepted++
	kept.accepted = slices.Insert(kept.accepted, 0, event)
	if len(kept.accepted) > maxAccepted {
		kept.accepted = kept.accepted[:maxAccepted]
	}
	return true
}

func (kept *record) refuse(received time.Time, reason refusal) {
	kept.mu.Lock()
	defer kept.mu.Unlock()

	kept.totals.Refused++
	kept.refused = slices.Insert(kept.refused, 0, refusedDelivery{Received: received, Reason: reason})
	if len(kept.refused) > maxRefused {
		kept.refused = kept.refused[:maxRefused]
	}
}

// snapshot copies the lists, so a page can be drawn while deliveries keep arriving.
func (kept *record) snapshot() ([]acceptedEvent, []refusedDelivery, totals) {
	kept.mu.Lock()
	defer kept.mu.Unlock()
	return slices.Clone(kept.accepted), slices.Clone(kept.refused), kept.totals
}
