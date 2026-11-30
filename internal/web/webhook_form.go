package web

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// A destination URL may be 2,048 characters and a browser can send each one as three,
// so these forms need more room than the sign-in form.
const maxWebhookFormBytes = 16 << 10

type eventChoice struct {
	ID          int64
	Code        string
	Description string
	Checked     bool
}

// webhookForm holds the fields that adding and changing a webhook share.
type webhookForm struct {
	URL    string
	Events []eventChoice
	// Active is "1", "0", or "" while nothing has been chosen.
	Active string
	Errors validation.Errors
}

func blankWebhookForm(eventTypes []store.EventType) webhookForm {
	var form webhookForm
	for _, eventType := range eventTypes {
		form.Events = append(form.Events, eventChoice{ID: eventType.ID, Code: eventType.Code, Description: eventType.Description})
	}
	return form
}

// readWebhookForm reads the shared fields and reports what is wrong with them, in page order.
// The events are built from the ones the database has, so the result cannot hold an unknown
// event or the same one twice. A value that matches none of them is an error, not ignored.
func readWebhookForm(posted url.Values, eventTypes []store.EventType) webhookForm {
	form := webhookForm{
		URL:    strings.TrimSpace(posted.Get("url")),
		Active: posted.Get("active"),
	}

	if _, problem := webhook.ParseDestination(form.URL); problem != "" {
		form.Errors.Add("url", problem)
	}

	ticked := posted["events"]
	matched := 0
	for _, eventType := range eventTypes {
		checked := slices.Contains(ticked, strconv.FormatInt(eventType.ID, 10))
		if checked {
			matched++
		}
		form.Events = append(form.Events, eventChoice{ID: eventType.ID, Code: eventType.Code, Description: eventType.Description, Checked: checked})
	}
	switch {
	case len(ticked) == 0:
		form.Errors.Add("events", "Select at least one event")
	case matched != len(ticked):
		form.Errors.Add("events", "Select events from the list")
	}

	if form.Active != "1" && form.Active != "0" {
		form.Active = ""
		form.Errors.Add("active", "Select whether the webhook is active")
	}
	return form
}

func (form webhookForm) tickedEventIDs() []int64 {
	var ids []int64
	for _, event := range form.Events {
		if event.Checked {
			ids = append(ids, event.ID)
		}
	}
	return ids
}

func (form webhookForm) activeFlag() int64 {
	if form.Active == "1" {
		return 1
	}
	return 0
}
