package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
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

// eventChoices offers every event type the database has, ticked or not. Building the list
// from the database means it cannot hold an unknown event or the same one twice.
func eventChoices(eventTypes []store.EventType, ticked func(store.EventType) bool) []eventChoice {
	choices := make([]eventChoice, 0, len(eventTypes))
	for _, eventType := range eventTypes {
		choices = append(choices, eventChoice{
			ID:          eventType.ID,
			Code:        eventType.Code,
			Description: eventType.Description,
			Checked:     ticked(eventType),
		})
	}
	return choices
}

func blankWebhookForm(eventTypes []store.EventType) webhookForm {
	return webhookForm{Events: eventChoices(eventTypes, func(store.EventType) bool { return false })}
}

// filledWebhookForm is the form as the webhook stands now.
func filledWebhookForm(row store.GetWebhookRow, eventTypes, subscribed []store.EventType) webhookForm {
	return webhookForm{
		URL:    row.URL,
		Active: strconv.FormatInt(row.Active, 10),
		Events: eventChoices(eventTypes, func(eventType store.EventType) bool {
			return slices.Contains(subscribed, eventType)
		}),
	}
}

// readWebhookForm reads the shared fields and reports what is wrong with them, in page order.
// A ticked value that matches no event type is an error, not something to ignore. checkURL
// returns what is wrong with a destination URL, or "" when it may be saved.
func readWebhookForm(posted url.Values, eventTypes []store.EventType, checkURL func(raw string) string) webhookForm {
	ticked := posted["events"]
	form := webhookForm{
		URL:    postedURL(posted),
		Active: posted.Get("active"),
		Events: eventChoices(eventTypes, func(eventType store.EventType) bool {
			return slices.Contains(ticked, strconv.FormatInt(eventType.ID, 10))
		}),
	}

	if problem := checkURL(form.URL); problem != "" {
		form.Errors.Add("url", problem)
	}
	switch {
	case len(ticked) == 0:
		form.Errors.Add("events", "Select at least one event")
	case len(form.tickedEventIDs()) != len(ticked):
		form.Errors.Add("events", "Select events from the list")
	}
	if form.Active != "1" && form.Active != "0" {
		form.Active = ""
		form.Errors.Add("active", "Select whether the webhook is active")
	}
	return form
}

// drawnFrom reports whether a form names the webhook it has arrived for. The forms that
// change or delete a webhook carry the team and environment their page showed, because the
// database gives the ID of a deleted webhook to the next one added: by the time a page left
// open is sent, the webhook at its address may be another one, or the same one with its
// team or environment renamed. A new webhook starts at version 1 like the one before it,
// so the version a form carries cannot tell the two apart.
func drawnFrom(posted url.Values, row store.GetWebhookRow) bool {
	return posted.Get("team_name") == row.TeamName && posted.Get("environment_name") == row.EnvironmentName
}

// postedURL is the destination URL as it was typed, less the spaces around it. The forms
// and the check made when the field is left read it the same way.
func postedURL(posted url.Values) string {
	return strings.TrimSpace(posted.Get("url"))
}

// destinationCheck is the check a posted destination URL has to pass: how it is written,
// and where it leads as far as can be seen now.
func (app *Application) destinationCheck(r *http.Request) func(raw string) string {
	return func(raw string) string {
		return app.guard.Check(r.Context(), raw)
	}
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
