package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

var errWebhookChanged = errors.New("the webhook has changed since the form was drawn")

type webhookEditPage struct {
	Webhook webhookSummary
	// Version is the version of the webhook the form was drawn from. It comes back with
	// the form, and the change is made only if the webhook is still at that version.
	Version int64
	// Conflict says someone else changed the webhook first, so the form shows their version.
	Conflict bool
	Form     webhookForm
}

func (app *Application) webhookEditForm(w http.ResponseWriter, r *http.Request) {
	app.showWebhookEditForm(w, r, http.StatusOK, false)
}

// showWebhookEditForm draws the form from the webhook as it is now. After a conflict that
// is the other person's version, and the user is checked against it again.
func (app *Application) showWebhookEditForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.webhookFor(w, r, authz.UpdateWebhook)
	if !ok {
		return
	}

	eventTypes, err := app.queries.ListEventTypes(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	subscribed, err := app.queries.ListWebhookEventTypes(r.Context(), row.ID)
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.render(w, r, status, "webhook-edit", webhookEditPage{
		Webhook:  summaryOf(row),
		Version:  row.Version,
		Conflict: conflict,
		Form:     filledWebhookForm(row, eventTypes, subscribed),
	})
}

func (app *Application) webhookUpdate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.webhookFor(w, r, authz.UpdateWebhook)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// A form that does not name this webhook was drawn from another one, so what was typed
	// was meant for that one. It is dropped, and the form is drawn again from this webhook.
	if !drawnFrom(r.PostForm, row) {
		app.showWebhookEditForm(w, r, http.StatusConflict, true)
		return
	}

	eventTypes, err := app.queries.ListEventTypes(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	// A version that is not a number becomes 0, which no webhook has, so it is answered
	// like any other form that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	checkURL, overLimit := app.countedDestinationCheck(w, r)
	form := readWebhookForm(r.PostForm, eventTypes, checkURL)
	if form.Errors.Any() {
		app.render(w, r, formProblemStatus(overLimit), "webhook-edit", webhookEditPage{Webhook: summaryOf(row), Version: version, Form: form})
		return
	}

	err = app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The team and environment come from the row that has just passed both checks, so
		// this can only change that webhook, and only if nobody has changed it since.
		changed, err := queries.UpdateWebhook(r.Context(), store.UpdateWebhookParams{
			URL:           form.URL,
			Active:        form.activeFlag(),
			UpdatedBy:     sql.NullInt64{Int64: user.ID, Valid: true},
			ID:            row.ID,
			TeamID:        row.TeamID,
			EnvironmentID: row.EnvironmentID,
			Version:       version,
		})
		if err != nil {
			return fmt.Errorf("update webhook: %w", err)
		}
		if changed != 1 {
			return errWebhookChanged
		}

		if err := queries.DeleteWebhookEvents(r.Context(), row.ID); err != nil {
			return fmt.Errorf("clear the webhook's events: %w", err)
		}
		for _, eventTypeID := range form.tickedEventIDs() {
			subscription := store.AddWebhookEventParams{WebhookID: row.ID, EventTypeID: eventTypeID}
			if err := queries.AddWebhookEvent(r.Context(), subscription); err != nil {
				return fmt.Errorf("subscribe the webhook to event type %d: %w", eventTypeID, err)
			}
		}
		if err := queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditWebhookUpdated, audited(row))); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errWebhookChanged) {
		// What was typed is dropped on purpose. Keeping it beside the new version would
		// let a second click overwrite the other person's change without it being seen.
		app.showWebhookEditForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("webhook changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "webhook_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Webhook changed")
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(row.ID, 10), http.StatusSeeOther)
}
