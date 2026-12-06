package web

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

type webhookDeletePage struct {
	Webhook webhookSummary
	// Refused says a delete was asked for and not done, because the webhook was not the
	// one the confirmation page showed. The page is then about the webhook as it is now.
	Refused bool
}

// webhookDeleteForm asks for confirmation. Nothing is deleted by following a link.
func (app *Application) webhookDeleteForm(w http.ResponseWriter, r *http.Request) {
	row, ok := app.webhookFor(w, r, authz.DeleteWebhook)
	if !ok {
		return
	}
	app.render(w, r, http.StatusOK, "webhook-delete", webhookDeletePage{Webhook: summaryOf(row)})
}

func (app *Application) webhookDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.webhookFor(w, r, authz.DeleteWebhook)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// A form that does not name this webhook came from a page about another one, so the
	// administrator has not agreed to delete this one. They are asked about it instead.
	if !drawnFrom(r.PostForm, row) {
		app.render(w, r, http.StatusConflict, "webhook-delete", webhookDeletePage{Webhook: summaryOf(row), Refused: true})
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The webhook's events go with it: the database deletes them when the webhook goes.
		deleted, err := queries.DeleteWebhook(r.Context(), store.DeleteWebhookParams{
			ID:            row.ID,
			TeamID:        row.TeamID,
			EnvironmentID: row.EnvironmentID,
		})
		if err != nil {
			return fmt.Errorf("delete webhook: %w", err)
		}
		if deleted != 1 {
			return errWebhookNotFound
		}
		if err := queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditWebhookDeleted, audited(row))); err != nil {
			return fmt.Errorf("record the deletion in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errWebhookNotFound) {
		app.notFound(w, r)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("webhook deleted", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "webhook_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, row.TeamName+" webhook for "+row.EnvironmentName+" deleted")
	http.Redirect(w, r, "/webhooks", http.StatusSeeOther)
}
