package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

type webhookRotatePage struct {
	Webhook        webhookSummary
	SecretLastFour string
	// Version is the version of the webhook the page was drawn from. It comes back with
	// the form, and the secret is replaced only if the webhook is still at that version.
	Version int64
	// Conflict says the webhook changed after the page was drawn, so nothing was replaced.
	Conflict bool
}

func (app *Application) webhookRotateForm(w http.ResponseWriter, r *http.Request) {
	app.showWebhookRotateForm(w, r, http.StatusOK, false)
}

// showWebhookRotateForm asks for confirmation, showing the webhook as it is now. Nothing
// is replaced by following a link.
func (app *Application) showWebhookRotateForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.webhookFor(w, r, authz.RotateSecret)
	if !ok {
		return
	}
	app.render(w, r, status, "webhook-rotate", webhookRotatePage{
		Webhook:        summaryOf(row),
		SecretLastFour: row.SecretLast4,
		Version:        row.Version,
		Conflict:       conflict,
	})
}

// webhookRotate replaces a webhook's signing secret with a new one. The new secret is not
// in the answer: it is read on the signing-secret page, like any other.
func (app *Application) webhookRotate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.webhookFor(w, r, authz.RotateSecret)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// A form that does not name this webhook came from a page about another one, so the
	// user has not agreed to replace this one's secret. They are asked about it instead.
	if !drawnFrom(r.PostForm, row) {
		app.showWebhookRotateForm(w, r, http.StatusConflict, true)
		return
	}

	// A version that is not a number becomes 0, which no webhook has, so it is answered
	// like any other page that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	secret, lastFour := webhook.NewSecret()
	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The team and environment come from the row that has just passed both checks, so
		// this can only replace that webhook's secret, and only if nothing has changed since.
		replaced, err := queries.RotateWebhookSecret(r.Context(), store.RotateWebhookSecretParams{
			SecretCiphertext: app.secrets.Seal([]byte(secret)),
			SecretLast4:      lastFour,
			UpdatedBy:        sql.NullInt64{Int64: user.ID, Valid: true},
			ID:               row.ID,
			TeamID:           row.TeamID,
			EnvironmentID:    row.EnvironmentID,
			Version:          version,
		})
		if err != nil {
			return fmt.Errorf("replace the signing secret: %w", err)
		}
		if replaced != 1 {
			return errWebhookChanged
		}
		if err := queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditSecretRotated, audited(row))); err != nil {
			return fmt.Errorf("record the rotation in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errWebhookChanged) {
		app.showWebhookRotateForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("signing secret rotated", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "webhook_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Signing secret rotated. Your service needs the new secret.")
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(row.ID, 10), http.StatusSeeOther)
}
