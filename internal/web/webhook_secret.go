package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

type webhookSecretPage struct {
	Webhook webhookSummary
	Secret  string
}

// openSecret reads and decrypts a webhook's signing secret. Two things need it: the page
// that shows it, and signing a test event. The team in the query comes from the row that
// has just passed both checks, not from the user.
func (app *Application) openSecret(ctx context.Context, row store.GetWebhookRow) ([]byte, error) {
	sealed, err := app.queries.GetWebhookSecret(ctx, store.GetWebhookSecretParams{ID: row.ID, TeamID: row.TeamID})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errWebhookNotFound
	}
	if err != nil {
		return nil, err
	}
	secret, err := app.secrets.Open(sealed)
	if err != nil {
		return nil, fmt.Errorf("open the signing secret of webhook %d: %w", row.ID, err)
	}
	return secret, nil
}

// webhookSecret is the only page that shows a signing secret.
func (app *Application) webhookSecret(w http.ResponseWriter, r *http.Request) {
	row, ok := app.webhookFor(w, r, authz.ViewSecret)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	secret, err := app.openSecret(r.Context(), row)
	if errors.Is(err, errWebhookNotFound) {
		app.notFound(w, r)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	// Recorded before the page is sent: if the view cannot be recorded, the secret is not shown.
	if err := app.queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditSecretViewed, audited(row))); err != nil {
		app.serverError(w, r, fmt.Errorf("record the view of a signing secret in the audit log: %w", err))
		return
	}

	app.render(w, r, http.StatusOK, "webhook-secret", webhookSecretPage{Webhook: summaryOf(row), Secret: string(secret)})
}
