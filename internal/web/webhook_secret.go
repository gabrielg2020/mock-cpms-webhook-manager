package web

import (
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

// webhookSecret is the only page that decrypts a signing secret.
func (app *Application) webhookSecret(w http.ResponseWriter, r *http.Request) {
	row, ok := app.webhookFor(w, r, authz.ViewSecret)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The team comes from the row that has just passed both checks, not from the user.
	sealed, err := app.queries.GetWebhookSecret(r.Context(), store.GetWebhookSecretParams{ID: row.ID, TeamID: row.TeamID})
	if errors.Is(err, sql.ErrNoRows) {
		app.notFound(w, r)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	secret, err := app.secrets.Open(sealed)
	if err != nil {
		app.serverError(w, r, fmt.Errorf("open the signing secret of webhook %d: %w", row.ID, err))
		return
	}

	// Recorded before the page is sent: if the view cannot be recorded, the secret is not shown.
	if err := app.queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditSecretViewed, audited(row))); err != nil {
		app.serverError(w, r, fmt.Errorf("record the view of a signing secret in the audit log: %w", err))
		return
	}

	app.render(w, r, http.StatusOK, "webhook-secret", webhookSecretPage{Webhook: summaryOf(row), Secret: string(secret)})
}
