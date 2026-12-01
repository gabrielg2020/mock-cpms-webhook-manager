package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const (
	auditWebhookCreated = "webhook.created"
	auditWebhookUpdated = "webhook.updated"
	auditWebhookDeleted = "webhook.deleted"
	auditSecretViewed   = "webhook.secret_viewed"
	auditSecretRotated  = "webhook.secret_rotated"
	auditTestEventSent  = "webhook.test_event_sent"
)

// inTransaction runs change with queries that share one transaction. Everything change
// writes is kept if it returns nil and undone if it returns an error.
func (app *Application) inTransaction(ctx context.Context, change func(queries store.Querier) error) error {
	tx, err := app.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := change(store.New(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

// auditedWebhook names a webhook in the audit log. The names are stored with the entry,
// so it still says which webhook it was about after that webhook has been deleted.
type auditedWebhook struct {
	ID          int64  `json:"-"`
	Team        string `json:"team"`
	Environment string `json:"environment"`
}

func audited(row store.GetWebhookRow) auditedWebhook {
	return auditedWebhook{ID: row.ID, Team: row.TeamName, Environment: row.EnvironmentName}
}

// auditEntry records who did what to which webhook, from where, and the request ID that
// ties it to the request log. It never holds a secret.
func auditEntry(r *http.Request, user currentUser, action string, webhook auditedWebhook) store.AddAuditEntryParams {
	// Encoding a struct of two strings cannot fail.
	detail, _ := json.Marshal(webhook)

	entry := store.AddAuditEntryParams{
		UserID:    sql.NullInt64{Int64: user.ID, Valid: true},
		Action:    action,
		Entity:    "webhook",
		EntityID:  sql.NullInt64{Int64: webhook.ID, Valid: true},
		Detail:    string(detail),
		RequestID: sql.NullString{String: requestIDFrom(r.Context()), Valid: true},
	}
	if address := clientIPFrom(r.Context()); address.IsValid() {
		entry.IPAddress = sql.NullString{String: address.String(), Valid: true}
	}
	return entry
}
