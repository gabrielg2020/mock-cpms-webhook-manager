package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const (
	auditWebhookCreated = "webhook.created"
	auditSecretViewed   = "webhook.secret_viewed"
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

// auditEntry records who did what to which webhook, from where, and the request ID that
// ties it to the request log. It never holds a secret.
func auditEntry(r *http.Request, user currentUser, action string, webhookID int64) store.AddAuditEntryParams {
	entry := store.AddAuditEntryParams{
		UserID:    sql.NullInt64{Int64: user.ID, Valid: true},
		Action:    action,
		Entity:    "webhook",
		EntityID:  sql.NullInt64{Int64: webhookID, Valid: true},
		RequestID: sql.NullString{String: requestIDFrom(r.Context()), Valid: true},
	}
	if address := clientIPFrom(r.Context()); address.IsValid() {
		entry.IPAddress = sql.NullString{String: address.String(), Valid: true}
	}
	return entry
}
