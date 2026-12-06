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

	auditEnvironmentCreated = "environment.created"
	auditEnvironmentUpdated = "environment.updated"
	auditEnvironmentDeleted = "environment.deleted"
	auditEventTypeCreated   = "event_type.created"
	auditEventTypeUpdated   = "event_type.updated"
	auditEventTypeDeleted   = "event_type.deleted"

	auditTeamCreated = "team.created"
	auditTeamUpdated = "team.updated"
	auditTeamDeleted = "team.deleted"

	auditUserCreated       = "user.created"
	auditUserUpdated       = "user.updated"
	auditUserDeleted       = "user.deleted"
	auditUserPasswordReset = "user.password_reset"

	auditUserPasswordChanged = "user.password_changed"
)

// What an audit entry can be about.
const (
	entityWebhook     = "webhook"
	entityEnvironment = "environment"
	entityEventType   = "event_type"
	entityTeam        = "team"
	entityUser        = "user"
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

// auditedEnvironment names an environment in the audit log and says whether it was
// production, because that decides what members may do with the webhooks in it. Was is
// how the environment stood before a change.
type auditedEnvironment struct {
	Name         string              `json:"environment"`
	IsProduction bool                `json:"production"`
	Was          *auditedEnvironment `json:"was,omitempty"`
}

type auditedEventType struct {
	Code string `json:"event_type"`
}

// auditedTeam names a team in the audit log. Was is the name it had before a change:
// entries about its webhooks made before then are under that name.
type auditedTeam struct {
	Name string `json:"team"`
	Was  string `json:"was,omitempty"`
}

// auditedUser names a user in the audit log by their email address, which never changes.
// The name, role and team are what the user had after the action, and Was is what they
// had before a change. An entry about a password holds only the email address.
type auditedUser struct {
	Email string       `json:"user,omitempty"`
	Name  string       `json:"name,omitempty"`
	Role  string       `json:"role,omitempty"`
	Team  string       `json:"team,omitempty"`
	Was   *auditedUser `json:"was,omitempty"`
}

func auditEntry(r *http.Request, user currentUser, action string, webhook auditedWebhook) store.AddAuditEntryParams {
	return auditRecord(r, user, action, entityWebhook, webhook.ID, webhook)
}

// auditRecord records who did what to which thing, from where, and the request ID that
// ties it to the request log. The detail names the thing, so the entry can still be read
// when the thing has gone. It never holds a secret.
func auditRecord(r *http.Request, user currentUser, action, entity string, entityID int64, detail any) store.AddAuditEntryParams {
	// Every detail is a struct of strings and booleans, which cannot fail to encode.
	encoded, _ := json.Marshal(detail)

	entry := store.AddAuditEntryParams{
		UserID: sql.NullInt64{Int64: user.ID, Valid: true},
		// The address is stored as well as the ID, so the entry still says who did it
		// after that user has been deleted.
		UserEmail: sql.NullString{String: user.Email, Valid: true},
		Action:    action,
		Entity:    entity,
		EntityID:  sql.NullInt64{Int64: entityID, Valid: true},
		Detail:    string(encoded),
		RequestID: sql.NullString{String: requestIDFrom(r.Context()), Valid: true},
	}
	if address := clientIPFrom(r.Context()); address.IsValid() {
		entry.IPAddress = sql.NullString{String: address.String(), Valid: true}
	}
	return entry
}
