package seed

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/secretbox"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

const (
	AdminEmail  = "admin@example.com"
	MemberEmail = "member@example.com"
	memberTeam  = "MOT"
	otherTeam   = "Theory Test"

	// The second member is in the other team, so that signing in as each of the two shows
	// that a member sees only their own team's webhooks.
	Member2Email = "member2@example.com"

	// The member may send test events from this webhook and view its signing secret, so
	// it is the one pointed at the demo receiver.
	receiverEnvironment = "dev01"
)

var teams = []string{memberTeam, otherTeam}

type Passwords struct {
	Admin  string
	Member string
	// Member2 is optional. When it is empty, the second member is not added.
	Member2 string
}

// Receiver is the demo receiver: where it takes deliveries, and the signing secret it has
// been given. The zero value means there is none.
type Receiver struct {
	URL    string
	Secret string
}

var environments = []store.SeedEnvironmentParams{
	{Name: "dev01", IsProduction: 0, SortOrder: 1},
	{Name: "int", IsProduction: 0, SortOrder: 2},
	{Name: "preprod", IsProduction: 0, SortOrder: 3},
	{Name: "prod", IsProduction: 1, SortOrder: 4},
}

var eventTypes = []store.SeedEventTypeParams{
	{Code: "payment.succeeded", Description: "A payment was taken"},
	{Code: "payment.failed", Description: "A payment was declined or abandoned"},
	{Code: "refund.succeeded", Description: "A refund was paid"},
	{Code: "refund.failed", Description: "A refund could not be paid"},
}

type demoWebhook struct {
	team        string
	environment string
	url         string
	// secret is the signing secret to store. Empty means a new one that nobody knows.
	secret string
	active int64
	events []string
}

var allEvents = []string{"payment.succeeded", "payment.failed", "refund.succeeded", "refund.failed"}

// The member's team has no webhook for int, so there is somewhere left to create one.
// example.com is reserved for docs
var demoWebhooks = []demoWebhook{
	{team: memberTeam, environment: "dev01", url: "https://mot-dev01.example.com/cpms/webhooks", active: 1, events: allEvents},
	{team: memberTeam, environment: "preprod", url: "https://mot-preprod.example.com/cpms/webhooks", active: 0, events: []string{"payment.succeeded", "payment.failed"}},
	{team: memberTeam, environment: "prod", url: "https://mot.example.com/cpms/webhooks", active: 1, events: []string{"payment.succeeded", "refund.succeeded"}},
	{team: otherTeam, environment: "dev01", url: "https://theory-test-dev01.example.com/cpms/webhooks", active: 1, events: []string{"payment.succeeded"}},
	{team: otherTeam, environment: "prod", url: "https://theory-test.example.com/cpms/webhooks", active: 1, events: allEvents},
}

func seedWebhook(ctx context.Context, queries *store.Queries, secrets *secretbox.Box, demo demoWebhook) error {
	team, err := queries.GetTeamByName(ctx, demo.team)
	if err != nil {
		return fmt.Errorf("find team: %w", err)
	}
	environment, err := queries.GetEnvironmentByName(ctx, demo.environment)
	if err != nil {
		return fmt.Errorf("find environment: %w", err)
	}

	secret, lastFour := webhook.NewSecret()
	if demo.secret != "" {
		secret, lastFour = demo.secret, webhook.LastFour(demo.secret)
	}
	id, err := queries.SeedWebhook(ctx, store.SeedWebhookParams{
		TeamID:           team.ID,
		EnvironmentID:    environment.ID,
		URL:              demo.url,
		SecretCiphertext: secrets.Seal([]byte(secret)),
		SecretLast4:      lastFour,
		Active:           demo.active,
	})
	if errors.Is(err, sql.ErrNoRows) {
		// The webhook is already there, so it and its events are left as they are
		return nil
	}
	if err != nil {
		return err
	}

	for _, code := range demo.events {
		added, err := queries.SeedWebhookEvent(ctx, store.SeedWebhookEventParams{WebhookID: id, Code: code})
		if err != nil {
			return fmt.Errorf("subscribe to %s: %w", code, err)
		}
		if added != 1 {
			return fmt.Errorf("subscribe to %s: no such event type", code)
		}
	}
	return nil
}

// restoreDemoAccount puts a demo account that is already there back on the configured
// password, if it is on another one or has been told to change it. The demo accounts are
// shared, and anyone signed in to one can change its password, which would lock everyone
// else out of it. A restart undoes that. An account on the configured password is left
// exactly as it is, so whoever is signed in to it stays signed in.
func restoreDemoAccount(ctx context.Context, queries *store.Queries, seeded store.SeedUserParams, password string) error {
	stored, err := queries.GetUserByEmail(ctx, seeded.Email)
	if err != nil {
		return err
	}

	// A hash that cannot be read is not a hash of the configured password.
	matches, _ := auth.VerifyPassword(password, stored.PasswordHash)
	if matches && stored.MustChangePassword == 0 {
		return nil
	}
	return queries.RestoreSeededUser(ctx, store.RestoreSeededUserParams{
		PasswordHash: seeded.PasswordHash,
		SessionKey:   seeded.SessionKey,
		Email:        seeded.Email,
	})
}

// DemoData adds whatever demo data is missing and leaves existing rows alone, apart from
// the passwords of the demo accounts, which it puts back. It is therefore safe to run
// on every start. It runs one transaction.
//
// With a receiver, the member team's dev01 webhook is created pointing at it and holding
// its secret, so that a test event sent from that webhook is one the receiver accepts.
// A webhook that is already there is left as it is, whatever it points at.
func DemoData(ctx context.Context, db *sql.DB, passwords Passwords, receiver Receiver, secrets *secretbox.Box) error {
	if receiver.URL != "" && len(receiver.Secret) < webhook.MinSecretLength {
		return fmt.Errorf("the demo receiver's signing secret must be at least %d characters", webhook.MinSecretLength)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	queries := store.New(tx)

	for _, team := range teams {
		if err := queries.SeedTeam(ctx, team); err != nil {
			return fmt.Errorf("seed team %s: %w", team, err)
		}
	}
	for _, environment := range environments {
		if err := queries.SeedEnvironment(ctx, environment); err != nil {
			return fmt.Errorf("seed environment %s: %w", environment.Name, err)
		}
	}
	for _, eventType := range eventTypes {
		if err := queries.SeedEventType(ctx, eventType); err != nil {
			return fmt.Errorf("seed event type %s: %w", eventType.Code, err)
		}
	}

	team, err := queries.GetTeamByName(ctx, memberTeam)
	if err != nil {
		return fmt.Errorf("find team %s: %w", memberTeam, err)
	}
	users := []store.SeedUserParams{
		{
			Email:        AdminEmail,
			DisplayName:  "Demo Admin",
			PasswordHash: auth.HashPassword(passwords.Admin),
			Role:         "admin",
		},
		{
			Email:        MemberEmail,
			DisplayName:  "Demo Member",
			PasswordHash: auth.HashPassword(passwords.Member),
			Role:         "member",
			TeamID:       sql.NullInt64{Int64: team.ID, Valid: true},
		},
	}
	if passwords.Member2 != "" {
		other, err := queries.GetTeamByName(ctx, otherTeam)
		if err != nil {
			return fmt.Errorf("find team %s: %w", otherTeam, err)
		}
		users = append(users, store.SeedUserParams{
			Email:        Member2Email,
			DisplayName:  "Demo Member 2",
			PasswordHash: auth.HashPassword(passwords.Member2),
			Role:         "member",
			TeamID:       sql.NullInt64{Int64: other.ID, Valid: true},
		})
	}
	configured := map[string]string{AdminEmail: passwords.Admin, MemberEmail: passwords.Member, Member2Email: passwords.Member2}
	for _, user := range users {
		// The key is for a user who is added now, or put back on the configured
		// password. One who is already there and needs neither keeps theirs, and stays
		// signed in.
		user.SessionKey = auth.NewSessionKey()
		added, err := queries.SeedUser(ctx, user)
		if err != nil {
			return fmt.Errorf("seed user %s: %w", user.Email, err)
		}
		if added == 1 {
			continue
		}
		if err := restoreDemoAccount(ctx, queries, user, configured[user.Email]); err != nil {
			return fmt.Errorf("restore user %s: %w", user.Email, err)
		}
	}

	for _, demo := range demoWebhooks {
		if receiver.URL != "" && demo.team == memberTeam && demo.environment == receiverEnvironment {
			demo.url, demo.secret = receiver.URL, receiver.Secret
		}
		if err := seedWebhook(ctx, queries, secrets, demo); err != nil {
			return fmt.Errorf("seed webhook for %s %s: %w", demo.team, demo.environment, err)
		}
	}

	return tx.Commit()
}
