package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

var errEnvironmentTaken = errors.New("the team already has a webhook for the environment")

type teamChoice struct {
	ID       int64
	Name     string
	Selected bool
}

type environmentChoice struct {
	ID           int64
	Name         string
	IsProduction bool
	Checked      bool
}

type webhookNewPage struct {
	// Teams is empty unless the user chooses which team the webhook is for.
	Teams        []teamChoice
	Environments []environmentChoice
	Form         webhookForm
}

// webhookChoices is what the database holds for the add page to offer one user.
type webhookChoices struct {
	teams        []store.Team
	environments []store.ListEnvironmentsForTeamRow
	eventTypes   []store.EventType
}

// loadWebhookChoices lists teams only for someone who may act for every team.
// Everyone else is never asked which team, so there is nothing to list.
func (app *Application) loadWebhookChoices(ctx context.Context, user currentUser) (webhookChoices, error) {
	var choices webhookChoices
	var err error

	teamID, everyTeam := authz.VisibleTeam(user.Subject)
	if everyTeam {
		if choices.teams, err = app.queries.ListTeams(ctx); err != nil {
			return webhookChoices{}, err
		}
	}
	if choices.environments, err = app.queries.ListEnvironmentsForTeam(ctx, teamID); err != nil {
		return webhookChoices{}, err
	}
	if choices.eventTypes, err = app.queries.ListEventTypes(ctx); err != nil {
		return webhookChoices{}, err
	}
	return choices, nil
}

// newWebhookPage offers only what the user could go on to create: the environments the
// policy allows them, less any where their team already has a webhook.
func newWebhookPage(user currentUser, choices webhookChoices, form webhookForm, chosenTeam, chosenEnvironment int64) webhookNewPage {
	page := webhookNewPage{Form: form}
	for _, team := range choices.teams {
		page.Teams = append(page.Teams, teamChoice{ID: team.ID, Name: team.Name, Selected: team.ID == chosenTeam})
	}

	teamID, _ := authz.VisibleTeam(user.Subject)
	for _, environment := range choices.environments {
		target := authz.WebhookTarget{TeamID: teamID, IsProduction: environment.IsProduction == 1}
		if environment.Taken == 1 || !authz.Allowed(user.Subject, authz.CreateWebhook, target) {
			continue
		}
		page.Environments = append(page.Environments, environmentChoice{
			ID:           environment.ID,
			Name:         environment.Name,
			IsProduction: environment.IsProduction == 1,
			Checked:      environment.ID == chosenEnvironment,
		})
	}
	return page
}

func (app *Application) webhookNewForm(w http.ResponseWriter, r *http.Request) {
	user, _ := userFrom(r.Context())
	choices, err := app.loadWebhookChoices(r.Context(), user)
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	app.render(w, r, http.StatusOK, "webhook-new", newWebhookPage(user, choices, blankWebhookForm(choices.eventTypes), 0, 0))
}

func (app *Application) webhookCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	user, _ := userFrom(r.Context())
	choices, err := app.loadWebhookChoices(r.Context(), user)
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	var problems validation.Errors

	// A member's team is their own, whatever the request says. The form's team is read
	// only for someone who may act for every team.
	teamID, everyTeam := authz.VisibleTeam(user.Subject)
	team := store.Team{ID: teamID, Name: user.TeamName}
	if everyTeam {
		var found bool
		if team, found = findTeam(choices.teams, r.PostForm.Get("team")); !found {
			problems.Add("team", "Select a team")
		}
	}

	environment, found := findEnvironment(choices.environments, r.PostForm.Get("environment"))
	if !found {
		problems.Add("environment", "Select an environment")
	}

	checkURL, overLimit := app.countedDestinationCheck(w, r)
	form := readWebhookForm(r.PostForm, choices.eventTypes, checkURL)
	form.Errors = append(problems, form.Errors...)
	if form.Errors.Any() {
		app.render(w, r, formProblemStatus(overLimit), "webhook-new", newWebhookPage(user, choices, form, team.ID, environment.ID))
		return
	}

	// The form never offers a member production, so a request for it was not made with the form.
	target := authz.WebhookTarget{TeamID: team.ID, IsProduction: environment.IsProduction == 1}
	if !authz.Allowed(user.Subject, authz.CreateWebhook, target) {
		app.forbidden(w, r)
		return
	}

	secret, lastFour := webhook.NewSecret()
	var id int64
	err = app.inTransaction(r.Context(), func(queries store.Querier) error {
		created, err := queries.CreateWebhook(r.Context(), store.CreateWebhookParams{
			TeamID:           team.ID,
			EnvironmentID:    environment.ID,
			URL:              form.URL,
			SecretCiphertext: app.secrets.Seal([]byte(secret)),
			SecretLast4:      lastFour,
			Active:           form.activeFlag(),
			UpdatedBy:        sql.NullInt64{Int64: user.ID, Valid: true},
		})
		if errors.Is(err, sql.ErrNoRows) {
			return errEnvironmentTaken
		}
		if err != nil {
			return fmt.Errorf("create webhook: %w", err)
		}
		id = created

		for _, eventTypeID := range form.tickedEventIDs() {
			subscription := store.AddWebhookEventParams{WebhookID: id, EventTypeID: eventTypeID}
			if err := queries.AddWebhookEvent(r.Context(), subscription); err != nil {
				return fmt.Errorf("subscribe the webhook to event type %d: %w", eventTypeID, err)
			}
		}
		if err := queries.AddAuditEntry(r.Context(), auditEntry(r, user, auditWebhookCreated, auditedWebhook{ID: id, Team: team.Name, Environment: environment.Name})); err != nil {
			return fmt.Errorf("record the new webhook in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEnvironmentTaken) {
		// The unique constraint is what decides this, so two people adding the same
		// webhook at the same moment cannot both succeed.
		form.Errors.Add("environment", team.Name+" already has a webhook for "+environment.Name)
		app.render(w, r, http.StatusConflict, "webhook-new", newWebhookPage(user, choices, form, team.ID, environment.ID))
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("webhook created", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "webhook_id", id)
	app.sessions.Put(r.Context(), sessionNotice, "Webhook added")
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// findTeam matches a form value against the teams on offer. The value has to be an ID
// written the plain way, so "02", "2.0" and " 2" match nothing.
func findTeam(teams []store.Team, value string) (store.Team, bool) {
	for _, team := range teams {
		if strconv.FormatInt(team.ID, 10) == value {
			return team, true
		}
	}
	return store.Team{}, false
}

func findEnvironment(environments []store.ListEnvironmentsForTeamRow, value string) (store.ListEnvironmentsForTeamRow, bool) {
	for _, environment := range environments {
		if strconv.FormatInt(environment.ID, 10) == value {
			return environment, true
		}
	}
	return store.ListEnvironmentsForTeamRow{}, false
}
