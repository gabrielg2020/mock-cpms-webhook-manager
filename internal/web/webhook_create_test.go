package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const (
	newWebhookURL = "https://mot-int.example.com/cpms/webhooks"
	seededCount   = 5
)

// formValue returns a row's ID as a form sends it.
func formValue(t *testing.T, db *sql.DB, query, name string) string {
	t.Helper()
	var id int64
	if err := db.QueryRowContext(t.Context(), query, name).Scan(&id); err != nil {
		t.Fatalf("find %s: %v", name, err)
	}
	return strconv.FormatInt(id, 10)
}

func environmentValue(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	return formValue(t, db, "SELECT id FROM environments WHERE name = ?", name)
}

func eventValue(t *testing.T, db *sql.DB, code string) string {
	t.Helper()
	return formValue(t, db, "SELECT id FROM event_types WHERE code = ?", code)
}

func teamValue(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	return formValue(t, db, "SELECT id FROM teams WHERE name = ?", name)
}

func count(t *testing.T, db *sql.DB, query string, arguments ...any) int {
	t.Helper()
	var rows int
	if err := db.QueryRowContext(t.Context(), query, arguments...).Scan(&rows); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return rows
}

// newWebhookRequest is what a member sends to add their team's webhook for int,
// the one environment the seeded MOT team has free.
func newWebhookRequest(t *testing.T, db *sql.DB) url.Values {
	t.Helper()
	return url.Values{
		"environment": {environmentValue(t, db, "int")},
		"url":         {newWebhookURL},
		"events":      {eventValue(t, db, "payment.succeeded"), eventValue(t, db, "refund.failed")},
		"active":      {"1"},
	}
}

func environmentRadio(value string) string {
	return `name="environment" type="radio" value="` + value + `"`
}

func TestNewWebhookPageOffersAMemberTheirFreeEnvironments(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := send(t, routes, http.MethodGet, "/webhooks/new", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if !strings.Contains(body, environmentRadio(environmentValue(t, db, "int"))) {
		t.Error("the page does not offer int, where the team has no webhook")
	}
	for _, taken := range []string{"dev01", "preprod"} {
		if strings.Contains(body, environmentRadio(environmentValue(t, db, taken))) {
			t.Errorf("the page offers %s, where the team already has a webhook", taken)
		}
	}
	if strings.Contains(body, environmentRadio(environmentValue(t, db, "prod"))) {
		t.Error("the page offers a member production")
	}
	if strings.Contains(body, "<select") || strings.Contains(body, `name="team"`) {
		t.Error("the page asks a member which team")
	}
	if !strings.Contains(body, "This webhook will belong to the MOT team.") {
		t.Error("the page does not say which team the webhook is for")
	}
	if strings.Count(body, `name="events" type="checkbox"`) != 4 {
		t.Error("the page does not offer the four event types")
	}
	if strings.Contains(body, " checked") {
		t.Error("something is chosen before the user has chosen it")
	}
	if strings.Contains(body, "govuk-error-summary") {
		t.Error("an empty form shows errors")
	}
}

// The seeded team has a production webhook, so production is left off the page for that
// reason alone. With it gone, only the policy keeps production from a member.
func TestNewWebhookPageNeverOffersAMemberProduction(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if _, err := db.ExecContext(t.Context(), "DELETE FROM webhooks WHERE url = ?", memberTeamURLs[2]); err != nil {
		t.Fatalf("delete the production webhook: %v", err)
	}

	body := send(t, routes, http.MethodGet, "/webhooks/new", nil, member).Body.String()

	if strings.Contains(body, environmentRadio(environmentValue(t, db, "prod"))) || strings.Contains(body, ">Production<") {
		t.Error("the page offers a member production")
	}
	if !strings.Contains(body, environmentRadio(environmentValue(t, db, "int"))) {
		t.Error("the page does not offer int")
	}
}

func TestNewWebhookPageOffersAnAdminEveryTeamAndEnvironment(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String()

	for _, team := range []string{memberTeam, otherTeam} {
		if !strings.Contains(body, `<option value="`+teamValue(t, db, team)+`">`+team+`</option>`) {
			t.Errorf("the page does not offer the %s team", team)
		}
	}
	for _, environment := range []string{"dev01", "int", "preprod", "prod"} {
		if !strings.Contains(body, environmentRadio(environmentValue(t, db, environment))) {
			t.Errorf("the page does not offer %s", environment)
		}
	}
	if strings.Count(body, "govuk-radios__hint\">Production<") != 1 {
		t.Error("the page does not mark exactly one environment as production")
	}
}

func TestNewWebhookPageWhenNoEnvironmentIsLeft(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	_, err := db.ExecContext(t.Context(),
		"INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4) VALUES (?, ?, ?, x'00', 'abcd')",
		teamValue(t, db, memberTeam), environmentValue(t, db, "int"), newWebhookURL)
	if err != nil {
		t.Fatalf("add the int webhook: %v", err)
	}
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := send(t, routes, http.MethodGet, "/webhooks/new", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if !strings.Contains(body, "There is no environment left") || strings.Contains(body, "<form") {
		t.Error("the page does not say there is nowhere left, without a form")
	}
}

func TestAMemberAddsAWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := newWebhookRequest(t, db)

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", response.Code, response.Body.String())
	}
	location := response.Header().Get("Location")
	id := strings.TrimPrefix(location, "/webhooks/")

	var team, environment, storedURL, lastFour, updatedBy string
	var active, version int
	var sealed []byte
	row := db.QueryRowContext(t.Context(), `
		SELECT teams.name, environments.name, webhooks.url, webhooks.active, webhooks.version,
		       webhooks.secret_ciphertext, webhooks.secret_last4, users.email
		FROM webhooks
		JOIN teams ON teams.id = webhooks.team_id
		JOIN environments ON environments.id = webhooks.environment_id
		JOIN users ON users.id = webhooks.updated_by
		WHERE webhooks.id = ?`, id)
	if err := row.Scan(&team, &environment, &storedURL, &active, &version, &sealed, &lastFour, &updatedBy); err != nil {
		t.Fatalf("read the new webhook %q: %v", id, err)
	}
	if team != memberTeam || environment != "int" || storedURL != newWebhookURL || active != 1 || version != 1 || updatedBy != seed.MemberEmail {
		t.Errorf("stored %s %s %s active %d version %d by %s", team, environment, storedURL, active, version, updatedBy)
	}

	secret, err := testSecrets(t).Open(sealed)
	if err != nil {
		t.Fatalf("the stored secret does not open: %v", err)
	}
	if len(secret) != 43 || !strings.HasSuffix(string(secret), lastFour) {
		t.Errorf("the secret is %d characters and the stored last four are %q", len(secret), lastFour)
	}

	subscribed := count(t, db, `
		SELECT COUNT(*) FROM webhook_events
		JOIN event_types ON event_types.id = webhook_events.event_type_id
		WHERE webhook_events.webhook_id = ? AND event_types.code IN ('payment.succeeded', 'refund.failed')`, id)
	if subscribed != 2 || count(t, db, "SELECT COUNT(*) FROM webhook_events WHERE webhook_id = ?", id) != 2 {
		t.Error("the webhook is not subscribed to exactly the two events that were ticked")
	}

	var action, entity, detail, auditedBy, address, requestID string
	audit := db.QueryRowContext(t.Context(), `
		SELECT audit_log.action, audit_log.entity, audit_log.detail, users.email, audit_log.ip_address, audit_log.request_id
		FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.entity_id = ?`, id)
	if err := audit.Scan(&action, &entity, &detail, &auditedBy, &address, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if action != "webhook.created" || entity != "webhook" || auditedBy != seed.MemberEmail || address != "192.0.2.1" {
		t.Errorf("audit entry = %s %s by %s from %s", action, entity, auditedBy, address)
	}
	if detail != `{"team":"MOT","environment":"int"}` {
		t.Errorf("audit entry names the webhook as %s", detail)
	}
	if requestID == "" || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry has request ID %q, want the request's own", requestID)
	}
	if created := logLines(t, logs, "webhook created"); len(created) != 1 || created[0]["user_id"] == nil || created[0]["webhook_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the webhook", created)
	}
	if strings.Contains(logs.String(), string(secret)) {
		t.Error("the signing secret is in the log")
	}

	// The message is shown once, on the page the user is sent to, and not again.
	first := send(t, routes, http.MethodGet, location, nil, member).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Webhook added") {
		t.Error("the webhook's page does not say it was added")
	}
	if !strings.Contains(first, newWebhookURL) || !strings.Contains(first, "Ends with "+lastFour) {
		t.Error("the webhook's page does not show the new webhook")
	}
	if strings.Contains(first, string(secret)) {
		t.Error("the webhook's page shows the signing secret")
	}
	if second := send(t, routes, http.MethodGet, location, nil, member).Body.String(); strings.Contains(second, "Webhook added") {
		t.Error("the message is shown a second time")
	}
}

func TestAnAdminAddsAWebhookForAnyTeamAndEnvironment(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	if _, err := db.ExecContext(t.Context(), "DELETE FROM webhooks WHERE url = ?", otherTeamURLs[1]); err != nil {
		t.Fatalf("delete the other team's production webhook: %v", err)
	}

	for _, environment := range []string{"int", "prod"} {
		form := newWebhookRequest(t, db)
		form.Set("team", teamValue(t, db, otherTeam))
		form.Set("environment", environmentValue(t, db, environment))

		response := send(t, routes, http.MethodPost, "/webhooks/new", form, admin)

		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s: status = %d, want 303", environment, response.Code)
		}
		added := count(t, db, `
			SELECT COUNT(*) FROM webhooks
			JOIN teams ON teams.id = webhooks.team_id
			JOIN environments ON environments.id = webhooks.environment_id
			WHERE teams.name = ? AND environments.name = ? AND webhooks.url = ?`, otherTeam, environment, newWebhookURL)
		if added != 1 {
			t.Errorf("%s: the webhook was not added for the team the admin chose", environment)
		}
	}
}

func TestAddingAnInactiveWebhook(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := newWebhookRequest(t, db)
	form.Set("active", "0")

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE url = ? AND active = 0", newWebhookURL) != 1 {
		t.Error("the webhook was not stored as inactive")
	}
}

// The form a member gets has no team field. One added by hand must change nothing.
func TestAMembersWebhookIsAlwaysForTheirOwnTeam(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := newWebhookRequest(t, db)
	form.Set("team", teamValue(t, db, otherTeam))

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE url = ? AND team_id = ?", newWebhookURL, teamValue(t, db, memberTeam)) != 1 {
		t.Error("the webhook was not added for the member's own team")
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE team_id = ?", teamValue(t, db, otherTeam)) != len(otherTeamURLs) {
		t.Error("the other team's webhooks changed")
	}
}

func TestAMemberCannotAddAProductionWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	// With the team's own production webhook gone, only the policy stands in the way.
	if _, err := db.ExecContext(t.Context(), "DELETE FROM webhooks WHERE url = ?", memberTeamURLs[2]); err != nil {
		t.Fatalf("delete the production webhook: %v", err)
	}
	form := newWebhookRequest(t, db)
	form.Set("environment", environmentValue(t, db, "prod"))

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
		t.Errorf("status = %d, want the 403 page", response.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE url = ?", newWebhookURL) != 0 {
		t.Error("the webhook was added")
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was recorded as done")
	}
	denials := logLines(t, logs, "access denied")
	if len(denials) != 1 || denials[0]["path"] != "/webhooks/new" || denials[0]["method"] != "POST" || denials[0]["user_id"] == nil {
		t.Errorf("denials logged = %v, want one for POST /webhooks/new with the user", denials)
	}
}

func TestAddingAWebhookReportsWhatIsWrong(t *testing.T) {
	testCases := map[string]struct {
		asAdmin bool
		change  func(t *testing.T, db *sql.DB, form url.Values)
		field   string
		want    string
	}{
		"no environment": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Del("environment") },
			field:  "environment", want: "Select an environment",
		},
		"an environment that does not exist": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("environment", "999") },
			field:  "environment", want: "Select an environment",
		},
		"an environment's ID written another way": {
			change: func(t *testing.T, db *sql.DB, form url.Values) {
				form.Set("environment", "0"+environmentValue(t, db, "int"))
			},
			field: "environment", want: "Select an environment",
		},
		"no URL": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("url", "  ") },
			field:  "url", want: "Enter a destination URL",
		},
		"an http URL": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("url", "http://example.com/hook") },
			field:  "url", want: "Destination URL must start with https://",
		},
		"a URL with a password": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) {
				form.Set("url", (&url.URL{Scheme: "https", User: url.UserPassword("mot", "example"), Host: "example.com", Path: "/"}).String())
			},
			field: "url", want: "Destination URL must not include a user name or password",
		},
		"a URL with another port": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("url", "https://example.com:8443/hook") },
			field:  "url", want: "Destination URL must use port 443 or no port",
		},
		"a URL that is too long": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) {
				form.Set("url", "https://example.com/"+strings.Repeat("a", 2048))
			},
			field: "url", want: "Destination URL must be 2,048 characters or fewer",
		},
		"no events": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Del("events") },
			field:  "events", want: "Select at least one event",
		},
		"an event that does not exist": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Add("events", "999") },
			field:  "events", want: "Select events from the list",
		},
		"the same event twice": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Add("events", form["events"][0]) },
			field:  "events", want: "Select events from the list",
		},
		"an event's ID written another way": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form["events"] = []string{"+" + form["events"][0]} },
			field:  "events", want: "Select events from the list",
		},
		"no status": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Del("active") },
			field:  "active", want: "Select whether the webhook is active",
		},
		"a status that is neither": {
			change: func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("active", "2") },
			field:  "active", want: "Select whether the webhook is active",
		},
		"an admin who chose no team": {
			asAdmin: true,
			change:  func(_ *testing.T, _ *sql.DB, _ url.Values) {},
			field:   "team", want: "Select a team",
		},
		"an admin who chose a team that does not exist": {
			asAdmin: true,
			change:  func(_ *testing.T, _ *sql.DB, form url.Values) { form.Set("team", "999") },
			field:   "team", want: "Select a team",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			if testCase.asAdmin {
				cookie = signIn(t, routes, seed.AdminEmail, testAdminPassword)
			}
			form := newWebhookRequest(t, db)
			testCase.change(t, db, form)

			response := send(t, routes, http.MethodPost, "/webhooks/new", form, cookie)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, `<p id="`+testCase.field+`-error" class="govuk-error-message">`) {
				t.Errorf("there is no message beside the %s field", testCase.field)
			}
			if strings.Count(body, "<li><a href=\"#") != 1 {
				t.Error("the error summary lists more than the one problem")
			}
			if !strings.Contains(body, "<title>Error: Add a webhook") {
				t.Error("the page title does not start with Error")
			}
			if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestAddingAWebhookListsProblemsInPageOrder(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodPost, "/webhooks/new", url.Values{}, admin)
	body := response.Body.String()

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", response.Code)
	}
	last := -1
	for _, message := range []string{
		"Select a team",
		"Select an environment",
		"Enter a destination URL",
		"Select at least one event",
		"Select whether the webhook is active",
	} {
		position := strings.Index(body, message+"</a></li>")
		if position <= last {
			t.Fatalf("%q is missing from the error summary or out of order", message)
		}
		last = position
	}
}

func TestAddingAWebhookKeepsWhatWasChosen(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const attack = `http://example.com/"><script>alert(1)</script>`
	form := newWebhookRequest(t, db)
	form.Set("team", teamValue(t, db, otherTeam))
	form.Set("url", attack)
	form.Set("active", "0")

	body := send(t, routes, http.MethodPost, "/webhooks/new", form, admin).Body.String()

	for what, want := range map[string]string{
		"the team":         `<option value="` + teamValue(t, db, otherTeam) + `" selected>`,
		"the environment":  environmentRadio(environmentValue(t, db, "int")) + " checked",
		"the first event":  `name="events" type="checkbox" value="` + eventValue(t, db, "payment.succeeded") + `" checked`,
		"the second event": `name="events" type="checkbox" value="` + eventValue(t, db, "refund.failed") + `" checked`,
		"the status":       `name="active" type="radio" value="0" checked`,
		"the URL, escaped": `value="http://example.com/&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not keep %s", what)
		}
	}
	if strings.Count(body, " checked") != 4 || strings.Count(body, " selected>") != 1 {
		t.Error("the page marks something that was not chosen")
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("the URL was written into the page as HTML")
	}
}

func TestAddingAWebhookTheTeamAlreadyHas(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := newWebhookRequest(t, db)
	form.Set("environment", environmentValue(t, db, "dev01"))

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(response.Body.String(), `<li><a href="#environment">MOT already has a webhook for dev01</a></li>`) {
		t.Error("the page does not say the team already has one")
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || count(t, db, "SELECT COUNT(*) FROM webhooks WHERE url = ?", memberTeamURLs[0]) != 1 {
		t.Error("the existing webhook was replaced or a second one was added")
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was recorded as done")
	}
}

// The webhook, its events and the audit entry are stored together or not at all.
func TestAddingAWebhookIsAllOrNothing(t *testing.T) {
	for _, missing := range []string{"webhook_events", "audit_log"} {
		t.Run("without "+missing, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			form := newWebhookRequest(t, db)
			if _, err := db.ExecContext(t.Context(), "DROP TABLE "+missing); err != nil {
				t.Fatalf("break the database: %v", err)
			}

			response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

			if response.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", response.Code)
			}
			if strings.Contains(response.Body.String(), "no such table") {
				t.Error("the page shows the database's error")
			}
			if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
				t.Error("the webhook was kept although the rest could not be stored")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

func TestAddingAWebhookReportsADatabaseFailure(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			form := newWebhookRequest(t, db)
			if method == http.MethodGet {
				form = nil
			}
			if _, err := db.ExecContext(t.Context(), "DROP TABLE webhook_events; DROP TABLE event_types"); err != nil {
				t.Fatalf("break the database: %v", err)
			}

			response := send(t, routes, method, "/webhooks/new", form, member)

			if response.Code != http.StatusInternalServerError || len(logLines(t, logs, "request failed")) != 1 {
				t.Errorf("status = %d, want 500 with the failure logged once", response.Code)
			}
		})
	}
}

// failingQueries makes chosen queries fail, for the failures a missing table cannot cause.
type failingQueries struct {
	store.Querier
	listTeams        error
	listEnvironments error
	webhookSecret    error
}

func (queries failingQueries) ListTeams(ctx context.Context) ([]store.Team, error) {
	if queries.listTeams != nil {
		return nil, queries.listTeams
	}
	return queries.Querier.ListTeams(ctx)
}

func (queries failingQueries) ListEnvironmentsForTeam(ctx context.Context, teamID int64) ([]store.ListEnvironmentsForTeamRow, error) {
	if queries.listEnvironments != nil {
		return nil, queries.listEnvironments
	}
	return queries.Querier.ListEnvironmentsForTeam(ctx, teamID)
}

func (queries failingQueries) GetWebhookSecret(ctx context.Context, arg store.GetWebhookSecretParams) ([]byte, error) {
	if queries.webhookSecret != nil {
		return nil, queries.webhookSecret
	}
	return queries.Querier.GetWebhookSecret(ctx, arg)
}

func TestNewWebhookPageReportsAFailureToLoadItsChoices(t *testing.T) {
	failure := errors.New("the database is not answering")
	testCases := map[string]failingQueries{
		"teams":        {listTeams: failure},
		"environments": {listEnvironments: failure},
	}

	for name, broken := range testCases {
		t.Run(name, func(t *testing.T) {
			app, _, logs := newWebhookApplication(t)
			broken.Querier = app.queries
			app.queries = broken
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

			response := send(t, routes, http.MethodGet, "/webhooks/new", nil, admin)

			if response.Code != http.StatusInternalServerError || len(logLines(t, logs, "request failed")) != 1 {
				t.Errorf("status = %d, want 500 with the failure logged once", response.Code)
			}
			if strings.Contains(response.Body.String(), failure.Error()) {
				t.Error("the page shows the error")
			}
		})
	}
}

func TestAddingAWebhookFromAnotherSiteIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/new", strings.NewReader(newWebhookRequest(t, db).Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.AddCookie(member)
	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", recorder.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
		t.Error("the forged request added a webhook")
	}
}

func TestAnOversizedWebhookFormIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := newWebhookRequest(t, db)
	form.Set("url", "https://example.com/"+strings.Repeat("a", maxWebhookFormBytes))

	response := send(t, routes, http.MethodPost, "/webhooks/new", form, member)

	if response.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.Code)
	}
}

func TestTheWebhookListLinksToAddingOne(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	body := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()

	if !strings.Contains(body, `<a href="/webhooks/new" role="button"`) {
		t.Error("the list has no button for adding a webhook")
	}
}
