package web

import (
	"bytes"
	"context"
	"database/sql"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const changedWebhookURL = "https://mot-dev01-new.example.com/cpms/webhooks"

// storedWebhook is what the database holds for one webhook, for comparing before and after.
type storedWebhook struct {
	team        string
	environment string
	url         string
	active      int
	version     int
	updatedBy   sql.NullString
	updatedAt   string
	sealed      []byte
	events      string
}

func readWebhook(t *testing.T, db *sql.DB, path string) storedWebhook {
	t.Helper()
	id := strings.TrimPrefix(path, "/webhooks/")
	var stored storedWebhook
	var events sql.NullString
	row := db.QueryRowContext(t.Context(), `
		SELECT teams.name, environments.name, webhooks.url, webhooks.active, webhooks.version, webhooks.secret_ciphertext,
		       webhooks.updated_at, (SELECT email FROM users WHERE users.id = webhooks.updated_by),
		       (SELECT group_concat(code, ' ') FROM (
		           SELECT event_types.code FROM webhook_events
		           JOIN event_types ON event_types.id = webhook_events.event_type_id
		           WHERE webhook_events.webhook_id = webhooks.id ORDER BY event_types.code))
		FROM webhooks
		JOIN teams ON teams.id = webhooks.team_id
		JOIN environments ON environments.id = webhooks.environment_id
		WHERE webhooks.id = ?`, id)
	err := row.Scan(&stored.team, &stored.environment, &stored.url, &stored.active, &stored.version, &stored.sealed, &stored.updatedAt, &stored.updatedBy, &events)
	if err != nil {
		t.Fatalf("read webhook %s: %v", id, err)
	}
	stored.events = events.String
	return stored
}

func sameWebhook(before, after storedWebhook) bool {
	return before.team == after.team && before.environment == after.environment && before.url == after.url &&
		before.active == after.active && before.version == after.version && before.updatedBy == after.updatedBy &&
		before.updatedAt == after.updatedAt &&
		before.events == after.events && bytes.Equal(before.sealed, after.sealed)
}

// changeRequest is a form that changes everything about the MOT webhook for dev01 that can
// be changed.
func changeRequest(t *testing.T, db *sql.DB) url.Values {
	t.Helper()
	return changeRequestFor(t, db, memberTeam, "dev01")
}

// changeRequestFor is the same form, drawn from another webhook.
func changeRequestFor(t *testing.T, db *sql.DB, team, environment string) url.Values {
	t.Helper()
	form := webhookNamed(team, environment)
	form.Set("version", "1")
	form.Set("url", changedWebhookURL)
	form.Set("events", eventValue(t, db, "refund.succeeded"))
	form.Set("active", "0")
	return form
}

// postFromAnotherSite sends a form as a browser would from a page on a different site.
func postFromAnotherSite(t *testing.T, routes http.Handler, target string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.AddCookie(cookie)
	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)
	return recorder
}

func TestWebhookPageOffersOnlyWhatTheUserMayDo(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	testCases := map[string]struct {
		cookie      *http.Cookie
		environment string
		change      bool
		secret      bool
		rotate      bool
		remove      bool
	}{
		"a member outside production": {cookie: member, environment: "dev01", change: true, secret: true, rotate: true},
		"a member in production":      {cookie: member, environment: "prod"},
		"an admin in production":      {cookie: admin, environment: "prod", change: true, secret: true, rotate: true, remove: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			path := webhookPath(t, db, memberTeam, testCase.environment)

			body := send(t, routes, http.MethodGet, path, nil, testCase.cookie).Body.String()

			for action, want := range map[string]bool{"/edit": testCase.change, "/signing-secret": testCase.secret, "/rotate-secret": testCase.rotate, "/delete": testCase.remove} {
				if got := strings.Contains(body, `<a href="`+path+action+`" role="button"`); got != want {
					t.Errorf("button for %s shown = %t, want %t", action, got, want)
				}
			}
			if anyButton := testCase.change || testCase.secret || testCase.rotate || testCase.remove; strings.Contains(body, "govuk-button-group") != anyButton {
				t.Error("the page has a group of buttons with none in it, or buttons with no group")
			}
		})
	}
}

func TestEditPageShowsTheWebhookAsItIs(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "preprod")

	response := send(t, routes, http.MethodGet, path+"/edit", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"which webhook":      "MOT webhook for preprod",
		"where it posts to":  `<form method="post" action="` + path + `/edit"`,
		"the version":        `<input type="hidden" name="version" value="1">`,
		"which team's":       `<input type="hidden" name="team_name" value="MOT">`,
		"which environment":  `<input type="hidden" name="environment_name" value="preprod">`,
		"the URL":            `name="url" type="url" value="` + memberTeamURLs[1] + `"`,
		"the first event":    `name="events" type="checkbox" value="` + eventValue(t, db, "payment.succeeded") + `" checked`,
		"the second event":   `name="events" type="checkbox" value="` + eventValue(t, db, "payment.failed") + `" checked`,
		"the status":         `name="active" type="radio" value="0" checked`,
		"a link back to it":  `<a href="` + path + `" class="govuk-back-link">`,
		"the page's heading": "Change webhook</h1>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, " checked") != 3 {
		t.Error("the page ticks an event the webhook is not subscribed to")
	}
	if strings.Contains(body, `name="team"`) || strings.Contains(body, `name="environment"`) {
		t.Error("the page lets the team or environment be changed")
	}
	if strings.Contains(body, "govuk-error-summary") {
		t.Error("the page shows errors before anything was sent")
	}
}

func TestAMemberChangesAWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	const longAgo = "2020-01-01T00:00:00Z"
	if _, err := db.ExecContext(t.Context(), "UPDATE webhooks SET updated_at = ?", longAgo); err != nil {
		t.Fatalf("age the webhooks: %v", err)
	}
	before := readWebhook(t, db, path)

	response := send(t, routes, http.MethodPost, path+"/edit", changeRequest(t, db), member)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), path)
	}
	after := readWebhook(t, db, path)
	if after.url != changedWebhookURL || after.active != 0 || after.events != "refund.succeeded" {
		t.Errorf("stored %s active %d events %q", after.url, after.active, after.events)
	}
	if after.version != before.version+1 {
		t.Errorf("version = %d, want %d", after.version, before.version+1)
	}
	if after.updatedBy.String != seed.MemberEmail || after.updatedAt == longAgo {
		t.Errorf("updated by %q at %s, want the member, just now", after.updatedBy.String, after.updatedAt)
	}
	if after.team != before.team || after.environment != before.environment || !bytes.Equal(after.sealed, before.sealed) {
		t.Error("the change touched the team, the environment or the signing secret")
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE version = 1 AND updated_by IS NULL AND updated_at = ?", longAgo) != seededCount-1 {
		t.Error("the change touched another webhook")
	}

	var action, detail, requestID string
	audit := db.QueryRowContext(t.Context(), "SELECT action, detail, request_id FROM audit_log WHERE entity_id = ?", strings.TrimPrefix(path, "/webhooks/"))
	if err := audit.Scan(&action, &detail, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if action != "webhook.updated" || detail != `{"team":"MOT","environment":"dev01"}` || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry = %s %s for request %s", action, detail, requestID)
	}
	if changed := logLines(t, logs, "webhook changed"); len(changed) != 1 || changed[0]["user_id"] == nil || changed[0]["webhook_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the webhook", changed)
	}

	first := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Webhook changed") || !strings.Contains(first, changedWebhookURL) {
		t.Error("the webhook's page does not say it was changed and show the change")
	}
	if second := send(t, routes, http.MethodGet, path, nil, member).Body.String(); strings.Contains(second, "Webhook changed") {
		t.Error("the message is shown a second time")
	}
}

func TestChangingAWebhookReportsWhatIsWrong(t *testing.T) {
	testCases := map[string]struct {
		change func(form url.Values)
		field  string
		want   string
	}{
		"an http URL":                  {change: func(form url.Values) { form.Set("url", "http://example.com/hook") }, field: "url", want: "Destination URL must start with https://"},
		"no URL":                       {change: func(form url.Values) { form.Del("url") }, field: "url", want: "Enter a destination URL"},
		"no events":                    {change: func(form url.Values) { form.Del("events") }, field: "events", want: "Select at least one event"},
		"an event that does not exist": {change: func(form url.Values) { form.Add("events", "999") }, field: "events", want: "Select events from the list"},
		"no status":                    {change: func(form url.Values) { form.Del("active") }, field: "active", want: "Select whether the webhook is active"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			path := webhookPath(t, db, memberTeam, "dev01")
			before := readWebhook(t, db, path)
			form := changeRequest(t, db)
			testCase.change(form)

			response := send(t, routes, http.MethodPost, path+"/edit", form, member)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, "<title>Error: Change the MOT webhook for dev01") {
				t.Error("the page title does not start with Error")
			}
			if !strings.Contains(body, `<input type="hidden" name="version" value="1">`) {
				t.Error("the form lost the version it was drawn from")
			}
			if !strings.Contains(body, `<input type="hidden" name="team_name" value="MOT">`) || !strings.Contains(body, `<input type="hidden" name="environment_name" value="dev01">`) {
				t.Error("the form lost which webhook it was drawn from")
			}
			if testCase.field != "active" && !strings.Contains(body, `name="active" type="radio" value="0" checked`) {
				t.Error("the form lost what was chosen")
			}
			if !sameWebhook(before, readWebhook(t, db, path)) || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

// Two people open the same form. The second to save must not overwrite the first unseen.
func TestChangingAWebhookSomeoneElseHasChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	const theirURL = "https://changed-by-someone-else.example.com/hook"
	_, err := db.ExecContext(t.Context(), "UPDATE webhooks SET url = ?, version = version + 1 WHERE id = ?", theirURL, strings.TrimPrefix(path, "/webhooks/"))
	if err != nil {
		t.Fatalf("change the webhook first: %v", err)
	}
	theirs := readWebhook(t, db, path)

	response := send(t, routes, http.MethodPost, path+"/edit", changeRequest(t, db), member)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "Someone else changed this webhook") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say someone else changed the webhook")
	}
	if !strings.Contains(body, `value="`+theirURL+`"`) || strings.Contains(body, changedWebhookURL) {
		t.Error("the form does not show the webhook as it is now, without what was typed")
	}
	if !strings.Contains(body, `<input type="hidden" name="version" value="2">`) {
		t.Error("the form does not carry the new version")
	}
	if !sameWebhook(theirs, readWebhook(t, db, path)) || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the other person's change was overwritten, or a change was recorded")
	}

	// Having seen the new version, the user can make their change again.
	again := changeRequest(t, db)
	again.Set("version", "2")
	if response := send(t, routes, http.MethodPost, path+"/edit", again, member); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if final := readWebhook(t, db, path); final.url != changedWebhookURL || final.version != 3 {
		t.Errorf("after the second attempt: %s at version %d", final.url, final.version)
	}
}

// The form was drawn from one webhook and arrives at the address of another, or of the same
// one under another name. Its version matches, because every webhook starts at version 1,
// so without the names what was typed for one webhook would be saved over another.
func TestChangingAWebhookThatIsNotTheOneTheFormWasDrawnFrom(t *testing.T) {
	for name, testCase := range notTheWebhookThePageShowed {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addNewestWebhook(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if webhookPath(t, db, testCase.nowTeam, testCase.nowEnvironment) != path {
				t.Fatalf("the %s webhook for %s is not at the address the form was drawn for", testCase.nowTeam, testCase.nowEnvironment)
			}
			before := readWebhook(t, db, path)
			if before.version != 1 {
				t.Fatalf("the webhook at the address is at version %d, so the version would stop the change whoever it was for", before.version)
			}
			form := changeRequest(t, db)
			form.Del("team_name")
			form.Del("environment_name")
			maps.Copy(form, testCase.named)

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was saved":    "Someone else changed this webhook while you had this page open, so your changes were not saved.",
				"the webhook that is there": `<span class="govuk-caption-l">` + testCase.nowTeam + ` webhook for ` + testCase.nowEnvironment + `</span>`,
				"its destination":           `name="url" type="url" value="` + before.url + `"`,
				"a form that names it":      `<input type="hidden" name="team_name" value="` + testCase.nowTeam + `">`,
				"and its environment":       `<input type="hidden" name="environment_name" value="` + testCase.nowEnvironment + `">`,
				"its version":               `<input type="hidden" name="version" value="1">`,
				"a title that says so":      "<title>Error: Change the " + testCase.nowTeam + " webhook for " + testCase.nowEnvironment,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Contains(body, changedWebhookURL) {
				t.Error("the form kept what was typed for another webhook")
			}

			// What was typed is not looked at, so a mistake in it is not what the page reports.
			form.Set("url", "http://example.com/hook")
			if mistyped := send(t, routes, http.MethodPost, path+"/edit", form, admin); mistyped.Code != http.StatusConflict {
				t.Errorf("with a URL that would be refused: status = %d, want 409", mistyped.Code)
			}
			if !sameWebhook(before, readWebhook(t, db, path)) {
				t.Error("the webhook at that address was changed")
			}
			if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "webhook changed")) != 0 {
				t.Error("a change was recorded")
			}

			// Having seen which webhook it is, the user can change that one.
			again := send(t, routes, http.MethodPost, path+"/edit", changeRequestFor(t, db, testCase.nowTeam, testCase.nowEnvironment), admin)
			if again.Code != http.StatusSeeOther || readWebhook(t, db, path).url != changedWebhookURL {
				t.Errorf("the second attempt: status = %d, want 303 with the webhook changed", again.Code)
			}
		})
	}
}

func TestChangingAWebhookWithoutAUsableVersion(t *testing.T) {
	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			path := webhookPath(t, db, memberTeam, "dev01")
			before := readWebhook(t, db, path)
			form := changeRequest(t, db)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/edit", form, member)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if !sameWebhook(before, readWebhook(t, db, path)) {
				t.Error("the webhook was changed")
			}
		})
	}
}

func TestAMemberCannotChangeAProductionWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "prod")
	before := readWebhook(t, db, path)

	page := send(t, routes, http.MethodGet, path+"/edit", nil, member)
	change := send(t, routes, http.MethodPost, path+"/edit", changeRequestFor(t, db, memberTeam, "prod"), member)

	for what, response := range map[string]*httptest.ResponseRecorder{"the page": page, "the change": change} {
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", what, response.Code)
		}
	}
	if strings.Contains(page.Body.String(), "<form") {
		t.Error("the refusal shows the form")
	}
	if !sameWebhook(before, readWebhook(t, db, path)) || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the production webhook was changed")
	}
	if denials := logLines(t, logs, "access denied"); len(denials) != 2 || denials[0]["path"] != path+"/edit" {
		t.Errorf("denials logged = %v, want two for the edit address", denials)
	}
}

func TestChangingAWebhookAMemberMayNotSeeIsNotFound(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	theirs := webhookPath(t, db, otherTeam, "dev01")
	before := readWebhook(t, db, theirs)
	missing := send(t, routes, http.MethodGet, "/webhooks/999999/edit", nil, member)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("a webhook that does not exist: status = %d, want 404", missing.Code)
	}

	for _, target := range []string{theirs + "/edit", "/webhooks/0/edit", "/webhooks/abc/edit"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			var form url.Values
			if method == http.MethodPost {
				form = changeRequestFor(t, db, otherTeam, "dev01")
			}

			response := send(t, routes, method, target, form, member)

			if response.Code != http.StatusNotFound || response.Body.String() != missing.Body.String() {
				t.Errorf("%s %s: status = %d, want the same 404 page as a webhook that does not exist", method, target, response.Code)
			}
		}
	}
	if !sameWebhook(before, readWebhook(t, db, theirs)) {
		t.Error("another team's webhook was changed")
	}
	if len(logLines(t, logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal, which shows it exists")
	}
}

func TestChangingAWebhookIgnoresATeamOrEnvironmentInTheForm(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	form := changeRequest(t, db)
	form.Set("team", teamValue(t, db, otherTeam))
	form.Set("team_id", teamValue(t, db, otherTeam))
	form.Set("environment", environmentValue(t, db, "int"))
	form.Set("environment_id", environmentValue(t, db, "int"))

	response := send(t, routes, http.MethodPost, path+"/edit", form, member)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if after := readWebhook(t, db, path); after.team != memberTeam || after.environment != "dev01" || after.url != changedWebhookURL {
		t.Errorf("stored %s %s %s, want the same team and environment with the new URL", after.team, after.environment, after.url)
	}
}

func TestThePolicyStillStopsChangesWhenTheQueriesDoNotFilter(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	app.queries = queriesWithoutTeamFilter{app.queries}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	theirs := webhookPath(t, db, otherTeam, "dev01")
	before := readWebhook(t, db, theirs)

	change := send(t, routes, http.MethodPost, theirs+"/edit", changeRequestFor(t, db, otherTeam, "dev01"), member)
	remove := send(t, routes, http.MethodPost, theirs+"/delete", webhookNamed(otherTeam, "dev01"), member)

	if change.Code != http.StatusNotFound || remove.Code != http.StatusNotFound {
		t.Errorf("change status = %d and delete status = %d, want 404 for both", change.Code, remove.Code)
	}
	if !sameWebhook(before, readWebhook(t, db, theirs)) {
		t.Error("another team's webhook was changed")
	}
}

// The statement itself refuses a webhook that is not the one the checks were made on.
func TestUpdateQueryOnlyChangesTheWebhookThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	path := webhookPath(t, db, memberTeam, "dev01")
	row, err := queries.GetWebhook(t.Context(), webhookIDFromPath(t, path))
	if err != nil {
		t.Fatalf("read the webhook: %v", err)
	}
	right := store.UpdateWebhookParams{URL: changedWebhookURL, Active: 0, ID: row.ID, TeamID: row.TeamID, EnvironmentID: row.EnvironmentID, Version: row.Version}

	wrong := map[string]func(arg *store.UpdateWebhookParams){
		"another team":        func(arg *store.UpdateWebhookParams) { arg.TeamID = teamID(t, db, otherTeam) },
		"another environment": func(arg *store.UpdateWebhookParams) { arg.EnvironmentID++ },
		"an earlier version":  func(arg *store.UpdateWebhookParams) { arg.Version-- },
		"a later version":     func(arg *store.UpdateWebhookParams) { arg.Version++ },
	}
	before := readWebhook(t, db, path)
	for name, change := range wrong {
		arg := right
		change(&arg)
		if changed, err := queries.UpdateWebhook(t.Context(), arg); err != nil || changed != 0 {
			t.Errorf("%s: changed %d rows (error %v), want none", name, changed, err)
		}
	}
	if !sameWebhook(before, readWebhook(t, db, path)) {
		t.Fatal("a statement that should have matched nothing changed the webhook")
	}

	if changed, err := queries.UpdateWebhook(t.Context(), right); err != nil || changed != 1 {
		t.Fatalf("the webhook itself: changed %d rows (error %v), want 1", changed, err)
	}
	if after := readWebhook(t, db, path); after.url != changedWebhookURL || after.version != before.version+1 {
		t.Errorf("after the change: %s at version %d", after.url, after.version)
	}
}

func webhookIDFromPath(t *testing.T, path string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(strings.TrimPrefix(path, "/webhooks/"), 10, 64)
	if err != nil {
		t.Fatalf("%s does not end in a webhook's ID: %v", path, err)
	}
	return id
}

// The webhook, its events and the audit entry change together or not at all.
func TestChangingAWebhookIsAllOrNothing(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	form := changeRequest(t, db)
	if _, err := db.ExecContext(t.Context(), "DROP TABLE audit_log"); err != nil {
		t.Fatalf("break the audit log: %v", err)
	}

	response := send(t, routes, http.MethodPost, path+"/edit", form, member)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if !sameWebhook(before, readWebhook(t, db, path)) {
		t.Error("part of the change was kept although the rest could not be stored")
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}

func TestEditPageReportsADatabaseFailure(t *testing.T) {
	testCases := map[string]struct {
		method        string
		breakDatabase string
	}{
		"the page, without event types":            {method: http.MethodGet, breakDatabase: "DROP TABLE webhook_events; DROP TABLE event_types"},
		"the page, without the webhook's events":   {method: http.MethodGet, breakDatabase: "DROP TABLE webhook_events"},
		"the change, without event types":          {method: http.MethodPost, breakDatabase: "DROP TABLE webhook_events; DROP TABLE event_types"},
		"the change, without the webhook's events": {method: http.MethodPost, breakDatabase: "DROP TABLE webhook_events"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			path := webhookPath(t, db, memberTeam, "dev01")
			var form url.Values
			if testCase.method == http.MethodPost {
				form = changeRequest(t, db)
			}
			if _, err := db.ExecContext(t.Context(), testCase.breakDatabase); err != nil {
				t.Fatalf("break the database: %v", err)
			}

			response := send(t, routes, testCase.method, path+"/edit", form, member)

			if response.Code != http.StatusInternalServerError || len(logLines(t, logs, "request failed")) != 1 {
				t.Errorf("status = %d, want 500 with the failure logged once", response.Code)
			}
		})
	}
}

// vanishingWebhook finds a member's webhook a set number of times, then says it has gone.
type vanishingWebhook struct {
	store.Querier
	remaining *int
}

func (queries vanishingWebhook) GetWebhookForTeam(ctx context.Context, arg store.GetWebhookForTeamParams) (store.GetWebhookForTeamRow, error) {
	if *queries.remaining == 0 {
		return store.GetWebhookForTeamRow{}, sql.ErrNoRows
	}
	*queries.remaining--
	return queries.Querier.GetWebhookForTeam(ctx, arg)
}

// The form is out of date and, by the time it is redrawn, the webhook has been deleted.
func TestChangingAWebhookThatWasChangedAndThenDeleted(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	found := 1
	app.queries = vanishingWebhook{Querier: app.queries, remaining: &found}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	form := changeRequest(t, db)
	form.Set("version", "7")

	response := send(t, routes, http.MethodPost, path+"/edit", form, member)

	if response.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", response.Code)
	}
}

func TestChangingAWebhookFromAnotherSiteIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)

	response := postFromAnotherSite(t, routes, path+"/edit", changeRequest(t, db), member)

	if response.Code != http.StatusForbidden || !sameWebhook(before, readWebhook(t, db, path)) {
		t.Errorf("status = %d, want 403 with the webhook unchanged", response.Code)
	}
}

func TestAnOversizedChangeIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	form := changeRequest(t, db)
	form.Set("url", "https://example.com/"+strings.Repeat("a", maxWebhookFormBytes))

	response := send(t, routes, http.MethodPost, path+"/edit", form, member)

	if response.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.Code)
	}
}
