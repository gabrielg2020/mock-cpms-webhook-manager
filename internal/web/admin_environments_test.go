package web

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

// environmentRows is everything the environments table holds, in the order it was added,
// for seeing whether a request changed anything.
func environmentRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var rows sql.NullString
	err := db.QueryRowContext(t.Context(), `
		SELECT group_concat(name || ' ' || is_production || ' ' || sort_order || ' v' || version, ', ')
		FROM (SELECT name, is_production, sort_order, version FROM environments ORDER BY id)`).Scan(&rows)
	if err != nil {
		t.Fatalf("read the environments: %v", err)
	}
	return rows.String
}

const seededEnvironments = "dev01 0 1 v1, int 0 2 v1, preprod 0 3 v1, prod 1 4 v1"

func environmentPath(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	return environmentsPath + "/" + environmentValue(t, db, name)
}

// environmentRequest is a form that adds an environment the seed does not have.
func environmentRequest() url.Values {
	return url.Values{"name": {"dev02"}, "production": {"0"}, "position": {"5"}}
}

// environmentChange is a form that changes everything about the int environment.
func environmentChange(version int) url.Values {
	return environmentChangeFrom("int", version)
}

// environmentChangeFrom is the same form, drawn from another environment.
func environmentChangeFrom(nameWas string, version int) url.Values {
	return url.Values{"version": {strconv.Itoa(version)}, "name_was": {nameWas}, "name": {"uat"}, "production": {"1"}, "position": {"9"}}
}

// environmentDeletion is what the confirmation page for an environment sends back.
func environmentDeletion(name string) url.Values {
	return url.Values{"name": {name}}
}

// newestEnvironment has no webhooks, so it can be deleted, and no environment is newer, so
// when it is deleted its ID goes to the next one added.
const newestEnvironment = "dev02"

func addNewestEnvironment(t *testing.T, db *sql.DB) string {
	t.Helper()
	execute(t, db, "INSERT INTO environments (name, is_production, sort_order) VALUES ('dev02', 0, 5)")
	return environmentPath(t, db, newestEnvironment)
}

// auditRecorded is the newest audit entry.
type auditRecorded struct {
	action    string
	entity    string
	entityID  int64
	detail    string
	requestID string
	address   string
	who       string
}

func newestAuditEntry(t *testing.T, db *sql.DB) auditRecorded {
	t.Helper()
	var entry auditRecorded
	row := db.QueryRowContext(t.Context(), `
		SELECT action, entity, entity_id, detail, request_id, ip_address, (SELECT email FROM users WHERE users.id = audit_log.user_id)
		FROM audit_log ORDER BY id DESC LIMIT 1`)
	if err := row.Scan(&entry.action, &entry.entity, &entry.entityID, &entry.detail, &entry.requestID, &entry.address, &entry.who); err != nil {
		t.Fatalf("read the newest audit entry: %v", err)
	}
	return entry
}

func environmentID(t *testing.T, db *sql.DB, name string) int64 {
	t.Helper()
	environment, err := store.New(db).GetEnvironmentByName(t.Context(), name)
	if err != nil {
		t.Fatalf("find environment %s: %v", name, err)
	}
	return environment.ID
}

func execute(t *testing.T, db *sql.DB, statement string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func TestEnvironmentListShowsEveryEnvironmentAndItsUse(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodGet, environmentsPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	last := -1
	for _, row := range []struct {
		name     string
		position string
		webhooks string
		delete   bool
	}{
		{name: "dev01", position: "1", webhooks: "2"},
		{name: "int", position: "2", webhooks: "0", delete: true},
		{name: "preprod", position: "3", webhooks: "1"},
		{name: "prod", position: "4", webhooks: "2"},
	} {
		path := environmentPath(t, db, row.name)
		cells := `<th scope="row" class="govuk-table__header">` + row.name + `</th>`
		found := strings.Index(body, cells)
		if found < last {
			t.Errorf("%s is missing or out of order", row.name)
		}
		last = found
		rest := body[max(found, 0):]
		rest = rest[:strings.Index(rest, "</tr>")]
		production := `<td class="govuk-table__cell">No</td>`
		if row.name == "prod" {
			production = ">Production</strong>"
		}
		for what, want := range map[string]string{
			"its position":             `<td class="govuk-table__cell govuk-table__cell--numeric">` + row.position + `</td>`,
			"its webhooks":             `<td class="govuk-table__cell govuk-table__cell--numeric">` + row.webhooks + `</td>`,
			"a link to change":         `href="` + path + `/edit">Change<span class="govuk-visually-hidden"> the ` + row.name + ` environment</span></a>`,
			"whether it is production": production,
		} {
			if !strings.Contains(rest, want) {
				t.Errorf("%s: the row does not show %s", row.name, what)
			}
		}
		if got := strings.Contains(rest, `href="`+path+`/delete"`); got != row.delete {
			t.Errorf("%s: link to delete shown = %t, want %t", row.name, got, row.delete)
		}
	}
	for what, want := range map[string]string{
		"a button to add one": `<a href="/admin/environments/new" role="button"`,
		"the way back":        `<a href="/admin" class="govuk-back-link">`,
		"a box that scrolls":  `<div class="app-table-scroll" role="region" aria-label="Environments" tabindex="0">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, `<th scope="row"`) != 4 || strings.Count(body, ">Production</strong>") != 1 {
		t.Error("the page does not list four environments with one of them production")
	}
	if strings.Contains(body, "govuk-notification-banner") {
		t.Error("the page shows a message when nothing was done")
	}
}

func TestEnvironmentListWithNothingToShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "DELETE FROM webhooks; DELETE FROM environments")

	body := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String()

	if !strings.Contains(body, "There are no environments") || strings.Contains(body, "govuk-table") {
		t.Error("the page does not say there are none, or shows an empty table")
	}
}

// Two environments may be given the same position. Every list then puts them in name order,
// so that they do not swap places from one page to the next.
func TestEnvironmentsWithTheSamePositionAreListedByName(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, `
		INSERT INTO environments (name, is_production, sort_order) VALUES ('zeta', 0, 2), ('alpha', 0, 2);
		INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4)
		SELECT (SELECT id FROM teams WHERE name = 'MOT'), id, 'https://' || name || '.example.com/hook', x'00', '0000'
		FROM environments WHERE name IN ('zeta', 'alpha', 'int')`)

	inOrder := func(page string, marks ...string) bool {
		last := -1
		for _, mark := range marks {
			found := strings.Index(page, mark)
			if found <= last {
				return false
			}
			last = found
		}
		return true
	}

	list := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String()
	if !inOrder(list, ">dev01</th>", ">alpha</th>", ">int</th>", ">zeta</th>", ">preprod</th>") {
		t.Error("the environment list is not in position order, then name order")
	}
	adding := send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String()
	if !inOrder(adding, ">dev01</label>", ">alpha</label>", ">int</label>", ">zeta</label>", ">preprod</label>") {
		t.Error("the add page does not offer the environments in position order, then name order")
	}
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	for who, cookie := range map[string]*http.Cookie{"an admin": admin, "a member": member} {
		webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, cookie).Body.String()
		if !inOrder(webhooks, memberTeamURLs[0], "https://alpha.example.com/hook", "https://int.example.com/hook", "https://zeta.example.com/hook", memberTeamURLs[1]) {
			t.Errorf("the webhook list for %s is not in position order, then name order", who)
		}
	}
}

func TestAnAdminAddsAnEnvironment(t *testing.T) {
	testCases := map[string]struct {
		production   string
		wantDetail   string
		wantStored   string
		memberOffers bool
	}{
		"one that is not production": {production: "0", wantDetail: `{"environment":"dev02","production":false}`, wantStored: "dev02 0 5 v1", memberOffers: true},
		"a production one":           {production: "1", wantDetail: `{"environment":"dev02","production":true}`, wantStored: "dev02 1 5 v1"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

			page := send(t, routes, http.MethodGet, environmentsPath+"/new", nil, admin).Body.String()
			for what, want := range map[string]string{
				"where it posts to":    `<form method="post" action="/admin/environments/new"`,
				"a name field":         `id="name" name="name" type="text" value=""`,
				"the end of the list":  `id="position" name="position" type="text" value="5"`,
				"a production choice":  `id="production" name="production" type="radio" value="1">`,
				"the other choice":     `id="production-1" name="production" type="radio" value="0">`,
				"the way back":         `<a href="/admin/environments" class="govuk-back-link">`,
				"what production does": "Only an administrator can add, change or delete it",
			} {
				if !strings.Contains(page, want) {
					t.Errorf("the form does not show %s", what)
				}
			}
			if strings.Contains(page, "govuk-error-summary") || strings.Contains(page, `name="version"`) {
				t.Error("the form shows errors before anything was sent, or carries a version")
			}

			form := environmentRequest()
			form.Set("name", "  dev02 ")
			form.Set("production", testCase.production)
			response := send(t, routes, http.MethodPost, environmentsPath+"/new", form, admin)

			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != environmentsPath {
				t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), environmentsPath)
			}
			if got := environmentRows(t, db); got != seededEnvironments+", "+testCase.wantStored {
				t.Errorf("stored %q", got)
			}
			entry := newestAuditEntry(t, db)
			want := auditRecorded{
				action: "environment.created", entity: "environment", detail: testCase.wantDetail, who: seed.AdminEmail, address: "192.0.2.1",
				requestID: response.Header().Get("X-Request-Id"), entityID: environmentID(t, db, "dev02"),
			}
			if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
				t.Errorf("audit entry = %+v, want only %+v", entry, want)
			}
			if created := logLines(t, logs, "environment created"); len(created) != 1 || created[0]["user_id"] == nil || created[0]["environment_id"] == nil {
				t.Errorf("logged %v, want one line naming the user and the environment", created)
			}

			first := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String()
			if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Environment dev02 added") || !strings.Contains(first, ">dev02</th>") {
				t.Error("the list does not say the environment was added and show it")
			}
			if second := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String(); strings.Contains(second, "Environment dev02 added") {
				t.Error("the message is shown a second time")
			}

			offered := send(t, routes, http.MethodGet, "/webhooks/new", nil, member).Body.String()
			if got := strings.Contains(offered, ">dev02</label>"); got != testCase.memberOffers {
				t.Errorf("a member is offered the new environment = %t, want %t", got, testCase.memberOffers)
			}
		})
	}
}

func TestAddingAnEnvironmentAcceptsTheShortestAndLongestNames(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	const longest = "a-name-of-20-letters"
	if len(longest) != maxEnvironmentNameLength {
		t.Fatalf("the longest name in this test has %d characters, want %d", len(longest), maxEnvironmentNameLength)
	}

	for _, name := range []string{"qa", longest, "dev-02", "r2d2"} {
		form := environmentRequest()
		form.Set("name", name)
		form.Set("position", " 999 ")

		if response := send(t, routes, http.MethodPost, environmentsPath+"/new", form, admin); response.Code != http.StatusSeeOther {
			t.Errorf("%q: status = %d, want 303", name, response.Code)
		}
		if count(t, db, "SELECT COUNT(*) FROM environments WHERE name = ? AND sort_order = 999", name) != 1 {
			t.Errorf("%q was not stored at position 999", name)
		}
	}
}

func TestAddingAnEnvironmentReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	const (
		badCharacters = "Name must only include lowercase letters, numbers and hyphens"
		badLength     = "Name must be between 2 and 20 characters"
		notANumber    = "Position must be a whole number, like 3"
		outOfRange    = "Position must be between 1 and 999"
		noProduction  = "Select whether this is a production environment"
		// One character more than is allowed.
		tooLong = "a-name-of-21-letters-"
		// As many characters as are allowed, the last of which takes two bytes.
		longestWithALetterThatIsNotAToZ = "a-name-of-20-letter\u00f8"
	)
	if len(tooLong) != maxEnvironmentNameLength+1 {
		t.Fatalf("the name that is too long has %d characters, want %d", len(tooLong), maxEnvironmentNameLength+1)
	}
	if utf8.RuneCountInString(longestWithALetterThatIsNotAToZ) != maxEnvironmentNameLength || len(longestWithALetterThatIsNotAToZ) != maxEnvironmentNameLength+1 {
		t.Fatalf("%q should have %d characters and one byte more", longestWithALetterThatIsNotAToZ, maxEnvironmentNameLength)
	}
	testCases := map[string]struct {
		field string
		value []string
		want  string
	}{
		"no name":                     {field: "name", value: nil, want: "Enter a name"},
		"a name of spaces":            {field: "name", value: []string{"   "}, want: "Enter a name"},
		"a name of one character":     {field: "name", value: []string{"a"}, want: badLength},
		"a name of 21 characters":     {field: "name", value: []string{tooLong}, want: badLength},
		"a capital letter":            {field: "name", value: []string{"Prod"}, want: badCharacters},
		"a space inside":              {field: "name", value: []string{"dev 02"}, want: badCharacters},
		"an underscore":               {field: "name", value: []string{"dev_02"}, want: badCharacters},
		"a letter that is not a to z": {field: "name", value: []string{"pr\u00f8d"}, want: badCharacters},
		// A letter that is not a to z takes two bytes, so each of these names is within the
		// limits by one count and outside them by the other. What is wrong with all three is
		// the letter, whichever way they are counted.
		"one letter that is not a to z":         {field: "name", value: []string{"\u00f8"}, want: badCharacters},
		"11 letters that are not a to z":        {field: "name", value: []string{strings.Repeat("\u00f8", 11)}, want: badCharacters},
		"20 characters, one of them not a to z": {field: "name", value: []string{longestWithALetterThatIsNotAToZ}, want: badCharacters},
		// The characters are checked before the length, so a name with both faults is told
		// about its characters.
		"a name too long with a capital letter": {field: "name", value: []string{"A-name-of-21-letters-"}, want: badCharacters},
		"one capital letter":                    {field: "name", value: []string{"A"}, want: badCharacters},
		"a look-alike from another script":      {field: "name", value: []string{"pr\u043ed"}, want: badCharacters},
		"markup":                                {field: "name", value: []string{"<b>dev</b>"}, want: badCharacters},
		"a name that starts with a number":      {field: "name", value: []string{"2dev"}, want: "Name must start with a letter"},
		"a name that starts with a hyphen":      {field: "name", value: []string{"-dev"}, want: "Name must start with a letter"},
		"no answer about production":            {field: "production", value: nil, want: noProduction},
		"an answer that is not on the form":     {field: "production", value: []string{"2"}, want: noProduction},
		"yes written out":                       {field: "production", value: []string{"yes"}, want: noProduction},
		"no position":                           {field: "position", value: nil, want: "Enter a position"},
		"a position in words":                   {field: "position", value: []string{"last"}, want: notANumber},
		"a position with a fraction":            {field: "position", value: []string{"1.5"}, want: notANumber},
		"a position too large to hold":          {field: "position", value: []string{"99999999999999999999"}, want: notANumber},
		"position zero":                         {field: "position", value: []string{"0"}, want: outOfRange},
		"a position below zero":                 {field: "position", value: []string{"-1"}, want: outOfRange},
		"position 1000":                         {field: "position", value: []string{"1000"}, want: outOfRange},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := environmentRequest()
			form[testCase.field] = testCase.value

			response := send(t, routes, http.MethodPost, environmentsPath+"/new", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, `<p id="`+testCase.field+`-error" class="govuk-error-message">`) || strings.Count(body, "govuk-error-message") != 1 {
				t.Error("the message is not beside its field, or another field has one")
			}
			if !strings.Contains(body, "<title>Error: Add an environment") {
				t.Error("the page title does not start with Error")
			}
			if testCase.field != "name" && !strings.Contains(body, `name="name" type="text" value="dev02"`) {
				t.Error("the form lost the name that was typed")
			}
			if strings.Contains(body, "<b>dev</b>") {
				t.Error("the form shows what was typed without escaping it")
			}
			if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestAddingAnEnvironmentListsProblemsInPageOrder(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodPost, environmentsPath+"/new", url.Values{}, admin).Body.String()

	name := strings.Index(body, `<li><a href="#name">`)
	production := strings.Index(body, `<li><a href="#production">`)
	position := strings.Index(body, `<li><a href="#position">`)
	if name < 0 || name > production || production > position {
		t.Error("the summary does not list the name, then production, then the position")
	}
	if strings.Contains(body, " checked") {
		t.Error("the form chose an answer about production that nobody gave")
	}
}

func TestAddingAnEnvironmentThatAlreadyExists(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	form := environmentRequest()
	form.Set("name", "prod")
	form.Set("production", "1")

	response := send(t, routes, http.MethodPost, environmentsPath+"/new", form, admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, `<li><a href="#name">An environment called prod already exists</a></li>`) {
		t.Error("the page does not say the name is taken")
	}
	if !strings.Contains(body, `name="production" type="radio" value="1" checked`) || !strings.Contains(body, `name="position" type="text" value="5"`) {
		t.Error("the form lost what was chosen")
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

func TestEditPageShowsTheEnvironmentAsItIs(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	testCases := map[string]struct {
		production string
		position   string
		warning    string
	}{
		"prod":    {production: "1", position: "4", warning: "2 webhooks are in this environment. If you change whether it is production, what members can do with them changes straight away."},
		"preprod": {production: "0", position: "3", warning: "1 webhook is in this environment. If you change whether it is production, what members can do with it changes straight away."},
		"int":     {production: "0", position: "2"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			path := environmentPath(t, db, name)

			response := send(t, routes, http.MethodGet, path+"/edit", nil, admin)
			body := response.Body.String()

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			for what, want := range map[string]string{
				"which environment":      `<span class="govuk-caption-l">` + name + ` environment</span>`,
				"where it posts to":      `<form method="post" action="` + path + `/edit"`,
				"the version":            `<input type="hidden" name="version" value="1">`,
				"what it was drawn from": `<input type="hidden" name="name_was" value="` + name + `">`,
				"the name":               `name="name" type="text" value="` + name + `"`,
				"the answer":             `name="production" type="radio" value="` + testCase.production + `" checked`,
				"the position":           `name="position" type="text" value="` + testCase.position + `"`,
				"the heading":            "Change environment</h1>",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Count(body, " checked") != 1 || strings.Contains(body, "govuk-error-summary") {
				t.Error("the page ticks both answers, or shows errors before anything was sent")
			}
			if testCase.warning == "" && strings.Contains(body, "govuk-warning-text") {
				t.Error("the page warns about webhooks when there are none")
			}
			if !strings.Contains(strings.Join(strings.Fields(body), " "), testCase.warning) {
				t.Error("the page does not say how many webhooks the change would affect")
			}
		})
	}
}

func TestAnAdminChangesAnEnvironment(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")

	response := send(t, routes, http.MethodPost, path+"/edit", environmentChange(1), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != environmentsPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), environmentsPath)
	}
	if got := environmentRows(t, db); got != "dev01 0 1 v1, uat 1 9 v2, preprod 0 3 v1, prod 1 4 v1" {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "environment.updated", entity: "environment", who: seed.AdminEmail, address: "192.0.2.1",
		detail:    `{"environment":"uat","production":true,"was":{"environment":"int","production":false}}`,
		requestID: response.Header().Get("X-Request-Id"), entityID: environmentID(t, db, "uat"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if changed := logLines(t, logs, "environment changed"); len(changed) != 1 || changed[0]["user_id"] == nil || changed[0]["environment_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the environment", changed)
	}

	first := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String()
	if !strings.Contains(first, "Environment uat changed") || !strings.Contains(first, ">uat</th>") || strings.Contains(first, ">int</th>") {
		t.Error("the list does not say the environment was changed and show it under its new name")
	}
	if second := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String(); strings.Contains(second, "Environment uat changed") {
		t.Error("the message is shown a second time")
	}
}

// Keeping the name is not a clash with itself.
func TestChangingAnEnvironmentWithoutRenamingIt(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	form := url.Values{"version": {"1"}, "name_was": {"int"}, "name": {"int"}, "production": {"0"}, "position": {"7"}}

	response := send(t, routes, http.MethodPost, environmentPath(t, db, "int")+"/edit", form, admin)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if got := environmentRows(t, db); got != "dev01 0 1 v1, int 0 7 v2, preprod 0 3 v1, prod 1 4 v1" {
		t.Errorf("stored %q", got)
	}
	if entry := newestAuditEntry(t, db); entry.detail != `{"environment":"int","production":false,"was":{"environment":"int","production":false}}` {
		t.Errorf("audit detail = %s", entry.detail)
	}
}

// The flag is what the policy reads, so changing it changes what a member may do on their
// next request, without their signing in again.
func TestMakingAnEnvironmentProductionChangesWhatAMemberMayDoAtOnce(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	inDev := webhookPath(t, db, memberTeam, "dev01")
	inProd := webhookPath(t, db, memberTeam, "prod")
	protected := []string{"/edit", "/signing-secret", "/rotate-secret"}

	statuses := func(path string) []int {
		var got []int
		for _, page := range protected {
			got = append(got, send(t, routes, http.MethodGet, path+page, nil, member).Code)
		}
		return got
	}
	allAre := func(got []int, want int) bool {
		for _, status := range got {
			if status != want {
				return false
			}
		}
		return true
	}

	if before := statuses(inDev); !allAre(before, http.StatusOK) {
		t.Fatalf("before: the member's dev01 pages answered %v, want 200 for each", before)
	}
	if before := statuses(inProd); !allAre(before, http.StatusForbidden) {
		t.Fatalf("before: the member's prod pages answered %v, want 403 for each", before)
	}

	lock := url.Values{"version": {"1"}, "name_was": {"dev01"}, "name": {"dev01"}, "production": {"1"}, "position": {"1"}}
	open := url.Values{"version": {"1"}, "name_was": {"prod"}, "name": {"prod"}, "production": {"0"}, "position": {"4"}}
	for path, form := range map[string]url.Values{environmentPath(t, db, "dev01"): lock, environmentPath(t, db, "prod"): open} {
		if response := send(t, routes, http.MethodPost, path+"/edit", form, admin); response.Code != http.StatusSeeOther {
			t.Fatalf("change %s: status = %d, want 303", path, response.Code)
		}
	}

	if after := statuses(inDev); !allAre(after, http.StatusForbidden) {
		t.Errorf("after dev01 became production: the member's pages answered %v, want 403 for each", after)
	}
	if after := statuses(inProd); !allAre(after, http.StatusOK) {
		t.Errorf("after prod stopped being production: the member's pages answered %v, want 200 for each", after)
	}
	if page := send(t, routes, http.MethodGet, inDev, nil, member); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), ">Production</strong>") {
		t.Error("the member can no longer view the webhook, or it is not marked as production")
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log WHERE action = 'environment.updated'") != 2 {
		t.Error("the two changes were not both recorded")
	}
}

func TestChangingAnEnvironmentReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")

	testCases := map[string]struct {
		field string
		value []string
		want  string
	}{
		"no name":          {field: "name", value: nil, want: "Enter a name"},
		"a capital letter": {field: "name", value: []string{"UAT"}, want: "Name must only include lowercase letters, numbers and hyphens"},
		"no answer":        {field: "production", value: nil, want: "Select whether this is a production environment"},
		"position zero":    {field: "position", value: []string{"0"}, want: "Position must be between 1 and 999"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := environmentChange(1)
			form[testCase.field] = testCase.value

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, "<title>Error: Change the int environment") || !strings.Contains(body, `<span class="govuk-caption-l">int environment</span>`) {
				t.Error("the page does not say which environment, with a title that starts with Error")
			}
			if !strings.Contains(body, `<input type="hidden" name="version" value="1">`) || !strings.Contains(body, `<input type="hidden" name="name_was" value="int">`) {
				t.Error("the form lost the version or the environment it was drawn from")
			}
			if testCase.field != "position" && !strings.Contains(body, `name="position" type="text" value="9"`) {
				t.Error("the form lost what was typed")
			}
			if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestChangingAnEnvironmentToANameThatIsTaken(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	form := environmentChange(1)
	form.Set("name", "prod")

	response := send(t, routes, http.MethodPost, environmentPath(t, db, "int")+"/edit", form, admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, `<li><a href="#name">An environment called prod already exists</a></li>`) || strings.Contains(body, "Someone else changed") {
		t.Error("the page does not say the name is taken, or says someone else changed the environment")
	}
	if !strings.Contains(body, `name="position" type="text" value="9"`) || !strings.Contains(body, `<input type="hidden" name="version" value="1">`) {
		t.Error("the form lost what was typed, or its version")
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

// Two administrators open the same form. The second to save must not undo the first unseen:
// here the first made the environment production, and the second's form still says it is not.
func TestChangingAnEnvironmentSomeoneElseHasChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")
	execute(t, db, "UPDATE environments SET is_production = 1, sort_order = 6, version = version + 1 WHERE name = 'int'")
	const theirs = "dev01 0 1 v1, int 1 6 v2, preprod 0 3 v1, prod 1 4 v1"
	stale := url.Values{"version": {"1"}, "name_was": {"int"}, "name": {"integration"}, "production": {"0"}, "position": {"2"}}

	response := send(t, routes, http.MethodPost, path+"/edit", stale, admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "Someone else changed this environment") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say someone else changed the environment")
	}
	for what, want := range map[string]string{
		"their answer":    `name="production" type="radio" value="1" checked`,
		"their position":  `name="position" type="text" value="6"`,
		"the name as is":  `name="name" type="text" value="int"`,
		"the new version": `<input type="hidden" name="version" value="2">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the form does not show %s", what)
		}
	}
	if strings.Contains(body, "integration") {
		t.Error("the form kept what was typed beside the other person's version")
	}
	if environmentRows(t, db) != theirs || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the other person's change was overwritten, or a change was recorded")
	}

	// Having seen the new version, the administrator can make their change again.
	stale.Set("version", "2")
	if response := send(t, routes, http.MethodPost, path+"/edit", stale, admin); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if got := environmentRows(t, db); got != "dev01 0 1 v1, integration 0 2 v3, preprod 0 3 v1, prod 1 4 v1" {
		t.Errorf("after the second attempt: %q", got)
	}
}

// The form was drawn from one environment and arrives at the address of another. Its
// version matches, because every environment starts at version 1, so without the name it
// was drawn from, what was typed for one environment would be saved over another: here it
// would rename a production environment and open its webhooks to members.
func TestChangingAnEnvironmentThatIsNotTheOneTheFormWasDrawnFrom(t *testing.T) {
	const replaced = "DELETE FROM environments WHERE name = 'dev02'; INSERT INTO environments (name, is_production, sort_order) VALUES ('live', 1, 6)"
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the form was drawn.
		meanwhile     string
		nameWas       []string
		nowCalled     string
		nowProduction string
	}{
		"it was deleted and its ID given to a new environment":      {meanwhile: replaced, nameWas: []string{newestEnvironment}, nowCalled: "live", nowProduction: "1"},
		"the form does not say which environment it was drawn from": {nameWas: nil, nowCalled: newestEnvironment, nowProduction: "0"},
		"the form says so with other capitals":                      {nameWas: []string{"DEV02"}, nowCalled: newestEnvironment, nowProduction: "0"},
		"the form was drawn from an environment at another address": {nameWas: []string{"int"}, nowCalled: newestEnvironment, nowProduction: "0"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addNewestEnvironment(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if environmentPath(t, db, testCase.nowCalled) != path {
				t.Fatalf("the environment now called %s is not at the address the form was drawn for", testCase.nowCalled)
			}
			before := environmentRows(t, db)
			form := url.Values{"version": {"1"}, "name_was": testCase.nameWas, "name": {"dev03"}, "production": {"0"}, "position": {"7"}}

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was saved":        "Someone else changed this environment while you had this page open, so your changes were not saved.",
				"the environment that is there": `<span class="govuk-caption-l">` + testCase.nowCalled + ` environment</span>`,
				"its name":                      `name="name" type="text" value="` + testCase.nowCalled + `"`,
				"whether it is production":      `name="production" type="radio" value="` + testCase.nowProduction + `" checked`,
				"a form that names it":          `<input type="hidden" name="name_was" value="` + testCase.nowCalled + `">`,
				"its version":                   `<input type="hidden" name="version" value="1">`,
				"a title that says so":          "<title>Error: Change the " + testCase.nowCalled + " environment",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Contains(body, "dev03") {
				t.Error("the form kept what was typed for another environment")
			}

			// What was typed is not looked at, so a mistake in it is not what the page reports.
			form.Set("position", "0")
			if mistyped := send(t, routes, http.MethodPost, path+"/edit", form, admin); mistyped.Code != http.StatusConflict {
				t.Errorf("with a position that would be refused: status = %d, want 409", mistyped.Code)
			}
			if environmentRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "environment changed")) != 0 {
				t.Error("the environment at that address was changed, or a change was recorded")
			}

			// Having seen which environment it is, the administrator can change that one.
			form.Set("position", "7")
			form.Set("name_was", testCase.nowCalled)
			if again := send(t, routes, http.MethodPost, path+"/edit", form, admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if got := environmentRows(t, db); got != seededEnvironments+", dev03 0 7 v2" {
				t.Errorf("after the second attempt: %q", got)
			}
		})
	}
}

func TestChangingAnEnvironmentWithoutAUsableVersion(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")

	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			form := environmentChange(1)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if environmentRows(t, db) != seededEnvironments {
				t.Error("the environment was changed")
			}
		})
	}
}

func TestEnvironmentPagesForOneThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	missing := send(t, routes, http.MethodGet, "/no-such-page", nil, admin).Body.String()
	existing := environmentValue(t, db, "int")

	for _, id := range []string{"999999", "0", "-1", "abc", "0" + existing, "+" + existing, existing + ".0", "99999999999999999999"} {
		for _, page := range []string{"/edit", "/delete"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				var form url.Values
				if method == http.MethodPost {
					form = environmentChange(1)
				}

				response := send(t, routes, method, environmentsPath+"/"+id+page, form, admin)

				if response.Code != http.StatusNotFound || response.Body.String() != missing {
					t.Errorf("%s %s%s: status = %d, want the 404 page", method, id, page, response.Code)
				}
			}
		}
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was changed")
	}
}

func TestAnAdminDeletesAnEnvironment(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")
	id := environmentID(t, db, "int")

	page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	for what, want := range map[string]string{
		"the question":         "Are you sure you want to delete the int environment?</h1>",
		"its name":             `<dd class="govuk-summary-list__value">int</dd>`,
		"where it posts to":    `<form method="post" action="` + path + `/delete"`,
		"which environment it": `<input type="hidden" name="name" value="int">`,
		"a warning button":     `class="govuk-button govuk-button--warning"`,
		"a way out":            `<a class="govuk-link" href="/admin/environments">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "<title>Error") {
		t.Error("the page reports a problem before anything was sent")
	}
	if environmentRows(t, db) != seededEnvironments {
		t.Fatal("opening the page deleted something")
	}

	response := send(t, routes, http.MethodPost, path+"/delete", environmentDeletion("int"), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != environmentsPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), environmentsPath)
	}
	if got := environmentRows(t, db); got != "dev01 0 1 v1, preprod 0 3 v1, prod 1 4 v1" {
		t.Errorf("left %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "environment.deleted", entity: "environment", entityID: id, detail: `{"environment":"int","production":false}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if deleted := logLines(t, logs, "environment deleted"); len(deleted) != 1 || deleted[0]["user_id"] == nil || deleted[0]["environment_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the environment", deleted)
	}

	list := send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String()
	if !strings.Contains(list, "Environment int deleted") || strings.Contains(list, ">int</th>") {
		t.Error("the list does not say the environment was deleted, or still shows it")
	}
	if again := send(t, routes, http.MethodPost, path+"/delete", environmentDeletion("int"), admin); again.Code != http.StatusNotFound {
		t.Errorf("deleting it a second time: status = %d, want 404", again.Code)
	}
}

// The confirmation page named an environment. If the environment at that address is no
// longer that one, nothing is deleted and the page asks again about the one that is there now.
func TestDeletingAnEnvironmentThatIsNotTheOneThePageNamed(t *testing.T) {
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the page was opened.
		meanwhile string
		form      url.Values
		nowCalled string
	}{
		"it was renamed": {
			meanwhile: "UPDATE environments SET name = 'uat', version = version + 1 WHERE name = 'dev02'",
			form:      environmentDeletion(newestEnvironment), nowCalled: "uat",
		},
		"it was deleted and its ID given to a new environment": {
			meanwhile: "DELETE FROM environments WHERE name = 'dev02'; INSERT INTO environments (name, is_production, sort_order) VALUES ('uat', 1, 6)",
			form:      environmentDeletion(newestEnvironment), nowCalled: "uat",
		},
		"the form names no environment":                    {form: url.Values{}, nowCalled: newestEnvironment},
		"the form names it with other capitals":            {form: environmentDeletion("DEV02"), nowCalled: newestEnvironment},
		"the form names an environment at another address": {form: environmentDeletion("int"), nowCalled: newestEnvironment},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addNewestEnvironment(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if environmentPath(t, db, testCase.nowCalled) != path {
				t.Fatalf("the environment now called %s is not at the address the page was opened for", testCase.nowCalled)
			}
			before := environmentRows(t, db)

			response := send(t, routes, http.MethodPost, path+"/delete", testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was deleted":      "This environment changed while you had this page open, so nothing was deleted.",
				"the environment that is there": "Are you sure you want to delete the " + testCase.nowCalled + " environment?</h1>",
				"a form that names it":          `<input type="hidden" name="name" value="` + testCase.nowCalled + `">`,
				"a title that says so":          "<title>Error: Delete the " + testCase.nowCalled + " environment",
				"a link to the details":         `<li><a href="#environment">Check that the environment below is the one you want to delete</a></li>`,
				"somewhere it leads":            `<dl class="govuk-summary-list" id="environment" tabindex="-1">`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if environmentRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "environment deleted")) != 0 {
				t.Error("an environment was deleted, or a deletion was recorded")
			}

			// Having seen which environment it is, the administrator can delete that one.
			if again := send(t, routes, http.MethodPost, path+"/delete", environmentDeletion(testCase.nowCalled), admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if environmentRows(t, db) != seededEnvironments {
				t.Error("the second attempt did not delete the environment")
			}
		})
	}
}

func TestAnEnvironmentWithWebhooksCannotBeDeleted(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for name, howMany := range map[string]string{"dev01": "2 webhooks are in this environment", "preprod": "1 webhook is in this environment"} {
		path := environmentPath(t, db, name)

		page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
		attempt := send(t, routes, http.MethodPost, path+"/delete", environmentDeletion(name), admin)

		if page.Code != http.StatusOK || attempt.Code != http.StatusConflict {
			t.Errorf("%s: the page answered %d and the attempt %d, want 200 and 409", name, page.Code, attempt.Code)
		}
		for what, body := range map[string]string{"the page": page.Body.String(), "the attempt": attempt.Body.String()} {
			if !strings.Contains(body, "You cannot delete the "+name+" environment</h1>") || !strings.Contains(body, "<title>You cannot delete the "+name+" environment") || !strings.Contains(body, howMany) {
				t.Errorf("%s, %s: does not say the environment cannot be deleted and why", name, what)
			}
			if strings.Contains(body, "<form") || strings.Contains(body, "govuk-button--warning") || strings.Contains(body, "govuk-error-summary") {
				t.Errorf("%s, %s: offers a button to delete it, or reports a problem with a form", name, what)
			}
		}
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("an environment was deleted, or a deletion was recorded")
	}
	if len(logLines(t, logs, "environment deleted")) != 0 {
		t.Error("a deletion was logged")
	}
}

// The statements refuse on their own, whatever the page checked first, and the database
// refuses a delete that has no such condition at all.
func TestEnvironmentStatementsOnlyActOnTheRowThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	unused, err := queries.GetEnvironmentByName(t.Context(), "int")
	if err != nil {
		t.Fatalf("read int: %v", err)
	}
	used, err := queries.GetEnvironmentByName(t.Context(), "dev01")
	if err != nil {
		t.Fatalf("read dev01: %v", err)
	}

	updates := map[string]store.UpdateEnvironmentParams{
		"an earlier version": {Name: "uat", SortOrder: 9, ID: unused.ID, Version: unused.Version - 1},
		"a later version":    {Name: "uat", SortOrder: 9, ID: unused.ID, Version: unused.Version + 1},
		"another ID":         {Name: "uat", SortOrder: 9, ID: 999999, Version: unused.Version},
	}
	for name, arg := range updates {
		if changed, err := queries.UpdateEnvironment(t.Context(), arg); err != nil || changed != 0 {
			t.Errorf("update with %s: changed %d rows (error %v), want none", name, changed, err)
		}
	}
	deletes := map[string]store.DeleteEnvironmentParams{
		"another name":          {ID: unused.ID, Name: "prod", Version: unused.Version},
		"another version":       {ID: unused.ID, Name: unused.Name, Version: unused.Version + 1},
		"one that has webhooks": {ID: used.ID, Name: used.Name, Version: used.Version},
	}
	for name, arg := range deletes {
		if deleted, err := queries.DeleteEnvironment(t.Context(), arg); err != nil || deleted != 0 {
			t.Errorf("delete with %s: deleted %d rows (error %v), want none", name, deleted, err)
		}
	}
	if _, err := db.ExecContext(t.Context(), "DELETE FROM environments WHERE id = ?", used.ID); err == nil {
		t.Error("the database let an environment with webhooks be deleted")
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE environments SET name = 'prod' WHERE id = ?", unused.ID); err == nil {
		t.Error("the database let two environments have the same name")
	}
	if environmentRows(t, db) != seededEnvironments {
		t.Fatal("a statement that should have matched nothing changed an environment")
	}

	if deleted, err := queries.DeleteEnvironment(t.Context(), store.DeleteEnvironmentParams{ID: unused.ID, Name: unused.Name, Version: unused.Version}); err != nil || deleted != 1 {
		t.Errorf("the unused environment itself: deleted %d rows (error %v), want 1", deleted, err)
	}
}

func TestAMemberCannotManageEnvironments(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := environmentPath(t, db, "int")

	attempts := []struct {
		method string
		target string
		form   url.Values
	}{
		{http.MethodGet, environmentsPath, nil},
		{http.MethodGet, environmentsPath + "/new", nil},
		{http.MethodPost, environmentsPath + "/new", environmentRequest()},
		{http.MethodGet, path + "/edit", nil},
		{http.MethodPost, path + "/edit", environmentChange(1)},
		{http.MethodGet, path + "/delete", nil},
		{http.MethodPost, path + "/delete", environmentDeletion("int")},
	}
	for _, attempt := range attempts {
		response := send(t, routes, attempt.method, attempt.target, attempt.form, member)
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s %s: status = %d, want the 403 page", attempt.method, attempt.target, response.Code)
		}
		if strings.Contains(body, "preprod") || strings.Contains(body, "<form") {
			t.Errorf("%s %s: the refusal shows part of the page", attempt.method, attempt.target)
		}
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a member changed an environment")
	}
	if len(logLines(t, logs, "access denied")) != len(attempts) {
		t.Error("the refusals were not each logged")
	}
}

// The row and its audit entry are written together or not at all.
func TestEnvironmentChangesAreAllOrNothing(t *testing.T) {
	testCases := map[string]struct {
		page string
		form url.Values
	}{
		"adding":   {page: "/new", form: environmentRequest()},
		"changing": {page: "/%s/edit", form: environmentChange(1)},
		"deleting": {page: "/%s/delete", form: environmentDeletion("int")},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			target := environmentsPath + strings.Replace(testCase.page, "%s", environmentValue(t, db, "int"), 1)
			execute(t, db, "DROP TABLE audit_log")

			response := send(t, routes, http.MethodPost, target, testCase.form, admin)

			if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if environmentRows(t, db) != seededEnvironments {
				t.Error("the change was kept although it could not be recorded")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

// renamedAfterReading finds an environment, then takes the table away before anything
// more can be asked of it.
type renamedAfterReading struct {
	store.Querier
	db *sql.DB
}

func (queries renamedAfterReading) GetEnvironmentUse(ctx context.Context, id int64) (store.GetEnvironmentUseRow, error) {
	row, err := queries.Querier.GetEnvironmentUse(ctx, id)
	if _, renameErr := queries.db.ExecContext(ctx, "ALTER TABLE environments RENAME TO environments_moved"); renameErr != nil {
		return store.GetEnvironmentUseRow{}, renameErr
	}
	return row, err
}

func TestEnvironmentPagesReportADatabaseFailure(t *testing.T) {
	const (
		noTable  = "ALTER TABLE environments RENAME TO environments_moved"
		noInsert = "CREATE TRIGGER refuse BEFORE INSERT ON environments BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noUpdate = "CREATE TRIGGER refuse BEFORE UPDATE ON environments BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noDelete = "CREATE TRIGGER refuse BEFORE DELETE ON environments BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
	)
	testCases := map[string]struct {
		method string
		page   string
		form   url.Values
		// breakDatabase is run before the request. With none, the table goes after the
		// environment has been read, so the failure is in what follows.
		breakDatabase string
	}{
		"the list":             {method: http.MethodGet, page: "", breakDatabase: noTable},
		"the add page":         {method: http.MethodGet, page: "/new", breakDatabase: noTable},
		"the change page":      {method: http.MethodGet, page: "/%s/edit", breakDatabase: noTable},
		"the delete page":      {method: http.MethodGet, page: "/%s/delete", breakDatabase: noTable},
		"adding":               {method: http.MethodPost, page: "/new", form: environmentRequest(), breakDatabase: noInsert},
		"changing":             {method: http.MethodPost, page: "/%s/edit", form: environmentChange(1), breakDatabase: noUpdate},
		"deleting":             {method: http.MethodPost, page: "/%s/delete", form: environmentDeletion("int"), breakDatabase: noDelete},
		"looking for the name": {method: http.MethodPost, page: "/%s/edit", form: environmentChange(1)},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			target := environmentsPath + strings.Replace(testCase.page, "%s", environmentValue(t, db, "int"), 1)
			if testCase.breakDatabase == "" {
				app.queries = renamedAfterReading{Querier: app.queries, db: db}
			} else {
				execute(t, db, testCase.breakDatabase)
			}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

			response := send(t, routes, testCase.method, target, testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", response.Code)
			}
			if strings.Contains(body, "no such table") || strings.Contains(body, "refused by the test") {
				t.Error("the page shows the database's error")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

// goneBeforeItIsDrawnAgain finds an environment once, then says it has gone.
type goneBeforeItIsDrawnAgain struct {
	store.Querier
	remaining *int
}

func (queries goneBeforeItIsDrawnAgain) GetEnvironmentUse(ctx context.Context, id int64) (store.GetEnvironmentUseRow, error) {
	if *queries.remaining == 0 {
		return store.GetEnvironmentUseRow{}, sql.ErrNoRows
	}
	*queries.remaining--
	return queries.Querier.GetEnvironmentUse(ctx, id)
}

// The request is refused and, by the time the page is drawn again, the environment has been deleted.
func TestAnEnvironmentThatWasChangedAndThenDeleted(t *testing.T) {
	testCases := map[string]struct {
		environment string
		page        string
		form        url.Values
	}{
		"changing from a form that is out of date":      {environment: "int", page: "/edit", form: environmentChange(7)},
		"changing from a form drawn from another":       {environment: "int", page: "/edit", form: environmentChangeFrom("preprod", 1)},
		"deleting an environment the form did not name": {environment: "int", page: "/delete", form: environmentDeletion("preprod")},
		// dev01 has webhooks, so the statement refuses and the page is drawn again.
		"deleting an environment that is in use": {environment: "dev01", page: "/delete", form: environmentDeletion("dev01")},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			found := 1
			app.queries = goneBeforeItIsDrawnAgain{Querier: app.queries, remaining: &found}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

			response := send(t, routes, http.MethodPost, environmentPath(t, db, testCase.environment)+testCase.page, testCase.form, admin)

			if response.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", response.Code)
			}
		})
	}
}

// changedAfterReading finds an environment, then changes it as another administrator
// would, in the moment before the request goes on to write.
type changedAfterReading struct {
	store.Querier
	db      *sql.DB
	changes *int
}

func (queries changedAfterReading) GetEnvironmentUse(ctx context.Context, id int64) (store.GetEnvironmentUseRow, error) {
	row, err := queries.Querier.GetEnvironmentUse(ctx, id)
	if *queries.changes > 0 {
		*queries.changes--
		if _, changeErr := queries.db.ExecContext(ctx, "UPDATE environments SET is_production = 1, version = version + 1 WHERE id = ?", id); changeErr != nil {
			return store.GetEnvironmentUseRow{}, changeErr
		}
	}
	return row, err
}

// Someone changes the environment between its being read and its being written. Whether
// the form carries the version that was read or the one the environment has by then, the
// change is not made, and so the audit log never says an environment was what it was not.
// A delete is not made either, and the page says why.
func TestAnEnvironmentChangedBetweenTheCheckAndTheWrite(t *testing.T) {
	change := func(version string) url.Values {
		return url.Values{"version": {version}, "name_was": {"int"}, "name": {"integration"}, "production": {"0"}, "position": {"2"}}
	}
	theirVersion := []string{"Someone else changed this environment", `<input type="hidden" name="version" value="2">`, `name="production" type="radio" value="1" checked`}
	testCases := map[string]struct {
		page string
		form url.Values
		want []string
	}{
		"changing from a form at the version that was read":   {page: "/edit", form: change("1"), want: theirVersion},
		"changing from a form at the version it then reached": {page: "/edit", form: change("2"), want: theirVersion},
		"deleting": {
			page: "/delete", form: environmentDeletion("int"),
			want: []string{"This environment changed while you had this page open, so nothing was deleted.", "<title>Error: Delete the int environment", `<dd class="govuk-summary-list__value">Yes</dd>`},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			changes := 1
			app.queries = changedAfterReading{Querier: app.queries, db: db, changes: &changes}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

			response := send(t, routes, http.MethodPost, environmentPath(t, db, "int")+testCase.page, testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for _, want := range testCase.want {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", want)
				}
			}
			if got := environmentRows(t, db); got != "dev01 0 1 v1, int 1 2 v2, preprod 0 3 v1, prod 1 4 v1" {
				t.Errorf("stored %q, want the other person's change and nothing else", got)
			}
			if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something that was not done was recorded")
			}
		})
	}
}

func TestEnvironmentChangesFromAnotherSiteAreRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := environmentPath(t, db, "int")

	for target, form := range map[string]url.Values{
		environmentsPath + "/new": environmentRequest(),
		path + "/edit":            environmentChange(1),
		path + "/delete":          environmentDeletion("int"),
	} {
		if response := postFromAnotherSite(t, routes, target, form, admin); response.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", target, response.Code)
		}
	}
	if environmentRows(t, db) != seededEnvironments || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a request from another site changed an environment")
	}
}

func TestAnOversizedEnvironmentFormIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for target, form := range map[string]url.Values{
		environmentsPath + "/new":                 environmentRequest(),
		environmentPath(t, db, "int") + "/edit":   environmentChange(1),
		environmentPath(t, db, "int") + "/delete": environmentDeletion("int"),
	} {
		form.Set("padding", strings.Repeat("a", maxFormBytes))

		if response := send(t, routes, http.MethodPost, target, form, admin); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, response.Code)
		}
	}
	if environmentRows(t, db) != seededEnvironments {
		t.Error("an oversized form changed an environment")
	}
}

// A name the form would refuse can still be in the database, put there another way.
func TestEnvironmentPagesEscapeWhatTheyShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const name = `<script>alert("x")</script>`
	execute(t, db, `INSERT INTO environments (name, is_production, sort_order) VALUES ('<script>alert("x")</script>', 0, 8)`)
	path := environmentPath(t, db, name)
	form := environmentRequest()
	form.Set("name", name)

	pages := map[string]string{
		"the list":             send(t, routes, http.MethodGet, environmentsPath, nil, admin).Body.String(),
		"the change page":      send(t, routes, http.MethodGet, path+"/edit", nil, admin).Body.String(),
		"the delete page":      send(t, routes, http.MethodGet, path+"/delete", nil, admin).Body.String(),
		"a form sent back":     send(t, routes, http.MethodPost, environmentsPath+"/new", form, admin).Body.String(),
		"the add webhook page": send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String(),
	}
	for what, body := range pages {
		if strings.Contains(body, "<script>alert") {
			t.Errorf("%s shows the name without escaping it", what)
		}
		if !strings.Contains(body, "&lt;script&gt;alert") {
			t.Errorf("%s does not show the name at all", what)
		}
	}
}

func TestTheAdminPageLinksToEnvironmentsAndEventTypes(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodGet, "/admin", nil, admin).Body.String()

	for _, link := range []string{`<a class="govuk-link" href="/admin/environments">Environments</a>`, `<a class="govuk-link" href="/admin/event-types">Event types</a>`} {
		if !strings.Contains(body, link) {
			t.Errorf("the administration page does not have %s", link)
		}
	}
}

func TestAuditLogDescribesChangesToEnvironments(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	added := send(t, routes, http.MethodPost, environmentsPath+"/new", environmentRequest(), admin)
	changed := send(t, routes, http.MethodPost, environmentPath(t, db, "dev02")+"/edit", environmentChangeFrom("dev02", 1), admin)
	deleted := send(t, routes, http.MethodPost, environmentPath(t, db, "uat")+"/delete", environmentDeletion("uat"), admin)
	if added.Code != http.StatusSeeOther || changed.Code != http.StatusSeeOther || deleted.Code != http.StatusSeeOther {
		t.Fatalf("add, change and delete: status = %d, %d and %d, want 303 for each", added.Code, changed.Code, deleted.Code)
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	third := strings.Index(body, "Deleted an environment: uat, production</td>")
	second := strings.Index(body, "Changed an environment: uat, renamed from dev02, now production</td>")
	first := strings.Index(body, "Added an environment: dev02</td>")
	if third < 0 || second < third || first < second {
		t.Error("the audit log does not describe the three changes, newest first")
	}

	filtered := send(t, routes, http.MethodGet, auditPath+"?action=environment.updated", nil, admin).Body.String()
	if strings.Count(filtered, auditRow) != 1 || !strings.Contains(filtered, `<option value="environment.updated" selected>Changed an environment</option>`) {
		t.Error("the audit log cannot be filtered to changes to environments")
	}
}

func TestAuditSubject(t *testing.T) {
	testCases := map[string]struct {
		entity string
		detail string
		want   string
	}{
		"a webhook":                          {entity: "webhook", detail: `{"team":"MOT","environment":"dev01"}`, want: "MOT webhook for dev01"},
		"a webhook with half a name":         {entity: "webhook", detail: `{"team":"MOT"}`},
		"an environment":                     {entity: "environment", detail: `{"environment":"dev02","production":false}`, want: "dev02"},
		"a production environment":           {entity: "environment", detail: `{"environment":"live","production":true}`, want: "live, production"},
		"one that stayed production":         {entity: "environment", detail: `{"environment":"live","production":true,"was":{"environment":"live","production":true}}`, want: "live, production"},
		"one that stayed as it was":          {entity: "environment", detail: `{"environment":"int","production":false,"was":{"environment":"int","production":false}}`, want: "int"},
		"one that became production":         {entity: "environment", detail: `{"environment":"dev01","production":true,"was":{"environment":"dev01","production":false}}`, want: "dev01, now production"},
		"one that stopped being production":  {entity: "environment", detail: `{"environment":"prod","production":false,"was":{"environment":"prod","production":true}}`, want: "prod, no longer production"},
		"one that was renamed":               {entity: "environment", detail: `{"environment":"uat","production":false,"was":{"environment":"int","production":false}}`, want: "uat, renamed from int"},
		"one renamed and opened to members":  {entity: "environment", detail: `{"environment":"old","production":false,"was":{"environment":"prod","production":true}}`, want: "old, renamed from prod, no longer production"},
		"an environment with no name":        {entity: "environment", detail: `{"production":true}`},
		"an event type":                      {entity: "event_type", detail: `{"event_type":"payment.disputed"}`, want: "payment.disputed"},
		"an event type with no code":         {entity: "event_type", detail: `{}`},
		"detail that is not an object":       {entity: "event_type", detail: `[]`},
		"detail that cannot be read":         {entity: "environment", detail: `{`},
		"a webhook's detail that is damaged": {entity: "webhook", detail: `{`},
		"a team":                             {entity: "team", detail: `{"team":"Enforcement"}`, want: "Enforcement"},
		"a team that was renamed":            {entity: "team", detail: `{"team":"Enforcement","was":"MOT"}`, want: "Enforcement, renamed from MOT"},
		"a team saved under the same name":   {entity: "team", detail: `{"team":"MOT","was":"MOT"}`, want: "MOT"},
		"a team with no name":                {entity: "team", detail: `{"was":"MOT"}`},
		"a team's detail that is damaged":    {entity: "team", detail: `{`},
		"something the page does not know":   {entity: "invoice", detail: `{"team":"MOT","environment":"dev01"}`},
	}

	for name, testCase := range testCases {
		if got := auditSubject(testCase.entity, testCase.detail); got != testCase.want {
			t.Errorf("%s: auditSubject = %q, want %q", name, got, testCase.want)
		}
	}
}
