package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

// teamRows is everything the teams table holds, in the order it was added, for seeing
// whether a request changed anything.
func teamRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var rows sql.NullString
	err := db.QueryRowContext(t.Context(), `
		SELECT group_concat(name || ' v' || version, ', ')
		FROM (SELECT name, version FROM teams ORDER BY id)`).Scan(&rows)
	if err != nil {
		t.Fatalf("read the teams: %v", err)
	}
	return rows.String
}

const (
	seededTeams = "MOT v1, Theory Test v1"
	// emptyTeam has no members and no webhooks, so it is one that can be deleted.
	emptyTeam     = "Vehicle Testing"
	withEmptyTeam = seededTeams + ", " + emptyTeam + " v1"
)

func teamPath(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	return teamsPath + "/" + teamValue(t, db, name)
}

// addEmptyTeam adds the team the seed does not have, and returns the address of its pages.
func addEmptyTeam(t *testing.T, db *sql.DB) string {
	t.Helper()
	execute(t, db, "INSERT INTO teams (name) VALUES ('"+emptyTeam+"')")
	return teamPath(t, db, emptyTeam)
}

// teamRequest is a form that adds a team nobody has.
func teamRequest() url.Values {
	return url.Values{"name": {"Driver Services"}}
}

// teamChange is a form that renames the team the seed does not have.
func teamChange(version int) url.Values {
	return teamChangeFrom(emptyTeam, version)
}

// teamChangeFrom is the same form, drawn from another team.
func teamChangeFrom(nameWas string, version int) url.Values {
	return url.Values{"version": {strconv.Itoa(version)}, "name_was": {nameWas}, "name": {"Enforcement"}}
}

// teamDeletion is what the confirmation page for a team sends back.
func teamDeletion(name string) url.Values {
	return url.Values{"name": {name}}
}

func appearInOrder(page string, marks ...string) bool {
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

func TestTeamListShowsEveryTeamAndItsUse(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addEmptyTeam(t, db)

	response := send(t, routes, http.MethodGet, teamsPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	const numeric = `<td class="govuk-table__cell govuk-table__cell--numeric">`
	last := -1
	for _, row := range []struct {
		name     string
		members  string
		webhooks string
		delete   bool
	}{
		{name: "MOT", members: "1", webhooks: "3"},
		{name: "Theory Test", members: "0", webhooks: "2"},
		{name: emptyTeam, members: "0", webhooks: "0", delete: true},
	} {
		path := teamPath(t, db, row.name)
		found := strings.Index(body, `<th scope="row" class="govuk-table__header">`+row.name+`</th>`)
		if found < last {
			t.Errorf("%s is missing or out of order", row.name)
		}
		last = found
		rest := body[max(found, 0):]
		rest = rest[:strings.Index(rest, "</tr>")]

		members := strings.Index(rest, numeric+row.members+"</td>")
		if members < 0 || !strings.Contains(rest[members+len(numeric):], numeric+row.webhooks+"</td>") {
			t.Errorf("%s: the row does not show %s members and then %s webhooks", row.name, row.members, row.webhooks)
		}
		if !strings.Contains(rest, `href="`+path+`/edit">Change<span class="govuk-visually-hidden"> the `+row.name+` team</span></a>`) {
			t.Errorf("%s: the row has no link to change it", row.name)
		}
		if got := strings.Contains(rest, `href="`+path+`/delete"`); got != row.delete {
			t.Errorf("%s: link to delete shown = %t, want %t", row.name, got, row.delete)
		}
	}
	for what, want := range map[string]string{
		"a button to add one": `<a href="/admin/teams/new" role="button"`,
		"the way back":        `<a href="/admin" class="govuk-back-link">`,
		"a box that scrolls":  `<div class="app-table-scroll" role="region" aria-label="Teams" tabindex="0">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, `<th scope="row"`) != 3 {
		t.Error("the page does not list three teams")
	}
	if strings.Contains(body, "govuk-notification-banner") {
		t.Error("the page shows a message when nothing was done")
	}
}

func TestTeamListWithNothingToShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "DELETE FROM webhooks; DELETE FROM users WHERE team_id IS NOT NULL; DELETE FROM teams")

	body := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String()

	if !strings.Contains(body, "There are no teams") || strings.Contains(body, "govuk-table") {
		t.Error("the page does not say there are none, or shows an empty table")
	}
}

// A name may start with a capital or not. Every list is in the order a person would
// expect, not with every capital before every small letter.
func TestTeamsAreListedInNameOrderWhateverTheirCapitals(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, `
		INSERT INTO teams (name) VALUES ('Zebra'), ('apple');
		INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4)
		SELECT id, (SELECT id FROM environments WHERE name = 'int'), 'https://' || lower(name) || '.example.com/hook', x'00', '0000'
		FROM teams WHERE name IN ('Zebra', 'apple')`)

	list := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String()
	if !appearInOrder(list, ">apple</th>", ">MOT</th>", ">Theory Test</th>", ">Zebra</th>") {
		t.Error("the team list is not in name order")
	}
	adding := send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String()
	if !appearInOrder(adding, ">apple</option>", ">MOT</option>", ">Theory Test</option>", ">Zebra</option>") {
		t.Error("the add page does not offer the teams in name order")
	}
	webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, admin).Body.String()
	if !appearInOrder(webhooks, "https://apple.example.com/hook", memberTeamURLs[0], otherTeamURLs[0], "https://zebra.example.com/hook") {
		t.Error("the webhook list is not in order of team name")
	}
}

func TestAnAdminAddsATeam(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	page := send(t, routes, http.MethodGet, teamsPath+"/new", nil, admin).Body.String()
	for what, want := range map[string]string{
		"where it posts to": `<form method="post" action="/admin/teams/new"`,
		"a name field":      `id="name" name="name" type="text" value=""`,
		"the way back":      `<a href="/admin/teams" class="govuk-back-link">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the form does not show %s", what)
		}
	}
	if strings.Contains(page, "govuk-error-summary") || strings.Contains(page, `name="version"`) {
		t.Error("the form shows errors before anything was sent, or carries a version")
	}

	response := send(t, routes, http.MethodPost, teamsPath+"/new", url.Values{"name": {"  Driver \t  Services "}}, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != teamsPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), teamsPath)
	}
	if got := teamRows(t, db); got != seededTeams+", Driver Services v1" {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "team.created", entity: "team", detail: `{"team":"Driver Services"}`, who: seed.AdminEmail, address: "192.0.2.1",
		requestID: response.Header().Get("X-Request-Id"), entityID: teamID(t, db, "Driver Services"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if created := logLines(t, logs, "team created"); len(created) != 1 || created[0]["user_id"] == nil || created[0]["team_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the team", created)
	}

	first := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Team Driver Services added") || !strings.Contains(first, ">Driver Services</th>") {
		t.Error("the list does not say the team was added and show it")
	}
	if second := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String(); strings.Contains(second, "Team Driver Services added") {
		t.Error("the message is shown a second time")
	}

	// A team is somewhere a webhook can belong, so an administrator can now add one for it.
	form := newWebhookRequest(t, db)
	form.Set("team", teamValue(t, db, "Driver Services"))
	if offered := send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String(); !strings.Contains(offered, ">Driver Services</option>") {
		t.Error("an administrator adding a webhook is not offered the new team")
	}
	if added := send(t, routes, http.MethodPost, "/webhooks/new", form, admin); added.Code != http.StatusSeeOther {
		t.Errorf("adding a webhook for the new team: status = %d, want 303", added.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE team_id = ?", teamID(t, db, "Driver Services")) != 1 {
		t.Error("the new team was not given its webhook")
	}
}

func TestAddingATeamAcceptsTheShortestAndLongestNames(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	sixty := strings.Repeat("Sixty long ", 5) + "names"
	if len(sixty) != maxTeamNameLength {
		t.Fatalf("the longest name in this test has %d characters, want %d", len(sixty), maxTeamNameLength)
	}

	for _, name := range []string{"QA", sixty, "Team 2", "3rd-Line Support", "x1"} {
		if response := send(t, routes, http.MethodPost, teamsPath+"/new", url.Values{"name": {name}}, admin); response.Code != http.StatusSeeOther {
			t.Errorf("%q: status = %d, want 303", name, response.Code)
		}
		if count(t, db, "SELECT COUNT(*) FROM teams WHERE name = ? AND version = 1", name) != 1 {
			t.Errorf("%q was not stored", name)
		}
	}
}

func TestAddingATeamReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	const (
		badCharacters = "Name must only include letters a to z, numbers, spaces and hyphens"
		badLength     = "Name must be between 2 and 60 characters"
		badStart      = "Name must start with a letter or number"
	)
	testCases := map[string]struct {
		value []string
		want  string
	}{
		"no name":                          {value: nil, want: "Enter a name"},
		"a name of spaces":                 {value: []string{"   "}, want: "Enter a name"},
		"a name of one character":          {value: []string{"A"}, want: badLength},
		"a name of 61 characters":          {value: []string{strings.Repeat("a", 61)}, want: badLength},
		"an underscore":                    {value: []string{"Vehicle_Testing"}, want: badCharacters},
		"an ampersand":                     {value: []string{"Testing & Enforcement"}, want: badCharacters},
		"an apostrophe":                    {value: []string{"Driver's Services"}, want: badCharacters},
		"a letter that is not a to z":      {value: []string{"Caf\u00e9"}, want: badCharacters},
		"one letter that is not a to z":    {value: []string{"\u00e9"}, want: badCharacters},
		"31 letters that are not a to z":   {value: []string{strings.Repeat("\u00e9", 31)}, want: badCharacters},
		"a look-alike from another script": {value: []string{"\u041cOT"}, want: badCharacters},
		"a character that cannot be seen":  {value: []string{"MOT\u200b"}, want: badCharacters},
		"markup":                           {value: []string{"<b>MOT</b>"}, want: badCharacters},
		"a name that starts with a hyphen": {value: []string{"-MOT"}, want: badStart},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			response := send(t, routes, http.MethodPost, teamsPath+"/new", url.Values{"name": testCase.value}, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#name">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the name field", testCase.want)
			}
			if !strings.Contains(body, `<p id="name-error" class="govuk-error-message">`) || strings.Count(body, "govuk-error-message") != 1 {
				t.Error("the message is not beside the field")
			}
			if !strings.Contains(body, "<title>Error: Add a team") {
				t.Error("the page title does not start with Error")
			}
			if strings.Contains(body, "<b>MOT</b>") {
				t.Error("the form shows what was typed without escaping it")
			}
			if teamRows(t, db) != seededTeams || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

// A name that differs from another team's only in its capitals or its spacing would be
// read as that team's.
func TestAddingATeamThatAlreadyExists(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for typed, shown := range map[string]string{"MOT": "MOT", "mot": "mot", "  theory   TEST ": "theory TEST"} {
		response := send(t, routes, http.MethodPost, teamsPath+"/new", url.Values{"name": {typed}}, admin)
		body := response.Body.String()

		if response.Code != http.StatusConflict {
			t.Fatalf("%q: status = %d, want 409", typed, response.Code)
		}
		if !strings.Contains(body, `<li><a href="#name">A team called `+shown+` already exists</a></li>`) {
			t.Errorf("%q: the page does not say the name is taken", typed)
		}
		if !strings.Contains(body, `name="name" type="text" value="`+shown+`"`) {
			t.Errorf("%q: the form lost what was typed", typed)
		}
	}
	if teamRows(t, db) != seededTeams || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

func TestEditPageShowsTheTeamAsItIs(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := teamPath(t, db, "Theory Test")

	response := send(t, routes, http.MethodGet, path+"/edit", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"which team":             `<span class="govuk-caption-l">Theory Test team</span>`,
		"where it posts to":      `<form method="post" action="` + path + `/edit"`,
		"the version":            `<input type="hidden" name="version" value="1">`,
		"what it was drawn from": `<input type="hidden" name="name_was" value="Theory Test">`,
		"the name":               `name="name" type="text" value="Theory Test"`,
		"the heading":            "Change team</h1>",
		"what a rename does":     "Everyone sees the new name straight away.",
		"what it leaves alone":   "Entries already in the audit log keep the name the team had when they were made.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") {
		t.Error("the page shows errors before anything was sent")
	}
}

// The team keeps its members and its webhooks, and they see the new name on their next
// request, without signing in again.
func TestAnAdminRenamesATeam(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	id := teamID(t, db, memberTeam)

	response := send(t, routes, http.MethodPost, teamPath(t, db, memberTeam)+"/edit", teamChangeFrom(memberTeam, 1), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != teamsPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), teamsPath)
	}
	if got := teamRows(t, db); got != "Enforcement v2, Theory Test v1" {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "team.updated", entity: "team", detail: `{"team":"Enforcement","was":"MOT"}`, who: seed.AdminEmail, address: "192.0.2.1",
		requestID: response.Header().Get("X-Request-Id"), entityID: id,
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if changed := logLines(t, logs, "team changed"); len(changed) != 1 || changed[0]["user_id"] == nil || changed[0]["team_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the team", changed)
	}

	first := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String()
	if !strings.Contains(first, "Team Enforcement changed") || !strings.Contains(first, ">Enforcement</th>") || strings.Contains(first, ">MOT</th>") {
		t.Error("the list does not say the team was changed and show it under its new name")
	}
	if second := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String(); strings.Contains(second, "Team Enforcement changed") {
		t.Error("the message is shown a second time")
	}

	home := send(t, routes, http.MethodGet, "/", nil, member).Body.String()
	if !strings.Contains(home, "Enforcement team") || strings.Contains(home, "MOT team") {
		t.Error("the member's home page does not show their team's new name")
	}
	webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()
	for _, address := range memberTeamURLs {
		if !strings.Contains(webhooks, address) {
			t.Errorf("the member no longer sees their team's webhook %s", address)
		}
	}
	if count(t, db, "SELECT COUNT(*) FROM users WHERE team_id = ?", id) != 1 || count(t, db, "SELECT COUNT(*) FROM webhooks WHERE team_id = ?", id) != 3 {
		t.Error("the team lost a member or a webhook")
	}
}

// A team is not in the way of its own name.
func TestChangingATeamWithoutTakingAnotherTeamsName(t *testing.T) {
	testCases := map[string]struct {
		name       string
		wantStored string
		wantDetail string
	}{
		"only the capitals":  {name: "Mot", wantStored: "Mot v2, Theory Test v1", wantDetail: `{"team":"Mot","was":"MOT"}`},
		"the same name":      {name: "MOT", wantStored: "MOT v2, Theory Test v1", wantDetail: `{"team":"MOT","was":"MOT"}`},
		"only the spacing":   {name: " MOT  ", wantStored: "MOT v2, Theory Test v1", wantDetail: `{"team":"MOT","was":"MOT"}`},
		"a name nobody has":  {name: "MOT Testing", wantStored: "MOT Testing v2, Theory Test v1", wantDetail: `{"team":"MOT Testing","was":"MOT"}`},
		"the shortest there": {name: "MO", wantStored: "MO v2, Theory Test v1", wantDetail: `{"team":"MO","was":"MOT"}`},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

			form := teamChangeFrom(memberTeam, 1)
			form.Set("name", testCase.name)

			response := send(t, routes, http.MethodPost, teamPath(t, db, memberTeam)+"/edit", form, admin)

			if response.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", response.Code)
			}
			if got := teamRows(t, db); got != testCase.wantStored {
				t.Errorf("stored %q, want %q", got, testCase.wantStored)
			}
			if entry := newestAuditEntry(t, db); entry.detail != testCase.wantDetail {
				t.Errorf("audit detail = %s, want %s", entry.detail, testCase.wantDetail)
			}
		})
	}
}

func TestChangingATeamReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := teamPath(t, db, memberTeam)

	testCases := map[string]struct {
		value []string
		want  string
	}{
		"no name":            {value: nil, want: "Enter a name"},
		"an underscore":      {value: []string{"Vehicle_Testing"}, want: "Name must only include letters a to z, numbers, spaces and hyphens"},
		"a name too long":    {value: []string{strings.Repeat("a", 61)}, want: "Name must be between 2 and 60 characters"},
		"a hyphen to start":  {value: []string{"-MOT"}, want: "Name must start with a letter or number"},
		"markup in the name": {value: []string{"<b>MOT</b>"}, want: "Name must only include letters a to z, numbers, spaces and hyphens"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := teamChangeFrom(memberTeam, 1)
			form["name"] = testCase.value

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#name">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the name field", testCase.want)
			}
			if !strings.Contains(body, "<title>Error: Change the MOT team") || !strings.Contains(body, `<span class="govuk-caption-l">MOT team</span>`) {
				t.Error("the page does not say which team, with a title that starts with Error")
			}
			if !strings.Contains(body, `<input type="hidden" name="version" value="1">`) || !strings.Contains(body, `<input type="hidden" name="name_was" value="MOT">`) {
				t.Error("the form lost the version or the team it was drawn from")
			}
			if strings.Contains(body, "<b>MOT</b>") {
				t.Error("the form shows what was typed without escaping it")
			}
			if teamRows(t, db) != seededTeams || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestChangingATeamToANameThatIsTaken(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := teamPath(t, db, memberTeam)

	for _, taken := range []string{"Theory Test", "theory test", "THEORY  TEST"} {
		form := teamChangeFrom(memberTeam, 1)
		form.Set("name", taken)
		shown := strings.Join(strings.Fields(taken), " ")

		response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
		body := response.Body.String()

		if response.Code != http.StatusConflict {
			t.Fatalf("%q: status = %d, want 409", taken, response.Code)
		}
		if !strings.Contains(body, `<li><a href="#name">A team called `+shown+` already exists</a></li>`) || strings.Contains(body, "Someone else changed") {
			t.Errorf("%q: the page does not say the name is taken, or says someone else changed the team", taken)
		}
		if !strings.Contains(body, `name="name" type="text" value="`+shown+`"`) || !strings.Contains(body, `<input type="hidden" name="version" value="1">`) {
			t.Errorf("%q: the form lost what was typed, or its version", taken)
		}
	}
	if teamRows(t, db) != seededTeams || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

// Two administrators open the same form. The second to save must not undo the first unseen.
func TestChangingATeamSomeoneElseHasChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := teamPath(t, db, memberTeam)
	execute(t, db, "UPDATE teams SET name = 'Vehicle Testing', version = version + 1 WHERE name = 'MOT'")
	const theirs = "Vehicle Testing v2, Theory Test v1"

	response := send(t, routes, http.MethodPost, path+"/edit", teamChangeFrom(memberTeam, 1), admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "Someone else changed this team") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say someone else changed the team")
	}
	if !strings.Contains(body, `name="name" type="text" value="Vehicle Testing"`) || !strings.Contains(body, `<input type="hidden" name="version" value="2">`) {
		t.Error("the form does not show the other person's name for the team, at its new version")
	}
	if !strings.Contains(body, `<input type="hidden" name="name_was" value="Vehicle Testing">`) {
		t.Error("the form does not say it was drawn from the team under its new name")
	}
	if strings.Contains(body, "Enforcement") {
		t.Error("the form kept what was typed beside the other person's version")
	}
	if teamRows(t, db) != theirs || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the other person's change was overwritten, or a change was recorded")
	}

	// Having seen the new version, the administrator can make their change again.
	if response := send(t, routes, http.MethodPost, path+"/edit", teamChangeFrom("Vehicle Testing", 2), admin); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if got := teamRows(t, db); got != "Enforcement v3, Theory Test v1" {
		t.Errorf("after the second attempt: %q", got)
	}
	if entry := newestAuditEntry(t, db); entry.detail != `{"team":"Enforcement","was":"Vehicle Testing"}` {
		t.Errorf("audit detail = %s, want the name the team had just before", entry.detail)
	}
}

// The form was drawn from one team and arrives at the address of another. Its version
// matches, because every team starts at version 1, so without the name it was drawn from,
// the new name typed for one team would be given to another.
func TestChangingATeamThatIsNotTheOneTheFormWasDrawnFrom(t *testing.T) {
	const replaced = "DELETE FROM teams WHERE name = 'Vehicle Testing'; INSERT INTO teams (name) VALUES ('Licensing')"
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the form was drawn.
		meanwhile string
		nameWas   []string
		nowCalled string
	}{
		"it was deleted and its ID given to a new team":      {meanwhile: replaced, nameWas: []string{emptyTeam}, nowCalled: "Licensing"},
		"the form does not say which team it was drawn from": {nameWas: nil, nowCalled: emptyTeam},
		"the form says so with other capitals":               {nameWas: []string{"vehicle testing"}, nowCalled: emptyTeam},
		"the form was drawn from a team at another address":  {nameWas: []string{memberTeam}, nowCalled: emptyTeam},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addEmptyTeam(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if teamPath(t, db, testCase.nowCalled) != path {
				t.Fatalf("the team now called %s is not at the address the form was drawn for", testCase.nowCalled)
			}
			before := teamRows(t, db)
			form := teamChange(1)
			form["name_was"] = testCase.nameWas

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was saved": "Someone else changed this team while you had this page open, so your changes were not saved.",
				"the team that is there": `<span class="govuk-caption-l">` + testCase.nowCalled + ` team</span>`,
				"its name":               `name="name" type="text" value="` + testCase.nowCalled + `"`,
				"a form that names it":   `<input type="hidden" name="name_was" value="` + testCase.nowCalled + `">`,
				"its version":            `<input type="hidden" name="version" value="1">`,
				"a title that says so":   "<title>Error: Change the " + testCase.nowCalled + " team",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Contains(body, "Enforcement") {
				t.Error("the form kept what was typed for another team")
			}

			// What was typed is not looked at, so a mistake in it is not what the page reports.
			form.Set("name", "")
			if mistyped := send(t, routes, http.MethodPost, path+"/edit", form, admin); mistyped.Code != http.StatusConflict {
				t.Errorf("with no name: status = %d, want 409", mistyped.Code)
			}
			if teamRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "team changed")) != 0 {
				t.Error("the team at that address was changed, or a change was recorded")
			}

			// Having seen which team it is, the administrator can rename that one.
			if again := send(t, routes, http.MethodPost, path+"/edit", teamChangeFrom(testCase.nowCalled, 1), admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if got := teamRows(t, db); got != seededTeams+", Enforcement v2" {
				t.Errorf("after the second attempt: %q", got)
			}
		})
	}
}

func TestChangingATeamWithoutAUsableVersion(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := teamPath(t, db, memberTeam)

	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			form := teamChangeFrom(memberTeam, 1)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if teamRows(t, db) != seededTeams {
				t.Error("the team was changed")
			}
		})
	}
}

func TestTeamPagesForOneThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	missing := send(t, routes, http.MethodGet, "/no-such-page", nil, admin).Body.String()
	addEmptyTeam(t, db)
	existing := teamValue(t, db, emptyTeam)

	for _, id := range []string{"999999", "0", "-1", "abc", "0" + existing, "+" + existing, existing + ".0", "99999999999999999999"} {
		for _, page := range []string{"/edit", "/delete"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				var form url.Values
				if method == http.MethodPost {
					form = teamChange(1)
					form.Set("name", emptyTeam)
				}

				response := send(t, routes, method, teamsPath+"/"+id+page, form, admin)

				if response.Code != http.StatusNotFound || response.Body.String() != missing {
					t.Errorf("%s %s%s: status = %d, want the 404 page", method, id, page, response.Code)
				}
			}
		}
	}
	if teamRows(t, db) != withEmptyTeam || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was changed")
	}
}

func TestAnAdminDeletesATeam(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addEmptyTeam(t, db)
	id := teamID(t, db, emptyTeam)

	page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	for what, want := range map[string]string{
		"the question":      "Are you sure you want to delete the Vehicle Testing team?</h1>",
		"where it posts to": `<form method="post" action="` + path + `/delete"`,
		"which team it is":  `<input type="hidden" name="name" value="Vehicle Testing">`,
		"a warning button":  `class="govuk-button govuk-button--warning"`,
		"a way out":         `<a class="govuk-link" href="/admin/teams">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "<title>Error") {
		t.Error("the page reports a problem before anything was sent")
	}
	if teamRows(t, db) != withEmptyTeam {
		t.Fatal("opening the page deleted something")
	}

	response := send(t, routes, http.MethodPost, path+"/delete", teamDeletion(emptyTeam), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != teamsPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), teamsPath)
	}
	if got := teamRows(t, db); got != seededTeams {
		t.Errorf("left %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "team.deleted", entity: "team", entityID: id, detail: `{"team":"Vehicle Testing"}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if deleted := logLines(t, logs, "team deleted"); len(deleted) != 1 || deleted[0]["user_id"] == nil || deleted[0]["team_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the team", deleted)
	}

	list := send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String()
	if !strings.Contains(list, "Team Vehicle Testing deleted") || strings.Contains(list, ">Vehicle Testing</th>") {
		t.Error("the list does not say the team was deleted, or still shows it")
	}
	if again := send(t, routes, http.MethodPost, path+"/delete", teamDeletion(emptyTeam), admin); again.Code != http.StatusNotFound {
		t.Errorf("deleting it a second time: status = %d, want 404", again.Code)
	}
}

func TestATeamWithMembersOrWebhooksCannotBeDeleted(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, `
		INSERT INTO teams (name) VALUES ('Enforcement'), ('Licensing');
		INSERT INTO users (email, display_name, password_hash, role, team_id)
		SELECT name || '@example.com', name, 'hash', 'member', (SELECT id FROM teams WHERE name = 'Enforcement') FROM (SELECT 'first' AS name UNION ALL SELECT 'second');
		INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4)
		SELECT teams.id, environments.id, 'https://licensing.example.com/hook', x'00', '0000' FROM teams, environments WHERE teams.name = 'Licensing' AND environments.name = 'dev01'`)
	before := teamRows(t, db)

	testCases := map[string]struct {
		has     []string
		hasNot  []string
		toLists bool
	}{
		"MOT":         {has: []string{"<li>1 member</li>", "<li>3 webhooks</li>"}, toLists: true},
		"Theory Test": {has: []string{"<li>2 webhooks</li>"}, hasNot: []string{"member</li>", "members</li>"}, toLists: true},
		"Enforcement": {has: []string{"<li>2 members</li>"}, hasNot: []string{"webhook</li>", "webhooks</li>"}},
		"Licensing":   {has: []string{"<li>1 webhook</li>"}, hasNot: []string{"member</li>", "members</li>"}, toLists: true},
	}
	for name, testCase := range testCases {
		path := teamPath(t, db, name)

		page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
		attempt := send(t, routes, http.MethodPost, path+"/delete", teamDeletion(name), admin)

		if page.Code != http.StatusOK || attempt.Code != http.StatusConflict {
			t.Errorf("%s: the page answered %d and the attempt %d, want 200 and 409", name, page.Code, attempt.Code)
		}
		for what, body := range map[string]string{"the page": page.Body.String(), "the attempt": attempt.Body.String()} {
			if !strings.Contains(body, "You cannot delete the "+name+" team</h1>") || !strings.Contains(body, "<title>You cannot delete the "+name+" team") {
				t.Errorf("%s, %s: does not say the team cannot be deleted", name, what)
			}
			for _, want := range testCase.has {
				if !strings.Contains(body, want) {
					t.Errorf("%s, %s: does not show %s", name, what, want)
				}
			}
			for _, wantNot := range testCase.hasNot {
				if strings.Contains(body, wantNot) {
					t.Errorf("%s, %s: shows %s", name, what, wantNot)
				}
			}
			if got := strings.Contains(body, `<a class="govuk-link" href="/webhooks">View webhooks</a>`); got != testCase.toLists {
				t.Errorf("%s, %s: link to the webhooks shown = %t, want %t", name, what, got, testCase.toLists)
			}
			if strings.Contains(body, "<form") || strings.Contains(body, "govuk-button--warning") || strings.Contains(body, "govuk-error-summary") {
				t.Errorf("%s, %s: offers a button to delete it, or reports a problem with a form", name, what)
			}
		}
	}
	if teamRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a team was deleted, or a deletion was recorded")
	}
	if len(logLines(t, logs, "team deleted")) != 0 {
		t.Error("a deletion was logged")
	}
}

// The confirmation page named a team. If the team at that address is no longer that one,
// nothing is deleted and the page asks again about the team that is there now.
func TestDeletingATeamThatIsNotTheOneThePageNamed(t *testing.T) {
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the page was opened.
		meanwhile string
		form      url.Values
		nowCalled string
	}{
		"it was renamed": {
			meanwhile: "UPDATE teams SET name = 'Enforcement', version = version + 1 WHERE name = 'Vehicle Testing'",
			form:      teamDeletion(emptyTeam), nowCalled: "Enforcement",
		},
		"it was deleted and its ID given to a new team": {
			meanwhile: "DELETE FROM teams WHERE name = 'Vehicle Testing'; INSERT INTO teams (name) VALUES ('Enforcement')",
			form:      teamDeletion(emptyTeam), nowCalled: "Enforcement",
		},
		"the form names no team":                   {form: url.Values{}, nowCalled: emptyTeam},
		"the form names it with other capitals":    {form: teamDeletion("vehicle testing"), nowCalled: emptyTeam},
		"the form names a team at another address": {form: teamDeletion("MOT"), nowCalled: emptyTeam},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addEmptyTeam(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if teamPath(t, db, testCase.nowCalled) != path {
				t.Fatalf("the team now called %s is not at the address the page was opened for", testCase.nowCalled)
			}
			before := teamRows(t, db)

			response := send(t, routes, http.MethodPost, path+"/delete", testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was deleted": "This team changed while you had this page open, so nothing was deleted.",
				"the team that is there":   "Are you sure you want to delete the " + testCase.nowCalled + " team?</h1>",
				"a form that names it":     `<input type="hidden" name="name" value="` + testCase.nowCalled + `">`,
				"a title that says so":     "<title>Error: Delete the " + testCase.nowCalled + " team",
				"a link to the details":    `<li><a href="#team">`,
				"somewhere it leads":       `<dl class="govuk-summary-list" id="team" tabindex="-1">`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if teamRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "team deleted")) != 0 {
				t.Error("a team was deleted, or a deletion was recorded")
			}

			// Having seen which team it is, the administrator can delete that one.
			if again := send(t, routes, http.MethodPost, path+"/delete", teamDeletion(testCase.nowCalled), admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if teamRows(t, db) != seededTeams {
				t.Error("the second attempt did not delete the team")
			}
		})
	}
}

// The statements refuse on their own, whatever the page checked first, and the database
// refuses a statement that has no such condition at all.
func TestTeamStatementsOnlyActOnTheRowThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	execute(t, db, `
		INSERT INTO teams (name) VALUES ('Vehicle Testing'), ('Enforcement');
		INSERT INTO users (email, display_name, password_hash, role, team_id)
		VALUES ('only@example.com', 'Only', 'hash', 'member', (SELECT id FROM teams WHERE name = 'Enforcement'))`)
	team := func(name string) store.Team {
		t.Helper()
		found, err := queries.GetTeamByName(t.Context(), name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return found
	}
	unused, withMember, withWebhooks, withBoth := team(emptyTeam), team("Enforcement"), team(otherTeam), team(memberTeam)
	before := teamRows(t, db)

	updates := map[string]store.UpdateTeamParams{
		"an earlier version": {Name: "Renamed", ID: unused.ID, Version: unused.Version - 1},
		"a later version":    {Name: "Renamed", ID: unused.ID, Version: unused.Version + 1},
		"another ID":         {Name: "Renamed", ID: 999999, Version: unused.Version},
	}
	for name, arg := range updates {
		if changed, err := queries.UpdateTeam(t.Context(), arg); err != nil || changed != 0 {
			t.Errorf("update with %s: changed %d rows (error %v), want none", name, changed, err)
		}
	}
	deletes := map[string]store.DeleteTeamParams{
		"another name":            {ID: unused.ID, Name: "MOT", Version: unused.Version},
		"the name in capitals":    {ID: unused.ID, Name: "VEHICLE TESTING", Version: unused.Version},
		"another version":         {ID: unused.ID, Name: unused.Name, Version: unused.Version + 1},
		"one that has a member":   {ID: withMember.ID, Name: withMember.Name, Version: withMember.Version},
		"one that has webhooks":   {ID: withWebhooks.ID, Name: withWebhooks.Name, Version: withWebhooks.Version},
		"one that has both":       {ID: withBoth.ID, Name: withBoth.Name, Version: withBoth.Version},
		"an ID that is not there": {ID: 999999, Name: unused.Name, Version: unused.Version},
	}
	for name, arg := range deletes {
		if deleted, err := queries.DeleteTeam(t.Context(), arg); err != nil || deleted != 0 {
			t.Errorf("delete with %s: deleted %d rows (error %v), want none", name, deleted, err)
		}
	}
	if _, err := queries.CreateTeam(t.Context(), "vehicle TESTING"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("adding a name that differs only in its capitals: error = %v, want no row", err)
	}
	if found, err := queries.GetTeamByName(t.Context(), "theory test"); err != nil || found.ID != withWebhooks.ID {
		t.Errorf("looking for theory test found team %d (error %v), want Theory Test", found.ID, err)
	}

	refused := map[string]string{
		"a team with webhooks be deleted":           "DELETE FROM teams WHERE name = 'Theory Test'",
		"a team with a member be deleted":           "DELETE FROM teams WHERE name = 'Enforcement'",
		"two teams have the same name":              "UPDATE teams SET name = 'MOT' WHERE name = 'Vehicle Testing'",
		"two names differ only in their capitals":   "UPDATE teams SET name = 'mot' WHERE name = 'Vehicle Testing'",
		"a team be added under a name in use":       "INSERT INTO teams (name) VALUES ('ENFORCEMENT')",
		"a team have a name of one character":       "UPDATE teams SET name = 'V' WHERE name = 'Vehicle Testing'",
		"a team have a name of sixty-one character": "UPDATE teams SET name = '" + strings.Repeat("a", 61) + "' WHERE name = 'Vehicle Testing'",
	}
	for what, statement := range refused {
		if _, err := db.ExecContext(t.Context(), statement); err == nil {
			t.Errorf("the database let %s", what)
		}
	}
	if teamRows(t, db) != before {
		t.Fatal("a statement that should have matched nothing changed a team")
	}

	if deleted, err := queries.DeleteTeam(t.Context(), store.DeleteTeamParams{ID: unused.ID, Name: unused.Name, Version: unused.Version}); err != nil || deleted != 1 {
		t.Errorf("the unused team itself: deleted %d rows (error %v), want 1", deleted, err)
	}
}

func TestAMemberCannotManageTeams(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := addEmptyTeam(t, db)
	own := teamPath(t, db, memberTeam)

	attempts := []struct {
		method string
		target string
		form   url.Values
	}{
		{http.MethodGet, teamsPath, nil},
		{http.MethodGet, teamsPath + "/new", nil},
		{http.MethodPost, teamsPath + "/new", teamRequest()},
		{http.MethodGet, path + "/edit", nil},
		{http.MethodPost, path + "/edit", teamChange(1)},
		{http.MethodGet, path + "/delete", nil},
		{http.MethodPost, path + "/delete", teamDeletion(emptyTeam)},
		{http.MethodGet, own + "/edit", nil},
		{http.MethodPost, own + "/edit", teamChangeFrom(memberTeam, 1)},
	}
	for _, attempt := range attempts {
		response := send(t, routes, attempt.method, attempt.target, attempt.form, member)
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s %s: status = %d, want the 403 page", attempt.method, attempt.target, response.Code)
		}
		if strings.Contains(body, otherTeam) || strings.Contains(body, emptyTeam) || strings.Contains(body, "<form") {
			t.Errorf("%s %s: the refusal shows part of the page", attempt.method, attempt.target)
		}
	}
	if teamRows(t, db) != withEmptyTeam || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a member changed a team")
	}
	if len(logLines(t, logs, "access denied")) != len(attempts) {
		t.Error("the refusals were not each logged")
	}
}

// The row and its audit entry are written together or not at all.
func TestTeamChangesAreAllOrNothing(t *testing.T) {
	testCases := map[string]struct {
		page string
		form url.Values
	}{
		"adding":   {page: "/new", form: teamRequest()},
		"changing": {page: "/%s/edit", form: teamChange(1)},
		"deleting": {page: "/%s/delete", form: teamDeletion(emptyTeam)},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addEmptyTeam(t, db)
			target := teamsPath + strings.Replace(testCase.page, "%s", teamValue(t, db, emptyTeam), 1)
			execute(t, db, "DROP TABLE audit_log")

			response := send(t, routes, http.MethodPost, target, testCase.form, admin)

			if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if teamRows(t, db) != withEmptyTeam {
				t.Error("the change was kept although it could not be recorded")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

// teamReadsRefused fails what the team pages read before they change anything.
type teamReadsRefused struct {
	store.Querier
}

func (teamReadsRefused) ListTeamUse(context.Context) ([]store.ListTeamUseRow, error) {
	return nil, errors.New("refused by the test")
}

func (teamReadsRefused) GetTeamUse(context.Context, int64) (store.GetTeamUseRow, error) {
	return store.GetTeamUseRow{}, errors.New("refused by the test")
}

// teamsMovedAfterReading finds a team, then takes the table away before anything more can
// be asked of it.
type teamsMovedAfterReading struct {
	store.Querier
	db *sql.DB
}

func (queries teamsMovedAfterReading) GetTeamUse(ctx context.Context, id int64) (store.GetTeamUseRow, error) {
	row, err := queries.Querier.GetTeamUse(ctx, id)
	if _, renameErr := queries.db.ExecContext(ctx, "ALTER TABLE teams RENAME TO teams_moved"); renameErr != nil {
		return store.GetTeamUseRow{}, renameErr
	}
	return row, err
}

func TestTeamPagesReportADatabaseFailure(t *testing.T) {
	const (
		noInsert = "CREATE TRIGGER refuse BEFORE INSERT ON teams BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noUpdate = "CREATE TRIGGER refuse BEFORE UPDATE ON teams BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noDelete = "CREATE TRIGGER refuse BEFORE DELETE ON teams BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
	)
	testCases := map[string]struct {
		method string
		page   string
		form   url.Values
		// breakDatabase is run before the request. With none, noReads says which of the
		// two ways of failing a read the request meets.
		breakDatabase string
		noReads       bool
	}{
		"the list":             {method: http.MethodGet, page: "", noReads: true},
		"the change page":      {method: http.MethodGet, page: "/%s/edit", noReads: true},
		"the delete page":      {method: http.MethodGet, page: "/%s/delete", noReads: true},
		"finding it to change": {method: http.MethodPost, page: "/%s/edit", form: teamChange(1), noReads: true},
		"finding it to delete": {method: http.MethodPost, page: "/%s/delete", form: teamDeletion(emptyTeam), noReads: true},
		"adding":               {method: http.MethodPost, page: "/new", form: teamRequest(), breakDatabase: noInsert},
		"changing":             {method: http.MethodPost, page: "/%s/edit", form: teamChange(1), breakDatabase: noUpdate},
		"deleting":             {method: http.MethodPost, page: "/%s/delete", form: teamDeletion(emptyTeam), breakDatabase: noDelete},
		"looking for the name": {method: http.MethodPost, page: "/%s/edit", form: teamChange(1)},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			addEmptyTeam(t, db)
			target := teamsPath + strings.Replace(testCase.page, "%s", teamValue(t, db, emptyTeam), 1)
			switch {
			case testCase.breakDatabase != "":
				execute(t, db, testCase.breakDatabase)
			case testCase.noReads:
				app.queries = teamReadsRefused{Querier: app.queries}
			default:
				app.queries = teamsMovedAfterReading{Querier: app.queries, db: db}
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

// teamGoneBeforeItIsDrawnAgain finds a team once, then says it has gone.
type teamGoneBeforeItIsDrawnAgain struct {
	store.Querier
	remaining *int
}

func (queries teamGoneBeforeItIsDrawnAgain) GetTeamUse(ctx context.Context, id int64) (store.GetTeamUseRow, error) {
	if *queries.remaining == 0 {
		return store.GetTeamUseRow{}, sql.ErrNoRows
	}
	*queries.remaining--
	return queries.Querier.GetTeamUse(ctx, id)
}

// The request is refused and, by the time the page is drawn again, the team has been deleted.
func TestATeamThatWasChangedAndThenDeleted(t *testing.T) {
	testCases := map[string]struct {
		team string
		page string
		form url.Values
	}{
		"changing from a form that is out of date": {team: emptyTeam, page: "/edit", form: teamChange(7)},
		"changing from a form drawn from another":  {team: emptyTeam, page: "/edit", form: teamChangeFrom(memberTeam, 1)},
		"deleting a team the form did not name":    {team: emptyTeam, page: "/delete", form: teamDeletion("Enforcement")},
		// MOT has a member and webhooks, so the statement refuses and the page is drawn again.
		"deleting a team that is in use": {team: memberTeam, page: "/delete", form: teamDeletion(memberTeam)},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			found := 1
			app.queries = teamGoneBeforeItIsDrawnAgain{Querier: app.queries, remaining: &found}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addEmptyTeam(t, db)

			response := send(t, routes, http.MethodPost, teamPath(t, db, testCase.team)+testCase.page, testCase.form, admin)

			if response.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", response.Code)
			}
		})
	}
}

// teamRenamedAfterReading finds a team, then renames it as another administrator would,
// in the moment before the request goes on to write.
type teamRenamedAfterReading struct {
	store.Querier
	db      *sql.DB
	changes *int
}

func (queries teamRenamedAfterReading) GetTeamUse(ctx context.Context, id int64) (store.GetTeamUseRow, error) {
	row, err := queries.Querier.GetTeamUse(ctx, id)
	if *queries.changes > 0 {
		*queries.changes--
		if _, changeErr := queries.db.ExecContext(ctx, "UPDATE teams SET name = 'Renamed Meanwhile', version = version + 1 WHERE id = ?", id); changeErr != nil {
			return store.GetTeamUseRow{}, changeErr
		}
	}
	return row, err
}

// Someone renames the team between its being read and its being written. Whichever
// version the form carries, nothing is written, so the audit log never says a team had a
// name it did not have, and the team that is deleted is always the one that was shown.
func TestATeamChangedBetweenTheCheckAndTheWrite(t *testing.T) {
	const theirs = seededTeams + ", Renamed Meanwhile v2"
	testCases := map[string]struct {
		page string
		form url.Values
		want []string
	}{
		"changing from a form at the version that was read": {
			page: "/edit", form: teamChange(1),
			want: []string{"Someone else changed this team", `<input type="hidden" name="version" value="2">`, `name="name" type="text" value="Renamed Meanwhile"`},
		},
		"changing from a form at the version it then reached": {
			page: "/edit", form: teamChange(2),
			want: []string{"Someone else changed this team", `<input type="hidden" name="version" value="2">`, `name="name" type="text" value="Renamed Meanwhile"`},
		},
		"deleting": {
			page: "/delete", form: teamDeletion(emptyTeam),
			want: []string{"This team changed while you had this page open, so nothing was deleted.", `<input type="hidden" name="name" value="Renamed Meanwhile">`},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			changes := 1
			app.queries = teamRenamedAfterReading{Querier: app.queries, db: db, changes: &changes}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addEmptyTeam(t, db)

			response := send(t, routes, http.MethodPost, path+testCase.page, testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for _, want := range testCase.want {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", want)
				}
			}
			if got := teamRows(t, db); got != theirs {
				t.Errorf("stored %q, want the other person's change and nothing else", got)
			}
			if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something that was not done was recorded")
			}
		})
	}
}

func TestTeamChangesFromAnotherSiteAreRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addEmptyTeam(t, db)

	for target, form := range map[string]url.Values{
		teamsPath + "/new": teamRequest(),
		path + "/edit":     teamChange(1),
		path + "/delete":   teamDeletion(emptyTeam),
	} {
		if response := postFromAnotherSite(t, routes, target, form, admin); response.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", target, response.Code)
		}
	}
	if teamRows(t, db) != withEmptyTeam || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a request from another site changed a team")
	}
}

func TestAnOversizedTeamFormIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addEmptyTeam(t, db)

	for target, form := range map[string]url.Values{
		teamsPath + "/new": teamRequest(),
		path + "/edit":     teamChange(1),
		path + "/delete":   teamDeletion(emptyTeam),
	} {
		form.Set("padding", strings.Repeat("a", maxFormBytes))

		if response := send(t, routes, http.MethodPost, target, form, admin); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, response.Code)
		}
	}
	if teamRows(t, db) != withEmptyTeam {
		t.Error("an oversized form changed a team")
	}
}

// A name the form would refuse can still be in the database, put there another way.
func TestTeamPagesEscapeWhatTheyShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const name = `<script>alert("x")</script>`
	execute(t, db, `INSERT INTO teams (name) VALUES ('<script>alert("x")</script>')`)
	path := teamPath(t, db, name)

	pages := map[string]string{
		"the list":             send(t, routes, http.MethodGet, teamsPath, nil, admin).Body.String(),
		"the change page":      send(t, routes, http.MethodGet, path+"/edit", nil, admin).Body.String(),
		"the delete page":      send(t, routes, http.MethodGet, path+"/delete", nil, admin).Body.String(),
		"a form sent back":     send(t, routes, http.MethodPost, teamsPath+"/new", url.Values{"name": {name}}, admin).Body.String(),
		"the add webhook page": send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String(),
	}
	if renamed := send(t, routes, http.MethodPost, path+"/edit", teamChangeFrom(name, 1), admin); renamed.Code != http.StatusSeeOther {
		t.Fatalf("rename the team: status = %d, want 303", renamed.Code)
	}
	pages["the audit log"] = send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	for what, body := range pages {
		if strings.Contains(body, "<script>alert") {
			t.Errorf("%s shows the name without escaping it", what)
		}
		if !strings.Contains(body, "&lt;script&gt;alert") {
			t.Errorf("%s does not show the name at all", what)
		}
	}
}

func TestTheAdminPageLinksToTeams(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodGet, "/admin", nil, admin).Body.String()

	if !strings.Contains(body, `<a class="govuk-link" href="/admin/teams">Teams</a>`) {
		t.Error("the administration page has no link to teams")
	}
}

// An entry about a webhook holds the team's name as it was. After a rename the older
// entries still say the old name, and the entry for the rename is what joins the two.
func TestAuditLogDescribesChangesToTeams(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	secret := webhookPath(t, db, memberTeam, "dev01") + "/signing-secret"

	viewedBefore := send(t, routes, http.MethodGet, secret, nil, admin)
	added := send(t, routes, http.MethodPost, teamsPath+"/new", teamRequest(), admin)
	path := teamPath(t, db, "Driver Services")
	changed := send(t, routes, http.MethodPost, path+"/edit", teamChangeFrom("Driver Services", 1), admin)
	deleted := send(t, routes, http.MethodPost, path+"/delete", teamDeletion("Enforcement"), admin)
	renamed := send(t, routes, http.MethodPost, teamPath(t, db, memberTeam)+"/edit", url.Values{"version": {"1"}, "name_was": {memberTeam}, "name": {"Vehicle Standards"}}, admin)
	viewedAfter := send(t, routes, http.MethodGet, secret, nil, admin)
	for step, response := range map[string]int{"add": added.Code, "change": changed.Code, "delete": deleted.Code, "rename": renamed.Code} {
		if response != http.StatusSeeOther {
			t.Fatalf("%s: status = %d, want 303", step, response)
		}
	}
	if viewedBefore.Code != http.StatusOK || viewedAfter.Code != http.StatusOK {
		t.Fatalf("viewing the secret: status = %d and %d, want 200 for each", viewedBefore.Code, viewedAfter.Code)
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	if !appearInOrder(body,
		"Viewed a signing secret: Vehicle Standards webhook for dev01</td>",
		"Changed a team: Vehicle Standards, renamed from MOT</td>",
		"Deleted a team: Enforcement</td>",
		"Changed a team: Enforcement, renamed from Driver Services</td>",
		"Added a team: Driver Services</td>",
		"Viewed a signing secret: MOT webhook for dev01</td>",
	) {
		t.Error("the audit log does not describe the six entries, newest first, each under the name the team had then")
	}

	filtered := send(t, routes, http.MethodGet, auditPath+"?action=team.updated", nil, admin).Body.String()
	if strings.Count(filtered, auditRow) != 2 || !strings.Contains(filtered, `<option value="team.updated" selected>Changed a team</option>`) {
		t.Error("the audit log cannot be filtered to changes to teams")
	}
	for _, option := range []string{`<option value="team.created">Added a team</option>`, `<option value="team.deleted">Deleted a team</option>`} {
		if !strings.Contains(filtered, option) {
			t.Errorf("the filter does not offer %s", option)
		}
	}
}
