package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

func TestWebhookListOffersEveryEnvironmentToFilterBy(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	body := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()

	// In the environments' own order, with none of them chosen.
	rest := body
	for _, option := range []string{
		`<option value="">Every environment</option>`,
		`<option value="dev01">dev01</option>`,
		`<option value="int">int</option>`,
		`<option value="preprod">preprod</option>`,
		`<option value="prod">prod</option>`,
	} {
		var found bool
		if _, rest, found = strings.Cut(rest, option); !found {
			t.Fatalf("the filter does not offer %s, or not in that order", option)
		}
	}
	for what, want := range map[string]string{
		"a form that works by itself and that htmx can send": `<form method="get" action="/webhooks" novalidate hx-get="/webhooks" hx-target="#webhook-list" hx-push-url="true">`,
		"a choice the browser does not remember":             `<select class="govuk-select" id="environment" name="environment" autocomplete="off">`,
		"a place for htmx to put the list":                   `<div id="webhook-list">`,
		"a list that says whose it is":                       `<caption class="govuk-table__caption govuk-table__caption--m">MOT team</caption>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not have %s", what)
		}
	}
	if strings.Contains(body, " selected") || strings.Contains(body, "autofocus") {
		t.Error("the page chooses an environment or moves the focus, although nothing was asked for")
	}
}

// The seeded environments happen to be in the same order by position, by name and by ID,
// so they are moved about here to show which of those the filter follows.
func TestWebhookListOffersEnvironmentsByPositionAndThenName(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	const move = `
		UPDATE environments SET sort_order = 0 WHERE name = 'preprod';
		UPDATE environments SET name = 'alpha', sort_order = 1 WHERE name = 'prod'`
	if _, err := db.ExecContext(t.Context(), move); err != nil {
		t.Fatalf("move the environments: %v", err)
	}

	rest := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()

	for _, option := range []string{`<option value="preprod">`, `<option value="alpha">`, `<option value="dev01">`, `<option value="int">`} {
		var found bool
		if _, rest, found = strings.Cut(rest, option); !found {
			t.Fatalf("the filter does not offer %s, or not in that order", option)
		}
	}
}

func TestWebhookListCanShowOneEnvironment(t *testing.T) {
	app, _, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	everyURL := append(slices.Clone(memberTeamURLs), otherTeamURLs...)

	testCases := map[string]struct {
		cookie  *http.Cookie
		target  string
		shows   []string
		caption string
		chosen  string
	}{
		"an admin, dev01":             {cookie: admin, target: "/webhooks?environment=dev01", shows: []string{memberTeamURLs[0], otherTeamURLs[0]}, caption: "All teams, dev01 only", chosen: "dev01"},
		"an admin, prod":              {cookie: admin, target: "/webhooks?environment=prod", shows: []string{memberTeamURLs[2], otherTeamURLs[1]}, caption: "All teams, prod only", chosen: "prod"},
		"an admin, preprod":           {cookie: admin, target: "/webhooks?environment=preprod", shows: []string{memberTeamURLs[1]}, caption: "All teams, preprod only", chosen: "preprod"},
		"an admin, every environment": {cookie: admin, target: "/webhooks?environment=", shows: everyURL, caption: "All teams"},
		"a member, dev01":             {cookie: member, target: "/webhooks?environment=dev01", shows: []string{memberTeamURLs[0]}, caption: "MOT team, dev01 only", chosen: "dev01"},
		"a member, prod":              {cookie: member, target: "/webhooks?environment=prod", shows: []string{memberTeamURLs[2]}, caption: "MOT team, prod only", chosen: "prod"},
		"a member, every environment": {cookie: member, target: "/webhooks?environment=", shows: memberTeamURLs, caption: "MOT team"},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			response := send(t, routes, http.MethodGet, testCase.target, nil, testCase.cookie)
			body := response.Body.String()

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			for _, destination := range everyURL {
				if strings.Contains(body, destination) != slices.Contains(testCase.shows, destination) {
					t.Errorf("the list shows %s = %t, want %t", destination, strings.Contains(body, destination), slices.Contains(testCase.shows, destination))
				}
			}
			if !strings.Contains(body, `<caption class="govuk-table__caption govuk-table__caption--m">`+testCase.caption+`</caption>`) {
				t.Errorf("the list is not headed %q", testCase.caption)
			}
			if testCase.chosen != "" && !strings.Contains(body, `<option value="`+testCase.chosen+`" selected>`+testCase.chosen+`</option>`) {
				t.Errorf("the filter does not show %s as chosen", testCase.chosen)
			}
			if strings.Count(body, " selected") > 1 || (testCase.chosen == "" && strings.Contains(body, " selected")) {
				t.Error("the filter shows a choice that was not made")
			}
		})
	}

	// The query does the filtering by team, with or without an environment.
	if refusals := logLines(t, logs, "a query returned a webhook the policy refuses"); len(refusals) != 0 {
		t.Errorf("the policy refused %d rows, want 0 because the query filters by team", len(refusals))
	}
}

func TestWebhookListForAnEnvironmentWithNoWebhooks(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := send(t, routes, http.MethodGet, "/webhooks?environment=int", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK || !strings.Contains(body, `<p class="govuk-body">There are no webhooks to show.</p>`) || strings.Contains(body, "<table") {
		t.Errorf("status = %d, want 200 saying there are none, without a table", response.Code)
	}
	if !strings.Contains(body, `<option value="int" selected>int</option>`) {
		t.Error("the filter does not show int as chosen")
	}
}

// As with the audit log's filter, a value that names nothing is an address that does not
// exist. The query is only ever given a name that was read from the database.
func TestWebhookListRefusesAnEnvironmentThatDoesNotExist(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	cookies := map[string]*http.Cookie{
		"a member": signIn(t, routes, seed.MemberEmail, testMemberPassword),
		"an admin": signIn(t, routes, seed.AdminEmail, testAdminPassword),
	}

	for _, environment := range []string{"nowhere", "DEV01", "dev01 ", " dev01", "dev0", "' OR 1=1 --", "%", "dev01' OR ''='"} {
		for who, cookie := range cookies {
			response := send(t, routes, http.MethodGet, "/webhooks?environment="+url.QueryEscape(environment), nil, cookie)

			if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "Page not found") {
				t.Errorf("%s asking for %q: status = %d, want the 404 page", who, environment, response.Code)
			}
			if strings.Contains(response.Body.String(), ".example.com") {
				t.Errorf("%s asking for %q: the refusal lists webhooks", who, environment)
			}
		}
	}
}

func TestWebhookListAnswersHtmxWithTheListAlone(t *testing.T) {
	app, _, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := sendHTMX(t, routes, http.MethodGet, "/webhooks?environment=dev01", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK || wholePage(response) {
		t.Fatalf("status = %d, want 200 with the list and no page around it", response.Code)
	}
	if !strings.HasPrefix(strings.TrimSpace(body), `<table class="govuk-table">`) || !strings.HasSuffix(strings.TrimSpace(body), `</table>`) {
		t.Error("the answer is not the table and nothing else")
	}
	// The first line takes the focus, so that a screen reader says what the list now holds.
	if !strings.Contains(body, `<caption class="govuk-table__caption govuk-table__caption--m" tabindex="-1" autofocus>MOT team, dev01 only</caption>`) {
		t.Error("the list's first line does not take the focus and say what is shown")
	}
	if !strings.Contains(body, memberTeamURLs[0]) || strings.Contains(body, memberTeamURLs[1]) || strings.Contains(body, otherTeamURLs[0]) || strings.Contains(body, otherTeam) {
		t.Error("the list is not the member's own webhook for dev01 and no other")
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Error("the list may be kept by a browser or proxy")
	}

	everyTeam := sendHTMX(t, routes, http.MethodGet, "/webhooks?environment=dev01", nil, admin).Body.String()
	if !strings.Contains(everyTeam, memberTeamURLs[0]) || !strings.Contains(everyTeam, otherTeamURLs[0]) || strings.Contains(everyTeam, otherTeamURLs[1]) {
		t.Error("an admin is not sent every team's webhook for dev01")
	}
	if !strings.Contains(everyTeam, `tabindex="-1" autofocus>All teams, dev01 only</caption>`) {
		t.Error("an admin's list does not say it is for all teams")
	}

	unfiltered := sendHTMX(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()
	for _, destination := range memberTeamURLs {
		if !strings.Contains(unfiltered, destination) {
			t.Errorf("with no environment chosen the list does not show %s", destination)
		}
	}

	none := sendHTMX(t, routes, http.MethodGet, "/webhooks?environment=int", nil, member)
	if strings.TrimSpace(none.Body.String()) != `<p class="govuk-body" tabindex="-1" autofocus>There are no webhooks to show.</p>` {
		t.Errorf("an environment with no webhooks is answered with %q, want one sentence that takes the focus", none.Body.String())
	}

	// htmx asking for a page to put back for Back or Forward needs all of it.
	restore := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks?environment=dev01", nil)
	restore.Header.Set("HX-Request", "true")
	restore.Header.Set("HX-History-Restore-Request", "true")
	restore.AddCookie(member)
	restored := httptest.NewRecorder()
	routes.ServeHTTP(restored, restore)
	if restored.Code != http.StatusOK || !wholePage(restored) || strings.Contains(restored.Body.String(), "autofocus") {
		t.Errorf("a page for Back: status = %d, want 200 with the whole page", restored.Code)
	}

	if refusals := logLines(t, logs, "a query returned a webhook the policy refuses"); len(refusals) != 0 {
		t.Errorf("the policy refused %d rows, want 0 because the query filters by team", len(refusals))
	}
}

func TestWebhookListEscapesTheEnvironmentItIsFilteredTo(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	const attack = `"><script>alert(1)</script>`
	if _, err := db.ExecContext(t.Context(), "UPDATE environments SET name = ? WHERE name = 'dev01'", attack); err != nil {
		t.Fatalf("rename the environment: %v", err)
	}

	for name, response := range map[string]*httptest.ResponseRecorder{
		"the page":       send(t, routes, http.MethodGet, "/webhooks?environment="+url.QueryEscape(attack), nil, member),
		"the list alone": sendHTMX(t, routes, http.MethodGet, "/webhooks?environment="+url.QueryEscape(attack), nil, member),
	} {
		body := response.Body.String()

		if response.Code != http.StatusOK || !strings.Contains(body, memberTeamURLs[0]) {
			t.Errorf("%s: status = %d, want 200 with the webhook in that environment", name, response.Code)
		}
		if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "MOT team, &#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt; only") {
			t.Errorf("%s: the environment's name is not shown escaped", name)
		}
	}
}
