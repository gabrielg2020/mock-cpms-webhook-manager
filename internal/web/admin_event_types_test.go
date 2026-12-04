package web

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

// eventTypeRows is everything the event types table holds, in the order it was added, for
// seeing whether a request changed anything.
func eventTypeRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var rows sql.NullString
	err := db.QueryRowContext(t.Context(), `
		SELECT group_concat(code || ' [' || description || '] v' || version, ', ')
		FROM (SELECT code, description, version FROM event_types ORDER BY id)`).Scan(&rows)
	if err != nil {
		t.Fatalf("read the event types: %v", err)
	}
	return rows.String
}

const (
	seededEventTypes = "payment.succeeded [A payment was taken] v1, payment.failed [A payment was declined or abandoned] v1, " +
		"refund.succeeded [A refund was paid] v1, refund.failed [A refund could not be paid] v1"
	newEventType = ", payment.disputed [A payment was disputed] v1"
)

func eventTypePath(t *testing.T, db *sql.DB, code string) string {
	t.Helper()
	return eventTypesPath + "/" + eventValue(t, db, code)
}

func eventTypeID(t *testing.T, db *sql.DB, code string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(eventValue(t, db, code), 10, 64)
	if err != nil {
		t.Fatalf("read the ID of %s: %v", code, err)
	}
	return id
}

// eventTypeRequest is a form that adds an event type the seed does not have.
func eventTypeRequest() url.Values {
	return url.Values{"code": {"payment.disputed"}, "description": {"A payment was disputed"}}
}

func eventTypeChange(version int) url.Values {
	return url.Values{"version": {strconv.Itoa(version)}, "description": {"A payment did not go through"}}
}

// addUnusedEventType adds an event type no webhook is subscribed to, and returns its address.
func addUnusedEventType(t *testing.T, db *sql.DB) string {
	t.Helper()
	execute(t, db, "INSERT INTO event_types (code, description) VALUES ('payment.disputed', 'A payment was disputed')")
	return eventTypePath(t, db, "payment.disputed")
}

func TestEventTypeListShowsEveryEventTypeAndItsUse(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	unused := addUnusedEventType(t, db)

	response := send(t, routes, http.MethodGet, eventTypesPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	last := -1
	for _, row := range []struct {
		code        string
		description string
		webhooks    string
	}{
		{code: "payment.disputed", description: "A payment was disputed", webhooks: "0"},
		{code: "payment.failed", description: "A payment was declined or abandoned", webhooks: "3"},
		{code: "payment.succeeded", description: "A payment was taken", webhooks: "5"},
		{code: "refund.failed", description: "A refund could not be paid", webhooks: "2"},
		{code: "refund.succeeded", description: "A refund was paid", webhooks: "3"},
	} {
		path := eventTypePath(t, db, row.code)
		found := strings.Index(body, `<th scope="row" class="govuk-table__header">`+row.code+`</th>`)
		if found < last {
			t.Errorf("%s is missing or out of order", row.code)
		}
		last = found
		rest := body[max(found, 0):]
		rest = rest[:strings.Index(rest, "</tr>")]
		for what, want := range map[string]string{
			"its description":  `<td class="govuk-table__cell">` + row.description + `</td>`,
			"its webhooks":     `<td class="govuk-table__cell govuk-table__cell--numeric">` + row.webhooks + `</td>`,
			"a link to change": `href="` + path + `/edit">Change<span class="govuk-visually-hidden"> the ` + row.code + ` event type</span></a>`,
		} {
			if !strings.Contains(rest, want) {
				t.Errorf("%s: the row does not show %s", row.code, what)
			}
		}
		if got := strings.Contains(rest, `href="`+path+`/delete"`); got != (path == unused) {
			t.Errorf("%s: link to delete shown = %t, want %t", row.code, got, path == unused)
		}
	}
	for what, want := range map[string]string{
		"a button to add one": `<a href="/admin/event-types/new" role="button"`,
		"the way back":        `<a href="/admin" class="govuk-back-link">`,
		"a box that scrolls":  `<div class="app-table-scroll" role="region" aria-label="Event types" tabindex="0">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, `<th scope="row"`) != 5 || strings.Contains(body, "govuk-notification-banner") {
		t.Error("the page does not list five event types, or shows a message when nothing was done")
	}
}

func TestEventTypeListWithNothingToShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "DELETE FROM webhook_events; DELETE FROM event_types")

	body := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String()

	if !strings.Contains(body, "There are no event types") || strings.Contains(body, "govuk-table") {
		t.Error("the page does not say there are none, or shows an empty table")
	}
}

func TestAnAdminAddsAnEventType(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	page := send(t, routes, http.MethodGet, eventTypesPath+"/new", nil, admin).Body.String()
	for what, want := range map[string]string{
		"where it posts to":   `<form method="post" action="/admin/event-types/new"`,
		"a code field":        `id="code" name="code" type="text" value=""`,
		"a description field": `id="description" name="description" type="text" value=""`,
		"the way back":        `<a href="/admin/event-types" class="govuk-back-link">`,
		"that a code is kept": "so it cannot be changed later",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the form does not show %s", what)
		}
	}
	if strings.Contains(page, "govuk-error-summary") || strings.Contains(page, `name="version"`) {
		t.Error("the form shows errors before anything was sent, or carries a version")
	}

	form := url.Values{"code": {" payment.disputed "}, "description": {"  A payment was disputed "}}
	response := send(t, routes, http.MethodPost, eventTypesPath+"/new", form, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != eventTypesPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), eventTypesPath)
	}
	if got := eventTypeRows(t, db); got != seededEventTypes+newEventType {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "event_type.created", entity: "event_type", entityID: eventTypeID(t, db, "payment.disputed"), detail: `{"event_type":"payment.disputed"}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if created := logLines(t, logs, "event type created"); len(created) != 1 || created[0]["user_id"] == nil || created[0]["event_type_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the event type", created)
	}

	first := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Event type payment.disputed added") || !strings.Contains(first, ">payment.disputed</th>") {
		t.Error("the list does not say the event type was added and show it")
	}
	if second := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String(); strings.Contains(second, "Event type payment.disputed added") {
		t.Error("the message is shown a second time")
	}

	offered := send(t, routes, http.MethodGet, "/webhooks/new", nil, member).Body.String()
	if !strings.Contains(offered, ">payment.disputed</label>") || !strings.Contains(offered, ">A payment was disputed</div>") {
		t.Error("someone adding a webhook is not offered the new event type")
	}
}

func TestAddingAnEventTypeAcceptsTheLongestCodeAndDescription(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	// 120 characters that are 240 bytes, so the limit is on characters.
	description := strings.Repeat("é", maxEventTypeDescriptionLength)

	for _, code := range []string{strings.Repeat("a", 24) + "." + strings.Repeat("b", 25), "card_payment.part_refunded", "a.b"} {
		form := url.Values{"code": {code}, "description": {description}}

		if response := send(t, routes, http.MethodPost, eventTypesPath+"/new", form, admin); response.Code != http.StatusSeeOther {
			t.Errorf("%q: status = %d, want 303", code, response.Code)
		}
		if count(t, db, "SELECT COUNT(*) FROM event_types WHERE code = ? AND description = ?", code, description) != 1 {
			t.Errorf("%q was not stored", code)
		}
	}
}

func TestAddingAnEventTypeReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	const badCode = "Code must be two words joined by a full stop, like payment.succeeded, using only lowercase letters and underscores"
	testCases := map[string]struct {
		field string
		value []string
		want  string
	}{
		"no code":                         {field: "code", value: nil, want: "Enter a code"},
		"a code of spaces":                {field: "code", value: []string{"  "}, want: "Enter a code"},
		"one word":                        {field: "code", value: []string{"payment"}, want: badCode},
		"three words":                     {field: "code", value: []string{"payment.card.failed"}, want: badCode},
		"nothing before the full stop":    {field: "code", value: []string{".failed"}, want: badCode},
		"nothing after the full stop":     {field: "code", value: []string{"payment."}, want: badCode},
		"a capital letter":                {field: "code", value: []string{"Payment.failed"}, want: badCode},
		"a number":                        {field: "code", value: []string{"payment.3ds_failed"}, want: badCode},
		"a hyphen":                        {field: "code", value: []string{"card-payment.failed"}, want: badCode},
		"a space inside":                  {field: "code", value: []string{"payment. failed"}, want: badCode},
		"a word that starts underscored":  {field: "code", value: []string{"payment._failed"}, want: badCode},
		"a letter that is not a to z":     {field: "code", value: []string{"payment.échec"}, want: badCode},
		"markup":                          {field: "code", value: []string{"<b>a</b>.b"}, want: badCode},
		"a code of 51 characters":         {field: "code", value: []string{strings.Repeat("a", 25) + "." + strings.Repeat("b", 25)}, want: "Code must be 50 characters or fewer"},
		"no description":                  {field: "description", value: nil, want: "Enter a description"},
		"a description of spaces":         {field: "description", value: []string{"   "}, want: "Enter a description"},
		"a description of 121 characters": {field: "description", value: []string{strings.Repeat("a", 121)}, want: "Description must be 120 characters or fewer"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := eventTypeRequest()
			form[testCase.field] = testCase.value

			response := send(t, routes, http.MethodPost, eventTypesPath+"/new", form, admin)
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
			if !strings.Contains(body, "<title>Error: Add an event type") {
				t.Error("the page title does not start with Error")
			}
			if testCase.field != "code" && !strings.Contains(body, `name="code" type="text" value="payment.disputed"`) {
				t.Error("the form lost the code that was typed")
			}
			if testCase.field != "description" && !strings.Contains(body, `name="description" type="text" value="A payment was disputed"`) {
				t.Error("the form lost the description that was typed")
			}
			if strings.Contains(body, "<b>a</b>") {
				t.Error("the form shows what was typed without escaping it")
			}
			if eventTypeRows(t, db) != seededEventTypes || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestAddingAnEventTypeListsProblemsInPageOrder(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodPost, eventTypesPath+"/new", url.Values{}, admin).Body.String()

	code := strings.Index(body, `<li><a href="#code">`)
	description := strings.Index(body, `<li><a href="#description">`)
	if code < 0 || code > description {
		t.Error("the summary does not list the code, then the description")
	}
}

func TestAddingAnEventTypeThatAlreadyExists(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	form := eventTypeRequest()
	form.Set("code", "refund.failed")

	response := send(t, routes, http.MethodPost, eventTypesPath+"/new", form, admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, `<li><a href="#code">An event type with the code refund.failed already exists</a></li>`) {
		t.Error("the page does not say the code is taken")
	}
	if !strings.Contains(body, `name="description" type="text" value="A payment was disputed"`) {
		t.Error("the form lost the description that was typed")
	}
	if eventTypeRows(t, db) != seededEventTypes || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

func TestEditPageShowsTheEventTypeAsItIs(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := eventTypePath(t, db, "payment.failed")

	response := send(t, routes, http.MethodGet, path+"/edit", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"which event type":   `<span class="govuk-caption-l">payment.failed</span>`,
		"where it posts to":  `<form method="post" action="` + path + `/edit"`,
		"the version":        `<input type="hidden" name="version" value="1">`,
		"the description":    `name="description" type="text" value="A payment was declined or abandoned"`,
		"why the code stays": "The code cannot be changed",
		"the heading":        "Change event type</h1>",
		"the way back":       `<a href="/admin/event-types" class="govuk-back-link">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, `name="code"`) || strings.Contains(body, "govuk-error-summary") {
		t.Error("the page lets the code be changed, or shows errors before anything was sent")
	}
}

func TestAnAdminChangesAnEventTypesDescription(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := eventTypePath(t, db, "payment.failed")
	form := eventTypeChange(1)
	// The form has no code field, so one that arrives was not sent by the form.
	form.Set("code", "payment.declined")

	response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != eventTypesPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), eventTypesPath)
	}
	want := strings.Replace(seededEventTypes, "payment.failed [A payment was declined or abandoned] v1", "payment.failed [A payment did not go through] v2", 1)
	if got := eventTypeRows(t, db); got != want {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	wantEntry := auditRecorded{
		action: "event_type.updated", entity: "event_type", entityID: eventTypeID(t, db, "payment.failed"), detail: `{"event_type":"payment.failed"}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != wantEntry || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, wantEntry)
	}
	if changed := logLines(t, logs, "event type changed"); len(changed) != 1 || changed[0]["user_id"] == nil || changed[0]["event_type_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the event type", changed)
	}

	first := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String()
	if !strings.Contains(first, "Event type payment.failed changed") || !strings.Contains(first, ">A payment did not go through</td>") {
		t.Error("the list does not say the event type was changed and show its new description")
	}
	if second := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String(); strings.Contains(second, "Event type payment.failed changed") {
		t.Error("the message is shown a second time")
	}
	if webhook := send(t, routes, http.MethodGet, webhookPath(t, db, memberTeam, "dev01"), nil, admin).Body.String(); !strings.Contains(webhook, "payment.failed: A payment did not go through") {
		t.Error("a webhook subscribed to the event type does not show its new description")
	}
}

func TestChangingAnEventTypeReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := eventTypePath(t, db, "payment.failed")

	for name, testCase := range map[string]struct {
		value []string
		want  string
	}{
		"no description":          {value: nil, want: "Enter a description"},
		"one that is too long":    {value: []string{strings.Repeat("a", 121)}, want: "Description must be 120 characters or fewer"},
		"a description of spaces": {value: []string{" "}, want: "Enter a description"},
	} {
		t.Run(name, func(t *testing.T) {
			form := eventTypeChange(1)
			form["description"] = testCase.value

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#description">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the description", testCase.want)
			}
			if !strings.Contains(body, "<title>Error: Change the payment.failed event type") || !strings.Contains(body, `<span class="govuk-caption-l">payment.failed</span>`) {
				t.Error("the page does not say which event type, with a title that starts with Error")
			}
			if !strings.Contains(body, `<input type="hidden" name="version" value="1">`) {
				t.Error("the form lost the version it was drawn from")
			}
			if eventTypeRows(t, db) != seededEventTypes || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

func TestChangingAnEventTypeSomeoneElseHasChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := eventTypePath(t, db, "payment.failed")
	execute(t, db, "UPDATE event_types SET description = 'Changed by someone else', version = version + 1 WHERE code = 'payment.failed'")
	theirs := eventTypeRows(t, db)

	response := send(t, routes, http.MethodPost, path+"/edit", eventTypeChange(1), admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "Someone else changed this event type") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say someone else changed the event type")
	}
	if !strings.Contains(body, `name="description" type="text" value="Changed by someone else"`) || strings.Contains(body, "A payment did not go through") {
		t.Error("the form does not show the description as it is now, without what was typed")
	}
	if !strings.Contains(body, `<input type="hidden" name="version" value="2">`) {
		t.Error("the form does not carry the new version")
	}
	if eventTypeRows(t, db) != theirs || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the other person's change was overwritten, or a change was recorded")
	}

	// Having seen the new version, the administrator can make their change again.
	if response := send(t, routes, http.MethodPost, path+"/edit", eventTypeChange(2), admin); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM event_types WHERE code = 'payment.failed' AND description = 'A payment did not go through' AND version = 3") != 1 {
		t.Errorf("after the second attempt: %q", eventTypeRows(t, db))
	}
}

func TestChangingAnEventTypeWithoutAUsableVersion(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := eventTypePath(t, db, "payment.failed")

	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			form := eventTypeChange(1)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if eventTypeRows(t, db) != seededEventTypes {
				t.Error("the event type was changed")
			}
		})
	}
}

func TestEventTypePagesForOneThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	missing := send(t, routes, http.MethodGet, "/no-such-page", nil, admin).Body.String()
	existing := eventValue(t, db, "payment.failed")

	for _, id := range []string{"999999", "0", "-1", "abc", "0" + existing, "+" + existing, existing + ".0", "99999999999999999999"} {
		for _, page := range []string{"/edit", "/delete"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				var form url.Values
				if method == http.MethodPost {
					form = eventTypeChange(1)
				}

				response := send(t, routes, method, eventTypesPath+"/"+id+page, form, admin)

				if response.Code != http.StatusNotFound || response.Body.String() != missing {
					t.Errorf("%s %s%s: status = %d, want the 404 page", method, id, page, response.Code)
				}
			}
		}
	}
	if eventTypeRows(t, db) != seededEventTypes || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was changed")
	}
}

func TestAnAdminDeletesAnEventType(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addUnusedEventType(t, db)
	id := eventTypeID(t, db, "payment.disputed")

	page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	for what, want := range map[string]string{
		"the question":      "Are you sure you want to delete the payment.disputed event type?</h1>",
		"its description":   `<dd class="govuk-summary-list__value">A payment was disputed</dd>`,
		"where it posts to": `<form method="post" action="` + path + `/delete"`,
		"a warning button":  `class="govuk-button govuk-button--warning"`,
		"a way out":         `<a class="govuk-link" href="/admin/event-types">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if eventTypeRows(t, db) != seededEventTypes+newEventType {
		t.Fatal("opening the page deleted something")
	}

	response := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != eventTypesPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), eventTypesPath)
	}
	if got := eventTypeRows(t, db); got != seededEventTypes {
		t.Errorf("left %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "event_type.deleted", entity: "event_type", entityID: id, detail: `{"event_type":"payment.disputed"}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if deleted := logLines(t, logs, "event type deleted"); len(deleted) != 1 || deleted[0]["user_id"] == nil || deleted[0]["event_type_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the event type", deleted)
	}

	list := send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String()
	if !strings.Contains(list, "Event type payment.disputed deleted") || strings.Contains(list, ">payment.disputed</th>") {
		t.Error("the list does not say the event type was deleted, or still shows it")
	}
	if again := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin); again.Code != http.StatusNotFound {
		t.Errorf("deleting it a second time: status = %d, want 404", again.Code)
	}
}

func TestAnEventTypeWithSubscribersCannotBeDeleted(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "DELETE FROM webhook_events WHERE event_type_id = (SELECT id FROM event_types WHERE code = 'refund.failed') AND webhook_id > (SELECT MIN(id) FROM webhooks)")
	before := eventTypeRows(t, db)

	for code, howMany := range map[string]string{"payment.succeeded": "5 webhooks are subscribed to this event type", "refund.failed": "1 webhook is subscribed to this event type"} {
		path := eventTypePath(t, db, code)

		page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
		attempt := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)

		if page.Code != http.StatusOK || attempt.Code != http.StatusConflict {
			t.Errorf("%s: the page answered %d and the attempt %d, want 200 and 409", code, page.Code, attempt.Code)
		}
		for what, body := range map[string]string{"the page": page.Body.String(), "the attempt": attempt.Body.String()} {
			if !strings.Contains(body, "You cannot delete the "+code+" event type</h1>") || !strings.Contains(body, howMany) {
				t.Errorf("%s, %s: does not say the event type cannot be deleted and why", code, what)
			}
			if strings.Contains(body, "<form") || strings.Contains(body, "govuk-button--warning") {
				t.Errorf("%s, %s: offers a button to delete it", code, what)
			}
		}
	}
	if eventTypeRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("an event type was deleted, or a deletion was recorded")
	}
	if len(logLines(t, logs, "event type deleted")) != 0 {
		t.Error("a deletion was logged")
	}
}

// The statements refuse on their own, whatever the page checked first, and the database
// refuses a delete that has no such condition at all.
func TestEventTypeStatementsOnlyActOnTheRowThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	execute(t, db, "INSERT INTO event_types (code, description) VALUES ('payment.disputed', 'A payment was disputed')")
	unused := eventTypeID(t, db, "payment.disputed")
	used := eventTypeID(t, db, "payment.failed")
	before := eventTypeRows(t, db)

	updates := map[string]store.UpdateEventTypeDescriptionParams{
		"an earlier version": {Description: "Changed", ID: used, Version: 0},
		"a later version":    {Description: "Changed", ID: used, Version: 2},
		"another ID":         {Description: "Changed", ID: 999999, Version: 1},
	}
	for name, arg := range updates {
		if changed, err := queries.UpdateEventTypeDescription(t.Context(), arg); err != nil || changed != 0 {
			t.Errorf("update with %s: changed %d rows (error %v), want none", name, changed, err)
		}
	}
	deletes := map[string]store.DeleteEventTypeParams{
		"another code":             {ID: unused, Code: "payment.failed"},
		"one that has subscribers": {ID: used, Code: "payment.failed"},
	}
	for name, arg := range deletes {
		if deleted, err := queries.DeleteEventType(t.Context(), arg); err != nil || deleted != 0 {
			t.Errorf("delete with %s: deleted %d rows (error %v), want none", name, deleted, err)
		}
	}
	if _, err := db.ExecContext(t.Context(), "DELETE FROM event_types WHERE id = ?", used); err == nil {
		t.Error("the database let an event type with subscribers be deleted")
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE event_types SET code = 'payment.failed' WHERE id = ?", unused); err == nil {
		t.Error("the database let two event types have the same code")
	}
	if eventTypeRows(t, db) != before {
		t.Fatal("a statement that should have matched nothing changed an event type")
	}

	if deleted, err := queries.DeleteEventType(t.Context(), store.DeleteEventTypeParams{ID: unused, Code: "payment.disputed"}); err != nil || deleted != 1 {
		t.Errorf("the unused event type itself: deleted %d rows (error %v), want 1", deleted, err)
	}
}

func TestAMemberCannotManageEventTypes(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := addUnusedEventType(t, db)
	before := eventTypeRows(t, db)

	attempts := []struct {
		method string
		target string
		form   url.Values
	}{
		{http.MethodGet, eventTypesPath, nil},
		{http.MethodGet, eventTypesPath + "/new", nil},
		{http.MethodPost, eventTypesPath + "/new", url.Values{"code": {"refund.requested"}, "description": {"A refund was asked for"}}},
		{http.MethodGet, path + "/edit", nil},
		{http.MethodPost, path + "/edit", eventTypeChange(1)},
		{http.MethodGet, path + "/delete", nil},
		{http.MethodPost, path + "/delete", url.Values{}},
	}
	for _, attempt := range attempts {
		response := send(t, routes, attempt.method, attempt.target, attempt.form, member)
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s %s: status = %d, want the 403 page", attempt.method, attempt.target, response.Code)
		}
		if strings.Contains(body, "payment.disputed") || strings.Contains(body, "<form") {
			t.Errorf("%s %s: the refusal shows part of the page", attempt.method, attempt.target)
		}
	}
	if eventTypeRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a member changed an event type")
	}
	if len(logLines(t, logs, "access denied")) != len(attempts) {
		t.Error("the refusals were not each logged")
	}
}

// The row and its audit entry are written together or not at all.
func TestEventTypeChangesAreAllOrNothing(t *testing.T) {
	testCases := map[string]struct {
		page string
		form url.Values
	}{
		"adding":   {page: "/new", form: url.Values{"code": {"refund.requested"}, "description": {"A refund was asked for"}}},
		"changing": {page: "/%s/edit", form: eventTypeChange(1)},
		"deleting": {page: "/%s/delete", form: url.Values{}},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addUnusedEventType(t, db)
			target := eventTypesPath + strings.Replace(testCase.page, "%s", eventValue(t, db, "payment.disputed"), 1)
			execute(t, db, "DROP TABLE audit_log")

			response := send(t, routes, http.MethodPost, target, testCase.form, admin)

			if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if eventTypeRows(t, db) != seededEventTypes+newEventType {
				t.Error("the change was kept although it could not be recorded")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

func TestEventTypePagesReportADatabaseFailure(t *testing.T) {
	const (
		noTable  = "DROP TABLE webhook_events; DROP TABLE event_types"
		noInsert = "CREATE TRIGGER refuse BEFORE INSERT ON event_types BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noUpdate = "CREATE TRIGGER refuse BEFORE UPDATE ON event_types BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noDelete = "CREATE TRIGGER refuse BEFORE DELETE ON event_types BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
	)
	testCases := map[string]struct {
		method        string
		page          string
		form          url.Values
		breakDatabase string
	}{
		"the list":        {method: http.MethodGet, page: "", breakDatabase: noTable},
		"the change page": {method: http.MethodGet, page: "/%s/edit", breakDatabase: noTable},
		"the delete page": {method: http.MethodGet, page: "/%s/delete", breakDatabase: noTable},
		"adding":          {method: http.MethodPost, page: "/new", form: url.Values{"code": {"refund.requested"}, "description": {"A refund was asked for"}}, breakDatabase: noInsert},
		"changing":        {method: http.MethodPost, page: "/%s/edit", form: eventTypeChange(1), breakDatabase: noUpdate},
		"deleting":        {method: http.MethodPost, page: "/%s/delete", form: url.Values{}, breakDatabase: noDelete},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addUnusedEventType(t, db)
			target := eventTypesPath + strings.Replace(testCase.page, "%s", eventValue(t, db, "payment.disputed"), 1)
			execute(t, db, testCase.breakDatabase)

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

// eventTypeGoneBeforeItIsDrawnAgain finds an event type once, then says it has gone.
type eventTypeGoneBeforeItIsDrawnAgain struct {
	store.Querier
	remaining *int
}

func (queries eventTypeGoneBeforeItIsDrawnAgain) GetEventTypeUse(ctx context.Context, id int64) (store.GetEventTypeUseRow, error) {
	if *queries.remaining == 0 {
		return store.GetEventTypeUseRow{}, sql.ErrNoRows
	}
	*queries.remaining--
	return queries.Querier.GetEventTypeUse(ctx, id)
}

// The form is out of date and, by the time the page is drawn again, the event type has been deleted.
func TestAnEventTypeThatWasChangedAndThenDeleted(t *testing.T) {
	for name, page := range map[string]string{"changing": "/edit", "deleting": "/delete"} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			found := 1
			app.queries = eventTypeGoneBeforeItIsDrawnAgain{Querier: app.queries, remaining: &found}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			// payment.failed has subscribers, so the delete is refused and the page is drawn again.
			target := eventTypePath(t, db, "payment.failed") + page

			response := send(t, routes, http.MethodPost, target, eventTypeChange(7), admin)

			if response.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", response.Code)
			}
		})
	}
}

func TestEventTypeChangesFromAnotherSiteAreRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addUnusedEventType(t, db)
	before := eventTypeRows(t, db)

	for target, form := range map[string]url.Values{
		eventTypesPath + "/new": {"code": {"refund.requested"}, "description": {"A refund was asked for"}},
		path + "/edit":          eventTypeChange(1),
		path + "/delete":        {},
	} {
		if response := postFromAnotherSite(t, routes, target, form, admin); response.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", target, response.Code)
		}
	}
	if eventTypeRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a request from another site changed an event type")
	}
}

func TestAnOversizedEventTypeFormIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for target, form := range map[string]url.Values{
		eventTypesPath + "/new":                          eventTypeRequest(),
		eventTypePath(t, db, "payment.failed") + "/edit": eventTypeChange(1),
	} {
		form.Set("padding", strings.Repeat("a", maxFormBytes))

		if response := send(t, routes, http.MethodPost, target, form, admin); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, response.Code)
		}
	}
	if eventTypeRows(t, db) != seededEventTypes {
		t.Error("an oversized form changed an event type")
	}
}

// A description is free text, so it is the one thing here an administrator can put markup in.
func TestEventTypePagesEscapeADescription(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const description = `<script>alert("x")</script>`
	added := send(t, routes, http.MethodPost, eventTypesPath+"/new", url.Values{"code": {"payment.disputed"}, "description": {description}}, admin)
	if added.Code != http.StatusSeeOther {
		t.Fatalf("add the event type: status = %d, want 303", added.Code)
	}
	path := eventTypePath(t, db, "payment.disputed")

	pages := map[string]string{
		"the list":             send(t, routes, http.MethodGet, eventTypesPath, nil, admin).Body.String(),
		"the change page":      send(t, routes, http.MethodGet, path+"/edit", nil, admin).Body.String(),
		"the delete page":      send(t, routes, http.MethodGet, path+"/delete", nil, admin).Body.String(),
		"the add webhook page": send(t, routes, http.MethodGet, "/webhooks/new", nil, admin).Body.String(),
	}
	for what, body := range pages {
		if strings.Contains(body, "<script>alert") {
			t.Errorf("%s shows the description without escaping it", what)
		}
		if !strings.Contains(body, "&lt;script&gt;alert") {
			t.Errorf("%s does not show the description at all", what)
		}
	}
}

func TestAuditLogDescribesChangesToEventTypes(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	added := send(t, routes, http.MethodPost, eventTypesPath+"/new", eventTypeRequest(), admin)
	path := eventTypePath(t, db, "payment.disputed")
	changed := send(t, routes, http.MethodPost, path+"/edit", eventTypeChange(1), admin)
	deleted := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)
	if added.Code != http.StatusSeeOther || changed.Code != http.StatusSeeOther || deleted.Code != http.StatusSeeOther {
		t.Fatalf("add, change and delete: status = %d, %d and %d, want 303 for each", added.Code, changed.Code, deleted.Code)
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	third := strings.Index(body, "Deleted an event type: payment.disputed</td>")
	second := strings.Index(body, "Changed an event type: payment.disputed</td>")
	first := strings.Index(body, "Added an event type: payment.disputed</td>")
	if third < 0 || second < third || first < second {
		t.Error("the audit log does not describe the three changes, newest first")
	}

	filtered := send(t, routes, http.MethodGet, auditPath+"?action=event_type.deleted", nil, admin).Body.String()
	if strings.Count(filtered, auditRow) != 1 || !strings.Contains(filtered, `<option value="event_type.deleted" selected>Deleted an event type</option>`) {
		t.Error("the audit log cannot be filtered to deleted event types")
	}
}
