package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const (
	auditPath = "/admin/audit"
	// auditRow starts every entry's row, and nothing else on the page.
	auditRow = `<td class="govuk-table__cell"><time datetime="`
)

// addAuditEntries records that the member did action to their dev01 webhook, quantity
// times. Each entry's request ID gives its place in the log: request-001 is the oldest.
func addAuditEntries(t *testing.T, db *sql.DB, quantity int, action string) {
	t.Helper()
	const insert = `
		INSERT INTO audit_log (user_id, action, entity, entity_id, detail, ip_address, request_id)
		VALUES ((SELECT id FROM users WHERE email = ?), ?, 'webhook', 1, '{"team":"MOT","environment":"dev01"}', '203.0.113.7',
		        printf('request-%03d', (SELECT COUNT(*) FROM audit_log) + 1))`
	for range quantity {
		if _, err := db.ExecContext(t.Context(), insert, seed.MemberEmail, action); err != nil {
			t.Fatalf("add an audit entry: %v", err)
		}
	}
}

func auditEntries(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, "SELECT COUNT(*) FROM audit_log")
}

func TestAuditLogShowsAnAdminWhatWasDone(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	viewed := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)
	rotated := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member)
	if viewed.Code != http.StatusOK || rotated.Code != http.StatusSeeOther {
		t.Fatalf("view and rotate: status = %d and %d, want 200 and 303", viewed.Code, rotated.Code)
	}

	response := send(t, routes, http.MethodGet, auditPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	rotation := strings.Index(body, "Rotated a signing secret: MOT webhook for dev01")
	view := strings.Index(body, "Viewed a signing secret: MOT webhook for dev01")
	if rotation < 0 || view < 0 || rotation > view {
		t.Error("the page does not list the view and the rotation, newest first")
	}
	var recordedAt string
	if err := db.QueryRowContext(t.Context(), "SELECT created_at FROM audit_log WHERE action = 'webhook.secret_rotated'").Scan(&recordedAt); err != nil {
		t.Fatalf("read when the rotation was recorded: %v", err)
	}
	for what, want := range map[string]string{
		"who":                    `<td class="govuk-table__cell">` + seed.MemberEmail + `</td>`,
		"where from":             `<td class="govuk-table__cell">192.0.2.1</td>`,
		"when":                   `<time datetime="` + recordedAt + `">` + displayTime(recordedAt) + `</time>`,
		"the view's request":     `<code class="app-secret">` + viewed.Header().Get("X-Request-Id") + `</code>`,
		"the rotation's request": `<code class="app-secret">` + rotated.Header().Get("X-Request-Id") + `</code>`,
		"how many there are":     "Showing 1 to 2 of 2 entries",
		"the way back":           `<a href="/admin" class="govuk-back-link">`,
		"a box that scrolls":     `<div class="app-table-scroll" role="region" aria-label="Audit log entries" tabindex="0">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, auditRow) != 2 || strings.Contains(body, "govuk-pagination") {
		t.Error("the page does not show exactly the two entries on one page")
	}
	for _, action := range auditActions {
		if !strings.Contains(body, `<option value="`+action.Code+`">`+action.Label+`</option>`) {
			t.Errorf("the filter does not offer %q", action.Label)
		}
	}
	if strings.Contains(body, storedSecret(t, db, path)) {
		t.Error("the page shows a signing secret")
	}
	if auditEntries(t, db) != 2 {
		t.Error("reading the log added to it")
	}
}

func TestAuditLogWithNothingRecorded(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodGet, auditPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK || !strings.Contains(body, "Nothing has been recorded yet.") {
		t.Errorf("status = %d, want 200 saying nothing has been recorded", response.Code)
	}
	if strings.Contains(body, "govuk-table") || strings.Contains(body, "govuk-pagination") || strings.Contains(body, "Showing") {
		t.Error("the page shows a table, a count or other pages with nothing to list")
	}
}

func TestAuditLogIsInPages(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 120, "webhook.test_event_sent")

	testCases := map[string]struct {
		target  string
		shows   []string
		without []string
		rows    int
	}{
		"the first page": {
			target:  auditPath,
			shows:   []string{"Showing 1 to 50 of 120 entries", "Page 1 of 3", ">request-120<", ">request-071<", `href="/admin/audit?page=2" rel="next"`},
			without: []string{">request-070<", `rel="prev"`},
			rows:    50,
		},
		"the first page, asked for by number": {
			target:  auditPath + "?page=1",
			shows:   []string{"Showing 1 to 50 of 120 entries", ">request-120<"},
			without: []string{">request-070<"},
			rows:    50,
		},
		"the second page": {
			target:  auditPath + "?page=2",
			shows:   []string{"Showing 51 to 100 of 120 entries", "Page 2 of 3", ">request-070<", ">request-021<", `href="/admin/audit" rel="prev"`, `href="/admin/audit?page=3" rel="next"`},
			without: []string{">request-071<", ">request-020<"},
			rows:    50,
		},
		"the last page": {
			target:  auditPath + "?page=3",
			shows:   []string{"Showing 101 to 120 of 120 entries", "Page 3 of 3", ">request-020<", ">request-001<", `href="/admin/audit?page=2" rel="prev"`},
			without: []string{">request-021<", `rel="next"`},
			rows:    20,
		},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			response := send(t, routes, http.MethodGet, testCase.target, nil, admin)
			body := response.Body.String()

			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			for _, want := range testCase.shows {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not contain %s", want)
				}
			}
			for _, unwanted := range testCase.without {
				if strings.Contains(body, unwanted) {
					t.Errorf("the page contains %s", unwanted)
				}
			}
			if rows := strings.Count(body, auditRow); rows != testCase.rows {
				t.Errorf("the page lists %d entries, want %d", rows, testCase.rows)
			}
		})
	}

	first := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()
	if strings.Index(first, ">request-120<") > strings.Index(first, ">request-119<") {
		t.Error("the newest entry is not first")
	}
}

func TestAuditLogHasNoSecondPageUntilItIsNeeded(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 50, "webhook.updated")

	full := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()
	if !strings.Contains(full, "Showing 1 to 50 of 50 entries") || strings.Contains(full, "govuk-pagination") {
		t.Error("fifty entries are not shown on one page with no other page offered")
	}
	if beyond := send(t, routes, http.MethodGet, auditPath+"?page=2", nil, admin); beyond.Code != http.StatusNotFound {
		t.Errorf("a second page of fifty entries: status = %d, want 404", beyond.Code)
	}

	addAuditEntries(t, db, 1, "webhook.updated")

	first := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()
	second := send(t, routes, http.MethodGet, auditPath+"?page=2", nil, admin).Body.String()
	if !strings.Contains(first, `rel="next"`) || strings.Count(first, auditRow) != 50 {
		t.Error("with fifty-one entries the first page does not hold fifty and offer the next")
	}
	if !strings.Contains(second, "Showing 51 to 51 of 51 entries") || strings.Count(second, auditRow) != 1 || !strings.Contains(second, ">request-001<") {
		t.Error("with fifty-one entries the second page does not hold the oldest one")
	}
}

func TestAuditLogRefusesAPageThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	if empty := send(t, routes, http.MethodGet, auditPath+"?page=2", nil, admin); empty.Code != http.StatusNotFound {
		t.Errorf("the second page of an empty log: status = %d, want 404", empty.Code)
	}

	addAuditEntries(t, db, 120, "webhook.created")
	for name, query := range map[string]string{
		"one past the last":   "page=4",
		"zero":                "page=0",
		"below zero":          "page=-1",
		"letters":             "page=abc",
		"a leading zero":      "page=01",
		"a decimal":           "page=1.0",
		"a plus sign":         "page=%2B1",
		"a space":             "page=+1",
		"empty":               "page=",
		"given twice":         "page=2&page=3",
		"the largest number":  "page=9223372036854775807",
		"too large to be one": "page=99999999999999999999",
	} {
		t.Run(name, func(t *testing.T) {
			response := send(t, routes, http.MethodGet, auditPath+"?"+query, nil, admin)

			if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "Page not found") {
				t.Errorf("status = %d, want the 404 page", response.Code)
			}
			if strings.Contains(response.Body.String(), "request-") {
				t.Error("the refusal lists entries")
			}
		})
	}
}

func TestAuditLogCanShowOneAction(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 30, "webhook.secret_viewed")
	addAuditEntries(t, db, 5, "webhook.secret_rotated")
	addAuditEntries(t, db, 30, "webhook.secret_viewed")

	first := send(t, routes, http.MethodGet, auditPath+"?action=webhook.secret_viewed", nil, admin).Body.String()
	for what, want := range map[string]string{
		"how many there are":  "Showing 1 to 50 of 60 entries",
		"what is being shown": `<option value="webhook.secret_viewed" selected>Viewed a signing secret</option>`,
		"the next page":       `href="/admin/audit?action=webhook.secret_viewed&amp;page=2" rel="next"`,
	} {
		if !strings.Contains(first, want) {
			t.Errorf("the first page of views does not show %s", what)
		}
	}
	if strings.Count(first, auditRow) != 50 || strings.Contains(first, "Rotated a signing secret: ") {
		t.Error("the first page of views does not hold fifty views and nothing else")
	}

	second := send(t, routes, http.MethodGet, auditPath+"?action=webhook.secret_viewed&page=2", nil, admin).Body.String()
	if !strings.Contains(second, "Showing 51 to 60 of 60 entries") || strings.Count(second, auditRow) != 10 || strings.Contains(second, "Rotated a signing secret: ") {
		t.Error("the second page of views does not hold the last ten views and nothing else")
	}
	if !strings.Contains(second, `href="/admin/audit?action=webhook.secret_viewed" rel="prev"`) || strings.Contains(second, `rel="next"`) {
		t.Error("the second page of views does not lead back to the first, keeping the filter, and no further")
	}

	rotations := send(t, routes, http.MethodGet, auditPath+"?action=webhook.secret_rotated", nil, admin).Body.String()
	if !strings.Contains(rotations, "Showing 1 to 5 of 5 entries") || strings.Count(rotations, "Rotated a signing secret: ") != 5 || strings.Contains(rotations, "Viewed a signing secret: ") {
		t.Error("the rotations are not shown by themselves")
	}

	none := send(t, routes, http.MethodGet, auditPath+"?action=webhook.deleted", nil, admin)
	if none.Code != http.StatusOK || !strings.Contains(none.Body.String(), "There are no entries for this action.") || strings.Contains(none.Body.String(), "govuk-table") {
		t.Errorf("an action nobody has done: status = %d, want 200 saying there are none", none.Code)
	}

	everything := send(t, routes, http.MethodGet, auditPath+"?action=", nil, admin).Body.String()
	if !strings.Contains(everything, "Showing 1 to 50 of 65 entries") {
		t.Error("choosing every action does not show all the entries")
	}
}

func TestAuditLogRefusesAnActionItDoesNotKnow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 3, "webhook.secret_viewed")

	for _, action := range []string{"webhook.exploded", "WEBHOOK.SECRET_VIEWED", "webhook.secret_viewed ", "' OR 1=1 --", "%"} {
		response := send(t, routes, http.MethodGet, auditPath+"?action="+url.QueryEscape(action), nil, admin)

		if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "request-") {
			t.Errorf("action %q: status = %d, want 404 with no entries", action, response.Code)
		}
	}
}

// The entry here is one written before entries held an email address, which is what
// addAuditEntries writes. With its account gone there is nothing left to say who made it.
func TestAuditLogKeepsAnEntryWhoseAccountHasGone(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 1, "webhook.secret_viewed")
	if _, err := db.ExecContext(t.Context(), "DELETE FROM users WHERE email = ?", seed.MemberEmail); err != nil {
		t.Fatalf("delete the member: %v", err)
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	if !strings.Contains(body, `<td class="govuk-table__cell">An account that has been deleted</td>`) || !strings.Contains(body, "Viewed a signing secret: MOT webhook for dev01") {
		t.Error("the entry is not shown, or does not say its account has been deleted")
	}
	if strings.Contains(body, seed.MemberEmail) {
		t.Error("the page names an account that no longer exists")
	}
}

// Who made an entry is the email address stored with it. An entry written before
// addresses were stored has none, and is given its user's for as long as that user exists.
func TestAuditLogSaysWhoMadeAnEntryFromTheAddressStoredWithIt(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 1, "webhook.secret_viewed")
	const insert = `
		INSERT INTO audit_log (user_id, user_email, action, entity, entity_id, detail, request_id)
		VALUES ((SELECT id FROM users WHERE email = ?), ?, 'webhook.updated', 'webhook', 1, '{"team":"MOT","environment":"dev01"}', ?)`
	for _, entry := range [][]any{
		// The ID of a deleted user is given to the next one added. The address stored
		// with an entry is whose it was, whoever has the ID now.
		{seed.MemberEmail, "left.since@example.com", "request-reused"},
		{"nobody@example.com", "deleted.since@example.com", "request-deleted"},
	} {
		if _, err := db.ExecContext(t.Context(), insert, entry...); err != nil {
			t.Fatalf("add an audit entry: %v", err)
		}
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	rows := strings.Split(body, `<tr class="govuk-table__row">`)
	for request, who := range map[string]string{
		"request-001":     seed.MemberEmail,
		"request-reused":  "left.since@example.com",
		"request-deleted": "deleted.since@example.com",
	} {
		found := false
		for _, row := range rows {
			if !strings.Contains(row, ">"+request+"</code>") {
				continue
			}
			found = true
			if !strings.Contains(row, `<td class="govuk-table__cell">`+who+`</td>`) {
				t.Errorf("the entry %s does not say %s made it", request, who)
			}
		}
		if !found {
			t.Errorf("the entry %s is not listed", request)
		}
	}
	if strings.Contains(body, "An account that has been deleted") {
		t.Error("an entry that holds an email address does not show it")
	}
}

func TestAuditLogEscapesWhatItShows(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const insert = `
		INSERT INTO audit_log (action, entity, detail, ip_address, request_id)
		VALUES ('<b>odd</b>', 'webhook', '{"team":"<script>alert(1)</script>","environment":"dev01"}', '<i>address</i>', '<u>request</u>')`
	if _, err := db.ExecContext(t.Context(), insert); err != nil {
		t.Fatalf("add the entry: %v", err)
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	for _, written := range []string{"<b>odd</b>", "<script>alert(1)</script>", "<i>address</i>", "<u>request</u>"} {
		if strings.Contains(body, written) {
			t.Errorf("%s was written into the page as HTML", written)
		}
	}
	// An action the page has no words for is shown as it was stored.
	if !strings.Contains(body, "&lt;b&gt;odd&lt;/b&gt;: &lt;script&gt;alert(1)&lt;/script&gt; webhook for dev01") || !strings.Contains(body, "&lt;i&gt;address&lt;/i&gt;") || !strings.Contains(body, "&lt;u&gt;request&lt;/u&gt;") {
		t.Error("the entry is not shown escaped")
	}
}

func TestAuditLogShowsAnEntryThatNamesNoWebhook(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	for _, detail := range []string{`{}`, `{"team":"MOT"}`, `{"environment":"dev01"}`, `[]`} {
		if _, err := db.ExecContext(t.Context(), "INSERT INTO audit_log (action, entity, detail) VALUES ('webhook.deleted', 'webhook', ?)", detail); err != nil {
			t.Fatalf("add an entry with detail %s: %v", detail, err)
		}
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	if strings.Count(body, `<td class="govuk-table__cell">Deleted a webhook</td>`) != 4 {
		t.Error("an entry without both names is not shown as the action alone")
	}
}

type auditListFails struct {
	store.Querier
}

func (auditListFails) ListAuditEntries(context.Context, store.ListAuditEntriesParams) ([]store.ListAuditEntriesRow, error) {
	return nil, errors.New("the entries could not be read")
}

func TestAuditLogReportsADatabaseFailure(t *testing.T) {
	testCases := map[string]func(t *testing.T, app *Application, db *sql.DB){
		"the count": func(t *testing.T, _ *Application, db *sql.DB) {
			if _, err := db.ExecContext(t.Context(), "DROP TABLE audit_log"); err != nil {
				t.Fatalf("break the audit log: %v", err)
			}
		},
		"the list": func(_ *testing.T, app *Application, _ *sql.DB) {
			app.queries = auditListFails{Querier: app.queries}
		},
	}
	for name, breakIt := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addAuditEntries(t, db, 1, "webhook.created")
			breakIt(t, app, db)

			response := send(t, routes, http.MethodGet, auditPath, nil, admin)
			body := response.Body.String()

			if response.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", response.Code)
			}
			if strings.Contains(body, "no such table") || strings.Contains(body, "could not be read") || strings.Contains(body, "request-001") {
				t.Error("the page shows the error, or part of the log")
			}
			if len(logLines(t, logs, "request failed")) != 1 {
				t.Error("the failure was not logged once")
			}
		})
	}
}

func TestAuditLogIsNotShownToAMember(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	addAuditEntries(t, db, 3, "webhook.secret_viewed")

	for _, target := range []string{auditPath, auditPath + "?page=1", auditPath + "?action=webhook.secret_viewed", auditPath + "?page=99"} {
		response := send(t, routes, http.MethodGet, target, nil, member)
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", target, response.Code)
		}
		if strings.Contains(body, "request-") || strings.Contains(body, "203.0.113.7") || strings.Contains(body, "Audit log") {
			t.Errorf("%s: the refusal shows part of the log", target)
		}
	}
	if len(logLines(t, logs, "access denied")) != 4 {
		t.Error("the refusals were not each logged")
	}
}

func TestTheAdminPageLinksToTheAuditLog(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	body := send(t, routes, http.MethodGet, "/admin", nil, admin).Body.String()

	if !strings.Contains(body, `<a class="govuk-link" href="/admin/audit">Audit log</a>`) {
		t.Error("the administration page has no link to the audit log")
	}
}

func TestDisplayTime(t *testing.T) {
	for stored, want := range map[string]string{
		"2026-12-01T16:04:34Z":      "1 December 2026, 16:04:34 UTC",
		"2026-01-09T00:00:05Z":      "9 January 2026, 00:00:05 UTC",
		"2026-12-01T17:04:34+01:00": "1 December 2026, 16:04:34 UTC",
		"not a time":                "not a time",
		"":                          "",
	} {
		if got := displayTime(stored); got != want {
			t.Errorf("displayTime(%q) = %q, want %q", stored, got, want)
		}
	}
}
