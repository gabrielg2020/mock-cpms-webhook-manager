package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

func TestAuditLogPageLetsHtmxReplaceTheEntriesInPlace(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 120, "webhook.test_event_sent")

	page := send(t, routes, http.MethodGet, auditPath+"?page=2", nil, admin).Body.String()

	// The form and the links still say where to go by themselves, for a browser without
	// htmx. The links have no htmx attributes of their own: one with hx-get is not left to
	// the browser when Ctrl or Cmd is held, so it could no longer be opened in a new tab.
	for what, want := range map[string]string{
		"a filter that works by itself and that htmx can send": `<form method="get" action="/admin/audit" novalidate hx-get="/admin/audit" hx-target="#audit-entries" hx-push-url="true">`,
		"a choice the browser does not remember":               `<select class="govuk-select" id="action" name="action" autocomplete="off">`,
		"a place for htmx to put the entries":                  `<div id="audit-entries">`,
		"links that htmx follows in place":                     `<nav class="govuk-pagination" aria-label="Pagination" hx-boost="true" hx-target="#audit-entries">`,
		"a link back that is an ordinary link":                 `<a class="govuk-link govuk-pagination__link" href="/admin/audit" rel="prev">`,
		"a link on that is an ordinary link":                   `<a class="govuk-link govuk-pagination__link" href="/admin/audit?page=3" rel="next">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not have %s", what)
		}
	}
	if strings.Contains(page, "autofocus") {
		t.Error("the whole page moves the focus, which only an answer to htmx should")
	}
}

func TestAuditLogAnswersHtmxWithTheEntriesAlone(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 60, "webhook.secret_viewed")
	addAuditEntries(t, db, 5, "webhook.secret_rotated")
	addAuditEntries(t, db, 55, "webhook.secret_viewed")

	response := sendHTMX(t, routes, http.MethodGet, auditPath+"?page=2", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK || wholePage(response) {
		t.Fatalf("status = %d, want 200 with the entries and no page around them", response.Code)
	}
	// The first line takes the focus, so that a screen reader says which entries are now
	// shown and the keyboard carries on from the top of them.
	if !strings.HasPrefix(strings.TrimSpace(body), `<p class="govuk-body" tabindex="-1" autofocus>Showing 51 to 100 of 120 entries</p>`) {
		t.Error("the answer does not start with a line that takes the focus and says what is shown")
	}
	if strings.Count(body, auditRow) != 50 || !strings.Contains(body, ">request-070<") || strings.Contains(body, ">request-071<") || strings.Contains(body, ">request-020<") {
		t.Error("the answer does not hold the second fifty entries and no others")
	}
	for _, want := range []string{"Page 2 of 3", `hx-boost="true" hx-target="#audit-entries">`, `href="/admin/audit" rel="prev">`, `href="/admin/audit?page=3" rel="next">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the answer does not contain %s", want)
		}
	}
	for _, unwanted := range []string{"<form", "<h1", "<title>", "Who did what", `id="audit-entries"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the answer contains %s, which is not part of the entries", unwanted)
		}
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Error("the entries may be kept by a browser or proxy")
	}

	views := sendHTMX(t, routes, http.MethodGet, auditPath+"?action=webhook.secret_viewed", nil, admin).Body.String()
	if !strings.Contains(views, "autofocus>Showing 1 to 50 of 115 entries</p>") || strings.Contains(views, "Rotated a signing secret: ") {
		t.Error("the answer for one action does not hold its first fifty entries and nothing else")
	}
	// The links keep the filter, so the next answer is filtered too.
	if !strings.Contains(views, `href="/admin/audit?action=webhook.secret_viewed&amp;page=2" rel="next">`) {
		t.Error("the link to the next page does not keep the action")
	}

	none := sendHTMX(t, routes, http.MethodGet, auditPath+"?action=webhook.deleted", nil, admin)
	if none.Code != http.StatusOK || strings.TrimSpace(none.Body.String()) != `<p class="govuk-body" tabindex="-1" autofocus>There are no entries for this action.</p>` {
		t.Errorf("an action nobody has done: status = %d with %q, want 200 with one sentence that takes the focus", none.Code, none.Body.String())
	}

	if auditEntries(t, db) != 120 {
		t.Error("reading the log added to it")
	}
}

func TestAuditLogWithNothingRecordedAnswersHtmxWithOneSentence(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := sendHTMX(t, routes, http.MethodGet, auditPath, nil, admin)

	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `<p class="govuk-body" tabindex="-1" autofocus>Nothing has been recorded yet.</p>` {
		t.Errorf("status = %d with %q, want 200 with one sentence that takes the focus", response.Code, response.Body.String())
	}
}
