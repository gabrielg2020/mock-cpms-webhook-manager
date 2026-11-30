package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

func TestDeletePageAsksAnAdminToConfirm(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")

	response := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"the question":      "Are you sure you want to delete the MOT webhook for dev01?",
		"the URL":           memberTeamURLs[0],
		"where it posts to": `<form method="post" action="` + path + `/delete"`,
		"a warning button":  `class="govuk-button govuk-button--warning"`,
		"a way out":         `<a class="govuk-link" href="` + path + `">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("opening the page deleted or recorded something")
	}
}

func TestAnAdminDeletesAWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	id := strings.TrimPrefix(path, "/webhooks/")

	response := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/webhooks" {
		t.Fatalf("status = %d to %q, want 303 to /webhooks", response.Code, response.Header().Get("Location"))
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks WHERE id = ?", id) != 0 || count(t, db, "SELECT COUNT(*) FROM webhook_events WHERE webhook_id = ?", id) != 0 {
		t.Error("the webhook or its events are still stored")
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount-1 {
		t.Error("another webhook was deleted")
	}

	var action, detail, deletedBy, requestID string
	audit := db.QueryRowContext(t.Context(), `
		SELECT audit_log.action, audit_log.detail, users.email, audit_log.request_id
		FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.entity = 'webhook' AND audit_log.entity_id = ?`, id)
	if err := audit.Scan(&action, &detail, &deletedBy, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if action != "webhook.deleted" || detail != `{"team":"MOT","environment":"dev01"}` || deletedBy != seed.AdminEmail {
		t.Errorf("audit entry = %s %s by %s", action, detail, deletedBy)
	}
	if requestID == "" || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry has request ID %q, want the request's own", requestID)
	}
	if deleted := logLines(t, logs, "webhook deleted"); len(deleted) != 1 || deleted[0]["user_id"] == nil || deleted[0]["webhook_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the webhook", deleted)
	}

	first := send(t, routes, http.MethodGet, "/webhooks", nil, admin).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "MOT webhook for dev01 deleted") {
		t.Error("the list does not say which webhook was deleted")
	}
	if strings.Contains(first, memberTeamURLs[0]) {
		t.Error("the list still shows the deleted webhook")
	}
	if second := send(t, routes, http.MethodGet, "/webhooks", nil, admin).Body.String(); strings.Contains(second, "deleted") {
		t.Error("the message is shown a second time")
	}
	if gone := send(t, routes, http.MethodGet, path, nil, admin); gone.Code != http.StatusNotFound {
		t.Errorf("the deleted webhook's page: status = %d, want 404", gone.Code)
	}
}

// Deleting is for admins. A member may see their team's webhooks, so the answer is a refusal.
func TestAMemberCannotDeleteAWebhook(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	asked := 0
	for _, environment := range []string{"dev01", "prod"} {
		path := webhookPath(t, db, memberTeam, environment)
		page := send(t, routes, http.MethodGet, path+"/delete", nil, member)
		remove := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, member)

		for what, response := range map[string]*httptest.ResponseRecorder{"the page": page, "the deletion": remove} {
			asked++
			if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
				t.Errorf("%s, %s: status = %d, want the 403 page", environment, what, response.Code)
			}
		}
		if strings.Contains(page.Body.String(), "<form") {
			t.Errorf("%s: the refusal shows the form", environment)
		}
	}

	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a webhook was deleted, or a deletion was recorded")
	}
	if denials := logLines(t, logs, "access denied"); len(denials) != asked {
		t.Errorf("denials logged = %d, want %d", len(denials), asked)
	}
}

func TestDeletingAWebhookAMemberMayNotSeeIsNotFound(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	missing := send(t, routes, http.MethodGet, "/webhooks/999999/delete", nil, member)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("a webhook that does not exist: status = %d, want 404", missing.Code)
	}

	for _, target := range []string{webhookPath(t, db, otherTeam, "dev01") + "/delete", "/webhooks/0/delete", "/webhooks/abc/delete"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			var form url.Values
			if method == http.MethodPost {
				form = url.Values{}
			}

			response := send(t, routes, method, target, form, member)

			if response.Code != http.StatusNotFound || response.Body.String() != missing.Body.String() {
				t.Errorf("%s %s: status = %d, want the same 404 page as a webhook that does not exist", method, target, response.Code)
			}
		}
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
		t.Error("a webhook was deleted")
	}
	if len(logLines(t, logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal, which shows it exists")
	}
}

func TestDeletingAWebhookThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodPost, "/webhooks/999999/delete", url.Values{}, admin)

	if response.Code != http.StatusNotFound || count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
		t.Errorf("status = %d, want 404 with nothing deleted", response.Code)
	}
}

// The webhook passes the checks and then matches nothing when the statement runs, as it
// would if someone else deleted it in between. A trigger that skips the row stands in for that.
func TestDeletingAWebhookThatGoesBetweenTheCheckAndTheDeletion(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if _, err := db.ExecContext(t.Context(), "CREATE TRIGGER skip_delete BEFORE DELETE ON webhooks BEGIN SELECT RAISE(IGNORE); END"); err != nil {
		t.Fatalf("create the trigger: %v", err)
	}

	response := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)

	if response.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", response.Code)
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a deletion that did not happen was recorded")
	}
}

func TestDeletingAWebhookIsAllOrNothing(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	if _, err := db.ExecContext(t.Context(), "DROP TABLE audit_log"); err != nil {
		t.Fatalf("break the audit log: %v", err)
	}

	response := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if !sameWebhook(before, readWebhook(t, db, path)) {
		t.Error("the webhook or its events were deleted although the deletion could not be recorded")
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}

func TestDeletingAWebhookFromAnotherSiteIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")

	response := postFromAnotherSite(t, routes, path+"/delete", url.Values{}, admin)

	if response.Code != http.StatusForbidden || count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
		t.Errorf("status = %d, want 403 with nothing deleted", response.Code)
	}
}

func TestDeleteQueryOnlyDeletesTheWebhookThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	row, err := queries.GetWebhook(t.Context(), webhookIDFromPath(t, webhookPath(t, db, memberTeam, "dev01")))
	if err != nil {
		t.Fatalf("read the webhook: %v", err)
	}
	right := store.DeleteWebhookParams{ID: row.ID, TeamID: row.TeamID, EnvironmentID: row.EnvironmentID}

	wrong := map[string]store.DeleteWebhookParams{
		"another team":        {ID: row.ID, TeamID: teamID(t, db, otherTeam), EnvironmentID: row.EnvironmentID},
		"another environment": {ID: row.ID, TeamID: row.TeamID, EnvironmentID: row.EnvironmentID + 1},
	}
	for name, arg := range wrong {
		if deleted, err := queries.DeleteWebhook(t.Context(), arg); err != nil || deleted != 0 {
			t.Errorf("%s: deleted %d rows (error %v), want none", name, deleted, err)
		}
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount {
		t.Fatal("a statement that should have matched nothing deleted a webhook")
	}

	if deleted, err := queries.DeleteWebhook(t.Context(), right); err != nil || deleted != 1 {
		t.Errorf("the webhook itself: deleted %d rows (error %v), want 1", deleted, err)
	}
}

// Once a webhook is deleted its environment is free, and the team can add one there again.
func TestADeletedWebhooksEnvironmentCanBeUsedAgain(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if response := send(t, routes, http.MethodPost, path+"/delete", url.Values{}, admin); response.Code != http.StatusSeeOther {
		t.Fatalf("delete: status = %d, want 303", response.Code)
	}

	page := send(t, routes, http.MethodGet, "/webhooks/new", nil, member).Body.String()
	if !strings.Contains(page, environmentRadio(environmentValue(t, db, "dev01"))) {
		t.Error("the add page does not offer the environment that was freed")
	}
	form := newWebhookRequest(t, db)
	form.Set("environment", environmentValue(t, db, "dev01"))
	if response := send(t, routes, http.MethodPost, "/webhooks/new", form, member); response.Code != http.StatusSeeOther {
		t.Errorf("add it again: status = %d, want 303", response.Code)
	}
}
