package web

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

// storedSecret opens the signing secret the database holds for the webhook at that path.
func storedSecret(t *testing.T, db *sql.DB, path string) string {
	t.Helper()
	var sealed []byte
	row := db.QueryRowContext(t.Context(), "SELECT secret_ciphertext FROM webhooks WHERE id = ?", strings.TrimPrefix(path, "/webhooks/"))
	if err := row.Scan(&sealed); err != nil {
		t.Fatalf("read the stored secret: %v", err)
	}
	secret, err := testSecrets(t).Open(sealed)
	if err != nil {
		t.Fatalf("open the stored secret: %v", err)
	}
	return string(secret)
}

func secretViews(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, "SELECT COUNT(*) FROM audit_log WHERE action = 'webhook.secret_viewed'")
}

func TestSigningSecretPageShowsAMemberANonProductionSecret(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	secret := storedSecret(t, db, path)

	detail := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	if !strings.Contains(detail, `<a href="`+path+`/signing-secret" role="button"`) {
		t.Error("the webhook's page has no button for viewing the signing secret")
	}
	if strings.Contains(detail, secret) || secretViews(t, db) != 0 {
		t.Error("the webhook's page shows the secret or counts as viewing it")
	}

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if !strings.Contains(body, `<code id="signing-secret" class="app-secret">`+secret+`</code>`) {
		t.Error("the page does not show the signing secret")
	}
	if !strings.Contains(body, "MOT webhook for dev01") || !strings.Contains(body, `<a href="`+path+`" class="govuk-back-link">`) {
		t.Error("the page does not say which webhook the secret belongs to, with a link back to it")
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Error("the page may be kept by a browser or proxy")
	}

	var viewer, entity, named, address, requestID string
	var entityID int64
	audit := db.QueryRowContext(t.Context(), `
		SELECT users.email, audit_log.entity, audit_log.detail, audit_log.entity_id, audit_log.ip_address, audit_log.request_id
		FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.action = 'webhook.secret_viewed'`)
	if err := audit.Scan(&viewer, &entity, &named, &entityID, &address, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if named != `{"team":"MOT","environment":"dev01"}` {
		t.Errorf("audit entry names the webhook as %s", named)
	}
	if viewer != seed.MemberEmail || entity != "webhook" || address != "192.0.2.1" {
		t.Errorf("audit entry = %s viewed a %s from %s", viewer, entity, address)
	}
	if "/webhooks/"+strconv.FormatInt(entityID, 10) != path {
		t.Errorf("audit entry names webhook %d, want the one at %s", entityID, path)
	}
	if requestID == "" || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry has request ID %q, want the request's own", requestID)
	}
}

// A member may see their team's production webhook but not manage it, so the answer is
// a refusal and not the 404 that hides another team's webhook.
func TestSigningSecretPageRefusesAMemberInProduction(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "prod")
	secret := storedSecret(t, db, path)

	if detail := send(t, routes, http.MethodGet, path, nil, member).Body.String(); strings.Contains(detail, "signing-secret") {
		t.Error("the production webhook's page offers a member the signing secret")
	}

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
		t.Errorf("status = %d, want the 403 page", response.Code)
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Error("the refusal shows the signing secret")
	}
	if secretViews(t, db) != 0 {
		t.Error("a refused request was recorded as a view")
	}
	denials := logLines(t, logs, "access denied")
	if len(denials) != 1 || denials[0]["path"] != path+"/signing-secret" || denials[0]["user_id"] == nil {
		t.Errorf("denials logged = %v, want one for the page with the user", denials)
	}
}

func TestSigningSecretPageGivesOneAnswerForEverythingAMemberMayNotSee(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	own := webhookPath(t, db, memberTeam, "dev01")

	missing := send(t, routes, http.MethodGet, "/webhooks/999999/signing-secret", nil, member)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "Page not found") {
		t.Fatalf("a webhook that does not exist: status = %d, want the 404 page", missing.Code)
	}

	targets := map[string]string{
		"another team's webhook":            webhookPath(t, db, otherTeam, "dev01") + "/signing-secret",
		"another team's production webhook": webhookPath(t, db, otherTeam, "prod") + "/signing-secret",
		"zero":                              "/webhooks/0/signing-secret",
		"letters":                           "/webhooks/abc/signing-secret",
		"the member's own ID with a zero":   "/webhooks/0" + strings.TrimPrefix(own, "/webhooks/") + "/signing-secret",
	}
	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			response := send(t, routes, http.MethodGet, target, nil, member)

			if response.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", response.Code)
			}
			if response.Body.String() != missing.Body.String() {
				t.Error("the page differs from the one for a webhook that does not exist")
			}
		})
	}

	if secretViews(t, db) != 0 {
		t.Error("a request that was not answered was recorded as a view")
	}
	if len(logLines(t, logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal somewhere, which shows it exists")
	}
}

func TestSigningSecretPageShowsAnAdminAnySecret(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for _, team := range []string{memberTeam, otherTeam} {
		path := webhookPath(t, db, team, "prod")

		response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, admin)

		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), storedSecret(t, db, path)) {
			t.Errorf("%s: status = %d, want 200 with that webhook's secret", team, response.Code)
		}
	}
	if secretViews(t, db) != 2 {
		t.Errorf("views recorded = %d, want 2", secretViews(t, db))
	}
}

func TestANewWebhooksSecretCanBeViewed(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	created := send(t, routes, http.MethodPost, "/webhooks/new", newWebhookRequest(t, db), member)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("add the webhook: status = %d, want 303", created.Code)
	}
	path := created.Header().Get("Location")

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), storedSecret(t, db, path)) {
		t.Errorf("status = %d, want 200 with the new webhook's secret", response.Code)
	}
}

// If the view cannot be written to the audit log, the secret is not shown.
func TestSigningSecretIsNotShownWhenTheViewCannotBeRecorded(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	secret := storedSecret(t, db, path)
	if _, err := db.ExecContext(t.Context(), "DROP TABLE audit_log"); err != nil {
		t.Fatalf("break the audit log: %v", err)
	}

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", response.Code)
	}
	if strings.Contains(response.Body.String(), secret) {
		t.Error("the secret was shown without a record of it")
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}

func TestSigningSecretThatDoesNotOpenIsAServerError(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if _, err := db.ExecContext(t.Context(), "UPDATE webhooks SET secret_ciphertext = x'0102030405' WHERE id = ?", strings.TrimPrefix(path, "/webhooks/")); err != nil {
		t.Fatalf("damage the stored secret: %v", err)
	}

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", response.Code)
	}
	failures := logLines(t, logs, "request failed")
	if len(failures) != 1 || !strings.Contains(failures[0]["error"].(string), "open the signing secret") {
		t.Errorf("failures logged = %v, want one saying the secret did not open", failures)
	}
	if secretViews(t, db) != 0 {
		t.Error("a secret that could not be shown was recorded as viewed")
	}
}

func TestSigningSecretPageReportsADatabaseFailure(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if _, err := db.ExecContext(t.Context(), "DROP TABLE webhook_events; DROP TABLE webhooks"); err != nil {
		t.Fatalf("break the database: %v", err)
	}

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusInternalServerError || len(logLines(t, logs, "request failed")) != 1 {
		t.Errorf("status = %d, want 500 with the failure logged once", response.Code)
	}
}

// The webhook can be deleted, or the database can fail, between finding it and reading its secret.
func TestSigningSecretPageWhenTheSecretCannotBeRead(t *testing.T) {
	testCases := map[string]struct {
		failure    error
		wantStatus int
	}{
		"the webhook has gone":    {failure: sql.ErrNoRows, wantStatus: http.StatusNotFound},
		"the database has failed": {failure: errors.New("the database is not answering"), wantStatus: http.StatusInternalServerError},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			app.queries = failingQueries{Querier: app.queries, webhookSecret: testCase.failure}
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			path := webhookPath(t, db, memberTeam, "dev01")

			response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

			if response.Code != testCase.wantStatus {
				t.Errorf("status = %d, want %d", response.Code, testCase.wantStatus)
			}
			if secretViews(t, db) != 0 {
				t.Error("a secret that was not shown was recorded as viewed")
			}
		})
	}
}

func TestSecretQueryNeedsTheWebhooksOwnTeam(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	memberTeamID := teamID(t, db, memberTeam)
	rows, err := queries.ListWebhooksForTeam(t.Context(), store.ListWebhooksForTeamParams{TeamID: memberTeamID})
	if err != nil || len(rows) == 0 {
		t.Fatalf("list the team's webhooks: %d rows, error %v", len(rows), err)
	}

	sealed, err := queries.GetWebhookSecret(t.Context(), store.GetWebhookSecretParams{ID: rows[0].ID, TeamID: memberTeamID})
	if err != nil || len(sealed) == 0 {
		t.Errorf("the webhook's own team: %d bytes, error %v", len(sealed), err)
	}
	for _, wrongTeam := range []int64{teamID(t, db, otherTeam), 0} {
		_, err := queries.GetWebhookSecret(t.Context(), store.GetWebhookSecretParams{ID: rows[0].ID, TeamID: wrongTeam})
		if !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("team %d: error = %v, want no rows", wrongTeam, err)
		}
	}
}

// With the team filter gone from the queries, the policy alone must still keep another
// team's secret from a member.
func TestThePolicyStillHidesOtherTeamsSecretsWhenTheQueriesDoNotFilter(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	app.queries = queriesWithoutTeamFilter{app.queries}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, otherTeam, "dev01")

	response := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member)

	if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), storedSecret(t, db, path)) {
		t.Errorf("status = %d, want the 404 page without the secret", response.Code)
	}
	if secretViews(t, db) != 0 {
		t.Error("a request that was not answered was recorded as a view")
	}
}
