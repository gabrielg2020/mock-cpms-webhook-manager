package web

import (
	"bytes"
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

// rotateRequest is what the confirmation page for the MOT webhook for dev01 sends back.
func rotateRequest(version int) url.Values {
	return rotateRequestFor(memberTeam, "dev01", version)
}

func rotateRequestFor(team, environment string, version int) url.Values {
	form := webhookNamed(team, environment)
	form.Set("version", strconv.Itoa(version))
	return form
}

func rotations(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, "SELECT COUNT(*) FROM audit_log WHERE action = 'webhook.secret_rotated'")
}

func storedLastFour(t *testing.T, db *sql.DB, path string) string {
	t.Helper()
	var lastFour string
	row := db.QueryRowContext(t.Context(), "SELECT secret_last4 FROM webhooks WHERE id = ?", strings.TrimPrefix(path, "/webhooks/"))
	if err := row.Scan(&lastFour); err != nil {
		t.Fatalf("read the last four characters: %v", err)
	}
	return lastFour
}

// otherSecrets is every stored secret except the one of the webhook at that path, as one
// value to compare before and after.
func otherSecrets(t *testing.T, db *sql.DB, path string) string {
	t.Helper()
	var others string
	row := db.QueryRowContext(t.Context(), `
		SELECT group_concat(id || ':' || hex(secret_ciphertext) || ':' || secret_last4 || ':' || version, ' ')
		FROM (SELECT * FROM webhooks WHERE id != ? ORDER BY id)`, strings.TrimPrefix(path, "/webhooks/"))
	if err := row.Scan(&others); err != nil {
		t.Fatalf("read the other webhooks' secrets: %v", err)
	}
	return others
}

// heldInASession counts the sessions whose stored data contains the text.
func heldInASession(t *testing.T, db *sql.DB, text string) int {
	t.Helper()
	return count(t, db, "SELECT COUNT(*) FROM sessions WHERE instr(data, CAST(? AS BLOB)) > 0", text)
}

func TestRotatePageAsksToConfirm(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	secret := storedSecret(t, db, path)

	response := send(t, routes, http.MethodGet, path+"/rotate-secret", nil, member)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"the question":      "Are you sure you want to rotate the signing secret of the MOT webhook for dev01?",
		"the URL":           memberTeamURLs[0],
		"which secret":      "Ends with " + storedLastFour(t, db, path),
		"what will happen":  "Your service will reject them until it has the new secret",
		"where it posts to": `<form method="post" action="` + path + `/rotate-secret"`,
		"the version":       `<input type="hidden" name="version" value="1">`,
		"which team's":      `<input type="hidden" name="team_name" value="MOT">`,
		"which environment": `<input type="hidden" name="environment_name" value="dev01">`,
		"a warning button":  `class="govuk-button govuk-button--warning"`,
		"a way out":         `<a class="govuk-link" href="` + path + `">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, secret) {
		t.Error("the page shows the signing secret")
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "<title>Error: ") {
		t.Error("the page reports a problem before anything was sent")
	}
	if !sameWebhook(before, readWebhook(t, db, path)) || storedSecret(t, db, path) != secret || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("opening the page replaced or recorded something")
	}
}

func TestAMemberRotatesANonProductionSecret(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	id := strings.TrimPrefix(path, "/webhooks/")
	before := readWebhook(t, db, path)
	oldSecret := storedSecret(t, db, path)
	others := otherSecrets(t, db, path)

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(before.version), member)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), path)
	}

	after := readWebhook(t, db, path)
	newSecret := storedSecret(t, db, path)
	if newSecret == oldSecret {
		t.Fatal("the signing secret was not replaced")
	}
	if len(newSecret) != 43 {
		t.Errorf("the new secret has %d characters, want the 43 of a secret the app makes", len(newSecret))
	}
	lastFour := storedLastFour(t, db, path)
	if lastFour != newSecret[len(newSecret)-4:] {
		t.Error("the last four characters stored are not the new secret's")
	}
	if after.version != before.version+1 || after.updatedBy.String != seed.MemberEmail {
		t.Errorf("after the rotation: version %d, last changed by %q", after.version, after.updatedBy.String)
	}
	if after.team != before.team || after.environment != before.environment || after.url != before.url || after.active != before.active || after.events != before.events {
		t.Error("the rotation changed something other than the secret")
	}
	if otherSecrets(t, db, path) != others {
		t.Error("another webhook's secret was replaced")
	}

	var action, detail, rotatedBy, address, requestID string
	audit := db.QueryRowContext(t.Context(), `
		SELECT audit_log.action, audit_log.detail, users.email, audit_log.ip_address, audit_log.request_id
		FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.entity = 'webhook' AND audit_log.entity_id = ?`, id)
	if err := audit.Scan(&action, &detail, &rotatedBy, &address, &requestID); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	if action != "webhook.secret_rotated" || detail != `{"team":"MOT","environment":"dev01"}` || rotatedBy != seed.MemberEmail || address != "192.0.2.1" {
		t.Errorf("audit entry = %s %s by %s from %s", action, detail, rotatedBy, address)
	}
	if requestID == "" || requestID != response.Header().Get("X-Request-Id") {
		t.Errorf("audit entry has request ID %q, want the request's own", requestID)
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Error("the rotation was recorded more than once, or as something else as well")
	}
	if rotated := logLines(t, logs, "signing secret rotated"); len(rotated) != 1 || rotated[0]["user_id"] == nil || rotated[0]["webhook_id"] == nil {
		t.Errorf("logged %v, want one line naming the user and the webhook", rotated)
	}

	// The answer says a secret was replaced. Neither secret travels with it.
	if heldInASession(t, db, "Signing secret rotated") != 1 {
		t.Fatal("the message for the next page is not in the session, so the check below proves nothing")
	}
	for which, secret := range map[string]string{"old": oldSecret, "new": newSecret} {
		if strings.Contains(response.Body.String(), secret) || strings.Contains(response.Header().Get("Location"), secret) {
			t.Errorf("the %s secret is in the answer", which)
		}
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the %s secret is in the log", which)
		}
		if heldInASession(t, db, secret) != 0 || count(t, db, "SELECT COUNT(*) FROM audit_log WHERE instr(detail, ?) > 0", secret) != 0 {
			t.Errorf("the %s secret is in a session or in the audit log", which)
		}
	}

	first := send(t, routes, http.MethodGet, path, nil, member).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "Signing secret rotated") {
		t.Error("the webhook's page does not say the secret was rotated")
	}
	if !strings.Contains(first, "Ends with "+lastFour) || strings.Contains(first, newSecret) {
		t.Error("the webhook's page does not show the new secret's last four characters and nothing more")
	}
	if second := send(t, routes, http.MethodGet, path, nil, member).Body.String(); strings.Contains(second, "Signing secret rotated") {
		t.Error("the message is shown a second time")
	}

	shown := send(t, routes, http.MethodGet, path+"/signing-secret", nil, member).Body.String()
	if !strings.Contains(shown, `<code id="signing-secret" class="app-secret">`+newSecret+`</code>`) || strings.Contains(shown, oldSecret) {
		t.Error("the signing-secret page does not show the new secret in place of the old one")
	}
}

func TestATestEventAfterARotationIsSignedWithTheNewSecret(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	oldSecret := storedSecret(t, db, path)
	if response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member); response.Code != http.StatusSeeOther {
		t.Fatalf("rotate: status = %d, want 303", response.Code)
	}

	if response := send(t, routes, http.MethodPost, path+"/test", url.Values{}, member); response.Code != http.StatusOK {
		t.Fatalf("test event: status = %d, want 200", response.Code)
	}

	if len(sender.secrets) != 1 || sender.secrets[0] != storedSecret(t, db, path) || sender.secrets[0] == oldSecret {
		t.Error("the test event was not signed with the new secret")
	}
}

func TestAnAdminRotatesAnotherTeamsProductionSecret(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, otherTeam, "prod")
	oldSecret := storedSecret(t, db, path)

	if page := send(t, routes, http.MethodGet, path+"/rotate-secret", nil, admin); page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequestFor(otherTeam, "prod", 1), admin)

	if response.Code != http.StatusSeeOther || storedSecret(t, db, path) == oldSecret {
		t.Fatalf("status = %d, want 303 with the secret replaced", response.Code)
	}
	recorded := count(t, db, `
		SELECT COUNT(*) FROM audit_log JOIN users ON users.id = audit_log.user_id
		WHERE audit_log.action = 'webhook.secret_rotated' AND users.email = ? AND audit_log.detail = ?`,
		seed.AdminEmail, `{"team":"Theory Test","environment":"prod"}`)
	if recorded != 1 {
		t.Error("the rotation was not recorded against the admin and the webhook")
	}
}

func TestEachRotationMakesANewSecret(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	seen := map[string]bool{storedSecret(t, db, path): true}

	for version := 1; version <= 3; version++ {
		if response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(version), member); response.Code != http.StatusSeeOther {
			t.Fatalf("rotation %d: status = %d, want 303", version, response.Code)
		}
		seen[storedSecret(t, db, path)] = true
	}

	if len(seen) != 4 || rotations(t, db) != 3 {
		t.Errorf("%d different secrets and %d rotations recorded, want 4 and 3", len(seen), rotations(t, db))
	}
}

// A member may see their team's production webhook but not manage it, so the answer is a
// refusal and not the 404 that hides another team's webhook.
func TestAMemberCannotRotateAProductionSecret(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "prod")
	before := readWebhook(t, db, path)

	if detail := send(t, routes, http.MethodGet, path, nil, member).Body.String(); strings.Contains(detail, "rotate-secret") {
		t.Error("the production webhook's page offers a member a new secret")
	}

	page := send(t, routes, http.MethodGet, path+"/rotate-secret", nil, member)
	rotate := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequestFor(memberTeam, "prod", before.version), member)

	for what, response := range map[string]*httptest.ResponseRecorder{"the page": page, "the rotation": rotate} {
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", what, response.Code)
		}
	}
	if strings.Contains(page.Body.String(), "<form") {
		t.Error("the refusal shows the form")
	}
	if !sameWebhook(before, readWebhook(t, db, path)) || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the secret was replaced, or a rotation was recorded")
	}
	if denials := logLines(t, logs, "access denied"); len(denials) != 2 {
		t.Errorf("denials logged = %d, want 2", len(denials))
	}
}

func TestRotatingASecretAMemberMayNotSeeIsNotFound(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	theirs := webhookPath(t, db, otherTeam, "dev01")
	before := readWebhook(t, db, theirs)
	missing := send(t, routes, http.MethodGet, "/webhooks/999999/rotate-secret", nil, member)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("a webhook that does not exist: status = %d, want 404", missing.Code)
	}

	for _, target := range []string{theirs + "/rotate-secret", "/webhooks/0/rotate-secret", "/webhooks/abc/rotate-secret"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			var form url.Values
			if method == http.MethodPost {
				form = rotateRequestFor(otherTeam, "dev01", before.version)
			}

			response := send(t, routes, method, target, form, member)

			if response.Code != http.StatusNotFound || response.Body.String() != missing.Body.String() {
				t.Errorf("%s %s: status = %d, want the same 404 page as a webhook that does not exist", method, target, response.Code)
			}
		}
	}
	if !sameWebhook(before, readWebhook(t, db, theirs)) || rotations(t, db) != 0 {
		t.Error("another team's secret was replaced")
	}
	if len(logLines(t, logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal, which shows it exists")
	}
}

func TestRotatingFromAPageThatIsOutOfDate(t *testing.T) {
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

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "This webhook has changed since you opened this page") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say the webhook has changed")
	}
	if !strings.Contains(body, theirURL) || !strings.Contains(body, "Ends with "+storedLastFour(t, db, path)) {
		t.Error("the page does not show the webhook as it is now")
	}
	if !strings.Contains(body, `<input type="hidden" name="version" value="2">`) {
		t.Error("the form does not carry the new version")
	}
	if !sameWebhook(theirs, readWebhook(t, db, path)) || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the secret was replaced, or a rotation was recorded")
	}

	// Having seen the webhook as it is now, the user can confirm again.
	if response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(2), member); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if final := readWebhook(t, db, path); bytes.Equal(final.sealed, theirs.sealed) || final.version != 3 || final.url != theirURL {
		t.Errorf("after the second attempt: version %d, URL %s, secret replaced = %t", final.version, final.url, !bytes.Equal(final.sealed, theirs.sealed))
	}
}

func TestRotatingWithoutAUsableVersion(t *testing.T) {
	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			path := webhookPath(t, db, memberTeam, "dev01")
			before := readWebhook(t, db, path)

			form := rotateRequest(1)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/rotate-secret", form, member)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if !sameWebhook(before, readWebhook(t, db, path)) || rotations(t, db) != 0 {
				t.Error("the secret was replaced")
			}
		})
	}
}

// The confirmation page named a webhook by its team and environment. Every webhook starts
// at version 1, so the version the page carries cannot say that the webhook now at its
// address is the one it showed. If it is not, no secret is replaced and the page asks again
// about the webhook that is there now.
func TestRotatingTheSecretOfAWebhookThatIsNotTheOneThePageNamed(t *testing.T) {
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
				t.Fatalf("the %s webhook for %s is not at the address the page was opened for", testCase.nowTeam, testCase.nowEnvironment)
			}
			before := readWebhook(t, db, path)
			if before.version != 1 {
				t.Fatalf("the webhook at the address is at version %d, so the version would stop the rotation whoever it was for", before.version)
			}
			form := url.Values{"version": {"1"}}
			maps.Copy(form, testCase.named)

			response := send(t, routes, http.MethodPost, path+"/rotate-secret", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was replaced": "This webhook has changed since you opened this page. Its signing secret was left as it is now.",
				"the webhook that is there": "Are you sure you want to rotate the signing secret of the " + testCase.nowTeam + " webhook for " + testCase.nowEnvironment + "?</h1>",
				"its destination":           before.url,
				"a form that names it":      `<input type="hidden" name="team_name" value="` + testCase.nowTeam + `">`,
				"and its environment":       `<input type="hidden" name="environment_name" value="` + testCase.nowEnvironment + `">`,
				"its version":               `<input type="hidden" name="version" value="1">`,
				"a title that says so":      "<title>Error: Rotate the signing secret of the " + testCase.nowTeam + " webhook for " + testCase.nowEnvironment,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if !sameWebhook(before, readWebhook(t, db, path)) {
				t.Error("the secret of the webhook at that address was replaced")
			}
			if count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "signing secret rotated")) != 0 {
				t.Error("a rotation was recorded")
			}

			// Having seen which webhook it is, the user can rotate that one's secret.
			again := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequestFor(testCase.nowTeam, testCase.nowEnvironment, 1), admin)
			if again.Code != http.StatusSeeOther || bytes.Equal(readWebhook(t, db, path).sealed, before.sealed) {
				t.Errorf("the second attempt: status = %d, want 303 with the secret replaced", again.Code)
			}
		})
	}
}

// The same confirmation sent twice, as a double click or a page sent again would.
func TestConfirmingARotationTwiceRotatesOnce(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	if first := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member); first.Code != http.StatusSeeOther {
		t.Fatalf("the first: status = %d, want 303", first.Code)
	}
	afterFirst := readWebhook(t, db, path)

	second := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member)

	if second.Code != http.StatusConflict {
		t.Errorf("the second: status = %d, want 409", second.Code)
	}
	if !sameWebhook(afterFirst, readWebhook(t, db, path)) || rotations(t, db) != 1 {
		t.Error("the secret was replaced a second time")
	}
	if !strings.Contains(second.Body.String(), "Ends with "+storedLastFour(t, db, path)) {
		t.Error("the second answer does not show which secret is now in use")
	}
}

// A rotation is a change like any other, so a change form drawn before it is out of date.
func TestARotationPutsAnOpenChangeFormOutOfDate(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	form := changeRequest(t, db)
	if response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(1), member); response.Code != http.StatusSeeOther {
		t.Fatalf("rotate: status = %d, want 303", response.Code)
	}
	rotated := readWebhook(t, db, path)

	response := send(t, routes, http.MethodPost, path+"/edit", form, member)

	if response.Code != http.StatusConflict || !sameWebhook(rotated, readWebhook(t, db, path)) {
		t.Errorf("status = %d, want 409 with the webhook as the rotation left it", response.Code)
	}
}

// The new secret and the audit entry are stored together or not at all.
func TestRotatingIsAllOrNothing(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	if _, err := db.ExecContext(t.Context(), "DROP TABLE audit_log"); err != nil {
		t.Fatalf("break the audit log: %v", err)
	}

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(before.version), member)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if !sameWebhook(before, readWebhook(t, db, path)) {
		t.Error("the secret was replaced although the rotation could not be recorded")
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}

func TestRotatingReportsADatabaseFailure(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	const refuse = "CREATE TRIGGER refuse_rotation BEFORE UPDATE OF secret_ciphertext ON webhooks BEGIN SELECT RAISE(ABORT, 'no rotation today'); END"
	if _, err := db.ExecContext(t.Context(), refuse); err != nil {
		t.Fatalf("create the trigger: %v", err)
	}

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(before.version), member)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no rotation today") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if !sameWebhook(before, readWebhook(t, db, path)) || rotations(t, db) != 0 {
		t.Error("the secret was replaced, or a rotation was recorded")
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}

// The page is out of date and, by the time it is redrawn, the webhook has been deleted.
func TestRotatingASecretOfAWebhookThatWasChangedAndThenDeleted(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	found := 1
	app.queries = vanishingWebhook{Querier: app.queries, remaining: &found}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", rotateRequest(7), member)

	if response.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", response.Code)
	}
}

func TestRotatingFromAnotherSiteIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)

	response := postFromAnotherSite(t, routes, path+"/rotate-secret", rotateRequest(before.version), member)

	if response.Code != http.StatusForbidden || !sameWebhook(before, readWebhook(t, db, path)) {
		t.Errorf("status = %d, want 403 with the secret unchanged", response.Code)
	}
}

func TestAnOversizedRotationIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")
	before := readWebhook(t, db, path)
	form := rotateRequest(before.version)
	form.Set("padding", strings.Repeat("a", maxWebhookFormBytes))

	response := send(t, routes, http.MethodPost, path+"/rotate-secret", form, member)

	if response.Code != http.StatusBadRequest || !sameWebhook(before, readWebhook(t, db, path)) {
		t.Errorf("status = %d, want 400 with the secret unchanged", response.Code)
	}
}

func TestRotateQueryOnlyReplacesTheSecretOfTheWebhookThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	path := webhookPath(t, db, memberTeam, "dev01")
	row, err := queries.GetWebhook(t.Context(), webhookIDFromPath(t, path))
	if err != nil {
		t.Fatalf("read the webhook: %v", err)
	}
	sealed := testSecrets(t).Seal([]byte("a secret made up for this test only"))
	right := store.RotateWebhookSecretParams{SecretCiphertext: sealed, SecretLast4: "only", ID: row.ID, TeamID: row.TeamID, EnvironmentID: row.EnvironmentID, Version: row.Version}

	wrong := map[string]func(arg *store.RotateWebhookSecretParams){
		"another team":        func(arg *store.RotateWebhookSecretParams) { arg.TeamID = teamID(t, db, otherTeam) },
		"another environment": func(arg *store.RotateWebhookSecretParams) { arg.EnvironmentID++ },
		"an earlier version":  func(arg *store.RotateWebhookSecretParams) { arg.Version-- },
		"a later version":     func(arg *store.RotateWebhookSecretParams) { arg.Version++ },
	}
	before := readWebhook(t, db, path)
	others := otherSecrets(t, db, path)
	for name, change := range wrong {
		arg := right
		change(&arg)
		if replaced, err := queries.RotateWebhookSecret(t.Context(), arg); err != nil || replaced != 0 {
			t.Errorf("%s: replaced %d secrets (error %v), want none", name, replaced, err)
		}
	}
	if !sameWebhook(before, readWebhook(t, db, path)) {
		t.Fatal("a statement that should have matched nothing replaced the secret")
	}

	if replaced, err := queries.RotateWebhookSecret(t.Context(), right); err != nil || replaced != 1 {
		t.Fatalf("the webhook itself: replaced %d secrets (error %v), want 1", replaced, err)
	}
	after := readWebhook(t, db, path)
	if !bytes.Equal(after.sealed, sealed) || storedLastFour(t, db, path) != "only" || after.version != before.version+1 {
		t.Errorf("after the rotation: version %d, last four %q, new secret stored = %t", after.version, storedLastFour(t, db, path), bytes.Equal(after.sealed, sealed))
	}
	if after.url != before.url || after.active != before.active || after.events != before.events {
		t.Error("the statement changed something other than the secret")
	}
	if otherSecrets(t, db, path) != others {
		t.Error("the statement replaced another webhook's secret")
	}
}
