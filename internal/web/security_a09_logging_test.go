package web

// A09:2025 Security Logging and Alerting Failures: every change is recorded with who made
// it, nothing secret is recorded with it, and what is recorded cannot be forged or removed.

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

// Each POST route is sent the request it carries out. The audit log, or for signing in
// and out the application log, must then say what was done, who did it, from where, and
// in which request.
func TestSecurityEveryChangeIsRecorded(t *testing.T) {
	fixture := newSecurityFixture(t)

	for _, route := range fixture.posts(t) {
		t.Run(route.String(), func(t *testing.T) {
			request, change, found := fixture.requestFor(t, route)
			if !found {
				return
			}

			response := fixture.answer(request)
			requestID := response.Header().Get("X-Request-Id")

			if response.Code != http.StatusSeeOther && response.Code != http.StatusOK {
				t.Fatalf("status = %d, want the change to be made", response.Code)
			}

			var logged []map[string]any
			for _, line := range logLines(t, fixture.logs, "request completed") {
				if line["request_id"] == requestID {
					logged = append(logged, line)
				}
			}
			if len(logged) != 1 || logged[0]["client_ip"] != "192.0.2.1" || logged[0]["path"] != request.URL.Path {
				t.Errorf("the request log has %v, want one line with the request's ID, address and sender", logged)
			}

			entries := fixture.read(t, "SELECT action, user_id, ip_address FROM audit_log WHERE request_id = ?", requestID)
			if change.readsOnly {
				if len(entries) != 0 {
					t.Errorf("the audit log has %v for a request that changes nothing", entries)
				}
				return
			}
			if change.recorded == "" {
				lines := logLines(t, fixture.logs, change.logged)
				if len(lines) == 0 || lines[len(lines)-1]["request_id"] != requestID || lines[len(lines)-1]["user_id"] == nil {
					t.Errorf("the application log has %v, want %q with the request's ID and the user", lines, change.logged)
				}
				return
			}
			if len(entries) != 1 {
				t.Fatalf("the audit log has %d entries for the request, want 1", len(entries))
			}
			by := seed.AdminEmail
			if change.by != "" {
				by = change.by
			}
			who := fixture.read(t, "SELECT id FROM users WHERE email = ?", by)[0][0]
			if got := strings.Join(entries[0], " "); got != change.recorded+" "+who+" 192.0.2.1" {
				t.Errorf("the audit entry is %q, want %s by user %s (%s) from 192.0.2.1", got, change.recorded, who, by)
			}
		})
	}
}

// journey is an administrator and a member using every part of the site: every page is
// opened and every change made, with a sign-in that fails, and a token carried in an
// address and in a destination URL. It returns every secret that was in play.
func (fixture *securityFixture) journey(t *testing.T) (secrets []string) {
	t.Helper()
	const mistyped, carried = "a-wrong-password-8825", "token-in-a-url-5c1e97"
	passwords := []string{testAdminPassword, testMemberPassword, mistyped, testerPassword, temporaryPassword, chosenPassword}
	secrets = append(secrets, carried, fixture.admin.Value, fixture.member.Value)
	secrets = append(secrets, passwords...)
	secrets = append(secrets, fixture.signingSecrets(t)...)
	keep := func(response *httptest.ResponseRecorder) {
		for _, typed := range passwords {
			if strings.Contains(response.Body.String(), typed) {
				t.Error("an answer shows a password that was typed or given")
			}
		}
		if cookie := sessionCookie(response); cookie != nil && cookie.Value != "" {
			secrets = append(secrets, cookie.Value)
		}
		secrets = append(secrets, fixture.signingSecrets(t)...)
	}

	keep(send(t, fixture.routes, http.MethodPost, "/sign-in", credentials(seed.MemberEmail, mistyped)))
	keep(send(t, fixture.routes, http.MethodGet, auditPath+"?page=1&token="+carried, nil, fixture.admin))
	for _, route := range fixture.everyRoute(t) {
		if route.method == http.MethodGet {
			address := fixture.address(t, route.pattern)
			keep(send(t, fixture.routes, http.MethodGet, address, nil, fixture.admin))
			keep(send(t, fixture.routes, http.MethodGet, address, nil, fixture.member))
		}
	}
	for _, route := range fixture.posts(t) {
		request, _, found := fixture.requestFor(t, route)
		if !found {
			continue
		}
		// Signing out is sent with a session made for it, whose token is one more secret.
		for _, cookie := range request.Cookies() {
			secrets = append(secrets, cookie.Value)
		}
		response := fixture.answer(request)
		if response.Code != http.StatusSeeOther && response.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want the change to be made", route, response.Code)
		}
		keep(response)
	}

	// A member's own changes, with a token in the URL, and a test event sent to it.
	path := webhookPath(t, fixture.db, memberTeam, "preprod")
	withToken := changeRequestFor(t, fixture.db, memberTeam, "preprod")
	withToken.Set("url", "https://mot-preprod.example.com/cpms/webhooks?token="+carried)
	steps := map[string]url.Values{path + "/edit": withToken, path + "/rotate-secret": rotateRequestFor(memberTeam, "preprod", 2), path + "/test": {}}
	for _, address := range []string{path + "/edit", path + "/rotate-secret", path + "/test"} {
		response := send(t, fixture.routes, http.MethodPost, address, steps[address], fixture.member)
		if response.Code != http.StatusSeeOther && response.Code != http.StatusOK {
			t.Fatalf("POST %s as the member: status = %d, want the change to be made", address, response.Code)
		}
		keep(response)
	}
	keep(send(t, fixture.routes, http.MethodGet, path+"/signing-secret", nil, fixture.member))
	return secrets
}

// The logs are read by more people than may see a secret, and are kept for longer.
func TestSecurityNothingSecretIsWrittenToTheLogOrTheAuditLog(t *testing.T) {
	fixture := newSecurityFixture(t)
	// The key the test database's secrets are sealed with, as it is and as it is configured.
	key := strings.Repeat("\x01", 32)
	secrets := append(fixture.journey(t), key, base64.StdEncoding.EncodeToString([]byte(key)))

	log := fixture.logs.String()
	audit := fixture.read(t, "SELECT * FROM audit_log")
	if len(logLines(t, fixture.logs, "request completed")) < 50 || len(audit) < 15 {
		t.Fatalf("only %d characters of log and %d audit entries were written, so too little was tested", len(log), len(audit))
	}
	for _, entry := range audit {
		log += "\n" + strings.Join(entry, " ")
	}

	found := 0
	for _, secret := range secrets {
		if secret == "" {
			t.Fatal("an empty secret was collected, which would be found everywhere")
		}
		if strings.Contains(log, secret) || strings.Contains(log, url.QueryEscape(secret)) || heldInASession(t, fixture.db, secret) != 0 {
			found++
		}
	}
	if found != 0 {
		t.Errorf("%d of the %d passwords, session tokens, signing secrets and keys are in the log, the audit log or a session", found, len(secrets))
	}
	for _, line := range logLines(t, fixture.logs, "request completed") {
		if path, _ := line["path"].(string); strings.Contains(path, "?") {
			t.Errorf("the request log has the address %q with its query string", path)
		}
	}
}

// Nothing the site offers can change or remove an audit entry: after every page has been
// opened and every change made, the entries that were there are as they were, with the
// new ones after them.
func TestSecurityTheAuditLogOnlyGrows(t *testing.T) {
	fixture := newSecurityFixture(t)
	addAuditEntries(t, fixture.db, 3, auditSecretViewed)
	const everything = "SELECT * FROM audit_log ORDER BY id"
	before := fixture.read(t, everything)

	fixture.journey(t)

	after := fixture.read(t, everything)
	if len(after) <= len(before) {
		t.Fatalf("the audit log has %d entries after and had %d before, so nothing was recorded", len(after), len(before))
	}
	for index, entry := range before {
		if strings.Join(after[index], " | ") != strings.Join(entry, " | ") {
			t.Errorf("the audit entry %v became %v", entry, after[index])
		}
	}
	for _, route := range fixture.everyRoute(t) {
		if strings.HasPrefix(route.pattern, "/admin/audit") && route.method != http.MethodGet {
			t.Errorf("%s can change the audit log, which is only for reading", route)
		}
	}
}

// Each kind of refusal leaves one warning in the log, under the ID the answer carries, so
// that someone trying doors can be seen and each attempt found again. What was typed is
// never in it.
func TestSecurityEveryRefusalIsLogged(t *testing.T) {
	fixture := newSecurityFixture(t)
	production := webhookPath(t, fixture.db, memberTeam, "prod")
	wrong := credentials(seed.MemberEmail, "typed-by-a-guesser-4471")
	signInWith := func(form url.Values) *httptest.ResponseRecorder {
		return send(t, fixture.routes, http.MethodPost, "/sign-in", form)
	}

	refusals := []struct {
		name    string
		message string
		// names is an attribute the line must have besides the request's ID, or "".
		names  string
		answer func() *httptest.ResponseRecorder
	}{
		{name: "an address that is not an account", message: "sign-in failed", answer: func() *httptest.ResponseRecorder {
			return signInWith(credentials("nobody@example.com", "typed-by-a-guesser-4471"))
		}},
		{name: "a wrong password", message: "sign-in failed", answer: func() *httptest.ResponseRecorder {
			return signInWith(wrong)
		}},
		{name: "the wrong password that locks the account", message: "sign-in refused: account locked", names: "user_id", answer: func() *httptest.ResponseRecorder {
			for range 3 {
				signInWith(wrong)
			}
			fixture.logs.Reset()
			return signInWith(wrong)
		}},
		{name: "the right password for a locked account", message: "sign-in refused: account locked", names: "locked_until", answer: func() *httptest.ResponseRecorder {
			return signInWith(credentials(seed.MemberEmail, testMemberPassword))
		}},
		{name: "a member on an administrator's page", message: "access denied", names: "user_id", answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodGet, auditPath, nil, fixture.member)
		}},
		{name: "a member changing a production webhook", message: "access denied", names: "path", answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodPost, production+"/edit", changeRequest(t, fixture.db), fixture.member)
		}},
		{name: "a request from another site", message: "cross-origin request refused", names: "path", answer: func() *httptest.ResponseRecorder {
			return postFromAnotherSite(t, fixture.routes, production+"/delete", url.Values{}, fixture.admin)
		}},
	}

	for _, refusal := range refusals {
		t.Run(refusal.name, func(t *testing.T) {
			fixture.logs.Reset()

			response := refusal.answer()

			lines := logLines(t, fixture.logs, refusal.message)
			if len(lines) != 1 {
				t.Fatalf("the log has %d lines saying %q, want 1", len(lines), refusal.message)
			}
			if lines[0]["level"] != "WARN" || lines[0]["request_id"] != response.Header().Get("X-Request-Id") {
				t.Errorf("the line is %v, want a warning under the ID the answer carries", lines[0])
			}
			if refusal.names != "" && lines[0][refusal.names] == nil {
				t.Errorf("the line is %v, want it to have %s", lines[0], refusal.names)
			}
			if strings.Contains(fixture.logs.String(), "typed-by-a-guesser-4471") || strings.Contains(fixture.logs.String(), testMemberPassword) {
				t.Error("the log has the password that was typed")
			}
		})
	}
}

// Each log line is one JSON object. Text that a visitor chooses, such as an address, goes
// into a line as a value and cannot end the line and start another.
func TestSecurityARequestCannotForgeALogLine(t *testing.T) {
	fixture := newSecurityFixture(t)
	const forged = `{"level":"INFO","msg":"signed in","user_id":1}`
	fixture.logs.Reset()

	address := "/no-such-page" + url.PathEscape("\n"+forged+"\n")
	request := fromThisSite(t, http.MethodGet, address+"?also="+url.QueryEscape("\n"+forged), nil, nil)
	request.Header.Set("User-Agent", forged)
	request.Header.Set("X-Request-Id", forged)
	request.Header.Set("X-Forwarded-For", forged)
	response := fixture.answer(request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Code)
	}
	// logLines fails the test if any line is not one whole JSON object.
	if forgeries := logLines(t, fixture.logs, "signed in"); len(forgeries) != 0 {
		t.Errorf("the log has %d lines saying someone signed in, and nobody did", len(forgeries))
	}
	requests := logLines(t, fixture.logs, "request completed")
	if len(requests) != 1 || requests[0]["request_id"] != response.Header().Get("X-Request-Id") || requests[0]["client_ip"] != "192.0.2.1" {
		t.Errorf("the log has %v, want one line with the ID the site gave the request and the address it really came from", requests)
	}
	if lines := strings.Count(fixture.logs.String(), "\n"); lines != 1 {
		t.Errorf("one request wrote %d lines to the log, want 1", lines)
	}
}
