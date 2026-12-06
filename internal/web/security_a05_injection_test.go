package web

// A05:2025 Injection: text that tries to be SQL, markup, a template, a header or a path,
// in every field, address and filter, and on every page that later shows it.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/ratelimit"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// hostileText is text written to be taken for something other than text.
var hostileText = map[string]string{
	"SQL that is always true":            `' OR '1'='1`,
	"SQL that drops a table":             `'; DROP TABLE webhooks; --`,
	"SQL in double quotes":               `" OR ""="`,
	"SQL after a number":                 `1; DELETE FROM users`,
	"SQL that reads another table":       `' UNION SELECT password_hash FROM users --`,
	"SQL that is also a legal team name": `DROP TABLE teams--`,
	"a script":                           `<script>alert(1)</script>`,
	"markup that closes an attribute":    `"><img src=x onerror=alert(1)>`,
	"markup that closes a single quote":  `'><svg onload=alert(1)>`,
	"a script as an address":             `javascript:alert(1)`,
	"a template action":                  `{{ .Page.Secret }}`,
	"a second header":                    "a\r\nSet-Cookie: session=forged",
	"a path to another file":             `../../../../etc/passwd`,
	"a zero byte":                        "a\x00b",
}

// needsEscaping reports whether text has a character that means something in HTML. If it
// has, a page that shows it has to write it another way, so the text as it was typed is
// never in the page.
func needsEscaping(text string) bool {
	return strings.ContainsAny(text, `<>"'&`)
}

// checkHostile reports whether an answer treated hostile text as anything but text.
func checkHostile(t *testing.T, what, text string, response *httptest.ResponseRecorder) {
	t.Helper()
	body := response.Body.String()
	if response.Code >= http.StatusInternalServerError {
		t.Errorf("%s: status = %d", what, response.Code)
	}
	if detail := internalsIn(body); detail != "" {
		t.Errorf("%s: the page shows %q, which comes from inside the program", what, detail)
	}
	if needsEscaping(text) && strings.Contains(body, text) {
		t.Errorf("%s: the page contains the text as it was typed, not escaped", what)
	}
	for name, values := range response.Header() {
		if strings.Contains(strings.Join(values, " "), "forged") || strings.Contains(strings.Join(values, " "), text) {
			t.Errorf("%s: the header %s contains what was typed", what, name)
		}
	}
}

// Every field of every form is sent each piece of hostile text in turn, with the rest of
// the form as it should be. Two things may happen. The form is refused and nothing
// changes, or it is accepted and the text is stored exactly as it was typed. Either way
// nothing is run: the tables are as they were, and no page shows the text as markup.
func TestSecurityHostileTextInAFormIsRefusedOrStoredAsText(t *testing.T) {
	fixture := newSecurityFixture(t)

	sent, kept := 0, 0
	for _, route := range fixture.posts(t) {
		change, found := changeFor(t, route)
		// Signing in is tested by itself below: wrong passwords there lock the account.
		if !found || change.logged != "" {
			continue
		}
		_, fields := change.request(t, fixture)
		for field := range fields {
			for name, text := range hostileText {
				values := []string{text}
				if field == "url" {
					// As it is, the text is not a URL and is refused for that. Inside one
					// it gets as far as the database.
					values = append(values, "https://example.com/hook?q="+text)
				}
				for _, value := range values {
					request, _, _ := fixture.requestWith(t, route, func(form url.Values) { form.Set(field, value) })
					before := fixture.stored(t)
					what := route.String() + " with " + name + " in " + field
					sent++

					response := fixture.answer(request)
					after := fixture.stored(t)

					checkHostile(t, what, value, response)
					switch {
					case response.Code >= http.StatusBadRequest || change.readsOnly:
						if after != before {
							t.Errorf("%s: status = %d, and something changed: %s", what, response.Code, whatChanged(before, after))
						}
					case strings.Contains(field, "password"):
						// A password that the rules accept is the one thing never stored as typed.
						kept++
						if strings.Contains(after, value) && !strings.Contains(before, value) {
							t.Errorf("%s: the password is stored as it was typed", what)
						}
					case !strings.Contains(after, value):
						t.Errorf("%s: status = %d, and the text was not stored as it was typed: %s", what, response.Code, whatChanged(before, after))
					default:
						kept++
						next := send(t, fixture.routes, http.MethodGet, response.Header().Get("Location"), nil, fixture.admin)
						checkHostile(t, what+", on the page it leads to", value, next)
					}
				}
			}
		}
	}

	if sent < 200 || kept < 10 {
		t.Fatalf("sent %d forms and %d were accepted, so too little was tested", sent, kept)
	}
}

// The same text where an ID belongs in an address, in the filters the audit log reads from
// the address, and in the headers a browser sends.
func TestSecurityHostileTextInAnAddressFindsNothing(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.spares(t)
	before := fixture.stored(t)
	hostile := map[string]string{"a number too long to be an ID": strings.Repeat("9", 5000)}
	for name, text := range hostileText {
		hostile[name] = text
	}

	asked := 0
	for _, route := range fixture.everyRoute(t) {
		for name, text := range hostile {
			if strings.Contains(route.pattern, "{id}") {
				asked++
				fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
				address := strings.Replace(route.pattern, "{id}", url.PathEscape(text), 1)
				response := fixture.answer(fromThisSite(t, route.method, address, nil, fixture.admin))

				checkHostile(t, route.String()+" with "+name+" as the ID", text, response)
				if response.Code != http.StatusNotFound {
					t.Errorf("%s with %s as the ID: status = %d, want 404", route, name, response.Code)
				}
			}
			if route.method == http.MethodGet {
				asked++
				query := url.Values{"action": {text}, "page": {text}, "id": {text}, "q": {text}}
				response := send(t, fixture.routes, http.MethodGet, fixture.address(t, route.pattern)+"?"+query.Encode(), nil, fixture.admin)

				checkHostile(t, route.String()+" with "+name+" in the query", text, response)
			}
		}
	}
	if asked == 0 {
		t.Fatal("nothing was asked")
	}

	for name, text := range hostileText {
		// A browser cannot send a header with a line break or a zero byte in it.
		if strings.ContainsAny(text, "\r\n\x00") {
			continue
		}
		request := fromThisSite(t, http.MethodGet, "/admin/audit", nil, fixture.admin)
		for _, header := range []string{"X-Forwarded-For", "X-Request-Id", "User-Agent", "Referer", "Accept-Language"} {
			request.Header.Set(header, text)
		}
		checkHostile(t, name+" in the headers", text, fixture.answer(request))
	}

	if after := fixture.stored(t); after != before {
		t.Errorf("a request changed something: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("a test event was sent")
	}
	// logLines fails the test if any line of the log is not one whole JSON object.
	if len(logLines(t, fixture.logs, "request completed")) < asked {
		t.Error("not every request was logged")
	}
}

// The email address is the one thing a visitor types that is looked up in the database
// before they have signed in.
func TestSecurityHostileTextAtSignInOpensNoSession(t *testing.T) {
	fixture := newSecurityFixture(t)
	before := fixture.stored(t)
	attempts := map[string]string{
		"the administrator's address, then a comment":     seed.AdminEmail + `' --`,
		"the administrator's address, then always true":   seed.AdminEmail + `' OR '1'='1`,
		"the administrator's address in an always-true":   `' OR email = '` + seed.AdminEmail,
		"the administrator's address with a wildcard":     `%`,
		"the administrator's address in a different case": strings.ToUpper(seed.AdminEmail) + `'`,
	}
	for name, text := range hostileText {
		attempts[name] = text
	}

	for name, email := range attempts {
		fixture.app.signInLimiter = ratelimit.New(signInAttemptsPerMinute, time.Minute)

		response := send(t, fixture.routes, http.MethodPost, "/sign-in", credentials(email, testAdminPassword))

		checkHostile(t, name, email, response)
		if response.Code != http.StatusUnprocessableEntity || sessionCookie(response) != nil {
			t.Errorf("%s: status = %d, want 422 and no session", name, response.Code)
		}
	}

	if after := fixture.stored(t); after != before {
		t.Errorf("an attempt changed something: %s", whatChanged(before, after))
	}
	if count(t, fixture.db, "SELECT COUNT(*) FROM sessions") != 2 {
		t.Error("an attempt opened a session")
	}
	signIn(t, fixture.routes, seed.AdminEmail, testAdminPassword)
}

// The forms refuse most markup, so it is put straight into every column a page shows, as
// it would be if a check were ever loosened or a row arrived another way. Every page is
// then opened by both users. None may show the text as markup, and each piece has to turn
// up escaped on at least one page, or the test has not looked where it is shown.
func TestSecurityNoPageShowsStoredTextAsMarkup(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.spares(t)
	const markup = `"><script>alert(1)</script>`
	const escaped = `&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;`

	// The addresses are worked out first, while the rows still have the names the seed gave them.
	pages := map[string]string{}
	for _, route := range fixture.everyRoute(t) {
		if route.method == http.MethodGet {
			pages[route.String()] = fixture.address(t, route.pattern)
		}
	}
	webhookID := strings.TrimPrefix(fixture.address(t, "/webhooks/{id}"), "/webhooks/")
	taken := newWebhookRequest(t, fixture.db)
	taken.Set("environment", environmentValue(t, fixture.db, "dev01"))
	spare := map[string]string{
		"team":        teamPath(t, fixture.db, spareTeam),
		"environment": environmentPath(t, fixture.db, spareEnvironment),
		"event type":  eventTypePath(t, fixture.db, spareEventType),
	}

	seen := map[string]bool{}
	text := func(marker string) string {
		seen[marker] = false
		return marker + markup
	}
	plant := func(statement string, arguments ...any) {
		t.Helper()
		if _, err := fixture.db.ExecContext(t.Context(), statement, arguments...); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	detail, err := json.Marshal(auditedWebhook{Team: text("xss-audit-team"), Environment: "dev01"})
	if err != nil {
		t.Fatalf("write the audit detail: %v", err)
	}
	teamName, spareTeamName := text("xss-team"), text("xss-spare-team")
	environmentName, spareEnvironmentName := text("xss-environment"), text("xss-spare-environment")
	spareCode := text("xss-spare-code") + ".x"
	plant("UPDATE teams SET name = ? WHERE name = ?", teamName, memberTeam)
	plant("UPDATE teams SET name = ? WHERE name = ?", spareTeamName, spareTeam)
	plant("UPDATE environments SET name = ? WHERE name = 'dev01'", environmentName)
	plant("UPDATE environments SET name = ? WHERE name = ?", spareEnvironmentName, spareEnvironment)
	plant("UPDATE event_types SET code = ?, description = ? WHERE code = 'payment.succeeded'", text("xss-code")+".x", text("xss-description"))
	plant("UPDATE event_types SET code = ? WHERE code = ?", spareCode, spareEventType)
	plant("UPDATE webhooks SET url = ?, secret_last4 = ?, secret_ciphertext = ? WHERE id = ?",
		"https://example.com/"+text("xss-url"), text("xss-last-four"), testSecrets(t).Seal([]byte(text("xss-secret"))), webhookID)
	plant("UPDATE users SET display_name = ?", text("xss-name"))
	plant("UPDATE users SET email = ? WHERE email = ?", text("xss-email")+"@example.com", seed.MemberEmail)
	plant(`INSERT INTO audit_log (user_id, user_email, action, entity, detail, ip_address, request_id)
		VALUES ((SELECT id FROM users WHERE role = 'member'), ?, ?, 'webhook', ?, ?, ?)`,
		text("xss-audit-who"), text("xss-audit-action"), string(detail), text("xss-audit-address"), text("xss-audit-request"))
	fixture.sender.delivery = webhook.Delivery{
		Outcome: webhook.Delivered, Status: http.StatusOK,
		EventID: text("xss-event-id"), Timestamp: text("xss-timestamp"), Signature: text("xss-signature"), Body: text("xss-body"),
	}

	check := func(what string, response *httptest.ResponseRecorder) {
		t.Helper()
		body := response.Body.String()
		if response.Code >= http.StatusInternalServerError {
			t.Errorf("%s: status = %d", what, response.Code)
		}
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Errorf("%s: the page contains the script as markup", what)
		}
		for marker := range seen {
			if strings.Contains(body, marker+`"`) {
				t.Errorf("%s: the page shows %s without escaping the quote after it", what, marker)
			}
			if strings.Contains(body, marker+escaped) {
				seen[marker] = true
			}
		}
	}

	for name, address := range pages {
		check(name+" as an administrator", send(t, fixture.routes, http.MethodGet, address, nil, fixture.admin))
		check(name+" as a member", send(t, fixture.routes, http.MethodGet, address, nil, fixture.member))
	}

	// Pages that are the answer to a form: the result of a test event, and a refusal
	// that names the team and the environment.
	check("the result of a test event", send(t, fixture.routes, http.MethodPost, "/webhooks/"+webhookID+"/test", url.Values{}, fixture.admin))
	check("a webhook the team already has", send(t, fixture.routes, http.MethodPost, "/webhooks/new", taken, fixture.member))

	// The message on the next page after a deletion names what was deleted.
	deletions := map[string]url.Values{
		spare["team"] + "/delete":            teamDeletion(spareTeamName),
		spare["environment"] + "/delete":     environmentDeletion(spareEnvironmentName),
		spare["event type"] + "/delete":      eventTypeDeletion(spareCode),
		"/webhooks/" + webhookID + "/delete": webhookNamed(teamName, environmentName),
	}
	for address, form := range deletions {
		deleted := send(t, fixture.routes, http.MethodPost, address, form, fixture.admin)
		if deleted.Code != http.StatusSeeOther {
			t.Fatalf("POST %s: status = %d, want 303", address, deleted.Code)
		}
		next := send(t, fixture.routes, http.MethodGet, deleted.Header().Get("Location"), nil, fixture.admin)
		if !strings.Contains(next.Body.String(), "govuk-notification-banner") {
			t.Errorf("POST %s: the page it leads to has no message", address)
		}
		check("the message after POST "+address, next)
	}

	for marker, shown := range seen {
		if !shown {
			t.Errorf("no page showed %s escaped, so the page that shows it was not looked at", marker)
		}
	}
}
