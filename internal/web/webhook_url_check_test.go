package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

const urlCheckPath = "/webhooks/validate-url"

// urlError is the whole answer to a check of a URL the form would refuse.
func urlError(message string) string {
	return `<p id="url-error" class="govuk-error-message"><span class="govuk-visually-hidden">Error:</span> ` + message + `</p>`
}

// countingResolver counts the names it is asked to look up.
type countingResolver struct {
	testResolver
	lookups int
}

func (resolver *countingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	resolver.lookups++
	return resolver.testResolver.LookupNetIP(ctx, network, host)
}

// newURLCheckApplication returns an app whose guard counts the names it looks up.
func newURLCheckApplication(t *testing.T) (*Application, *countingResolver) {
	t.Helper()
	app, _, _ := newWebhookApplication(t)
	resolver := &countingResolver{testResolver: testResolver{"intranet.example.com": "10.1.2.3", "public.example.com": "8.8.8.8"}}
	app.guard = webhook.NewGuard(resolver)
	return app, resolver
}

func checkURL(destination string) url.Values {
	return url.Values{"url": {destination}}
}

// The check and the form must never disagree, so each URL is put to both.
func TestAURLCheckGivesTheMessageTheFormWouldGive(t *testing.T) {
	testCases := map[string]struct {
		destination string
		want        string
	}{
		"nothing":                       {destination: "", want: "Enter a destination URL"},
		"only spaces":                   {destination: "   ", want: "Enter a destination URL"},
		"http":                          {destination: "http://example.com/hook", want: "Destination URL must start with https://"},
		"a user name":                   {destination: "https://user@example.com/hook", want: "Destination URL must not include a user name or password"},
		"another port":                  {destination: "https://example.com:8443/hook", want: "Destination URL must use port 443 or no port"},
		"no host":                       {destination: "https:///hook", want: "Enter a destination URL in the correct format, like https://example.com/webhooks"},
		"too long":                      {destination: "https://example.com/" + strings.Repeat("a", webhook.MaxURLLength), want: "Destination URL must be 2,048 characters or fewer"},
		"this machine":                  {destination: "https://127.0.0.1/hook", want: problemNotPublic},
		"the cloud metadata service":    {destination: "https://169.254.169.254/latest/meta-data/", want: problemNotPublic},
		"a name with a private address": {destination: intranetURL, want: problemNotPublic},
		"a private address in spaces":   {destination: "  https://10.0.0.5/hook  ", want: problemNotPublic},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

			checked := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(testCase.destination), member)

			if checked.Code != http.StatusOK || strings.TrimSpace(checked.Body.String()) != urlError(testCase.want) {
				t.Errorf("status = %d with %q, want 200 with the message %q and nothing else", checked.Code, checked.Body.String(), testCase.want)
			}

			form := newWebhookRequest(t, db)
			form.Set("url", testCase.destination)
			saved := send(t, routes, http.MethodPost, "/webhooks/new", form, member)
			if saved.Code != http.StatusUnprocessableEntity || !strings.Contains(saved.Body.String(), strings.TrimSpace(checked.Body.String())) {
				t.Errorf("the form answered %d and does not show the same message beside the field", saved.Code)
			}
		})
	}
}

func TestAURLCheckSaysNothingAboutAURLTheFormWouldAccept(t *testing.T) {
	for name, destination := range map[string]string{
		"a name with a public address":    "https://public.example.com/cpms/webhooks",
		"a name that cannot be looked up": newWebhookURL,
		"a public address":                "https://8.8.8.8/cpms/webhooks",
		"a public address with port 443":  "https://8.8.8.8:443/cpms/webhooks",
		"a URL with spaces around it":     "  " + newWebhookURL + "  ",
	} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

			checked := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(destination), member)

			if checked.Code != http.StatusOK || strings.TrimSpace(checked.Body.String()) != "" {
				t.Errorf("status = %d with %q, want 200 with nothing", checked.Code, checked.Body.String())
			}

			form := newWebhookRequest(t, db)
			form.Set("url", destination)
			if saved := send(t, routes, http.MethodPost, "/webhooks/new", form, member); saved.Code != http.StatusSeeOther {
				t.Errorf("the form answered %d, want it to accept the URL too", saved.Code)
			}
		})
	}
}

// The answer is one of a few fixed sentences. It never repeats what was typed, and a
// check leaves nothing behind it.
func TestAURLCheckNeverRepeatsOrStoresTheURL(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	for _, destination := range []string{
		`https://example.com/"><script>alert(1)</script>`,
		`http://example.com/"><script>alert(1)</script>`,
		"https://billing-database.example.com:5432/",
		intranetURL,
	} {
		body := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(destination), member).Body.String()

		for _, typed := range []string{"script", "example.com/\"", "billing-database", "intranet"} {
			if strings.Contains(body, typed) {
				t.Errorf("the answer to %s repeats %q", destination, typed)
			}
		}
	}
	if count(t, db, "SELECT COUNT(*) FROM webhooks") != seededCount || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a check stored something")
	}
}

// Nothing but htmx asks for a check, but anyone signed in can. The header changes nothing.
func TestAURLCheckAnswersTheSameWithOrWithoutHtmx(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	for _, destination := range []string{intranetURL, newWebhookURL} {
		plain := send(t, routes, http.MethodPost, urlCheckPath, checkURL(destination), member)
		enhanced := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(destination), member)

		if plain.Code != http.StatusOK || wholePage(plain) || plain.Body.String() != enhanced.Body.String() {
			t.Errorf("%s: status = %d without htmx, want 200 with the same message and no page around it", destination, plain.Code)
		}
	}
}

// htmx is told to send the URL alone. Whatever else arrives is not read.
func TestAURLCheckReadsOnlyTheURL(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	form := url.Values{
		"url":         {intranetURL},
		"team":        {teamValue(t, db, otherTeam)},
		"environment": {"not-a-number"},
		"events":      {"999"},
		"version":     {"abc"},
	}

	checked := sendHTMX(t, routes, http.MethodPost, urlCheckPath, form, member)

	if checked.Code != http.StatusOK || strings.TrimSpace(checked.Body.String()) != urlError(problemNotPublic) {
		t.Errorf("status = %d with %q, want 200 with the message for the URL", checked.Code, checked.Body.String())
	}
}

func TestURLChecksAreLimitedForEachUser(t *testing.T) {
	app, resolver := newURLCheckApplication(t)
	app.sender = &fakeSender{delivery: delivered()}
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for attempt := 1; attempt <= urlChecksPerMinute; attempt++ {
		checked := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), member)
		if checked.Code != http.StatusOK || strings.TrimSpace(checked.Body.String()) != urlError(problemNotPublic) {
			t.Fatalf("attempt %d: status = %d, want 200 with the message", attempt, checked.Code)
		}
	}

	refused := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), member)
	if refused.Code != http.StatusTooManyRequests || refused.Body.Len() != 0 {
		t.Errorf("one more: status = %d with %q, want 429 with nothing said about the URL", refused.Code, refused.Body.String())
	}
	// The count starts again a minute after the first check, which was moments ago.
	if wait, err := strconv.Atoi(refused.Header().Get("Retry-After")); err != nil || wait < 30 || wait > 61 {
		t.Errorf("Retry-After = %q, want most of a minute", refused.Header().Get("Retry-After"))
	}
	if resolver.lookups != urlChecksPerMinute {
		t.Errorf("looked names up %d times, want %d and none for the check that was refused", resolver.lookups, urlChecksPerMinute)
	}

	// The limit follows the account, and is not the one for test events.
	again := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if response := send(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), again); response.Code != http.StatusTooManyRequests {
		t.Errorf("the same account signed in again, without htmx: status = %d, want 429", response.Code)
	}
	if response := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), admin); response.Code != http.StatusOK {
		t.Errorf("another account: status = %d, want 200", response.Code)
	}
	if response := send(t, routes, http.MethodPost, webhookPath(t, app.db, memberTeam, "dev01")+"/test", url.Values{}, member); response.Code != http.StatusOK {
		t.Errorf("a test event after too many checks: status = %d, want 200", response.Code)
	}
}

// The two forms that save a URL look the same name up as the check does and say the same
// thing, so all three count against one limit. None of them can be used to get round
// another.
func TestTheFormsThatSaveAURLCountAgainstTheLimitOnURLChecks(t *testing.T) {
	app, resolver := newURLCheckApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	webhook := webhookPath(t, app.db, memberTeam, "dev01")

	// A name that leads inside, sent each of the three ways in turn until the limit is used up.
	adding := newWebhookRequest(t, app.db)
	adding.Set("url", intranetURL)
	changing := changeRequest(t, app.db)
	changing.Set("url", intranetURL)
	for attempt := 1; attempt <= urlChecksPerMinute; attempt++ {
		var response *httptest.ResponseRecorder
		want := http.StatusUnprocessableEntity
		switch attempt % 3 {
		case 0:
			response, want = sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), member), http.StatusOK
		case 1:
			response = send(t, routes, http.MethodPost, "/webhooks/new", adding, member)
		default:
			response = send(t, routes, http.MethodPost, webhook+"/edit", changing, member)
		}
		if response.Code != want || !strings.Contains(response.Body.String(), problemNotPublic) {
			t.Fatalf("attempt %d: status = %d, want %d with the message for the URL", attempt, response.Code, want)
		}
	}
	if resolver.lookups != urlChecksPerMinute {
		t.Fatalf("looked names up %d times, want %d", resolver.lookups, urlChecksPerMinute)
	}

	// One more of each is refused. These two forms have nothing wrong with them, so
	// each would have been saved.
	webhooksBefore, entriesBefore := count(t, app.db, "SELECT COUNT(*) FROM webhooks"), count(t, app.db, "SELECT COUNT(*) FROM audit_log")
	before := readWebhook(t, app.db, webhook)
	refusals := map[string]struct {
		response *httptest.ResponseRecorder
		typed    string
	}{
		"adding a webhook":   {send(t, routes, http.MethodPost, "/webhooks/new", newWebhookRequest(t, app.db), member), newWebhookURL},
		"changing a webhook": {send(t, routes, http.MethodPost, webhook+"/edit", changeRequest(t, app.db), member), changedWebhookURL},
	}
	for name, refusal := range refusals {
		body := refusal.response.Body.String()
		if refusal.response.Code != http.StatusTooManyRequests || !strings.Contains(body, tooManyURLChecks) {
			t.Errorf("%s over the limit: status = %d, want 429 with the message saying so", name, refusal.response.Code)
		}
		// The count starts again a minute after the first check, which was moments ago.
		if wait, err := strconv.Atoi(refusal.response.Header().Get("Retry-After")); err != nil || wait < 30 || wait > 61 {
			t.Errorf("%s over the limit: Retry-After = %q, want most of a minute", name, refusal.response.Header().Get("Retry-After"))
		}
		if !strings.Contains(body, `value="`+refusal.typed+`"`) {
			t.Errorf("%s over the limit: the form does not come back with the URL that was typed", name)
		}
	}
	if refused := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), member); refused.Code != http.StatusTooManyRequests {
		t.Errorf("the check over the limit: status = %d, want 429", refused.Code)
	}

	if resolver.lookups != urlChecksPerMinute {
		t.Errorf("looked names up %d times, want %d and none for a request that was refused", resolver.lookups, urlChecksPerMinute)
	}
	if got := count(t, app.db, "SELECT COUNT(*) FROM webhooks"); got != webhooksBefore {
		t.Errorf("webhooks has %d rows, want %d: a form over the limit was saved", got, webhooksBefore)
	}
	if after := readWebhook(t, app.db, webhook); !sameWebhook(before, after) {
		t.Errorf("the webhook changed from %+v to %+v: a form over the limit was saved", before, after)
	}
	if got := count(t, app.db, "SELECT COUNT(*) FROM audit_log"); got != entriesBefore {
		t.Errorf("the audit log has %d entries, want %d: nothing was done", got, entriesBefore)
	}

	// The limit follows the account.
	if response := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL), admin); response.Code != http.StatusOK {
		t.Errorf("another account: status = %d, want 200", response.Code)
	}
}

func TestAURLCheckNeedsSomeoneSignedIn(t *testing.T) {
	app, resolver := newURLCheckApplication(t)
	routes := app.Routes()

	plain := send(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL))
	enhanced := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL(intranetURL))

	if plain.Code != http.StatusSeeOther || plain.Header().Get("Location") != "/sign-in" {
		t.Errorf("without htmx: status = %d to %q, want 303 to /sign-in", plain.Code, plain.Header().Get("Location"))
	}
	if enhanced.Code != http.StatusUnauthorized || enhanced.Header().Get("HX-Redirect") != "/sign-in" {
		t.Errorf("with htmx: status = %d with HX-Redirect %q, want 401 to /sign-in", enhanced.Code, enhanced.Header().Get("HX-Redirect"))
	}
	if strings.Contains(plain.Body.String()+enhanced.Body.String(), "govuk-error-message") || resolver.lookups != 0 {
		t.Error("a URL was checked for someone who is not signed in")
	}
}

func TestAURLCheckFromAnotherSiteIsRefused(t *testing.T) {
	app, resolver := newURLCheckApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := postFromAnotherSite(t, routes, urlCheckPath, checkURL(intranetURL), member)

	if response.Code != http.StatusForbidden || resolver.lookups != 0 {
		t.Errorf("status = %d after %d lookups, want 403 and none", response.Code, resolver.lookups)
	}
}

func TestAnOversizedURLCheckIsRefused(t *testing.T) {
	app, resolver := newURLCheckApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := sendHTMX(t, routes, http.MethodPost, urlCheckPath, checkURL("https://intranet.example.com/"+strings.Repeat("a", maxWebhookFormBytes)), member)

	if response.Code != http.StatusBadRequest || resolver.lookups != 0 {
		t.Errorf("status = %d after %d lookups, want 400 and none", response.Code, resolver.lookups)
	}
}

// Every account the database allows today could save a destination URL somewhere, so the
// refusal is tried with ones it does not allow. The policy is still asked, so that a role
// added later with no right to save a URL is refused here without anyone remembering to.
func TestAURLCheckIsOnlyForSomeoneWhoCouldSaveAURL(t *testing.T) {
	subjects := map[string]struct {
		subject authz.Subject
		want    bool
	}{
		"an admin":                 {subject: authz.Subject{UserID: 1, Role: authz.RoleAdmin}, want: true},
		"a member of a team":       {subject: authz.Subject{UserID: 2, Role: authz.RoleMember, TeamID: 3}, want: true},
		"a member of no team":      {subject: authz.Subject{UserID: 2, Role: authz.RoleMember}, want: false},
		"a role the policy lacks":  {subject: authz.Subject{UserID: 2, Role: "auditor", TeamID: 3}, want: false},
		"nobody, with nothing set": {subject: authz.Subject{}, want: false},
	}
	for name, testCase := range subjects {
		if got := mayCheckDestinations(testCase.subject); got != testCase.want {
			t.Errorf("%s: may check a URL = %t, want %t", name, got, testCase.want)
		}
	}

	app, resolver := newURLCheckApplication(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, urlCheckPath, strings.NewReader(checkURL(intranetURL).Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	withoutTeam := currentUser{ID: 2, DisplayName: "A member of no team", Subject: subjects["a member of no team"].subject}
	recorder := httptest.NewRecorder()

	app.webhookURLCheck(recorder, request.WithContext(context.WithValue(request.Context(), userKey, withoutTeam)))

	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "You do not have permission to use this page") {
		t.Errorf("status = %d, want the 403 page", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), "govuk-error-message") || resolver.lookups != 0 {
		t.Error("the URL was checked for someone who could not save one")
	}
}

func TestWebhookFormsCheckTheURLWhenTheFieldIsLeft(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	for _, target := range []string{"/webhooks/new", webhookPath(t, db, memberTeam, "dev01") + "/edit"} {
		page := send(t, routes, http.MethodGet, target, nil, member).Body.String()

		for what, want := range map[string]string{
			"a field htmx checks once it has been changed": `aria-describedby="url-hint url-message" hx-post="` + urlCheckPath + `" hx-trigger="change" hx-target="#url-message" hx-params="url" hx-sync="this:replace">`,
			"a box for the answer that is read out":        `<div id="url-message" aria-live="polite">`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("%s does not have %s", target, what)
			}
		}
		if strings.Contains(page, "govuk-error-message") {
			t.Errorf("%s shows a message before anything has been checked", target)
		}
	}
}
