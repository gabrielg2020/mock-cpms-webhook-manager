package web

// A01:2025 Broken Access Control: team isolation, the administrator's pages, requests
// forged from another site, fields a member may not set, destinations inside the
// network (server-side request forgery) and files outside the static folder.

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/ratelimit"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
)

// Whatever a member asks of another team's webhook, the answer is the one they get for a
// webhook that does not exist. A refusal would tell them the ID is in use, and the IDs
// could then be counted through.
func TestSecurityAMemberCannotTellAnotherTeamsWebhookFromOneThatDoesNotExist(t *testing.T) {
	fixture := newSecurityFixture(t)
	theirs := []string{webhookPath(t, fixture.db, otherTeam, "dev01"), webhookPath(t, fixture.db, otherTeam, "prod")}
	fixture.spares(t)
	before := fixture.stored(t)

	walked := 0
	for _, route := range fixture.everyRoute(t) {
		rest, isWebhook := strings.CutPrefix(route.pattern, "/webhooks/{id}")
		if !isWebhook {
			// Everything under /admin is for administrators alone, which
			// TestSecurityEveryAdminAddressRefusesAMember covers.
			if strings.Contains(route.pattern, "{") && !strings.HasPrefix(route.pattern, "/admin/") {
				t.Errorf("%s has an ID in it that this test knows nothing about: decide who may use it, and test that here", route)
			}
			continue
		}
		walked++

		var form url.Values
		if route.method == http.MethodPost {
			if change, found := changeFor(t, route); found {
				_, form = change.request(t, fixture)
			}
		}
		// The limit on test events is per user, and is not what this test is about.
		fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
		missing := fixture.answer(fromThisSite(t, route.method, "/webhooks/999999"+rest, form, fixture.member))
		if missing.Code != http.StatusNotFound {
			t.Fatalf("%s for a webhook that does not exist: status = %d, want 404", route, missing.Code)
		}

		for _, path := range theirs {
			response := fixture.answer(fromThisSite(t, route.method, path+rest, form, fixture.member))

			if response.Code != http.StatusNotFound {
				t.Errorf("%s %s: status = %d, want 404", route.method, path+rest, response.Code)
			}
			if response.Body.String() != missing.Body.String() {
				t.Errorf("%s %s: the page differs from the one for a webhook that does not exist", route.method, path+rest)
			}
		}
	}

	if walked == 0 {
		t.Fatal("no webhook routes were walked")
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("a request for another team's webhook changed something: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Errorf("a test event was sent to %q", fixture.sender.destinations)
	}
	if len(logLines(t, fixture.logs, "access denied")) != 0 {
		t.Error("another team's webhook was answered as a refusal somewhere, which shows it exists")
	}

	list := send(t, fixture.routes, http.MethodGet, "/webhooks", nil, fixture.member).Body.String()
	for _, theirURL := range otherTeamURLs {
		if strings.Contains(list, theirURL) {
			t.Errorf("the member's list shows another team's webhook %s", theirURL)
		}
	}
	// The queries filter by team and the policy checks again. If the policy had to refuse
	// a row, the answers above were still right, but a query has lost its filter.
	if refusals := logLines(t, fixture.logs, "a query returned a webhook the policy refuses"); len(refusals) != 0 {
		t.Errorf("the policy had to refuse %d rows that a query should not have returned", len(refusals))
	}
}

// memberMay is the permission matrix as a member meets it, route by route, for their own
// team's webhooks: outside production everything but deleting, and in production only
// looking and sending a test event. A new route for a webhook needs a line here, and the
// test says so until it has one.
var memberMay = map[string]struct{ outsideProduction, inProduction bool }{
	"GET /webhooks/{id}":                {outsideProduction: true, inProduction: true},
	"POST /webhooks/{id}/test":          {outsideProduction: true, inProduction: true},
	"GET /webhooks/{id}/edit":           {outsideProduction: true},
	"POST /webhooks/{id}/edit":          {outsideProduction: true},
	"GET /webhooks/{id}/signing-secret": {outsideProduction: true},
	"GET /webhooks/{id}/rotate-secret":  {outsideProduction: true},
	"POST /webhooks/{id}/rotate-secret": {outsideProduction: true},
	"GET /webhooks/{id}/delete":         {},
	"POST /webhooks/{id}/delete":        {},
}

// A member can see their own team's webhooks, so what they may not do to one is refused
// with the 403 page, and nothing is changed.
func TestSecurityAMemberMayDoToTheirOwnWebhooksOnlyWhatThePolicyAllows(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.spares(t)
	own := []struct {
		path       string
		production bool
	}{
		{path: webhookPath(t, fixture.db, memberTeam, "dev01")},
		{path: webhookPath(t, fixture.db, memberTeam, "prod"), production: true},
	}

	refusals := 0
	for _, route := range fixture.everyRoute(t) {
		rest, isWebhook := strings.CutPrefix(route.pattern, "/webhooks/{id}")
		if !isWebhook {
			continue
		}
		may, known := memberMay[route.String()]
		if !known {
			t.Errorf("%s is not in memberMay: say whether a member may use it, outside production and in it", route)
			continue
		}
		for _, webhook := range own {
			allowed := may.outsideProduction
			if webhook.production {
				allowed = may.inProduction
			}
			var form url.Values
			if route.method == http.MethodPost {
				if change, found := changeFor(t, route); found {
					_, form = change.request(t, fixture)
				}
			}
			fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
			before := fixture.stored(t)
			what := route.method + " " + webhook.path + rest

			response := fixture.answer(fromThisSite(t, route.method, webhook.path+rest, form, fixture.member))

			if allowed {
				if response.Code != http.StatusOK && response.Code != http.StatusSeeOther {
					t.Errorf("%s: status = %d, want it carried out", what, response.Code)
				}
				continue
			}
			refusals++
			if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
				t.Errorf("%s: status = %d, want the 403 page", what, response.Code)
			}
			if strings.Contains(response.Body.String(), "<form") {
				t.Errorf("%s: the refusal shows the form", what)
			}
			if after := fixture.stored(t); after != before {
				t.Errorf("%s: the refused request changed something: %s", what, whatChanged(before, after))
			}
		}
	}

	if refusals == 0 {
		t.Fatal("nothing was refused")
	}
	if denials := logLines(t, fixture.logs, "access denied"); len(denials) != refusals {
		t.Errorf("refusals logged = %d, want %d", len(denials), refusals)
	}
	if views := secretViews(t, fixture.db); views != 1 {
		t.Errorf("views of a signing secret recorded = %d, want only the one that was allowed", views)
	}

	// Adding is the one thing with no webhook to ask about yet. The form never offers a
	// member production, so with the team's own production webhook gone only the policy
	// stands in the way of one sent by hand.
	if _, err := fixture.db.ExecContext(t.Context(), "DELETE FROM webhooks WHERE id = ?", strings.TrimPrefix(own[1].path, "/webhooks/")); err != nil {
		t.Fatalf("delete the production webhook: %v", err)
	}
	before := fixture.stored(t)
	inProduction := newWebhookRequest(t, fixture.db)
	inProduction.Set("environment", environmentValue(t, fixture.db, "prod"))
	added := send(t, fixture.routes, http.MethodPost, "/webhooks/new", inProduction, fixture.member)
	if added.Code != http.StatusForbidden || fixture.stored(t) != before {
		t.Errorf("a member adding a production webhook: status = %d, want 403 with nothing stored", added.Code)
	}
}

// The existing walk sends each admin route as it is written. This one sends real
// addresses and the forms that would work for an administrator.
func TestSecurityEveryAdminAddressRefusesAMember(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.spares(t)
	before := fixture.stored(t)

	asked := 0
	for _, route := range fixture.everyRoute(t) {
		if !strings.HasPrefix(route.pattern, "/admin") {
			continue
		}
		asked++
		address := fixture.address(t, route.pattern)
		var form url.Values
		if route.method == http.MethodPost {
			if change, found := changeFor(t, route); found {
				address, form = change.request(t, fixture)
			}
		}

		response := fixture.answer(fromThisSite(t, route.method, address, form, fixture.member))
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s %s as a member: status = %d, want the 403 page", route.method, address, response.Code)
		}
		if strings.Contains(body, "<form") || strings.Contains(body, "<table") || strings.Contains(body, `href="/admin`) {
			t.Errorf("%s %s as a member: the refusal shows part of the page", route.method, address)
		}
	}

	if asked == 0 {
		t.Fatal("no admin routes were walked")
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("a member changed something through an admin address: %s", whatChanged(before, after))
	}
	denials := logLines(t, fixture.logs, "access denied")
	if len(denials) != asked {
		t.Fatalf("refusals logged = %d, want one for each of the %d requests", len(denials), asked)
	}
	for _, denial := range denials {
		if denial["user_id"] == nil || denial["path"] == nil || denial["request_id"] == nil {
			t.Errorf("the refusal %v does not name the user, the address and the request", denial)
		}
	}
}

// Each POST route is sent the request that would work, as a page on another site would
// make a signed-in administrator's browser send it. TestSecurityEveryChangeIsRecorded
// shows that the same requests are carried out when they come from this site.
func TestSecurityEveryChangeIsRefusedWhenItComesFromAnotherSite(t *testing.T) {
	fixture := newSecurityFixture(t)
	// The header htmx sends is no proof of where a request came from, so it earns nothing.
	forgeries := map[string]map[string]string{
		"a browser that says where the request came from": {"Sec-Fetch-Site": "cross-site"},
		"an older browser, which only names the origin":   {"Origin": "https://evil.example"},
		"the same, with the header htmx sends":            {"Sec-Fetch-Site": "cross-site", "HX-Request": "true"},
		"an older browser, with the header htmx sends":    {"Origin": "https://evil.example", "HX-Request": "true"},
	}

	// The requests are made ready first, because making one ready can put something in place.
	var forged []*http.Request
	for _, route := range fixture.posts(t) {
		for _, headers := range forgeries {
			request, _, found := fixture.requestFor(t, route)
			if !found {
				continue
			}
			request.Header.Del("Sec-Fetch-Site")
			for header, value := range headers {
				request.Header.Set(header, value)
			}
			forged = append(forged, request)
		}
	}
	before := fixture.stored(t)

	for _, request := range forged {
		response := fixture.answer(request)

		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "did not come from this site") {
			t.Errorf("POST %s: status = %d, want the 403 page", request.URL.Path, response.Code)
		}
		if len(response.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("POST %s: the refusal set a cookie", request.URL.Path)
		}
	}
	refused := len(forged)

	if after := fixture.stored(t); after != before {
		t.Errorf("a request from another site changed something: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("a request from another site sent a test event")
	}
	if stillIn := send(t, fixture.routes, http.MethodGet, "/", nil, fixture.admin); stillIn.Code != http.StatusOK {
		t.Errorf("a request from another site signed the administrator out: status = %d", stillIn.Code)
	}
	if logged := len(logLines(t, fixture.logs, "cross-origin request refused")); logged != refused {
		t.Errorf("refusals logged = %d, want %d", logged, refused)
	}
}

// How the check tells a forged request from a real one. A request with neither header is
// let through: the browsers in use today send at least one of them with a POST, so the
// check takes such a request to come from a program and not from a page. OWASP's advice
// is stricter and would refuse it. The session cookie's SameSite setting is the second
// line of defence for that case.
func TestSecurityARequestIsJudgedByWhereTheBrowserSaysItCameFrom(t *testing.T) {
	fixture := newSecurityFixture(t)

	testCases := map[string]struct {
		method      string
		headers     map[string]string
		wantRefused bool
	}{
		"another site":                                {method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantRefused: true},
		"another site under the same domain":          {method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "same-site"}, wantRefused: true},
		"another site, whatever origin it claims":     {method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://example.com"}, wantRefused: true},
		"an older browser on another site":            {method: http.MethodPost, headers: map[string]string{"Origin": "https://evil.example"}, wantRefused: true},
		"an older browser, from a sandboxed frame":    {method: http.MethodPost, headers: map[string]string{"Origin": "null"}, wantRefused: true},
		"another site, with a method other than POST": {method: http.MethodDelete, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantRefused: true},
		"this site":                       {method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "same-origin"}},
		"an older browser on this site":   {method: http.MethodPost, headers: map[string]string{"Origin": "https://example.com"}},
		"typed or bookmarked by the user": {method: http.MethodPost, headers: map[string]string{"Sec-Fetch-Site": "none"}},
		"not a browser":                   {method: http.MethodPost},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			// httptest sends every request to example.com, so that is this site's origin here.
			request := fromThisSite(t, testCase.method, teamsPath+"/new", url.Values{"name": {"A"}}, fixture.admin)
			request.Header.Del("Sec-Fetch-Site")
			for header, value := range testCase.headers {
				request.Header.Set(header, value)
			}

			response := fixture.answer(request)

			if refused := response.Code == http.StatusForbidden; refused != testCase.wantRefused {
				t.Errorf("status = %d, want refused = %t", response.Code, testCase.wantRefused)
			}
		})
	}
}

// The check on where a request came from only looks at requests that change something,
// so it relies on this: opening a page changes nothing. The one thing recorded is a view
// of a signing secret.
func TestSecurityOpeningAPageChangesNothing(t *testing.T) {
	fixture := newSecurityFixture(t)
	before := fixture.stored(t)

	opened := 0
	for _, route := range fixture.everyRoute(t) {
		if route.method != http.MethodGet {
			continue
		}
		address := fixture.address(t, route.pattern)
		for who, cookie := range map[string]*http.Cookie{"an administrator": fixture.admin, "a member": fixture.member} {
			opened++
			if response := send(t, fixture.routes, http.MethodGet, address, nil, cookie); response.Code >= http.StatusInternalServerError {
				t.Errorf("GET %s as %s: status = %d", address, who, response.Code)
			}
		}
	}

	if opened == 0 {
		t.Fatal("no pages were opened")
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("opening a page changed something: %s", whatChanged(before, after))
	}
	if views := secretViews(t, fixture.db); views != 2 {
		t.Errorf("views of a signing secret recorded = %d, want 2: one by each user", views)
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("opening a page sent a test event")
	}
}

// A member's forms have no field for any of these. Adding one by hand, in the form or in
// the address, must change nothing.
func TestSecurityAMemberCannotSetWhatTheirFormsDoNotOffer(t *testing.T) {
	fixture := newSecurityFixture(t)
	own := webhookPath(t, fixture.db, memberTeam, "dev01")
	theirs := webhookPath(t, fixture.db, otherTeam, "dev01")
	theirID := strings.TrimPrefix(theirs, "/webhooks/")
	theirTeam := teamValue(t, fixture.db, otherTeam)
	theirsBefore, ownBefore := readWebhook(t, fixture.db, theirs), readWebhook(t, fixture.db, own)
	usersBefore := fixture.read(t, "SELECT id, role, team_id FROM users ORDER BY id")

	extras := url.Values{
		"id": {theirID}, "webhook_id": {theirID}, "team": {theirTeam}, "team_id": {theirTeam},
		"environment": {environmentValue(t, fixture.db, "prod")}, "environment_id": {environmentValue(t, fixture.db, "prod")},
		"secret": {"chosen-by-the-member"}, "secret_last4": {"mine"}, "secret_ciphertext": {"00"},
		"role": {"admin"}, "user_id": {"1"}, "updated_by": {"1"}, "is_production": {"0"},
	}

	change := changeRequest(t, fixture.db)
	for field, values := range extras {
		change[field] = values
	}
	changed := send(t, fixture.routes, http.MethodPost, own+"/edit?"+extras.Encode(), change, fixture.member)
	if changed.Code != http.StatusSeeOther {
		t.Fatalf("change: status = %d, want 303", changed.Code)
	}
	ownAfter := readWebhook(t, fixture.db, own)
	if ownAfter.team != memberTeam || ownAfter.environment != "dev01" || !bytes.Equal(ownAfter.sealed, ownBefore.sealed) || ownAfter.url != changedWebhookURL {
		t.Errorf("after the change: %s %s %s, want the same team, environment and secret with the new URL", ownAfter.team, ownAfter.environment, ownAfter.url)
	}

	// The team is the only extra here that the form for adding has a field for, and only
	// an administrator's form has it.
	added := newWebhookRequest(t, fixture.db)
	for _, field := range []string{"id", "team", "team_id", "secret", "secret_last4", "role", "user_id", "updated_by"} {
		added[field] = extras[field]
	}
	create := send(t, fixture.routes, http.MethodPost, "/webhooks/new?team="+theirTeam, added, fixture.member)
	if create.Code != http.StatusSeeOther {
		t.Fatalf("add: status = %d, want 303", create.Code)
	}
	if got := readWebhook(t, fixture.db, create.Header().Get("Location")); got.team != memberTeam || got.environment != "int" {
		t.Errorf("the webhook was added for %s in %s, want the member's own team in int", got.team, got.environment)
	}
	if secret := storedSecret(t, fixture.db, create.Header().Get("Location")); secret == "chosen-by-the-member" || len(secret) != 43 {
		t.Error("the new webhook's secret is not one the application made")
	}

	if !sameWebhook(theirsBefore, readWebhook(t, fixture.db, theirs)) {
		t.Error("another team's webhook was changed")
	}
	if count(t, fixture.db, "SELECT COUNT(*) FROM webhooks WHERE team_id = ?", theirTeam) != len(otherTeamURLs) {
		t.Error("a webhook was added to, or taken from, another team")
	}
	if usersAfter := fixture.read(t, "SELECT id, role, team_id FROM users ORDER BY id"); fmt.Sprint(usersAfter) != fmt.Sprint(usersBefore) {
		t.Errorf("the users' roles and teams were %v and are now %v", usersBefore, usersAfter)
	}
}

// privateNames is what a look-up answers in these tests, for names that lead inside the
// network. The numbers are other ways of writing 127.0.0.1, which a system's own resolver
// reads as that address.
var privateNames = map[string]string{
	"intranet.example.com": "10.1.2.3",
	"metadata.example.com": "169.254.169.254",
	"localhost":            "127.0.0.1",
	"2130706433":           "127.0.0.1",
	"0x7f.0.0.1":           "127.0.0.1",
	"0177.0.0.1":           "127.0.0.1",
	"127.1":                "127.0.0.1",
}

// thisMachine is ways of writing an address on the server itself, as a URL holds them.
// They are the only ones tried through the real client, so that if its check were ever
// broken a test would connect to nothing but the machine it runs on.
var thisMachine = map[string]string{
	"this machine":                                   "127.0.0.1",
	"this machine, another loopback address":         "127.8.9.10",
	"this machine, IPv6":                             "[::1]",
	"this machine written as IPv6":                   "[::ffff:127.0.0.1]",
	"the unspecified address, which is this machine": "0.0.0.0",
	"the unspecified address, IPv6":                  "[::]",
	"a name for this machine":                        "localhost",
	"this machine as one decimal number":             "2130706433",
	"this machine in hexadecimal":                    "0x7f.0.0.1",
	"this machine in octal":                          "0177.0.0.1",
	"this machine with the middle numbers left out":  "127.1",
}

// insideTheNetwork is addresses that lead to the server's network or somewhere reserved.
var insideTheNetwork = map[string]string{
	"a private address, 10":                "10.0.0.5",
	"a private address, 172.16":            "172.16.0.9",
	"a private address, 192.168":           "192.168.1.1",
	"link-local":                           "169.254.1.1",
	"the cloud metadata service":           "169.254.169.254",
	"the cloud metadata service, IPv6":     "[fd00:ec2::254]",
	"an address shared by providers":       "100.64.0.1",
	"the metadata service written as IPv6": "[::ffff:a9fe:a9fe]",
	"a private address written as IPv6":    "[::ffff:10.0.0.5]",
	"IPv6 link-local":                      "[fe80::1]",
	"IPv6 unique local":                    "[fc00::1]",
	"this machine through a NAT64 gateway": "[64:ff9b::7f00:1]",
	"this machine inside a 6to4 address":   "[2002:7f00:1::1]",
	"broadcast":                            "255.255.255.255",
	"multicast":                            "224.0.0.1",
	"a name for a private address":         "intranet.example.com",
	"a name for the metadata service":      "metadata.example.com",
}

func TestSecurityADestinationThatIsNotPublicIsRefusedWhenItIsSaved(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.app.guard = webhook.NewGuard(testResolver(privateNames))
	existing := webhookPath(t, fixture.db, memberTeam, "dev01")
	before := fixture.stored(t)

	destinations := map[string]struct {
		url  string
		want string
	}{
		"a public address on another port":       {url: "https://8.8.8.8:8443/hook", want: "Destination URL must use port 443 or no port"},
		"a private address on another port":      {url: "https://10.0.0.5:8080/hook", want: "Destination URL must use port 443 or no port"},
		"a public address without HTTPS":         {url: "http://8.8.8.8/hook", want: "Destination URL must start with https://"},
		"a file on the server":                   {url: "file:///etc/passwd", want: "Destination URL must start with https://"},
		"a private address hidden behind a name": {url: "https://public.example.com@10.0.0.5/hook", want: "Destination URL must not include a user name or password"},
	}
	for _, hosts := range []map[string]string{thisMachine, insideTheNetwork} {
		for name, host := range hosts {
			destinations[name] = struct {
				url  string
				want string
			}{url: "https://" + host + "/hook", want: problemNotPublic}
		}
	}

	for name, destination := range destinations {
		t.Run(name, func(t *testing.T) {
			added := newWebhookRequest(t, fixture.db)
			added.Set("url", destination.url)
			create := send(t, fixture.routes, http.MethodPost, "/webhooks/new", added, fixture.member)

			changed := changeRequest(t, fixture.db)
			changed.Set("url", destination.url)
			change := send(t, fixture.routes, http.MethodPost, existing+"/edit", changed, fixture.member)

			for what, response := range map[string]int{"adding": create.Code, "changing": change.Code} {
				if response != http.StatusUnprocessableEntity {
					t.Errorf("%s: status = %d, want 422", what, response)
				}
			}
			if !strings.Contains(create.Body.String(), `<a href="#url">`+destination.want+`</a>`) || !strings.Contains(change.Body.String(), `<a href="#url">`+destination.want+`</a>`) {
				t.Errorf("the page does not say %q", destination.want)
			}
			// The check made as the field is left says the same as the form, and no more.
			fixture.app.urlCheckLimiter = ratelimit.New(urlChecksPerMinute, time.Minute)
			checked := send(t, fixture.routes, http.MethodPost, "/webhooks/validate-url", url.Values{"url": {destination.url}}, fixture.member)
			if checked.Code != http.StatusOK || !strings.Contains(checked.Body.String(), destination.want) || strings.Contains(checked.Body.String(), destination.url) {
				t.Errorf("the check made as the field is left: status = %d, want only the message %q", checked.Code, destination.want)
			}
			if after := fixture.stored(t); after != before {
				t.Errorf("the destination was stored: %s", whatChanged(before, after))
			}
		})
	}
}

// guardedSender is the real sender with the real client. Only the look-up of names is
// replaced, so that the test asks no name server: a name is given the address in names,
// and the connection to that address is then opened or refused by the client's own check.
func guardedSender(t *testing.T, names map[string]string) *webhook.Sender {
	t.Helper()
	client := webhook.NewGuardedClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("the guarded client's transport is not an *http.Transport")
	}

	checked := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if found, known := names[host]; known {
			host = found
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return checked(ctx, network, net.JoinHostPort(host, port))
	}
	return webhook.NewSender(client)
}

// The check when a URL is saved is a courtesy. This is the control: a destination that
// is already in the database, however it got there, has nothing sent to it. The other
// ranges are tested where the rule itself is, in internal/webhook, without connecting.
func TestSecurityADestinationThatIsNotPublicHasNothingSentToIt(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.app.sender = guardedSender(t, privateNames)
	path := webhookPath(t, fixture.db, memberTeam, "dev01")

	// The first two are refused for how they are written, before any connection is
	// tried. The rest are refused as the connection is about to be opened.
	const notOnConnecting = 2
	const circledDigits = "this machine in circled digits"
	destinations := []struct{ name, url string }{
		{name: "a public address on another port", url: "https://8.8.8.8:8443/hook"},
		{name: "a public address without HTTPS", url: "http://8.8.8.8/hook"},
		// A host that is not plain ASCII. Either it is refused for how it is written, or
		// the client turns the circled digits into plain ones, as a browser would, and it
		// is refused on connecting to 127.0.0.1. Nothing is sent either way.
		{name: circledDigits, url: "https://①②⑦.⓪.⓪.①/hook"},
	}
	for name, host := range thisMachine {
		destinations = append(destinations, struct{ name, url string }{name: name, url: "https://" + host + "/hook"})
	}

	for index, destination := range destinations {
		t.Run(destination.name, func(t *testing.T) {
			if _, err := fixture.db.ExecContext(t.Context(), "UPDATE webhooks SET url = ? WHERE id = ?", destination.url, strings.TrimPrefix(path, "/webhooks/")); err != nil {
				t.Fatalf("store the destination: %v", err)
			}
			fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
			fixture.logs.Reset()

			response := send(t, fixture.routes, http.MethodPost, path+"/test", url.Values{}, fixture.admin)
			body := response.Body.String()

			if response.Code != http.StatusOK || !strings.Contains(body, "Test event not delivered</h1>") {
				t.Fatalf("status = %d, want the page saying the event was not delivered", response.Code)
			}
			if !strings.Contains(body, "Nothing was sent. CPMS only sends events to public internet addresses, over HTTPS on port 443.") {
				t.Error("the page does not say that nothing was sent, and why")
			}
			lines := logLines(t, fixture.logs, "test event not delivered")
			if len(lines) != 1 || lines[0]["outcome"] != webhook.NotAllowed.String() {
				t.Fatalf("logged %v, want one line saying the destination is not allowed", lines)
			}
			reason, _ := lines[0]["error"].(string)
			if onConnecting := strings.Contains(reason, webhook.ErrDestinationNotAllowed.Error()); onConnecting != (index >= notOnConnecting) && destination.name != circledDigits {
				t.Errorf("logged the reason %q, which is not the refusal expected for this destination", reason)
			}
		})
	}
}

// A name can lead somewhere public when the URL is saved and somewhere else a moment
// later. The URL here is saved through the form, which accepts it, and by the time the
// event is sent the name leads to the server itself.
func TestSecurityADestinationThatMovesAfterItIsSavedHasNothingSentToIt(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.app.sender = guardedSender(t, map[string]string{"public.example.com": "127.0.0.1"})
	path := webhookPath(t, fixture.db, memberTeam, "dev01")
	form := changeRequest(t, fixture.db)
	form.Set("url", "https://public.example.com/cpms/webhooks")

	if saved := send(t, fixture.routes, http.MethodPost, path+"/edit", form, fixture.member); saved.Code != http.StatusSeeOther {
		t.Fatalf("save: status = %d, want 303, because the name leads to a public address at that moment", saved.Code)
	}
	response := send(t, fixture.routes, http.MethodPost, path+"/test", url.Values{}, fixture.member)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Nothing was sent. CPMS only sends events to public internet addresses") {
		t.Errorf("status = %d, want the page saying nothing was sent", response.Code)
	}
	lines := logLines(t, fixture.logs, "test event not delivered")
	if len(lines) != 1 || lines[0]["outcome"] != webhook.NotAllowed.String() {
		t.Fatalf("logged %v, want one line saying the destination is not allowed", lines)
	}
	if reason, _ := lines[0]["error"].(string); !strings.Contains(reason, webhook.ErrDestinationNotAllowed.Error()) {
		t.Errorf("logged the reason %q, want the refusal made as the connection was about to be opened", reason)
	}
}

// Nothing but the guarded client may send a request, because any other client would go
// wherever a URL pointed. The program's own source is read to see that no other is made.
func TestSecurityOnlyTheGuardedClientSendsRequests(t *testing.T) {
	const guard = "../../internal/webhook/guard.go"
	forbidden := map[string]bool{
		"http.Get": true, "http.Head": true, "http.Post": true, "http.PostForm": true,
		"http.DefaultClient": true, "http.DefaultTransport": true,
		"net.Dial": true, "net.DialTimeout": true, "tls.Dial": true,
	}
	clientTypes := map[string]bool{"http.Client": true, "http.Transport": true, "net.Dialer": true}

	checked := 0
	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
				return err
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			checked++
			ast.Inspect(parsed, func(node ast.Node) bool {
				switch found := node.(type) {
				case *ast.SelectorExpr:
					if forbidden[qualifiedName(found)] {
						t.Errorf("%s uses %s, which sends a request the guard never sees", file, qualifiedName(found))
					}
				case *ast.CompositeLit:
					if selector, ok := found.Type.(*ast.SelectorExpr); ok && clientTypes[qualifiedName(selector)] && filepath.Clean(file) != filepath.Clean(guard) {
						t.Errorf("%s makes its own %s: only %s may", file, qualifiedName(selector), guard)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("read the source under %s: %v", root, err)
		}
	}
	if checked == 0 {
		t.Fatal("no source files were read")
	}

	// The web tests give the application a sender that sends nothing, so they cannot see
	// which one the real program is given. This is the line that decides it.
	main, err := os.ReadFile("../../cmd/server/main.go")
	if err != nil {
		t.Fatalf("read the server's main file: %v", err)
	}
	for _, wiring := range []string{"webhook.NewSender(webhook.NewGuardedClient())", "webhook.NewGuard(net.DefaultResolver)"} {
		if !strings.Contains(string(main), wiring) {
			t.Errorf("the server is not started with %s", wiring)
		}
	}
}

// qualifiedName is a selector such as http.Get as it is written, or "" when it is not a
// name from a package.
func qualifiedName(selector *ast.SelectorExpr) string {
	if owner, ok := selector.X.(*ast.Ident); ok {
		return owner.Name + "." + selector.Sel.Name
	}
	return ""
}

// The templates are embedded next to the static files, so they are the nearest thing a
// path out of the static folder could reach.
func TestSecurityAStaticAddressCannotReachOutsideTheStaticFolder(t *testing.T) {
	fixture := newSecurityFixture(t)

	for name, target := range map[string]string{
		"up one folder":                           "/../templates/layouts/base.html",
		"up one folder, slashes encoded":          "/..%2ftemplates%2flayouts%2fbase.html",
		"up one folder, dots encoded":             "/%2e%2e/templates/layouts/base.html",
		"up one folder, both encoded":             "/%2e%2e%2ftemplates%2flayouts%2fbase.html",
		"up one folder, encoded twice":            "/%252e%252e/templates/layouts/base.html",
		"up one folder with a backslash":          "/..%5ctemplates%5clayouts%5cbase.html",
		"dots that survive being stripped":        "/....//templates/layouts/base.html",
		"up from inside a file":                   "/app.css/../../templates/layouts/base.html",
		"the source code":                         "/../web.go",
		"the module file":                         "/../../../go.mod",
		"a file on the server":                    "/../../../../../../../../etc/passwd",
		"a file on the server, absolute":          "//etc/passwd",
		"a file on the server, encoded":           "/%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
		"a zero byte before the extension":        "/../templates/layouts/base.html%00.css",
		"bytes that are not text":                 "/%ff%fe/app.css",
		"the folder itself":                       "/",
		"the folder itself, as a dot":             "/.",
		"the folder itself, as a dot and a slash": "/./",
		"the folder above":                        "/..",
		"a template, asked for by its name":       "/templates/layouts/base.html",
		"the static folder inside itself":         "/static/app.css",
	} {
		t.Run(name, func(t *testing.T) {
			response := send(t, fixture.routes, http.MethodGet, fixture.app.staticPath+target, nil, fixture.admin)
			body := response.Body.String()

			if response.Code != http.StatusNotFound || !strings.Contains(body, "Page not found") {
				t.Errorf("status = %d, want the 404 page", response.Code)
			}
			for _, leaked := range []string{"{{", "package web", "module github.com", "root:", "<pre>"} {
				if strings.Contains(body, leaked) {
					t.Errorf("the answer contains %q, which is from a file outside the static folder or a list of files", leaked)
				}
			}
		})
	}
}

// Every redirect the site makes is to one of its own pages, whatever the request asks
// for. A redirect that followed the request could send someone who has just signed in to
// a copy of the site.
func TestSecurityEveryRedirectStaysOnThisSite(t *testing.T) {
	fixture := newSecurityFixture(t)
	const elsewhere = "next=https%3A%2F%2Fevil.example%2F&return_to=%2F%2Fevil.example&redirect=https%3A%2F%2Fevil.example&url=https%3A%2F%2Fevil.example"

	local := func(location string) bool {
		return strings.HasPrefix(location, "/") && !strings.HasPrefix(location, "//") && !strings.Contains(location, "evil.example") && !strings.Contains(location, `\`)
	}

	// The redirects to sign in, and then the redirects that follow each change.
	var requests []*http.Request
	for _, route := range fixture.everyRoute(t) {
		requests = append(requests, fromThisSite(t, route.method, fixture.address(t, route.pattern), nil, nil))
	}
	for _, route := range fixture.posts(t) {
		if request, _, found := fixture.requestFor(t, route); found {
			requests = append(requests, request)
		}
	}

	redirects := 0
	for _, request := range requests {
		request.URL.RawQuery = elsewhere
		request.Host = "evil.example"
		request.Header.Set("Referer", "https://evil.example/")
		request.Header.Set("X-Forwarded-Host", "evil.example")

		response := fixture.answer(request)

		if location := response.Header().Get("Location"); location != "" {
			redirects++
			if !local(location) {
				t.Errorf("%s %s redirects to %q, which is not a page of this site", request.Method, request.URL.Path, location)
			}
		}
	}
	if redirects < 2*len(fixture.posts(t)) {
		t.Fatalf("only %d redirects were seen", redirects)
	}

	form := credentials(seed.AdminEmail, testAdminPassword)
	form.Set("next", "https://evil.example/")
	signedIn := send(t, fixture.routes, http.MethodPost, "/sign-in?"+elsewhere, form)
	if signedIn.Code != http.StatusSeeOther || signedIn.Header().Get("Location") != "/" {
		t.Errorf("after signing in: status = %d to %q, want 303 to /", signedIn.Code, signedIn.Header().Get("Location"))
	}
}

// A page left open can outlive the row it was drawn from, because the database gives a
// deleted row's ID to the next one added. Every form that changes or deletes one thing
// sends back what its page named. Here each is sent naming something else, with the rest
// of the form as it should be.
func TestSecurityAFormThatNamesAnotherRowChangesNothing(t *testing.T) {
	fixture := newSecurityFixture(t)
	alwaysNamed := map[string]bool{"name_was": true, "code_was": true, "team_name": true, "environment_name": true, "email": true}

	addresses := map[string]bool{}
	for _, route := range fixture.posts(t) {
		change, found := changeFor(t, route)
		if !found || !strings.Contains(route.pattern, "{id}") {
			continue
		}
		_, fields := change.request(t, fixture)
		for field := range fields {
			// On a page that deletes, the name or code is what the page named. On a form
			// that changes, it is what is being typed.
			deletes := strings.HasSuffix(route.pattern, "/delete") && (field == "name" || field == "code")
			if !alwaysNamed[field] && !deletes {
				continue
			}
			request, _, _ := fixture.requestWith(t, route, func(form url.Values) { form.Set(field, "something else") })
			before := fixture.stored(t)
			addresses[route.pattern] = true

			response := fixture.answer(request)

			if response.Code != http.StatusConflict {
				t.Errorf("%s naming another %s: status = %d, want 409", route, field, response.Code)
			}
			if after := fixture.stored(t); after != before {
				t.Errorf("%s naming another %s changed something: %s", route, field, whatChanged(before, after))
			}
		}
	}
	if len(addresses) < 12 {
		t.Fatalf("only %d addresses were sent a form naming another row, want the 12 that change or delete one thing", len(addresses))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("a test event was sent")
	}
}

// The headers htmx sends can be sent by anyone, so they may only choose between two forms
// of the same answer. Two copies of the site are sent the same requests, one with the
// headers and one without. Who is refused, what is changed and what is recorded must
// come out the same.
func TestSecurityHtmxHeadersChangeOnlyTheFormOfAnAnswer(t *testing.T) {
	plain, enhanced := newSecurityFixture(t), newSecurityFixture(t)
	const outcome = `
		SELECT (SELECT group_concat(action, ' ') FROM (SELECT action FROM audit_log ORDER BY id)),
		       (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM teams), (SELECT COUNT(*) FROM environments),
		       (SELECT COUNT(*) FROM event_types), (SELECT COUNT(*) FROM webhooks), (SELECT COUNT(*) FROM webhook_events),
		       (SELECT group_concat(url, ' ') FROM (SELECT url FROM webhooks ORDER BY id))`

	// Each request is made ready just before it is sent, so that the two copies are in
	// the same state when their requests are made.
	routes := plain.everyRoute(t)
	asked := 0
	for _, route := range routes {
		visitors := 1
		if route.method == http.MethodGet {
			visitors = 3
		} else if _, found := securityChanges[route.String()]; found {
			visitors = 2
		}
		for visitor := range visitors {
			requests := map[*securityFixture]*http.Request{}
			for _, fixture := range []*securityFixture{plain, enhanced} {
				address := fixture.address(t, route.pattern)
				switch {
				case visitor == 0:
					requests[fixture] = fromThisSite(t, route.method, address, nil, nil)
				case route.method != http.MethodGet:
					requests[fixture], _, _ = fixture.requestFor(t, route)
				case visitor == 1:
					requests[fixture] = fromThisSite(t, route.method, address, nil, fixture.member)
				default:
					requests[fixture] = fromThisSite(t, route.method, address, nil, fixture.admin)
				}
			}
			for header, value := range map[string]string{"HX-Request": "true", "HX-Boosted": "true", "HX-Target": "main-content", "HX-Trigger": "anything", "HX-Current-URL": "https://evil.example/"} {
				requests[enhanced].Header.Set(header, value)
			}
			asked++
			what := route.String() + " as visitor " + strconv.Itoa(visitor)

			without, with := plain.answer(requests[plain]), enhanced.answer(requests[enhanced])

			isStaticFile := strings.HasPrefix(requests[enhanced].URL.Path, enhanced.app.staticPath+"/") && with.Code == http.StatusOK
			checkHeaders(t, what+" with the htmx headers", with, isStaticFile)
			toSignIn := visitor == 0 && without.Code == http.StatusSeeOther && without.Header().Get("Location") == "/sign-in"
			switch {
			case toSignIn:
				// The one difference: htmx is told to send the whole browser to sign in.
				if with.Code != http.StatusUnauthorized || with.Header().Get("HX-Redirect") != "/sign-in" || with.Body.Len() != 0 {
					t.Errorf("%s: with the htmx headers status = %d, want 401 with nothing but the way to sign in", what, with.Code)
				}
			case with.Code != without.Code:
				t.Errorf("%s: status = %d without the htmx headers and %d with them", what, without.Code, with.Code)
			case with.Header().Get("Location") != without.Header().Get("Location"):
				t.Errorf("%s: sent to %q without the htmx headers and %q with them", what, without.Header().Get("Location"), with.Header().Get("Location"))
			}
		}
	}

	if asked < 120 {
		t.Fatalf("only %d requests were compared", asked)
	}
	if without, with := plain.read(t, outcome), enhanced.read(t, outcome); fmt.Sprint(with) != fmt.Sprint(without) {
		t.Errorf("the two copies of the site ended differently: %v without the htmx headers, %v with them", without, with)
	}
	if len(plain.sender.destinations) != len(enhanced.sender.destinations) {
		t.Errorf("%d test events were sent without the htmx headers and %d with them", len(plain.sender.destinations), len(enhanced.sender.destinations))
	}
}

// The seed's second member is in the other team. Each member's list and pages are their
// own team's, in both directions.
func TestSecurityTheSecondDemoMemberSeesOnlyTheirOwnTeam(t *testing.T) {
	fixture := newSecurityFixture(t)
	passwords := seed.Passwords{Admin: testAdminPassword, Member: testMemberPassword, Member2: testerPassword}
	if err := seed.DemoData(t.Context(), fixture.db, passwords, seed.Receiver{}, testSecrets(t)); err != nil {
		t.Fatalf("seed the second member: %v", err)
	}
	second := signIn(t, fixture.routes, seed.Member2Email, testerPassword)
	mine, theirs := webhookPath(t, fixture.db, otherTeam, "dev01"), webhookPath(t, fixture.db, memberTeam, "dev01")
	before := fixture.stored(t)

	list := send(t, fixture.routes, http.MethodGet, "/webhooks", nil, second).Body.String()
	for _, own := range otherTeamURLs {
		if !strings.Contains(list, own) {
			t.Errorf("the second member's list does not show their own team's webhook %s", own)
		}
	}
	for _, other := range memberTeamURLs {
		if strings.Contains(list, other) {
			t.Errorf("the second member's list shows the first member's team's webhook %s", other)
		}
	}

	walked := 0
	for _, route := range fixture.everyRoute(t) {
		rest, isWebhook := strings.CutPrefix(route.pattern, "/webhooks/{id}")
		if !isWebhook {
			continue
		}
		walked++
		fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
		form := webhookNamed(memberTeam, "dev01")
		form.Set("version", "1")
		if response := fixture.answer(fromThisSite(t, route.method, theirs+rest, form, second)); response.Code != http.StatusNotFound {
			t.Errorf("%s %s as the second member: status = %d, want 404", route.method, theirs+rest, response.Code)
		}
	}
	if walked == 0 {
		t.Fatal("no webhook routes were walked")
	}
	if own := send(t, fixture.routes, http.MethodGet, mine, nil, second); own.Code != http.StatusOK {
		t.Errorf("the second member's own webhook: status = %d, want 200", own.Code)
	}
	if first := send(t, fixture.routes, http.MethodGet, mine, nil, fixture.member); first.Code != http.StatusNotFound {
		t.Errorf("the second member's webhook as the first member: status = %d, want 404", first.Code)
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("a request for the other team's webhook changed something: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 || len(logLines(t, fixture.logs, "a query returned a webhook the policy refuses")) != 0 {
		t.Error("a test event was sent, or a query returned a webhook of the other team")
	}
}

// The check made as the field is left is limited because it makes this server look a host
// name up and says whether the name leads somewhere internal. The add and change forms
// look the same name up and say the same thing, so a limit that did not count them could
// be walked round by sending the form.
func TestSecurityTheFormsAreCountedByTheLimitOnURLChecks(t *testing.T) {
	fixture := newSecurityFixture(t)
	check := func() *httptest.ResponseRecorder {
		return send(t, fixture.routes, http.MethodPost, "/webhooks/validate-url", url.Values{"url": {intranetURL}}, fixture.member)
	}
	for range urlChecksPerMinute {
		check()
	}
	if over := check(); over.Code != http.StatusTooManyRequests {
		t.Fatalf("the check after the limit: status = %d, want 429", over.Code)
	}

	change := webhookNamed(memberTeam, "dev01")
	change.Set("url", intranetURL)
	forms := map[string]url.Values{
		"/webhooks/new": {"url": {intranetURL}},
		webhookPath(t, fixture.db, memberTeam, "dev01") + "/edit": change,
	}
	for address, form := range forms {
		response := send(t, fixture.routes, http.MethodPost, address, form, fixture.member)
		if strings.Contains(response.Body.String(), problemNotPublic) {
			t.Errorf("POST %s from a user over the limit on URL checks: status = %d, and the answer says the name leads somewhere that is not public", address, response.Code)
		}
		if response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), tooManyURLChecks) {
			t.Errorf("POST %s from a user over the limit on URL checks: status = %d, want 429 saying there have been too many", address, response.Code)
		}
	}
}
