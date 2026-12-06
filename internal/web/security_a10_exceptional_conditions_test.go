package web

// A10:2025 Mishandling of Exceptional Conditions: what a visitor is told when something
// inside fails, sessions that cannot be read or ended, bodies that are too large, and
// requests in a shape nobody expected.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

// The database is broken in three ways and every address is then asked for, signed in and
// signed out. A failure may only ever be answered with the page that says there is a
// problem and gives a reference, and the log must hold the cause under that reference.
func TestSecurityNoPageSaysWhatWentWrongInside(t *testing.T) {
	breakages := map[string]func(fixture *securityFixture){
		"the tables the pages read are gone": func(fixture *securityFixture) {
			execute(t, fixture.db, `
				ALTER TABLE webhook_events RENAME TO webhook_events_gone;
				ALTER TABLE webhooks RENAME TO webhooks_gone;
				ALTER TABLE audit_log RENAME TO audit_log_gone;
				ALTER TABLE environments RENAME TO environments_gone;
				ALTER TABLE event_types RENAME TO event_types_gone;
				ALTER TABLE teams RENAME TO teams_gone`)
		},
		"the table of users is gone": func(fixture *securityFixture) {
			execute(t, fixture.db, "ALTER TABLE users RENAME TO users_gone")
		},
		"the database is closed": func(fixture *securityFixture) {
			if err := fixture.db.Close(); err != nil {
				t.Fatalf("close the database: %v", err)
			}
		},
	}

	for name, breakIt := range breakages {
		t.Run(name, func(t *testing.T) {
			fixture := newSecurityFixture(t)
			// The requests are made ready first, while there is a database to read their IDs from.
			var requests []*http.Request
			for _, route := range fixture.everyRoute(t) {
				if route.method == http.MethodGet {
					address := fixture.address(t, route.pattern)
					requests = append(requests, fromThisSite(t, http.MethodGet, address, nil, fixture.admin), fromThisSite(t, http.MethodGet, address, nil, nil))
				} else if request, _, found := fixture.requestFor(t, route); found {
					requests = append(requests, request)
				}
			}
			breakIt(fixture)
			fixture.logs.Reset()

			failures := 0
			for _, request := range requests {
				what := request.Method + " " + request.URL.Path
				response := fixture.answer(request)
				body := response.Body.String()

				if detail := internalsIn(body); detail != "" {
					t.Errorf("%s: the page shows %q, which comes from inside the program", what, detail)
				}
				if response.Code < http.StatusInternalServerError {
					continue
				}
				failures++
				reference := response.Header().Get("X-Request-Id")
				if response.Code != http.StatusInternalServerError || !strings.Contains(body, "Sorry, there is a problem with the service") || !strings.Contains(body, "<strong>"+reference+"</strong>") {
					t.Errorf("%s: status = %d, want the 500 page with the request's ID as its reference", what, response.Code)
				}
				var causes []map[string]any
				for _, line := range logLines(t, fixture.logs, "request failed") {
					if line["request_id"] == reference {
						causes = append(causes, line)
					}
				}
				if len(causes) != 1 || causes[0]["level"] != "ERROR" || causes[0]["error"] == nil {
					t.Errorf("%s: the log has %v, want one error with the cause under the reference %s", what, causes, reference)
				}
			}
			if failures < 10 {
				t.Fatalf("only %d requests failed, so the breakage did not reach the pages", failures)
			}
		})
	}
}

// A session whose contents cannot be read might be anyone's. It is an error, and never
// taken as signed in.
func TestSecurityASessionThatCannotBeReadIsAnErrorAndNotASignIn(t *testing.T) {
	fixture := newSecurityFixture(t)
	execute(t, fixture.db, "UPDATE sessions SET data = x'00010203'")
	fixture.logs.Reset()

	for who, cookie := range map[string]*http.Cookie{"the administrator": fixture.admin, "the member": fixture.member} {
		response := send(t, fixture.routes, http.MethodGet, "/webhooks", nil, cookie)
		body := response.Body.String()

		if response.Code != http.StatusInternalServerError || !strings.Contains(body, "Sorry, there is a problem with the service") {
			t.Errorf("%s: status = %d, want the 500 page", who, response.Code)
		}
		if strings.Contains(body, "Signed in as") || strings.Contains(body, "example.com/cpms") {
			t.Errorf("%s: the page shows something only a signed-in user may see", who)
		}
		if detail := internalsIn(body); detail != "" {
			t.Errorf("%s: the page shows %q, which comes from inside the program", who, detail)
		}
	}
	if failures := logLines(t, fixture.logs, "request failed"); len(failures) != 2 {
		t.Errorf("failures logged = %d, want 2", len(failures))
	}
}

// If the database will not let a session go, signing out says there is a problem and
// does not pretend to have worked, and signing in over a session fails without putting
// the new user in the old one.
func TestSecurityASessionThatCannotBeEndedIsNotPassedOn(t *testing.T) {
	routes, db, logs := newSignInApplication(t, true)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	execute(t, db, "CREATE TRIGGER sessions_are_kept BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'sessions cannot be deleted'); END")

	signedOut := send(t, routes, http.MethodPost, "/sign-out", url.Values{}, member)
	if signedOut.Code != http.StatusInternalServerError || len(logLines(t, logs, "signed out")) != 0 {
		t.Errorf("signing out: status = %d, want the 500 page and nothing saying the user signed out", signedOut.Code)
	}
	if detail := internalsIn(signedOut.Body.String()); detail != "" || strings.Contains(signedOut.Body.String(), "cannot be deleted") {
		t.Errorf("signing out: the page shows the cause, %q", detail)
	}

	signedIn := send(t, routes, http.MethodPost, "/sign-in", credentials(seed.AdminEmail, testAdminPassword), member)
	if signedIn.Code != http.StatusInternalServerError || len(logLines(t, logs, "signed in")) != 1 {
		t.Errorf("signing in over the session: status = %d, want the 500 page and only the member's own sign-in logged", signedIn.Code)
	}
	if strings.Contains(signedIn.Body.String(), "cannot be deleted") {
		t.Error("signing in over the session: the page shows the cause")
	}
	// The old token must not have become the administrator's. It is nobody's now.
	for _, target := range []string{"/", "/admin"} {
		after := send(t, routes, http.MethodGet, target, nil, member)
		if after.Code != http.StatusSeeOther || after.Header().Get("Location") != "/sign-in" {
			t.Errorf("GET %s with the old token after the failed sign-in: status = %d, want 303 to /sign-in", target, after.Code)
		}
	}
	if failures := logLines(t, logs, "request failed"); len(failures) != 2 {
		t.Errorf("failures logged = %d, want 2", len(failures))
	}

	// Clearing out old sessions is housekeeping. Its failure is logged and does not stop
	// someone with no session from signing in.
	execute(t, db, "UPDATE sessions SET expiry = 1")
	fresh := send(t, routes, http.MethodPost, "/sign-in", credentials(seed.AdminEmail, testAdminPassword))
	if fresh.Code != http.StatusSeeOther || sessionCookie(fresh) == nil {
		t.Errorf("signing in with no session: status = %d, want 303 with a session", fresh.Code)
	}
	if len(logLines(t, logs, "failed to delete expired sessions")) != 1 {
		t.Error("the failure to delete expired sessions was not logged")
	}

	// An account that has been removed is signed out on its next request. When its
	// session cannot be ended, the answer is the error and never a page.
	execute(t, db, "DELETE FROM users WHERE email = '"+seed.AdminEmail+"'")
	removed := send(t, routes, http.MethodGet, "/webhooks", nil, sessionCookie(fresh))
	if removed.Code != http.StatusInternalServerError || strings.Contains(removed.Body.String(), "Signed in as") {
		t.Errorf("a request by a removed account: status = %d, want the 500 page", removed.Code)
	}
}

// countsBytes counts how much of a body the application reads.
type countsBytes struct {
	body io.Reader
	read int
}

func (counted *countsBytes) Read(buffer []byte) (int, error) {
	read, err := counted.body.Read(buffer)
	counted.read += read
	return read, err
}

// Each POST route is sent a megabyte. A route either does not read its body at all, or
// stops at its limit and refuses the request. One added later that reads everything it is
// sent fails here. The limits are written out again, so that raising one fails here too:
// 16 KiB for a form that holds a destination URL, and 4 KiB for every other form.
func TestSecurityNoRouteReadsMoreOfABodyThanItsLimit(t *testing.T) {
	fixture := newSecurityFixture(t)
	const megabyte = 1 << 20

	limited := 0
	for _, route := range fixture.posts(t) {
		request, _, found := fixture.requestFor(t, route)
		if !found {
			continue
		}
		body := &countsBytes{body: strings.NewReader("padding=" + strings.Repeat("a", megabyte))}
		request.Body = io.NopCloser(body)
		request.ContentLength = megabyte + 8
		limit := 4096
		if strings.HasPrefix(route.pattern, "/webhooks/") {
			limit = 16 << 10
		}

		response := fixture.answer(request)

		// Reading one byte past the limit is how the application learns the body is too large.
		if body.read > limit+1 {
			t.Errorf("%s read %d bytes of the body, want it to stop at %d", route, body.read, limit)
		}
		if body.read > 0 {
			limited++
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "there is a problem with what you sent") {
				t.Errorf("%s: status = %d, want the 400 page", route, response.Code)
			}
		}
	}
	if limited < 10 {
		t.Fatalf("only %d routes read any of the body, so the limits were hardly tested", limited)
	}
}

// Forms sent in a way no browser sends them, and addresses longer than any the site
// makes. The answer may be a refusal or the form again with its errors. It is never a
// failure, and it never says anything about the inside of the program.
func TestSecurityARequestInAShapeNobodyExpectedIsNotAFailure(t *testing.T) {
	fixture := newSecurityFixture(t)
	shapes := map[string]struct {
		contentType string
		body        string
	}{
		"a form that is not encoded properly": {contentType: "application/x-www-form-urlencoded", body: "name=%zz&url=%&version=%1"},
		"fields separated by semicolons":      {contentType: "application/x-www-form-urlencoded", body: "name=a;version=1;url=b"},
		"the same field a thousand times":     {contentType: "application/x-www-form-urlencoded", body: strings.Repeat("events=1&", 1000)},
		"a field with no name":                {contentType: "application/x-www-form-urlencoded", body: "=1&&&=&version"},
		"JSON":                                {contentType: "application/json", body: `{"name":"Driver Services","version":1}`},
		"a file upload with no boundary":      {contentType: "multipart/form-data", body: "name=Driver Services"},
		"a file upload":                       {contentType: "multipart/form-data; boundary=x", body: "--x\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nDriver Services\r\n--x--\r\n"},
		"plain text":                          {contentType: "text/plain", body: "name=Driver Services"},
		"no content type":                     {body: "name=Driver Services"},
		"bytes that are not text":             {contentType: "application/x-www-form-urlencoded", body: "name=\xff\xfe\x00&url=\xff"},
	}

	check := func(what string, response *httptest.ResponseRecorder) {
		t.Helper()
		if response.Code >= http.StatusInternalServerError {
			t.Errorf("%s: status = %d", what, response.Code)
		}
		if detail := internalsIn(response.Body.String()); detail != "" {
			t.Errorf("%s: the page shows %q, which comes from inside the program", what, detail)
		}
	}

	sent := 0
	for _, route := range fixture.posts(t) {
		for name, shape := range shapes {
			request, _, found := fixture.requestFor(t, route)
			if !found {
				continue
			}
			sent++
			request.Body = io.NopCloser(strings.NewReader(shape.body))
			request.ContentLength = int64(len(shape.body))
			request.Header.Set("Content-Type", shape.contentType)

			check(route.String()+" with "+name, fixture.answer(request))
		}
	}
	if sent == 0 {
		t.Fatal("nothing was sent")
	}

	long := strings.Repeat("9", 5000)
	for name, address := range map[string]string{
		"an ID of 5,000 digits":             "/webhooks/" + long,
		"an ID of 5,000 digits, for a team": teamsPath + "/" + long + "/edit",
		"a page number of 5,000 digits":     auditPath + "?page=" + long,
		"a filter of 60,000 characters":     auditPath + "?action=" + strings.Repeat("a", 60000),
		"an address of 60,000 characters":   "/" + strings.Repeat("a/", 30000),
		"a thousand filters":                auditPath + "?" + strings.Repeat("action=webhook.created&", 1000),
		"a static file of 5,000 characters": fixture.app.staticPath + "/" + long + ".css",
	} {
		response := send(t, fixture.routes, http.MethodGet, address, nil, fixture.admin)

		check(name, response)
		if response.Code != http.StatusNotFound && response.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 404, or 200 where the extra is ignored", name, response.Code)
		}
	}
}
