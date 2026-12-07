package web

// A07:2025 Authentication Failures: answers that do not say which accounts exist, the
// lock on an account, and a session's token, contents and two time limits.

import (
	"database/sql"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

// Whatever is wrong with a sign-in, the answer is the same in every part: the status, the
// headers and the page. Any difference would tell a guesser which addresses are accounts,
// or that an account they are guessing at has just been locked.
func TestSecurityEverySignInRefusalIsTheSameAnswer(t *testing.T) {
	routes, _, _ := newSignInApplication(t, true)
	wrong := credentials(seed.MemberEmail, "not the password")

	refusals := map[string]*httptest.ResponseRecorder{
		"an address that is not an account": send(t, routes, http.MethodPost, "/sign-in", credentials("nobody@example.com", "not the password")),
	}
	for attempt := 1; attempt <= 5; attempt++ {
		response := send(t, routes, http.MethodPost, "/sign-in", wrong)
		if attempt == 1 {
			refusals["a wrong password"] = response
		}
		if attempt == 5 {
			refusals["the wrong password that locks the account"] = response
		}
	}
	refusals["the right password for a locked account"] = send(t, routes, http.MethodPost, "/sign-in", credentials(seed.MemberEmail, testMemberPassword))
	refusals["a wrong password for a locked account"] = send(t, routes, http.MethodPost, "/sign-in", wrong)

	// The page keeps the address that was typed, and every answer has its own request ID.
	// Nothing else may differ.
	page := func(response *httptest.ResponseRecorder) string {
		typed := strings.NewReplacer(seed.MemberEmail, "EMAIL", "nobody@example.com", "EMAIL")
		return typed.Replace(response.Body.String())
	}
	headers := func(response *httptest.ResponseRecorder) http.Header {
		all := response.Header().Clone()
		all.Del("X-Request-Id")
		return all
	}
	reference := refusals["a wrong password"]

	for name, response := range refusals {
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d, want 422", name, response.Code)
		}
		if sessionCookie(response) != nil {
			t.Errorf("%s: the answer set a session cookie", name)
		}
		if page(response) != page(reference) {
			t.Errorf("%s: the page differs from the one for a wrong password", name)
		}
		if !maps.EqualFunc(headers(response), headers(reference), slices.Equal[[]string]) {
			t.Errorf("%s: the headers are %v, and for a wrong password %v", name, headers(response), headers(reference))
		}
	}
}

// The limit on attempts is counted for each address, and the lock is on the account. A
// guesser who changes address for every attempt gets round the first and not the second.
func TestSecurityAnAccountLocksWhereverTheWrongPasswordsComeFrom(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	wrong := credentials(seed.MemberEmail, "not the password")

	for attempt := 1; attempt <= 5; attempt++ {
		peer := "203.0.113." + strconv.Itoa(attempt) + ":40000"
		if response := sendFrom(t, routes, http.MethodPost, "/sign-in", peer, "", wrong); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("wrong password %d: status = %d, want 422", attempt, response.Code)
		}
	}

	_, lockedUntil := lockOf(t, db, seed.MemberEmail)
	if !lockedUntil.Valid {
		t.Fatal("five wrong passwords from five addresses did not lock the account")
	}
	if until, err := time.Parse(time.RFC3339, lockedUntil.String); err != nil || !about(until, 15*time.Minute) {
		t.Errorf("the account is locked until %s (error %v), want 15 minutes from now", lockedUntil.String, err)
	}
	right := sendFrom(t, routes, http.MethodPost, "/sign-in", "203.0.113.99:40000", "", credentials(seed.MemberEmail, testMemberPassword))
	if right.Code != http.StatusUnprocessableEntity || sessionCookie(right) != nil {
		t.Errorf("the right password from a sixth address: status = %d, want 422 and no session", right.Code)
	}
}

// storedSession reads the one session the database holds: when the store will stop
// finding it, and what is in it.
func storedSession(t *testing.T, db *sql.DB) (expiry time.Time, data []byte) {
	t.Helper()
	var seconds float64
	if err := db.QueryRowContext(t.Context(), "SELECT expiry, data FROM sessions").Scan(&seconds, &data); err != nil {
		t.Fatalf("read the session: %v", err)
	}
	return time.Unix(int64(seconds), 0), data
}

func setSessionExpiry(t *testing.T, db *sql.DB, expiry time.Time) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET expiry = ?", float64(expiry.Unix())); err != nil {
		t.Fatalf("set when the session ends: %v", err)
	}
}

// about reports whether a moment is within a minute of the wanted time from now.
func about(moment time.Time, fromNow time.Duration) bool {
	difference := time.Until(moment) - fromNow
	return difference > -time.Minute && difference < time.Minute
}

func TestSecurityASessionEndsAfterThirtyMinutesWithoutARequest(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	cookie := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	if expiry, _ := storedSession(t, db); !about(expiry, 30*time.Minute) {
		t.Errorf("a new session ends in %v without a request, want 30 minutes", time.Until(expiry).Round(time.Second))
	}

	// With a minute left, a request gives it thirty more.
	setSessionExpiry(t, db, time.Now().Add(time.Minute))
	if used := send(t, routes, http.MethodGet, "/", nil, cookie); used.Code != http.StatusOK {
		t.Fatalf("a request with a minute left: status = %d, want 200", used.Code)
	}
	if expiry, _ := storedSession(t, db); !about(expiry, 30*time.Minute) {
		t.Errorf("after a request the session ends in %v, want 30 minutes", time.Until(expiry).Round(time.Second))
	}

	// A second too late, the same token is worth nothing.
	setSessionExpiry(t, db, time.Now().Add(-time.Second))
	late := send(t, routes, http.MethodGet, "/", nil, cookie)
	if late.Code != http.StatusSeeOther || late.Header().Get("Location") != "/sign-in" {
		t.Errorf("a request a second too late: status = %d, want 303 to /sign-in", late.Code)
	}
}

// The session holds the moment it must end, eight hours after sign-in. Requests move the
// thirty minutes along but never past that moment, so a session cannot be kept alive for
// ever by using it.
func TestSecurityASessionEndsEightHoursAfterSignInHoweverMuchItIsUsed(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	cookie := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	codec := scs.GobCodec{}

	_, data := storedSession(t, db)
	deadline, values, err := codec.Decode(data)
	if err != nil {
		t.Fatalf("read what the session holds: %v", err)
	}
	if !about(deadline, 8*time.Hour) {
		t.Errorf("a new session must end in %v, want 8 hours", time.Until(deadline).Round(time.Second))
	}

	// The same session as it will be seven hours and fifty minutes after sign-in.
	nearlyOver := time.Now().Add(10 * time.Minute).UTC()
	aged, err := codec.Encode(nearlyOver, values)
	if err != nil {
		t.Fatalf("write the session: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET data = ?", aged); err != nil {
		t.Fatalf("store the session: %v", err)
	}
	setSessionExpiry(t, db, nearlyOver)

	if used := send(t, routes, http.MethodGet, "/", nil, cookie); used.Code != http.StatusOK {
		t.Fatalf("a request ten minutes before the end: status = %d, want 200", used.Code)
	}
	expiry, data := storedSession(t, db)
	if !about(expiry, 10*time.Minute) {
		t.Errorf("after a request the session ends in %v, want the 10 minutes it had left and not 30 more", time.Until(expiry).Round(time.Second))
	}
	if stillMustEnd, _, err := codec.Decode(data); err != nil || !stillMustEnd.Equal(nearlyOver.Truncate(time.Second)) && !stillMustEnd.Equal(nearlyOver) {
		t.Errorf("after a request the session must end at %v (error %v), want %v as before", stillMustEnd, err, nearlyOver)
	}
}

// Session fixation: an attacker who can put a cookie in someone's browser chooses the
// token and waits for them to sign in with it.
func TestSecurityATokenChosenBeforeSignInIsNeverKept(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	const planted = "chosen-by-an-attacker-0123456789abcdefghij"
	withPlanted := func(method, target string, form url.Values) *httptest.ResponseRecorder {
		request := fromThisSite(t, method, target, form, nil)
		request.Header.Set("Cookie", "__Host-session="+planted)
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, request)
		return recorder
	}

	response := withPlanted(http.MethodPost, "/sign-in", credentials(seed.MemberEmail, testMemberPassword))
	issued := sessionCookie(response)

	if response.Code != http.StatusSeeOther || issued == nil {
		t.Fatalf("status = %d, want 303 with a session cookie", response.Code)
	}
	if issued.Value == planted {
		t.Error("the session was given the token the attacker chose")
	}
	if after := withPlanted(http.MethodGet, "/", nil); after.Code != http.StatusSeeOther {
		t.Errorf("the attacker's token after the sign-in: status = %d, want 303 to /sign-in", after.Code)
	}
	if signedIn := send(t, routes, http.MethodGet, "/", nil, issued); signedIn.Code != http.StatusOK {
		t.Errorf("the token the sign-in issued: status = %d, want 200", signedIn.Code)
	}
	if sessions := count(t, db, "SELECT COUNT(*) FROM sessions"); sessions != 1 {
		t.Errorf("sessions stored = %d, want 1", sessions)
	}
}

// A session can hold a message for the next page. If one is left there when someone else
// signs in over the session, it must not be shown to them: here it names another team's
// webhook, which a member must never learn of.
func TestSecuritySigningInStartsWithAnEmptySession(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	deleted := send(t, routes, http.MethodPost, webhookPath(t, db, otherTeam, "dev01")+"/delete", webhookNamed(otherTeam, "dev01"), admin)
	if deleted.Code != http.StatusSeeOther || heldInASession(t, db, otherTeam+" webhook for dev01 deleted") != 1 {
		t.Fatalf("delete: status = %d, want 303 with the message waiting in the session", deleted.Code)
	}

	response := send(t, routes, http.MethodPost, "/sign-in", credentials(seed.MemberEmail, testMemberPassword), admin)
	member := sessionCookie(response)
	if response.Code != http.StatusSeeOther || member == nil {
		t.Fatalf("sign-in: status = %d, want 303 with a session cookie", response.Code)
	}

	if heldInASession(t, db, "deleted") != 0 {
		t.Error("the message left for the administrator is in the member's session")
	}
	list := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()
	if strings.Contains(list, "deleted") || strings.Contains(list, otherTeam) || strings.Contains(list, "govuk-notification-banner") {
		t.Error("the member was shown the message left for the administrator")
	}
}

// A password in an address would be kept in the browser's history and in a proxy's log.
// Only the body of a POST is read.
func TestSecurityCredentialsInAnAddressAreNotRead(t *testing.T) {
	routes, _, logs := newSignInApplication(t, true)
	inAddress := "/sign-in?" + credentials(seed.AdminEmail, testAdminPassword).Encode()

	opened := send(t, routes, http.MethodGet, inAddress, nil)
	if opened.Code != http.StatusOK || sessionCookie(opened) != nil || strings.Contains(opened.Body.String(), seed.AdminEmail) {
		t.Errorf("GET with credentials in the address: status = %d, want the empty form and no session", opened.Code)
	}

	posted := send(t, routes, http.MethodPost, inAddress, url.Values{})
	if posted.Code != http.StatusUnprocessableEntity || sessionCookie(posted) != nil {
		t.Errorf("POST with credentials in the address and none in the form: status = %d, want 422 and no session", posted.Code)
	}
	if !strings.Contains(posted.Body.String(), "Enter your email address") || !strings.Contains(posted.Body.String(), "Enter your password") {
		t.Error("the page does not ask for the email address and the password")
	}
	if strings.Contains(logs.String(), testAdminPassword) || strings.Contains(logs.String(), url.QueryEscape(testAdminPassword)) {
		t.Error("the password in the address was logged")
	}
}

// Every way a password changes ends the sessions its user had, and a session whose user
// has gone is nobody's, even when the next user added is given the same ID. The steps
// follow one user through all of them.
func TestSecurityASessionEndsWhenItsUsersPasswordChangesOrItsUserGoes(t *testing.T) {
	fixture := newSecurityFixture(t)
	fixture.spares(t)
	account := userPath(t, fixture.db, spareUser)
	// where says what a session gets when it asks for the home page.
	where := func(cookie *http.Cookie) string {
		response := send(t, fixture.routes, http.MethodGet, "/", nil, cookie)
		return strconv.Itoa(response.Code) + " " + response.Header().Get("Location")
	}

	// The user changes it. The session that asked carries on under a new token.
	first := signIn(t, fixture.routes, spareUser, testerPassword)
	second := signIn(t, fixture.routes, spareUser, testerPassword)
	renewed := choosePassword(t, fixture.routes, first, testerPassword, chosenPassword)
	if where(first) != "303 /sign-in" || where(second) != "303 /sign-in" || where(renewed) != "200 " {
		t.Errorf("after the user changed their password: the old token got %q, their other session %q and the session that asked %q", where(first), where(second), where(renewed))
	}

	// An administrator resets it. The user signs in with the temporary one and has to change it.
	reset := send(t, fixture.routes, http.MethodPost, account+"/reset-password", passwordReset(spareUser, temporaryPassword), fixture.admin)
	if reset.Code != http.StatusSeeOther || where(renewed) != "303 /sign-in" {
		t.Errorf("after an administrator reset the password: status = %d and the user's session got %q, want it ended", reset.Code, where(renewed))
	}
	if signsIn(t, fixture.routes, spareUser, chosenPassword) {
		t.Error("the password from before the reset still signs in")
	}
	third := signIn(t, fixture.routes, spareUser, temporaryPassword)
	if where(third) != "303 "+passwordPath {
		t.Errorf("a session on the temporary password got %q, want to be sent to change it", where(third))
	}

	// The user is deleted and the next one added is given their ID.
	deleted := send(t, fixture.routes, http.MethodPost, account+"/delete", userNamed(spareUser), fixture.admin)
	added := send(t, fixture.routes, http.MethodPost, usersPath+"/new", userRequest(t, fixture.db), fixture.admin)
	if deleted.Code != http.StatusSeeOther || added.Code != http.StatusSeeOther {
		t.Fatalf("delete and add: status = %d and %d, want 303 for each", deleted.Code, added.Code)
	}
	if successor := userPath(t, fixture.db, "new.starter@example.com"); successor != account {
		t.Fatalf("the new user is at %s, so the deleted user's ID was not given to them and the check below proves nothing", successor)
	}
	if where(third) != "303 /sign-in" {
		t.Errorf("the deleted user's session got %q, want it to be nobody's", where(third))
	}

	if where(fixture.admin) != "200 " || where(fixture.member) != "200 " {
		t.Error("somebody else's session was ended")
	}
}

// A user given a temporary password can change it or sign out, and nothing else. The
// user here is an administrator sending requests that would all be carried out, plainly
// and as htmx sends them.
func TestSecurityAUserWhoMustChangeTheirPasswordReachesNothingElse(t *testing.T) {
	fixture := newSecurityFixture(t)
	open := map[string]bool{passwordPath: true, signOutPath: true, "/sign-in": true, "/healthz": true, fixture.app.staticPath + "/*": true}

	// The requests are made ready first, twice over, while the administrator may still
	// make them.
	type asked struct {
		route   securityRoute
		request *http.Request
		htmx    bool
	}
	var requests []asked
	for _, route := range fixture.everyRoute(t) {
		if open[route.pattern] {
			continue
		}
		for _, htmx := range []bool{false, true} {
			request := fromThisSite(t, route.method, fixture.address(t, route.pattern), nil, fixture.admin)
			if route.method == http.MethodPost {
				request, _, _ = fixture.requestFor(t, route)
			}
			if htmx {
				request.Header.Set("HX-Request", "true")
			}
			requests = append(requests, asked{route: route, request: request, htmx: htmx})
		}
	}
	fixture.change(t, "UPDATE users SET must_change_password = 1 WHERE email = ?", seed.AdminEmail)
	before := fixture.stored(t)

	for _, ask := range requests {
		response := fixture.answer(ask.request)

		if ask.htmx {
			if response.Code != http.StatusForbidden || response.Header().Get("HX-Redirect") != passwordPath || response.Body.Len() != 0 {
				t.Errorf("%s as htmx sends it: status = %d, want 403 with nothing but the way to the password page", ask.route, response.Code)
			}
			continue
		}
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != passwordPath {
			t.Errorf("%s: status = %d to %q, want 303 to the password page", ask.route, response.Code, response.Header().Get("Location"))
		}
	}

	if len(requests) < 80 {
		t.Fatalf("only %d requests were sent", len(requests))
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("a user who must change their password changed something else: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("a test event was sent")
	}
	if page := send(t, fixture.routes, http.MethodGet, passwordPath, nil, fixture.admin); page.Code != http.StatusOK {
		t.Errorf("the password page itself: status = %d, want 200", page.Code)
	}
}
