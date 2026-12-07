package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/go-chi/chi/v5"
)

// chosenPassword is one the rules accept for any user in these tests.
const chosenPassword = "three random words 4821"

// passwordChangeRequest is the form a user sends to change their password.
func passwordChangeRequest(current, chosen string) url.Values {
	return url.Values{"current-password": {current}, "new-password": {chosen}}
}

// choosePassword changes a signed-in user's password through the page, and returns the
// cookie of the session that asked, which carries on under a new token.
func choosePassword(t *testing.T, routes http.Handler, cookie *http.Cookie, current, chosen string) *http.Cookie {
	t.Helper()
	response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(current, chosen), cookie)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("change password: status = %d to %q, want 303 to /", response.Code, response.Header().Get("Location"))
	}
	renewed := sessionCookie(response)
	if renewed == nil || renewed.Value == "" {
		t.Fatal("changing the password did not set a session cookie")
	}
	return renewed
}

func passwordChanges(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, "SELECT COUNT(*) FROM audit_log WHERE action = 'user.password_changed'")
}

func TestPasswordPageShowsTheForm(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	before := readUser(t, db, seed.MemberEmail)

	for name, credentials := range map[string][2]string{
		"a member":         {seed.MemberEmail, testMemberPassword},
		"an administrator": {seed.AdminEmail, testAdminPassword},
	} {
		cookie := signIn(t, routes, credentials[0], credentials[1])

		response := send(t, routes, http.MethodGet, passwordPath, nil, cookie)
		body := response.Body.String()

		if response.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", name, response.Code)
		}
		for what, want := range map[string]string{
			"where it posts to":        `<form method="post" action="/account/password"`,
			"the current password":     `id="current-password" name="current-password" type="password" spellcheck="false" autocomplete="current-password"`,
			"the new password":         `id="new-password" name="new-password" type="password" spellcheck="false" autocomplete="new-password"`,
			"a way to see the current": `aria-controls="current-password" aria-label="Show current password" hidden>Show</button>`,
			"a way to see the new":     `aria-controls="new-password" aria-label="Show new password" hidden>Show</button>`,
			"words for the first":      `data-i18n.hide-password-aria-label="Hide current password"`,
			"words for the second":     `data-i18n.hide-password-aria-label="Hide new password"`,
			"how long it has to be":    "Use at least 12 characters.",
			"how to make a good one":   "Three random words",
			"what else is refused":     "It cannot be a commonly used password, or include a name from your email address, CPMS or webhook.",
			"what happens to sessions": "You will stay signed in here, and be signed out everywhere else.",
			"a way out":                `<a class="govuk-link" href="/">Cancel</a>`,
			"a title":                  "<title>Change your password",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not show %s", name, what)
			}
		}
		if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "temporary password") || strings.Contains(body, `type="password" value`) {
			t.Errorf("%s: the page shows errors before anything was sent, says the password is temporary, or holds a password", name)
		}
		// Only one password is asked for twice over by forms that do not let it be seen.
		if strings.Count(body, `type="password"`) != 2 {
			t.Errorf("%s: the page asks for %d passwords, want the current one and the new one", name, strings.Count(body, `type="password"`))
		}
		if got := strings.Join(response.Header().Values("Cache-Control"), ", "); !strings.Contains(got, "no-store") {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, got)
		}
	}
	if readUser(t, db, seed.MemberEmail) != before || passwordChanges(t, db) != 0 {
		t.Error("opening the page changed something")
	}
}

func TestEverySignedInPageLinksToThePasswordPage(t *testing.T) {
	routes, _, _ := newSignInApplication(t, true)
	const link = `<a class="govuk-service-navigation__link" href="/account/password">Change password</a>`

	for name, credentials := range map[string][2]string{
		"a member":         {seed.MemberEmail, testMemberPassword},
		"an administrator": {seed.AdminEmail, testAdminPassword},
	} {
		cookie := signIn(t, routes, credentials[0], credentials[1])
		for _, target := range []string{"/", "/webhooks", passwordPath, "/sign-out", "/no-such-page"} {
			if body := send(t, routes, http.MethodGet, target, nil, cookie).Body.String(); !strings.Contains(body, link) {
				t.Errorf("%s, %s: the page has no link to change the password", name, target)
			}
		}
	}
	if body := send(t, routes, http.MethodGet, "/sign-in", nil).Body.String(); strings.Contains(body, passwordPath) {
		t.Error("the sign-in page links to the password page, which nobody signed out can use")
	}
}

// The user has two sessions. The one that asks carries on, under a new token. The other
// stops working on its next request.
func TestAUserChangesTheirOwnPassword(t *testing.T) {
	routes, db, logs := newSignInApplication(t, true)
	asking := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	elsewhere := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "UPDATE users SET failed_logins = 2 WHERE email = 'member@example.com'")
	before := readUser(t, db, seed.MemberEmail)
	adminBefore := readUser(t, db, seed.AdminEmail)

	response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), asking)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("status = %d to %q, want 303 to /", response.Code, response.Header().Get("Location"))
	}
	after := readUser(t, db, seed.MemberEmail)
	if matches, err := auth.VerifyPassword(chosenPassword, after.hash); err != nil || !matches || !strings.HasPrefix(after.hash, "$argon2id$") {
		t.Errorf("the stored password is not an argon2id hash of the new password (error %v)", err)
	}
	if after.key == before.key || len(after.key) != 26 {
		t.Error("the user was not given a new key")
	}
	// The count of wrong passwords at sign-in is somebody else's guesses, and is left.
	if after.failedLogins != 2 || after.lockedUntil.Valid || after.id != before.id {
		t.Errorf("failed sign-ins = %d and lock = %v, want them left as they were", after.failedLogins, after.lockedUntil)
	}
	if got := userRows(t, db); got != seededUsers {
		t.Errorf("stored %q, want nothing else about the users changed, not even a version", got)
	}
	if readUser(t, db, seed.AdminEmail) != adminBefore {
		t.Error("another user's password or key changed")
	}

	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "user.password_changed", entity: "user", entityID: before.id, detail: `{"user":"member@example.com"}`,
		who: seed.MemberEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if changed := logLines(t, logs, "password changed"); len(changed) != 1 || changed[0]["user_id"] != float64(before.id) {
		t.Errorf("logged %v, want one line naming the user", changed)
	}

	// The session that asked has a new token and the old one is dead, as at sign-in.
	renewed := sessionCookie(response)
	if renewed == nil || renewed.Value == "" || renewed.Value == asking.Value {
		t.Fatal("the session that asked was not given a new token")
	}
	if old := send(t, routes, http.MethodGet, "/webhooks", nil, asking); old.Code != http.StatusSeeOther || old.Header().Get("Location") != "/sign-in" {
		t.Errorf("the token the session had before: status = %d, want 303 to /sign-in", old.Code)
	}
	home := send(t, routes, http.MethodGet, "/", nil, renewed)
	if home.Code != http.StatusOK || !strings.Contains(home.Body.String(), "Signed in as Demo Member") {
		t.Fatalf("the session that asked, afterwards: status = %d, want 200 as the member", home.Code)
	}
	if !strings.Contains(home.Body.String(), "govuk-notification-banner--success") || !strings.Contains(home.Body.String(), "Your password has been changed") {
		t.Error("the page the user is sent to does not say the password was changed")
	}
	if again := send(t, routes, http.MethodGet, "/", nil, renewed).Body.String(); strings.Contains(again, "Your password has been changed") {
		t.Error("the message is shown a second time")
	}
	if webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, renewed); webhooks.Code != http.StatusOK {
		t.Errorf("the session that asked opening another page: status = %d, want 200", webhooks.Code)
	}

	// Every other session of the user ends, and nobody else's does.
	if other := send(t, routes, http.MethodGet, "/webhooks", nil, elsewhere); !signedOut(other) {
		t.Errorf("the user's other session: status = %d, want 303 to /sign-in with the cookie deleted", other.Code)
	}
	if still := send(t, routes, http.MethodGet, "/admin", nil, admin); still.Code != http.StatusOK {
		t.Errorf("another user's session: status = %d, want 200", still.Code)
	}
	if signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("the old password still signs in")
	}
	if !signsIn(t, routes, seed.MemberEmail, chosenPassword) {
		t.Error("the new password does not sign in")
	}

	for what, held := range map[string]string{"the log": logs.String(), "the audit log": entry.detail, "the answer": response.Body.String(), "the next page": home.Body.String()} {
		if strings.Contains(held, chosenPassword) || strings.Contains(held, testMemberPassword) {
			t.Errorf("%s holds a password", what)
		}
	}
	if heldInASession(t, db, chosenPassword) != 0 || heldInASession(t, db, testMemberPassword) != 0 || heldInASession(t, db, after.key) != 2 {
		t.Error("a session holds a password, or the session that asked and the one signed in since do not hold the new key")
	}
}

func TestChangingAPasswordReportsWhatIsWrong(t *testing.T) {
	const (
		wrongCurrent = "Current password is not correct"
		namesAccount = "New password must not include a name from the email address, CPMS or webhook"
	)
	testCases := map[string]struct {
		current string
		chosen  string
		// want is each field with a problem and what the page says about it, in page order.
		want [][2]string
	}{
		"nothing typed":               {want: [][2]string{{"current-password", "Enter your current password"}, {"new-password", "Enter a new password"}}},
		"no current password":         {chosen: chosenPassword, want: [][2]string{{"current-password", "Enter your current password"}}},
		"no new password":             {current: testMemberPassword, want: [][2]string{{"new-password", "Enter a new password"}}},
		"a wrong current password":    {current: "not the password", chosen: chosenPassword, want: [][2]string{{"current-password", wrongCurrent}}},
		"the current one in capitals": {current: strings.ToUpper(testMemberPassword), chosen: chosenPassword, want: [][2]string{{"current-password", wrongCurrent}}},
		"the current one and a space": {current: testMemberPassword + " ", chosen: chosenPassword, want: [][2]string{{"current-password", wrongCurrent}}},
		"another user's password":     {current: testAdminPassword, chosen: chosenPassword, want: [][2]string{{"current-password", wrongCurrent}}},
		"11 characters":               {current: testMemberPassword, chosen: "walltinshir", want: [][2]string{{"new-password", "New password must be 12 characters or more"}}},
		"129 characters":              {current: testMemberPassword, chosen: strings.Repeat("walltinshirt-9x8", 8) + "!", want: [][2]string{{"new-password", "New password must be 128 characters or less"}}},
		"a common password":           {current: testMemberPassword, chosen: "Password1234", want: [][2]string{{"new-password", "New password must not be a commonly used password"}}},
		"their name in it":            {current: testMemberPassword, chosen: "Member of the club", want: [][2]string{{"new-password", namesAccount}}},
		"the service's name in it":    {current: testMemberPassword, chosen: "my CPMS passphrase", want: [][2]string{{"new-password", namesAccount}}},
		"the same password again":     {current: testMemberPassword, chosen: testMemberPassword, want: [][2]string{{"new-password", "New password must be different from your current password"}}},
		"both wrong":                  {current: "not the password", chosen: "short", want: [][2]string{{"current-password", wrongCurrent}, {"new-password", "New password must be 12 characters or more"}}},
		// Without the right current password, the page cannot say the new one is the same.
		"a wrong password, twice": {current: "not the password at all", chosen: "not the password at all", want: [][2]string{{"current-password", wrongCurrent}}},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			routes, db, logs := newSignInApplication(t, true)
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			before := readUser(t, db, seed.MemberEmail)

			response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testCase.current, testCase.chosen), member)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			var summary []string
			for _, problem := range testCase.want {
				summary = append(summary, `<li><a href="#`+problem[0]+`">`+problem[1]+`</a></li>`)
				if !strings.Contains(body, `<p id="`+problem[0]+`-error" class="govuk-error-message"><span class="govuk-visually-hidden">Error:</span> `+problem[1]+`</p>`) {
					t.Errorf("the page does not say %q beside the %s field", problem[1], problem[0])
				}
			}
			if !appearInOrder(body, summary...) || strings.Count(body, "govuk-error-message") != len(testCase.want) {
				t.Errorf("the error summary does not list %v in that order and nothing else", testCase.want)
			}
			if !strings.Contains(body, "<title>Error: Change your password") {
				t.Error("the page title does not start with Error")
			}
			for _, typed := range []string{testCase.current, testCase.chosen} {
				if typed != "" && strings.Contains(body, typed) || typed != "" && strings.Contains(logs.String(), typed) {
					t.Error("a password was sent back in the page, or logged")
				}
			}
			if strings.Contains(body, `type="password" value`) {
				t.Error("a password field was sent back with something in it")
			}
			if readUser(t, db, seed.MemberEmail) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
			if still := send(t, routes, http.MethodGet, "/webhooks", nil, member); still.Code != http.StatusOK {
				t.Errorf("the session after a refused change: status = %d, want 200", still.Code)
			}
		})
	}
}

// A password that was set before the rules, or by the seed, may be one the rules refuse.
// Typing it again as the new one is refused for what is wrong with it, which tells the
// user more than that it is the one they already have.
func TestKeepingAPasswordTheRulesRefuseIsToldWhatIsWrongWithIt(t *testing.T) {
	const (
		current = "Password1234"
		problem = "New password must not be a commonly used password"
	)
	routes, db, _ := newSignInApplication(t, true)
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET password_hash = ? WHERE email = ?", auth.HashPassword(current), seed.MemberEmail); err != nil {
		t.Fatalf("give the member a common password: %v", err)
	}
	member := signIn(t, routes, seed.MemberEmail, current)
	before := readUser(t, db, seed.MemberEmail)

	response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(current, current), member)
	body := response.Body.String()

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", response.Code)
	}
	if !strings.Contains(body, `<li><a href="#new-password">`+problem+`</a></li>`) || strings.Count(body, "govuk-error-message") != 1 {
		t.Errorf("the page does not say %q, and nothing else", problem)
	}
	if strings.Contains(body, "must be different") {
		t.Error("the page says only that the password is the same one")
	}
	if readUser(t, db, seed.MemberEmail) != before || passwordChanges(t, db) != 0 {
		t.Error("something was stored")
	}
}

// A wrong current password here is somebody who already holds a session guessing. It is
// logged and limited, and it is not counted towards the lock on sign-in: that would let
// whoever holds a session lock the account's owner out of signing in.
func TestAWrongCurrentPasswordIsLoggedAndDoesNotLockTheAccount(t *testing.T) {
	routes, db, logs := newSignInApplication(t, true)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	id := readUser(t, db, seed.MemberEmail).id

	for attempt := 1; attempt <= passwordChangesPerWindow; attempt++ {
		response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest("a-wrong-guess-"+strconv.Itoa(attempt), chosenPassword), member)
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("wrong password %d: status = %d, want 422", attempt, response.Code)
		}
	}

	if failures, lockedUntil := lockOf(t, db, seed.MemberEmail); failures != 0 || lockedUntil.Valid {
		t.Errorf("after five wrong passwords on this page: count = %d and lock = %v, want neither", failures, lockedUntil)
	}
	refusals := logLines(t, logs, "password change refused: wrong current password")
	if len(refusals) != passwordChangesPerWindow || refusals[0]["user_id"] != float64(id) || refusals[0]["level"] != "WARN" {
		t.Errorf("logged %d refusals, want a warning naming the user for each of the %d", len(refusals), passwordChangesPerWindow)
	}
	if strings.Contains(logs.String(), "a-wrong-guess") {
		t.Error("a guess was logged")
	}
	if !signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("the user cannot sign in after wrong passwords on this page")
	}
	if passwordChanges(t, db) != 0 {
		t.Error("a change was recorded")
	}
}

// Whoever holds a session can only guess at the current password so many times. The
// numbers are written out here, and not read from the code, because they are the limit a
// guesser is held to: five attempts, and then a wait of 15 minutes from the first.
func TestPasswordChangesAreLimitedForEachUser(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	before := readUser(t, db, seed.MemberEmail)

	for attempt := 1; attempt <= 5; attempt++ {
		response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest("not the password", chosenPassword), member)
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("attempt %d: status = %d, want 422", attempt, response.Code)
		}
	}

	// The right password is not tried once the limit is reached, so the answer says
	// nothing about it.
	refused := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)
	if refused.Code != http.StatusTooManyRequests || !strings.Contains(refused.Body.String(), "you have tried to change your password too many times") {
		t.Errorf("a sixth attempt: status = %d, want the 429 page", refused.Code)
	}
	if wait, err := strconv.Atoi(refused.Header().Get("Retry-After")); err != nil || wait <= 14*60 || wait > 15*60+1 {
		t.Errorf("Retry-After = %q, want just under 15 minutes", refused.Header().Get("Retry-After"))
	}
	if readUser(t, db, seed.MemberEmail) != before || passwordChanges(t, db) != 0 {
		t.Error("the password was changed although the limit had been reached")
	}

	// The limit follows the account, not the session or the address.
	again := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), again); response.Code != http.StatusTooManyRequests {
		t.Errorf("the same account signed in again: status = %d, want 429", response.Code)
	}
	if page := send(t, routes, http.MethodGet, passwordPath, nil, member); page.Code != http.StatusOK {
		t.Errorf("opening the page while limited: status = %d, want 200", page.Code)
	}
	if other := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testAdminPassword, chosenPassword), admin); other.Code != http.StatusSeeOther {
		t.Errorf("another user changing theirs: status = %d, want 303", other.Code)
	}
}

// requirePasswordChange marks a user as being on a password somebody else chose.
func requirePasswordChange(t *testing.T, db *sql.DB, email string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET must_change_password = 1 WHERE email = ?", email); err != nil {
		t.Fatalf("mark %s as having to change their password: %v", email, err)
	}
}

// A user on a temporary password can reach the page that changes it, and can sign out.
// Every other route sends them to that page, whatever the method and whatever their role.
// The routes are walked, so one that is added later is covered without being listed.
func TestAUserOnATemporaryPasswordCanOnlyChangeItOrSignOut(t *testing.T) {
	for name, credentials := range map[string][2]string{
		"a member":         {seed.MemberEmail, testMemberPassword},
		"an administrator": {seed.AdminEmail, testAdminPassword},
	} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			cookie := signIn(t, routes, credentials[0], credentials[1])
			requirePasswordChange(t, db, credentials[0])
			webhooksBefore, usersBefore := count(t, db, "SELECT COUNT(*) FROM webhooks"), userRows(t, db)

			open := map[string]bool{
				"GET /healthz":                 true,
				"GET " + app.staticPath + "/*": true,
				"GET /sign-in":                 true,
				"POST /sign-in":                true,
			}
			allowed := map[string]bool{
				"GET /account/password":  true,
				"POST /account/password": true,
				"GET /sign-out":          true,
				"POST /sign-out":         true,
			}
			redirected, reached := 0, 0
			walk := func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				switch {
				case open[method+" "+route]:
				case allowed[method+" "+route]:
					reached++
				default:
					redirected++
					response := send(t, routes, method, route, url.Values{"email": {seed.MemberEmail}, "name": {"x"}}, cookie)
					if response.Code != http.StatusSeeOther || response.Header().Get("Location") != passwordPath {
						t.Errorf("%s %s: status = %d to %q, want 303 to %s", method, route, response.Code, response.Header().Get("Location"), passwordPath)
					}
					if strings.Contains(response.Body.String(), "example.com") {
						t.Errorf("%s %s: the answer shows part of the page", method, route)
					}
				}
				return nil
			}
			if err := chi.Walk(routes.(chi.Routes), walk); err != nil {
				t.Fatalf("walk routes: %v", err)
			}
			if reached != len(allowed) || redirected < 40 {
				t.Fatalf("%d routes were allowed and %d sent to the password page, want %d and at least 40", reached, redirected, len(allowed))
			}
			if count(t, db, "SELECT COUNT(*) FROM webhooks") != webhooksBefore || userRows(t, db) != usersBefore || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("a request that was sent to the password page changed something")
			}

			// The two things they can do: see the page, which says why, and sign out.
			page := send(t, routes, http.MethodGet, passwordPath, nil, cookie)
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "You are using a temporary password that an administrator chose for you.") {
				t.Errorf("the password page: status = %d, want 200 saying the password is temporary", page.Code)
			}
			if strings.Contains(page.Body.String(), ">Cancel</a>") {
				t.Error("the password page offers a way out that leads back to it")
			}
			if confirm := send(t, routes, http.MethodGet, "/sign-out", nil, cookie); confirm.Code != http.StatusOK {
				t.Errorf("the sign-out page: status = %d, want 200", confirm.Code)
			}

			// Once they have chosen their own, everything their role allows is open.
			renewed := choosePassword(t, routes, cookie, credentials[1], chosenPassword)
			if count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND must_change_password = 0", credentials[0]) != 1 {
				t.Fatal("choosing a password did not clear the need to change it")
			}
			for _, target := range []string{"/", "/webhooks"} {
				if response := send(t, routes, http.MethodGet, target, nil, renewed); response.Code != http.StatusOK {
					t.Errorf("%s after choosing a password: status = %d, want 200", target, response.Code)
				}
			}
			if after := send(t, routes, http.MethodGet, passwordPath, nil, renewed).Body.String(); strings.Contains(after, "temporary password") {
				t.Error("the password page still says the password is temporary")
			}

			out := send(t, routes, http.MethodPost, "/sign-out", url.Values{}, renewed)
			if out.Code != http.StatusSeeOther || out.Header().Get("Location") != "/sign-in" {
				t.Errorf("signing out: status = %d to %q, want 303 to /sign-in", out.Code, out.Header().Get("Location"))
			}
		})
	}
}

// A user on a temporary password can sign out without choosing another, and is sent to
// the password page again the next time they sign in.
func TestAUserOnATemporaryPasswordCanSignOutAndIsAskedAgain(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	requirePasswordChange(t, db, seed.MemberEmail)
	cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	if response := send(t, routes, http.MethodPost, "/sign-out", url.Values{}, cookie); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/sign-in" {
		t.Fatalf("signing out: status = %d to %q, want 303 to /sign-in", response.Code, response.Header().Get("Location"))
	}

	again := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	home := send(t, routes, http.MethodGet, "/", nil, again)
	if home.Code != http.StatusSeeOther || home.Header().Get("Location") != passwordPath {
		t.Errorf("the home page after signing in again: status = %d to %q, want 303 to %s", home.Code, home.Header().Get("Location"), passwordPath)
	}
}

// An address that is nearly the password page's is not the password page.
func TestOnlyTheExactPasswordAddressIsOpenToAUserOnATemporaryPassword(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	requirePasswordChange(t, db, seed.MemberEmail)

	for _, target := range []string{
		"/account/password/", "/account/password/../../webhooks", "/account", "/sign-out/", "/sign-out/../webhooks",
		"/webhooks?next=/account/password", "/webhooks/1/signing-secret#/account/password", "//account/password", "/ACCOUNT/PASSWORD", "/sign%2Dout",
	} {
		response := send(t, routes, http.MethodGet, target, nil, cookie)
		body := response.Body.String()

		redirected := response.Code == http.StatusSeeOther && response.Header().Get("Location") == passwordPath
		notThere := response.Code == http.StatusNotFound && strings.Contains(body, "Page not found")
		if !redirected && !notThere {
			t.Errorf("%s: status = %d, want it sent to the password page or not found", target, response.Code)
		}
		if strings.Contains(body, "example.com") || strings.Contains(body, "Signing secret") {
			t.Errorf("%s: the answer shows a page the user may not reach yet", target)
		}
	}
}

// passwordChangedAfterReading finds the user's password, then changes it as somebody
// else would, in the moment before the request goes on to write.
type passwordChangedAfterReading struct {
	store.Querier
	db *sql.DB
}

func (queries passwordChangedAfterReading) GetUserPasswordHash(ctx context.Context, id int64) (string, error) {
	hash, err := queries.Querier.GetUserPasswordHash(ctx, id)
	if _, changeErr := queries.db.ExecContext(ctx, "UPDATE users SET password_hash = 'set-by-somebody-else', session_key = 'their-key' WHERE id = ?", id); changeErr != nil {
		return "", changeErr
	}
	return hash, err
}

// An administrator resets the password, or the user changes it in another window, between
// this request checking the current password and writing the new one. The statement
// writes only over the password that was checked, so the later change is the one kept.
func TestAPasswordChangedSomewhereElseIsNotWrittenOver(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	app.queries = passwordChangedAfterReading{Querier: app.queries, db: db}

	response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)

	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "Your password was not changed") {
		t.Errorf("status = %d, want the 409 page saying the password was not changed", response.Code)
	}
	if strings.Contains(response.Body.String(), chosenPassword) {
		t.Error("the answer holds the new password")
	}
	after := readUser(t, db, seed.MemberEmail)
	if after.hash != "set-by-somebody-else" || after.key != "their-key" || passwordChanges(t, db) != 0 {
		t.Error("the other change was written over, or a change was recorded")
	}
	if next := send(t, routes, http.MethodGet, "/webhooks", nil, member); !signedOut(next) {
		t.Errorf("the session afterwards: status = %d, want it signed out by the other change", next.Code)
	}
}

// The password and its audit entry are written together or not at all.
func TestAPasswordChangeIsAllOrNothing(t *testing.T) {
	testCases := map[string]string{
		"the audit entry cannot be written": "DROP TABLE audit_log",
		"the password cannot be written":    "CREATE TRIGGER refuse BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
	}

	for name, breakDatabase := range testCases {
		t.Run(name, func(t *testing.T) {
			routes, db, logs := newSignInApplication(t, true)
			member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			before := readUser(t, db, seed.MemberEmail)
			execute(t, db, breakDatabase)

			response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)
			body := response.Body.String()

			if response.Code != http.StatusInternalServerError || strings.Contains(body, "no such table") || strings.Contains(body, "refused by the test") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if readUser(t, db, seed.MemberEmail) != before {
				t.Error("the password or the key was changed although the change could not be completed")
			}
			if len(logLines(t, logs, "request failed")) != 1 || strings.Contains(logs.String(), chosenPassword) || strings.Contains(logs.String(), testMemberPassword) {
				t.Error("the failure was not logged once, or a password was logged with it")
			}
			if still := send(t, routes, http.MethodGet, "/webhooks", nil, member); still.Code != http.StatusOK {
				t.Errorf("the session after a failed change: status = %d, want 200", still.Code)
			}
		})
	}
}

// passwordReadRefused fails the read of the user's current password.
type passwordReadRefused struct {
	store.Querier
}

func (passwordReadRefused) GetUserPasswordHash(context.Context, int64) (string, error) {
	return "", errors.New("refused by the test")
}

func TestChangingAPasswordReportsADatabaseFailure(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	before := readUser(t, db, seed.MemberEmail)
	app.queries = passwordReadRefused{Querier: app.queries}

	response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "refused by the test") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if readUser(t, db, seed.MemberEmail) != before || len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the password was changed, or the failure was not logged once")
	}
}

// newHashRefused checks passwords as usual and fails to make the hash of a new one.
type newHashRefused struct {
	passwordHasher
	err error
}

func (hasher newHashRefused) Hash(context.Context, string) (string, error) {
	return "", hasher.err
}

// Checking the current password and hashing the new one both wait for the same slots as
// a sign-in. When either cannot be done, nothing is changed.
func TestChangingAPasswordWhenTheServerCannotCheckOrHashIt(t *testing.T) {
	failures := map[string]struct {
		err        error
		wantStatus int
		wantLogged int
	}{
		"it is busy":                {err: auth.ErrBusy, wantStatus: http.StatusServiceUnavailable},
		"the request was abandoned": {err: context.Canceled, wantStatus: http.StatusOK},
		"it fails some other way":   {err: errors.New("refused by the test"), wantStatus: http.StatusInternalServerError, wantLogged: 1},
	}
	steps := map[string]func(app *Application, err error){
		"checking the current password": func(app *Application, err error) { app.hasher = fixedHasher{err: err} },
		"hashing the new password":      func(app *Application, err error) { app.hasher = newHashRefused{passwordHasher: app.hasher, err: err} },
	}

	for stepName, breakStep := range steps {
		for failureName, failure := range failures {
			t.Run(stepName+", and "+failureName, func(t *testing.T) {
				app, db, logs := newWebhookApplication(t)
				routes := app.Routes()
				member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
				before := readUser(t, db, seed.MemberEmail)
				breakStep(app, failure.err)

				response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)
				body := response.Body.String()

				if response.Code != failure.wantStatus {
					t.Errorf("status = %d, want %d", response.Code, failure.wantStatus)
				}
				if busy := failure.wantStatus == http.StatusServiceUnavailable; busy && (response.Header().Get("Retry-After") != "5" || !strings.Contains(body, "Sorry, the service is busy")) {
					t.Error("the answer does not say the service is busy and when to try again")
				}
				if strings.Contains(body, "refused by the test") || strings.Contains(body, chosenPassword) {
					t.Error("the answer shows the error or the password")
				}
				if readUser(t, db, seed.MemberEmail) != before || passwordChanges(t, db) != 0 {
					t.Error("something was stored")
				}
				if got := len(logLines(t, logs, "request failed")); got != failure.wantLogged {
					t.Errorf("failures logged = %d, want %d", got, failure.wantLogged)
				}
				if len(logLines(t, logs, "password change refused: wrong current password")) != 0 {
					t.Error("a password that could not be checked was logged as a wrong one")
				}
			})
		}
	}
}

func TestAPasswordChangeFromAnotherSiteIsRefused(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	before := readUser(t, db, seed.MemberEmail)

	response := postFromAnotherSite(t, routes, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member)

	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "did not come from this site") {
		t.Errorf("status = %d, want the 403 page", response.Code)
	}
	if readUser(t, db, seed.MemberEmail) != before || passwordChanges(t, db) != 0 {
		t.Error("a request from another site changed the password")
	}
}

func TestAnOversizedPasswordFormIsRefused(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	before := readUser(t, db, seed.MemberEmail)

	for name, form := range map[string]url.Values{
		"a huge new password":     passwordChangeRequest(testMemberPassword, strings.Repeat("p", maxFormBytes)),
		"a huge current password": passwordChangeRequest(strings.Repeat("p", maxFormBytes), chosenPassword),
	} {
		if response := send(t, routes, http.MethodPost, passwordPath, form, member); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, response.Code)
		}
	}
	if readUser(t, db, seed.MemberEmail) != before {
		t.Error("an oversized form changed the password")
	}
}

func TestThePasswordPageNeedsSignIn(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	before := readUser(t, db, seed.MemberEmail)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		response := send(t, routes, method, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword))
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/sign-in" {
			t.Errorf("%s without signing in: status = %d, want 303 to /sign-in", method, response.Code)
		}
	}
	if readUser(t, db, seed.MemberEmail) != before {
		t.Error("somebody who is not signed in changed a password")
	}
}

// The limiter is asked about the user before anything else, so a request with nobody
// signed in is never counted against a user.
func TestThePasswordLimitIsOnlyForSomebodySignedIn(t *testing.T) {
	routes, _, _ := newSignInApplication(t, true)
	for range passwordChangesPerWindow + 2 {
		send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest("a guess", chosenPassword))
	}

	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if response := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(testMemberPassword, chosenPassword), member); response.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want 303: requests made while signed out used up a user's attempts", response.Code)
	}
}

// The first thing a new user does is choose their own password. Until then every page
// sends them to do so, and afterwards the administrator sees that they have.
func TestANewUserChoosesTheirOwnPasswordBeforeAnythingElse(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	if added := send(t, routes, http.MethodPost, usersPath+"/new", userRequest(t, db), admin); added.Code != http.StatusSeeOther {
		t.Fatalf("add a user: status = %d, want 303", added.Code)
	}
	const flag = `<strong class="govuk-tag govuk-tag--yellow">Must change password</strong>`
	if list := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String(); strings.Count(list, flag) != 1 {
		t.Fatal("the list does not show that the new user must change their password")
	}

	starter := signIn(t, routes, "new.starter@example.com", temporaryPassword)
	first := send(t, routes, http.MethodGet, "/", nil, starter)
	if first.Code != http.StatusSeeOther || first.Header().Get("Location") != passwordPath {
		t.Fatalf("the new user's first page: status = %d to %q, want 303 to %s", first.Code, first.Header().Get("Location"), passwordPath)
	}
	// The temporary password is refused as the new one, like any password used again.
	same := send(t, routes, http.MethodPost, passwordPath, passwordChangeRequest(temporaryPassword, temporaryPassword), starter)
	if same.Code != http.StatusUnprocessableEntity || !strings.Contains(same.Body.String(), "New password must be different from your current password") {
		t.Errorf("keeping the temporary password: status = %d, want 422 saying it must be different", same.Code)
	}

	starter = choosePassword(t, routes, starter, temporaryPassword, chosenPassword)

	webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, starter)
	if webhooks.Code != http.StatusOK || !strings.Contains(webhooks.Body.String(), memberTeamURLs[0]) {
		t.Errorf("the new user's webhooks after choosing a password: status = %d, want 200 with their team's", webhooks.Code)
	}
	if list := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String(); strings.Contains(list, flag) {
		t.Error("the list still says the user must change their password")
	}
	audit := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()
	if !appearInOrder(audit, `<td class="govuk-table__cell">new.starter@example.com</td>`, "Changed their own password: new.starter@example.com</td>", "Added a user: new.starter@example.com, member of MOT</td>") {
		t.Error("the audit log does not show the new user changing their own password after being added")
	}
	if !strings.Contains(audit, `<option value="user.password_changed">Changed their own password</option>`) {
		t.Error("the audit log's filter does not offer changes of password")
	}
}

// An administrator resets a password, and the user has to choose their own again.
func TestAResetPasswordHasToBeChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	reset := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/reset-password", passwordReset(seed.MemberEmail, temporaryPassword), admin)
	if reset.Code != http.StatusSeeOther {
		t.Fatalf("reset the password: status = %d, want 303", reset.Code)
	}

	member := signIn(t, routes, seed.MemberEmail, temporaryPassword)
	if response := send(t, routes, http.MethodGet, "/webhooks", nil, member); response.Code != http.StatusSeeOther || response.Header().Get("Location") != passwordPath {
		t.Fatalf("the user's first page after a reset: status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), passwordPath)
	}

	member = choosePassword(t, routes, member, temporaryPassword, chosenPassword)
	if response := send(t, routes, http.MethodGet, "/webhooks", nil, member); response.Code != http.StatusOK {
		t.Errorf("the user's webhooks after choosing a password: status = %d, want 200", response.Code)
	}
}

// The demo accounts are shared. Anyone signed in to one can change its password, and a
// restart puts it back, signing out whoever was using the changed one.
func TestARestartPutsADemoAccountBackOnTheConfiguredPassword(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member = choosePassword(t, routes, member, testMemberPassword, chosenPassword)
	if signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Fatal("the configured password still signs in after it was changed")
	}
	adminBefore := readUser(t, db, seed.AdminEmail)

	passwords := seed.Passwords{Admin: testAdminPassword, Member: testMemberPassword}
	if err := seed.DemoData(t.Context(), db, passwords, seed.Receiver{}, testSecrets(t)); err != nil {
		t.Fatalf("seed again, as a restart does: %v", err)
	}

	if !signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("the configured password does not sign in after the restart")
	}
	if signsIn(t, routes, seed.MemberEmail, chosenPassword) {
		t.Error("the password somebody chose still signs in after the restart")
	}
	if response := send(t, routes, http.MethodGet, "/webhooks", nil, member); !signedOut(response) {
		t.Errorf("the session of whoever changed the password: status = %d, want it signed out", response.Code)
	}
	// The account nobody changed is left exactly as it was, and stays signed in.
	if readUser(t, db, seed.AdminEmail) != adminBefore {
		t.Error("the restart changed the password or the key of an account that was on the configured password")
	}
	if response := send(t, routes, http.MethodGet, "/admin", nil, admin); response.Code != http.StatusOK {
		t.Errorf("the session of the account nobody changed: status = %d, want 200", response.Code)
	}
}
