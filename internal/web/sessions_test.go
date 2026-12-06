package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

// sessionWithoutAKey returns a session as the previous version of the app made them: it
// holds the user's ID and nothing else.
func sessionWithoutAKey(t *testing.T, app *Application, userID int64) *http.Cookie {
	t.Helper()
	signInTheOldWay := app.sessions.LoadAndSave(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		app.sessions.Put(r.Context(), sessionUserID, userID)
	}))
	recorder := httptest.NewRecorder()
	signInTheOldWay.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	cookie := sessionCookie(recorder)
	if cookie == nil || cookie.Value == "" {
		t.Fatal("no session cookie was set")
	}
	return cookie
}

// signedOut reports whether a response sends the browser to sign in and tells it to
// delete the session cookie.
func signedOut(response *httptest.ResponseRecorder) bool {
	cleared := sessionCookie(response)
	return response.Code == http.StatusSeeOther && response.Header().Get("Location") == "/sign-in" && cleared != nil && cleared.MaxAge < 0
}

func TestSignInPutsTheUsersKeyInTheSession(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	key := readUser(t, db, seed.MemberEmail).key
	if len(key) != 26 {
		t.Fatalf("the seeded member's key is %q, want one of 26 characters", key)
	}

	cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	if heldInASession(t, db, key) != 1 {
		t.Error("the session does not hold the key the user had at sign-in")
	}
	if response := send(t, routes, http.MethodGet, "/", nil, cookie); response.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", response.Code)
	}
}

// The key is replaced whenever the password changes. Every session the user had then
// stops working on its next request, and nobody else's does.
func TestASessionEndsWhenItsUsersKeyIsReplaced(t *testing.T) {
	routes, db, _ := newSignInApplication(t, true)
	first := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	second := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	execute(t, db, "UPDATE users SET session_key = 'a-new-key' WHERE email = 'member@example.com'")

	for name, cookie := range map[string]*http.Cookie{"first": first, "second": second} {
		if response := send(t, routes, http.MethodGet, "/webhooks", nil, cookie); !signedOut(response) {
			t.Errorf("the member's %s session: status = %d, want 303 to /sign-in with the cookie deleted", name, response.Code)
		}
	}
	if response := send(t, routes, http.MethodGet, "/", nil, admin); response.Code != http.StatusOK {
		t.Errorf("another user's session: status = %d, want 200", response.Code)
	}
	if sessions := count(t, db, "SELECT COUNT(*) FROM sessions"); sessions != 1 {
		t.Errorf("sessions stored = %d, want only the other user's", sessions)
	}

	// Signing in again gives a session that holds the new key.
	again := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	if response := send(t, routes, http.MethodGet, "/", nil, again); response.Code != http.StatusOK {
		t.Errorf("a session made after the key changed: status = %d, want 200", response.Code)
	}
}

// The database gives a deleted user's ID to the next user added, and a session names its
// user by ID. Without the key, a session left over from the deleted user would sign its
// holder in as whoever was added next.
func TestASessionIsNotPassedOnToWhoeverIsGivenItsUsersID(t *testing.T) {
	const (
		newcomerEmail = "newcomer@example.com"
		newcomerName  = "Nell Comer"
	)
	addedBy := map[string]func(t *testing.T, app *Application, db *sql.DB, admin *http.Cookie) (email, password, name string){
		"an administrator": func(t *testing.T, app *Application, db *sql.DB, admin *http.Cookie) (string, string, string) {
			form := userRequest(t, db)
			form.Set("email", newcomerEmail)
			form.Set("name", newcomerName)
			if added := send(t, app.Routes(), http.MethodPost, usersPath+"/new", form, admin); added.Code != http.StatusSeeOther {
				t.Fatalf("add a user: status = %d, want 303", added.Code)
			}
			return newcomerEmail, temporaryPassword, newcomerName
		},
		// The same email address as well as the same ID, and still not the same user.
		"the seed, putting back the user it made": func(t *testing.T, _ *Application, db *sql.DB, _ *http.Cookie) (string, string, string) {
			passwords := seed.Passwords{Admin: testAdminPassword, Member: testMemberPassword}
			if err := seed.DemoData(t.Context(), db, passwords, seed.Receiver{}, testSecrets(t)); err != nil {
				t.Fatalf("seed again: %v", err)
			}
			return seed.MemberEmail, testMemberPassword, "Demo Member"
		},
		"the previous version of the app, which gives no key": func(t *testing.T, _ *Application, db *sql.DB, _ *http.Cookie) (string, string, string) {
			execute(t, db, `
				INSERT INTO users (email, display_name, password_hash, role, team_id)
				SELECT 'newcomer@example.com', 'Nell Comer', password_hash, 'admin', NULL FROM users WHERE email = 'admin@example.com'`)
			return newcomerEmail, testAdminPassword, newcomerName
		},
	}
	sessions := map[string]func(t *testing.T, app *Application, db *sql.DB) *http.Cookie{
		"made by this version": func(t *testing.T, app *Application, _ *sql.DB) *http.Cookie {
			return signIn(t, app.Routes(), seed.MemberEmail, testMemberPassword)
		},
		// As the live database is when the migration runs: the user has the empty key
		// the migration gave them, and their session holds no key at all.
		"made before sessions held a key": func(t *testing.T, app *Application, db *sql.DB) *http.Cookie {
			execute(t, db, "UPDATE users SET session_key = '' WHERE email = 'member@example.com'")
			return sessionWithoutAKey(t, app, readUser(t, db, seed.MemberEmail).id)
		},
	}

	for sessionName, makeSession := range sessions {
		for adderName, add := range addedBy {
			t.Run("a session "+sessionName+", and a user added by "+adderName, func(t *testing.T) {
				app, db, _ := newWebhookApplication(t)
				routes := app.Routes()
				admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
				leftOver := makeSession(t, app, db)
				deleted := readUser(t, db, seed.MemberEmail)
				if before := send(t, routes, http.MethodGet, "/", nil, leftOver); before.Code != http.StatusOK || !strings.Contains(before.Body.String(), "Signed in as Demo Member") {
					t.Fatalf("the session before its user is deleted: status = %d, want 200 as the member", before.Code)
				}

				if gone := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/delete", userNamed(seed.MemberEmail), admin); gone.Code != http.StatusSeeOther {
					t.Fatalf("delete the member: status = %d, want 303", gone.Code)
				}
				email, password, name := add(t, app, db, admin)
				added := readUser(t, db, email)
				if added.id != deleted.id {
					t.Fatalf("the new user has ID %d, want the deleted user's %d: this test is about an ID that is used again", added.id, deleted.id)
				}
				if added.key == "" || added.key == deleted.key {
					t.Error("the new user has no key, or the deleted user's key")
				}

				for _, target := range []string{"/", "/webhooks", "/admin/users"} {
					response := send(t, routes, http.MethodGet, target, nil, leftOver)
					if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/sign-in" {
						t.Errorf("the left-over session opening %s: status = %d, want 303 to /sign-in", target, response.Code)
					}
					if strings.Contains(response.Body.String(), name) {
						t.Errorf("the left-over session opening %s is shown the new user's name", target)
					}
				}

				// The new user's own session is theirs, so the account does work. The
				// password page is one that every user can open, whoever chose their password.
				own := signIn(t, routes, email, password)
				if page := send(t, routes, http.MethodGet, passwordPath, nil, own); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Signed in as "+name) {
					t.Errorf("the new user's own session: status = %d, want 200 as %s", page.Code, name)
				}
			})
		}
	}
}

// Nobody is signed out by the migration. A session from before it holds no key, and the
// users it could belong to were left with an empty one, so the two still match. It ends,
// like any other, once the user's password is reset and they are given a real key.
func TestASessionMadeBeforeSessionsHeldAKeyStillWorksForTheUserItWasMadeFor(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	execute(t, db, "UPDATE users SET session_key = '' WHERE email = 'member@example.com'")
	old := sessionWithoutAKey(t, app, readUser(t, db, seed.MemberEmail).id)

	response := send(t, routes, http.MethodGet, "/webhooks", nil, old)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Signed in as Demo Member") {
		t.Fatalf("status = %d, want 200 as the member", response.Code)
	}

	reset := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/reset-password", passwordReset(seed.MemberEmail, temporaryPassword), admin)
	if reset.Code != http.StatusSeeOther {
		t.Fatalf("reset the password: status = %d, want 303", reset.Code)
	}
	if after := send(t, routes, http.MethodGet, "/webhooks", nil, old); !signedOut(after) {
		t.Errorf("the old session after the password was reset: status = %d, want 303 to /sign-in with the cookie deleted", after.Code)
	}
}

// A session with no key belongs to nobody who has one. This is a session the previous
// version of the app made, after the deploy went back to it, for a user this version
// had added: they sign in again.
func TestASessionWithoutAKeyIsNotGoodForAUserWhoHasOne(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	without := sessionWithoutAKey(t, app, readUser(t, db, seed.MemberEmail).id)

	if response := send(t, routes, http.MethodGet, "/", nil, without); !signedOut(response) {
		t.Errorf("status = %d, want 303 to /sign-in with the cookie deleted", response.Code)
	}
	if !signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("the user cannot sign in again")
	}
}

// signedInUserRefused fails the read that every page makes to find who is signed in.
type signedInUserRefused struct {
	store.Querier
}

func (signedInUserRefused) GetSignedInUser(context.Context, int64) (store.GetSignedInUserRow, error) {
	return store.GetSignedInUserRow{}, errors.New("refused by the test")
}

// When the user cannot be read, the request fails. It is not carried on as if nobody
// were signed in, and it is not carried on as the user either.
func TestAPageFailsWhenTheSignedInUserCannotBeRead(t *testing.T) {
	app, _, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	app.queries = signedInUserRefused{Querier: app.queries}

	response := send(t, routes, http.MethodGet, "/admin/users", nil, admin)

	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "refused by the test") {
		t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
	}
	if strings.Contains(response.Body.String(), seed.MemberEmail) || len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the page was shown anyway, or the failure was not logged once")
	}
}

// A session that should be ended and cannot be is still not used.
func TestASessionThatCannotBeEndedIsStillNotUsed(t *testing.T) {
	testCases := map[string]string{
		"its user has gone":          "DELETE FROM users WHERE email = 'member@example.com'",
		"its user has another key":   "UPDATE users SET session_key = 'a-new-key' WHERE email = 'member@example.com'",
		"its user has the empty key": "UPDATE users SET session_key = '' WHERE email = 'member@example.com'",
	}

	for name, meanwhile := range testCases {
		t.Run(name, func(t *testing.T) {
			routes, db, logs := newSignInApplication(t, true)
			cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)
			execute(t, db, meanwhile)
			execute(t, db, "CREATE TRIGGER refuse BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'refused by the test'); END")

			response := send(t, routes, http.MethodGet, "/webhooks", nil, cookie)
			body := response.Body.String()

			if response.Code != http.StatusInternalServerError || strings.Contains(body, "refused by the test") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if strings.Contains(body, "Signed in as") || strings.Contains(body, memberTeamURLs[0]) {
				t.Error("the page was shown to the session that should have been ended")
			}
			if len(logLines(t, logs, "request failed")) == 0 {
				t.Error("the failure was not logged")
			}
		})
	}
}

// The seed runs at every start, so nothing an administrator can do to its users through
// the pages may make it fail, or the app would not start. This does each of those things
// through the pages themselves and seeds again after each.
func TestTheSeedStillRunsAfterWhatAnAdministratorDoesToItsUsers(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	seedAgain := func(after string) {
		t.Helper()
		passwords := seed.Passwords{Admin: testAdminPassword, Member: testMemberPassword}
		if err := seed.DemoData(t.Context(), db, passwords, seed.Receiver{}, testSecrets(t)); err != nil {
			t.Fatalf("seed after %s: %v", after, err)
		}
	}
	do := func(what string, cookie *http.Cookie, target string, form url.Values) {
		t.Helper()
		response := send(t, routes, http.MethodPost, target, form, cookie)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != usersPath {
			t.Fatalf("%s: status = %d to %q, want 303 to %s", what, response.Code, response.Header().Get("Location"), usersPath)
		}
		seedAgain(what)
	}
	memberPath := func() string { return userPath(t, db, seed.MemberEmail) }
	adminPath := func() string { return userPath(t, db, seed.AdminEmail) }

	another := userRequest(t, db)
	another.Set("email", secondAdminEmail)
	another.Set("role", "admin")
	do("adding another administrator", admin, usersPath+"/new", another)
	second := signIn(t, routes, secondAdminEmail, temporaryPassword)
	second = choosePassword(t, routes, second, temporaryPassword, chosenPassword)

	do("moving the member to another team", admin, memberPath()+"/edit", userChange(t, db, seed.MemberEmail, 1))
	do("resetting the member's password", admin, memberPath()+"/reset-password", passwordReset(seed.MemberEmail, temporaryPassword))
	do("making the member an administrator", admin, memberPath()+"/edit", url.Values{"email": {seed.MemberEmail}, "version": {"2"}, "name": {"Renamed Person"}, "role": {"admin"}})
	do("deleting the member", admin, memberPath()+"/delete", userNamed(seed.MemberEmail))
	if got := count(t, db, "SELECT COUNT(*) FROM users JOIN teams ON teams.id = users.team_id WHERE users.email = ? AND users.role = 'member' AND teams.name = 'MOT'", seed.MemberEmail); got != 1 {
		t.Error("the seed did not put the deleted member back, as a member of MOT")
	}

	demote := url.Values{"email": {seed.AdminEmail}, "version": {"1"}, "name": {"Demo Admin"}, "role": {"member"}, "team": {teamValue(t, db, otherTeam)}}
	do("making the seeded administrator a member", second, adminPath()+"/edit", demote)
	if got := count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND role = 'member'", seed.AdminEmail); got != 1 {
		t.Error("the seed did not leave the seeded administrator as the member they were made")
	}
	do("deleting the seeded administrator", second, adminPath()+"/delete", userNamed(seed.AdminEmail))
	if got := count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND role = 'admin' AND team_id IS NULL", seed.AdminEmail); got != 1 {
		t.Error("the seed did not put the deleted administrator back, as an administrator")
	}

	if got := count(t, db, "SELECT COUNT(*) FROM users"); got != 3 {
		t.Errorf("users has %d rows, want the two the seed makes and the administrator who was added", got)
	}
	if !signsIn(t, routes, seed.AdminEmail, testAdminPassword) || !signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("a user the seed put back cannot sign in with the configured password")
	}
}
