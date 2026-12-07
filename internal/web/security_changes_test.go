package web

// The requests the security suite sends to the routes that change something.

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/ratelimit"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

const (
	spareTeam        = emptyTeam
	spareEnvironment = "sandbox"
	spareEventType   = "refund.disputed"
	// The other team has no webhook for int, so one put there is spare.
	spareWebhookEnvironment = "int"
	// The spare user is a member of the other team, with the tester's address and password.
	spareUser = testerEmail
)

// Hashing a password is slow on purpose, and the spare user is put in place many times.
var spareUserHash = sync.OnceValue(func() string { return auth.HashPassword(testerPassword) })

// spares puts in place a team, an environment, an event type, a webhook and a user that
// nothing else uses, if they are not there already, so that a request has something it
// can change or delete without touching the rows other requests need.
func (fixture *securityFixture) spares(t *testing.T) {
	t.Helper()
	execute(t, fixture.db, "INSERT OR IGNORE INTO teams (name) VALUES ('"+spareTeam+"')")
	execute(t, fixture.db, "INSERT OR IGNORE INTO environments (name, is_production, sort_order) VALUES ('"+spareEnvironment+"', 0, 8)")
	execute(t, fixture.db, "INSERT OR IGNORE INTO event_types (code, description) VALUES ('"+spareEventType+"', 'A refund was disputed')")

	const addWebhook = `
		INSERT OR IGNORE INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4)
		SELECT teams.id, environments.id, 'https://theory-test-int.example.com/cpms/webhooks', ?, 'pare'
		FROM teams, environments WHERE teams.name = ? AND environments.name = ?`
	sealed := testSecrets(t).Seal([]byte("a signing secret for the webhook that is spare"))
	fixture.change(t, addWebhook, sealed, otherTeam, spareWebhookEnvironment)

	const addUser = `
		INSERT OR IGNORE INTO users (email, display_name, password_hash, role, team_id, session_key)
		SELECT ?, 'Terry Tester', ?, 'member', teams.id, ? FROM teams WHERE teams.name = ?`
	fixture.change(t, addUser, spareUser, spareUserHash(), auth.NewSessionKey(), otherTeam)
}

// change runs a statement that puts something in place for a test.
func (fixture *securityFixture) change(t *testing.T, statement string, arguments ...any) {
	t.Helper()
	if _, err := fixture.db.ExecContext(t.Context(), statement, arguments...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

// securityChange is one request that a POST route carries out.
type securityChange struct {
	// request returns the address and the form. It can be asked again and again: what
	// the request needs is put in place first.
	request func(t *testing.T, fixture *securityFixture) (address string, form url.Values)
	// recorded is the action the audit log must hold afterwards. Signing in and out are
	// not in the audit log: logged is the message the application log must hold for them.
	// A route that changes nothing and records nothing says so with readsOnly.
	recorded  string
	logged    string
	readsOnly bool
	// session returns the session the request is sent with, when that is not the
	// administrator's: a request that starts, ends or replaces the session it is sent
	// with would take the administrator's away from the requests that follow.
	session func(t *testing.T, fixture *securityFixture) *http.Cookie
	// by is whoever the record must name, when that is not the administrator.
	by string
}

// securityChanges has every POST route and a request that route carries out. The tests
// that walk the routes use it to send each one a request that would work, so that a
// refusal is known to be for the reason being tested. A new POST route needs an entry,
// and the tests say so until it has one.
var securityChanges = map[string]securityChange{
	"POST /sign-in": {
		logged: "signed in",
		// Signing in over the administrator's session would replace it.
		session: func(*testing.T, *securityFixture) *http.Cookie { return nil },
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return "/sign-in", credentials(seed.AdminEmail, testAdminPassword)
		},
	},
	"POST /sign-out": {
		logged: "signed out",
		session: func(t *testing.T, fixture *securityFixture) *http.Cookie {
			return signIn(t, fixture.routes, seed.AdminEmail, testAdminPassword)
		},
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return signOutPath, url.Values{}
		},
	},
	"POST " + passwordPath: {
		recorded: auditUserPasswordChanged,
		by:       spareUser,
		// Changing a password ends every session of its user, so it is the spare user's.
		session: func(t *testing.T, fixture *securityFixture) *http.Cookie {
			return signIn(t, fixture.routes, spareUser, testerPassword)
		},
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			// Back on the password the form gives as the current one, whatever an earlier
			// request did to the account.
			fixture.change(t, "UPDATE users SET password_hash = ?, session_key = ?, must_change_password = 0, failed_logins = 0, locked_until = NULL WHERE email = ?",
				spareUserHash(), auth.NewSessionKey(), spareUser)
			return passwordPath, passwordChangeRequest(testerPassword, chosenPassword)
		},
	},
	"POST /webhooks/new": {
		recorded: auditWebhookCreated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			form := newWebhookRequest(t, fixture.db)
			form.Set("team", teamValue(t, fixture.db, memberTeam))
			return "/webhooks/new", form
		},
	},
	"POST /webhooks/validate-url": {
		readsOnly: true,
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return "/webhooks/validate-url", url.Values{"url": {newWebhookURL}}
		},
	},
	"POST /webhooks/{id}/edit": {
		recorded: auditWebhookUpdated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			path := webhookPath(t, fixture.db, memberTeam, "dev01")
			form := changeRequest(t, fixture.db)
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM webhooks WHERE id = ?", strings.TrimPrefix(path, "/webhooks/")))
			return path + "/edit", form
		},
	},
	"POST /webhooks/{id}/rotate-secret": {
		recorded: auditSecretRotated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			path := webhookPath(t, fixture.db, memberTeam, "dev01")
			form := webhookNamed(memberTeam, "dev01")
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM webhooks WHERE id = ?", strings.TrimPrefix(path, "/webhooks/")))
			return path + "/rotate-secret", form
		},
	},
	"POST /webhooks/{id}/delete": {
		recorded: auditWebhookDeleted,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return webhookPath(t, fixture.db, otherTeam, spareWebhookEnvironment) + "/delete", webhookNamed(otherTeam, spareWebhookEnvironment)
		},
	},
	"POST /webhooks/{id}/test": {
		recorded: auditTestEventSent,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			return webhookPath(t, fixture.db, memberTeam, "dev01") + "/test", url.Values{}
		},
	},
	"POST /admin/teams/new": {
		recorded: auditTeamCreated,
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return teamsPath + "/new", teamRequest()
		},
	},
	"POST /admin/teams/{id}/edit": {
		recorded: auditTeamUpdated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			form := url.Values{"name_was": {spareTeam}, "name": {"Enforcement"}}
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM teams WHERE name = ?", spareTeam))
			return teamPath(t, fixture.db, spareTeam) + "/edit", form
		},
	},
	"POST /admin/teams/{id}/delete": {
		recorded: auditTeamDeleted,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return teamPath(t, fixture.db, spareTeam) + "/delete", teamDeletion(spareTeam)
		},
	},
	"POST /admin/users/new": {
		recorded: auditUserCreated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			return usersPath + "/new", userRequest(t, fixture.db)
		},
	},
	"POST /admin/users/{id}/edit": {
		recorded: auditUserUpdated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			form := userChange(t, fixture.db, spareUser, 1)
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM users WHERE email = ?", spareUser))
			return userPath(t, fixture.db, spareUser) + "/edit", form
		},
	},
	"POST /admin/users/{id}/reset-password": {
		recorded: auditUserPasswordReset,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return userPath(t, fixture.db, spareUser) + "/reset-password", passwordReset(spareUser, temporaryPassword)
		},
	},
	"POST /admin/users/{id}/delete": {
		recorded: auditUserDeleted,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return userPath(t, fixture.db, spareUser) + "/delete", userNamed(spareUser)
		},
	},
	"POST /admin/environments/new": {
		recorded: auditEnvironmentCreated,
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return environmentsPath + "/new", environmentRequest()
		},
	},
	"POST /admin/environments/{id}/edit": {
		recorded: auditEnvironmentUpdated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			form := environmentRequest()
			form.Set("name_was", spareEnvironment)
			form.Set("name", "uat")
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM environments WHERE name = ?", spareEnvironment))
			return environmentPath(t, fixture.db, spareEnvironment) + "/edit", form
		},
	},
	"POST /admin/environments/{id}/delete": {
		recorded: auditEnvironmentDeleted,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return environmentPath(t, fixture.db, spareEnvironment) + "/delete", environmentDeletion(spareEnvironment)
		},
	},
	"POST /admin/event-types/new": {
		recorded: auditEventTypeCreated,
		request: func(*testing.T, *securityFixture) (string, url.Values) {
			return eventTypesPath + "/new", eventTypeRequest()
		},
	},
	"POST /admin/event-types/{id}/edit": {
		recorded: auditEventTypeUpdated,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			form := url.Values{"code_was": {spareEventType}, "description": {"A refund is being looked at"}}
			form.Set("version", formValue(t, fixture.db, "SELECT version FROM event_types WHERE code = ?", spareEventType))
			return eventTypePath(t, fixture.db, spareEventType) + "/edit", form
		},
	},
	"POST /admin/event-types/{id}/delete": {
		recorded: auditEventTypeDeleted,
		request: func(t *testing.T, fixture *securityFixture) (string, url.Values) {
			fixture.spares(t)
			return eventTypePath(t, fixture.db, spareEventType) + "/delete", eventTypeDeletion(spareEventType)
		},
	},
}

// changeFor returns the request for a POST route, and fails the test for a route that
// has none.
func changeFor(t *testing.T, route securityRoute) (securityChange, bool) {
	t.Helper()
	change, found := securityChanges[route.String()]
	if !found {
		t.Errorf("%s is not in securityChanges: give it a request that the route carries out, so the suite can test it", route)
	}
	return change, found
}

// requestFor builds the request a POST route carries out, as a browser sends it from one
// of the site's own pages.
func (fixture *securityFixture) requestFor(t *testing.T, route securityRoute) (*http.Request, securityChange, bool) {
	t.Helper()
	return fixture.requestWith(t, route, func(url.Values) {})
}

// requestWith is requestFor with the form altered before it is sent.
func (fixture *securityFixture) requestWith(t *testing.T, route securityRoute, alter func(form url.Values)) (*http.Request, securityChange, bool) {
	t.Helper()
	change, found := changeFor(t, route)
	if !found {
		return nil, securityChange{}, false
	}
	// The limits on attempts are not what these walks are about.
	fixture.app.signInLimiter = ratelimit.New(signInAttemptsPerMinute, time.Minute)
	fixture.app.testEventLimiter = ratelimit.New(testEventsPerMinute, time.Minute)
	fixture.app.urlCheckLimiter = ratelimit.New(urlChecksPerMinute, time.Minute)
	fixture.app.passwordChangeLimiter = ratelimit.New(passwordChangesPerWindow, passwordChangeWindow)

	address, form := change.request(t, fixture)
	alter(form)
	cookie := fixture.admin
	if change.session != nil {
		cookie = change.session(t, fixture)
	}
	return fromThisSite(t, http.MethodPost, address, form, cookie), change, true
}
