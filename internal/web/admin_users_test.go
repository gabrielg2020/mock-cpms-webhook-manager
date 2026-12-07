package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/go-chi/chi/v5"
)

const (
	// seededUsers is what userRows gives for the two users the seed makes.
	seededUsers = "admin@example.com|Demo Admin|admin||0|v1, member@example.com|Demo Member|member|MOT|0|v1"

	secondAdminEmail    = "second.admin@example.com"
	secondAdminPassword = "the second passphrase"
	testerEmail         = "tester@example.com"
	testerPassword      = "a passphrase for testing"
	// temporaryPassword is one the rules accept for any user in these tests.
	temporaryPassword = "walltinshirt coffee 99"
)

// userRows is everything about the users that the pages can change, in the order they
// were added, for seeing whether a request changed anything.
func userRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var rows sql.NullString
	err := db.QueryRowContext(t.Context(), `
		SELECT group_concat(email || '|' || display_name || '|' || role || '|' || team || '|' || must_change_password || '|v' || version, ', ')
		FROM (
			SELECT users.email, users.display_name, users.role, COALESCE(teams.name, '') AS team, users.must_change_password, users.version
			FROM users LEFT JOIN teams ON teams.id = users.team_id ORDER BY users.id
		)`).Scan(&rows)
	if err != nil {
		t.Fatalf("read the users: %v", err)
	}
	return rows.String
}

// storedUser is what the database holds for one user that userRows leaves out.
type storedUser struct {
	id           int64
	hash         string
	key          string
	failedLogins int
	lockedUntil  sql.NullString
}

func readUser(t *testing.T, db *sql.DB, email string) storedUser {
	t.Helper()
	var user storedUser
	row := db.QueryRowContext(t.Context(), "SELECT id, password_hash, session_key, failed_logins, locked_until FROM users WHERE email = ?", email)
	if err := row.Scan(&user.id, &user.hash, &user.key, &user.failedLogins, &user.lockedUntil); err != nil {
		t.Fatalf("read the user %s: %v", email, err)
	}
	return user
}

func userPath(t *testing.T, db *sql.DB, email string) string {
	t.Helper()
	return usersPath + "/" + strconv.FormatInt(readUser(t, db, email).id, 10)
}

// addUser adds a user who can sign in, as the pages would have, and returns the address
// of their pages. A team of "" makes an administrator.
func addUser(t *testing.T, db *sql.DB, email, name, password, team string) string {
	t.Helper()
	role, inTeam := roleAdmin, sql.NullInt64{}
	if team != "" {
		role, inTeam = roleMember, sql.NullInt64{Int64: teamID(t, db, team), Valid: true}
	}
	_, err := db.ExecContext(t.Context(),
		"INSERT INTO users (email, display_name, password_hash, role, team_id, session_key) VALUES (?, ?, ?, ?, ?, ?)",
		email, name, auth.HashPassword(password), role, inTeam, auth.NewSessionKey())
	if err != nil {
		t.Fatalf("add the user %s: %v", email, err)
	}
	return userPath(t, db, email)
}

// addSecondAdmin adds another administrator, so that there is somebody an administrator
// may demote or delete, and somebody who may do the same to them.
func addSecondAdmin(t *testing.T, db *sql.DB) string {
	t.Helper()
	return addUser(t, db, secondAdminEmail, "Second Admin", secondAdminPassword, "")
}

// addTester adds a member of the other team.
func addTester(t *testing.T, db *sql.DB) string {
	t.Helper()
	return addUser(t, db, testerEmail, "Terry Tester", testerPassword, otherTeam)
}

// userRequest is a form that adds a member of the seeded member's team.
func userRequest(t *testing.T, db *sql.DB) url.Values {
	t.Helper()
	return url.Values{
		"email":    {"new.starter@example.com"},
		"name":     {"Nia Starter"},
		"role":     {"member"},
		"team":     {teamValue(t, db, memberTeam)},
		"password": {temporaryPassword},
	}
}

// userChange is a form that renames a user and moves them to the other team. Like the
// page, it carries the email address of the user it was drawn for.
func userChange(t *testing.T, db *sql.DB, email string, version int) url.Values {
	t.Helper()
	return url.Values{
		"email":   {email},
		"version": {strconv.Itoa(version)},
		"name":    {"Renamed Person"},
		"role":    {"member"},
		"team":    {teamValue(t, db, otherTeam)},
	}
}

// userNamed is what the reset and delete pages for a user send back, apart from a password.
func userNamed(email string) url.Values {
	return url.Values{"email": {email}}
}

func passwordReset(email, password string) url.Values {
	return url.Values{"email": {email}, "password": {password}}
}

func signsIn(t *testing.T, routes http.Handler, email, password string) bool {
	t.Helper()
	return send(t, routes, http.MethodPost, "/sign-in", credentials(email, password)).Code == http.StatusSeeOther
}

func TestUserListShowsEveryUser(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addSecondAdmin(t, db)
	addTester(t, db)
	execute(t, db, `
		UPDATE users SET locked_until = '2999-01-01T00:00:00Z' WHERE email = 'member@example.com';
		UPDATE users SET locked_until = '2001-01-01T00:00:00Z', must_change_password = 1 WHERE email = 'tester@example.com'`)

	response := send(t, routes, http.MethodGet, usersPath, nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	const (
		cell   = `<td class="govuk-table__cell">`
		locked = `<strong class="govuk-tag govuk-tag--red">Locked</strong>`
		change = `<strong class="govuk-tag govuk-tag--yellow">Must change password</strong>`
	)
	last := -1
	for _, row := range []struct {
		email  string
		header string
		name   string
		role   string
		team   string
		locked bool
		change bool
		own    bool
	}{
		{email: seed.AdminEmail, header: seed.AdminEmail + " (you)", name: "Demo Admin", role: "Administrator", own: true},
		{email: seed.MemberEmail, header: seed.MemberEmail, name: "Demo Member", role: "Member", team: "MOT", locked: true},
		{email: secondAdminEmail, header: secondAdminEmail, name: "Second Admin", role: "Administrator"},
		{email: testerEmail, header: testerEmail, name: "Terry Tester", role: "Member", team: "Theory Test", change: true},
	} {
		path := userPath(t, db, row.email)
		found := strings.Index(body, `<th scope="row" class="govuk-table__header">`+row.header+`</th>`)
		if found < last {
			t.Errorf("%s is missing or out of order", row.email)
		}
		last = found
		rest := body[max(found, 0):]
		rest = rest[:strings.Index(rest, "</tr>")]

		if !appearInOrder(rest, cell+row.name+"</td>", cell+row.role+"</td>", cell+row.team+"</td>") {
			t.Errorf("%s: the row does not show the name %s, the role %s and the team %q", row.email, row.name, row.role, row.team)
		}
		if got := strings.Contains(rest, locked); got != row.locked {
			t.Errorf("%s: shown as locked = %t, want %t", row.email, got, row.locked)
		}
		if got := strings.Contains(rest, change); got != row.change {
			t.Errorf("%s: shown as having to change their password = %t, want %t", row.email, got, row.change)
		}
		if !strings.Contains(rest, `href="`+path+`/edit">Change<span class="govuk-visually-hidden"> `+row.email+`</span></a>`) {
			t.Errorf("%s: the row has no link to change them", row.email)
		}
		if got := strings.Contains(rest, `href="`+path+`/reset-password"`); got == row.own {
			t.Errorf("%s: link to reset their password shown = %t, want %t", row.email, got, !row.own)
		}
		if got := strings.Contains(rest, `href="`+path+`/delete"`); got == row.own {
			t.Errorf("%s: link to delete them shown = %t, want %t", row.email, got, !row.own)
		}
	}
	for what, want := range map[string]string{
		"a button to add one": `<a href="/admin/users/new" role="button"`,
		"the way back":        `<a href="/admin" class="govuk-back-link">`,
		"a box that scrolls":  `<div class="app-table-scroll" role="region" aria-label="Users" tabindex="0">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Count(body, `<th scope="row"`) != 4 || strings.Count(body, "(you)") != 1 {
		t.Error("the page does not list four users, one of them marked as the person looking")
	}
	if strings.Contains(body, "govuk-notification-banner") || strings.Contains(body, "argon2id") {
		t.Error("the page shows a message when nothing was done, or a password hash")
	}
}

func TestAnAdminAddsAMember(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	page := send(t, routes, http.MethodGet, usersPath+"/new", nil, admin).Body.String()
	for what, want := range map[string]string{
		"where it posts to":     `<form method="post" action="/admin/users/new"`,
		"an email field":        `id="email" name="email" type="email" value=""`,
		"a name field":          `id="name" name="name" type="text" value=""`,
		"a choice of member":    `id="role" name="role" type="radio" value="member" aria-describedby="role-member-hint" data-aria-controls="conditional-role">`,
		"a choice of admin":     `id="role-2" name="role" type="radio" value="admin" aria-describedby="role-admin-hint">`,
		"the member's team":     `<option value="` + teamValue(t, db, memberTeam) + `">MOT</option>`,
		"the other team":        `<option value="` + teamValue(t, db, otherTeam) + `">Theory Test</option>`,
		"the teams, hidden":     `<div class="govuk-radios__conditional govuk-radios__conditional--hidden" id="conditional-role">`,
		"a password field":      `id="password" name="password" type="password" spellcheck="false" autocomplete="new-password"`,
		"a way to see it":       `aria-controls="password" aria-label="Show password" hidden>Show</button>`,
		"what happens to it":    "They must change it when they first sign in.",
		"how long it has to be": "Use at least 12 characters.",
		"the way back":          `<a href="/admin/users" class="govuk-back-link">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the form does not show %s", what)
		}
	}
	if strings.Contains(page, "govuk-error-summary") || strings.Contains(page, `name="version"`) || strings.Contains(page, " checked") {
		t.Error("the form shows errors before anything was sent, carries a version or has a role chosen already")
	}

	form := userRequest(t, db)
	form.Set("email", "  New.Starter@Example.COM ")
	form.Set("name", "  Nia \t  Starter ")
	response := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != usersPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), usersPath)
	}
	if got := userRows(t, db); got != seededUsers+", new.starter@example.com|Nia Starter|member|MOT|1|v1" {
		t.Errorf("stored %q", got)
	}
	added := readUser(t, db, "new.starter@example.com")
	if matches, err := auth.VerifyPassword(temporaryPassword, added.hash); err != nil || !matches || !strings.HasPrefix(added.hash, "$argon2id$") {
		t.Errorf("the stored password is not an argon2id hash of the temporary password (error %v)", err)
	}
	if len(added.key) != 26 || added.key == readUser(t, db, seed.AdminEmail).key {
		t.Error("the new user was not given a key of their own")
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "user.created", entity: "user", entityID: added.id, who: seed.AdminEmail, address: "192.0.2.1",
		detail:    `{"user":"new.starter@example.com","name":"Nia Starter","role":"member","team":"MOT"}`,
		requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log WHERE user_email = ?", seed.AdminEmail) != 1 {
		t.Error("the audit entry does not hold the email address of the administrator who made it")
	}
	if created := logLines(t, logs, "user created"); len(created) != 1 || created[0]["user_id"] == nil || created[0]["account_id"] != float64(added.id) {
		t.Errorf("logged %v, want one line naming the administrator and the new user", created)
	}

	first := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String()
	if !strings.Contains(first, "govuk-notification-banner--success") || !strings.Contains(first, "User new.starter@example.com added") || !strings.Contains(first, ">new.starter@example.com</th>") {
		t.Error("the list does not say the user was added and show them")
	}
	if second := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String(); strings.Contains(second, "User new.starter@example.com added") {
		t.Error("the message is shown a second time")
	}

	// The new user can sign in with the temporary password, whatever capitals they type
	// their address in. Once they have chosen their own, they see their team's webhooks.
	starter := signIn(t, routes, "NEW.starter@example.com", temporaryPassword)
	starter = choosePassword(t, routes, starter, temporaryPassword, chosenPassword)
	webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, starter).Body.String()
	if !strings.Contains(webhooks, memberTeamURLs[0]) || strings.Contains(webhooks, otherTeamURLs[0]) {
		t.Error("the new member does not see their team's webhooks, or sees another team's")
	}

	for what, held := range map[string]string{"the log": logs.String(), "the audit log": entry.detail, "the answer": response.Body.String(), "the list": first} {
		if strings.Contains(held, temporaryPassword) {
			t.Errorf("%s holds the temporary password", what)
		}
	}
	if heldInASession(t, db, temporaryPassword) != 0 || count(t, db, "SELECT COUNT(*) FROM users WHERE instr(password_hash, ?) > 0", temporaryPassword) != 0 {
		t.Error("a session or the users table holds the temporary password itself")
	}
}

// An administrator is not in a team. A browser sends the team field even while the page
// hides it, so a team that comes with the form is left out and is not an error.
func TestAnAdminAddsAnAdministrator(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for email, team := range map[string][]string{
		"with.team@example.com":     {teamValue(t, db, memberTeam)},
		"with.nothing@example.com":  nil,
		"with.nonsense@example.com": {"no-such-team"},
	} {
		form := userRequest(t, db)
		form.Set("email", email)
		form.Set("role", "admin")
		form["team"] = team

		response := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)

		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s: status = %d, want 303", email, response.Code)
		}
		if count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND role = 'admin' AND team_id IS NULL AND must_change_password = 1", email) != 1 {
			t.Errorf("%s was not stored as an administrator with no team", email)
		}
		if entry := newestAuditEntry(t, db); entry.detail != `{"user":"`+email+`","name":"Nia Starter","role":"admin"}` {
			t.Errorf("%s: audit detail = %s, want one with no team", email, entry.detail)
		}
	}

	created := signIn(t, routes, "with.team@example.com", temporaryPassword)
	created = choosePassword(t, routes, created, temporaryPassword, chosenPassword)
	if response := send(t, routes, http.MethodGet, usersPath, nil, created); response.Code != http.StatusOK {
		t.Errorf("the new administrator opening the users page: status = %d, want 200", response.Code)
	}
}

func TestAddingAUserAcceptsTheLongestValues(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	// 64 characters before the @ and 254 in all, with host name parts of 63, 63 and 61.
	longestEmail := strings.Repeat("n", 64) + "@" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 61)
	// A name with an accent and a curly apostrophe in it, cut to 80 characters.
	eightyName := string([]rune(strings.Repeat("José O\U00002019Neil-Smith Jr. ", 4))[:maxDisplayNameLength])
	if len(longestEmail) != maxEmailLength || strings.HasSuffix(eightyName, " ") {
		t.Fatalf("the longest email address in this test is %d characters, want %d, or the longest name ends with a space", len(longestEmail), maxEmailLength)
	}

	for email, change := range map[string]url.Values{
		longestEmail:                           {"name": {eightyName}},
		"a@b.co":                               {"name": {"X"}},
		"first.last+tag_1%x@sub-1.example.org": {"name": {"李小龙"}},
		"twelve@example.com":                   {"password": {"walltinshirt"}},
		"longest.password@example.com":         {"password": {strings.Repeat("walltinshirt-9x8", 8)}},
	} {
		form := userRequest(t, db)
		form.Set("email", email)
		for field, value := range change {
			form[field] = value
		}

		if response := send(t, routes, http.MethodPost, usersPath+"/new", form, admin); response.Code != http.StatusSeeOther {
			t.Errorf("%q: status = %d, want 303", email, response.Code)
		}
		if count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND display_name = ?", email, form.Get("name")) != 1 {
			t.Errorf("%q was not stored with the name %q", email, form.Get("name"))
		}
		if !signsIn(t, routes, email, form.Get("password")) {
			t.Errorf("%q cannot sign in with the password they were given", email)
		}
	}
}

func TestAddingAUserReportsWhatIsWrong(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	const (
		badEmail = "Enter an email address in the correct format, like name@example.com"
		badName  = "Name must only include letters, numbers, spaces, apostrophes, hyphens and full stops"
	)
	testCases := map[string]struct {
		field string
		value []string
		want  string
	}{
		"no email address":                    {field: "email", value: nil, want: "Enter an email address"},
		"an email address of spaces":          {field: "email", value: []string{"   "}, want: "Enter an email address"},
		"an email address with no @":          {field: "email", value: []string{"someone.example.com"}, want: badEmail},
		"an email address with two @":         {field: "email", value: []string{"some@one@example.com"}, want: badEmail},
		"an email address with no name":       {field: "email", value: []string{"@example.com"}, want: badEmail},
		"an email address with no host":       {field: "email", value: []string{"someone@"}, want: badEmail},
		"a host name of one part":             {field: "email", value: []string{"someone@localhost"}, want: badEmail},
		"a host name with an empty part":      {field: "email", value: []string{"someone@example..com"}, want: badEmail},
		"a host name that ends with a stop":   {field: "email", value: []string{"someone@example.com."}, want: badEmail},
		"a host name part that starts with -": {field: "email", value: []string{"someone@-example.com"}, want: badEmail},
		"a host name part that ends with -":   {field: "email", value: []string{"someone@example-.com"}, want: badEmail},
		"a host name with an underscore":      {field: "email", value: []string{"someone@exam_ple.com"}, want: badEmail},
		"a host name part of 64 characters":   {field: "email", value: []string{"someone@" + strings.Repeat("a", 64) + ".com"}, want: badEmail},
		"a name that starts with a stop":      {field: "email", value: []string{".someone@example.com"}, want: badEmail},
		"a name that ends with a stop":        {field: "email", value: []string{"someone.@example.com"}, want: badEmail},
		"a name with two stops together":      {field: "email", value: []string{"some..one@example.com"}, want: badEmail},
		"a name of 65 characters":             {field: "email", value: []string{strings.Repeat("n", 65) + "@example.com"}, want: badEmail},
		"a name with a space in it":           {field: "email", value: []string{"some one@example.com"}, want: badEmail},
		"a name with a quote in it":           {field: "email", value: []string{`"someone"@example.com`}, want: badEmail},
		"a display name and an address":       {field: "email", value: []string{"Someone <someone@example.com>"}, want: badEmail},
		"a letter that is not a to z":         {field: "email", value: []string{"josé@example.com"}, want: badEmail},
		"a look-alike from another script":    {field: "email", value: []string{"\U00000430dmin@example.com"}, want: badEmail},
		"a character that cannot be seen":     {field: "email", value: []string{"admin\U0000200b@example.com"}, want: badEmail},
		"markup in the email address":         {field: "email", value: []string{"<b>x</b>@example.com"}, want: badEmail},
		"an email address of 255 characters":  {field: "email", value: []string{strings.Repeat("n", 64) + "@" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 62)}, want: "Email address must be 254 characters or less"},

		"no name":                         {field: "name", value: nil, want: "Enter a name"},
		"a name of spaces":                {field: "name", value: []string{" \t "}, want: "Enter a name"},
		"a name of 81 characters":         {field: "name", value: []string{strings.Repeat("é", 81)}, want: "Name must be 80 characters or less"},
		"markup in the name":              {field: "name", value: []string{"<b>Nia</b>"}, want: badName},
		"a name with an email address":    {field: "name", value: []string{"nia@example.com"}, want: badName},
		"a name nobody can see part of":   {field: "name", value: []string{"Nia\U0000200bStarter"}, want: badName},
		"a name that reads right to left": {field: "name", value: []string{"Nia\U0000202eretratS"}, want: badName},
		"a name with a control character": {field: "name", value: []string{"Nia\x00Starter"}, want: badName},
		"a name with a symbol":            {field: "name", value: []string{"Nia ★ Starter"}, want: badName},
		"a name that is not text":         {field: "name", value: []string{"Nia\xffStarter"}, want: badName},

		"no role":               {field: "role", value: nil, want: "Select a role"},
		"a role there is not":   {field: "role", value: []string{"superuser"}, want: "Select a role"},
		"a role in capitals":    {field: "role", value: []string{"Admin"}, want: "Select a role"},
		"a member with no team": {field: "team", value: nil, want: "Select a team"},
		"a team there is not":   {field: "team", value: []string{"999999"}, want: "Select a team"},
		"a team by its name":    {field: "team", value: []string{"MOT"}, want: "Select a team"},
		"a team written oddly":  {field: "team", value: []string{"0" + teamValue(t, db, memberTeam)}, want: "Select a team"},

		"no password":                       {field: "password", value: nil, want: "Enter a temporary password"},
		"a password of 11 characters":       {field: "password", value: []string{"walltinshir"}, want: "Temporary password must be 12 characters or more"},
		"a password of 129 characters":      {field: "password", value: []string{strings.Repeat("walltinshirt-9x8", 8) + "!"}, want: "Temporary password must be 128 characters or less"},
		"a common password":                 {field: "password", value: []string{"Password1234"}, want: "Temporary password must not be a commonly used password"},
		"one character repeated":            {field: "password", value: []string{strings.Repeat("7", 16)}, want: "Temporary password must not be a commonly used password"},
		"a password with their name in it":  {field: "password", value: []string{"Starter for ten!"}, want: "Temporary password must not include a name from the email address, CPMS or webhook"},
		"a password that names the service": {field: "password", value: []string{"Webhooks are fun"}, want: "Temporary password must not include a name from the email address, CPMS or webhook"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := userRequest(t, db)
			form[testCase.field] = testCase.value

			response := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, `<p id="`+testCase.field+`-error" class="govuk-error-message">`) || strings.Count(body, "govuk-error-message") != 1 {
				t.Error("the message is not beside the field, or there is more than one")
			}
			if !strings.Contains(body, "<title>Error: Add a user") {
				t.Error("the page title does not start with Error")
			}
			if strings.Contains(body, "<b>") || strings.Contains(body, temporaryPassword) || strings.Contains(body, `type="password" value`) {
				t.Error("the form shows what was typed without escaping it, or sends a password back")
			}
			if userRows(t, db) != seededUsers || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
	if strings.Contains(logs.String(), temporaryPassword) || strings.Contains(logs.String(), "walltinshir") {
		t.Error("a password was logged")
	}
}

// What was typed comes back so that it can be corrected, apart from the password.
func TestAUserFormSentBackKeepsEverythingButThePassword(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const typed = "a-password-typed-9731"

	form := userRequest(t, db)
	form.Set("password", typed)
	form.Set("name", "")
	rejected := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)
	form.Set("name", "Nia Starter")
	form.Set("email", seed.MemberEmail)
	taken := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)

	if rejected.Code != http.StatusUnprocessableEntity || taken.Code != http.StatusConflict {
		t.Fatalf("status = %d and %d, want 422 and 409", rejected.Code, taken.Code)
	}
	for what, body := range map[string]string{"a form with a mistake": rejected.Body.String(), "a form for an address that is taken": taken.Body.String()} {
		if strings.Contains(body, typed) {
			t.Errorf("%s sends the password back", what)
		}
		for kept, want := range map[string]string{
			"the role": `id="role" name="role" type="radio" value="member" checked`,
			"the team": `<option value="` + teamValue(t, db, memberTeam) + `" selected>MOT</option>`,
			// The page's script shows the teams when member is chosen. They are drawn
			// shown already, so they are there to correct if the script does not run.
			"the teams, not hidden": `<div class="govuk-radios__conditional" id="conditional-role">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lost %s", what, kept)
			}
		}
	}
	if !strings.Contains(rejected.Body.String(), `name="email" type="email" value="new.starter@example.com"`) || !strings.Contains(taken.Body.String(), `name="name" type="text" value="Nia Starter"`) {
		t.Error("the form lost the email address or the name")
	}
	if strings.Contains(logs.String(), typed) || heldInASession(t, db, typed) != 0 {
		t.Error("the password was logged or kept in a session")
	}
}

// An address that differs from another user's only in its capitals or the spaces around
// it would sign in as that user.
func TestAddingAUserWhoseEmailAddressIsTaken(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	for _, typed := range []string{seed.MemberEmail, "MEMBER@EXAMPLE.COM", "  Admin@example.com "} {
		form := userRequest(t, db)
		form.Set("email", typed)
		shown := strings.ToLower(strings.TrimSpace(typed))

		response := send(t, routes, http.MethodPost, usersPath+"/new", form, admin)
		body := response.Body.String()

		if response.Code != http.StatusConflict {
			t.Fatalf("%q: status = %d, want 409", typed, response.Code)
		}
		if !strings.Contains(body, `<li><a href="#email">A user with the email address `+shown+` already exists</a></li>`) {
			t.Errorf("%q: the page does not say the address is taken", typed)
		}
		if !strings.Contains(body, `name="email" type="email" value="`+shown+`"`) || !strings.Contains(body, "<title>Error: Add a user") {
			t.Errorf("%q: the form lost what was typed, or its title does not start with Error", typed)
		}
	}
	if userRows(t, db) != seededUsers || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

func TestEditPageShowsTheUserAsTheyAre(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.MemberEmail)

	response := send(t, routes, http.MethodGet, path+"/edit", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"which user":         `<span class="govuk-caption-l">member@example.com</span>`,
		"a title that says":  "<title>Change the user member@example.com",
		"where it posts to":  `<form method="post" action="` + path + `/edit"`,
		"which user it is":   `<input type="hidden" name="email" value="member@example.com">`,
		"the version":        `<input type="hidden" name="version" value="1">`,
		"the name":           `name="name" type="text" value="Demo Member"`,
		"the role":           `id="role" name="role" type="radio" value="member" checked`,
		"the team":           `<option value="` + teamValue(t, db, memberTeam) + `" selected>MOT</option>`,
		"the teams, shown":   `<div class="govuk-radios__conditional" id="conditional-role">`,
		"the other role":     `id="role-2" name="role" type="radio" value="admin" aria-describedby`,
		"the heading":        "Change user</h1>",
		"what cannot change": "A user's email address cannot be changed.",
		"when it applies":    "applies the next time they open a page",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, `type="email"`) || strings.Contains(body, `name="password"`) || strings.Contains(body, "your own account") {
		t.Error("the page shows errors before anything was sent, asks for an email address or a password, or says the account is the administrator's own")
	}
}

// The form for an administrator's own account asks only for the name.
func TestEditPageForYourOwnAccountDoesNotOfferARole(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodGet, userPath(t, db, seed.AdminEmail)+"/edit", nil, admin)
	body := response.Body.String()

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	for what, want := range map[string]string{
		"the name":        `name="name" type="text" value="Demo Admin"`,
		"the role, fixed": `<p class="govuk-body">Administrator</p>`,
		"why":             "This is your own account. You cannot change your own role: another administrator has to.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, `name="role"`) || strings.Contains(body, `name="team"`) {
		t.Error("the page asks for a role or a team")
	}
}

// The change shows on the user's next request, without their signing in again.
func TestAnAdminMakesAMemberAnAdministrator(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	before := readUser(t, db, seed.MemberEmail)
	if refused := send(t, routes, http.MethodGet, "/admin", nil, member); refused.Code != http.StatusForbidden {
		t.Fatalf("the member opening the admin page before the change: status = %d, want 403", refused.Code)
	}

	form := url.Values{"email": {seed.MemberEmail}, "version": {"1"}, "name": {"Demo Member"}, "role": {"admin"}, "team": {teamValue(t, db, memberTeam)}}
	response := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/edit", form, admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != usersPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), usersPath)
	}
	if got := userRows(t, db); got != "admin@example.com|Demo Admin|admin||0|v1, member@example.com|Demo Member|admin||0|v2" {
		t.Errorf("stored %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "user.updated", entity: "user", entityID: before.id, who: seed.AdminEmail, address: "192.0.2.1",
		detail:    `{"user":"member@example.com","name":"Demo Member","role":"admin","was":{"name":"Demo Member","role":"member","team":"MOT"}}`,
		requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if changed := logLines(t, logs, "user changed"); len(changed) != 1 || changed[0]["user_id"] == nil || changed[0]["account_id"] != float64(before.id) {
		t.Errorf("logged %v, want one line naming the administrator and the user", changed)
	}

	list := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String()
	if !strings.Contains(list, "User member@example.com changed") {
		t.Error("the list does not say the user was changed")
	}
	if allowed := send(t, routes, http.MethodGet, "/admin", nil, member); allowed.Code != http.StatusOK {
		t.Errorf("the new administrator opening the admin page, same session: status = %d, want 200", allowed.Code)
	}
	after := readUser(t, db, seed.MemberEmail)
	if after.hash != before.hash || after.key != before.key {
		t.Error("changing the role changed the password or signed the user out")
	}
}

func TestAnAdminMovesAMemberToAnotherTeam(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)

	response := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/edit", userChange(t, db, seed.MemberEmail, 1), admin)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if got := userRows(t, db); got != "admin@example.com|Demo Admin|admin||0|v1, member@example.com|Renamed Person|member|Theory Test|0|v2" {
		t.Errorf("stored %q", got)
	}
	const wantDetail = `{"user":"member@example.com","name":"Renamed Person","role":"member","team":"Theory Test","was":{"name":"Demo Member","role":"member","team":"MOT"}}`
	if entry := newestAuditEntry(t, db); entry.detail != wantDetail {
		t.Errorf("audit detail = %s, want %s", entry.detail, wantDetail)
	}

	home := send(t, routes, http.MethodGet, "/", nil, member).Body.String()
	if !strings.Contains(home, "Signed in as Renamed Person") || !strings.Contains(home, "Theory Test team") {
		t.Error("the member's home page does not show their new name and team")
	}
	webhooks := send(t, routes, http.MethodGet, "/webhooks", nil, member).Body.String()
	if !strings.Contains(webhooks, otherTeamURLs[0]) || strings.Contains(webhooks, memberTeamURLs[0]) {
		t.Error("the member does not see their new team's webhooks, or still sees their old team's")
	}
	if old := send(t, routes, http.MethodGet, webhookPath(t, db, memberTeam, "dev01"), nil, member); old.Code != http.StatusNotFound {
		t.Errorf("the member opening a webhook of their old team: status = %d, want 404", old.Code)
	}
}

func TestAnAdminMakesAnotherAdministratorAMember(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addSecondAdmin(t, db)
	second := signIn(t, routes, secondAdminEmail, secondAdminPassword)

	form := url.Values{"email": {secondAdminEmail}, "version": {"1"}, "name": {"Second Admin"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}}
	response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", response.Code)
	}
	if got := userRows(t, db); got != seededUsers+", second.admin@example.com|Second Admin|member|MOT|0|v2" {
		t.Errorf("stored %q", got)
	}
	const wantDetail = `{"user":"second.admin@example.com","name":"Second Admin","role":"member","team":"MOT","was":{"name":"Second Admin","role":"admin"}}`
	if entry := newestAuditEntry(t, db); entry.detail != wantDetail {
		t.Errorf("audit detail = %s, want %s", entry.detail, wantDetail)
	}
	if refused := send(t, routes, http.MethodGet, usersPath, nil, second); refused.Code != http.StatusForbidden {
		t.Errorf("the former administrator opening the users page, same session: status = %d, want 403", refused.Code)
	}
}

// An administrator can correct their own name. Their role stays as it is, whether the
// form says nothing about it, as theirs does, or names the role they already have.
func TestAnAdminChangesTheirOwnName(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"with the form they are given":      {},
		"naming the role they already have": {"role": {"admin"}},
		"naming a team as well":             {"role": {"admin"}, "team": {"1"}},
	} {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			form := url.Values{"email": {seed.AdminEmail}, "version": {"1"}, "name": {"Ada Admin"}}
			for field, value := range extra {
				form[field] = value
			}

			response := send(t, routes, http.MethodPost, userPath(t, db, seed.AdminEmail)+"/edit", form, admin)

			if response.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", response.Code)
			}
			if got := userRows(t, db); got != "admin@example.com|Ada Admin|admin||0|v2, member@example.com|Demo Member|member|MOT|0|v1" {
				t.Errorf("stored %q", got)
			}
			const wantDetail = `{"user":"admin@example.com","name":"Ada Admin","role":"admin","was":{"name":"Demo Admin","role":"admin"}}`
			if entry := newestAuditEntry(t, db); entry.detail != wantDetail {
				t.Errorf("audit detail = %s, want %s", entry.detail, wantDetail)
			}
			if home := send(t, routes, http.MethodGet, "/", nil, admin).Body.String(); !strings.Contains(home, "Signed in as Ada Admin") {
				t.Error("the administrator is not shown their new name, or was signed out")
			}
		})
	}
}

func TestAnAdminChangingTheirOwnNameIsToldWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	response := send(t, routes, http.MethodPost, userPath(t, db, seed.AdminEmail)+"/edit", url.Values{"email": {seed.AdminEmail}, "version": {"1"}, "name": {"  "}}, admin)
	body := response.Body.String()

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", response.Code)
	}
	if !strings.Contains(body, `<li><a href="#name">Enter a name</a></li>`) || strings.Count(body, "govuk-error-message") != 1 {
		t.Error("the page does not say a name is needed, once")
	}
	if strings.Contains(body, `name="role"`) || strings.Contains(body, `name="team"`) || !strings.Contains(body, "You cannot change your own role") {
		t.Error("the form sent back asks for a role or a team, or does not say why it does not")
	}
	if userRows(t, db) != seededUsers || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was stored")
	}
}

// The form for your own account has no role on it, so a request that names another one
// was made by hand. It is refused as a whole, and the name it carries is not saved either.
func TestNobodyChangesTheirOwnRole(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addSecondAdmin(t, db)
	path := userPath(t, db, seed.AdminEmail)
	before := userRows(t, db)

	for name, form := range map[string]url.Values{
		"to member":                {"version": {"1"}, "name": {"Demo Admin"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}},
		"to member, with a rename": {"version": {"1"}, "name": {"Ada Admin"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}},
		"to member with no team":   {"version": {"1"}, "name": {"Demo Admin"}, "role": {"member"}},
		"to a role there is not":   {"version": {"1"}, "name": {"Demo Admin"}, "role": {"superuser"}},
		"with an old version":      {"version": {"0"}, "name": {"Demo Admin"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}},
		"with no name":             {"version": {"1"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}},
	} {
		// Each names the account it is for, as the page's own form does.
		form.Set("email", seed.AdminEmail)
		response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", name, response.Code)
		}
	}
	if userRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("an administrator changed their own role, or a change was recorded")
	}
	if denials := logLines(t, logs, "access denied"); len(denials) != 6 || denials[0]["path"] != path+"/edit" {
		t.Errorf("denials logged = %d, want one for each attempt", len(denials))
	}
	if still := send(t, routes, http.MethodGet, usersPath, nil, admin); still.Code != http.StatusOK {
		t.Errorf("the administrator opening the users page afterwards: status = %d, want 200", still.Code)
	}
}

func TestChangingAUserReportsWhatIsWrong(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.MemberEmail)

	testCases := map[string]struct {
		field string
		value []string
		want  string
	}{
		"no name":               {field: "name", value: nil, want: "Enter a name"},
		"a name too long":       {field: "name", value: []string{strings.Repeat("a", 81)}, want: "Name must be 80 characters or less"},
		"markup in the name":    {field: "name", value: []string{"<b>Nia</b>"}, want: "Name must only include letters, numbers, spaces, apostrophes, hyphens and full stops"},
		"no role":               {field: "role", value: nil, want: "Select a role"},
		"a role there is not":   {field: "role", value: []string{"owner"}, want: "Select a role"},
		"a member with no team": {field: "team", value: nil, want: "Select a team"},
		"a team there is not":   {field: "team", value: []string{"999999"}, want: "Select a team"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := userChange(t, db, seed.MemberEmail, 1)
			form[testCase.field] = testCase.value

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#`+testCase.field+`">`+testCase.want+`</a></li>`) {
				t.Errorf("the error summary does not link %q to the %s field", testCase.want, testCase.field)
			}
			if !strings.Contains(body, "<title>Error: Change the user member@example.com") || !strings.Contains(body, `<span class="govuk-caption-l">member@example.com</span>`) {
				t.Error("the page does not say which user, with a title that starts with Error")
			}
			if !strings.Contains(body, `<input type="hidden" name="version" value="1">`) {
				t.Error("the form lost the version it was drawn from")
			}
			if strings.Contains(body, "<b>Nia</b>") {
				t.Error("the form shows what was typed without escaping it")
			}
			if userRows(t, db) != seededUsers || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
}

// The form was drawn for one user. The database gives the ID of a deleted user to the
// next one added, who starts at version 1 as the deleted one did, so the version does not
// tell the two apart. Without the email address, a form left open for the first would
// make the second an administrator.
func TestChangingAUserWhoIsNotTheOneTheFormWasDrawnFor(t *testing.T) {
	const withNewcomer = seededUsers + ", newcomer@example.com|New Comer|member|MOT|0|v1"
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the form was opened.
		meanwhile string
		email     []string
		nowThere  string
		wantRows  string
	}{
		"they were deleted and their ID given to a new user": {
			meanwhile: `DELETE FROM users WHERE email = 'tester@example.com';
			            INSERT INTO users (email, display_name, password_hash, role, team_id, session_key)
			            SELECT 'newcomer@example.com', 'New Comer', 'hash', 'member', id, 'newcomer-key' FROM teams WHERE name = 'MOT'`,
			email: []string{testerEmail}, nowThere: "newcomer@example.com", wantRows: withNewcomer,
		},
		"the form names no user":                   {email: nil, nowThere: testerEmail},
		"the form names them with other capitals":  {email: []string{"Tester@example.com"}, nowThere: testerEmail},
		"the form names a user at another address": {email: []string{seed.MemberEmail}, nowThere: testerEmail},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if userPath(t, db, testCase.nowThere) != path {
				t.Fatalf("the user %s is not at the address the form was opened for", testCase.nowThere)
			}
			before := userRows(t, db)
			if testCase.wantRows != "" && before != testCase.wantRows {
				t.Fatalf("the users are %q, want %q before the form is sent", before, testCase.wantRows)
			}

			form := url.Values{"version": {"1"}, "name": {"Terry Tester"}, "role": {"admin"}}
			form["email"] = testCase.email
			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was saved": "so your changes were not saved.",
				"the user who is there":  `<span class="govuk-caption-l">` + testCase.nowThere + `</span>`,
				"a form that names them": `<input type="hidden" name="email" value="` + testCase.nowThere + `">`,
				"a title that says so":   "<title>Error: Change the user " + testCase.nowThere,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Contains(body, `value="admin" checked`) {
				t.Error("the form kept the role that was chosen for the other user")
			}
			if userRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "user changed")) != 0 {
				t.Error("a user was changed, or a change was recorded")
			}
			if count(t, db, "SELECT COUNT(*) FROM users WHERE role = 'admin'") != 1 {
				t.Error("somebody was made an administrator by a form that was drawn for somebody else")
			}

			// Having seen which user it is, the administrator can change that one.
			form.Set("email", testCase.nowThere)
			if again := send(t, routes, http.MethodPost, path+"/edit", form, admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND role = 'admin'", testCase.nowThere) != 1 {
				t.Error("the second attempt did not change the user")
			}
		})
	}
}

// Two administrators open the same form. The second to save must not undo the first unseen.
func TestChangingAUserSomeoneElseHasChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.MemberEmail)
	execute(t, db, "UPDATE users SET display_name = 'Changed Meanwhile', version = version + 1 WHERE email = 'member@example.com'")
	const theirs = "admin@example.com|Demo Admin|admin||0|v1, member@example.com|Changed Meanwhile|member|MOT|0|v2"

	response := send(t, routes, http.MethodPost, path+"/edit", userChange(t, db, seed.MemberEmail, 1), admin)
	body := response.Body.String()

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", response.Code)
	}
	if !strings.Contains(body, "This user changed while you had this page open") || !strings.Contains(body, "<title>Error: ") {
		t.Error("the page does not say the user was changed")
	}
	if !strings.Contains(body, `name="name" type="text" value="Changed Meanwhile"`) || !strings.Contains(body, `<input type="hidden" name="version" value="2">`) {
		t.Error("the form does not show the other person's name for the user, at the new version")
	}
	if strings.Contains(body, "Renamed Person") || strings.Contains(body, `" selected>Theory Test</option>`) {
		t.Error("the form kept what was typed beside the other person's version")
	}
	if userRows(t, db) != theirs || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("the other person's change was overwritten, or a change was recorded")
	}

	// Having seen the new version, the administrator can make their change again.
	if response := send(t, routes, http.MethodPost, path+"/edit", userChange(t, db, seed.MemberEmail, 2), admin); response.Code != http.StatusSeeOther {
		t.Fatalf("the second attempt: status = %d, want 303", response.Code)
	}
	if entry := newestAuditEntry(t, db); !strings.Contains(entry.detail, `"was":{"name":"Changed Meanwhile","role":"member","team":"MOT"}`) {
		t.Errorf("audit detail = %s, want what the user was just before", entry.detail)
	}
}

func TestChangingAUserWithoutAUsableVersion(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.MemberEmail)

	for name, version := range map[string][]string{"none": nil, "empty": {""}, "letters": {"abc"}, "zero": {"0"}, "a later one": {"2"}} {
		t.Run(name, func(t *testing.T) {
			form := userChange(t, db, seed.MemberEmail, 1)
			form["version"] = version

			response := send(t, routes, http.MethodPost, path+"/edit", form, admin)

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if userRows(t, db) != seededUsers {
				t.Error("the user was changed")
			}
		})
	}
}

// A wrong password at sign-in adds to a count, and five of them lock the account. Neither
// is a change to the user that an administrator's open form should trip over.
func TestSignInAttemptsDoNotPutAUsersFormOutOfDate(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	for range 5 {
		send(t, routes, http.MethodPost, "/sign-in", credentials(seed.MemberEmail, "not the password"))
	}
	if user := readUser(t, db, seed.MemberEmail); !user.lockedUntil.Valid {
		t.Fatal("five wrong passwords did not lock the account")
	}

	response := send(t, routes, http.MethodPost, userPath(t, db, seed.MemberEmail)+"/edit", userChange(t, db, seed.MemberEmail, 1), admin)

	if response.Code != http.StatusSeeOther {
		t.Errorf("status = %d, want 303: the form was drawn from version 1, which the user is still at", response.Code)
	}
	if user := readUser(t, db, seed.MemberEmail); !user.lockedUntil.Valid {
		t.Error("changing the user lifted the lock")
	}
}

func TestUserPagesForOneThatDoesNotExist(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	missing := send(t, routes, http.MethodGet, "/no-such-page", nil, admin).Body.String()
	existing := strings.TrimPrefix(userPath(t, db, seed.MemberEmail), usersPath+"/")

	for _, id := range []string{"999999", "0", "-1", "abc", "0" + existing, "+" + existing, existing + ".0", "99999999999999999999"} {
		for _, page := range []string{"/edit", "/reset-password", "/delete"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				var form url.Values
				if method == http.MethodPost {
					form = userChange(t, db, seed.MemberEmail, 1)
					form.Set("email", seed.MemberEmail)
					form.Set("password", temporaryPassword)
				}

				response := send(t, routes, method, usersPath+"/"+id+page, form, admin)

				if response.Code != http.StatusNotFound || response.Body.String() != missing {
					t.Errorf("%s %s%s: status = %d, want the 404 page", method, id, page, response.Code)
				}
			}
		}
	}
	if userRows(t, db) != seededUsers || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("something was changed")
	}
}

func TestAnAdminResetsAPassword(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	firstSession := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	secondSession := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := userPath(t, db, seed.MemberEmail)
	execute(t, db, "UPDATE users SET failed_logins = 4, locked_until = '2999-01-01T00:00:00Z' WHERE email = 'member@example.com'")
	before := readUser(t, db, seed.MemberEmail)

	page := send(t, routes, http.MethodGet, path+"/reset-password", nil, admin)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	for what, want := range map[string]string{
		"which user":        `<span class="govuk-caption-l">member@example.com</span>`,
		"their name":        `<dd class="govuk-summary-list__value">Demo Member</dd>`,
		"where it posts to": `<form method="post" action="` + path + `/reset-password"`,
		"which user it is":  `<input type="hidden" name="email" value="member@example.com">`,
		"a password field":  `id="password" name="password" type="password" spellcheck="false" autocomplete="new-password"`,
		"what it does":      "they will be signed out everywhere",
		"about a lock":      "If their account is locked, it will be unlocked.",
		"a way out":         `<a class="govuk-link" href="/admin/users">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "<title>Error") {
		t.Error("the page reports a problem before anything was sent")
	}
	if readUser(t, db, seed.MemberEmail) != before {
		t.Fatal("opening the page changed the user")
	}

	response := send(t, routes, http.MethodPost, path+"/reset-password", passwordReset(seed.MemberEmail, temporaryPassword), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != usersPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), usersPath)
	}
	// Only the password, the key, the flag and the lock change: not the version, which
	// is about what the change form shows.
	if got := userRows(t, db); got != "admin@example.com|Demo Admin|admin||0|v1, member@example.com|Demo Member|member|MOT|1|v1" {
		t.Errorf("stored %q", got)
	}
	after := readUser(t, db, seed.MemberEmail)
	if matches, err := auth.VerifyPassword(temporaryPassword, after.hash); err != nil || !matches {
		t.Errorf("the stored password is not a hash of the temporary password (error %v)", err)
	}
	if after.key == before.key || len(after.key) != 26 {
		t.Error("the user was not given a new key")
	}
	if after.failedLogins != 0 || after.lockedUntil.Valid {
		t.Errorf("failed sign-ins = %d and lock = %v, want both cleared", after.failedLogins, after.lockedUntil)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "user.password_reset", entity: "user", entityID: before.id, detail: `{"user":"member@example.com"}`,
		who: seed.AdminEmail, address: "192.0.2.1", requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
		t.Errorf("audit entry = %+v, want only %+v", entry, want)
	}
	if reset := logLines(t, logs, "user password reset"); len(reset) != 1 || reset[0]["user_id"] == nil || reset[0]["account_id"] != float64(before.id) {
		t.Errorf("logged %v, want one line naming the administrator and the user", reset)
	}

	// Every session the user had is ended, and the old password is no use.
	for name, session := range map[string]*http.Cookie{"first": firstSession, "second": secondSession} {
		ended := send(t, routes, http.MethodGet, "/webhooks", nil, session)
		if ended.Code != http.StatusSeeOther || ended.Header().Get("Location") != "/sign-in" {
			t.Errorf("the user's %s session after the reset: status = %d, want 303 to /sign-in", name, ended.Code)
		}
	}
	if signsIn(t, routes, seed.MemberEmail, testMemberPassword) {
		t.Error("the old password still signs in")
	}
	if !signsIn(t, routes, seed.MemberEmail, temporaryPassword) {
		t.Error("the temporary password does not sign in")
	}
	if still := send(t, routes, http.MethodGet, usersPath, nil, admin); still.Code != http.StatusOK || !strings.Contains(still.Body.String(), "Password reset for member@example.com") {
		t.Errorf("the administrator's own session after the reset: status = %d, want 200 with the message", still.Code)
	}

	for what, held := range map[string]string{"the log": logs.String(), "the audit log": entry.detail, "the answer": response.Body.String()} {
		if strings.Contains(held, temporaryPassword) {
			t.Errorf("%s holds the temporary password", what)
		}
	}
	if heldInASession(t, db, temporaryPassword) != 0 {
		t.Error("a session holds the temporary password")
	}
}

func TestResettingAPasswordReportsWhatIsWrong(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.MemberEmail)
	before := readUser(t, db, seed.MemberEmail)

	testCases := map[string]struct {
		value []string
		want  string
	}{
		"no password":                       {value: nil, want: "Enter a temporary password"},
		"a password of 11 characters":       {value: []string{"walltinshir"}, want: "Temporary password must be 12 characters or more"},
		"a password of 129 characters":      {value: []string{strings.Repeat("walltinshirt-9x8", 8) + "!"}, want: "Temporary password must be 128 characters or less"},
		"a common password":                 {value: []string{"qwertyuiop123"}, want: "Temporary password must not be a commonly used password"},
		"a password with their name in it":  {value: []string{"Member of the club"}, want: "Temporary password must not include a name from the email address, CPMS or webhook"},
		"a password that names the service": {value: []string{"cpms-is-the-best"}, want: "Temporary password must not include a name from the email address, CPMS or webhook"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			form := userNamed(seed.MemberEmail)
			form["password"] = testCase.value

			response := send(t, routes, http.MethodPost, path+"/reset-password", form, admin)
			body := response.Body.String()

			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", response.Code)
			}
			if !strings.Contains(body, `<li><a href="#password">`+testCase.want+`</a></li>`) || !strings.Contains(body, `<p id="password-error" class="govuk-error-message">`) {
				t.Errorf("the page does not say %q in the summary and beside the field", testCase.want)
			}
			if !strings.Contains(body, "<title>Error: Reset the password of member@example.com") {
				t.Error("the page title does not start with Error")
			}
			if len(testCase.value) == 1 && strings.Contains(body, testCase.value[0]) || strings.Contains(body, `type="password" value`) {
				t.Error("the page sends the password back")
			}
			if readUser(t, db, seed.MemberEmail) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
		})
	}
	if strings.Contains(logs.String(), "walltinshir") || strings.Contains(logs.String(), "qwertyuiop123") {
		t.Error("a password was logged")
	}
}

// An administrator's own password is changed on their own page, which asks for the
// current one. Somebody at their unlocked screen cannot set a new one here.
func TestNobodyResetsTheirOwnPasswordHere(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := userPath(t, db, seed.AdminEmail)
	before := readUser(t, db, seed.AdminEmail)

	page := send(t, routes, http.MethodGet, path+"/reset-password", nil, admin)
	attempt := send(t, routes, http.MethodPost, path+"/reset-password", passwordReset(seed.AdminEmail, temporaryPassword), admin)

	for what, response := range map[string]*httptest.ResponseRecorder{"the page": page, "the attempt": attempt} {
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", what, response.Code)
		}
		if strings.Contains(response.Body.String(), "<form") {
			t.Errorf("%s shows a form", what)
		}
	}
	if readUser(t, db, seed.AdminEmail) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("an administrator reset their own password, or a reset was recorded")
	}
	if len(logLines(t, logs, "access denied")) != 2 {
		t.Error("the refusals were not each logged")
	}
}

// The page named a user. If the user at that address is no longer that one, nothing is
// reset and the page asks again about the user who is there now.
func TestResettingThePasswordOfAUserWhoIsNotTheOneThePageNamed(t *testing.T) {
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the page was opened.
		meanwhile string
		form      url.Values
		nowThere  string
	}{
		"they were deleted and their ID given to a new user": {
			meanwhile: `DELETE FROM users WHERE email = 'tester@example.com';
			            INSERT INTO users (email, display_name, password_hash, role, session_key) VALUES ('newcomer@example.com', 'New Comer', 'hash', 'admin', 'newcomer-key')`,
			form: passwordReset(testerEmail, temporaryPassword), nowThere: "newcomer@example.com",
		},
		"the form names no user":                   {form: url.Values{"password": {temporaryPassword}}, nowThere: testerEmail},
		"the form names them with other capitals":  {form: passwordReset("Tester@example.com", temporaryPassword), nowThere: testerEmail},
		"the form names a user at another address": {form: passwordReset(seed.MemberEmail, temporaryPassword), nowThere: testerEmail},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if userPath(t, db, testCase.nowThere) != path {
				t.Fatalf("the user %s is not at the address the page was opened for", testCase.nowThere)
			}
			before := readUser(t, db, testCase.nowThere)

			response := send(t, routes, http.MethodPost, path+"/reset-password", testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nothing was reset": "This user changed while you had this page open, so the password was not reset.",
				"the user who is there":  `<span class="govuk-caption-l">` + testCase.nowThere + `</span>`,
				"a form that names them": `<input type="hidden" name="email" value="` + testCase.nowThere + `">`,
				"a title that says so":   "<title>Error: Reset the password of " + testCase.nowThere,
				"a link to the details":  `<li><a href="#user">`,
				"somewhere it leads":     `<dl class="govuk-summary-list" id="user" tabindex="-1">`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if strings.Contains(body, temporaryPassword) {
				t.Error("the page sends the password back")
			}
			if readUser(t, db, testCase.nowThere) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "user password reset")) != 0 {
				t.Error("a password was reset, or a reset was recorded")
			}

			// Having seen which user it is, the administrator can reset that one's.
			if again := send(t, routes, http.MethodPost, path+"/reset-password", passwordReset(testCase.nowThere, temporaryPassword), admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if readUser(t, db, testCase.nowThere).hash == before.hash {
				t.Error("the second attempt did not reset the password")
			}
		})
	}
}

func TestAnAdminDeletesAUser(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addTester(t, db)
	tester := signIn(t, routes, testerEmail, testerPassword)
	id := readUser(t, db, testerEmail).id
	theirWebhook := webhookPath(t, db, otherTeam, "dev01")
	if viewed := send(t, routes, http.MethodGet, theirWebhook+"/signing-secret", nil, tester); viewed.Code != http.StatusOK {
		t.Fatalf("the user viewing a signing secret before being deleted: status = %d, want 200", viewed.Code)
	}
	const withTester = seededUsers + ", tester@example.com|Terry Tester|member|Theory Test|0|v1"

	page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("the page: status = %d, want 200", page.Code)
	}
	for what, want := range map[string]string{
		"the question":      "Are you sure you want to delete the user tester@example.com?</h1>",
		"their name":        `<dd class="govuk-summary-list__value">Terry Tester</dd>`,
		"their role":        `<dd class="govuk-summary-list__value">Member</dd>`,
		"their team":        `<dd class="govuk-summary-list__value">Theory Test</dd>`,
		"where it posts to": `<form method="post" action="` + path + `/delete"`,
		"which user it is":  `<input type="hidden" name="email" value="tester@example.com">`,
		"a warning button":  `class="govuk-button govuk-button--warning"`,
		"what is kept":      "What they did stays in the audit log under their email address.",
		"a way out":         `<a class="govuk-link" href="/admin/users">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %s", what)
		}
	}
	if strings.Contains(body, "govuk-error-summary") || strings.Contains(body, "<title>Error") {
		t.Error("the page reports a problem before anything was sent")
	}
	if userRows(t, db) != withTester {
		t.Fatal("opening the page deleted something")
	}

	response := send(t, routes, http.MethodPost, path+"/delete", userNamed(testerEmail), admin)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != usersPath {
		t.Fatalf("status = %d to %q, want 303 to %s", response.Code, response.Header().Get("Location"), usersPath)
	}
	if got := userRows(t, db); got != seededUsers {
		t.Errorf("left %q", got)
	}
	entry := newestAuditEntry(t, db)
	want := auditRecorded{
		action: "user.deleted", entity: "user", entityID: id, who: seed.AdminEmail, address: "192.0.2.1",
		detail:    `{"user":"tester@example.com","name":"Terry Tester","role":"member","team":"Theory Test"}`,
		requestID: response.Header().Get("X-Request-Id"),
	}
	if entry != want || count(t, db, "SELECT COUNT(*) FROM audit_log") != 2 {
		t.Errorf("audit entry = %+v, want %+v after the one for the secret", entry, want)
	}
	if deleted := logLines(t, logs, "user deleted"); len(deleted) != 1 || deleted[0]["user_id"] == nil || deleted[0]["account_id"] != float64(id) {
		t.Errorf("logged %v, want one line naming the administrator and the user", deleted)
	}

	list := send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String()
	if !strings.Contains(list, "User tester@example.com deleted") || strings.Contains(list, ">tester@example.com</th>") {
		t.Error("the list does not say the user was deleted, or still shows them")
	}
	ended := send(t, routes, http.MethodGet, "/webhooks", nil, tester)
	if ended.Code != http.StatusSeeOther || ended.Header().Get("Location") != "/sign-in" {
		t.Errorf("the deleted user's session: status = %d, want 303 to /sign-in", ended.Code)
	}
	if signsIn(t, routes, testerEmail, testerPassword) {
		t.Error("the deleted user can still sign in")
	}
	if again := send(t, routes, http.MethodPost, path+"/delete", userNamed(testerEmail), admin); again.Code != http.StatusNotFound {
		t.Errorf("deleting them a second time: status = %d, want 404", again.Code)
	}

	// What the user did is still theirs in the audit log, and the webhook they last
	// changed is still there with nobody against it.
	audit := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()
	if !appearInOrder(audit, "Deleted a user: tester@example.com, member of Theory Test</td>", `<td class="govuk-table__cell">tester@example.com</td>`, "Viewed a signing secret: Theory Test webhook for dev01</td>") {
		t.Error("the audit log does not show the deletion and then what the deleted user did, under their email address")
	}
	if strings.Contains(audit, "An account that has been deleted") {
		t.Error("the audit log has lost who made an entry")
	}
	if count(t, db, "SELECT COUNT(*) FROM audit_log WHERE user_id IS NULL AND user_email = ?", testerEmail) != 1 {
		t.Error("the deleted user's entry does not keep their email address without their ID")
	}
	if still := send(t, routes, http.MethodGet, theirWebhook, nil, admin); still.Code != http.StatusOK {
		t.Errorf("a webhook the deleted user could see: status = %d, want 200", still.Code)
	}
}

func TestNobodyDeletesTheirOwnAccount(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addSecondAdmin(t, db)
	path := userPath(t, db, seed.AdminEmail)
	before := userRows(t, db)

	page := send(t, routes, http.MethodGet, path+"/delete", nil, admin)
	attempt := send(t, routes, http.MethodPost, path+"/delete", userNamed(seed.AdminEmail), admin)

	for what, response := range map[string]*httptest.ResponseRecorder{"the page": page, "the attempt": attempt} {
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "You do not have permission to use this page") {
			t.Errorf("%s: status = %d, want the 403 page", what, response.Code)
		}
		if strings.Contains(response.Body.String(), "<form") || strings.Contains(response.Body.String(), "govuk-button--warning") {
			t.Errorf("%s offers a button to delete the account", what)
		}
	}
	if userRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("an administrator deleted their own account, or a deletion was recorded")
	}
	if len(logLines(t, logs, "access denied")) != 2 || len(logLines(t, logs, "user deleted")) != 0 {
		t.Error("the refusals were not each logged, or a deletion was")
	}
}

// The confirmation page named a user. If the user at that address is no longer that one,
// nobody is deleted and the page asks again about the user who is there now.
func TestDeletingAUserWhoIsNotTheOneThePageNamed(t *testing.T) {
	testCases := map[string]struct {
		// meanwhile is what another administrator did after the page was opened.
		meanwhile string
		form      url.Values
		nowThere  string
	}{
		"they were deleted and their ID given to a new user": {
			meanwhile: `DELETE FROM users WHERE email = 'tester@example.com';
			            INSERT INTO users (email, display_name, password_hash, role, session_key) VALUES ('newcomer@example.com', 'New Comer', 'hash', 'admin', 'newcomer-key')`,
			form: userNamed(testerEmail), nowThere: "newcomer@example.com",
		},
		"the form names no user":                   {form: url.Values{}, nowThere: testerEmail},
		"the form names them with other capitals":  {form: userNamed("TESTER@example.com"), nowThere: testerEmail},
		"the form names a user at another address": {form: userNamed(seed.MemberEmail), nowThere: testerEmail},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			if testCase.meanwhile != "" {
				execute(t, db, testCase.meanwhile)
			}
			if userPath(t, db, testCase.nowThere) != path {
				t.Fatalf("the user %s is not at the address the page was opened for", testCase.nowThere)
			}
			before := userRows(t, db)

			response := send(t, routes, http.MethodPost, path+"/delete", testCase.form, admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for what, want := range map[string]string{
				"that nobody was deleted": "so nothing was deleted.",
				"the user who is there":   "Are you sure you want to delete the user " + testCase.nowThere + "?</h1>",
				"a form that names them":  `<input type="hidden" name="email" value="` + testCase.nowThere + `">`,
				"a title that says so":    "<title>Error: Delete the user " + testCase.nowThere,
				"a link to the details":   `<li><a href="#user">`,
				"somewhere it leads":      `<dl class="govuk-summary-list" id="user" tabindex="-1">`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", what)
				}
			}
			if userRows(t, db) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 || len(logLines(t, logs, "user deleted")) != 0 {
				t.Error("a user was deleted, or a deletion was recorded")
			}

			// Having seen which user it is, the administrator can delete that one.
			if again := send(t, routes, http.MethodPost, path+"/delete", userNamed(testCase.nowThere), admin); again.Code != http.StatusSeeOther {
				t.Errorf("the second attempt: status = %d, want 303", again.Code)
			}
			if userRows(t, db) != seededUsers {
				t.Error("the second attempt did not delete the user")
			}
		})
	}
}

// The statements refuse on their own, whatever the page checked first, and the database
// refuses a statement that has no such condition at all.
func TestUserStatementsOnlyActOnTheRowThatWasChecked(t *testing.T) {
	db := newTestDatabase(t)
	queries := store.New(db)
	addTester(t, db)
	admin, member, tester := readUser(t, db, seed.AdminEmail), readUser(t, db, seed.MemberEmail), readUser(t, db, testerEmail)
	motID := sql.NullInt64{Int64: teamID(t, db, memberTeam), Valid: true}
	before := userRows(t, db)
	passwords := func() string {
		t.Helper()
		return readUser(t, db, seed.AdminEmail).hash + readUser(t, db, seed.MemberEmail).hash + readUser(t, db, testerEmail).hash
	}
	hashes := passwords()

	updates := map[string]store.UpdateUserParams{
		"an earlier version":                    {DisplayName: "Renamed", Role: "member", TeamID: motID, ID: tester.id, Email: testerEmail, Version: 0, ActingUserID: admin.id},
		"a later version":                       {DisplayName: "Renamed", Role: "member", TeamID: motID, ID: tester.id, Email: testerEmail, Version: 2, ActingUserID: admin.id},
		"another ID":                            {DisplayName: "Renamed", Role: "member", TeamID: motID, ID: 999999, Email: testerEmail, Version: 1, ActingUserID: admin.id},
		"another email address":                 {DisplayName: "Renamed", Role: "member", TeamID: motID, ID: tester.id, Email: seed.MemberEmail, Version: 1, ActingUserID: admin.id},
		"their own role, to member":             {DisplayName: "Demo Admin", Role: "member", TeamID: motID, ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: admin.id},
		"their own role, to administrator":      {DisplayName: "Demo Member", Role: "admin", ID: member.id, Email: seed.MemberEmail, Version: 1, ActingUserID: member.id},
		"the last administrator made a member":  {DisplayName: "Demo Admin", Role: "member", TeamID: motID, ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: tester.id},
		"the last administrator, by nobody":     {DisplayName: "Demo Admin", Role: "member", TeamID: motID, ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: 0},
		"the last administrator, by a stranger": {DisplayName: "Demo Admin", Role: "member", TeamID: motID, ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: 999999},
	}
	for name, arg := range updates {
		if changed, err := queries.UpdateUser(t.Context(), arg); err != nil || changed != 0 {
			t.Errorf("update with %s: changed %d rows (error %v), want none", name, changed, err)
		}
	}
	resets := map[string]store.ResetUserPasswordParams{
		"another email address":       {PasswordHash: "new", SessionKey: "new", ID: tester.id, Email: seed.MemberEmail, ActingUserID: admin.id},
		"an ID that is not there":     {PasswordHash: "new", SessionKey: "new", ID: 999999, Email: testerEmail, ActingUserID: admin.id},
		"the account doing the reset": {PasswordHash: "new", SessionKey: "new", ID: admin.id, Email: seed.AdminEmail, ActingUserID: admin.id},
	}
	for name, arg := range resets {
		if reset, err := queries.ResetUserPassword(t.Context(), arg); err != nil || reset != 0 {
			t.Errorf("reset with %s: changed %d rows (error %v), want none", name, reset, err)
		}
	}
	deletes := map[string]store.DeleteUserParams{
		"another email address":       {ID: tester.id, Email: seed.MemberEmail, Version: 1, ActingUserID: admin.id},
		"another version":             {ID: tester.id, Email: testerEmail, Version: 2, ActingUserID: admin.id},
		"an ID that is not there":     {ID: 999999, Email: testerEmail, Version: 1, ActingUserID: admin.id},
		"the account doing it":        {ID: tester.id, Email: testerEmail, Version: 1, ActingUserID: tester.id},
		"the last administrator":      {ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: tester.id},
		"the last one, by themself":   {ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: admin.id},
		"the last one, by a stranger": {ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: 999999},
	}
	for name, arg := range deletes {
		if deleted, err := queries.DeleteUser(t.Context(), arg); err != nil || deleted != 0 {
			t.Errorf("delete with %s: deleted %d rows (error %v), want none", name, deleted, err)
		}
	}
	taken := store.CreateUserParams{Email: "ADMIN@example.com", DisplayName: "Copy", PasswordHash: "hash", Role: "admin", SessionKey: "key"}
	if _, err := queries.CreateUser(t.Context(), taken); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("adding an address that differs only in its capitals: error = %v, want no row", err)
	}
	if userRows(t, db) != before || passwords() != hashes {
		t.Fatal("a statement that should have matched nothing changed a user")
	}

	refused := map[string]string{
		"two users have the same email address":             "UPDATE users SET email = 'admin@example.com' WHERE email = 'tester@example.com'",
		"two addresses differ only in their capitals":       "INSERT INTO users (email, display_name, password_hash, role) VALUES ('Admin@Example.com', 'Copy', 'hash', 'admin')",
		"a member have no team":                             "UPDATE users SET team_id = NULL WHERE email = 'tester@example.com'",
		"a member be added with no team":                    "INSERT INTO users (email, display_name, password_hash, role) VALUES ('nobody@example.com', 'Nobody', 'hash', 'member')",
		"a user be in a team that does not exist":           "UPDATE users SET team_id = 999999 WHERE email = 'tester@example.com'",
		"a user have a role that does not exist":            "UPDATE users SET role = 'owner' WHERE email = 'tester@example.com'",
		"a user have no name":                               "UPDATE users SET display_name = '' WHERE email = 'tester@example.com'",
		"a user have a name of eighty-one characters":       "UPDATE users SET display_name = '" + strings.Repeat("a", 81) + "' WHERE email = 'tester@example.com'",
		"a user be marked with something other than 0 or 1": "UPDATE users SET must_change_password = 2 WHERE email = 'tester@example.com'",
	}
	for what, statement := range refused {
		if _, err := db.ExecContext(t.Context(), statement); err == nil {
			t.Errorf("the database let %s", what)
		}
	}
	// The member statement is refused by the table itself when it is asked to leave a
	// member with no team.
	if _, err := queries.UpdateUser(t.Context(), store.UpdateUserParams{DisplayName: "Terry Tester", Role: "member", ID: tester.id, Email: testerEmail, Version: 1, ActingUserID: admin.id}); err == nil {
		t.Error("the statement made a member with no team")
	}
	if _, err := queries.CreateUser(t.Context(), store.CreateUserParams{Email: "nobody@example.com", DisplayName: "Nobody", PasswordHash: "hash", Role: "member", SessionKey: "key"}); err == nil {
		t.Error("the statement added a member with no team")
	}
	if userRows(t, db) != before {
		t.Fatal("a statement the database should have refused changed a user")
	}

	// An administrator is given no team, whatever the statement is handed.
	if changed, err := queries.UpdateUser(t.Context(), store.UpdateUserParams{DisplayName: "Terry Tester", Role: "admin", TeamID: motID, ID: tester.id, Email: testerEmail, Version: 1, ActingUserID: admin.id}); err != nil || changed != 1 {
		t.Fatalf("making the tester an administrator: changed %d rows (error %v), want 1", changed, err)
	}
	if _, err := queries.CreateUser(t.Context(), store.CreateUserParams{Email: "third@example.com", DisplayName: "Third", PasswordHash: "hash", Role: "admin", TeamID: motID, SessionKey: "key"}); err != nil {
		t.Fatalf("adding an administrator: %v", err)
	}
	if count(t, db, "SELECT COUNT(*) FROM users WHERE email IN ('tester@example.com', 'third@example.com') AND role = 'admin' AND team_id IS NULL") != 2 {
		t.Error("an administrator was stored with a team")
	}

	// With another administrator left, each statement does act on the row it is given.
	if changed, err := queries.UpdateUser(t.Context(), store.UpdateUserParams{DisplayName: "Demo Admin", Role: "member", TeamID: motID, ID: admin.id, Email: seed.AdminEmail, Version: 1, ActingUserID: tester.id}); err != nil || changed != 1 {
		t.Errorf("making an administrator a member while others are left: changed %d rows (error %v), want 1", changed, err)
	}
	if reset, err := queries.ResetUserPassword(t.Context(), store.ResetUserPasswordParams{PasswordHash: "new", SessionKey: "new", ID: member.id, Email: seed.MemberEmail, ActingUserID: tester.id}); err != nil || reset != 1 {
		t.Errorf("resetting another user's password: changed %d rows (error %v), want 1", reset, err)
	}
	third := readUser(t, db, "third@example.com")
	if deleted, err := queries.DeleteUser(t.Context(), store.DeleteUserParams{ID: third.id, Email: "third@example.com", Version: 1, ActingUserID: tester.id}); err != nil || deleted != 1 {
		t.Errorf("deleting an administrator while another is left: deleted %d rows (error %v), want 1", deleted, err)
	}
}

// postAs sends a form straight to one of the user pages as the user it is given, who is
// not loaded from a session. A test can then hand the page a user that signing in would
// never give it.
func postAs(t *testing.T, app *Application, page http.HandlerFunc, user currentUser, id int64, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	route := chi.NewRouteContext()
	route.URLParams.Add("id", strconv.FormatInt(id, 10))
	ctx := context.WithValue(request.Context(), chi.RouteCtxKey, route)
	ctx = context.WithValue(ctx, userKey, user)

	recorder := httptest.NewRecorder()
	app.sessions.LoadAndSave(page).ServeHTTP(recorder, request.WithContext(ctx))
	return recorder
}

// The policy and the statements each refuse on their own. Here the policy is asked about
// a subject who is somebody else, as it would be if a mistake were made in building it,
// so it allows what it should not. The statements are told who is really acting, and
// still let nobody change their own role, reset their own password or delete themselves.
func TestTheStatementsRefuseWhatThePolicyShouldHave(t *testing.T) {
	testCases := map[string]struct {
		page func(app *Application, w http.ResponseWriter, r *http.Request)
		form func(t *testing.T, db *sql.DB) url.Values
	}{
		"changing your own role": {
			page: (*Application).userUpdate,
			form: func(t *testing.T, db *sql.DB) url.Values {
				return url.Values{"email": {seed.AdminEmail}, "version": {"1"}, "name": {"Demo Admin"}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}}
			},
		},
		"resetting your own password": {
			page: (*Application).userPasswordReset,
			form: func(*testing.T, *sql.DB) url.Values { return passwordReset(seed.AdminEmail, temporaryPassword) },
		},
		"deleting your own account": {
			page: (*Application).userDelete,
			form: func(*testing.T, *sql.DB) url.Values { return userNamed(seed.AdminEmail) },
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			// With another administrator there, it is not the rule about the last one
			// that refuses.
			addSecondAdmin(t, db)
			admin := readUser(t, db, seed.AdminEmail)
			before := userRows(t, db)
			mistaken := currentUser{
				ID:          admin.id,
				Email:       seed.AdminEmail,
				DisplayName: "Demo Admin",
				Subject:     authz.Subject{UserID: 999999, Role: authz.RoleAdmin},
			}
			page := func(w http.ResponseWriter, r *http.Request) { testCase.page(app, w, r) }

			response := postAs(t, app, page, mistaken, admin.id, testCase.form(t, db))

			if response.Code != http.StatusConflict {
				t.Errorf("status = %d, want 409", response.Code)
			}
			if userRows(t, db) != before || readUser(t, db, seed.AdminEmail) != admin || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("an account changed its own role, reset its own password or deleted itself, or something was recorded")
			}
		})
	}
}

// The table lets an administrator be in a team, and one put there another way may be.
// Nothing reads that team. Saving the user takes them out of it, whether it is their own
// form or somebody else's, and the audit entry says where they were.
func TestSavingAnAdministratorWhoWasLeftInATeamTakesThemOutOfIt(t *testing.T) {
	testCases := map[string]struct {
		email      string
		form       url.Values
		wantDetail string
	}{
		"their own form": {
			email:      seed.AdminEmail,
			form:       url.Values{"email": {seed.AdminEmail}, "version": {"1"}, "name": {"Ada Admin"}},
			wantDetail: `{"user":"admin@example.com","name":"Ada Admin","role":"admin","was":{"name":"Demo Admin","role":"admin","team":"MOT"}}`,
		},
		"another administrator's form": {
			email:      secondAdminEmail,
			form:       url.Values{"email": {secondAdminEmail}, "version": {"1"}, "name": {"Second Admin"}, "role": {"admin"}, "team": {"1"}},
			wantDetail: `{"user":"second.admin@example.com","name":"Second Admin","role":"admin","was":{"name":"Second Admin","role":"admin","team":"MOT"}}`,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			addSecondAdmin(t, db)
			execute(t, db, "UPDATE users SET team_id = (SELECT id FROM teams WHERE name = 'MOT') WHERE role = 'admin'")

			response := send(t, routes, http.MethodPost, userPath(t, db, testCase.email)+"/edit", testCase.form, admin)

			if response.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", response.Code)
			}
			if count(t, db, "SELECT COUNT(*) FROM users WHERE email = ? AND role = 'admin' AND team_id IS NULL AND version = 2", testCase.email) != 1 {
				t.Error("the administrator was not taken out of the team")
			}
			if entry := newestAuditEntry(t, db); entry.detail != testCase.wantDetail {
				t.Errorf("audit detail = %s, want %s", entry.detail, testCase.wantDetail)
			}
		})
	}
}

// meetBeforeWriting holds each request, once it has found the user it is about, until the
// other has found theirs. By then both have been let in as administrators and neither has
// written, which is the moment the two would otherwise have to be lucky to share.
type meetBeforeWriting struct {
	store.Querier
	arrived *sync.WaitGroup
	both    <-chan struct{}
	once    *sync.Map
}

func (queries meetBeforeWriting) GetUserAccount(ctx context.Context, id int64) (store.GetUserAccountRow, error) {
	row, err := queries.Querier.GetUserAccount(ctx, id)
	// Only the first time each user is read: a page that is drawn again reads them again.
	if _, again := queries.once.LoadOrStore(id, true); !again {
		queries.arrived.Done()
		select {
		case <-queries.both:
		case <-time.After(10 * time.Second):
			return store.GetUserAccountRow{}, errors.New("the other request never arrived")
		}
	}
	return row, err
}

// Each of two administrators asks, at the same moment, for the other to be removed or
// made a member. Both are administrators when they ask, so the pages let both in. The
// statements decide: the first is carried out, and the second would leave no
// administrator, so it is not.
func TestTwoAdministratorsCannotRemoveEachOtherAtTheSameMoment(t *testing.T) {
	demote := func(t *testing.T, db *sql.DB, email, name string) url.Values {
		return url.Values{"email": {email}, "version": {"1"}, "name": {name}, "role": {"member"}, "team": {teamValue(t, db, memberTeam)}}
	}
	testCases := map[string]struct {
		firstPage  string
		secondPage string
	}{
		"each makes the other a member":            {firstPage: "/edit", secondPage: "/edit"},
		"each deletes the other":                   {firstPage: "/delete", secondPage: "/delete"},
		"one deletes and the other makes a member": {firstPage: "/delete", secondPage: "/edit"},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			secondPath := addSecondAdmin(t, db)
			firstPath := userPath(t, db, seed.AdminEmail)

			var arrived sync.WaitGroup
			arrived.Add(2)
			both := make(chan struct{})
			go func() {
				arrived.Wait()
				close(both)
			}()
			app.queries = meetBeforeWriting{Querier: app.queries, arrived: &arrived, both: both, once: &sync.Map{}}
			routes := app.Routes()
			first := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			second := signIn(t, routes, secondAdminEmail, secondAdminPassword)

			form := func(page, email, displayName string) url.Values {
				if page == "/delete" {
					return userNamed(email)
				}
				return demote(t, db, email, displayName)
			}
			firstForm := form(testCase.firstPage, secondAdminEmail, "Second Admin")
			secondForm := form(testCase.secondPage, seed.AdminEmail, "Demo Admin")

			var answers [2]int
			var requests sync.WaitGroup
			requests.Add(2)
			go func() {
				defer requests.Done()
				answers[0] = send(t, routes, http.MethodPost, secondPath+testCase.firstPage, firstForm, first).Code
			}()
			go func() {
				defer requests.Done()
				answers[1] = send(t, routes, http.MethodPost, firstPath+testCase.secondPage, secondForm, second).Code
			}()
			requests.Wait()

			carriedOut := 0
			for _, answer := range answers {
				switch answer {
				case http.StatusSeeOther:
					carriedOut++
				case http.StatusConflict:
				default:
					t.Errorf("a request was answered %d, want 303 or 409", answer)
				}
			}
			if carriedOut != 1 {
				t.Errorf("%d of the two requests were carried out (answers %v), want exactly 1", carriedOut, answers)
			}
			if admins := count(t, db, "SELECT COUNT(*) FROM users WHERE role = 'admin'"); admins != 1 {
				t.Errorf("%d administrators are left, want 1", admins)
			}
			if count(t, db, "SELECT COUNT(*) FROM audit_log") != 1 {
				t.Error("the audit log does not hold exactly the one change that was made")
			}
		})
	}
}

func TestAMemberCannotManageUsers(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := addTester(t, db)
	own := userPath(t, db, seed.MemberEmail)
	const withTester = seededUsers + ", tester@example.com|Terry Tester|member|Theory Test|0|v1"
	before := readUser(t, db, testerEmail)

	promote := url.Values{"email": {seed.MemberEmail}, "version": {"1"}, "name": {"Demo Member"}, "role": {"admin"}}
	attempts := []struct {
		method string
		target string
		form   url.Values
	}{
		{http.MethodGet, usersPath, nil},
		{http.MethodGet, usersPath + "/new", nil},
		{http.MethodPost, usersPath + "/new", userRequest(t, db)},
		{http.MethodGet, path + "/edit", nil},
		{http.MethodPost, path + "/edit", userChange(t, db, testerEmail, 1)},
		{http.MethodGet, path + "/reset-password", nil},
		{http.MethodPost, path + "/reset-password", passwordReset(testerEmail, temporaryPassword)},
		{http.MethodGet, path + "/delete", nil},
		{http.MethodPost, path + "/delete", userNamed(testerEmail)},
		{http.MethodGet, own + "/edit", nil},
		{http.MethodPost, own + "/edit", promote},
		{http.MethodPost, own + "/reset-password", passwordReset(seed.MemberEmail, temporaryPassword)},
	}
	for _, attempt := range attempts {
		response := send(t, routes, attempt.method, attempt.target, attempt.form, member)
		body := response.Body.String()

		if response.Code != http.StatusForbidden || !strings.Contains(body, "You do not have permission to use this page") {
			t.Errorf("%s %s: status = %d, want the 403 page", attempt.method, attempt.target, response.Code)
		}
		if strings.Contains(body, testerEmail) || strings.Contains(body, seed.AdminEmail) || strings.Contains(body, "<form") {
			t.Errorf("%s %s: the refusal shows part of the page", attempt.method, attempt.target)
		}
	}
	if userRows(t, db) != withTester || readUser(t, db, testerEmail) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a member changed a user")
	}
	if len(logLines(t, logs, "access denied")) != len(attempts) {
		t.Error("the refusals were not each logged")
	}
}

// The row and its audit entry are written together or not at all.
func TestUserChangesAreAllOrNothing(t *testing.T) {
	testCases := map[string]struct {
		page string
		form func(t *testing.T, db *sql.DB) url.Values
	}{
		"adding":               {page: "/new", form: userRequest},
		"changing":             {page: "/%s/edit", form: func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 1) }},
		"resetting a password": {page: "/%s/reset-password", form: func(*testing.T, *sql.DB) url.Values { return passwordReset(testerEmail, temporaryPassword) }},
		"deleting":             {page: "/%s/delete", form: func(*testing.T, *sql.DB) url.Values { return userNamed(testerEmail) }},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			target := usersPath + strings.Replace(testCase.page, "%s", strings.TrimPrefix(path, usersPath+"/"), 1)
			before, stored := userRows(t, db), readUser(t, db, testerEmail)
			form := testCase.form(t, db)
			execute(t, db, "DROP TABLE audit_log")

			response := send(t, routes, http.MethodPost, target, form, admin)

			if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "no such table") {
				t.Errorf("status = %d, want the 500 page without the database's error", response.Code)
			}
			if userRows(t, db) != before || readUser(t, db, testerEmail) != stored {
				t.Error("the change was kept although it could not be recorded")
			}
			if len(logLines(t, logs, "request failed")) != 1 || strings.Contains(logs.String(), temporaryPassword) {
				t.Error("the failure was not logged once, or a password was logged with it")
			}
		})
	}
}

// userReadsRefused fails what the user pages read before they change anything.
type userReadsRefused struct {
	store.Querier
}

func (userReadsRefused) ListUsers(context.Context) ([]store.ListUsersRow, error) {
	return nil, errors.New("refused by the test")
}

func (userReadsRefused) GetUserAccount(context.Context, int64) (store.GetUserAccountRow, error) {
	return store.GetUserAccountRow{}, errors.New("refused by the test")
}

// teamListRefused lets a user be found and then fails the list of teams to offer.
type teamListRefused struct {
	store.Querier
}

func (teamListRefused) ListTeams(context.Context) ([]store.Team, error) {
	return nil, errors.New("refused by the test")
}

func TestUserPagesReportADatabaseFailure(t *testing.T) {
	const (
		noInsert = "CREATE TRIGGER refuse BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noUpdate = "CREATE TRIGGER refuse BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
		noDelete = "CREATE TRIGGER refuse BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'refused by the test'); END"
	)
	change := func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 1) }
	reset := func(*testing.T, *sql.DB) url.Values { return passwordReset(testerEmail, temporaryPassword) }
	deletion := func(*testing.T, *sql.DB) url.Values { return userNamed(testerEmail) }
	testCases := map[string]struct {
		method string
		page   string
		form   func(t *testing.T, db *sql.DB) url.Values
		// breakDatabase is run before the request. With none, noTeams says which of the
		// two reads fails.
		breakDatabase string
		noTeams       bool
	}{
		"the list":                      {method: http.MethodGet, page: ""},
		"the change page":               {method: http.MethodGet, page: "/%s/edit"},
		"the reset page":                {method: http.MethodGet, page: "/%s/reset-password"},
		"the delete page":               {method: http.MethodGet, page: "/%s/delete"},
		"finding them to change":        {method: http.MethodPost, page: "/%s/edit", form: change},
		"finding them to reset":         {method: http.MethodPost, page: "/%s/reset-password", form: reset},
		"finding them to delete":        {method: http.MethodPost, page: "/%s/delete", form: deletion},
		"the teams for the add page":    {method: http.MethodGet, page: "/new", noTeams: true},
		"the teams for a new user":      {method: http.MethodPost, page: "/new", form: userRequest, noTeams: true},
		"the teams for the change page": {method: http.MethodGet, page: "/%s/edit", noTeams: true},
		"the teams for a change":        {method: http.MethodPost, page: "/%s/edit", form: change, noTeams: true},
		"adding":                        {method: http.MethodPost, page: "/new", form: userRequest, breakDatabase: noInsert},
		"changing":                      {method: http.MethodPost, page: "/%s/edit", form: change, breakDatabase: noUpdate},
		"resetting":                     {method: http.MethodPost, page: "/%s/reset-password", form: reset, breakDatabase: noUpdate},
		"deleting":                      {method: http.MethodPost, page: "/%s/delete", form: deletion, breakDatabase: noDelete},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			path := addTester(t, db)
			target := usersPath + strings.Replace(testCase.page, "%s", strings.TrimPrefix(path, usersPath+"/"), 1)
			var form url.Values
			if testCase.form != nil {
				form = testCase.form(t, db)
			}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			switch {
			case testCase.breakDatabase != "":
				execute(t, db, testCase.breakDatabase)
			case testCase.noTeams:
				app.queries = teamListRefused{Querier: app.queries}
			default:
				app.queries = userReadsRefused{Querier: app.queries}
			}

			response := send(t, routes, testCase.method, target, form, admin)
			body := response.Body.String()

			if response.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", response.Code)
			}
			if strings.Contains(body, "no such table") || strings.Contains(body, "refused by the test") {
				t.Error("the page shows the database's error")
			}
			if len(logLines(t, logs, "request failed")) != 1 || strings.Contains(logs.String(), temporaryPassword) {
				t.Error("the failure was not logged once, or a password was logged with it")
			}
		})
	}
}

// userGoneBeforeTheyAreDrawnAgain finds a user a number of times, then says they have gone.
type userGoneBeforeTheyAreDrawnAgain struct {
	store.Querier
	remaining *int
}

func (queries userGoneBeforeTheyAreDrawnAgain) GetUserAccount(ctx context.Context, id int64) (store.GetUserAccountRow, error) {
	if *queries.remaining == 0 {
		return store.GetUserAccountRow{}, sql.ErrNoRows
	}
	*queries.remaining--
	return queries.Querier.GetUserAccount(ctx, id)
}

// The request is refused and, by the time the page is drawn again, the user has been deleted.
func TestAUserWhoWasChangedAndThenDeleted(t *testing.T) {
	testCases := map[string]struct {
		page string
		form func(t *testing.T, db *sql.DB) url.Values
	}{
		"changing from a form that is out of date":    {page: "/edit", form: func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 7) }},
		"resetting a user the form did not name":      {page: "/reset-password", form: func(*testing.T, *sql.DB) url.Values { return passwordReset(seed.MemberEmail, temporaryPassword) }},
		"resetting with a password that is too short": {page: "/reset-password", form: func(*testing.T, *sql.DB) url.Values { return passwordReset(testerEmail, "short") }},
		"deleting a user the form did not name":       {page: "/delete", form: func(*testing.T, *sql.DB) url.Values { return userNamed(seed.MemberEmail) }},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			found := 1
			app.queries = userGoneBeforeTheyAreDrawnAgain{Querier: app.queries, remaining: &found}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)

			response := send(t, routes, http.MethodPost, path+testCase.page, testCase.form(t, db), admin)

			if response.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", response.Code)
			}
		})
	}
}

// userChangedAfterReading finds a user, then changes them as another administrator
// would, in the moment before the request goes on to write.
type userChangedAfterReading struct {
	store.Querier
	db        *sql.DB
	statement string
	changes   *int
}

func (queries userChangedAfterReading) GetUserAccount(ctx context.Context, id int64) (store.GetUserAccountRow, error) {
	row, err := queries.Querier.GetUserAccount(ctx, id)
	if *queries.changes > 0 {
		*queries.changes--
		if _, changeErr := queries.db.ExecContext(ctx, queries.statement, id); changeErr != nil {
			return store.GetUserAccountRow{}, changeErr
		}
	}
	return row, err
}

// Someone changes or replaces the user between their being read and their being written.
// Nothing is written, so the audit log never says a user was something they were not, and
// the user who is deleted or given a new password is always the one who was shown.
func TestAUserChangedBetweenTheCheckAndTheWrite(t *testing.T) {
	const (
		renamed  = "UPDATE users SET display_name = 'Changed Meanwhile', version = version + 1 WHERE id = ?"
		replaced = "UPDATE users SET email = 'replaced@example.com' WHERE id = ?"
	)
	testCases := map[string]struct {
		page      string
		meanwhile string
		form      func(t *testing.T, db *sql.DB) url.Values
		want      []string
		wantRows  string
	}{
		"changing from a form at the version that was read": {
			page: "/edit", meanwhile: renamed, form: func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 1) },
			want:     []string{"This user changed while you had this page open", `<input type="hidden" name="version" value="2">`, `name="name" type="text" value="Changed Meanwhile"`},
			wantRows: "tester@example.com|Changed Meanwhile|member|Theory Test|0|v2",
		},
		"changing from a form at the version they then reached": {
			page: "/edit", meanwhile: renamed, form: func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 2) },
			want:     []string{"This user changed while you had this page open", `<input type="hidden" name="version" value="2">`, `name="name" type="text" value="Changed Meanwhile"`},
			wantRows: "tester@example.com|Changed Meanwhile|member|Theory Test|0|v2",
		},
		"deleting": {
			page: "/delete", meanwhile: renamed, form: func(*testing.T, *sql.DB) url.Values { return userNamed(testerEmail) },
			want:     []string{"so nothing was deleted.", `<dd class="govuk-summary-list__value">Changed Meanwhile</dd>`},
			wantRows: "tester@example.com|Changed Meanwhile|member|Theory Test|0|v2",
		},
		"resetting the password of a user who was replaced": {
			page: "/reset-password", meanwhile: replaced, form: func(*testing.T, *sql.DB) url.Values { return passwordReset(testerEmail, temporaryPassword) },
			want:     []string{"so the password was not reset.", `<input type="hidden" name="email" value="replaced@example.com">`},
			wantRows: "replaced@example.com|Terry Tester|member|Theory Test|0|v1",
		},
		// The user who was replaced is at the same version as the one the form was drawn
		// for, as a new user given a deleted user's ID would be.
		"changing a user who was replaced": {
			page: "/edit", meanwhile: replaced, form: func(t *testing.T, db *sql.DB) url.Values { return userChange(t, db, testerEmail, 1) },
			want:     []string{"This user changed while you had this page open", `<input type="hidden" name="email" value="replaced@example.com">`, `name="name" type="text" value="Terry Tester"`},
			wantRows: "replaced@example.com|Terry Tester|member|Theory Test|0|v1",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, _ := newWebhookApplication(t)
			changes := 1
			app.queries = userChangedAfterReading{Querier: app.queries, db: db, statement: testCase.meanwhile, changes: &changes}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			hash := readUser(t, db, testerEmail).hash

			response := send(t, routes, http.MethodPost, path+testCase.page, testCase.form(t, db), admin)
			body := response.Body.String()

			if response.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409", response.Code)
			}
			for _, want := range testCase.want {
				if !strings.Contains(body, want) {
					t.Errorf("the page does not show %s", want)
				}
			}
			if got := userRows(t, db); got != seededUsers+", "+testCase.wantRows {
				t.Errorf("stored %q, want the other person's change and nothing else", got)
			}
			if count(t, db, "SELECT COUNT(*) FROM users WHERE password_hash = ?", hash) != 1 || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("a password was replaced, or something that was not done was recorded")
			}
		})
	}
}

func TestUserChangesFromAnotherSiteAreRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addTester(t, db)
	const withTester = seededUsers + ", tester@example.com|Terry Tester|member|Theory Test|0|v1"
	before := readUser(t, db, testerEmail)

	for target, form := range map[string]url.Values{
		usersPath + "/new":       userRequest(t, db),
		path + "/edit":           userChange(t, db, testerEmail, 1),
		path + "/reset-password": passwordReset(testerEmail, temporaryPassword),
		path + "/delete":         userNamed(testerEmail),
	} {
		if response := postFromAnotherSite(t, routes, target, form, admin); response.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", target, response.Code)
		}
	}
	if userRows(t, db) != withTester || readUser(t, db, testerEmail) != before || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
		t.Error("a request from another site changed a user")
	}
}

func TestAnOversizedUserFormIsRefused(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := addTester(t, db)
	const withTester = seededUsers + ", tester@example.com|Terry Tester|member|Theory Test|0|v1"
	before := readUser(t, db, testerEmail)

	for target, form := range map[string]url.Values{
		usersPath + "/new":       userRequest(t, db),
		path + "/edit":           userChange(t, db, testerEmail, 1),
		path + "/reset-password": passwordReset(testerEmail, temporaryPassword),
		path + "/delete":         userNamed(testerEmail),
	} {
		form.Set("padding", strings.Repeat("a", maxFormBytes))

		if response := send(t, routes, http.MethodPost, target, form, admin); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, response.Code)
		}
	}
	// A password long enough to be slow to hash does not fit in a form at all.
	huge := passwordReset(testerEmail, strings.Repeat("p", maxFormBytes))
	if response := send(t, routes, http.MethodPost, path+"/reset-password", huge, admin); response.Code != http.StatusBadRequest {
		t.Errorf("a password of %d characters: status = %d, want 400", maxFormBytes, response.Code)
	}
	if userRows(t, db) != withTester || readUser(t, db, testerEmail) != before {
		t.Error("an oversized form changed a user")
	}
}

// A name the form would refuse can still be in the database, put there another way.
func TestUserPagesEscapeWhatTheyShow(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	const name = `<script>alert("x")</script>`
	execute(t, db, `
		INSERT INTO users (email, display_name, password_hash, role, team_id, session_key)
		SELECT '<i>x</i>@example.com', '<script>alert("x")</script>', 'hash', 'member', id, 'key' FROM teams WHERE name = 'MOT'`)
	path := userPath(t, db, "<i>x</i>@example.com")

	sentBack := userRequest(t, db)
	sentBack.Set("name", name)
	pages := map[string]string{
		"the list":         send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String(),
		"the change page":  send(t, routes, http.MethodGet, path+"/edit", nil, admin).Body.String(),
		"the reset page":   send(t, routes, http.MethodGet, path+"/reset-password", nil, admin).Body.String(),
		"the delete page":  send(t, routes, http.MethodGet, path+"/delete", nil, admin).Body.String(),
		"a form sent back": send(t, routes, http.MethodPost, usersPath+"/new", sentBack, admin).Body.String(),
	}
	if deleted := send(t, routes, http.MethodPost, path+"/delete", userNamed("<i>x</i>@example.com"), admin); deleted.Code != http.StatusSeeOther {
		t.Fatalf("delete the user: status = %d, want 303", deleted.Code)
	}
	pages["the message afterwards"] = send(t, routes, http.MethodGet, usersPath, nil, admin).Body.String()
	pages["the audit log"] = send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	for what, body := range pages {
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<i>x</i>") {
			t.Errorf("%s shows the name or the email address without escaping it", what)
		}
		if !strings.Contains(body, "&lt;script&gt;alert") && !strings.Contains(body, "&lt;i&gt;x&lt;/i&gt;") {
			t.Errorf("%s shows neither the name nor the email address", what)
		}
	}
}

func TestTheAdminAndHomePagesSayUsersCanBeManaged(t *testing.T) {
	app, _, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	administration := send(t, routes, http.MethodGet, "/admin", nil, admin).Body.String()
	home := send(t, routes, http.MethodGet, "/", nil, admin).Body.String()

	if !strings.Contains(administration, `<a class="govuk-link" href="/admin/users">Users</a>`) || !strings.Contains(administration, "who changed a user, a team, an environment or an event type") {
		t.Error("the administration page has no link to users, or does not say changes to them are in the audit log")
	}
	for what, body := range map[string]string{"the administration page": administration, "the home page": home} {
		if strings.Contains(body, "still being built") || strings.Contains(body, "not available yet") {
			t.Errorf("%s still says something has not been built", what)
		}
	}
}

func TestAuditLogDescribesChangesToUsers(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)

	added := send(t, routes, http.MethodPost, usersPath+"/new", userRequest(t, db), admin)
	path := userPath(t, db, "new.starter@example.com")
	moved := send(t, routes, http.MethodPost, path+"/edit", userChange(t, db, "new.starter@example.com", 1), admin)
	promoted := send(t, routes, http.MethodPost, path+"/edit", url.Values{"email": {"new.starter@example.com"}, "version": {"2"}, "name": {"Renamed Person"}, "role": {"admin"}}, admin)
	sameAgain := send(t, routes, http.MethodPost, path+"/edit", url.Values{"email": {"new.starter@example.com"}, "version": {"3"}, "name": {"Renamed Person"}, "role": {"admin"}}, admin)
	reset := send(t, routes, http.MethodPost, path+"/reset-password", passwordReset("new.starter@example.com", temporaryPassword), admin)
	deleted := send(t, routes, http.MethodPost, path+"/delete", userNamed("new.starter@example.com"), admin)
	for step, response := range map[string]int{"add": added.Code, "move": moved.Code, "promote": promoted.Code, "save again": sameAgain.Code, "reset": reset.Code, "delete": deleted.Code} {
		if response != http.StatusSeeOther {
			t.Fatalf("%s: status = %d, want 303", step, response)
		}
	}

	body := send(t, routes, http.MethodGet, auditPath, nil, admin).Body.String()

	if !appearInOrder(body,
		"Deleted a user: new.starter@example.com, administrator</td>",
		"Reset a password: new.starter@example.com</td>",
		"Changed a user: new.starter@example.com, administrator</td>",
		"Changed a user: new.starter@example.com, administrator, was member of Theory Test</td>",
		"Changed a user: new.starter@example.com, member of Theory Test, was member of MOT, renamed from Nia Starter</td>",
		"Added a user: new.starter@example.com, member of MOT</td>",
	) {
		t.Error("the audit log does not describe the six entries, newest first, each with what the user was then")
	}
	if strings.Count(body, `<td class="govuk-table__cell">`+seed.AdminEmail+`</td>`) != 6 {
		t.Error("the audit log does not say the administrator made each of the six entries")
	}

	filtered := send(t, routes, http.MethodGet, auditPath+"?action=user.updated", nil, admin).Body.String()
	if strings.Count(filtered, auditRow) != 3 || !strings.Contains(filtered, `<option value="user.updated" selected>Changed a user</option>`) {
		t.Error("the audit log cannot be filtered to changes to users")
	}
	for _, option := range []string{
		`<option value="user.created">Added a user</option>`,
		`<option value="user.deleted">Deleted a user</option>`,
		`<option value="user.password_reset">Reset a password</option>`,
	} {
		if !strings.Contains(filtered, option) {
			t.Errorf("the filter does not offer %s", option)
		}
	}
}

func TestAuditSubjectForAUser(t *testing.T) {
	testCases := map[string]struct {
		detail string
		want   string
	}{
		"a member":                      {detail: `{"user":"a@example.com","name":"A","role":"member","team":"MOT"}`, want: "a@example.com, member of MOT"},
		"an administrator":              {detail: `{"user":"a@example.com","name":"A","role":"admin"}`, want: "a@example.com, administrator"},
		"only an email address":         {detail: `{"user":"a@example.com"}`, want: "a@example.com"},
		"a role the page does not know": {detail: `{"user":"a@example.com","role":"owner"}`, want: "a@example.com"},
		"a change of name only":         {detail: `{"user":"a@example.com","name":"B","role":"admin","was":{"name":"A","role":"admin"}}`, want: "a@example.com, administrator, renamed from A"},
		"a change of team only":         {detail: `{"user":"a@example.com","name":"A","role":"member","team":"MOT","was":{"name":"A","role":"member","team":"Theory Test"}}`, want: "a@example.com, member of MOT, was member of Theory Test"},
		"no email address":              {detail: `{"name":"A","role":"admin"}`, want: ""},
		"not an object":                 {detail: `[]`, want: ""},
	}

	for name, testCase := range testCases {
		if got := auditSubject(entityUser, testCase.detail); got != testCase.want {
			t.Errorf("%s: subject = %q, want %q", name, got, testCase.want)
		}
	}
}

// fixedHasher answers every request for a hash, and every check of a password, with the
// same error.
type fixedHasher struct {
	err error
}

func (hasher fixedHasher) Hash(context.Context, string) (string, error) {
	return "", hasher.err
}

func (hasher fixedHasher) Verify(context.Context, string, string) (bool, error) {
	return false, hasher.err
}

// Making a hash waits for the same slots as checking a password at sign-in. When none
// comes free in time, nothing is stored and the administrator is asked to try again.
func TestSettingAPasswordWhenTheServerCannotHashIt(t *testing.T) {
	testCases := map[string]struct {
		err        error
		wantStatus int
		wantLogged int
	}{
		"it is busy":                {err: auth.ErrBusy, wantStatus: http.StatusServiceUnavailable},
		"the request was abandoned": {err: context.Canceled, wantStatus: http.StatusOK},
		"it fails some other way":   {err: errors.New("refused by the test"), wantStatus: http.StatusInternalServerError, wantLogged: 1},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			app, db, logs := newWebhookApplication(t)
			app.hasher = fixedHasher{err: testCase.err}
			routes := app.Routes()
			admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
			path := addTester(t, db)
			before, stored := userRows(t, db), readUser(t, db, testerEmail)

			for target, form := range map[string]url.Values{
				usersPath + "/new":       userRequest(t, db),
				path + "/reset-password": passwordReset(testerEmail, temporaryPassword),
			} {
				response := send(t, routes, http.MethodPost, target, form, admin)

				if response.Code != testCase.wantStatus {
					t.Errorf("%s: status = %d, want %d", target, response.Code, testCase.wantStatus)
				}
				if busy := testCase.wantStatus == http.StatusServiceUnavailable; busy && (response.Header().Get("Retry-After") != "5" || !strings.Contains(response.Body.String(), "Sorry, the service is busy")) {
					t.Errorf("%s: the answer does not say the service is busy and when to try again", target)
				}
				if strings.Contains(response.Body.String(), "refused by the test") || strings.Contains(response.Body.String(), temporaryPassword) {
					t.Errorf("%s: the answer shows the error or the password", target)
				}
			}
			if userRows(t, db) != before || readUser(t, db, testerEmail) != stored || count(t, db, "SELECT COUNT(*) FROM audit_log") != 0 {
				t.Error("something was stored")
			}
			if got := len(logLines(t, logs, "request failed")); got != 2*testCase.wantLogged {
				t.Errorf("failures logged = %d, want %d", got, 2*testCase.wantLogged)
			}
		})
	}
}

func TestEmailProblem(t *testing.T) {
	for _, email := range []string{"a@b.co", "first.last@example.com", "user_name+tag%x-1@sub-domain.example.org", "a1@b2.c3.example"} {
		if problem := emailProblem(email); problem != "" {
			t.Errorf("emailProblem(%q) = %q, want it accepted", email, problem)
		}
	}
	// The form makes an address lower case before it is checked, so one that still has
	// a capital in it did not come through the form.
	for _, email := range []string{"Someone@example.com", "someone@Example.com"} {
		if problem := emailProblem(email); problem == "" {
			t.Errorf("emailProblem(%q) accepted an address with a capital in it", email)
		}
	}
}

func TestDisplayNameProblem(t *testing.T) {
	// The last two are a curly apostrophe, and a letter followed by an accent that is a
	// character of its own.
	for _, name := range []string{"X", "Demo Admin", "Zoe O'Neil-Smith Jr.", "Agent 47", "D\U00002019Arcy", "Rene\U00000301"} {
		if problem := displayNameProblem(name); problem != "" {
			t.Errorf("displayNameProblem(%q) = %q, want it accepted", name, problem)
		}
	}
	// The last is a space that does not break, which the form turns into a plain one
	// before the name is checked.
	for _, name := range []string{"a_b", "a/b", "a@b", "a\tb", "a\nb", "<a>", "a&b", "a;b", `a"b`, "a\U000000a0b"} {
		if problem := displayNameProblem(name); problem == "" {
			t.Errorf("displayNameProblem(%q) accepted it", name)
		}
	}
}
