package seed

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/database"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/secretbox"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

var testPasswords = Passwords{Admin: "admin-password-for-tests", Member: "member-password-for-tests"}

func openMigratedDatabase(t *testing.T) *sql.DB {
	t.Helper()
	db, err := database.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newTestSecrets returns a box whose key is the given byte repeated.
func newTestSecrets(t *testing.T, keyByte byte) *secretbox.Box {
	t.Helper()
	box, err := secretbox.New(bytes.Repeat([]byte{keyByte}, secretbox.KeySize))
	if err != nil {
		t.Fatalf("create secret box: %v", err)
	}
	return box
}

func countRows(t *testing.T, db *sql.DB, query string, arguments ...any) int {
	t.Helper()
	var count int
	if err := db.QueryRowContext(t.Context(), query, arguments...).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return count
}

func TestDemoDataAddsEverythingTheSiteNeeds(t *testing.T) {
	db := openMigratedDatabase(t)

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed: %v", err)
	}

	wantRows := map[string]int{
		"SELECT count(*) FROM teams":                                2,
		"SELECT count(*) FROM environments":                         4,
		"SELECT count(*) FROM environments WHERE is_production = 1": 1,
		"SELECT count(*) FROM event_types":                          4,
		"SELECT count(*) FROM users":                                2,
		"SELECT count(*) FROM webhooks":                             5,
		"SELECT count(*) FROM webhooks WHERE active = 0":            1,
		"SELECT count(*) FROM webhook_events":                       13,
	}
	for query, want := range wantRows {
		if got := countRows(t, db, query); got != want {
			t.Errorf("%s = %d, want %d", query, got, want)
		}
	}
}

func TestDemoDataAccounts(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	queries := store.New(db)

	admin, err := queries.GetUserByEmail(t.Context(), AdminEmail)
	if err != nil {
		t.Fatalf("find admin: %v", err)
	}
	if admin.Role != "admin" || admin.TeamID.Valid {
		t.Errorf("admin has role %q and team %v, want role admin and no team", admin.Role, admin.TeamID)
	}

	member, err := queries.GetUserByEmail(t.Context(), "MEMBER@example.com")
	if err != nil {
		t.Fatalf("find member by an email in another case: %v", err)
	}
	team, err := queries.GetTeamByName(t.Context(), memberTeam)
	if err != nil {
		t.Fatalf("find team: %v", err)
	}
	if member.Role != "member" || member.TeamID.Int64 != team.ID {
		t.Errorf("member has role %q and team %v, want role member in team %d", member.Role, member.TeamID, team.ID)
	}

	testCases := []struct {
		name     string
		hash     string
		password string
		want     bool
	}{
		{name: "admin with the admin password", hash: admin.PasswordHash, password: testPasswords.Admin, want: true},
		{name: "member with the member password", hash: member.PasswordHash, password: testPasswords.Member, want: true},
		{name: "admin with the member password", hash: admin.PasswordHash, password: testPasswords.Member, want: false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := auth.VerifyPassword(testCase.password, testCase.hash)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if got != testCase.want {
				t.Errorf("password matches = %t, want %t", got, testCase.want)
			}
		})
	}
}

func TestDemoDataLeavesExistingRowsAlone(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET display_name = 'Renamed' WHERE email = ?", AdminEmail); err != nil {
		t.Fatalf("rename admin: %v", err)
	}
	queries := store.New(db)
	before, err := queries.GetUserByEmail(t.Context(), AdminEmail)
	if err != nil {
		t.Fatalf("find admin: %v", err)
	}

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	if got := countRows(t, db, "SELECT count(*) FROM users"); got != 2 {
		t.Errorf("users has %d rows after seeding twice, want 2", got)
	}
	admin, err := queries.GetUserByEmail(t.Context(), AdminEmail)
	if err != nil {
		t.Fatalf("find admin: %v", err)
	}
	if admin.DisplayName != "Renamed" {
		t.Errorf("display name = %q, want the second seed to leave it as Renamed", admin.DisplayName)
	}
	// An account that is on the configured password is not written to at all: a new
	// hash of the same password would be harmless, but a new key would sign it out.
	if admin != before {
		t.Error("the second seed changed an account that was already on the configured password")
	}
}

// The demo accounts are shared, and anyone signed in to one can change its password. The
// seed puts the configured one back at every start, so a restart is what lets everyone
// else in again. An account's name, role, team and lock are left as they were found.
func TestDemoDataPutsADemoAccountBackOnTheConfiguredPassword(t *testing.T) {
	testCases := map[string]struct {
		// meanwhile is what was done to the member's account after the first seed.
		meanwhile string
		// configured is what the second seed is given, when it is not what the first was.
		configured *Passwords
	}{
		"its user chose another password": {
			meanwhile: `UPDATE users SET password_hash = '` + auth.HashPassword("a password somebody chose") + `', session_key = 'the-key-of-whoever-changed-it' WHERE email = 'member@example.com'`,
		},
		"an administrator gave it a temporary password": {
			meanwhile: `UPDATE users SET password_hash = '` + auth.HashPassword("a temporary password") + `', session_key = 'the-key-of-whoever-changed-it', must_change_password = 1 WHERE email = 'member@example.com'`,
		},
		// Whoever signed in next would be made to choose a password of their own.
		"an administrator reset it to the configured password": {
			meanwhile: `UPDATE users SET session_key = 'the-key-of-whoever-changed-it', must_change_password = 1 WHERE email = 'member@example.com'`,
		},
		"its password is not a hash at all": {
			meanwhile: `UPDATE users SET password_hash = 'not a hash', session_key = 'the-key-of-whoever-changed-it' WHERE email = 'member@example.com'`,
		},
		"the configured password was changed": {
			meanwhile:  `UPDATE users SET session_key = 'the-key-of-whoever-changed-it' WHERE email = 'member@example.com'`,
			configured: &Passwords{Admin: testPasswords.Admin, Member: "a-different-member-password"},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("first seed: %v", err)
			}
			const others = `
				UPDATE users SET display_name = 'Somebody Else', failed_logins = 2, locked_until = '2999-01-01T00:00:00Z', version = 5 WHERE email = 'member@example.com';
				INSERT INTO users (email, display_name, password_hash, role, session_key, must_change_password)
				VALUES ('second.admin@example.com', 'Second Admin', 'their-own-hash', 'admin', 'their-own-key', 1)`
			if _, err := db.ExecContext(t.Context(), testCase.meanwhile+";"+others); err != nil {
				t.Fatalf("change the accounts: %v", err)
			}
			queries := store.New(db)
			adminBefore, err := queries.GetUserByEmail(t.Context(), AdminEmail)
			if err != nil {
				t.Fatalf("find admin: %v", err)
			}
			configured := testPasswords
			if testCase.configured != nil {
				configured = *testCase.configured
			}

			if err := DemoData(t.Context(), db, configured, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("second seed: %v", err)
			}

			member, err := queries.GetUserByEmail(t.Context(), MemberEmail)
			if err != nil {
				t.Fatalf("find member: %v", err)
			}
			if matches, err := auth.VerifyPassword(configured.Member, member.PasswordHash); err != nil || !matches {
				t.Errorf("the member's password is not the configured one (error %v)", err)
			}
			if member.MustChangePassword != 0 {
				t.Error("the member still has to change the password, so the next person to sign in would replace it")
			}
			if member.SessionKey == "the-key-of-whoever-changed-it" || len(member.SessionKey) != 26 {
				t.Error("the member was not given a new key, so whoever changed the password is still signed in")
			}
			if member.DisplayName != "Somebody Else" || member.FailedLogins != 2 || member.LockedUntil.String != "2999-01-01T00:00:00Z" || member.Version != 5 || member.Role != "member" {
				t.Errorf("the member is now %+v, want the name, lock and version left as they were", member)
			}

			// Nobody else is touched: not the demo account that needed nothing, and not
			// a user the seed did not make, whatever state they are in.
			if admin, err := queries.GetUserByEmail(t.Context(), AdminEmail); err != nil || admin != adminBefore {
				t.Errorf("the administrator's account was changed (error %v)", err)
			}
			if got := countRows(t, db, "SELECT count(*) FROM users WHERE email = 'second.admin@example.com' AND password_hash = 'their-own-hash' AND session_key = 'their-own-key' AND must_change_password = 1"); got != 1 {
				t.Error("a user the seed did not make was changed")
			}
		})
	}
}

// Every account the seed makes is one it puts back, and one it leaves alone when there
// is nothing to put back. This reads the accounts from a fresh seed, so an account added
// to the seed later is held to both without being listed here.
func TestDemoDataPutsBackEveryAccountItMakes(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	seeded := countRows(t, db, "SELECT count(*) FROM users")
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET password_hash = 'not a hash', session_key = 'changed', must_change_password = 1"); err != nil {
		t.Fatalf("change every account: %v", err)
	}

	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if got := countRows(t, db, "SELECT count(*) FROM users WHERE password_hash LIKE '$argon2id$%' AND length(session_key) = 26 AND must_change_password = 0"); got != seeded {
		t.Errorf("%d of the %d accounts the seed makes were put back", got, seeded)
	}

	var keys string
	if err := db.QueryRowContext(t.Context(), "SELECT group_concat(password_hash || session_key, ' ') FROM (SELECT * FROM users ORDER BY id)").Scan(&keys); err != nil {
		t.Fatalf("read the accounts: %v", err)
	}
	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("third seed: %v", err)
	}
	var after string
	if err := db.QueryRowContext(t.Context(), "SELECT group_concat(password_hash || session_key, ' ') FROM (SELECT * FROM users ORDER BY id)").Scan(&after); err != nil {
		t.Fatalf("read the accounts again: %v", err)
	}
	if after != keys {
		t.Error("a seed with nothing to put back changed a password or a key, which signs that account out at every start")
	}
}

// An administrator can rename a team the seed made. The seed runs again at every start,
// so it must not fail on what it then finds, or the app would not start.
func TestDemoDataAfterASeededTeamIsRenamed(t *testing.T) {
	testCases := map[string]struct {
		renamedTo    string
		wantTeams    int
		wantWebhooks int
	}{
		// The seed looks for its teams whatever their capitals, so it finds this one.
		"only its capitals changed": {renamedTo: "mot", wantTeams: 2, wantWebhooks: 5},
		// It does not find this one, so it makes its team again, with that team's webhooks.
		"to another name": {renamedTo: "Vehicle Testing", wantTeams: 3, wantWebhooks: 8},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("first seed: %v", err)
			}
			if _, err := db.ExecContext(t.Context(), "UPDATE teams SET name = ?, version = version + 1 WHERE name = ?", testCase.renamedTo, memberTeam); err != nil {
				t.Fatalf("rename the team: %v", err)
			}

			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("second seed: %v", err)
			}

			if got := countRows(t, db, "SELECT count(*) FROM teams"); got != testCase.wantTeams {
				t.Errorf("teams has %d rows, want %d", got, testCase.wantTeams)
			}
			if got := countRows(t, db, "SELECT count(*) FROM webhooks"); got != testCase.wantWebhooks {
				t.Errorf("webhooks has %d rows, want %d", got, testCase.wantWebhooks)
			}
			if got := countRows(t, db, "SELECT count(*) FROM teams WHERE name = ? AND version = 2", testCase.renamedTo); got != 1 {
				t.Error("the renamed team was not left as the administrator named it")
			}
			if got := countRows(t, db, "SELECT count(*) FROM users JOIN teams ON teams.id = users.team_id WHERE users.email = ? AND teams.name = ?", MemberEmail, testCase.renamedTo); got != 1 {
				t.Error("the member is no longer in the team that was renamed")
			}
			if got := countRows(t, db, "SELECT count(*) FROM webhooks JOIN teams ON teams.id = webhooks.team_id WHERE teams.name = ?", testCase.renamedTo); got != 3 {
				t.Errorf("the renamed team has %d webhooks, want the 3 it had", got)
			}
		})
	}
}

// Each user is given a key of their own when they are added, and keeps it afterwards: a
// new key would sign them out, and the seed runs at every start.
func TestDemoDataGivesEachUserAKeyOnce(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	keys := func() string {
		t.Helper()
		var joined string
		if err := db.QueryRowContext(t.Context(), "SELECT group_concat(session_key, ' ') FROM (SELECT session_key FROM users ORDER BY id)").Scan(&joined); err != nil {
			t.Fatalf("read the keys: %v", err)
		}
		return joined
	}
	first := keys()

	if got := countRows(t, db, "SELECT count(DISTINCT session_key) FROM users WHERE length(session_key) = 26"); got != 2 {
		t.Errorf("%d users have a key of their own of 26 characters, want 2", got)
	}
	if got := countRows(t, db, "SELECT count(*) FROM users WHERE must_change_password = 0 AND version = 1"); got != 2 {
		t.Errorf("%d users start at version 1 with no need to change their password, want 2", got)
	}

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if keys() != first {
		t.Error("the second seed gave a user who was already there a new key, which signs them out")
	}
}

// An administrator can change, move, demote and delete the users the seed made. The seed
// runs again at every start, so it must not fail on what it then finds, or the app would
// not start. It adds back a seeded user who is missing. One who is there is left as the
// administrator left them, apart from their password, which is put back.
func TestDemoDataAfterAnAdministratorChangesTheSeededUsers(t *testing.T) {
	const (
		anotherAdmin = `INSERT INTO users (email, display_name, password_hash, role, session_key) VALUES ('second.admin@example.com', 'Second Admin', 'hash', 'admin', 'second-key');`
		inTeam       = ` FROM users JOIN teams ON teams.id = users.team_id WHERE users.email = 'member@example.com' AND teams.name = `
	)
	testCases := map[string]struct {
		// meanwhile is what an administrator did through the pages after the first seed.
		meanwhile string
		want      map[string]int
	}{
		"the member is deleted": {
			meanwhile: `DELETE FROM users WHERE email = 'member@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users": 2,
				"SELECT count(*)" + inTeam + "'MOT' AND users.role = 'member' AND users.display_name = 'Demo Member' AND users.must_change_password = 0 AND length(users.session_key) = 26": 1,
			},
		},
		"the member is moved to another team": {
			meanwhile: `UPDATE users SET team_id = (SELECT id FROM teams WHERE name = 'Theory Test'), version = version + 1 WHERE email = 'member@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users":                                       2,
				"SELECT count(*)" + inTeam + "'Theory Test' AND users.version = 2": 1,
			},
		},
		"the member is made an administrator": {
			meanwhile: `UPDATE users SET role = 'admin', team_id = NULL, version = version + 1 WHERE email = 'member@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users": 2,
				"SELECT count(*) FROM users WHERE email = 'member@example.com' AND role = 'admin' AND team_id IS NULL": 1,
			},
		},
		"the member is renamed, locked and given a temporary password": {
			meanwhile: `UPDATE users SET display_name = 'Somebody Else', password_hash = 'another-hash', must_change_password = 1, session_key = 'another-key',
			            failed_logins = 2, locked_until = '2999-01-01T00:00:00Z', version = version + 1 WHERE email = 'member@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users": 2,
				`SELECT count(*) FROM users WHERE email = 'member@example.com' AND display_name = 'Somebody Else' AND version = 2
				 AND failed_logins = 2 AND locked_until = '2999-01-01T00:00:00Z'`: 1,
				`SELECT count(*) FROM users WHERE email = 'member@example.com' AND password_hash LIKE '$argon2id$%'
				 AND must_change_password = 0 AND length(session_key) = 26`: 1,
			},
		},
		"the administrator is made a member, after another was added": {
			meanwhile: anotherAdmin + `UPDATE users SET role = 'member', team_id = (SELECT id FROM teams WHERE name = 'Theory Test'), version = version + 1 WHERE email = 'admin@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users":                                                                         3,
				"SELECT count(*) FROM users WHERE role = 'admin'":                                                    1,
				"SELECT count(*) FROM users WHERE email = 'admin@example.com' AND role = 'member'":                   1,
				"SELECT count(*) FROM users WHERE email = 'second.admin@example.com' AND session_key = 'second-key'": 1,
			},
		},
		"the administrator is deleted, after another was added": {
			meanwhile: anotherAdmin + `DELETE FROM users WHERE email = 'admin@example.com'`,
			want: map[string]int{
				"SELECT count(*) FROM users":                      3,
				"SELECT count(*) FROM users WHERE role = 'admin'": 2,
				"SELECT count(*) FROM users WHERE email = 'admin@example.com' AND role = 'admin' AND team_id IS NULL AND must_change_password = 0 AND length(session_key) = 26": 1,
			},
		},
		"both are deleted, after another administrator was added": {
			meanwhile: anotherAdmin + `DELETE FROM users WHERE email IN ('admin@example.com', 'member@example.com')`,
			want: map[string]int{
				"SELECT count(*) FROM users":         3,
				"SELECT count(*)" + inTeam + "'MOT'": 1,
			},
		},
		"the member is moved, and then their old team and its webhooks are deleted": {
			meanwhile: `UPDATE users SET team_id = (SELECT id FROM teams WHERE name = 'Theory Test') WHERE email = 'member@example.com';
			            DELETE FROM webhooks WHERE team_id = (SELECT id FROM teams WHERE name = 'MOT');
			            DELETE FROM teams WHERE name = 'MOT'`,
			want: map[string]int{
				"SELECT count(*) FROM users":                 2,
				"SELECT count(*)" + inTeam + "'Theory Test'": 1,
				"SELECT count(*) FROM teams":                 2,
				"SELECT count(*) FROM webhooks":              5,
			},
		},
		"the member is deleted, and then their team and its webhooks": {
			meanwhile: `DELETE FROM users WHERE email = 'member@example.com';
			            DELETE FROM webhooks WHERE team_id = (SELECT id FROM teams WHERE name = 'MOT');
			            DELETE FROM teams WHERE name = 'MOT'`,
			want: map[string]int{
				"SELECT count(*) FROM users":         2,
				"SELECT count(*)" + inTeam + "'MOT'": 1,
				"SELECT count(*) FROM teams":         2,
				"SELECT count(*) FROM webhooks":      5,
			},
		},
		"the member is deleted, and their team renamed": {
			meanwhile: `DELETE FROM users WHERE email = 'member@example.com';
			            UPDATE teams SET name = 'Vehicle Testing', version = version + 1 WHERE name = 'MOT'`,
			want: map[string]int{
				"SELECT count(*) FROM users": 2,
				// The seed makes its team again under the old name, and the member in it.
				"SELECT count(*)" + inTeam + "'MOT'": 1,
				"SELECT count(*) FROM teams":         3,
			},
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("first seed: %v", err)
			}
			if _, err := db.ExecContext(t.Context(), testCase.meanwhile); err != nil {
				t.Fatalf("change the users: %v", err)
			}

			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("second seed: %v", err)
			}

			for query, want := range testCase.want {
				if got := countRows(t, db, query); got != want {
					t.Errorf("%s = %d, want %d", query, got, want)
				}
			}
			if got := countRows(t, db, "SELECT count(*) FROM pragma_foreign_key_check"); got != 0 {
				t.Errorf("%d rows point at something that is not there", got)
			}
		})
	}
}

// A seeded user who was deleted comes back as the seed first made them: with the
// configured password, and nothing left of the account that was deleted.
func TestDemoDataAddsBackASeededUserWithTheConfiguredPassword(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	queries := store.New(db)
	before, err := queries.GetUserByEmail(t.Context(), MemberEmail)
	if err != nil {
		t.Fatalf("find the member: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), "DELETE FROM users WHERE email = ?", MemberEmail); err != nil {
		t.Fatalf("delete the member: %v", err)
	}

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	after, err := queries.GetUserByEmail(t.Context(), MemberEmail)
	if err != nil {
		t.Fatalf("find the member again: %v", err)
	}
	if matches, err := auth.VerifyPassword(testPasswords.Member, after.PasswordHash); err != nil || !matches {
		t.Errorf("the member's password is not the configured one (error %v)", err)
	}
	// The database gives the deleted user's ID to the new one, so a session left over
	// from the old one names the new one. The key is what tells them apart.
	if after.ID != before.ID {
		t.Fatalf("the new member has ID %d, want the deleted member's %d: this test is about an ID that is used again", after.ID, before.ID)
	}
	if after.SessionKey == before.SessionKey || after.SessionKey == "" {
		t.Error("the new member has the deleted member's key, or none, so a session of the deleted member would be theirs")
	}
}

func TestDemoDataAddsNothingWhenItFails(t *testing.T) {
	db := openMigratedDatabase(t)
	if _, err := db.ExecContext(t.Context(), "DROP TABLE webhook_events; DROP TABLE webhooks; DROP TABLE audit_log; DROP TABLE users"); err != nil {
		t.Fatalf("remove the users table: %v", err)
	}

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err == nil {
		t.Fatal("expected an error when the users table is missing, got nil")
	}

	if got := countRows(t, db, "SELECT count(*) FROM teams"); got != 0 {
		t.Errorf("teams has %d rows after a failed seed, want 0 because the transaction is rolled back", got)
	}
}

// A demo account that cannot be put back is a failed seed like any other: it says so,
// and nothing else it did is kept.
func TestDemoDataFailsWhenADemoAccountCannotBePutBack(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	const meanwhile = `
		UPDATE users SET password_hash = 'not a hash' WHERE email = 'member@example.com';
		DELETE FROM users WHERE email = 'admin@example.com';
		CREATE TRIGGER refuse BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`
	if _, err := db.ExecContext(t.Context(), meanwhile); err != nil {
		t.Fatalf("change the accounts: %v", err)
	}

	err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1))

	if err == nil || !strings.Contains(err.Error(), "restore user member@example.com") {
		t.Fatalf("error = %v, want one that says the member could not be put back", err)
	}
	if strings.Contains(err.Error(), testPasswords.Member) {
		t.Error("the error holds the configured password")
	}
	if got := countRows(t, db, "SELECT count(*) FROM users WHERE email = 'admin@example.com'"); got != 0 {
		t.Error("the administrator the failed seed added was kept, although the transaction is rolled back")
	}
}

type storedWebhook struct {
	id         int64
	url        string
	active     int64
	ciphertext []byte
	lastFour   string
}

func findWebhook(t *testing.T, db *sql.DB, team, environment string) storedWebhook {
	t.Helper()
	const query = `
		SELECT webhooks.id, webhooks.url, webhooks.active, webhooks.secret_ciphertext, webhooks.secret_last4
		FROM webhooks
		JOIN teams ON teams.id = webhooks.team_id
		JOIN environments ON environments.id = webhooks.environment_id
		WHERE teams.name = ? AND environments.name = ?`
	var found storedWebhook
	row := db.QueryRowContext(t.Context(), query, team, environment)
	if err := row.Scan(&found.id, &found.url, &found.active, &found.ciphertext, &found.lastFour); err != nil {
		t.Fatalf("find the %s webhook for %s: %v", team, environment, err)
	}
	return found
}

func TestDemoDataWebhooks(t *testing.T) {
	db := openMigratedDatabase(t)
	secrets := newTestSecrets(t, 1)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, secrets); err != nil {
		t.Fatalf("seed: %v", err)
	}

	seenSecrets := map[string]bool{}
	for _, demo := range demoWebhooks {
		t.Run(demo.team+" "+demo.environment, func(t *testing.T) {
			found := findWebhook(t, db, demo.team, demo.environment)

			if found.url != demo.url || found.active != demo.active {
				t.Errorf("got url %q and active %d, want %q and %d", found.url, found.active, demo.url, demo.active)
			}
			if !strings.HasPrefix(found.url, "https://") || !strings.Contains(found.url, ".example.com/") {
				t.Errorf("url %q is not an https address under example.com", found.url)
			}

			secret, err := secrets.Open(found.ciphertext)
			if err != nil {
				t.Fatalf("the stored secret does not open with the key it was seeded with: %v", err)
			}
			if len(secret) != 43 || len(found.lastFour) != 4 || !strings.HasSuffix(string(secret), found.lastFour) {
				t.Errorf("secret is %d characters and last four is %q, want 43 characters ending with the last four", len(secret), found.lastFour)
			}
			if seenSecrets[string(secret)] {
				t.Error("two webhooks share a secret")
			}
			seenSecrets[string(secret)] = true

			const subscribedTo = `
				SELECT count(*) FROM webhook_events
				JOIN event_types ON event_types.id = webhook_events.event_type_id
				WHERE webhook_events.webhook_id = ? AND event_types.code = ?`
			for _, code := range demo.events {
				if got := countRows(t, db, subscribedTo, found.id, code); got != 1 {
					t.Errorf("subscribed to %s %d times, want 1", code, got)
				}
			}
			if got := countRows(t, db, "SELECT count(*) FROM webhook_events WHERE webhook_id = ?", found.id); got != len(demo.events) {
				t.Errorf("subscribed to %d events, want %d", got, len(demo.events))
			}
		})
	}

	// The member's team keeps one non-production environment free, so there is somewhere to create a webhook.
	const forEnvironment = `
		SELECT count(*) FROM webhooks
		JOIN teams ON teams.id = webhooks.team_id
		JOIN environments ON environments.id = webhooks.environment_id
		WHERE teams.name = ? AND environments.name = ?`
	if got := countRows(t, db, forEnvironment, memberTeam, "int"); got != 0 {
		t.Errorf("the member's team has %d webhooks for int, want 0", got)
	}
}

func TestDemoDataLeavesExistingWebhooksAlone(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	before := findWebhook(t, db, memberTeam, "dev01")
	if _, err := db.ExecContext(t.Context(), "UPDATE webhooks SET url = 'https://changed.example.com/hook', active = 0 WHERE id = ?", before.id); err != nil {
		t.Fatalf("change webhook: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), "DELETE FROM webhook_events WHERE webhook_id = ?", before.id); err != nil {
		t.Fatalf("unsubscribe webhook: %v", err)
	}

	// A different key the second time: an existing secret must not be sealed again.
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 2)); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	after := findWebhook(t, db, memberTeam, "dev01")
	if !bytes.Equal(before.ciphertext, after.ciphertext) || before.lastFour != after.lastFour {
		t.Error("the second seed replaced an existing webhook's secret")
	}
	if after.url != "https://changed.example.com/hook" || after.active != 0 {
		t.Errorf("got url %q and active %d, want the second seed to leave the changes alone", after.url, after.active)
	}
	if got := countRows(t, db, "SELECT count(*) FROM webhook_events WHERE webhook_id = ?", after.id); got != 0 {
		t.Errorf("the second seed subscribed an existing webhook to %d events, want 0", got)
	}
	if got := countRows(t, db, "SELECT count(*) FROM webhooks"); got != 5 {
		t.Errorf("webhooks has %d rows after seeding twice, want 5", got)
	}
}

func TestSeedWebhookRefusesNamesThatDoNotExist(t *testing.T) {
	testCases := map[string]demoWebhook{
		"an unknown team":        {team: "No Such Team", environment: "int", url: "https://a.example.com/hook", active: 1, events: allEvents},
		"an unknown environment": {team: memberTeam, environment: "nowhere", url: "https://a.example.com/hook", active: 1, events: allEvents},
		"an unknown event type":  {team: memberTeam, environment: "int", url: "https://a.example.com/hook", active: 1, events: []string{"payment.exploded"}},
	}

	for name, demo := range testCases {
		t.Run(name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			secrets := newTestSecrets(t, 1)
			if err := DemoData(t.Context(), db, testPasswords, Receiver{}, secrets); err != nil {
				t.Fatalf("seed: %v", err)
			}

			if err := seedWebhook(t.Context(), store.New(db), secrets, demo); err == nil {
				t.Error("expected an error, got nil")
			}
		})
	}
}

// 43 characters, the length of a secret the app makes itself.
var testReceiver = Receiver{URL: "https://hooks.example.org/events", Secret: strings.Repeat("r", 39) + "LAST"}

func TestDemoDataPointsTheMembersDev01WebhookAtTheReceiver(t *testing.T) {
	db := openMigratedDatabase(t)
	secrets := newTestSecrets(t, 1)
	if err := DemoData(t.Context(), db, testPasswords, testReceiver, secrets); err != nil {
		t.Fatalf("seed: %v", err)
	}

	for _, demo := range demoWebhooks {
		found := findWebhook(t, db, demo.team, demo.environment)
		secret, err := secrets.Open(found.ciphertext)
		if err != nil {
			t.Fatalf("open the secret of the %s webhook for %s: %v", demo.team, demo.environment, err)
		}

		if demo.team == memberTeam && demo.environment == "dev01" {
			if found.url != testReceiver.URL {
				t.Errorf("the member's dev01 webhook points at %q, want the receiver", found.url)
			}
			if string(secret) != testReceiver.Secret || found.lastFour != "LAST" {
				t.Errorf("the member's dev01 webhook does not hold the receiver's secret (last four %q)", found.lastFour)
			}
			if got := countRows(t, db, "SELECT count(*) FROM webhook_events WHERE webhook_id = ?", found.id); got != len(demo.events) {
				t.Errorf("subscribed to %d events, want %d", got, len(demo.events))
			}
			continue
		}
		if found.url != demo.url {
			t.Errorf("the %s webhook for %s points at %q, want %q", demo.team, demo.environment, found.url, demo.url)
		}
		if string(secret) == testReceiver.Secret {
			t.Errorf("the %s webhook for %s holds the receiver's secret", demo.team, demo.environment)
		}
	}

	if got := countRows(t, db, "SELECT count(*) FROM webhooks"); got != len(demoWebhooks) {
		t.Errorf("webhooks has %d rows, want %d", got, len(demoWebhooks))
	}
	if demoWebhooks[0].url == testReceiver.URL || demoWebhooks[0].secret != "" {
		t.Error("seeding with a receiver changed the list that every later seed starts from")
	}
}

func TestDemoDataDoesNotRepointAWebhookThatIsAlreadyThere(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	before := findWebhook(t, db, memberTeam, "dev01")

	if err := DemoData(t.Context(), db, testPasswords, testReceiver, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	after := findWebhook(t, db, memberTeam, "dev01")
	if after.url != before.url || !bytes.Equal(after.ciphertext, before.ciphertext) {
		t.Errorf("the second seed changed an existing webhook: it now points at %q", after.url)
	}
}

func TestDemoDataRefusesAReceiverWithAShortSecret(t *testing.T) {
	for _, length := range []int{0, 4, 31} {
		db := openMigratedDatabase(t)
		receiver := Receiver{URL: testReceiver.URL, Secret: strings.Repeat("r", length)}

		if err := DemoData(t.Context(), db, testPasswords, receiver, newTestSecrets(t, 1)); err == nil {
			t.Errorf("a receiver secret of %d characters was accepted", length)
		}
		if got := countRows(t, db, "SELECT count(*) FROM teams"); got != 0 {
			t.Errorf("teams has %d rows after a refused seed, want 0", got)
		}
	}

	db := openMigratedDatabase(t)
	receiver := Receiver{URL: testReceiver.URL, Secret: strings.Repeat("r", 32)}
	if err := DemoData(t.Context(), db, testPasswords, receiver, newTestSecrets(t, 1)); err != nil {
		t.Errorf("a receiver secret of 32 characters was refused: %v", err)
	}
}
