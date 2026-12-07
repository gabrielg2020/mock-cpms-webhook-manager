package seed

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
)

var passwordsWithSecondMember = Passwords{
	Admin:   testPasswords.Admin,
	Member:  testPasswords.Member,
	Member2: "second-member-password-for-tests",
}

type storedMember struct {
	displayName  string
	role         string
	passwordHash string
	team         string
}

func findMember(t *testing.T, db *sql.DB, email string) storedMember {
	t.Helper()
	const query = `
		SELECT users.display_name, users.role, users.password_hash, teams.name
		FROM users
		JOIN teams ON teams.id = users.team_id
		WHERE users.email = ?`
	var found storedMember
	row := db.QueryRowContext(t.Context(), query, email)
	if err := row.Scan(&found.displayName, &found.role, &found.passwordHash, &found.team); err != nil {
		t.Fatalf("find the member %s and their team: %v", email, err)
	}
	return found
}

func passwordMatches(t *testing.T, password, hash string) bool {
	t.Helper()
	matches, err := auth.VerifyPassword(password, hash)
	if err != nil {
		t.Fatalf("verify password: %v", err)
	}
	return matches
}

func execute(t *testing.T, db *sql.DB, statement string, arguments ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement, arguments...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func renameTeam(t *testing.T, db *sql.DB, from, to string) {
	t.Helper()
	execute(t, db, "UPDATE teams SET name = ?, version = version + 1 WHERE name = ?", to, from)
}

// deleteTeam does what an administrator has to do to delete a team: its webhooks go first.
func deleteTeam(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	execute(t, db, "DELETE FROM webhooks WHERE team_id = (SELECT id FROM teams WHERE name = ?)", name)
	execute(t, db, "DELETE FROM teams WHERE name = ?", name)
}

const webhooksOfTeam = "SELECT count(*) FROM webhooks JOIN teams ON teams.id = webhooks.team_id WHERE teams.name = ?"

func TestDemoDataAddsTheSecondMemberToTheOtherTeam(t *testing.T) {
	db := openMigratedDatabase(t)

	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed: %v", err)
	}

	second := findMember(t, db, Member2Email)
	if second.role != "member" || second.team != otherTeam || second.displayName != "Demo Member 2" {
		t.Errorf("the second member is %q with role %q in team %q, want Demo Member 2, a member of %s", second.displayName, second.role, second.team, otherTeam)
	}
	if !passwordMatches(t, passwordsWithSecondMember.Member2, second.passwordHash) {
		t.Error("the second member cannot sign in with the second member's password")
	}
	if passwordMatches(t, passwordsWithSecondMember.Member, second.passwordHash) {
		t.Error("the second member can sign in with the first member's password")
	}

	// The two members are in different teams, each with webhooks of its own to see.
	first := findMember(t, db, MemberEmail)
	if first.team != memberTeam {
		t.Errorf("the first member is in team %q, want %s", first.team, memberTeam)
	}
	if !passwordMatches(t, passwordsWithSecondMember.Member, first.passwordHash) {
		t.Error("the first member cannot sign in with the first member's password")
	}
	if got := countRows(t, db, webhooksOfTeam, second.team); got != 2 {
		t.Errorf("the second member's team has %d webhooks, want 2", got)
	}

	wantRows := map[string]int{
		"SELECT count(*) FROM users":    3,
		"SELECT count(*) FROM teams":    2,
		"SELECT count(*) FROM webhooks": 5,
	}
	for query, want := range wantRows {
		if got := countRows(t, db, query); got != want {
			t.Errorf("%s = %d, want %d", query, got, want)
		}
	}
}

func TestDemoDataAddsNoSecondMemberWithoutAPasswordForOne(t *testing.T) {
	db := openMigratedDatabase(t)

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if got := countRows(t, db, "SELECT count(*) FROM users WHERE email = ?", Member2Email); got != 0 {
		t.Errorf("found %d accounts for the second member, want none", got)
	}
	if got := countRows(t, db, "SELECT count(*) FROM users"); got != 2 {
		t.Errorf("users has %d rows, want the admin and the first member only", got)
	}
}

// The server starts passing the second member's password some time after it first ran, so
// the account has to be added to a database that already has the others.
func TestDemoDataAddsTheSecondMemberToADatabaseSeededWithoutOne(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	firstBefore := findMember(t, db, MemberEmail)

	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	second := findMember(t, db, Member2Email)
	if second.team != otherTeam || !passwordMatches(t, passwordsWithSecondMember.Member2, second.passwordHash) {
		t.Errorf("the second member is in team %q, want %s and able to sign in", second.team, otherTeam)
	}
	if firstAfter := findMember(t, db, MemberEmail); firstAfter != firstBefore {
		t.Error("adding the second member changed the first member")
	}
	if got := countRows(t, db, "SELECT count(*) FROM users"); got != 3 {
		t.Errorf("users has %d rows, want 3", got)
	}
}

// The second member is a demo account like the other two. A later start leaves everything
// about it alone apart from its password, which is put back to the configured one. With no
// password configured for it, the seed does not touch the account at all.
func TestDemoDataLeavesAnExistingSecondMemberAloneApartFromItsPassword(t *testing.T) {
	db := openMigratedDatabase(t)
	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	execute(t, db, "UPDATE users SET display_name = 'Renamed' WHERE email = ?", Member2Email)
	before := findMember(t, db, Member2Email)

	nothingToPutBack := map[string]Passwords{
		"with the same password for the second member": passwordsWithSecondMember,
		"with no password for the second member":       testPasswords,
	}
	for name, passwords := range nothingToPutBack {
		if err := DemoData(t.Context(), db, passwords, Receiver{}, newTestSecrets(t, 1)); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}

		if after := findMember(t, db, Member2Email); after != before {
			t.Errorf("seeding %s changed the second member from %+v to %+v", name, before, after)
		}
		if got := countRows(t, db, "SELECT count(*) FROM users"); got != 3 {
			t.Errorf("users has %d rows after seeding %s, want 3", got, name)
		}
	}

	// Somebody signed in to the account chooses another password.
	chosen := auth.HashPassword("a password somebody chose")
	execute(t, db, "UPDATE users SET password_hash = ? WHERE email = ?", chosen, Member2Email)

	if err := DemoData(t.Context(), db, testPasswords, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed with no password for the second member: %v", err)
	}
	if after := findMember(t, db, Member2Email); after.passwordHash != chosen {
		t.Error("a seed with no password for the second member replaced the password somebody chose")
	}

	if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
		t.Fatalf("seed with the configured password: %v", err)
	}
	after := findMember(t, db, Member2Email)
	if !passwordMatches(t, passwordsWithSecondMember.Member2, after.passwordHash) {
		t.Error("the second member was not put back on the configured password")
	}
	after.passwordHash = before.passwordHash
	if after != before {
		t.Errorf("putting the password back changed more than the password: %+v, want %+v", after, before)
	}
}

// An administrator can rename or delete the second member's team, and the seed runs again
// at every start. Whatever it then finds, it must not fail, or the app would not start. It
// treats the second member and their team as it treats the first member and theirs.
func TestDemoDataAfterTheSecondMembersTeamIsRenamedOrDeleted(t *testing.T) {
	testCases := map[string]struct {
		firstStart   Passwords
		change       func(t *testing.T, db *sql.DB)
		wantTeams    int
		wantWebhooks int
		// The team the second member is in afterwards, and how many webhooks it has.
		wantTeam         string
		wantTeamWebhooks int
	}{
		// The seed looks for its teams whatever their capitals, so it finds this one.
		"renamed only in its capitals": {
			firstStart:       passwordsWithSecondMember,
			change:           func(t *testing.T, db *sql.DB) { renameTeam(t, db, otherTeam, "theory test") },
			wantTeams:        2,
			wantWebhooks:     5,
			wantTeam:         "theory test",
			wantTeamWebhooks: 2,
		},
		// It does not find this one, so it makes its team again, with that team's webhooks.
		// The second member stays in the team they were in.
		"renamed to another name": {
			firstStart:       passwordsWithSecondMember,
			change:           func(t *testing.T, db *sql.DB) { renameTeam(t, db, otherTeam, "Driving Theory") },
			wantTeams:        3,
			wantWebhooks:     7,
			wantTeam:         "Driving Theory",
			wantTeamWebhooks: 2,
		},
		// The account is new here, so it goes into the team the seed has just made again.
		"renamed before the second member was first added": {
			firstStart:       testPasswords,
			change:           func(t *testing.T, db *sql.DB) { renameTeam(t, db, otherTeam, "Driving Theory") },
			wantTeams:        3,
			wantWebhooks:     7,
			wantTeam:         otherTeam,
			wantTeamWebhooks: 2,
		},
		"deleted before the second member was first added": {
			firstStart:       testPasswords,
			change:           func(t *testing.T, db *sql.DB) { deleteTeam(t, db, otherTeam) },
			wantTeams:        2,
			wantWebhooks:     5,
			wantTeam:         otherTeam,
			wantTeamWebhooks: 2,
		},
		// A team with a member cannot be deleted, so the member is moved out of it first.
		"deleted after the second member was moved to the first member's team": {
			firstStart: passwordsWithSecondMember,
			change: func(t *testing.T, db *sql.DB) {
				execute(t, db, "UPDATE users SET team_id = (SELECT id FROM teams WHERE name = ?) WHERE email = ?", memberTeam, Member2Email)
				deleteTeam(t, db, otherTeam)
			},
			wantTeams:        2,
			wantWebhooks:     5,
			wantTeam:         memberTeam,
			wantTeamWebhooks: 3,
		},
		"left alone, and the second member's account deleted": {
			firstStart:       passwordsWithSecondMember,
			change:           func(t *testing.T, db *sql.DB) { execute(t, db, "DELETE FROM users WHERE email = ?", Member2Email) },
			wantTeams:        2,
			wantWebhooks:     5,
			wantTeam:         otherTeam,
			wantTeamWebhooks: 2,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			if err := DemoData(t.Context(), db, testCase.firstStart, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("first seed: %v", err)
			}
			testCase.change(t, db)

			if err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1)); err != nil {
				t.Fatalf("second seed: %v", err)
			}

			if got := countRows(t, db, "SELECT count(*) FROM teams"); got != testCase.wantTeams {
				t.Errorf("teams has %d rows, want %d", got, testCase.wantTeams)
			}
			if got := countRows(t, db, "SELECT count(*) FROM webhooks"); got != testCase.wantWebhooks {
				t.Errorf("webhooks has %d rows, want %d", got, testCase.wantWebhooks)
			}
			if got := countRows(t, db, "SELECT count(*) FROM users"); got != 3 {
				t.Errorf("users has %d rows, want 3", got)
			}
			second := findMember(t, db, Member2Email)
			if second.team != testCase.wantTeam {
				t.Errorf("the second member is in team %q, want %q", second.team, testCase.wantTeam)
			}
			if got := countRows(t, db, webhooksOfTeam, second.team); got != testCase.wantTeamWebhooks {
				t.Errorf("the second member's team has %d webhooks, want %d", got, testCase.wantTeamWebhooks)
			}
			if !passwordMatches(t, passwordsWithSecondMember.Member2, second.passwordHash) {
				t.Error("the second member cannot sign in with the second member's password")
			}
		})
	}
}

// The seed has always just made sure that the second member's team is there. If it ever
// were not, the seed must stop and add nothing, as it does when anything else fails.
func TestDemoDataAddsNothingWhenTheSecondMembersTeamCannotBeFound(t *testing.T) {
	db := openMigratedDatabase(t)
	// With this trigger the database drops the insert of that one team without an error.
	execute(t, db, "CREATE TRIGGER lose_the_other_team BEFORE INSERT ON teams WHEN NEW.name = '"+otherTeam+"' BEGIN SELECT RAISE(IGNORE); END")

	err := DemoData(t.Context(), db, passwordsWithSecondMember, Receiver{}, newTestSecrets(t, 1))

	if err == nil || !strings.Contains(err.Error(), "find team "+otherTeam) {
		t.Fatalf("got error %v, want one that says the team %s was not found", err, otherTeam)
	}
	for _, table := range []string{"teams", "users", "webhooks"} {
		if got := countRows(t, db, "SELECT count(*) FROM "+table); got != 0 {
			t.Errorf("%s has %d rows after a failed seed, want 0 because the transaction is rolled back", table, got)
		}
	}
}
