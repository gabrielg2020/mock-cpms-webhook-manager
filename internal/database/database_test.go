package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func openTestDatabase(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "nested", "test.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func openMigratedDatabase(t *testing.T) *sql.DB {
	t.Helper()
	db := openTestDatabase(t)
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var count int
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return count
}

func TestOpenAppliesConnectionSettings(t *testing.T) {
	db := openTestDatabase(t)
	ctx := context.Background()

	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("read foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Errorf("foreign_keys = %d, want 1", foreignKeys)
	}

	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("read journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Errorf("journal_mode = %q, want wal", journalMode)
	}

	var busyTimeout int
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("read busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Errorf("busy_timeout = %d, want 5000", busyTimeout)
	}

	var tempStore int
	if err := db.QueryRowContext(ctx, "PRAGMA temp_store").Scan(&tempStore); err != nil {
		t.Fatalf("read temp_store: %v", err)
	}
	if tempStore != 2 {
		t.Errorf("temp_store = %d, want 2 (memory)", tempStore)
	}
}

func TestOpenFailsWhenDirectoryCannotBeCreated(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	db, err := Open(context.Background(), blocker)
	if err != nil {
		t.Fatalf("open first database: %v", err)
	}
	_ = db.Close()

	if _, err := Open(context.Background(), filepath.Join(blocker, "inside", "test.db")); err == nil {
		t.Fatal("expected an error when the parent path is a file, got nil")
	}
}

func TestMigrateCreatesSchema(t *testing.T) {
	db := openMigratedDatabase(t)

	wantTables := []string{
		"teams", "users", "environments", "event_types",
		"webhooks", "webhook_events", "audit_log", "sessions", "schema_migrations",
	}
	for _, table := range wantTables {
		if countRows(t, db, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table) != 1 {
			t.Errorf("table %s was not created", table)
		}
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	db := openMigratedDatabase(t)
	applied := countRows(t, db, "SELECT count(*) FROM schema_migrations")
	if applied == 0 {
		t.Fatal("no migration was recorded")
	}

	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if got := countRows(t, db, "SELECT count(*) FROM schema_migrations"); got != applied {
		t.Errorf("schema_migrations has %d rows after migrating again, want the %d it had", got, applied)
	}
}

// The live database was made by the first migration and has rows in it. This is what the
// later migrations do to a database like that.
func TestMigrateUpgradesADatabaseThatAlreadyHasData(t *testing.T) {
	db := openTestDatabase(t)
	ctx := context.Background()
	first, err := embeddedMigrations.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("read the first migration: %v", err)
	}
	if err := migrate(ctx, db, fstest.MapFS{"0001_init.sql": {Data: first}}); err != nil {
		t.Fatalf("apply the first migration: %v", err)
	}
	fixtures := []string{
		`INSERT INTO teams (id, name) VALUES (1, 'MOT')`,
		`INSERT INTO environments (id, name, is_production, sort_order) VALUES (1, 'prod', 1, 4)`,
		`INSERT INTO event_types (id, code, description) VALUES (1, 'payment.succeeded', 'A payment was taken')`,
		`INSERT INTO webhooks (id, team_id, environment_id, url, secret_ciphertext, secret_last4) VALUES (1, 1, 1, 'https://example.com/hook', x'00', '0000')`,
		`INSERT INTO webhook_events (webhook_id, event_type_id) VALUES (1, 1)`,
		`INSERT INTO users (id, email, display_name, password_hash, role) VALUES (1, 'admin@example.com', 'Admin', 'admin-hash', 'admin')`,
		`INSERT INTO users (id, email, display_name, password_hash, role, team_id, failed_logins, locked_until)
		 VALUES (2, 'member@example.com', 'Member', 'member-hash', 'member', 1, 3, '2026-11-15T12:15:00Z')`,
		`INSERT INTO audit_log (id, user_id, action, entity, entity_id, detail) VALUES (1, 2, 'webhook.secret_viewed', 'webhook', 1, '{"team":"MOT","environment":"prod"}')`,
		`INSERT INTO audit_log (id, user_id, action, entity, entity_id, detail) VALUES (2, 1, 'team.created', 'team', 1, '{"team":"MOT"}')`,
		`INSERT INTO audit_log (id, user_id, action, entity) VALUES (3, NULL, 'webhook.deleted', 'webhook')`,
	}
	for _, fixture := range fixtures {
		if _, err := db.ExecContext(ctx, fixture); err != nil {
			t.Fatalf("insert fixture: %v", err)
		}
	}

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate the rest: %v", err)
	}

	if countRows(t, db, "SELECT count(*) FROM environments WHERE name = 'prod' AND is_production = 1 AND sort_order = 4 AND version = 1") != 1 {
		t.Error("the environment was not kept as it was, at version 1")
	}
	if countRows(t, db, "SELECT count(*) FROM event_types WHERE code = 'payment.succeeded' AND description = 'A payment was taken' AND version = 1") != 1 {
		t.Error("the event type was not kept as it was, at version 1")
	}
	if countRows(t, db, "SELECT count(*) FROM webhooks JOIN webhook_events ON webhook_events.webhook_id = webhooks.id WHERE webhooks.environment_id = 1 AND webhook_events.event_type_id = 1") != 1 {
		t.Error("the webhook lost its environment or its event")
	}
	if countRows(t, db, "SELECT count(*) FROM pragma_foreign_key_check") != 0 {
		t.Error("the migration left a row pointing at something that is not there")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO environments (name, is_production, sort_order) VALUES ('dev01', 0, 1)`); err != nil {
		t.Fatalf("add an environment after migrating: %v", err)
	}
	if countRows(t, db, "SELECT count(*) FROM environments WHERE name = 'dev01' AND version = 1") != 1 {
		t.Error("a new environment does not start at version 1")
	}

	if countRows(t, db, "SELECT count(*) FROM teams WHERE id = 1 AND name = 'MOT' AND version = 1") != 1 {
		t.Error("the team was not kept as it was, at version 1")
	}
	if countRows(t, db, "SELECT count(*) FROM webhooks WHERE team_id = 1") != 1 {
		t.Error("the webhook lost its team")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO teams (name) VALUES ('Theory Test')`); err != nil {
		t.Fatalf("add a team after migrating: %v", err)
	}
	if countRows(t, db, "SELECT count(*) FROM teams WHERE name = 'Theory Test' AND version = 1") != 1 {
		t.Error("a new team does not start at version 1")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO teams (name) VALUES ('mot')`); err == nil {
		t.Error("after migrating, two teams can have names that differ only in their capitals")
	}

	// A session made before the migration holds no key, so the users it could belong to
	// are left with an empty one and stay signed in.
	const keptAsItWas = `
		SELECT count(*) FROM users
		WHERE version = 1 AND must_change_password = 0 AND session_key = ''
		  AND (
		    (id = 1 AND email = 'admin@example.com' AND display_name = 'Admin' AND password_hash = 'admin-hash' AND role = 'admin'
		     AND team_id IS NULL AND failed_logins = 0 AND locked_until IS NULL)
		    OR (id = 2 AND email = 'member@example.com' AND display_name = 'Member' AND password_hash = 'member-hash' AND role = 'member'
		     AND team_id = 1 AND failed_logins = 3 AND locked_until = '2026-11-15T12:15:00Z')
		  )`
	if countRows(t, db, keptAsItWas) != 2 {
		t.Error("the users were not kept as they were, at version 1, with no need to change a password and an empty key")
	}
	const givenItsUsersAddress = `
		SELECT count(*) FROM audit_log
		WHERE (id = 1 AND user_id = 2 AND user_email = 'member@example.com')
		   OR (id = 2 AND user_id = 1 AND user_email = 'admin@example.com')
		   OR (id = 3 AND user_id IS NULL AND user_email IS NULL)`
	if countRows(t, db, givenItsUsersAddress) != 3 {
		t.Error("the audit entries were not each given the email address of the user who made them")
	}
	if countRows(t, db, "SELECT count(*) FROM audit_log WHERE action IN ('webhook.secret_viewed', 'team.created', 'webhook.deleted') AND entity IN ('webhook', 'team')") != 3 {
		t.Error("the audit entries were not otherwise kept as they were")
	}

	// A user added without a key, as the previous version of the app adds one, is given
	// a key of their own. One added with a key keeps it.
	const addedTheOldWay = `
		INSERT INTO users (email, display_name, password_hash, role, team_id)
		VALUES ('first@example.com', 'First', 'hash', 'member', 1), ('second@example.com', 'Second', 'hash', 'member', 1)`
	if _, err := db.ExecContext(ctx, addedTheOldWay); err != nil {
		t.Fatalf("add users the way the previous version does: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (email, display_name, password_hash, role, session_key) VALUES ('third@example.com', 'Third', 'hash', 'admin', 'a-key-it-came-with')`); err != nil {
		t.Fatalf("add a user with a key: %v", err)
	}
	if countRows(t, db, "SELECT count(*) FROM users WHERE email IN ('first@example.com', 'second@example.com') AND length(session_key) = 32 AND version = 1 AND must_change_password = 0") != 2 {
		t.Error("a user added without a key was not given one of 32 characters, or does not start at version 1 with no need to change a password")
	}
	if countRows(t, db, "SELECT count(DISTINCT session_key) FROM users") != 4 {
		t.Error("two users added without a key were given the same one, or the empty one")
	}
	if countRows(t, db, "SELECT count(*) FROM users WHERE email = 'third@example.com' AND session_key = 'a-key-it-came-with'") != 1 {
		t.Error("a user added with a key did not keep it")
	}
	if countRows(t, db, "SELECT count(*) FROM users WHERE id IN (1, 2) AND session_key = ''") != 2 {
		t.Error("adding a user changed the key of one who was already there")
	}
}

// The deploy goes back to the previous version of the app when the new one fails to
// start, and by then the database has been migrated. These are that version's own
// statements for the two tables the newest migration changes, with only their line breaks
// changed: each names the columns it wants, so the new columns are not in its way.
func TestThePreviousVersionOfTheAppStillWorksOnAMigratedDatabase(t *testing.T) {
	db := openMigratedDatabase(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `INSERT INTO teams (id, name) VALUES (1, 'MOT')`); err != nil {
		t.Fatalf("insert a team: %v", err)
	}

	const seedUser = `INSERT INTO users (email, display_name, password_hash, role, team_id) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (email) DO NOTHING`
	if _, err := db.ExecContext(ctx, seedUser, "member@example.com", "Demo Member", "hash", "member", 1); err != nil {
		t.Fatalf("its seed could not add a user: %v", err)
	}

	const getUserByEmail = `SELECT id, email, display_name, password_hash, role, team_id, failed_logins, locked_until, created_at FROM users WHERE email = ?`
	var (
		id, failedLogins                            int64
		email, displayName, hash, role, createdAt   string
		teamID                                      sql.NullInt64
		lockedUntil, teamName, userEmail, requestID sql.NullString
	)
	found := db.QueryRowContext(ctx, getUserByEmail, "MEMBER@example.com")
	if err := found.Scan(&id, &email, &displayName, &hash, &role, &teamID, &failedLogins, &lockedUntil, &createdAt); err != nil {
		t.Fatalf("its sign-in could not find the user: %v", err)
	}

	const getSignedInUser = `SELECT users.id, users.display_name, users.role, users.team_id, teams.name AS team_name
FROM users LEFT JOIN teams ON teams.id = users.team_id WHERE users.id = ?`
	if err := db.QueryRowContext(ctx, getSignedInUser, id).Scan(&id, &displayName, &role, &teamID, &teamName); err != nil || teamName.String != "MOT" {
		t.Fatalf("it could not load the signed-in user (error %v)", err)
	}

	for name, statement := range map[string]string{
		"count a failed sign-in": `UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ? RETURNING failed_logins`,
		"clear the count":        `UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?`,
	} {
		if _, err := db.ExecContext(ctx, statement, id); err != nil {
			t.Errorf("it could not %s: %v", name, err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET locked_until = ?, failed_logins = 0 WHERE id = ?`, "2026-11-15T12:15:00Z", id); err != nil {
		t.Errorf("it could not lock the account: %v", err)
	}

	const addAuditEntry = `INSERT INTO audit_log (user_id, action, entity, entity_id, detail, ip_address, request_id)
VALUES (?, ?, ?, ?, ?, ?, ?)`
	if _, err := db.ExecContext(ctx, addAuditEntry, id, "webhook.secret_viewed", "webhook", 1, `{"team":"MOT","environment":"dev01"}`, "192.0.2.1", "request-1"); err != nil {
		t.Fatalf("it could not add an audit entry: %v", err)
	}
	const listAuditEntries = `SELECT audit_log.request_id, users.email AS user_email
FROM audit_log LEFT JOIN users ON users.id = audit_log.user_id ORDER BY audit_log.id DESC LIMIT 50 OFFSET 0`
	if err := db.QueryRowContext(ctx, listAuditEntries).Scan(&requestID, &userEmail); err != nil || userEmail.String != "member@example.com" {
		t.Fatalf("its audit log could not say who made the entry (error %v)", err)
	}

	// What it wrote is something the newest version can use: a key for the user it
	// added, and an entry with no address of its own, which is read from the user.
	if countRows(t, db, "SELECT count(*) FROM users WHERE id = ? AND length(session_key) = 32 AND version = 1 AND must_change_password = 0", id) != 1 {
		t.Error("the user it added has no key, or is not at version 1 with no need to change a password")
	}
	if countRows(t, db, "SELECT count(*) FROM audit_log WHERE user_id = ? AND user_email IS NULL", id) != 1 {
		t.Error("the entry it added was given an address it did not send")
	}
}

// The index that keeps team names apart whatever their capitals cannot be built over two
// names that already clash. The migration then fails as a whole: the app does not start,
// and the database is left as it was for the previous version to use.
func TestMigrateStopsWhenTeamNamesAlreadyClash(t *testing.T) {
	db := openTestDatabase(t)
	ctx := context.Background()
	earlier := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_reference_data_versions.sql"} {
		statements, err := embeddedMigrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		earlier[name] = &fstest.MapFile{Data: statements}
	}
	if err := migrate(ctx, db, earlier); err != nil {
		t.Fatalf("apply the earlier migrations: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO teams (name) VALUES ('MOT'), ('mot')`); err != nil {
		t.Fatalf("insert two teams whose names differ only in their capitals: %v", err)
	}

	if err := Migrate(ctx, db); err == nil {
		t.Fatal("expected the migration to fail, got nil")
	}

	if countRows(t, db, "SELECT count(*) FROM schema_migrations") != 2 {
		t.Error("the failed migration was recorded as applied")
	}
	if countRows(t, db, "SELECT count(*) FROM pragma_table_info('teams') WHERE name = 'version'") != 0 {
		t.Error("half of the failed migration was kept: teams has a version column")
	}
	if countRows(t, db, "SELECT count(*) FROM teams") != 2 {
		t.Error("the teams were not left as they were")
	}
}

func TestMigrateRollsBackAFailedMigration(t *testing.T) {
	db := openTestDatabase(t)
	migrations := fstest.MapFS{
		"0001_good.sql": {Data: []byte("CREATE TABLE good (id INTEGER PRIMARY KEY) STRICT;")},
		"0002_bad.sql":  {Data: []byte("CREATE TABLE half_done (id INTEGER PRIMARY KEY) STRICT; CREATE TABLE good (id INTEGER PRIMARY KEY) STRICT;")},
	}

	if err := migrate(context.Background(), db, migrations); err == nil {
		t.Fatal("expected the second migration to fail, got nil")
	}

	if got := countRows(t, db, "SELECT count(*) FROM schema_migrations"); got != 1 {
		t.Errorf("schema_migrations has %d rows, want 1 (only the good migration)", got)
	}
	if got := countRows(t, db, "SELECT count(*) FROM sqlite_master WHERE name = 'half_done'"); got != 0 {
		t.Error("half_done exists, so the failed migration was not rolled back")
	}
}

func TestSchemaEnforcesBusinessRules(t *testing.T) {
	testCases := []struct {
		name      string
		statement string
	}{
		{
			name:      "a member must belong to a team",
			statement: `INSERT INTO users (email, display_name, password_hash, role) VALUES ('m@example.com', 'Member', 'hash', 'member')`,
		},
		{
			name:      "a role must be admin or member",
			statement: `INSERT INTO users (email, display_name, password_hash, role, team_id) VALUES ('s@example.com', 'Super', 'hash', 'superuser', 1)`,
		},
		{
			name:      "email addresses are unique regardless of case",
			statement: `INSERT INTO users (email, display_name, password_hash, role) VALUES ('ADMIN@example.com', 'Copy', 'hash', 'admin')`,
		},
		{
			name:      "a team has one webhook per environment",
			statement: `INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4) VALUES (1, 1, 'https://example.com/again', x'00', '0000')`,
		},
		{
			name:      "a webhook must belong to an existing team",
			statement: `INSERT INTO webhooks (team_id, environment_id, url, secret_ciphertext, secret_last4) VALUES (999, 1, 'https://example.com/hook', x'00', '0000')`,
		},
		{
			name:      "a team with webhooks cannot be deleted",
			statement: `DELETE FROM teams WHERE id = 1`,
		},
		{
			name:      "an environment with webhooks cannot be deleted",
			statement: `DELETE FROM environments WHERE id = 1`,
		},
		{
			name:      "an event type a webhook is subscribed to cannot be deleted",
			statement: `DELETE FROM event_types WHERE id = 1`,
		},
		{
			name:      "a team with a member cannot be deleted",
			statement: `DELETE FROM teams WHERE id = 2`,
		},
		{
			name:      "team names are unique whatever their capitals",
			statement: `INSERT INTO teams (name) VALUES ('mot')`,
		},
		{
			name:      "environment names are unique",
			statement: `INSERT INTO environments (name, is_production, sort_order) VALUES ('dev01', 1, 2)`,
		},
		{
			name:      "event type codes are unique",
			statement: `INSERT INTO event_types (code, description) VALUES ('payment.succeeded', 'Again')`,
		},
		{
			name:      "an event type's code has a full stop in it",
			statement: `INSERT INTO event_types (code, description) VALUES ('payment', 'One word')`,
		},
		{
			name:      "audit detail must be valid JSON",
			statement: `INSERT INTO audit_log (action, entity, detail) VALUES ('update', 'webhook', 'not json')`,
		},
		{
			name:      "whether a user must change their password is yes or no",
			statement: `UPDATE users SET must_change_password = 2 WHERE email = 'member@example.com'`,
		},
		{
			name:      "a member cannot be left without a team",
			statement: `UPDATE users SET team_id = NULL WHERE email = 'member@example.com'`,
		},
		{
			name:      "strict tables reject values of the wrong type",
			statement: `INSERT INTO environments (name, is_production, sort_order) VALUES ('int', 0, 'second')`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			db := openMigratedDatabase(t)
			ctx := context.Background()

			fixtures := []string{
				`INSERT INTO teams (id, name) VALUES (1, 'MOT'), (2, 'Theory Test')`,
				`INSERT INTO environments (id, name, is_production, sort_order) VALUES (1, 'dev01', 0, 1)`,
				`INSERT INTO users (email, display_name, password_hash, role) VALUES ('admin@example.com', 'Admin', 'hash', 'admin')`,
				`INSERT INTO users (email, display_name, password_hash, role, team_id) VALUES ('member@example.com', 'Member', 'hash', 'member', 2)`,
				`INSERT INTO webhooks (id, team_id, environment_id, url, secret_ciphertext, secret_last4) VALUES (1, 1, 1, 'https://example.com/hook', x'00', '0000')`,
				`INSERT INTO event_types (id, code, description) VALUES (1, 'payment.succeeded', 'A payment was taken')`,
				`INSERT INTO webhook_events (webhook_id, event_type_id) VALUES (1, 1)`,
			}
			for _, fixture := range fixtures {
				if _, err := db.ExecContext(ctx, fixture); err != nil {
					t.Fatalf("insert fixture: %v", err)
				}
			}

			if _, err := db.ExecContext(ctx, testCase.statement); err == nil {
				t.Error("expected the database to reject the statement, but it was accepted")
			}
		})
	}
}
