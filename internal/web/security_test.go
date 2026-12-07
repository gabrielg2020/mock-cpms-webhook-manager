package web

// The security suite. Every test in it is named TestSecurity, so that
//
//	go test -run '^TestSecurity' ./internal/web/
//
// runs it by itself. There is one file for each OWASP Top 10:2025 category the application
// defends against, and this file holds what they share. Most of the tests walk the routes
// as the router holds them, so a route added later is tested without being added here.

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/go-chi/chi/v5"
)

// securityFixture is the application with its demo data, an administrator and a member
// signed in, and a sender that makes no real requests.
type securityFixture struct {
	app    *Application
	routes http.Handler
	db     *sql.DB
	logs   *bytes.Buffer
	sender *fakeSender
	admin  *http.Cookie
	member *http.Cookie
}

func newSecurityFixture(t *testing.T) *securityFixture {
	t.Helper()
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender

	fixture := &securityFixture{app: app, routes: app.Routes(), db: db, logs: logs, sender: sender}
	fixture.admin = signIn(t, fixture.routes, seed.AdminEmail, testAdminPassword)
	fixture.member = signIn(t, fixture.routes, seed.MemberEmail, testMemberPassword)
	return fixture
}

type securityRoute struct {
	method  string
	pattern string
}

func (route securityRoute) String() string {
	return route.method + " " + route.pattern
}

// everyRoute lists the routes as the router holds them.
func (fixture *securityFixture) everyRoute(t *testing.T) []securityRoute {
	t.Helper()
	var all []securityRoute
	walk := func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		all = append(all, securityRoute{method: method, pattern: pattern})
		return nil
	}
	if err := chi.Walk(fixture.routes.(chi.Routes), walk); err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("the router has no routes")
	}
	return all
}

// address turns a route into an address a request can be sent to. An ID in it becomes the
// ID of a row the seed added: the member's own team and that team's dev01 webhook, so
// that an administrator and the member can both open the page. A new family of addresses
// with an ID needs a line here, and the test says so until it has one.
func (fixture *securityFixture) address(t *testing.T, pattern string) string {
	t.Helper()
	families := map[string]func() string{
		"/webhooks/{id}":              func() string { return webhookPath(t, fixture.db, memberTeam, "dev01") },
		teamsPath + "/{id}":           func() string { return teamPath(t, fixture.db, memberTeam) },
		environmentsPath + "/{id}":    func() string { return environmentPath(t, fixture.db, "dev01") },
		eventTypesPath + "/{id}":      func() string { return eventTypePath(t, fixture.db, "payment.succeeded") },
		usersPath + "/{id}":           func() string { return userPath(t, fixture.db, seed.MemberEmail) },
		fixture.app.staticPath + "/*": func() string { return fixture.app.staticPath + "/app.css" },
	}

	address := pattern
	for family, row := range families {
		if rest, found := strings.CutPrefix(pattern, family); found {
			address = row() + rest
		}
	}
	if strings.ContainsAny(address, "{*") {
		t.Fatalf("the suite has no row to stand for the ID in %s: add its family to securityFixture.address", pattern)
	}
	return address
}

// fromThisSite builds a request as a browser sends it from one of the site's own pages.
func fromThisSite(t *testing.T, method, target string, form url.Values, cookie *http.Cookie) *http.Request {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		request.AddCookie(cookie)
	}
	return request
}

func (fixture *securityFixture) answer(request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	fixture.routes.ServeHTTP(recorder, request)
	return recorder
}

// securityStored reads everything the database holds that a request could change.
// Sessions are left out, because every request by a signed-in user renews one. So are
// views of a signing secret in the audit log, because opening that page is recorded on
// purpose.
var securityStored = []string{
	"SELECT name, sql FROM sqlite_master ORDER BY name",
	"SELECT * FROM schema_migrations ORDER BY name",
	"SELECT * FROM teams ORDER BY id",
	"SELECT * FROM users ORDER BY id",
	"SELECT * FROM environments ORDER BY id",
	"SELECT * FROM event_types ORDER BY id",
	"SELECT * FROM webhooks ORDER BY id",
	"SELECT * FROM webhook_events ORDER BY webhook_id, event_type_id",
	"SELECT * FROM audit_log WHERE action != 'webhook.secret_viewed' ORDER BY id",
}

// stored is the database as text, for seeing whether a request changed anything.
func (fixture *securityFixture) stored(t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for _, query := range securityStored {
		all.WriteString(query + "\n")
		for _, row := range fixture.read(t, query) {
			all.WriteString(strings.Join(row, " | ") + "\n")
		}
	}

	// A table added by a later migration has to be listed above, or a request could
	// change it without any test noticing.
	listed := strings.Join(securityStored, "\n")
	for _, table := range fixture.read(t, "SELECT name FROM sqlite_master WHERE type = 'table' AND name != 'sessions'") {
		if !strings.Contains(listed, "FROM "+table[0]+" ") {
			t.Fatalf("the table %s is not in securityStored", table[0])
		}
	}
	return all.String()
}

// read runs a query and returns every row as text, with a value that is not text in hexadecimal.
func (fixture *securityFixture) read(t *testing.T, query string, arguments ...any) [][]string {
	t.Helper()
	rows, err := fixture.db.QueryContext(t.Context(), query, arguments...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}

	var all [][]string
	for rows.Next() {
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for index := range values {
			targets[index] = &values[index]
		}
		if err := rows.Scan(targets...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		row := make([]string, len(columns))
		for index, value := range values {
			if raw, isBytes := value.([]byte); isBytes {
				value = hex.EncodeToString(raw)
			}
			row[index] = fmt.Sprint(value)
		}
		all = append(all, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return all
}

// whatChanged names the first line that differs between two readings of the database.
func whatChanged(before, after string) string {
	was, is := strings.Split(before, "\n"), strings.Split(after, "\n")
	for index := range min(len(was), len(is)) {
		if was[index] != is[index] {
			return fmt.Sprintf("%.200q became %.200q", was[index], is[index])
		}
	}
	return fmt.Sprintf("%d lines became %d", len(was), len(is))
}

// securityInternals are words that only come from inside the program: the database's own
// errors, Go's panics and stack traces, and where the source files are.
var securityInternals = []string{
	"no such table", "SQL logic error", "sqlite", "sql:", "database is", "constraint failed",
	"goroutine ", "panic", "runtime error", ".go:", "internal/web",
}

// internalsIn returns the first internal detail a page shows, or "" when it shows none.
func internalsIn(page string) string {
	for _, detail := range securityInternals {
		if strings.Contains(page, detail) {
			return detail
		}
	}
	return ""
}

// signingSecrets opens every signing secret the database holds.
func (fixture *securityFixture) signingSecrets(t *testing.T) []string {
	t.Helper()
	var secrets []string
	for _, row := range fixture.read(t, "SELECT id FROM webhooks ORDER BY id") {
		secrets = append(secrets, storedSecret(t, fixture.db, "/webhooks/"+row[0]))
	}
	return secrets
}

// posts lists the POST routes, which are the ones that change something.
func (fixture *securityFixture) posts(t *testing.T) []securityRoute {
	t.Helper()
	var posts []securityRoute
	for _, route := range fixture.everyRoute(t) {
		if route.method == http.MethodPost {
			posts = append(posts, route)
		}
	}
	if len(posts) == 0 {
		t.Fatal("the router has no POST routes")
	}
	return posts
}
