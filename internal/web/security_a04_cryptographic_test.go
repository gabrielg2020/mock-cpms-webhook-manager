package web

// A04:2025 Cryptographic Failures: what the database file holds of passwords, session
// tokens and signing secrets, and where a signing secret may be shown.

import (
	"bytes"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

// Someone who gets a copy of the database file gets no password, no session they can use
// and no signing secret. The file is read as bytes, as it would be from a stolen backup.
func TestSecurityTheDatabaseFileHoldsNothingSecretInTheClear(t *testing.T) {
	fixture := newSecurityFixture(t)
	secrets := fixture.signingSecrets(t)
	// A webhook is added and a secret rotated through the pages, so that secrets the
	// application made while running are in the file as well as the seeded ones. A user
	// is added, their password reset, and a user changes their own, for the same reason.
	for _, route := range []securityRoute{
		{http.MethodPost, "/webhooks/new"}, {http.MethodPost, "/webhooks/{id}/rotate-secret"},
		{http.MethodPost, usersPath + "/new"}, {http.MethodPost, usersPath + "/{id}/reset-password"}, {http.MethodPost, passwordPath},
	} {
		request, _, _ := fixture.requestFor(t, route)
		if response := fixture.answer(request); response.Code != http.StatusSeeOther {
			t.Fatalf("%s: status = %d, want 303", route, response.Code)
		}
	}
	secrets = append(secrets, fixture.signingSecrets(t)...)

	// The newest changes are in the write-ahead log until they are moved into the main
	// file. Both files are read, before and after that.
	folder := os.DirFS(filepath.Dir(fixture.read(t, "SELECT file FROM pragma_database_list WHERE name = 'main'")[0][0]))
	readFiles := func() []byte {
		contents, err := fs.ReadFile(folder, "app.db")
		if err != nil {
			t.Fatalf("read the database file: %v", err)
		}
		log, err := fs.ReadFile(folder, "app.db-wal")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("read the write-ahead log: %v", err)
		}
		return append(contents, log...)
	}
	stored := readFiles()
	execute(t, fixture.db, "PRAGMA wal_checkpoint(TRUNCATE)")
	stored = append(stored, readFiles()...)

	// If these were not found, the search below would prove nothing.
	for _, known := range []string{seed.AdminEmail, memberTeamURLs[1], "$argon2id$"} {
		if !bytes.Contains(stored, []byte(known)) {
			t.Fatalf("the files do not contain %q, so they are not being read as the database", known)
		}
	}

	if len(secrets) < 2*seededCount {
		t.Fatalf("only %d signing secrets were collected", len(secrets))
	}
	for _, secret := range secrets {
		if bytes.Contains(stored, []byte(secret)) {
			t.Error("the database file contains a signing secret")
		}
	}
	for what, secret := range map[string]string{
		"the administrator's password":      testAdminPassword,
		"the member's password":             testMemberPassword,
		"the administrator's session token": fixture.admin.Value,
		"the member's session token":        fixture.member.Value,
		"a password given to a new user":    temporaryPassword,
		"a password a user chose":           chosenPassword,
		"the password a user had before":    testerPassword,
	} {
		if bytes.Contains(stored, []byte(secret)) {
			t.Errorf("the database file contains %s", what)
		}
	}

	hashes := fixture.read(t, "SELECT password_hash FROM users ORDER BY id")
	for _, row := range hashes {
		if !strings.HasPrefix(row[0], "$argon2id$v=19$m=19456,t=2,p=1$") {
			t.Errorf("a password is stored as %.30q, want an Argon2id hash with the OWASP minimum settings", row[0])
		}
	}
	if len(hashes) < 4 || hashes[0][0] == hashes[1][0] {
		t.Errorf("%d accounts have hashes, and the first two are the same or there are fewer than the four expected", len(hashes))
	}
}

// A signing secret is shown on one page and nowhere else: not on any other page, not in
// the answer to a change, and not on the page a change leads to.
func TestSecurityOnlyTheSigningSecretPageShowsASecret(t *testing.T) {
	fixture := newSecurityFixture(t)
	const theOnePage = "/webhooks/{id}/signing-secret"
	secrets := fixture.signingSecrets(t)

	shown := func(response *httptest.ResponseRecorder) int {
		found := 0
		for _, secret := range secrets {
			found += strings.Count(response.Body.String(), secret)
			for _, values := range response.Header() {
				found += strings.Count(strings.Join(values, " "), secret)
			}
		}
		return found
	}

	pages := 0
	for _, route := range fixture.everyRoute(t) {
		if route.method != http.MethodGet {
			continue
		}
		address := fixture.address(t, route.pattern)
		for who, cookie := range map[string]*http.Cookie{"an administrator": fixture.admin, "a member": fixture.member} {
			pages++
			response := send(t, fixture.routes, http.MethodGet, address, nil, cookie)

			want := 0
			if route.pattern == theOnePage {
				want = 1
				if !strings.Contains(response.Body.String(), storedSecret(t, fixture.db, strings.TrimSuffix(address, "/signing-secret"))) {
					t.Errorf("GET %s as %s: the page does not show the webhook's own secret", address, who)
				}
			}
			if got := shown(response); got != want {
				t.Errorf("GET %s as %s: the answer shows %d signing secrets, want %d", address, who, got, want)
			}
		}
	}
	if pages == 0 {
		t.Fatal("no pages were opened")
	}

	for _, route := range fixture.posts(t) {
		request, _, found := fixture.requestFor(t, route)
		if !found {
			continue
		}
		response := fixture.answer(request)
		// A change can make a new secret, which must be looked for as well as the old ones.
		secrets = append(secrets, fixture.signingSecrets(t)...)

		if response.Code != http.StatusSeeOther && response.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want the change to be made", route, response.Code)
		}
		if got := shown(response); got != 0 {
			t.Errorf("%s: the answer shows %d signing secrets", route, got)
		}
		if next := response.Header().Get("Location"); next != "" {
			if got := shown(send(t, fixture.routes, http.MethodGet, next, nil, request.Cookies()...)); got != 0 {
				t.Errorf("%s: the page it leads to, %s, shows %d signing secrets", route, next, got)
			}
		}
	}
	for _, secret := range secrets {
		if heldInASession(t, fixture.db, secret) != 0 {
			t.Error("a session holds a signing secret")
		}
	}
}
