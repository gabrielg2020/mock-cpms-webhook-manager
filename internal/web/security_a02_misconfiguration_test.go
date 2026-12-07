package web

// A02:2025 Security Misconfiguration: the headers on every answer, what a browser may
// keep, the session cookie's attributes, pages that need nothing the Content Security
// Policy forbids, and methods an address was never given.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
)

// The headers are written out again here on purpose, as in
// TestContentSecurityPolicyHasExactlyTheIntendedDirectives: comparing with the
// application's own constants would pass whatever they said.
var securityHeadersWanted = map[string]string{
	"Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Content-Type-Options":  "nosniff",
	"Referrer-Policy":         "same-origin",
	"Permissions-Policy":      "camera=(), geolocation=(), microphone=(), payment=()",
}

const staticCaching = "public, max-age=31536000, immutable"

// checkHeaders reports what is wrong with the headers of one answer. Only a static file
// that was found may be kept by a browser: its address changes whenever its contents do.
// Nothing else may be stored, whatever it is.
func checkHeaders(t *testing.T, what string, response *httptest.ResponseRecorder, staticFile bool) {
	t.Helper()
	headers := response.Header()
	for name, want := range securityHeadersWanted {
		if got := headers.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %s = %q, want %q", what, name, got, want)
		}
	}
	if headers.Get("X-Request-Id") == "" {
		t.Errorf("%s: the answer has no request ID", what)
	}
	for name, values := range headers {
		if name == "Server" || name == "X-Powered-By" {
			t.Errorf("%s: %s = %q, which says what the site is built with", what, name, values)
		}
		if strings.HasPrefix(name, "Access-Control-") {
			t.Errorf("%s: %s = %q, which lets a page on another site read the answer", what, name, values)
		}
	}

	caching := strings.Join(headers.Values("Cache-Control"), ", ")
	if staticFile {
		if caching != staticCaching {
			t.Errorf("%s: Cache-Control = %q, want %q", what, caching, staticCaching)
		}
		return
	}
	if !strings.Contains(caching, "no-store") || strings.Contains(caching, "public") {
		t.Errorf("%s: Cache-Control = %q, want no-store", what, caching)
	}
}

func TestSecurityEveryKindOfAnswerHasTheSecurityHeaders(t *testing.T) {
	fixture := newSecurityFixture(t)
	broken, _ := newLoggedApplication(t, func(context.Context) error { panic("the health check panicked") })
	unhealthy, _ := newLoggedApplication(t, func(context.Context) error { return errors.New("the database is closed") })
	theirs := webhookPath(t, fixture.db, otherTeam, "dev01")
	own := webhookPath(t, fixture.db, memberTeam, "dev01")

	// Every address, as each kind of visitor. An administrator's forms are left to the
	// list below: sending each one empty would delete what the rest of the walk needs.
	for _, route := range fixture.everyRoute(t) {
		address := fixture.address(t, route.pattern)
		visitors := map[string]*http.Cookie{"signed out": nil}
		if route.method == http.MethodGet {
			visitors["a member"], visitors["an administrator"] = fixture.member, fixture.admin
		}
		for who, cookie := range visitors {
			request := fromThisSite(t, route.method, address, nil, cookie)
			// As a script on another site would ask, hoping to be allowed to read the answer.
			request.Header.Set("Origin", "https://evil.example")
			response := fixture.answer(request)
			isStaticFile := strings.HasPrefix(address, fixture.app.staticPath+"/") && response.Code == http.StatusOK
			checkHeaders(t, route.method+" "+address+" "+who, response, isStaticFile)
		}
	}

	oversized := url.Values{"name": {strings.Repeat("a", maxFormBytes)}}
	withMethod := func(method, target string) *httptest.ResponseRecorder {
		return fixture.answer(fromThisSite(t, method, target, nil, fixture.admin))
	}
	kinds := []struct {
		name       string
		wantStatus int
		staticFile bool
		answer     func() *httptest.ResponseRecorder
	}{
		{name: "a page", wantStatus: http.StatusOK, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodGet, "/", nil, fixture.admin)
		}},
		{name: "a page asked about with HEAD", wantStatus: http.StatusOK, answer: func() *httptest.ResponseRecorder {
			return withMethod(http.MethodHead, "/webhooks")
		}},
		{name: "a static file", wantStatus: http.StatusOK, staticFile: true, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, fixture.app.staticPath+"/app.js")
		}},
		{name: "a health check", wantStatus: http.StatusNoContent, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, "/healthz")
		}},
		{name: "a redirect to sign in", wantStatus: http.StatusSeeOther, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, "/webhooks")
		}},
		{name: "a redirect after a change", wantStatus: http.StatusSeeOther, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodPost, teamsPath+"/new", teamRequest(), fixture.admin)
		}},
		{name: "a form that is too large", wantStatus: http.StatusBadRequest, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodPost, teamsPath+"/new", oversized, fixture.admin)
		}},
		{name: "a page the user may not use", wantStatus: http.StatusForbidden, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodGet, "/admin", nil, fixture.member)
		}},
		{name: "a request from another site", wantStatus: http.StatusForbidden, answer: func() *httptest.ResponseRecorder {
			return postFromAnotherSite(t, fixture.routes, "/sign-out", url.Values{}, fixture.admin)
		}},
		{name: "an address that is not there", wantStatus: http.StatusNotFound, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, "/no-such-page")
		}},
		{name: "another team's webhook", wantStatus: http.StatusNotFound, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodGet, theirs, nil, fixture.member)
		}},
		{name: "a static file that is not there", wantStatus: http.StatusNotFound, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, fixture.app.staticPath+"/missing.css")
		}},
		{name: "the static folder", wantStatus: http.StatusNotFound, answer: func() *httptest.ResponseRecorder {
			return get(t, fixture.routes, fixture.app.staticPath+"/")
		}},
		{name: "a method the address does not take", wantStatus: http.StatusMethodNotAllowed, answer: func() *httptest.ResponseRecorder {
			return withMethod(http.MethodDelete, own)
		}},
		{name: "a method nobody has heard of", wantStatus: http.StatusMethodNotAllowed, answer: func() *httptest.ResponseRecorder {
			return withMethod("BREW", "/sign-in")
		}},
		{name: "a form that is out of date", wantStatus: http.StatusConflict, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodPost, own+"/rotate-secret", rotateRequest(0), fixture.admin)
		}},
		{name: "a form with a mistake in it", wantStatus: http.StatusUnprocessableEntity, answer: func() *httptest.ResponseRecorder {
			return send(t, fixture.routes, http.MethodPost, "/sign-in", credentials("", ""))
		}},
		{name: "too many requests", wantStatus: http.StatusTooManyRequests, answer: func() *httptest.ResponseRecorder {
			for range testEventsPerMinute {
				send(t, fixture.routes, http.MethodPost, own+"/test", url.Values{}, fixture.member)
			}
			return send(t, fixture.routes, http.MethodPost, own+"/test", url.Values{}, fixture.member)
		}},
		{name: "a dependency that is not working", wantStatus: http.StatusServiceUnavailable, answer: func() *httptest.ResponseRecorder {
			return get(t, unhealthy.Routes(), "/healthz")
		}},
		{name: "a panic", wantStatus: http.StatusInternalServerError, answer: func() *httptest.ResponseRecorder {
			return get(t, broken.Routes(), "/healthz")
		}},
		// Last, because it breaks the database for everything after it.
		{name: "a failure in the database", wantStatus: http.StatusInternalServerError, answer: func() *httptest.ResponseRecorder {
			execute(t, fixture.db, "DROP TABLE audit_log")
			return send(t, fixture.routes, http.MethodGet, own+"/signing-secret", nil, fixture.admin)
		}},
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			response := kind.answer()

			if response.Code != kind.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, kind.wantStatus)
			}
			checkHeaders(t, kind.name, response, kind.staticFile)
		})
	}
}

// openingTags lists the opening tags of a page as they are written, without the angle brackets.
func openingTags(page string) []string {
	var tags []string
	for _, piece := range strings.Split(page, "<")[1:] {
		tag, _, closed := strings.Cut(piece, ">")
		if closed && !strings.HasPrefix(tag, "/") && !strings.HasPrefix(tag, "!") {
			tags = append(tags, tag)
		}
	}
	return tags
}

// attributeOf returns the value a tag gives an attribute, or "" when it does not have it.
func attributeOf(tag, name string) string {
	_, after, _ := strings.Cut(tag, " "+name+`="`)
	value, _, _ := strings.Cut(after, `"`)
	return value
}

// The policy lets a page load scripts, styles and images from this site only, run nothing
// written into the page itself, and send its forms nowhere else. A page that needed any
// of those would be broken by the policy, and the pressure would be to loosen it. This
// also shows that no page brings in code from someone else's server.
func TestSecurityNoPageNeedsWhatTheContentSecurityPolicyForbids(t *testing.T) {
	fixture := newSecurityFixture(t)
	local := func(address string) bool {
		return strings.HasPrefix(address, "/") && !strings.HasPrefix(address, "//")
	}

	pages := map[string]*httptest.ResponseRecorder{
		"the sign-in page":          get(t, fixture.routes, "/sign-in"),
		"the 404 page":              get(t, fixture.routes, "/no-such-page"),
		"the 403 page":              send(t, fixture.routes, http.MethodGet, "/admin", nil, fixture.member),
		"a form with mistakes":      send(t, fixture.routes, http.MethodPost, "/webhooks/new", url.Values{}, fixture.admin),
		"the result of a test":      send(t, fixture.routes, http.MethodPost, fixture.address(t, "/webhooks/{id}/test"), url.Values{}, fixture.admin),
		"a request that is refused": postFromAnotherSite(t, fixture.routes, "/sign-out", url.Values{}, fixture.admin),
	}
	for _, route := range fixture.everyRoute(t) {
		if route.method == http.MethodGet {
			address := fixture.address(t, route.pattern)
			pages["GET "+address] = send(t, fixture.routes, http.MethodGet, address, nil, fixture.admin)
		}
	}

	checked := 0
	for name, response := range pages {
		if !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
			continue
		}
		checked++
		for _, tag := range openingTags(response.Body.String()) {
			element, _, _ := strings.Cut(tag, " ")
			switch element {
			case "script":
				if source := attributeOf(tag, "src"); !strings.HasPrefix(source, fixture.app.staticPath+"/") {
					t.Errorf("%s: <%s> is written into the page, or comes from somewhere other than the static files", name, tag)
				}
			case "link", "img":
				if source := attributeOf(tag, "href") + attributeOf(tag, "src"); !strings.HasPrefix(source, fixture.app.staticPath+"/") {
					t.Errorf("%s: <%s> does not come from the static files", name, tag)
				}
			case "form":
				if !local(attributeOf(tag, "action")) {
					t.Errorf("%s: <%s> does not send its form to this site", name, tag)
				}
			case "style", "base", "iframe", "frame", "object", "embed":
				t.Errorf("%s: the page has a <%s>, which the policy forbids", name, tag)
			}

			for _, field := range strings.Fields(tag) {
				attribute, value, isAttribute := strings.Cut(field, `="`)
				if !isAttribute {
					continue
				}
				if attribute == "style" || strings.HasPrefix(attribute, "on") {
					t.Errorf("%s: <%s> has %s written into it, which the policy forbids", name, tag, attribute)
				}
				if strings.HasPrefix(strings.ToLower(value), "javascript:") {
					t.Errorf("%s: <%s> runs a script from an address", name, tag)
				}
			}
		}
	}
	if checked < 20 {
		t.Fatalf("only %d pages were checked", checked)
	}
}

// checkCookie reports what is wrong with one Set-Cookie header. The session cookie is the
// only cookie the site sets.
func checkCookie(t *testing.T, what, header string, secure bool) {
	t.Helper()
	cookie, err := http.ParseSetCookie(header)
	if err != nil {
		t.Fatalf("%s: cannot read the cookie %q: %v", what, header, err)
	}

	wantName := "session"
	if secure {
		// A browser only accepts a __Host- cookie that is Secure, has Path=/ and no
		// Domain, so a site on another subdomain cannot set or replace it.
		wantName = "__Host-session"
	}
	if cookie.Name != wantName {
		t.Errorf("%s: the cookie is called %q, want %q", what, cookie.Name, wantName)
	}
	if cookie.Secure != secure {
		t.Errorf("%s: Secure = %t, want %t", what, cookie.Secure, secure)
	}
	if !cookie.HttpOnly {
		t.Errorf("%s: the cookie is not HttpOnly, so a script could read it", what)
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("%s: SameSite = %v, want Lax", what, cookie.SameSite)
	}
	if cookie.Path != "/" || cookie.Domain != "" || strings.Contains(header, "Domain") {
		t.Errorf("%s: Path = %q and Domain = %q, want / and none", what, cookie.Path, cookie.Domain)
	}
	// Either it lasts as long as the browser is open, or it is the instruction to delete it.
	deleted := cookie.Value == "" && cookie.MaxAge < 0
	if !deleted && (cookie.MaxAge != 0 || !cookie.Expires.IsZero()) {
		t.Errorf("%s: the cookie has an expiry, so it would outlive the browser session: %s", what, header)
	}
}

func TestSecurityEveryCookieTheSiteSetsIsTheHardenedSessionCookie(t *testing.T) {
	fixture := newSecurityFixture(t)
	seen := 0
	check := func(what string, response *httptest.ResponseRecorder) {
		for _, header := range response.Header().Values("Set-Cookie") {
			seen++
			checkCookie(t, what, header, true)
		}
	}

	for _, route := range fixture.everyRoute(t) {
		address := fixture.address(t, route.pattern)
		visitors := map[string]*http.Cookie{"signed out": nil}
		if route.method == http.MethodGet {
			visitors["a member"], visitors["an administrator"] = fixture.member, fixture.admin
		}
		for who, cookie := range visitors {
			check(route.method+" "+address+" "+who, fixture.answer(fromThisSite(t, route.method, address, nil, cookie)))
		}
	}
	check("signing in", send(t, fixture.routes, http.MethodPost, "/sign-in", credentials(seed.MemberEmail, testMemberPassword)))
	check("a change that leaves a message", send(t, fixture.routes, http.MethodPost, teamsPath+"/new", teamRequest(), fixture.admin))
	check("the page that shows the message", send(t, fixture.routes, http.MethodGet, teamsPath, nil, fixture.admin))
	check("signing out", send(t, fixture.routes, http.MethodPost, "/sign-out", url.Values{}, fixture.admin))
	if seen < 4 {
		t.Fatalf("only %d cookies were seen", seen)
	}

	// Without HTTPS, as on a developer's own machine, a browser would refuse both the
	// prefix and Secure, so they are the only two things that change.
	plain, _, _ := newSignInApplication(t, false)
	signedIn := send(t, plain, http.MethodPost, "/sign-in", credentials(seed.AdminEmail, testAdminPassword))
	signedOut := send(t, plain, http.MethodPost, "/sign-out", url.Values{}, sessionCookie(signedIn))
	for what, response := range map[string]*httptest.ResponseRecorder{"signing in without HTTPS": signedIn, "signing out without HTTPS": signedOut} {
		headers := response.Header().Values("Set-Cookie")
		if len(headers) != 1 {
			t.Fatalf("%s set %d cookies, want 1", what, len(headers))
		}
		checkCookie(t, what, headers[0], false)
	}
}

// A site on another subdomain can set a cookie called session for the whole domain. It
// cannot set one called __Host-session, so that is the only name the token is read from.
func TestSecurityTheSessionIsReadOnlyFromItsOwnCookie(t *testing.T) {
	fixture := newSecurityFixture(t)
	token := fixture.admin.Value

	elsewhere := map[string]func(request *http.Request){
		"a cookie without the prefix": func(request *http.Request) {
			request.Header.Set("Cookie", "session="+token)
		},
		"a cookie with another prefix": func(request *http.Request) {
			request.Header.Set("Cookie", "__Secure-session="+token)
		},
		"the address": func(request *http.Request) {
			request.URL.RawQuery = "__Host-session=" + token + "&session=" + token
		},
		"a header": func(request *http.Request) {
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("X-Session-Token", token)
		},
	}
	for name, place := range elsewhere {
		request := fromThisSite(t, http.MethodGet, "/", nil, nil)
		place(request)

		if response := fixture.answer(request); response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/sign-in" {
			t.Errorf("the token in %s: status = %d, want 303 to /sign-in", name, response.Code)
		}
	}

	if response := send(t, fixture.routes, http.MethodGet, "/", nil, fixture.admin); response.Code != http.StatusOK {
		t.Fatalf("the token in its own cookie: status = %d, want 200", response.Code)
	}
}

// An address answers the methods it was given and no other. The router sends a HEAD to
// the GET route, which is what a GET without its body is, so an address with a GET
// route has been given HEAD as well.
func TestSecurityNoAddressAnswersAMethodItWasNotGiven(t *testing.T) {
	fixture := newSecurityFixture(t)
	given := map[string][]string{}
	for _, route := range fixture.everyRoute(t) {
		given[route.pattern] = append(given[route.pattern], route.method)
		if route.method == http.MethodGet {
			given[route.pattern] = append(given[route.pattern], http.MethodHead)
		}
	}
	before := fixture.stored(t)

	asked := 0
	for pattern, methods := range given {
		address := fixture.address(t, pattern)
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect, "PROPFIND", "BREW"} {
			if slices.Contains(methods, method) {
				continue
			}
			asked++
			request := fromThisSite(t, method, address, url.Values{"name": {"Driver Services"}, "_method": {"POST"}}, fixture.admin)
			request.Header.Set("X-HTTP-Method-Override", "POST")

			response := fixture.answer(request)

			// An address such as /webhooks/validate-url also fits /webhooks/{id}, whose
			// page finds no webhook with that ID.
			if response.Code == http.StatusNotFound && strings.Contains(response.Body.String(), "Page not found") {
				continue
			}
			if response.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status = %d, want 405", method, address, response.Code)
			}
			if response.Body.Len() != 0 {
				t.Errorf("%s %s: the refusal has a body: %.80q", method, address, response.Body.String())
			}
		}
	}

	if asked == 0 {
		t.Fatal("no address was asked with a method it was not given")
	}
	if after := fixture.stored(t); after != before {
		t.Errorf("a request with a method the address was not given changed something: %s", whatChanged(before, after))
	}
	if len(fixture.sender.destinations) != 0 {
		t.Error("a request with a method the address was not given sent a test event")
	}

	// A form can also claim to be another method, in a field or a header. Nothing reads either.
	path := webhookPath(t, fixture.db, memberTeam, "dev01")
	disguised := fromThisSite(t, http.MethodGet, path+"/delete?_method=POST", nil, fixture.admin)
	disguised.Header.Set("X-HTTP-Method-Override", "POST")
	if response := fixture.answer(disguised); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<form") {
		t.Errorf("a GET that claims to be a POST: status = %d, want the page that asks for confirmation", response.Code)
	}
	if after := fixture.stored(t); after != before {
		t.Error("a GET that claims to be a POST deleted the webhook")
	}
}
