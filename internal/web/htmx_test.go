package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/seed"
	"github.com/go-chi/chi/v5"
)

// sendHTMX makes one request as htmx does: the same as send, with the header htmx adds.
func sendHTMX(t *testing.T, routes http.Handler, method, target string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	request.Header.Set("HX-Request", "true")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}

	recorder := httptest.NewRecorder()
	routes.ServeHTTP(recorder, request)
	return recorder
}

// wholePage reports whether an answer is a page with the layout around it, and not one
// part of a page.
func wholePage(response *httptest.ResponseRecorder) bool {
	return strings.Contains(response.Body.String(), "<!DOCTYPE html>")
}

func TestIsHTMX(t *testing.T) {
	testCases := map[string]struct {
		headers map[string]string
		want    bool
	}{
		"a browser":                           {headers: nil, want: false},
		"htmx":                                {headers: map[string]string{"HX-Request": "true"}, want: true},
		"a value htmx never sends":            {headers: map[string]string{"HX-Request": "yes"}, want: false},
		"htmx asking for a page for Back":     {headers: map[string]string{"HX-Request": "true", "HX-History-Restore-Request": "true"}, want: false},
		"a page for Back, by its header only": {headers: map[string]string{"HX-History-Restore-Request": "true"}, want: false},
	}

	for name, testCase := range testCases {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks", nil)
		for header, value := range testCase.headers {
			request.Header.Set(header, value)
		}
		if got := isHTMX(request); got != testCase.want {
			t.Errorf("%s: isHTMX = %t, want %t", name, got, testCase.want)
		}
	}
}

// The expected settings are written out again here on purpose, as the Content Security
// Policy's are, so that a mistake in the layout cannot go unnoticed. They are read as
// JSON because that is how htmx reads them: if they did not parse, htmx would carry on
// with its defaults, which keep copies of pages in the browser's storage.
func TestHtmxIsSetUpToKeepNoPagesAndRunNoCode(t *testing.T) {
	page := get(t, newTestApplication(t, healthy).Routes(), "/sign-in").Body.String()

	_, rest, found := strings.Cut(page, `<meta name="htmx-config" content='`)
	settings, _, closed := strings.Cut(rest, `'>`)
	if !found || !closed {
		t.Fatal("the page has no settings for htmx")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(settings), &got); err != nil {
		t.Fatalf("htmx could not read its settings: %v", err)
	}

	want := map[string]any{
		"historyCacheSize":       float64(0),
		"refreshOnHistoryMiss":   true,
		"includeIndicatorStyles": false,
		"allowEval":              false,
		"allowScriptTags":        false,
		"selfRequestsOnly":       true,
		"responseHandling": []any{
			map[string]any{"code": "204", "swap": false},
			map[string]any{"code": "[23]..", "swap": true},
			map[string]any{"code": "429", "swap": true, "error": true},
			map[string]any{
				"code": "[45]..", "swap": true, "error": true,
				"target": "#main-content", "select": "#main-content", "swapOverride": "outerHTML show:window:top",
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("htmx settings = %v, want %v", got, want)
	}

	// An error page's main content replaces this page's, so every page needs one to replace.
	if strings.Count(page, ` id="main-content"`) != 1 {
		t.Error("the page does not have exactly one main-content for an error page to replace")
	}
}

// htmx has to work under the policy the site already had. The policy is written out here
// and not read from the constant, so that loosening the constant fails this test.
func TestHtmxAnswersCarryTheSamePolicyAsPages(t *testing.T) {
	const policy = "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	path := webhookPath(t, db, memberTeam, "dev01")

	answers := map[string]*httptest.ResponseRecorder{
		"a page":                send(t, routes, http.MethodGet, "/webhooks", nil, admin),
		"the list alone":        sendHTMX(t, routes, http.MethodGet, "/webhooks?environment=dev01", nil, admin),
		"audit entries alone":   sendHTMX(t, routes, http.MethodGet, auditPath, nil, admin),
		"a test event's result": sendHTMX(t, routes, http.MethodPost, path+"/test", url.Values{}, admin),
		"a URL check":           sendHTMX(t, routes, http.MethodPost, "/webhooks/validate-url", url.Values{"url": {"http://example.com"}}, admin),
		"htmx itself":           get(t, routes, app.staticPath+"/htmx.min.js"),
	}
	for name, answer := range answers {
		if answer.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", name, answer.Code)
		}
		if got := answer.Header().Get("Content-Security-Policy"); got != policy {
			t.Errorf("%s: Content-Security-Policy = %q, want %q", name, got, policy)
		}
	}
}

// Go tests cannot see what htmx does in a browser, and one thing these pages rely on is in
// its code but not in its documentation: that it moves the focus to an element marked
// autofocus in what it puts into a page. So a new version must not arrive unnoticed. Go
// through the browser checks with it, then change the number here.
func TestHtmxIsTheVersionThePagesWereCheckedWith(t *testing.T) {
	script, err := fs.ReadFile(embedded, "static/htmx.min.js")
	if err != nil {
		t.Fatalf("read htmx: %v", err)
	}
	if !bytes.Contains(script, []byte(`version:"2.0.11"`)) {
		t.Error("static/htmx.min.js is not htmx 2.0.11")
	}
}

func TestNoTemplateHasInlineScriptsStylesOrHandlers(t *testing.T) {
	checked := 0
	err := fs.WalkDir(embedded, "templates", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		source, err := fs.ReadFile(embedded, name)
		if err != nil {
			return err
		}
		checked++
		for _, problem := range inlineCode(string(source)) {
			t.Errorf("%s has %s", name, problem)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the templates: %v", err)
	}
	if checked == 0 {
		t.Fatal("no templates were checked")
	}
}

// A check that finds nothing proves nothing unless it is known to find what it looks for.
func TestTheTemplateCheckFindsInlineCode(t *testing.T) {
	refused := map[string]string{
		"a script written into the page":       `<script>alert(1)</script>`,
		"a script with an address and a body":  `<script src="/a.js">alert(1)</script>`,
		"a style element":                      `<style>p { color: red }</style>`,
		"a style attribute":                    `<p class="govuk-body" style="color: red">`,
		"a style attribute inside a condition": `<p{{ if .Page.Wide }} style="width: 100%"{{ end }}>`,
		"a style attribute with no quotes":     `<p style=color:red>`,
		"an event handler":                     `<button type="submit" onclick="send()">`,
		"an event handler in capitals":         `<BUTTON ONCLICK="send()">`,
		"hx-on with a colon":                   `<button hx-on:click="send()">`,
		"hx-on with a dash":                    `<button hx-on-click="send()">`,
		"hx-on for one of htmx's own events":   `<form hx-on::after-request="this.reset()">`,
		"data-hx-on":                           `<button data-hx-on:click="send()">`,
		"a javascript: address":                `<a href="javascript:send()">Send</a>`,
	}
	for name, source := range refused {
		if len(inlineCode(source)) == 0 {
			t.Errorf("%s was not found in %s", name, source)
		}
	}

	const allowed = `<script src="{{ .StaticPath }}/app.js"></script>
		<p class="one style only" data-style="plain" title="a > b">{{ if gt .Page.Total 1 }}onwards{{ end }}</p>
		<form method="post" hx-post="/webhooks/1/test" hx-sync="this:drop"><button type="submit">Send</button></form>`
	if problems := inlineCode(allowed); len(problems) != 0 {
		t.Errorf("found %v in a template that has none of them", problems)
	}
}

type htmlTag struct {
	name       string
	attributes []string
	// inside is the text that follows the tag, up to the next one.
	inside string
}

// inlineCode lists what a template has that the Content Security Policy blocks, or that
// would only work if the policy were loosened: a script or style written into the page, a
// style attribute, an event handler attribute, htmx's hx-on and a javascript: address.
func inlineCode(source string) []string {
	html := strings.ToLower(withoutActions(source))

	var problems []string
	if strings.Contains(html, "javascript:") {
		problems = append(problems, "a javascript: address")
	}
	for _, tag := range tagsIn(html) {
		if tag.name == "style" {
			problems = append(problems, "a style element")
		}
		if tag.name == "script" && (!slices.Contains(tag.attributes, "src") || strings.TrimSpace(tag.inside) != "") {
			problems = append(problems, "a script written into the page")
		}
		for _, attribute := range tag.attributes {
			switch {
			case attribute == "style":
				problems = append(problems, "a style attribute on <"+tag.name+">")
			case strings.HasPrefix(attribute, "on"):
				problems = append(problems, "the event handler "+attribute+" on <"+tag.name+">")
			case strings.HasPrefix(attribute, "hx-on"), strings.HasPrefix(attribute, "data-hx-on"):
				problems = append(problems, "the htmx event handler "+attribute+" on <"+tag.name+">")
			}
		}
	}
	return problems
}

// withoutActions removes the template's own instructions and leaves the HTML around them.
func withoutActions(source string) string {
	var html strings.Builder
	for {
		before, rest, found := strings.Cut(source, "{{")
		html.WriteString(before)
		if !found {
			return html.String()
		}
		_, source, _ = strings.Cut(rest, "}}")
	}
}

const htmlSpace = " \t\r\n"

// tagsIn reads the opening tags out of a piece of lower-case HTML. It is as careful as
// this check needs: it knows that a value in quotes can hold spaces and angle brackets.
func tagsIn(html string) []htmlTag {
	var tags []htmlTag
	for {
		_, after, found := strings.Cut(html, "<")
		if !found {
			return tags
		}
		html = after
		// A closing tag, a comment and the doctype do not start with a letter.
		if html == "" || html[0] < 'a' || html[0] > 'z' {
			continue
		}

		var tag htmlTag
		tag.name, html = upTo(html, htmlSpace+"/>")
		for {
			html = strings.TrimLeft(html, htmlSpace+"/")
			if html == "" || html[0] == '>' {
				break
			}
			var attribute string
			attribute, html = upTo(html, htmlSpace+"=>")
			tag.attributes = append(tag.attributes, attribute)

			html = strings.TrimLeft(html, htmlSpace)
			if value, isSet := strings.CutPrefix(html, "="); isSet {
				html = afterValue(strings.TrimLeft(value, htmlSpace))
			}
		}

		tag.inside, _, _ = strings.Cut(strings.TrimPrefix(html, ">"), "<")
		tags = append(tags, tag)
	}
}

// upTo splits text at the first of the characters that end a name.
func upTo(text, ends string) (name, rest string) {
	end := strings.IndexAny(text, ends)
	if end < 0 {
		return text, ""
	}
	return text[:end], text[end:]
}

// afterValue skips one attribute value, which is in quotes or runs to the next space.
func afterValue(html string) string {
	if strings.HasPrefix(html, `"`) || strings.HasPrefix(html, `'`) {
		_, after, _ := strings.Cut(html[1:], html[:1])
		return after
	}
	_, rest := upTo(html, htmlSpace+">")
	return rest
}

// An expired session must take the whole browser to the sign-in page. A redirect would be
// followed out of htmx's sight, and the sign-in page would land inside part of this one.
func TestEveryRouteSendsHtmxToTheSignInPageWhenNobodyIsSignedIn(t *testing.T) {
	app := newTestApplication(t, healthy)
	routes := app.Routes()

	public := map[string]bool{
		"GET /healthz":                 true,
		"GET " + app.staticPath + "/*": true,
		"GET /sign-in":                 true,
		"POST /sign-in":                true,
	}

	checked := 0
	walk := func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if public[method+" "+route] {
			return nil
		}
		checked++
		response := sendHTMX(t, routes, method, route, nil)
		if response.Code != http.StatusUnauthorized || response.Header().Get("HX-Redirect") != "/sign-in" {
			t.Errorf("%s %s from htmx without signing in: status = %d with HX-Redirect %q, want 401 to /sign-in", method, route, response.Code, response.Header().Get("HX-Redirect"))
		}
		if response.Header().Get("Location") != "" || response.Body.Len() != 0 {
			t.Errorf("%s %s from htmx without signing in: the answer has a redirect or a body for htmx to follow or show", method, route)
		}
		return nil
	}
	if err := chi.Walk(routes.(chi.Routes), walk); err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	if checked == 0 {
		t.Fatal("no routes were checked")
	}
}

// A user on a temporary password is sent to the page that changes it. From htmx that has
// to be the whole browser, or the password page would be put inside the list or the
// result the request was for.
func TestEveryRouteSendsHtmxToThePasswordPageWhenThePasswordMustBeChanged(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	cookie := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	requirePasswordChange(t, db, seed.MemberEmail)

	open := map[string]bool{
		"GET /healthz":                 true,
		"GET " + app.staticPath + "/*": true,
		"GET /sign-in":                 true,
		"POST /sign-in":                true,
		"GET /account/password":        true,
		"POST /account/password":       true,
		"GET /sign-out":                true,
		"POST /sign-out":               true,
	}

	checked := 0
	walk := func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if open[method+" "+route] {
			return nil
		}
		checked++
		response := sendHTMX(t, routes, method, route, nil, cookie)
		if response.Code != http.StatusForbidden || response.Header().Get("HX-Redirect") != passwordPath {
			t.Errorf("%s %s from htmx on a temporary password: status = %d with HX-Redirect %q, want 403 to %s", method, route, response.Code, response.Header().Get("HX-Redirect"), passwordPath)
		}
		if response.Header().Get("Location") != "" || response.Body.Len() != 0 {
			t.Errorf("%s %s from htmx on a temporary password: the answer has a redirect or a body for htmx to follow or show", method, route)
		}
		return nil
	}
	if err := chi.Walk(routes.(chi.Routes), walk); err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	if checked < 40 {
		t.Fatalf("%d routes were checked, want at least 40", checked)
	}

	// The page that changes the password is still reached, and is a whole page.
	response := sendHTMX(t, routes, http.MethodGet, passwordPath, nil, cookie)
	if response.Code != http.StatusOK || response.Header().Get("HX-Redirect") != "" {
		t.Errorf("the password page from htmx: status = %d with HX-Redirect %q, want 200 and none", response.Code, response.Header().Get("HX-Redirect"))
	}
}

func TestASessionThatEndsSendsHtmxToTheSignInPage(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	target := webhookPath(t, db, memberTeam, "dev01") + "/test"
	if _, err := db.ExecContext(t.Context(), "UPDATE sessions SET expiry = 1"); err != nil {
		t.Fatalf("expire the session: %v", err)
	}

	response := sendHTMX(t, routes, http.MethodPost, target, url.Values{}, member)

	if response.Code != http.StatusUnauthorized || response.Header().Get("HX-Redirect") != "/sign-in" {
		t.Errorf("status = %d with HX-Redirect %q, want 401 to /sign-in", response.Code, response.Header().Get("HX-Redirect"))
	}
	if len(sender.destinations) != 0 || testEvents(t, app) != 0 {
		t.Error("a test event was sent or recorded for someone who is not signed in")
	}
	// Asked for by htmx to put back a whole page, the answer is the ordinary redirect.
	restore := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks", nil)
	restore.Header.Set("HX-Request", "true")
	restore.Header.Set("HX-History-Restore-Request", "true")
	restore.AddCookie(member)
	restored := httptest.NewRecorder()
	routes.ServeHTTP(restored, restore)
	if restored.Code != http.StatusSeeOther || restored.Header().Get("Location") != "/sign-in" || restored.Header().Get("HX-Redirect") != "" {
		t.Errorf("a page for Back: status = %d to %q, want 303 to /sign-in", restored.Code, restored.Header().Get("Location"))
	}
}

// The headers htmx sends choose the form of an answer and nothing else. When the answer
// is a refusal there is only one form, so it must be the same page byte for byte.
func TestARefusalIsTheSamePageWithOrWithoutHtmx(t *testing.T) {
	app, db, logs := newWebhookApplication(t)
	sender := &fakeSender{delivery: delivered()}
	app.sender = sender
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	admin := signIn(t, routes, seed.AdminEmail, testAdminPassword)
	addAuditEntries(t, db, 3, "webhook.secret_viewed")

	testCases := map[string]struct {
		method     string
		target     string
		cookie     *http.Cookie
		wantStatus int
	}{
		"an environment that does not exist":      {method: http.MethodGet, target: "/webhooks?environment=nowhere", cookie: member, wantStatus: http.StatusNotFound},
		"the audit log, for a member":             {method: http.MethodGet, target: auditPath, cookie: member, wantStatus: http.StatusForbidden},
		"a page of the audit log there is not":    {method: http.MethodGet, target: auditPath + "?page=2", cookie: admin, wantStatus: http.StatusNotFound},
		"an action the audit log does not know":   {method: http.MethodGet, target: auditPath + "?action=webhook.exploded", cookie: admin, wantStatus: http.StatusNotFound},
		"a test event for another team's webhook": {method: http.MethodPost, target: webhookPath(t, db, otherTeam, "dev01") + "/test", cookie: member, wantStatus: http.StatusNotFound},
		"a test event for no webhook":             {method: http.MethodPost, target: "/webhooks/999999/test", cookie: admin, wantStatus: http.StatusNotFound},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			var form url.Values
			if testCase.method == http.MethodPost {
				form = url.Values{}
			}
			plain := send(t, routes, testCase.method, testCase.target, form, testCase.cookie)
			enhanced := sendHTMX(t, routes, testCase.method, testCase.target, form, testCase.cookie)

			if plain.Code != testCase.wantStatus || enhanced.Code != testCase.wantStatus {
				t.Errorf("status = %d without htmx and %d with it, want %d for both", plain.Code, enhanced.Code, testCase.wantStatus)
			}
			if !wholePage(enhanced) || enhanced.Body.String() != plain.Body.String() {
				t.Error("htmx was not sent the same whole page")
			}
			if strings.Contains(enhanced.Body.String(), "request-00") || strings.Contains(enhanced.Body.String(), otherTeamURLs[0]) {
				t.Error("the refusal shows what was refused")
			}
		})
	}

	if len(sender.destinations) != 0 || testEvents(t, app) != 0 {
		t.Error("a test event was sent or recorded")
	}
	// The member was refused the audit log once each way, and both were logged.
	if len(logLines(t, logs, "access denied")) != 2 {
		t.Error("the refusals were not logged the same with and without htmx")
	}
}

// Only the pages htmx improves look at its headers. Sent to any other page they change nothing.
func TestOtherPagesAnswerHtmxWithTheWholePage(t *testing.T) {
	app, db, _ := newWebhookApplication(t)
	routes := app.Routes()
	member := signIn(t, routes, seed.MemberEmail, testMemberPassword)
	path := webhookPath(t, db, memberTeam, "dev01")

	for _, target := range []string{"/", path, "/webhooks/new", path + "/edit", path + "/rotate-secret", "/sign-out"} {
		plain := send(t, routes, http.MethodGet, target, nil, member)
		enhanced := sendHTMX(t, routes, http.MethodGet, target, nil, member)

		if enhanced.Code != http.StatusOK || !wholePage(enhanced) || enhanced.Body.String() != plain.Body.String() {
			t.Errorf("%s: status = %d from htmx, want 200 with the same whole page", target, enhanced.Code)
		}
	}
}

func TestAPartOfAPageThatDoesNotExistDoesNotLeakDetails(t *testing.T) {
	app, logs := newLoggedApplication(t, healthy)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks", nil)

	app.renderFragment(recorder, request, http.StatusOK, "webhooks", "no-such-part", nil)

	if recorder.Code != http.StatusInternalServerError || strings.Contains(recorder.Body.String(), "no-such-part") {
		t.Errorf("status = %d, want 500 with no detail on the page", recorder.Code)
	}
	if len(logLines(t, logs, "request failed")) != 1 {
		t.Error("the failure was not logged once")
	}
}
