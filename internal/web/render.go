package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// layout is the template that draws a whole page around a page's blocks.
const layout = "base.html"

// templateData is what every template receives. Page holds the values for one page.
type templateData struct {
	StaticPath string
	User       *currentUser
	Page       any
	// Fragment is true when the answer is one part of a page, which htmx puts into the
	// page already on screen.
	Fragment bool
}

// parseTemplates builds one template per page, each made of the shared layout, the partials and the page's blocks.
func parseTemplates(files fs.FS) (map[string]*template.Template, error) {
	pages, err := fs.Glob(files, "templates/pages/*.html")
	if err != nil {
		return nil, err
	}
	shared := []string{"templates/layouts/base.html"}
	partials, err := fs.Glob(files, "templates/partials/*.html")
	if err != nil {
		return nil, err
	}
	shared = append(shared, partials...)

	templates := make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		parsed, err := template.ParseFS(files, append(shared, page)...)
		if err != nil {
			return nil, err
		}

		templates[strings.TrimSuffix(path.Base(page), ".html")] = parsed
	}
	return templates, nil
}

func (app *Application) render(w http.ResponseWriter, r *http.Request, status int, page string, pageValues any) {
	app.renderTemplate(w, r, status, page, layout, pageValues)
}

// renderFragment answers with one named part of a page and nothing around it.
func (app *Application) renderFragment(w http.ResponseWriter, r *http.Request, status int, page, fragment string, pageValues any) {
	app.renderTemplate(w, r, status, page, fragment, pageValues)
}

// renderPageOrFragment answers with the whole page, or with one named part of it when
// htmx asked and will put that part into the page already on screen.
func (app *Application) renderPageOrFragment(w http.ResponseWriter, r *http.Request, status int, page, fragment string, pageValues any) {
	if isHTMX(r) {
		app.renderFragment(w, r, status, page, fragment, pageValues)
		return
	}
	app.render(w, r, status, page, pageValues)
}

func (app *Application) renderTemplate(w http.ResponseWriter, r *http.Request, status int, page, name string, pageValues any) {
	rendered, err := app.renderToBuffer(r, page, name, pageValues)
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	writePage(w, status, rendered)
}

// renderToBuffer builds the answer in memory, so a template error becomes a clean 500 and not half a page.
// name is the layout for a whole page, or the one part of the page to draw.
func (app *Application) renderToBuffer(r *http.Request, page, name string, pageValues any) (*bytes.Buffer, error) {
	parsed, ok := app.templates[page]
	if !ok {
		return nil, fmt.Errorf("template %q does not exist", page)
	}

	data := templateData{StaticPath: app.staticPath, Page: pageValues, Fragment: name != layout}
	if user, signedIn := userFrom(r.Context()); signedIn {
		data.User = &user
	}

	var buffer bytes.Buffer
	if err := parsed.ExecuteTemplate(&buffer, name, data); err != nil {
		return nil, err
	}
	return &buffer, nil
}

type problemPage struct {
	Heading string
	Detail  string
}

// problem is for a request the app refuses for a reason the user can do something about.
func (app *Application) problem(w http.ResponseWriter, r *http.Request, status int, heading, detail string) {
	app.render(w, r, status, "problem", problemPage{Heading: heading, Detail: detail})
}

// forbidden is for a signed-in user who asks for something their role does not allow.
func (app *Application) forbidden(w http.ResponseWriter, r *http.Request) {
	user, _ := userFrom(r.Context())
	app.logger.Warn("access denied",
		"request_id", requestIDFrom(r.Context()),
		"user_id", user.ID,
		"method", r.Method,
		"path", r.URL.Path,
	)
	app.problem(w, r, http.StatusForbidden, "You do not have permission to use this page", "If you think you should have access, ask an administrator.")
}

func writePage(w http.ResponseWriter, status int, rendered *bytes.Buffer) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = rendered.WriteTo(w)
}

type serverErrorPage struct {
	Reference string
}

// serverError is for errors the user cannot fix. The log gets the detail and the page gets
// only the request ID, which is what links the two.
func (app *Application) serverError(w http.ResponseWriter, r *http.Request, err error) {
	app.logger.Error("request failed",
		"request_id", requestIDFrom(r.Context()),
		"error", err,
		"method", r.Method,
		"path", r.URL.Path,
	)
	app.sendServerErrorPage(w, r)
}

func (app *Application) sendServerErrorPage(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFrom(r.Context())

	rendered, err := app.renderToBuffer(r, "server-error", layout, serverErrorPage{Reference: requestID})
	if err != nil {
		// The error page itself failed, so send plain text. Calling render here could loop forever.
		app.logger.Error("failed to render the server error page", "request_id", requestID, "error", err)
		http.Error(w, "Sorry, there is a problem with the service. Try again later.", http.StatusInternalServerError)
		return
	}
	writePage(w, http.StatusInternalServerError, rendered)
}
