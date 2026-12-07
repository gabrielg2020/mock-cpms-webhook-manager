package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
)

const (
	environmentsPath         = "/admin/environments"
	maxEnvironmentNameLength = 20
	maxEnvironmentPosition   = 999
)

var (
	errEnvironmentNameTaken = errors.New("another environment already has the name")
	errEnvironmentChanged   = errors.New("the environment has changed since the form was drawn")
	errEnvironmentKept      = errors.New("the environment is in use, has changed or has gone")
)

type environmentSummary struct {
	ID           int64
	Name         string
	IsProduction bool
	Position     int64
	// Webhooks is how many webhooks are in the environment. It cannot be deleted while
	// there are any.
	Webhooks int64
}

type environmentListPage struct {
	Notice       string
	Environments []environmentSummary
}

// environmentForm holds the fields that adding and changing an environment share.
type environmentForm struct {
	Name string
	// Production is "1", "0", or "" while nothing has been chosen.
	Production string
	// Position is what was typed, and position the number it stands for.
	Position string
	position int64
	Errors   validation.Errors
}

type environmentNewPage struct {
	Form environmentForm
}

type environmentEditPage struct {
	Environment environmentSummary
	// Version is the version of the environment the form was drawn from. It comes back
	// with the form, and the change is made only if the environment is still at it.
	Version int64
	// Conflict says someone else changed the environment first, so the form shows theirs.
	Conflict bool
	Form     environmentForm
}

type environmentDeletePage struct {
	Environment environmentSummary
	// Refused says a delete was asked for and not done, because the environment was no
	// longer as the confirmation page showed it. The page is then about the environment
	// as it is now.
	Refused bool
}

func environmentSummaryOf(row store.GetEnvironmentUseRow) environmentSummary {
	return environmentSummary{
		ID:           row.ID,
		Name:         row.Name,
		IsProduction: row.IsProduction == 1,
		Position:     row.SortOrder,
		Webhooks:     row.Webhooks,
	}
}

func (app *Application) environmentList(w http.ResponseWriter, r *http.Request) {
	rows, err := app.queries.ListEnvironmentUse(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	page := environmentListPage{Notice: app.sessions.PopString(r.Context(), sessionNotice)}
	for _, row := range rows {
		page.Environments = append(page.Environments, environmentSummaryOf(store.GetEnvironmentUseRow(row)))
	}
	app.render(w, r, http.StatusOK, "admin-environments", page)
}

// environmentFor loads the environment in the address. When there is none it answers the
// request itself, with the 404 page, and returns false.
func (app *Application) environmentFor(w http.ResponseWriter, r *http.Request) (store.GetEnvironmentUseRow, bool) {
	id, ok := addressID(r)
	if !ok {
		app.notFound(w, r)
		return store.GetEnvironmentUseRow{}, false
	}

	row, err := app.queries.GetEnvironmentUse(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		app.notFound(w, r)
		return store.GetEnvironmentUseRow{}, false
	}
	if err != nil {
		app.serverError(w, r, err)
		return store.GetEnvironmentUseRow{}, false
	}
	return row, true
}

// readEnvironmentForm reads the fields and reports what is wrong with them, in page order.
func readEnvironmentForm(posted url.Values) environmentForm {
	form := environmentForm{
		Name:       strings.TrimSpace(posted.Get("name")),
		Production: posted.Get("production"),
		Position:   strings.TrimSpace(posted.Get("position")),
	}

	if problem := environmentNameProblem(form.Name); problem != "" {
		form.Errors.Add("name", problem)
	}
	if form.Production != "1" && form.Production != "0" {
		form.Production = ""
		form.Errors.Add("production", "Select whether this is a production environment")
	}

	position, err := strconv.ParseInt(form.Position, 10, 64)
	switch {
	case form.Position == "":
		form.Errors.Add("position", "Enter a position")
	case err != nil:
		form.Errors.Add("position", "Position must be a whole number, like 3")
	case position < 1 || position > maxEnvironmentPosition:
		form.Errors.Add("position", "Position must be between 1 and "+strconv.Itoa(maxEnvironmentPosition))
	}
	form.position = position
	return form
}

// environmentNameProblem says what is wrong with a name, or "" when it may be used. Only
// lowercase letters, numbers and hyphens are allowed, so that two environments cannot
// have names that look the same and are not, as prod and Prod would.
func environmentNameProblem(name string) string {
	if name == "" {
		return "Enter a name"
	}
	for _, character := range name {
		isLetter := character >= 'a' && character <= 'z'
		isNumber := character >= '0' && character <= '9'
		if !isLetter && !isNumber && character != '-' {
			return "Name must only include lowercase letters, numbers and hyphens"
		}
	}
	// Every character left takes one byte, so the length in bytes is the length in characters.
	if len(name) < 2 || len(name) > maxEnvironmentNameLength {
		return "Name must be between 2 and " + strconv.Itoa(maxEnvironmentNameLength) + " characters"
	}
	if name[0] < 'a' || name[0] > 'z' {
		return "Name must start with a letter"
	}
	return ""
}

func (form environmentForm) productionFlag() int64 {
	if form.Production == "1" {
		return 1
	}
	return 0
}

func (app *Application) environmentNewForm(w http.ResponseWriter, r *http.Request) {
	next, err := app.queries.NextEnvironmentPosition(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	app.render(w, r, http.StatusOK, "admin-environment-new", environmentNewPage{Form: environmentForm{Position: strconv.FormatInt(next, 10)}})
}

func (app *Application) environmentCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}
	user, _ := userFrom(r.Context())

	form := readEnvironmentForm(r.PostForm)
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-environment-new", environmentNewPage{Form: form})
		return
	}

	var id int64
	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		created, err := queries.CreateEnvironment(r.Context(), store.CreateEnvironmentParams{
			Name:         form.Name,
			IsProduction: form.productionFlag(),
			SortOrder:    form.position,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return errEnvironmentNameTaken
		}
		if err != nil {
			return fmt.Errorf("create environment: %w", err)
		}
		id = created

		added := auditedEnvironment{Name: form.Name, IsProduction: form.productionFlag() == 1}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditEnvironmentCreated, entityEnvironment, id, added)); err != nil {
			return fmt.Errorf("record the new environment in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEnvironmentNameTaken) {
		// The unique constraint is what decides this, so two people adding the same
		// environment at the same moment cannot both succeed.
		form.Errors.Add("name", "An environment called "+form.Name+" already exists")
		app.render(w, r, http.StatusConflict, "admin-environment-new", environmentNewPage{Form: form})
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("environment created", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "environment_id", id)
	app.sessions.Put(r.Context(), sessionNotice, "Environment "+form.Name+" added")
	http.Redirect(w, r, environmentsPath, http.StatusSeeOther)
}

func (app *Application) environmentEditForm(w http.ResponseWriter, r *http.Request) {
	app.showEnvironmentEditForm(w, r, http.StatusOK, false)
}

// showEnvironmentEditForm draws the form from the environment as it is now. After a
// conflict that is the other person's version.
func (app *Application) showEnvironmentEditForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.environmentFor(w, r)
	if !ok {
		return
	}
	app.render(w, r, status, "admin-environment-edit", environmentEditPage{
		Environment: environmentSummaryOf(row),
		Version:     row.Version,
		Conflict:    conflict,
		Form: environmentForm{
			Name:       row.Name,
			Production: strconv.FormatInt(row.IsProduction, 10),
			Position:   strconv.FormatInt(row.SortOrder, 10),
		},
	})
}

func (app *Application) environmentUpdate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.environmentFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The form says which environment it was drawn from. The database gives the ID of a
	// deleted environment to the next one added, and that one starts at version 1 as well,
	// so the version alone cannot tell that the form was drawn from another environment.
	if r.PostForm.Get("name_was") != row.Name {
		app.showEnvironmentEditForm(w, r, http.StatusConflict, true)
		return
	}

	// A version that is not a number becomes 0, which no environment has, so it is
	// answered like any other form that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	form := readEnvironmentForm(r.PostForm)
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-environment-edit", environmentEditPage{Environment: environmentSummaryOf(row), Version: version, Form: form})
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The form has to have been drawn from the environment as it was read a moment
		// ago, and the statement below checks the version again as it writes. Together
		// they mean that what the audit entry says the environment was is what it was.
		if version != row.Version {
			return errEnvironmentChanged
		}

		named, err := queries.GetEnvironmentByName(r.Context(), form.Name)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("look for an environment with the name: %w", err)
		}
		if err == nil && named.ID != row.ID {
			return errEnvironmentNameTaken
		}

		changed, err := queries.UpdateEnvironment(r.Context(), store.UpdateEnvironmentParams{
			Name:         form.Name,
			IsProduction: form.productionFlag(),
			SortOrder:    form.position,
			ID:           row.ID,
			Version:      version,
		})
		if err != nil {
			return fmt.Errorf("update environment: %w", err)
		}
		if changed != 1 {
			return errEnvironmentChanged
		}

		change := auditedEnvironment{
			Name:         form.Name,
			IsProduction: form.productionFlag() == 1,
			Was:          &auditedEnvironment{Name: row.Name, IsProduction: row.IsProduction == 1},
		}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditEnvironmentUpdated, entityEnvironment, row.ID, change)); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEnvironmentNameTaken) {
		form.Errors.Add("name", "An environment called "+form.Name+" already exists")
		app.render(w, r, http.StatusConflict, "admin-environment-edit", environmentEditPage{Environment: environmentSummaryOf(row), Version: version, Form: form})
		return
	}
	if errors.Is(err, errEnvironmentChanged) {
		// What was typed is dropped on purpose. Keeping it beside the new version would
		// let a second click overwrite the other person's change without it being seen.
		app.showEnvironmentEditForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("environment changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "environment_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Environment "+form.Name+" changed")
	http.Redirect(w, r, environmentsPath, http.StatusSeeOther)
}

// environmentDeleteForm asks for confirmation, or says why the environment cannot be
// deleted. Nothing is deleted by following a link.
func (app *Application) environmentDeleteForm(w http.ResponseWriter, r *http.Request) {
	app.showEnvironmentDeleteForm(w, r, false)
}

// showEnvironmentDeleteForm draws the page from the environment as it is now. After a
// refused delete that is why it was refused: the environment has a webhook in it, or is not
// the environment the administrator was asked about. If it has gone, the answer is the 404 page.
func (app *Application) showEnvironmentDeleteForm(w http.ResponseWriter, r *http.Request, refused bool) {
	row, ok := app.environmentFor(w, r)
	if !ok {
		return
	}
	status := http.StatusOK
	if refused {
		status = http.StatusConflict
	}
	app.render(w, r, status, "admin-environment-delete", environmentDeletePage{Environment: environmentSummaryOf(row), Refused: refused})
}

func (app *Application) environmentDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.environmentFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The confirmation page named an environment. The database gives the ID of a deleted
	// environment to the next one added, so the environment with this ID may be another one
	// by now, or the same one renamed. Either way it is not what the administrator agreed
	// to delete.
	if r.PostForm.Get("name") != row.Name {
		app.showEnvironmentDeleteForm(w, r, true)
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The statement refuses an environment with a webhook in it, and the database
		// refuses again through the webhook's foreign key.
		deleted, err := queries.DeleteEnvironment(r.Context(), store.DeleteEnvironmentParams{ID: row.ID, Name: row.Name, Version: row.Version})
		if err != nil {
			return fmt.Errorf("delete environment: %w", err)
		}
		if deleted != 1 {
			return errEnvironmentKept
		}

		removed := auditedEnvironment{Name: row.Name, IsProduction: row.IsProduction == 1}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditEnvironmentDeleted, entityEnvironment, row.ID, removed)); err != nil {
			return fmt.Errorf("record the deletion in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEnvironmentKept) {
		app.showEnvironmentDeleteForm(w, r, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("environment deleted", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "environment_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Environment "+row.Name+" deleted")
	http.Redirect(w, r, environmentsPath, http.StatusSeeOther)
}
