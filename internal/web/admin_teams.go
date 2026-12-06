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
	teamsPath         = "/admin/teams"
	minTeamNameLength = 2
	maxTeamNameLength = 60
)

var (
	errTeamNameTaken = errors.New("another team already has the name")
	errTeamChanged   = errors.New("the team has changed since the form was drawn")
	errTeamKept      = errors.New("the team is in use, has changed or has gone")
)

type teamSummary struct {
	ID   int64
	Name string
	// Members and Webhooks are how many of each the team has. It cannot be deleted while
	// it has either.
	Members  int64
	Webhooks int64
}

func (team teamSummary) InUse() bool {
	return team.Members > 0 || team.Webhooks > 0
}

type teamListPage struct {
	Notice string
	Teams  []teamSummary
}

type teamForm struct {
	Name   string
	Errors validation.Errors
}

type teamNewPage struct {
	Form teamForm
}

type teamEditPage struct {
	Team teamSummary
	// Version is the version of the team the form was drawn from. It comes back with the
	// form, and the change is made only if the team is still at it.
	Version int64
	// Conflict says someone else changed the team first, so the form shows theirs.
	Conflict bool
	Form     teamForm
}

type teamDeletePage struct {
	Team teamSummary
	// Refused says a delete was asked for and not done, because the team was no longer
	// as the confirmation page showed it. The page is then about the team as it is now.
	Refused bool
}

func teamSummaryOf(row store.GetTeamUseRow) teamSummary {
	return teamSummary{ID: row.ID, Name: row.Name, Members: row.Members, Webhooks: row.Webhooks}
}

func (app *Application) teamList(w http.ResponseWriter, r *http.Request) {
	rows, err := app.queries.ListTeamUse(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	page := teamListPage{Notice: app.sessions.PopString(r.Context(), sessionNotice)}
	for _, row := range rows {
		page.Teams = append(page.Teams, teamSummaryOf(store.GetTeamUseRow(row)))
	}
	app.render(w, r, http.StatusOK, "admin-teams", page)
}

// teamFor loads the team in the address. When there is none it answers the request
// itself, with the 404 page, and returns false.
func (app *Application) teamFor(w http.ResponseWriter, r *http.Request) (store.GetTeamUseRow, bool) {
	id, ok := addressID(r)
	if !ok {
		app.notFound(w, r)
		return store.GetTeamUseRow{}, false
	}

	row, err := app.queries.GetTeamUse(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		app.notFound(w, r)
		return store.GetTeamUseRow{}, false
	}
	if err != nil {
		app.serverError(w, r, err)
		return store.GetTeamUseRow{}, false
	}
	return row, true
}

// readTeamForm reads the name with the spaces around it removed and each run of spaces
// inside it made one, so that two names cannot differ only in their spacing.
func readTeamForm(posted url.Values) teamForm {
	form := teamForm{Name: strings.Join(strings.Fields(posted.Get("name")), " ")}
	if problem := teamNameProblem(form.Name); problem != "" {
		form.Errors.Add("name", problem)
	}
	return form
}

// teamNameProblem says what is wrong with a name, or "" when it may be used. Only the
// letters a to z, numbers, spaces and hyphens are allowed, so that a name cannot hold a
// character that looks like another or cannot be seen, and pass for a different team's.
func teamNameProblem(name string) string {
	if name == "" {
		return "Enter a name"
	}
	for _, character := range name {
		if !isTeamLetterOrNumber(character) && character != ' ' && character != '-' {
			return "Name must only include letters a to z, numbers, spaces and hyphens"
		}
	}
	// Every character left takes one byte, so the length in bytes is the length in characters.
	if len(name) < minTeamNameLength || len(name) > maxTeamNameLength {
		return "Name must be between " + strconv.Itoa(minTeamNameLength) + " and " + strconv.Itoa(maxTeamNameLength) + " characters"
	}
	if !isTeamLetterOrNumber(rune(name[0])) {
		return "Name must start with a letter or number"
	}
	return ""
}

func isTeamLetterOrNumber(character rune) bool {
	isLower := character >= 'a' && character <= 'z'
	isUpper := character >= 'A' && character <= 'Z'
	isNumber := character >= '0' && character <= '9'
	return isLower || isUpper || isNumber
}

func (app *Application) teamNewForm(w http.ResponseWriter, r *http.Request) {
	app.render(w, r, http.StatusOK, "admin-team-new", teamNewPage{})
}

func (app *Application) teamCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}
	user, _ := userFrom(r.Context())

	form := readTeamForm(r.PostForm)
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-team-new", teamNewPage{Form: form})
		return
	}

	var id int64
	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		created, err := queries.CreateTeam(r.Context(), form.Name)
		if errors.Is(err, sql.ErrNoRows) {
			return errTeamNameTaken
		}
		if err != nil {
			return fmt.Errorf("create team: %w", err)
		}
		id = created

		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditTeamCreated, entityTeam, id, auditedTeam{Name: form.Name})); err != nil {
			return fmt.Errorf("record the new team in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errTeamNameTaken) {
		// The unique index is what decides this, so two people adding the same team at
		// the same moment cannot both succeed.
		form.Errors.Add("name", "A team called "+form.Name+" already exists")
		app.render(w, r, http.StatusConflict, "admin-team-new", teamNewPage{Form: form})
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("team created", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "team_id", id)
	app.sessions.Put(r.Context(), sessionNotice, "Team "+form.Name+" added")
	http.Redirect(w, r, teamsPath, http.StatusSeeOther)
}

func (app *Application) teamEditForm(w http.ResponseWriter, r *http.Request) {
	app.showTeamEditForm(w, r, http.StatusOK, false)
}

// showTeamEditForm draws the form from the team as it is now. After a conflict that is
// the other person's version.
func (app *Application) showTeamEditForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.teamFor(w, r)
	if !ok {
		return
	}
	app.render(w, r, status, "admin-team-edit", teamEditPage{
		Team:     teamSummaryOf(row),
		Version:  row.Version,
		Conflict: conflict,
		Form:     teamForm{Name: row.Name},
	})
}

func (app *Application) teamUpdate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.teamFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The form says which team it was drawn from. The database gives the ID of a deleted
	// team to the next one added, and that one starts at version 1 as well, so the version
	// alone cannot tell that the form was drawn from another team.
	if r.PostForm.Get("name_was") != row.Name {
		app.showTeamEditForm(w, r, http.StatusConflict, true)
		return
	}

	// A version that is not a number becomes 0, which no team has, so it is answered
	// like any other form that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	form := readTeamForm(r.PostForm)
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-team-edit", teamEditPage{Team: teamSummaryOf(row), Version: version, Form: form})
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The form has to have been drawn from the team as it was read a moment ago, and
		// the statement below checks the version again as it writes. Together they mean
		// that the name the audit entry says the team had is the name it had.
		if version != row.Version {
			return errTeamChanged
		}

		// A team is not in the way of its own name, so its capitals can be changed.
		named, err := queries.GetTeamByName(r.Context(), form.Name)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("look for a team with the name: %w", err)
		}
		if err == nil && named.ID != row.ID {
			return errTeamNameTaken
		}

		changed, err := queries.UpdateTeam(r.Context(), store.UpdateTeamParams{Name: form.Name, ID: row.ID, Version: version})
		if err != nil {
			return fmt.Errorf("update team: %w", err)
		}
		if changed != 1 {
			return errTeamChanged
		}

		change := auditedTeam{Name: form.Name, Was: row.Name}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditTeamUpdated, entityTeam, row.ID, change)); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errTeamNameTaken) {
		form.Errors.Add("name", "A team called "+form.Name+" already exists")
		app.render(w, r, http.StatusConflict, "admin-team-edit", teamEditPage{Team: teamSummaryOf(row), Version: version, Form: form})
		return
	}
	if errors.Is(err, errTeamChanged) {
		// What was typed is dropped on purpose. Keeping it beside the new version would
		// let a second click overwrite the other person's change without it being seen.
		app.showTeamEditForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("team changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "team_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Team "+form.Name+" changed")
	http.Redirect(w, r, teamsPath, http.StatusSeeOther)
}

// teamDeleteForm asks for confirmation, or says why the team cannot be deleted. Nothing
// is deleted by following a link.
func (app *Application) teamDeleteForm(w http.ResponseWriter, r *http.Request) {
	app.showTeamDeleteForm(w, r, false)
}

// showTeamDeleteForm draws the page from the team as it is now. After a refused delete
// that is why it was refused: the team has a member or a webhook, or is not the team the
// administrator was asked about. If it has gone, the answer is the 404 page.
func (app *Application) showTeamDeleteForm(w http.ResponseWriter, r *http.Request, refused bool) {
	row, ok := app.teamFor(w, r)
	if !ok {
		return
	}
	status := http.StatusOK
	if refused {
		status = http.StatusConflict
	}
	app.render(w, r, status, "admin-team-delete", teamDeletePage{Team: teamSummaryOf(row), Refused: refused})
}

func (app *Application) teamDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.teamFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The confirmation page named a team. The database gives the ID of a deleted team to
	// the next one added, so the team with this ID may be another one by now, or the
	// same one renamed. Either way it is not what the administrator agreed to delete.
	if r.PostForm.Get("name") != row.Name {
		app.showTeamDeleteForm(w, r, true)
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The statement refuses a team with a member or a webhook, and the database
		// refuses again through their foreign keys.
		deleted, err := queries.DeleteTeam(r.Context(), store.DeleteTeamParams{ID: row.ID, Name: row.Name, Version: row.Version})
		if err != nil {
			return fmt.Errorf("delete team: %w", err)
		}
		if deleted != 1 {
			return errTeamKept
		}

		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditTeamDeleted, entityTeam, row.ID, auditedTeam{Name: row.Name})); err != nil {
			return fmt.Errorf("record the deletion in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errTeamKept) {
		app.showTeamDeleteForm(w, r, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("team deleted", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "team_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Team "+row.Name+" deleted")
	http.Redirect(w, r, teamsPath, http.StatusSeeOther)
}
