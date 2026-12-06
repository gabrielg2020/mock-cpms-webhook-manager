package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
)

const (
	usersPath  = "/admin/users"
	roleAdmin  = string(authz.RoleAdmin)
	roleMember = string(authz.RoleMember)

	temporaryPasswordLabel = "Temporary password"
)

var (
	errEmailTaken   = errors.New("another user already has the email address")
	errUserChanged  = errors.New("the user has changed since the form was drawn")
	errUserKept     = errors.New("the user has changed, has gone or may not be deleted")
	errPasswordKept = errors.New("the user has changed or has gone, so the password was not reset")
)

type userSummary struct {
	ID    int64
	Email string
	Name  string
	Role  string
	// Team is empty for an administrator, who has none.
	Team string
	// Locked says wrong passwords have locked the account, for now.
	Locked             bool
	MustChangePassword bool
	// Own says this is the account of the administrator looking at the page. It is only
	// for saying so: what they may do is decided by the three below.
	Own bool
	// What the administrator looking at the page may do to this user. The policy
	// refuses each of them for their own account.
	MayChangeRole    bool
	MayResetPassword bool
	MayDelete        bool
}

func (user userSummary) IsAdmin() bool {
	return user.Role == roleAdmin
}

type userListPage struct {
	Notice string
	Users  []userSummary
}

type userNewPage struct {
	Form userForm
}

type userEditPage struct {
	User userSummary
	// Version is the version of the user the form was drawn from. It comes back with the
	// form, and the change is made only if the user is still at it.
	Version int64
	// Conflict says someone else changed the user first, so the form shows theirs.
	Conflict bool
	Form     userForm
}

type userPasswordPage struct {
	User userSummary
	// Refused says a reset was asked for and not done, because the user was no longer the
	// one the page named.
	Refused bool
	Errors  validation.Errors
}

type userDeletePage struct {
	User userSummary
	// Refused says a delete was asked for and not done, because the user was no longer as
	// the confirmation page showed them.
	Refused bool
}

// userSummaryOf describes a user to the administrator looking at the page.
func userSummaryOf(row store.GetUserAccountRow, viewer currentUser, now time.Time) userSummary {
	// A time that cannot be read is the zero time, which is in the past: not locked.
	lockedUntil, _ := time.Parse(time.RFC3339, row.LockedUntil.String)
	target := authz.UserTarget{UserID: row.ID}

	return userSummary{
		ID:                 row.ID,
		Email:              row.Email,
		Name:               row.DisplayName,
		Role:               row.Role,
		Team:               row.TeamName.String,
		Locked:             now.Before(lockedUntil),
		MustChangePassword: row.MustChangePassword == 1,
		Own:                row.ID == viewer.ID,
		MayChangeRole:      authz.AllowedOnUser(viewer.Subject, authz.ChangeUserRole, target),
		MayResetPassword:   authz.AllowedOnUser(viewer.Subject, authz.ResetUserPassword, target),
		MayDelete:          authz.AllowedOnUser(viewer.Subject, authz.DeleteUser, target),
	}
}

func (app *Application) userList(w http.ResponseWriter, r *http.Request) {
	rows, err := app.queries.ListUsers(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	viewer, _ := userFrom(r.Context())

	page := userListPage{Notice: app.sessions.PopString(r.Context(), sessionNotice)}
	now := time.Now()
	for _, row := range rows {
		page.Users = append(page.Users, userSummaryOf(store.GetUserAccountRow(row), viewer, now))
	}
	app.render(w, r, http.StatusOK, "admin-users", page)
}

// userFor loads the user in the address. When there is none it answers the request
// itself, with the 404 page, and returns false.
func (app *Application) userFor(w http.ResponseWriter, r *http.Request) (store.GetUserAccountRow, bool) {
	id, ok := addressID(r)
	if !ok {
		app.notFound(w, r)
		return store.GetUserAccountRow{}, false
	}

	row, err := app.queries.GetUserAccount(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		app.notFound(w, r)
		return store.GetUserAccountRow{}, false
	}
	if err != nil {
		app.serverError(w, r, err)
		return store.GetUserAccountRow{}, false
	}
	return row, true
}

// userForAction loads the user in the address for an administrator who wants to do
// action to them. The policy refuses each action on the administrator's own account, and
// then this answers the request itself, with the 403 page, and returns false.
func (app *Application) userForAction(w http.ResponseWriter, r *http.Request, action authz.UserAction) (store.GetUserAccountRow, bool) {
	row, ok := app.userFor(w, r)
	if !ok {
		return store.GetUserAccountRow{}, false
	}

	viewer, _ := userFrom(r.Context())
	if !authz.AllowedOnUser(viewer.Subject, action, authz.UserTarget{UserID: row.ID}) {
		app.forbidden(w, r)
		return store.GetUserAccountRow{}, false
	}
	return row, true
}

func (app *Application) userNewForm(w http.ResponseWriter, r *http.Request) {
	teams, err := app.queries.ListTeams(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	app.render(w, r, http.StatusOK, "admin-user-new", userNewPage{Form: userForm{Teams: teamChoices(teams, 0)}})
}

func (app *Application) userCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}
	user, _ := userFrom(r.Context())

	teams, err := app.queries.ListTeams(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	// An address is stored in lower case, so it is written one way wherever it is shown.
	email := strings.ToLower(strings.TrimSpace(r.PostForm.Get("email")))
	var problems validation.Errors
	if problem := emailProblem(email); problem != "" {
		problems.Add("email", problem)
	}
	form := readUserForm(r.PostForm, teams)
	form.Email = email
	form.Errors = append(problems, form.Errors...)

	// The password is used as it was typed, and is never put back into the form.
	password := r.PostForm.Get("password")
	if problem := newPasswordProblem(temporaryPasswordLabel, password, email); problem != "" {
		form.Errors.Add("password", problem)
	}
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-user-new", userNewPage{Form: form})
		return
	}

	hash, ok := app.hashNewPassword(w, r, password)
	if !ok {
		return
	}

	var id int64
	err = app.inTransaction(r.Context(), func(queries store.Querier) error {
		created, err := queries.CreateUser(r.Context(), store.CreateUserParams{
			Email:        form.Email,
			DisplayName:  form.Name,
			PasswordHash: hash,
			Role:         form.Role,
			TeamID:       form.teamID(),
			SessionKey:   auth.NewSessionKey(),
		})
		if errors.Is(err, sql.ErrNoRows) {
			return errEmailTaken
		}
		if err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		id = created

		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditUserCreated, entityUser, id, form.audited(form.Email))); err != nil {
			return fmt.Errorf("record the new user in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEmailTaken) {
		// The unique email column is what decides this, so two people adding the same
		// user at the same moment cannot both succeed.
		form.Errors.Add("email", "A user with the email address "+form.Email+" already exists")
		app.render(w, r, http.StatusConflict, "admin-user-new", userNewPage{Form: form})
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("user created", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "account_id", id)
	app.sessions.Put(r.Context(), sessionNotice, "User "+form.Email+" added")
	http.Redirect(w, r, usersPath, http.StatusSeeOther)
}

func (app *Application) userEditForm(w http.ResponseWriter, r *http.Request) {
	app.showUserEditForm(w, r, http.StatusOK, false)
}

// showUserEditForm draws the form from the user as they are now. After a conflict that
// is the other person's version.
func (app *Application) showUserEditForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.userFor(w, r)
	if !ok {
		return
	}
	teams, err := app.queries.ListTeams(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	viewer, _ := userFrom(r.Context())

	summary := userSummaryOf(row, viewer, time.Now())
	app.render(w, r, status, "admin-user-edit", userEditPage{
		User:     summary,
		Version:  row.Version,
		Conflict: conflict,
		Form: userForm{
			Name:      row.DisplayName,
			Role:      row.Role,
			RoleFixed: !summary.MayChangeRole,
			Teams:     teamChoices(teams, row.TeamID.Int64),
		},
	})
}

func (app *Application) userUpdate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.userFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The form was drawn for a user. The database gives the ID of a deleted user to the
	// next one added, who starts at version 1 as the deleted one did, so the version
	// cannot say that the user with this ID is still the one the form was about. The
	// email address can, and a form drawn for somebody else is answered as out of date.
	if r.PostForm.Get("email") != row.Email {
		app.showUserEditForm(w, r, http.StatusConflict, true)
		return
	}

	teams, err := app.queries.ListTeams(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	summary := userSummaryOf(row, user, time.Now())

	// A version that is not a number becomes 0, which no user has, so it is answered
	// like any other form that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	var form userForm
	if summary.MayChangeRole {
		form = readUserForm(r.PostForm, teams)
	} else {
		// Nobody changes their own role, so their form does not ask for one. A request
		// that names another role was not made with the form.
		if asked := r.PostForm.Get("role"); asked != "" && asked != row.Role {
			app.forbidden(w, r)
			return
		}
		form = readOwnUserForm(r.PostForm, row)
	}
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-user-edit", userEditPage{User: summary, Version: version, Form: form})
		return
	}

	err = app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The form has to have been drawn from the user as they were read a moment ago,
		// and the statement below checks the version again as it writes. Together they
		// mean that what the audit entry says the user was is what they were.
		if version != row.Version {
			return errUserChanged
		}

		// The statement refuses a change to the role of the account making it, and one
		// that would leave no administrator, whatever was checked above.
		changed, err := queries.UpdateUser(r.Context(), store.UpdateUserParams{
			DisplayName:  form.Name,
			Role:         form.Role,
			TeamID:       form.teamID(),
			ID:           row.ID,
			Email:        row.Email,
			Version:      version,
			ActingUserID: user.ID,
		})
		if err != nil {
			return fmt.Errorf("update user: %w", err)
		}
		if changed != 1 {
			return errUserChanged
		}

		change := form.audited(row.Email)
		change.Was = &auditedUser{Name: row.DisplayName, Role: row.Role, Team: row.TeamName.String}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditUserUpdated, entityUser, row.ID, change)); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errUserChanged) {
		// What was typed is dropped on purpose. Keeping it beside the new version would
		// let a second click overwrite the other person's change without it being seen.
		app.showUserEditForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("user changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "account_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "User "+row.Email+" changed")
	http.Redirect(w, r, usersPath, http.StatusSeeOther)
}

func (app *Application) userPasswordForm(w http.ResponseWriter, r *http.Request) {
	app.showUserPasswordForm(w, r, http.StatusOK, userPasswordPage{})
}

// showUserPasswordForm draws the page from the user as they are now. The password field
// is always empty: what was typed is never sent back.
func (app *Application) showUserPasswordForm(w http.ResponseWriter, r *http.Request, status int, page userPasswordPage) {
	row, ok := app.userForAction(w, r, authz.ResetUserPassword)
	if !ok {
		return
	}
	viewer, _ := userFrom(r.Context())

	page.User = userSummaryOf(row, viewer, time.Now())
	app.render(w, r, status, "admin-user-password", page)
}

// userPasswordReset gives another user a temporary password. An administrator's own
// password is changed on their own page, which asks for the current one.
func (app *Application) userPasswordReset(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.userForAction(w, r, authz.ResetUserPassword)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The page named a user. The database gives the ID of a deleted user to the next one
	// added, so the user with this ID may be another one by now, and not the one whose
	// password the administrator meant to reset.
	if r.PostForm.Get("email") != row.Email {
		app.showUserPasswordForm(w, r, http.StatusConflict, userPasswordPage{Refused: true})
		return
	}

	password := r.PostForm.Get("password")
	if problem := newPasswordProblem(temporaryPasswordLabel, password, row.Email); problem != "" {
		var problems validation.Errors
		problems.Add("password", problem)
		app.showUserPasswordForm(w, r, http.StatusUnprocessableEntity, userPasswordPage{Errors: problems})
		return
	}

	hash, ok := app.hashNewPassword(w, r, password)
	if !ok {
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		reset, err := queries.ResetUserPassword(r.Context(), store.ResetUserPasswordParams{
			PasswordHash: hash,
			SessionKey:   auth.NewSessionKey(),
			ID:           row.ID,
			Email:        row.Email,
			ActingUserID: user.ID,
		})
		if err != nil {
			return fmt.Errorf("reset password: %w", err)
		}
		if reset != 1 {
			return errPasswordKept
		}

		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditUserPasswordReset, entityUser, row.ID, auditedUser{Email: row.Email})); err != nil {
			return fmt.Errorf("record the reset in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errPasswordKept) {
		app.showUserPasswordForm(w, r, http.StatusConflict, userPasswordPage{Refused: true})
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("user password reset", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "account_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Password reset for "+row.Email)
	http.Redirect(w, r, usersPath, http.StatusSeeOther)
}

// userDeleteForm asks for confirmation. Nothing is deleted by following a link.
func (app *Application) userDeleteForm(w http.ResponseWriter, r *http.Request) {
	app.showUserDeleteForm(w, r, false)
}

// showUserDeleteForm draws the page from the user as they are now. After a refused
// delete that is the user the administrator is asked about instead. If the user has
// gone, the answer is the 404 page.
func (app *Application) showUserDeleteForm(w http.ResponseWriter, r *http.Request, refused bool) {
	row, ok := app.userForAction(w, r, authz.DeleteUser)
	if !ok {
		return
	}
	viewer, _ := userFrom(r.Context())

	status := http.StatusOK
	if refused {
		status = http.StatusConflict
	}
	app.render(w, r, status, "admin-user-delete", userDeletePage{User: userSummaryOf(row, viewer, time.Now()), Refused: refused})
}

func (app *Application) userDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.userForAction(w, r, authz.DeleteUser)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The confirmation page named a user. The database gives the ID of a deleted user to
	// the next one added, so the user with this ID may be another one by now, and not
	// the one the administrator agreed to delete.
	if r.PostForm.Get("email") != row.Email {
		app.showUserDeleteForm(w, r, true)
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The statement refuses to delete the account making the request, and the last
		// administrator, whatever was checked above.
		deleted, err := queries.DeleteUser(r.Context(), store.DeleteUserParams{
			ID:           row.ID,
			Email:        row.Email,
			Version:      row.Version,
			ActingUserID: user.ID,
		})
		if err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		if deleted != 1 {
			return errUserKept
		}

		gone := auditedUser{Email: row.Email, Name: row.DisplayName, Role: row.Role, Team: row.TeamName.String}
		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditUserDeleted, entityUser, row.ID, gone)); err != nil {
			return fmt.Errorf("record the deletion in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errUserKept) {
		app.showUserDeleteForm(w, r, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("user deleted", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "account_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "User "+row.Email+" deleted")
	http.Redirect(w, r, usersPath, http.StatusSeeOther)
}

// userSubject names a user in the audit log and says what an investigator most needs to
// know: what the user could do after the action, and what they could do before it if
// that changed.
func userSubject(user auditedUser) string {
	subject := user.Email
	now := userStanding(user)
	if now != "" {
		subject += ", " + now
	}
	if user.Was == nil {
		return subject
	}
	if before := userStanding(*user.Was); before != now {
		subject += ", was " + before
	}
	if user.Was.Name != user.Name {
		subject += ", renamed from " + user.Was.Name
	}
	return subject
}

// userStanding is a user's role, with the team of a member. It is empty for an entry
// that does not record them, as one about a password does not.
func userStanding(user auditedUser) string {
	switch user.Role {
	case roleAdmin:
		return "administrator"
	case roleMember:
		return "member of " + user.Team
	default:
		return ""
	}
}
