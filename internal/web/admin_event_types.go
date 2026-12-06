package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
)

const (
	eventTypesPath                = "/admin/event-types"
	maxEventCodeLength            = 50
	maxEventTypeDescriptionLength = 120
)

var (
	errEventCodeTaken   = errors.New("another event type already has the code")
	errEventTypeChanged = errors.New("the event type has changed since the form was drawn")
	errEventTypeKept    = errors.New("the event type is in use, has changed or has gone")
)

type eventTypeSummary struct {
	ID          int64
	Code        string
	Description string
	// Webhooks is how many webhooks are subscribed to the event type. It cannot be
	// deleted while there are any.
	Webhooks int64
}

type eventTypeListPage struct {
	Notice     string
	EventTypes []eventTypeSummary
}

type eventTypeForm struct {
	Code        string
	Description string
	Errors      validation.Errors
}

type eventTypeNewPage struct {
	Form eventTypeForm
}

type eventTypeEditPage struct {
	EventType eventTypeSummary
	// Version is the version of the event type the form was drawn from. It comes back
	// with the form, and the change is made only if the event type is still at it.
	Version int64
	// Conflict says someone else changed the event type first, so the form shows theirs.
	Conflict bool
	Form     eventTypeForm
}

type eventTypeDeletePage struct {
	EventType eventTypeSummary
	// Refused says a delete was asked for and not done, because the event type was no
	// longer as the confirmation page showed it. The page is then about the event type as
	// it is now.
	Refused bool
}

func eventTypeSummaryOf(row store.GetEventTypeUseRow) eventTypeSummary {
	return eventTypeSummary{ID: row.ID, Code: row.Code, Description: row.Description, Webhooks: row.Webhooks}
}

func (app *Application) eventTypeList(w http.ResponseWriter, r *http.Request) {
	rows, err := app.queries.ListEventTypeUse(r.Context())
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	page := eventTypeListPage{Notice: app.sessions.PopString(r.Context(), sessionNotice)}
	for _, row := range rows {
		page.EventTypes = append(page.EventTypes, eventTypeSummaryOf(store.GetEventTypeUseRow(row)))
	}
	app.render(w, r, http.StatusOK, "admin-event-types", page)
}

// eventTypeFor loads the event type in the address. When there is none it answers the
// request itself, with the 404 page, and returns false.
func (app *Application) eventTypeFor(w http.ResponseWriter, r *http.Request) (store.GetEventTypeUseRow, bool) {
	id, ok := addressID(r)
	if !ok {
		app.notFound(w, r)
		return store.GetEventTypeUseRow{}, false
	}

	row, err := app.queries.GetEventTypeUse(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		app.notFound(w, r)
		return store.GetEventTypeUseRow{}, false
	}
	if err != nil {
		app.serverError(w, r, err)
		return store.GetEventTypeUseRow{}, false
	}
	return row, true
}

// eventCodeProblem says what is wrong with a code, or "" when it may be used. A code is
// two words joined by one full stop, like payment.succeeded.
func eventCodeProblem(code string) string {
	if code == "" {
		return "Enter a code"
	}
	subject, event, found := strings.Cut(code, ".")
	if !found || !isEventWord(subject) || !isEventWord(event) {
		return "Code must be two words joined by a full stop, like payment.succeeded, using only lowercase letters and underscores"
	}
	// Every character left takes one byte, so the length in bytes is the length in characters.
	if len(code) > maxEventCodeLength {
		return "Code must be " + strconv.Itoa(maxEventCodeLength) + " characters or fewer"
	}
	return ""
}

// isEventWord reports whether a word starts with a lowercase letter and holds nothing but
// lowercase letters and underscores.
func isEventWord(word string) bool {
	if word == "" || word[0] == '_' {
		return false
	}
	for _, character := range word {
		if (character < 'a' || character > 'z') && character != '_' {
			return false
		}
	}
	return true
}

func eventTypeDescriptionProblem(description string) string {
	switch {
	case description == "":
		return "Enter a description"
	case utf8.RuneCountInString(description) > maxEventTypeDescriptionLength:
		return "Description must be " + strconv.Itoa(maxEventTypeDescriptionLength) + " characters or fewer"
	}
	return ""
}

func (app *Application) eventTypeNewForm(w http.ResponseWriter, r *http.Request) {
	app.render(w, r, http.StatusOK, "admin-event-type-new", eventTypeNewPage{})
}

func (app *Application) eventTypeCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}
	user, _ := userFrom(r.Context())

	form := eventTypeForm{
		Code:        strings.TrimSpace(r.PostForm.Get("code")),
		Description: strings.TrimSpace(r.PostForm.Get("description")),
	}
	if problem := eventCodeProblem(form.Code); problem != "" {
		form.Errors.Add("code", problem)
	}
	if problem := eventTypeDescriptionProblem(form.Description); problem != "" {
		form.Errors.Add("description", problem)
	}
	if form.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "admin-event-type-new", eventTypeNewPage{Form: form})
		return
	}

	var id int64
	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		created, err := queries.CreateEventType(r.Context(), store.CreateEventTypeParams{Code: form.Code, Description: form.Description})
		if errors.Is(err, sql.ErrNoRows) {
			return errEventCodeTaken
		}
		if err != nil {
			return fmt.Errorf("create event type: %w", err)
		}
		id = created

		entry := auditRecord(r, user, auditEventTypeCreated, entityEventType, id, auditedEventType{Code: form.Code})
		if err := queries.AddAuditEntry(r.Context(), entry); err != nil {
			return fmt.Errorf("record the new event type in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEventCodeTaken) {
		// The unique constraint is what decides this, so two people adding the same
		// event type at the same moment cannot both succeed.
		form.Errors.Add("code", "An event type with the code "+form.Code+" already exists")
		app.render(w, r, http.StatusConflict, "admin-event-type-new", eventTypeNewPage{Form: form})
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("event type created", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "event_type_id", id)
	app.sessions.Put(r.Context(), sessionNotice, "Event type "+form.Code+" added")
	http.Redirect(w, r, eventTypesPath, http.StatusSeeOther)
}

func (app *Application) eventTypeEditForm(w http.ResponseWriter, r *http.Request) {
	app.showEventTypeEditForm(w, r, http.StatusOK, false)
}

// showEventTypeEditForm draws the form from the event type as it is now. After a conflict
// that is the other person's version.
func (app *Application) showEventTypeEditForm(w http.ResponseWriter, r *http.Request, status int, conflict bool) {
	row, ok := app.eventTypeFor(w, r)
	if !ok {
		return
	}
	app.render(w, r, status, "admin-event-type-edit", eventTypeEditPage{
		EventType: eventTypeSummaryOf(row),
		Version:   row.Version,
		Conflict:  conflict,
		Form:      eventTypeForm{Description: row.Description},
	})
}

// eventTypeUpdate changes the description and nothing else. A code in the form is ignored:
// services that receive the event know it by that name.
func (app *Application) eventTypeUpdate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.eventTypeFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The form says which event type it was drawn from. The database gives the ID of a
	// deleted event type to the next one added, and that one starts at version 1 as well,
	// so the version alone cannot tell that the form was drawn from another event type.
	if r.PostForm.Get("code_was") != row.Code {
		app.showEventTypeEditForm(w, r, http.StatusConflict, true)
		return
	}

	// A version that is not a number becomes 0, which no event type has, so it is
	// answered like any other form that is out of date.
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)

	form := eventTypeForm{Description: strings.TrimSpace(r.PostForm.Get("description"))}
	if problem := eventTypeDescriptionProblem(form.Description); problem != "" {
		form.Errors.Add("description", problem)
		app.render(w, r, http.StatusUnprocessableEntity, "admin-event-type-edit", eventTypeEditPage{EventType: eventTypeSummaryOf(row), Version: version, Form: form})
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		changed, err := queries.UpdateEventTypeDescription(r.Context(), store.UpdateEventTypeDescriptionParams{
			Description: form.Description,
			ID:          row.ID,
			Version:     version,
		})
		if err != nil {
			return fmt.Errorf("update event type: %w", err)
		}
		if changed != 1 {
			return errEventTypeChanged
		}

		entry := auditRecord(r, user, auditEventTypeUpdated, entityEventType, row.ID, auditedEventType{Code: row.Code})
		if err := queries.AddAuditEntry(r.Context(), entry); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEventTypeChanged) {
		// What was typed is dropped on purpose. Keeping it beside the new version would
		// let a second click overwrite the other person's change without it being seen.
		app.showEventTypeEditForm(w, r, http.StatusConflict, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("event type changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "event_type_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Event type "+row.Code+" changed")
	http.Redirect(w, r, eventTypesPath, http.StatusSeeOther)
}

// eventTypeDeleteForm asks for confirmation, or says why the event type cannot be
// deleted. Nothing is deleted by following a link.
func (app *Application) eventTypeDeleteForm(w http.ResponseWriter, r *http.Request) {
	app.showEventTypeDeleteForm(w, r, false)
}

// showEventTypeDeleteForm draws the page from the event type as it is now. After a refused
// delete that is why it was refused: a webhook is subscribed to the event type, or it is
// not the event type the administrator was asked about. If it has gone, the answer is the
// 404 page.
func (app *Application) showEventTypeDeleteForm(w http.ResponseWriter, r *http.Request, refused bool) {
	row, ok := app.eventTypeFor(w, r)
	if !ok {
		return
	}
	status := http.StatusOK
	if refused {
		status = http.StatusConflict
	}
	app.render(w, r, status, "admin-event-type-delete", eventTypeDeletePage{EventType: eventTypeSummaryOf(row), Refused: refused})
}

func (app *Application) eventTypeDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	row, ok := app.eventTypeFor(w, r)
	if !ok {
		return
	}
	user, _ := userFrom(r.Context())

	// The confirmation page named an event type by its code. The database gives the ID of
	// a deleted event type to the next one added, so the event type with this ID may be
	// another one by now, and not what the administrator agreed to delete.
	if r.PostForm.Get("code") != row.Code {
		app.showEventTypeDeleteForm(w, r, true)
		return
	}

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The statement refuses an event type a webhook is subscribed to, and the
		// database refuses again through the subscription's foreign key.
		deleted, err := queries.DeleteEventType(r.Context(), store.DeleteEventTypeParams{ID: row.ID, Code: row.Code})
		if err != nil {
			return fmt.Errorf("delete event type: %w", err)
		}
		if deleted != 1 {
			return errEventTypeKept
		}

		entry := auditRecord(r, user, auditEventTypeDeleted, entityEventType, row.ID, auditedEventType{Code: row.Code})
		if err := queries.AddAuditEntry(r.Context(), entry); err != nil {
			return fmt.Errorf("record the deletion in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errEventTypeKept) {
		app.showEventTypeDeleteForm(w, r, true)
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("event type deleted", "request_id", requestIDFrom(r.Context()), "user_id", user.ID, "event_type_id", row.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Event type "+row.Code+" deleted")
	http.Redirect(w, r, eventTypesPath, http.StatusSeeOther)
}
