package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
)

const auditPageSize = 50

type auditAction struct {
	Code  string
	Label string
}

// auditActions is every action an entry can record, in the order the filter lists them,
// with the words the page uses for each.
var auditActions = []auditAction{
	{Code: auditWebhookCreated, Label: "Added a webhook"},
	{Code: auditWebhookUpdated, Label: "Changed a webhook"},
	{Code: auditWebhookDeleted, Label: "Deleted a webhook"},
	{Code: auditSecretViewed, Label: "Viewed a signing secret"},
	{Code: auditSecretRotated, Label: "Rotated a signing secret"},
	{Code: auditTestEventSent, Label: "Sent a test event"},
	{Code: auditEnvironmentCreated, Label: "Added an environment"},
	{Code: auditEnvironmentUpdated, Label: "Changed an environment"},
	{Code: auditEnvironmentDeleted, Label: "Deleted an environment"},
	{Code: auditEventTypeCreated, Label: "Added an event type"},
	{Code: auditEventTypeUpdated, Label: "Changed an event type"},
	{Code: auditEventTypeDeleted, Label: "Deleted an event type"},
	{Code: auditTeamCreated, Label: "Added a team"},
	{Code: auditTeamUpdated, Label: "Changed a team"},
	{Code: auditTeamDeleted, Label: "Deleted a team"},
	{Code: auditUserCreated, Label: "Added a user"},
	{Code: auditUserUpdated, Label: "Changed a user"},
	{Code: auditUserDeleted, Label: "Deleted a user"},
	{Code: auditUserPasswordReset, Label: "Reset a password"},
	{Code: auditUserPasswordChanged, Label: "Changed their own password"},
}

type auditOption struct {
	auditAction
	Selected bool
}

type auditLogEntry struct {
	When string
	// Timestamp is the time as it is stored, for the page's time element.
	Timestamp string
	// Who is the email address stored with the entry. It is empty only for an entry
	// written before addresses were stored, by an account that has since been deleted.
	Who       string
	Action    string
	Subject   string
	Address   string
	RequestID string
}

type auditLogPage struct {
	Entries  []auditLogEntry
	Options  []auditOption
	Filtered bool
	Total    int64
	First    int64
	Last     int64
	Page     int64
	Pages    int64
	Previous string
	Next     string
}

// auditLog lists what has been recorded, newest first. It only reads: nothing here can
// change or remove an entry.
func (app *Application) auditLog(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	page, isPage := pageNumber(query)
	action, isAction := auditFilter(query)
	if !isPage || !isAction {
		app.notFound(w, r)
		return
	}

	total, err := app.queries.CountAuditEntries(r.Context(), action)
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	pages := (total + auditPageSize - 1) / auditPageSize
	// The first page always exists, so that an empty log has somewhere to say it is empty.
	if page > max(pages, 1) {
		app.notFound(w, r)
		return
	}

	skip := (page - 1) * auditPageSize
	rows, err := app.queries.ListAuditEntries(r.Context(), store.ListAuditEntriesParams{Action: action, Skip: skip, PageSize: auditPageSize})
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	view := auditLogPage{
		Filtered: action != "",
		Total:    total,
		First:    skip + 1,
		Last:     skip + int64(len(rows)),
		Page:     page,
		Pages:    pages,
	}
	for _, known := range auditActions {
		view.Options = append(view.Options, auditOption{auditAction: known, Selected: known.Code == action})
	}
	for _, row := range rows {
		view.Entries = append(view.Entries, auditLogEntry{
			When:      displayTime(row.CreatedAt),
			Timestamp: row.CreatedAt,
			Who:       row.UserEmail,
			Action:    auditActionLabel(row.Action),
			Subject:   auditSubject(row.Entity, row.Detail),
			Address:   row.IPAddress.String,
			RequestID: row.RequestID.String,
		})
	}
	if page > 1 {
		view.Previous = auditLogAddress(page-1, action)
	}
	if page < pages {
		view.Next = auditLogAddress(page+1, action)
	}
	app.renderPageOrFragment(w, r, http.StatusOK, "admin-audit", "audit-entries", view)
}

// pageNumber reads the page from the address. No page means the first. Otherwise only one
// whole number above zero, written the plain way, is accepted: not 0, 01, +1 or 1.0.
func pageNumber(query url.Values) (int64, bool) {
	given, present := query["page"]
	if !present {
		return 1, true
	}
	if len(given) != 1 {
		return 0, false
	}
	page, err := strconv.ParseInt(given[0], 10, 64)
	if err != nil || page < 1 || strconv.FormatInt(page, 10) != given[0] {
		return 0, false
	}
	return page, true
}

// auditFilter reads the action to show from the address. None means every action. One
// that is not in the list is refused, so the query only ever sees a value from the list.
func auditFilter(query url.Values) (string, bool) {
	action := query.Get("action")
	if action == "" {
		return "", true
	}
	for _, known := range auditActions {
		if known.Code == action {
			return action, true
		}
	}
	return "", false
}

func auditLogAddress(page int64, action string) string {
	query := url.Values{}
	if action != "" {
		query.Set("action", action)
	}
	if page > 1 {
		query.Set("page", strconv.FormatInt(page, 10))
	}
	if len(query) == 0 {
		return "/admin/audit"
	}
	return "/admin/audit?" + query.Encode()
}

// auditActionLabel gives the words for an action. One the page does not know is shown as
// it was stored, so that an entry is never hidden for being unfamiliar.
func auditActionLabel(code string) string {
	for _, known := range auditActions {
		if known.Code == code {
			return known.Label
		}
	}
	return code
}

// auditSubject names what an entry is about, from the names stored with the entry. An
// entry it cannot read has no subject, and is still listed.
func auditSubject(entity, detail string) string {
	switch entity {
	case entityWebhook:
		var webhook auditedWebhook
		if err := json.Unmarshal([]byte(detail), &webhook); err != nil || webhook.Team == "" || webhook.Environment == "" {
			return ""
		}
		return webhook.Team + " webhook for " + webhook.Environment
	case entityEnvironment:
		var environment auditedEnvironment
		if err := json.Unmarshal([]byte(detail), &environment); err != nil || environment.Name == "" {
			return ""
		}
		return environmentSubject(environment)
	case entityEventType:
		var eventType auditedEventType
		if err := json.Unmarshal([]byte(detail), &eventType); err != nil {
			return ""
		}
		return eventType.Code
	case entityTeam:
		var team auditedTeam
		if err := json.Unmarshal([]byte(detail), &team); err != nil || team.Name == "" {
			return ""
		}
		if team.Was != "" && team.Was != team.Name {
			return team.Name + ", renamed from " + team.Was
		}
		return team.Name
	case entityUser:
		var user auditedUser
		if err := json.Unmarshal([]byte(detail), &user); err != nil || user.Email == "" {
			return ""
		}
		return userSubject(user)
	default:
		return ""
	}
}

// environmentSubject names an environment and says what an investigator most needs to
// know about it: a new name, and whether it is, became or stopped being production.
func environmentSubject(environment auditedEnvironment) string {
	subject := environment.Name
	was := environment.Was
	if was != nil && was.Name != environment.Name {
		subject += ", renamed from " + was.Name
	}
	switch {
	case was != nil && !was.IsProduction && environment.IsProduction:
		subject += ", now production"
	case was != nil && was.IsProduction && !environment.IsProduction:
		subject += ", no longer production"
	case environment.IsProduction:
		subject += ", production"
	}
	return subject
}

// displayTime turns a stored timestamp into one such as 1 December 2026, 16:04:34 UTC.
func displayTime(stored string) string {
	parsed, err := time.Parse(time.RFC3339, stored)
	if err != nil {
		return stored
	}
	return parsed.UTC().Format("2 January 2006, 15:04:05 UTC")
}
