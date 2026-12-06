package web

import (
	"database/sql"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
)

const (
	// The longest an email address can be and still be delivered to, and the longest the
	// part before its @ and each part of its host name can be.
	maxEmailLength       = 254
	maxEmailNameLength   = 64
	maxEmailHostPart     = 63
	maxDisplayNameLength = 80
)

// userForm holds the fields that adding and changing a user share. Email is only asked
// for when a user is added, because it cannot be changed afterwards.
type userForm struct {
	Email string
	Name  string
	// Role is "admin", "member", or "" while nothing has been chosen.
	Role string
	// RoleFixed says the form does not ask for a role or a team.
	RoleFixed bool
	Teams     []teamChoice
	Errors    validation.Errors
	// team is the team chosen for a member. An administrator has none.
	team store.Team
}

func teamChoices(teams []store.Team, chosen int64) []teamChoice {
	choices := make([]teamChoice, 0, len(teams))
	for _, team := range teams {
		choices = append(choices, teamChoice{ID: team.ID, Name: team.Name, Selected: team.ID == chosen})
	}
	return choices
}

// cleanName removes the spaces around a name and makes each run of spaces inside it one.
func cleanName(typed string) string {
	return strings.Join(strings.Fields(typed), " ")
}

// readUserForm reads the name, the role and, for a member, the team, and reports what is
// wrong with them in page order.
func readUserForm(posted url.Values, teams []store.Team) userForm {
	form := userForm{Name: cleanName(posted.Get("name")), Role: posted.Get("role")}
	if problem := displayNameProblem(form.Name); problem != "" {
		form.Errors.Add("name", problem)
	}

	switch form.Role {
	case roleAdmin:
		// An administrator has no team. A team sent with the form is not an error,
		// because the browser sends the team field even while the page hides it.
	case roleMember:
		var found bool
		if form.team, found = findTeam(teams, posted.Get("team")); !found {
			form.Errors.Add("team", "Select a team")
		}
	default:
		form.Role = ""
		form.Errors.Add("role", "Select a role")
	}

	form.Teams = teamChoices(teams, form.team.ID)
	return form
}

// readOwnUserForm reads the form an administrator is given for their own account, which
// asks only for the name. The role stays as it is.
func readOwnUserForm(posted url.Values, row store.GetUserAccountRow) userForm {
	form := userForm{
		Name:      cleanName(posted.Get("name")),
		Role:      row.Role,
		RoleFixed: true,
		team:      store.Team{ID: row.TeamID.Int64, Name: row.TeamName.String},
	}
	if problem := displayNameProblem(form.Name); problem != "" {
		form.Errors.Add("name", problem)
	}
	return form
}

// audited is the user as the form would leave them, for the audit log.
func (form userForm) audited(email string) auditedUser {
	user := auditedUser{Email: email, Name: form.Name, Role: form.Role}
	if form.Role == roleMember {
		user.Team = form.team.Name
	}
	return user
}

func (form userForm) teamID() sql.NullInt64 {
	return sql.NullInt64{Int64: form.team.ID, Valid: form.team.ID != 0}
}

// displayNameProblem says what is wrong with a person's name, or "" when it may be used.
// Letters of any alphabet are allowed, because it is a name and nothing is decided by it.
// What is not allowed is anything that cannot be seen or that is not part of a name.
func displayNameProblem(name string) string {
	if name == "" {
		return "Enter a name"
	}
	if utf8.RuneCountInString(name) > maxDisplayNameLength {
		return "Name must be " + strconv.Itoa(maxDisplayNameLength) + " characters or less"
	}
	// The marks a name may have: a space, an apostrophe, a hyphen and a full stop. There
	// are two apostrophes, the plain one and the curly one that a phone types.
	const nameMarks = " '\U00002019-."
	for _, character := range name {
		isLetterOrNumber := unicode.IsLetter(character) || unicode.IsMark(character) || unicode.IsDigit(character)
		if !isLetterOrNumber && !strings.ContainsRune(nameMarks, character) {
			return "Name must only include letters, numbers, spaces, apostrophes, hyphens and full stops"
		}
	}
	return ""
}

// emailProblem says what is wrong with an email address, or "" when it may be used. It
// checks the shape: a name, one @, and a host name of at least two parts. Only the
// letters a to z, numbers and a few marks are allowed, so that an address cannot hold a
// character that looks like another or cannot be seen, and pass for a different user's.
func emailProblem(email string) string {
	if email == "" {
		return "Enter an email address"
	}
	if len(email) > maxEmailLength {
		return "Email address must be " + strconv.Itoa(maxEmailLength) + " characters or less"
	}
	name, host, found := strings.Cut(email, "@")
	if !found || !isEmailName(name) || !isEmailHost(host) {
		return "Enter an email address in the correct format, like name@example.com"
	}
	return ""
}

// isEmailName checks the part of an email address before the @: letters, numbers and
// the marks . _ % + -, with a full stop only between two other characters.
func isEmailName(name string) bool {
	if name == "" || len(name) > maxEmailNameLength {
		return false
	}
	for _, character := range name {
		if !isEmailLetterOrNumber(character) && !strings.ContainsRune("._%+-", character) {
			return false
		}
	}
	return !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".") && !strings.Contains(name, "..")
}

// isEmailHost checks the part of an email address after the @: at least two parts joined
// by full stops, each of letters, numbers and hyphens, with a hyphen only inside a part.
func isEmailHost(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > maxEmailHostPart || strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
		for _, character := range part {
			if !isEmailLetterOrNumber(character) && character != '-' {
				return false
			}
		}
	}
	return true
}

func isEmailLetterOrNumber(character rune) bool {
	isLetter := character >= 'a' && character <= 'z'
	isNumber := character >= '0' && character <= '9'
	return isLetter || isNumber
}
