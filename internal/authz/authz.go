package authz

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
)

type Action int

const (
	ViewWebhook Action = iota
	CreateWebhook
	UpdateWebhook
	RotateSecret
	SendTestEvent
	DeleteWebhook
	ViewSecret
)

type Subject struct {
	UserID int64
	Role   Role
	TeamID int64
}

type WebhookTarget struct {
	TeamID       int64
	IsProduction bool
}

func (s Subject) IsAdmin() bool {
	return s.Role == RoleAdmin
}

// Allowed is the permission matrix. Admins can do anything. Members may do only
// whats defined here, and only to their team's webhooks.
func Allowed(subject Subject, action Action, target WebhookTarget) bool {
	if subject.Role == RoleAdmin {
		return true
	}
	if subject.Role != RoleMember || subject.TeamID == 0 || subject.TeamID != target.TeamID {
		return false
	}

	switch action {
	case ViewWebhook, SendTestEvent:
		return true
	case CreateWebhook, UpdateWebhook, RotateSecret, ViewSecret:
		return !target.IsProduction
	default:
		return false
	}
}

// VisibleTeam says whose webhooks a subject may list: every team's, or one team's.
// Anyone who is neither an admin nor a member gets team 0, which no webhook has.
func VisibleTeam(subject Subject) (teamID int64, everyTeam bool) {
	switch subject.Role {
	case RoleAdmin:
		return 0, true
	case RoleMember:
		return subject.TeamID, false
	default:
		return 0, false
	}
}

// UserAction is something an administrator may do to another user and not to themselves.
type UserAction int

const (
	ChangeUserRole UserAction = iota
	ResetUserPassword
	DeleteUser
)

type UserTarget struct {
	UserID int64
}

// AllowedOnUser says whether the subject may do the action to the target user. Only an
// admin manages users, and none of these may be done to the account the admin is signed
// in to: a role is given by somebody else, a password is reset for somebody else (your
// own is changed on a page that asks for the current one), and nobody deletes themselves.
func AllowedOnUser(subject Subject, action UserAction, target UserTarget) bool {
	if subject.Role != RoleAdmin {
		return false
	}

	switch action {
	case ChangeUserRole, ResetUserPassword, DeleteUser:
		return subject.UserID != target.UserID
	default:
		return false
	}
}
