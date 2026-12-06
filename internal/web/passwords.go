package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
)

// passwordHasher makes the hash to store for a new password. *auth.Authenticator is one.
type passwordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
}

// newPasswordProblem says what is wrong with a password somebody wants to set for the
// account with this email address, in words for the field called label, or "" when it
// may be used. The rules themselves are auth.CheckPassword.
func newPasswordProblem(label, password, email string) string {
	if password == "" {
		return "Enter a " + strings.ToLower(label)
	}

	switch auth.CheckPassword(password, email) {
	case auth.PasswordTooShort:
		return label + " must be " + strconv.Itoa(auth.MinPasswordLength) + " characters or more"
	case auth.PasswordTooLong:
		return label + " must be " + strconv.Itoa(auth.MaxPasswordLength) + " characters or less"
	case auth.PasswordTooCommon:
		return label + " must not be a commonly used password"
	case auth.PasswordNamesAccount:
		return label + " must not include a name from the email address, CPMS or webhook"
	default:
		return ""
	}
}

// hashNewPassword makes the hash to store for a new password. When it cannot, it answers
// the request itself and returns false. The password is never logged.
func (app *Application) hashNewPassword(w http.ResponseWriter, r *http.Request, password string) (string, bool) {
	hash, err := app.hasher.Hash(r.Context(), password)
	switch {
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "5")
		app.problem(w, r, http.StatusServiceUnavailable, "Sorry, the service is busy", "Try again in a few moments.")
		return "", false
	case errors.Is(err, context.Canceled):
		return "", false
	case err != nil:
		app.serverError(w, r, err)
		return "", false
	}
	return hash, true
}
