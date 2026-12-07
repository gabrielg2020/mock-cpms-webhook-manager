package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
	"github.com/go-chi/chi/v5"
)

const (
	passwordPath = "/account/password"
	signOutPath  = "/sign-out"

	// Whoever holds a session can guess at the account's current password here. They are
	// held to the pace that the lock on sign-in holds a guesser to: five in 15 minutes.
	passwordChangesPerWindow = 5
	passwordChangeWindow     = 15 * time.Minute

	newPasswordLabel = "New password"
)

var errPasswordAlreadyChanged = errors.New("the password was changed before this change could be made")

type passwordPage struct {
	// MustChange says the user is on a password somebody else chose for them, and can
	// do nothing else until they have chosen their own.
	MustChange bool
	Errors     validation.Errors
}

// requireChosenPassword sends a user who is on a password somebody else chose for them
// to the page where they choose their own. Until they have, that page and signing out
// are all they can reach. The two are told apart by the route the router matched, not by
// the address that was asked for, so no way of writing an address can pass for either.
func (app *Application) requireChosenPassword(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFrom(r.Context())
		route := chi.RouteContext(r.Context()).RoutePattern()
		if user.MustChangePassword && route != passwordPath && route != signOutPath {
			if isHTMX(r) {
				// As in requireUser: htmx would put the password page inside part of the
				// page it was updating, so it is told to send the whole browser there.
				w.Header().Set("HX-Redirect", passwordPath)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			http.Redirect(w, r, passwordPath, http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// limitPasswordChanges counts by user. Each attempt checks a guess at the current
// password, so without a limit a stolen session could be used to find it.
func (app *Application) limitPasswordChanges(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFrom(r.Context())
		allowed, retryAfter := app.passwordChangeLimiter.Allow(strconv.FormatInt(user.ID, 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			app.problem(w, r, http.StatusTooManyRequests, "Sorry, you have tried to change your password too many times", "Wait 15 minutes, then try again.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (app *Application) passwordForm(w http.ResponseWriter, r *http.Request) {
	user, _ := userFrom(r.Context())
	app.render(w, r, http.StatusOK, "account-password", passwordPage{MustChange: user.MustChangePassword})
}

// passwordChange lets a signed-in user choose a new password, once they have shown they
// know the current one. Neither password is trimmed, logged or sent back in the page.
func (app *Application) passwordChange(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}
	user, _ := userFrom(r.Context())
	current, chosen := r.PostForm.Get("current-password"), r.PostForm.Get("new-password")

	var currentHash, currentProblem string
	newProblem := newPasswordProblem(newPasswordLabel, chosen, user.Email)
	if current == "" {
		currentProblem = "Enter your current password"
	} else {
		var err error
		if currentHash, err = app.queries.GetUserPasswordHash(r.Context(), user.ID); err != nil {
			app.serverError(w, r, err)
			return
		}
		matches, err := app.hasher.Verify(r.Context(), current, currentHash)
		if app.hasherFailed(w, r, err) {
			return
		}
		switch {
		case !matches:
			// A wrong password here is not counted towards the lock on sign-in, which
			// would let whoever holds a session lock the user out. The limit on this
			// page is what holds a guesser back.
			app.logger.Warn("password change refused: wrong current password", "request_id", requestIDFrom(r.Context()), "user_id", user.ID)
			currentProblem = "Current password is not correct"
		case newProblem == "" && chosen == current:
			newProblem = "New password must be different from your current password"
		}
	}

	page := passwordPage{MustChange: user.MustChangePassword}
	if currentProblem != "" {
		page.Errors.Add("current-password", currentProblem)
	}
	if newProblem != "" {
		page.Errors.Add("new-password", newProblem)
	}
	if page.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "account-password", page)
		return
	}

	newHash, ok := app.hashNewPassword(w, r, chosen)
	if !ok {
		return
	}
	key := auth.NewSessionKey()

	err := app.inTransaction(r.Context(), func(queries store.Querier) error {
		// The statement replaces the password only if it is still the one that was
		// checked a moment ago.
		changed, err := queries.ChangeOwnPassword(r.Context(), store.ChangeOwnPasswordParams{
			NewHash:     newHash,
			SessionKey:  key,
			ID:          user.ID,
			CurrentHash: currentHash,
		})
		if err != nil {
			return fmt.Errorf("change password: %w", err)
		}
		if changed != 1 {
			return errPasswordAlreadyChanged
		}

		if err := queries.AddAuditEntry(r.Context(), auditRecord(r, user, auditUserPasswordChanged, entityUser, user.ID, auditedUser{Email: user.Email})); err != nil {
			return fmt.Errorf("record the change in the audit log: %w", err)
		}
		return nil
	})
	if errors.Is(err, errPasswordAlreadyChanged) {
		app.problem(w, r, http.StatusConflict, "Your password was not changed", "It was changed somewhere else while you had this page open. Sign in again with the new password.")
		return
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}

	// Every session the user has holds the old key, and ends on its next request. This
	// one is given the new key and carries on, under a new token as at sign-in, so the
	// token it had until now is worthless to anyone who saw it.
	if err := app.sessions.RenewToken(r.Context()); err != nil {
		app.serverError(w, r, err)
		return
	}
	app.sessions.Put(r.Context(), sessionUserKey, key)

	app.logger.Info("password changed", "request_id", requestIDFrom(r.Context()), "user_id", user.ID)
	app.sessions.Put(r.Context(), sessionNotice, "Your password has been changed")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
