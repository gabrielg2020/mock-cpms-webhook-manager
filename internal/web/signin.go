package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/validation"
)

// A sign in form is two short fields. The limit stops a huge body being read or hashed
const maxFormBytes = 4096

type signInPage struct {
	Email  string
	Errors validation.Errors
}

func (app *Application) signInForm(w http.ResponseWriter, r *http.Request) {
	if _, signedIn := userFrom(r.Context()); signedIn {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	app.render(w, r, http.StatusOK, "sign-in", signInPage{})
}

func (app *Application) signIn(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	page := signInPage{Email: strings.TrimSpace(r.PostForm.Get("email"))}
	password := r.PostForm.Get("password")
	if page.Email == "" {
		page.Errors.Add("email", "Enter your email address")
	}
	if password == "" {
		page.Errors.Add("password", "Enter your password")
	}
	if page.Errors.Any() {
		app.render(w, r, http.StatusUnprocessableEntity, "sign-in", page)
		return
	}

	account, err := app.authenticator.Authenticate(r.Context(), page.Email, password)
	var locked *auth.LockedError
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		app.logger.Warn("sign-in failed", "request_id", requestIDFrom(r.Context()))
		page.Errors.Add("email", "Enter a correct email address and password")
		app.render(w, r, http.StatusUnprocessableEntity, "sign-in", page)
		return
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "5")
		app.problem(w, r, http.StatusServiceUnavailable, "Sorry, the service is busy", "Try again in a few moments.")
		return
	case errors.Is(err, context.Canceled):
		return
	case errors.As(err, &locked):
		app.logger.Warn("sign-in refused: account locked",
			"request_id", requestIDFrom(r.Context()),
			"user_id", locked.UserID,
			"locked_until", locked.Until.Format(time.RFC3339),
		)
		page.Errors.Add("email", "Enter a correct email address and password")
		app.render(w, r, http.StatusUnprocessableEntity, "sign-in", page)
		return
	case err != nil:
		app.serverError(w, r, err)
		return
	}

	// Sign-in starts a new session. Whatever the old one held is dropped, so a message
	// left for whoever used it before is not shown to this user. A new token then makes
	// any token from before sign-in worthless, which stops an attacker who planted or
	// saw the old one (session fixation).
	err = app.sessions.Clear(r.Context())
	if err == nil {
		err = app.sessions.RenewToken(r.Context())
	}
	if err != nil {
		app.serverError(w, r, err)
		return
	}
	app.sessions.Put(r.Context(), sessionUserID, account.ID)
	app.sessions.Put(r.Context(), sessionUserKey, account.SessionKey)

	if err := app.sessionStore.DeleteExpired(r.Context()); err != nil {
		app.logger.Error("failed to delete expired sessions", "request_id", requestIDFrom(r.Context()), "error", err)
	}

	app.logger.Info("signed in", "request_id", requestIDFrom(r.Context()), "user_id", account.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (app *Application) signOutForm(w http.ResponseWriter, r *http.Request) {
	app.render(w, r, http.StatusOK, "sign-out", nil)
}

func (app *Application) signOut(w http.ResponseWriter, r *http.Request) {
	user, _ := userFrom(r.Context())
	if err := app.sessions.Destroy(r.Context()); err != nil {
		app.serverError(w, r, err)
		return
	}

	app.logger.Info("signed out", "request_id", requestIDFrom(r.Context()), "user_id", user.ID)
	http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
}

func (app *Application) crossOriginDenied(w http.ResponseWriter, r *http.Request) {
	app.logger.Warn("cross-origin request refused", "request_id", requestIDFrom(r.Context()), "method", r.Method, "path", r.URL.Path)
	app.problem(w, r, http.StatusForbidden, "Sorry, there is a problem", "Your request did not come from this site, so it was not carried out. Go back to the page and try again.")
}

func (app *Application) limitSignIns(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed, retryAfter := app.signInLimiter.Allow(limiterKey(clientIPFrom(r.Context())))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			app.problem(w, r, http.StatusTooManyRequests, "Sorry, there have been too many sign-in attempts", "Wait a minute, then try again.")
			return
		}
		next.ServeHTTP(w, r)
	})
}
