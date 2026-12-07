package web

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
)

const (
	sessionIdleTimeout = 30 * time.Minute
	sessionLifetime    = 8 * time.Hour
	sessionUserID      = "userID"
	// sessionUserKey holds the key the user had when the session was signed in.
	sessionUserKey = "userKey"
	// sessionNotice holds one success message, set by the request that made a change
	// and shown, then removed, by the page the user is sent to next.
	sessionNotice = "notice"
)

const userKey contextKey = "user"

func newSessionManager(sessionStore scs.Store, secure bool, onError func(http.ResponseWriter, *http.Request, error)) *scs.SessionManager {
	sessions := scs.New()
	sessions.Store = sessionStore
	sessions.HashTokenInStore = true
	sessions.IdleTimeout = sessionIdleTimeout
	sessions.Lifetime = sessionLifetime
	sessions.ErrorFunc = onError

	sessions.Cookie.Name = "session"
	sessions.Cookie.Path = "/"
	sessions.Cookie.HttpOnly = true
	sessions.Cookie.SameSite = http.SameSiteLaxMode
	sessions.Cookie.Secure = secure
	sessions.Cookie.Persist = false
	if secure {
		// A browser only accepts a __Host- cookie that is Secure, has Path=/ and no Domain,
		// so another site under the same domain cannot set or replace it.
		sessions.Cookie.Name = "__Host-session"
	}
	return sessions
}

type currentUser struct {
	ID          int64
	Email       string
	DisplayName string
	TeamName    string
	Subject     authz.Subject
	// MustChangePassword says the user's password is one somebody else chose for them.
	MustChangePassword bool
}

func (user currentUser) IsAdmin() bool {
	return user.Subject.IsAdmin()
}

// userFrom returns the signed-in user, or false if nobody is signed in.
func userFrom(ctx context.Context) (currentUser, bool) {
	user, ok := ctx.Value(userKey).(currentUser)
	return user, ok
}

// loadUser finds the user the session belongs to. It reads the database on every request,
// so an account that is removed or changed loses or changes its access on the next request,
// not when the session ends.
func (app *Application) loadUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := app.sessions.GetInt64(r.Context(), sessionUserID)
		if userID == 0 {
			next.ServeHTTP(w, r)
			return
		}

		row, err := app.queries.GetSignedInUser(r.Context(), userID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			app.serverError(w, r, err)
			return
		}
		// The session's key is no longer the user's once their password has changed. It is
		// not the user's either when the session's user was deleted and the ID given to
		// someone added since, which the database does. In both cases, and when there is
		// no such user at all, the session is nobody's and is ended.
		if errors.Is(err, sql.ErrNoRows) || app.sessions.GetString(r.Context(), sessionUserKey) != row.SessionKey {
			if err := app.sessions.Destroy(r.Context()); err != nil {
				app.serverError(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if entry, ok := r.Context().Value(requestLogKey).(*requestLog); ok {
			entry.userID = userID
		}

		user := currentUser{
			ID:          row.ID,
			Email:       row.Email,
			DisplayName: row.DisplayName,
			TeamName:    row.TeamName.String,
			Subject:     authz.Subject{UserID: row.ID, Role: authz.Role(row.Role), TeamID: row.TeamID.Int64},
		}
		user.MustChangePassword = row.MustChangePassword == 1

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	})
}

func (app *Application) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, signedIn := userFrom(r.Context()); !signedIn {
			if isHTMX(r) {
				// The browser follows an ordinary redirect without telling htmx, which would
				// then put the sign-in page inside part of this one. This header makes htmx
				// send the whole browser there, and it is not read on a 3xx answer.
				w.Header().Set("HX-Redirect", "/sign-in")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// noStore stops browsers and proxies keeping a copy of a page, the back button
// cannot show someone's pages after they sign out
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
