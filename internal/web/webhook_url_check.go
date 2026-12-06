package web

import (
	"net/http"
	"strconv"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
)

const tooManyURLChecks = "You have checked too many destination URLs. Wait a minute, then try again."

// urlCheckAllowed counts one destination check against the signed-in user's limit and says
// whether it may be made. A check can make this server look a host name up, and its answer
// says whether that name leads somewhere internal. The check made when the field is left
// and the two forms that save a URL all count here, under one key, so the limit on one
// cannot be walked round by sending another. When the check may not be made, the answer
// is told how long to wait.
func (app *Application) urlCheckAllowed(w http.ResponseWriter, r *http.Request) bool {
	user, _ := userFrom(r.Context())
	allowed, retryAfter := app.urlCheckLimiter.Allow(strconv.FormatInt(user.ID, 10))
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
	}
	return allowed
}

// limitURLChecks is the limit for the check made when the field is left.
func (app *Application) limitURLChecks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !app.urlCheckAllowed(w, r) {
			// Nothing is said about the URL: it is not known to be wrong, and the form
			// checks it again when it is saved.
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// countedDestinationCheck is the destination check for a form that saves a URL, counted
// against the user's limit. Over the limit nothing is looked up: the check answers that
// there have been too many, whatever the URL, so the form comes back as it was typed and
// nothing is saved.
func (app *Application) countedDestinationCheck(w http.ResponseWriter, r *http.Request) (check func(raw string) string, overLimit bool) {
	if !app.urlCheckAllowed(w, r) {
		return func(string) string { return tooManyURLChecks }, true
	}
	return app.destinationCheck(r), false
}

// formProblemStatus is the status of a form sent back with something wrong in it.
func formProblemStatus(overLimit bool) int {
	if overLimit {
		return http.StatusTooManyRequests
	}
	return http.StatusUnprocessableEntity
}

// webhookURLCheck answers htmx when someone has changed the destination URL field and
// moved on: the error message the form would show for that URL, or nothing when the form
// would accept it. The answer is one of the form's own fixed messages and never repeats
// the URL. Nothing is saved, so the form still checks the URL when it is.
func (app *Application) webhookURLCheck(w http.ResponseWriter, r *http.Request) {
	user, _ := userFrom(r.Context())
	if !mayCheckDestinations(user.Subject) {
		app.forbidden(w, r)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookFormBytes)
	if err := r.ParseForm(); err != nil {
		app.problem(w, r, http.StatusBadRequest, "Sorry, there is a problem with what you sent", "Go back and try again.")
		return
	}

	problem := app.destinationCheck(r)(postedURL(r.PostForm))
	app.renderFragment(w, r, http.StatusOK, "webhook-new", "url-error", problem)
}

// mayCheckDestinations says whether the user could save a destination URL anywhere. The
// policy is asked about the most a member can be allowed: a webhook of their own team
// outside production.
func mayCheckDestinations(subject authz.Subject) bool {
	teamID, _ := authz.VisibleTeam(subject)
	ownTeam := authz.WebhookTarget{TeamID: teamID}
	return authz.Allowed(subject, authz.CreateWebhook, ownTeam) || authz.Allowed(subject, authz.UpdateWebhook, ownTeam)
}
