package web

import (
	"net/http"
	"strconv"

	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/authz"
)

// limitURLChecks counts by user. A check can make this server look a host name up, and
// its answer says whether that name leads somewhere internal.
func (app *Application) limitURLChecks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFrom(r.Context())
		allowed, retryAfter := app.urlCheckLimiter.Allow(strconv.FormatInt(user.ID, 10))
		if !allowed {
			// Nothing is said about the URL: it is not known to be wrong, and the form
			// checks it again when it is saved.
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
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
