package web

import "net/http"

func (app *Application) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFrom(r.Context())
		if !user.IsAdmin() {
			app.forbidden(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (app *Application) adminHome(w http.ResponseWriter, r *http.Request) {
	app.render(w, r, http.StatusOK, "admin", nil)
}
