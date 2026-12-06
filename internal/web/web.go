// Package web serves the HTML pages and static assets.
package web

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/auth"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/ratelimit"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/secretbox"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/session"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/store"
	"github.com/gabrielg2020/mock-cpms-webhook-manager/internal/webhook"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

//go:embed static templates
var embedded embed.FS

const (
	signInAttemptsPerMinute = 10
	// Each test event makes this server send a request to an address a user chose.
	testEventsPerMinute = 5
	// How many destination URLs a user may have checked in a minute, counting the check
	// made when the field is left and every time a form that saves one is sent. More than
	// a person filling in the form needs, and few enough to make looking names up through
	// this server slow.
	urlChecksPerMinute = 20
)

// TestEventSender sends a signed test event to a destination and reports what happened.
// *webhook.Sender is one.
type TestEventSender interface {
	SendTestEvent(ctx context.Context, destination string, secret []byte) webhook.Delivery
}

// HealthCheck reports whether the app's dependencies are working.
type HealthCheck func(ctx context.Context) error

type Options struct {
	Logger      *slog.Logger
	HealthCheck HealthCheck
	Database    *sql.DB
	Secrets     *secretbox.Box
	// Guard checks destination URLs as they are saved, and Sender sends test events to
	// them. Both are required, so that neither can be left out by mistake.
	Guard         *webhook.Guard
	Sender        TestEventSender
	SecureCookies bool
}

type Application struct {
	logger        *slog.Logger
	healthCheck   HealthCheck
	templates     map[string]*template.Template
	static        fs.FS
	staticPath    string
	db            *sql.DB
	queries       store.Querier
	secrets       *secretbox.Box
	guard         *webhook.Guard
	sender        TestEventSender
	authenticator *auth.Authenticator
	sessionStore  *session.Store
	sessions      *scs.SessionManager
	crossOrigin   *http.CrossOriginProtection
	signInLimiter *ratelimit.Limiter
	// testEventLimiter counts per user, because only a signed-in user can send one.
	testEventLimiter *ratelimit.Limiter
	// hasher is the authenticator, as the pages that set a password use it.
	hasher passwordHasher
	// passwordChangeLimiter counts per user, as testEventLimiter does.
	passwordChangeLimiter *ratelimit.Limiter
	urlCheckLimiter       *ratelimit.Limiter
}

func New(options Options) (*Application, error) {
	if options.Guard == nil || options.Sender == nil {
		return nil, errors.New("a destination guard and a test event sender are required")
	}

	templates, err := parseTemplates(embedded)
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}

	static, err := fs.Sub(embedded, "static")
	if err != nil {
		return nil, fmt.Errorf("read embedded static files: %w", err)
	}
	version, err := assetVersion(static)
	if err != nil {
		return nil, fmt.Errorf("hash static files: %w", err)
	}

	queries := store.New(options.Database)
	app := &Application{
		logger:           options.Logger,
		healthCheck:      options.HealthCheck,
		templates:        templates,
		static:           static,
		staticPath:       "/static/" + version,
		db:               options.Database,
		queries:          queries,
		secrets:          options.Secrets,
		guard:            options.Guard,
		sender:           options.Sender,
		authenticator:    auth.NewAuthenticator(queries),
		sessionStore:     session.NewStore(options.Database),
		crossOrigin:      http.NewCrossOriginProtection(),
		signInLimiter:    ratelimit.New(signInAttemptsPerMinute, time.Minute),
		testEventLimiter: ratelimit.New(testEventsPerMinute, time.Minute),
		urlCheckLimiter:  ratelimit.New(urlChecksPerMinute, time.Minute),
	}
	app.hasher = app.authenticator
	app.passwordChangeLimiter = ratelimit.New(passwordChangesPerWindow, passwordChangeWindow)
	app.sessions = newSessionManager(app.sessionStore, options.SecureCookies, app.serverError)
	app.crossOrigin.SetDenyHandler(http.HandlerFunc(app.crossOriginDenied))
	return app, nil
}

func (app *Application) Routes() http.Handler {
	router := chi.NewRouter()
	// The first one listed is the outermost: it runs first and wraps all the others.
	router.Use(requestID)
	router.Use(rememberClientIP)
	router.Use(securityHeaders)
	// Every answer starts as one that must not be kept. Only a static file that is found
	// says otherwise, so an answer added later cannot be left out by mistake.
	router.Use(noStore)
	router.Use(app.logRequests)
	router.Use(app.recoverPanics)
	router.Use(app.crossOrigin.Handler)
	router.Use(middleware.GetHead)

	router.Get("/healthz", app.healthz)
	router.Method(http.MethodGet, app.staticPath+"/*", app.staticFiles())

	// Pages need to know who is signed in. The health check and static files do not,
	// so they are registered above and skip the session's database read and write.
	pages := chi.Chain(app.sessions.LoadAndSave, app.loadUser)
	router.NotFound(pages.HandlerFunc(app.notFound).ServeHTTP)

	router.Group(func(public chi.Router) {
		public.Use(pages...)
		public.Get("/sign-in", app.signInForm)
		public.With(app.limitSignIns).Post("/sign-in", app.signIn)

		// Every page registered in this group needs a signed-in user.
		public.Group(func(private chi.Router) {
			private.Use(app.requireUser)
			private.Use(app.requireChosenPassword)
			private.Get("/", app.home)
			private.Get("/webhooks", app.webhookList)
			private.Get("/webhooks/new", app.webhookNewForm)
			private.Post("/webhooks/new", app.webhookCreate)
			private.With(app.limitURLChecks).Post("/webhooks/validate-url", app.webhookURLCheck)
			private.Get("/webhooks/{id}", app.webhookDetail)
			private.Get("/webhooks/{id}/signing-secret", app.webhookSecret)
			private.Get("/webhooks/{id}/rotate-secret", app.webhookRotateForm)
			private.Post("/webhooks/{id}/rotate-secret", app.webhookRotate)
			private.Get("/webhooks/{id}/edit", app.webhookEditForm)
			private.Post("/webhooks/{id}/edit", app.webhookUpdate)
			private.Get("/webhooks/{id}/delete", app.webhookDeleteForm)
			private.Post("/webhooks/{id}/delete", app.webhookDelete)
			private.With(app.limitTestEvents).Post("/webhooks/{id}/test", app.webhookTestEvent)
			private.Get("/sign-out", app.signOutForm)
			private.Post("/sign-out", app.signOut)
			private.Get(passwordPath, app.passwordForm)
			private.With(app.limitPasswordChanges).Post(passwordPath, app.passwordChange)
			private.Route("/admin", func(admin chi.Router) {
				admin.Use(app.requireAdmin)
				admin.Get("/", app.adminHome)
				admin.Get("/audit", app.auditLog)
				admin.Get("/teams", app.teamList)
				admin.Get("/teams/new", app.teamNewForm)
				admin.Post("/teams/new", app.teamCreate)
				admin.Get("/teams/{id}/edit", app.teamEditForm)
				admin.Post("/teams/{id}/edit", app.teamUpdate)
				admin.Get("/teams/{id}/delete", app.teamDeleteForm)
				admin.Post("/teams/{id}/delete", app.teamDelete)
				admin.Get("/users", app.userList)
				admin.Get("/users/new", app.userNewForm)
				admin.Post("/users/new", app.userCreate)
				admin.Get("/users/{id}/edit", app.userEditForm)
				admin.Post("/users/{id}/edit", app.userUpdate)
				admin.Get("/users/{id}/reset-password", app.userPasswordForm)
				admin.Post("/users/{id}/reset-password", app.userPasswordReset)
				admin.Get("/users/{id}/delete", app.userDeleteForm)
				admin.Post("/users/{id}/delete", app.userDelete)
				admin.Get("/environments", app.environmentList)
				admin.Get("/environments/new", app.environmentNewForm)
				admin.Post("/environments/new", app.environmentCreate)
				admin.Get("/environments/{id}/edit", app.environmentEditForm)
				admin.Post("/environments/{id}/edit", app.environmentUpdate)
				admin.Get("/environments/{id}/delete", app.environmentDeleteForm)
				admin.Post("/environments/{id}/delete", app.environmentDelete)
				admin.Get("/event-types", app.eventTypeList)
				admin.Get("/event-types/new", app.eventTypeNewForm)
				admin.Post("/event-types/new", app.eventTypeCreate)
				admin.Get("/event-types/{id}/edit", app.eventTypeEditForm)
				admin.Post("/event-types/{id}/edit", app.eventTypeUpdate)
				admin.Get("/event-types/{id}/delete", app.eventTypeDeleteForm)
				admin.Post("/event-types/{id}/delete", app.eventTypeDelete)
			})
		})
	})

	return router
}
