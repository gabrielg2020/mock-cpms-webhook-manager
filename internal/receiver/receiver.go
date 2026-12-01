// Package receiver is a small stand-in for a service that receives CPMS events. It accepts
// a delivery only if it was signed with the signing secret it has been given, and shows
// the last few it accepted. It shares no database and no session with the manager.
package receiver

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

//go:embed static templates
var embedded embed.FS

// The manager's test event is about 200 bytes. The limit is read before anything is
// checked, so it is what an unsigned request can cost.
const maxBodyBytes = 4 << 10

// The page loads one stylesheet from this site and nothing else: no script, no image, no
// form.
const contentSecurityPolicy = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const displayTime = "2 January 2006 at 15:04:05 UTC"

type Options struct {
	Logger *slog.Logger
	// Secret is the signing secret of the webhook that points at this receiver.
	Secret []byte
}

type Receiver struct {
	logger  *slog.Logger
	secret  []byte
	now     func() time.Time
	started time.Time
	page    *template.Template
	kept    record
}

func New(options Options) (*Receiver, error) {
	if len(options.Secret) < MinSecretLength {
		return nil, fmt.Errorf("the signing secret must be at least %d characters", MinSecretLength)
	}
	page, err := template.ParseFS(embedded, "templates/page.html")
	if err != nil {
		return nil, fmt.Errorf("parse the page template: %w", err)
	}
	return &Receiver{
		logger:  options.Logger,
		secret:  options.Secret,
		now:     time.Now,
		started: time.Now(),
		page:    page,
	}, nil
}

func (receiver *Receiver) Routes() http.Handler {
	router := chi.NewRouter()
	router.Use(securityHeaders)
	router.Use(receiver.logRequests)

	router.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	router.Get("/static/receiver.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		http.ServeFileFS(w, r, embedded, "static/receiver.css")
	})
	router.Get("/", receiver.showEvents)
	router.Post("/events", receiver.receive)
	return router
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := w.Header()
		headers.Set("Content-Security-Policy", contentSecurityPolicy)
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// logRequests writes one line for every request. It leaves out the query string, headers
// and body: a signature is in a header, and a body is whatever the sender chose.
func (receiver *Receiver) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		response := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		defer func() {
			receiver.logger.Info("request completed",
				"method", r.Method,
				"path", r.URL.Path,
				"status", response.Status(),
				"bytes", response.BytesWritten(),
				"duration_ms", float64(time.Since(start).Microseconds())/1000,
			)
		}()
		next.ServeHTTP(response, r)
	})
}

// event is the part of a delivery's body the receiver uses. Fields it does not know are
// ignored, so the manager can add to an event without breaking its receivers.
type event struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Test bool   `json:"test"`
}

func (receiver *Receiver) receive(w http.ResponseWriter, r *http.Request) {
	now := receiver.now()

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var bodyTooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &bodyTooLarge):
		receiver.refuse(w, now, tooLarge)
		return
	case err != nil:
		// The sender stopped part way through, so there is nothing to judge.
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	reason := verify(receiver.secret, r.Header.Get(timestampHeader), r.Header.Get(signatureHeader), body, now)
	if reason != notRefused {
		receiver.refuse(w, now, reason)
		return
	}

	var received event
	if err := json.Unmarshal(body, &received); err != nil || received.ID == "" {
		receiver.refuse(w, now, notAnEvent)
		return
	}

	isNew := receiver.kept.accept(acceptedEvent{
		Received: now,
		ID:       received.ID,
		Type:     received.Type,
		Test:     received.Test,
		Body:     string(body),
	})
	// The ID is logged only now that the signature says who chose it.
	receiver.logger.Info("delivery accepted", "event_id", received.ID, "repeat", !isNew)
	// A repeat gets the same answer as the first, so the sender stops sending it.
	w.WriteHeader(http.StatusNoContent)
}

func (receiver *Receiver) refuse(w http.ResponseWriter, received time.Time, reason refusal) {
	receiver.kept.refuse(received, reason)
	receiver.logger.Warn("delivery refused", "reason", reason.String())
	http.Error(w, http.StatusText(reason.status()), reason.status())
}

type acceptedRow struct {
	Received string
	ID       string
	Type     string
	Test     bool
	Body     string
}

type refusedRow struct {
	Received string
	Why      string
	Status   int
}

type eventsPage struct {
	Started     string
	Totals      totals
	Accepted    []acceptedRow
	Refused     []refusedRow
	MaxAccepted int
	MaxRefused  int
}

func (receiver *Receiver) showEvents(w http.ResponseWriter, _ *http.Request) {
	accepted, refused, counted := receiver.kept.snapshot()
	page := eventsPage{
		Started:     receiver.started.UTC().Format(displayTime),
		Totals:      counted,
		MaxAccepted: maxAccepted,
		MaxRefused:  maxRefused,
	}
	for _, held := range accepted {
		page.Accepted = append(page.Accepted, acceptedRow{
			Received: held.Received.UTC().Format(displayTime),
			ID:       held.ID,
			Type:     held.Type,
			Test:     held.Test,
			Body:     held.Body,
		})
	}
	for _, held := range refused {
		page.Refused = append(page.Refused, refusedRow{
			Received: held.Received.UTC().Format(displayTime),
			Why:      held.Reason.explain(),
			Status:   held.Reason.status(),
		})
	}

	// Built in memory first, so a template error becomes a clean 500 and not half a page.
	var rendered bytes.Buffer
	if err := receiver.page.Execute(&rendered, page); err != nil {
		receiver.logger.Error("failed to draw the page", "error", err)
		http.Error(w, "Sorry, there is a problem with this page. Try again later.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = rendered.WriteTo(w)
}
