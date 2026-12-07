package web

import "net/http"

// isHTMX reports whether htmx sent the request and will put the answer into part of the
// page already on screen. Anyone can send these headers, so they only ever choose between
// two forms of the same answer. Who may ask, what is counted and what is recorded never
// depend on them.
func isHTMX(r *http.Request) bool {
	// When Back or Forward reaches a page htmx has no copy of, it can ask for the page
	// again with both headers. That answer replaces the whole page, so it must be one.
	return r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-History-Restore-Request") != "true"
}
