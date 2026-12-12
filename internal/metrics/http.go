package metrics

import (
	"bytes"
	"net/http"
	"strconv"
	"sync/atomic"
)

// Health holds the state reported by /healthz and /readyz. The zero value is alive and
// not ready. Its methods are safe for concurrent use.
type Health struct {
	ready atomic.Bool
}

// SetReady sets whether the server is ready to answer. The server sets it once it has
// started, and clears it when it begins to shut down.
func (h *Health) SetReady(ready bool) {
	h.ready.Store(ready)
}

// Ready reports whether the server is ready to answer.
func (h *Health) Ready() bool {
	return h.ready.Load()
}

// Collect writes udns_ready.
func (h *Health) Collect(w *Writer) {
	w.Family("udns_ready", "Whether the server is ready to answer (1) or not (0), as reported by /readyz.", Gauge)
	v := 0.0
	if h.Ready() {
		v = 1
	}
	w.Sample(v)
}

// Paths served by Handler.
const (
	PathMetrics = "/metrics"
	PathHealthz = "/healthz"
	PathReadyz  = "/readyz"
)

// Bodies of the health responses, followed by a line break.
const (
	BodyOK       = "ok"
	BodyReady    = "ready"
	BodyNotReady = "not ready"
)

// Handler serves the metrics of reg at /metrics, and the state of health at /healthz
// and /readyz:
//
//   - /healthz answers 200 while the process is running;
//   - /readyz answers 200 when the server is ready, and 503 otherwise.
//
// Only GET and HEAD are accepted. Any other path answers 404.
func Handler(reg *Registry, health *Health) http.Handler {
	return handler{reg: reg, health: health}
}

type handler struct {
	reg    *Registry
	health *Health
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case PathMetrics, PathHealthz, PathReadyz:
	default:
		writeText(w, r, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeText(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	switch r.URL.Path {
	case PathHealthz:
		writeText(w, r, http.StatusOK, BodyOK)
	case PathReadyz:
		if h.health.Ready() {
			writeText(w, r, http.StatusOK, BodyReady)
		} else {
			writeText(w, r, http.StatusServiceUnavailable, BodyNotReady)
		}
	default:
		h.serveMetrics(w, r)
	}
}

func (h handler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	if err := h.reg.Gather(&buf); err != nil {
		// A misuse by a collector is a bug of the server; the message names the metric
		// and holds no data from requests.
		writeText(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	writeBody(w, r, http.StatusOK, ContentType, buf.Bytes())
}

func writeText(w http.ResponseWriter, r *http.Request, status int, text string) {
	writeBody(w, r, status, "text/plain; charset=utf-8", []byte(text+"\n"))
}

func writeBody(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	hdr := w.Header()
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	// A failed write means the client went away; there is nobody to tell.
	_, _ = w.Write(body)
}
