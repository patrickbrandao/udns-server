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
	ready         atomic.Bool
	waiting       atomic.Bool
	writesStopped atomic.Bool
}

// SetReady sets whether the server has started. The server sets it once the zones are in
// memory and the ports are open, and clears it when it begins to shut down.
func (h *Health) SetReady(ready bool) {
	h.ready.Store(ready)
}

// SetWaiting sets whether the server waits for its first whole copy of the data of its group
// (specs/008). Until it has one, it is not ready, whatever SetReady says.
func (h *Health) SetWaiting(waiting bool) {
	h.waiting.Store(waiting)
}

// Waiting reports whether the server waits for its first whole copy.
func (h *Health) Waiting() bool {
	return h.waiting.Load()
}

// Ready reports whether the server is ready to answer.
func (h *Health) Ready() bool {
	return h.ready.Load() && !h.waiting.Load()
}

// SetWritesStopped sets whether the database refuses every change until the server
// restarts (specs/007). The server goes on answering from memory, so it is still ready.
func (h *Health) SetWritesStopped(stopped bool) {
	h.writesStopped.Store(stopped)
}

// WritesStopped reports whether the database refuses every change.
func (h *Health) WritesStopped() bool {
	return h.writesStopped.Load()
}

// Collect writes udns_ready and udns_database_writes_stopped.
func (h *Health) Collect(w *Writer) {
	w.Family("udns_ready", "Whether the server is ready to answer (1) or not (0), as reported by /readyz.", Gauge)
	w.Sample(boolValue(h.Ready()))
	w.Family("udns_database_writes_stopped",
		"Whether the database refuses every change until the server restarts (1) or not (0), after a disk error.", Gauge)
	w.Sample(boolValue(h.WritesStopped()))
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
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
	// BodyWritesStopped is a second line of /readyz, after either of the two above.
	BodyWritesStopped = "writes stopped: the database accepts no changes until the server restarts; see the service log"
)

// Handler serves the metrics of reg at /metrics, and the state of health at /healthz
// and /readyz:
//
//   - /healthz answers 200 while the process is running;
//   - /readyz answers 200 when the server is ready, and 503 otherwise. A second line says
//     when the database refuses changes, which alone does not make the server not ready.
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
		status, body := http.StatusServiceUnavailable, BodyNotReady
		if h.health.Ready() {
			status, body = http.StatusOK, BodyReady
		}
		if h.health.WritesStopped() {
			body += "\n" + BodyWritesStopped
		}
		writeText(w, r, status, body)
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
