package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
)

func TestHandler(t *testing.T) {
	var health Health
	reg := NewRegistry()
	reg.Register(BuildInfo("1.2.3", "abc"), &health)
	h := Handler(reg, &health)

	get := func(method, path string) (int, http.Header, string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, http.NoBody)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(body)
	}

	tests := []struct {
		name, method, path string
		ready              bool
		status             int
		body               string
		contentType        string
	}{
		{"healthz", http.MethodGet, "/healthz", false, 200, "ok\n", "text/plain; charset=utf-8"},
		{"readyz before start", http.MethodGet, "/readyz", false, 503, "not ready\n", "text/plain; charset=utf-8"},
		{"readyz after start", http.MethodGet, "/readyz", true, 200, "ready\n", "text/plain; charset=utf-8"},
		{"metrics", http.MethodGet, "/metrics", true, 200, "udns_ready 1\n", ContentType},
		{"metrics not ready", http.MethodGet, "/metrics", false, 200, "udns_ready 0\n", ContentType},
		{"head", http.MethodHead, "/healthz", false, 200, "", "text/plain; charset=utf-8"},
		{"post", http.MethodPost, "/metrics", true, 405, "method not allowed\n", "text/plain; charset=utf-8"},
		{"unknown path", http.MethodGet, "/", true, 404, "not found\n", "text/plain; charset=utf-8"},
		{"trailing slash", http.MethodGet, "/healthz/", true, 404, "not found\n", "text/plain; charset=utf-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			health.SetReady(tt.ready)
			status, hdr, body := get(tt.method, tt.path)
			if status != tt.status {
				t.Errorf("status = %d, want %d", status, tt.status)
			}
			if !strings.Contains(body, tt.body) || (tt.body == "" && body != "") {
				t.Errorf("body = %q, want it to contain %q", body, tt.body)
			}
			if got := hdr.Get("Content-Type"); got != tt.contentType {
				t.Errorf("Content-Type = %q, want %q", got, tt.contentType)
			}
			if hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("missing headers: %v", hdr)
			}
			if tt.status == 405 && hdr.Get("Allow") != "GET, HEAD" {
				t.Errorf("Allow = %q", hdr.Get("Allow"))
			}
			if tt.contentType == ContentType {
				validateExposition(t, body)
			}
		})
	}

	// A database that refuses changes does not make the server not ready.
	for _, ready := range []bool{true, false} {
		health.SetReady(ready)
		health.SetWritesStopped(true)
		wantStatus, first := http.StatusServiceUnavailable, "not ready\n"
		if ready {
			wantStatus, first = http.StatusOK, "ready\n"
		}
		if status, _, body := get(http.MethodGet, "/readyz"); status != wantStatus || body != first+BodyWritesStopped+"\n" {
			t.Errorf("readyz, ready %v, with the writes stopped: %d %q", ready, status, body)
		}
		if _, _, body := get(http.MethodGet, "/metrics"); !strings.Contains(body, "\nudns_database_writes_stopped 1\n") {
			t.Errorf("metrics with the writes stopped:\n%s", body)
		}
		health.SetWritesStopped(false)
		if _, _, body := get(http.MethodGet, "/metrics"); !strings.Contains(body, "\nudns_database_writes_stopped 0\n") {
			t.Errorf("metrics with the writes going on:\n%s", body)
		}
	}

	// A misuse by a collector answers 500 and names the problem.
	reg.Register(CollectorFunc(func(w *Writer) { w.Family("bad", "", Gauge) }))
	status, _, body := get(http.MethodGet, "/metrics")
	if status != http.StatusInternalServerError || !strings.Contains(body, "invalid metric name") {
		t.Errorf("broken collector: status %d, body %q", status, body)
	}
}

func TestBuildInfo(t *testing.T) {
	out := gather(t, BuildInfo("0.1.0", `c"1`))
	if !strings.Contains(out, `udns_build_info{version="0.1.0",commit="c\"1",go="go`) {
		t.Errorf("output: %s", out)
	}
}

func TestLogCollector(t *testing.T) {
	stats := ulog.Stats{
		General:  ulog.QueueStats{Dropped: 7, Len: 2, Cap: 65536},
		Security: ulog.QueueStats{Dropped: 1, Len: 0, Cap: 4096},
		Destinations: []ulog.DestinationStats{
			{Destination: ulog.DestFile, Written: 10, Dropped: 3, Failed: 4, Len: 5, Cap: 12288},
			{Destination: ulog.DestStdout, Written: 20},
		},
	}
	out := gather(t, LogCollector(func() ulog.Stats { return stats }))
	for _, want := range []string{
		`udns_log_queue_dropped_total{queue="general"} 7`,
		`udns_log_queue_dropped_total{queue="security"} 1`,
		`udns_log_queue_records{queue="general"} 2`,
		`udns_log_queue_capacity_records{queue="security"} 4096`,
		`udns_log_destination_written_total{destination="file"} 10`,
		`udns_log_destination_written_total{destination="stdout"} 20`,
		`udns_log_destination_dropped_total{destination="file"} 3`,
		`udns_log_destination_failed_total{destination="file"} 4`,
		`udns_log_destination_queue_records{destination="file"} 5`,
		`udns_log_destination_queue_capacity_records{destination="file"} 12288`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// TestLogCollectorRealLogger reads the counters of a real logger with a destination
// that drops records.
func TestLogCollectorRealLogger(t *testing.T) {
	l, err := ulog.New(ulog.Options{Service: []ulog.Destination{ulog.DestStdout}, Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("hello")
	ctx, cancel := context.WithTimeout(t.Context(), ulog.FlushTimeout)
	defer cancel()
	if err := l.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	l.Info("after shutdown") // dropped and counted
	out := gather(t, LogCollector(l.Stats))
	for _, want := range []string{
		`udns_log_destination_written_total{destination="stdout"} 1`,
		`udns_log_queue_dropped_total{queue="general"} 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHealth(t *testing.T) {
	var h Health
	if h.Ready() {
		t.Error("zero Health is ready")
	}
	h.SetReady(true)
	if !h.Ready() || !strings.Contains(gather(t, &h), "udns_ready 1\n") {
		t.Error("SetReady(true) not reported")
	}
	h.SetWaiting(true)
	if h.Ready() || !h.Waiting() || !strings.Contains(gather(t, &h), "udns_ready 0\n") {
		t.Error("ready without the first copy")
	}
	h.SetReady(false) // the server stops, and the copy ends meanwhile
	h.SetWaiting(false)
	if h.Ready() || h.Waiting() {
		t.Error("the end of the copy made a server that stops ready again")
	}
}

func gather(t *testing.T, cs ...Collector) string {
	t.Helper()
	r := NewRegistry()
	r.Register(cs...)
	var out strings.Builder
	if _, err := r.WriteTo(&out); err != nil {
		t.Fatal(err)
	}
	validateExposition(t, out.String())
	return out.String()
}
