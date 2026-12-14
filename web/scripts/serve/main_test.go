package main

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/web"
)

func TestRunServesUntilStdinCloses(t *testing.T) {
	t.Parallel()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- run(t.Context(), web.Handler(), stdinR, stdoutW) }()

	line, err := bufio.NewReader(stdoutR).ReadString('\n')
	if err != nil {
		t.Fatalf("read address: %v", err)
	}
	url := strings.TrimSpace(line)
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("address = %q", url)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / = %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "'nonce-") {
		t.Errorf("GET / is not served by web.Handler: Content-Security-Policy = %q",
			resp.Header.Get("Content-Security-Policy"))
	}

	if err := stdinW.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("run = %v", err)
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestRunStopsWhenStdoutFails(t *testing.T) {
	t.Parallel()
	err := run(t.Context(), http.NotFoundHandler(), strings.NewReader(""), failingWriter{})
	if err == nil || !strings.Contains(err.Error(), "write address") {
		t.Errorf("run = %v, want a write error", err)
	}
}

func ask(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	return rec
}

func get(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	return ask(t, h, path).Body.String()
}

func TestHandlerNeedsBuiltInterface(t *testing.T) {
	t.Parallel()
	if _, err := handler(false, "", ""); !errors.Is(err, errNotBuilt) {
		t.Errorf("handler = %v, want %v", err, errNotBuilt)
	}
	if h, err := handler(true, "", ""); err != nil || !strings.Contains(get(t, h, "/"), "<html") {
		t.Errorf("handler = %v, or has no page", err)
	}
}

func TestHandlerServesAnotherFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := handler(false, dir, ""); err == nil {
		t.Error("handler accepts a folder without an interface")
	}
	page := `<html><head><meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" /></head>another</html>`
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := handler(false, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := get(t, h, "/zones"); !strings.Contains(got, "another") {
		t.Errorf("GET /zones = %q", got)
	}
}

func TestHandlerSendsTheAPIToTheServer(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(name, "X-Forwarded") || name == "Forwarded" {
				t.Errorf("header %s", name)
			}
		}
		w.Header().Set("X-Asked", r.URL.String())
	}))
	defer api.Close()
	h, err := handler(true, "", api.URL)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/zones/a%2Fb?limit=1"
	if got := ask(t, h, path).Header().Get("X-Asked"); got != path {
		t.Errorf("GET of the API asks for %q", got)
	}
	if got := get(t, h, "/zones"); !strings.Contains(got, "<html") {
		t.Errorf("GET /zones = %q", got)
	}
	for _, address := range []string{"127.0.0.1:2080", "https://127.0.0.1", "http://", "http://%"} {
		if _, err := handler(true, "", address); !errors.Is(err, errAddress) {
			t.Errorf("handler with the API at %q = %v", address, err)
		}
	}
}
