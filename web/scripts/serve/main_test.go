package main

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/patrickbrandao/udns-server/web"
)

func TestRunServesUntilStdinCloses(t *testing.T) {
	t.Parallel()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- run(t.Context(), true, web.Handler(), stdinR, stdoutW) }()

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

func TestRunNeedsBuiltInterface(t *testing.T) {
	t.Parallel()
	err := run(t.Context(), false, http.NotFoundHandler(), strings.NewReader(""), io.Discard)
	if !errors.Is(err, errNotBuilt) {
		t.Errorf("run = %v, want %v", err, errNotBuilt)
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestRunStopsWhenStdoutFails(t *testing.T) {
	t.Parallel()
	err := run(t.Context(), true, http.NotFoundHandler(), strings.NewReader(""), failingWriter{})
	if err == nil || !strings.Contains(err.Error(), "write address") {
		t.Errorf("run = %v, want a write error", err)
	}
}
