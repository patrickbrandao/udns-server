package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo-Method", r.Method)
		w.Header().Set("X-Echo-Header", r.Header.Get("X-Test"))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("echo:" + string(body)))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run(env{timeout: 5 * time.Second}, []string{
		"http", http.MethodPost, srv.URL + "/item",
		"-H", "X-Test: hello",
		"-body", `{"ok":true}`,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run returned %d, stderr=%q", code, stderr.String())
	}
	var got httpReply
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("decode reply: %v (%q)", err, stdout.String())
	}
	if got.Status != http.StatusCreated || got.Body != `echo:{"ok":true}` ||
		got.Headers["X-Echo-Method"] != http.MethodPost || got.Headers["X-Echo-Header"] != "hello" {
		t.Fatalf("unexpected reply: %+v", got)
	}

	// Usage error cases.
	for _, args := range [][]string{
		{"http"},
		{"http", "GET", "http://192.0.2.1/status"},
		{"http", "GET", srv.URL, "-H"},
		{"http", "GET", srv.URL, "-H", "bad-header"},
		{"http", "GET", srv.URL, "-body"},
		{"http", "GET", srv.URL, "-unknown"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := run(env{timeout: 2 * time.Second}, args, &stdout, &stderr); got != 2 {
			t.Errorf("run(%v) = %d, want 2 (stderr=%q)", args, got, stderr.String())
		}
	}

	// Unreachable / invalid URL returns exit 1.
	stdout.Reset()
	stderr.Reset()
	if got := run(env{timeout: time.Second}, []string{"http", "GET", "http://127.0.0.1:1"}, &stdout, &stderr); got != 1 || !strings.Contains(stderr.String(), "probe http:") {
		t.Errorf("unreachable run = %d, stderr=%q", got, stderr.String())
	}
}
