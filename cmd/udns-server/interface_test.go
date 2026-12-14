package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/web"
)

// linkedFile finds the files that the page of the interface loads.
var linkedFile = regexp.MustCompile(`(?:src|href)="(/[^"]+)"`)

// front returns the address of a reverse proxy for a server, which says who its client is, as in specs/003.
func front(t *testing.T, server string, start func(*httptest.Server)) string {
	t.Helper()
	target, err := url.Parse(server)
	must(t, err)
	p := httptest.NewUnstartedServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.SetXForwarded()
	}})
	start(p)
	t.Cleanup(p.Close)
	return p.URL
}

// TestServeInterface opens the web interface, and signs in, in each way of reaching the HTTP services of specs/003.
func TestServeInterface(t *testing.T) {
	dir := shortDir(t)
	certFile, keyFile := certificate(t, dir, time.Now().Add(time.Hour))
	e := newTestEnv(t, map[string]string{
		"UDNS_DATA_DIR": dir, "UDNS_LOG_SERVICE": "stdout", "UDNS_ADMIN_USERNAME": "alice", "UDNS_ADMIN_PASSWORD": adminPassword,
		"UDNS_HTTP_LISTEN": anyPort, "UDNS_HTTPS_LISTEN": anyOtherPort, "UDNS_HTTPS_CERT_FILE": certFile, "UDNS_HTTPS_KEY_FILE": keyFile,
		"UDNS_TRUSTED_PROXIES": "127.0.0.0/8",
	})
	_, done := startServe(t, e)
	started := waitRecord(t, e.stdout.String, "started")
	address := func(name string) string {
		text, _ := started[name].(string)
		return text
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: the certificates are of the test
	defer client.CloseIdleConnections()
	for _, way := range []struct {
		name, base string
		signIn     int
	}{
		// The address is the one of a proxy of the list, which does not say that its client used HTTPS.
		{"HTTP of the server", "http://" + address("http"), http.StatusForbidden},
		{"HTTPS of the server", "https://" + address("https"), http.StatusOK},
		{"HTTPS of a proxy", front(t, "http://"+address("http"), (*httptest.Server).StartTLS), http.StatusOK},
		{"HTTP of a proxy", front(t, "http://"+address("http"), (*httptest.Server).Start), http.StatusForbidden},
	} {
		get := func(path string) (int, http.Header, string) {
			t.Helper()
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, way.base+path, http.NoBody)
			must(t, err)
			answer, err := client.Do(r)
			must(t, err)
			defer func() { _ = answer.Body.Close() }()
			body, err := io.ReadAll(answer.Body)
			must(t, err)
			if answer.Header.Get("Content-Security-Policy") == "" || answer.Header.Get("Strict-Transport-Security") != "" {
				t.Errorf("%s, %s: headers %v", way.name, path, answer.Header)
			}
			return answer.StatusCode, answer.Header, string(body)
		}
		for _, path := range []string{"/", "/zones/example.com"} {
			status, header, page := get(path)
			if status != http.StatusOK || header.Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(page, "udns-server</title>") ||
				!strings.Contains(header.Get("Content-Security-Policy"), "style-src 'self' 'nonce-") {
				t.Errorf("%s, %s: %d %v", way.name, path, status, header)
			}
			if strings.Contains(page, "was not built") == web.Built() {
				t.Errorf("%s, %s: not the interface that is in the binary:\n%s", way.name, path, page)
			}
			files := linkedFile.FindAllStringSubmatch(page, -1)
			if web.Built() && len(files) < 3 { // the icon, the style and the script
				t.Errorf("%s, %s: the page loads %v", way.name, path, files)
			}
			for _, file := range files {
				if status, header, _ := get(file[1]); status != http.StatusOK || strings.Contains(header.Get("Content-Type"), "html") {
					t.Errorf("%s, %s: %d %v", way.name, file[1], status, header)
				}
			}
		}
		for _, path := range []string{"/api", "/api/", "/api/v1/nothing"} {
			if status, header, body := get(path); status != http.StatusNotFound || header.Get("Content-Type") != "application/problem+json" {
				t.Errorf("%s, %s: %d %s", way.name, path, status, body)
			}
		}
		user := &apiClient{t: t, base: way.base, client: client}
		if got := user.signIn("alice", adminPassword, nil); got != way.signIn {
			t.Errorf("%s: signing in: %d, want %d", way.name, got, way.signIn)
		}
	}
	stopServe(t, e, done)
}
