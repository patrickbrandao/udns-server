package web

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestEmbeddedInterface(t *testing.T) {
	t.Parallel()
	// The test passes with and without web/dist: either way FS has an index.html.
	index, err := fs.ReadFile(FS(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(index, []byte("udns-server")) {
		t.Errorf("index.html does not mention udns-server:\n%s", index)
	}
	if Built() {
		if bytes.Contains(index, []byte("was not built")) {
			t.Error("Built() is true but FS serves the warning page")
		}
	} else if !bytes.Contains(index, []byte("was not built")) {
		t.Error("Built() is false but FS does not serve the warning page")
	}

	rec := get(t, Handler(), "/", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
}

func TestRootChoosesDirectory(t *testing.T) {
	t.Parallel()
	missing := fstest.MapFS{"dist-missing/index.html": {Data: []byte("warning")}}
	if built(missing) {
		t.Error("built() is true without dist/index.html")
	}
	if got := readIndex(t, root(missing)); got != "warning" {
		t.Errorf("without dist, index.html = %q", got)
	}

	both := fstest.MapFS{
		"dist-missing/index.html": {Data: []byte("warning")},
		"dist/index.html":         {Data: []byte("app")},
	}
	if !built(both) {
		t.Error("built() is false with dist/index.html")
	}
	if got := readIndex(t, root(both)); got != "app" {
		t.Errorf("with dist, index.html = %q", got)
	}
}

func readIndex(t *testing.T, fsys fs.FS) string {
	t.Helper()
	data, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

var bigScript = strings.Repeat("console.log('udns');\n", 200)

func testHandler(t *testing.T) *handler {
	t.Helper()
	h, err := newHandler(fstest.MapFS{
		"index.html":           {Data: []byte("<!doctype html><title>app</title>")},
		"favicon.svg":          {Data: []byte("<svg></svg>")},
		"assets/index-abc.js":  {Data: []byte(bigScript)},
		"assets/logo-abc.png":  {Data: []byte("\x89PNG\r\n\x1a\n")},
		"assets/data-abc.bin":  {Data: []byte{0, 1, 2}},
		"assets/random-abc.js": {Data: randomBytes(4096)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// randomBytes returns data that gzip cannot shrink.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func get(t *testing.T, h http.Handler, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, h, http.MethodGet, target, header)
}

func do(t *testing.T, h http.Handler, method, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServeFiles(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	tests := []struct {
		target      string
		wantStatus  int
		wantType    string
		wantCache   string
		wantBodyHas string
	}{
		{"/", 200, "text/html; charset=utf-8", cacheRevalidate, "<title>app</title>"},
		{"/index.html", 200, "text/html; charset=utf-8", cacheRevalidate, "<title>app</title>"},
		{"/favicon.svg", 200, "image/svg+xml", cacheRevalidate, "<svg>"},
		{"/assets/index-abc.js", 200, "text/javascript; charset=utf-8", cacheImmutable, "console.log"},
		{"/assets/logo-abc.png", 200, "image/png", cacheImmutable, "PNG"},
		{"/assets/data-abc.bin", 200, "application/octet-stream", cacheImmutable, ""},
		// Paths of the interface, including zone names with dots, go to index.html.
		{"/zones/example.com", 200, "text/html; charset=utf-8", cacheRevalidate, "<title>app</title>"},
		{"/no/such/page", 200, "text/html; charset=utf-8", cacheRevalidate, "<title>app</title>"},
		{"/../../etc/passwd", 200, "text/html; charset=utf-8", cacheRevalidate, "<title>app</title>"},
		{"/assets", 404, "text/plain; charset=utf-8", "", "404"},
		{"/assets/", 404, "text/plain; charset=utf-8", "", "404"},
		{"/assets/missing.js", 404, "text/plain; charset=utf-8", "", "404"},
		{"/api", 404, "text/plain; charset=utf-8", "", "404"},
		{"/api/", 404, "text/plain; charset=utf-8", "", "404"},
		{"/api/v1/zones", 404, "text/plain; charset=utf-8", "", "404"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			t.Parallel()
			rec := get(t, h, tt.target, nil)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
			if got := rec.Header().Get("Cache-Control"); got != tt.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tt.wantCache)
			}
			if !strings.Contains(rec.Body.String(), tt.wantBodyHas) {
				t.Errorf("body does not contain %q", tt.wantBodyHas)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != ContentSecurityPolicy {
				t.Errorf("Content-Security-Policy = %q", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q", got)
			}
		})
	}
}

func TestContentSecurityPolicyAllowsOnlySelf(t *testing.T) {
	t.Parallel()
	for directive := range strings.SplitSeq(ContentSecurityPolicy, ";") {
		for _, source := range strings.Fields(directive)[1:] {
			if source != "'self'" && source != "'none'" {
				t.Errorf("directive %q allows %s", strings.TrimSpace(directive), source)
			}
		}
	}
}

func TestGzip(t *testing.T) {
	t.Parallel()
	h := testHandler(t)

	plain := get(t, h, "/assets/index-abc.js", nil)
	if plain.Header().Get("Content-Encoding") != "" || plain.Body.String() != bigScript {
		t.Fatal("response without Accept-Encoding is not the plain file")
	}
	if plain.Header().Get("Vary") != "Accept-Encoding" {
		t.Errorf("Vary = %q", plain.Header().Get("Vary"))
	}

	rec := get(t, h, "/assets/index-abc.js", map[string]string{"Accept-Encoding": "br, gzip"})
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q", rec.Header().Get("Content-Encoding"))
	}
	if rec.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Error("gzip and plain responses share the ETag")
	}
	if rec.Body.Len() >= len(bigScript) {
		t.Errorf("compressed size %d is not below %d", rec.Body.Len(), len(bigScript))
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
		t.Errorf("Content-Length = %s, body has %d bytes", got, rec.Body.Len())
	}
	if string(decoded(t, rec)) != bigScript {
		t.Error("decompressed body differs from the file")
	}

	// Small and incompressible files are always sent as they are.
	for _, target := range []string{"/favicon.svg", "/assets/random-abc.js"} {
		rec := get(t, h, target, map[string]string{"Accept-Encoding": "gzip"})
		if rec.Header().Get("Content-Encoding") != "" || rec.Header().Get("Vary") != "" {
			t.Errorf("%s: Content-Encoding = %q, Vary = %q", target,
				rec.Header().Get("Content-Encoding"), rec.Header().Get("Vary"))
		}
	}
}

// decoded returns the body of a response, decompressed when it is gzip.
func decoded(t *testing.T, rec *httptest.ResponseRecorder) []byte {
	t.Helper()
	if rec.Header().Get("Content-Encoding") != "gzip" {
		return rec.Body.Bytes()
	}
	zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAcceptsGzip(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{
		"":                   false,
		"gzip":               true,
		"GZIP":               true,
		"br, gzip":           true,
		"gzip;q=0.5":         true,
		"gzip; q=0":          false,
		"gzip;q=0.000":       false,
		"gzip;q=bad":         false,
		"gzip;q=-1":          false,
		"*":                  true,
		"*;q=0":              false,
		"*;q=0, gzip":        true,
		"gzip;q=0, *":        false,
		"identity":           false,
		"deflate, br":        false,
		"gzip;level=1":       true,
		"x-gzip, deflate":    false,
		"gzip;q=1;foo=bar":   true,
		" gzip ; Q=0.1 , br": true,
	}
	for accept, want := range tests {
		if got := acceptsGzip(accept); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", accept, got, want)
		}
	}
}

func TestNotModified(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	first := get(t, h, "/assets/index-abc.js", map[string]string{"Accept-Encoding": "gzip"})
	tag := first.Header().Get("ETag")
	if tag == "" {
		t.Fatal("no ETag")
	}

	for _, inm := range []string{tag, "W/" + tag, `"other", ` + tag, "*"} {
		rec := get(t, h, "/assets/index-abc.js", map[string]string{
			"Accept-Encoding": "gzip",
			"If-None-Match":   inm,
		})
		if rec.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %s: status = %d", inm, rec.Code)
		}
		if rec.Body.Len() != 0 || rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("If-None-Match %s: 304 has a body or Content-Encoding", inm)
		}
		if rec.Header().Get("ETag") != tag {
			t.Errorf("If-None-Match %s: ETag = %q", inm, rec.Header().Get("ETag"))
		}
	}

	// The tag of the compressed file does not match the plain representation.
	rec := get(t, h, "/assets/index-abc.js", map[string]string{"If-None-Match": tag})
	if rec.Code != http.StatusOK {
		t.Errorf("plain request with the gzip ETag: status = %d", rec.Code)
	}
}

func TestMethods(t *testing.T) {
	t.Parallel()
	h := testHandler(t)

	head := do(t, h, http.MethodHead, "/assets/index-abc.js", nil)
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Errorf("HEAD: status = %d, body = %d bytes", head.Code, head.Body.Len())
	}
	if got := head.Header().Get("Content-Length"); got != strconv.Itoa(len(bigScript)) {
		t.Errorf("HEAD: Content-Length = %s", got)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := do(t, h, method, "/", nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: status = %d", method, rec.Code)
		}
		if rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: Allow = %q", method, rec.Header().Get("Allow"))
		}
	}
}

func TestNewHandlerErrors(t *testing.T) {
	t.Parallel()
	if _, err := newHandler(fstest.MapFS{"app.js": {Data: []byte("x")}}); !errors.Is(err, errNoIndex) {
		t.Errorf("without index.html: error = %v", err)
	}
	if _, err := newHandler(failingFS{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("failing file system: error = %v", err)
	}
}

// failingFS lists one file that cannot be read.
type failingFS struct{}

func (failingFS) Open(name string) (fs.File, error) {
	if name == "." {
		return fstest.MapFS{"index.html": {}}.Open(".")
	}
	return nil, fs.ErrPermission
}
