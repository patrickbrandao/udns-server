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
	"os"
	"regexp"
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

	h, err := newHandler(FS())
	if err != nil {
		t.Fatalf("embedded interface: %v", err)
	}
	rec := get(t, h, "/", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	checkPageNonce(t, rec)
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

const testIndex = `<!doctype html><html><head><meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" />` +
	`<title>app</title></head><body></body></html>`

func testHandler(t *testing.T) *handler {
	t.Helper()
	h, err := newHandler(fstest.MapFS{
		"index.html":           {Data: []byte(testIndex)},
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
		{"/", 200, "text/html; charset=utf-8", cacheNoStore, "<title>app</title>"},
		{"/index.html", 200, "text/html; charset=utf-8", cacheNoStore, "<title>app</title>"},
		{"/favicon.svg", 200, "image/svg+xml", cacheRevalidate, "<svg>"},
		{"/assets/index-abc.js", 200, "text/javascript; charset=utf-8", cacheImmutable, "console.log"},
		{"/assets/logo-abc.png", 200, "image/png", cacheImmutable, "PNG"},
		{"/assets/data-abc.bin", 200, "application/octet-stream", cacheImmutable, ""},
		// Paths of the interface, including zone names with dots, go to index.html.
		{"/zones/example.com", 200, "text/html; charset=utf-8", cacheNoStore, "<title>app</title>"},
		{"/no/such/page", 200, "text/html; charset=utf-8", cacheNoStore, "<title>app</title>"},
		{"/../../etc/passwd", 200, "text/html; charset=utf-8", cacheNoStore, "<title>app</title>"},
		{"/assets", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
		{"/assets/", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
		{"/assets/missing.js", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
		{"/api", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
		{"/api/", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
		{"/api/v1/zones", 404, "text/plain; charset=utf-8", cacheNoStore, "404"},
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
			policy := rec.Header().Get("Content-Security-Policy")
			if strings.Contains(tt.wantBodyHas, "<title>app</title>") {
				checkPageNonce(t, rec)
			} else if policy != ContentSecurityPolicy {
				t.Errorf("Content-Security-Policy = %q", policy)
			}
		})
	}
}

// TestHeadersOfEveryResponse covers what is not a file too: an error page, or a 304, which
// replaces the headers that the browser kept.
func TestHeadersOfEveryResponse(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	tag := get(t, h, "/assets/index-abc.js", nil).Header().Get("ETag")
	for _, tt := range []struct {
		method, target, ifNoneMatch string
		want                        int
	}{
		{http.MethodGet, "/", "", 200},
		{http.MethodGet, "/assets/index-abc.js", "", 200},
		{http.MethodGet, "/assets/index-abc.js", tag, 304},
		{http.MethodGet, "/assets/missing.js", "", 404},
		{http.MethodPost, "/", "", 405},
	} {
		rec := do(t, h, tt.method, tt.target, map[string]string{"If-None-Match": tt.ifNoneMatch})
		if rec.Code != tt.want {
			t.Errorf("%s %s: status = %d, want %d", tt.method, tt.target, rec.Code, tt.want)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Security-Policy"), cspHead) {
			t.Errorf("%d: Content-Security-Policy = %q", tt.want, rec.Header().Get("Content-Security-Policy"))
		}
		for name, want := range map[string]string{
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "no-referrer",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Strict-Transport-Security":    "",
		} {
			if got := rec.Header().Get(name); got != want {
				t.Errorf("%d: %s = %q, want %q", tt.want, name, got, want)
			}
		}
		if rec.Code >= 400 && rec.Header().Get("Cache-Control") != cacheNoStore {
			t.Errorf("%d: Cache-Control = %q", tt.want, rec.Header().Get("Cache-Control"))
		}
	}
}

func TestContentSecurityPolicyAllowsOnlySelf(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{ContentSecurityPolicy, pagePolicy("NONCE")} {
		for directive := range strings.SplitSeq(policy, ";") {
			fields := strings.Fields(directive)
			for _, source := range fields[1:] {
				nonce := fields[0] == "style-src" && source == "'nonce-NONCE'"
				if source != "'self'" && source != "'none'" && !nonce {
					t.Errorf("directive %q allows %s", strings.TrimSpace(directive), source)
				}
			}
		}
	}
	if want := strings.Replace(ContentSecurityPolicy, "style-src 'self'", "style-src 'self' 'nonce-NONCE'", 1); pagePolicy("NONCE") != want {
		t.Errorf("pagePolicy = %q, want %q", pagePolicy("NONCE"), want)
	}
}

// pageNonce matches the policy of index.html and captures its nonce: 26 characters of
// base32, 130 random bits.
var pageNonce = regexp.MustCompile(`^` + regexp.QuoteMeta(cspHead) + ` 'nonce-([A-Z2-7]{26})'` +
	regexp.QuoteMeta(cspTail) + `$`)

// checkPageNonce verifies that a response of index.html has a nonce in its policy, the
// same nonce in its <meta name="csp-nonce"> element and nowhere else in the body, no ETag,
// and Cache-Control no-store. It returns the nonce.
func checkPageNonce(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	m := pageNonce.FindStringSubmatch(rec.Header().Get("Content-Security-Policy"))
	if m == nil {
		t.Fatalf("index.html: Content-Security-Policy = %q", rec.Header().Get("Content-Security-Policy"))
	}
	meta := `<meta name="csp-nonce" nonce="` + m[1] + `"`
	if body := decoded(t, rec); len(body) > 0 {
		if bytes.Count(body, []byte(meta)) != 1 || bytes.Count(body, []byte(m[1])) != 1 {
			t.Errorf("index.html does not have the nonce exactly once, in %s>:\n%s", meta, body)
		}
		if bytes.Contains(body, []byte(nonceMarker)) {
			t.Errorf("index.html still has the marker %s:\n%s", nonceMarker, body)
		}
	}
	if rec.Header().Get("ETag") != "" {
		t.Errorf("index.html has ETag %q", rec.Header().Get("ETag"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("index.html: Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	return m[1]
}

func TestIndexNonce(t *testing.T) {
	t.Parallel()
	bigIndex := `<!DOCTYPE html><HTML><HEAD lang=en><meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" />` +
		"<title>app</title></HEAD><body>" +
		strings.Repeat("<p>udns</p>", 100) + "</body></HTML>"
	h, err := newHandler(fstest.MapFS{"index.html": {Data: []byte(bigIndex)}})
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for range 3 {
		rec := get(t, h, "/", map[string]string{"Accept-Encoding": "gzip", "If-None-Match": "*"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; index.html must never answer 304", rec.Code)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Vary") != "Accept-Encoding" {
			t.Errorf("Content-Encoding = %q, Vary = %q", rec.Header().Get("Content-Encoding"), rec.Header().Get("Vary"))
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Errorf("Content-Length = %s, body has %d bytes", got, rec.Body.Len())
		}
		body := string(decoded(t, rec))
		nonce := checkPageNonce(t, rec)
		if want := `<!DOCTYPE html><HTML><HEAD lang=en><meta name="csp-nonce" nonce="` + nonce + `" /><title>`; !strings.HasPrefix(body, want) {
			t.Errorf("body does not contain %s", want)
		}
		if seen[nonce] {
			t.Errorf("nonce %s repeated", nonce)
		}
		seen[nonce] = true
	}

	plain := get(t, h, "/index.html", nil)
	checkPageNonce(t, plain)
	if plain.Header().Get("Content-Encoding") != "" {
		t.Errorf("without Accept-Encoding: Content-Encoding = %q", plain.Header().Get("Content-Encoding"))
	}

	head := do(t, h, http.MethodHead, "/zones", nil)
	checkPageNonce(t, head)
	if head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD: body = %d bytes, Content-Length = %q", head.Body.Len(), head.Header().Get("Content-Length"))
	}

	// A small page is not compressed.
	small := get(t, testHandler(t), "/", map[string]string{"Accept-Encoding": "gzip"})
	checkPageNonce(t, small)
	if small.Header().Get("Content-Encoding") != "" || small.Header().Get("Vary") != "" {
		t.Errorf("small page: Content-Encoding = %q, Vary = %q",
			small.Header().Get("Content-Encoding"), small.Header().Get("Vary"))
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
	noMarker := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><html><head></head></html>")}}
	if _, err := newHandler(noMarker); !errors.Is(err, errNoMarker) {
		t.Errorf("without the marker: error = %v", err)
	}
	if _, err := newHandler(failingFS{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("failing file system: error = %v", err)
	}
}

// TestSplitIndex covers pages whose insertion point is missing or ambiguous: each one
// fails with an error, instead of being served without a nonce or with broken HTML.
func TestSplitIndex(t *testing.T) {
	t.Parallel()
	const meta = `<meta name="csp-nonce" nonce="__UDNS_CSP_NONCE__" />`
	tests := []struct {
		name, page string
		want       error
	}{
		// Found by the review of task 009: a <head> in a comment before the real one, and
		// a ">" inside an attribute of <head>.
		{"head in a comment", `<!-- the <head> element --><html><head><title>x</title></head></html>`, errNoMarker},
		{"> in an attribute", `<html><head data-x="a>b"><title>x</title></head></html>`, errNoMarker},
		{"marker outside the element", `<html><head><meta name="x" content="__UDNS_CSP_NONCE__" /></head></html>`, errNoMarker},
		{"marker twice", `<html><head>` + meta + meta + `</head></html>`, errMarkerRepeated},
		{"marker in a comment", `<html><head><!-- ` + meta + ` --></head></html>`, errMarkerInComment},
		{"marker after an open comment", `<html><head><!-- x --><!-- ` + meta + `</head></html>`, errMarkerInComment},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := splitIndex([]byte(tt.page)); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
			if _, err := newHandler(fstest.MapFS{"index.html": {Data: []byte(tt.page)}}); !errors.Is(err, tt.want) {
				t.Errorf("newHandler: error = %v, want %v", err, tt.want)
			}
		})
	}

	page := `<!doctype html><!-- comment --><html><head data-x="a>b">` + meta + `</head></html>`
	head, tail, err := splitIndex([]byte(page))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(head) + "NONCE" + string(tail); got != strings.Replace(page, nonceMarker, "NONCE", 1) {
		t.Errorf("split page = %s", got)
	}
}

// TestPagesHaveMarker checks the sources of both pages, so that a missing marker fails
// even when web/dist is not built.
func TestPagesHaveMarker(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"index.html", missingDir + "/index.html"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := splitIndex(data); err != nil {
			t.Errorf("web/%s: %v", name, err)
		}
	}
	if Built() {
		data, err := fs.ReadFile(embedded, builtDir+"/index.html")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := splitIndex(data); err != nil {
			t.Errorf("web/%s/index.html, as built: %v", builtDir, err)
		}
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
