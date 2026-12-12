package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// ContentSecurityPolicy is sent with every response of Handler. The interface loads
// scripts, styles, images and fonts only from its own origin, and talks only to the API
// of the same origin (specs/011).
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Files under assetsDir have the hash of their content in the name, so they never change.
const assetsDir = "assets/"

const (
	cacheImmutable  = "public, max-age=31536000, immutable"
	cacheRevalidate = "no-cache"
	// Smaller files are not worth compressing.
	minGzipSize = 512
)

// contentTypes fixes the types of the files produced by the build, so that responses do
// not depend on the MIME tables of the host.
var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".html":  "text/html; charset=utf-8",
	".ico":   "image/x-icon",
	".js":    "text/javascript; charset=utf-8",
	".json":  "application/json",
	".map":   "application/json",
	".mjs":   "text/javascript; charset=utf-8",
	".png":   "image/png",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".webp":  "image/webp",
	".woff2": "font/woff2",
}

// compressible lists the extensions whose files are also kept compressed with gzip.
var compressible = map[string]bool{
	".css": true, ".html": true, ".js": true, ".json": true, ".map": true,
	".mjs": true, ".svg": true, ".txt": true,
}

// errNoIndex means that the files of the interface have no index.html at the root.
var errNoIndex = errors.New("index.html not found")

// file is one file of the interface, kept in memory with its precomputed headers.
type file struct {
	data        []byte
	gzip        []byte // nil when compression does not pay off
	contentType string
	etag        string
	gzipETag    string
	cache       string
}

type handler struct {
	files map[string]*file
	index *file
}

// Handler returns an http.Handler that serves the interface returned by FS. Mount it at
// "/", after the routes of the API.
//
//   - Files are served with their content type, an ETag, and gzip when the client accepts it.
//   - Files under /assets/ are cached for one year; the others are revalidated on each use.
//   - A path that is not a file returns index.html, so that the router of the interface
//     shows the page, or its own "page not found".
//   - Paths under /api/ and missing files under /assets/ answer 404.
//   - Only GET and HEAD are accepted.
//   - Every response carries ContentSecurityPolicy and other protective headers.
func Handler() http.Handler {
	h, err := newHandler(FS())
	if err != nil {
		// The files are embedded in the binary: an error here is a build defect.
		panic(fmt.Sprintf("web: embedded interface: %v", err))
	}
	return h
}

// newHandler reads every file of fsys into memory. fsys must have index.html at the root.
func newHandler(fsys fs.FS) (*handler, error) {
	h := &handler{files: map[string]*file{}}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		f, err := newFile(name, data)
		if err != nil {
			return fmt.Errorf("compress %s: %w", name, err)
		}
		h.files[name] = f
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk files: %w", err)
	}
	h.index = h.files["index.html"]
	if h.index == nil {
		return nil, errNoIndex
	}
	return h, nil
}

func newFile(name string, data []byte) (*file, error) {
	ext := path.Ext(name)
	f := &file{
		data:        data,
		contentType: contentType(ext, data),
		etag:        etag(data, ""),
		cache:       cacheRevalidate,
	}
	if strings.HasPrefix(name, assetsDir) {
		f.cache = cacheImmutable
	}
	if compressible[ext] && len(data) >= minGzipSize {
		compressed, err := compress(data)
		if err != nil {
			return nil, err
		}
		if len(compressed) < len(data) {
			f.gzip = compressed
			f.gzipETag = etag(data, "-gzip")
		}
	}
	return f, nil
}

// compress returns data compressed with gzip at the best level.
func compress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if _, err := zw.Write(data); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	return buf.Bytes(), nil
}

func contentType(ext string, data []byte) string {
	if t, ok := contentTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	return http.DetectContentType(data)
}

// etag returns a strong entity tag derived from the content.
func etag(data []byte, suffix string) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + suffix + `"`
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Content-Security-Policy", ContentSecurityPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clean := path.Clean("/" + r.URL.Path)
	name := strings.TrimPrefix(clean, "/")
	f, ok := h.files[name]
	switch {
	case ok:
	case under(name, "api") || under(name, strings.TrimSuffix(assetsDir, "/")):
		http.NotFound(w, r)
		return
	default:
		f = h.index
	}
	serve(w, r, f)
}

// under reports whether name is dir or a path inside it.
func under(name, dir string) bool {
	return name == dir || strings.HasPrefix(name, dir+"/")
}

func serve(w http.ResponseWriter, r *http.Request, f *file) {
	header := w.Header()
	body, tag := f.data, f.etag
	if f.gzip != nil {
		header.Add("Vary", "Accept-Encoding")
		if acceptsGzip(r.Header.Get("Accept-Encoding")) {
			body, tag = f.gzip, f.gzipETag
			header.Set("Content-Encoding", "gzip")
		}
	}
	header.Set("Content-Type", f.contentType)
	header.Set("Cache-Control", f.cache)
	header.Set("ETag", tag)

	if etagMatches(r.Header.Get("If-None-Match"), tag) {
		header.Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// acceptsGzip reports whether an Accept-Encoding header allows gzip (RFC 9110, 12.5.3).
// An explicit gzip entry takes precedence over "*".
func acceptsGzip(accept string) bool {
	gzipQ, starQ := -1.0, -1.0
	for part := range strings.SplitSeq(accept, ",") {
		coding, params, _ := strings.Cut(part, ";")
		switch strings.ToLower(strings.TrimSpace(coding)) {
		case "gzip":
			gzipQ = quality(params)
		case "*":
			starQ = quality(params)
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return starQ > 0
}

// quality returns the weight in the parameters of an Accept-Encoding entry: 1 when absent,
// 0 when invalid.
func quality(params string) float64 {
	for param := range strings.SplitSeq(params, ";") {
		key, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if found && strings.EqualFold(strings.TrimSpace(key), "q") {
			q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || q < 0 {
				return 0
			}
			return q
		}
	}
	return 1
}

// etagMatches applies the weak comparison of If-None-Match (RFC 9110, 13.1.2).
func etagMatches(ifNoneMatch, tag string) bool {
	for candidate := range strings.SplitSeq(ifNoneMatch, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == tag {
			return true
		}
	}
	return false
}
