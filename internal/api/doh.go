package api

import (
	"context"
	"encoding/base64"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	dohPath          = "/dns-query"
	dohMediaType     = "application/dns-message"
	dohRequestTime   = 10 * time.Second
	dohWriteTimeout  = 5 * time.Second
	dohMaxConcurrent = 64
	dohMaxPerSource  = 8
)

// dohGate bounds concurrent in-flight DoH requests both globally (dohMaxConcurrent)
// and per client network (dohMaxPerSource: /32 for IPv4, /56 for IPv6).
type dohGate struct {
	mu        sync.Mutex
	total     int
	perSource map[netip.Prefix]int
}

func newDoHGate() *dohGate {
	return &dohGate{perSource: make(map[netip.Prefix]int)}
}

// dohSourceKey returns the client network prefix used for per-source DoH concurrency limiting:
// /32 for IPv4 (including IPv4-mapped IPv6) and /56 for IPv6.
func dohSourceKey(addr netip.Addr) netip.Prefix {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	if addr.Is6() {
		p, _ := addr.Prefix(56)
		return p
	}
	return netip.PrefixFrom(addr, 32)
}

// acquire reserves a DoH concurrency slot for source, returning a release function or nil
// when either the global or per-source limit has been reached.
func (g *dohGate) acquire(source netip.Addr) func() {
	key := dohSourceKey(source)
	g.mu.Lock()
	if g.total >= dohMaxConcurrent || g.perSource[key] >= dohMaxPerSource {
		g.mu.Unlock()
		return nil
	}
	g.total++
	g.perSource[key]++
	g.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			g.total--
			if n := g.perSource[key] - 1; n <= 0 {
				delete(g.perSource, key)
			} else {
				g.perSource[key] = n
			}
			g.mu.Unlock()
		})
	}
}

// dohMaxEncodedLen is the length of a max-sized DNS wire message encoded with base64url without padding.
var dohMaxEncodedLen = base64.RawURLEncoding.EncodedLen(dns.MaxMessageLen)

// ServeDoH handles RFC 8484 DNS-over-HTTPS queries at /dns-query (specs/018).
// Queries are unauthenticated, excluded from API access_log and API answer counters,
// and delegated to Options.DoH which records query logs and DNS metrics with transport "doh".
func (a *API) ServeDoH(w http.ResponseWriter, h *http.Request) {
	if a.DoH == nil {
		writeDoHError(w, h, http.StatusNotFound, "Not Found", false)
		return
	}

	ctx, cancel := context.WithTimeout(h.Context(), dohRequestTime)
	defer cancel()

	proxies := *a.proxies.Load()
	c := clientOf(h, proxies)
	if !c.secure {
		writeDoHError(w, h, http.StatusForbidden, "DNS over HTTPS requires TLS or a trusted HTTPS reverse proxy.", true)
		return
	}

	if h.Method != http.MethodGet && h.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeDoHError(w, h, http.StatusMethodNotAllowed, "Only GET and POST are allowed for DNS over HTTPS.", true)
		return
	}

	if !acceptsDNSMessage(h.Header["Accept"]) {
		writeDoHError(w, h, http.StatusNotAcceptable, "The Accept header must allow application/dns-message.", true)
		return
	}

	var release func()
	if a.dohGate != nil {
		release = a.dohGate.acquire(c.address)
		if release == nil {
			w.Header().Set("Retry-After", "1")
			writeDoHError(w, h, http.StatusServiceUnavailable, "Too many concurrent DNS over HTTPS requests.", true)
			return
		}
		defer release()
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(dohRequestTime))
	var query []byte
	var status int
	var msg string
	var closeConn bool
	if h.Method == http.MethodGet {
		query, status, msg, closeConn = readDoHGet(h)
	} else {
		query, status, msg, closeConn = readDoHPost(h)
	}
	if status != 0 {
		if !closeConn {
			_ = rc.SetReadDeadline(time.Time{})
		}
		writeDoHError(w, h, status, msg, closeConn)
		return
	}
	_ = rc.SetReadDeadline(time.Time{})

	port := dohClientPort(h.RemoteAddr, c.address)
	var reply []byte
	var limited, ok bool
	if h.ProtoMajor == 3 {
		if h3, isH3 := a.DoH.(DoHHTTP3Responder); isH3 {
			reply, limited, ok = h3.RespondDoHHTTP3(ctx, c.address, port, query)
		} else {
			reply, limited, ok = a.DoH.RespondDoH(ctx, c.address, port, query)
		}
	} else {
		reply, limited, ok = a.DoH.RespondDoH(ctx, c.address, port, query)
	}
	if limited {
		w.Header().Set("Retry-After", "1")
		writeDoHError(w, h, http.StatusTooManyRequests, "Rate limit exceeded.", false)
		return
	}
	if !ok {
		if ctx.Err() != nil {
			w.Header().Set("Retry-After", "1")
			writeDoHError(w, h, http.StatusServiceUnavailable, "Request timed out or was canceled.", true)
			return
		}
		writeDoHError(w, h, http.StatusBadRequest, "Malformed DNS query message.", false)
		return
	}

	// Keep dohGate held through w.Write(reply) so slow readers cannot accumulate
	// unbounded in-flight DoH buffers or saturate shared HTTP connections, and cap
	// the response write with dohWriteTimeout (cleared afterward for keep-alive).
	_ = rc.SetWriteDeadline(time.Now().Add(dohWriteTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()

	hdr := w.Header()
	setDoHSecurityHeaders(hdr)
	hdr.Set("Content-Type", dohMediaType)
	hdr.Set("Content-Length", strconv.Itoa(len(reply)))
	hdr.Set("Cache-Control", dohCacheControl(reply))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply) //nolint:gosec // G705: binary DNS wire reply with Content-Type: application/dns-message and nosniff
}

func setDoHSecurityHeaders(hdr http.Header) {
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Referrer-Policy", "no-referrer")
}

func writeDoHError(w http.ResponseWriter, h *http.Request, status int, detail string, closeConn bool) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(dohWriteTimeout))
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	hdr := w.Header()
	setDoHSecurityHeaders(hdr)
	hdr.Set("Cache-Control", "no-store")
	if closeConn {
		if h != nil && h.ProtoMajor == 1 {
			hdr.Set("Connection", "close")
		}
		_ = rc.SetReadDeadline(time.Now())
	}
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	body := detail + "\n"
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body) //nolint:gosec // G705: constant plain-text error message with Content-Type: text/plain and nosniff
}

func readDoHGet(h *http.Request) (query []byte, status int, msg string, closeConn bool) {
	if h.ContentLength > 0 {
		return nil, http.StatusBadRequest, "GET /dns-query must not have a request body.", true
	}
	if h.ContentLength < 0 && h.Body != nil {
		var probe [1]byte
		n, err := h.Body.Read(probe[:])
		if n > 0 || (err != nil && err != io.EOF) {
			return nil, http.StatusBadRequest, "GET /dns-query must not have a request body.", true
		}
	}
	params, err := url.ParseQuery(h.URL.RawQuery)
	if err != nil {
		return nil, http.StatusBadRequest, "Invalid query string.", false
	}
	vals := params["dns"]
	if len(vals) != 1 || vals[0] == "" {
		return nil, http.StatusBadRequest, "Missing or repeated dns query parameter.", false
	}
	encoded := vals[0]
	if len(encoded) > dohMaxEncodedLen {
		return nil, http.StatusRequestEntityTooLarge, "DNS query exceeds maximum message size.", true
	}
	query, err = base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(query) == 0 {
		return nil, http.StatusBadRequest, "Invalid base64url dns parameter.", false
	}
	if len(query) > dns.MaxMessageLen {
		return nil, http.StatusRequestEntityTooLarge, "DNS query exceeds maximum message size.", true
	}
	return query, 0, "", false
}

func readDoHPost(h *http.Request) (query []byte, status int, msg string, closeConn bool) {
	if len(h.Header["Content-Type"]) != 1 || len(h.Header["Content-Encoding"]) > 0 {
		return nil, http.StatusUnsupportedMediaType, "Content-Type must be application/dns-message without Content-Encoding.", true
	}
	mediaType, _, err := mime.ParseMediaType(h.Header.Get("Content-Type"))
	if err != nil || mediaType != dohMediaType {
		return nil, http.StatusUnsupportedMediaType, "Content-Type must be application/dns-message.", true
	}
	if h.ContentLength > dns.MaxMessageLen {
		return nil, http.StatusRequestEntityTooLarge, "DNS query exceeds maximum message size.", true
	}
	body, err := io.ReadAll(io.LimitReader(h.Body, dns.MaxMessageLen+1))
	if err != nil {
		return nil, http.StatusBadRequest, "Could not read request body.", true
	}
	if len(body) > dns.MaxMessageLen {
		return nil, http.StatusRequestEntityTooLarge, "DNS query exceeds maximum message size.", true
	}
	if len(body) == 0 {
		return nil, http.StatusBadRequest, "Empty DNS query body.", false
	}
	return body, 0, "", false
}

// acceptsDNSMessage reports whether the Accept header values permit application/dns-message.
// Missing Accept header accepts any media type (RFC 9110 §12.5.1).
func acceptsDNSMessage(lines []string) bool {
	if len(lines) == 0 {
		return true
	}
	for _, item := range listOf(lines) {
		if item == "" {
			continue
		}
		mediaType, params, err := mime.ParseMediaType(item)
		if err != nil {
			continue
		}
		if mediaType != dohMediaType && mediaType != "application/*" && mediaType != "*/*" {
			continue
		}
		if qStr, hasQ := params["q"]; hasQ {
			q, err := strconv.ParseFloat(strings.TrimSpace(qStr), 64)
			if err != nil || math.IsNaN(q) || math.IsInf(q, 0) || q <= 0 || q > 1 {
				continue
			}
		}
		return true
	}
	return false
}

// dohClientPort returns the peer port when the request came directly from clientAddr,
// or 0 when the client IP was resolved through a trusted proxy.
func dohClientPort(remoteAddr string, clientAddr netip.Addr) uint16 {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return 0
	}
	if ap.Addr().WithZone("").Unmap() != clientAddr {
		return 0
	}
	return ap.Port()
}

// dohCacheControl computes RFC 8484 §5.1 Cache-Control from the lowest RR TTL in reply,
// using only internal/dns (D-0024). Error responses or replies with zero/no TTLs return no-cache.
func dohCacheControl(reply []byte) string {
	var m dns.Message
	if err := m.Unpack(reply); err != nil {
		return "no-cache"
	}
	if m.Header.RCode != dns.RCodeNoError && m.Header.RCode != dns.RCodeNXDomain {
		return "no-cache"
	}
	var minTTL uint32
	found := false
	for _, sect := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority, dns.SectionAdditional} {
		for rec := range m.Records(sect) {
			if !found || rec.TTL < minTTL {
				minTTL = rec.TTL
				found = true
			}
		}
	}
	if !found || minTTL == 0 {
		return "no-cache"
	}
	return "max-age=" + strconv.FormatUint(uint64(minTTL), 10)
}
