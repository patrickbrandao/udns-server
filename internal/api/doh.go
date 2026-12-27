package api

import (
	"container/list"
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
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const (
	dohPath                = "/dns-query"
	dohMediaType           = "application/dns-message"
	dohRequestTime         = 10 * time.Second
	dohReadTimeout         = 3 * time.Second
	dohOverloadReadTimeout = 500 * time.Millisecond
	dohWriteTimeout        = 5 * time.Second
	dohMaxConcurrent       = 64
	dohMaxPerSource        = 8
	dohMaxDraining         = dohMaxConcurrent / 4
)

type dohSlot struct {
	key     netip.Prefix
	cancel  func()
	elem    *list.Element
	evicted atomic.Bool
}

// dohGate bounds concurrent in-flight DoH requests both globally (dohMaxConcurrent, plus
// at most dohMaxDraining evicted requests draining so total+totalDraining <= 80) and per
// client network (dohMaxPerSource: /32 for IPv4, /56 for IPv6), with fair FIFO preemption
// when a brand-new source arrives under global saturation.
type dohGate struct {
	mu             sync.Mutex
	total          int
	totalDraining  int
	perSource      map[netip.Prefix]int
	draining       map[netip.Prefix]int
	order          list.List // FIFO of *dohSlot (oldest at Front)
	overloadedFlag atomic.Bool
}

func newDoHGate() *dohGate {
	return &dohGate{
		perSource: make(map[netip.Prefix]int),
		draining:  make(map[netip.Prefix]int),
	}
}

// overloaded reports whether active and draining DoH slots exceed 50% of dohMaxConcurrent.
func (g *dohGate) overloaded() bool {
	return g.overloadedFlag.Load()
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

// acquire reserves a DoH concurrency slot for source, returning an idempotent release
// function and the slot's eviction flag, or (nil, nil) when the per-source limit is reached
// or the global limit is saturated with no fair preemption victim (or dohMaxDraining is full).
// When total+totalDraining >= dohMaxConcurrent and a brand-new source (zero active and zero
// draining slots) arrives while totalDraining < dohMaxDraining, the oldest active slot
// belonging to a source with perSource > 1 is preempted: its cancel callback is invoked outside
// g.mu and the slot remains accounted in draining[victim] and totalDraining until its handler
// exits so evicted requests stay bounded both per source (dohMaxPerSource) and globally
// (total + totalDraining <= dohMaxConcurrent + dohMaxDraining).
func (g *dohGate) acquire(source netip.Addr, cancel func()) (release func(), evicted *atomic.Bool) {
	key := dohSourceKey(source)
	var victimCancel func()

	g.mu.Lock()
	if g.perSource[key]+g.draining[key] >= dohMaxPerSource {
		g.mu.Unlock()
		return nil, nil
	}
	if g.total+g.totalDraining >= dohMaxConcurrent {
		if g.perSource[key] != 0 || g.draining[key] != 0 || g.totalDraining >= dohMaxDraining {
			g.mu.Unlock()
			return nil, nil
		}
		victim := g.findPreemptVictimLocked()
		if victim == nil {
			g.mu.Unlock()
			return nil, nil
		}
		g.evictLocked(victim)
		victimCancel = victim.cancel
	}

	slot := &dohSlot{
		key:    key,
		cancel: cancel,
	}
	slot.elem = g.order.PushBack(slot)
	g.total++
	g.perSource[key]++
	g.overloadedFlag.Store(g.total+g.totalDraining > dohMaxConcurrent/2)
	g.mu.Unlock()

	if victimCancel != nil {
		victimCancel()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if slot.evicted.Load() {
				g.totalDraining--
				if n := g.draining[key] - 1; n <= 0 {
					delete(g.draining, key)
				} else {
					g.draining[key] = n
				}
			} else {
				if slot.elem != nil {
					g.order.Remove(slot.elem)
					slot.elem = nil
				}
				g.total--
				if n := g.perSource[key] - 1; n <= 0 {
					delete(g.perSource, key)
				} else {
					g.perSource[key] = n
				}
			}
			g.overloadedFlag.Store(g.total+g.totalDraining > dohMaxConcurrent/2)
			g.mu.Unlock()
		})
	}, &slot.evicted
}

func (g *dohGate) findPreemptVictimLocked() *dohSlot {
	for e := g.order.Front(); e != nil; e = e.Next() {
		s, ok := e.Value.(*dohSlot)
		if ok && g.perSource[s.key] > 1 {
			return s
		}
	}
	return nil
}

func (g *dohGate) evictLocked(victim *dohSlot) {
	victim.evicted.Store(true)
	if victim.elem != nil {
		g.order.Remove(victim.elem)
		victim.elem = nil
	}
	g.total--
	if n := g.perSource[victim.key] - 1; n <= 0 {
		delete(g.perSource, victim.key)
	} else {
		g.perSource[victim.key] = n
	}
	g.draining[victim.key]++
	g.totalDraining++
	g.overloadedFlag.Store(g.total+g.totalDraining > dohMaxConcurrent/2)
}

// dohIO coordinates per-request HTTP read/write deadline updates between ServeDoH and
// asynchronous dohGate preemption callbacks. Holding mu ensures ResponseController deadlines
// are never touched after ServeDoH returns (preventing races with HTTP/1.1 keep-alive reuse
// and HTTP/2 handlerDone teardown) and prevents ServeDoH from overwriting an eviction deadline
// with a fresh timeout.
type dohIO struct {
	rc      *http.ResponseController
	mu      sync.Mutex
	aborted bool
	done    bool
}

func (c *dohIO) abort() {
	c.mu.Lock()
	if !c.aborted {
		c.aborted = true
		if !c.done {
			// Strictly in the past so HTTP/2 triggers onReadTimeout/onWriteTimeout synchronously
			// and HTTP/1.1 / HTTP/3 unblock in-flight reads and writes immediately.
			past := time.Now().Add(-time.Second)
			_ = c.rc.SetReadDeadline(past)
			_ = c.rc.SetWriteDeadline(past)
		}
	}
	c.mu.Unlock()
}

func (c *dohIO) finish(clearH1Write bool) {
	c.mu.Lock()
	if !c.done {
		c.done = true
		if clearH1Write && !c.aborted {
			_ = c.rc.SetWriteDeadline(time.Time{})
		}
	}
	c.mu.Unlock()
}

func (c *dohIO) setReadDeadline(t time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.aborted || c.done {
		return false
	}
	_ = c.rc.SetReadDeadline(t)
	return true
}

func (c *dohIO) setWriteDeadline(t time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.aborted || c.done {
		return false
	}
	_ = c.rc.SetWriteDeadline(t)
	return true
}

// dohMaxEncodedLen is the length of a max-sized DNS wire message encoded with base64url without padding.
var dohMaxEncodedLen = base64.RawURLEncoding.EncodedLen(dns.MaxMessageLen)

// ServeDoH handles RFC 8484 DNS-over-HTTPS queries at /dns-query (specs/018).
// Queries are unauthenticated, excluded from API access_log and API answer counters,
// and delegated to Options.DoH which records query logs and DNS metrics with transport "doh".
func (a *API) ServeDoH(w http.ResponseWriter, h *http.Request) {
	if a.DoH == nil {
		writeDoHError(w, h, http.StatusNotFound, dohErrNotFound, false)
		return
	}

	proxies := *a.proxies.Load()
	c := clientOf(h, proxies)
	if !c.secure {
		writeDoHError(w, h, http.StatusForbidden, dohErrHTTPSRequired, true)
		return
	}

	if h.Method != http.MethodGet && h.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeDoHError(w, h, http.StatusMethodNotAllowed, dohErrMethodNotAllowed, true)
		return
	}

	if !acceptsDNSMessage(h.Header["Accept"]) {
		writeDoHError(w, h, http.StatusNotAcceptable, dohErrNotAcceptable, true)
		return
	}

	// Validate POST headers, reject GET with known non-empty Content-Length, and decode GET ?dns=
	// before acquiring dohGate so invalid requests never consume concurrency slots or preempt
	// legitimate clients.
	var query []byte
	if h.Method == http.MethodGet {
		if h.ContentLength > 0 {
			writeDoHError(w, h, http.StatusBadRequest, dohErrGetBody, true)
			return
		}
		var status int
		var errKind dohErrorKind
		var closeConn bool
		query, status, errKind, closeConn = parseDoHGetQuery(h)
		if status != 0 {
			if h.ContentLength != 0 {
				closeConn = true
			}
			writeDoHError(w, h, status, errKind, closeConn)
			return
		}
	} else {
		if status, errKind, closeConn := validateDoHPostHeaders(h); status != 0 {
			writeDoHError(w, h, status, errKind, closeConn)
			return
		}
	}

	ctx, cancel := context.WithTimeout(h.Context(), dohRequestTime)
	defer cancel()

	ioCtrl := &dohIO{rc: http.NewResponseController(w)}
	cancelReq := func() {
		cancel()
		ioCtrl.abort()
	}

	var release func()
	var evicted *atomic.Bool
	if a.dohGate != nil {
		release, evicted = a.dohGate.acquire(c.address, cancelReq)
		if release == nil {
			w.Header().Set("Retry-After", "1")
			writeDoHError(w, h, http.StatusServiceUnavailable, dohErrTooManyConcurrent, true)
			return
		}
		defer release()
	}
	// Always disarm ioCtrl before release() and before ServeDoH returns so an asynchronous
	// preemption callback never touches ResponseController after the handler completes.
	defer ioCtrl.finish(false)

	if h.Method == http.MethodPost || h.ContentLength != 0 {
		readTimeout := dohReadTimeout
		if a.dohGate != nil && a.dohGate.overloaded() {
			readTimeout = dohOverloadReadTimeout
		}
		if !ioCtrl.setReadDeadline(time.Now().Add(readTimeout)) {
			writeDoHEvicted(w, h, ioCtrl)
			return
		}
		var status int
		var errKind dohErrorKind
		var closeConn bool
		if h.Method == http.MethodGet {
			status, errKind, closeConn = checkDoHGetNoBody(h)
		} else {
			query, status, errKind, closeConn = readDoHPostBody(h)
		}
		if evicted != nil && evicted.Load() {
			writeDoHEvicted(w, h, ioCtrl)
			return
		}
		if status != 0 {
			if !closeConn && h.ProtoMajor == 1 {
				_ = ioCtrl.setReadDeadline(time.Time{})
			}
			writeDoHErrorWithIO(w, h, ioCtrl, status, errKind, closeConn)
			return
		}
		if h.ProtoMajor == 1 {
			if !ioCtrl.setReadDeadline(time.Time{}) {
				writeDoHEvicted(w, h, ioCtrl)
				return
			}
		}
	}

	if evicted != nil && evicted.Load() {
		writeDoHEvicted(w, h, ioCtrl)
		return
	}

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
	if evicted != nil && evicted.Load() {
		writeDoHEvicted(w, h, ioCtrl)
		return
	}
	if limited {
		w.Header().Set("Retry-After", "1")
		writeDoHErrorWithIO(w, h, ioCtrl, http.StatusTooManyRequests, dohErrRateLimit, false)
		return
	}
	if !ok {
		if ctx.Err() != nil {
			w.Header().Set("Retry-After", "1")
			writeDoHErrorWithIO(w, h, ioCtrl, http.StatusServiceUnavailable, dohErrTimedOut, true)
			return
		}
		writeDoHErrorWithIO(w, h, ioCtrl, http.StatusBadRequest, dohErrMalformedDNS, false)
		return
	}

	// Keep dohGate held through w.Write(reply) so slow readers cannot accumulate
	// unbounded in-flight DoH buffers or saturate shared HTTP connections, and cap
	// the response write with dohWriteTimeout (flushed before clearing on HTTP/1.1 keep-alive;
	// left armed on single-use HTTP/2 and HTTP/3 streams through END_STREAM/FIN).
	if !ioCtrl.setWriteDeadline(time.Now().Add(dohWriteTimeout)) {
		writeDoHEvicted(w, h, ioCtrl)
		return
	}

	hdr := w.Header()
	setDoHSecurityHeaders(hdr)
	hdr.Set("Content-Type", dohMediaType)
	hdr.Set("Content-Length", strconv.Itoa(len(reply)))
	hdr.Set("Cache-Control", dohCacheControl(reply))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(reply); err == nil && h.ProtoMajor == 1 { //nolint:gosec // G705: binary DNS wire reply with Content-Type: application/dns-message and nosniff
		_ = ioCtrl.rc.Flush()
	}
	ioCtrl.finish(h.ProtoMajor == 1)
}

func setDoHSecurityHeaders(hdr http.Header) {
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("Referrer-Policy", "no-referrer")
}

type dohErrorKind uint8

const (
	dohErrNone dohErrorKind = iota
	dohErrNotFound
	dohErrHTTPSRequired
	dohErrMethodNotAllowed
	dohErrNotAcceptable
	dohErrGetBody
	dohErrTooManyConcurrent
	dohErrRateLimit
	dohErrTimedOut
	dohErrMalformedDNS
	dohErrInvalidQuery
	dohErrMissingDNSParam
	dohErrQueryTooLarge
	dohErrInvalidBase64
	dohErrContentTypeEncoding
	dohErrContentType
	dohErrReadBody
	dohErrEmptyBody
)

var dohErrorBodies = [...]string{
	dohErrNotFound:            "Not Found\n",
	dohErrHTTPSRequired:       "DNS over HTTPS requires TLS or a trusted HTTPS reverse proxy.\n",
	dohErrMethodNotAllowed:    "Only GET and POST are allowed for DNS over HTTPS.\n",
	dohErrNotAcceptable:       "The Accept header must allow application/dns-message.\n",
	dohErrGetBody:             "GET /dns-query must not have a request body.\n",
	dohErrTooManyConcurrent:   "Too many concurrent DNS over HTTPS requests.\n",
	dohErrRateLimit:           "Rate limit exceeded.\n",
	dohErrTimedOut:            "Request timed out or was canceled.\n",
	dohErrMalformedDNS:        "Malformed DNS query message.\n",
	dohErrInvalidQuery:        "Invalid query string.\n",
	dohErrMissingDNSParam:     "Missing or repeated dns query parameter.\n",
	dohErrQueryTooLarge:       "DNS query exceeds maximum message size.\n",
	dohErrInvalidBase64:       "Invalid base64url dns parameter.\n",
	dohErrContentTypeEncoding: "Content-Type must be application/dns-message without Content-Encoding.\n",
	dohErrContentType:         "Content-Type must be application/dns-message.\n",
	dohErrReadBody:            "Could not read request body.\n",
	dohErrEmptyBody:           "Empty DNS query body.\n",
}

func writeDoHEvicted(w http.ResponseWriter, h *http.Request, ioCtrl *dohIO) {
	// Ensure deadlines are already expired before attempting the 503 response so a preempted
	// request never extends its write deadline by dohWriteTimeout (5s) or pins its draining slot.
	if ioCtrl != nil {
		ioCtrl.abort()
	}
	w.Header().Set("Retry-After", "1")
	writeDoHErrorWithIO(w, h, ioCtrl, http.StatusServiceUnavailable, dohErrTooManyConcurrent, true)
}

func writeDoHError(w http.ResponseWriter, h *http.Request, status int, kind dohErrorKind, closeConn bool) {
	writeDoHErrorWithIO(w, h, nil, status, kind, closeConn)
}

func writeDoHErrorWithIO(w http.ResponseWriter, h *http.Request, ioCtrl *dohIO, status int, kind dohErrorKind, closeConn bool) {
	isH1 := h != nil && h.ProtoMajor == 1
	var rc *http.ResponseController
	if ioCtrl != nil {
		rc = ioCtrl.rc
		_ = ioCtrl.setWriteDeadline(time.Now().Add(dohWriteTimeout))
		defer ioCtrl.finish(isH1)
	} else {
		rc = http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(dohWriteTimeout))
		if isH1 {
			defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
		}
	}
	hdr := w.Header()
	setDoHSecurityHeaders(hdr)
	hdr.Set("Cache-Control", "no-store")
	if closeConn {
		if isH1 {
			hdr.Set("Connection", "close")
		}
		past := time.Now().Add(-time.Second)
		if ioCtrl != nil {
			_ = ioCtrl.setReadDeadline(past)
		} else {
			_ = rc.SetReadDeadline(past)
		}
	}
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	body := dohErrorBodies[kind]
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if _, err := io.WriteString(w, body); err == nil && isH1 {
		_ = rc.Flush()
	}
}

func parseDoHGetQuery(h *http.Request) (query []byte, status int, kind dohErrorKind, closeConn bool) {
	params, err := url.ParseQuery(h.URL.RawQuery)
	if err != nil {
		return nil, http.StatusBadRequest, dohErrInvalidQuery, false
	}
	vals := params["dns"]
	if len(vals) != 1 || vals[0] == "" {
		return nil, http.StatusBadRequest, dohErrMissingDNSParam, false
	}
	encoded := vals[0]
	if len(encoded) > dohMaxEncodedLen {
		return nil, http.StatusRequestEntityTooLarge, dohErrQueryTooLarge, true
	}
	query, err = base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(query) == 0 {
		return nil, http.StatusBadRequest, dohErrInvalidBase64, false
	}
	if len(query) > dns.MaxMessageLen {
		return nil, http.StatusRequestEntityTooLarge, dohErrQueryTooLarge, true
	}
	return query, 0, dohErrNone, false
}

func checkDoHGetNoBody(h *http.Request) (status int, kind dohErrorKind, closeConn bool) {
	if h.ContentLength > 0 {
		return http.StatusBadRequest, dohErrGetBody, true
	}
	if h.ContentLength < 0 && h.Body != nil {
		var probe [1]byte
		n, err := h.Body.Read(probe[:])
		if n > 0 || (err != nil && err != io.EOF) {
			return http.StatusBadRequest, dohErrGetBody, true
		}
	}
	return 0, dohErrNone, false
}

func validateDoHPostHeaders(h *http.Request) (status int, kind dohErrorKind, closeConn bool) {
	if len(h.Header["Content-Type"]) != 1 || len(h.Header["Content-Encoding"]) > 0 {
		return http.StatusUnsupportedMediaType, dohErrContentTypeEncoding, true
	}
	mediaType, _, err := mime.ParseMediaType(h.Header.Get("Content-Type"))
	if err != nil || mediaType != dohMediaType {
		return http.StatusUnsupportedMediaType, dohErrContentType, true
	}
	if h.ContentLength > dns.MaxMessageLen {
		return http.StatusRequestEntityTooLarge, dohErrQueryTooLarge, true
	}
	return 0, dohErrNone, false
}

func readDoHPostBody(h *http.Request) (query []byte, status int, kind dohErrorKind, closeConn bool) {
	body, err := io.ReadAll(io.LimitReader(h.Body, dns.MaxMessageLen+1))
	if err != nil {
		return nil, http.StatusBadRequest, dohErrReadBody, true
	}
	if len(body) > dns.MaxMessageLen {
		return nil, http.StatusRequestEntityTooLarge, dohErrQueryTooLarge, true
	}
	if len(body) == 0 {
		return nil, http.StatusBadRequest, dohErrEmptyBody, false
	}
	return body, 0, dohErrNone, false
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
