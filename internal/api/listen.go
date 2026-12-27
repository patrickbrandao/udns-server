package api

import (
	"cmp"
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Limits of each listener. A client that is slow, or that does nothing, loses its connection; and when there are too
// many, the ones without a request in progress give their place to new ones, the oldest first.
const (
	maxConnections = 256
	// peerConnections is the limit of one peer prefix (/32 IPv4 or /56 IPv6), except a proxy of the list.
	peerConnections = 64

	headerTime        = 10 * time.Second
	readTime          = 30 * time.Second // with the header
	writeTime         = 60 * time.Second
	overloadWriteTime = 5 * time.Second
	idleTime          = 60 * time.Second

	maxHeader = 16 << 10

	// HTTP/3 QUIC flow-control and stream limits, aligned with HTTP/2 receive buffers so
	// unauthenticated connections cannot exhaust memory in a 256 MB container.
	h3HandshakeTimeout      = 5 * time.Second
	h3MaxIncomingStreams    = 20
	h3MaxIncomingUniStreams = 8 // RFC 9114 §6.2 control + QPACK encoder/decoder + GREASE
	h3StreamReceiveWindow   = 64 << 10
	h3ConnReceiveWindow     = 128 << 10
)

// Server serves the API over one listening socket (and optionally HTTP/3 over UDP).
type Server struct {
	server     http.Server
	conns      *connections
	h3         *http3.Server
	h3Listener http3.QUICListener
	h3Conns    *quicConnections
	h3Conn     net.PacketConn
	h3Done     chan struct{}
	h3WatchWG  sync.WaitGroup
}

// ServerOptions of a Server.
type ServerOptions struct {
	Handler http.Handler
	TLS     *tls.Config // nil for HTTP
	// HTTP3 enables HTTP/3 (QUIC over UDP, RFC 9114, D-0061) on the same port as TLS and adds
	// Alt-Svc headers to HTTP/1.1 and HTTP/2 responses.
	HTTP3 bool
	// HTTP3Conn optionally supplies a pre-bound UDP PacketConn for HTTP/3 (used when the caller
	// binds UDP ahead of time to catch bind errors synchronously).
	HTTP3Conn net.PacketConn
	// Trusted says which addresses are proxies, which make the connections of many clients.
	Trusted func(netip.Addr) bool
	// ErrorLog gets the errors of connections, and not the ones of requests.
	ErrorLog *log.Logger
	// Failed is called when the server stops by itself.
	Failed func(error)
}

// Serve starts to serve over a listening socket.
func Serve(ctx context.Context, ln net.Listener, o ServerOptions) *Server {
	return serve(ctx, ln, o, &connections{limit: maxConnections, ofPeer: peerConnections, trusted: o.Trusted})
}

func serve(ctx context.Context, ln net.Listener, o ServerOptions, conns *connections) *Server {
	s := &Server{conns: conns}
	h12Handler := o.Handler
	var h3Conn net.PacketConn
	var h3TLS *tls.Config
	var h3QUICCfg *quic.Config
	var h3Listener *quic.Listener
	if o.TLS != nil && (o.HTTP3 || o.HTTP3Conn != nil) {
		h3Conn = o.HTTP3Conn
		if h3Conn == nil {
			var lc net.ListenConfig
			if pc, err := lc.ListenPacket(ctx, "udp", ln.Addr().String()); err == nil {
				h3Conn = pc
			} else if o.ErrorLog != nil {
				o.ErrorLog.Printf("HTTP/3 UDP listen failed on %s: %v", ln.Addr().String(), err)
			}
		}
		if h3Conn != nil {
			h3TLS = http3.ConfigureTLSConfig(o.TLS)
			h3TLS.MinVersion = tls.VersionTLS13
			h3QUICCfg = &quic.Config{
				HandshakeIdleTimeout:           h3HandshakeTimeout,
				MaxIdleTimeout:                 idleTime,
				MaxIncomingStreams:             h3MaxIncomingStreams,
				MaxIncomingUniStreams:          h3MaxIncomingUniStreams,
				Allow0RTT:                      false,
				InitialStreamReceiveWindow:     h3StreamReceiveWindow,
				MaxStreamReceiveWindow:         h3StreamReceiveWindow,
				InitialConnectionReceiveWindow: h3ConnReceiveWindow,
				MaxConnectionReceiveWindow:     h3ConnReceiveWindow,
			}
			qln, qerr := quic.Listen(h3Conn, h3TLS, h3QUICCfg)
			if qerr != nil {
				_ = h3Conn.Close()
				h3Conn = nil
				if o.ErrorLog != nil {
					o.ErrorLog.Printf("HTTP/3 listen failed: %v", qerr)
				}
			} else {
				h3Listener = qln
				if ua, ok := h3Conn.LocalAddr().(*net.UDPAddr); ok && ua.Port > 0 {
					altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, ua.Port)
					inner := h12Handler
					h12Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Alt-Svc", altSvc)
						inner.ServeHTTP(w, r)
					})
				}
			}
		}
	}
	s.server = http.Server{
		Handler:           conns.handler(h12Handler),
		TLSConfig:         o.TLS,
		ReadHeaderTimeout: headerTime,
		ReadTimeout:       readTime,
		WriteTimeout:      writeTime,
		IdleTimeout:       idleTime,
		MaxHeaderBytes:    maxHeader,
		ErrorLog:          o.ErrorLog,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(*tls.Conn); ok {
				c = t.NetConn()
			}
			return context.WithValue(ctx, connKey{}, c)
		},
		// What a client sends before anybody reads it is in memory.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 20, MaxReceiveBufferPerConnection: 128 << 10, MaxReceiveBufferPerStream: 64 << 10},
	}
	tracked := &trackedListener{ln, conns}
	go func() {
		serveFn := func() error { return s.server.Serve(tracked) }
		if o.TLS != nil {
			serveFn = func() error { return s.server.ServeTLS(tracked, "", "") }
		}
		if err := serveFn(); !errors.Is(err, http.ErrServerClosed) {
			o.Failed(err)
		}
	}()
	if h3Listener != nil {
		s.h3Conn = h3Conn
		s.h3Listener = h3Listener
		s.h3Conns = newQUICConnections(conns.limit, conns.ofPeer, conns.trusted)
		s.h3Done = make(chan struct{})
		// http3.Server has no ReadTimeout/WriteTimeout fields; enforce default per-stream
		// read/write deadlines for every mounted handler (including static web assets)
		// and track in-flight request count per QUIC connection for LRU eviction.
		h3Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c, ok := r.Context().Value(quicConnKey{}).(*quic.Conn); ok {
				s.h3Conns.beginRequest(c)
				defer s.h3Conns.endRequest(c)
			}
			rc := http.NewResponseController(w)
			now := time.Now()
			_ = rc.SetReadDeadline(now.Add(readTime))
			writeLimit := writeTime
			if s.h3Conns.overloaded() {
				writeLimit = overloadWriteTime
			}
			_ = rc.SetWriteDeadline(now.Add(writeLimit))
			cw := &overloadWriteWriter{ResponseWriter: w, overloaded: s.h3Conns.overloaded}
			o.Handler.ServeHTTP(cw, r.WithContext(withOverloadCheck(r.Context(), s.h3Conns.overloaded)))
		})
		s.h3 = &http3.Server{
			Handler:           h3Handler,
			TLSConfig:         h3TLS,
			QUICConfig:        h3QUICCfg,
			ReadHeaderTimeout: headerTime,
			IdleTimeout:       idleTime,
			MaxHeaderBytes:    maxHeader,
			ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
				return context.WithValue(ctx, quicConnKey{}, c)
			},
		}
		trackedQ := &trackedQUICListener{QUICListener: h3Listener, conns: s.h3Conns, wg: &s.h3WatchWG}
		go func() {
			defer close(s.h3Done)
			if err := s.h3.ServeListener(trackedQ); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, quic.ErrServerClosed) {
				if o.ErrorLog != nil {
					o.ErrorLog.Printf("HTTP/3 serve error: %v", err)
				}
			}
		}()
	}
	return s
}

// HTTP3Addr returns the bound UDP address of the HTTP/3 server, or nil if HTTP/3 is not active.
func (s *Server) HTTP3Addr() net.Addr {
	if s.h3Conn == nil {
		return nil
	}
	return s.h3Conn.LocalAddr()
}

// Connections says how many connections are open, and how many were refused or closed to make room.
func (s *Server) Connections() (open int, refused, evicted uint64) {
	s.conns.mu.Lock()
	open, refused, evicted = len(s.conns.open), s.conns.refused, s.conns.evicted
	s.conns.mu.Unlock()
	if s.h3Conns != nil {
		h3Open, h3Refused, h3Evicted := s.h3Conns.stats()
		open += h3Open
		refused += h3Refused
		evicted += h3Evicted
	}
	return open, refused, evicted
}

// Shutdown stops receiving connections, waits for the requests in progress until ctx ends, and then closes
// everything. Connections without a request are closed at once.
func (s *Server) Shutdown(ctx context.Context) error {
	var h3Err error
	if s.h3 != nil {
		if s.h3Conns != nil {
			s.h3Conns.stop()
		}
		if s.h3Listener != nil {
			_ = s.h3Listener.Close()
		}
		h3ShutDone := make(chan error, 1)
		go func() { h3ShutDone <- s.h3.Shutdown(ctx) }()
		h3Tick := time.NewTicker(quietTime / 2)
	h3Loop:
		for {
			select {
			case h3Err = <-h3ShutDone:
				break h3Loop
			case <-h3Tick.C:
				if s.h3Conns != nil {
					s.h3Conns.closeQuiet(quietTime)
				}
			}
		}
		h3Tick.Stop()
		if h3Err != nil {
			_ = s.h3.Close()
			if s.h3Conns != nil {
				s.h3Conns.closeAll()
			}
		}
		if s.h3Conn != nil {
			_ = s.h3Conn.Close()
		}
		select {
		case <-s.h3Done:
			s.h3WatchWG.Wait()
		case <-ctx.Done():
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.server.Shutdown(ctx) }()
	tick := time.NewTicker(quietTime / 2)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				_ = s.server.Close()
			}
			return errors.Join(err, h3Err)
		case <-tick.C:
			// net/http waits for seconds for the ones that have sent nothing yet, or only a part of a header.
			s.conns.closeQuiet(quietTime)
		}
	}
}

// quietTime is how long after its last answer a connection is taken for one with nothing to send.
const quietTime = 200 * time.Millisecond

type connKey struct{}

type overloadKey struct{}

func withOverloadCheck(ctx context.Context, fn func() bool) context.Context {
	return context.WithValue(ctx, overloadKey{}, fn)
}

// ListenerOverloaded reports whether the HTTP or HTTP/3 listener serving r currently
// exceeds 50% of its connection capacity.
func ListenerOverloaded(r *http.Request) bool {
	if r == nil {
		return false
	}
	if fn, ok := r.Context().Value(overloadKey{}).(func() bool); ok && fn != nil {
		return fn()
	}
	return false
}

// overloadWriteWriter caps downstream ResponseController.SetWriteDeadline calls to
// overloadWriteTime while the listener exceeds 50% occupancy, without interfering with
// shorter deadlines (such as DoH's 5s cap or preemption aborts) or zero clears on HTTP/1.1.
type overloadWriteWriter struct {
	http.ResponseWriter
	overloaded func() bool
}

func (w *overloadWriteWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *overloadWriteWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && w.overloaded != nil && w.overloaded() {
		if capTime := time.Now().Add(overloadWriteTime); t.After(capTime) {
			t = capTime
		}
	}
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(t)
}

// connections are the open connections of a server.
type connections struct {
	limit, ofPeer int
	trusted       func(netip.Addr) bool

	mu               sync.Mutex
	open             map[*conn]bool
	peers            map[netip.Prefix]int
	untrusted        map[netip.Prefix]int
	nextSeq          uint64
	refused, evicted uint64
	overloadedFlag   atomic.Bool
}

type conn struct {
	net.Conn

	all     *connections
	peer    netip.Prefix
	trusted bool
	// busy is how many requests are in progress, and since is when the current busy or idle span began.
	busy  int
	since time.Time
	seq   uint64
}

// peerPrefix groups IPv4 peers by /32 (unmapped) and IPv6 peers by /56 so a single
// IPv6 subscriber cannot exhaust the listener by spreading across distinct addresses
// in the same /56 allocation.
func peerPrefix(addr netip.Addr) netip.Prefix {
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	addr = addr.WithZone("").Unmap()
	bits := 32
	if addr.Is6() {
		bits = 56
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

func (c *conn) Close() error {
	c.all.mu.Lock()
	c.all.remove(c)
	c.all.updateOverloadLocked()
	c.all.mu.Unlock()
	return c.Conn.Close()
}

// overloaded reports whether open connections exceed 50% of the listener limit.
func (s *connections) overloaded() bool {
	return s.overloadedFlag.Load()
}

func (s *connections) updateOverloadLocked() {
	s.overloadedFlag.Store(s.limit > 0 && len(s.open) > s.limit/2)
}

func compareConnAge(a, b *conn) int {
	if c := cmp.Compare(a.since.UnixNano(), b.since.UnixNano()); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

// remove forgets a connection, once. Who calls it holds mu.
func (s *connections) remove(c *conn) {
	if !s.open[c] {
		return
	}
	delete(s.open, c)
	if s.peers[c.peer]--; s.peers[c.peer] <= 0 {
		delete(s.peers, c.peer)
	}
	if !c.trusted {
		if s.untrusted[c.peer]--; s.untrusted[c.peer] <= 0 {
			delete(s.untrusted, c.peer)
		}
	}
}

// add takes a new connection, or returns nil when there is no place for it.
func (s *connections) add(n net.Conn) *conn {
	var addr netip.Addr
	if remote := n.RemoteAddr(); remote != nil {
		addr = addressOf(remote.String())
	}
	isTrusted := s.trusted != nil && s.trusted(addr)
	c := &conn{Conn: n, all: s, peer: peerPrefix(addr), trusted: isTrusted}
	s.mu.Lock()
	if s.open == nil {
		s.open = map[*conn]bool{}
		s.peers = map[netip.Prefix]int{}
		s.untrusted = map[netip.Prefix]int{}
	}
	var oldest *conn
	switch {
	case s.peers[c.peer] >= s.ofPeer && !isTrusted:
		s.refused++
		s.mu.Unlock()
		return nil
	case len(s.open) >= s.limit:
		quiet := s.quiet()
		if len(quiet) > 0 {
			oldest = slices.MinFunc(quiet, compareConnAge)
		} else {
			oldest = s.preemptBusyLocked(c.peer, isTrusted)
			if oldest == nil {
				s.refused++
				s.mu.Unlock()
				return nil
			}
		}
		s.remove(oldest)
		s.evicted++
	}
	s.nextSeq++
	c.since = time.Now()
	c.seq = s.nextSeq
	s.open[c] = true
	s.peers[c.peer]++
	if !isTrusted {
		s.untrusted[c.peer]++
	}
	s.updateOverloadLocked()
	s.mu.Unlock()
	if oldest != nil {
		_ = oldest.Conn.Close()
	}
	return c
}

// preemptBusyLocked picks the oldest busy connection belonging to the untrusted peer with
// the largest untrusted connection count strictly greater than 1 and greater than incoming's
// own untrusted count (0 for a trusted proxy). Trusted connections are never preempted while busy.
// Who calls it holds mu.
func (s *connections) preemptBusyLocked(incoming netip.Prefix, incomingTrusted bool) *conn {
	incomingCount := 0
	if !incomingTrusted {
		incomingCount = s.untrusted[incoming]
	}
	var victim *conn
	var victimCount int
	for c := range s.open {
		if c.trusted || c.busy == 0 {
			continue
		}
		n := s.untrusted[c.peer]
		if n <= 1 || n <= incomingCount {
			continue
		}
		if victim == nil || n > victimCount || (n == victimCount && compareConnAge(c, victim) < 0) {
			victim = c
			victimCount = n
		}
	}
	return victim
}

func (s *connections) beginRequest(c *conn) {
	s.mu.Lock()
	if c.busy == 0 {
		s.nextSeq++
		c.since = time.Now()
		c.seq = s.nextSeq
	}
	c.busy++
	s.mu.Unlock()
}

func (s *connections) endRequest(c *conn) {
	s.mu.Lock()
	if c.busy > 0 {
		c.busy--
	}
	if c.busy == 0 {
		s.nextSeq++
		c.since = time.Now()
		c.seq = s.nextSeq
	}
	s.mu.Unlock()
}

// quiet returns the connections without a request in progress. Who calls it holds mu.
func (s *connections) quiet() (out []*conn) {
	for c := range s.open {
		if c.busy == 0 {
			out = append(out, c)
		}
	}
	return out
}

func (s *connections) closeQuiet(since time.Duration) {
	s.mu.Lock()
	quiet := slices.DeleteFunc(s.quiet(), func(c *conn) bool { return time.Since(c.since) < since })
	s.mu.Unlock()
	for _, c := range quiet {
		_ = c.Close()
	}
}

// handler counts the requests in progress of each connection and shortens the write deadline
// while the listener exceeds 50% connection occupancy.
func (s *connections) handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(connKey{}).(*conn); ok {
			s.beginRequest(c)
			defer s.endRequest(c)
		}
		if s.overloaded() {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(overloadWriteTime))
		}
		cw := &overloadWriteWriter{ResponseWriter: w, overloaded: s.overloaded}
		h.ServeHTTP(cw, r.WithContext(withOverloadCheck(r.Context(), s.overloaded)))
	})
}

type trackedListener struct {
	net.Listener

	conns *connections
}

func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		n, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if c := l.conns.add(n); c != nil {
			return c, nil
		}
		_ = n.Close()
	}
}

type quicConnKey struct{}

// quicPeerConn is the subset of *quic.Conn managed by quicConnections.
type quicPeerConn interface {
	RemoteAddr() net.Addr
	Context() context.Context
	CloseWithError(quic.ApplicationErrorCode, string) error
}

type quicConnEntry struct {
	conn    quicPeerConn
	peer    netip.Prefix
	trusted bool
	place   *list.Element
	busy    int
	since   time.Time
	seq     uint64
}

// quicConnections bounds concurrent HTTP/3 QUIC connections globally (with LRU eviction
// of idle sessions and fair preemption of busy connections from multi-connection untrusted peers)
// and per source prefix (/32 IPv4 unmapped, /56 IPv6), exempting trusted proxies.
type quicConnections struct {
	limit, ofPeer int
	trusted       func(netip.Addr) bool

	mu               sync.Mutex
	stopped          bool
	open             map[quicPeerConn]*quicConnEntry
	order            list.List // front = least recently used, back = most recently used
	peers            map[netip.Prefix]int
	untrusted        map[netip.Prefix]int
	nextSeq          uint64
	refused, evicted uint64
	overloadedFlag   atomic.Bool
}

func newQUICConnections(limit, ofPeer int, trusted func(netip.Addr) bool) *quicConnections {
	if limit <= 0 {
		limit = maxConnections
	}
	if ofPeer <= 0 {
		ofPeer = peerConnections
	}
	return &quicConnections{
		limit:     limit,
		ofPeer:    ofPeer,
		trusted:   trusted,
		open:      make(map[quicPeerConn]*quicConnEntry),
		peers:     make(map[netip.Prefix]int),
		untrusted: make(map[netip.Prefix]int),
	}
}

func (q *quicConnections) overloaded() bool {
	return q.overloadedFlag.Load()
}

func (q *quicConnections) updateOverloadLocked() {
	q.overloadedFlag.Store(q.limit > 0 && len(q.open) > q.limit/2)
}

func compareQUICConnAge(a, b *quicConnEntry) int {
	if c := cmp.Compare(a.since.UnixNano(), b.since.UnixNano()); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

func (q *quicConnections) add(c quicPeerConn) bool {
	var addr netip.Addr
	if remote := c.RemoteAddr(); remote != nil {
		addr = addressOf(remote.String())
	}
	peer := peerPrefix(addr)
	isTrusted := q.trusted != nil && q.trusted(addr)

	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		return false
	}
	var evictedConn quicPeerConn
	evictedBusy := false
	switch {
	case q.peers[peer] >= q.ofPeer && !isTrusted:
		q.refused++
		q.mu.Unlock()
		return false
	case len(q.open) >= q.limit:
		oldest := q.oldestQuietLocked()
		if oldest == nil {
			oldest = q.preemptBusyLocked(peer, isTrusted)
			evictedBusy = oldest != nil
		}
		if oldest == nil {
			q.refused++
			q.mu.Unlock()
			return false
		}
		q.removeLocked(oldest)
		q.evicted++
		evictedConn = oldest.conn
	}
	q.nextSeq++
	e := &quicConnEntry{conn: c, peer: peer, trusted: isTrusted, since: time.Now(), seq: q.nextSeq}
	e.place = q.order.PushBack(e)
	q.open[c] = e
	q.peers[peer]++
	if !isTrusted {
		q.untrusted[peer]++
	}
	q.updateOverloadLocked()
	q.mu.Unlock()

	if evictedConn != nil {
		if evictedBusy {
			_ = evictedConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "preempted")
		} else {
			_ = evictedConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "evicted")
		}
	}
	return true
}

func (q *quicConnections) oldestQuietLocked() *quicConnEntry {
	for el := q.order.Front(); el != nil; el = el.Next() {
		if e, ok := el.Value.(*quicConnEntry); ok && e.busy == 0 {
			return e
		}
	}
	return nil
}

// preemptBusyLocked picks the oldest busy QUIC connection belonging to the untrusted peer with
// the largest untrusted connection count strictly greater than 1 and greater than incoming's
// own untrusted count (0 for a trusted proxy). Trusted connections are never preempted while busy.
func (q *quicConnections) preemptBusyLocked(incoming netip.Prefix, incomingTrusted bool) *quicConnEntry {
	incomingCount := 0
	if !incomingTrusted {
		incomingCount = q.untrusted[incoming]
	}
	var victim *quicConnEntry
	var victimCount int
	for el := q.order.Front(); el != nil; el = el.Next() {
		e, ok := el.Value.(*quicConnEntry)
		if !ok || e.trusted || e.busy == 0 {
			continue
		}
		n := q.untrusted[e.peer]
		if n <= 1 || n <= incomingCount {
			continue
		}
		if victim == nil || n > victimCount || (n == victimCount && compareQUICConnAge(e, victim) < 0) {
			victim = e
			victimCount = n
		}
	}
	return victim
}

func (q *quicConnections) removeLocked(e *quicConnEntry) {
	delete(q.open, e.conn)
	if e.place != nil {
		q.order.Remove(e.place)
		e.place = nil
	}
	if q.peers[e.peer]--; q.peers[e.peer] <= 0 {
		delete(q.peers, e.peer)
	}
	if !e.trusted {
		if q.untrusted[e.peer]--; q.untrusted[e.peer] <= 0 {
			delete(q.untrusted, e.peer)
		}
	}
}

func (q *quicConnections) remove(c quicPeerConn) {
	q.mu.Lock()
	if e := q.open[c]; e != nil {
		q.removeLocked(e)
		q.updateOverloadLocked()
	}
	q.mu.Unlock()
}

func (q *quicConnections) beginRequest(c quicPeerConn) {
	q.mu.Lock()
	if e := q.open[c]; e != nil {
		if e.busy == 0 {
			q.nextSeq++
			e.since = time.Now()
			e.seq = q.nextSeq
		}
		e.busy++
	}
	q.mu.Unlock()
}

func (q *quicConnections) endRequest(c quicPeerConn) {
	q.mu.Lock()
	if e := q.open[c]; e != nil {
		if e.busy > 0 {
			e.busy--
		}
		if e.busy == 0 {
			q.nextSeq++
			e.since = time.Now()
			e.seq = q.nextSeq
			if e.place != nil {
				q.order.MoveToBack(e.place)
			}
		}
	}
	q.mu.Unlock()
}

func (q *quicConnections) stop() {
	q.mu.Lock()
	q.stopped = true
	q.mu.Unlock()
}

func (q *quicConnections) closeQuiet(since time.Duration) {
	q.mu.Lock()
	var victims []quicPeerConn
	for el := q.order.Front(); el != nil; el = el.Next() {
		if e, ok := el.Value.(*quicConnEntry); ok && e.busy == 0 && time.Since(e.since) >= since {
			victims = append(victims, e.conn)
		}
	}
	q.mu.Unlock()
	for _, c := range victims {
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server shutting down")
	}
}

func (q *quicConnections) closeAll() {
	q.mu.Lock()
	q.stopped = true
	victims := make([]quicPeerConn, 0, len(q.open))
	for c := range q.open {
		victims = append(victims, c)
	}
	q.mu.Unlock()
	for _, c := range victims {
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server shutting down")
	}
}

func (q *quicConnections) stats() (open int, refused, evicted uint64) {
	q.mu.Lock()
	open, refused, evicted = len(q.open), q.refused, q.evicted
	q.mu.Unlock()
	return open, refused, evicted
}

type trackedQUICListener struct {
	http3.QUICListener

	conns *quicConnections
	wg    *sync.WaitGroup
}

func (l *trackedQUICListener) Accept(ctx context.Context) (*quic.Conn, error) {
	for {
		c, err := l.QUICListener.Accept(ctx)
		if err != nil {
			return nil, err
		}
		if l.conns.add(c) {
			l.wg.Go(func() {
				<-c.Context().Done()
				l.conns.remove(c)
			})
			return c, nil
		}
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "too many connections")
	}
}
