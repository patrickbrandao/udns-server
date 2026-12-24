package api

import (
	"cmp"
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

	headerTime = 10 * time.Second
	readTime   = 30 * time.Second // with the header
	writeTime  = 60 * time.Second
	idleTime   = 60 * time.Second

	maxHeader = 16 << 10
)

// Server serves the API over one listening socket (and optionally HTTP/3 over UDP).
type Server struct {
	server http.Server
	conns  *connections
	h3     *http3.Server
	h3Conn net.PacketConn
	h3Done chan struct{}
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
	if h3Conn != nil {
		s.h3Conn = h3Conn
		s.h3Done = make(chan struct{})
		h3TLS := http3.ConfigureTLSConfig(o.TLS)
		h3TLS.MinVersion = tls.VersionTLS13
		s.h3 = &http3.Server{
			Handler:   o.Handler,
			TLSConfig: h3TLS,
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout:       5 * time.Second,
				MaxIdleTimeout:             idleTime,
				MaxIncomingStreams:         100,
				Allow0RTT:                  false,
				InitialStreamReceiveWindow: 65536,
				MaxStreamReceiveWindow:     128 << 10,
				MaxConnectionReceiveWindow: 2 << 20,
			},
			ReadHeaderTimeout: headerTime,
			IdleTimeout:       idleTime,
			MaxHeaderBytes:    maxHeader,
		}
		go func() {
			defer close(s.h3Done)
			if err := s.h3.Serve(h3Conn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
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
	defer s.conns.mu.Unlock()
	return len(s.conns.open), s.conns.refused, s.conns.evicted
}

// Shutdown stops receiving connections, waits for the requests in progress until ctx ends, and then closes
// everything. Connections without a request are closed at once.
func (s *Server) Shutdown(ctx context.Context) error {
	var h3Err error
	if s.h3 != nil {
		h3Err = s.h3.Shutdown(ctx)
		if h3Err != nil {
			_ = s.h3.Close()
		}
		if s.h3Conn != nil {
			_ = s.h3Conn.Close()
		}
		select {
		case <-s.h3Done:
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

// connections are the open connections of a server.
type connections struct {
	limit, ofPeer int
	trusted       func(netip.Addr) bool

	mu               sync.Mutex
	open             map[*conn]bool
	peers            map[netip.Prefix]int
	refused, evicted uint64
}

type conn struct {
	net.Conn

	all  *connections
	peer netip.Prefix
	// busy is how many requests are in progress, and since is when the last one ended, or when the connection began.
	busy  int
	since time.Time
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
	c.all.mu.Unlock()
	return c.Conn.Close()
}

// remove forgets a connection, once. Who calls it holds mu.
func (s *connections) remove(c *conn) {
	if !s.open[c] {
		return
	}
	delete(s.open, c)
	if s.peers[c.peer]--; s.peers[c.peer] == 0 {
		delete(s.peers, c.peer)
	}
}

// add takes a new connection, or returns nil when there is no place for it.
func (s *connections) add(n net.Conn) *conn {
	var addr netip.Addr
	if remote := n.RemoteAddr(); remote != nil {
		addr = addressOf(remote.String())
	}
	c := &conn{Conn: n, all: s, peer: peerPrefix(addr), since: time.Now()}
	s.mu.Lock()
	if s.open == nil {
		s.open, s.peers = map[*conn]bool{}, map[netip.Prefix]int{}
	}
	var oldest *conn
	switch {
	case s.peers[c.peer] >= s.ofPeer && (s.trusted == nil || !s.trusted(addr)):
		s.refused++
		s.mu.Unlock()
		return nil
	case len(s.open) >= s.limit:
		quiet := s.quiet()
		if len(quiet) == 0 {
			s.refused++
			s.mu.Unlock()
			return nil
		}
		oldest = slices.MinFunc(quiet, func(a, b *conn) int { return cmp.Compare(a.since.UnixNano(), b.since.UnixNano()) })
		s.remove(oldest)
		s.evicted++
	}
	s.open[c] = true
	s.peers[c.peer]++
	s.mu.Unlock()
	if oldest != nil {
		_ = oldest.Conn.Close()
	}
	return c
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

// handler counts the requests in progress of each connection.
func (s *connections) handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(connKey{}).(*conn); ok {
			s.mu.Lock()
			c.busy++
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				c.busy--
				c.since = time.Now()
				s.mu.Unlock()
			}()
		}
		h.ServeHTTP(w, r)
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
