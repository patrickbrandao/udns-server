package api

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// listening is a server over a real socket.
type listening struct {
	*Server

	t    *testing.T
	addr string
}

func listen(t *testing.T, h http.Handler, config *tls.Config, conns *connections) *listening {
	t.Helper()
	var lc net.ListenConfig
	ln := must[net.Listener](t)(lc.Listen(t.Context(), "tcp", "127.0.0.1:0"))
	if conns.trusted == nil {
		conns.trusted = func(netip.Addr) bool { return false }
	}
	o := ServerOptions{Handler: h, TLS: config, ErrorLog: log.New(io.Discard, "", 0), Failed: func(err error) { t.Errorf("the server stopped by itself: %v", err) }}
	s := &listening{serve(t.Context(), ln, o, conns), t, ln.Addr().String()}
	t.Cleanup(func() { _ = s.server.Close() })
	return s
}

func (s *listening) dial() net.Conn {
	s.t.Helper()
	var d net.Dialer
	c := must[net.Conn](s.t)(d.DialContext(s.t.Context(), "tcp", s.addr))
	s.t.Cleanup(func() { _ = c.Close() })
	return c
}

// send writes a request, and returns the status of the answer, or an error when the connection ends without one.
func send(c net.Conn, text string) (string, error) {
	if _, err := io.WriteString(c, text); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line), err
}

const getThis = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"

// ended waits for the other side to close a connection.
func ended(t *testing.T, c net.Conn) {
	t.Helper()
	if n, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatalf("the connection is open, and got %d bytes", n)
	}
}

func (s *listening) waitOpen(want int) {
	s.t.Helper()
	for {
		if open, _, _ := s.Connections(); open == want {
			return
		}
		select {
		case <-s.t.Context().Done():
			s.t.Fatal("the test ended while it waited for the connections")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestConnectionLimits(t *testing.T) {
	inside, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait" {
			inside <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusNoContent)
	})
	s := listen(t, h, nil, &connections{limit: 2, ofPeer: 100})
	first := s.dial() // it never sends anything
	s.waitOpen(1)
	busy := s.dial()
	s.waitOpen(2)
	status := make(chan string, 1)
	go func() {
		line, _ := send(busy, strings.Replace(getThis, "/", "/wait", 1))
		status <- line
	}()
	<-inside
	// The oldest one without a request gives its place.
	third := s.dial()
	ended(t, first)
	if got, err := send(third, getThis); err != nil || got != "HTTP/1.1 204 No Content" {
		t.Errorf("the new one: %q, %v", got, err)
	}
	thirdBusy := make(chan string, 1)
	go func() {
		line, _ := send(third, strings.Replace(getThis, "/", "/wait", 1))
		thirdBusy <- line
	}()
	<-inside
	ended(t, s.dial()) // no place at all
	close(release)
	if got := <-status; got != "HTTP/1.1 204 No Content" {
		t.Errorf("the one in progress: %q", got)
	}
	if got := <-thirdBusy; got != "HTTP/1.1 204 No Content" {
		t.Errorf("the other one in progress: %q", got)
	}
	if open, refused, evicted := s.Connections(); open != 2 || refused != 1 || evicted != 1 {
		t.Errorf("%d open, %d refused, %d closed", open, refused, evicted)
	}
}

func TestConnectionsOfAnAddress(t *testing.T) {
	trusted := false
	s := listen(t, http.NotFoundHandler(), nil, &connections{limit: 100, ofPeer: 1, trusted: func(a netip.Addr) bool { return trusted && a.IsLoopback() }})
	first := s.dial()
	s.waitOpen(1)
	ended(t, s.dial())
	if got, err := send(first, getThis); err != nil || got != "HTTP/1.1 404 Not Found" {
		t.Errorf("the first one: %q, %v", got, err)
	}
	_ = first.Close()
	s.waitOpen(0)
	second := s.dial()
	s.waitOpen(1)
	if got, err := send(second, getThis); err != nil || got != "HTTP/1.1 404 Not Found" {
		t.Errorf("after the first one ended: %q, %v", got, err)
	}
}

func TestConnectionsOfAProxy(t *testing.T) {
	s := listen(t, http.NotFoundHandler(), nil, &connections{limit: 100, ofPeer: 1, trusted: netip.Addr.IsLoopback})
	for i := range 3 {
		s.dial()
		s.waitOpen(i + 1)
	}
}

// A server that stops does not wait for who has nothing in progress, and does for who has.
func TestShutdown(t *testing.T) {
	inside, release := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inside <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	s := listen(t, h, nil, &connections{limit: 10, ofPeer: 10})
	silent, half, busy := s.dial(), s.dial(), s.dial()
	if _, err := io.WriteString(half, "GET / HTTP/1.1\r\nHost:"); err != nil {
		t.Fatal(err)
	}
	status := make(chan string, 1)
	go func() {
		line, _ := send(busy, getThis)
		status <- line
	}()
	<-inside
	s.waitOpen(3)
	done := make(chan error, 1)
	go func() { done <- s.Shutdown(context.WithoutCancel(t.Context())) }()
	ended(t, silent)
	ended(t, half)
	close(release)
	if got := <-status; got != "HTTP/1.1 204 No Content" {
		t.Errorf("the one in progress: %q", got)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestShutdownInTime(t *testing.T) {
	inside, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	s := listen(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inside <- struct{}{}; <-release }), nil, &connections{limit: 10, ofPeer: 10})
	c := s.dial()
	if _, err := io.WriteString(c, getThis); err != nil {
		t.Fatal(err)
	}
	<-inside
	ctx, cancel := context.WithCancel(context.WithoutCancel(t.Context()))
	cancel()
	if err := s.Shutdown(ctx); err == nil {
		t.Error("the shutdown did not say that a request was cut")
	}
	ended(t, c)
}

func TestServerFails(t *testing.T) {
	var lc net.ListenConfig
	ln := must[net.Listener](t)(lc.Listen(t.Context(), "tcp", "127.0.0.1:0"))
	failed := make(chan error, 1)
	Serve(t.Context(), ln, ServerOptions{Handler: http.NotFoundHandler(), Failed: func(err error) { failed <- err }})
	_ = ln.Close()
	if err := <-failed; err == nil {
		t.Error("no error")
	}
}

// The limits of time, with the clock of the test: whoever sends nothing, sends slowly or stays is put out.
func TestSlowClients(t *testing.T) {
	for _, c := range []struct {
		name, sent string
		piece      string // sent every second after that
		limit      time.Duration
	}{
		{"nothing", "", "", 10 * time.Second},
		{"half a header", "GET / HTTP/1.1\r\nHost: a\r\n", "X: y\r\n", 10 * time.Second},
		{"half a body", "PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n", "x", 30 * time.Second},
		{"idle", getThis, "", time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusNoContent)
				})
				s := serve(t.Context(), ln, ServerOptions{Handler: h, ErrorLog: log.New(io.Discard, "", 0)}, &connections{limit: 10, ofPeer: 10, trusted: netip.Addr.IsLoopback})
				client, server := net.Pipe()
				ln.conns <- server
				start := time.Now()
				over := make(chan struct{})
				go func() {
					defer close(over)
					_, _ = io.Copy(io.Discard, client)
				}()
				_, _ = io.WriteString(client, c.sent)
				for open := true; open; {
					select {
					case <-over:
						open = false
					case <-time.After(time.Second):
						if c.piece != "" {
							_, _ = io.WriteString(client, c.piece)
						}
					}
				}
				if took := time.Since(start); took < c.limit || took >= c.limit+time.Second { // net/http may wait half a second to close
					t.Errorf("the connection ended after %s, want %s", took, c.limit)
				}
				if err := s.Shutdown(t.Context()); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { close(l.closed); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// The whole API over TLS and HTTP/2, and what a body that is refused does to the connection.
func TestOverTLS(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", false)
	origin := httptest.NewUnstartedServer(nil) // for its certificate
	origin.StartTLS()
	defer origin.Close()
	s := listen(t, x, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: origin.TLS.Certificates}, &connections{limit: 10, ofPeer: 10})
	client := origin.Client()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("the client has another transport")
	}
	transport.ForceAttemptHTTP2 = true
	do := func(method, path, body string, length int64) (status int, protocol string) {
		t.Helper()
		r := must[*http.Request](t)(http.NewRequestWithContext(t.Context(), method, "https://"+s.addr+basePath+path, strings.NewReader(body)))
		r.ContentLength = length
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-UDNS-Request", "web")
		answer, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = answer.Body.Close() }()
		return answer.StatusCode, answer.Proto
	}
	signIn := fmt.Sprintf(`{"username":"ana","password":%q}`, testPassword)
	if status, protocol := do(http.MethodPost, "/session", signIn, int64(len(signIn))); status != 200 || protocol != "HTTP/2.0" {
		t.Errorf("got %d over %s", status, protocol)
	}
	huge := strings.Repeat(" ", maxSignIn+10)
	for _, length := range []int64{int64(len(huge)), -1} {
		if status, _ := do(http.MethodPost, "/session", huge, length); status != 413 {
			t.Errorf("a huge body: %d", status)
		}
	}
}

// A body that is refused by its header is not read: the connection ends instead.
func TestHugeBody(t *testing.T) {
	x := newTester(t)
	s := listen(t, x, nil, &connections{limit: 10, ofPeer: 10})
	for _, length := range []string{"Content-Length: 1000000000", "Transfer-Encoding: chunked"} {
		c := s.dial()
		// Only the header is sent, so an answer means that nothing more was waited for.
		answer, err := send(c, "PUT "+basePath+"/me/password HTTP/1.1\r\nHost: a\r\nX-UDNS-Request: web\r\n"+length+"\r\n\r\n")
		if err != nil || answer != "HTTP/1.1 401 Unauthorized" {
			t.Errorf("%s: %q, %v", length, answer, err)
		}
		_, _ = io.Copy(io.Discard, c) // until the server closes it
	}
	c := s.dial()
	answer, err := send(c, "POST "+basePath+"/session HTTP/1.1\r\nHost: a\r\nX-UDNS-Request: web\r\nContent-Type: application/json\r\n"+
		"Content-Length: 1000000000\r\n\r\n")
	if err != nil || answer != "HTTP/1.1 413 Request Entity Too Large" {
		t.Errorf("signing in: %q, %v", answer, err)
	}
	_, _ = io.Copy(io.Discard, c)
}

func TestConnectionsAddNilTrusted(t *testing.T) {
	// A nil trusted predicate must treat every peer as untrusted instead of panicking
	// when the per-peer connection limit is reached.
	conns := &connections{limit: 4, ofPeer: 1, trusted: nil}
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	t.Cleanup(func() {
		_ = a1.Close()
		_ = a2.Close()
		_ = b1.Close()
		_ = b2.Close()
	})
	first := conns.add(a1)
	if first == nil {
		t.Fatal("first connection should be accepted")
	}
	if second := conns.add(b1); second != nil {
		t.Fatalf("second connection from same peer with nil trusted should be refused, got %v", second)
	}
	conns.mu.Lock()
	open, refused := len(conns.open), conns.refused
	conns.mu.Unlock()
	if open != 1 || refused != 1 {
		t.Errorf("open=%d refused=%d, want (1, 1)", open, refused)
	}
}

type stubAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *stubAddrConn) RemoteAddr() net.Addr { return c.remote }

func newStubConn(t *testing.T, remote net.Addr) net.Conn {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	return &stubAddrConn{Conn: server, remote: remote}
}

func TestPeerLimitIPv6Slash56AndCleanup(t *testing.T) {
	if peerConnections != 64 {
		t.Fatalf("peerConnections = %d, want 64", peerConnections)
	}

	trustedProxy := netip.MustParseAddr("2001:db8::ffff")
	conns := &connections{
		limit:   maxConnections,
		ofPeer:  peerConnections,
		trusted: func(a netip.Addr) bool { return a == trustedProxy },
	}

	// (a)-(b) 64 distinct IPv6 addresses in the same /56 (2001:db8::1 .. 2001:db8::40) are accepted.
	samePrefix := make([]*conn, 0, 64)
	for i := 1; i <= 64; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i))
		c := conns.add(newStubConn(t, &net.TCPAddr{IP: addr.AsSlice(), Port: 40000 + i}))
		if c == nil {
			t.Fatalf("connection %d (%s) in 2001:db8::/56 was unexpectedly refused", i, addr)
		}
		samePrefix = append(samePrefix, c)
	}

	// 65th distinct IPv6 address in the same /56 (2001:db8::41) MUST be refused.
	addr65 := netip.MustParseAddr("2001:db8::41")
	if refused65 := conns.add(newStubConn(t, &net.TCPAddr{IP: addr65.AsSlice(), Port: 41065})); refused65 != nil {
		t.Fatalf("65th connection (%s) in same /56 should be refused, got %v", addr65, refused65)
	}

	// A trusted proxy address inside the saturated /56 is still accepted via trusted(addr).
	trustedConn := conns.add(newStubConn(t, &net.TCPAddr{IP: trustedProxy.AsSlice(), Port: 42000}))
	if trustedConn == nil {
		t.Fatal("trusted proxy inside saturated /56 should be accepted")
	}

	// (c) An address in a different /56 (2001:db8:0:100::1) MUST still be accepted.
	otherAddr := netip.MustParseAddr("2001:db8:0:100::1")
	otherConn := conns.add(newStubConn(t, &net.TCPAddr{IP: otherAddr.AsSlice(), Port: 43001}))
	if otherConn == nil {
		t.Fatalf("connection from other /56 (%s) should be accepted", otherAddr)
	}

	p1 := netip.MustParsePrefix("2001:db8::/56")
	p2 := netip.MustParsePrefix("2001:db8:0:100::/56")
	conns.mu.Lock()
	gotP1, gotP2, gotPeers, gotRefused := conns.peers[p1], conns.peers[p2], len(conns.peers), conns.refused
	conns.mu.Unlock()
	if gotP1 != 65 || gotP2 != 1 || gotPeers != 2 || gotRefused != 1 {
		t.Fatalf("peers[p1]=%d peers[p2]=%d len(peers)=%d refused=%d, want (65, 1, 2, 1)", gotP1, gotP2, gotPeers, gotRefused)
	}

	// (d) Closing all connections removes their entries from conns.peers (zero leak).
	for _, c := range samePrefix {
		_ = c.Close()
	}
	_ = trustedConn.Close()
	conns.mu.Lock()
	_, p1Exists := conns.peers[p1]
	lenAfterP1 := len(conns.peers)
	conns.mu.Unlock()
	if p1Exists || lenAfterP1 != 1 {
		t.Fatalf("after closing first /56: p1Exists=%v len(peers)=%d, want (false, 1)", p1Exists, lenAfterP1)
	}

	_ = otherConn.Close()
	conns.mu.Lock()
	lenFinal, openFinal := len(conns.peers), len(conns.open)
	conns.mu.Unlock()
	if lenFinal != 0 || openFinal != 0 {
		t.Fatalf("after closing all connections: len(peers)=%d len(open)=%d, want (0, 0)", lenFinal, openFinal)
	}

	// IPv4 and IPv4-mapped IPv6 share the same /32 prefix; nil RemoteAddr does not panic.
	v4Conns := &connections{limit: 10, ofPeer: 1}
	v4c := v4Conns.add(newStubConn(t, &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5000}))
	if v4c == nil {
		t.Fatal("IPv4 connection should be accepted")
	}
	if mapped := v4Conns.add(newStubConn(t, &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.10"), Port: 5001})); mapped != nil {
		t.Fatal("IPv4-mapped IPv6 for same IPv4 should share /32 limit")
	}
	otherV4 := v4Conns.add(newStubConn(t, &net.TCPAddr{IP: net.ParseIP("192.0.2.11"), Port: 5002}))
	if otherV4 == nil {
		t.Fatal("different IPv4 /32 should be accepted")
	}
	nilRemote := v4Conns.add(newStubConn(t, nil))
	if nilRemote == nil {
		t.Fatal("connection with nil RemoteAddr should be accepted without panic")
	}
	if secondNil := v4Conns.add(newStubConn(t, nil)); secondNil != nil {
		t.Fatal("second connection with nil RemoteAddr should share zero-prefix limit")
	}
	_ = v4c.Close()
	_ = otherV4.Close()
	_ = nilRemote.Close()
	v4Conns.mu.Lock()
	v4Peers := len(v4Conns.peers)
	v4Conns.mu.Unlock()
	if v4Peers != 0 {
		t.Fatalf("v4Conns len(peers) = %d after close, want 0", v4Peers)
	}
}
