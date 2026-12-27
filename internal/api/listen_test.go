package api

import (
	"bufio"
	"bytes"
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
	"sync"
	"testing"
	"testing/synctest"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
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

type peerPairConn struct {
	server *stubAddrConn
	client net.Conn
}

func newPeerPairConn(t *testing.T, ip string, port int) peerPairConn {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = cli.Close()
	})
	return peerPairConn{
		server: &stubAddrConn{Conn: srv, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}},
		client: cli,
	}
}

func assertPipeClosed(t *testing.T, c net.Conn, label string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := c.Read(b[:]); err == nil {
		t.Fatalf("%s remained open and read %d bytes", label, n)
	}
}

type blockingWriteRecorder struct {
	*httptest.ResponseRecorder
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriteRecorder) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestAudit060BusyPreemptionAdaptiveWriteAndRateRetention(t *testing.T) {
	if overloadWriteTime != 5*time.Second {
		t.Fatalf("overloadWriteTime = %v, want 5s", overloadWriteTime)
	}
	if writeTime != 60*time.Second {
		t.Fatalf("writeTime = %v, want 60s", writeTime)
	}

	t.Run("TCP4x64BusySaturationPreemptsOldestAttacker", func(t *testing.T) {
		conns := &connections{limit: maxConnections, ofPeer: peerConnections}
		if conns.overloaded() {
			t.Fatal("empty connections should not be overloaded")
		}

		// Saturate all 256 slots with 4 untrusted IPv6 /56 prefixes x 64 busy connections each.
		type tracked struct {
			c    *conn
			pair peerPairConn
		}
		attackers := make([][]tracked, 4)
		totalAdded := 0
		for p := range 4 {
			attackers[p] = make([]tracked, 0, peerConnections)
			for i := 1; i <= peerConnections; i++ {
				ip := fmt.Sprintf("2001:db8:1:%x::%x", p<<8, i)
				pair := newPeerPairConn(t, ip, 30000+p*100+i)
				c := conns.add(pair.server)
				if c == nil {
					t.Fatalf("attacker %d conn %d (%s) unexpectedly refused", p, i, ip)
				}
				conns.beginRequest(c)
				attackers[p] = append(attackers[p], tracked{c: c, pair: pair})
				totalAdded++
				if totalAdded == maxConnections/2 && conns.overloaded() {
					t.Fatalf("overloaded() = true at %d/%d, want false at exactly 50%%", totalAdded, maxConnections)
				}
				if totalAdded == maxConnections/2+1 && !conns.overloaded() {
					t.Fatalf("overloaded() = false at %d/%d, want true above 50%%", totalAdded, maxConnections)
				}
			}
		}

		// Simulate overlapping HTTP/2 stream churn (busy 1 -> 2 -> 1) on the oldest attacker
		// connection: it must NOT refresh its age or dodge preemption.
		conns.beginRequest(attackers[0][0].c)
		conns.endRequest(attackers[0][0].c)

		// 65th connection from attacker 0 must still be refused by peerConnections=64.
		extraAtk := newPeerPairConn(t, "2001:db8:1:0::ff", 40001)
		if c := conns.add(extraAtk.server); c != nil {
			t.Fatal("65th connection from saturated attacker /56 should be refused")
		}

		// 5th legitimate origin must be admitted immediately by preempting attackers[0][0].
		legit := make([]*conn, 0, 4)
		for l := range 4 {
			ip := fmt.Sprintf("2001:db8:2:%x::1", l<<8)
			pair := newPeerPairConn(t, ip, 41000+l)
			c := conns.add(pair.server)
			if c == nil {
				t.Fatalf("legitimate origin #%d (%s) was refused under 4x64 busy saturation", l+1, ip)
			}
			conns.beginRequest(c)
			legit = append(legit, c)
			assertPipeClosed(t, attackers[l][0].pair.client, fmt.Sprintf("attackers[%d][0]", l))
		}

		conns.mu.Lock()
		open, refused, evicted := len(conns.open), conns.refused, conns.evicted
		conns.mu.Unlock()
		if open != maxConnections || refused != 1 || evicted != 4 {
			t.Fatalf("stats = (open=%d, refused=%d, evicted=%d), want (%d, 1, 4)", open, refused, evicted, maxConnections)
		}

		// Clean up every remaining open connection and verify zero peer/untrusted map leaks.
		for p := range 4 {
			for i := 1; i < peerConnections; i++ {
				_ = attackers[p][i].c.Close()
			}
		}
		for _, c := range legit {
			_ = c.Close()
		}
		conns.mu.Lock()
		remOpen, remPeers, remUntrusted := len(conns.open), len(conns.peers), len(conns.untrusted)
		conns.mu.Unlock()
		if remOpen != 0 || remPeers != 0 || remUntrusted != 0 || conns.overloaded() {
			t.Fatalf("after cleanup: open=%d peers=%d untrusted=%d overloaded=%v, want 0/0/0/false",
				remOpen, remPeers, remUntrusted, conns.overloaded())
		}
	})

	t.Run("TCPTrustedProxyBusyNeverPreempted", func(t *testing.T) {
		proxyAddr := netip.MustParseAddr("2001:db8::ffff")
		conns := &connections{
			limit:   4,
			ofPeer:  3,
			trusted: func(a netip.Addr) bool { return a == proxyAddr },
		}

		// Case A: trusted proxy holds all 4/4 busy slots -> untrusted peer refused, proxy untouched.
		proxies := make([]*conn, 0, 4)
		for i := range 4 {
			p := newPeerPairConn(t, proxyAddr.String(), 42000+i)
			c := conns.add(p.server)
			if c == nil {
				t.Fatalf("trusted proxy conn #%d refused", i+1)
			}
			conns.beginRequest(c)
			proxies = append(proxies, c)
		}
		if c := conns.add(newPeerPairConn(t, "2001:db8:9::1", 42100).server); c != nil {
			t.Fatal("untrusted peer must never preempt busy trusted proxy connections")
		}

		// Case B: trusted proxy shares a /56 with 1 busy untrusted conn + 1 other busy untrusted conn.
		// No untrusted peer holds > 1 connection, so a new untrusted peer must be refused.
		_ = proxies[2].Close()
		_ = proxies[3].Close()
		sameSlash56Untrusted := conns.add(newPeerPairConn(t, "2001:db8::1", 42101).server)
		otherSingle := conns.add(newPeerPairConn(t, "2001:db8:100::1", 42102).server)
		if sameSlash56Untrusted == nil || otherSingle == nil {
			t.Fatal("single untrusted connections should be admitted")
		}
		conns.beginRequest(sameSlash56Untrusted)
		conns.beginRequest(otherSingle)
		if c := conns.add(newPeerPairConn(t, "2001:db8:200::1", 42103).server); c != nil {
			t.Fatal("single untrusted peer co-located with trusted proxy must not be preempted")
		}

		// Case C: trusted proxy holds 1 busy conn, untrusted attacker holds 2 busy conns,
		// legitimate peer holds 1 busy conn -> new peer preempts the attacker, never the proxy.
		_ = proxies[1].Close()
		atkPair1 := newPeerPairConn(t, "2001:db8:300::1", 42104)
		atkPair2 := newPeerPairConn(t, "2001:db8:300::2", 42105)
		_ = sameSlash56Untrusted.Close()
		atk1 := conns.add(atkPair1.server)
		atk2 := conns.add(atkPair2.server)
		if atk1 == nil || atk2 == nil {
			t.Fatal("attacker conns should fit in remaining slots")
		}
		conns.beginRequest(atk1)
		conns.beginRequest(atk2)

		incoming := conns.add(newPeerPairConn(t, "2001:db8:400::1", 42106).server)
		if incoming == nil {
			t.Fatal("new legitimate peer should preempt multi-connection untrusted attacker")
		}
		assertPipeClosed(t, atkPair1.client, "oldest attacker busy conn")
		conns.mu.Lock()
		proxyStillOpen := conns.open[proxies[0]]
		otherStillOpen := conns.open[otherSingle]
		conns.mu.Unlock()
		if !proxyStillOpen || !otherStillOpen {
			t.Fatalf("proxyStillOpen=%v otherStillOpen=%v, want true/true", proxyStillOpen, otherStillOpen)
		}
	})

	t.Run("TCPSingleConnAndSameOriginNoSelfEviction", func(t *testing.T) {
		// All 4 open busy connections belong to 4 distinct single-connection peers -> 5th refused.
		singleConns := &connections{limit: 4, ofPeer: 4}
		for i := range 4 {
			c := singleConns.add(newPeerPairConn(t, fmt.Sprintf("198.51.100.%d", i+1), 43000+i).server)
			if c == nil {
				t.Fatalf("single conn #%d refused", i+1)
			}
			singleConns.beginRequest(c)
		}
		if c := singleConns.add(newPeerPairConn(t, "198.51.100.99", 43099).server); c != nil {
			t.Fatal("5th peer must be refused when every peer has only 1 busy connection")
		}
		singleConns.mu.Lock()
		refused, evicted := singleConns.refused, singleConns.evicted
		singleConns.mu.Unlock()
		if refused != 1 || evicted != 0 {
			t.Fatalf("single-conn stats: refused=%d evicted=%d, want (1, 0)", refused, evicted)
		}

		// Same origin holding all 4 busy connections (ofPeer > limit) must never self-evict.
		sameConns := &connections{limit: 4, ofPeer: 10}
		for i := range 4 {
			c := sameConns.add(newPeerPairConn(t, "198.51.100.10", 43100+i).server)
			if c == nil {
				t.Fatalf("same-origin conn #%d refused", i+1)
			}
			sameConns.beginRequest(c)
		}
		if c := sameConns.add(newPeerPairConn(t, "198.51.100.10", 43199).server); c != nil {
			t.Fatal("same origin must never self-evict its own busy connections")
		}
		sameConns.mu.Lock()
		sameRefused, sameEvicted := sameConns.refused, sameConns.evicted
		sameConns.mu.Unlock()
		if sameRefused != 1 || sameEvicted != 0 {
			t.Fatalf("same-origin stats: refused=%d evicted=%d, want (1, 0)", sameRefused, sameEvicted)
		}
	})

	t.Run("AdaptiveOverloadWriteDeadlineSpy", func(t *testing.T) {
		x := newTester(t)
		staticHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("asset"))
		})
		conns := &connections{limit: 4, ofPeer: 10}
		wrapped := conns.handler(Site(x.API, staticHandler))

		// Open 2/4 connections (50% -> NOT overloaded).
		c1 := conns.add(newPeerPairConn(t, "198.51.100.1", 44001).server)
		c2 := conns.add(newPeerPairConn(t, "198.51.100.2", 44002).server)
		if c1 == nil || c2 == nil || conns.overloaded() {
			t.Fatalf("at 2/4: overloaded=%v, want false", conns.overloaded())
		}

		// Non-overloaded /assets/* does not shorten deadline; /api/v1/openapi.json uses 60s.
		spyAssetNormal := &deadlineSpyWriter{}
		reqAsset := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/assets/app.js", nil)
		wrapped.ServeHTTP(spyAssetNormal, reqAsset)
		if len(spyAssetNormal.writeDeadline) != 0 {
			t.Fatalf("non-overloaded /assets/* writeDeadlines = %v, want empty", spyAssetNormal.writeDeadline)
		}

		spyAPINormal := &deadlineSpyWriter{}
		reqOpenAPI := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
		reqOpenAPI.RemoteAddr = "198.51.100.10:50000"
		beforeNormal := time.Now()
		wrapped.ServeHTTP(spyAPINormal, reqOpenAPI)
		if len(spyAPINormal.writeDeadline) != 2 || !spyAPINormal.writeDeadline[1].IsZero() {
			t.Fatalf("non-overloaded /api/v1/openapi.json deadlines = %v, want [~60s, zero]", spyAPINormal.writeDeadline)
		}
		if d := spyAPINormal.writeDeadline[0].Sub(beforeNormal); d < writeTime-2*time.Second || d > writeTime+2*time.Second {
			t.Fatalf("non-overloaded /api/v1/openapi.json write deadline = %v, want ~%v", d, writeTime)
		}

		// Open 3rd connection (3/4 > 50% -> OVERLOADED).
		c3 := conns.add(newPeerPairConn(t, "198.51.100.3", 44003).server)
		if c3 == nil || !conns.overloaded() {
			t.Fatalf("at 3/4: overloaded=%v, want true", conns.overloaded())
		}

		// Overloaded /assets/* receives ~5s write deadline directly from conns.handler.
		spyAssetOver := &deadlineSpyWriter{}
		beforeAsset := time.Now()
		wrapped.ServeHTTP(spyAssetOver, reqAsset)
		if len(spyAssetOver.writeDeadline) != 1 {
			t.Fatalf("overloaded /assets/* writeDeadlines = %v, want 1", spyAssetOver.writeDeadline)
		}
		if d := spyAssetOver.writeDeadline[0].Sub(beforeAsset); d < overloadWriteTime-2*time.Second || d > overloadWriteTime+2*time.Second {
			t.Fatalf("overloaded /assets/* write deadline = %v, want ~%v", d, overloadWriteTime)
		}

		// Overloaded /api/v1/openapi.json receives ~5s (NOT 60s), flushes, and clears to zero on HTTP/1.1.
		spyAPIOver := &deadlineSpyWriter{}
		reqOpenAPIOver := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
		reqOpenAPIOver.RemoteAddr = "198.51.100.11:50001"
		beforeAPI := time.Now()
		wrapped.ServeHTTP(spyAPIOver, reqOpenAPIOver)
		if len(spyAPIOver.writeDeadline) < 2 || !spyAPIOver.writeDeadline[len(spyAPIOver.writeDeadline)-1].IsZero() {
			t.Fatalf("overloaded /api/v1/openapi.json deadlines = %v, want [~5s..., zero]", spyAPIOver.writeDeadline)
		}
		for i, dl := range spyAPIOver.writeDeadline[:len(spyAPIOver.writeDeadline)-1] {
			if d := dl.Sub(beforeAPI); d < overloadWriteTime-2*time.Second || d > overloadWriteTime+2*time.Second {
				t.Fatalf("overloaded /api/v1/openapi.json deadline[%d] = %v, want ~%v", i, d, overloadWriteTime)
			}
		}

		// Overloaded 404 API route also uses ~5s write deadline.
		spy404 := &deadlineSpyWriter{}
		req404 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/no-such-route", nil)
		req404.RemoteAddr = "198.51.100.12:50002"
		before404 := time.Now()
		wrapped.ServeHTTP(spy404, req404)
		if spy404.status != http.StatusNotFound {
			t.Fatalf("404 status = %d, want 404", spy404.status)
		}
		if len(spy404.writeDeadline) < 2 || !spy404.writeDeadline[len(spy404.writeDeadline)-1].IsZero() {
			t.Fatalf("overloaded 404 deadlines = %v, want [~5s..., zero]", spy404.writeDeadline)
		}
		for i, dl := range spy404.writeDeadline[:len(spy404.writeDeadline)-1] {
			if d := dl.Sub(before404); d < overloadWriteTime-2*time.Second || d > overloadWriteTime+2*time.Second {
				t.Fatalf("overloaded 404 deadline[%d] = %v, want ~%v", i, d, overloadWriteTime)
			}
		}

		// Downstream handler calling SetWriteDeadline(60s) (e.g., MCP) is capped to ~5s,
		// while a shorter/past deadline (e.g., DoH preemption abort) passes through uncapped.
		past := time.Now().Add(-time.Second)
		spyCap := &deadlineSpyWriter{}
		capWrapped := conns.handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(writeTime))
			_ = rc.SetWriteDeadline(past)
			_ = rc.SetWriteDeadline(time.Time{})
		}))
		beforeCap := time.Now()
		capWrapped.ServeHTTP(spyCap, reqAsset)
		if len(spyCap.writeDeadline) != 4 {
			t.Fatalf("capWrapped deadlines = %v, want 4", spyCap.writeDeadline)
		}
		if d := spyCap.writeDeadline[1].Sub(beforeCap); d < overloadWriteTime-2*time.Second || d > overloadWriteTime+2*time.Second {
			t.Fatalf("capped 60s deadline = %v, want ~%v", d, overloadWriteTime)
		}
		if !spyCap.writeDeadline[2].Equal(past) {
			t.Fatalf("past deadline was altered: got %v, want %v", spyCap.writeDeadline[2], past)
		}
		if !spyCap.writeDeadline[3].IsZero() {
			t.Fatalf("zero deadline clear was altered: got %v, want zero", spyCap.writeDeadline[3])
		}
	})

	t.Run("AdaptiveOverloadWriteDeadlineEndToEndSynctest", func(t *testing.T) {
		bigAsset := bytes.Repeat([]byte("a"), 128<<10)
		staticAssets := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(bigAsset)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bigAsset)
		})

		cases := []struct {
			name      string
			extraOpen int // plus 1 test connection against limit=4
			path      string
			want      time.Duration
		}{
			{"overloaded_assets", 2, "/assets/app.js", overloadWriteTime},
			{"overloaded_openapi", 2, "/api/v1/openapi.json", overloadWriteTime},
			{"normal_openapi", 0, "/api/v1/openapi.json", writeTime},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					logger, err := ulog.New(ulog.Options{Server: "ns1", Level: ulog.LevelError, Service: []ulog.Destination{ulog.DestStdout}, Stdout: io.Discard})
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = logger.Shutdown(t.Context()) }()
					a := New(Options{Logger: logger, Server: "ns1", Started: time.Now()})

					ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
					conns := &connections{limit: 4, ofPeer: 10}
					s := serve(t.Context(), ln, ServerOptions{
						Handler:  Site(a, staticAssets),
						ErrorLog: log.New(io.Discard, "", 0),
						Failed:   func(err error) { t.Errorf("server failed: %v", err) },
					}, conns)

					var idleClients []net.Conn
					for range tc.extraOpen {
						cli, srv := net.Pipe()
						ln.conns <- srv
						idleClients = append(idleClients, cli)
					}
					cli, srv := net.Pipe()
					ln.conns <- srv

					// Wait until all connections are registered in conns.
					for {
						open, _, _ := s.Connections()
						if open == tc.extraOpen+1 {
							break
						}
						time.Sleep(time.Millisecond)
					}

					start := time.Now()
					// Send request and NEVER read the response so server writes block on net.Pipe().
					if _, err := io.WriteString(cli, "GET "+tc.path+" HTTP/1.1\r\nHost: a\r\n\r\n"); err != nil {
						t.Fatalf("write request: %v", err)
					}
					// Wait until the server closes the slow-reader connection after write deadline expires.
					for {
						open, _, _ := s.Connections()
						if open == tc.extraOpen {
							break
						}
						time.Sleep(50 * time.Millisecond)
					}
					took := time.Since(start)
					if took < tc.want || took >= tc.want+time.Second {
						t.Fatalf("slow reader on %s ended after %v, want %v", tc.path, took, tc.want)
					}
					_ = cli.Close()
					for _, ic := range idleClients {
						_ = ic.Close()
					}
					if err := s.Shutdown(t.Context()); err != nil {
						t.Error(err)
					}
				})
			})
		}

		// HTTP/1.1 keep-alive under overload: after a fast response, waiting > 5s (10s)
		// must NOT break the next request on the same connection.
		t.Run("overloaded_http1_keepalive_preserved", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logger, err := ulog.New(ulog.Options{Server: "ns1", Level: ulog.LevelError, Service: []ulog.Destination{ulog.DestStdout}, Stdout: io.Discard})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = logger.Shutdown(t.Context()) }()
				a := New(Options{Logger: logger, Server: "ns1", Started: time.Now()})

				ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
				conns := &connections{limit: 4, ofPeer: 10}
				s := serve(t.Context(), ln, ServerOptions{
					Handler:  Site(a, staticAssets),
					ErrorLog: log.New(io.Discard, "", 0),
					Failed:   func(err error) { t.Errorf("server failed: %v", err) },
				}, conns)

				var idleClients []net.Conn
				for range 2 {
					cli, srv := net.Pipe()
					ln.conns <- srv
					idleClients = append(idleClients, cli)
				}
				cli, srv := net.Pipe()
				ln.conns <- srv
				for {
					if open, _, _ := s.Connections(); open == 3 {
						break
					}
					time.Sleep(time.Millisecond)
				}
				if !conns.overloaded() {
					t.Fatal("expected overloaded() == true at 3/4 connections")
				}

				br := bufio.NewReader(cli)
				for _, path := range []string{"/assets/app.js", "/api/v1/openapi.json"} {
					req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://a"+path, nil)
					if err := req.Write(cli); err != nil {
						t.Fatalf("write %s: %v", path, err)
					}
					res, err := http.ReadResponse(br, req)
					if err != nil {
						t.Fatalf("read %s: %v", path, err)
					}
					body, err := io.ReadAll(res.Body)
					_ = res.Body.Close()
					if err != nil || res.StatusCode != http.StatusOK || len(body) == 0 {
						t.Fatalf("%s: status=%d len=%d err=%v", path, res.StatusCode, len(body), err)
					}
					// Wait 10s (> 5s overloadWriteTime, < 60s idleTime) between keep-alive requests.
					time.Sleep(10 * time.Second)
				}

				_ = cli.Close()
				for _, ic := range idleClients {
					_ = ic.Close()
				}
				if err := s.Shutdown(t.Context()); err != nil {
					t.Error(err)
				}
			})
		})
	})

	t.Run("OpenAPISlowWriteRetainsRateSlot", func(t *testing.T) {
		x := newTester(t)
		now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		var nowMu sync.Mutex
		x.now = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}

		release := make(chan struct{})
		started := make([]chan struct{}, activeRequests)
		var wg sync.WaitGroup
		for i := range activeRequests {
			started[i] = make(chan struct{})
			bw := &blockingWriteRecorder{
				ResponseRecorder: httptest.NewRecorder(),
				started:          started[i],
				release:          release,
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
				req.RemoteAddr = "198.51.100.50:50000"
				x.ServeHTTP(bw, req)
			}()
		}
		for i := range activeRequests {
			select {
			case <-started[i]:
			case <-time.After(2 * time.Second):
				t.Fatalf("slow openapi writer #%d did not reach Write", i+1)
			}
		}

		// Advance the clock past the 1-second RPS window while all 20 writers remain blocked
		// inside a.write(): the 21st request from the same IP must STILL be rejected immediately
		// with 503 overloaded, proving v.done() is retained through a.write() rather than only
		// hitting the 20 req/s rate window.
		nowMu.Lock()
		now = now.Add(2 * time.Second)
		nowMu.Unlock()

		rec21 := httptest.NewRecorder()
		req21 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
		req21.RemoteAddr = "198.51.100.50:50021"
		x.ServeHTTP(rec21, req21)
		if rec21.Code != http.StatusServiceUnavailable || !strings.Contains(rec21.Body.String(), `"overloaded"`) {
			t.Fatalf("21st concurrent openapi request = (%d, %s), want 503 overloaded", rec21.Code, rec21.Body.String())
		}

		// A different IP is unaffected and succeeds immediately.
		recOther := httptest.NewRecorder()
		reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
		reqOther.RemoteAddr = "198.51.100.51:50022"
		x.ServeHTTP(recOther, reqOther)
		if recOther.Code != http.StatusOK {
			t.Fatalf("other IP openapi request status = %d, want 200", recOther.Code)
		}

		close(release)
		wg.Wait()

		// All active rate slots must be released once writes complete.
		key := addressKey(netip.MustParseAddr("198.51.100.50"))
		x.rate.mu.Lock()
		activeAfter := -1
		if e := x.rate.keys[key]; e != nil {
			if r, ok := e.Value.(*rated); ok {
				activeAfter = r.active
			}
		}
		x.rate.mu.Unlock()
		if activeAfter != 0 {
			t.Fatalf("rate active slots after slow writes finished = %d, want 0", activeAfter)
		}

		nowMu.Lock()
		now = now.Add(2 * time.Second)
		nowMu.Unlock()
		recAfter := httptest.NewRecorder()
		reqAfter := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ns1.example.net/api/v1/openapi.json", nil)
		reqAfter.RemoteAddr = "198.51.100.50:50023"
		x.ServeHTTP(recAfter, reqAfter)
		if recAfter.Code != http.StatusOK {
			t.Fatalf("follow-up openapi request after release = %d, want 200", recAfter.Code)
		}
	})
}
