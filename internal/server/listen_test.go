package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// patience is how long a client waits for what has to come. It is only reached by a defect: no
// test depends on the speed of the machine.
const patience = time.Minute

// testTuning has the real limits, but for the time without use: in these tests a connection is only
// closed by what they do, however slow the machine is.
func testTuning() tuning {
	t := defaultTuning()
	t.idle = 10 * patience
	t.slowAccept = 0
	return t
}

// families has the loopback address of each version of IP.
var families = map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"}

func eachFamily(t *testing.T, f func(t *testing.T, address string)) {
	for name, address := range families {
		t.Run(name, func(t *testing.T) { f(t, address) })
	}
}

// startAt starts a Listener that stops with the test. With port 0 the system chooses a port for
// UDP, which may be taken over TCP: then there is another one.
func startAt(t testing.TB, o Options, tun tuning) *Listener {
	t.Helper()
	if o.Logger == nil {
		o.Logger = &logs{}
	}
	if o.Handler == nil {
		r, _ := newResponder(testZones(t))
		o.Handler = r.Respond
	}
	for try := 0; ; try++ {
		l, err := listen(t.Context(), o, tun)
		if errors.Is(err, syscall.EADDRINUSE) && try < 100 {
			continue
		}
		must(t, err)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), patience)
			defer cancel()
			if err := l.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
		})
		return l
	}
}

// client is a real client of a Listener, over UDP or TCP.
type client struct {
	t testing.TB
	net.Conn
}

func dial(t testing.TB, l *Listener, network string) client {
	t.Helper()
	return dialAddr(t, l.Addrs()[0], network)
}

func dialAddr(t testing.TB, addr netip.AddrPort, network string) client {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), network, addr.String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	must(t, c.SetDeadline(time.Now().Add(patience)))
	return client{t, c}
}

func (c client) tcp() bool { return c.RemoteAddr().Network() == "tcp" }

func (c client) send(msg []byte) {
	c.t.Helper()
	if c.tcp() {
		msg = framed(len(msg), msg)
	}
	_, err := c.Write(msg)
	must(c.t, err)
}

func (c client) receive() []byte {
	c.t.Helper()
	buf := make([]byte, dns.MaxMessageLen)
	if !c.tcp() {
		n, err := c.Read(buf)
		must(c.t, err)
		return buf[:n]
	}
	_, err := io.ReadFull(c, buf[:2])
	must(c.t, err)
	buf = buf[:binary.BigEndian.Uint16(buf)]
	_, err = io.ReadFull(c, buf)
	must(c.t, err)
	return buf
}

func (c client) ask(msg []byte) []byte {
	c.t.Helper()
	c.send(msg)
	return c.receive()
}

// wantClosed waits for the server to close the connection, without anything else to read.
func (c client) wantClosed(what string) {
	c.t.Helper()
	n, err := io.Copy(io.Discard, c)
	var timeout net.Error
	if n > 0 || errors.As(err, &timeout) && timeout.Timeout() {
		c.t.Errorf("%s: the connection is not closed: %d bytes, %v", what, n, err)
	}
}

// wantReset waits for the server to close the connection without sending the rest, which is not how
// an answer ends.
func (c client) wantReset(what string) {
	c.t.Helper()
	if n, err := io.Copy(io.Discard, c); !errors.Is(err, syscall.ECONNRESET) {
		c.t.Errorf("%s: after %d bytes, %v", what, n, err)
	}
}

// wantOpen sees that the connection still has answers.
func (c client) wantOpen(what string) {
	c.t.Helper()
	if got := show(c.t, c.ask(ask("www.example", dns.TypeA).pack(c.t))); !strings.HasPrefix(got, "NOERROR AA") {
		c.t.Errorf("%s: %s", what, got)
	}
}

func eventually(t testing.TB, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(patience); !f(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: it never happened", what)
		}
	}
}

// framed puts before a message the length that TCP has, which may not be the one of msg.
func framed(size int, msg []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(size)), msg...) //nolint:gosec // sizes of the tests
}

func withID(msg []byte, id int) []byte {
	msg = bytes.Clone(msg)
	binary.BigEndian.PutUint16(msg, uint16(id)) //nolint:gosec // numbers of the tests
	return msg
}

func TestDefaults(t *testing.T) { // of specs/005
	d := defaultTuning()
	if d.conns != 1000 || d.perSource != 50 || d.pipeline != 16 || d.held != 8<<20 || d.idle != 10*time.Second {
		t.Errorf("%+v", d)
	}
}

// TestSizes asks for answers of many sizes over both transports.
func TestSizes(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		lines := apex + "www A 192.0.2.1\n"
		for i := range 60 {
			lines += fmt.Sprintf("many A 10.0.0.%d\nhuge TXT %d%s\n", i, i, strings.Repeat("x", 200))
		}
		r, _ := newResponder(zonesOf(zoneOf(t, "example", lines)))
		l := startAt(t, Options{Address: address, Handler: r.Respond}, testTuning())
		udp, tcp := dial(t, l, "udp"), dial(t, l, "tcp")
		small, big := ask("www.example", dns.TypeA), ask("many.example", dns.TypeA)
		for _, tt := range []struct {
			m        *message
			edns     int // size that the client takes, or zero for no EDNS
			c        client
			min, max int
			tc       bool
		}{
			{small, 0, udp, 40, 60, false},
			{small, 0, tcp, 40, 60, false},
			{big, 0, udp, 12, 60, true},
			{big, 700, udp, 12, 60, true},
			{big, 4096, udp, 960, MaxUDPSize, false},
			{big, 0, tcp, 960, MaxUDPSize, false},
			{ask("huge.example", dns.TypeTXT), 4096, udp, 12, 60, true},
			{ask("huge.example", dns.TypeTXT), 0, tcp, 60 * 200, 60 * 240, false},
		} {
			tt.m.edns = nil
			if tt.edns > 0 {
				tt.m.edns = &dns.EDNS{UDPSize: uint16(tt.edns)} //nolint:gosec // sizes of the test
			}
			msg := tt.c.ask(tt.m.pack(t))
			var m dns.Message
			must(t, m.Unpack(msg))
			if len(msg) < tt.min || len(msg) > tt.max || m.Header.Truncated != tt.tc {
				t.Errorf("%s over %s with EDNS of %d: %d bytes, TC %v", tt.m.name, tt.c.RemoteAddr().Network(), tt.edns, len(msg), m.Header.Truncated)
			}
		}

		// Over UDP, a longer message than the server takes is refused, even if it could be read.
		small.edns = nil
		padded := func(size int, opcode dns.Opcode) []byte { // with an EDNS option that nobody knows
			m := *small
			m.header.Opcode = opcode
			msg := m.pack(t)
			msg[11] = 1
			size -= len(msg) + 15
			msg = append(msg, 0, 0, 41, 4, 208, 0, 0, 0, 0)
			msg = binary.BigEndian.AppendUint16(msg, uint16(size+4)) //nolint:gosec // sizes of the test
			msg = append(msg, 0xff, 0xfe)
			msg = binary.BigEndian.AppendUint16(msg, uint16(size)) //nolint:gosec // sizes of the test
			return append(msg, make([]byte, size)...)
		}
		if got := show(t, udp.ask(padded(MaxUDPSize, 0))); got != "NOERROR AA OPT | www.example. A 192.0.2.1;" {
			t.Errorf("longest message: %s", got)
		}
		for what, msg := range map[string][]byte{
			"one byte more": padded(MaxUDPSize+1, 0), "long": padded(5000, 0), "NOTIFY": padded(MaxUDPSize+1, 4),
			"zeros": make([]byte, 2000),
		} {
			if got := udp.ask(msg); len(got) != headerLen || dns.RCode(got[3]) != dns.RCodeFormErr || !bytes.Equal(got[:2], msg[:2]) {
				t.Errorf("%s: %x", what, got)
			}
		}
		long := padded(MaxUDPSize+1, 0)
		long[2] |= 0x80
		udp.send(long)
		answer := ask("www.example", dns.TypeA)
		answer.header.Response = true
		udp.send(answer.pack(t))
		udp.send([]byte("short"))
		udp.send(nil)
		if got := udp.ask(withID(small.pack(t), 77)); binary.BigEndian.Uint16(got) != 77 {
			t.Errorf("answer %x, to what is not a query", got)
		}
	})
}

// TestLocalhost listens on more than one address when the host has them.
func TestLocalhost(t *testing.T) {
	l := startAt(t, Options{Address: "localhost:0"}, testTuning())
	for _, addr := range l.Addrs() {
		for _, network := range []string{"udp", "tcp"} {
			dialAddr(t, addr, network).wantOpen(network + " " + addr.String())
		}
	}
}

// TestUnspecified listens on every address of a single family.
func TestUnspecified(t *testing.T) {
	for address, want := range map[string]string{"0.0.0.0:0": "0.0.0.0", "[::]:0": "::"} {
		if got := startAt(t, Options{Address: address}, testTuning()).Addrs(); len(got) != 1 || got[0].Addr().String() != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}

// TestOutOfOrder has a slow answer that does not delay the next one.
func TestOutOfOrder(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		r, _ := newResponder(testZones(t))
		slow := make(chan struct{})
		l := startAt(t, Options{Address: address, Handler: func(buf []byte, q Query) Reply {
			if binary.BigEndian.Uint16(q.Message) == 1 {
				<-slow
			}
			return r.Respond(buf, q)
		}}, testTuning())
		c := dial(t, l, "tcp")
		msg := ask("www.example", dns.TypeA).pack(t)
		c.send(withID(msg, 1))
		c.send(withID(msg, 2))
		if id := binary.BigEndian.Uint16(c.receive()); id != 2 {
			t.Errorf("answer %d first", id)
		}
		close(slow)
		if id := binary.BigEndian.Uint16(c.receive()); id != 1 {
			t.Errorf("answer %d after", id)
		}
	})
}

// TestHalfClosed sends everything at once and closes its side: every answer still comes.
func TestHalfClosed(t *testing.T) {
	l := startAt(t, Options{Address: "127.0.0.1:0"}, testTuning())
	c := dial(t, l, "tcp")
	const n = 200
	var all []byte
	for id := range n {
		msg := withID(ask("www.example", dns.TypeA).pack(t), id)
		all = append(all, framed(len(msg), msg)...)
	}
	_, err := c.Write(all)
	must(t, err)
	tcp, ok := c.Conn.(*net.TCPConn)
	if !ok {
		t.Fatal("not TCP")
	}
	must(t, tcp.CloseWrite())
	seen := map[uint16]bool{}
	for range n {
		seen[binary.BigEndian.Uint16(c.receive())] = true
	}
	if len(seen) != n {
		t.Errorf("%d answers, want %d", len(seen), n)
	}
	c.wantClosed("after the last answer")
}

// TestNotQueries closes the connections of who does not speak DNS.
func TestNotQueries(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address}, testTuning())
		answer := ask("www.example", dns.TypeA)
		answer.header.Response = true
		for what, data := range map[string][]byte{
			"response":       framed(29, answer.pack(t)),
			"empty message":  framed(0, make([]byte, 20)),
			"short message":  framed(11, make([]byte, 20)),
			"response, long": framed(60000, answer.pack(t)),
		} {
			c := dial(t, l, "tcp")
			_, err := c.Write(data)
			must(t, err)
			c.wantClosed(what)
		}

		// What is malformed has an answer before, whether the header tells it or only the rest.
		header := make([]byte, 60000)
		copy(header, []byte{0x12, 0x34, 1, 0, 0, 1, 0xff, 0xff})
		for what, msg := range map[string][]byte{
			"header": header, "body": append(ask("www.example", dns.TypeA).pack(t), 1), "long body": make([]byte, 3000),
		} {
			c := dial(t, l, "tcp")
			if got := show(t, c.ask(msg)); got != "FORMERR" && got != "FORMERR RD" {
				t.Errorf("%s: %s", what, got)
			}
			c.wantClosed(what)
		}
	})
}

// TestSlowClients has clients that hold a connection without using it. None stays.
func TestSlowClients(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		tun.idle = 50 * time.Millisecond
		l := startAt(t, Options{Address: address, Handler: func(buf []byte, q Query) Reply {
			return Reply{Message: buf[:copy(buf, q.Message)+50000]}
		}}, tun)
		query := ask("www.example", dns.TypeA).pack(t)

		dial(t, l, "tcp").wantClosed("nothing sent")

		c := dial(t, l, "tcp")
		_, err := c.Write(append([]byte{0xff, 0xff}, query...))
		must(t, err)
		c.wantClosed("a long message that never comes")

		header := make([]byte, 14)
		copy(header, []byte{0xff, 0xff, 0, 0, 0, 0, 0, 1, 0xff})
		c = dial(t, l, "tcp")
		_, err = c.Write(header)
		must(t, err)
		c.wantClosed("a malformed one that never comes")

		// A byte at a time, each before the limit: the message would take minutes.
		c = dial(t, l, "tcp")
		_, err = c.Write([]byte{0xff, 0xff})
		for n := 0; err == nil; n++ {
			if n > 60000 {
				t.Fatal("the connection is not closed")
			}
			time.Sleep(time.Millisecond)
			_, err = c.Write([]byte{0})
		}

		// Queries whose answers are never read.
		c = dial(t, l, "tcp")
		must(t, c.SetDeadline(time.Now().Add(patience)))
		msg := framed(len(query), query)
		for n := 0; err == nil || n == 0; n++ {
			if n > 1<<20 {
				t.Fatal("the connection is not closed")
			}
			_, err = c.Write(msg)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Error("the connection is not closed")
		}
		eventually(t, "no connections", func() bool { return l.Stats().Connections == 0 })
		l.conns.mu.Lock()
		defer l.conns.mu.Unlock()
		if l.conns.held != 0 || len(l.conns.sources) != 0 {
			t.Errorf("%d bytes and %d sources left", l.conns.held, len(l.conns.sources))
		}
	})
}

// TestSourceLimit opens as many connections as one source may have, and one more.
func TestSourceLimit(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address}, testTuning())
		var all []client
		for i := range 50 {
			c := dial(t, l, "tcp")
			c.wantOpen(fmt.Sprint(i))
			all = append(all, c)
		}
		var d net.Dialer
		if c, err := d.DialContext(t.Context(), "tcp", l.Addrs()[0].String()); err == nil { // it may fail already here
			must(t, c.SetDeadline(time.Now().Add(patience)))
			client{t, c}.wantReset("connection 51")
			_ = c.Close()
		}
		if s := l.Stats(); s.Connections != 50 || s.ConnectionsRefused != 1 || s.ConnectionsEvicted != 0 {
			t.Errorf("%+v", s)
		}
		_ = all[0].Close()
		eventually(t, "room", func() bool { return l.Stats().Connections == 49 })
		dial(t, l, "tcp").wantOpen("after one left")
		all[1].wantOpen("one that was there")
	})
}

// TestTotalLimit fills the table. A new connection takes the place of the one that has been longest
// without use, and not of one that has just been used.
func TestTotalLimit(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		tun.conns = 3
		out := &logs{}
		l := startAt(t, Options{Address: address, Logger: out}, tun)
		var all []client
		for i := range 3 {
			c := dial(t, l, "tcp")
			c.wantOpen(fmt.Sprint(i))
			all = append(all, c)
		}
		all[0].wantOpen("the first one, used again")
		for range 2 { // each one takes a place
			all = append(all, dial(t, l, "tcp"))
			all[len(all)-1].wantOpen("a new one")
		}
		all[1].wantReset("the longest without use")
		all[2].wantReset("the next one")
		all[0].wantOpen("one in use")
		if s := l.Stats(); s.Connections != 3 || s.ConnectionsRefused != 0 || s.ConnectionsEvicted != 2 {
			t.Errorf("%+v", s)
		}
		out.mu.Lock()
		defer out.mu.Unlock()
		if len(out.lines) != 1 || !strings.Contains(out.lines[0], "warn too many TCP connections") {
			t.Errorf("log: %q", out.lines)
		}
	})
}

// TestHeldLimit has messages that are announced and never come, with more bytes than all the
// connections may hold.
func TestHeldLimit(t *testing.T) {
	tun := testTuning()
	tun.held = 150_000
	l := startAt(t, Options{Address: "127.0.0.1:0"}, tun)
	idle := dial(t, l, "tcp")
	idle.wantOpen("without bytes held")
	var all []client
	for i := range 3 {
		c := dial(t, l, "tcp")
		_, err := c.Write(append([]byte{0xea, 0x60}, make([]byte, headerLen)...)) // 60000 bytes
		must(t, err)
		eventually(t, "room for the message", func() bool {
			l.conns.mu.Lock()
			defer l.conns.mu.Unlock()
			return l.conns.held == (2+dns.MaxMessageLen)*min(i+1, 2) && l.conns.evicted == uint64(max(0, i-1))
		})
		all = append(all, c)
	}
	all[0].wantClosed("the first one that held bytes")
	idle.wantOpen("without bytes held, and older")
	_, err := all[2].Write(make([]byte, 60000-headerLen)) // the message is malformed, but it comes whole
	must(t, err)
	if got := show(t, all[2].receive()); got != "FORMERR" {
		t.Error(got)
	}
}

// stateOf returns the state of a connection, as tcpState.
func stateOf(t *testing.T, c *net.TCPConn) (state int) {
	t.Helper()
	raw, err := c.SyscallConn()
	must(t, err)
	must(t, control(raw, func(fd int) (err error) {
		state, err = tcpState(fd)
		return err
	}))
	return state
}

// fill writes to a connection until neither system takes more, and returns how many bytes there
// were. Each write is tried, and says by itself that there is no room. With a deadline, one that
// passes before the write looks the same as a system that is full.
func fill(t *testing.T, c *net.TCPConn) (size int) {
	t.Helper()
	raw, err := c.SyscallConn()
	must(t, err)
	data := make([]byte, 64<<10) // of which the system takes what it has room for
	for full := 0; full < 3; {   // the first system may still be giving bytes to the other one
		var n int
		var failed error
		must(t, raw.Write(func(fd uintptr) bool {
			n, failed = syscall.Write(int(fd), data)
			return true
		}))
		switch {
		case errors.Is(failed, syscall.EAGAIN):
			full++
			time.Sleep(50 * time.Millisecond)
		case failed != nil:
			t.Fatal(failed)
		default:
			size, full = size+n, 0
		}
	}
	return size
}

// TestFinish ends connections whose client did not receive everything yet. The client never closes
// its side, or does it before the server, or after it. Each of the three is another state of the
// connection: FIN-WAIT-1, LAST-ACK and CLOSING.
func TestFinish(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		for _, closes := range []string{"never", "before", "after"} {
			for _, reads := range []bool{true, false} {
				ln, err := openTCP(t.Context(), netip.MustParseAddrPort(address), patience)
				must(t, err)
				c := dialAddr(t, netip.MustParseAddrPort(ln.Addr().String()), "tcp")
				tcp, err := ln.AcceptTCP()
				must(t, err)
				must(t, ln.Close())
				size := fill(t, tcp)
				closer, ok := c.Conn.(*net.TCPConn)
				if !ok {
					t.Fatal("not TCP")
				}
				switch closes {
				case "before":
					must(t, closer.CloseWrite())
				case "after":
					must(t, tcp.CloseWrite())
					first := stateOf(t, tcp)
					must(t, closer.CloseWrite())
					eventually(t, "the end of the client", func() bool { return stateOf(t, tcp) != first })
					if second := stateOf(t, tcp); !isSending(first) || !isSending(second) {
						t.Errorf("states %d and %d: the client did not receive everything", first, second)
					}
				}

				tun := testTuning()
				if !reads {
					tun.idle = 50 * time.Millisecond
				}
				l := &Listener{tuning: tun, conns: newConnTable(tun)}
				s := &conn{l: l, tcp: tcp, stream: tcp, source: netip.MustParseAddr("192.0.2.1")}
				l.conns.add(s)
				done := make(chan struct{})
				go func() { defer close(done); s.finish() }()
				what := fmt.Sprintf("client that closes its side (%s) and reads %v", closes, reads)
				if reads {
					if n, err := io.Copy(io.Discard, c); err != nil || n != int64(size) {
						t.Errorf("%s: %d of %d bytes, %v", what, n, size, err)
					}
				}
				select { // the system has to tell when the client has everything
				case <-done:
				case <-time.After(patience):
					t.Fatalf("%s: it does not end", what)
				}
				if !reads && (closes == "never" || runtime.GOOS == "linux") { // macOS forgets nothing when both sides are closed
					c.wantReset(what)
				}
				if len(l.conns.sources) != 0 || l.conns.conns.Len() != 0 {
					t.Errorf("%s: it is still in the table", what)
				}
			}
		}
	})
}

// TestFinishClosed ends connections that the client or the server has closed.
func TestFinishClosed(t *testing.T) {
	ln, err := openTCP(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"), patience)
	must(t, err)
	defer func() { _ = ln.Close() }()
	for _, abort := range []bool{true, false} {
		c := dialAddr(t, netip.MustParseAddrPort(ln.Addr().String()), "tcp")
		tcp, err := ln.AcceptTCP()
		must(t, err)
		if client, ok := c.Conn.(*net.TCPConn); abort && ok {
			must(t, client.SetLinger(0))
			must(t, client.Close())
			_, err = tcp.Read(make([]byte, 1))
			if err == nil {
				t.Error("the connection is not closed")
			}
		} else {
			must(t, tcp.Close())
		}
		tun := testTuning()
		l := &Listener{tuning: tun, conns: newConnTable(tun)}
		s := &conn{l: l, tcp: tcp, stream: tcp, source: netip.MustParseAddr("192.0.2.1")}
		l.conns.add(s)
		s.finish()
		if l.conns.conns.Len() != 0 {
			t.Error("it is still in the table")
		}
	}
}

// TestPipeline sends many queries at once. No more than the limit are being answered.
func TestPipeline(t *testing.T) {
	tun := testTuning()
	tun.pipeline = 3
	var mu sync.Mutex
	running, most := 0, 0
	full := make(chan struct{})
	l := startAt(t, Options{Address: "127.0.0.1:0", Handler: func(buf []byte, q Query) Reply {
		mu.Lock()
		running++
		if most = max(most, running); running == 3 && most == 3 {
			select {
			case <-full:
			default:
				close(full)
			}
		}
		mu.Unlock()
		<-full // the limit lets that many in
		time.Sleep(time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return Reply{Message: buf[:copy(buf, q.Message)]}
	}}, tun)
	c := dial(t, l, "tcp")
	query := ask("www.example", dns.TypeA).pack(t)
	for id := range 100 {
		c.send(withID(query, id))
	}
	for range 100 {
		c.receive()
	}
	mu.Lock()
	defer mu.Unlock()
	if most != 3 {
		t.Errorf("%d queries of a connection at the same time", most)
	}
}

// TestNoDescriptors has no file descriptor for a new connection. It takes the one of the connection
// that has been longest without use.
func TestNoDescriptors(t *testing.T) {
	l := startAt(t, Options{Address: "127.0.0.1:0"}, testTuning())
	old, next, used := dial(t, l, "tcp"), dial(t, l, "tcp"), dial(t, l, "tcp")
	old.wantOpen("the first one")
	next.wantOpen("the second one")
	used.wantOpen("one in use")

	var before syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &before))
	var files []*os.File
	restore := sync.OnceFunc(func() {
		must(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &before))
		for _, f := range files {
			_ = f.Close()
		}
	})
	defer restore()
	for { // every one up to the limit
		f, err := os.Open(os.DevNull)
		if err != nil {
			if !isNoDescriptor(err) {
				t.Fatal(err)
			}
			break
		}
		files = append(files, f)
		if len(files) == 1 {
			lower := before
			lower.Cur = uint64(f.Fd()) + 5
			must(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lower))
		}
	}
	must(t, files[len(files)-1].Close()) // for the client
	query := ask("www.example", dns.TypeA).pack(t)
	c := dial(t, l, "tcp")
	_, err := c.Write(framed(len(query), query))
	if err == nil {
		_, err = io.ReadFull(c, make([]byte, lengthLen+len(query)))
	}
	old.wantReset("the longest without use")
	if err != nil {
		if runtime.GOOS == "linux" {
			t.Errorf("new connection: %v", err)
		}
		// macOS loses the connection that had no descriptor, but there is room for the next one.
		_ = c.Close()
		dial(t, l, "tcp").wantOpen("a new one")
	}
	used.wantOpen("one in use, again")
	restore()
	// Linux also needs a free descriptor to find out that no other connection is waiting.
	if s := l.Stats(); s.ConnectionsEvicted < 1 || s.ConnectionsEvicted > 2 {
		t.Errorf("%+v", s)
	}
}

// TestRateLimitUDP sends more queries than the limit, at the same instant.
func TestRateLimitUDP(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		now := time.Now()
		tun.now = func() time.Time { return now }
		msg := ask("www.example", dns.TypeA)
		msg.edns = &dns.EDNS{UDPSize: 1232, DO: true}
		query := msg.pack(t)
		count := func(l *Listener, want int) (full, short int) {
			c := dial(t, l, "udp")
			for i := range 30 {
				c.send(withID(query, i))
			}
			for range want {
				switch got := show(t, c.receive()); got {
				case "NOERROR AA OPT | www.example. A 192.0.2.1;":
					full++
				case "NOERROR AA TC OPT":
					short++
				default:
					t.Errorf("answer %s", got)
				}
			}
			return full, short
		}
		l := startAt(t, Options{Address: address, RateLimit: 20}, tun)
		if full, short := count(l, 25); full != 20 || short != 5 {
			t.Errorf("%d whole answers and %d with TC", full, short)
		}
		eventually(t, "5 with TC and 5 not sent", func() bool {
			s := l.Stats()
			return s.AnswersTruncated == 5 && s.AnswersDropped == 5
		})
		dial(t, l, "tcp").wantOpen("over TCP")

		exempt := []netip.Prefix{netip.PrefixFrom(l.Addrs()[0].Addr(), l.Addrs()[0].Addr().BitLen())}
		for what, o := range map[string]Options{"exempt": {RateLimit: 20, RateLimitExempt: exempt}, "off": {}} {
			o.Address = address
			if full, _ := count(startAt(t, o, tun), 30); full != 30 {
				t.Errorf("%s: %d whole answers", what, full)
			}
		}
	})
}

// TestRateLimitNetwork asks for many names, each a few times: no answer is equal to more than the
// limit of those, and the limit of the network holds.
func TestRateLimitNetwork(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		now := time.Now()
		tun.now = func() time.Time { return now }
		r, _ := newResponder(testZones(t))
		names := make([]dns.Name, 15)
		for i := range names {
			names[i] = name(t, fmt.Sprintf("name-%d.example", i))
		}
		handler := func(buf []byte, q Query) Reply {
			reply := r.Respond(buf, q)
			reply.Name = names[int(q.Message[1])%len(names)]
			return reply
		}
		query := ask("www.example", dns.TypeA).pack(t)
		network := netip.PrefixFrom(netip.MustParseAddrPort(address).Addr(), 8)
		for what, tt := range map[string]struct {
			o           Options
			full, short int
		}{
			"limited": {Options{RateLimit: 20, RateLimitNetwork: 10}, 10, 10},
			"alone":   {Options{RateLimitNetwork: 10}, 10, 10},
			"exempt":  {Options{RateLimitNetwork: 10, RateLimitExempt: []netip.Prefix{network}}, 30, 0},
			"off":     {Options{RateLimit: 20}, 30, 0},
		} {
			tt.o.Address, tt.o.Handler = address, handler
			l := startAt(t, tt.o, tun)
			c := dial(t, l, "udp")
			for id := range 30 {
				c.send(withID(query, id))
			}
			full, short := 0, 0
			for range tt.full + tt.short {
				if got := show(t, c.receive()); strings.HasPrefix(got, "NOERROR AA TC") {
					short++
				} else {
					full++
				}
			}
			if full != tt.full || short != tt.short {
				t.Errorf("%s: %d whole answers and %d with TC", what, full, short)
			}
			eventually(t, what, func() bool {
				s := l.Stats()
				return s.AnswersTruncated == uint64(tt.short) && s.AnswersDropped == uint64(30-tt.full-tt.short) //nolint:gosec // numbers of the test
			})
			tcp := dial(t, l, "tcp")
			for range 15 { // more than the limit: over TCP there is none
				tcp.wantOpen(what + " over TCP")
			}
		}
	})
}

// TestHandlerDefects has a handler that does what it should not. The Listener goes on.
func TestHandlerDefects(t *testing.T) {
	out := &logs{}
	r, _ := newResponder(testZones(t))
	l := startAt(t, Options{Address: "127.0.0.1:0", Logger: out, RateLimit: 1, Handler: func(buf []byte, q Query) Reply {
		switch binary.BigEndian.Uint16(q.Message) {
		case 1:
			panic("a defect")
		case 2:
			return Reply{Message: make([]byte, dns.MaxMessageLen+1)}
		case 3:
			return Reply{Message: []byte("not a message")}
		}
		return r.Respond(buf, q)
	}}, testTuning())
	query := ask("www.example", dns.TypeA).pack(t)
	for id := 1; id <= 2; id++ {
		c := dial(t, l, "tcp")
		c.send(withID(query, id))
		if id == 1 {
			c.wantClosed("panic")
		}
	}
	udp := dial(t, l, "udp")
	for _, id := range []int{1, 1, 1, 2, 3, 3, 3, 3, 3} {
		udp.send(withID(query, id))
	}
	udp.send(withID(query, 9))
	for binary.BigEndian.Uint16(udp.receive()) != 9 { // a message without sense may go out, for the first ones
	}
	dial(t, l, "tcp").wantOpen("after the defects")
	out.mu.Lock()
	defer out.mu.Unlock()
	var errLines, rrlLines int
	for _, line := range out.lines {
		switch {
		case strings.Contains(line, "panic while handling a DNS message") && strings.Contains(line, "a defect"):
			errLines++
		case strings.Contains(line, "DNS response rate limit"):
			rrlLines++
		default:
			t.Errorf("unexpected log line: %q", line)
		}
	}
	if errLines != 1 || rrlLines > 1 {
		t.Errorf("log: %q (errLines=%d, rrlLines=%d)", out.lines, errLines, rrlLines)
	}
}

// TestReportPanics has a log that fails: it does not stop the server either.
func TestReportPanics(t *testing.T) {
	l := &Listener{tuning: testTuning()}
	l.report(&l.panics, 0, "") // there is no log at all
}

// script is a socket whose errors are known before.
type script struct {
	results []func() (*net.TCPConn, error)
	calls   int
}

func (s *script) AcceptTCP() (*net.TCPConn, error) {
	s.calls++
	if s.calls > len(s.results) {
		return nil, net.ErrClosed
	}
	return s.results[s.calls-1]()
}

// pauses keeps the pauses that were asked for, in milliseconds, instead of making them. The last one
// ends what makes them.
type pauses struct {
	made []int64
	last func() bool
}

func (p *pauses) sleep(d time.Duration, _ <-chan struct{}) bool {
	p.made = append(p.made, d.Milliseconds())
	return !p.last()
}

// TestAcceptErrors has errors of the socket one after the other, until the first pause after the last
// one. Who goes on at once then asks the socket again before it.
func TestAcceptErrors(t *testing.T) {
	ln, err := openTCP(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"), patience)
	must(t, err)
	defer func() { _ = ln.Close() }()
	connect := func() (*net.TCPConn, error) {
		dialAddr(t, netip.MustParseAddrPort(ln.Addr().String()), "tcp")
		return ln.AcceptTCP()
	}
	full := func() (*net.TCPConn, error) { return nil, os.NewSyscallError("accept", syscall.EMFILE) }
	other := func() (*net.TCPConn, error) { return nil, os.NewSyscallError("accept", syscall.ECONNABORTED) }
	type results = []func() (*net.TCPConn, error)
	for what, tt := range map[string]struct {
		results results
		again   bool // at once, after the last one
		evicted uint64
		pauses  []int64
	}{
		"no descriptors, and a connection to close":         {results{connect, connect, full}, true, 1, []int64{10}},
		"no descriptors again, after closing one":           {results{connect, connect, connect, full, full}, false, 2, []int64{10}},
		"no descriptors, and nothing to close":              {results{full}, false, 0, []int64{5}},
		"no descriptors, after a connection that was taken": {results{connect, connect, full, connect, full}, true, 2, []int64{10}},
		"another error": {results{connect, other}, false, 0, []int64{5}},
		"other errors, a connection, and one more": {results{other, other, other, connect, other}, false, 0, []int64{5, 10, 20, 5}},
	} {
		s := &script{results: tt.results}
		p := &pauses{last: func() bool { return s.calls >= len(s.results) }}
		tun := testTuning()
		tun.sleep = p.sleep
		l := &Listener{log: &logs{}, conns: newConnTable(tun), closing: make(chan struct{}), tuning: tun}
		l.accept(s, nil)
		l.conns.abortAll()
		l.producers.Wait()
		want := len(tt.results)
		if tt.again {
			want++
		}
		if evicted := l.conns.stats().ConnectionsEvicted; s.calls != want || evicted != tt.evicted {
			t.Errorf("%s: the socket was asked %d times, want %d; %d connections closed, want %d", what, s.calls, want, evicted, tt.evicted)
		}
		if !slices.Equal(p.made, tt.pauses) {
			t.Errorf("%s: pauses of %v ms, want %v", what, p.made, tt.pauses)
		}
	}
}

// TestSocketErrors makes the sockets fail for some time, and work again.
func TestSocketErrors(t *testing.T) {
	out := &logs{}
	tun, now := testTuning(), time.Now()
	tun.now = func() time.Time { return now } // one line in the log for each kind
	l := startAt(t, Options{Address: "127.0.0.1:0", Logger: out}, tun)
	lines := func() int {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.lines)
	}
	start := time.Now()
	must(t, l.udp[0].SetReadDeadline(past))
	must(t, l.tcp[0].SetDeadline(past))
	eventually(t, "both errors in the log", func() bool { return lines() == 2 })
	// The errors go on, but not at full speed: at each instant, whenever this goroutine runs, there
	// are no more of each kind than the pauses let happen since the start.
	for what, tt := range map[string]struct {
		kind       *occasional
		goroutines int64
	}{"TCP": {&l.acceptErrors, 1}, "UDP": {&l.udpErrors, int64(max(minUDPReaders, runtime.GOMAXPROCS(0)))}} {
		for done := false; !done; time.Sleep(time.Millisecond) {
			n, elapsed := tt.kind.skipped.Load(), time.Since(start) // in this order
			most, at := int64(0), time.Duration(0)                  // of one goroutine: pauses of 5, 10, 20 ms... 1 s, 1 s
			for pause := 5 * time.Millisecond; at <= elapsed; pause = min(2*pause, time.Second) {
				most, at = most+1, at+pause
			}
			if n > most*tt.goroutines {
				t.Errorf("%s: %d errors in %v, want at most %d", what, n, elapsed, most*tt.goroutines)
				break
			}
			done = n >= 5*tt.goroutines && elapsed >= 300*time.Millisecond
			if elapsed > patience {
				t.Fatalf("%s: only %d errors", what, n)
			}
		}
	}
	must(t, l.udp[0].SetReadDeadline(time.Time{}))
	must(t, l.tcp[0].SetDeadline(time.Time{}))
	dial(t, l, "udp").wantOpen("UDP")
	dial(t, l, "tcp").wantOpen("TCP")
	if n := lines(); n != 2 {
		t.Errorf("%d lines in the log", n)
	}

	// And stopping does not wait for the end of a pause.
	must(t, l.udp[0].SetReadDeadline(past))
	must(t, l.tcp[0].SetDeadline(past))
}

// packets is a UDP socket that has some messages to receive, or an error in the place of one that is
// nil, and then is closed. No system is in between.
type packets struct {
	in       [][]byte
	sent     int
	received func()       // called at each message, before it is there
	sending  func() error // called at each answer
}

func (p *packets) ReadMsgUDPAddrPort(b, _ []byte) (n, oobn, flags int, addr netip.AddrPort, err error) {
	if len(p.in) == 0 {
		return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
	}
	msg := p.in[0]
	p.in = p.in[1:]
	if msg == nil {
		return 0, 0, 0, netip.AddrPort{}, syscall.ENOBUFS
	}
	if p.received != nil {
		p.received()
	}
	return copy(b, msg), 0, 0, netip.MustParseAddrPort("192.0.2.1:5300"), nil
}

func (p *packets) WriteMsgUDPAddrPort(b, _ []byte, _ netip.AddrPort) (n, oobn int, err error) {
	if p.sending != nil {
		if err := p.sending(); err != nil {
			return 0, 0, err
		}
	}
	p.sent++
	return len(b), 0, nil
}

// TestUDPBackoff has errors one after the other, a message, and more errors. The pauses go up to a
// second, and the message makes them start again from the first one.
func TestUDPBackoff(t *testing.T) {
	query := ask("www.example", dns.TypeA).pack(t)
	in := append(make([][]byte, 10), query)
	in = append(in, make([][]byte, 2)...)
	in = append(in, query, query, nil)
	socket := &packets{in: in}
	p := &pauses{last: func() bool { return len(socket.in) == 0 }}
	tun := testTuning()
	tun.sleep = p.sleep
	r, _ := newResponder(testZones(t))
	l := &Listener{handler: r.Respond, log: &logs{}, tuning: tun, limiter: newLimiter(0, 0, nil, tun.now), closing: make(chan struct{})}
	l.readUDP(socket, l.newTally(UDP))
	if want := []int64{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 5, 10, 5}; !slices.Equal(p.made, want) {
		t.Errorf("pauses of %v ms, want %v", p.made, want)
	}
	if socket.sent != 3 {
		t.Errorf("%d answers, want 3", socket.sent)
	}
}

// TestSleep waits for real, and stops at once when it is told to.
func TestSleep(t *testing.T) {
	start := time.Now()
	if !sleep(minBackoff, nil) {
		t.Error("stopped")
	}
	if got := time.Since(start); got < minBackoff {
		t.Errorf("%v, want at least %v", got, minBackoff)
	}
	stop := make(chan struct{})
	close(stop)
	if sleep(time.Hour, stop) {
		t.Error("it goes on after the end")
	}
}

// sharedClock is a time that only goes on when told, by any goroutine.
type sharedClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *sharedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *sharedClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// reach goes on for d, or only until the deadline, when it comes first.
func (c *sharedClock) reach(d time.Duration, deadline time.Time) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.t.Add(d)
	if !deadline.IsZero() && end.After(deadline) {
		end, err = deadline, os.ErrDeadlineExceeded
	}
	if end.After(c.t) { // a deadline may be in the past
		c.t = end
	}
	return err
}

// arrival is what a client sends some time after what it had sent before.
type arrival struct {
	after time.Duration
	data  []byte
}

// slowClient is the side of the server of a connection with a client that takes its time, in a clock
// that goes on with what it does. After what it has to send, it stays there, in silence, or closes its
// side.
type slowClient struct {
	net.Conn
	clock  *sharedClock
	in     []arrival
	closes bool
	takes  []time.Duration // to take each answer

	mu          sync.Mutex
	read, write time.Time // deadlines
	taken       int       // answers
}

func (s *slowClient) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read = t
	return nil
}

func (s *slowClient) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.write = t
	return nil
}

func (s *slowClient) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.in) == 0 && s.closes {
		return 0, io.EOF
	} else if len(s.in) == 0 {
		s.in = []arrival{{after: 1000 * time.Hour}}
	}
	a := &s.in[0]
	if err := s.clock.reach(a.after, s.read); err != nil {
		return 0, err
	}
	n := copy(b, a.data)
	a.after, a.data = 0, a.data[n:]
	if len(a.data) == 0 {
		s.in = s.in[1:]
	}
	return n, nil
}

func (s *slowClient) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.takes) == 0 {
		return 0, net.ErrClosed
	}
	if err := s.clock.reach(s.takes[0], s.write); err != nil {
		s.takes = nil
		return 0, err
	}
	s.takes = s.takes[1:]
	s.taken++
	return len(b), nil
}

// serverSide returns a conn over s, whose real connection the client has already closed, so that
// nothing has to wait for it.
func serverSide(t *testing.T, l *Listener, s *slowClient) *conn {
	t.Helper()
	ln, err := openTCP(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"), patience)
	must(t, err)
	defer func() { _ = ln.Close() }()
	client := dialAddr(t, netip.MustParseAddrPort(ln.Addr().String()), "tcp")
	tcp, err := ln.AcceptTCP()
	must(t, err)
	must(t, client.Close())
	c := &conn{l: l, tcp: tcp, stream: s, source: netip.MustParseAddr("192.0.2.1"), slots: make(chan struct{}, l.tuning.pipeline)}
	l.conns.add(c)
	return c
}

// TestReadDeadline has clients that send each part before the limit, with the real limit and a clock
// that goes on with them. The limit is for a whole message, and only another message starts it again.
func TestReadDeadline(t *testing.T) {
	const almost = 9 * time.Second
	query := ask("www.example", dns.TypeA).pack(t)
	one := framed(len(query), query)
	malformed := framed(100, make([]byte, 100))
	malformed[lengthLen+7] = 1 // answers, in a query: the header is enough to refuse it, and the rest is thrown away
	// slowly sends data, whose first part comes at once and the rest a byte at a time.
	slowly := func(data []byte, at int) (in []arrival) {
		if at > 0 {
			in = append(in, arrival{0, data[:at]})
		}
		for i := at; i < len(data); i++ {
			in = append(in, arrival{almost, data[i : i+1]})
		}
		return in
	}
	const head = lengthLen + headerLen
	for what, tt := range map[string]struct {
		in       []arrival
		messages int
		closed   time.Duration
	}{
		"nothing":                            {nil, 0, 10 * time.Second},
		"a header, slowly":                   {slowly(one, 0), 0, 10 * time.Second},
		"the rest of a message, slowly":      {slowly(one, head), 0, 10 * time.Second},
		"the rest of a malformed one":        {slowly(malformed, head), 0, 10 * time.Second},
		"a late malformed header":            {[]arrival{{almost, malformed[:head]}, {almost, malformed[head : head+1]}}, 0, 10 * time.Second},
		"the last byte of each part, slowly": {[]arrival{{0, one[:head-1]}, {almost, one[head-1 : len(one)-1]}, {almost, one[len(one)-1:]}}, 0, 10 * time.Second},
		"messages, each in time": {[]arrival{{almost, one}, {almost, one[:20]}, {0, one[20:]}, {almost, malformed}}, 3,
			3*almost + 10*time.Second},
		"a message in time and one that is not": {append([]arrival{{almost, one}}, slowly(one, 1)...), 1, almost + 10*time.Second},
	} {
		start := time.Now()
		clock := &sharedClock{t: start}
		tun := defaultTuning()
		tun.now = clock.now
		l := &Listener{log: &logs{}, tuning: tun, conns: newConnTable(tun), jobs: make(chan job)}
		c := serverSide(t, l, &slowClient{clock: clock, in: tt.in})
		messages := 0
		l.workers.Go(func() { // who answers at once
			for j := range l.jobs {
				messages++
				l.conns.give(c, j.buf)
				<-c.slots
			}
		})
		c.serve()
		close(l.jobs)
		l.workers.Wait()
		if got := clock.now().Sub(start); got != tt.closed || messages != tt.messages {
			t.Errorf("%s: closed after %v and %d messages, want %v and %d", what, got, messages, tt.closed, tt.messages)
		}
		if l.conns.conns.Len() != 0 || l.conns.held != 0 {
			t.Errorf("%s: %d connections and %d bytes left", what, l.conns.conns.Len(), l.conns.held)
		}
	}
}

// TestStart has a connection with as many queries as it may have, because the client does not take the
// answers. For the next query, the time to answer does not begin before there is room for it.
func TestStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &sharedClock{t: time.Now()}
		tun := defaultTuning()
		tun.now, tun.pipeline = clock.now, 1
		l := &Listener{tuning: tun, conns: newConnTable(tun), jobs: make(chan job)}
		query := ask("www.example", dns.TypeA).pack(t)
		c := serverSide(t, l, &slowClient{clock: clock, in: []arrival{{0, framed(len(query), query)}}, closes: true})
		c.slots <- struct{}{}
		l.producers.Go(c.serve)
		synctest.Wait() // until it waits for room
		clock.add(9 * time.Second)
		<-c.slots
		j := <-l.jobs
		if late := clock.now().Sub(j.start); late != 0 {
			t.Errorf("the time began %v before", late)
		}
		l.conns.give(c, j.buf)
		<-c.slots
		l.producers.Wait()
	})
}

// TestWriteDeadline has a client that takes each answer before the limit, which is for each one, and
// then one that it does not. The connection is closed, and only the answers that were sent count.
func TestWriteDeadline(t *testing.T) {
	start := time.Now()
	clock := &sharedClock{t: start}
	tun := defaultTuning()
	tun.now = clock.now
	l := &Listener{tuning: tun, conns: newConnTable(tun)}
	client := &slowClient{clock: clock, takes: []time.Duration{9 * time.Second, 9 * time.Second, 9 * time.Second, time.Minute, 0}}
	c := serverSide(t, l, client)
	answers := l.newTally(TCP)
	c.sending = true // it is called here, and not by reply
	for range client.takes {
		c.slots <- struct{}{}
		c.reply(Reply{Message: make([]byte, headerLen)}, start, answers)
	}
	c.send()
	if got := clock.now().Sub(start); got != 37*time.Second || client.taken != 3 {
		t.Errorf("%d answers in %v, want 3 in 37s", client.taken, got)
	}
	if n := answers.answers[noType][dns.RCodeNoError].Load(); n != 3 {
		t.Errorf("%d answers counted, want 3", n)
	}
	if l.conns.conns.Len() != 0 || len(c.slots) != 0 || c.sending {
		t.Errorf("%d connections, %d answers to send, sending %v", l.conns.conns.Len(), len(c.slots), c.sending)
	}
}

// TestShutdown stops with an answer in progress over each transport. That the sockets no longer work
// is not an error.
func TestShutdown(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		r, _ := newResponder(testZones(t))
		started, finish := make(chan struct{}, 2), make(chan struct{})
		out := &logs{}
		l := startAt(t, Options{Address: address, Logger: out, Handler: func(buf []byte, q Query) Reply {
			started <- struct{}{}
			<-finish
			return r.Respond(buf, q)
		}}, testTuning())
		query := ask("www.example", dns.TypeA).pack(t)
		idle, half := dial(t, l, "tcp"), dial(t, l, "tcp")
		_, err := half.Write([]byte{0, 40, 1, 2, 3})
		must(t, err)
		eventually(t, "connections", func() bool { return l.Stats().Connections == 2 })
		busy := []client{dial(t, l, "udp"), dial(t, l, "tcp")}
		for _, c := range busy {
			c.send(query)
			<-started
		}
		addr := l.Addrs()[0]

		stopped := make(chan error, 1)
		go func() { stopped <- l.Shutdown(context.Background()) }()
		idle.wantClosed("without use")
		half.wantClosed("in the middle of a message")
		select {
		case err := <-stopped:
			t.Fatalf("it stopped before the answers: %v", err)
		default:
		}
		close(finish)
		for _, c := range busy {
			if got := show(t, c.receive()); !strings.HasPrefix(got, "NOERROR AA") {
				t.Errorf("%s: %s", c.RemoteAddr().Network(), got)
			}
		}
		busy[1].wantClosed("after the answer")
		must(t, <-stopped)
		must(t, l.Shutdown(context.Background())) // again
		if len(out.lines) > 0 {
			t.Errorf("log: %q", out.lines)
		}
		if c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr.String()); err == nil {
			_ = c.Close()
			t.Error("it still takes connections")
		}
		startAt(t, Options{Address: addr.String()}, testTuning()) // nothing is left open
	})
}

// TestShutdownLimit does not wait for a handler longer than it was told.
func TestShutdownLimit(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	l := startAt(t, Options{Address: "127.0.0.1:0", Handler: func([]byte, Query) Reply {
		close(started)
		<-finish
		return Reply{}
	}}, testTuning())
	c := dial(t, l, "tcp")
	c.send(ask("www.example", dns.TypeA).pack(t))
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := l.Shutdown(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Shutdown: %v", err)
	}
	c.wantClosed("at the limit")
	close(finish) // the end of the test waits for everything else
}

// TestLateConnection arrives while the server stops.
func TestLateConnection(t *testing.T) {
	table := newConnTable(testTuning())
	table.stop()
	if added, _ := table.add(&conn{source: netip.MustParseAddr("192.0.2.1")}); added {
		t.Error("it was taken")
	}
}

func TestListenErrors(t *testing.T) {
	l := startAt(t, Options{Address: "127.0.0.1:0"}, testTuning())
	for address, want := range map[string]string{
		l.Addrs()[0].String():      "in use",
		"127.0.0.1":                "listening address",
		"127.0.0.1:dns":            "listening address: port",
		"127.0.0.1:65536":          "listening address: port",
		"no such host.invalid.:53": "listening address",
		"192.0.2.1:0":              "assign",
	} {
		_, err := Listen(t.Context(), Options{Address: address, Logger: &logs{}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", address, err, want)
		}
	}

	// The port is free over UDP and not over TCP: the UDP socket does not stay.
	only := listenTCPOnly(t)
	for range 2 {
		if _, err := Listen(t.Context(), Options{Address: only.Addr().String()}); !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "tcp") {
			t.Errorf("%v", err)
		}
	}
}

// listenTCPOnly opens a TCP listener on 127.0.0.1 whose port is also free on UDP, probing udp4
// and closing the probe socket immediately so only the TCP listener remains bound.
func listenTCPOnly(t testing.TB) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	var rejected []net.Listener
	defer func() {
		for _, ln := range rejected {
			_ = ln.Close()
		}
	}()
	const maxAttempts = 32
	for range maxAttempts {
		ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
		must(t, err)
		pc, err := lc.ListenPacket(t.Context(), "udp4", ln.Addr().String())
		if err == nil {
			t.Cleanup(func() { _ = ln.Close() })
			must(t, pc.Close())
			return ln
		}
		rejected = append(rejected, ln)
		if !errors.Is(err, syscall.EADDRINUSE) {
			must(t, err)
		}
	}
	t.Fatalf("no port busy on tcp4 and free on udp4 after %d attempts", maxAttempts)
	return nil
}

// TestManyClients has clients of both transports at the same time, each with its own question, so
// that a buffer used by two of them shows.
func TestManyClients(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address}, testTuning())
		var wg sync.WaitGroup
		for i := range 12 {
			network := []string{"udp", "tcp"}[i%2]
			c := dial(t, l, network)
			m := ask(fmt.Sprintf("client-%d.%s.example", i, strings.Repeat("x", 4*i+1)), dns.TypeTXT)
			query := m.pack(t)
			wg.Go(func() {
				for n := range 15 {
					c.send(withID(query, n))
				}
				for range 15 {
					msg := c.receive()
					var a dns.Message
					if err := a.Unpack(msg); err != nil || !a.HasQuestion || a.Question.Name.String() != m.name+"." {
						t.Errorf("client %d: %v in %x", i, err, msg)
						return
					}
				}
			})
		}
		wg.Wait()
	})
}

func TestReplyControl(t *testing.T) {
	packet := func(size int, parts ...[]byte) []byte {
		b := make([]byte, syscall.CmsgSpace(size))
		copy(b[syscall.CmsgLen(0):], bytes.Join(parts, nil))
		return b
	}
	index, none := binary.NativeEndian.AppendUint32(nil, 7), make([]byte, 4)
	local, other := []byte{192, 0, 2, 1}, []byte{192, 0, 2, 255}
	v6 := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	const four, six = syscall.SizeofInet4Pktinfo, syscall.SizeofInet6Pktinfo
	for what, tt := range map[string]struct {
		in, want []byte
		ok       bool
	}{
		"none":            {nil, nil, true},
		"cut":             {make([]byte, 5), nil, true},
		"IPv4":            {packet(four, index, local, local), packet(four, none, local, local), true},
		"IPv4, subnet":    {packet(four, index, local, other), nil, false},
		"IPv4, macOS":     {packet(four, index, none, local), packet(four, none, local, local), true},
		"IPv4, multicast": {packet(four, index, local, []byte{224, 0, 0, 1}), nil, false},
		"IPv4, broadcast": {packet(four, index, local, []byte{255, 255, 255, 255}), nil, false},
		"IPv6":            {packet(six, v6("2001:db8::1"), index), packet(six, v6("2001:db8::1"), none), true},
		"IPv6, link":      {packet(six, v6("fe80::1"), index), packet(six, v6("fe80::1"), index), true},
		"IPv6, multicast": {packet(six, v6("ff02::1"), index), nil, false},
	} {
		if got, ok := replyControl(tt.in); ok != tt.ok || !bytes.Equal(got, tt.want) {
			t.Errorf("%s: %x %v, want %x", what, got, ok, tt.want)
		}
	}
}

func TestNoFamily(t *testing.T) {
	if !isNoFamily(fmt.Errorf("listen: %w", syscall.EAFNOSUPPORT)) || isNoFamily(syscall.EADDRINUSE) {
		t.Error("the errors are mixed up")
	}
}

// stream is a connection that has what a client sent, and then ends.
type stream struct {
	net.Conn
	*bytes.Reader
}

func (s stream) SetReadDeadline(time.Time) error { return nil }

func (s stream) Read(b []byte) (int, error) { return s.Reader.Read(b) }

// FuzzStream reads what a client may send over TCP. A message comes out as it went in, and nothing
// is held at the end.
func FuzzStream(f *testing.F) {
	query := ask("www.example", dns.TypeA).pack(f)
	one := framed(len(query), query)
	f.Add(one)
	f.Add(append(bytes.Repeat(one, 3), 0, 11))
	f.Add(append([]byte{8, 0}, make([]byte, 2048)...))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tun := testTuning()
		l := &Listener{tuning: tun, conns: newConnTable(tun)}
		c := &conn{l: l, stream: stream{Reader: bytes.NewReader(data)}}
		l.conns.add(c)
		rest := data
		for {
			j, ok := c.read()
			if !ok {
				break
			}
			size := int(binary.BigEndian.Uint16(rest))
			_, err := dns.CheckHeader(j.msg)
			want := rest[2 : 2+size]
			if errors.Is(err, dns.ErrFormat) {
				want = want[:headerLen]
			}
			if !bytes.Equal(j.msg, want) {
				t.Fatalf("message %x, want %x", j.msg, want)
			}
			rest = rest[2+size:]
			l.conns.give(c, j.buf)
		}
		if l.conns.held != 0 || c.held != 0 {
			t.Fatalf("%d bytes held", l.conns.held)
		}
	})
}

// FuzzDatagram handles what may come with a UDP message, and cuts any answer.
func FuzzDatagram(f *testing.F) {
	f.Add(make([]byte, syscall.CmsgSpace(syscall.SizeofInet4Pktinfo)), ask("www.example", dns.TypeA).pack(f))
	f.Add(make([]byte, syscall.CmsgSpace(syscall.SizeofInet6Pktinfo)), make([]byte, headerLen))
	f.Fuzz(func(t *testing.T, control, msg []byte) {
		replyControl(control)
		var before, after dns.Message
		out := truncateAnswer(make([]byte, MaxUDPSize), msg)
		if out == nil || before.Unpack(msg) != nil {
			return
		}
		must(t, after.Unpack(out))
		if !after.Header.Truncated || after.Header.ID != before.Header.ID || after.Question != before.Question ||
			after.HasEDNS != before.HasEDNS || after.Len(dns.SectionAnswer)+after.Len(dns.SectionAuthority) > 0 {
			t.Fatalf("%x became %x", msg, out)
		}
	})
}

func TestTuneRuntime(t *testing.T) {
	procs, percent, limit := runtime.GOMAXPROCS(1), debug.SetGCPercent(100), debug.SetMemoryLimit(-1)
	defer func() {
		runtime.GOMAXPROCS(procs)
		debug.SetGCPercent(percent)
		debug.SetMemoryLimit(limit)
	}()
	const some = 1 << 40
	for _, c := range []struct {
		procs       int
		limit       int64
		env         string
		want, wantG int
	}{
		{1, some, "", minProcs, gcPercent},
		{minProcs - 1, some, "", minProcs, gcPercent},
		{1, math.MaxInt64, "", minProcs, 100},
		{1, some, "GOGC", minProcs, 100},
		{1, some, "GOMAXPROCS", 1, 100},
		{minProcs, some, "", minProcs, 100},
		{minProcs + 1, some, "", minProcs + 1, 100},
	} {
		runtime.GOMAXPROCS(c.procs)
		debug.SetMemoryLimit(c.limit)
		debug.SetGCPercent(100)
		tuneRuntime(func(name string) string {
			if name == c.env {
				return "1"
			}
			return ""
		})
		if n, g := runtime.GOMAXPROCS(0), debug.SetGCPercent(100); n != c.want || g != c.wantG {
			t.Errorf("%+v: GOMAXPROCS %d, GOGC %d", c, n, g)
		}
	}
}
