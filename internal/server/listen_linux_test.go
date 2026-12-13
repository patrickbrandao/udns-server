package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// These tests are only for Linux, where the product runs: all of 127.0.0.0/8 is local there, and
// the sockets have options that other systems do not.

// TestEveryAddress listens on every address of the machine, and asks at more than one. The answer
// has to come from the address that was asked: a connected socket receives nothing else.
func TestEveryAddress(t *testing.T) {
	l := startAt(t, Options{Address: ":0"}, testTuning())
	if len(l.Addrs()) != 2 {
		t.Fatalf("addresses %v", l.Addrs())
	}
	port := l.Addrs()[0].Port()
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "127.200.3.4", "::1"} {
		for _, network := range []string{"udp", "tcp"} {
			dialAddr(t, netip.AddrPortFrom(netip.MustParseAddr(ip), port), network).wantOpen(network + " " + ip)
		}
	}
}

// TestSubnetBroadcast asks at the broadcast address of 127.0.0.0/8, where every server of a subnet
// would answer. This one does not.
func TestSubnetBroadcast(t *testing.T) {
	var mu sync.Mutex
	seen := map[uint16]bool{}
	r, _ := newResponder(testZones(t))
	l := startAt(t, Options{Address: "0.0.0.0:0", Handler: func(buf []byte, q Query) Reply {
		mu.Lock()
		defer mu.Unlock()
		seen[binary.BigEndian.Uint16(q.Message)] = true
		return r.Respond(buf, q)
	}}, testTuning())
	query := ask("www.example", dns.TypeA).pack(t)
	broadcast := netip.MustParseAddr("127.255.255.255")

	// Another socket shows that such messages do arrive.
	other, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "0.0.0.0:0")
	must(t, err)
	defer func() { _ = other.Close() }()
	a, ok := other.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("not UDP")
	}
	dialAddr(t, netip.AddrPortFrom(broadcast, a.AddrPort().Port()), "udp").send(query)
	must(t, other.SetDeadline(time.Now().Add(patience)))
	_, _, err = other.ReadFrom(make([]byte, 100))
	must(t, err)

	port := l.Addrs()[0].Port()
	dialAddr(t, netip.AddrPortFrom(broadcast, port), "udp").send(withID(query, 1))
	dialAddr(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), "udp").ask(withID(query, 2))
	must(t, l.Shutdown(t.Context())) // the first message was read before the second one, and now it is done
	mu.Lock()
	defer mu.Unlock()
	if seen[1] || !seen[2] {
		t.Errorf("messages answered: %v", seen)
	}
}

// TestSocketOptions asks the system for what protects it. The numbers of the options, and the
// values, are written again here: with the constants of the code, a wrong one would be set and read
// without a word.
func TestSocketOptions(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address}, testTuning())
		dial(t, l, "tcp").wantOpen("TCP")
		var tcp *net.TCPConn
		l.conns.mu.Lock()
		l.conns.each(func(c *conn) { tcp = c.tcp })
		l.conns.mu.Unlock()

		level, discover := syscall.IPPROTO_IP, 10
		if l.Addrs()[0].Addr().Is6() {
			level, discover = syscall.IPPROTO_IPV6, 23
		}
		for what, tt := range map[string]struct {
			c                   syscall.Conn
			level, option, want int
		}{
			"TCP_USER_TIMEOUT": {tcp, syscall.IPPROTO_TCP, 18, int(l.tuning.idle.Milliseconds())},
			"TCP_LINGER2":      {tcp, syscall.IPPROTO_TCP, 8, 10},
			"TCP SO_RCVBUF":    {tcp, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32 << 10},
			"TCP SO_SNDBUF":    {tcp, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 32 << 10},
			"MTU_DISCOVER":     {l.udp[0], level, discover, 5},
		} {
			raw, err := tt.c.SyscallConn()
			must(t, err)
			must(t, control(raw, func(fd int) error {
				got, err := syscall.GetsockoptInt(fd, tt.level, tt.option)
				if got != tt.want {
					t.Errorf("%s: %d, want %d", what, got, tt.want)
				}
				return err
			}))
		}
	})
}

// TestFinWait sees what TCP_LINGER2 is for: how long the system keeps a connection that the server
// closed and whose client, which has everything, does not close its side. It is the timer of the
// connection, at most 10 seconds from when the server closed it, and not the 60 of the system.
func TestFinWait(t *testing.T) {
	const want = 10 * time.Second
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address}, testTuning())
		server := l.Addrs()[0].Port()
		// A test that stops for longer than the timer finds nothing. Then there is another connection.
		eventually(t, "a connection in FIN-WAIT-2", func() bool {
			start := time.Now()
			c := dial(t, l, "tcp")
			defer func() { _ = c.Close() }()
			_, err := c.Write(make([]byte, lengthLen+headerLen)) // a message of no bytes, which is not one
			must(t, err)
			c.wantClosed("not a message")
			local, ok := c.LocalAddr().(*net.TCPAddr)
			if !ok {
				t.Fatal("not TCP")
			}
			for time.Since(start) < want {
				left, ok := finWait(t, server, local.AddrPort().Port())
				if !ok { // the server did not close it yet
					time.Sleep(time.Millisecond)
					continue
				}
				const tick = 100 * time.Millisecond // more than the clock of the system may leave out
				if elapsed := time.Since(start); left > want || left < want-elapsed-tick {
					t.Errorf("%v left, %v after the start of the connection, want %v in all", left, elapsed, want)
				}
				return true
			}
			return false
		})
	})
}

// finWait returns how long the system will still keep the connection between two ports of this
// machine, if the first side has closed it and waits for the other one to do the same.
func finWait(t *testing.T, local, remote uint16) (left time.Duration, ok bool) {
	t.Helper()
	const finWait2, closedTimer = "05", "03:"
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := os.ReadFile(file)
		must(t, err)
		for line := range strings.Lines(string(table)) { // number, local address, remote address, state, queues, timer
			f := strings.Fields(line)
			if !strings.HasSuffix(f[1], fmt.Sprintf(":%04X", local)) || !strings.HasSuffix(f[2], fmt.Sprintf(":%04X", remote)) ||
				f[3] != finWait2 || !strings.HasPrefix(f[5], closedTimer) {
				continue
			}
			ticks, err := strconv.ParseInt(strings.TrimPrefix(f[5], closedTimer), 16, 64) // 100 in a second
			must(t, err)
			return time.Duration(ticks) * 10 * time.Millisecond, true
		}
	}
	return 0, false
}

// unreadSize is of the answers to unread: more than the system of the client takes, and less than
// the one of the server. So all are written, and none is delivered whole.
const unreadSize = 12 * (lengthLen + 1100)

// unreadHandler has answers of 1100 bytes, each with its own. The one with the identifier 99 ends
// the connection.
func unreadHandler(buf []byte, q Query) Reply {
	reply := Reply{Message: buf[:1100]}
	for i := range reply.Message {
		reply.Message[i] = q.Message[1]
	}
	if q.Message[1] == 99 {
		reply.RCode = dns.RCodeFormErr
	}
	return reply
}

// unread returns a client that asks for what it does not read, and waits for the server to have
// written it. With half, the client closes its side; without, it is the server that ends.
func unread(t *testing.T, l *Listener, half bool) client {
	t.Helper()
	d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		return control(raw, func(fd int) error { return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024) })
	}}
	nc, err := d.DialContext(t.Context(), "tcp", l.Addrs()[0].String())
	must(t, err)
	t.Cleanup(func() { _ = nc.Close() })
	must(t, nc.SetDeadline(time.Now().Add(patience)))
	c := client{t, nc}
	query := ask("www.example", dns.TypeA).pack(t)
	for id := range 11 {
		c.send(withID(query, id))
	}
	c.send(withID(query, 99))
	if tcp, ok := nc.(*net.TCPConn); half && ok {
		must(t, tcp.CloseWrite())
	}
	var server *conn
	eventually(t, "the connection", func() bool {
		l.conns.mu.Lock()
		defer l.conns.mu.Unlock()
		l.conns.each(func(s *conn) {
			if s.tcp.RemoteAddr().String() == nc.LocalAddr().String() {
				server = s
			}
		})
		return server != nil
	})
	// There are fewer queries than slots: they are only all taken by serve, once every answer is sent.
	eventually(t, "answers written", func() bool { return len(server.slots) == cap(server.slots) })
	return c
}

// readSlowly reads the answers to unread, and the end.
func (c client) readSlowly() {
	c.t.Helper()
	var all []byte
	for buf := make([]byte, 500); ; time.Sleep(time.Millisecond) {
		n, err := c.Read(buf)
		all = append(all, buf[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		must(c.t, err)
	}
	if len(all) != unreadSize {
		c.t.Fatalf("%d bytes, want %d", len(all), unreadSize)
	}
	seen := map[byte]bool{}
	for ; len(all) > 0; all = all[lengthLen+1100:] {
		if !bytes.Equal(all[:lengthLen+1100], framed(1100, bytes.Repeat(all[lengthLen:lengthLen+1], 1100))) {
			c.t.Fatal("the answers are mixed up")
		}
		seen[all[lengthLen]] = true
	}
	if len(seen) != 12 {
		c.t.Errorf("%d answers, want 12", len(seen))
	}
}

// TestUnread has clients that do not read their answers, which then are in the system of the
// server. They count as connections until they read everything, however late.
func TestUnread(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		tun.perSource = 2
		l := startAt(t, Options{Address: address, Handler: unreadHandler}, tun)
		all := []client{unread(t, l, true), unread(t, l, false)}
		time.Sleep(50 * time.Millisecond) // for a server that would forget them: this one never does
		if s := l.Stats(); s.Connections != 2 {
			t.Errorf("%+v", s)
		}
		var d net.Dialer
		if c, err := d.DialContext(t.Context(), "tcp", l.Addrs()[0].String()); err == nil {
			must(t, c.SetDeadline(time.Now().Add(patience)))
			client{t, c}.wantReset("over the limit of the source")
			_ = c.Close()
		}
		for i, c := range all {
			c.readSlowly()
			eventually(t, "room", func() bool { return l.Stats().Connections == 1-i })
		}
	})
}

// TestUnreadEvicted needs the place of a client that does not read.
func TestUnreadEvicted(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		tun := testTuning()
		tun.conns = 1
		l := startAt(t, Options{Address: address, Handler: unreadHandler}, tun)
		for _, half := range []bool{true, false} {
			c := unread(t, l, half)
			other := dial(t, l, "tcp")
			other.ask(ask("www.example", dns.TypeA).pack(t))
			c.wantReset("evicted")
			_ = other.Close()
			eventually(t, "no connections", func() bool { return l.Stats().Connections == 0 })
		}
		if s := l.Stats(); s.ConnectionsEvicted != 2 {
			t.Errorf("%+v", s)
		}
	})
}

// TestUnreadShutdown stops with a client that does not read: it waits for the client, or for the
// time that it was given.
func TestUnreadShutdown(t *testing.T) {
	eachFamily(t, func(t *testing.T, address string) {
		l := startAt(t, Options{Address: address, Handler: unreadHandler}, testTuning())
		c := unread(t, l, true)
		stopped := make(chan error, 1)
		go func() { stopped <- l.Shutdown(context.Background()) }()
		select {
		case err := <-stopped:
			t.Errorf("it stopped before the client had its answers: %v", err)
			stopped <- err
		case <-time.After(50 * time.Millisecond):
		}
		c.readSlowly()
		must(t, <-stopped)

		l = startAt(t, Options{Address: address, Handler: unreadHandler}, testTuning())
		c = unread(t, l, false)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := l.Shutdown(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("Shutdown: %v", err)
		}
		c.wantReset("at the limit")
		must(t, l.Shutdown(context.Background()))
	})
}

// TestUnreadFlood has many clients that do not read their answers, from several addresses. What the
// system has of them, whatever the server thinks, is within the limits.
func TestUnreadFlood(t *testing.T) {
	tun := testTuning()
	tun.conns, tun.perSource = 12, 5
	l := startAt(t, Options{Address: "127.0.0.1:0", Handler: unreadHandler}, tun)
	const each = 20
	flood := func(source byte) {
		for range each {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, source)}, Control: func(_, _ string, raw syscall.RawConn) error {
				return control(raw, func(fd int) error { return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024) })
			}}
			c, err := d.DialContext(t.Context(), "tcp", l.Addrs()[0].String())
			if err != nil {
				continue // closed already
			}
			t.Cleanup(func() { _ = c.Close() })
			query := ask("www.example", dns.TypeA).pack(t)
			for id := range 12 {
				_, _ = c.Write(framed(len(query), withID(query, id))) // it may be closed too
			}
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		}
	}
	for i, sources := range [][]byte{{1}, {2, 3, 4}} {
		for _, source := range sources {
			flood(source)
		}
		want := []int{tun.perSource, tun.conns}[i]
		eventually(t, "all the connections", func() bool {
			s := l.Stats()
			return s.Connections == want && s.ConnectionsRefused+s.ConnectionsEvicted+uint64(want) == uint64((1+3*i)*each) //nolint:gosec // numbers of the test
		})
		// One that is refused may take a moment to leave, after it is counted.
		eventually(t, "the limits in the system", func() bool { return serverSockets(t, l.Addrs()[0].Port()) == want })
	}
}

// serverSockets returns how many connections at a port of 127.0.0.1 the system has, also without a
// process. The ones in TIME-WAIT have no data.
func serverSockets(t *testing.T, port uint16) (n int) {
	t.Helper()
	table, err := os.ReadFile("/proc/net/tcp")
	must(t, err)
	const timeWait, listen = "06", "0A"
	for line := range strings.Lines(string(table)) { // number, local address, remote address, state
		f := strings.Fields(line)
		if f[1] == fmt.Sprintf("0100007F:%04X", port) && f[3] != timeWait && f[3] != listen {
			n++
		}
	}
	return n
}
