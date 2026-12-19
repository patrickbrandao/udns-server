package log

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// listenConfig opens the test servers.
var listenConfig net.ListenConfig

// rfc5424 matches the messages of the remote destination.
var rfc5424 = regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) udns-server (\d+) (\S+) - ` + bom + `(\{.*\})$`)

// rfc3164 matches the messages of the local destination.
var rfc3164 = regexp.MustCompile(`^<(\d+)>[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d udns-server\[(\d+)\]: (\{.*\})(\n?)$`)

type syslogMsg struct {
	pri    int
	host   string
	msgid  string
	record map[string]any
}

func parse5424(t *testing.T, msg string) syslogMsg {
	t.Helper()
	m := rfc5424.FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("not an RFC 5424 message: %q", msg)
	}
	pri, _ := strconv.Atoi(m[1])
	if _, err := time.Parse(time.RFC3339Nano, m[2]); err != nil {
		t.Errorf("timestamp %q: %v", m[2], err)
	}
	if m[4] != strconv.Itoa(os.Getpid()) {
		t.Errorf("procid %q", m[4])
	}
	return syslogMsg{pri: pri, host: m[3], msgid: m[5], record: decode(t, m[6])}
}

// sortByPri orders messages by priority: records of the two queues arrive in any order.
func sortByPri(msgs []syslogMsg) {
	sort.Slice(msgs, func(i, j int) bool { return msgs[i].pri < msgs[j].pri })
}

func checkTwoMessages(t *testing.T, msgs []syslogMsg) {
	t.Helper()
	sortByPri(msgs)
	// info service record: daemon (3) * 8 + 6; warn security record: authpriv (10) * 8 + 4.
	if msgs[0].pri != 30 || msgs[0].msgid != "service" || msgs[0].record["msg"] != "hello" {
		t.Errorf("first message = %+v", msgs[0])
	}
	if msgs[1].pri != 84 || msgs[1].msgid != "security" || msgs[1].record["msg"] != "denied" {
		t.Errorf("second message = %+v", msgs[1])
	}
	for _, m := range msgs {
		if m.host != "ns_1" {
			t.Errorf("hostname %q", m.host)
		}
	}
}

func logTwo(l *Logger) {
	l.Info("hello")
	l.Security(LevelWarn, "denied", String("user", "bob"))
}

func TestRemoteSyslogUDP(t *testing.T) {
	pc, err := listenConfig.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	l := mustNew(t, Options{
		Server:  "ns 1",
		Service: []Destination{DestSyslogRemote},
		Remote:  RemoteOptions{Address: "udp://" + pc.LocalAddr().String()},

		syslogTimeout: waitTimeout,
	})
	logTwo(l)
	_ = pc.SetReadDeadline(time.Now().Add(waitTimeout))
	var msgs []syslogMsg
	buf := make([]byte, 65536)
	for range 2 {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, parse5424(t, string(buf[:n])))
	}
	checkTwoMessages(t, msgs)
}

// readOctetCounted reads n frames of RFC 6587 octet counting.
func readOctetCounted(t *testing.T, c net.Conn, n int) []syslogMsg {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(waitTimeout))
	r := bufio.NewReader(c)
	var msgs []syslogMsg
	for range n {
		size, err := r.ReadString(' ')
		if err != nil {
			t.Fatal(err)
		}
		length, err := strconv.Atoi(strings.TrimSuffix(size, " "))
		if err != nil {
			t.Fatalf("bad frame length %q", size)
		}
		msg := make([]byte, length)
		if _, err := io.ReadFull(r, msg); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, parse5424(t, string(msg)))
	}
	return msgs
}

func acceptOne(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- c
	}()
	return ch
}

func waitConn(t *testing.T, ch <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c, ok := <-ch:
		if !ok {
			t.Fatal("accept failed")
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(waitTimeout):
		t.Fatal("no connection")
	}
	return nil
}

func TestRemoteSyslogTCP(t *testing.T) {
	ln, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := acceptOne(t, ln)
	l := mustNew(t, Options{
		Server:  "ns 1",
		Service: []Destination{DestSyslogRemote},
		Remote:  RemoteOptions{Address: "tcp://" + ln.Addr().String()},

		syslogTimeout: waitTimeout,
	})
	logTwo(l)
	checkTwoMessages(t, readOctetCounted(t, waitConn(t, accepted), 2))
}

// testCertificate returns a self-signed certificate for 127.0.0.1 and a pool that
// trusts it.
func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "syslog test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

func TestRemoteSyslogTLS(t *testing.T) {
	cert, pool := testCertificate(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := acceptOne(t, ln)
	l := mustNew(t, Options{
		Server:  "ns 1",
		Service: []Destination{DestSyslogRemote},
		Remote:  RemoteOptions{Address: "tls://" + ln.Addr().String(), TLSConfig: &tls.Config{RootCAs: pool}},

		syslogTimeout: waitTimeout,
	})
	logTwo(l)
	c := waitConn(t, accepted)
	checkTwoMessages(t, readOctetCounted(t, c, 2))
	tc, ok := c.(*tls.Conn)
	if !ok {
		t.Fatalf("connection is %T", c)
	}
	// The destination raises a lower MinVersion to TLS 1.2.
	if v := tc.ConnectionState().Version; v < tls.VersionTLS12 {
		t.Errorf("TLS version %x", v)
	}
}

func TestRemoteSyslogTLSUntrusted(t *testing.T) {
	cert, _ := testCertificate(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.HandshakeContext(context.Background())
				}
				_ = c.Close()
			}()
		}
	}()
	l, err := New(Options{
		Service: []Destination{DestSyslogRemote},
		Remote:  RemoteOptions{Address: "tls://" + ln.Addr().String()},

		syslogTimeout: waitTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("never sent")
	shutdown(t, l, waitTimeout)
	s := l.Stats().Destinations[0]
	if s.Failed != 1 || s.Written != 0 || !strings.Contains(s.LastError, "certificate") {
		t.Errorf("stats = %+v", s)
	}
}

func TestLocalSyslogDatagram(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "log.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	l := mustNew(t, Options{Service: []Destination{DestSyslog}, Syslog: SyslogOptions{Path: path}, syslogTimeout: waitTimeout})
	logTwo(l)
	_ = conn.SetReadDeadline(time.Now().Add(waitTimeout))
	var got []string
	buf := make([]byte, 65536)
	for range 2 {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(buf[:n]))
	}
	checkLocal(t, got, "")
}

func TestLocalSyslogStream(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "log.sock")
	ln, err := listenConfig.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := acceptOne(t, ln)
	l := mustNew(t, Options{Service: []Destination{DestSyslog}, Syslog: SyslogOptions{Path: path}, syslogTimeout: waitTimeout})
	logTwo(l)
	c := waitConn(t, accepted)
	_ = c.SetReadDeadline(time.Now().Add(waitTimeout))
	r := bufio.NewReader(c)
	var got []string
	for range 2 {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, line)
	}
	checkLocal(t, got, "\n")
}

func checkLocal(t *testing.T, got []string, end string) {
	t.Helper()
	sort.Strings(got) // "<30>" sorts before "<84>"
	for i, want := range []struct{ pri, msg string }{{"30", "hello"}, {"84", "denied"}} {
		m := rfc3164.FindStringSubmatch(got[i])
		if m == nil {
			t.Fatalf("not a local syslog message: %q", got[i])
		}
		if m[1] != want.pri || m[2] != strconv.Itoa(os.Getpid()) || decode(t, m[3])["msg"] != want.msg || m[4] != end {
			t.Errorf("message %q", got[i])
		}
	}
}

func TestParseRemoteAddress(t *testing.T) {
	good := map[string]remoteAddress{
		"udp://logs.example.net":      {scheme: "udp", host: "logs.example.net", addr: "logs.example.net:514"},
		"tcp://192.0.2.1:1514":        {scheme: "tcp", host: "192.0.2.1", addr: "192.0.2.1:1514"},
		"tls://logs.example.net:6514": {scheme: "tls", host: "logs.example.net", addr: "logs.example.net:6514"},
		"tls://[2001:db8::1]":         {scheme: "tls", host: "2001:db8::1", addr: "[2001:db8::1]:6514"},
		"udp://h/":                    {scheme: "udp", host: "h", addr: "h:514"},
	}
	for in, want := range good {
		got, err := parseRemoteAddress(in)
		if err != nil || got != want {
			t.Errorf("parseRemoteAddress(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "logs.example.net:514", "http://h", "udp://", "udp://:514", "udp://h:0", "udp://h:70000",
		"udp://h:x", "tcp://u@h", "tcp://h/path", "tcp://h?q=1", "tcp://h#f", "udp:h", "%zz",
	} {
		if _, err := parseRemoteAddress(in); err == nil {
			t.Errorf("parseRemoteAddress(%q) succeeded", in)
		}
	}
	for _, in := range []string{
		"tcp://secret-token@logs.example.net:514",
		"http://secret-host.example.net:514",
		"udp://secret-host.example.net:70000",
		"udp://secret-host.example.net/secret-path",
	} {
		_, err := parseRemoteAddress(in)
		if err == nil {
			t.Fatalf("parseRemoteAddress(%q) succeeded, want error", in)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("parseRemoteAddress error echoed raw address: %v", err)
		}
	}
}

func TestHeaderField(t *testing.T) {
	for in, want := range map[string]string{
		"": "-", "ns1": "ns1", "ns 1\x00é": "ns_1___", strings.Repeat("a", 300): strings.Repeat("a", 255),
	} {
		if got := headerField(in, 255); got != want {
			t.Errorf("headerField(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPriority(t *testing.T) {
	for _, tt := range []struct {
		typ   Type
		level Level
		want  int
	}{
		{TypeService, LevelDebug, 31}, {TypeQuery, LevelInfo, 30}, {TypeDebug, LevelWarn, 28},
		{TypeService, LevelError, 27}, {TypeSecurity, LevelInfo, 86}, {TypeSecurity, LevelError, 83},
	} {
		if got := priority(&record{typ: tt.typ, level: tt.level}); got != tt.want {
			t.Errorf("priority(%v, %v) = %d, want %d", tt.typ, tt.level, got, tt.want)
		}
	}
}

// pipeDialer hands out one side of net.Pipe connections, or errors, on demand.
type pipeDialer struct {
	errs  []error
	peers chan net.Conn
}

func (d *pipeDialer) dial(context.Context) (net.Conn, string, error) {
	if len(d.errs) > 0 {
		err := d.errs[0]
		d.errs = d.errs[1:]
		return nil, "", err
	}
	a, b := net.Pipe()
	d.peers <- b
	return a, "tcp", nil
}

func TestConnSinkReconnects(t *testing.T) {
	clock := newFakeClock()
	d := &pipeDialer{errs: []error{errors.New("refused")}, peers: make(chan net.Conn, 4)}
	s := &connSink{
		dial:    d.dial,
		format:  func(dst []byte, r *record, _ string) []byte { return append(append(dst, r.buf...), '\n') },
		now:     clock.Now,
		timeout: waitTimeout,
		c:       &counter{},
	}
	r := newRecord(TypeService, LevelInfo, clock.Now(), "m")

	// The first dial fails; until the backoff ends, writes fail without dialing.
	if err := s.write(r); err == nil || err.Error() != "refused" {
		t.Fatalf("write = %v", err)
	}
	if err := s.write(r); !errors.Is(err, errUnavailable) {
		t.Fatalf("write during backoff = %v", err)
	}
	clock.Advance(syslogMinBackoff)

	// The dial succeeds and the record arrives.
	done := make(chan error, 1)
	go func() { done <- s.write(r) }()
	peer := <-d.peers
	line, err := bufio.NewReader(peer).ReadString('\n')
	if err != nil || !strings.Contains(line, `"msg":"m"`) {
		t.Fatalf("read %q, %v", line, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// The peer goes away: the write fails and the backoff starts again.
	_ = peer.Close()
	if err := s.write(r); err == nil {
		t.Fatal("write to a closed peer succeeded")
	}
	if s.backoff != syslogMinBackoff {
		t.Errorf("backoff = %v", s.backoff)
	}
	if err := s.write(r); !errors.Is(err, errUnavailable) {
		t.Fatalf("write during backoff = %v", err)
	}

	// Backoff grows up to the maximum.
	for range 10 {
		s.fail(errors.New("x"))
	}
	if s.backoff != syslogMaxBackoff {
		t.Errorf("backoff = %v, want %v", s.backoff, syslogMaxBackoff)
	}
}

func TestConnSinkAbort(t *testing.T) {
	clock := newFakeClock()
	d := &pipeDialer{peers: make(chan net.Conn, 1)}
	s := &connSink{
		dial:    d.dial,
		format:  func(dst []byte, r *record, _ string) []byte { return append(dst, r.buf...) },
		now:     clock.Now,
		timeout: waitTimeout,
		c:       &counter{},
	}
	r := newRecord(TypeService, LevelInfo, clock.Now(), "m")
	done := make(chan error, 1)
	go func() { done <- s.write(r) }() // blocks: nobody reads the pipe
	peer := <-d.peers
	defer func() { _ = peer.Close() }()
	waitFor(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.conn != nil })
	s.abort()
	select {
	case err := <-done:
		if err == nil {
			t.Error("blocked write succeeded after abort")
		}
	case <-time.After(waitTimeout):
		t.Fatal("abort did not interrupt the write")
	}
	if _, err := s.connect(); !errors.Is(err, errAborted) {
		t.Errorf("connect after abort = %v", err)
	}
	if err := s.close(); err != nil {
		t.Errorf("close = %v", err)
	}
}

// TestSyslogTimeoutOption checks that the syslog destinations use the production
// deadline, and the one of the options only when a test sets it.
func TestSyslogTimeoutOption(t *testing.T) {
	for _, d := range []Destination{DestSyslog, DestSyslogRemote} {
		for _, timeout := range []time.Duration{0, waitTimeout} {
			opts := Options{Remote: RemoteOptions{Address: "udp://127.0.0.1:9"}, Now: time.Now, syslogTimeout: timeout}
			s, _, err := newSink(d, &opts)
			if err != nil {
				t.Fatal(err)
			}
			want := timeout
			if want == 0 {
				want = syslogTimeout
			}
			if cs, _ := s.(*connSink); cs == nil || cs.timeout != want {
				t.Errorf("%s with %v: %+v, want the deadline %v", d, timeout, s, want)
			}
			_ = s.close()
		}
	}
	if syslogTimeout != 5*time.Second {
		t.Errorf("production deadline %v", syslogTimeout)
	}
}

// TestConnSinkWriteDeadline checks that a write that the receiver does not take fails
// once the deadline passes, and counts as failed.
func TestConnSinkWriteDeadline(t *testing.T) {
	clock := newFakeClock()
	d := &pipeDialer{peers: make(chan net.Conn, 1)}
	c := &counter{}
	s := &connSink{
		dial:    d.dial,
		format:  func(dst []byte, r *record, _ string) []byte { return append(dst, r.buf...) },
		now:     clock.Now,
		timeout: 10 * time.Millisecond,
		c:       c,
	}
	defer func() { _ = s.close() }()
	err := s.write(newRecord(TypeService, LevelInfo, clock.Now(), "m")) // nobody reads the pipe
	peer := <-d.peers
	defer func() { _ = peer.Close() }()
	if !errors.Is(err, os.ErrDeadlineExceeded) || c.failed.Load() != 1 {
		t.Errorf("write = %v, failed %d", err, c.failed.Load())
	}
}
