package log

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// appName is the syslog APP-NAME and tag.
const appName = "udns-server"

// Syslog facilities (RFC 5424, section 6.2.1): daemon for most records, and
// security/authorization for security records.
const (
	facilityDaemon   = 3
	facilityAuthPriv = 10
)

// Network limits of the syslog destinations.
const (
	syslogTimeout    = 5 * time.Second
	syslogMinBackoff = time.Second
	syslogMaxBackoff = 30 * time.Second
)

// Datagram limits. A message longer than the limit of its datagram socket is cut, with
// the mark of MaxRecordSize, instead of being lost.
const (
	// syslogUDPMaxSize is the largest UDP message: all syslog receivers should accept
	// 2048 octets (RFC 5426, section 3.2).
	syslogUDPMaxSize = 2048
	// syslogMinDatagram is the smallest limit: every IPv4 receiver must accept 480
	// octets (RFC 5426, section 3.2).
	syslogMinDatagram = 480
	// syslogLocalMaxSize is the first limit of the local datagram socket, which has no
	// standard size. When the system refuses a message as too long (EMSGSIZE), the
	// limit is halved, down to syslogMinDatagram, and the message is sent again.
	syslogLocalMaxSize = MaxRecordSize + 1024
)

// localSyslogPaths are the usual syslog sockets on Linux and BSD systems.
var localSyslogPaths = []string{"/dev/log", "/var/run/syslog", "/var/run/log"}

// errUnavailable is returned while a syslog destination waits to reconnect.
var errUnavailable = errors.New("log: syslog destination unavailable, waiting to reconnect")

// errAborted is returned after Shutdown interrupted the destination.
var errAborted = errors.New("log: syslog destination closed")

// priority returns the PRI value of a record.
func priority(r *record) int {
	facility := facilityDaemon
	if r.typ == TypeSecurity {
		facility = facilityAuthPriv
	}
	sev := 6 // informational
	switch r.level {
	case LevelDebug:
		sev = 7
	case LevelWarn:
		sev = 4
	case LevelError:
		sev = 3
	}
	return facility*8 + sev
}

// connSink writes records to a syslog socket. It connects on the first record and,
// after an error, waits a growing interval before connecting again; records arriving
// meanwhile fail and are counted.
type connSink struct {
	network string // as given to dial: "unixgram", "unix", "udp", "tcp" or "tls"
	dial    func(ctx context.Context) (net.Conn, string, error)
	format  func(dst []byte, r *record, network string) []byte
	now     func() time.Time
	timeout time.Duration
	c       *counter

	mu      sync.Mutex
	conn    net.Conn
	aborted bool

	retryAt     time.Time
	backoff     time.Duration
	lastErr     error
	maxDatagram int // limit of a datagram socket, set on the first connection
	buf         []byte
}

func (s *connSink) setCounter(c *counter) { s.c = c }

func (s *connSink) write(r *record) error {
	err := s.send(r)
	if err != nil {
		s.c.fail(1, err)
	} else {
		s.c.ok(1)
	}
	if cap(s.buf) > maxPooledBuffer {
		s.buf = nil
	}
	return err
}

func (s *connSink) send(r *record) error {
	c, err := s.connect()
	if err != nil {
		return err
	}
	for {
		s.buf = s.format(s.buf[:0], r, s.network)
		datagram := isDatagram(s.network)
		if datagram && len(s.buf) > s.maxDatagram {
			// Datagram formats end with the record: cut it to the room left by the
			// header.
			header := len(s.buf) - len(r.buf)
			s.buf = cutJSON(s.buf, header, max(s.maxDatagram-header, len(`{"truncated":true}`)))
		}
		_ = c.SetWriteDeadline(time.Now().Add(s.timeout))
		_, err := c.Write(s.buf)
		switch {
		case err == nil:
			s.backoff = 0
			return nil
		case datagram && errors.Is(err, syscall.ENOBUFS):
			// The receiver or the network is busy: this record is lost, but the
			// destination is not down.
			return err
		case datagram && errors.Is(err, syscall.EMSGSIZE):
			// Too long for this socket: not a connection failure.
			if len(s.buf) <= syslogMinDatagram {
				return err
			}
			s.maxDatagram = max(min(s.maxDatagram, len(s.buf))/2, syslogMinDatagram)
			continue
		}
		s.disconnect(c, err)
		return err
	}
}

func isDatagram(network string) bool { return network == "udp" || network == "unixgram" }

func (s *connSink) connect() (net.Conn, error) {
	s.mu.Lock()
	c, aborted := s.conn, s.aborted
	s.mu.Unlock()
	switch {
	case aborted:
		return nil, errAborted
	case c != nil:
		return c, nil
	case s.now().Before(s.retryAt):
		return nil, fmt.Errorf("%w: %w", errUnavailable, s.lastErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	c, network, err := s.dial(ctx)
	if err != nil {
		s.fail(err)
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aborted {
		_ = c.Close()
		return nil, errAborted
	}
	s.conn, s.network = c, network
	if s.maxDatagram == 0 {
		s.maxDatagram = syslogLocalMaxSize
		if network == "udp" {
			s.maxDatagram = syslogUDPMaxSize
		}
	}
	return c, nil
}

// disconnect drops a connection after a write error.
func (s *connSink) disconnect(c net.Conn, err error) {
	s.mu.Lock()
	if s.conn == c {
		s.conn = nil
	}
	s.mu.Unlock()
	_ = c.Close()
	s.fail(err)
}

func (s *connSink) fail(err error) {
	s.lastErr = err
	s.backoff = min(max(s.backoff*2, syslogMinBackoff), syslogMaxBackoff)
	s.retryAt = s.now().Add(s.backoff)
}

func (s *connSink) flush() error { return nil }
func (s *connSink) maintain()    {}

func (s *connSink) close() error {
	s.mu.Lock()
	c := s.conn
	s.conn = nil
	s.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

// discard closes the connection; the sink buffers nothing.
func (s *connSink) discard() { _ = s.close() }

func (s *connSink) abort() {
	s.mu.Lock()
	s.aborted = true
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// newLocalSyslogSink writes to the local syslog socket, in the format of RFC 3164
// accepted by syslog daemons and journald: <PRI>Mmm dd hh:mm:ss tag[pid]: message.
func newLocalSyslogSink(opts SyslogOptions, now func() time.Time) *connSink {
	paths := localSyslogPaths
	if opts.Path != "" {
		paths = []string{opts.Path}
	}
	pid := strconv.Itoa(os.Getpid())
	return &connSink{
		now:     now,
		timeout: syslogTimeout,
		c:       &counter{},
		dial: func(ctx context.Context) (net.Conn, string, error) {
			var d net.Dialer
			var errs []error
			for _, p := range paths {
				for _, network := range []string{"unixgram", "unix"} {
					c, err := d.DialContext(ctx, network, p)
					if err == nil {
						return c, network, nil
					}
					errs = append(errs, err)
				}
			}
			return nil, "", fmt.Errorf("log: no local syslog socket: %w", errors.Join(errs...))
		},
		format: func(dst []byte, r *record, network string) []byte {
			dst = append(dst, '<')
			dst = strconv.AppendInt(dst, int64(priority(r)), 10)
			dst = append(dst, '>')
			dst = r.time.AppendFormat(dst, time.Stamp)
			dst = append(dst, " "+appName+"["...)
			dst = append(dst, pid...)
			dst = append(dst, "]: "...)
			dst = append(dst, r.buf...)
			if network == "unix" {
				dst = append(dst, '\n')
			}
			return dst
		},
	}
}

// remoteAddress is a parsed RemoteOptions.Address.
type remoteAddress struct {
	scheme string // udp, tcp or tls
	host   string
	addr   string // host:port
}

// parseRemoteAddress parses udp://host[:port], tcp://host[:port] or tls://host[:port].
func parseRemoteAddress(s string) (remoteAddress, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return remoteAddress{}, fmt.Errorf("log: invalid syslog address %q: use udp://, tcp:// or tls:// followed by host[:port]", s)
	}
	port := "514"
	switch u.Scheme {
	case "udp", "tcp":
	case "tls":
		port = "6514"
	default:
		return remoteAddress{}, fmt.Errorf("log: invalid syslog address %q: the scheme must be udp, tcp or tls", s)
	}
	host := u.Hostname()
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return remoteAddress{}, fmt.Errorf("log: invalid port in syslog address %q", s)
		}
		port = p
	}
	if host == "" {
		return remoteAddress{}, fmt.Errorf("log: missing host in syslog address %q", s)
	}
	return remoteAddress{scheme: u.Scheme, host: host, addr: net.JoinHostPort(host, port)}, nil
}

// newRemoteSyslogSink writes RFC 5424 messages, one per datagram over UDP (RFC 5426),
// or framed by octet counting over TCP (RFC 6587) and TLS (RFC 5425).
func newRemoteSyslogSink(opts RemoteOptions, server string, now func() time.Time) (*connSink, error) {
	if opts.Address == "" {
		return nil, errors.New("log: the syslog-remote destination needs an address")
	}
	ra, err := parseRemoteAddress(opts.Address)
	if err != nil {
		return nil, err
	}
	header := rfc5424Header(server)
	var tlsConf *tls.Config
	if ra.scheme == "tls" {
		if opts.TLSConfig != nil {
			tlsConf = opts.TLSConfig.Clone()
		} else {
			tlsConf = &tls.Config{}
		}
		if tlsConf.ServerName == "" {
			tlsConf.ServerName = ra.host
		}
		if tlsConf.MinVersion < tls.VersionTLS12 {
			tlsConf.MinVersion = tls.VersionTLS12
		}
	}
	var msg []byte // scratch for octet counting; used only by the output goroutine
	return &connSink{
		network: ra.scheme,
		now:     now,
		timeout: syslogTimeout,
		c:       &counter{},
		dial: func(ctx context.Context) (net.Conn, string, error) {
			if ra.scheme == "tls" {
				d := tls.Dialer{Config: tlsConf}
				c, err := d.DialContext(ctx, "tcp", ra.addr)
				return c, ra.scheme, err
			}
			var d net.Dialer
			c, err := d.DialContext(ctx, ra.scheme, ra.addr)
			return c, ra.scheme, err
		},
		format: func(dst []byte, r *record, network string) []byte {
			if network == "udp" {
				return appendRFC5424(dst, r, header)
			}
			// Octet counting: the length of the message, a space and the message.
			msg = appendRFC5424(msg[:0], r, header)
			dst = strconv.AppendInt(dst, int64(len(msg)), 10)
			dst = append(dst, ' ')
			dst = append(dst, msg...)
			if cap(msg) > maxPooledBuffer {
				msg = nil
			}
			return dst
		},
	}, nil
}

// rfc5424Header returns " HOSTNAME APP-NAME PROCID ", the fixed part of the header.
func rfc5424Header(server string) string {
	return " " + headerField(server, 255) + " " + appName + " " + strconv.Itoa(os.Getpid()) + " "
}

// headerField makes s a valid header field: printable US-ASCII without spaces, at most
// max bytes, or "-" when empty.
func headerField(s string, maxLen int) string {
	b := make([]byte, 0, min(len(s), maxLen))
	for i := 0; i < len(s) && len(b) < maxLen; i++ {
		c := s[i]
		if c < 33 || c > 126 {
			c = '_'
		}
		b = append(b, c)
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// bom marks the message as UTF-8 (RFC 5424, section 6.4).
const bom = "\xef\xbb\xbf"

// appendRFC5424 appends
// <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - BOM message.
// MSGID is the record type; there is no structured data, as the message is JSON.
func appendRFC5424(dst []byte, r *record, header string) []byte {
	dst = append(dst, '<')
	dst = strconv.AppendInt(dst, int64(priority(r)), 10)
	dst = append(dst, ">1 "...)
	dst = r.time.UTC().AppendFormat(dst, timeLayout)
	dst = append(dst, header...)
	dst = append(dst, r.typ.String()...)
	dst = append(dst, " - "+bom...)
	return append(dst, r.buf...)
}
