package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
)

// RFC 9250 §4.3 DoQ application error codes (specs/018, D-0061).
const (
	DoQNoError       quic.ApplicationErrorCode = 0x0
	DoQInternalError quic.ApplicationErrorCode = 0x1
	DoQProtocolError quic.ApplicationErrorCode = 0x2

	doqIdleTimeout        = 60 * time.Second
	doqMaxIncomingStreams = 100
	doqHandshakeTimeout   = 5 * time.Second
	doqStreamTimeout      = 10 * time.Second
)

// DoQStreamHandler is an optional extension hook invoked when a DoQ stream carries an
// operation handled directly as a multi-message stream (e.g., XoQ AXFR/IXFR in F15).
// It returns true if it handled the stream and wrote the response(s).
type DoQStreamHandler func(ctx context.Context, stream *quic.Stream, msg []byte, src netip.Addr, port uint16) bool

// prepareDoQConfig clones src and enforces TLS 1.3 and ALPN "doq" per RFC 9250 (specs/018).
// Dynamic GetCertificate callbacks are preserved so certificate rotation never drops active sessions.
func prepareDoQConfig(src *tls.Config) (*tls.Config, error) {
	if src == nil || (src.GetCertificate == nil && len(src.Certificates) == 0 && src.GetConfigForClient == nil) {
		return nil, errors.New("DoQ listening requires a TLS configuration with a certificate")
	}
	cfg := src.Clone()
	cfg.MinVersion = tls.VersionTLS13
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		return nil, errors.New("DoQ TLS MaxVersion is below TLS 1.3")
	}
	if !slices.Contains(cfg.NextProtos, "doq") {
		cfg.NextProtos = append([]string{"doq"}, cfg.NextProtos...)
	}
	return cfg, nil
}

// doqConnTable bounds active DoQ QUIC connections globally and per source network (/32 IPv4, /56 IPv6).
type doqConnTable struct {
	limit     int
	perSource int

	mu      sync.Mutex
	open    map[*quic.Conn]netip.Prefix
	sources map[netip.Prefix]int
	refused atomic.Uint64
}

func newDoQConnTable(limit, perSource int) *doqConnTable {
	return &doqConnTable{
		limit:     limit,
		perSource: perSource,
		open:      make(map[*quic.Conn]netip.Prefix),
		sources:   make(map[netip.Prefix]int),
	}
}

func (t *doqConnTable) add(src netip.Addr, c *quic.Conn) bool {
	key := connSource(plainAddr(src))
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.open) >= t.limit || t.sources[key] >= t.perSource {
		t.refused.Add(1)
		return false
	}
	t.open[c] = key
	t.sources[key]++
	return true
}

func (t *doqConnTable) remove(c *quic.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key, ok := t.open[c]
	if !ok {
		return
	}
	delete(t.open, c)
	if n := t.sources[key] - 1; n <= 0 {
		delete(t.sources, key)
	} else {
		t.sources[key] = n
	}
}

func (t *doqConnTable) closeAll() {
	t.mu.Lock()
	conns := make([]*quic.Conn, 0, len(t.open))
	for c := range t.open {
		conns = append(conns, c)
	}
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.CloseWithError(DoQNoError, "server shutting down")
	}
}

func (t *doqConnTable) stats() (open int, refused uint64) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	open = len(t.open)
	t.mu.Unlock()
	return open, t.refused.Load()
}

// openDoQ opens UDP socket(s) and QUIC listeners for DoQ (RFC 9250).
func (l *Listener) openDoQ(ctx context.Context, address string) error {
	host, port, ips, err := resolveListenTarget(ctx, address)
	if err != nil {
		return err
	}
	var missing error
	for _, ip := range ips {
		addr := netip.AddrPortFrom(ip.Unmap(), port)
		switch err := l.openDoQAddr(ctx, addr); {
		case err == nil:
			port = l.doqAddrs[0].Port()
		case host == "" && isNoFamily(err):
			missing = err
		default:
			return err
		}
	}
	if len(l.doqAddrs) == 0 {
		return missing
	}
	if missing != nil && l.log != nil {
		l.log.Log(log.TypeService, log.LevelWarn, "DNS over QUIC answers over a single IP version, because this machine does not have the other one",
			log.Err(missing))
	}
	return nil
}

func (l *Listener) openDoQAddr(ctx context.Context, addr netip.AddrPort) error {
	u, err := openUDP(ctx, addr)
	if err != nil {
		return err
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout:       doqHandshakeTimeout,
		MaxIdleTimeout:             doqIdleTimeout,
		MaxIncomingStreams:         doqMaxIncomingStreams,
		MaxIncomingUniStreams:      -1, // RFC 9250 uses bidirectional streams only
		Allow0RTT:                  false,
		InitialStreamReceiveWindow: 65536,
		MaxStreamReceiveWindow:     128 << 10,
		MaxConnectionReceiveWindow: 2 << 20,
	}
	ql, err := quic.Listen(u, l.doqTLSConfig, quicCfg)
	if err != nil {
		_ = u.Close()
		return err
	}
	if a, ok := u.LocalAddr().(*net.UDPAddr); ok {
		addr = netip.AddrPortFrom(addr.Addr(), a.AddrPort().Port())
	}
	l.doqUDP = append(l.doqUDP, u)
	l.doq = append(l.doq, ql)
	l.doqAddrs = append(l.doqAddrs, addr)
	return nil
}

func (l *Listener) acceptDoQ(ctx context.Context, ql *quic.Listener, t *tally) {
	for {
		conn, err := ql.Accept(ctx)
		if err != nil {
			if l.isClosing() || ctx.Err() != nil {
				return
			}
			l.report(&l.acceptErrors, log.LevelWarn, "cannot accept DNS connections over DoQ; trying again", log.Err(err))
			continue
		}
		var src netip.Addr
		var port uint16
		if ua, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
			ap := ua.AddrPort()
			src, port = plainAddr(ap.Addr()), ap.Port()
		}
		if !l.doqTable.add(src, conn) {
			_ = conn.CloseWithError(DoQInternalError, "too many connections")
			continue
		}
		l.doqWG.Go(func() {
			defer l.doqTable.remove(conn)
			l.serveDoQConn(ctx, conn, src, port, t)
		})
	}
}

func (l *Listener) serveDoQConn(ctx context.Context, conn *quic.Conn, src netip.Addr, port uint16, t *tally) {
	defer func() { _ = conn.CloseWithError(DoQNoError, "") }()
	var streamWG sync.WaitGroup
	defer streamWG.Wait()
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		streamWG.Go(func() {
			l.handleDoQStream(ctx, conn, stream, src, port, t)
		})
	}
}

func cancelDoQStream(stream *quic.Stream, code quic.ApplicationErrorCode) {
	sc := quic.StreamErrorCode(code)
	stream.CancelWrite(sc)
	stream.CancelRead(sc)
}

func (l *Listener) handleDoQStream(ctx context.Context, conn *quic.Conn, stream *quic.Stream, src netip.Addr, port uint16, t *tally) {
	defer func() {
		_ = stream.Close()
	}()
	deadline := l.tuning.now().Add(doqStreamTimeout)
	_ = stream.SetDeadline(deadline)

	// RFC 9250 §4.2: every DNS message on a DoQ stream is framed with a 2-byte big-endian length.
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		cancelDoQStream(stream, DoQProtocolError)
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		cancelDoQStream(stream, DoQProtocolError)
		_ = conn.CloseWithError(DoQProtocolError, "empty DNS message")
		return
	}

	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(stream, msg); err != nil {
		cancelDoQStream(stream, DoQProtocolError)
		return
	}
	// RFC 9250 §4.2: client MUST send FIN right after the single query message on this stream.
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		cancelDoQStream(stream, DoQProtocolError)
		_ = conn.CloseWithError(DoQProtocolError, "unexpected trailing data on DoQ stream")
		return
	}

	// Extension hook for multi-message transfers over QUIC (XoQ, F15).
	if l.doqStreamHandler != nil && l.doqStreamHandler(ctx, stream, msg, src, port) {
		return
	}

	start := l.tuning.now()
	preCharged, allowed := l.doqLimiter.preAllow(src)
	if !allowed {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}

	buf := getDoHBuffer()
	defer dohBuffers.Put(buf)
	reply := l.respond(buf[:], Query{
		Message:   msg,
		Source:    src,
		Port:      port,
		Transport: DoQ,
	})
	if reply.Message == nil {
		if preCharged {
			l.doqLimiter.refund(src)
		}
		stream.CancelWrite(quic.StreamErrorCode(DoQProtocolError))
		return
	}
	if !l.doqLimiter.postAllow(src, &reply, preCharged) {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}
	if len(reply.Message) > dns.MaxMessageLen {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}

	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(reply.Message)&0xffff))
	if _, err := stream.Write(outLen[:]); err != nil {
		t.txErrors.Add(1)
		return
	}
	if _, err := stream.Write(reply.Message); err != nil {
		t.txErrors.Add(1)
		return
	}
	took := max(l.tuning.now().Sub(start), 0)
	t.add(reply.Type, reply.RCode, took)
	t.addFlags(msgFlagsByte(reply.Message))
}
