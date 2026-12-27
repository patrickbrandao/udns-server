package log

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Frame Streams (fstrm) wire constants (https://github.com/farsightsec/fstrm).
const (
	fstrmContentTypeDNSTAP = "protobuf:dnstap.Dnstap"

	fstrmControlAccept uint32 = 1
	fstrmControlStart  uint32 = 2
	fstrmControlStop   uint32 = 3
	fstrmControlReady  uint32 = 4
	fstrmControlFinish uint32 = 5

	fstrmFieldContentType uint32 = 1
	fstrmControlMaxLen    uint32 = 512
)

// DNSTAP Protobuf enum values from dnstap.proto.
const (
	dnstapTypeMessage uint64 = 1

	dnstapMsgAuthQuery    uint64 = 1
	dnstapMsgAuthResponse uint64 = 2

	dnstapFamilyInet  uint64 = 1
	dnstapFamilyInet6 uint64 = 2

	dnstapProtoUDP uint64 = 1
	dnstapProtoTCP uint64 = 2
	dnstapProtoDoT uint64 = 3
	dnstapProtoDoH uint64 = 4
	dnstapProtoDoQ uint64 = 7
)

const (
	dnstapTimeout       = 5 * time.Second
	dnstapCloseTimeout  = 500 * time.Millisecond
	dnstapMinBackoff    = time.Second
	dnstapMaxBackoff    = 30 * time.Second
	dnstapEventOverhead = 160
)

var (
	errDNSTAPUnavailable = errors.New("log: dnstap destination unavailable, waiting to reconnect")
	errDNSTAPAborted     = errors.New("log: dnstap destination closed")
)

// DNSTAPOptions configure the pure-Go DNSTAP destination (F17, specs/014, D-0064).
type DNSTAPOptions struct {
	// Address is the collector endpoint: unix:///path, tcp://host:port or tls://host:port.
	Address string
	// Identity is written in the DNSTAP identity field. Empty defaults to Options.Server.
	Identity string
	// Version is written in the DNSTAP version field (e.g. "udns-server 0.13.0").
	Version string
	// TLSConfig is the optional base TLS configuration for tls:// endpoints (custom CA and/or mTLS).
	TLSConfig *tls.Config
}

// DNSTAPEvent carries one authoritative DNS query/response pair to encode as
// AUTH_QUERY and AUTH_RESPONSE DNSTAP frames.
type DNSTAPEvent struct {
	Client       netip.Addr
	Port         uint16
	Transport    string // udp, tcp, dot, doh, doh-h3, doq
	Zone         string // hosted zone name, optional
	QueryTime    time.Time
	ResponseTime time.Time
	QueryWire    []byte
	ResponseWire []byte
}

type dnstapAddress struct {
	scheme string // unix, tcp, tls
	host   string
	addr   string // socket path or host:port
}

func parseDNSTAPAddress(s string) (dnstapAddress, error) {
	if s == "" {
		return dnstapAddress{}, errors.New("log: the dnstap destination needs an address")
	}
	if rest, ok := strings.CutPrefix(s, "unix://"); ok {
		if rest == "" || !strings.HasPrefix(rest, "/") {
			return dnstapAddress{}, errors.New("log: invalid dnstap unix address: path must be absolute")
		}
		return dnstapAddress{scheme: "unix", addr: rest}, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return dnstapAddress{}, errors.New("log: invalid dnstap address: use unix:///path, tcp://host:port or tls://host:port")
	}
	if u.Scheme != "tcp" && u.Scheme != "tls" {
		return dnstapAddress{}, errors.New("log: invalid dnstap address: scheme must be unix, tcp or tls")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return dnstapAddress{}, errors.New("log: invalid dnstap address: host and port are required")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return dnstapAddress{}, errors.New("log: invalid port in dnstap address")
	}
	return dnstapAddress{scheme: u.Scheme, host: host, addr: net.JoinHostPort(host, port)}, nil
}

type dnstapQueued struct {
	ev   DNSTAPEvent
	size int64
}

// dnstapTransport abstracts the fstrm network connection lifecycle (matching sink in output.go).
type dnstapTransport interface {
	writeEvent(ev DNSTAPEvent) error
	closeGraceful() error
	closeImmediate()
	abort()
}

// dnstapWriter manages a dedicated non-blocking queue and fstrm connection for DNSTAP frames.
type dnstapWriter struct {
	ch    chan dnstapQueued
	bytes atomic.Int64
	limit int64

	stop, done chan struct{}

	ingressMu sync.RWMutex
	closed    bool

	counter
	received atomic.Uint64
	dropped  atomic.Uint64
	rejected atomic.Uint64

	aborted bool
	busy    bool

	transport dnstapTransport
}

type dnstapConn struct {
	identity string
	version  string
	dial     func(ctx context.Context) (net.Conn, error)
	now      func() time.Time
	timeout  time.Duration
	ctx      context.Context
	cancel   context.CancelFunc

	connMu      sync.Mutex
	conn        net.Conn
	handshaking net.Conn
	connAborted bool

	retryAt  time.Time
	backoff  time.Duration
	connErr  error
	msgBuf   []byte
	tapBuf   []byte
	frameBuf []byte
}

func newDNSTAPWriter(opts DNSTAPOptions, server string, capacity int, memLimit int64, now func() time.Time, timeout time.Duration) (*dnstapWriter, error) {
	da, err := parseDNSTAPAddress(opts.Address)
	if err != nil {
		return nil, err
	}
	var tlsConf *tls.Config
	if da.scheme == "tls" {
		if opts.TLSConfig != nil {
			tlsConf = opts.TLSConfig.Clone()
		} else {
			tlsConf = &tls.Config{}
		}
		if tlsConf.ServerName == "" {
			tlsConf.ServerName = da.host
		}
		if tlsConf.MinVersion < tls.VersionTLS12 {
			tlsConf.MinVersion = tls.VersionTLS12
		}
	}
	identity := opts.Identity
	if identity == "" {
		identity = server
	}
	if timeout <= 0 {
		timeout = dnstapTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	tc := &dnstapConn{
		identity: identity,
		version:  opts.Version,
		now:      now,
		timeout:  timeout,
		ctx:      ctx,
		cancel:   cancel,
		dial: func(ctx context.Context) (net.Conn, error) {
			if da.scheme == "tls" {
				d := tls.Dialer{Config: tlsConf}
				return d.DialContext(ctx, "tcp", da.addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, da.scheme, da.addr)
		},
	}
	w := &dnstapWriter{
		ch:        make(chan dnstapQueued, capacity),
		limit:     memLimit,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		transport: tc,
	}
	return w, nil
}

func dnstapEventSize(ev DNSTAPEvent) int64 {
	return dnstapEventOverhead + int64(len(ev.QueryWire)+len(ev.ResponseWire)+len(ev.Zone))
}

// logEvent enqueues ev if Shutdown has not closed ingress yet, establishing a happens-before
// barrier with closeIngress so no event can enter ch after stop/settle begins. Post-close
// calls increment rejected separately so settle's (received - counted) accounting stays exact.
func (w *dnstapWriter) logEvent(ev DNSTAPEvent) {
	w.ingressMu.RLock()
	if w.closed {
		w.ingressMu.RUnlock()
		w.rejected.Add(1)
		return
	}
	w.enqueue(ev)
	w.ingressMu.RUnlock()
}

// closeIngress blocks until every in-flight logEvent completes and rejects all later calls.
func (w *dnstapWriter) closeIngress() {
	w.ingressMu.Lock()
	w.closed = true
	w.ingressMu.Unlock()
}

// enqueue adds ev to the DNSTAP queue without blocking. Full queues drop and count the event.
func (w *dnstapWriter) enqueue(ev DNSTAPEvent) {
	defer w.received.Add(1)
	size := dnstapEventSize(ev)
	if w.bytes.Add(size) > w.limit {
		w.bytes.Add(-size)
		w.dropped.Add(1)
		return
	}
	select {
	case w.ch <- dnstapQueued{ev: ev, size: size}:
	default:
		w.bytes.Add(-size)
		w.dropped.Add(1)
	}
}

func (w *dnstapWriter) run() {
	defer close(w.done)
	for {
		select {
		case item := <-w.ch:
			w.handle(item)
		case <-w.stop:
			w.drain()
			if w.begin() {
				w.report(w.transport.closeGraceful())
				w.end()
			} else {
				w.transport.closeImmediate()
			}
			return
		}
	}
}

func (w *dnstapWriter) drain() {
	for {
		select {
		case item := <-w.ch:
			w.handle(item)
		default:
			return
		}
	}
}

func (w *dnstapWriter) begin() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.aborted {
		return false
	}
	w.busy = true
	return true
}

func (w *dnstapWriter) end() {
	w.mu.Lock()
	w.busy = false
	w.mu.Unlock()
}

func (w *dnstapWriter) handle(item dnstapQueued) {
	w.bytes.Add(-item.size)
	if !w.begin() {
		return
	}
	err := w.transport.writeEvent(item.ev)
	if err != nil {
		w.fail(1, err)
	} else {
		w.ok(1)
	}
	w.end()
}

func (w *dnstapWriter) abort() {
	w.mu.Lock()
	w.aborted = true
	w.mu.Unlock()
	w.transport.abort()
}

func (w *dnstapConn) writeEvent(ev DNSTAPEvent) error {
	if len(ev.QueryWire) == 0 && len(ev.ResponseWire) == 0 {
		return nil
	}
	c, err := w.connect()
	if err != nil {
		return err
	}
	if len(ev.QueryWire) > 0 {
		if err := w.sendMessage(c, dnstapMsgAuthQuery, ev); err != nil {
			w.disconnect(c, err)
			return err
		}
	}
	if len(ev.ResponseWire) > 0 {
		if err := w.sendMessage(c, dnstapMsgAuthResponse, ev); err != nil {
			w.disconnect(c, err)
			return err
		}
	}
	w.backoff = 0
	return nil
}

func (w *dnstapConn) sendMessage(c net.Conn, msgType uint64, ev DNSTAPEvent) error {
	w.msgBuf = encodeDNSTAPMessage(w.msgBuf[:0], msgType, ev)
	w.tapBuf = encodeDNSTAPEnvelope(w.tapBuf[:0], w.identity, w.version, w.msgBuf)
	w.frameBuf = appendFstrmDataFrame(w.frameBuf[:0], w.tapBuf)
	_ = c.SetWriteDeadline(time.Now().Add(w.timeout))
	_, err := c.Write(w.frameBuf)
	if cap(w.msgBuf) > maxPooledBuffer {
		w.msgBuf = nil
	}
	if cap(w.tapBuf) > maxPooledBuffer {
		w.tapBuf = nil
	}
	if cap(w.frameBuf) > maxPooledBuffer {
		w.frameBuf = nil
	}
	return err
}

func (w *dnstapConn) connect() (net.Conn, error) {
	w.connMu.Lock()
	c, aborted := w.conn, w.connAborted
	w.connMu.Unlock()
	switch {
	case aborted:
		return nil, errDNSTAPAborted
	case c != nil:
		return c, nil
	case w.now().Before(w.retryAt):
		return nil, fmt.Errorf("%w: %w", errDNSTAPUnavailable, w.connErr)
	}

	ctx, cancel := context.WithTimeout(w.ctx, w.timeout)
	defer cancel()
	c, err := w.dial(ctx)
	if err != nil {
		w.recordConnFail(err)
		return nil, err
	}
	w.connMu.Lock()
	if w.connAborted {
		w.connMu.Unlock()
		_ = c.Close()
		return nil, errDNSTAPAborted
	}
	w.handshaking = c
	w.connMu.Unlock()

	err = w.handshake(c)

	w.connMu.Lock()
	w.handshaking = nil
	if err != nil {
		w.connMu.Unlock()
		_ = c.Close()
		w.recordConnFail(err)
		return nil, err
	}
	if w.connAborted {
		w.connMu.Unlock()
		_ = c.Close()
		return nil, errDNSTAPAborted
	}
	w.conn = c
	w.connMu.Unlock()
	return c, nil
}

// handshake performs the bidirectional Frame Streams handshake:
// client -> CONTROL_READY(protobuf:dnstap.Dnstap)
// server -> CONTROL_ACCEPT(protobuf:dnstap.Dnstap)
// client -> CONTROL_START(protobuf:dnstap.Dnstap)
func (w *dnstapConn) handshake(c net.Conn) error {
	deadline := time.Now().Add(w.timeout)
	_ = c.SetDeadline(deadline)
	defer func() { _ = c.SetDeadline(time.Time{}) }()

	ready := appendFstrmControlFrame(nil, fstrmControlReady, fstrmContentTypeDNSTAP)
	if _, err := c.Write(ready); err != nil {
		return fmt.Errorf("log: dnstap fstrm READY: %w", err)
	}
	ctrlType, contentType, err := readFstrmControlFrame(c)
	if err != nil {
		return fmt.Errorf("log: dnstap fstrm ACCEPT: %w", err)
	}
	if ctrlType != fstrmControlAccept {
		return fmt.Errorf("log: dnstap fstrm expected ACCEPT (%d), got %d", fstrmControlAccept, ctrlType)
	}
	if contentType != "" && contentType != fstrmContentTypeDNSTAP {
		return fmt.Errorf("log: dnstap fstrm unexpected content type %q", contentType)
	}
	start := appendFstrmControlFrame(ready[:0], fstrmControlStart, fstrmContentTypeDNSTAP)
	if _, err := c.Write(start); err != nil {
		return fmt.Errorf("log: dnstap fstrm START: %w", err)
	}
	return nil
}

func (w *dnstapConn) disconnect(c net.Conn, err error) {
	w.connMu.Lock()
	if w.conn == c {
		w.conn = nil
	}
	w.connMu.Unlock()
	_ = c.Close()
	w.recordConnFail(err)
}

func (w *dnstapConn) recordConnFail(err error) {
	w.connErr = err
	w.backoff = min(max(w.backoff*2, dnstapMinBackoff), dnstapMaxBackoff)
	w.retryAt = w.now().Add(w.backoff)
}

func (w *dnstapConn) closeGraceful() error {
	w.cancel()
	w.connMu.Lock()
	c := w.conn
	w.conn = nil
	w.connMu.Unlock()
	if c == nil {
		return nil
	}
	grace := min(w.timeout, dnstapCloseTimeout)
	_ = c.SetDeadline(time.Now().Add(grace))
	stopFrame := appendFstrmControlFrame(nil, fstrmControlStop, "")
	_, _ = c.Write(stopFrame)
	// Best-effort wait for CONTROL_FINISH from the collector.
	_, _, _ = readFstrmControlFrame(c)
	return c.Close()
}

func (w *dnstapConn) closeImmediate() {
	w.connMu.Lock()
	c := w.conn
	w.conn = nil
	w.connMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (w *dnstapConn) abort() {
	w.cancel()
	w.connMu.Lock()
	w.connAborted = true
	c := w.conn
	w.conn = nil
	hs := w.handshaking
	w.handshaking = nil
	w.connMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if hs != nil {
		_ = hs.Close()
	}
}

func (w *dnstapWriter) idle() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.busy
}

func (w *dnstapWriter) settle() {
	w.mu.Lock()
	if !w.frozen {
		w.frozen = true
		counted := w.written.Load() + w.failed.Load() + w.dropped.Load()
		if n := w.received.Load(); n > counted {
			w.dropped.Add(n - counted)
		}
	}
	w.mu.Unlock()
	for {
		select {
		case item := <-w.ch:
			w.bytes.Add(-item.size)
		default:
			return
		}
	}
}

func (w *dnstapWriter) stats() DestinationStats {
	s := DestinationStats{
		Destination: DestDNSTAP,
		Written:     w.written.Load(),
		Dropped:     w.dropped.Load() + w.rejected.Load(),
		Failed:      w.failed.Load(),
		Len:         len(w.ch),
		Cap:         cap(w.ch),
	}
	if p := w.lastErr.Load(); p != nil {
		s.LastError = *p
	}
	return s
}

// --- Pure-Go Frame Streams (fstrm) wire encoding/decoding ---

func appendFstrmDataFrame(dst, payload []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload))) //nolint:gosec // G115: DNS DNSTAP frame size << 4 GiB
	return append(dst, payload...)
}

func appendFstrmControlFrame(dst []byte, ctrlType uint32, contentType string) []byte {
	bodyLen := uint32(4)
	if contentType != "" {
		bodyLen += 8 + uint32(len(contentType)) //nolint:gosec // G115: fstrm content type <= 512 bytes
	}
	dst = binary.BigEndian.AppendUint32(dst, 0) // control frame escape
	dst = binary.BigEndian.AppendUint32(dst, bodyLen)
	dst = binary.BigEndian.AppendUint32(dst, ctrlType)
	if contentType != "" {
		dst = binary.BigEndian.AppendUint32(dst, fstrmFieldContentType)
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(contentType))) //nolint:gosec // G115: fstrm content type <= 512 bytes
		dst = append(dst, contentType...)
	}
	return dst
}

func readFstrmControlFrame(r io.Reader) (ctrlType uint32, contentType string, err error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	escape := binary.BigEndian.Uint32(hdr[0:4])
	if escape != 0 {
		return 0, "", fmt.Errorf("expected control escape 0, got %d", escape)
	}
	bodyLen := binary.BigEndian.Uint32(hdr[4:8])
	if bodyLen < 4 || bodyLen > fstrmControlMaxLen {
		return 0, "", fmt.Errorf("invalid control frame length %d", bodyLen)
	}
	var buf [fstrmControlMaxLen]byte
	body := buf[:bodyLen]
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, "", err
	}
	ctrlType = binary.BigEndian.Uint32(body[0:4])
	pos := 4
	for pos < len(body) {
		if len(body)-pos < 8 {
			return 0, "", errors.New("truncated control frame field header")
		}
		fieldType := binary.BigEndian.Uint32(body[pos : pos+4])
		fieldLen := int(binary.BigEndian.Uint32(body[pos+4 : pos+8]))
		pos += 8
		if fieldLen < 0 || pos+fieldLen > len(body) {
			return 0, "", errors.New("truncated control frame field value")
		}
		if fieldType == fstrmFieldContentType {
			contentType = string(body[pos : pos+fieldLen])
		}
		pos += fieldLen
	}
	return ctrlType, contentType, nil
}

// --- Pure-Go Protobuf wire encoder for dnstap.proto ---

func appendProtoVarint(dst []byte, field uint32, v uint64) []byte {
	dst = binary.AppendUvarint(dst, uint64(field)<<3) // wire type 0 (varint)
	return binary.AppendUvarint(dst, v)
}

func appendProtoFixed32(dst []byte, field uint32, v uint32) []byte {
	dst = binary.AppendUvarint(dst, uint64(field)<<3|5) // wire type 5 (32-bit LE)
	return binary.LittleEndian.AppendUint32(dst, v)
}

func appendProtoBytes(dst []byte, field uint32, b []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(field)<<3|2) // wire type 2 (length-delimited)
	dst = binary.AppendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func encodeDNSTAPEnvelope(dst []byte, identity, version string, msg []byte) []byte {
	if identity != "" {
		dst = appendProtoBytes(dst, 1, []byte(identity))
	}
	if version != "" {
		dst = appendProtoBytes(dst, 2, []byte(version))
	}
	dst = appendProtoBytes(dst, 14, msg)
	dst = appendProtoVarint(dst, 15, dnstapTypeMessage)
	return dst
}

func encodeDNSTAPMessage(dst []byte, msgType uint64, ev DNSTAPEvent) []byte {
	// 1: required Type type
	dst = appendProtoVarint(dst, 1, msgType)

	// 2: optional SocketFamily socket_family + 4: optional bytes query_address
	addr := ev.Client.Unmap()
	if addr.Is4() {
		dst = appendProtoVarint(dst, 2, dnstapFamilyInet)
		ip4 := addr.As4()
		dst = appendProtoBytes(dst, 4, ip4[:])
	} else if addr.Is6() {
		dst = appendProtoVarint(dst, 2, dnstapFamilyInet6)
		ip6 := addr.As16()
		dst = appendProtoBytes(dst, 4, ip6[:])
	}

	// 3: optional SocketProtocol socket_protocol
	if proto := dnstapSocketProtocol(ev.Transport); proto != 0 {
		dst = appendProtoVarint(dst, 3, proto)
	}

	// 6: optional uint32 query_port
	if ev.Port > 0 {
		dst = appendProtoVarint(dst, 6, uint64(ev.Port))
	}

	// 8: optional uint64 query_time_sec, 9: optional fixed32 query_time_nsec
	if !ev.QueryTime.IsZero() {
		qt := ev.QueryTime.UTC()
		if sec := qt.Unix(); sec >= 0 {
			dst = appendProtoVarint(dst, 8, uint64(sec))
			dst = appendProtoFixed32(dst, 9, uint32(qt.Nanosecond()&0x7fffffff))
		}
	}

	// 10: optional bytes query_message (present on AUTH_QUERY)
	if msgType == dnstapMsgAuthQuery && len(ev.QueryWire) > 0 {
		dst = appendProtoBytes(dst, 10, ev.QueryWire)
	}

	// 11: optional bytes query_zone (wire-format DNS domain name)
	if ev.Zone != "" {
		if wireZone, ok := encodeDNSZoneWire(ev.Zone); ok {
			dst = appendProtoBytes(dst, 11, wireZone)
		}
	}

	// 12..14: response fields (present on AUTH_RESPONSE)
	if msgType == dnstapMsgAuthResponse {
		if !ev.ResponseTime.IsZero() {
			rt := ev.ResponseTime.UTC()
			if sec := rt.Unix(); sec >= 0 {
				dst = appendProtoVarint(dst, 12, uint64(sec))
				dst = appendProtoFixed32(dst, 13, uint32(rt.Nanosecond()&0x7fffffff))
			}
		}
		if len(ev.ResponseWire) > 0 {
			dst = appendProtoBytes(dst, 14, ev.ResponseWire)
		}
	}
	return dst
}

func dnstapSocketProtocol(transport string) uint64 {
	switch strings.ToLower(transport) {
	case "udp":
		return dnstapProtoUDP
	case "tcp":
		return dnstapProtoTCP
	case "dot":
		return dnstapProtoDoT
	case "doh", "doh-h3":
		return dnstapProtoDoH
	case "doq":
		return dnstapProtoDoQ
	default:
		return 0
	}
}

// encodeDNSZoneWire encodes a zone name such as "example.com", ".", or RFC 1035 escaped
// labels (e.g. `a\.b.example.`, `a\032b.example.`) in uncompressed lowercase RFC 1035
// wire format for DNSTAP's query_zone field.
func encodeDNSZoneWire(zone string) ([]byte, bool) {
	z := strings.TrimSpace(zone)
	if z == "" {
		return nil, false
	}
	if z == "." {
		return []byte{0}, true
	}
	var buf [255]byte
	start := 0 // length byte offset of the current label
	end := 1   // next wire byte offset
	labelLen := 0
	for i := 0; i < len(z); {
		c := z[i]
		i++
		switch {
		case c == '.':
			if labelLen == 0 {
				return nil, false
			}
			buf[start] = byte(labelLen)
			start, end, labelLen = end, end+1, 0
			continue
		case c == '\\':
			if i >= len(z) || z[i] < ' ' || z[i] > '~' {
				return nil, false
			}
			if z[i] >= '0' && z[i] <= '9' {
				if i+2 >= len(z) || z[i+1] < '0' || z[i+1] > '9' || z[i+2] < '0' || z[i+2] > '9' {
					return nil, false
				}
				val := int(z[i]-'0')*100 + int(z[i+1]-'0')*10 + int(z[i+2]-'0')
				if val < 0 || val > 255 {
					return nil, false
				}
				c = byte(val)
				i += 3
			} else {
				c = z[i]
				i++
			}
		case c <= ' ' || c > '~':
			return nil, false
		}
		if labelLen == 63 || end >= 254 {
			return nil, false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[end] = c
		end++
		labelLen++
	}
	if labelLen > 0 {
		buf[start] = byte(labelLen)
		start = end
	}
	buf[start] = 0
	out := make([]byte, start+1)
	copy(out, buf[:start+1])
	return out, true
}
