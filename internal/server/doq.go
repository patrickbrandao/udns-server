package server

import (
	"bytes"
	"container/list"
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

	doqIdleTimeout          = 60 * time.Second
	doqMaxIncomingStreams   = 100
	doqHandshakeTimeout     = 5 * time.Second
	doqStreamTimeout        = 10 * time.Second
	doqMaxConcurrentStreams = 256
	doqMaxStreamsPerSource  = 16

	// QUIC receive windows for DoQ/XoQ listeners: keep initial per-connection memory tight
	// while still allowing auto-tuning up to a full 65535-byte DNS message + 2-byte prefix.
	doqInitialStreamReceiveWindow = 16 << 10
	doqMaxStreamReceiveWindow     = 68 << 10
	doqInitialConnReceiveWindow   = 32 << 10
	doqMaxConnReceiveWindow       = 128 << 10

	// doqMaxScratchBuffers caps pooled 64 KiB DoQ response-assembly scratch buffers (aligned
	// with tcpWorkers), keeping aggregate scratch memory <= ~1 MiB under the default 8 MiB budget.
	doqMaxScratchBuffers = tcpWorkers
	// doqMinAccountedScratchBudget is the minimum maxHeld budget that can account a full
	// 65,535-byte scratch buffer alongside a maximum-size 65,537-byte DNS message buffer
	// without causing single-connection self-eviction (65,535 + 65,537 = 131,072 = 128 KiB).
	doqMinAccountedScratchBudget = dns.MaxMessageLen + lengthLen + dns.MaxMessageLen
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

// doqConn tracks one active DoQ QUIC connection inside doqConnTable.
type doqConn struct {
	conn        *quic.Conn
	source      netip.Prefix
	place       *list.Element // nil when removed or evicted
	held        int
	windowExtra uint64 // QUIC connection receive-window growth granted above initial window
}

// doqConnTable bounds active DoQ QUIC connections globally (with LRU eviction), per source
// network (/32 IPv4, /56 IPv6), by total buffered query/scratch/reply bytes, and by aggregate
// QUIC connection receive-window growth (specs/005, specs/018).
type doqConnTable struct {
	limit          int
	perSource      int
	maxHeld        int
	maxWindowExtra uint64
	scratchWeight  int
	scratchSlots   chan []byte
	stopCh         chan struct{}

	mu          sync.Mutex
	stopped     bool
	conns       list.List // front = least recently used, back = most recently used
	byConn      map[*quic.Conn]*doqConn
	sources     map[netip.Prefix]int
	held        int
	windowExtra uint64
	refused     uint64
	evicted     uint64
	overloaded  atomic.Bool
}

func newDoQConnTable(limit, perSource, maxHeld int) *doqConnTable {
	if limit <= 0 {
		limit = 1000
	}
	if perSource <= 0 {
		perSource = 50
	}
	if maxHeld <= 0 {
		maxHeld = 8 << 20
	}
	scratchCap := 1
	scratchWeight := 0
	if maxHeld >= doqMinAccountedScratchBudget {
		scratchWeight = dns.MaxMessageLen
		scratchCap = min(doqMaxScratchBuffers, max(1, (maxHeld/2)/scratchWeight))
	}
	scratchSlots := make(chan []byte, scratchCap)
	for range scratchCap {
		scratchSlots <- nil
	}
	return &doqConnTable{
		limit:          limit,
		perSource:      perSource,
		maxHeld:        maxHeld,
		maxWindowExtra: uint64(maxHeld),
		scratchWeight:  scratchWeight,
		scratchSlots:   scratchSlots,
		stopCh:         make(chan struct{}),
		byConn:         make(map[*quic.Conn]*doqConn),
		sources:        make(map[netip.Prefix]int),
	}
}

func (t *doqConnTable) add(src netip.Addr, c *quic.Conn) (*doqConn, bool) {
	key := connSource(plainAddr(src))
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return nil, false
	}
	if t.sources[key] >= t.perSource {
		t.refused++
		t.mu.Unlock()
		return nil, false
	}
	var evictedConn *quic.Conn
	if t.conns.Len() >= t.limit {
		evictedConn = t.evictLocked(t.conns.Front())
	}
	dc := &doqConn{conn: c, source: key}
	dc.place = t.conns.PushBack(dc)
	if c != nil {
		t.byConn[c] = dc
	}
	t.sources[key]++
	t.overloaded.Store(t.conns.Len() > t.limit/2)
	t.mu.Unlock()

	if evictedConn != nil {
		_ = evictedConn.CloseWithError(DoQNoError, "evicted")
	}
	return dc, true
}

func (t *doqConnTable) used(dc *doqConn) {
	if dc == nil {
		return
	}
	t.mu.Lock()
	if dc.place != nil {
		t.conns.MoveToBack(dc.place)
	}
	t.mu.Unlock()
}

func (t *doqConnTable) remove(dc *doqConn) {
	if dc == nil {
		return
	}
	t.mu.Lock()
	if dc.place != nil {
		t.dropLocked(dc)
	}
	t.mu.Unlock()
}

func (t *doqConnTable) dropLocked(dc *doqConn) {
	t.conns.Remove(dc.place)
	dc.place = nil
	if dc.conn != nil {
		delete(t.byConn, dc.conn)
	}
	t.held -= dc.held
	dc.held = 0
	t.windowExtra -= dc.windowExtra
	dc.windowExtra = 0
	if n := t.sources[dc.source] - 1; n <= 0 {
		delete(t.sources, dc.source)
	} else {
		t.sources[dc.source] = n
	}
	t.overloaded.Store(t.conns.Len() > t.limit/2)
}

func (t *doqConnTable) evictLocked(e *list.Element) *quic.Conn {
	if e == nil {
		return nil
	}
	dc, ok := e.Value.(*doqConn)
	if !ok {
		return nil
	}
	t.dropLocked(dc)
	t.evicted++
	return dc.conn
}

func (t *doqConnTable) largestLocked() (found *list.Element) {
	most := 0
	for e := t.conns.Front(); e != nil; e = e.Next() {
		if dc, ok := e.Value.(*doqConn); ok && dc.held > most {
			found, most = e, dc.held
		}
	}
	return found
}

// take reserves a pooled buffer for n bytes under the global held budget, evicting the
// largest memory holder(s) if necessary, and returns nil if the connection cannot hold it.
func (t *doqConnTable) take(dc *doqConn, n int) *buffer {
	class := bufferFor(n)
	if !t.hold(dc, buffers[class].size) {
		return nil
	}
	return newBuffer(class)
}

func (t *doqConnTable) hold(dc *doqConn, n int) bool {
	if dc == nil {
		return false
	}
	t.mu.Lock()
	if t.stopped || dc.place == nil || n > t.maxHeld {
		t.mu.Unlock()
		return false
	}
	dc.held += n
	t.held += n
	var victims []*quic.Conn
	for t.held > t.maxHeld {
		e := t.largestLocked()
		if e == nil {
			break
		}
		if v := t.evictLocked(e); v != nil {
			victims = append(victims, v)
		}
	}
	kept := dc.place != nil
	t.mu.Unlock()

	for _, v := range victims {
		_ = v.CloseWithError(DoQInternalError, "memory limit exceeded")
	}
	return kept
}

// acquireScratch borrows one pooled 64 KiB response-assembly scratch buffer. Active scratch
// buffers are accounted exclusively in global t.held (evicting the largest per-connection
// memory holder(s) if t.held exceeds t.maxHeld) and never in dc.held, so a legitimate small
// query cannot self-evict when slow connections hold 64 KiB read buffers. For tiny synthetic
// budgets below doqMinAccountedScratchBudget, a single serialized table-owned scratch buffer
// is used with zero held weight so unit-test small budgets do not spuriously evict connections.
func (t *doqConnTable) acquireScratch(ctx, connCtx context.Context) ([]byte, func(), bool) {
	if t == nil {
		return nil, nil, false
	}
	var buf []byte
	select {
	case buf = <-t.scratchSlots:
	case <-t.stopCh:
		return nil, nil, false
	case <-ctx.Done():
		return nil, nil, false
	case <-connCtx.Done():
		return nil, nil, false
	}

	var victims []*quic.Conn
	t.mu.Lock()
	if t.stopped || ctx.Err() != nil || connCtx.Err() != nil {
		t.mu.Unlock()
		t.scratchSlots <- buf
		return nil, nil, false
	}
	weight := t.scratchWeight
	if weight > 0 {
		t.held += weight
		for t.held > t.maxHeld {
			e := t.largestLocked()
			if e == nil {
				break
			}
			if v := t.evictLocked(e); v != nil {
				victims = append(victims, v)
			}
		}
	}
	t.mu.Unlock()

	for _, v := range victims {
		_ = v.CloseWithError(DoQInternalError, "memory limit exceeded")
	}

	if ctx.Err() != nil || connCtx.Err() != nil {
		if weight > 0 {
			t.mu.Lock()
			t.held -= weight
			t.mu.Unlock()
		}
		t.scratchSlots <- buf
		return nil, nil, false
	}

	if buf == nil {
		buf = make([]byte, dns.MaxMessageLen)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if weight > 0 {
				t.mu.Lock()
				t.held -= weight
				t.mu.Unlock()
			}
			t.scratchSlots <- buf
		})
	}
	return buf, release, true
}

func (t *doqConnTable) give(dc *doqConn, b *buffer) {
	if b == nil {
		return
	}
	t.mu.Lock()
	if dc != nil && dc.place != nil {
		dc.held -= len(b.data)
		t.held -= len(b.data)
	}
	t.mu.Unlock()
	buffers[b.class].pool.Put(b)
}

func (t *doqConnTable) closeAll() {
	t.mu.Lock()
	if !t.stopped {
		t.stopped = true
		close(t.stopCh)
	}
	conns := make([]*quic.Conn, 0, t.conns.Len())
	for e := t.conns.Front(); e != nil; e = e.Next() {
		if dc, ok := e.Value.(*doqConn); ok && dc.conn != nil {
			conns = append(conns, dc.conn)
		}
	}
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.CloseWithError(DoQNoError, "server shutting down")
	}
}

func (t *doqConnTable) stats() (open int, refused, evicted uint64) {
	if t == nil {
		return 0, 0, 0
	}
	t.mu.Lock()
	open, refused, evicted = t.conns.Len(), t.refused, t.evicted
	t.mu.Unlock()
	return open, refused, evicted
}

func (t *doqConnTable) heldBytes() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	h := t.held
	t.mu.Unlock()
	return h
}

// allowWindowIncrease caps aggregate QUIC connection receive-window growth across all active
// DoQ connections so flow-control auto-tuning cannot multiply buffered memory beyond maxWindowExtra.
// Per quic.Config.AllowConnectionWindowIncrease, this callback never calls methods on c.
func (t *doqConnTable) allowWindowIncrease(c *quic.Conn, delta uint64) bool {
	if t == nil || c == nil || delta == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped || t.maxWindowExtra == 0 {
		return false
	}
	dc := t.byConn[c]
	if dc == nil {
		return false
	}
	if delta > t.maxWindowExtra || t.windowExtra > t.maxWindowExtra-delta {
		return false
	}
	dc.windowExtra += delta
	t.windowExtra += delta
	return true
}

func (t *doqConnTable) windowExtraBytes() uint64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	w := t.windowExtra
	t.mu.Unlock()
	return w
}

func (t *doqConnTable) isOverloaded() bool {
	return t != nil && t.overloaded.Load()
}

// doqStreamGate bounds concurrent DoQ stream handlers globally and per source network so
// malicious connections cannot spawn unbounded goroutines or starve other clients.
type doqStreamGate struct {
	mu           sync.Mutex
	maxTotal     int
	maxPerSource int
	total        int
	perSource    map[netip.Prefix]int
	globalWait   chan struct{}
	sourceWait   map[netip.Prefix]chan struct{}
	highLoad     atomic.Bool
}

func newDoQStreamGate(maxTotal, maxPerSource int) *doqStreamGate {
	if maxTotal <= 0 {
		maxTotal = doqMaxConcurrentStreams
	}
	if maxPerSource <= 0 {
		maxPerSource = doqMaxStreamsPerSource
	}
	return &doqStreamGate{
		maxTotal:     maxTotal,
		maxPerSource: maxPerSource,
		perSource:    make(map[netip.Prefix]int),
	}
}

func (g *doqStreamGate) acquire(ctx, connCtx context.Context, src netip.Addr) (release func(), ok bool) {
	if g == nil {
		return func() {}, true
	}
	key := connSource(plainAddr(src))
	for {
		g.mu.Lock()
		if g.total < g.maxTotal && g.perSource[key] < g.maxPerSource {
			g.total++
			g.perSource[key]++
			g.highLoad.Store(g.total > 0 && g.total >= g.maxTotal/2)
			g.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					g.mu.Lock()
					g.total--
					if n := g.perSource[key] - 1; n <= 0 {
						delete(g.perSource, key)
					} else {
						g.perSource[key] = n
					}
					g.highLoad.Store(g.total > 0 && g.total >= g.maxTotal/2)
					if ch := g.sourceWait[key]; ch != nil {
						delete(g.sourceWait, key)
						close(ch)
					}
					if g.globalWait != nil {
						close(g.globalWait)
						g.globalWait = nil
					}
					g.mu.Unlock()
				})
			}, true
		}
		var wait chan struct{}
		if g.perSource[key] >= g.maxPerSource {
			if g.sourceWait == nil {
				g.sourceWait = make(map[netip.Prefix]chan struct{})
			}
			wait = g.sourceWait[key]
			if wait == nil {
				wait = make(chan struct{})
				g.sourceWait[key] = wait
			}
		} else {
			if g.globalWait == nil {
				g.globalWait = make(chan struct{})
			}
			wait = g.globalWait
		}
		g.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, false
		case <-connCtx.Done():
			return nil, false
		}
	}
}

func (g *doqStreamGate) isHighLoad() bool {
	return g != nil && g.highLoad.Load()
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
	doqOpts := l.sockOpts
	doqOpts.reusePort = false
	u, err := openUDPWithOpts(ctx, addr, doqOpts)
	if err != nil {
		return err
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout:           doqHandshakeTimeout,
		MaxIdleTimeout:                 doqIdleTimeout,
		MaxIncomingStreams:             doqMaxIncomingStreams,
		MaxIncomingUniStreams:          -1, // RFC 9250 uses bidirectional streams only
		Allow0RTT:                      false,
		InitialStreamReceiveWindow:     doqInitialStreamReceiveWindow,
		MaxStreamReceiveWindow:         doqMaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: doqInitialConnReceiveWindow,
		MaxConnectionReceiveWindow:     doqMaxConnReceiveWindow,
		AllowConnectionWindowIncrease:  l.doqTable.allowWindowIncrease,
	}
	tr := &quic.Transport{Conn: u}
	ql, err := tr.Listen(l.doqTLSConfig, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = u.Close()
		return err
	}
	if a, ok := u.LocalAddr().(*net.UDPAddr); ok {
		addr = netip.AddrPortFrom(addr.Addr(), a.AddrPort().Port())
	}
	l.doqUDP = append(l.doqUDP, u)
	l.doqTransports = append(l.doqTransports, tr)
	l.doq = append(l.doq, ql)
	l.doqAddrs = append(l.doqAddrs, addr)
	return nil
}

type doqAcceptor interface {
	Accept(ctx context.Context) (*quic.Conn, error)
}

func (l *Listener) acceptDoQ(ctx context.Context, ql doqAcceptor, t *tally) {
	var pause backoff
	for {
		conn, err := ql.Accept(ctx)
		if err != nil {
			if l.isClosing() || ctx.Err() != nil {
				return
			}
			l.report(&l.acceptErrors, log.LevelWarn, "cannot accept DNS connections over DoQ; trying again", log.Err(err))
			if !l.wait(&pause) {
				return
			}
			continue
		}
		pause = 0
		var src netip.Addr
		var port uint16
		if ua, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
			ap := ua.AddrPort()
			src, port = plainAddr(ap.Addr()), ap.Port()
		}
		dc, ok := l.doqTable.add(src, conn)
		if !ok {
			_ = conn.CloseWithError(DoQInternalError, "too many connections")
			continue
		}
		l.doqWG.Go(func() {
			defer l.doqTable.remove(dc)
			l.serveDoQConn(ctx, dc, src, port, t)
		})
	}
}

func (l *Listener) serveDoQConn(ctx context.Context, dc *doqConn, src netip.Addr, port uint16, t *tally) {
	conn := dc.conn
	defer func() { _ = conn.CloseWithError(DoQNoError, "") }()
	var streamWG sync.WaitGroup
	defer streamWG.Wait()
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		release, ok := l.doqStreamGate.acquire(ctx, conn.Context(), src)
		if !ok {
			cancelDoQStream(stream, DoQInternalError)
			return
		}
		streamWG.Go(func() {
			defer release()
			l.handleDoQStream(ctx, dc, stream, src, port, t)
		})
	}
}

func cancelDoQStream(stream *quic.Stream, code quic.ApplicationErrorCode) {
	sc := quic.StreamErrorCode(code)
	stream.CancelWrite(sc)
	stream.CancelRead(sc)
}

func isRemoteStreamError(err error) bool {
	var se *quic.StreamError
	return errors.As(err, &se) && se.Remote
}

func (l *Listener) doqEffectiveTimeout() time.Duration {
	base := l.tuning.idle
	if base <= 0 {
		base = doqStreamTimeout
	}
	if l.doqTable.isOverloaded() || l.doqStreamGate.isHighLoad() {
		if l.tuning.overloadIdle > 0 && l.tuning.overloadIdle < base {
			return l.tuning.overloadIdle
		}
	}
	return base
}

func (l *Listener) handleDoQStream(ctx context.Context, dc *doqConn, stream *quic.Stream, src netip.Addr, port uint16, t *tally) {
	closeStream := true
	defer func() {
		if closeStream {
			_ = stream.Close()
		}
	}()
	conn := dc.conn
	_ = stream.SetReadDeadline(l.tuning.now().Add(l.doqEffectiveTimeout()))

	// RFC 9250 §4.2: every DNS message on a DoQ stream is framed with a 2-byte big-endian length.
	var lenBuf [lengthLen]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		cancelDoQStream(stream, DoQProtocolError)
		if ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err) {
			_ = conn.CloseWithError(DoQProtocolError, "incomplete DNS length")
		}
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < headerLen {
		cancelDoQStream(stream, DoQProtocolError)
		_ = conn.CloseWithError(DoQProtocolError, "short DNS message")
		return
	}

	// Read and validate the 12-byte DNS header before taking from the global buffer budget,
	// preventing 2-byte length prefixes from forcing 64 KiB allocations.
	var hdr [headerLen]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		cancelDoQStream(stream, DoQProtocolError)
		if ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err) {
			_ = conn.CloseWithError(DoQProtocolError, "incomplete DNS header")
		}
		return
	}

	var msgBuf *buffer
	releaseMsgBuf := func() {
		if msgBuf != nil {
			l.doqTable.give(dc, msgBuf)
			msgBuf = nil
		}
	}
	defer releaseMsgBuf()

	var msg []byte
	_, herr := dns.CheckHeader(hdr[:])
	switch {
	case errors.Is(herr, dns.ErrFormat):
		if msgLen > headerLen {
			if _, err := io.CopyN(io.Discard, stream, int64(msgLen-headerLen)); err != nil {
				cancelDoQStream(stream, DoQProtocolError)
				if ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err) {
					_ = conn.CloseWithError(DoQProtocolError, "incomplete DNS message")
				}
				return
			}
		}
		msg = hdr[:]
	case herr != nil:
		cancelDoQStream(stream, DoQProtocolError)
		_ = conn.CloseWithError(DoQProtocolError, "invalid DNS header")
		return
	default:
		msgBuf = l.doqTable.take(dc, msgLen)
		if msgBuf == nil {
			cancelDoQStream(stream, DoQInternalError)
			_ = conn.CloseWithError(DoQInternalError, "memory limit exceeded")
			return
		}
		msg = msgBuf.data[:msgLen]
		copy(msg, hdr[:])
		if msgLen > headerLen {
			if _, err := io.ReadFull(stream, msg[headerLen:]); err != nil {
				cancelDoQStream(stream, DoQProtocolError)
				if ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err) {
					_ = conn.CloseWithError(DoQProtocolError, "incomplete DNS message")
				}
				return
			}
		}
	}

	// RFC 9250 §4.2: client MUST send FIN right after the single query message on this stream.
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		cancelDoQStream(stream, DoQProtocolError)
		if n > 0 || (ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err)) {
			_ = conn.CloseWithError(DoQProtocolError, "unexpected trailing data on DoQ stream")
		}
		return
	}
	if l.matchFirewall(src, msg) {
		cancelDoQStream(stream, DoQNoError)
		return
	}
	l.doqTable.used(dc)
	_ = stream.SetWriteDeadline(l.tuning.now().Add(l.doqEffectiveTimeout()))

	start := l.tuning.now()
	preCharged, allowed := l.doqLimiter.preAllow(src)
	if !allowed {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}

	// Extension hook for multi-message transfers over QUIC (XoQ, F15).
	xfrRateChecked := false
	if l.doqStreamHandler != nil {
		if isXFRMessage(msg) {
			if !l.doqLimiter.allowXFRPost(src, msg, preCharged) {
				stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
				return
			}
			xfrRateChecked = true
		}
		if l.doqStreamHandler(ctx, stream, msg, src, port) {
			return
		}
	}

	// Route DNS UPDATE through updateGate + l.updates (updateWorkers) and return immediately
	// so bursts of slow/queued UPDATEs release doqStreamGate and never starve normal DoQ queries.
	if isUpdateMessage(msg) {
		updMsg := msg
		if msgBuf == nil {
			updMsg = bytes.Clone(msg)
		}
		if l.enqueueDoQUpdate(doqUpdateJob{
			ctx:        ctx,
			dc:         dc,
			stream:     stream,
			msgBuf:     msgBuf,
			msg:        updMsg,
			src:        src,
			port:       port,
			start:      start,
			preCharged: preCharged,
		}) {
			msgBuf = nil
			closeStream = false
			return
		}
		var frame [lengthLen + headerLen]byte
		reply := bare(frame[lengthLen:], msg, dns.RCodeServFail)
		releaseMsgBuf()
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
		frameLen := lengthLen + len(reply.Message)
		binary.BigEndian.PutUint16(frame[:lengthLen], uint16(len(reply.Message)&0xffff))
		l.writeDoQFrame(ctx, conn, stream, frame[:frameLen], reply, start, t)
		return
	}

	var ansBuf *buffer
	releaseAnsBuf := func() {
		if ansBuf != nil {
			l.doqTable.give(dc, ansBuf)
			ansBuf = nil
		}
	}
	defer releaseAnsBuf()

	scratch, releaseScratch, ok := l.doqTable.acquireScratch(ctx, conn.Context())
	if !ok {
		if !xfrRateChecked && preCharged {
			l.doqLimiter.refund(src)
		}
		cancelDoQStream(stream, DoQInternalError)
		return
	}
	defer releaseScratch()

	reply := l.respond(scratch, Query{
		Message:   msg,
		Source:    src,
		Port:      port,
		Transport: DoQ,
	})
	releaseMsgBuf()
	if reply.Message == nil {
		if !xfrRateChecked && preCharged {
			l.doqLimiter.refund(src)
		}
		stream.CancelWrite(quic.StreamErrorCode(DoQProtocolError))
		return
	}
	if !xfrRateChecked && !l.doqLimiter.postAllow(src, &reply, preCharged) {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}
	if len(reply.Message) > dns.MaxMessageLen {
		stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}
	frameLen := lengthLen + len(reply.Message)
	ansBuf = l.doqTable.take(dc, frameLen)
	if ansBuf == nil {
		releaseScratch()
		cancelDoQStream(stream, DoQInternalError)
		_ = conn.CloseWithError(DoQInternalError, "memory limit exceeded")
		return
	}
	binary.BigEndian.PutUint16(ansBuf.data[:lengthLen], uint16(len(reply.Message)&0xffff))
	copy(ansBuf.data[lengthLen:frameLen], reply.Message)
	releaseScratch()
	l.writeDoQFrame(ctx, conn, stream, ansBuf.data[:frameLen], reply, start, t)
}

func (l *Listener) runDoQUpdate(buf []byte, u doqUpdateJob, t *tally) {
	defer func() {
		if u.msgBuf != nil {
			l.doqTable.give(u.dc, u.msgBuf)
			u.msgBuf = nil
		}
		_ = u.stream.Close()
	}()
	conn := u.dc.conn
	if u.ctx.Err() != nil || conn.Context().Err() != nil {
		if u.preCharged {
			l.doqLimiter.refund(u.src)
		}
		return
	}

	reply := l.respond(buf, Query{
		Message:   u.msg,
		Source:    u.src,
		Port:      u.port,
		Transport: DoQ,
	})
	if u.msgBuf != nil {
		l.doqTable.give(u.dc, u.msgBuf)
		u.msgBuf = nil
	}
	if reply.Message == nil {
		if u.preCharged {
			l.doqLimiter.refund(u.src)
		}
		u.stream.CancelWrite(quic.StreamErrorCode(DoQProtocolError))
		return
	}
	if !l.doqLimiter.postAllow(u.src, &reply, u.preCharged) {
		u.stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}
	if len(reply.Message) > dns.MaxMessageLen {
		u.stream.CancelWrite(quic.StreamErrorCode(DoQInternalError))
		return
	}

	frameLen := lengthLen + len(reply.Message)
	replyBuf := l.doqTable.take(u.dc, frameLen)
	if replyBuf == nil {
		cancelDoQStream(u.stream, DoQInternalError)
		_ = conn.CloseWithError(DoQInternalError, "memory limit exceeded")
		return
	}
	defer l.doqTable.give(u.dc, replyBuf)
	binary.BigEndian.PutUint16(replyBuf.data[:lengthLen], uint16(len(reply.Message)&0xffff))
	copy(replyBuf.data[lengthLen:frameLen], reply.Message)

	_ = u.stream.SetWriteDeadline(l.tuning.now().Add(l.doqEffectiveTimeout()))
	l.writeDoQFrame(u.ctx, conn, u.stream, replyBuf.data[:frameLen], reply, u.start, t)
}

func (l *Listener) writeDoQFrame(ctx context.Context, conn *quic.Conn, stream *quic.Stream, frame []byte, reply Reply, start time.Time, t *tally) {
	flags := msgFlagsByte(frame[lengthLen:])
	if _, err := stream.Write(frame); err != nil {
		if t != nil {
			t.txErrors.Add(1)
		}
		if ctx.Err() == nil && conn.Context().Err() == nil && !isRemoteStreamError(err) {
			_ = conn.CloseWithError(DoQProtocolError, "stream write failed")
		}
		return
	}
	if t != nil {
		took := max(l.tuning.now().Sub(start), 0)
		t.add(reply.Type, reply.RCode, took)
		t.addFlags(flags)
	}
}
