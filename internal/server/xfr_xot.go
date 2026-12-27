package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const xotIdleTimeout = 30 * time.Second

func isXoTFirstFrameRetryErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	return false
}

type xotPoolKey struct {
	address    string
	port       int
	sni        string
	certSHA256 string
}

type xotDialCall struct {
	done chan struct{}
	mc   *xotMuxConn
	err  error
}

// xotConnPool maintains multiplexed persistent XoT (RFC 9103) TLS connections per Primary
// endpoint so multiple SOA checks and AXFR/IXFR transfers pipeline concurrently over one TLS
// session (specs/019, F16, D-0063).
type xotConnPool struct {
	tm *TransferManager

	mu       sync.Mutex
	conns    map[xotPoolKey]*xotMuxConn
	allConns map[*xotMuxConn]struct{}
	dialing  map[xotPoolKey]*xotDialCall
	closed   bool
	dialed   atomic.Uint64 // number of physical TLS connections dialed (for tests/observability)
	reused   atomic.Uint64 // number of exchanges multiplexed over an existing connection
}

func newXoTConnPool(tm *TransferManager) *xotConnPool {
	return &xotConnPool{
		tm:       tm,
		conns:    make(map[xotPoolKey]*xotMuxConn),
		allConns: make(map[*xotMuxConn]struct{}),
		dialing:  make(map[xotPoolKey]*xotDialCall),
	}
}

func (p *xotConnPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	seen := make(map[*xotMuxConn]struct{}, len(p.conns)+len(p.allConns))
	list := make([]*xotMuxConn, 0, len(p.conns)+len(p.allConns))
	for k, c := range p.conns {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			list = append(list, c)
		}
		delete(p.conns, k)
	}
	for c := range p.allConns {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			list = append(list, c)
		}
		delete(p.allConns, c)
	}
	p.mu.Unlock()
	for _, c := range list {
		c.shutdown(io.EOF)
		if c.readDone != nil {
			<-c.readDone
		} else {
			<-c.done
		}
	}
}

func (p *xotConnPool) remove(key xotPoolKey, mc *xotMuxConn) {
	p.mu.Lock()
	if cur, ok := p.conns[key]; ok && cur == mc {
		delete(p.conns, key)
	}
	p.mu.Unlock()
}

func (p *xotConnPool) onReadLoopExit(mc *xotMuxConn) {
	p.mu.Lock()
	if cur, ok := p.conns[mc.key]; ok && cur == mc {
		delete(p.conns, mc.key)
	}
	delete(p.allConns, mc)
	p.mu.Unlock()
}

// startExchange sends reqWire over a pooled multiplexed XoT connection (dialing one if needed)
// and returns an xotExchange yielding all demultiplexed response frames matching its DNS ID.
// Note: reqWire already has its DNS message ID (and optional TSIG signature computed over that ID);
// if that ID is already in flight on the existing connection, a fresh connection is dialed instead
// of mutating a TSIG-signed header.
func (p *xotConnPool) startExchange(ctx context.Context, address string, port int, sni, certSHA256 string, reqWire []byte) (*xotExchange, error) {
	return p.startExchangeOpt(ctx, address, port, sni, certSHA256, reqWire, true)
}

func (p *xotConnPool) startExchangeOpt(ctx context.Context, address string, port int, sni, certSHA256 string, reqWire []byte, allowRetry bool) (*xotExchange, error) {
	if len(reqWire) < headerLen {
		return nil, errors.New("short XoT request")
	}
	if port <= 0 {
		port = 853
	}
	key := xotPoolKey{address: address, port: port, sni: sni, certSHA256: certSHA256}
	id := binary.BigEndian.Uint16(reqWire[0:2])

	for attempt := range 2 {
		mc, isReused, err := p.getOrDial(ctx, key)
		if err != nil {
			return nil, err
		}
		exch, idBusy, writeAttempted, err := mc.sendWithMeta(id, reqWire)
		if err == nil {
			exch.reused = isReused
			if isReused {
				p.reused.Add(1)
			}
			return exch, nil
		}
		if idBusy {
			// Rare DNS ID collision on the shared connection: dial an independent TLS connection.
			mc2, err2 := p.dialOne(ctx, key, false)
			if err2 != nil {
				return nil, err2
			}
			exch2, _, _, err2 := mc2.sendWithMeta(id, reqWire)
			if err2 != nil {
				mc2.shutdown(err2)
				return nil, err2
			}
			exch2.ownConn = true
			return exch2, nil
		}
		// Existing pooled connection died before/during write -> evict and retry once on a fresh dial
		// when safe (never retry after writing a non-idempotent request such as ForwardUpdate).
		p.remove(key, mc)
		mc.shutdown(err)
		if !isReused || attempt == 1 || (writeAttempted && !allowRetry) {
			return nil, err
		}
	}
	return nil, errors.New("XoT exchange failed")
}

func (p *xotConnPool) getOrDial(ctx context.Context, key xotPoolKey) (*xotMuxConn, bool, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, errors.New("transfer manager closed")
		}
		if mc, ok := p.conns[key]; ok && !mc.isDead() {
			p.mu.Unlock()
			return mc, true, nil
		}
		if call, ok := p.dialing[key]; ok {
			p.mu.Unlock()
			select {
			case <-call.done:
				if call.err != nil {
					return nil, false, call.err
				}
				if call.mc != nil && !call.mc.isDead() {
					return call.mc, true, nil
				}
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}
		call := &xotDialCall{done: make(chan struct{})}
		p.dialing[key] = call
		p.mu.Unlock()

		// Decouple TCP/TLS dial lifecycle from this caller's ctx via cancelOnShutdown so one
		// caller canceling cannot poison a shared dial for other waiters, while still respecting
		// this caller's wait timeout and manager shutdown.
		dialTimeout := p.tm.timeout
		if dialTimeout <= 0 {
			dialTimeout = defaultTransferTimeout
		}
		p.tm.mu.Lock()
		if p.tm.closed {
			p.tm.mu.Unlock()
			err := errors.New("transfer manager closed")
			call.err = err
			p.mu.Lock()
			delete(p.dialing, key)
			p.mu.Unlock()
			close(call.done)
			return nil, false, err
		}
		p.tm.wg.Add(1)
		p.tm.mu.Unlock()

		dialBase := context.WithoutCancel(ctx)
		go func() {
			defer p.tm.wg.Done()
			dialCtx, shutdownCancel := p.tm.cancelOnShutdown(dialBase)
			defer shutdownCancel()
			dialCtx, timeoutCancel := context.WithTimeout(dialCtx, dialTimeout)
			defer timeoutCancel()

			mc, err := p.dialOne(dialCtx, key, true)
			call.mc = mc
			call.err = err
			p.mu.Lock()
			delete(p.dialing, key)
			p.mu.Unlock()
			close(call.done)
		}()

		select {
		case <-call.done:
			if call.err != nil {
				return nil, false, call.err
			}
			if call.mc != nil && !call.mc.isDead() {
				return call.mc, false, nil
			}
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

func (p *xotConnPool) dialOne(ctx context.Context, key xotPoolKey, installInPool bool) (*xotMuxConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("transfer manager closed")
	}
	p.mu.Unlock()

	tlsCfg := p.tm.buildClientTLSConfig(key.address, key.sni, key.certSHA256, []string{"dot"}, tls.VersionTLS12)
	d := tls.Dialer{Config: tlsCfg}
	hostPort := net.JoinHostPort(key.address, strconv.Itoa(key.port))
	raw, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}
	p.dialed.Add(1)
	mc := &xotMuxConn{
		pool:     p,
		key:      key,
		conn:     raw,
		pending:  make(map[uint16]*xotPending),
		done:     make(chan struct{}),
		readDone: make(chan struct{}),
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = raw.Close()
		return nil, errors.New("transfer manager closed")
	}
	if installInPool {
		if existing, ok := p.conns[key]; ok && !existing.isDead() {
			p.mu.Unlock()
			_ = raw.Close()
			return existing, nil
		}
		p.conns[key] = mc
	}
	if p.allConns == nil {
		p.allConns = make(map[*xotMuxConn]struct{})
	}
	p.allConns[mc] = struct{}{}
	p.mu.Unlock()
	go mc.readLoop()
	return mc, nil
}

type xotPending struct {
	ch     chan []byte
	closed chan struct{}
}

type xotMuxConn struct {
	pool *xotConnPool
	key  xotPoolKey
	conn net.Conn

	writeMu sync.Mutex

	mu       sync.Mutex
	pending  map[uint16]*xotPending
	dead     bool
	err      error
	done     chan struct{}
	readDone chan struct{}
}

func (mc *xotMuxConn) isDead() bool {
	mc.mu.Lock()
	d := mc.dead
	mc.mu.Unlock()
	return d
}

func (mc *xotMuxConn) send(id uint16, reqWire []byte) (exch *xotExchange, idBusy bool, err error) {
	exch, idBusy, _, err = mc.sendWithMeta(id, reqWire)
	return exch, idBusy, err
}

func (mc *xotMuxConn) sendWithMeta(id uint16, reqWire []byte) (exch *xotExchange, idBusy, writeAttempted bool, err error) {
	entry := &xotPending{
		ch:     make(chan []byte, 64),
		closed: make(chan struct{}),
	}
	mc.mu.Lock()
	if mc.dead {
		err = mc.err
		if err == nil {
			err = io.EOF
		}
		mc.mu.Unlock()
		return nil, false, false, err
	}
	if _, exists := mc.pending[id]; exists {
		mc.mu.Unlock()
		return nil, true, false, errors.New("DNS ID already in flight on XoT connection")
	}
	wasEmpty := len(mc.pending) == 0
	mc.pending[id] = entry
	if wasEmpty && mc.pool != nil && mc.pool.tm != nil && mc.pool.tm.timeout > 0 {
		_ = mc.conn.SetReadDeadline(time.Now().Add(mc.pool.tm.timeout))
	}
	mc.mu.Unlock()

	mc.writeMu.Lock()
	_ = mc.conn.SetWriteDeadline(time.Now().Add(mc.pool.tm.timeout))
	werr := writeFramedDNS(mc.conn, reqWire)
	_ = mc.conn.SetWriteDeadline(time.Time{})
	mc.writeMu.Unlock()
	if werr != nil {
		mc.mu.Lock()
		delete(mc.pending, id)
		mc.mu.Unlock()
		close(entry.closed)
		return nil, false, true, werr
	}
	return &xotExchange{mc: mc, id: id, entry: entry}, false, true, nil
}

func (mc *xotMuxConn) readLoop() {
	defer func() {
		if mc.pool != nil {
			mc.pool.onReadLoopExit(mc)
		}
		_ = mc.conn.Close()
		if mc.readDone != nil {
			close(mc.readDone)
		}
	}()
	for {
		mc.mu.Lock()
		if mc.dead {
			mc.mu.Unlock()
			return
		}
		readTimeout := xotIdleTimeout
		if len(mc.pending) > 0 && mc.pool != nil && mc.pool.tm != nil && mc.pool.tm.timeout > 0 {
			readTimeout = mc.pool.tm.timeout
		}
		_ = mc.conn.SetReadDeadline(time.Now().Add(readTimeout))
		mc.mu.Unlock()

		msg, err := readFramedDNS(mc.conn)
		if err != nil {
			mc.shutdown(err)
			return
		}
		if len(msg) < headerLen {
			continue
		}
		id := binary.BigEndian.Uint16(msg[0:2])
		mc.mu.Lock()
		entry := mc.pending[id]
		mc.mu.Unlock()
		if entry == nil {
			continue
		}
		select {
		case entry.ch <- msg:
		case <-entry.closed:
		case <-mc.done:
			return
		}
	}
}

func (mc *xotMuxConn) shutdown(err error) {
	mc.mu.Lock()
	if mc.dead {
		mc.mu.Unlock()
		return
	}
	mc.dead = true
	mc.err = err
	close(mc.done)
	clear(mc.pending)
	mc.mu.Unlock()
	_ = mc.conn.Close()
}

type xotExchange struct {
	mc      *xotMuxConn
	id      uint16
	entry   *xotPending
	ownConn bool
	reused  bool
	once    sync.Once
}

func (e *xotExchange) invalidate(err error) {
	if e == nil || e.mc == nil {
		return
	}
	if e.mc.pool != nil {
		e.mc.pool.remove(e.mc.key, e.mc)
	}
	e.mc.shutdown(err)
}

func (e *xotExchange) nextFrame(ctx context.Context) ([]byte, error) {
	// Deliver any frame already buffered before reporting close or connection EOF.
	select {
	case msg := <-e.entry.ch:
		return msg, nil
	default:
	}
	select {
	case msg := <-e.entry.ch:
		return msg, nil
	case <-e.entry.closed:
		return nil, io.EOF
	case <-e.mc.done:
		select {
		case msg := <-e.entry.ch:
			return msg, nil
		default:
		}
		e.mc.mu.Lock()
		err := e.mc.err
		e.mc.mu.Unlock()
		if err == nil {
			err = io.EOF
		}
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *xotExchange) close() {
	e.once.Do(func() {
		e.mc.mu.Lock()
		delete(e.mc.pending, e.id)
		if !e.mc.dead && len(e.mc.pending) == 0 {
			_ = e.mc.conn.SetReadDeadline(time.Now().Add(xotIdleTimeout))
		}
		e.mc.mu.Unlock()
		close(e.entry.closed)
		if e.ownConn {
			e.mc.shutdown(io.EOF)
		}
	})
}
