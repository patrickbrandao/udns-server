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
	"time"
)

const xotIdleTimeout = 30 * time.Second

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

	mu      sync.Mutex
	conns   map[xotPoolKey]*xotMuxConn
	dialing map[xotPoolKey]*xotDialCall
	closed  bool
	dialed  atomic.Uint64 // number of physical TLS connections dialed (for tests/observability)
	reused  atomic.Uint64 // number of exchanges multiplexed over an existing connection
}

func newXoTConnPool(tm *TransferManager) *xotConnPool {
	return &xotConnPool{
		tm:      tm,
		conns:   make(map[xotPoolKey]*xotMuxConn),
		dialing: make(map[xotPoolKey]*xotDialCall),
	}
}

func (p *xotConnPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	list := make([]*xotMuxConn, 0, len(p.conns))
	for k, c := range p.conns {
		list = append(list, c)
		delete(p.conns, k)
	}
	p.mu.Unlock()
	for _, c := range list {
		c.shutdown(io.EOF)
	}
}

func (p *xotConnPool) remove(key xotPoolKey, mc *xotMuxConn) {
	p.mu.Lock()
	if cur, ok := p.conns[key]; ok && cur == mc {
		delete(p.conns, key)
	}
	p.mu.Unlock()
}

// startExchange sends reqWire over a pooled multiplexed XoT connection (dialing one if needed)
// and returns an xotExchange yielding all demultiplexed response frames matching its DNS ID.
// Note: reqWire already has its DNS message ID (and optional TSIG signature computed over that ID);
// if that ID is already in flight on the existing connection, a fresh connection is dialed instead
// of mutating a TSIG-signed header.
func (p *xotConnPool) startExchange(ctx context.Context, address string, port int, sni, certSHA256 string, reqWire []byte) (*xotExchange, error) {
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
		exch, idBusy, err := mc.send(id, reqWire)
		if err == nil {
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
			exch2, _, err2 := mc2.send(id, reqWire)
			if err2 != nil {
				mc2.shutdown(err2)
				return nil, err2
			}
			exch2.ownConn = true
			return exch2, nil
		}
		// Existing pooled connection died before/during write -> evict and retry once on a fresh dial.
		p.remove(key, mc)
		mc.shutdown(err)
		if !isReused || attempt == 1 {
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

		mc, err := p.dialOne(ctx, key, true)
		call.mc = mc
		call.err = err
		p.mu.Lock()
		delete(p.dialing, key)
		p.mu.Unlock()
		close(call.done)
		if err != nil {
			return nil, false, err
		}
		return mc, false, nil
	}
}

func (p *xotConnPool) dialOne(ctx context.Context, key xotPoolKey, installInPool bool) (*xotMuxConn, error) {
	tlsCfg := p.tm.buildClientTLSConfig(key.address, key.sni, key.certSHA256, []string{"dot"}, tls.VersionTLS12)
	d := tls.Dialer{Config: tlsCfg}
	hostPort := net.JoinHostPort(key.address, strconv.Itoa(key.port))
	raw, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}
	p.dialed.Add(1)
	mc := &xotMuxConn{
		pool:    p,
		key:     key,
		conn:    raw,
		pending: make(map[uint16]chan []byte),
		done:    make(chan struct{}),
	}
	if installInPool {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = raw.Close()
			return nil, errors.New("transfer manager closed")
		}
		if existing, ok := p.conns[key]; ok && !existing.isDead() {
			p.mu.Unlock()
			_ = raw.Close()
			return existing, nil
		}
		p.conns[key] = mc
		p.mu.Unlock()
	}
	go mc.readLoop()
	return mc, nil
}

type xotMuxConn struct {
	pool *xotConnPool
	key  xotPoolKey
	conn net.Conn

	writeMu sync.Mutex

	mu      sync.Mutex
	pending map[uint16]chan []byte
	dead    bool
	err     error
	done    chan struct{}
}

func (mc *xotMuxConn) isDead() bool {
	mc.mu.Lock()
	d := mc.dead
	mc.mu.Unlock()
	return d
}

func (mc *xotMuxConn) send(id uint16, reqWire []byte) (exch *xotExchange, idBusy bool, err error) {
	ch := make(chan []byte, 64)
	mc.mu.Lock()
	if mc.dead {
		err = mc.err
		if err == nil {
			err = io.EOF
		}
		mc.mu.Unlock()
		return nil, false, err
	}
	if _, exists := mc.pending[id]; exists {
		mc.mu.Unlock()
		return nil, true, errors.New("DNS ID already in flight on XoT connection")
	}
	mc.pending[id] = ch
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
		return nil, false, werr
	}
	return &xotExchange{mc: mc, id: id, ch: ch}, false, nil
}

func (mc *xotMuxConn) readLoop() {
	defer func() {
		mc.pool.remove(mc.key, mc)
		_ = mc.conn.Close()
	}()
	for {
		_ = mc.conn.SetReadDeadline(time.Now().Add(xotIdleTimeout))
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
		ch := mc.pending[id]
		mc.mu.Unlock()
		if ch == nil {
			continue
		}
		select {
		case ch <- msg:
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
	for id, ch := range mc.pending {
		close(ch)
		delete(mc.pending, id)
	}
	mc.mu.Unlock()
	_ = mc.conn.Close()
}

type xotExchange struct {
	mc      *xotMuxConn
	id      uint16
	ch      chan []byte
	ownConn bool
	once    sync.Once
}

func (e *xotExchange) nextFrame(ctx context.Context) ([]byte, error) {
	select {
	case msg, ok := <-e.ch:
		if !ok {
			e.mc.mu.Lock()
			err := e.mc.err
			e.mc.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return nil, err
		}
		return msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *xotExchange) close() {
	e.once.Do(func() {
		e.mc.mu.Lock()
		delete(e.mc.pending, e.id)
		e.mc.mu.Unlock()
		if e.ownConn {
			e.mc.shutdown(io.EOF)
		}
	})
}
