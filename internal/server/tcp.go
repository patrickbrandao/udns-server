package server

import (
	"container/list"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
)

const lengthLen = 2 // of the length before each message (RFC 1035, section 4.2.2)

// buffer has a message that came, or an answer to send. It belongs to a single message at a time,
// from connTable.take to connTable.give, so what is in it does not change while it is in use.
type buffer struct {
	data  []byte
	class int // index in buffers
}

// buffers has the memory to use again, by size; a set of records with 32 KB fits the one of 33. With a new block for each message, who sends long
// ones all the time would make the memory grow faster than it is collected.
var buffers = [...]struct {
	size int
	pool sync.Pool
}{{size: 1 << 10}, {size: 4 << 10}, {size: 16 << 10}, {size: 33 << 10}, {size: lengthLen + dns.MaxMessageLen}}

// bufferFor returns the index in buffers of what has room for n bytes.
func bufferFor(n int) int {
	i := 0
	for buffers[i].size < n {
		i++
	}
	return i
}

func newBuffer(class int) *buffer {
	if b, ok := buffers[class].pool.Get().(*buffer); ok {
		return b
	}
	return &buffer{data: make([]byte, buffers[class].size), class: class}
}

// conn is a TCP or DoT connection. A goroutine reads its messages, one at a time, the workers
// answer them, and another goroutine, that only exists when there are answers, sends them.
type conn struct {
	l      *Listener
	tcp    *net.TCPConn
	tls    *tls.Conn  // non-nil for DNS over TLS (RFC 7858, specs/018)
	stream net.Conn   // what carries the messages: tcp, or tls over it
	peer   netip.Addr // physical TCP peer address (for connTable accounting)
	source netip.Addr // logical client address (may be updated by PROXY Protocol on plain TCP)
	port   uint16
	head   [lengthLen + headerLen]byte
	// slots has an item for each query until its answer is sent. When it is full, the reading
	// stops, and TCP makes the client wait.
	slots            chan struct{}
	handshakeRelease func()      // releases the dotHandshakeGate slot once handshake finishes or admit aborts
	handshaking      atomic.Bool // true while TLS handshake is running
	stopping         atomic.Bool // no more messages are read

	mu      sync.Mutex
	answers []job // to send
	sending bool
	writeMu sync.Mutex     // serializes framed writes across coalesced DoT replies and multiplexed XoT streams (F16)
	xfrWG   sync.WaitGroup // waits for concurrent pipelined/multiplexed XoT transfer goroutines (F16)

	// These are of connTable.
	place *list.Element // nil when the connection is no longer there
	held  int
}

// lockedFrameWriter writes each XFR response frame atomically under c.writeMu so multiple
// pipelined/multiplexed XoT transfers on the same TLS connection never interleave mid-message.
type lockedFrameWriter struct {
	c *conn
}

func (w *lockedFrameWriter) Write(p []byte) (int, error) {
	w.c.writeMu.Lock()
	defer w.c.writeMu.Unlock()
	_ = w.c.stream.SetWriteDeadline(w.c.l.tuning.now().Add(defaultTransferTimeout))
	return w.c.stream.Write(p)
}

func (c *conn) transport() Transport {
	if c.tls != nil {
		return DoT
	}
	return TCP
}

// job is a message of a connection to be answered, or an answer to be sent.
type job struct {
	conn  *conn
	msg   []byte // in buf
	buf   *buffer
	start time.Time // of a message: when it was there to be answered

	// These are of a DNS UPDATE message whose rate-limit pre-check ran before enqueueing.
	preAllowed bool
	preCharged bool

	// These are of an answer, to count it once it is sent.
	tally *tally
	typ   dns.Type
	rcode dns.RCode
	flags byte
	took  time.Duration
}

// acceptor is what accept uses of a net.TCPListener.
type acceptor interface {
	AcceptTCP() (*net.TCPConn, error)
}

// accept takes the connections of a TCP or DoT socket.
func (l *Listener) accept(ln acceptor, tlsCfg *tls.Config) {
	var pause backoff
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			if l.isClosing() {
				return
			}
			msg := "cannot accept DNS connections over TCP; trying again"
			if tlsCfg != nil {
				msg = "cannot accept DNS connections over DoT; trying again"
			}
			l.report(&l.acceptErrors, log.LevelError, msg, log.Err(err))
			// Without file descriptors, evict an idle connection and apply slowaccept pause
			// (specs/005, F16, D-0063) to prevent CPU spin and descriptor thrashing.
			if isNoDescriptor(err) {
				if l.tuning.slowAccept > 0 {
					l.conns.makeRoom()
					if pause < backoff(l.tuning.slowAccept) {
						pause = backoff(l.tuning.slowAccept)
					} else {
						pause = min(pause*2, backoff(maxBackoff))
					}
					if !l.tuning.sleep(time.Duration(pause), l.closing) {
						return
					}
					continue
				}
				if l.conns.makeRoom() && pause == 0 {
					pause = backoff(minBackoff)
					continue
				}
			}
			if !l.wait(&pause) {
				return
			}
			continue
		}
		pause = 0
		l.admit(c, tlsCfg)
	}
}

// admit starts to read a connection, or closes it at once when its source has too many
// or when the DoT TLS handshake gate is saturated globally or for its source network.
func (l *Listener) admit(tcp *net.TCPConn, tlsCfg *tls.Config) {
	c := &conn{l: l, tcp: tcp, stream: tcp, slots: make(chan struct{}, l.tuning.pipeline)}
	if a, ok := tcp.RemoteAddr().(*net.TCPAddr); ok {
		ap := a.AddrPort()
		c.peer = plainAddr(ap.Addr())
		c.source = c.peer
		c.port = ap.Port()
	}
	if tlsCfg != nil {
		if l.dotHandshakeGate != nil {
			release, ok := l.dotHandshakeGate.acquire(c.source)
			if !ok {
				c.abort()
				return
			}
			c.handshakeRelease = release
		}
		c.tls = tls.Server(tcp, tlsCfg)
		c.stream = c.tls
	}
	added, evicted := l.conns.add(c)
	if !added {
		if c.handshakeRelease != nil {
			c.handshakeRelease()
		}
		c.abort()
		return
	}
	if evicted {
		msg := "too many TCP connections to the DNS service; closing those longest without use"
		if len(l.dot) > 0 {
			msg = "too many TCP/DoT connections to the DNS service; closing those longest without use"
		}
		l.report(&l.full, log.LevelWarn, msg, log.Int("limit", l.tuning.conns))
	}
	l.producers.Go(c.serve)
}

// handshake runs the TLS server handshake for a DoT connection with a bounded deadline.
// When handshake fails, abrupt is true if the failure was due to a timeout or server shutdown
// (calling for an immediate abort) and false for a TLS protocol rejection (allowing any TLS alert
// already written to flush cleanly).
func (c *conn) handshake() (ok, abrupt bool) {
	if c.handshakeRelease != nil {
		defer c.handshakeRelease()
	}
	c.handshaking.Store(true)
	defer c.handshaking.Store(false)

	timeout := c.l.tuning.handshake
	if timeout <= 0 {
		timeout = c.l.conns.effectiveIdle()
	}
	_ = c.tcp.SetDeadline(c.l.tuning.now().Add(timeout))
	if c.stopping.Load() {
		return false, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := c.tls.HandshakeContext(ctx); err != nil {
		var ne net.Error
		isTimeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (errors.As(err, &ne) && ne.Timeout())
		return false, isTimeout || c.stopping.Load() || c.l.isClosing()
	}
	_ = c.tcp.SetDeadline(time.Time{})
	if c.stopping.Load() {
		return false, true
	}
	return true, false
}

// serve reads messages until the client closes the connection, takes too long, or sends something
// that is not a query. The answers to what was read are still sent.
func (c *conn) serve() {
	if c.tls != nil {
		if ok, abrupt := c.handshake(); !ok {
			if abrupt {
				c.abort()
			} else {
				_ = c.tcp.Close()
			}
			c.l.conns.remove(c)
			return
		}
	} else if c.l.isProxyTrusted(c.peer) {
		_ = c.stream.SetReadDeadline(c.l.tuning.now().Add(c.l.conns.effectiveIdle()))
		stream, client, err := readProxyStream(c.stream, netip.AddrPortFrom(c.source, c.port))
		if err != nil {
			c.abort()
			c.l.conns.remove(c)
			return
		}
		c.stream = stream
		c.source = plainAddr(client.Addr())
		c.port = client.Port()
	}
	for {
		// The limit is for the whole message: it does not start again with each byte.
		// Drops adaptively to tcp_overload_timeout when active connections exceed 50% (F16).
		_ = c.stream.SetReadDeadline(c.l.tuning.now().Add(c.l.conns.effectiveIdle()))
		if c.stopping.Load() { // after the line above, which undoes what stopReading does
			break
		}
		j, ok := c.read()
		if !ok {
			break
		}
		c.l.conns.used(c)
		if c.l.tcpStreamHandler != nil && isXFRMessage(j.msg) {
			if c.transport() == DoT {
				// XoT pipelining & multiplexing (RFC 9103 §7, specs/019, F16, D-0063):
				// run concurrent XFR streams on the same TLS connection using atomic per-frame locking.
				c.slots <- struct{}{}
				c.xfrWG.Add(1)
				msgBuf := j.buf
				msgSlice := j.msg
				go func() {
					defer func() {
						c.l.conns.give(c, msgBuf)
						<-c.slots
						c.xfrWG.Done()
					}()
					c.l.tcpStreamHandler(context.Background(), &lockedFrameWriter{c: c}, msgSlice, c.source, DoT)
				}()
				continue
			}
			// Plain TCP XFR: drain in-flight pipelined replies so XFR frames stay ordered on c.stream.
			for range cap(c.slots) {
				c.slots <- struct{}{}
			}
			c.writeMu.Lock()
			_ = c.stream.SetWriteDeadline(c.l.tuning.now().Add(defaultTransferTimeout))
			c.l.tcpStreamHandler(context.Background(), c.stream, j.msg, c.source, c.transport())
			_ = c.stream.SetWriteDeadline(time.Time{})
			c.writeMu.Unlock()
			for range cap(c.slots) {
				<-c.slots
			}
			c.l.conns.give(c, j.buf)
			continue
		}
		c.slots <- struct{}{}
		j.start = c.l.tuning.now() // not before: the line above may wait for the client to take answers
		if isUpdateMessage(j.msg) {
			tr := c.transport()
			lim := c.l.tcpUpdateLimiter
			dropTally := c.l.dropTally
			if tr == DoT {
				lim = c.l.dotLimiter
				if c.l.dotDropTally != nil {
					dropTally = c.l.dotDropTally
				}
			}
			preCharged, allowed := lim.preAllow(c.source)
			if !allowed {
				j.conn.reply(Reply{}, j.start, dropTally)
				c.l.conns.give(j.conn, j.buf)
				continue
			}
			j.preAllowed = true
			j.preCharged = preCharged
			if !c.l.enqueueTCPUpdate(j) {
				var b [headerLen]byte
				reply := bare(b[:], j.msg, dns.RCodeServFail)
				if !lim.postAllow(c.source, &reply, preCharged) {
					reply = Reply{}
				}
				j.conn.reply(reply, j.start, dropTally)
				c.l.conns.give(j.conn, j.buf)
			}
			continue
		}
		c.l.jobs <- j
	}
	c.xfrWG.Wait()
	for range cap(c.slots) { // until every answer is sent
		c.slots <- struct{}{}
	}
	c.finish()
}

// finish closes the connection after its last answer was written. The system keeps what the client
// did not receive yet, and would go on sending it after a Close, with no limit on how many clients
// do that. So the connection stays in the table until the client has everything, or until it took
// longer than it may: then the system forgets the rest.
func (c *conn) finish() {
	_ = c.tcp.SetWriteDeadline(c.l.tuning.now().Add(c.l.conns.effectiveIdle()))
	if c.tls != nil {
		_ = c.tls.CloseWrite()
	}
	if err := sendRest(c.tcp); err != nil {
		c.abort()
	} else {
		_ = c.tcp.Close()
	}
	c.l.conns.remove(c)
}

// stopReading makes serve end as soon as the answers are sent.
func (c *conn) stopReading() {
	c.stopping.Store(true)
	if c.handshaking.Load() {
		_ = c.tcp.SetDeadline(past)
		return
	}
	_ = c.stream.SetReadDeadline(past)
}

// abort closes the connection without waiting for anything. The system forgets what was not sent:
// for a client that does not read, it would otherwise keep it for minutes. (macOS does not forget it
// when both sides had already closed theirs.)
func (c *conn) abort() {
	_ = c.tcp.SetLinger(0)
	_ = c.tcp.Close()
}

// read reads a message. Only after its header is known to be worth it there is memory for the rest.
func (c *conn) read() (j job, ok bool) {
	if _, err := io.ReadFull(c.stream, c.head[:]); err != nil {
		return job{}, false
	}
	size, header := int(binary.BigEndian.Uint16(c.head[:])), c.head[lengthLen:]
	if size < headerLen {
		return job{}, false
	}
	j.conn = c
	_, err := dns.CheckHeader(header)
	switch {
	case errors.Is(err, dns.ErrFormat):
		// The header is enough for the answer. The rest is read because closing a connection
		// that has something to read may take the answer away from the client.
		if !c.discard(size - headerLen) {
			return job{}, false
		}
		size = headerLen
	case err != nil:
		return job{}, false
	}
	if j.buf = c.l.conns.take(c, size); j.buf == nil {
		return job{}, false
	}
	j.msg = j.buf.data[:size]
	copy(j.msg, header)
	if _, err := io.ReadFull(c.stream, j.msg[headerLen:]); err != nil {
		c.l.conns.give(c, j.buf)
		return job{}, false
	}
	return j, true
}

func (c *conn) discard(n int) bool {
	_, err := io.CopyN(io.Discard, c.stream, int64(n))
	return err == nil
}

// work answers the messages of all TCP and DoT connections. It never waits for a client. The
// answers count in their transport tally when they are sent, which other goroutines do.
func (l *Listener) work(tcpTally, dotTally *tally) {
	buf := make([]byte, dns.MaxMessageLen)
	for j := range l.jobs {
		l.answerConn(buf, j, tcpTally, dotTally)
	}
}

// answerConn answers one TCP or DoT message. For DoT (all messages) and plain TCP DNS UPDATE,
// it applies the per-network rate-limit check so rate-limited clients cannot burn CPU on Unpack,
// TSIG verification, DNSSEC lookups, logging, or DNS UPDATE execution. Plain TCP QUERY messages
// are not rate-limited.
func (l *Listener) answerConn(buf []byte, j job, tcpTally, dotTally *tally) {
	tr := j.conn.transport()
	t := tcpTally
	var lim *limiter
	if tr == DoT {
		if dotTally != nil {
			t = dotTally
		}
		lim = l.dotLimiter
	} else if j.preAllowed {
		lim = l.tcpUpdateLimiter
	}
	var reply Reply
	if lim != nil {
		preCharged, allowed := j.preCharged, j.preAllowed
		if !allowed {
			preCharged, allowed = lim.preAllow(j.conn.source)
		}
		if allowed {
			reply = l.respond(buf, Query{Message: j.msg, Source: j.conn.source, Port: j.conn.port, Transport: tr})
			if reply.Message == nil {
				if preCharged {
					lim.refund(j.conn.source)
				}
			} else if !lim.postAllow(j.conn.source, &reply, preCharged) {
				reply = Reply{}
			}
		}
	} else {
		reply = l.respond(buf, Query{Message: j.msg, Source: j.conn.source, Port: j.conn.port, Transport: tr})
	}
	j.conn.reply(reply, j.start, t)
	l.conns.give(j.conn, j.buf) // not before: the reply may still refer to the message
}

// reply gives an answer to be sent, for a message that came at start.
func (c *conn) reply(r Reply, start time.Time, t *tally) {
	// After something that is not a query, nothing good is to be expected, and each malformed
	// message costs the client a new connection.
	if r.Message == nil || r.RCode == dns.RCodeFormErr {
		c.stopReading()
	}
	a := job{conn: c, tally: t, typ: r.Type, rcode: r.RCode, flags: msgFlagsByte(r.Message)}
	if size := lengthLen + len(r.Message); r.Message != nil && len(r.Message) <= dns.MaxMessageLen {
		a.buf = c.l.conns.take(c, size)
	}
	if a.buf == nil {
		<-c.slots
		return
	}
	a.msg = binary.BigEndian.AppendUint16(a.buf.data[:0], uint16(len(r.Message))) //nolint:gosec // it was compared above
	a.msg = append(a.msg, r.Message...)
	a.took = c.l.tuning.now().Sub(start)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.answers = append(c.answers, a)
	if !c.sending {
		c.sending = true
		go c.send() // serve waits for it
	}
}

// send sends the queued answers using coalesced writev (net.Buffers) on TCP and per-answer
// writeMu-serialized writes on DoT or non-TCPConns (RFC 7766 §8; specs/005, F16, D-0063).
func (c *conn) send() {
	var batch []job
	var bufs net.Buffers
	for {
		c.mu.Lock()
		if len(c.answers) == 0 {
			c.answers, c.sending = nil, false
			c.mu.Unlock()
			return
		}
		batch = append(batch[:0], c.answers...)
		c.answers = c.answers[:0]
		c.mu.Unlock()

		var err error
		sent := 0
		if tcpConn, ok := c.stream.(*net.TCPConn); ok {
			c.writeMu.Lock()
			_ = tcpConn.SetWriteDeadline(c.l.tuning.now().Add(c.l.conns.effectiveIdle() * time.Duration(len(batch))))
			bufs = bufs[:0]
			for i := range batch {
				bufs = append(bufs, batch[i].msg)
			}
			_, err = bufs.WriteTo(tcpConn)
			c.writeMu.Unlock()
			if err == nil {
				sent = len(batch)
			}
		} else {
			for i := range batch {
				c.writeMu.Lock()
				_ = c.stream.SetWriteDeadline(c.l.tuning.now().Add(c.l.conns.effectiveIdle()))
				_, err = c.stream.Write(batch[i].msg)
				c.writeMu.Unlock()
				if err != nil {
					break
				}
				sent++
			}
		}

		for i := range sent {
			batch[i].tally.add(batch[i].typ, batch[i].rcode, batch[i].took)
			batch[i].tally.addFlags(batch[i].flags)
		}
		if err != nil {
			if sent < len(batch) && batch[sent].tally != nil {
				batch[sent].tally.txErrors.Add(1)
			}
			c.abort() // the other answers fail at once
			c.l.conns.remove(c)
		}
		for i := range batch {
			c.l.conns.give(c, batch[i].buf)
			<-c.slots
		}
	}
}

// connTable has the connections, until the system has nothing more to send to their clients, and the
// memory that they take. Who holds connections open does not keep the others out (RFC 7766, section
// 6.2.3): without room for a new one, the one that sent no whole message for the longest is closed.
// Without memory, it is the one that takes the most.
type connTable struct {
	tuning tuning

	overloaded atomic.Bool // true when active connections exceed 50% of tuning.conns (F16)

	mu      sync.Mutex
	conns   list.List // of *conn, the longest without use first
	sources map[netip.Prefix]int
	held    int
	stopped bool
	refused uint64
	evicted uint64
}

func newConnTable(t tuning) *connTable {
	return &connTable{tuning: t, sources: make(map[netip.Prefix]int)}
}

// effectiveIdle returns the normal idle timeout, or tuning.overloadIdle when active TCP/DoT
// connections exceed 50% of tuning.conns (specs/005, F16, D-0063).
func (t *connTable) effectiveIdle() time.Duration {
	if t.overloaded.Load() && t.tuning.overloadIdle > 0 && t.tuning.overloadIdle < t.tuning.idle {
		return t.tuning.overloadIdle
	}
	return t.tuning.idle
}

// connSource returns what counts as one source of connections. Many clients may share an IPv4 /24,
// and each address has its own limit. One client has a whole network of IPv6 addresses.
func connSource(a netip.Addr) netip.Prefix { return sourceNetwork(a, 32) }

// dotHandshakeGate bounds concurrent DoT TLS handshakes both globally (maxTotal, default
// dotMaxConcurrentHandshakes) and per source network (maxPerSource, default
// dotMaxHandshakesPerSource, grouped with connSource: /32 IPv4, /56 IPv6).
type dotHandshakeGate struct {
	mu           sync.Mutex
	maxTotal     int
	maxPerSource int
	total        int
	perSource    map[netip.Prefix]int
}

func newDoTHandshakeGate(maxTotal, maxPerSource int) *dotHandshakeGate {
	if maxTotal <= 0 {
		maxTotal = dotMaxConcurrentHandshakes
	}
	if maxPerSource <= 0 {
		maxPerSource = dotMaxHandshakesPerSource
	}
	return &dotHandshakeGate{
		maxTotal:     maxTotal,
		maxPerSource: maxPerSource,
		perSource:    make(map[netip.Prefix]int),
	}
}

// acquire reserves a DoT handshake slot for source, returning an idempotent release function
// and true on success, or (nil, false) when either the global or per-source limit is reached.
func (g *dotHandshakeGate) acquire(source netip.Addr) (release func(), ok bool) {
	key := connSource(plainAddr(source))
	g.mu.Lock()
	if g.total >= g.maxTotal || g.perSource[key] >= g.maxPerSource {
		g.mu.Unlock()
		return nil, false
	}
	g.total++
	g.perSource[key]++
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
			g.mu.Unlock()
		})
	}, true
}

// add puts a connection in the table, closing another one if there is no room.
func (t *connTable) add(c *conn) (added, evicted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	source := connSource(c.peer)
	if t.stopped {
		return false, false
	}
	if t.sources[source] >= t.tuning.perSource && (c.l == nil || !c.l.isProxyTrusted(c.peer)) {
		t.refused++
		return false, false
	}
	if t.conns.Len() >= t.tuning.conns {
		evicted = t.evict(t.conns.Front())
	}
	t.sources[source]++
	c.place = t.conns.PushBack(c)
	t.overloaded.Store(t.tuning.conns > 0 && t.conns.Len() > t.tuning.conns/2)
	return true, evicted
}

// makeRoom closes the connection that has been longest without use, and reports whether there was
// one.
func (t *connTable) makeRoom() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.evict(t.conns.Front())
}

// evict closes a connection of the table. It does not block.
func (t *connTable) evict(e *list.Element) bool {
	if e == nil {
		return false
	}
	if c, ok := e.Value.(*conn); ok {
		t.drop(c)
		c.abort()
		t.evicted++
	}
	return true
}

// largest returns the connection that takes the most memory; of several, the longest without use.
func (t *connTable) largest() (found *list.Element) {
	most := 0
	for e := t.conns.Front(); e != nil; e = e.Next() {
		if c, ok := e.Value.(*conn); ok && c.held > most {
			found, most = e, c.held
		}
	}
	return found
}

// drop takes a connection that is in the table out of it.
func (t *connTable) drop(c *conn) {
	t.conns.Remove(c.place)
	c.place = nil
	t.held -= c.held
	c.held = 0
	source := connSource(c.peer)
	if t.sources[source]--; t.sources[source] == 0 {
		delete(t.sources, source)
	}
	t.overloaded.Store(t.tuning.conns > 0 && t.conns.Len() > t.tuning.conns/2)
}

func (t *connTable) remove(c *conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.place != nil {
		t.drop(c)
	}
}

// used says that a whole message came, which is what counts as use.
func (t *connTable) used(c *conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.place != nil {
		t.conns.MoveToBack(c.place)
	}
}

// take returns a buffer for n bytes of a connection, or nil if the connection is closed. It closes
// others when the buffers of all have too many bytes.
func (t *connTable) take(c *conn, n int) *buffer {
	class := bufferFor(n)
	if !t.hold(c, buffers[class].size) {
		return nil
	}
	return newBuffer(class)
}

func (t *connTable) hold(c *conn, n int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c.place == nil {
		return false
	}
	c.held += n
	t.held += n
	for t.held > t.tuning.held && t.evict(t.largest()) {
	}
	return c.place != nil
}

// give takes a buffer back. Nothing may use it after that.
func (t *connTable) give(c *conn, b *buffer) {
	t.mu.Lock()
	if c.place != nil {
		c.held -= len(b.data)
		t.held -= len(b.data)
	}
	t.mu.Unlock()
	buffers[b.class].pool.Put(b)
}

// stop makes every connection end after the answers in progress, and refuses new ones.
func (t *connTable) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	t.each((*conn).stopReading)
}

// abortAll closes every connection.
func (t *connTable) abortAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.each((*conn).abort)
}

func (t *connTable) each(f func(*conn)) {
	for e := t.conns.Front(); e != nil; e = e.Next() {
		if c, ok := e.Value.(*conn); ok {
			f(c)
		}
	}
}

func (t *connTable) stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stats{Connections: t.conns.Len(), ConnectionsRefused: t.refused, ConnectionsEvicted: t.evicted}
}
