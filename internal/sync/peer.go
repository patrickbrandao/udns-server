package sync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type applyItem struct {
	batch         *store.Batch
	batchBytes    int64
	snapshotSpool *store.SnapshotSpool
	releaseSnap   func()
}

type snapshotRecvState struct {
	spool    *store.SnapshotSpool
	release  func()
	expected int
	bytes    int64
}

func (s *snapshotRecvState) close() {
	if s == nil {
		return
	}
	if s.spool != nil {
		_ = s.spool.Close()
		s.spool = nil
	}
	if s.release != nil {
		s.release()
		s.release = nil
	}
	s.expected = 0
	s.bytes = 0
}

type sentBatchKey struct {
	origin store.ServerID
	seq    uint64
}

// outFrame pairs an outbound wire frame with whether it belongs to a snapshot stream so
// snapshot backpressure and dedicated control headroom are accounted independently.
type outFrame struct {
	data     []byte
	snapshot bool
}

// peerConn manages one authenticated TLS 1.3 connection to a single remote server.
type peerConn struct {
	engine     *Engine
	rawConn    net.Conn
	tlsConn    *tls.Conn
	outbound   bool
	dialedAddr string

	peerID       store.ServerID
	initiator    store.ServerID
	protoVersion int
	secretHash   secretDigest

	ctx    context.Context
	cancel context.CancelFunc

	out            chan outFrame
	outMu          sync.Mutex
	outSnapBytes   int64
	outSnapSlots   int
	outCtrlBytes   int64
	outCtrlSlots   int
	outWait        chan struct{}
	errCloseCh     chan []byte
	writeDone      chan struct{}
	syncNotify     chan struct{}
	applyCh        chan applyItem
	inboundSnapSem chan struct{}
	applyMu        sync.Mutex
	applyBytes     int64
	applyWait      chan struct{}

	closeOnce sync.Once
	dropOnce  sync.Once
	wg        sync.WaitGroup

	mu                  sync.Mutex
	hasPeerHave         bool
	peerWaiting         bool
	peerHave            map[store.ServerID]uint64
	peerMissing         []store.Version
	peerMissingPrev     map[store.Version]struct{}
	peerMissingCycle    map[store.Version]struct{}
	peerMissingLast     store.Version
	missingCursor       store.Version
	sentSeq             map[store.ServerID]uint64
	sentAt              map[sentBatchKey]time.Duration
	resentPrivate       map[store.Version]bool
	snapshotSent        bool
	snapOmittedForProto bool
	compatSnapClocks    map[store.ServerID]store.Version
	snapshotTarget      map[store.ServerID]uint64
	pendingPings        map[int64]time.Duration
	lastServed          []servedKey
	lastPublished       []servedKey
	closed              bool
	closedForAuth       atomic.Bool
	peerRemovedUs       atomic.Bool
	hadProgress         atomic.Bool
	protocolFailure     atomic.Bool
}

func newPeerConn(
	engine *Engine,
	rawConn net.Conn,
	tlsConn *tls.Conn,
	outbound bool,
	dialedAddr string,
	peerID store.ServerID,
	protoVersion int,
	secretHash secretDigest,
	peerWaiting bool,
) *peerConn {
	ctx, cancel := context.WithCancel(engine.ctx)
	initiator := peerID
	if outbound {
		initiator = engine.selfID
	}
	return &peerConn{
		engine:         engine,
		rawConn:        rawConn,
		tlsConn:        tlsConn,
		outbound:       outbound,
		dialedAddr:     dialedAddr,
		peerID:         peerID,
		initiator:      initiator,
		protoVersion:   protoVersion,
		secretHash:     secretHash,
		ctx:            ctx,
		cancel:         cancel,
		out:            make(chan outFrame, engine.opts.OutboundQueue),
		errCloseCh:     make(chan []byte, 1),
		writeDone:      make(chan struct{}),
		syncNotify:     make(chan struct{}, 1),
		applyCh:        make(chan applyItem, maxApplyBatchGroup),
		inboundSnapSem: make(chan struct{}, 1),
		peerWaiting:    peerWaiting,
		peerHave:       map[store.ServerID]uint64{},
		sentSeq:        map[store.ServerID]uint64{},
		sentAt:         map[sentBatchKey]time.Duration{},
		resentPrivate:  map[store.Version]bool{},
		pendingPings:   map[int64]time.Duration{},
	}
}

// close shuts down the connection and all its goroutines.
func (c *peerConn) close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.peerMissing = nil
		clear(c.peerMissingPrev)
		clear(c.peerMissingCycle)
		c.peerMissingLast = store.Version{}
		c.mu.Unlock()
		c.cancel()
		if c.rawConn != nil {
			_ = c.rawConn.Close()
		}
		_ = c.tlsConn.Close()
	})
}

// closeWithError queues an error frame to writeLoop (preserving single-writer safety on tlsConn)
// and closes the connection after the error is flushed or a brief grace elapses.
func (c *peerConn) closeWithError(code, detail string) {
	if code != errCodeDuplicateConnection {
		c.protocolFailure.Store(true)
	}
	if frame, err := encodeFrame(msgTypeError, msgError{Code: code, Detail: detail}); err == nil {
		select {
		case c.errCloseCh <- frame:
			timer := time.NewTimer(250 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-c.writeDone:
			case <-timer.C:
			}
		default:
		}
	}
	c.close()
}

// dropSlow closes the connection immediately when its bounded outbound queue fills (specs/008:110-113).
func (c *peerConn) dropSlow() {
	c.dropOnce.Do(func() {
		c.engine.slowPeerDrops.Add(1)
		c.engine.logWarn("dropping slow sync peer: outbound queue full",
			ulog.String("peer_id", c.peerID.String()),
			ulog.Int("queue_capacity", cap(c.out)),
		)
		c.close()
	})
}

func (c *peerConn) outLimits() (outMax, headroomBytes, snapMaxBytes int64, outCap, headroomSlots, snapMaxSlots int) {
	outMax = c.engine.outboundMaxBytes()
	headroomBytes = max(outMax/4, 2<<20)
	if headroomBytes >= outMax {
		headroomBytes = outMax / 4
	}
	snapMaxBytes = max(int64(1), outMax-headroomBytes)

	outCap = cap(c.out)
	headroomSlots = min(16, outCap/4)
	snapMaxSlots = max(1, outCap-headroomSlots)
	return
}

func (c *peerConn) tryReserveOut(n int64) bool {
	outMax, headroomBytes, _, outCap, headroomSlots, _ := c.outLimits()
	c.outMu.Lock()
	defer c.outMu.Unlock()
	totalBytes := c.outSnapBytes + c.outCtrlBytes
	totalSlots := c.outSnapSlots + c.outCtrlSlots
	if totalSlots >= outCap {
		return false
	}
	// Allow control/non-snapshot frames either within the full queue budget or inside
	// their dedicated headroom even if an oversized snapshot chunk is currently in flight.
	fitsTotal := (totalBytes == 0 && totalSlots == 0) || totalBytes+n <= outMax
	fitsHeadroom := c.outCtrlBytes+n <= headroomBytes && c.outCtrlSlots < headroomSlots
	if fitsTotal || fitsHeadroom {
		c.outCtrlBytes += n
		c.outCtrlSlots++
		return true
	}
	return false
}

// tryReserveSnapshotOut reserves outbound byte and slot capacity for a snapshot chunk while
// preserving dedicated headroom (at least 25% / 2 MiB and up to 16 channel slots) so control
// frames (ping, pong, have) never trigger dropSlow during sustained large snapshot transfers.
func (c *peerConn) tryReserveSnapshotOut(n int64) (bool, <-chan struct{}) {
	_, _, snapMaxBytes, outCap, _, snapMaxSlots := c.outLimits()

	c.outMu.Lock()
	defer c.outMu.Unlock()
	totalSlots := c.outSnapSlots + c.outCtrlSlots
	if totalSlots < outCap &&
		((c.outSnapBytes == 0 && c.outSnapSlots == 0) ||
			(c.outSnapBytes+n <= snapMaxBytes && c.outSnapSlots < snapMaxSlots)) {
		c.outSnapBytes += n
		c.outSnapSlots++
		return true, nil
	}
	if c.outWait == nil {
		c.outWait = make(chan struct{})
	}
	return false, c.outWait
}

func (c *peerConn) releaseOut(n int64, snapshot bool) {
	c.outMu.Lock()
	if snapshot {
		if n > 0 {
			c.outSnapBytes = max(0, c.outSnapBytes-n)
		}
		if c.outSnapSlots > 0 {
			c.outSnapSlots--
		}
	} else {
		if n > 0 {
			c.outCtrlBytes = max(0, c.outCtrlBytes-n)
		}
		if c.outCtrlSlots > 0 {
			c.outCtrlSlots--
		}
	}
	if c.outWait != nil {
		close(c.outWait)
		c.outWait = nil
	}
	c.outMu.Unlock()
}

func (c *peerConn) reserveApplyBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	limit := c.engine.applyMaxBytes()
	for {
		select {
		case <-c.ctx.Done():
			return false
		default:
		}
		c.applyMu.Lock()
		if c.applyBytes == 0 || c.applyBytes+n <= limit {
			c.applyBytes += n
			c.applyMu.Unlock()
			return true
		}
		if c.applyWait == nil {
			c.applyWait = make(chan struct{})
		}
		waitCh := c.applyWait
		c.applyMu.Unlock()

		select {
		case <-waitCh:
		case <-c.ctx.Done():
			return false
		}
	}
}

func (c *peerConn) releaseApplyBytes(n int64) {
	if n <= 0 {
		return
	}
	c.applyMu.Lock()
	c.applyBytes -= n
	if c.applyBytes < 0 {
		c.applyBytes = 0
	}
	if c.applyWait != nil {
		close(c.applyWait)
		c.applyWait = nil
	}
	c.applyMu.Unlock()
}

// enqueue places a pre-encoded frame onto the bounded outbound queue without ever blocking.
// If the queue is full (by frame count or aggregate byte budget), the connection is dropped
// immediately as a slow peer.
func (c *peerConn) enqueue(frame []byte) bool {
	select {
	case <-c.ctx.Done():
		return false
	default:
	}
	size := int64(len(frame))
	if !c.tryReserveOut(size) {
		c.dropSlow()
		return false
	}
	select {
	case c.out <- outFrame{data: frame}:
		return true
	case <-c.ctx.Done():
		c.releaseOut(size, false)
		return false
	default:
		c.releaseOut(size, false)
		c.dropSlow()
		return false
	}
}

// enqueueSnapshot queues a snapshot chunk, allowing backpressure up to ReadTimeout while
// reserving dedicated byte and slot headroom for control frames (ping, pong, have) so healthy
// slow links stream large snapshots without false slow-peer drops while stalled peers still drop.
func (c *peerConn) enqueueSnapshot(frame []byte) bool {
	size := int64(len(frame))
	var timer *time.Timer
	var timerC <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	ensureTimer := func() <-chan time.Time {
		if timer == nil {
			d := c.engine.opts.ReadTimeout
			if d <= 0 {
				d = c.engine.opts.PingInterval
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		return timerC
	}

	for {
		select {
		case <-c.ctx.Done():
			return false
		default:
		}
		ok, waitCh := c.tryReserveSnapshotOut(size)
		if ok {
			break
		}
		select {
		case <-waitCh:
		case <-c.ctx.Done():
			return false
		case <-ensureTimer():
			c.dropSlow()
			return false
		}
	}

	of := outFrame{data: frame, snapshot: true}
	select {
	case c.out <- of:
		return true
	case <-c.ctx.Done():
		c.releaseOut(size, true)
		return false
	default:
	}
	select {
	case c.out <- of:
		return true
	case <-c.ctx.Done():
		c.releaseOut(size, true)
		return false
	case <-ensureTimer():
		c.releaseOut(size, true)
		c.dropSlow()
		return false
	}
}

func (c *peerConn) notifySync() {
	select {
	case c.syncNotify <- struct{}{}:
	default:
	}
}

func (c *peerConn) sendHave(ctx context.Context) bool {
	c.mu.Lock()
	after := c.missingCursor
	c.mu.Unlock()

	have, nextCursor, err := c.engine.buildHave(ctx, after)
	if err != nil {
		if ctx.Err() == nil && c.ctx.Err() == nil {
			c.protocolFailure.Store(true)
			c.engine.logError("failed to build have summary for sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.close()
		}
		return false
	}
	frame, err := encodeFrame(msgTypeHave, have)
	if err != nil {
		if ctx.Err() == nil && c.ctx.Err() == nil {
			c.protocolFailure.Store(true)
			c.engine.logError("failed to encode have frame for sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.close()
		}
		return false
	}
	c.mu.Lock()
	c.missingCursor = nextCursor
	c.lastServed = slices.Clone(have.Served)
	if have.Published != nil {
		c.lastPublished = slices.Clone(*have.Published)
	} else {
		c.lastPublished = nil
	}
	c.mu.Unlock()
	return c.enqueue(frame)
}

func (c *peerConn) run(ctx context.Context) {
	c.wg.Add(3)
	go c.writeLoop()
	go c.syncLoop()
	go c.applyLoop(ctx)

	c.wg.Add(1)
	go c.pingLoop()

	// Send initial have immediately upon connecting.
	c.sendHave(ctx)

	c.readLoop()
	c.close()
	c.wg.Wait()
	c.drainOutQueue()
	c.drainApplyQueue()
}

func (c *peerConn) drainOutQueue() {
	for {
		select {
		case frame := <-c.out:
			n := int64(len(frame.data))
			clear(frame.data)
			c.releaseOut(n, frame.snapshot)
		default:
			return
		}
	}
}

func (c *peerConn) writeLoop() {
	defer c.wg.Done()
	defer close(c.writeDone)
	defer c.drainOutQueue()
	for {
		select {
		case frame := <-c.errCloseCh:
			_ = c.tlsConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_ = writeAll(c.tlsConn, frame)
			c.close()
			return
		case <-c.ctx.Done():
			return
		case frame := <-c.out:
			n := int64(len(frame.data))
			select {
			case errFrame := <-c.errCloseCh:
				clear(frame.data)
				c.releaseOut(n, frame.snapshot)
				_ = c.tlsConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				_ = writeAll(c.tlsConn, errFrame)
				c.close()
				return
			default:
			}
			_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.engine.opts.ReadTimeout))
			err := writeAll(c.tlsConn, frame.data)
			clear(frame.data)
			c.releaseOut(n, frame.snapshot)
			if err != nil {
				c.close()
				return
			}
		}
	}
}

func (c *peerConn) pingLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.engine.opts.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			nowMS := c.engine.opts.Now().UnixMilli()
			runNow := c.engine.opts.Running()
			c.mu.Lock()
			// Cap pendingPings map so missed replies cannot grow unbounded.
			if len(c.pendingPings) > 16 {
				clear(c.pendingPings)
			}
			c.pendingPings[nowMS] = runNow
			c.mu.Unlock()

			frame, err := encodeFrame(msgTypePing, msgPing{TimeMS: nowMS})
			if err == nil && !c.enqueue(frame) {
				return
			}

			// Publish current summary, served DNSSEC keys, and paginated missing_private list
			// so peers receive real summary confirmations (for server.Group.Received/Served)
			// rather than relying on ping replies.
			if !c.sendHave(c.ctx) {
				return
			}
		}
	}
}

func (c *peerConn) readLoop() {
	var snap snapshotRecvState
	defer snap.close()
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}
		_ = c.tlsConn.SetReadDeadline(time.Now().Add(c.engine.opts.ReadTimeout))
		env, frameSize, err := readFrame(c.tlsConn)
		if err != nil {
			if c.ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.engine.logDebug("sync peer read ended",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Err(err),
				)
			}
			return
		}
		if !c.handleMessage(&env, frameSize, &snap) {
			snap.close()
			return
		}
	}
}

func (c *peerConn) handleMessage(env *wireEnvelope, frameSize int, snap *snapshotRecvState) bool {
	switch env.Type {
	case msgTypeHave:
		var msg msgHave
		if err := json.Unmarshal(env.Body, &msg); err != nil {
			c.closeWithError(errCodeProtocolError, "invalid have message")
			return false
		}
		return c.handleHave(msg)

	case msgTypeBatch:
		if !c.engine.store.FirstCopyDone() {
			// Ignore incremental batches until the initial snapshot copy finishes (specs/008:26-27).
			clear(env.Body)
			env.Body = nil
			return true
		}
		rawBody := env.Body
		env.Body = nil
		b, err := store.UnmarshalWireBatch(rawBody)
		clear(rawBody)
		if err != nil {
			c.engine.invalidBatches.Add(1)
			c.engine.logWarn("invalid wire batch from sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.closeWithError(errCodeProtocolError, "invalid wire batch")
			return false
		}
		size64 := int64(frameSize)
		if !c.reserveApplyBytes(size64) {
			clearSyncBatchPrivate(&b)
			return false
		}
		select {
		case c.applyCh <- applyItem{batch: &b, batchBytes: size64}:
			return true
		case <-c.ctx.Done():
			clearSyncBatchPrivate(&b)
			c.releaseApplyBytes(size64)
			return false
		}

	case msgTypeSnapshot:
		rawBody := env.Body
		env.Body = nil
		defer clear(rawBody)
		chunk, err := store.UnmarshalWireSnapshot(rawBody)
		if err != nil {
			snap.close()
			c.engine.logError("invalid wire snapshot chunk from sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.engine.recordSnapshotFailed(c.peerID, "A synchronization snapshot chunk from peer could not be decoded. The server log has the cause.")
			c.closeWithError(errCodeProtocolError, "invalid wire snapshot")
			return false
		}
		defer store.ClearSnapshotChunk(&chunk)

		maxChunks := c.engine.snapshotMaxChunks()
		maxBytes := c.engine.snapshotMaxBytes()
		size64 := int64(frameSize)

		if chunk.Start {
			if chunk.Seq != 0 {
				snap.close()
				c.engine.logError("rejected snapshot start chunk with non-zero sequence",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("seq", chunk.Seq),
				)
				c.engine.recordSnapshotFailed(c.peerID, "A synchronization snapshot started with an invalid sequence number. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot start chunk must have seq 0")
				return false
			}
			if maxChunks < 1 || size64 > maxBytes {
				snap.close()
				c.engine.logError("rejected snapshot stream exceeding maximum size",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("chunks", 1),
					ulog.Int64("bytes", size64),
					ulog.Int("max_chunks", maxChunks),
					ulog.Int64("max_bytes", maxBytes),
				)
				c.engine.recordSnapshotFailed(c.peerID, "A synchronization snapshot exceeded the maximum allowed size. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot stream exceeds maximum size")
				return false
			}
			snap.close()
			// Cap concurrent inbound snapshot spools (1 per peer + global engine bound) so
			// backpressure prevents unbounded FD/disk staging from rapid repeated snapshots.
			select {
			case c.inboundSnapSem <- struct{}{}:
			case <-c.ctx.Done():
				return false
			}
			if !c.engine.acquireInboundSnapshot(c.ctx) {
				<-c.inboundSnapSem
				return false
			}
			var releaseOnce sync.Once
			releaseSnap := func() {
				releaseOnce.Do(func() {
					c.engine.releaseInboundSnapshot()
					<-c.inboundSnapSem
				})
			}
			sp, err := c.engine.store.NewSnapshotSpool()
			if err != nil {
				releaseSnap()
				c.engine.logError("failed to create snapshot staging file",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Err(err),
				)
				c.engine.recordSnapshotFailed(c.peerID, "Failed to stage a synchronization snapshot on disk. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot staging failed")
				return false
			}
			if err := sp.WriteWire(rawBody); err != nil {
				_ = sp.Close()
				releaseSnap()
				c.engine.logError("failed to write snapshot chunk to staging file",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("seq", chunk.Seq),
					ulog.Err(err),
				)
				c.engine.recordSnapshotFailed(c.peerID, "Failed to stage a synchronization snapshot on disk. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot staging failed")
				return false
			}
			snap.spool = sp
			snap.release = releaseSnap
			snap.expected = 1
			snap.bytes = size64
		} else {
			if snap.spool == nil || chunk.Seq != snap.expected {
				expected := snap.expected
				snap.close()
				c.engine.logError("rejected out-of-order snapshot chunk from sync peer",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("seq", chunk.Seq),
					ulog.Int("expected", expected),
				)
				c.engine.recordSnapshotFailed(c.peerID, "A synchronization snapshot arrived out of order. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "out-of-order snapshot chunk")
				return false
			}
			if snap.spool.Count() >= maxChunks || snap.bytes+size64 > maxBytes {
				chunks := snap.spool.Count() + 1
				totalBytes := snap.bytes + size64
				snap.close()
				c.engine.logError("rejected snapshot stream exceeding maximum size",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("chunks", chunks),
					ulog.Int64("bytes", totalBytes),
					ulog.Int("max_chunks", maxChunks),
					ulog.Int64("max_bytes", maxBytes),
				)
				c.engine.recordSnapshotFailed(c.peerID, "A synchronization snapshot exceeded the maximum allowed size. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot stream exceeds maximum size")
				return false
			}
			if err := snap.spool.WriteWire(rawBody); err != nil {
				snap.close()
				c.engine.logError("failed to write snapshot chunk to staging file",
					ulog.String("peer_id", c.peerID.String()),
					ulog.Int("seq", chunk.Seq),
					ulog.Err(err),
				)
				c.engine.recordSnapshotFailed(c.peerID, "Failed to stage a synchronization snapshot on disk. The server log has the cause.")
				c.closeWithError(errCodeProtocolError, "snapshot staging failed")
				return false
			}
			snap.expected++
			snap.bytes += size64
		}
		if chunk.End {
			done := snap.spool
			rel := snap.release
			snap.spool = nil
			snap.release = nil
			snap.expected = 0
			snap.bytes = 0
			select {
			case c.applyCh <- applyItem{snapshotSpool: done, releaseSnap: rel}:
				return true
			case <-c.ctx.Done():
				_ = done.Close()
				if rel != nil {
					rel()
				}
				return false
			}
		}
		return true

	case msgTypePing:
		var msg msgPing
		if err := json.Unmarshal(env.Body, &msg); err != nil {
			c.closeWithError(errCodeProtocolError, "invalid ping message")
			return false
		}
		return c.handlePing(msg)

	case msgTypeError:
		var msg msgError
		_ = json.Unmarshal(env.Body, &msg)
		if msg.Code == errCodeServerRemoved {
			c.peerRemovedUs.Store(true)
		}
		if msg.Code != errCodeDuplicateConnection {
			c.protocolFailure.Store(true)
		}
		c.engine.handlePeerError(c.peerID, msg)
		return false

	default:
		c.closeWithError(errCodeProtocolError, "unexpected message type: "+env.Type)
		return false
	}
}

func (c *peerConn) handlePing(msg msgPing) bool {
	c.engine.checkClockSkew(c.peerID, "", msg.TimeMS)
	if !msg.IsReply {
		reply := msgPing{
			TimeMS:  c.engine.opts.Now().UnixMilli(),
			EchoMS:  msg.TimeMS,
			IsReply: true,
		}
		frame, err := encodeFrame(msgTypePing, reply)
		if err != nil {
			return false
		}
		return c.enqueue(frame)
	}
	// Reply to our ping: compute RTT and update lag if no newer batch lag.
	c.mu.Lock()
	sentAt, ok := c.pendingPings[msg.EchoMS]
	if ok {
		delete(c.pendingPings, msg.EchoMS)
	}
	c.mu.Unlock()
	if ok {
		rtt := max(c.engine.opts.Running()-sentAt, 0)
		ms := uint64(rtt / time.Millisecond)
		c.engine.updatePeerLag(c.peerID, ms)
	}
	c.engine.touchPeerServed(c.peerID)
	return true
}

func (c *peerConn) handleHave(msg msgHave) bool {
	parsed := make(map[store.ServerID]uint64, len(msg.Summary))
	for idStr, seq := range msg.Summary {
		id, err := store.ParseServerID(idStr)
		if err != nil || id == 0 {
			c.closeWithError(errCodeProtocolError, "invalid server id in have summary")
			return false
		}
		parsed[id] = seq
	}
	var missing []store.Version
	if len(msg.MissingPrivate) > 0 {
		limit := min(len(msg.MissingPrivate), maxMissingPrivatePerMsg)
		missing = make([]store.Version, 0, limit)
		for _, vStr := range msg.MissingPrivate[:limit] {
			v, err := store.ParseVersion(vStr)
			if err != nil {
				c.closeWithError(errCodeProtocolError, "invalid version in missing_private")
				return false
			}
			missing = append(missing, v)
		}
	}

	nowRun := c.engine.opts.Running()
	var measuredLag *uint64

	c.mu.Lock()
	c.hasPeerHave = true
	c.peerHave = maps.Clone(parsed)
	c.peerMissing = missing
	c.updatePeerMissingTrackedLocked(missing)
	c.peerWaiting = msg.Waiting
	if c.snapshotSent && c.snapshotTarget != nil && !msg.Waiting && summaryReached(parsed, c.snapshotTarget) {
		c.snapshotSent = false
		c.snapshotTarget = nil
	}
	for orig, seq := range parsed {
		if c.sentSeq[orig] < seq {
			c.sentSeq[orig] = seq
		}
	}
	for k, sentAt := range c.sentAt {
		if parsed[k.origin] >= k.seq {
			lag := max(nowRun-sentAt, 0)
			ms := uint64(lag / time.Millisecond)
			measuredLag = &ms
			delete(c.sentAt, k)
		}
	}
	c.mu.Unlock()

	c.engine.recordPeerHave(c.peerID, parsed, msg.State, msg.Waiting, msg.Served, msg.Published, measuredLag)
	if c.engine.store.FirstCopyDone() && !msg.Waiting {
		c.hadProgress.Store(true)
	}
	c.notifySync()
	return true
}

// updatePeerMissingTrackedLocked accumulates paginated MissingPrivate versions across full
// rotation cycles (bounded by maxPeerMissingTracked) so PeerMissingPrivate protects every
// requested version even when a peer has more than maxMissingPrivatePerMsg (256) entries,
// while pruning resolved versions once a full cycle completes or the peer reports none.
func (c *peerConn) updatePeerMissingTrackedLocked(missing []store.Version) {
	if len(missing) == 0 {
		clear(c.peerMissingPrev)
		clear(c.peerMissingCycle)
		c.peerMissingLast = store.Version{}
		return
	}

	var pageMin, pageMax store.Version
	for _, v := range missing {
		if v.IsZero() {
			continue
		}
		if pageMin.IsZero() || v.Less(pageMin) {
			pageMin = v
		}
		if pageMax.IsZero() || pageMax.Less(v) {
			pageMax = v
		}
	}
	if pageMin.IsZero() {
		clear(c.peerMissingPrev)
		clear(c.peerMissingCycle)
		c.peerMissingLast = store.Version{}
		return
	}

	// Cursor wrapped around to an earlier version (exact multiple of page size or early wrap):
	// promote the just-finished cycle so versions absent from it are pruned.
	if !c.peerMissingLast.IsZero() && !c.peerMissingLast.Less(pageMin) {
		c.peerMissingPrev = c.peerMissingCycle
		c.peerMissingCycle = nil
		c.peerMissingLast = store.Version{}
	}

	if c.peerMissingCycle == nil {
		c.peerMissingCycle = make(map[store.Version]struct{}, min(len(missing), maxPeerMissingTracked))
	}
	for _, v := range missing {
		if v.IsZero() {
			continue
		}
		if _, exists := c.peerMissingCycle[v]; exists {
			continue
		}
		if len(c.peerMissingCycle) >= maxPeerMissingTracked {
			break
		}
		c.peerMissingCycle[v] = struct{}{}
	}

	if len(missing) < maxMissingPrivatePerMsg {
		// Short page marks the end of the pagination cycle (or a single-page full set).
		c.peerMissingPrev = c.peerMissingCycle
		c.peerMissingCycle = nil
		c.peerMissingLast = store.Version{}
		return
	}

	c.peerMissingLast = pageMax
}

func summaryReached(have, target map[store.ServerID]uint64) bool {
	for orig, seq := range target {
		if have[orig] < seq {
			return false
		}
	}
	return true
}

func clearSyncBatchPrivate(b *store.Batch) {
	if b == nil {
		return
	}
	for i := range b.Changes {
		clear(b.Changes[i].Private)
		b.Changes[i].Private = nil
	}
}

func (c *peerConn) drainApplyQueue() {
	for {
		select {
		case item := <-c.applyCh:
			if item.snapshotSpool != nil {
				_ = item.snapshotSpool.Close()
			}
			if item.releaseSnap != nil {
				item.releaseSnap()
			}
			if item.batch != nil {
				clearSyncBatchPrivate(item.batch)
			}
			if item.batchBytes > 0 {
				c.releaseApplyBytes(item.batchBytes)
			}
		default:
			return
		}
	}
}

// flushPendingSnapshots commits any complete disk-staged snapshot that was already queued
// in applyCh before a transient TCP drop canceled c.ctx, while releasing any remaining
// queued batches cleanly.
func (c *peerConn) flushPendingSnapshots(ctx context.Context) {
	for {
		select {
		case item := <-c.applyCh:
			if item.snapshotSpool != nil {
				if ctx.Err() != nil || c.protocolFailure.Load() {
					_ = item.snapshotSpool.Close()
					if item.releaseSnap != nil {
						item.releaseSnap()
					}
					return
				}
				c.applySnapshot(ctx, item.snapshotSpool, item.releaseSnap)
				continue
			}
			if item.batch != nil {
				clearSyncBatchPrivate(item.batch)
			}
			if item.batchBytes > 0 {
				c.releaseApplyBytes(item.batchBytes)
			}
		default:
			return
		}
	}
}

func (c *peerConn) applyLoop(ctx context.Context) {
	defer c.wg.Done()
	defer c.drainApplyQueue()
	for {
		select {
		case <-c.ctx.Done():
			if ctx.Err() == nil && !c.protocolFailure.Load() {
				c.flushPendingSnapshots(ctx)
			}
			return
		case first := <-c.applyCh:
			if first.snapshotSpool != nil {
				sp, rel := first.snapshotSpool, first.releaseSnap
				first.snapshotSpool, first.releaseSnap = nil, nil
				if ctx.Err() != nil || c.protocolFailure.Load() {
					_ = sp.Close()
					if rel != nil {
						rel()
					}
					continue
				}
				c.applySnapshot(ctx, sp, rel)
				continue
			}
			group := make([]store.Batch, 0, maxApplyBatchGroup)
			group = append(group, *first.batch)
			groupBytes := first.batchBytes
			first.batch = nil
			var trailingSnap *store.SnapshotSpool
			var trailingRel func()
		drain:
			for len(group) < maxApplyBatchGroup {
				select {
				case next := <-c.applyCh:
					if next.snapshotSpool != nil {
						trailingSnap = next.snapshotSpool
						trailingRel = next.releaseSnap
						break drain
					}
					group = append(group, *next.batch)
					groupBytes += next.batchBytes
				default:
					break drain
				}
			}
			c.applyBatches(group)
			c.releaseApplyBytes(groupBytes)
			if trailingSnap != nil {
				if ctx.Err() != nil || c.protocolFailure.Load() {
					_ = trailingSnap.Close()
					if trailingRel != nil {
						trailingRel()
					}
				} else {
					c.applySnapshot(ctx, trailingSnap, trailingRel)
				}
				trailingSnap = nil
				trailingRel = nil
			}
		}
	}
}

func (c *peerConn) applyBatches(group []store.Batch) {
	// Mark these batches as already known to this peer so we never echo them back.
	c.mu.Lock()
	for _, b := range group {
		if c.sentSeq[b.Origin] < b.Seq {
			c.sentSeq[b.Origin] = b.Seq
		}
	}
	c.mu.Unlock()

	// Skip already-received third-party batches confirmed by a read-only version lookup so
	// full-mesh relays do not contend on SQLite write transactions (specs/008:58), while still
	// forwarding conflicting versions (ErrSequence), batches carrying our own Origin (to catch
	// duplicate identity), or private parts while missing_private > 0.
	toApply, skipped := c.engine.filterUnknownBatches(c.ctx, group)
	for i := range skipped {
		c.advancePeerHave(skipped[i])
		clearSyncBatchPrivate(&skipped[i])
	}
	if len(toApply) == 0 {
		c.sendHave(c.ctx)
		return
	}
	group = toApply

	results, err := c.engine.applyStoreBatches(c.ctx, group)
	if err == nil {
		var applied int
		serverChanged := false
		for i := range group {
			b := group[i]
			if i < len(results) {
				res := results[i]
				if !res.Known || len(res.Changed) > 0 {
					applied++
				}
				if !serverChanged && hasServerChange(res) {
					serverChanged = true
				}
				c.advancePeerHave(b)
				c.engine.observeApplyResult(c.peerID, b, res)
			}
			clearSyncBatchPrivate(&group[i])
		}
		if applied > 0 {
			c.hadProgress.Store(true)
			c.engine.batchesReceived.Add(uint64(applied))
			c.engine.refreshAfterApply(c.ctx, serverChanged)
		}
		c.sendHave(c.ctx)
		return
	}
	if len(group) == 1 {
		c.handleApplyError(group[0], err)
		return
	}
	// Fallback: apply individually so one bad/ahead batch does not roll back valid ones.
	var applied int
	serverChanged := false
	for i := range group {
		if c.ctx.Err() != nil {
			for j := i; j < len(group); j++ {
				clearSyncBatchPrivate(&group[j])
			}
			return
		}
		b := group[i]
		res, singleErr := c.engine.store.Apply(c.ctx, b)
		if singleErr != nil {
			c.handleApplyError(b, singleErr)
			continue
		}
		if !res.Known || len(res.Changed) > 0 {
			applied++
		}
		if !serverChanged && hasServerChange(res) {
			serverChanged = true
		}
		c.advancePeerHave(b)
		c.engine.observeApplyResult(c.peerID, b, res)
		clearSyncBatchPrivate(&group[i])
	}
	if applied > 0 {
		c.engine.batchesReceived.Add(uint64(applied))
		c.engine.refreshAfterApply(c.ctx, serverChanged)
	}
	c.sendHave(c.ctx)
}

func hasServerChange(res store.Result) bool {
	for _, k := range res.Changed {
		if k.Kind == store.KindServer {
			return true
		}
	}
	return false
}

func (c *peerConn) advancePeerHave(b store.Batch) {
	c.mu.Lock()
	if b.Seq == c.peerHave[b.Origin]+1 {
		c.peerHave[b.Origin] = b.Seq
	}
	c.mu.Unlock()
	c.engine.advancePeerHave(c.peerID, b.Origin, b.Seq)
}

func (c *peerConn) handleApplyError(b store.Batch, err error) {
	if c.ctx.Err() != nil || errors.Is(err, store.ErrClosed) {
		clearSyncBatchPrivate(&b)
		return
	}
	switch {
	case errors.Is(err, store.ErrDuplicateServerID) || errors.Is(err, store.ErrIdentity):
		clearSyncBatchPrivate(&b)
		c.engine.recordDuplicateIdentity(c.peerID,
			fmt.Sprintf("received batch %d carrying this server's identity (%s)", b.Seq, b.Origin))
		c.closeWithError(errCodeDuplicateIdentity, "duplicate server identity detected")

	case errors.Is(err, store.ErrTooFarAhead):
		c.engine.deferAheadBatch(c.peerID, b, err)

	case errors.Is(err, store.ErrSequence):
		clearSyncBatchPrivate(&b)
		c.engine.invalidBatches.Add(1)
		c.engine.recordDuplicateIdentity(c.peerID,
			fmt.Sprintf("conflicting batch sequence %d for origin %s (duplicate identity or restored old copy)", b.Seq, b.Origin))
		c.engine.logError("conflicting batch sequence from sync peer",
			ulog.String("peer_id", c.peerID.String()),
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Err(err),
		)

	default:
		clearSyncBatchPrivate(&b)
		var invalidErr *store.InvalidError
		if errors.As(err, &invalidErr) {
			c.engine.invalidBatches.Add(1)
			c.engine.recordInvalidBatch(b.Origin, b.Seq, invalidErr)
			c.engine.logError("invalid batch from sync peer; origin summary halted at gap",
				ulog.String("peer_id", c.peerID.String()),
				ulog.String("origin", b.Origin.String()),
				ulog.Uint64("seq", b.Seq),
				ulog.Err(err),
			)
			return
		}
		c.engine.logError("failed to apply batch from sync peer; closing connection for retry",
			ulog.String("peer_id", c.peerID.String()),
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Err(err),
		)
		// Close so reconnect exchanges have summaries and retries this batch instead of leaving
		// origin.have stuck at a permanent gap while the sender's sentSeq already moved past it.
		c.protocolFailure.Store(true)
		c.close()
	}
}

func (c *peerConn) applySnapshot(importCtx context.Context, sp *store.SnapshotSpool, releaseSnap func()) {
	defer func() {
		_ = sp.Close()
		if releaseSnap != nil {
			releaseSnap()
		}
	}()
	numChunks := sp.Count()
	wireBytes := sp.WireBytes()
	// The full snapshot is already staged locally on disk; commit using the engine/loop
	// context so a transient TCP drop during SQLite commit does not discard a completed download.
	err := c.engine.store.ImportSnapshotSpool(importCtx, sp)
	_ = sp.Close()
	if err != nil {
		if importCtx.Err() != nil || errors.Is(err, store.ErrClosed) {
			return
		}
		if errors.Is(err, store.ErrDuplicateServerID) || errors.Is(err, store.ErrIdentity) {
			c.engine.recordDuplicateIdentity(c.peerID, "snapshot carries conflicting batches with this server's identity")
			c.closeWithError(errCodeDuplicateIdentity, "duplicate server identity in snapshot")
			return
		}
		c.engine.logError("failed to import snapshot from sync peer",
			ulog.String("peer_id", c.peerID.String()),
			ulog.Int("chunks", numChunks),
			ulog.Int64("bytes", wireBytes),
			ulog.Err(err),
		)
		c.engine.recordSnapshotFailed(c.peerID, "Failed to import synchronization snapshot. The server log has the cause.")
		c.closeWithError(errCodeProtocolError, "snapshot import failed")
		return
	}
	c.hadProgress.Store(true)
	c.engine.snapshotsReceived.Add(1)
	c.engine.logInfo("imported synchronization snapshot",
		ulog.String("peer_id", c.peerID.String()),
		ulog.Int("chunks", numChunks),
		ulog.Int64("bytes", wireBytes),
	)
	c.engine.onSnapshotImported(importCtx)
	if c.ctx.Err() == nil {
		c.sendHave(importCtx)
	}
}

func (c *peerConn) syncLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.syncNotify:
			if !c.pushNeeded() {
				return
			}
		}
	}
}

func (c *peerConn) pushNeeded() bool {
	if !c.engine.store.FirstCopyDone() {
		return true
	}
	c.mu.Lock()
	hasPeerHave := c.hasPeerHave
	peerWaiting := c.peerWaiting
	snapSent := c.snapshotSent
	snapOmitted := c.snapOmittedForProto
	peerHave := maps.Clone(c.peerHave)
	peerMissing := slices.Clone(c.peerMissing)
	snapClocks := maps.Clone(c.compatSnapClocks)
	c.mu.Unlock()

	// Wait for the peer's initial have before pushing batches or a snapshot.
	if !hasPeerHave {
		return true
	}

	// 1. Peer is waiting for its initial copy: stream a complete snapshot.
	if peerWaiting {
		if snapSent {
			return true
		}
		return c.sendSnapshot()
	}

	// 2. Send missing batches per origin in ascending sequence order (including third-party origins).
	localHave, err := c.engine.store.Received(c.ctx)
	if err != nil {
		return c.ctx.Err() == nil
	}
	heldForProto := false
	heldOrigins := map[store.ServerID]store.Version{}
	origins := slices.Sorted(maps.Keys(localHave))
	for _, orig := range origins {
		localSeq := localHave[orig]
		peerSeq := peerHave[orig]
		c.mu.Lock()
		sent := c.sentSeq[orig]
		c.mu.Unlock()
		after := max(peerSeq, sent)
		if localSeq <= after {
			continue
		}
		for after < localSeq {
			if c.ctx.Err() != nil {
				return false
			}
			batches, err := c.engine.store.Batches(c.ctx, orig, after, batchReadPageSize)
			if err != nil {
				return c.ctx.Err() == nil
			}
			connOK, sentSnap, stopOrigin := func() (bool, bool, bool) {
				defer func() {
					for i := range batches {
						clearSyncBatchPrivate(&batches[i])
					}
				}()
				// If required batches were purged (empty or gap at the start of the page), fall back to snapshot.
				if len(batches) == 0 || batches[0].Seq > after+1 {
					if snapOmitted && c.protoVersion > 0 && c.protoVersion < ProtocolVersion {
						// A protocol-filtered snapshot already omitted pruned higher-version state;
						// record this origin as held so newer compatible changes still flow via
						// protocol-filtered snapshots without resend loops.
						heldForProto = true
						heldOrigins[orig] = store.Version{}
						return true, false, true
					}
					if !snapSent {
						return c.sendSnapshot(), true, true
					}
					return true, false, true
				}
				expected := after + 1
				for i := range batches {
					b := batches[i]
					if b.Seq > expected {
						// Intra-page sequence gap: if expected is within continuous localHave, it was
						// purged locally (e.g. heterogeneous retention) so fall back to snapshot without
						// skipping expected or advancing sentSeq past the last contiguous batch.
						// Otherwise expected > localSeq (e.g. an out-of-order batch stored above
						// continuous localHave), so stop this origin without sending past localHave.
						if expected <= localSeq {
							if snapOmitted && c.protoVersion > 0 && c.protoVersion < ProtocolVersion {
								heldForProto = true
								heldOrigins[orig] = store.Version{}
								return true, false, true
							}
							if !snapSent {
								return c.sendSnapshot(), true, true
							}
						}
						return true, false, true
					}
					if c.protoVersion > 0 && c.protoVersion < ProtocolVersion && store.BatchMinProtocolVersion(b) > c.protoVersion {
						// Fail-closed rolling upgrade (D-0034, D-0070): withhold batches containing
						// newer multi-tenant kinds from older peers without dropping the connection
						// or advancing sentSeq past this sequence, preserving origin.have contiguity.
						// Any compatible v2 state at or after b.Version is delivered below via a
						// protocol-filtered snapshot so OpDelete KindPermission and DNS edits are
						// never head-of-line blocked.
						heldForProto = true
						heldOrigins[orig] = b.Version
						return true, false, true
					}
					raw, err := c.engine.marshalWireBatch(b)
					clearSyncBatchPrivate(&batches[i])
					if err != nil {
						c.protocolFailure.Store(true)
						c.engine.logError("failed to marshal batch for sync peer",
							ulog.String("peer_id", c.peerID.String()),
							ulog.String("origin", orig.String()),
							ulog.Uint64("seq", b.Seq),
							ulog.Err(err),
						)
						c.close()
						return false, false, true
					}
					frame, err := c.engine.encodeWireFrame(msgTypeBatch, raw)
					clear(raw)
					if err != nil {
						c.protocolFailure.Store(true)
						c.engine.logError("failed to encode batch frame for sync peer",
							ulog.String("peer_id", c.peerID.String()),
							ulog.String("origin", orig.String()),
							ulog.Uint64("seq", b.Seq),
							ulog.Err(err),
						)
						c.close()
						return false, false, true
					}
					if !c.enqueue(frame) {
						clear(frame)
						return false, false, true
					}
					nowRun := c.engine.opts.Running()
					c.mu.Lock()
					if c.sentSeq[orig] < b.Seq {
						c.sentSeq[orig] = b.Seq
					}
					if len(c.sentAt) < 1024 {
						c.sentAt[sentBatchKey{origin: orig, seq: b.Seq}] = nowRun
					}
					c.mu.Unlock()
					c.engine.batchesSent.Add(1)
					after = b.Seq
					expected = b.Seq + 1
				}
				return true, false, false
			}()
			if sentSnap || !connOK {
				return connOK
			}
			if stopOrigin {
				break
			}
		}
	}

	// 3. Honor missing-private requests at most once per batch per connection (specs/008:81-85).
	var mixedMissingPrivate []store.Version
	for _, ver := range peerMissing {
		if c.ctx.Err() != nil {
			return false
		}
		c.mu.Lock()
		already := c.resentPrivate[ver]
		capped := len(c.resentPrivate) >= maxResentPrivatePerConn
		c.mu.Unlock()
		if already || capped {
			continue
		}
		b, err := c.engine.store.BatchWithPrivate(c.ctx, ver)
		if err != nil {
			// Ignore when we do not have the private part (specs/008:82).
			continue
		}
		if c.protoVersion > 0 && c.protoVersion < ProtocolVersion && store.BatchMinProtocolVersion(b) > c.protoVersion {
			clearSyncBatchPrivate(&b)
			heldForProto = true
			mixedMissingPrivate = append(mixedMissingPrivate, ver)
			continue
		}
		raw, err := c.engine.marshalWireBatch(b)
		clearSyncBatchPrivate(&b)
		if err != nil {
			continue
		}
		frame, err := c.engine.encodeWireFrame(msgTypeBatch, raw)
		clear(raw)
		if err != nil {
			continue
		}
		if !c.enqueue(frame) {
			clear(frame)
			return false
		}
		c.mu.Lock()
		if len(c.resentPrivate) < maxResentPrivatePerConn {
			c.resentPrivate[ver] = true
		}
		c.mu.Unlock()
		c.engine.batchesSent.Add(1)
	}

	c.engine.setPeerHeldV3(c.peerID, heldForProto || snapOmitted)

	// 3b. Deliver protocol-compatible state (such as OpDelete KindPermission revocations and DNS
	// edits) that sits behind or inside a withheld higher-protocol batch via a protocol-filtered
	// snapshot, once per compatible clock advance, avoiding head-of-line blocking and loops.
	if c.protoVersion > 0 && c.protoVersion < ProtocolVersion && !snapSent && (len(heldOrigins) > 0 || len(mixedMissingPrivate) > 0) {
		needCompatSnap := len(mixedMissingPrivate) > 0
		if !needCompatSnap {
			clocks, err := c.engine.store.ProtocolClocks(c.ctx, c.protoVersion)
			if err != nil {
				return c.ctx.Err() == nil
			}
			for orig, heldVer := range heldOrigins {
				cur := clocks[orig]
				if !cur.IsZero() && !cur.Less(heldVer) && snapClocks[orig].Less(cur) {
					needCompatSnap = true
					break
				}
			}
		}
		if needCompatSnap {
			if !c.sendSnapshot() {
				return false
			}
			if len(mixedMissingPrivate) > 0 {
				c.mu.Lock()
				for _, ver := range mixedMissingPrivate {
					if len(c.resentPrivate) >= maxResentPrivatePerConn {
						break
					}
					c.resentPrivate[ver] = true
				}
				c.mu.Unlock()
			}
		}
	}

	// 4. Notify peer promptly when local DNSSEC signing or apex DNSKEY publication changed.
	served := c.engine.localServedKeys()
	published := c.engine.localPublishedKeys()
	c.mu.Lock()
	dnssecChanged := !slices.Equal(c.lastServed, served) || !slices.Equal(c.lastPublished, published)
	c.mu.Unlock()
	if dnssecChanged {
		return c.sendHave(c.ctx)
	}
	return true
}

// stageOutboundSnapshot executes Phase 1 of sendSnapshot: acquires an outbound export slot
// (leaving >= 2 SQLite s.reader connections free for API, sync, and local edits), exports
// the store snapshot at local SQLite->disk speed into an encrypted SnapshotSpool, and
// releases both the SQLite WAL read transaction and the export semaphore before any network
// I/O begins (specs/008 RF-06, D-0035, D-0064).
func (c *peerConn) stageOutboundSnapshot() (*store.SnapshotSpool, map[store.ServerID]uint64, store.ProtocolSnapshotResult, error) {
	if !c.engine.acquireOutboundSnapshotExport(c.ctx) {
		return nil, nil, store.ProtocolSnapshotResult{}, c.ctx.Err()
	}
	defer c.engine.releaseOutboundSnapshotExport()

	spool, err := c.engine.store.NewSnapshotSpool()
	if err != nil {
		return nil, nil, store.ProtocolSnapshotResult{}, err
	}

	maxChunks := c.engine.snapshotMaxChunks()
	maxBytes := c.engine.snapshotMaxBytes()
	var target map[store.ServerID]uint64
	emit := func(chunk store.SnapshotChunk) error {
		defer store.ClearSnapshotChunk(&chunk)
		if chunk.Start {
			target = maps.Clone(chunk.Received)
		}
		raw, err := c.engine.marshalWireSnapshot(chunk)
		if err != nil {
			return err
		}
		defer clear(raw)
		if spool.Count() >= maxChunks || spool.WireBytes()+int64(len(raw)) > maxBytes {
			return fmt.Errorf("outbound snapshot exceeds safety limit (%d chunks, %d bytes)", maxChunks, maxBytes)
		}
		return spool.WriteWire(raw)
	}
	var snapRes store.ProtocolSnapshotResult
	if c.protoVersion > 0 && c.protoVersion < ProtocolVersion {
		snapRes, err = c.engine.store.ExportSnapshotForProtocolWithClocks(c.ctx, c.protoVersion, emit)
	} else {
		err = c.engine.store.ExportSnapshot(c.ctx, emit)
	}
	if err != nil {
		_ = spool.Close()
		return nil, nil, store.ProtocolSnapshotResult{}, err
	}
	return spool, target, snapRes, nil
}

func (c *peerConn) sendSnapshot() bool {
	c.mu.Lock()
	c.snapshotSent = true
	c.snapshotTarget = nil
	c.mu.Unlock()

	// Phase 1: export locally from SQLite into an encrypted SnapshotSpool so s.reader and the
	// SQLite WAL read-mark are released before entering network backpressure.
	spool, target, snapRes, err := c.stageOutboundSnapshot()
	if err != nil {
		if c.ctx.Err() == nil {
			c.protocolFailure.Store(true)
			c.engine.logError("failed to stage outbound snapshot for sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
		}
		c.close()
		return false
	}
	defer func() { _ = spool.Close() }()

	// Phase 2: stream staged wire chunks over TCP under backpressure with zero SQLite locks
	// or s.reader connections held.
	err = spool.EachWire(func(raw []byte) error {
		frame, encErr := c.engine.encodeWireFrame(msgTypeSnapshot, raw)
		if encErr != nil {
			clear(frame)
			return encErr
		}
		if !c.enqueueSnapshot(frame) {
			clear(frame)
			return errors.New("connection closed while sending snapshot")
		}
		return nil
	})
	_ = spool.Close()
	if err != nil {
		if c.ctx.Err() == nil {
			c.protocolFailure.Store(true)
			c.engine.logError("failed to stream snapshot to sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
		}
		c.close()
		return false
	}
	if target == nil {
		target = map[store.ServerID]uint64{}
	}
	c.mu.Lock()
	if snapRes.Omitted {
		c.snapOmittedForProto = true
	}
	if c.protoVersion > 0 && c.protoVersion < ProtocolVersion {
		c.compatSnapClocks = snapRes.Clocks
	}
	if c.hasPeerHave && !c.peerWaiting && summaryReached(c.peerHave, target) {
		c.snapshotSent = false
		c.snapshotTarget = nil
	} else {
		c.snapshotTarget = target
	}
	c.mu.Unlock()
	if snapRes.Omitted {
		c.engine.setPeerHeldV3(c.peerID, true)
	}

	c.engine.snapshotsSent.Add(1)
	c.engine.logInfo("sent synchronization snapshot",
		ulog.String("peer_id", c.peerID.String()),
	)
	return true
}

// handshake performs TLS 1.3 handshake, mutual HMAC authentication over exported keying material,
// and hello negotiation before accepting any synchronization data (specs/008, D-0011, D-0012).
func (e *Engine) handshake(ctx context.Context, rawConn net.Conn, outbound bool, dialedAddr string) (*peerConn, *msgHello, error) {
	var tlsConn *tls.Conn
	localRole, peerRole := roleServer, roleClient
	if outbound {
		tlsConn = tls.Client(rawConn, clientTLSConfig(e.cert))
		localRole, peerRole = roleClient, roleServer
	} else {
		tlsConn = tls.Server(rawConn, serverTLSConfig(e.cert))
	}

	hsCtx, cancel := context.WithTimeout(ctx, e.opts.HandshakeTimeout)
	defer cancel()
	stopClose := context.AfterFunc(hsCtx, func() {
		_ = rawConn.Close()
	})
	stopHandled := false
	defer func() {
		if !stopHandled {
			stopClose()
		}
	}()
	_ = rawConn.SetDeadline(time.Now().Add(e.opts.HandshakeTimeout))

	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("TLS 1.3 handshake: %w", err)
	}

	ekm, err := exportKeyingMaterial(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	defer clear(ekm)

	// Mutual auth MUST complete before any other message is sent or accepted (specs/008:38-39).
	localAuth, err := e.secrets.buildAuth(ekm, localRole)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	authFrame, err := encodeFrame(msgTypeAuth, localAuth)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	if err := writeAll(tlsConn, authFrame); err != nil {
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("write auth: %w", err)
	}

	env, _, err := readFrameMax(tlsConn, maxAuthFrameSize)
	if err != nil {
		switch {
		case errors.Is(err, errFrameTooLarge):
			e.authFailures.Add(1)
			e.logPreAuthSecurity(ulog.LevelWarn, "sync peer sent oversized pre-auth frame",
				ulog.String("remote", remoteAddrString(rawConn)),
				ulog.Err(err),
			)
		case isPreAuthFrameError(err):
			e.authFailures.Add(1)
			e.logPreAuthSecurity(ulog.LevelWarn, "sync peer sent invalid pre-auth frame",
				ulog.String("remote", remoteAddrString(rawConn)),
				ulog.Err(err),
			)
		}
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("read auth: %w", err)
	}
	if env.Type == msgTypeError {
		var em msgError
		_ = json.Unmarshal(env.Body, &em)
		if em.Code == errCodeAuthFailed || em.Code == errCodeAuthRequired {
			e.authFailures.Add(1)
		}
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("peer rejected auth (%s): %s", em.Code, em.Detail)
	}
	if env.Type != msgTypeAuth {
		e.authFailures.Add(1)
		e.logPreAuthSecurity(ulog.LevelWarn, "sync peer sent message before authentication",
			ulog.String("type", env.Type),
			ulog.String("remote", remoteAddrString(rawConn)),
		)
		sendImmediateError(tlsConn, errCodeAuthRequired, "authentication required before any other message")
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("unexpected message %q before auth", env.Type)
	}

	var peerAuth msgAuth
	if err := json.Unmarshal(env.Body, &peerAuth); err != nil {
		e.authFailures.Add(1)
		sendImmediateError(tlsConn, errCodeAuthFailed, "malformed auth message")
		_ = tlsConn.Close()
		return nil, nil, errInvalidAuth
	}
	matchedDigest, err := e.secrets.verifyAuth(ekm, peerRole, peerAuth)
	if err != nil {
		e.authFailures.Add(1)
		e.logPreAuthSecurity(ulog.LevelWarn, "sync authentication failed",
			ulog.String("remote", remoteAddrString(rawConn)),
		)
		sendImmediateError(tlsConn, errCodeAuthFailed, "group secret authentication failed")
		_ = tlsConn.Close()
		return nil, nil, err
	}

	// Asymmetric hello exchange: outbound sends hello first and waits for inbound to validate
	// protocol version, group identity, and removed-server status before inbound replies with
	// its own hello. This prevents removed or rejected clients from transiently attaching.
	if outbound {
		helloFrame, err := encodeFrame(msgTypeHello, e.buildHello())
		if err != nil {
			_ = tlsConn.Close()
			return nil, nil, err
		}
		if err := writeAll(tlsConn, helloFrame); err != nil {
			_ = tlsConn.Close()
			return nil, nil, fmt.Errorf("write hello: %w", err)
		}
	}

	env, _, err = readFrame(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("read hello: %w", err)
	}
	if env.Type == msgTypeError {
		var em msgError
		_ = json.Unmarshal(env.Body, &em)
		e.handleHandshakeError(dialedAddr, em)
		_ = tlsConn.Close()
		if em.Code == errCodeServerRemoved {
			return nil, nil, fmt.Errorf("peer rejected hello (%s): %s: %w", em.Code, em.Detail, errServerRemoved)
		}
		return nil, nil, fmt.Errorf("peer rejected hello (%s): %s", em.Code, em.Detail)
	}
	if env.Type != msgTypeHello {
		sendImmediateError(tlsConn, errCodeProtocolError, "expected hello message")
		_ = tlsConn.Close()
		return nil, nil, fmt.Errorf("unexpected message %q instead of hello", env.Type)
	}

	var peerHello msgHello
	if err := json.Unmarshal(env.Body, &peerHello); err != nil {
		sendImmediateError(tlsConn, errCodeInvalidHello, "malformed hello message")
		_ = tlsConn.Close()
		return nil, nil, err
	}

	protoVer, err := negotiateVersion(e.opts.ProtocolMin, e.opts.ProtocolMax, peerHello.ProtocolMin, peerHello.ProtocolMax)
	if err != nil {
		detail := fmt.Sprintf("incompatible protocol versions: local %d-%d, peer %d-%d",
			e.opts.ProtocolMin, e.opts.ProtocolMax, peerHello.ProtocolMin, peerHello.ProtocolMax)
		sendImmediateError(tlsConn, errCodeIncompatibleVersion, detail)
		remoteAddr := dialedAddr
		if remoteAddr == "" {
			remoteAddr = remoteAddrString(rawConn)
		}
		e.recordIncompatibleVersion(peerHello.ServerID, peerHello.ServerName, remoteAddr, detail)
		_ = tlsConn.Close()
		return nil, nil, err
	}

	peerID, err := store.ParseServerID(peerHello.ServerID)
	if err != nil || peerID == 0 {
		sendImmediateError(tlsConn, errCodeInvalidHello, "invalid server_id")
		_ = tlsConn.Close()
		return nil, nil, errors.New("invalid peer server_id")
	}

	// Self vs duplicate ServerID check.
	if peerID == e.selfID {
		if len(peerHello.InstanceID) > 0 && bytes.Equal(peerHello.InstanceID, e.instanceID) {
			if !outbound {
				// Reply with our own hello so the outbound self-dial deterministically detects
				// errSelfConnection and marks dialedAddr as a self address.
				if helloFrame, encErr := encodeFrame(msgTypeHello, e.buildHello()); encErr == nil {
					_ = writeAll(tlsConn, helloFrame)
				}
			} else if dialedAddr != "" {
				e.markSelfAddr(dialedAddr)
			}
			_ = tlsConn.Close()
			return nil, nil, errSelfConnection
		}
		detail := fmt.Sprintf("another server uses the same identity %s", peerID.String())
		e.recordDuplicateIdentity(peerID, detail)
		sendImmediateError(tlsConn, errCodeDuplicateIdentity, detail)
		_ = tlsConn.Close()
		return nil, nil, errors.New(detail)
	}

	// Group ID verification / adoption (specs/008:25-32).
	if len(peerHello.GroupID) != 0 && len(peerHello.GroupID) != store.GroupIDSize {
		sendImmediateError(tlsConn, errCodeInvalidHello, "invalid group_id length")
		_ = tlsConn.Close()
		return nil, nil, errors.New("invalid peer group_id length")
	}
	localGID, hasLocalGID := e.store.GroupID()
	switch {
	case hasLocalGID && len(peerHello.GroupID) > 0:
		if !bytes.Equal(localGID, peerHello.GroupID) {
			e.logSecurity(ulog.LevelWarn, "refused sync peer from another group",
				ulog.String("peer_id", peerID.String()),
			)
			sendImmediateError(tlsConn, errCodeWrongGroup, "server belongs to a different synchronization group")
			_ = tlsConn.Close()
			return nil, nil, store.ErrWrongGroup
		}
	case !hasLocalGID && len(peerHello.GroupID) > 0 && !peerHello.Waiting:
		if _, err := e.store.InitGroup(ctx, peerHello.GroupID); err != nil {
			if errors.Is(err, store.ErrWrongGroup) {
				sendImmediateError(tlsConn, errCodeWrongGroup, "server belongs to a different synchronization group")
			}
			_ = tlsConn.Close()
			return nil, nil, err
		}
	case hasLocalGID && len(peerHello.GroupID) == 0:
		if !peerHello.Waiting {
			sendImmediateError(tlsConn, errCodeWrongGroup, "missing group_id from non-waiting server")
			_ = tlsConn.Close()
			return nil, nil, store.ErrWrongGroup
		}
	default:
		// Neither server has a group identity yet; wait and retry.
		_ = tlsConn.Close()
		return nil, nil, errors.New("neither server has initialized a group identity yet")
	}

	// Removed server check (specs/008:115-119).
	if e.isPeerRemoved(ctx, peerID, peerHello.Waiting) {
		e.logSecurity(ulog.LevelWarn, "refused sync connection from removed server",
			ulog.String("peer_id", peerID.String()),
		)
		sendImmediateError(tlsConn, errCodeServerRemoved, "server has been removed from the group")
		_ = tlsConn.Close()
		return nil, nil, errServerRemoved
	}

	if !outbound {
		helloFrame, err := encodeFrame(msgTypeHello, e.buildHello())
		if err != nil {
			_ = tlsConn.Close()
			return nil, nil, err
		}
		if err := writeAll(tlsConn, helloFrame); err != nil {
			_ = tlsConn.Close()
			return nil, nil, fmt.Errorf("write hello: %w", err)
		}
	}

	e.checkClockSkew(peerID, peerHello.ServerName, peerHello.TimeMS)
	_ = rawConn.SetDeadline(time.Time{})

	stopHandled = true
	if !stopClose() {
		_ = tlsConn.Close()
		if err := hsCtx.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, context.Canceled
	}

	pc := newPeerConn(e, rawConn, tlsConn, outbound, dialedAddr, peerID, protoVer, matchedDigest, peerHello.Waiting)
	return pc, &peerHello, nil
}

func sendImmediateError(conn net.Conn, code, detail string) {
	if frame, err := encodeFrame(msgTypeError, msgError{Code: code, Detail: detail}); err == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = writeAll(conn, frame)
	}
}

// isPreAuthFrameError reports whether err from readFrameMax represents an invalid
// pre-authentication wire frame (as opposed to a clean EOF or transport error).
func isPreAuthFrameError(err error) bool {
	if errors.Is(err, errFrameTooLarge) ||
		errors.Is(err, errFrameEmpty) ||
		errors.Is(err, errFrameNotUTF8) ||
		errors.Is(err, errFrameMissingType) {
		return true
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	return errors.As(err, &syntaxErr) || errors.As(err, &typeErr)
}
