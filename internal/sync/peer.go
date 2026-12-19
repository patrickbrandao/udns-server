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
	batch    *store.Batch
	snapshot []store.SnapshotChunk
}

type sentBatchKey struct {
	origin store.ServerID
	seq    uint64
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

	out        chan []byte
	errCloseCh chan []byte
	writeDone  chan struct{}
	syncNotify chan struct{}
	applyCh    chan applyItem

	closeOnce sync.Once
	dropOnce  sync.Once
	wg        sync.WaitGroup

	mu               sync.Mutex
	hasPeerHave      bool
	peerWaiting      bool
	peerHave         map[store.ServerID]uint64
	peerMissing      []store.Version
	peerMissingPrev  map[store.Version]struct{}
	peerMissingCycle map[store.Version]struct{}
	peerMissingLast  store.Version
	missingCursor    store.Version
	sentSeq          map[store.ServerID]uint64
	sentAt           map[sentBatchKey]time.Duration
	resentPrivate    map[store.Version]bool
	snapshotSent     bool
	snapshotTarget   map[store.ServerID]uint64
	pendingPings     map[int64]time.Duration
	lastServed       []servedKey
	closed           bool
	closedForAuth    atomic.Bool
	peerRemovedUs    atomic.Bool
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
		engine:        engine,
		rawConn:       rawConn,
		tlsConn:       tlsConn,
		outbound:      outbound,
		dialedAddr:    dialedAddr,
		peerID:        peerID,
		initiator:     initiator,
		protoVersion:  protoVersion,
		secretHash:    secretHash,
		ctx:           ctx,
		cancel:        cancel,
		out:           make(chan []byte, engine.opts.OutboundQueue),
		errCloseCh:    make(chan []byte, 1),
		writeDone:     make(chan struct{}),
		syncNotify:    make(chan struct{}, 1),
		applyCh:       make(chan applyItem, maxApplyBatchGroup),
		peerWaiting:   peerWaiting,
		peerHave:      map[store.ServerID]uint64{},
		sentSeq:       map[store.ServerID]uint64{},
		sentAt:        map[sentBatchKey]time.Duration{},
		resentPrivate: map[store.Version]bool{},
		pendingPings:  map[int64]time.Duration{},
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
		_ = c.tlsConn.Close()
	})
}

// closeWithError queues an error frame to writeLoop (preserving single-writer safety on tlsConn)
// and closes the connection after the error is flushed or a brief grace elapses.
func (c *peerConn) closeWithError(code, detail string) {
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

// enqueue places a pre-encoded frame onto the bounded outbound queue without ever blocking.
// If the queue is full, the connection is dropped immediately as a slow peer.
func (c *peerConn) enqueue(frame []byte) bool {
	select {
	case <-c.ctx.Done():
		return false
	default:
	}
	select {
	case c.out <- frame:
		return true
	case <-c.ctx.Done():
		return false
	default:
		c.dropSlow()
		return false
	}
}

// enqueueSnapshot queues a snapshot chunk, allowing brief backpressure up to PingInterval
// so large snapshots over slow healthy links do not falsely drop, while stalled peers still drop.
func (c *peerConn) enqueueSnapshot(frame []byte) bool {
	select {
	case c.out <- frame:
		return true
	case <-c.ctx.Done():
		return false
	default:
	}
	timer := time.NewTimer(c.engine.opts.PingInterval)
	defer timer.Stop()
	select {
	case c.out <- frame:
		return true
	case <-c.ctx.Done():
		return false
	case <-timer.C:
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
		return false
	}
	frame, err := encodeFrame(msgTypeHave, have)
	if err != nil {
		return false
	}
	c.mu.Lock()
	c.missingCursor = nextCursor
	c.lastServed = slices.Clone(have.Served)
	c.mu.Unlock()
	return c.enqueue(frame)
}

func (c *peerConn) run() {
	c.wg.Add(3)
	go c.writeLoop()
	go c.syncLoop()
	go c.applyLoop()

	c.wg.Add(1)
	go c.pingLoop()

	// Send initial have immediately upon connecting.
	c.sendHave(c.ctx)

	c.readLoop()
	c.close()
	c.wg.Wait()
}

func (c *peerConn) writeLoop() {
	defer c.wg.Done()
	defer close(c.writeDone)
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
			select {
			case errFrame := <-c.errCloseCh:
				_ = c.tlsConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				_ = writeAll(c.tlsConn, errFrame)
				c.close()
				return
			default:
			}
			_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.engine.opts.ReadTimeout))
			if err := writeAll(c.tlsConn, frame); err != nil {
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
	var snapChunks []store.SnapshotChunk
	var snapExpected int
	var snapBytes int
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
		if !c.handleMessage(&env, frameSize, &snapChunks, &snapExpected, &snapBytes) {
			clear(snapChunks)
			snapChunks = nil
			return
		}
	}
}

func (c *peerConn) handleMessage(env *wireEnvelope, frameSize int, snapChunks *[]store.SnapshotChunk, snapExpected, snapBytes *int) bool {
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
			return true
		}
		b, err := store.UnmarshalWireBatch(env.Body)
		env.Body = nil
		if err != nil {
			c.engine.invalidBatches.Add(1)
			c.engine.logWarn("invalid wire batch from sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.closeWithError(errCodeProtocolError, "invalid wire batch")
			return false
		}
		select {
		case c.applyCh <- applyItem{batch: &b}:
			return true
		case <-c.ctx.Done():
			return false
		}

	case msgTypeSnapshot:
		chunk, err := store.UnmarshalWireSnapshot(env.Body)
		env.Body = nil
		if err != nil {
			c.engine.logWarn("invalid wire snapshot chunk from sync peer",
				ulog.String("peer_id", c.peerID.String()),
				ulog.Err(err),
			)
			c.closeWithError(errCodeProtocolError, "invalid wire snapshot")
			return false
		}
		maxChunks := c.engine.snapshotMaxChunks()
		maxBytes := c.engine.snapshotMaxBytes()
		if chunk.Start {
			if chunk.Seq != 0 {
				c.closeWithError(errCodeProtocolError, "snapshot start chunk must have seq 0")
				return false
			}
			if frameSize > maxBytes {
				c.closeWithError(errCodeProtocolError, "snapshot stream exceeds maximum size")
				return false
			}
			clear(*snapChunks)
			*snapChunks = []store.SnapshotChunk{chunk}
			*snapExpected = 1
			*snapBytes = frameSize
		} else {
			if len(*snapChunks) == 0 || chunk.Seq != *snapExpected {
				c.closeWithError(errCodeProtocolError, "out-of-order snapshot chunk")
				return false
			}
			if len(*snapChunks) >= maxChunks || *snapBytes+frameSize > maxBytes {
				c.closeWithError(errCodeProtocolError, "snapshot stream exceeds maximum size")
				return false
			}
			*snapChunks = append(*snapChunks, chunk)
			*snapExpected++
			*snapBytes += frameSize
		}
		if chunk.End {
			done := *snapChunks
			*snapChunks = nil
			*snapExpected = 0
			*snapBytes = 0
			select {
			case c.applyCh <- applyItem{snapshot: done}:
				return true
			case <-c.ctx.Done():
				clear(done)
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

	c.engine.recordPeerHave(c.peerID, parsed, msg.State, msg.Served, measuredLag)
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

func (c *peerConn) applyLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.ctx.Done():
			return
		case first := <-c.applyCh:
			if first.snapshot != nil {
				snap := first.snapshot
				first.snapshot = nil
				c.applySnapshot(snap)
				continue
			}
			group := make([]store.Batch, 0, maxApplyBatchGroup)
			group = append(group, *first.batch)
			first.batch = nil
			var trailingSnap []store.SnapshotChunk
		drain:
			for len(group) < maxApplyBatchGroup {
				select {
				case next := <-c.applyCh:
					if next.snapshot != nil {
						trailingSnap = next.snapshot
						break drain
					}
					group = append(group, *next.batch)
				default:
					break drain
				}
			}
			c.applyBatches(group)
			if trailingSnap != nil {
				c.applySnapshot(trailingSnap)
				trailingSnap = nil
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

	// Skip already-received third-party batches in memory so full-mesh relays do not contend
	// on SQLite write transactions (specs/008:58). Always forward batches carrying our own
	// Origin (to catch duplicate identity) or private parts while missing_private > 0.
	toApply := c.engine.filterUnknownBatches(group)
	if len(toApply) == 0 {
		for _, b := range group {
			c.advancePeerHave(b)
		}
		c.sendHave(c.ctx)
		return
	}
	for _, b := range group {
		if b.Origin != c.engine.selfID && !slices.ContainsFunc(toApply, func(x store.Batch) bool {
			return x.Origin == b.Origin && x.Seq == b.Seq
		}) {
			c.advancePeerHave(b)
		}
	}
	group = toApply

	results, err := c.engine.store.ApplyBatches(c.ctx, group)
	if err == nil {
		var applied int
		serverChanged := false
		for i, b := range group {
			if i >= len(results) {
				break
			}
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
		if applied > 0 {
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
	for _, b := range group {
		if c.ctx.Err() != nil {
			return
		}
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
		return
	}
	switch {
	case errors.Is(err, store.ErrDuplicateServerID) || errors.Is(err, store.ErrIdentity):
		c.engine.recordDuplicateIdentity(c.peerID,
			fmt.Sprintf("received batch %d carrying this server's identity (%s)", b.Seq, b.Origin))
		c.closeWithError(errCodeDuplicateIdentity, "duplicate server identity detected")

	case errors.Is(err, store.ErrTooFarAhead):
		c.engine.deferAheadBatch(c.peerID, b, err)

	case errors.Is(err, store.ErrSequence):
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
		c.engine.logError("failed to apply batch from sync peer",
			ulog.String("peer_id", c.peerID.String()),
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Err(err),
		)
	}
}

func (c *peerConn) applySnapshot(chunks []store.SnapshotChunk) {
	numChunks := len(chunks)
	if err := c.engine.store.ImportSnapshot(c.ctx, chunks); err != nil {
		if c.ctx.Err() != nil || errors.Is(err, store.ErrClosed) {
			return
		}
		if errors.Is(err, store.ErrDuplicateServerID) || errors.Is(err, store.ErrIdentity) {
			c.engine.recordDuplicateIdentity(c.peerID, "snapshot carries conflicting batches with this server's identity")
			c.closeWithError(errCodeDuplicateIdentity, "duplicate server identity in snapshot")
			return
		}
		c.engine.logError("failed to import snapshot from sync peer",
			ulog.String("peer_id", c.peerID.String()),
			ulog.Err(err),
		)
		c.closeWithError(errCodeProtocolError, "snapshot import failed")
		return
	}
	c.engine.snapshotsReceived.Add(1)
	c.engine.logInfo("imported synchronization snapshot",
		ulog.String("peer_id", c.peerID.String()),
		ulog.Int("chunks", numChunks),
	)
	c.engine.onSnapshotImported(c.ctx)
	c.sendHave(c.ctx)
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
	peerHave := maps.Clone(c.peerHave)
	peerMissing := slices.Clone(c.peerMissing)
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
			// If required batches were purged (empty or gap at the start of the page), fall back to snapshot.
			if len(batches) == 0 || batches[0].Seq > after+1 {
				if !snapSent {
					return c.sendSnapshot()
				}
				break
			}
			expected := after + 1
			stopOrigin := false
			for _, b := range batches {
				if b.Seq > expected {
					// Intra-page sequence gap: if expected is within continuous localHave, it was
					// purged locally (e.g. heterogeneous retention) so fall back to snapshot without
					// skipping expected or advancing sentSeq past the last contiguous batch.
					// Otherwise expected > localSeq (e.g. an out-of-order batch stored above
					// continuous localHave), so stop this origin without sending past localHave.
					if expected <= localSeq && !snapSent {
						return c.sendSnapshot()
					}
					stopOrigin = true
					break
				}
				raw, err := c.engine.marshalWireBatch(b)
				if err != nil {
					c.engine.logError("failed to marshal batch for sync peer",
						ulog.String("peer_id", c.peerID.String()),
						ulog.String("origin", orig.String()),
						ulog.Uint64("seq", b.Seq),
						ulog.Err(err),
					)
					c.close()
					return false
				}
				frame, err := c.engine.encodeWireFrame(msgTypeBatch, raw)
				clear(raw)
				if err != nil {
					c.engine.logError("failed to encode batch frame for sync peer",
						ulog.String("peer_id", c.peerID.String()),
						ulog.String("origin", orig.String()),
						ulog.Uint64("seq", b.Seq),
						ulog.Err(err),
					)
					c.close()
					return false
				}
				if !c.enqueue(frame) {
					clear(frame)
					return false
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
			if stopOrigin {
				break
			}
		}
	}

	// 3. Honor missing-private requests at most once per batch per connection (specs/008:81-85).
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
		raw, err := c.engine.marshalWireBatch(b)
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
	return true
}

func (c *peerConn) sendSnapshot() bool {
	c.mu.Lock()
	c.snapshotSent = true
	c.snapshotTarget = nil
	c.mu.Unlock()

	encodeChunk := func(chunk store.SnapshotChunk) ([]byte, error) {
		raw, err := c.engine.marshalWireSnapshot(chunk)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		return c.engine.encodeWireFrame(msgTypeSnapshot, raw)
	}

	var target map[store.ServerID]uint64
	err := c.engine.store.ExportSnapshot(c.ctx, func(chunk store.SnapshotChunk) error {
		if chunk.Start {
			target = maps.Clone(chunk.Received)
		}
		frame, err := encodeChunk(chunk)
		if err != nil {
			return err
		}
		if !c.enqueueSnapshot(frame) {
			clear(frame)
			return errors.New("connection closed while sending snapshot")
		}
		return nil
	})
	if err != nil {
		if c.ctx.Err() == nil {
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
	if c.hasPeerHave && !c.peerWaiting && summaryReached(c.peerHave, target) {
		c.snapshotSent = false
		c.snapshotTarget = nil
	} else {
		c.snapshotTarget = target
	}
	c.mu.Unlock()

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
