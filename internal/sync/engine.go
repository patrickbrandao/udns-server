package sync

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var (
	errAlreadyStarted = errors.New("sync engine already started")
	errSelfConnection = errors.New("connected to self")
	errServerRemoved  = errors.New("server removed from group")
)

const (
	// preAuthLogBurst is the maximum burst of pre-authentication handshake security log events
	// emitted per Engine before rate limiting kicks in.
	preAuthLogBurst = 64
	// preAuthLogRate is the sustained refill rate (events per second) for pre-authentication
	// handshake security log events.
	preAuthLogRate = 16
)

// preAuthLogBucket is a thread-safe token bucket that bounds pre-authentication handshake
// security log bursts using the Engine's clock. Its zero value defaults to
// (preAuthLogBurst, preAuthLogRate).
type preAuthLogBucket struct {
	mu       sync.Mutex
	last     time.Time
	credit   time.Duration
	interval time.Duration
	capacity time.Duration
}

func newPreAuthLogBucket(burst, rate int) preAuthLogBucket {
	interval := time.Second / time.Duration(rate)
	capacity := time.Duration(burst) * interval
	return preAuthLogBucket{
		credit:   capacity,
		interval: interval,
		capacity: capacity,
	}
}

func (b *preAuthLogBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.interval <= 0 || b.capacity <= 0 {
		b.interval = time.Second / time.Duration(preAuthLogRate)
		b.capacity = time.Duration(preAuthLogBurst) * b.interval
		b.credit = b.capacity
	}
	if b.last.IsZero() {
		b.last = now
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		if elapsed >= b.capacity-b.credit {
			b.credit = b.capacity
		} else {
			b.credit += elapsed
		}
		b.last = now
	} else if elapsed < 0 {
		b.last = now
	}
	if b.credit < b.interval {
		return false
	}
	b.credit -= b.interval
	return true
}

// handshakeGate bounds concurrent pre-authentication handshakes both globally
// (maxTotal, default 64) and per client network (maxPerSource, default 8:
// /32 for IPv4 including IPv4-mapped IPv6, /56 for IPv6).
type handshakeGate struct {
	mu           sync.Mutex
	maxTotal     int
	maxPerSource int
	total        int
	perSource    map[netip.Prefix]int
}

func newHandshakeGate(maxTotal, maxPerSource int) *handshakeGate {
	if maxTotal <= 0 {
		maxTotal = defaultMaxConcurrentHandshakes
	}
	if maxPerSource <= 0 {
		maxPerSource = defaultMaxHandshakesPerSource
	}
	return &handshakeGate{
		maxTotal:     maxTotal,
		maxPerSource: maxPerSource,
		perSource:    make(map[netip.Prefix]int),
	}
}

// handshakeSourceKey returns the network prefix used for per-source handshake
// concurrency limiting: /32 for IPv4 (including IPv4-mapped IPv6) and /56 for IPv6.
func handshakeSourceKey(addr net.Addr) netip.Prefix {
	if addr == nil {
		return netip.Prefix{}
	}
	var ip netip.Addr
	if ta, ok := addr.(*net.TCPAddr); ok {
		ip = ta.AddrPort().Addr()
	} else {
		raw := addr.String()
		if ap, err := netip.ParseAddrPort(raw); err == nil {
			ip = ap.Addr()
		} else if host, _, err := net.SplitHostPort(raw); err == nil {
			ip, _ = netip.ParseAddr(host)
		} else {
			ip, _ = netip.ParseAddr(raw)
		}
	}
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	if ip.Is6() {
		p, _ := ip.Prefix(56)
		return p
	}
	return netip.PrefixFrom(ip, 32)
}

// acquire reserves a pre-authentication handshake slot for addr, returning an idempotent
// release function on success or (nil, reason) when the global or per-source limit is reached.
func (g *handshakeGate) acquire(addr net.Addr) (release func(), reason string) {
	key := handshakeSourceKey(addr)
	g.mu.Lock()
	if g.total >= g.maxTotal {
		g.mu.Unlock()
		return nil, "global"
	}
	if g.perSource[key] >= g.maxPerSource {
		g.mu.Unlock()
		return nil, "per_source"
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
	}, ""
}

func (g *handshakeGate) counts() (total, sources int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total, len(g.perSource)
}

type servedTracking struct {
	accumulated   time.Duration
	activeSince   time.Duration
	lastConfirmed time.Duration
	active        bool
}

type unpublishedTracking struct {
	since store.Version
	servedTracking
}

type cachedBatchSeq struct {
	origin store.ServerID
	seq    uint64
	known  bool
}

type removedKeyMonitor struct {
	sk     servedKey
	since  store.Version
	origin store.ServerID
	seq    uint64
	known  bool
	failed bool
}

type peerRecord struct {
	id         store.ServerID
	name       string
	addresses  []string
	software   string
	registered bool
	removed    bool

	conn            *peerConn
	since           time.Time
	lastConfirmedAt time.Time
	peerState       State
	peerHave        map[store.ServerID]uint64
	hasHave         bool
	peerWaiting     bool
	lagMS           *uint64
	warnings        map[string]string
	clockSkewed     bool
	clockSkewDetail string

	// server.Group tracking (monotonic clock from opts.Running).
	caughtUpAt        time.Duration
	hasCaughtUp       bool
	pendingTargetSeq  uint64
	pendingTargetAt   time.Duration
	hasPublished      bool
	legacyNoPublished bool
	heldV3Batches     bool
	served            map[servedKey]servedTracking
	published         map[servedKey]servedTracking
	unpublished       map[servedKey]unpublishedTracking
}

type deferredBatch struct {
	peerID store.ServerID
	batch  store.Batch
}

type invalidOriginInfo struct {
	seq uint64
	err string
	at  time.Time
}

// Engine coordinates TLS 1.3 multi-master synchronization between all servers in a group
// (specs/008, D-0011, D-0012). Its exported methods are safe for concurrent use.
type Engine struct {
	opts       Options
	store      *store.Store
	logger     *ulog.Logger
	selfID     store.ServerID
	instanceID []byte
	cert       tls.Certificate
	secrets    *secretRing

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	startOnce     sync.Once
	stopOnce      sync.Once
	zeroOnce      sync.Once
	firstCopyOnce sync.Once

	// Metrics counters (lock-free).
	batchesSent         atomic.Uint64
	batchesReceived     atomic.Uint64
	snapshotsSent       atomic.Uint64
	snapshotsReceived   atomic.Uint64
	authFailures        atomic.Uint64
	slowPeerDrops       atomic.Uint64
	invalidBatches      atomic.Uint64
	duplicateIdentities atomic.Uint64

	// Dedicated rate limiter for pre-authentication handshake warning and security logs.
	preAuthLog preAuthLogBucket

	mu             sync.RWMutex
	started        bool
	stopped        bool
	listener       net.Listener
	listenAddr     string
	advertiseAddrs []string
	selfAddrs      map[string]bool
	seedAddrs      []string
	addrToPeer     map[string]store.ServerID

	localHave      map[store.ServerID]uint64
	peers          map[store.ServerID]*peerRecord
	globalWarnings map[string]string
	incompatAddrs  map[string]string
	invalidOrigins map[store.ServerID]invalidOriginInfo
	deferred       map[sentBatchKey]deferredBatch
	batchSeqCache  map[store.Version]cachedBatchSeq

	lastState  State
	stateSince time.Time

	peerDialers  map[store.ServerID]dialHandle
	seedDialers  map[string]dialHandle
	dialNotify   chan struct{}
	peerStateCh  chan struct{} // closed and replaced under e.mu whenever peer connectivity or peerHave changes
	selfRegDone  bool
	missingItems int
	missingRes   int

	// outboundExportSem bounds concurrent Phase 1 SQLite snapshot exports (SQLite -> disk spool)
	// so at least 2 of the 4 store s.reader connections stay available for API/sync/management reads
	// while never blocking healthy peers behind slow Phase 2 TCP senders (specs/008 RF-06).
	outboundExportSem chan struct{}

	// inboundSnapSem bounds concurrent inbound snapshot staging/imports across all peers so
	// simultaneous peers cannot multiply disk staging or SQLite import pressure.
	inboundSnapSem chan struct{}

	// Optional internal overrides used by white-box unit tests (nil/0 uses production defaults).
	handshakeGate      *handshakeGate
	maxSnapChunks      atomic.Int64
	maxSnapBytes       atomic.Int64
	outboundBytesLimit atomic.Int64
	applyBytesLimit    atomic.Int64
	missingPrivatePage int
	marshalBatchFn     func(store.Batch) ([]byte, error)
	marshalSnapshotFn  func(store.SnapshotChunk) ([]byte, error)
	encodeFrameFn      func(string, any) ([]byte, error)
	applyBatchFn       func(context.Context, store.Batch) (store.Result, error)
	applyBatchesFn     func(context.Context, []store.Batch) ([]store.Result, error)
	knownBatchesFn     func(context.Context, []store.BatchInfo) ([]bool, error)
	storeItemFn        func(context.Context, store.Key) (store.Item, error)
}

type dialHandle struct {
	cancel context.CancelFunc
	wake   chan struct{}
}

// New creates a new synchronization Engine. Call Start to begin listening and dialing peers.
func New(opts Options) (*Engine, error) {
	if opts.Store == nil {
		return nil, errors.New("sync: Store is required")
	}
	if len(opts.GroupSecret) == 0 {
		return nil, errNoSecret
	}
	o := opts.withDefaults()
	cert, err := generateEphemeralCert(o.Now())
	if err != nil {
		return nil, err
	}
	instID := make([]byte, 16)
	_, _ = rand.Read(instID)

	now := o.Now().UTC().Truncate(time.Millisecond)
	initState := StateSynchronized
	if !o.Store.FirstCopyDone() && !o.NewGroup {
		initState = StateWaiting
	} else if len(o.Peers) > 0 {
		initState = StateIsolated
	}

	secrets := newSecretRing(o.GroupSecret, o.PreviousSecret)
	o.GroupSecret = nil
	o.PreviousSecret = nil

	e := &Engine{
		opts:              o,
		store:             o.Store,
		logger:            o.Logger,
		selfID:            o.Store.ServerID(),
		instanceID:        instID,
		cert:              cert,
		secrets:           secrets,
		selfAddrs:         map[string]bool{},
		addrToPeer:        map[string]store.ServerID{},
		localHave:         map[store.ServerID]uint64{},
		peers:             map[store.ServerID]*peerRecord{},
		globalWarnings:    map[string]string{},
		incompatAddrs:     map[string]string{},
		invalidOrigins:    map[store.ServerID]invalidOriginInfo{},
		deferred:          map[sentBatchKey]deferredBatch{},
		batchSeqCache:     map[store.Version]cachedBatchSeq{},
		lastState:         initState,
		stateSince:        now,
		peerDialers:       map[store.ServerID]dialHandle{},
		seedDialers:       map[string]dialHandle{},
		dialNotify:        make(chan struct{}, 1),
		peerStateCh:       make(chan struct{}),
		outboundExportSem: make(chan struct{}, defaultMaxOutboundSnapshotExports),
		inboundSnapSem:    make(chan struct{}, defaultMaxInboundSnapshots),
		preAuthLog:        newPreAuthLogBucket(preAuthLogBurst, preAuthLogRate),
		handshakeGate:     newHandshakeGate(o.MaxConcurrentHandshakes, o.MaxHandshakesPerSource),
	}
	return e, nil
}

// Start initializes group state, opens the TCP listener (if configured), registers this
// server in KindServer when ready, and starts full-mesh peer discovery and synchronization.
func (e *Engine) Start(ctx context.Context) error {
	var startErr error
	startedNow := false
	e.startOnce.Do(func() {
		startedNow = true
		startErr = e.start(ctx)
	})
	if !startedNow {
		return errAlreadyStarted
	}
	return startErr
}

func (e *Engine) start(ctx context.Context) error {
	// 1. Initialize or verify group identity according to specs/008:23-32.
	if e.opts.NewGroup {
		if _, err := e.store.InitGroup(ctx, nil); err != nil {
			return fmt.Errorf("sync: init group: %w", err)
		}
		if !e.store.FirstCopyDone() {
			if err := e.store.MarkFirstCopyDone(ctx); err != nil {
				return fmt.Errorf("sync: mark first copy done: %w", err)
			}
		}
	} else if e.store.FirstCopyDone() {
		// Upgraded standalone database from earlier schema without group_id.
		if _, ok := e.store.GroupID(); !ok {
			if _, err := e.store.InitGroup(ctx, nil); err != nil {
				return fmt.Errorf("sync: init group for existing store: %w", err)
			}
		}
	}

	// 2. Open TCP listener if configured.
	var ln net.Listener
	if e.opts.Listener != nil {
		ln = e.opts.Listener
	} else if e.opts.Listen != "" {
		var lc net.ListenConfig
		var err error
		ln, err = lc.Listen(ctx, "tcp", e.opts.Listen)
		if err != nil {
			return fmt.Errorf("sync: listen %s: %w", e.opts.Listen, err)
		}
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e.ctx, e.cancel = runCtx, cancel

	e.mu.Lock()
	e.started = true
	e.listener = ln
	if ln != nil {
		e.listenAddr = ln.Addr().String()
		e.selfAddrs[e.listenAddr] = true
	}
	e.advertiseAddrs = resolveAdvertiseAddrs(e.opts.Advertise, e.listenAddr)
	for _, a := range e.advertiseAddrs {
		e.selfAddrs[a] = true
	}
	e.seedAddrs = dedupAddrs(e.opts.Peers, e.selfAddrs)
	e.mu.Unlock()

	// 3. Load initial store summary and KindServer list.
	if err := e.refreshStoreState(ctx); err != nil {
		e.abortStart(ln)
		return err
	}

	// 4. Register self in KindServer once ready (if not already removed).
	if e.store.FirstCopyDone() {
		if err := e.ensureSelfRegistered(ctx); err != nil {
			e.logWarn("failed to register server in group list", ulog.Err(err))
		} else {
			_ = e.refreshStoreState(ctx)
		}
	}

	// 5. Subscribe to store mutations before starting network loops so no local batch is missed.
	sub := e.store.Subscribe()

	if ln != nil {
		e.wg.Add(1)
		go e.acceptLoop(runCtx, ln)
	}

	e.wg.Add(3)
	go e.subscribeLoop(runCtx, sub)
	go e.deferredLoop(runCtx)
	go e.dialManagerLoop(runCtx)

	e.reconcileDialers()
	return nil
}

func (e *Engine) abortStart(ln net.Listener) {
	e.mu.Lock()
	e.started = false
	if e.listener == ln {
		e.listener = nil
	}
	e.mu.Unlock()
	if e.cancel != nil {
		e.cancel()
	}
	if ln != nil && e.opts.Listener == nil {
		_ = ln.Close()
	}
}

// Stop shuts down the listener, closes all peer connections, and waits for background
// goroutines to finish or until ctx is canceled.
func (e *Engine) Stop(ctx context.Context) error {
	e.stopOnce.Do(func() {
		e.mu.Lock()
		e.stopped = true
		e.notifyPeerStateLocked()
		ln := e.listener
		var conns []*peerConn
		for _, p := range e.peers {
			if p.conn != nil {
				conns = append(conns, p.conn)
			}
		}
		for _, h := range e.peerDialers {
			h.cancel()
		}
		clear(e.peerDialers)
		for _, h := range e.seedDialers {
			h.cancel()
		}
		clear(e.seedDialers)
		cancel := e.cancel
		e.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if ln != nil {
			_ = ln.Close()
		}
		for _, pc := range conns {
			pc.close()
		}
	})

	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		e.zeroSecretsAfterWait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) zeroSecretsAfterWait() {
	e.zeroOnce.Do(func() {
		e.secrets.zero()
		e.mu.Lock()
		for k, d := range e.deferred {
			clearSyncBatchPrivate(&d.batch)
			delete(e.deferred, k)
		}
		e.mu.Unlock()
	})
}

// Addr returns the actual TCP listener address (host:port), or "" if not listening.
func (e *Engine) Addr() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.listenAddr
}

// SetSecrets atomically updates the active and previous group secrets for zero-downtime
// secret rotation (specs/008:44-50, 153). Empty current is rejected without modifying active secrets.
// Existing connections authenticated with a retired secret are immediately closed so peers
// re-authenticate with the active secret.
func (e *Engine) SetSecrets(current, previous []byte) error {
	if len(current) == 0 {
		return errNoSecret
	}
	e.secrets.set(current, previous)

	var toDrop []*peerConn
	var wakes []chan struct{}

	e.mu.Lock()
	for _, p := range e.peers {
		if p.conn != nil && !e.secrets.acceptsDigest(p.conn.secretHash) {
			p.conn.closedForAuth.Store(true)
			toDrop = append(toDrop, p.conn)
		}
	}
	for _, h := range e.peerDialers {
		wakes = append(wakes, h.wake)
	}
	for _, h := range e.seedDialers {
		wakes = append(wakes, h.wake)
	}
	e.mu.Unlock()

	for _, pc := range toDrop {
		pc.close()
	}
	for _, ch := range wakes {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

// Status returns the live synchronization status of this server (compatible with api.SyncStatus).
func (e *Engine) Status() Status {
	hasAlgRoll := e.hasAlgorithmRollover()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.computeStatusLocked(hasAlgRoll)
}

// Peers returns the live synchronization state of all known remote peers (compatible with api.SyncPeer).
func (e *Engine) Peers() []PeerStatus {
	hasAlgRoll := e.hasAlgorithmRollover()
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]PeerStatus, 0, len(e.peers))
	for _, p := range e.peers {
		if p.removed && p.conn == nil {
			continue
		}
		out = append(out, e.peerStatusLocked(p, hasAlgRoll))
	}
	slices.SortFunc(out, func(a, b PeerStatus) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// PeerConfirmed returns a deep copy of the latest batch sequence summary confirmed by
// each currently connected peer (peerID -> originID -> seq) that has reported a have
// message on its active connection, regardless of whether that peer reports synchronized,
// partial, or delayed state. The returned map can be passed directly to
// store.RetentionOptions.PeerConfirmed.
func (e *Engine) PeerConfirmed() map[store.ServerID]map[store.ServerID]uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make(map[store.ServerID]map[store.ServerID]uint64)
	for id, p := range e.peers {
		if id == 0 || p == nil || p.conn == nil || !p.hasHave || p.peerHave == nil {
			continue
		}
		out[id] = maps.Clone(p.peerHave)
	}
	return out
}

// notifyPeerStateLocked wakes all goroutines waiting on peer connectivity or replication progress.
// Caller must hold e.mu.Lock().
func (e *Engine) notifyPeerStateLocked() {
	if e.peerStateCh != nil {
		close(e.peerStateCh)
	}
	e.peerStateCh = make(chan struct{})
}

// ConnectedPeerIDs returns the sorted ServerIDs of all remote non-removed peers currently connected.
func (e *Engine) ConnectedPeerIDs() []store.ServerID {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var out []store.ServerID
	for id, p := range e.peers {
		if id != 0 && p != nil && !p.removed && p.conn != nil {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// SyncedPeerIDs returns the sorted ServerIDs of all remote non-removed peers that are currently
// connected, have reported a have summary, and are not in the initial waiting state (specs/025 §6).
func (e *Engine) SyncedPeerIDs() []store.ServerID {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var out []store.ServerID
	for id, p := range e.peers {
		if id != 0 && p != nil && !p.removed && p.conn != nil && p.hasHave && !p.peerWaiting {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// SyncedPeerIDsForProtocol returns the sorted ServerIDs of all remote non-removed peers that
// are currently connected, have reported a have summary, are not in the initial waiting state,
// and negotiated at least protocol version minProto (specs/025 §6).
func (e *Engine) SyncedPeerIDsForProtocol(minProto int) []store.ServerID {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var out []store.ServerID
	for id, p := range e.peers {
		if id != 0 && p != nil && !p.removed && p.conn != nil && p.hasHave && !p.peerWaiting && p.conn.protoVersion >= minProto {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// QuorumInfo returns the current multi-master quorum status of this node (specs/025 §6, D-0010).
// HasQuorum is true iff this node has finished its initial copy and (ConnectedSynced + 1) > TotalServers / 2.
func (e *Engine) QuorumInfo() QuorumStatus {
	selfReady := e.store.FirstCopyDone()
	e.mu.RLock()
	others := e.activeOtherPeersLocked()
	unresolved := e.unresolvedSeedCountLocked()
	connectedSynced := 0
	for _, p := range others {
		if p.conn != nil && p.hasHave && !p.peerWaiting {
			connectedSynced++
		}
	}
	e.mu.RUnlock()

	total := len(others) + unresolved + 1
	hasQuorum := selfReady && (connectedSynced+1)*2 > total
	return QuorumStatus{
		SelfID:          e.selfID,
		SelfReady:       selfReady,
		ConnectedSynced: connectedSynced,
		TotalServers:    total,
		HasQuorum:       hasQuorum,
	}
}

// WaitPeerReplication blocks until every currently connected, non-removed, non-waiting remote
// peer has confirmed at least sequence seq for origin (or disconnects), or until ctx is canceled
// or the engine stops (specs/025 §4). Returns nil immediately when seq == 0 or no remote peers
// are connected.
func (e *Engine) WaitPeerReplication(ctx context.Context, origin store.ServerID, seq uint64) error {
	return e.WaitPeerReplicationForVersion(ctx, origin, seq, store.Version{})
}

// WaitPeerReplicationForVersion blocks until every currently connected, non-removed, non-waiting
// remote peer has replicated (origin, seq, ver) or disconnects, or until ctx is canceled or the
// engine stops (specs/025 §4). In addition to direct sequence confirmation via peerHave[origin] >= seq,
// an older-protocol peer held back by higher-protocol batches is considered satisfied as soon as a
// protocol-filtered snapshot has delivered compatible state at or past ver (compatSnapClocks[origin] >= ver).
func (e *Engine) WaitPeerReplicationForVersion(ctx context.Context, origin store.ServerID, seq uint64, ver store.Version) error {
	if seq == 0 && ver.IsZero() {
		return nil
	}
	type compatPeerCheck struct {
		conn   *peerConn
		heldV3 bool
	}
	for {
		e.mu.RLock()
		if e.stopped {
			e.mu.RUnlock()
			return context.Canceled
		}
		allConfirmed := true
		var compatChecks []compatPeerCheck
		for _, p := range e.peers {
			if p == nil || p.removed || p.conn == nil || p.peerWaiting {
				continue
			}
			if !p.hasHave {
				allConfirmed = false
				break
			}
			if seq > 0 && p.peerHave[origin] >= seq {
				continue
			}
			if !ver.IsZero() && p.conn.protoVersion > 0 && p.conn.protoVersion < ProtocolVersion {
				compatChecks = append(compatChecks, compatPeerCheck{
					conn:   p.conn,
					heldV3: p.heldV3Batches,
				})
				continue
			}
			allConfirmed = false
			break
		}
		ch := e.peerStateCh
		e.mu.RUnlock()

		if allConfirmed {
			for _, chk := range compatChecks {
				chk.conn.mu.Lock()
				snapVer := chk.conn.compatSnapClocks[origin]
				satisfied := !chk.conn.closed &&
					(chk.heldV3 || chk.conn.snapOmittedForProto) &&
					!snapVer.IsZero() && !snapVer.Less(ver)
				chk.conn.mu.Unlock()
				if !satisfied {
					allConfirmed = false
					break
				}
			}
		}
		if allConfirmed {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

// PeerMissingPrivate returns a deduplicated, sorted copy of all batch versions currently
// requested in MissingPrivate by connected peers. Callers can pass these versions into
// store.RetentionOptions.ProtectedBatches so local retention does not purge batches while
// a connected peer is still waiting for their private parts (specs/008:81-85, specs/004:48).
func (e *Engine) PeerMissingPrivate() []store.Version {
	e.mu.RLock()
	conns := make([]*peerConn, 0, len(e.peers))
	for _, p := range e.peers {
		if p != nil && p.conn != nil {
			conns = append(conns, p.conn)
		}
	}
	e.mu.RUnlock()

	if len(conns) == 0 {
		return nil
	}

	seen := make(map[store.Version]struct{})
	for _, pc := range conns {
		pc.mu.Lock()
		if !pc.closed {
			if len(pc.peerMissingPrev) > 0 || len(pc.peerMissingCycle) > 0 {
				for v := range pc.peerMissingPrev {
					if !v.IsZero() {
						seen[v] = struct{}{}
					}
				}
				for v := range pc.peerMissingCycle {
					if !v.IsZero() {
						seen[v] = struct{}{}
					}
				}
			} else {
				for _, v := range pc.peerMissing {
					if !v.IsZero() {
						seen[v] = struct{}{}
					}
				}
			}
		}
		pc.mu.Unlock()
	}
	if len(seen) == 0 {
		return nil
	}

	out := make([]store.Version, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b store.Version) int {
		switch {
		case a.Less(b):
			return -1
		case b.Less(a):
			return 1
		default:
			return 0
		}
	})
	return out
}

// Stats returns a snapshot of synchronization counters and gauges for Prometheus metrics.
func (e *Engine) Stats() Stats {
	hasAlgRoll := e.hasAlgorithmRollover()
	e.mu.Lock()
	st := e.computeStatusLocked(hasAlgRoll)
	peers := make([]PeerMetrics, 0, len(e.peers))
	for _, p := range e.peers {
		if p.removed && p.conn == nil {
			continue
		}
		ps := e.peerStatusLocked(p, hasAlgRoll)
		peers = append(peers, PeerMetrics{
			ID:              ps.ID,
			Name:            ps.Name,
			Connected:       ps.Connected,
			PendingBatches:  ps.PendingBatches,
			LagMS:           ps.LagMS,
			LastConfirmedAt: ps.LastConfirmedAt,
		})
	}
	missItems := e.missingItems
	missRes := e.missingRes
	e.mu.Unlock()

	slices.SortFunc(peers, func(a, b PeerMetrics) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return Stats{
		State:               st.State,
		PeersTotal:          st.PeersTotal,
		PeersConnected:      st.PeersConnected,
		PendingBatches:      st.PendingBatches,
		BatchesSent:         e.batchesSent.Load(),
		BatchesReceived:     e.batchesReceived.Load(),
		SnapshotsSent:       e.snapshotsSent.Load(),
		SnapshotsReceived:   e.snapshotsReceived.Load(),
		AuthFailures:        e.authFailures.Load(),
		SlowPeerDrops:       e.slowPeerDrops.Load(),
		InvalidBatches:      e.invalidBatches.Load(),
		DuplicateIdentities: e.duplicateIdentities.Load(),
		MissingPrivateItems: missItems,
		MissingPrivateRes:   missRes,
		Peers:               peers,
	}
}

// Received implements server.Group: reports whether this server has everything that each
// other server in the group had created until ago before now.
func (e *Engine) Received(ago time.Duration) bool {
	if ago < 0 || !e.store.FirstCopyDone() {
		return false
	}
	nowRun := e.opts.Running()

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.unresolvedSeedCountLocked() > 0 {
		return false
	}
	others := e.activeOtherPeersLocked()
	if len(others) == 0 {
		return true
	}
	for _, p := range others {
		if !p.hasCaughtUp {
			return false
		}
		if nowRun-p.caughtUpAt > ago {
			return false
		}
	}
	return true
}

// Served implements server.Group: returns the shortest duration for which every other server
// in the group has been serving the DNSSEC key in all its answers for zone.
func (e *Engine) Served(zone store.Key, key string) time.Duration {
	if !e.store.FirstCopyDone() {
		return 0
	}
	nowRun := e.opts.Running()
	sk := servedKey{
		Zone: zone.Zone.Lower().String(),
		View: zone.View,
		Key:  key,
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.unresolvedSeedCountLocked() > 0 {
		return 0
	}
	others := e.activeOtherPeersLocked()
	if len(others) == 0 {
		return time.Duration(math.MaxInt64)
	}
	shortest := time.Duration(math.MaxInt64)
	for _, p := range others {
		tr, ok := p.served[sk]
		if !ok {
			return 0
		}
		d := trackingDuration(tr, p.conn != nil, nowRun)
		if d < shortest {
			shortest = d
		}
	}
	return shortest
}

// Published implements server.Group: returns the shortest duration for which every other server
// in the group has been publishing key in the apex DNSKEY RRset of zone. Returns 0 if any active
// peer has not confirmed published DNSKEY state (including peers on a previous minor version that
// omit msgHave.Published, D-0034).
func (e *Engine) Published(zone store.Key, key string) time.Duration {
	if !e.store.FirstCopyDone() {
		return 0
	}
	nowRun := e.opts.Running()
	sk := servedKey{
		Zone: zone.Zone.Lower().String(),
		View: zone.View,
		Key:  key,
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.unresolvedSeedCountLocked() > 0 {
		return 0
	}
	others := e.activeOtherPeersLocked()
	if len(others) == 0 {
		return time.Duration(math.MaxInt64)
	}
	shortest := time.Duration(math.MaxInt64)
	for _, p := range others {
		if !p.hasPublished {
			return 0
		}
		tr, ok := p.published[sk]
		if !ok {
			return 0
		}
		d := trackingDuration(tr, p.conn != nil, nowRun)
		if d < shortest {
			shortest = d
		}
	}
	return shortest
}

// Unpublished implements server.Group: returns the shortest duration for which every other server
// in the group has synchronized past since and has NOT published key in the apex DNSKEY RRset of
// zone. Returns 0 if any active peer still publishes key, has not received since, or has not
// confirmed published DNSKEY state (including peers on a previous minor version, D-0034).
func (e *Engine) Unpublished(zone store.Key, key string, since store.Version) time.Duration {
	if !e.store.FirstCopyDone() {
		return 0
	}
	nowRun := e.opts.Running()
	sk := servedKey{
		Zone: zone.Zone.Lower().String(),
		View: zone.View,
		Key:  key,
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.unresolvedSeedCountLocked() > 0 {
		return 0
	}
	others := e.activeOtherPeersLocked()
	if len(others) == 0 {
		return time.Duration(math.MaxInt64)
	}
	shortest := time.Duration(math.MaxInt64)
	for _, p := range others {
		if !p.hasPublished {
			return 0
		}
		tr, ok := p.unpublished[sk]
		if !ok || (!since.IsZero() && tr.since != since) {
			return 0
		}
		d := trackingDuration(tr.servedTracking, p.conn != nil, nowRun)
		if d < shortest {
			shortest = d
		}
	}
	return shortest
}

// HasLegacyPeerWithoutPublished reports whether any active remote peer has reported a have
// message without the additive published DNSKEY list (previous minor version, D-0034).
func (e *Engine) HasLegacyPeerWithoutPublished() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, p := range e.activeOtherPeersLocked() {
		if p.legacyNoPublished {
			return true
		}
	}
	return false
}

func trackingDuration(tr servedTracking, connected bool, nowRun time.Duration) time.Duration {
	d := tr.accumulated
	if connected && tr.active {
		if delta := nowRun - tr.activeSince; delta > 0 {
			d += delta
		}
	} else if tr.active {
		if delta := tr.lastConfirmed - tr.activeSince; delta > 0 {
			d += delta
		}
	}
	if d < 0 {
		return 0
	}
	return d
}

func (e *Engine) hasAlgorithmRollover() bool {
	for _, z := range e.store.SecureZones() {
		if z.Key.View != "" {
			continue
		}
		if z.DNSSEC.AlgorithmRollover() {
			return true
		}
		if len(z.DNSSEC.Keys) == 0 {
			continue
		}
		inAlg := z.DNSSEC.Keys[0].Algorithm
		for i := range z.DNSSEC.Keys {
			k := &z.DNSSEC.Keys[i]
			if k.Algorithm == inAlg || k.PrivateLost {
				continue
			}
			if (k.DS.State == store.DSRemoved && k.Role != store.KeyActive && k.Role != store.KeyIncoming) ||
				(z.DNSSEC.State == store.DNSSECActive && k.Role == store.KeySpare) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) activeOtherPeersLocked() []*peerRecord {
	var out []*peerRecord
	for _, p := range e.peers {
		if p.removed {
			continue
		}
		if p.registered || p.conn != nil {
			out = append(out, p)
		}
	}
	return out
}

func (e *Engine) unresolvedSeedCountLocked() int {
	covered := make(map[string]bool, len(e.addrToPeer))
	for addr, id := range e.addrToPeer {
		if p := e.peers[id]; p != nil && (p.registered || p.conn != nil || p.removed) {
			covered[addr] = true
		}
	}
	for _, p := range e.peers {
		if p.registered || p.conn != nil || p.removed {
			for _, a := range p.addresses {
				covered[a] = true
			}
		}
	}
	count := 0
	for _, addr := range e.seedAddrs {
		if e.selfAddrs[addr] || covered[addr] {
			continue
		}
		count++
	}
	return count
}

func (e *Engine) computeStatusLocked(hasAlgRoll bool) Status {
	others := e.activeOtherPeersLocked()
	unresolved := e.unresolvedSeedCountLocked()
	peersTotal := len(others) + unresolved
	peersConnected := 0
	var pendingTotal uint64
	anyMissingHave := false

	for _, p := range others {
		if p.conn != nil {
			peersConnected++
			if !p.hasHave {
				anyMissingHave = true
				continue
			}
			sendPend, recvPend := summaryDiff(e.localHave, p.peerHave)
			pendingTotal += sendPend + recvPend
		} else if len(p.peerHave) > 0 {
			sendPend, recvPend := summaryDiff(e.localHave, p.peerHave)
			pendingTotal += sendPend + recvPend
		}
	}
	pendingTotal += uint64(len(e.deferred))

	var state State
	switch {
	case !e.store.FirstCopyDone():
		state = StateWaiting
	case peersTotal > 0 && peersConnected == 0:
		state = StateIsolated
	case peersConnected < peersTotal:
		state = StatePartial
	case pendingTotal > 0 || anyMissingHave:
		state = StateDelayed
	default:
		state = StateSynchronized
	}

	if state != e.lastState {
		e.lastState = state
		e.stateSince = e.opts.Now().UTC().Truncate(time.Millisecond)
	}

	warnings := e.collectGlobalWarningsLocked(hasAlgRoll)
	return Status{
		State:          state,
		Since:          e.stateSince,
		PeersTotal:     peersTotal,
		PeersConnected: peersConnected,
		PendingBatches: pendingTotal,
		Warnings:       warnings,
	}
}

func (e *Engine) peerStatusLocked(p *peerRecord, hasAlgRoll bool) PeerStatus {
	var lagCopy *uint64
	var state State
	if p.conn != nil {
		state = p.peerState
		if p.lagMS != nil {
			v := *p.lagMS
			lagCopy = &v
		}
	}
	var pending uint64
	if p.hasHave || len(p.peerHave) > 0 {
		sendPend, _ := summaryDiff(e.localHave, p.peerHave)
		pending = sendPend
	}
	warnings := mapToWarnings(p.warnings)
	if info, halted := e.invalidOrigins[p.id]; halted && len(warnings) < maxWarningsKept {
		warnings = append(warnings, Warning{
			Code:   WarningIncompatibleVersion,
			Detail: formatInvalidOriginDetail(p.id, p.name, info),
		})
	}
	if hasAlgRoll && !p.removed && (p.registered || p.conn != nil) && p.legacyNoPublished && len(warnings) < maxWarningsKept {
		warnings = append(warnings, Warning{
			Code:   WarningIncompatibleVersion,
			Detail: formatLegacyPublishedDetail(p.id, p.name),
		})
	}
	if !p.removed && p.conn != nil && p.heldV3Batches && len(warnings) < maxWarningsKept {
		warnings = append(warnings, Warning{
			Code:   WarningIncompatibleVersion,
			Detail: formatHeldV3Detail(p.id, p.name),
		})
	}
	return PeerStatus{
		ID:              p.id.String(),
		Name:            p.name,
		State:           state,
		Addresses:       slices.Clone(p.addresses),
		Software:        p.software,
		Connected:       p.conn != nil,
		Since:           p.since,
		LastConfirmedAt: p.lastConfirmedAt,
		PendingBatches:  pending,
		LagMS:           lagCopy,
		Warnings:        warnings,
	}
}

func (e *Engine) collectGlobalWarningsLocked(hasAlgRoll bool) []Warning {
	merged := make(map[string]string, len(e.globalWarnings))
	maps.Copy(merged, e.globalWarnings)
	for _, p := range e.peers {
		if p.removed && p.conn == nil {
			continue
		}
		for code, detail := range p.warnings {
			if _, exists := merged[code]; !exists {
				merged[code] = detail
			}
		}
	}
	out := mapToWarnings(merged)
	if len(e.invalidOrigins) > 0 && len(out) < maxWarningsKept {
		for _, orig := range slices.Sorted(maps.Keys(e.invalidOrigins)) {
			if len(out) >= maxWarningsKept {
				break
			}
			var peerName string
			if p := e.peers[orig]; p != nil {
				peerName = p.name
			}
			out = append(out, Warning{
				Code:   WarningIncompatibleVersion,
				Detail: formatInvalidOriginDetail(orig, peerName, e.invalidOrigins[orig]),
			})
		}
	}
	if hasAlgRoll && len(out) < maxWarningsKept {
		for _, id := range slices.Sorted(maps.Keys(e.peers)) {
			if len(out) >= maxWarningsKept {
				break
			}
			p := e.peers[id]
			if p == nil || p.removed || (!p.registered && p.conn == nil) || !p.legacyNoPublished {
				continue
			}
			out = append(out, Warning{
				Code:   WarningIncompatibleVersion,
				Detail: formatLegacyPublishedDetail(p.id, p.name),
			})
		}
	}
	if len(out) < maxWarningsKept {
		for _, id := range slices.Sorted(maps.Keys(e.peers)) {
			if len(out) >= maxWarningsKept {
				break
			}
			p := e.peers[id]
			if p == nil || p.removed || p.conn == nil || !p.heldV3Batches {
				continue
			}
			out = append(out, Warning{
				Code:   WarningIncompatibleVersion,
				Detail: formatHeldV3Detail(p.id, p.name),
			})
		}
	}
	return out
}

func formatHeldV3Detail(id store.ServerID, peerName string) string {
	label := peerName
	if label == "" {
		label = id.String()
	}
	return fmt.Sprintf("Peer %s is running an older protocol version; higher-version sync batches (such as multi-tenant, $GENERATE rules, or zone certificates/managed keys) are held back until it is upgraded.", label)
}

func (e *Engine) setPeerHeldV3(peerID store.ServerID, held bool) {
	var warnLabel string
	e.mu.Lock()
	if p := e.peers[peerID]; p != nil && p.conn != nil {
		prev := p.heldV3Batches
		p.heldV3Batches = held
		if !prev && held {
			warnLabel = p.name
			if warnLabel == "" {
				warnLabel = peerID.String()
			}
		}
		if prev != held || held {
			e.notifyPeerStateLocked()
		}
	}
	e.mu.Unlock()
	if warnLabel != "" {
		e.logWarn("withholding higher-version sync batches from peer on older protocol version until upgrade",
			ulog.String("peer_id", peerID.String()),
			ulog.String("peer", warnLabel),
		)
	}
}

func formatLegacyPublishedDetail(id store.ServerID, peerName string) string {
	label := peerName
	if label == "" {
		label = id.String()
	}
	return fmt.Sprintf("Peer %s is running an older version that does not report published DNSKEY records; algorithm rollover is paused until it is upgraded.", label)
}

func formatInvalidOriginDetail(origin store.ServerID, peerName string, info invalidOriginInfo) string {
	label := peerName
	if label == "" {
		label = origin.String()
	}
	return fmt.Sprintf("An invalid batch %d from %s stopped its summary: %s", info.seq, label, info.err)
}

func mapToWarnings(m map[string]string) []Warning {
	if len(m) == 0 {
		return nil
	}
	codes := slices.Sorted(maps.Keys(m))
	out := make([]Warning, 0, min(len(codes), maxWarningsKept))
	for _, code := range codes {
		out = append(out, Warning{Code: code, Detail: m[code]})
		if len(out) == maxWarningsKept {
			break
		}
	}
	return out
}

func summaryDiff(local, peer map[store.ServerID]uint64) (toSend, toRecv uint64) {
	for orig, lseq := range local {
		if pseq := peer[orig]; lseq > pseq {
			toSend += lseq - pseq
		}
	}
	for orig, pseq := range peer {
		if lseq := local[orig]; pseq > lseq {
			toRecv += pseq - lseq
		}
	}
	return toSend, toRecv
}

func (e *Engine) acceptLoop(ctx context.Context, ln net.Listener) {
	defer e.wg.Done()
	gate := e.handshakeGate
	if gate == nil {
		gate = newHandshakeGate(e.opts.MaxConcurrentHandshakes, e.opts.MaxHandshakesPerSource)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			e.logWarn("sync listener accept error", ulog.Err(err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		release, reason := gate.acquire(conn.RemoteAddr())
		if release == nil {
			e.logPreAuthWarn("sync listener handshake limit reached; rejecting connection",
				ulog.String("remote", remoteAddrString(conn)),
				ulog.String("limit", reason),
			)
			_ = conn.Close()
			continue
		}
		e.wg.Add(1)
		go func(c net.Conn, rel func()) {
			defer e.wg.Done()
			e.serveInboundConn(ctx, c, rel)
		}(conn, release)
	}
}

func (e *Engine) serveInboundConn(ctx context.Context, rawConn net.Conn, release func()) {
	pc, hello, err := func() (*peerConn, *msgHello, error) {
		defer release()
		return e.handshake(ctx, rawConn, false, "")
	}()
	if err != nil {
		return
	}
	ok, rejCode, rejDetail := e.attachConn(pc, hello)
	if !ok {
		if rejCode != "" {
			sendImmediateError(pc.tlsConn, rejCode, rejDetail)
		}
		pc.close()
		return
	}
	pc.run(ctx)
	e.detachConn(pc)
}

func (e *Engine) serveConn(ctx context.Context, rawConn net.Conn, outbound bool, dialedAddr string) {
	pc, hello, err := e.handshake(ctx, rawConn, outbound, dialedAddr)
	if err != nil {
		return
	}
	ok, rejCode, rejDetail := e.attachConn(pc, hello)
	if !ok {
		if rejCode != "" {
			sendImmediateError(pc.tlsConn, rejCode, rejDetail)
		}
		pc.close()
		return
	}
	pc.run(ctx)
	e.detachConn(pc)
}

func (e *Engine) attachConn(pc *peerConn, hello *msgHello) (ok bool, rejectCode, rejectDetail string) {
	now := e.opts.Now().UTC().Truncate(time.Millisecond)
	var replaced *peerConn

	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return false, "", ""
	}
	// Re-validate secret digest under e.mu to close TOCTOU window with SetSecrets.
	if !e.secrets.acceptsDigest(pc.secretHash) {
		e.mu.Unlock()
		return false, errCodeAuthFailed, "group secret was rotated"
	}
	p := e.ensurePeerLocked(pc.peerID)
	if p.removed {
		e.mu.Unlock()
		return false, errCodeServerRemoved, "server has been removed from the group"
	}
	// Always map dialedAddr -> peerID even if this connection loses the tie-breaker,
	// so seed addresses differing from hello.Addresses do not remain unresolved.
	if pc.dialedAddr != "" {
		e.addrToPeer[pc.dialedAddr] = pc.peerID
	}
	if p.conn != nil {
		// Simultaneous connection tie-breaker (specs/008:40):
		// keep the connection opened by the server with the lower ServerID.
		if p.conn.outbound != pc.outbound {
			if pc.initiator < p.conn.initiator {
				replaced = p.conn
			} else {
				e.mu.Unlock()
				if pc.dialedAddr != "" {
					e.reconcileDialers()
				}
				return false, errCodeDuplicateConnection, "keeping connection opened by lower server identity"
			}
		} else {
			// Same direction reconnect replacing a stale connection.
			replaced = p.conn
		}
	}
	pausePeerServedLocked(p)
	p.conn = pc
	p.since = now
	p.hasHave = false
	p.peerState = ""
	if hello.ServerName != "" {
		p.name = hello.ServerName
	}
	var boundedAddrs []string
	if len(hello.Addresses) > 0 {
		boundedAddrs = hello.Addresses
		if len(boundedAddrs) > maxPeerAddresses {
			boundedAddrs = boundedAddrs[:maxPeerAddresses]
		}
		p.addresses = slices.Clone(boundedAddrs)
	}
	if hello.Software != "" {
		p.software = hello.Software
	}
	for _, a := range boundedAddrs {
		e.addrToPeer[a] = pc.peerID
	}
	// Clear incompatible_version warning on successful compatible connection.
	p.heldV3Batches = false
	delete(p.warnings, WarningIncompatibleVersion)
	delete(e.incompatAddrs, incompatPeerKey(pc.peerID))
	if pc.dialedAddr != "" {
		delete(e.incompatAddrs, pc.dialedAddr)
	}
	for _, a := range boundedAddrs {
		delete(e.incompatAddrs, a)
	}
	for _, a := range p.addresses {
		delete(e.incompatAddrs, a)
	}
	for addr := range e.incompatAddrs {
		if e.addrToPeer[addr] == pc.peerID {
			delete(e.incompatAddrs, addr)
		}
	}
	e.recomputeIncompatibleVersionWarningLocked()
	e.mu.Unlock()

	if replaced != nil {
		replaced.closeWithError(errCodeDuplicateConnection, "replaced by preferred connection")
	}
	e.reconcileDialers()
	return true, "", ""
}

func pauseTracking(tr servedTracking) servedTracking {
	if !tr.active {
		return tr
	}
	if tr.lastConfirmed > tr.activeSince {
		tr.accumulated += tr.lastConfirmed - tr.activeSince
	}
	tr.active = false
	return tr
}

func pausePeerServedLocked(p *peerRecord) {
	for sk, tr := range p.served {
		if tr.active {
			p.served[sk] = pauseTracking(tr)
		}
	}
	for sk, tr := range p.published {
		if tr.active {
			p.published[sk] = pauseTracking(tr)
		}
	}
	for sk, tr := range p.unpublished {
		if tr.active {
			tr.servedTracking = pauseTracking(tr.servedTracking)
			p.unpublished[sk] = tr
		}
	}
}

func (e *Engine) detachConn(pc *peerConn) {
	now := e.opts.Now().UTC().Truncate(time.Millisecond)
	var wake chan struct{}

	e.mu.Lock()
	if p := e.peers[pc.peerID]; p != nil && p.conn == pc {
		p.conn = nil
		p.since = now
		p.lagMS = nil
		p.peerState = ""
		p.hasHave = false
		p.heldV3Batches = false
		pausePeerServedLocked(p)
		if pc.closedForAuth.Load() {
			if h, ok := e.peerDialers[pc.peerID]; ok {
				wake = h.wake
			} else if pc.dialedAddr != "" {
				if h, ok := e.seedDialers[pc.dialedAddr]; ok {
					wake = h.wake
				}
			}
		}
		e.notifyPeerStateLocked()
	}
	e.mu.Unlock()

	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (e *Engine) ensurePeerLocked(id store.ServerID) *peerRecord {
	p := e.peers[id]
	if p == nil {
		p = &peerRecord{
			id:          id,
			since:       e.opts.Now().UTC().Truncate(time.Millisecond),
			peerHave:    map[store.ServerID]uint64{},
			warnings:    map[string]string{},
			served:      map[servedKey]servedTracking{},
			published:   map[servedKey]servedTracking{},
			unpublished: map[servedKey]unpublishedTracking{},
		}
		e.peers[id] = p
	}
	return p
}

func (e *Engine) subscribeLoop(ctx context.Context, sub *store.Subscription) {
	defer e.wg.Done()
	defer sub.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.Ready():
			changes := sub.Take()
			e.onStoreChanged(ctx, changes)
		}
	}
}

func (e *Engine) onStoreChanged(ctx context.Context, changes store.Changes) {
	if ctx.Err() != nil {
		return
	}
	needServerRefresh := changes.Missed
	if !needServerRefresh {
		for _, k := range changes.Keys {
			if k.Kind == store.KindServer {
				needServerRefresh = true
				break
			}
		}
	}
	_ = e.refreshLocalSummary(ctx)
	if needServerRefresh {
		_ = e.refreshServerList(ctx)
	}
	e.notifyAllPeers()
}

func (e *Engine) filterUnknownBatches(ctx context.Context, group []store.Batch) (toApply, skipped []store.Batch) {
	if len(group) == 0 {
		return nil, nil
	}
	e.mu.RLock()
	missingItems, missingRes := e.missingItems, e.missingRes
	var candIdx []int
	var candInfo []store.BatchInfo
	for i, b := range group {
		if b.Origin != e.selfID && b.Seq > 0 && b.Seq <= e.localHave[b.Origin] &&
			((missingItems == 0 && missingRes == 0) || !batchHasPrivate(b)) {
			candIdx = append(candIdx, i)
			candInfo = append(candInfo, b.BatchInfo)
		}
	}
	e.mu.RUnlock()

	if len(candIdx) == 0 {
		return group, nil
	}

	known, err := e.knownStoreBatches(ctx, candInfo)
	if err != nil {
		// Fail-safe: on any read or context error, forward all batches to ApplyBatches.
		return group, nil
	}

	skip := make([]bool, len(group))
	skippedAny := false
	for j, idx := range candIdx {
		if j < len(known) && known[j] {
			skip[idx] = true
			skippedAny = true
		}
	}
	if !skippedAny {
		return group, nil
	}

	toApply = make([]store.Batch, 0, len(group)-len(candIdx))
	skipped = make([]store.Batch, 0, len(candIdx))
	for i, b := range group {
		if skip[i] {
			skipped = append(skipped, b)
		} else {
			toApply = append(toApply, b)
		}
	}
	return toApply, skipped
}

func batchHasPrivate(b store.Batch) bool {
	for i := range b.Changes {
		if len(b.Changes[i].Private.Reveal()) > 0 {
			return true
		}
	}
	return false
}

func (e *Engine) refreshAfterApply(ctx context.Context, serverChanged bool) {
	_ = e.refreshLocalSummary(ctx)
	if serverChanged {
		_ = e.refreshServerList(ctx)
	}
}

func (e *Engine) onSnapshotImported(ctx context.Context) {
	e.clearSnapshotFailed()
	if err := e.ensureSelfRegistered(ctx); err != nil {
		e.logWarn("failed to register server after snapshot import", ulog.Err(err))
	}
	_ = e.refreshStoreState(ctx)
	e.completeFirstCopy()
	e.reconcileDialers()
	e.broadcastHave(ctx)
}

func (e *Engine) completeFirstCopy() {
	e.firstCopyOnce.Do(func() {
		if e.opts.OnFirstCopyDone != nil {
			e.opts.OnFirstCopyDone()
		}
	})
}

func (e *Engine) notifyAllPeers() {
	e.mu.RLock()
	conns := make([]*peerConn, 0, len(e.peers))
	for _, p := range e.peers {
		if p.conn != nil {
			conns = append(conns, p.conn)
		}
	}
	e.mu.RUnlock()
	for _, pc := range conns {
		pc.notifySync()
	}
}

func (e *Engine) broadcastHave(ctx context.Context) {
	e.mu.RLock()
	conns := make([]*peerConn, 0, len(e.peers))
	for _, p := range e.peers {
		if p.conn != nil {
			conns = append(conns, p.conn)
		}
	}
	e.mu.RUnlock()
	for _, pc := range conns {
		pc.sendHave(ctx)
	}
}

func (e *Engine) refreshStoreState(ctx context.Context) error {
	if err := e.refreshLocalSummary(ctx); err != nil {
		return err
	}
	return e.refreshServerList(ctx)
}

func (e *Engine) refreshLocalSummary(ctx context.Context) error {
	have, err := e.store.Received(ctx)
	if err != nil {
		return err
	}
	missItems, missRes, err := e.store.CountMissingPrivate(ctx)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.localHave = have
	e.missingItems = missItems
	e.missingRes = missRes
	for _, p := range e.peers {
		if p.pendingTargetSeq > 0 && have[p.id] >= p.pendingTargetSeq {
			if !p.hasCaughtUp || p.pendingTargetAt > p.caughtUpAt {
				p.caughtUpAt = p.pendingTargetAt
				p.hasCaughtUp = true
			}
			p.pendingTargetSeq = 0
		}
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) refreshServerList(ctx context.Context) error {
	items, err := e.store.Items(ctx, store.Query{Kind: store.KindServer})
	if err != nil {
		return err
	}
	live := make(map[store.ServerID]ServerData, len(items))
	for _, item := range items {
		id, err := store.ParseServerID(item.Key.ID)
		if err != nil || id == 0 || id == e.selfID {
			continue
		}
		var data ServerData
		_ = json.Unmarshal(item.Value.Data, &data)
		live[id] = data
	}

	var toKick []*peerConn

	e.mu.Lock()
	for id, data := range live {
		p := e.ensurePeerLocked(id)
		p.registered = true
		p.removed = false
		if data.Name != "" {
			p.name = data.Name
		}
		if len(data.Addresses) > 0 {
			addrs := data.Addresses
			if len(addrs) > maxPeerAddresses {
				addrs = addrs[:maxPeerAddresses]
			}
			p.addresses = slices.Clone(addrs)
			for _, a := range addrs {
				e.addrToPeer[a] = id
			}
		}
		if data.Software != "" {
			p.software = data.Software
		}
	}
	removedAny := false
	for id, p := range e.peers {
		if _, ok := live[id]; !ok && p.registered {
			// Server was removed from KindServer list (specs/008:115-119)!
			p.registered = false
			p.removed = true
			p.hasPublished = false
			p.legacyNoPublished = false
			p.heldV3Batches = false
			clear(p.served)
			clear(p.published)
			clear(p.unpublished)
			removedAny = true
			delete(p.warnings, WarningIncompatibleVersion)
			delete(p.warnings, WarningSnapshotFailed)
			delete(e.incompatAddrs, incompatPeerKey(id))
			for _, a := range p.addresses {
				delete(e.incompatAddrs, a)
			}
			for addr := range e.incompatAddrs {
				if e.addrToPeer[addr] == id {
					delete(e.incompatAddrs, addr)
				}
			}
			if p.conn != nil {
				toKick = append(toKick, p.conn)
			}
		}
	}
	if removedAny {
		e.recomputeIncompatibleVersionWarningLocked()
		e.recomputeSnapshotFailedWarningLocked()
		e.notifyPeerStateLocked()
	}
	spawnKick := !e.stopped && len(toKick) > 0
	if spawnKick {
		e.wg.Add(len(toKick))
	}
	e.mu.Unlock()

	if spawnKick {
		for _, pc := range toKick {
			e.logSecurity(ulog.LevelInfo, "disconnecting server removed from group list",
				ulog.String("peer_id", pc.peerID.String()),
			)
			go func(c *peerConn) {
				defer e.wg.Done()
				c.closeWithError(errCodeServerRemoved, "server removed from group")
			}(pc)
		}
	}
	e.reconcileDialers()
	return nil
}

func (e *Engine) ensureSelfRegistered(ctx context.Context) error {
	selfKey := store.Key{Kind: store.KindServer, ID: e.selfID.String()}
	e.mu.RLock()
	want := ServerData{
		Name:      e.opts.ServerName,
		Addresses: slices.Clone(e.advertiseAddrs),
		Software:  e.opts.Software,
	}
	alreadyDone := e.selfRegDone
	e.mu.RUnlock()

	if want.Addresses == nil {
		want.Addresses = []string{}
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		return err
	}

	for range 3 {
		existing, err := e.store.Item(ctx, selfKey)
		if err == nil {
			var cur ServerData
			_ = json.Unmarshal(existing.Value.Data, &cur)
			if cur.Name == want.Name && cur.Software == want.Software && slices.Equal(cur.Addresses, want.Addresses) {
				e.mu.Lock()
				e.selfRegDone = true
				e.mu.Unlock()
				return nil
			}
			_, err = e.store.Commit(ctx, store.Edit{
				Source: store.SourceServer,
				Items: []store.EditItem{{
					Key:   selfKey,
					Base:  existing.Version,
					Value: store.Value{Data: encoded},
				}},
			})
			var conflict *store.ConflictError
			if errors.As(err, &conflict) {
				continue
			}
			if err == nil {
				e.mu.Lock()
				e.selfRegDone = true
				e.mu.Unlock()
			}
			return err
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if alreadyDone {
			// We were previously registered and subsequently deleted by an administrator; do not resurrect.
			return nil
		}
		if e.wasDeletedInHistory(ctx, e.selfID) {
			e.logWarn("this server was previously removed from the group list; skipping self-registration")
			return nil
		}
		_, err = e.store.Commit(ctx, store.Edit{
			Source: store.SourceServer,
			Items: []store.EditItem{{
				Key:   selfKey,
				Value: store.Value{Data: encoded},
			}},
		})
		var conflict *store.ConflictError
		if errors.As(err, &conflict) {
			continue
		}
		if err == nil {
			e.mu.Lock()
			e.selfRegDone = true
			e.mu.Unlock()
		}
		return err
	}
	return nil
}

func (e *Engine) wasDeletedInHistory(ctx context.Context, id store.ServerID) bool {
	batches, err := e.store.History(ctx, store.HistoryQuery{
		Kinds: []store.Kind{store.KindServer},
	})
	if err != nil {
		return false
	}
	target := id.String()
	// History is returned newest-first; the first matching change tells the latest op.
	for _, b := range batches {
		for _, c := range b.Changes {
			if c.Key.Kind == store.KindServer && c.Key.ID == target {
				return c.Op == store.OpDelete
			}
		}
	}
	return false
}

func (e *Engine) isPeerRemoved(ctx context.Context, peerID store.ServerID, peerWaiting bool) bool {
	if !e.store.FirstCopyDone() {
		return false
	}
	e.mu.RLock()
	p := e.peers[peerID]
	if p != nil {
		if p.registered {
			e.mu.RUnlock()
			return false
		}
		if p.removed {
			e.mu.RUnlock()
			return true
		}
	}
	hadBatches := e.localHave[peerID] > 0
	e.mu.RUnlock()

	if _, err := e.readStoreItem(ctx, store.Key{Kind: store.KindServer, ID: peerID.String()}); err == nil {
		return false
	} else if !errors.Is(err, store.ErrNotFound) {
		e.logWarn("failed to check peer registration in store; treating peer as not removed",
			ulog.String("peer_id", peerID.String()),
			ulog.Err(err),
		)
		return false
	}
	if e.wasDeletedInHistory(ctx, peerID) || (!peerWaiting && hadBatches) {
		e.mu.Lock()
		rec := e.ensurePeerLocked(peerID)
		rec.registered = false
		rec.removed = true
		e.notifyPeerStateLocked()
		e.mu.Unlock()
		return true
	}
	return false
}

func (e *Engine) buildHello() msgHello {
	gid, _ := e.store.GroupID()
	e.mu.RLock()
	addrs := slices.Clone(e.advertiseAddrs)
	e.mu.RUnlock()
	return msgHello{
		ProtocolMin: e.opts.ProtocolMin,
		ProtocolMax: e.opts.ProtocolMax,
		GroupID:     gid,
		ServerID:    e.selfID.String(),
		InstanceID:  bytes.Clone(e.instanceID),
		ServerName:  e.opts.ServerName,
		Addresses:   addrs,
		Software:    e.opts.Software,
		TimeMS:      e.opts.Now().UnixMilli(),
		Waiting:     !e.store.FirstCopyDone(),
	}
}

func (e *Engine) buildHave(ctx context.Context, after store.Version) (msgHave, store.Version, error) {
	have, err := e.store.Received(ctx)
	if err != nil {
		return msgHave{}, after, err
	}
	summary := make(map[string]uint64, len(have))
	for id, seq := range have {
		summary[id.String()] = seq
	}
	pageSize := e.missingPrivatePageSize()
	missing, err := e.store.MissingPrivate(ctx, after, pageSize)
	if err != nil {
		return msgHave{}, after, err
	}
	if len(missing) == 0 && !after.IsZero() {
		// Reached the end of the missing-private set; wrap around to the start.
		missing, err = e.store.MissingPrivate(ctx, store.Version{}, pageSize)
		if err != nil {
			return msgHave{}, store.Version{}, err
		}
	}
	var nextCursor store.Version
	if len(missing) == pageSize {
		nextCursor = missing[len(missing)-1]
	}
	var missingStrs []string
	if len(missing) > 0 {
		missingStrs = make([]string, len(missing))
		for i, v := range missing {
			missingStrs[i] = v.String()
		}
	}
	st := e.Status()
	pubs := e.localPublishedKeys()
	return msgHave{
		Summary:        summary,
		MissingPrivate: missingStrs,
		Served:         e.localServedKeys(),
		Published:      &pubs,
		State:          st.State,
		Waiting:        !e.store.FirstCopyDone(),
	}, nextCursor, nil
}

func (e *Engine) localServedKeys() []servedKey {
	zones := e.store.SecureZones()
	var out []servedKey
	for i := range zones {
		z := &zones[i]
		if z.NotSigned != nil || z.Served == nil {
			continue
		}
		signed, ok := z.Served.Attached().(*dnssec.Zone)
		if !ok || signed == nil {
			continue
		}
		pubs := signed.Keys()
		if len(pubs) == 0 {
			continue
		}
		pubSet := make(map[string]struct{}, len(pubs))
		for _, p := range pubs {
			pubSet[string(p.AppendData(nil))] = struct{}{}
		}
		zoneName := z.Key.Zone.Lower().String()
		for _, k := range z.DNSSEC.Keys {
			if _, ok := pubSet[string(k.PublicKey)]; ok {
				out = append(out, servedKey{
					Zone: zoneName,
					View: z.Key.View,
					Key:  k.ID,
				})
			}
		}
	}
	slices.SortFunc(out, compareServedKey)
	return out
}

// localPublishedKeys returns every (zone, view, keyID) currently published in the apex DNSKEY
// RRset of z.Served across the default zone and all named views. Always returns a non-nil slice
// so msgHave marshals `"published":[]` explicitly to distinguish current peers from previous-minor
// peers that omit the field (D-0034). Unlike localServedKeys, outdated signed zones still answering
// queries with an old DNSKEY RRset remain included so peers never assume a key was withdrawn while
// still served.
func (e *Engine) localPublishedKeys() []servedKey {
	zones := e.store.SecureZones()
	out := make([]servedKey, 0)
	for i := range zones {
		z := &zones[i]
		if z.Served == nil {
			continue
		}
		signed, ok := z.Served.Attached().(*dnssec.Zone)
		if !ok || signed == nil {
			continue
		}
		r := z.Served.Lookup(z.Served.Name(), dns.TypeDNSKEY)
		if r.Kind != dns.Found {
			continue
		}
		pubSet := make(map[string]struct{}, r.Set.Len())
		for rec := range r.Set.Records() {
			pubSet[string(rec.Data)] = struct{}{}
		}
		zoneName := z.Key.Zone.Lower().String()
		for _, k := range z.DNSSEC.Keys {
			if _, ok := pubSet[string(k.PublicKey)]; ok {
				out = append(out, servedKey{
					Zone: zoneName,
					View: z.Key.View,
					Key:  k.ID,
				})
			}
		}
	}
	slices.SortFunc(out, compareServedKey)
	return out
}

func compareServedKey(a, b servedKey) int {
	return cmp.Or(cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.View, b.View), cmp.Compare(a.Key, b.Key))
}

func updateTracking(m map[servedKey]servedTracking, keys []servedKey, nowRun time.Duration) {
	seen := make(map[servedKey]bool, len(keys))
	for _, sk := range keys {
		seen[sk] = true
		if tr, exists := m[sk]; exists {
			if tr.active {
				tr.lastConfirmed = nowRun
			} else {
				tr.active = true
				tr.activeSince = nowRun
				tr.lastConfirmed = nowRun
			}
			m[sk] = tr
		} else {
			m[sk] = servedTracking{
				activeSince:   nowRun,
				lastConfirmed: nowRun,
				active:        true,
			}
		}
	}
	for sk := range m {
		if !seen[sk] {
			delete(m, sk)
		}
	}
}

func (e *Engine) collectRemovedKeyMonitors() []removedKeyMonitor {
	zones := e.store.SecureZones()
	var monitors []removedKeyMonitor
	activeVersions := make(map[store.Version]struct{})
	for i := range zones {
		z := &zones[i]
		zoneName := z.Key.Zone.Lower().String()
		for j := range z.DNSSEC.Keys {
			k := &z.DNSSEC.Keys[j]
			var since store.Version
			switch {
			case k.DS.State == store.DSRemoved:
				since = k.Version
			case z.DNSSEC.State == store.DNSSECActive && k.Role == store.KeySpare &&
				!k.PrivateLost && len(z.DNSSEC.Keys) > 0 && k.Algorithm != z.DNSSEC.Keys[0].Algorithm:
				since = z.DNSSEC.PlanVersion()
				if since.IsZero() {
					since = k.Version
				}
			default:
				continue
			}
			activeVersions[since] = struct{}{}
			monitors = append(monitors, removedKeyMonitor{
				sk:    servedKey{Zone: zoneName, View: z.Key.View, Key: k.ID},
				since: since,
			})
		}
	}
	if len(monitors) == 0 {
		e.mu.Lock()
		if len(e.batchSeqCache) > 0 {
			clear(e.batchSeqCache)
		}
		e.mu.Unlock()
		return nil
	}

	var misses []store.Version
	seenMiss := make(map[store.Version]bool)
	e.mu.RLock()
	for i := range monitors {
		v := monitors[i].since
		if v.IsZero() {
			continue
		}
		if c, ok := e.batchSeqCache[v]; ok {
			monitors[i].origin, monitors[i].seq, monitors[i].known = c.origin, c.seq, c.known
		} else if !seenMiss[v] {
			seenMiss[v] = true
			misses = append(misses, v)
		}
	}
	e.mu.RUnlock()

	var resolved map[store.Version]cachedBatchSeq
	var failed map[store.Version]bool
	if len(misses) > 0 && e.ctx != nil {
		resolved = make(map[store.Version]cachedBatchSeq, len(misses))
		for _, v := range misses {
			orig, seq, ok, err := e.store.BatchOriginSeq(e.ctx, v)
			if err != nil {
				if failed == nil {
					failed = make(map[store.Version]bool)
				}
				failed[v] = true
				continue
			}
			resolved[v] = cachedBatchSeq{origin: orig, seq: seq, known: ok}
		}
	}

	e.mu.Lock()
	if e.batchSeqCache == nil {
		e.batchSeqCache = map[store.Version]cachedBatchSeq{}
	}
	for v, c := range resolved {
		e.batchSeqCache[v] = c
	}
	for v := range e.batchSeqCache {
		if _, keep := activeVersions[v]; !keep {
			delete(e.batchSeqCache, v)
		}
	}
	e.mu.Unlock()

	for i := range monitors {
		v := monitors[i].since
		if v.IsZero() {
			continue
		}
		if failed[v] {
			monitors[i].failed = true
		} else if c, ok := resolved[v]; ok {
			monitors[i].origin, monitors[i].seq, monitors[i].known = c.origin, c.seq, c.known
		}
	}
	return monitors
}

func (e *Engine) peerHasVersionLocked(p *peerRecord, m removedKeyMonitor) bool {
	if m.failed || !p.hasHave || p.peerWaiting {
		return false
	}
	if m.since.IsZero() {
		return true
	}
	if m.known {
		return p.peerHave[m.origin] >= m.seq
	}
	if localSeq := e.localHave[m.since.Server]; localSeq > 0 {
		return p.peerHave[m.since.Server] >= localSeq
	}
	if len(e.localHave) == 0 {
		return false
	}
	toSend, _ := summaryDiff(e.localHave, p.peerHave)
	return toSend == 0
}

func (e *Engine) recordPeerHave(peerID store.ServerID, summary map[store.ServerID]uint64, peerState State, peerWaiting bool, served []servedKey, published *[]servedKey, lagMS *uint64) {
	now := e.opts.Now().UTC().Truncate(time.Millisecond)
	nowRun := e.opts.Running()

	var monitors []removedKeyMonitor
	hasAlgRoll := false
	if published != nil {
		monitors = e.collectRemovedKeyMonitors()
	} else {
		hasAlgRoll = e.hasAlgorithmRollover()
	}

	var legacyWarnLabel string

	e.mu.Lock()
	p := e.ensurePeerLocked(peerID)
	p.lastConfirmedAt = now
	p.peerHave = maps.Clone(summary)
	p.hasHave = true
	p.peerWaiting = peerWaiting
	if peerState != "" {
		p.peerState = peerState
	}
	if lagMS != nil {
		v := *lagMS
		p.lagMS = &v
	}

	// Update server.Group Received watermark.
	peerOwnSeq := summary[peerID]
	if e.localHave[peerID] >= peerOwnSeq {
		p.caughtUpAt = nowRun
		p.hasCaughtUp = true
		p.pendingTargetSeq = 0
	} else if peerOwnSeq > p.pendingTargetSeq {
		p.pendingTargetSeq = peerOwnSeq
		p.pendingTargetAt = nowRun
	}
	if _, hasSnapWarn := p.warnings[WarningSnapshotFailed]; hasSnapWarn && e.store.FirstCopyDone() {
		if _, toRecv := summaryDiff(e.localHave, summary); toRecv == 0 {
			delete(p.warnings, WarningSnapshotFailed)
			e.recomputeSnapshotFailedWarningLocked()
		}
	}

	// Update server.Group Served keys monotonically using this server's clock.
	if p.served == nil {
		p.served = map[servedKey]servedTracking{}
	}
	updateTracking(p.served, served, nowRun)

	// Update server.Group Published and Unpublished DNSKEY tracking (RFC 6781 §4.1.4, D-0034).
	if published == nil {
		wasLegacy := p.legacyNoPublished
		p.hasPublished = false
		p.legacyNoPublished = true
		clear(p.published)
		clear(p.unpublished)
		if !wasLegacy && hasAlgRoll {
			legacyWarnLabel = p.name
			if legacyWarnLabel == "" {
				legacyWarnLabel = peerID.String()
			}
		}
	} else {
		p.hasPublished = true
		p.legacyNoPublished = false
		if p.published == nil {
			p.published = map[servedKey]servedTracking{}
		}
		updateTracking(p.published, *published, nowRun)

		if len(monitors) == 0 {
			clear(p.unpublished)
		} else {
			if p.unpublished == nil {
				p.unpublished = map[servedKey]unpublishedTracking{}
			}
			pubSet := make(map[servedKey]bool, len(*published))
			for _, sk := range *published {
				pubSet[sk] = true
			}
			monitored := make(map[servedKey]bool, len(monitors))
			for _, m := range monitors {
				monitored[m.sk] = true
				if !pubSet[m.sk] && e.peerHasVersionLocked(p, m) {
					if tr, exists := p.unpublished[m.sk]; exists && tr.since == m.since {
						if tr.active {
							tr.lastConfirmed = nowRun
						} else {
							tr.active = true
							tr.activeSince = nowRun
							tr.lastConfirmed = nowRun
						}
						p.unpublished[m.sk] = tr
					} else {
						p.unpublished[m.sk] = unpublishedTracking{
							since: m.since,
							servedTracking: servedTracking{
								activeSince:   nowRun,
								lastConfirmed: nowRun,
								active:        true,
							},
						}
					}
				} else {
					delete(p.unpublished, m.sk)
				}
			}
			for sk := range p.unpublished {
				if !monitored[sk] {
					delete(p.unpublished, sk)
				}
			}
		}
	}
	e.notifyPeerStateLocked()
	e.mu.Unlock()

	if legacyWarnLabel != "" {
		e.logWarn("sync peer does not report published DNSKEY records; algorithm rollover transitions are paused until upgrade",
			ulog.String("peer_id", peerID.String()),
			ulog.String("peer", legacyWarnLabel),
		)
	}
}

func (e *Engine) advancePeerHave(peerID, origin store.ServerID, seq uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.peers[peerID]
	if p == nil {
		return
	}
	if seq == p.peerHave[origin]+1 {
		p.peerHave[origin] = seq
		e.notifyPeerStateLocked()
	}
	// Do NOT advance p.caughtUpAt on individual batches (including old/duplicate relays):
	// only a fresh msgHave summary from peerID proves we received every batch it created up to now.
}

func (e *Engine) touchPeerServed(peerID store.ServerID) {
	nowRun := e.opts.Running()
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.peers[peerID]
	if p == nil || p.conn == nil {
		return
	}
	for sk, tr := range p.served {
		if !tr.active {
			continue
		}
		tr.lastConfirmed = nowRun
		p.served[sk] = tr
	}
	for sk, tr := range p.published {
		if !tr.active {
			continue
		}
		tr.lastConfirmed = nowRun
		p.published[sk] = tr
	}
	for sk, tr := range p.unpublished {
		if !tr.active {
			continue
		}
		tr.lastConfirmed = nowRun
		p.unpublished[sk] = tr
	}
	// Do NOT advance p.caughtUpAt on ping replies: only a have summary proves
	// we have received all batches created by the peer up to now.
}

func (e *Engine) updatePeerLag(peerID store.ServerID, ms uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p := e.peers[peerID]; p != nil && p.conn != nil {
		v := ms
		p.lagMS = &v
	}
}

func (e *Engine) checkClockSkew(peerID store.ServerID, peerName string, peerTimeMS int64) {
	if peerTimeMS <= 0 {
		return
	}
	diff := time.Duration(peerTimeMS-e.opts.Now().UnixMilli()) * time.Millisecond
	absDiff := diff
	if absDiff < 0 {
		absDiff = -absDiff
	}

	e.mu.Lock()
	p := e.ensurePeerLocked(peerID)
	label := peerName
	if label == "" {
		label = p.name
	}
	if label == "" {
		label = peerID.String()
	}
	if absDiff > e.opts.ClockSkewThreshold {
		dir := "ahead"
		if diff < 0 {
			dir = "behind"
		}
		secs := int64(absDiff / time.Second)
		detail := fmt.Sprintf("The clock of %s is %d seconds %s.", label, secs, dir)
		_, had := p.warnings[WarningClockSkew]
		p.clockSkewed = true
		p.clockSkewDetail = detail
		p.warnings[WarningClockSkew] = detail
		e.mu.Unlock()
		if !had {
			e.logWarn("clock skew detected with sync peer",
				ulog.String("peer_id", peerID.String()),
				ulog.String("detail", detail),
			)
		}
		return
	}
	p.clockSkewed = false
	p.clockSkewDetail = ""
	delete(p.warnings, WarningClockSkew)
	e.mu.Unlock()
}

func (e *Engine) observeApplyResult(peerID store.ServerID, b store.Batch, res store.Result) {
	if res.Ahead > 0 {
		secs := int64(res.Ahead / time.Second)
		detail := fmt.Sprintf("Batch %d from %s is %d seconds ahead of local clock.", b.Seq, b.Origin, secs)
		e.mu.Lock()
		p := e.ensurePeerLocked(peerID)
		p.warnings[WarningClockSkew] = detail
		e.mu.Unlock()
		e.logWarn("received batch ahead of local clock",
			ulog.String("peer_id", peerID.String()),
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Duration("ahead_ms", res.Ahead),
		)
	}
	if len(res.Rejected) > 0 {
		e.logWarn("batch contained RRsets not accepted by this software version; kept inactive",
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Int("rejected", len(res.Rejected)),
		)
	}
	if len(res.Warnings) > 0 {
		e.logWarn("batch left zone compatibility warnings",
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Int("warnings", len(res.Warnings)),
		)
	}
	if len(res.Undone) > 0 {
		e.logWarn("batch voided a concurrent creation",
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Int("undone", len(res.Undone)),
		)
	}
	if len(res.Crowded) > 0 {
		e.logWarn("batch exceeded reserve capacity for some items",
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Int("crowded", len(res.Crowded)),
		)
	}
	if len(res.NotSigned) > 0 {
		e.logWarn("some zones affected by sync batch could not be signed immediately",
			ulog.String("origin", b.Origin.String()),
			ulog.Uint64("seq", b.Seq),
			ulog.Int("not_signed", len(res.NotSigned)),
		)
	}
}

func (e *Engine) deferAheadBatch(peerID store.ServerID, b store.Batch, err error) {
	detail := fmt.Sprintf("Batch %d from %s is more than 24 hours ahead of local clock and waiting.", b.Seq, b.Origin)
	key := sentBatchKey{origin: b.Origin, seq: b.Seq}
	e.mu.Lock()
	switch {
	case e.stopped:
		clearSyncBatchPrivate(&b)
	case e.deferred[key].peerID != 0 || e.deferred[key].batch.Seq != 0:
		prev := e.deferred[key]
		clearSyncBatchPrivate(&prev.batch)
		e.deferred[key] = deferredBatch{peerID: peerID, batch: b}
	case len(e.deferred) < maxDeferredBatches:
		e.deferred[key] = deferredBatch{peerID: peerID, batch: b}
	default:
		clearSyncBatchPrivate(&b)
	}
	p := e.ensurePeerLocked(peerID)
	p.warnings[WarningClockSkew] = detail
	e.globalWarnings[WarningClockSkew] = detail
	e.mu.Unlock()

	e.logWarn("deferred batch too far ahead of local clock",
		ulog.String("peer_id", peerID.String()),
		ulog.String("origin", b.Origin.String()),
		ulog.Uint64("seq", b.Seq),
		ulog.Err(err),
	)
}

func (e *Engine) deferredLoop(ctx context.Context) {
	defer e.wg.Done()
	ticker := time.NewTicker(e.opts.DeferredRetry)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.retryDeferredBatches(ctx)
		}
	}
}

func isTransientDeferredApplyError(err error) bool {
	return errors.Is(err, store.ErrFull) ||
		errors.Is(err, store.ErrIO) ||
		errors.Is(err, store.ErrWritesStopped) ||
		errors.Is(err, store.ErrCommitUnknown) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled)
}

func isPeerDeferredApplyError(err error) bool {
	if errors.Is(err, store.ErrDuplicateServerID) ||
		errors.Is(err, store.ErrIdentity) ||
		errors.Is(err, store.ErrSequence) {
		return true
	}
	var invalidErr *store.InvalidError
	return errors.As(err, &invalidErr)
}

func (e *Engine) clearDeferredClockSkewLocked(peerID store.ServerID) {
	p := e.peers[peerID]
	if p == nil {
		return
	}
	for _, rem := range e.deferred {
		if rem.peerID == peerID {
			return
		}
	}
	if p.clockSkewed {
		if p.clockSkewDetail != "" {
			p.warnings[WarningClockSkew] = p.clockSkewDetail
		}
	} else {
		delete(p.warnings, WarningClockSkew)
	}
}

func cloneDeferredBatch(d deferredBatch) deferredBatch {
	out := d
	if len(d.batch.Changes) > 0 {
		out.batch.Changes = make([]store.Change, len(d.batch.Changes))
		for i, c := range d.batch.Changes {
			if len(c.Private) > 0 {
				c.Private = bytes.Clone(c.Private)
			}
			out.batch.Changes[i] = c
		}
	}
	return out
}

func (e *Engine) retryDeferredBatches(ctx context.Context) {
	e.mu.RLock()
	if len(e.deferred) == 0 {
		e.mu.RUnlock()
		return
	}
	pending := make([]deferredBatch, 0, len(e.deferred))
	for _, d := range e.deferred {
		pending = append(pending, cloneDeferredBatch(d))
	}
	e.mu.RUnlock()
	defer func() {
		for i := range pending {
			clearSyncBatchPrivate(&pending[i].batch)
		}
	}()

	slices.SortFunc(pending, func(a, b deferredBatch) int {
		return cmp.Or(cmp.Compare(a.batch.Origin, b.batch.Origin), cmp.Compare(a.batch.Seq, b.batch.Seq))
	})

	anyApplied := false
	for _, d := range pending {
		if ctx.Err() != nil {
			break
		}
		res, err := e.applyDeferredBatch(ctx, d.batch)
		if errors.Is(err, store.ErrTooFarAhead) {
			continue
		}
		if ctx.Err() != nil || errors.Is(err, store.ErrClosed) {
			break
		}
		if err != nil && isTransientDeferredApplyError(err) {
			e.logWarn("transient error retrying deferred batch; keeping for retry",
				ulog.String("peer_id", d.peerID.String()),
				ulog.String("origin", d.batch.Origin.String()),
				ulog.Uint64("seq", d.batch.Seq),
				ulog.Err(err),
			)
			continue
		}
		if err != nil && !isPeerDeferredApplyError(err) {
			e.logWarn("local error retrying deferred batch; keeping for retry",
				ulog.String("peer_id", d.peerID.String()),
				ulog.String("origin", d.batch.Origin.String()),
				ulog.Uint64("seq", d.batch.Seq),
				ulog.Err(err),
			)
			continue
		}

		e.mu.Lock()
		key := sentBatchKey{origin: d.batch.Origin, seq: d.batch.Seq}
		cur, existed := e.deferred[key]
		delete(e.deferred, key)
		e.clearDeferredClockSkewLocked(d.peerID)
		if existed && cur.peerID != d.peerID {
			e.clearDeferredClockSkewLocked(cur.peerID)
		}
		var peerConnToClose *peerConn
		if err != nil {
			if p := e.peers[d.peerID]; p != nil {
				peerConnToClose = p.conn
			}
		}
		if len(e.deferred) == 0 {
			delete(e.globalWarnings, WarningClockSkew)
		}
		e.mu.Unlock()
		if !existed {
			clearSyncBatchPrivate(&d.batch)
			continue
		}

		if err == nil {
			anyApplied = true
			if !res.Known || len(res.Changed) > 0 {
				e.batchesReceived.Add(1)
			}
			e.observeApplyResult(d.peerID, d.batch, res)
			clearSyncBatchPrivate(&cur.batch)
			clearSyncBatchPrivate(&d.batch)
			continue
		}
		e.handleDeferredApplyError(d, err, peerConnToClose)
		clearSyncBatchPrivate(&cur.batch)
		clearSyncBatchPrivate(&d.batch)
	}
	if anyApplied && ctx.Err() == nil {
		e.refreshAfterApply(ctx, true)
		e.broadcastHave(ctx)
		e.notifyAllPeers()
	}
}

func (e *Engine) handleDeferredApplyError(d deferredBatch, err error, conn *peerConn) {
	switch {
	case errors.Is(err, store.ErrDuplicateServerID) || errors.Is(err, store.ErrIdentity):
		e.invalidBatches.Add(1)
		e.recordDuplicateIdentity(d.peerID,
			fmt.Sprintf("received deferred batch %d carrying this server's identity (%s)", d.batch.Seq, d.batch.Origin))
		if conn != nil {
			conn.closeWithError(errCodeDuplicateIdentity, "duplicate server identity detected")
		}

	case errors.Is(err, store.ErrSequence):
		e.invalidBatches.Add(1)
		e.recordDuplicateIdentity(d.peerID,
			fmt.Sprintf("conflicting deferred batch sequence %d for origin %s (duplicate identity or restored old copy)", d.batch.Seq, d.batch.Origin))
		e.logWarn("conflicting deferred batch sequence from sync peer; dropping batch",
			ulog.String("peer_id", d.peerID.String()),
			ulog.String("origin", d.batch.Origin.String()),
			ulog.Uint64("seq", d.batch.Seq),
			ulog.Err(err),
		)
		if conn != nil {
			conn.closeWithError(errCodeDuplicateIdentity, "conflicting batch sequence detected")
		}

	default:
		var invalidErr *store.InvalidError
		if errors.As(err, &invalidErr) {
			e.invalidBatches.Add(1)
			e.recordInvalidBatch(d.batch.Origin, d.batch.Seq, invalidErr)
			e.logWarn("invalid deferred batch from sync peer; origin summary halted at gap",
				ulog.String("peer_id", d.peerID.String()),
				ulog.String("origin", d.batch.Origin.String()),
				ulog.Uint64("seq", d.batch.Seq),
				ulog.Err(err),
			)
			if conn != nil {
				conn.close()
			}
			return
		}
		e.logWarn("local error applying deferred batch; keeping peer connection",
			ulog.String("peer_id", d.peerID.String()),
			ulog.String("origin", d.batch.Origin.String()),
			ulog.Uint64("seq", d.batch.Seq),
			ulog.Err(err),
		)
	}
}

func (e *Engine) recordDuplicateIdentity(peerID store.ServerID, detail string) {
	e.duplicateIdentities.Add(1)
	e.mu.Lock()
	e.globalWarnings[WarningDuplicateIdentity] = detail
	if peerID != 0 && peerID != e.selfID {
		p := e.ensurePeerLocked(peerID)
		p.warnings[WarningDuplicateIdentity] = detail
	}
	e.mu.Unlock()
	e.logSecurity(ulog.LevelError, "duplicate server identity alarm",
		ulog.String("peer_id", peerID.String()),
		ulog.String("detail", detail),
	)
}

func incompatPeerKey(id store.ServerID) string {
	return "peer:" + id.String()
}

func (e *Engine) recordIncompatibleVersion(peerIDStr, peerName, remoteAddr, detail string) {
	e.mu.Lock()
	if id, err := store.ParseServerID(peerIDStr); err == nil && id != 0 && id != e.selfID {
		if p, ok := e.peers[id]; ok {
			if peerName != "" {
				p.name = peerName
			}
			p.warnings[WarningIncompatibleVersion] = detail
		} else {
			// Unknown ServerID: do not create an unbounded e.peers entry; record under the
			// bounded incompatAddrs map keyed by peer ID so a later compatible connection or
			// server removal clears the warning deterministically even with ephemeral ports.
			e.recordIncompatAddrLocked(incompatPeerKey(id), detail)
		}
	} else if remoteAddr != "" {
		e.recordIncompatAddrLocked(remoteAddr, detail)
	}
	e.recomputeIncompatibleVersionWarningLocked()
	e.mu.Unlock()
	e.logWarn("incompatible sync protocol version",
		ulog.String("peer_id", peerIDStr),
		ulog.String("address", remoteAddr),
		ulog.String("detail", detail),
	)
}

func (e *Engine) recordIncompatAddrLocked(addr, detail string) {
	if addr == "" {
		return
	}
	if _, exists := e.incompatAddrs[addr]; exists || len(e.incompatAddrs) < maxWarningsKept {
		e.incompatAddrs[addr] = detail
	}
}

func (e *Engine) recomputeIncompatibleVersionWarningLocked() {
	for _, p := range e.peers {
		if p.removed {
			continue
		}
		if detail, ok := p.warnings[WarningIncompatibleVersion]; ok {
			e.globalWarnings[WarningIncompatibleVersion] = detail
			return
		}
	}
	if len(e.incompatAddrs) > 0 {
		for _, addr := range slices.Sorted(maps.Keys(e.incompatAddrs)) {
			e.globalWarnings[WarningIncompatibleVersion] = e.incompatAddrs[addr]
			return
		}
	}
	delete(e.globalWarnings, WarningIncompatibleVersion)
}

func (e *Engine) recordSnapshotFailed(peerID store.ServerID, detail string) {
	e.mu.Lock()
	e.globalWarnings[WarningSnapshotFailed] = detail
	if peerID != 0 && peerID != e.selfID {
		p := e.ensurePeerLocked(peerID)
		p.warnings[WarningSnapshotFailed] = detail
	}
	e.mu.Unlock()
}

func (e *Engine) clearSnapshotFailed() {
	e.mu.Lock()
	delete(e.globalWarnings, WarningSnapshotFailed)
	for _, p := range e.peers {
		delete(p.warnings, WarningSnapshotFailed)
	}
	e.mu.Unlock()
}

func (e *Engine) recomputeSnapshotFailedWarningLocked() {
	for _, p := range e.peers {
		if p.removed {
			continue
		}
		if detail, ok := p.warnings[WarningSnapshotFailed]; ok {
			e.globalWarnings[WarningSnapshotFailed] = detail
			return
		}
	}
	delete(e.globalWarnings, WarningSnapshotFailed)
}

func (e *Engine) recordInvalidBatch(origin store.ServerID, seq uint64, err error) {
	e.mu.Lock()
	if _, exists := e.invalidOrigins[origin]; exists || len(e.invalidOrigins) < maxWarningsKept {
		e.invalidOrigins[origin] = invalidOriginInfo{
			seq: seq,
			err: err.Error(),
			at:  e.opts.Now().UTC(),
		}
	}
	e.mu.Unlock()
}

func (e *Engine) handlePeerError(peerID store.ServerID, msg msgError) {
	switch msg.Code {
	case errCodeIncompatibleVersion:
		e.recordIncompatibleVersion(peerID.String(), "", "", msg.Detail)
	case errCodeDuplicateIdentity:
		e.recordDuplicateIdentity(peerID, msg.Detail)
	case errCodeDuplicateConnection:
		// Normal tie-breaker drop.
	default:
		e.logWarn("sync peer reported error",
			ulog.String("peer_id", peerID.String()),
			ulog.String("code", msg.Code),
			ulog.String("detail", msg.Detail),
		)
	}
}

func (e *Engine) handleHandshakeError(dialedAddr string, msg msgError) {
	switch msg.Code {
	case errCodeIncompatibleVersion:
		e.mu.Lock()
		e.recordIncompatAddrLocked(dialedAddr, msg.Detail)
		e.recomputeIncompatibleVersionWarningLocked()
		e.mu.Unlock()
		e.logWarn("sync peer rejected incompatible protocol version",
			ulog.String("address", dialedAddr),
			ulog.String("detail", msg.Detail),
		)
	case errCodeDuplicateIdentity:
		e.recordDuplicateIdentity(0, msg.Detail)
	case errCodeWrongGroup:
		e.logSecurity(ulog.LevelWarn, "sync peer rejected connection: different group",
			ulog.String("address", dialedAddr),
		)
	case errCodeServerRemoved:
		e.logSecurity(ulog.LevelWarn, "sync peer rejected connection: this server was removed",
			ulog.String("address", dialedAddr),
		)
	case errCodeDuplicateConnection:
	default:
		e.logWarn("sync handshake rejected by peer",
			ulog.String("address", dialedAddr),
			ulog.String("code", msg.Code),
			ulog.String("detail", msg.Detail),
		)
	}
}

func (e *Engine) markSelfAddr(addr string) {
	e.mu.Lock()
	e.selfAddrs[addr] = true
	e.mu.Unlock()
	e.reconcileDialers()
}

func (e *Engine) reconcileDialers() {
	select {
	case e.dialNotify <- struct{}{}:
	default:
	}
}

func (e *Engine) dialManagerLoop(ctx context.Context) {
	defer e.wg.Done()
	e.syncDialers(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.dialNotify:
			e.syncDialers(ctx)
		}
	}
}

func (e *Engine) syncDialers(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started || e.stopped || ctx.Err() != nil {
		return
	}

	// 1. Ensure one dial loop per known active peer in KindServer.
	wantedPeers := make(map[store.ServerID]bool)
	for id, p := range e.peers {
		if p.removed || !p.registered || len(p.addresses) == 0 {
			continue
		}
		wantedPeers[id] = true
		if _, ok := e.peerDialers[id]; !ok {
			dCtx, cancel := context.WithCancel(ctx)
			wake := make(chan struct{}, 1)
			e.peerDialers[id] = dialHandle{cancel: cancel, wake: wake}
			e.wg.Add(1)
			go e.dialPeerLoop(ctx, dCtx, id, wake)
		}
	}
	for id, h := range e.peerDialers {
		if !wantedPeers[id] {
			h.cancel()
			delete(e.peerDialers, id)
		}
	}

	// 2. Ensure one dial loop per seed address not yet covered by a peer dialer, removed peer, or self.
	covered := make(map[string]bool)
	for addr, id := range e.addrToPeer {
		if wantedPeers[id] || (e.peers[id] != nil && e.peers[id].removed) {
			covered[addr] = true
		}
	}
	for id := range wantedPeers {
		for _, a := range e.peers[id].addresses {
			covered[a] = true
		}
	}

	wantedSeeds := make(map[string]bool)
	for _, addr := range e.seedAddrs {
		if e.selfAddrs[addr] || covered[addr] {
			continue
		}
		wantedSeeds[addr] = true
		if _, ok := e.seedDialers[addr]; !ok {
			dCtx, cancel := context.WithCancel(ctx)
			wake := make(chan struct{}, 1)
			e.seedDialers[addr] = dialHandle{cancel: cancel, wake: wake}
			e.wg.Add(1)
			go e.dialSeedLoop(ctx, dCtx, addr, wake)
		}
	}
	for addr, h := range e.seedDialers {
		if !wantedSeeds[addr] {
			h.cancel()
			delete(e.seedDialers, addr)
		}
	}
}

func (e *Engine) dialPeerLoop(connCtx, dialCtx context.Context, peerID store.ServerID, wake <-chan struct{}) {
	defer e.wg.Done()
	addrIdx := 0
	e.runDialLoopWithConnCtx(connCtx, dialCtx, wake, func() (addr string, skip, stop bool) {
		e.mu.RLock()
		defer e.mu.RUnlock()
		p := e.peers[peerID]
		if p == nil || p.removed {
			return "", false, true
		}
		if p.conn != nil || len(p.addresses) == 0 {
			return "", true, false
		}
		a := p.addresses[addrIdx%len(p.addresses)]
		addrIdx++
		return a, false, false
	})
}

func (e *Engine) dialSeedLoop(connCtx, dialCtx context.Context, seedAddr string, wake <-chan struct{}) {
	defer e.wg.Done()
	e.runDialLoopWithConnCtx(connCtx, dialCtx, wake, func() (addr string, skip, stop bool) {
		e.mu.RLock()
		defer e.mu.RUnlock()
		if e.selfAddrs[seedAddr] {
			return "", false, true
		}
		if mappedID, ok := e.addrToPeer[seedAddr]; ok {
			if p := e.peers[mappedID]; p != nil {
				if p.removed {
					return "", false, true
				}
				if p.conn != nil {
					return "", true, false
				}
			}
		}
		return seedAddr, false, false
	})
}

func (e *Engine) runDialLoop(ctx context.Context, wake <-chan struct{}, nextTarget func() (addr string, skip, stop bool)) {
	e.runDialLoopWithConnCtx(ctx, ctx, wake, nextTarget)
}

func (e *Engine) runDialLoopWithConnCtx(connCtx, ctx context.Context, wake <-chan struct{}, nextTarget func() (addr string, skip, stop bool)) {
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		addr, skip, stop := nextTarget()
		if stop {
			return
		}
		if skip {
			attempt = 0
			if !waitDial(ctx, e.opts.ReconnectMin, wake) {
				return
			}
			continue
		}

		dialCtx, cancel := context.WithTimeout(ctx, e.opts.HandshakeTimeout)
		rawConn, err := e.opts.DialContext(dialCtx, "tcp", addr)
		cancel()
		if err != nil {
			delay := backoffDuration(attempt, e.opts.ReconnectMin, e.opts.ReconnectMax, cryptoRandFloat)
			attempt++
			if !waitDial(ctx, delay, wake) {
				return
			}
			continue
		}

		pc, hello, err := e.handshake(ctx, rawConn, true, addr)
		if err != nil {
			if errors.Is(err, errServerRemoved) || errors.Is(err, errSelfConnection) {
				return
			}
			delay := backoffDuration(attempt, e.opts.ReconnectMin, e.opts.ReconnectMax, cryptoRandFloat)
			attempt++
			if !waitDial(ctx, delay, wake) {
				return
			}
			continue
		}
		ok, rejCode, rejDetail := e.attachConn(pc, hello)
		if !ok {
			if rejCode != "" {
				sendImmediateError(pc.tlsConn, rejCode, rejDetail)
			}
			pc.close()
			if rejCode == errCodeServerRemoved {
				return
			}
			delay := backoffDuration(attempt, e.opts.ReconnectMin, e.opts.ReconnectMax, cryptoRandFloat)
			attempt++
			if !waitDial(ctx, delay, wake) {
				return
			}
			continue
		}
		prevAttempt := attempt
		pc.run(connCtx)
		e.detachConn(pc)

		// On secret rotation re-auth drop, reconnect immediately without backoff.
		if pc.closedForAuth.Load() {
			attempt = 0
			continue
		}
		// Only reset backoff after a session that made real progress without protocol,
		// snapshot, or removal failures; otherwise preserve exponential backoff (specs/008).
		if pc.hadProgress.Load() && !pc.protocolFailure.Load() && !pc.peerRemovedUs.Load() {
			attempt = 0
		} else {
			attempt = prevAttempt
		}
		delay := backoffDuration(attempt, e.opts.ReconnectMin, e.opts.ReconnectMax, cryptoRandFloat)
		attempt++
		if !waitDial(ctx, delay, wake) {
			return
		}
	}
}

func waitDial(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}

// backoffDuration computes exponential backoff starting at minD, doubling up to maxD,
// with ±25% random jitter (specs/008:42).
func backoffDuration(attempt int, minD, maxD time.Duration, randFloat func() float64) time.Duration {
	if minD <= 0 {
		minD = defaultReconnectMin
	}
	if maxD < minD {
		maxD = minD
	}
	base := minD
	for range min(attempt, 16) {
		if base >= maxD/2 {
			base = maxD
			break
		}
		base *= 2
	}
	if base > maxD {
		base = maxD
	}
	jitter := 0.75 + 0.5*randFloat()
	d := time.Duration(float64(base) * jitter)
	if d < minD/2 {
		d = minD / 2
	}
	if d > maxD {
		d = maxD
	}
	return d
}

// cryptoRandFloat returns a cryptographically random float64 in [0.0, 1.0).
func cryptoRandFloat() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint64(b[:]) >> 11
	return float64(v) / (1 << 53)
}

func resolveAdvertiseAddrs(configured []string, listenAddr string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range configured {
		a := strings.TrimSpace(raw)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) > 0 || listenAddr == "" {
		return out
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return []string{listenAddr}
	}
	ip := net.ParseIP(host)
	if ip != nil && !ip.IsUnspecified() {
		return []string{listenAddr}
	}
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range ifAddrs {
			ipNet, ok := ia.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || !ipNet.IP.IsGlobalUnicast() {
				continue
			}
			a := net.JoinHostPort(ipNet.IP.String(), port)
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, net.JoinHostPort("127.0.0.1", port))
	}
	return out
}

func dedupAddrs(in []string, exclude map[string]bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range in {
		a := strings.TrimSpace(raw)
		if a == "" || seen[a] || exclude[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

func (e *Engine) acquireOutboundSnapshotExport(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case e.outboundExportSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (e *Engine) releaseOutboundSnapshotExport() {
	<-e.outboundExportSem
}

func (e *Engine) acquireInboundSnapshot(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case e.inboundSnapSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (e *Engine) releaseInboundSnapshot() {
	<-e.inboundSnapSem
}

func (e *Engine) snapshotMaxChunks() int {
	if n := int(e.maxSnapChunks.Load()); n > 0 {
		return n
	}
	return maxSnapshotChunks
}

func (e *Engine) snapshotMaxBytes() int64 {
	if n := e.maxSnapBytes.Load(); n > 0 {
		return n
	}
	return maxSnapshotBytes
}

func (e *Engine) outboundMaxBytes() int64 {
	if n := e.outboundBytesLimit.Load(); n > 0 {
		return n
	}
	return defaultOutboundMaxBytes
}

func (e *Engine) applyMaxBytes() int64 {
	if n := e.applyBytesLimit.Load(); n > 0 {
		return n
	}
	return defaultApplyMaxBytes
}

func (e *Engine) missingPrivatePageSize() int {
	if e.missingPrivatePage > 0 {
		return e.missingPrivatePage
	}
	return maxMissingPrivatePerMsg
}

func (e *Engine) marshalWireBatch(b store.Batch) ([]byte, error) {
	if e.marshalBatchFn != nil {
		return e.marshalBatchFn(b)
	}
	return store.MarshalWireBatch(b)
}

func (e *Engine) marshalWireSnapshot(c store.SnapshotChunk) ([]byte, error) {
	if e.marshalSnapshotFn != nil {
		return e.marshalSnapshotFn(c)
	}
	return store.MarshalWireSnapshot(c)
}

func (e *Engine) encodeWireFrame(msgType string, body any) ([]byte, error) {
	if e.encodeFrameFn != nil {
		return e.encodeFrameFn(msgType, body)
	}
	return encodeFrame(msgType, body)
}

func (e *Engine) applyDeferredBatch(ctx context.Context, b store.Batch) (store.Result, error) {
	if e.applyBatchFn != nil {
		return e.applyBatchFn(ctx, b)
	}
	return e.store.Apply(ctx, b)
}

func (e *Engine) applyStoreBatches(ctx context.Context, batches []store.Batch) ([]store.Result, error) {
	if e.applyBatchesFn != nil {
		return e.applyBatchesFn(ctx, batches)
	}
	return e.store.ApplyBatches(ctx, batches)
}

func (e *Engine) knownStoreBatches(ctx context.Context, batches []store.BatchInfo) ([]bool, error) {
	if e.knownBatchesFn != nil {
		return e.knownBatchesFn(ctx, batches)
	}
	return e.store.KnownBatches(ctx, batches)
}

func (e *Engine) readStoreItem(ctx context.Context, k store.Key) (store.Item, error) {
	if e.storeItemFn != nil {
		return e.storeItemFn(ctx, k)
	}
	return e.store.Item(ctx, k)
}

func (e *Engine) logInfo(msg string, fields ...ulog.Field) {
	if e.logger != nil {
		e.logger.Info(msg, fields...)
	}
}

func (e *Engine) logWarn(msg string, fields ...ulog.Field) {
	if e.logger != nil {
		e.logger.Warn(msg, fields...)
	}
}

func (e *Engine) logError(msg string, fields ...ulog.Field) {
	if e.logger != nil {
		e.logger.Error(msg, fields...)
	}
}

func (e *Engine) logDebug(msg string, fields ...ulog.Field) {
	if e.logger != nil {
		e.logger.Debug(msg, fields...)
	}
}

func (e *Engine) now() time.Time {
	if e.opts.Now != nil {
		return e.opts.Now()
	}
	return time.Now()
}

func (e *Engine) logSecurity(level ulog.Level, msg string, fields ...ulog.Field) {
	if e.logger != nil {
		e.logger.Security(level, msg, fields...)
	}
}

func (e *Engine) logPreAuthSecurity(level ulog.Level, msg string, fields ...ulog.Field) {
	if e.logger == nil || !e.preAuthLog.allow(e.now()) {
		return
	}
	e.logSecurity(level, msg, fields...)
}

func (e *Engine) logPreAuthWarn(msg string, fields ...ulog.Field) {
	if e.logger == nil || !e.preAuthLog.allow(e.now()) {
		return
	}
	e.logWarn(msg, fields...)
}

func remoteAddrString(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	return c.RemoteAddr().String()
}
