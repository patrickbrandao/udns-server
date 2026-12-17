package sync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var testSecretA = []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
var testSecretB = []byte("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

// testClock provides a thread-safe controllable wall and monotonic clock for deterministic tests.
type testClock struct {
	mu      sync.Mutex
	wall    time.Time
	running time.Duration
}

func newTestClock(start time.Time) *testClock {
	return &testClock{wall: start.UTC(), running: time.Second}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *testClock) run() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	c.running += d
}

// testNode bundles a real store.Store and sync.Engine for integration tests.
type testNode struct {
	t             *testing.T
	dir           string
	name          string
	store         *store.Store
	engine        *Engine
	logger        *ulog.Logger
	clock         *testClock
	firstCopyDone atomic.Bool
	firstCopyCnt  atomic.Int32
}

type nodeConfig struct {
	name             string
	dir              string
	newGroup         bool
	peers            []string
	secret           []byte
	prevSecret       []byte
	listener         net.Listener
	dialContext      func(ctx context.Context, network, address string) (net.Conn, error)
	clock            *testClock
	pingInterval     time.Duration
	readTimeout      time.Duration
	handshakeTimeout time.Duration
	reconnectMin     time.Duration
	reconnectMax     time.Duration
	outboundQueue    int
	deferredRetry    time.Duration
	protocolMin      int
	protocolMax      int
	advertise        []string
	disableListen    bool
	noStart          bool
	software         string
	skipStoreClock   bool
	onFirstCopyDone  func(e *Engine)
}

func startTestNode(t *testing.T, cfg nodeConfig) *testNode {
	t.Helper()
	if cfg.dir == "" {
		cfg.dir = t.TempDir()
	}
	if cfg.name == "" {
		cfg.name = "node"
	}
	if cfg.secret == nil {
		cfg.secret = testSecretA
	}
	if cfg.software == "" {
		cfg.software = "0.0.4-test"
	}
	if cfg.pingInterval == 0 {
		cfg.pingInterval = 100 * time.Millisecond
	}
	if cfg.readTimeout == 0 {
		cfg.readTimeout = 2 * time.Second
	}
	if cfg.reconnectMin == 0 {
		cfg.reconnectMin = 40 * time.Millisecond
	}
	if cfg.reconnectMax == 0 {
		cfg.reconnectMax = 200 * time.Millisecond
	}
	if cfg.deferredRetry == 0 {
		cfg.deferredRetry = 50 * time.Millisecond
	}

	s, err := store.Open(t.Context(), cfg.dir)
	if err != nil {
		t.Fatalf("open store %s: %v", cfg.name, err)
	}
	if cfg.clock != nil && !cfg.skipStoreClock {
		s.SetClocks(cfg.clock.now, cfg.clock.run)
	}

	logger, err := ulog.New(ulog.Options{
		Server: cfg.name,
		Level:  ulog.LevelError,
		Stdout: io.Discard,
	})
	if err != nil {
		_ = s.Close()
		t.Fatalf("new logger %s: %v", cfg.name, err)
	}

	n := &testNode{
		t:      t,
		dir:    cfg.dir,
		name:   cfg.name,
		store:  s,
		logger: logger,
		clock:  cfg.clock,
	}

	listenAddr := "127.0.0.1:0"
	if cfg.disableListen || cfg.listener != nil {
		listenAddr = ""
	}
	hsTimeout := cfg.handshakeTimeout
	if hsTimeout == 0 {
		hsTimeout = 2 * time.Second
	}
	opts := Options{
		Store:            s,
		Logger:           logger,
		ServerName:       cfg.name,
		Software:         cfg.software,
		Listen:           listenAddr,
		Listener:         cfg.listener,
		Advertise:        cfg.advertise,
		Peers:            cfg.peers,
		NewGroup:         cfg.newGroup,
		GroupSecret:      cfg.secret,
		PreviousSecret:   cfg.prevSecret,
		DialContext:      cfg.dialContext,
		PingInterval:     cfg.pingInterval,
		ReadTimeout:      cfg.readTimeout,
		HandshakeTimeout: hsTimeout,
		ReconnectMin:     cfg.reconnectMin,
		ReconnectMax:     cfg.reconnectMax,
		OutboundQueue:    cfg.outboundQueue,
		DeferredRetry:    cfg.deferredRetry,
		ProtocolMin:      cfg.protocolMin,
		ProtocolMax:      cfg.protocolMax,
		OnFirstCopyDone: func() {
			n.firstCopyDone.Store(true)
			n.firstCopyCnt.Add(1)
			if cfg.onFirstCopyDone != nil {
				cfg.onFirstCopyDone(n.engine)
			}
		},
	}
	if cfg.clock != nil {
		opts.Now = cfg.clock.now
		opts.Running = cfg.clock.run
	}

	eng, err := New(opts)
	if err != nil {
		_ = logger.Shutdown(t.Context())
		_ = s.Close()
		t.Fatalf("New engine %s: %v", cfg.name, err)
	}
	n.engine = eng

	if !cfg.noStart {
		if err := eng.Start(t.Context()); err != nil {
			_ = logger.Shutdown(t.Context())
			_ = s.Close()
			t.Fatalf("Start engine %s: %v", cfg.name, err)
		}
	}

	t.Cleanup(func() {
		n.stop()
	})
	return n
}

func (n *testNode) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n.engine != nil {
		_ = n.engine.Stop(ctx)
	}
	if n.logger != nil {
		_ = n.logger.Shutdown(ctx)
	}
	if n.store != nil {
		_ = n.store.Close()
	}
}

func mustName(t *testing.T, s string) dns.Name {
	t.Helper()
	name, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return name
}

func mustRRset(t *testing.T, owner string, typ dns.Type, ttl uint32, texts ...string) *dns.RRset {
	t.Helper()
	name := mustName(t, owner)
	set, err := dns.ParseRRset(name, typ, ttl, texts, dns.Name{})
	if err != nil {
		t.Fatalf("ParseRRset(%v, %v): %v", typ, texts, err)
	}
	return &set
}

func (n *testNode) createZone(zone string) store.Result {
	n.t.Helper()
	z := mustName(n.t, zone)
	soa := mustRRset(n.t, zone, dns.TypeSOA, 3600, "ns1."+zone+" hostmaster."+zone+" 1 3600 600 86400 300")
	ns := mustRRset(n.t, zone, dns.TypeNS, 3600, "ns1."+zone)
	res, err := n.store.Commit(n.t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: soa}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: ns}},
		},
	})
	if err != nil {
		n.t.Fatalf("%s createZone(%s): %v", n.name, zone, err)
	}
	return res
}

func (n *testNode) putA(zone, owner, ip string) store.Result {
	n.t.Helper()
	z := mustName(n.t, zone)
	k := store.RRsetKey(z, mustName(n.t, owner), dns.TypeA)
	var base store.Version
	if cur, err := n.store.Item(n.t.Context(), k); err == nil {
		base = cur.Version
	}
	set := mustRRset(n.t, owner, dns.TypeA, 300, ip)
	res, err := n.store.Commit(n.t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: k, Base: base, Value: store.Value{RRset: set}}},
	})
	if err != nil {
		n.t.Fatalf("%s putA(%s -> %s): %v", n.name, owner, ip, err)
	}
	return res
}

func (n *testNode) putCNAME(zone, owner, target string) store.Result {
	n.t.Helper()
	z := mustName(n.t, zone)
	k := store.RRsetKey(z, mustName(n.t, owner), dns.TypeCNAME)
	var base store.Version
	if cur, err := n.store.Item(n.t.Context(), k); err == nil {
		base = cur.Version
	}
	set := mustRRset(n.t, owner, dns.TypeCNAME, 300, target)
	res, err := n.store.Commit(n.t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: k, Base: base, Value: store.Value{RRset: set}}},
	})
	if err != nil {
		n.t.Fatalf("%s putCNAME(%s -> %s): %v", n.name, owner, target, err)
	}
	return res
}

func (n *testNode) hasRRset(zone, owner string, typ dns.Type) (store.Item, bool) {
	item, err := n.store.Item(n.t.Context(), store.RRsetKey(mustName(n.t, zone), mustName(n.t, owner), typ))
	if err != nil {
		return store.Item{}, false
	}
	return item, true
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func waitAllSynchronized(t *testing.T, timeout time.Duration, nodes ...*testNode) {
	t.Helper()
	wantPeers := len(nodes) - 1
	waitFor(t, timeout, "all nodes synchronized", func() bool {
		var firstSummary map[store.ServerID]uint64
		for i, n := range nodes {
			st := n.engine.Status()
			if st.State != StateSynchronized || st.PeersTotal != wantPeers || st.PeersConnected != wantPeers || st.PendingBatches != 0 {
				return false
			}
			rec, err := n.store.Received(t.Context())
			if err != nil {
				return false
			}
			switch {
			case i == 0:
				firstSummary = rec
			case len(rec) != len(firstSummary):
				return false
			default:
				for k, v := range firstSummary {
					if rec[k] != v {
						return false
					}
				}
			}
			for _, peer := range nodes {
				if _, err := n.store.Item(t.Context(), store.Key{Kind: store.KindServer, ID: peer.store.ServerID().String()}); err != nil {
					return false
				}
			}
		}
		return true
	})
}

// partitionNet controls network connectivity, latency, and active connections for tests.
type partitionNet struct {
	mu       sync.Mutex
	blocked  map[string]bool // blocked destination addresses
	isolated map[string]bool // isolated node names (blocked inbound & outbound)
	nodeAddr map[string]string
	latency  time.Duration
	conns    []trackedConn
}

type trackedConn struct {
	from string
	to   string
	conn net.Conn
}

func newPartitionNet(latency time.Duration) *partitionNet {
	return &partitionNet{
		blocked:  map[string]bool{},
		isolated: map[string]bool{},
		nodeAddr: map[string]string{},
		latency:  latency,
	}
}

func (p *partitionNet) register(name, addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nodeAddr[name] = addr
}

func (p *partitionNet) setIsolated(name string, iso bool) {
	p.mu.Lock()
	if iso {
		p.isolated[name] = true
	} else {
		delete(p.isolated, name)
	}
	addr := p.nodeAddr[name]
	var toClose []net.Conn
	if iso {
		for _, tc := range p.conns {
			if tc.from == name || tc.to == addr {
				toClose = append(toClose, tc.conn)
			}
		}
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *partitionNet) dialerFor(fromName string) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		p.mu.Lock()
		isBlocked := p.isolated[fromName] || p.blocked[address]
		for name, addr := range p.nodeAddr {
			if addr == address && p.isolated[name] {
				isBlocked = true
				break
			}
		}
		lat := p.latency
		p.mu.Unlock()
		if isBlocked {
			return nil, errors.New("network partitioned")
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		wrapped := c
		if lat > 0 {
			wrapped = newDelayedConn(c, lat)
		}
		p.mu.Lock()
		p.conns = append(p.conns, trackedConn{from: fromName, to: address, conn: wrapped})
		p.mu.Unlock()
		return wrapped, nil
	}
}

// listen creates a TCP listener whose accepted connections apply the same one-way transit
// latency as dialerFor, giving symmetric latency in both directions of every connection.
func (p *partitionNet) listen(t *testing.T, nodeName string) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	rawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("partitionNet listen %s: %v", nodeName, err)
	}
	p.register(nodeName, rawLn.Addr().String())
	return &partitionListener{
		Listener: rawLn,
		net:      p,
		nodeName: nodeName,
	}
}

type partitionListener struct {
	net.Listener
	net      *partitionNet
	nodeName string
}

func (l *partitionListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.net.mu.Lock()
		iso := l.net.isolated[l.nodeName]
		lat := l.net.latency
		l.net.mu.Unlock()
		if iso {
			_ = c.Close()
			continue
		}
		wrapped := c
		if lat > 0 {
			wrapped = newDelayedConn(c, lat)
		}
		l.net.mu.Lock()
		l.net.conns = append(l.net.conns, trackedConn{from: l.nodeName, to: l.Addr().String(), conn: wrapped})
		l.net.mu.Unlock()
		return wrapped, nil
	}
}

// delayedConn pipelines outbound writes with a fixed one-way transit delay without stalling callers.
type delayedConn struct {
	net.Conn
	delay     time.Duration
	ch        chan delayedChunk
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type delayedChunk struct {
	deliverAt time.Time
	data      []byte
}

func newDelayedConn(c net.Conn, delay time.Duration) *delayedConn {
	dc := &delayedConn{
		Conn:  c,
		delay: delay,
		ch:    make(chan delayedChunk, 1024),
		done:  make(chan struct{}),
	}
	dc.wg.Add(1)
	go dc.pump()
	return dc
}

func (dc *delayedConn) pump() {
	defer dc.wg.Done()
	for {
		select {
		case <-dc.done:
			return
		case item := <-dc.ch:
			if wait := time.Until(item.deliverAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-dc.done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if err := writeAll(dc.Conn, item.data); err != nil {
				return
			}
		}
	}
}

func (dc *delayedConn) Write(b []byte) (int, error) {
	select {
	case <-dc.done:
		return 0, net.ErrClosed
	default:
	}
	cp := slices.Clone(b)
	select {
	case dc.ch <- delayedChunk{deliverAt: time.Now().Add(dc.delay), data: cp}:
		return len(b), nil
	case <-dc.done:
		return 0, net.ErrClosed
	}
}

func (dc *delayedConn) Close() error {
	dc.closeOnce.Do(func() {
		close(dc.done)
	})
	err := dc.Conn.Close()
	dc.wg.Wait()
	return err
}
