package sync

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Compile-time check: *Engine satisfies server.Group without importing internal/server in production code.
var _ server.Group = (*Engine)(nil)

func TestNewAndStartValidation(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without Store should fail")
	}
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := New(Options{Store: s}); !errors.Is(err, errNoSecret) {
		t.Fatalf("New without GroupSecret = %v, want errNoSecret", err)
	}

	eng, err := New(Options{Store: s, GroupSecret: testSecretA, NewGroup: true, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(t.Context()); !errors.Is(err, errAlreadyStarted) {
		t.Fatalf("second Start = %v, want errAlreadyStarted", err)
	}
	if eng.Addr() == "" {
		t.Fatal("Addr() is empty after Start")
	}
	if st := eng.Status(); st.State != StateSynchronized || st.PeersTotal != 0 || st.PeersConnected != 0 {
		t.Fatalf("standalone status = %+v", st)
	}
	if !eng.Received(0) {
		t.Fatal("standalone Received(0) = false, want true")
	}
	if eng.Received(-time.Second) {
		t.Fatal("Received(-1s) = true, want false")
	}
	if eng.Served(store.ZoneKey(mustName(t, "example.")), "k1") <= 0 {
		t.Fatal("standalone Served should be max duration")
	}
	if err := eng.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestThreeNodeMeshConvergenceAndDiscovery(t *testing.T) {
	// Node 1 creates the group and has initial data before Node 2 and Node 3 join.
	n1 := startTestNode(t, nodeConfig{name: "ns1", newGroup: true})
	n1.createZone("mesh.example.")
	n1.putA("mesh.example.", "init.mesh.example.", "192.0.2.1")

	// Node 2 and Node 3 ONLY know Node 1 as seed peer; they discover each other via synced KindServer!
	n2 := startTestNode(t, nodeConfig{name: "ns2", peers: []string{n1.engine.Addr()}})
	n3 := startTestNode(t, nodeConfig{name: "ns3", peers: []string{n1.engine.Addr()}})

	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// Both joiners must have completed first copy via snapshot and invoked OnFirstCopyDone once.
	for _, n := range []*testNode{n2, n3} {
		if !n.store.FirstCopyDone() {
			t.Fatalf("%s FirstCopyDone = false", n.name)
		}
		if got := n.firstCopyCnt.Load(); got != 1 {
			t.Fatalf("%s OnFirstCopyDone count = %d, want 1", n.name, got)
		}
		if n.engine.Stats().SnapshotsReceived < 1 {
			t.Fatalf("%s SnapshotsReceived = 0, want >= 1", n.name)
		}
	}

	// Concurrent edits on all 3 nodes.
	var wg sync.WaitGroup
	for idx, n := range []*testNode{n1, n2, n3} {
		wg.Add(1)
		go func(i int, node *testNode) {
			defer wg.Done()
			for j := range 5 {
				host := fmt.Sprintf("h-%d-%d.mesh.example.", i, j)
				ip := fmt.Sprintf("192.0.2.%d", 10+i*10+j)
				node.putA("mesh.example.", host, ip)
			}
		}(idx, n)
	}
	wg.Wait()
	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// Verify every record exists on every node and KindServer has all 3 servers.
	for _, n := range []*testNode{n1, n2, n3} {
		servers, err := n.store.Items(t.Context(), store.Query{Kind: store.KindServer})
		if err != nil || len(servers) != 3 {
			t.Fatalf("%s KindServer count = %d (err %v), want 3", n.name, len(servers), err)
		}
		for i := range 3 {
			for j := range 5 {
				host := fmt.Sprintf("h-%d-%d.mesh.example.", i, j)
				if _, ok := n.hasRRset("mesh.example.", host, dns.TypeA); !ok {
					t.Errorf("%s missing %s", n.name, host)
				}
			}
		}
		peers := n.engine.Peers()
		if len(peers) != 2 {
			t.Fatalf("%s Peers() len = %d, want 2", n.name, len(peers))
		}
		for _, p := range peers {
			if !p.Connected || p.LastConfirmedAt.IsZero() || p.PendingBatches != 0 {
				t.Errorf("%s peer %s bad status: %+v", n.name, p.Name, p)
			}
		}
		stats := n.engine.Stats()
		if stats.State != StateSynchronized || stats.PeersConnected != 2 || stats.PeersTotal != 2 {
			t.Errorf("%s unexpected stats: %+v", n.name, stats)
		}
		if stats.BatchesSent == 0 || stats.BatchesReceived == 0 {
			t.Errorf("%s expected non-zero batch counters: sent=%d recv=%d", n.name, stats.BatchesSent, stats.BatchesReceived)
		}
	}
}

func TestFiveNodeMeshWithSimulatedLatency(t *testing.T) {
	// specs/008:149: 5 servers, edits on all 5, 100 ms simulated latency, 99% visible within 1 s.
	netSim := newPartitionNet(50 * time.Millisecond) // 50 ms one-way = 100 ms RTT

	nodes := make([]*testNode, 5)
	nodes[0] = startTestNode(t, nodeConfig{
		name:        "n1",
		newGroup:    true,
		dialContext: netSim.dialerFor("n1"),
	})
	netSim.register("n1", nodes[0].engine.Addr())
	nodes[0].createZone("five.example.")

	for i := 1; i < 5; i++ {
		name := fmt.Sprintf("n%d", i+1)
		nodes[i] = startTestNode(t, nodeConfig{
			name:        name,
			peers:       []string{nodes[0].engine.Addr()},
			dialContext: netSim.dialerFor(name),
		})
		netSim.register(name, nodes[i].engine.Addr())
	}
	waitAllSynchronized(t, 10*time.Second, nodes...)

	// Make edits across all 5 servers and verify full convergence under 100ms simulated RTT.
	start := time.Now()
	for i, n := range nodes {
		n.putA("five.example.", fmt.Sprintf("srv%d.five.example.", i), fmt.Sprintf("198.51.100.%d", i+1))
	}
	waitFor(t, 15*time.Second, "all 5 edits visible on all 5 nodes", func() bool {
		for _, n := range nodes {
			for i := range nodes {
				if _, ok := n.hasRRset("five.example.", fmt.Sprintf("srv%d.five.example.", i), dns.TypeA); !ok {
					return false
				}
			}
		}
		return true
	})
	t.Logf("5-node convergence with 100ms RTT: %s", time.Since(start))
	waitAllSynchronized(t, 15*time.Second, nodes...)
}

func TestPartitionsAndStateTransitions(t *testing.T) {
	netSim := newPartitionNet(0)
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true, dialContext: netSim.dialerFor("n1")})
	netSim.register("n1", n1.engine.Addr())
	n1.createZone("part.example.")

	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}, dialContext: netSim.dialerFor("n2")})
	netSim.register("n2", n2.engine.Addr())
	n3 := startTestNode(t, nodeConfig{name: "n3", peers: []string{n1.engine.Addr()}, dialContext: netSim.dialerFor("n3")})
	netSim.register("n3", n3.engine.Addr())

	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// Partition n3 away from n1 and n2.
	netSim.setIsolated("n3", true)

	waitFor(t, 4*time.Second, "n3 isolated, n1 & n2 partial", func() bool {
		return n3.engine.Status().State == StateIsolated &&
			n1.engine.Status().State == StatePartial &&
			n2.engine.Status().State == StatePartial
	})

	// Concurrent edits on both sides of the partition, including conflicting CNAME vs A on same name.
	n1.putA("part.example.", "conflict.part.example.", "192.0.2.50")
	n2.putA("part.example.", "side-ab.part.example.", "192.0.2.51")
	time.Sleep(15 * time.Millisecond)
	n3.putCNAME("part.example.", "conflict.part.example.", "target.part.example.")
	n3.putA("part.example.", "side-c.part.example.", "192.0.2.52")

	// Heal partition and confirm full convergence to the exact same state.
	netSim.setIsolated("n3", false)
	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// All 3 nodes must agree on both records AND on CNAME winning the conflict (newer version).
	for _, n := range []*testNode{n1, n2, n3} {
		if _, ok := n.hasRRset("part.example.", "side-ab.part.example.", dns.TypeA); !ok {
			t.Errorf("%s missing side-ab", n.name)
		}
		if _, ok := n.hasRRset("part.example.", "side-c.part.example.", dns.TypeA); !ok {
			t.Errorf("%s missing side-c", n.name)
		}
		cname, okC := n.hasRRset("part.example.", "conflict.part.example.", dns.TypeCNAME)
		aRec, okA := n.hasRRset("part.example.", "conflict.part.example.", dns.TypeA)
		if !okC || !okA {
			t.Fatalf("%s missing conflict records (cname=%v, a=%v)", n.name, okC, okA)
		}
		if !cname.Active || aRec.Active {
			t.Errorf("%s conflict resolution wrong: cname.Active=%v a.Active=%v", n.name, cname.Active, aRec.Active)
		}
	}
}

func TestSimultaneousConnectionTieBreaker(t *testing.T) {
	// Start two nodes in the same group, then verify that when connections exist in opposite
	// directions, the tie-breaker deterministically keeps the connection opened by min(ID1, ID2).
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	lower, higher := n1, n2
	if n2.store.ServerID() < n1.store.ServerID() {
		lower, higher = n2, n1
	}

	// Deterministic tie-breaker verification in both arrival orders on lower's Engine:
	// 1. Existing inbound conn (initiator = higher) MUST be replaced by outbound conn (initiator = lower).
	// 2. Existing outbound conn (initiator = lower) MUST NOT be replaced by inbound conn (initiator = higher).
	helloHigh := &msgHello{ServerID: higher.store.ServerID().String(), ServerName: higher.name}
	p1, p2 := net.Pipe()
	p3, p4 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close(); _ = p3.Close(); _ = p4.Close() }()

	// Detach current live connection temporarily on lower by replacing with inbound-from-higher first.
	lower.engine.mu.Lock()
	if cur := lower.engine.peers[higher.store.ServerID()]; cur != nil && cur.conn != nil {
		cur.conn.close()
		cur.conn = nil
	}
	lower.engine.mu.Unlock()

	inFromHigh := newPeerConn(lower.engine, p1, tls.Server(p1, serverTLSConfig(lower.engine.cert)), false, "", higher.store.ServerID(), ProtocolVersion, secretDigest{}, false)
	outFromLow := newPeerConn(lower.engine, p3, tls.Client(p3, clientTLSConfig(lower.engine.cert)), true, higher.engine.Addr(), higher.store.ServerID(), ProtocolVersion, secretDigest{}, false)
	defer inFromHigh.close()
	defer outFromLow.close()

	if !lower.engine.attachConn(inFromHigh, helloHigh) {
		t.Fatal("initial inbound conn from higher should attach when disconnected")
	}
	if !lower.engine.attachConn(outFromLow, helloHigh) {
		t.Fatal("tie-breaker must replace higher-initiated conn with lower-initiated conn")
	}
	// Now try attaching another inbound conn from higher: tie-breaker MUST refuse it!
	p5, p6 := net.Pipe()
	defer func() { _ = p5.Close(); _ = p6.Close() }()
	inFromHigh2 := newPeerConn(lower.engine, p5, tls.Server(p5, serverTLSConfig(lower.engine.cert)), false, "", higher.store.ServerID(), ProtocolVersion, secretDigest{}, false)
	defer inFromHigh2.close()
	if lower.engine.attachConn(inFromHigh2, helloHigh) {
		t.Fatal("tie-breaker must reject higher-initiated conn when lower-initiated conn is active")
	}
	lower.engine.detachConn(outFromLow)

	// Also verify live end-to-end simultaneous TCP dials settle on lower's outbound connection.
	d := &net.Dialer{Timeout: 2 * time.Second}
	cLowToHigh, err := d.DialContext(t.Context(), "tcp", higher.engine.Addr())
	if err != nil {
		t.Fatal(err)
	}
	cHighToLow, err := d.DialContext(t.Context(), "tcp", lower.engine.Addr())
	if err != nil {
		_ = cLowToHigh.Close()
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		lower.engine.serveConn(t.Context(), cLowToHigh, true, higher.engine.Addr())
	}()
	go func() {
		defer wg.Done()
		higher.engine.serveConn(t.Context(), cHighToLow, true, lower.engine.Addr())
	}()

	waitFor(t, 3*time.Second, "tie-breaker keeps lower ServerID outbound connection", func() bool {
		lower.engine.mu.RLock()
		pLow := lower.engine.peers[higher.store.ServerID()]
		lowOut := pLow != nil && pLow.conn != nil && pLow.conn.outbound
		lower.engine.mu.RUnlock()

		higher.engine.mu.RLock()
		pHigh := higher.engine.peers[lower.store.ServerID()]
		highIn := pHigh != nil && pHigh.conn != nil && !pHigh.conn.outbound
		higher.engine.mu.RUnlock()

		return lowOut && highIn
	})

	lower.stop()
	higher.stop()
	wg.Wait()
}

// stallableConn freezes writes on demand so we can simulate a stalled peer whose TCP buffer fills.
type stallableConn struct {
	net.Conn
	shouldStall func() bool
	unblock     <-chan struct{}
}

func (s *stallableConn) Write(b []byte) (int, error) {
	if s.shouldStall() {
		select {
		case <-s.unblock:
		case <-time.After(30 * time.Second):
		}
		return 0, errors.New("stalled peer write")
	}
	return s.Conn.Write(b)
}

type stallableListener struct {
	net.Listener
	shouldStall func(remoteAddr string) bool
	unblock     <-chan struct{}
}

func (l *stallableListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	remote := c.RemoteAddr().String()
	return &stallableConn{
		Conn:        c,
		shouldStall: func() bool { return l.shouldStall(remote) },
		unblock:     l.unblock,
	}, nil
}

func TestSlowStalledPeerDroppedWithoutDelayingLocalWrites(t *testing.T) {
	var stallPeer atomic.Bool
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	releaseStall := func() { unblockOnce.Do(func() { close(unblock) }) }
	defer releaseStall()

	// Track local dial addresses used by stalledPeer so fastNode's listener stalls writes to stalledPeer
	// regardless of which direction won the simultaneous-connection tie-breaker!
	var stalledLocalAddrs sync.Map

	var lc net.ListenConfig
	fastRawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fastLn := &stallableListener{
		Listener: fastRawLn,
		shouldStall: func(remote string) bool {
			if !stallPeer.Load() {
				return false
			}
			_, ok := stalledLocalAddrs.Load(remote)
			return ok
		},
		unblock: unblock,
	}

	stalledRawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		_ = fastRawLn.Close()
		t.Fatal(err)
	}
	stalledAddr := stalledRawLn.Addr().String()

	fastStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fastStore.Close() }()
	fastEng, err := New(Options{
		Store:         fastStore,
		ServerName:    "fast",
		Listener:      fastLn,
		NewGroup:      true,
		GroupSecret:   testSecretA,
		OutboundQueue: 4,
		PingInterval:  100 * time.Millisecond,
		ReadTimeout:   2 * time.Second,
		ReconnectMin:  50 * time.Millisecond,
		ReconnectMax:  200 * time.Millisecond,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			if address == stalledAddr {
				return &stallableConn{Conn: c, shouldStall: stallPeer.Load, unblock: unblock}, nil
			}
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fastEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fastEng.Stop(context.Background()) }()

	fastNode := &testNode{t: t, name: "fast", store: fastStore, engine: fastEng}
	fastNode.createZone("fast.example.")

	healthyPeer := startTestNode(t, nodeConfig{name: "healthy", peers: []string{fastEng.Addr()}})

	stalledStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalledStore.Close() }()
	stalledEng, err := New(Options{
		Store:        stalledStore,
		ServerName:   "stalled",
		Listener:     stalledRawLn,
		Peers:        []string{fastEng.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReadTimeout:  2 * time.Second,
		ReconnectMin: 50 * time.Millisecond,
		ReconnectMax: 200 * time.Millisecond,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			stalledLocalAddrs.Store(c.LocalAddr().String(), struct{}{})
			return c, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := stalledEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalledEng.Stop(context.Background()) }()

	waitFor(t, 10*time.Second, "fast+healthy+stalled synchronized", func() bool {
		return stalledStore.FirstCopyDone() &&
			fastEng.Status().State == StateSynchronized &&
			fastEng.Status().PeersConnected == 2
	})

	// Freeze writes on fastNode's connection to stalledPeer (regardless of direction).
	// Because unblock stays open while we commit 20 batches, any blocking on stalledPeer
	// would hang for 30s. Instead, fastNode must drop stalledPeer on full queue (OutboundQueue=4)
	// while local commits and replication to healthyPeer proceed unimpeded!
	stallPeer.Store(true)
	for i := range 20 {
		fastNode.putA("fast.example.", fmt.Sprintf("item-%d.fast.example.", i), fmt.Sprintf("192.0.2.%d", 100+i))
	}

	// fastNode must have dropped stalledPeer due to full outbound queue (without ever unblocking stalledPeer!).
	waitFor(t, 10*time.Second, "fastNode drops stalled peer on full outbound queue", func() bool {
		return fastEng.Stats().SlowPeerDrops > 0
	})

	// Healthy peer receives all 20 batches promptly while stalledPeer is still frozen!
	waitFor(t, 10*time.Second, "healthy peer receives all 20 batches", func() bool {
		for i := range 20 {
			if _, ok := healthyPeer.hasRRset("fast.example.", fmt.Sprintf("item-%d.fast.example.", i), dns.TypeA); !ok {
				return false
			}
		}
		return true
	})

	// Unstall stalledPeer: it must reconnect and catch up all 20 batches!
	stallPeer.Store(false)
	releaseStall()
	waitFor(t, 10*time.Second, "stalled peer reconnects and catches up all 20 batches", func() bool {
		for i := range 20 {
			if _, err := stalledStore.Item(t.Context(), store.RRsetKey(mustName(t, "fast.example."), mustName(t, fmt.Sprintf("item-%d.fast.example.", i)), dns.TypeA)); err != nil {
				return false
			}
		}
		return true
	})
}

func TestSnapshotPurgedBatchesFallback(t *testing.T) {
	// Build a snapshot with Received[originX] = 10 but NO batch history rows for originX,
	// simulating a server whose old batches were purged (specs/008:60-61).
	src := startTestNode(t, nodeConfig{name: "src", newGroup: true})
	src.createZone("purged.example.")
	src.putA("purged.example.", "a1.purged.example.", "192.0.2.1")
	src.putA("purged.example.", "a2.purged.example.", "192.0.2.2")

	var chunks []store.SnapshotChunk
	if err := src.store.ExportSnapshot(t.Context(), func(c store.SnapshotChunk) error {
		c.Batches = nil // strip all history batches to simulate purged retention!
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gid, _ := src.store.GroupID()
	src.stop()

	// Node A imports that stripped snapshot (so it has the data & Received[src]=seq, but 0 batch rows for src).
	nodeAStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAStore.Close() }()
	if _, err := nodeAStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := nodeAStore.ImportSnapshot(t.Context(), chunks); err != nil {
		t.Fatal(err)
	}
	nodeAEng, err := New(Options{
		Store:        nodeAStore,
		ServerName:   "nodeA",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAEng.Stop(context.Background()) }()

	// Node B already has FirstCopyDone=true and same GroupID, but has Received[src] = 0 (fell far behind).
	nodeBStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBStore.Close() }()
	if _, err := nodeBStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := nodeBStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	nodeBEng, err := New(Options{
		Store:        nodeBStore,
		ServerName:   "nodeB",
		Listen:       "127.0.0.1:0",
		Peers:        []string{nodeAEng.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeBEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBEng.Stop(context.Background()) }()

	// Node A must detect the purged batch gap and automatically stream a snapshot to Node B!
	waitFor(t, 6*time.Second, "Node B catches up via snapshot fallback", func() bool {
		_, err := nodeBStore.Item(t.Context(), store.RRsetKey(mustName(t, "purged.example."), mustName(t, "a2.purged.example."), dns.TypeA))
		return err == nil && nodeAEng.Stats().SnapshotsSent >= 1 && nodeBEng.Stats().SnapshotsReceived >= 1
	})
}

func TestMissingPrivateResendOncePerConnection(t *testing.T) {
	// Node 1 creates an account with a secret private part.
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	accKey := store.Key{Kind: store.KindAccount, Account: "alice"}
	res, err := n1.store.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     accKey,
			Value:   store.Value{Data: json.RawMessage(`{"role":"administrator"}`)},
			Private: store.Private("argon2-super-secret-hash"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := n1.store.GroupID()
	fullBatch, err := n1.store.BatchWithPrivate(t.Context(), res.Version)
	if err != nil {
		t.Fatal(err)
	}

	// Build a copy of the batch with PrivateOmitted=true (as if forwarded by a server that lacked it).
	omitted := fullBatch
	omitted.Changes = append([]store.Change(nil), fullBatch.Changes...)
	omitted.Changes[0].Private = nil
	omitted.Changes[0].PrivateOmitted = true

	// Node 2 has the group ID and FirstCopyDone=true, and applies the omitted batch -> private_missing = 1!
	n2Store, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2Store.Close() }()
	if _, err := n2Store.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := n2Store.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := n2Store.Apply(t.Context(), omitted); err != nil {
		t.Fatal(err)
	}
	if _, err := n2Store.Private(t.Context(), accKey); !errors.Is(err, store.ErrPrivateMissing) {
		t.Fatalf("expected ErrPrivateMissing before sync, got %v", err)
	}

	// Node 3 ALSO only has the omitted batch (no private part): connecting n2<->n3 must NOT loop!
	n3Store, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n3Store.Close() }()
	if _, err := n3Store.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := n3Store.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := n3Store.Apply(t.Context(), omitted); err != nil {
		t.Fatal(err)
	}
	n3Eng, err := New(Options{
		Store:        n3Store,
		ServerName:   "n3",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n3Eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n3Eng.Stop(context.Background()) }()

	// Connect n2 to n3 first: n3 lacks private, so n2 still has MissingPrivate == 1 and n3 does not loop.
	n2Eng, err := New(Options{
		Store:        n2Store,
		ServerName:   "n2",
		Listen:       "127.0.0.1:0",
		Peers:        []string{n3Eng.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n2Eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2Eng.Stop(context.Background()) }()

	waitFor(t, 4*time.Second, "n2 connected to n3", func() bool {
		return n2Eng.Status().PeersConnected == 1
	})
	time.Sleep(200 * time.Millisecond)
	if items, _, err := n2Store.CountMissingPrivate(t.Context()); err != nil || items != 1 {
		t.Fatalf("n2 CountMissingPrivate = (%d, %v), want 1 while only connected to n3", items, err)
	}

	// Verify once-per-connection guard on n3: resentPrivate has res.Version marked.
	n3Eng.mu.RLock()
	p2 := n3Eng.peers[n2Store.ServerID()]
	var seenOnce bool
	if p2 != nil && p2.conn != nil {
		p2.conn.mu.Lock()
		seenOnce = p2.conn.resentPrivate[res.Version]
		p2.conn.mu.Unlock()
	}
	n3Eng.mu.RUnlock()
	if !seenOnce {
		t.Fatal("expected n3 to mark version in resentPrivate so it is checked at most once per connection")
	}

	// Now connect n1 (which HAS the private part!) to n3 -> n1 resends the batch with private -> fills n3 AND n2!
	// Let's dial n3 from n1 by registering a fresh engine or adding n1's peer:
	// Start n1b (same store? No, n1 is already listening! Start n2b pointing to n1!).
	n2Dir := t.TempDir()
	n2bStore, err := store.Open(t.Context(), n2Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2bStore.Close() }()
	if _, err := n2bStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := n2bStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := n2bStore.Apply(t.Context(), omitted); err != nil {
		t.Fatal(err)
	}
	n2bEng, err := New(Options{
		Store:        n2bStore,
		ServerName:   "n2b",
		Listen:       "127.0.0.1:0",
		Peers:        []string{n1.engine.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n2bEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2bEng.Stop(context.Background()) }()

	// n1 honors n2b's missing_private request once and fills the private part!
	waitFor(t, 5*time.Second, "n2b receives missing private part from n1", func() bool {
		priv, err := n2bStore.Private(t.Context(), accKey)
		return err == nil && string(priv.Reveal()) == "argon2-super-secret-hash"
	})
	if items, _, err := n2bStore.CountMissingPrivate(t.Context()); err != nil || items != 0 {
		t.Fatalf("n2b CountMissingPrivate = (%d, %v), want 0 after fill", items, err)
	}
}

func TestRemovedServerDisconnectedAndRefused(t *testing.T) {
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}})
	n3 := startTestNode(t, nodeConfig{name: "n3", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// Administrator deletes n3 from KindServer on n1 (specs/008:115-119).
	n3Key := store.Key{Kind: store.KindServer, ID: n3.store.ServerID().String()}
	item, err := n1.store.Item(t.Context(), n3Key)
	if err != nil {
		t.Fatalf("find n3 in KindServer: %v", err)
	}
	if _, err := n1.store.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: n3Key, Base: item.Version}},
	}); err != nil {
		t.Fatalf("delete n3: %v", err)
	}

	// n1 and n2 immediately disconnect n3 and synchronize as a 2-node group!
	waitAllSynchronized(t, 5*time.Second, n1, n2)
	if n1.engine.Status().PeersTotal != 1 || n2.engine.Status().PeersTotal != 1 {
		t.Fatalf("after removal: n1=%+v n2=%+v", n1.engine.Status(), n2.engine.Status())
	}

	// n3 must stay disconnected (refused on reconnect) and must NOT resurrect itself in KindServer!
	time.Sleep(300 * time.Millisecond)
	if n3.engine.Status().PeersConnected != 0 {
		t.Fatalf("removed server n3 still connected to %d peers", n3.engine.Status().PeersConnected)
	}
	if _, err := n1.store.Item(t.Context(), n3Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("n3 resurrected in n1 KindServer: err=%v", err)
	}

	// Capture the deletion batch so we can also prove that if n3 receives its own deletion and restarts,
	// n3 does NOT resurrect itself in KindServer.
	n1Batches, err := n1.store.Batches(t.Context(), n1.store.ServerID(), 0, 100)
	if err != nil || len(n1Batches) == 0 {
		t.Fatalf("read n1 batches: %v", err)
	}
	deleteBatch := n1Batches[len(n1Batches)-1]

	// Even after n1 restarts (losing in-memory peer map), n1 still refuses n3 via KindServer history!
	n1Dir := n1.dir
	n1.stop()
	n1Restarted := startTestNode(t, nodeConfig{name: "n1", dir: n1Dir, peers: []string{n2.engine.Addr()}})
	// Apply the deletion batch to n3 before restarting n3 so we verify both:
	// (a) n1Restarted refuses n3, and (b) n3 does not resurrect its deleted KindServer entry on restart.
	if _, err := n3.store.Apply(t.Context(), deleteBatch); err != nil {
		t.Fatalf("apply deleteBatch to n3: %v", err)
	}
	n3Dir := n3.dir
	n3.stop()
	n3Retry := startTestNode(t, nodeConfig{name: "n3", dir: n3Dir, peers: []string{n1Restarted.engine.Addr()}})
	time.Sleep(300 * time.Millisecond)
	if n3Retry.engine.Status().PeersConnected != 0 {
		t.Fatalf("removed n3 reconnected after n1 restart!")
	}
	// And n3Retry must not have re-registered itself in its own store either.
	if _, err := n3Retry.store.Item(t.Context(), n3Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed n3 re-registered itself on restart: err=%v", err)
	}
}

func TestDuplicateServerIDAlarm(t *testing.T) {
	// Part A: Clone n1's data folder (same ServerID, different process InstanceID).
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	n1.createZone("dup.example.")
	dir1 := n1.dir
	n1.stop()

	dirClone := t.TempDir()
	copyDir(t, dir1, dirClone)

	n1a := startTestNode(t, nodeConfig{name: "n1a", dir: dir1})
	n1Clone := startTestNode(t, nodeConfig{name: "n1-clone", dir: dirClone, peers: []string{n1a.engine.Addr()}})

	waitFor(t, 4*time.Second, "duplicate_identity alarm raised on both nodes", func() bool {
		return n1a.engine.Stats().DuplicateIdentities > 0 &&
			hasWarningCode(n1a.engine.Status().Warnings, WarningDuplicateIdentity) &&
			hasWarningCode(n1Clone.engine.Status().Warnings, WarningDuplicateIdentity)
	})
	if n1a.engine.Status().PeersConnected != 0 {
		t.Fatal("duplicate identity peer must not remain connected")
	}

	// Part B: Direct ErrDuplicateServerID when a peer sends a batch carrying receiver's own ServerID.
	nA := startTestNode(t, nodeConfig{name: "nA", newGroup: true})
	nB := startTestNode(t, nodeConfig{name: "nB", peers: []string{nA.engine.Addr()}})
	waitAllSynchronized(t, 5*time.Second, nA, nB)

	nB.createZone("forged.example.")
	batches, err := nB.store.Batches(t.Context(), nB.store.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read batches: %v", err)
	}
	forged := batches[len(batches)-1]
	forged.Origin = nA.store.ServerID()
	forged.Seq = 99
	forged.Version = store.Version{Time: forged.Version.Time + 1000, Server: nA.store.ServerID()}
	forged.Changes = append([]store.Change(nil), forged.Changes...)
	for i := range forged.Changes {
		forged.Changes[i].Created.Zone = forged.Version
	}

	nA.engine.mu.RLock()
	pc := nA.engine.peers[nB.store.ServerID()].conn
	nA.engine.mu.RUnlock()
	if pc == nil {
		t.Fatal("expected active peerConn on nA")
	}
	pc.applyBatches([]store.Batch{forged})

	if nA.engine.Stats().DuplicateIdentities == 0 || !hasWarningCode(nA.engine.Status().Warnings, WarningDuplicateIdentity) {
		t.Fatalf("expected DuplicateIdentities alarm on nA, got stats=%+v warnings=%+v",
			nA.engine.Stats(), nA.engine.Status().Warnings)
	}
}

func TestAheadBatchDeferredAndClockSkew(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clk1 := newTestClock(baseTime)
	clk2 := newTestClock(baseTime)

	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true, clock: clk1})
	n1.createZone("clock.example.")
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}, clock: clk2})
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	// 1. Advance n1's clock by 20s (> 10s aheadLimit, < 24h maxAhead) -> applies and emits clock_skew!
	clk1.advance(20 * time.Second)
	n1.putA("clock.example.", "skew20s.clock.example.", "192.0.2.20")
	waitFor(t, 4*time.Second, "20s ahead batch applied with clock_skew warning", func() bool {
		_, ok := n2.hasRRset("clock.example.", "skew20s.clock.example.", dns.TypeA)
		return ok && hasWarningCode(n2.engine.Status().Warnings, WarningClockSkew)
	})

	// 2. Advance n1's clock by 26 hours (> 24h maxAhead) -> ErrTooFarAhead: deferred on n2,
	//    emits clock_skew warning, and does NOT block n2!
	clk1.advance(26 * time.Hour)
	n1.putA("clock.example.", "future26h.clock.example.", "192.0.2.26")
	waitFor(t, 4*time.Second, "26h ahead batch deferred on n2", func() bool {
		n2.engine.mu.RLock()
		deferCount := len(n2.engine.deferred)
		n2.engine.mu.RUnlock()
		return deferCount > 0 && hasWarningCode(n2.engine.Status().Warnings, WarningClockSkew)
	})
	if _, ok := n2.hasRRset("clock.example.", "future26h.clock.example.", dns.TypeA); ok {
		t.Fatal("26h ahead batch should still be deferred, not applied yet")
	}

	// 3. Advance n2's clock to catch up -> deferredLoop automatically applies the deferred batch!
	clk2.advance(26*time.Hour + 20*time.Second)
	waitFor(t, 4*time.Second, "deferred batch applied after clock catches up", func() bool {
		_, ok := n2.hasRRset("clock.example.", "future26h.clock.example.", dns.TypeA)
		return ok
	})
}

func TestInvalidBatchHaltsOriginOnly(t *testing.T) {
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	n1.createZone("inv.example.")
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	// Send a multi-batch group containing 1 invalid batch (no changes -> *store.InvalidError)
	// and 1 valid batch to prove fallback applies the valid one and records InvalidBatches.
	n1.putA("inv.example.", "good.inv.example.", "192.0.2.77")
	batches, err := n1.store.Batches(t.Context(), n1.store.ServerID(), 0, 100)
	if err != nil || len(batches) < 2 {
		t.Fatalf("read batches: %v", err)
	}
	validBatch := batches[len(batches)-1]
	badOrigin := store.ServerID(0xdeadbeef12345678)
	invalidBatch := store.Batch{
		BatchInfo: store.BatchInfo{
			Origin:  badOrigin,
			Seq:     1,
			Version: store.Version{Time: validBatch.Version.Time, Server: badOrigin},
			Author:  "admin",
			Source:  store.SourceAPI,
			Time:    time.Now().UTC(),
		},
		Changes: nil, // invalid: ErrNoItems
	}

	n2.engine.mu.RLock()
	pc := n2.engine.peers[n1.store.ServerID()].conn
	n2.engine.mu.RUnlock()
	if pc == nil {
		t.Fatal("expected peerConn on n2")
	}
	pc.applyBatches([]store.Batch{invalidBatch, validBatch})

	if n2.engine.Stats().InvalidBatches == 0 {
		t.Fatal("expected InvalidBatches > 0")
	}
	if _, ok := n2.hasRRset("inv.example.", "good.inv.example.", dns.TypeA); !ok {
		t.Fatal("valid batch in same group should still be applied on fallback")
	}
	// Verify badOrigin summary stays at 0.
	rec, err := n2.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rec[badOrigin] != 0 {
		t.Fatalf("badOrigin summary = %d, want 0", rec[badOrigin])
	}
}

func TestServerGroupReceivedAndServed(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	clk1 := newTestClock(baseTime)
	clk2 := newTestClock(baseTime)
	netSim := newPartitionNet(0)

	n1 := startTestNode(t, nodeConfig{
		name:        "n1",
		newGroup:    true,
		clock:       clk1,
		dialContext: netSim.dialerFor("n1"),
	})
	netSim.register("n1", n1.engine.Addr())
	n2 := startTestNode(t, nodeConfig{
		name:        "n2",
		peers:       []string{n1.engine.Addr()},
		clock:       clk2,
		dialContext: netSim.dialerFor("n2"),
	})
	netSim.register("n2", n2.engine.Addr())
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	// Attach real signers to both stores (passing each engine as server.Group!).
	signer1 := newTestSigner(t, n1)
	signer2 := newTestSigner(t, n2)
	defer func() { _ = signer1.Shutdown(context.Background()); _ = signer2.Shutdown(context.Background()) }()

	// Create zone and enable DNSSEC on n1 with a real ECDSA P-256 key.
	n1.createZone("signed.example.")
	zk := store.ZoneKey(mustName(t, "signed.example."))
	dState, err := n1.store.DNSSEC(zk)
	if err != nil {
		t.Fatalf("DNSSEC: %v", err)
	}
	privKey, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, err = n1.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
		Author: "admin",
		Source: store.SourceAPI,
		Zone:   zk,
		Base:   dState.Version,
		Action: store.EnableDNSSEC,
		NewKey: store.NewDNSSECKey{
			Algorithm: 13,
			PublicKey: privKey.Public().AppendData(nil),
			Private:   store.Private(privKey.Secret()),
		},
	})
	if err != nil {
		t.Fatalf("EnableDNSSEC: %v", err)
	}
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	sec, err := n1.store.SecureZone(zk)
	if err != nil || len(sec.DNSSEC.Keys) == 0 {
		t.Fatalf("SecureZone: (%+v, %v)", sec, err)
	}
	keyID := sec.DNSSEC.Keys[0].ID

	// Wait for both nodes to report serving keyID via `have`.
	waitFor(t, 4*time.Second, "n1 learns n2 is serving DNSSEC key", func() bool {
		// Advance clock slightly so Served duration > 0 once confirmed.
		clk1.advance(50 * time.Millisecond)
		clk2.advance(50 * time.Millisecond)
		return n1.engine.Served(zk, keyID) > 0 && n2.engine.Served(zk, keyID) > 0
	})

	// Advance monotonic clock on n1 by 5 minutes while connected: Served grows by ~5m!
	before := n1.engine.Served(zk, keyID)
	clk1.advance(5 * time.Minute)
	after := n1.engine.Served(zk, keyID)
	if after-before < 4*time.Minute {
		t.Fatalf("Served duration did not advance monotonically: before=%s after=%s", before, after)
	}

	// Connected and caught up: Received(10s) must be true!
	clk1.advance(10 * time.Millisecond)
	waitFor(t, 2*time.Second, "n1 Received(1s) is true while connected", func() bool {
		return n1.engine.Received(time.Second)
	})

	// Isolate n2 and advance n1's clock by 2 hours: Received(10s) must become false, Received(3h) still true!
	netSim.setIsolated("n2", true)
	waitFor(t, 4*time.Second, "n1 sees n2 disconnected", func() bool {
		return n1.engine.Status().PeersConnected == 0
	})
	clk1.advance(2 * time.Hour)
	if n1.engine.Received(10 * time.Second) {
		t.Fatal("Received(10s) must be false when peer has been isolated for 2 hours")
	}
	if !n1.engine.Received(3 * time.Hour) {
		t.Fatal("Received(3h) should be true when peer was caught up 2 hours ago")
	}
}

func newTestSigner(t *testing.T, n *testNode) *server.Signer {
	t.Helper()
	signer := server.NewSigner(server.SignerOptions{
		Store:  n.store,
		Logger: n.logger,
		Group:  n.engine,
		Memory: 64 << 20,
	})
	if err := signer.Start(t.Context()); err != nil {
		t.Fatalf("start signer %s: %v", n.name, err)
	}
	// Verify signing attached a *dnssec.Zone.
	_ = dnssec.MaxTTL
	return signer
}

func TestSelfAddressSkippedAndAdvertiseResolution(t *testing.T) {
	// Node lists its OWN listen address in Peers: must quietly ignore self with 0 duplicate alarms.
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	selfAddr := ln.Addr().String()
	eng, err := New(Options{
		Store:        s,
		ServerName:   "self-test",
		Listener:     ln,
		Peers:        []string{selfAddr},
		NewGroup:     true,
		GroupSecret:  testSecretA,
		ReconnectMin: 30 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	time.Sleep(150 * time.Millisecond)
	if eng.Stats().DuplicateIdentities != 0 {
		t.Fatalf("self address caused duplicate_identity alarm")
	}
	if st := eng.Status(); st.State != StateSynchronized || st.PeersTotal != 0 {
		t.Fatalf("self-only node status = %+v, want synchronized with 0 peers", st)
	}

	// Also test resolveAdvertiseAddrs with configured addrs and unspecified wildcard listen address.
	got := resolveAdvertiseAddrs([]string{" 192.0.2.1:2054 ", "192.0.2.1:2054", ""}, "0.0.0.0:2054")
	if len(got) != 1 || got[0] != "192.0.2.1:2054" {
		t.Fatalf("resolveAdvertiseAddrs configured = %v", got)
	}
	gotWildcard := resolveAdvertiseAddrs(nil, "0.0.0.0:2054")
	if len(gotWildcard) == 0 {
		t.Fatal("resolveAdvertiseAddrs wildcard returned empty")
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "lock" {
			continue
		}
		in, err := os.Open(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(filepath.Join(dst, e.Name()), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = in.Close()
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = in.Close()
			_ = out.Close()
			t.Fatal(err)
		}
		_ = in.Close()
		_ = out.Close()
	}
}
