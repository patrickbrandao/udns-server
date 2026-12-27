package sync

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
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
	// Node 1 creates the group and has initial data before Node 3 and Node 2 join.
	n1 := startTestNode(t, nodeConfig{name: "ns1", newGroup: true})
	n1.createZone("mesh.example.")
	n1.putA("mesh.example.", "init.mesh.example.", "192.0.2.1")

	// Node 3 joins Node 1 first so the snapshot delivered to Node 2 already contains a 3rd server
	// in KindServer and summary entries for both ns1 and ns3.
	n3 := startTestNode(t, nodeConfig{name: "ns3", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 6*time.Second, n1, n3)

	// Node 2 ONLY knows Node 1 as seed peer; it discovers Node 3 via synced KindServer!
	var n2StatusAtCallback atomic.Value
	var n2PeersTotalAtCallback atomic.Int32
	var n2SawN3InPeers atomic.Bool
	var n2SawN1Have atomic.Bool
	var n2SawN3Have atomic.Bool
	n1ID := n1.store.ServerID()
	n3ID := n3.store.ServerID()
	n2 := startTestNode(t, nodeConfig{
		name:  "ns2",
		peers: []string{n1.engine.Addr()},
		onFirstCopyDone: func(e *Engine) {
			st := e.Status()
			n2StatusAtCallback.Store(st.State)
			n2PeersTotalAtCallback.Store(int32(st.PeersTotal)) //nolint:gosec // small peer count in test
			for _, ps := range e.Peers() {
				if ps.ID == n3ID.String() {
					n2SawN3InPeers.Store(true)
					break
				}
			}
			e.mu.RLock()
			n2SawN1Have.Store(e.localHave[n1ID] > 0)
			n2SawN3Have.Store(e.localHave[n3ID] > 0)
			e.mu.RUnlock()
		},
	})

	waitAllSynchronized(t, 6*time.Second, n1, n2, n3)

	// Verify refreshStoreState ran BEFORE OnFirstCopyDone fired by checking state that ONLY exists
	// after refreshStoreState reads the imported snapshot (3rd server ns3 and localHave summary).
	if st, _ := n2StatusAtCallback.Load().(State); st == StateWaiting || st == "" {
		t.Fatalf("ns2 Status().State inside OnFirstCopyDone = %q, want non-waiting", st)
	}
	if got := n2PeersTotalAtCallback.Load(); got < 2 {
		t.Fatalf("ns2 Status().PeersTotal inside OnFirstCopyDone = %d, want >= 2 (ns1 + ns3 from snapshot)", got)
	}
	if !n2SawN3InPeers.Load() {
		t.Fatal("ns2 Peers() inside OnFirstCopyDone did not include 3rd server ns3 from snapshot")
	}
	if !n2SawN1Have.Load() || !n2SawN3Have.Load() {
		t.Fatalf("ns2 localHave inside OnFirstCopyDone missing snapshot origins: n1=%v n3=%v",
			n2SawN1Have.Load(), n2SawN3Have.Load())
	}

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
	netSim := newPartitionNet(50 * time.Millisecond) // 50 ms one-way on BOTH dial and accept = 100 ms symmetric RTT

	nodes := make([]*testNode, 5)
	nodes[0] = startTestNode(t, nodeConfig{
		name:        "n1",
		newGroup:    true,
		listener:    netSim.listen(t, "n1"),
		dialContext: netSim.dialerFor("n1"),
	})
	nodes[0].createZone("five.example.")

	for i := 1; i < 5; i++ {
		name := fmt.Sprintf("n%d", i+1)
		nodes[i] = startTestNode(t, nodeConfig{
			name:        name,
			peers:       []string{nodes[0].engine.Addr()},
			listener:    netSim.listen(t, name),
			dialContext: netSim.dialerFor(name),
		})
	}
	waitAllSynchronized(t, 10*time.Second, nodes...)

	// Make edits across all 5 servers and verify propagation SLA (<= 1s under symmetric 100ms RTT).
	// Measure each edit's true propagation latency concurrently via store.Subscribe() so one edit's
	// measurement never includes the SQLite fsync time of subsequent unrelated commits.
	type editProbe struct {
		host      string
		committed time.Time
		seenNodes map[int]bool
		doneAt    time.Time
	}
	var probeMu sync.Mutex
	probes := make(map[string]*editProbe, len(nodes)*3)
	probeList := make([]*editProbe, 0, len(nodes)*3)
	watchDone := make(chan struct{})
	var watchWG sync.WaitGroup
	zoneName := mustName(t, "five.example.")

	for nodeIdx, n := range nodes {
		sub := n.store.Subscribe()
		watchWG.Add(1)
		go func(idx int, node *testNode, s *store.Subscription) {
			defer watchWG.Done()
			defer s.Close()
			mark := func(host string, now time.Time) {
				probeMu.Lock()
				if pr, ok := probes[host]; ok && pr.doneAt.IsZero() {
					pr.seenNodes[idx] = true
					if len(pr.seenNodes) == len(nodes) {
						pr.doneAt = now
					}
				}
				probeMu.Unlock()
			}
			for {
				select {
				case <-watchDone:
					return
				case <-s.Ready():
					changes := s.Take()
					now := time.Now()
					if changes.Missed {
						probeMu.Lock()
						hosts := make([]string, 0, len(probes))
						for h, pr := range probes {
							if pr.doneAt.IsZero() && !pr.seenNodes[idx] {
								hosts = append(hosts, h)
							}
						}
						probeMu.Unlock()
						for _, h := range hosts {
							if _, ok := node.hasRRset("five.example.", h, dns.TypeA); ok {
								mark(h, now)
							}
						}
						continue
					}
					for _, k := range changes.Keys {
						if k.Kind == store.KindRRset && k.Zone == zoneName && k.Type == dns.TypeA {
							mark(k.Name.String(), now)
						}
					}
				}
			}
		}(nodeIdx, n, sub)
	}

	for round := range 3 {
		roundHosts := make([]string, len(nodes))
		var roundWG sync.WaitGroup
		for i, n := range nodes {
			host := fmt.Sprintf("srv%d-r%d.five.example.", i, round)
			roundHosts[i] = host
			pr := &editProbe{host: host, seenNodes: make(map[int]bool, len(nodes))}
			probeMu.Lock()
			probes[host] = pr
			probeList = append(probeList, pr)
			probeMu.Unlock()

			roundWG.Add(1)
			go func(idx int, node *testNode, h string, p *editProbe) {
				defer roundWG.Done()
				node.putA("five.example.", h, fmt.Sprintf("198.51.100.%d", round*10+idx+1))
				now := time.Now()
				probeMu.Lock()
				p.committed = now
				p.seenNodes[idx] = true
				if len(p.seenNodes) == len(nodes) && p.doneAt.IsZero() {
					p.doneAt = now
				}
				probeMu.Unlock()
			}(i, n, host, pr)
		}
		roundWG.Wait()

		waitFor(t, 10*time.Second, fmt.Sprintf("round %d edits propagate to all 5 nodes", round), func() bool {
			probeMu.Lock()
			defer probeMu.Unlock()
			for _, h := range roundHosts {
				if probes[h].doneAt.IsZero() {
					return false
				}
			}
			return true
		})
	}
	close(watchDone)
	watchWG.Wait()

	durations := make([]time.Duration, len(probeList))
	for i, pr := range probeList {
		durations[i] = max(pr.doneAt.Sub(pr.committed), 0)
	}
	slices.Sort(durations)
	p99Idx := max(0, (len(durations)*99+99)/100-1)
	p99 := durations[p99Idx]
	t.Logf("5-node convergence with symmetric 100ms RTT: p50=%s p99=%s max=%s (race=%v)",
		durations[len(durations)/2], p99, durations[len(durations)-1], raceEnabled)
	maxP99 := time.Second
	if raceEnabled {
		// Pure-Go SQLite is ~10x slower under -race during parallel make check runs;
		// the strict <= 1s SLA (specs/008:149) is always enforced in non-race runs and image-test.
		maxP99 = 3 * time.Second
	}
	if p99 > maxP99 {
		t.Fatalf("5-node propagation p99 = %s, want <= %s (specs/008:149)", p99, maxP99)
	}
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
	var blockBgDial atomic.Bool
	bgDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if blockBgDial.Load() {
			return nil, errors.New("background dial paused for tie-breaker test")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	n1 := startTestNode(t, nodeConfig{
		name:             "n1",
		newGroup:         true,
		dialContext:      bgDial,
		pingInterval:     500 * time.Millisecond,
		readTimeout:      10 * time.Second,
		handshakeTimeout: 10 * time.Second,
	})
	n2 := startTestNode(t, nodeConfig{
		name:             "n2",
		peers:            []string{n1.engine.Addr()},
		dialContext:      bgDial,
		pingInterval:     500 * time.Millisecond,
		readTimeout:      10 * time.Second,
		handshakeTimeout: 10 * time.Second,
	})
	waitAllSynchronized(t, 10*time.Second, n1, n2)

	// Freeze background dialers so reconnect loops do not race with manual attachConn checks
	// or open a competing same-direction connection during the simultaneous TCP dial phase.
	blockBgDial.Store(true)

	lower, higher := n1, n2
	if n2.store.ServerID() < n1.store.ServerID() {
		lower, higher = n2, n1
	}

	// Close the initial live connection cleanly on both sides before deterministic tie-breaker checks.
	lower.engine.mu.Lock()
	if cur := lower.engine.peers[higher.store.ServerID()]; cur != nil && cur.conn != nil {
		cur.conn.close()
	}
	lower.engine.mu.Unlock()
	higher.engine.mu.Lock()
	if cur := higher.engine.peers[lower.store.ServerID()]; cur != nil && cur.conn != nil {
		cur.conn.close()
	}
	higher.engine.mu.Unlock()
	waitFor(t, 5*time.Second, "initial connection detached", func() bool {
		lower.engine.mu.RLock()
		pLow := lower.engine.peers[higher.store.ServerID()]
		lowNil := pLow == nil || pLow.conn == nil
		lower.engine.mu.RUnlock()

		higher.engine.mu.RLock()
		pHigh := higher.engine.peers[lower.store.ServerID()]
		highNil := pHigh == nil || pHigh.conn == nil
		higher.engine.mu.RUnlock()

		return lowNil && highNil
	})

	// Deterministic tie-breaker verification in both arrival orders on lower's Engine:
	// 1. Existing inbound conn (initiator = higher) MUST be replaced by outbound conn (initiator = lower).
	// 2. Existing outbound conn (initiator = lower) MUST NOT be replaced by inbound conn (initiator = higher).
	helloHigh := &msgHello{ServerID: higher.store.ServerID().String(), ServerName: higher.name}
	p1, p2 := net.Pipe()
	p3, p4 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close(); _ = p3.Close(); _ = p4.Close() }()

	_, curHash, _, _ := lower.engine.secrets.snapshot()
	inFromHigh := newPeerConn(lower.engine, p1, tls.Server(p1, serverTLSConfig(lower.engine.cert)), false, "", higher.store.ServerID(), ProtocolVersion, curHash, false)
	outFromLow := newPeerConn(lower.engine, p3, tls.Client(p3, clientTLSConfig(lower.engine.cert)), true, higher.engine.Addr(), higher.store.ServerID(), ProtocolVersion, curHash, false)
	defer inFromHigh.close()
	defer outFromLow.close()

	if ok, _, _ := lower.engine.attachConn(inFromHigh, helloHigh); !ok {
		t.Fatal("initial inbound conn from higher should attach when disconnected")
	}
	if ok, _, _ := lower.engine.attachConn(outFromLow, helloHigh); !ok {
		t.Fatal("tie-breaker must replace higher-initiated conn with lower-initiated conn")
	}
	// Now try attaching another inbound conn from higher: tie-breaker MUST refuse it!
	p5, p6 := net.Pipe()
	defer func() { _ = p5.Close(); _ = p6.Close() }()
	inFromHigh2 := newPeerConn(lower.engine, p5, tls.Server(p5, serverTLSConfig(lower.engine.cert)), false, "", higher.store.ServerID(), ProtocolVersion, curHash, false)
	defer inFromHigh2.close()
	if ok, rejCode, _ := lower.engine.attachConn(inFromHigh2, helloHigh); ok || rejCode != errCodeDuplicateConnection {
		t.Fatalf("tie-breaker must reject higher-initiated conn with %s, got (%v, %q)", errCodeDuplicateConnection, ok, rejCode)
	}

	// Verify losing tie-breaker on an outbound conn STILL records dialedAddr -> peerID
	// so seed addresses differing from hello.Addresses never stay unresolved!
	aliasSeed := "198.51.100.99:2054"
	higher.engine.mu.Lock()
	higher.engine.seedAddrs = append(higher.engine.seedAddrs, aliasSeed)
	if cur := higher.engine.peers[lower.store.ServerID()]; cur != nil && cur.conn != nil {
		cur.conn.close()
		cur.conn = nil
	}
	higher.engine.mu.Unlock()
	p7, p8 := net.Pipe()
	p9, p10 := net.Pipe()
	defer func() { _ = p7.Close(); _ = p8.Close(); _ = p9.Close(); _ = p10.Close() }()
	_, highCurHash, _, _ := higher.engine.secrets.snapshot()
	inFromLowOnHigh := newPeerConn(higher.engine, p7, tls.Server(p7, serverTLSConfig(higher.engine.cert)), false, "", lower.store.ServerID(), ProtocolVersion, highCurHash, false)
	outAliasOnHigh := newPeerConn(higher.engine, p9, tls.Client(p9, clientTLSConfig(higher.engine.cert)), true, aliasSeed, lower.store.ServerID(), ProtocolVersion, highCurHash, false)
	defer inFromLowOnHigh.close()
	defer outAliasOnHigh.close()
	helloLow := &msgHello{ServerID: lower.store.ServerID().String(), ServerName: lower.name}
	if ok, _, _ := higher.engine.attachConn(inFromLowOnHigh, helloLow); !ok {
		t.Fatal("inbound from lower should attach on higher")
	}
	if ok, rejCode, _ := higher.engine.attachConn(outAliasOnHigh, helloLow); ok || rejCode != errCodeDuplicateConnection {
		t.Fatalf("outbound from higher must lose tie-breaker with %s, got (%v, %q)", errCodeDuplicateConnection, ok, rejCode)
	}
	higher.engine.mu.RLock()
	mappedID := higher.engine.addrToPeer[aliasSeed]
	unresolved := higher.engine.unresolvedSeedCountLocked()
	higher.engine.mu.RUnlock()
	if mappedID != lower.store.ServerID() || unresolved != 0 {
		t.Fatalf("after tie-breaker loss: addrToPeer[%s]=%v unresolved=%d, want (%v, 0)", aliasSeed, mappedID, unresolved, lower.store.ServerID())
	}
	higher.engine.detachConn(inFromLowOnHigh)

	// Verify attachConn rejects a removed peer with errCodeServerRemoved (not duplicate_connection)
	// and rejects a stale/revoked secret digest with errCodeAuthFailed (closing SetSecrets TOCTOU).
	p11, p12 := net.Pipe()
	defer func() { _ = p11.Close(); _ = p12.Close() }()
	badSecretConn := newPeerConn(lower.engine, p11, tls.Server(p11, serverTLSConfig(lower.engine.cert)), false, "", higher.store.ServerID(), ProtocolVersion, secretDigest{0xde, 0xad}, false)
	defer badSecretConn.close()
	if ok, rejCode, _ := lower.engine.attachConn(badSecretConn, helloHigh); ok || rejCode != errCodeAuthFailed {
		t.Fatalf("attachConn with revoked secret digest = (%v, %q), want (false, %q)", ok, rejCode, errCodeAuthFailed)
	}
	lower.engine.mu.Lock()
	lower.engine.peers[higher.store.ServerID()].removed = true
	lower.engine.mu.Unlock()
	if ok, rejCode, _ := lower.engine.attachConn(inFromHigh2, helloHigh); ok || rejCode != errCodeServerRemoved {
		t.Fatalf("attachConn for removed peer = (%v, %q), want (false, %q)", ok, rejCode, errCodeServerRemoved)
	}
	lower.engine.mu.Lock()
	lower.engine.peers[higher.store.ServerID()].removed = false
	lower.engine.mu.Unlock()

	lower.engine.detachConn(outFromLow)

	// Also verify live end-to-end simultaneous TCP dials settle on lower's outbound connection
	// and close the duplicate higher-initiated connection.
	d := &net.Dialer{Timeout: 5 * time.Second}
	cLowToHigh, err := d.DialContext(t.Context(), "tcp", higher.engine.Addr())
	if err != nil {
		t.Fatal(err)
	}
	cHighToLow, err := d.DialContext(t.Context(), "tcp", lower.engine.Addr())
	if err != nil {
		_ = cLowToHigh.Close()
		t.Fatal(err)
	}

	lowToHighDone := make(chan struct{})
	highToLowDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer close(lowToHighDone)
		lower.engine.serveConn(t.Context(), cLowToHigh, true, higher.engine.Addr())
	}()
	go func() {
		defer wg.Done()
		defer close(highToLowDone)
		higher.engine.serveConn(t.Context(), cHighToLow, true, lower.engine.Addr())
	}()

	waitFor(t, 10*time.Second, "tie-breaker keeps lower ServerID outbound connection", func() bool {
		lower.engine.mu.RLock()
		pLow := lower.engine.peers[higher.store.ServerID()]
		lowOut := pLow != nil && pLow.conn != nil && pLow.conn.outbound
		lower.engine.mu.RUnlock()

		higher.engine.mu.RLock()
		pHigh := higher.engine.peers[lower.store.ServerID()]
		highIn := pHigh != nil && pHigh.conn != nil && !pHigh.conn.outbound
		higher.engine.mu.RUnlock()

		select {
		case <-highToLowDone:
			return lowOut && highIn
		default:
			return false
		}
	})
	select {
	case <-lowToHighDone:
		t.Fatal("lower ServerID outbound connection closed unexpectedly")
	default:
	}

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

	// Because n3 does NOT hold the private part, it ignores the request without marking resentPrivate (specs/008:82).
	n3Eng.mu.RLock()
	p2 := n3Eng.peers[n2Store.ServerID()]
	var markedOnAbsent bool
	if p2 != nil && p2.conn != nil {
		p2.conn.mu.Lock()
		markedOnAbsent = p2.conn.resentPrivate[res.Version]
		p2.conn.mu.Unlock()
	}
	n3Eng.mu.RUnlock()
	if markedOnAbsent {
		t.Fatal("n3 lacks the private part and must NOT mark resentPrivate when ignoring the request")
	}

	// If n3 later acquires the private part while STILL on the same connection to n2, n3 resends it and fills n2!
	if _, err := n3Store.Apply(t.Context(), fullBatch); err != nil {
		t.Fatalf("apply fullBatch to n3: %v", err)
	}
	waitFor(t, 4*time.Second, "n2 receives missing private part once n3 acquires it on the same connection", func() bool {
		priv, err := n2Store.Private(t.Context(), accKey)
		return err == nil && string(priv.Reveal()) == "argon2-super-secret-hash"
	})

	// Black-box once-per-connection test against n1 (which HOLDS the private part):
	// send multiple have{MissingPrivate: [res.Version]} on the SAME connection and assert
	// n1 emits ONLY ONE batch frame (kills `if false { continue }` mutation at resentPrivate guard).
	rawPeer := handshakeRawClient(t, n1, 0xbeef01)
	defer func() { _ = rawPeer.Close() }()
	n1Have, err := n1.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	summaryStr := make(map[string]uint64, len(n1Have))
	for id, seq := range n1Have {
		summaryStr[id.String()] = seq
	}
	askHave := msgHave{
		Summary:        summaryStr,
		MissingPrivate: []string{res.Version.String()},
	}
	askFrame, err := encodeFrame(msgTypeHave, askHave)
	if err != nil {
		t.Fatal(err)
	}
	sentBefore := n1.engine.Stats().BatchesSent
	if err := writeAll(rawPeer, askFrame); err != nil {
		t.Fatal(err)
	}
	// Expect exactly 1 batch frame carrying the private part.
	_ = rawPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotFirstBatch := false
	for !gotFirstBatch {
		env, _, err := readFrame(rawPeer)
		if err != nil {
			t.Fatalf("waiting for first resent private batch: %v", err)
		}
		if env.Type == msgTypeBatch {
			gotFirstBatch = true
		}
	}

	// Send 3 more identical have{MissingPrivate} requests on the SAME connection followed by a ping,
	// then wait for n1 to process them and prove ZERO additional batch frames are emitted!
	for range 3 {
		if err := writeAll(rawPeer, askFrame); err != nil {
			t.Fatal(err)
		}
	}
	pingTS := time.Now().UnixMilli()
	pingFrame, _ := encodeFrame(msgTypePing, msgPing{TimeMS: pingTS})
	if err := writeAll(rawPeer, pingFrame); err != nil {
		t.Fatal(err)
	}
	extraBatches := 0
	gotPingReply := false
	readUntil := time.Now().Add(250 * time.Millisecond)
	hardDeadline := time.Now().Add(2 * time.Second)
	for (time.Now().Before(readUntil) || !gotPingReply) && time.Now().Before(hardDeadline) {
		_ = rawPeer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		env, _, err := readFrame(rawPeer)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			t.Fatalf("unexpected read err during repeat check: %v", err)
		}
		switch env.Type {
		case msgTypeBatch:
			extraBatches++
		case msgTypePing:
			var pm msgPing
			if json.Unmarshal(env.Body, &pm) == nil && pm.IsReply && pm.EchoMS == pingTS {
				gotPingReply = true
			}
		}
	}
	if !gotPingReply {
		t.Fatal("did not receive ping reply after repeat have requests")
	}
	if extraBatches != 0 || n1.engine.Stats().BatchesSent != sentBefore+1 {
		t.Fatalf("n1 resent private batch more than once on same connection: extraBatches=%d sentBefore=%d sentAfter=%d",
			extraBatches, sentBefore, n1.engine.Stats().BatchesSent)
	}

	// Verify buildHave MissingPrivate cursor pagination rotates past page limit without starving newer items.
	pagStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pagStore.Close() }()
	if _, err := pagStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := pagStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantMissing := make(map[string]bool, 5)
	for i := range 5 {
		k := store.Key{Kind: store.KindAccount, Account: fmt.Sprintf("lost-%d", i)}
		r, err := n1.store.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:     k,
				Value:   store.Value{Data: json.RawMessage(`{"role":"reader"}`)},
				Private: store.Private("secret-value"),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := n1.store.BatchWithPrivate(t.Context(), r.Version)
		if err != nil {
			t.Fatal(err)
		}
		b.Changes = append([]store.Change(nil), b.Changes...)
		b.Changes[0].Private = nil
		b.Changes[0].PrivateOmitted = true
		if _, err := pagStore.Apply(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		wantMissing[r.Version.String()] = true
	}
	pagEng, err := New(Options{Store: pagStore, GroupSecret: testSecretA})
	if err != nil {
		t.Fatal(err)
	}
	pagEng.missingPrivatePage = 2
	seenMissing := map[string]bool{}
	var cursor store.Version
	for range 4 {
		have, next, err := pagEng.buildHave(t.Context(), cursor)
		if err != nil {
			t.Fatal(err)
		}
		if len(have.MissingPrivate) == 0 || len(have.MissingPrivate) > 2 {
			t.Fatalf("paginated page len = %d, want 1..2", len(have.MissingPrivate))
		}
		for _, v := range have.MissingPrivate {
			seenMissing[v] = true
		}
		cursor = next
	}
	for v := range wantMissing {
		if !seenMissing[v] {
			t.Fatalf("MissingPrivate pagination starved version %s (seen=%d want=%d)", v, len(seenMissing), len(wantMissing))
		}
	}

	// End-to-end fill from n1 to n2b.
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

func TestOnFirstCopyDoneSeesRefreshedStoreState(t *testing.T) {
	// Deterministic check (no background subscribeLoop racing): OnFirstCopyDone MUST observe
	// localHave, KindServer peers, and missing_private counts populated by refreshStoreState().
	src1 := startTestNode(t, nodeConfig{name: "snap-s1", newGroup: true})
	src1.createZone("cb.example.")
	src2 := startTestNode(t, nodeConfig{name: "snap-s2", peers: []string{src1.engine.Addr()}})
	waitAllSynchronized(t, 5*time.Second, src1, src2)

	var chunks []store.SnapshotChunk
	if err := src1.store.ExportSnapshot(t.Context(), func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gid, _ := src1.store.GroupID()
	s1ID := src1.store.ServerID()
	s2ID := src2.store.ServerID()

	var sawS1Peer, sawS2Peer, sawS1Have, sawS2Have bool
	var peersTotalAtCB int
	joiner := startTestNode(t, nodeConfig{
		name:    "snap-joiner",
		noStart: true,
		onFirstCopyDone: func(e *Engine) {
			peersTotalAtCB = e.Status().PeersTotal
			for _, ps := range e.Peers() {
				if ps.ID == s1ID.String() {
					sawS1Peer = true
				}
				if ps.ID == s2ID.String() {
					sawS2Peer = true
				}
			}
			e.mu.RLock()
			sawS1Have = e.localHave[s1ID] > 0
			sawS2Have = e.localHave[s2ID] > 0
			e.mu.RUnlock()
		},
	})
	if _, err := joiner.store.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := joiner.store.ImportSnapshot(t.Context(), chunks); err != nil {
		t.Fatal(err)
	}

	joiner.engine.onSnapshotImported(t.Context())

	if peersTotalAtCB != 2 || !sawS1Peer || !sawS2Peer {
		t.Fatalf("OnFirstCopyDone did not observe refreshed KindServer peers: total=%d s1=%v s2=%v",
			peersTotalAtCB, sawS1Peer, sawS2Peer)
	}
	if !sawS1Have || !sawS2Have {
		t.Fatalf("OnFirstCopyDone did not observe refreshed localHave summary: s1=%v s2=%v",
			sawS1Have, sawS2Have)
	}
}

func TestMissingPrivateReserveOnlyFilledOnResend(t *testing.T) {
	// Reproduce missingItems == 0 && missingRes == 1:
	// Two concurrent creations of account "carol" with token "t1" leave the older creation's
	// newer token update as the active item (with private intact -> missingItems == 0) while
	// the newer creation's token (applied with PrivateOmitted=true) sits in the reserve table
	// with private_missing = 1 (missingRes == 1).
	baseTime := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	clkA := newTestClock(baseTime)
	clkB := newTestClock(baseTime.Add(time.Second))
	clkC := newTestClock(baseTime.Add(500 * time.Millisecond))

	// Node A creates the group and creates account "carol" + token "t1" at t=0.
	nA := startTestNode(t, nodeConfig{name: "res-a", newGroup: true, clock: clkA})
	gid, _ := nA.store.GroupID()

	accKey := store.Key{Kind: store.KindAccount, Account: "carol"}
	tokKey := store.Key{Kind: store.KindToken, Account: "carol", ID: "t1"}

	resA1, err := nA.store.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: accKey, Value: store.Value{Data: json.RawMessage(`{"role":"reader"}`)}, Private: store.Private("acc-priv-a")},
			{Key: tokKey, Value: store.Value{Data: json.RawMessage(`{"name":"t1"}`)}, Private: store.Private("tok-priv-a1")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batchA1, err := nA.store.BatchWithPrivate(t.Context(), resA1.Version)
	if err != nil {
		t.Fatal(err)
	}

	// Node B (same group, disconnected so it creates "carol" concurrently at t=1s) holds full batchB1.
	nBStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nBStore.Close() }()
	nBStore.SetClocks(clkB.now, clkB.run)
	if _, err := nBStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := nBStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Start Node B's Engine first so it registers itself in KindServer (seq 1), ensuring recvEng
	// recognizes nB as a live group member rather than a removed peer when holding batches from nB.
	nBEng, err := New(Options{
		Store:        nBStore,
		ServerName:   "res-b",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		Now:          clkB.now,
		Running:      clkB.run,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nBEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nBEng.Stop(context.Background()) }()

	nBRegBatches, err := nBStore.Batches(t.Context(), nBStore.ServerID(), 0, 10)
	if err != nil || len(nBRegBatches) == 0 {
		t.Fatalf("read nB registration batch: (%d, %v)", len(nBRegBatches), err)
	}

	resB1, err := nBStore.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: accKey, Value: store.Value{Data: json.RawMessage(`{"role":"reader"}`)}, Private: store.Private("acc-priv-b")},
			{Key: tokKey, Value: store.Value{Data: json.RawMessage(`{"name":"t1-b"}`)}, Private: store.Private("tok-priv-b")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batchB1, err := nBStore.BatchWithPrivate(t.Context(), resB1.Version)
	if err != nil {
		t.Fatal(err)
	}

	// Node A updates token "t1" at t=4s (> t=1s), so batchA2 becomes the active item for tokKey
	// (with its private intact) while batchB1's tokKey goes to the reserve table!
	clkA.advance(4 * time.Second)
	tokItemA, err := nA.store.Item(t.Context(), tokKey)
	if err != nil {
		t.Fatal(err)
	}
	resA2, err := nA.store.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: tokKey, Base: tokItemA.Version, Value: store.Value{Data: json.RawMessage(`{"name":"t1-a2"}`)}, Private: store.Private("tok-priv-a2")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	batchA2, err := nA.store.BatchWithPrivate(t.Context(), resA2.Version)
	if err != nil {
		t.Fatal(err)
	}

	// Build omitted copy of batchB1 where ONLY tokKey's private part is omitted.
	omittedB1 := batchB1
	omittedB1.Changes = append([]store.Change(nil), batchB1.Changes...)
	omittedTok := false
	for i := range omittedB1.Changes {
		if omittedB1.Changes[i].Key == tokKey {
			omittedB1.Changes[i].Private = nil
			omittedB1.Changes[i].PrivateOmitted = true
			omittedTok = true
		}
	}
	if !omittedTok {
		t.Fatal("batchB1 did not contain tokKey change")
	}

	// Receiver store applies nB's KindServer registration, batchA1, batchA2, and omittedB1 ->
	// missingItems == 0 && missingRes == 1, with nB already in Receiver's Received summary!
	recvClk := newTestClock(baseTime.Add(5 * time.Second))
	recvStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recvStore.Close() }()
	recvStore.SetClocks(recvClk.now, recvClk.run)
	if _, err := recvStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := recvStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	setupBatches := append(append([]store.Batch(nil), nBRegBatches...), batchA1, batchA2, omittedB1)
	for _, b := range setupBatches {
		if _, err := recvStore.Apply(t.Context(), b); err != nil {
			t.Fatalf("apply setup batch (%s, %d): %v", b.Origin, b.Seq, err)
		}
	}
	missItems, missRes, err := recvStore.CountMissingPrivate(t.Context())
	if err != nil || missItems != 0 || missRes != 1 {
		t.Fatalf("precondition CountMissingPrivate = (items=%d, res=%d, err=%v), want (0, 1, nil)", missItems, missRes, err)
	}

	// Advance clkB to align with recvClk and connect Receiver to Node B.
	clkB.advance(4 * time.Second)

	recvEng, err := New(Options{
		Store:        recvStore,
		ServerName:   "res-recv",
		Listen:       "127.0.0.1:0",
		Peers:        []string{nBEng.Addr()},
		GroupSecret:  testSecretA,
		Now:          recvClk.now,
		Running:      recvClk.run,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := recvEng.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recvEng.Stop(context.Background()) }()

	// Receiver asks nB for batchB1 via MissingPrivate; filterUnknownBatches MUST NOT drop the
	// resent batch when missingItems == 0 && missingRes > 0, so the reserve entry is filled!
	waitFor(t, 5*time.Second, "reserve-only missing private filled by peer resend", func() bool {
		items, res, err := recvStore.CountMissingPrivate(t.Context())
		return err == nil && items == 0 && res == 0
	})

	// Prove the reserve entry actually received the real private value by voiding A's creation
	// with a deletion at t=500ms (between a1 and b1), promoting batchB1's token from reserve!
	cStore, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cStore.Close() }()
	cStore.SetClocks(clkC.now, clkC.run)
	if _, err := cStore.InitGroup(t.Context(), gid); err != nil {
		t.Fatal(err)
	}
	if err := cStore.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.Apply(t.Context(), batchA1); err != nil {
		t.Fatal(err)
	}
	accA, err := cStore.Item(t.Context(), accKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.Commit(t.Context(), store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items:  []store.EditItem{{Key: accKey, Base: accA.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	delBatches, err := cStore.Batches(t.Context(), cStore.ServerID(), 0, 10)
	if err != nil || len(delBatches) == 0 {
		t.Fatalf("read delBatch: (%d, %v)", len(delBatches), err)
	}
	if _, err := recvStore.Apply(t.Context(), delBatches[len(delBatches)-1]); err != nil {
		t.Fatalf("apply voiding delete batch: %v", err)
	}
	priv, err := recvStore.Private(t.Context(), tokKey)
	if err != nil {
		t.Fatalf("promoted reserve token Private() err = %v, want tok-priv-b", err)
	}
	if got := string(priv.Reveal()); got != "tok-priv-b" {
		t.Fatalf("promoted reserve token Private() = %q, want %q", got, "tok-priv-b")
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

	// 3. Advance n2's clock to catch up -> deferredLoop automatically applies the deferred batch
	//    AND clears WarningClockSkew from both global Status().Warnings and peer Warnings!
	clk2.advance(26*time.Hour + 20*time.Second)
	waitFor(t, 4*time.Second, "deferred batch applied and clock_skew warning cleared", func() bool {
		if _, ok := n2.hasRRset("clock.example.", "future26h.clock.example.", dns.TypeA); !ok {
			return false
		}
		if hasWarningCode(n2.engine.Status().Warnings, WarningClockSkew) {
			return false
		}
		for _, p := range n2.engine.Peers() {
			if hasWarningCode(p.Warnings, WarningClockSkew) {
				return false
			}
		}
		return true
	})
}

func TestInvalidBatchHaltsOriginOnly(t *testing.T) {
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true})
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	n1.createZone("inv.example.")
	waitAllSynchronized(t, 5*time.Second, n1, n2)

	// Send a multi-batch group containing 1 invalid batch (no changes -> *store.InvalidError)
	// and 1 unseen valid batch from another origin to deterministically exercise the per-batch
	// fallback loop in applyBatches.
	z := mustName(t, "inv.example.")
	zItem, err := n2.store.Item(t.Context(), store.ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	goodOrigin := store.ServerID(0x1122334455667788)
	validBatch := store.Batch{
		BatchInfo: store.BatchInfo{
			Origin:  goodOrigin,
			Seq:     1,
			Version: store.Version{Time: zItem.Version.Time + 500, Server: goodOrigin},
			Author:  "admin",
			Source:  store.SourceAPI,
			Time:    time.Now().UTC(),
		},
		Changes: []store.Change{{
			Op:      store.OpPut,
			Key:     store.RRsetKey(z, mustName(t, "good.inv.example."), dns.TypeA),
			Value:   store.Value{RRset: mustRRset(t, "good.inv.example.", dns.TypeA, 300, "192.0.2.77")},
			Created: store.Creations{Zone: zItem.Version},
		}},
	}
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
	// Verify badOrigin summary stays at 0 AND the halted origin is exposed in Status().Warnings.
	rec, err := n2.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rec[badOrigin] != 0 {
		t.Fatalf("badOrigin summary = %d, want 0", rec[badOrigin])
	}
	hasInvalidOriginWarning := func(warnings []Warning) bool {
		for _, w := range warnings {
			if w.Code == WarningIncompatibleVersion && strings.Contains(w.Detail, badOrigin.String()) {
				return true
			}
		}
		return false
	}
	if !hasInvalidOriginWarning(n2.engine.Status().Warnings) {
		t.Fatalf("expected invalid origin %s exposed in Status().Warnings, got %+v", badOrigin, n2.engine.Status().Warnings)
	}
	// Also verify Peers() exposes the warning when badOrigin is a known peer record.
	n2.engine.mu.Lock()
	n2.engine.ensurePeerLocked(badOrigin).registered = true
	n2.engine.mu.Unlock()
	foundPeerWarn := false
	for _, ps := range n2.engine.Peers() {
		if ps.ID == badOrigin.String() && hasInvalidOriginWarning(ps.Warnings) {
			foundPeerWarn = true
		}
	}
	if !foundPeerWarn {
		t.Fatalf("expected invalid origin %s exposed in Peers() warnings, got %+v", badOrigin, n2.engine.Peers())
	}

	// A subsequent valid batch (seq=2) from the SAME badOrigin is applied (tasks/ESTADO.md),
	// while badOrigin's summary stays halted at 0 and the operator warning stays visible!
	afterBadBatch := store.Batch{
		BatchInfo: store.BatchInfo{
			Origin:  badOrigin,
			Seq:     2,
			Version: store.Version{Time: validBatch.Version.Time + 1000, Server: badOrigin},
			Author:  "admin",
			Source:  store.SourceAPI,
			Time:    time.Now().UTC(),
		},
		Changes: []store.Change{{
			Op:      store.OpPut,
			Key:     store.RRsetKey(z, mustName(t, "afterbad.inv.example."), dns.TypeA),
			Value:   store.Value{RRset: mustRRset(t, "afterbad.inv.example.", dns.TypeA, 300, "192.0.2.88")},
			Created: store.Creations{Zone: zItem.Version},
		}},
	}
	pc.applyBatches([]store.Batch{afterBadBatch})
	if _, ok := n2.hasRRset("inv.example.", "afterbad.inv.example.", dns.TypeA); !ok {
		t.Fatal("subsequent valid batch seq=2 from badOrigin should enter store")
	}
	rec, err = n2.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rec[badOrigin] != 0 {
		t.Fatalf("badOrigin summary after seq=2 = %d, want 0 (halted at gap seq=1)", rec[badOrigin])
	}
	if !hasInvalidOriginWarning(n2.engine.Status().Warnings) {
		t.Fatalf("expected invalid origin warning to remain exposed after seq=2, got %+v", n2.engine.Status().Warnings)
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

	// Verify unresolved configured seed causes Received()=false and Served()=0 EVEN WHEN len(others) >= 1!
	netSim.setIsolated("n2", false)
	waitAllSynchronized(t, 5*time.Second, n1, n2)
	waitFor(t, 2*time.Second, "n1 Received(1s) true again after reconnect", func() bool {
		return n1.engine.Received(time.Second)
	})
	n1.engine.mu.Lock()
	n1.engine.seedAddrs = append(n1.engine.seedAddrs, "198.51.100.254:2054")
	n1.engine.mu.Unlock()
	if n1.engine.Received(24 * time.Hour) {
		t.Fatal("Received must return false when an unresolved seed peer exists, even with >= 1 connected peer")
	}
	if got := n1.engine.Served(zk, keyID); got != 0 {
		t.Fatalf("Served with unresolved seed peer = %s, want 0", got)
	}
	n1.engine.mu.Lock()
	n1.engine.seedAddrs = n1.engine.seedAddrs[:len(n1.engine.seedAddrs)-1]
	n1.engine.mu.Unlock()

	// Verify ping replies (touchPeerServed) do NOT advance caughtUpAt without a real have confirmation!
	rawClk := newTestClock(baseTime)
	srv := startTestNode(t, nodeConfig{
		name:         "ping-only-srv",
		newGroup:     true,
		clock:        rawClk,
		pingInterval: 5 * time.Second,
		readTimeout:  10 * time.Second,
	})
	rawConn := handshakeRawClient(t, srv, 0x9999)
	defer func() { _ = rawConn.Close() }()
	initHaveFrame, _ := encodeFrame(msgTypeHave, msgHave{Summary: map[string]uint64{store.ServerID(0x9999).String(): 0}})
	if err := writeAll(rawConn, initHaveFrame); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "srv catches up after raw peer have", func() bool {
		return srv.engine.Received(time.Second)
	})
	// Advance clock by 30s and send ONLY a ping reply (no have!).
	rawClk.advance(30 * time.Second)
	srv.engine.touchPeerServed(0x9999)
	if srv.engine.Received(5 * time.Second) {
		t.Fatal("touchPeerServed on ping reply must NOT advance caughtUpAt without a have confirmation")
	}
	// Now send a genuine have confirmation: Received(5s) becomes true again.
	if err := writeAll(rawConn, initHaveFrame); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "srv Received(5s) true after fresh have confirmation", func() bool {
		return srv.engine.Received(5 * time.Second)
	})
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

func TestPeerConfirmedStatesAndDeepCopy(t *testing.T) {
	// 1. White-box coverage of synchronized, partial, delayed, missing-have, disconnected, and deep copy.
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	eng, err := New(Options{
		Store:       s,
		ServerName:  "pc-test",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	origA := store.ServerID(0xA001)
	origB := store.ServerID(0xB002)
	idSync := store.ServerID(0x1001)
	idPartial := store.ServerID(0x1002)
	idDelayed := store.ServerID(0x1003)
	idNoHave := store.ServerID(0x1004)
	idDisconn := store.ServerID(0x1005)
	dummyConn := &peerConn{}

	eng.mu.Lock()
	eng.peers[idSync] = &peerRecord{
		id:        idSync,
		conn:      dummyConn,
		peerState: StateSynchronized,
		hasHave:   true,
		peerHave:  map[store.ServerID]uint64{origA: 10, origB: 4},
	}
	eng.peers[idPartial] = &peerRecord{
		id:        idPartial,
		conn:      dummyConn,
		peerState: StatePartial,
		hasHave:   true,
		peerHave:  map[store.ServerID]uint64{origA: 9, origB: 2},
	}
	eng.peers[idDelayed] = &peerRecord{
		id:        idDelayed,
		conn:      dummyConn,
		peerState: StateDelayed,
		hasHave:   true,
		peerHave:  map[store.ServerID]uint64{origA: 5},
	}
	eng.peers[idNoHave] = &peerRecord{
		id:        idNoHave,
		conn:      dummyConn,
		peerState: StateSynchronized,
		hasHave:   false,
		peerHave:  map[store.ServerID]uint64{origA: 99},
	}
	eng.peers[idDisconn] = &peerRecord{
		id:        idDisconn,
		conn:      nil,
		peerState: StateSynchronized,
		hasHave:   true,
		peerHave:  map[store.ServerID]uint64{origA: 88},
	}
	eng.mu.Unlock()

	got := eng.PeerConfirmed()
	if len(got) != 3 {
		t.Fatalf("PeerConfirmed len = %d, want 3 (%+v)", len(got), got)
	}
	if got[idSync][origA] != 10 || got[idSync][origB] != 4 {
		t.Fatalf("synchronized peer confirmed = %+v", got[idSync])
	}
	if got[idPartial][origA] != 9 || got[idPartial][origB] != 2 {
		t.Fatalf("partial peer confirmed = %+v", got[idPartial])
	}
	if got[idDelayed][origA] != 5 {
		t.Fatalf("delayed peer confirmed = %+v", got[idDelayed])
	}
	if _, ok := got[idNoHave]; ok {
		t.Fatal("connected peer without have must not appear in PeerConfirmed")
	}
	if _, ok := got[idDisconn]; ok {
		t.Fatal("disconnected peer must not appear in PeerConfirmed")
	}

	// Mutating the returned map must not affect internal Engine state.
	got[idSync][origA] = 99999
	delete(got, idPartial)
	got2 := eng.PeerConfirmed()
	if got2[idSync][origA] != 10 || got2[idPartial][origA] != 9 {
		t.Fatalf("PeerConfirmed did not return an isolated copy: %+v", got2)
	}

	// 2. Real 3-node integration: PeerConfirmed tracks real peerHave in both synchronized and partial states.
	n1 := startTestNode(t, nodeConfig{name: "ns1", newGroup: true})
	n2 := startTestNode(t, nodeConfig{name: "ns2", peers: []string{n1.engine.Addr()}})
	n3 := startTestNode(t, nodeConfig{name: "ns3", peers: []string{n1.engine.Addr()}})

	n1ID := n1.store.ServerID()
	n2ID := n2.store.ServerID()
	n3ID := n3.store.ServerID()

	n1.createZone("pc.test.")
	waitAllSynchronized(t, 15*time.Second, n1, n2, n3)

	rec1, err := n1.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantSeq := rec1[n1ID]
	waitFor(t, 10*time.Second, "n1 PeerConfirmed has both n2 and n3", func() bool {
		pc := n1.engine.PeerConfirmed()
		return pc[n2ID][n1ID] >= wantSeq && pc[n3ID][n1ID] >= wantSeq
	})

	// Stop n3 so n1 and n2 transition to StatePartial, then commit another batch on n1.
	if err := n3.engine.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "n1 enters partial state", func() bool {
		return n1.engine.Status().State == StatePartial
	})

	n1.createZone("pc2.test.")
	rec1After, err := n1.store.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wantSeq2 := rec1After[n1ID]
	waitFor(t, 10*time.Second, "n1 PeerConfirmed reports n2 in partial state and excludes disconnected n3", func() bool {
		pc := n1.engine.PeerConfirmed()
		if _, hasN3 := pc[n3ID]; hasN3 {
			return false
		}
		return pc[n2ID][n1ID] >= wantSeq2
	})
}

func TestSnapshotAllowsMoreThan256Chunks(t *testing.T) {
	if maxSnapshotChunks < 65536 {
		t.Fatalf("maxSnapshotChunks = %d, want >= 65536", maxSnapshotChunks)
	}

	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	eng, err := New(Options{
		Store:       s,
		ServerName:  "snap-1024",
		NewGroup:    false,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.ctx, eng.cancel = context.WithCancel(t.Context())
	defer eng.cancel()

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	pc := newPeerConn(eng, c1, tls.Client(c1, clientTLSConfig(eng.cert)), true, "", store.ServerID(0x5555), ProtocolVersion, secretDigest{}, false)
	defer pc.cancel()

	// Feed 300 small valid snapshot chunks into handleMessage (staged in encrypted spool on disk).
	const totalChunks = 300
	var snap snapshotRecvState
	defer snap.close()
	for i := range totalChunks {
		chunk := store.SnapshotChunk{
			Seq:   i,
			Start: i == 0,
			End:   i == totalChunks-1,
		}
		raw, err := store.MarshalWireSnapshot(chunk)
		if err != nil {
			t.Fatal(err)
		}
		env := wireEnvelope{Type: msgTypeSnapshot, Body: raw}
		if ok := pc.handleMessage(&env, len(raw), &snap); !ok {
			t.Fatalf("handleMessage rejected snapshot chunk %d/%d", i, totalChunks)
		}
		if env.Body != nil {
			t.Fatalf("handleMessage retained raw snapshot payload after decoding chunk %d", i)
		}
	}
	select {
	case item := <-pc.applyCh:
		if item.snapshotSpool == nil {
			t.Fatal("expected non-nil snapshotSpool on applyCh")
		}
		defer func() { _ = item.snapshotSpool.Close() }()
		if item.snapshotSpool.Count() != totalChunks {
			t.Fatalf("staged snapshot chunks = %d, want %d", item.snapshotSpool.Count(), totalChunks)
		}
		if err := s.ImportSnapshotSpool(t.Context(), item.snapshotSpool); err != nil {
			t.Fatalf("ImportSnapshotSpool(%d chunks): %v", totalChunks, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for assembled 300-chunk snapshot")
	}
}

func TestPushNeededIntraPageRetentionGapTriggersSnapshot(t *testing.T) {
	ctx := t.Context()
	clk := newTestClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	// Node A creates batches 1..7 where batch 6 is !hasZoneHistory (account) while 5 and 7 are zone history.
	nodeAStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAStore.Close() }()
	nodeAStore.SetClocks(clk.now, clk.run)
	gid, err := nodeAStore.InitGroup(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAStore.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	origA := nodeAStore.ServerID()

	commitA := func(items ...store.EditItem) store.Result {
		t.Helper()
		res, err := nodeAStore.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  items,
		})
		if err != nil {
			t.Fatalf("commit on A: %v", err)
		}
		return res
	}
	zone := mustName(t, "gap.example.")
	soa := mustRRset(t, "gap.example.", dns.TypeSOA, 3600, "ns1.gap.example. hostmaster.gap.example. 1 3600 600 86400 300")
	nsSet := mustRRset(t, "gap.example.", dns.TypeNS, 3600, "ns1.gap.example.")
	putAItem := func(label, ip string) store.EditItem {
		owner := label + ".gap.example."
		return store.EditItem{
			Key:   store.RRsetKey(zone, mustName(t, owner), dns.TypeA),
			Value: store.Value{RRset: mustRRset(t, owner, dns.TypeA, 300, ip)},
		}
	}

	// seq 1..4: self server registration + zone + 3 records (Node B will have these 4 batches already).
	commitA(
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: origA.String()}, Value: store.Value{Data: json.RawMessage(`{"name":"gapA","addresses":[]}`)}},
		store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: json.RawMessage(`{}`)}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: soa}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: nsSet}},
	)
	commitA(putAItem("a2", "192.0.2.2"))
	commitA(putAItem("a3", "192.0.2.3"))
	commitA(putAItem("a4", "192.0.2.4"))
	// seq 5: zone history (kept 90d).
	commitA(putAItem("a5", "192.0.2.5"))
	// seq 6: non-zone-history account (purged after 7d -> creates intra-page gap [5, 7]).
	acc6Key := store.Key{Kind: store.KindAccount, Account: "gapuser6"}
	commitA(store.EditItem{
		Key:     acc6Key,
		Value:   store.Value{Data: json.RawMessage(`{"role":"viewer"}`)},
		Private: store.Private("pw-gap-6"),
	})
	// seq 7: zone history (kept 90d).
	r7 := commitA(putAItem("a7", "192.0.2.7"))
	if r7.Seq != 7 {
		t.Fatalf("expected seq 7, got %d", r7.Seq)
	}

	// Node B already has batches 1..4 from Node A and FirstCopyDone=true.
	batches1to4, err := nodeAStore.Batches(ctx, origA, 0, 4)
	if err != nil || len(batches1to4) != 4 {
		t.Fatalf("Batches(0, 4) = (%d, %v), want 4", len(batches1to4), err)
	}
	nodeBStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBStore.Close() }()
	nodeBStore.SetClocks(clk.now, clk.run)
	if _, err := nodeBStore.InitGroup(ctx, gid); err != nil {
		t.Fatal(err)
	}
	if err := nodeBStore.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeBStore.ApplyBatches(ctx, batches1to4); err != nil {
		t.Fatalf("apply 1..4 on B: %v", err)
	}

	// Advance 8 days (> 7d sync_min, < 90d zone history) and purge on Node A:
	// batch 6 (!hasZoneHistory) is purged while batches 5 and 7 remain!
	clk.advance(store.DefaultRetentionSyncMin + 24*time.Hour)
	if _, err := nodeAStore.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge on A: %v", err)
	}
	pageAfter4, err := nodeAStore.Batches(ctx, origA, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(pageAfter4) != 2 || pageAfter4[0].Seq != 5 || pageAfter4[1].Seq != 7 {
		t.Fatalf("expected intra-page gap [5, 7], got %d batches: %+v", len(pageAfter4), pageAfter4)
	}

	// Start both engines and connect B -> A.
	nodeAEng, err := New(Options{
		Store:        nodeAStore,
		ServerName:   "gapA",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		Now:          clk.now,
		Running:      clk.run,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAEng.Stop(context.Background()) }()

	nodeBEng, err := New(Options{
		Store:        nodeBStore,
		ServerName:   "gapB",
		Listen:       "127.0.0.1:0",
		Peers:        []string{nodeAEng.Addr()},
		GroupSecret:  testSecretA,
		Now:          clk.now,
		Running:      clk.run,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeBEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBEng.Stop(context.Background()) }()

	// Node A must detect the intra-page gap at seq 6 (within localHave >= 7), send a snapshot
	// without advancing sentSeq past 5, and converge Node B to seq >= 7 without disconnecting.
	waitFor(t, 8*time.Second, "Node B converges via snapshot on intra-page retention gap", func() bool {
		recB, err := nodeBStore.Received(ctx)
		if err != nil || recB[origA] < 7 {
			return false
		}
		if _, err := nodeBStore.Item(ctx, store.RRsetKey(zone, mustName(t, "a5.gap.example."), dns.TypeA)); err != nil {
			return false
		}
		if _, err := nodeBStore.Item(ctx, acc6Key); err != nil {
			return false
		}
		if _, err := nodeBStore.Item(ctx, store.RRsetKey(zone, mustName(t, "a7.gap.example."), dns.TypeA)); err != nil {
			return false
		}
		return nodeAEng.Stats().SnapshotsSent >= 1 && nodeBEng.Stats().SnapshotsReceived >= 1
	})
	if nodeAEng.Stats().SlowPeerDrops != 0 || nodeBEng.Stats().SlowPeerDrops != 0 {
		t.Fatalf("unexpected slow drops: A=%d B=%d", nodeAEng.Stats().SlowPeerDrops, nodeBEng.Stats().SlowPeerDrops)
	}
}

func TestPushNeededOutOfOrderAboveLocalHaveDoesNotAdvanceSentSeq(t *testing.T) {
	ctx := t.Context()

	// Create a third-party origin store to produce valid batches seq 1, 2, 3.
	origStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = origStore.Close() }()
	origID := origStore.ServerID()

	zone := mustName(t, "ooo.example.")
	soa := mustRRset(t, "ooo.example.", dns.TypeSOA, 3600, "ns1.ooo.example. hostmaster.ooo.example. 1 3600 600 86400 300")
	nsSet := mustRRset(t, "ooo.example.", dns.TypeNS, 3600, "ns1.ooo.example.")
	putAItem := func(label, ip string) store.EditItem {
		owner := label + ".ooo.example."
		return store.EditItem{
			Key:   store.RRsetKey(zone, mustName(t, owner), dns.TypeA),
			Value: store.Value{RRset: mustRRset(t, owner, dns.TypeA, 300, ip)},
		}
	}
	for i, items := range [][]store.EditItem{
		{
			{Key: store.ZoneKey(zone), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: soa}},
			{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: nsSet}},
		},
		{putAItem("r2", "192.0.2.22")},
		{putAItem("r3", "192.0.2.33")},
	} {
		res, err := origStore.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: items})
		if err != nil || res.Seq != uint64(i+1) {
			t.Fatalf("orig commit %d: res=%+v err=%v", i+1, res, err)
		}
	}
	origBatches, err := origStore.Batches(ctx, origID, 0, 10)
	if err != nil || len(origBatches) != 3 {
		t.Fatalf("orig Batches = (%d, %v), want 3", len(origBatches), err)
	}

	// Prepare Node A and Node B in the same group with FirstCopyDone=true BEFORE connecting them.
	nodeAStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAStore.Close() }()
	gid, err := nodeAStore.InitGroup(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAStore.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}

	nodeBStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBStore.Close() }()
	if _, err := nodeBStore.InitGroup(ctx, gid); err != nil {
		t.Fatal(err)
	}
	if err := nodeBStore.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}

	// Apply [seq 1, seq 3] (omitting seq 2) on Node A BEFORE Node B connects so that
	// pushNeeded deterministically reads [seq 1, seq 3] in a single Batches(origID, 0, 64) page
	// with localHave[origID]=1, sends seq 1, hits b.Seq(3) > expected(2) with expected > localSeq,
	// stops the origin without sending seq 3 or a snapshot, and keeps sentSeq[origID]=1.
	if _, err := nodeAStore.Apply(ctx, origBatches[0]); err != nil {
		t.Fatalf("apply seq 1 on A: %v", err)
	}
	if _, err := nodeAStore.Apply(ctx, origBatches[2]); err != nil {
		t.Fatalf("apply seq 3 on A: %v", err)
	}
	recA, err := nodeAStore.Received(ctx)
	if err != nil || recA[origID] != 1 {
		t.Fatalf("A Received[origID] = %d (err=%v), want 1", recA[origID], err)
	}
	pageA, err := nodeAStore.Batches(ctx, origID, 0, 64)
	if err != nil || len(pageA) != 2 || pageA[0].Seq != 1 || pageA[1].Seq != 3 {
		t.Fatalf("A Batches(origID, 0) = %+v (err=%v), want [1, 3]", pageA, err)
	}

	nodeAEng, err := New(Options{
		Store:        nodeAStore,
		ServerName:   "oooA",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAEng.Stop(context.Background()) }()

	nodeBEng, err := New(Options{
		Store:        nodeBStore,
		ServerName:   "oooB",
		Listen:       "127.0.0.1:0",
		Peers:        []string{nodeAEng.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeBEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeBEng.Stop(context.Background()) }()

	// Wait for B to receive seq 1 of the third-party origin.
	waitFor(t, 6*time.Second, "B receives seq 1 of third-party origin", func() bool {
		recB, err := nodeBStore.Received(ctx)
		return err == nil && recB[origID] == 1
	})

	nBID := nodeBStore.ServerID()
	var connBefore *peerConn
	waitFor(t, 4*time.Second, "A has active peerConn to B", func() bool {
		nodeAEng.mu.RLock()
		defer nodeAEng.mu.RUnlock()
		if p := nodeAEng.peers[nBID]; p != nil && p.conn != nil {
			connBefore = p.conn
			return true
		}
		return false
	})

	// Give pushNeeded another tick to ensure it neither sends seq 3 nor sends a snapshot
	// nor advances sentSeq past 1.
	connBefore.notifySync()
	time.Sleep(150 * time.Millisecond)

	if _, err := nodeBStore.Item(ctx, store.RRsetKey(zone, mustName(t, "r3.ooo.example."), dns.TypeA)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("B should not have received out-of-order seq 3 before seq 2; err=%v", err)
	}
	if got := nodeAEng.Stats().SnapshotsSent; got != 0 {
		t.Fatalf("A SnapshotsSent = %d, want 0 (seq 3 is above localHave, not a purged gap)", got)
	}
	connBefore.mu.Lock()
	sentSeq := connBefore.sentSeq[origID]
	connBefore.mu.Unlock()
	if sentSeq != 1 {
		t.Fatalf("A sentSeq[origID] = %d, want 1 (must not advance past gap above localHave)", sentSeq)
	}

	// Now deliver the missing seq 2 to A: localHave[origID] advances from 1 to 3,
	// and A must deliver seq 2 and seq 3 to B over the exact same connection without reconnecting.
	if _, err := nodeAStore.Apply(ctx, origBatches[1]); err != nil {
		t.Fatalf("apply seq 2 on A: %v", err)
	}
	waitFor(t, 6*time.Second, "B receives seq 2 and seq 3 after gap closes", func() bool {
		recB, err := nodeBStore.Received(ctx)
		if err != nil || recB[origID] != 3 {
			return false
		}
		if _, err := nodeBStore.Item(ctx, store.RRsetKey(zone, mustName(t, "r2.ooo.example."), dns.TypeA)); err != nil {
			return false
		}
		_, err = nodeBStore.Item(ctx, store.RRsetKey(zone, mustName(t, "r3.ooo.example."), dns.TypeA))
		return err == nil
	})

	if got := nodeAEng.Stats().SnapshotsSent; got != 0 {
		t.Fatalf("A SnapshotsSent after gap close = %d, want 0", got)
	}
	nodeAEng.mu.RLock()
	connAfter := nodeAEng.peers[nBID].conn
	nodeAEng.mu.RUnlock()
	if connAfter != connBefore {
		t.Fatal("peer connection disconnected during out-of-order gap resolution")
	}
}

func TestPushNeededPageBoundaryRetentionGapTriggersSnapshot(t *testing.T) {
	ctx := t.Context()
	clk := newTestClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	// Build Node A with 66 batches:
	// - seq 1..64 (exact batchReadPageSize): zone history (kept 90d), delivered contiguously on page 1.
	// - seq 65: !hasZoneHistory account (purged after 7d -> gap right at the start of page 2!).
	// - seq 66: zone history (kept 90d, localHave=66).
	nodeAStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeAStore.Close() }()
	nodeAStore.SetClocks(clk.now, clk.run)
	gid, err := nodeAStore.InitGroup(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeAStore.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	origA := nodeAStore.ServerID()

	commitA := func(items ...store.EditItem) store.Result {
		t.Helper()
		res, err := nodeAStore.Commit(ctx, store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items:  items,
		})
		if err != nil {
			t.Fatalf("commit on A: %v", err)
		}
		return res
	}
	zone := mustName(t, "pagegap.example.")
	soa := mustRRset(t, "pagegap.example.", dns.TypeSOA, 3600, "ns1.pagegap.example. hostmaster.pagegap.example. 1 3600 600 86400 300")
	nsSet := mustRRset(t, "pagegap.example.", dns.TypeNS, 3600, "ns1.pagegap.example.")
	putAItem := func(idx int) store.EditItem {
		owner := fmt.Sprintf("r%02d.pagegap.example.", idx)
		ip := fmt.Sprintf("192.0.2.%d", (idx%250)+1)
		return store.EditItem{
			Key:   store.RRsetKey(zone, mustName(t, owner), dns.TypeA),
			Value: store.Value{RRset: mustRRset(t, owner, dns.TypeA, 300, ip)},
		}
	}

	commitA(
		store.EditItem{Key: store.Key{Kind: store.KindServer, ID: origA.String()}, Value: store.Value{Data: json.RawMessage(`{"name":"pageA","addresses":[]}`)}},
		store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: json.RawMessage(`{}`)}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: soa}},
		store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: nsSet}},
	)
	for seq := 2; seq <= batchReadPageSize; seq++ {
		res := commitA(putAItem(seq))
		if res.Seq != uint64(seq) {
			t.Fatalf("commit seq %d got %d", seq, res.Seq)
		}
	}
	acc65Key := store.Key{Kind: store.KindAccount, Account: "pagegap65"}
	r65 := commitA(store.EditItem{
		Key:     acc65Key,
		Value:   store.Value{Data: json.RawMessage(`{"role":"viewer"}`)},
		Private: store.Private("pw-pagegap-65"),
	})
	if r65.Seq != batchReadPageSize+1 {
		t.Fatalf("expected seq %d, got %d", batchReadPageSize+1, r65.Seq)
	}
	r66 := commitA(putAItem(batchReadPageSize + 2))
	if r66.Seq != batchReadPageSize+2 {
		t.Fatalf("expected seq %d, got %d", batchReadPageSize+2, r66.Seq)
	}

	// Advance 8 days (> 7d sync_min, < 90d zone history) and purge seq 65.
	clk.advance(store.DefaultRetentionSyncMin + 24*time.Hour)
	if _, err := nodeAStore.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge on A: %v", err)
	}
	page1, err := nodeAStore.Batches(ctx, origA, 0, batchReadPageSize)
	if err != nil || len(page1) != batchReadPageSize || page1[0].Seq != 1 || page1[len(page1)-1].Seq != batchReadPageSize {
		t.Fatalf("page 1 = (len=%d, err=%v), want contiguous 1..%d", len(page1), err, batchReadPageSize)
	}
	page2, err := nodeAStore.Batches(ctx, origA, batchReadPageSize, batchReadPageSize)
	if err != nil || len(page2) != 1 || page2[0].Seq != batchReadPageSize+2 {
		t.Fatalf("page 2 = (%+v, err=%v), want [%d]", page2, err, batchReadPageSize+2)
	}

	// 1. Direct single-call proof: peerSeq=0, after advances to 64 (> peerSeq) on page 1,
	// then page 2 hits batches[0].Seq(66) > after+1(65) and MUST trigger sendSnapshot()
	// immediately even though after != peerSeq!
	t.Run("single pushNeeded call triggers snapshot when page 2 starts with purged gap", func(t *testing.T) {
		eng, err := New(Options{
			Store:       nodeAStore,
			ServerName:  "pageA-direct",
			GroupSecret: testSecretA,
			Now:         clk.now,
			Running:     clk.run,
		})
		if err != nil {
			t.Fatal(err)
		}
		pc := &peerConn{
			engine:        eng,
			peerID:        store.ServerID(0x5555),
			ctx:           ctx,
			cancel:        func() {},
			out:           make(chan outFrame, 512),
			hasPeerHave:   true,
			peerHave:      map[store.ServerID]uint64{},
			sentSeq:       map[store.ServerID]uint64{},
			sentAt:        map[sentBatchKey]time.Duration{},
			resentPrivate: map[store.Version]bool{},
		}

		if !pc.pushNeeded() {
			t.Fatal("pushNeeded returned false, want true")
		}
		if !pc.snapshotSent {
			t.Fatal("pc.snapshotSent = false, want true after page-boundary retention gap (after > peerSeq)")
		}
		if got := eng.Stats().SnapshotsSent; got != 1 {
			t.Fatalf("SnapshotsSent = %d, want 1", got)
		}
		if got := pc.sentSeq[origA]; got != batchReadPageSize {
			t.Fatalf("sentSeq[origA] = %d, want %d", got, batchReadPageSize)
		}

		var batchFrames, snapFrames int
		for len(pc.out) > 0 {
			frame := <-pc.out
			env, _, err := readFrame(bytes.NewReader(frame.data))
			if err != nil {
				t.Fatalf("readFrame: %v", err)
			}
			switch env.Type {
			case msgTypeBatch:
				batchFrames++
			case msgTypeSnapshot:
				snapFrames++
			}
		}
		if batchFrames != batchReadPageSize {
			t.Fatalf("enqueued batch frames = %d, want %d", batchFrames, batchReadPageSize)
		}
		if snapFrames == 0 {
			t.Fatal("expected snapshot frames after page-boundary gap")
		}

		// Calling pushNeeded again once snapshotSent is already true must break without sending a second snapshot.
		if !pc.pushNeeded() {
			t.Fatal("second pushNeeded returned false, want true")
		}
		if got := eng.Stats().SnapshotsSent; got != 1 {
			t.Fatalf("SnapshotsSent after second pushNeeded = %d, want 1", got)
		}
	})

	// 2. End-to-end proof: live peer B (FirstCopyDone=true, Received[origA]=0) converges to seq 66.
	t.Run("live peer converges across page-boundary retention gap", func(t *testing.T) {
		subCtx := t.Context()
		nodeBStore, err := store.Open(subCtx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = nodeBStore.Close() }()
		nodeBStore.SetClocks(clk.now, clk.run)
		if _, err := nodeBStore.InitGroup(subCtx, gid); err != nil {
			t.Fatal(err)
		}
		if err := nodeBStore.MarkFirstCopyDone(subCtx); err != nil {
			t.Fatal(err)
		}

		nodeAEng, err := New(Options{
			Store:        nodeAStore,
			ServerName:   "pageA",
			Listen:       "127.0.0.1:0",
			GroupSecret:  testSecretA,
			Now:          clk.now,
			Running:      clk.run,
			PingInterval: 100 * time.Millisecond,
			ReconnectMin: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := nodeAEng.Start(subCtx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = nodeAEng.Stop(context.WithoutCancel(subCtx)) }()

		nodeBEng, err := New(Options{
			Store:        nodeBStore,
			ServerName:   "pageB",
			Listen:       "127.0.0.1:0",
			Peers:        []string{nodeAEng.Addr()},
			GroupSecret:  testSecretA,
			Now:          clk.now,
			Running:      clk.run,
			PingInterval: 100 * time.Millisecond,
			ReconnectMin: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := nodeBEng.Start(subCtx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = nodeBEng.Stop(context.WithoutCancel(subCtx)) }()

		waitFor(t, 8*time.Second, "Node B converges via snapshot on page-boundary gap", func() bool {
			recB, err := nodeBStore.Received(subCtx)
			if err != nil || recB[origA] < batchReadPageSize+2 {
				return false
			}
			if _, err := nodeBStore.Item(subCtx, acc65Key); err != nil {
				return false
			}
			if _, err := nodeBStore.Item(subCtx, store.RRsetKey(zone, mustName(t, fmt.Sprintf("r%02d.pagegap.example.", batchReadPageSize+2)), dns.TypeA)); err != nil {
				return false
			}
			return nodeAEng.Stats().SnapshotsSent >= 1 && nodeBEng.Stats().SnapshotsReceived >= 1
		})
		if nodeAEng.Stats().SlowPeerDrops != 0 || nodeBEng.Stats().SlowPeerDrops != 0 {
			t.Fatalf("unexpected slow drops: A=%d B=%d", nodeAEng.Stats().SlowPeerDrops, nodeBEng.Stats().SlowPeerDrops)
		}
	})
}

func TestPeerMissingPrivateDedupSortDisconnectAndIsolation(t *testing.T) {
	ctx := t.Context()

	// 1. White-box: empty, multiple peers, deduplication, sorting, closed/disconnected exclusion,
	// slice isolation, and concurrent access under -race.
	s, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	eng, err := New(Options{
		Store:       s,
		ServerName:  "pmp-test",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := eng.PeerMissingPrivate(); len(got) != 0 {
		t.Fatalf("empty Engine PeerMissingPrivate = %+v, want empty", got)
	}

	v1 := store.Version{Time: 1000, Counter: 1, Server: store.ServerID(0x11)}
	v2 := store.Version{Time: 1000, Counter: 2, Server: store.ServerID(0x11)}
	v3 := store.Version{Time: 2000, Counter: 0, Server: store.ServerID(0x22)}
	vClosed := store.Version{Time: 3000, Counter: 0, Server: store.ServerID(0x33)}

	p1ID := store.ServerID(0x101)
	p2ID := store.ServerID(0x102)
	p3ID := store.ServerID(0x103)
	p4ID := store.ServerID(0x104)
	p5ID := store.ServerID(0x105)

	conn1 := &peerConn{peerID: p1ID, peerMissing: []store.Version{v3, v1, {}}}
	conn2 := &peerConn{peerID: p2ID, peerMissing: []store.Version{v2, v1, v3}}
	connClosed := &peerConn{peerID: p3ID, closed: true, peerMissing: []store.Version{vClosed}}
	connEmpty := &peerConn{peerID: p5ID}

	eng.mu.Lock()
	eng.peers[p1ID] = &peerRecord{id: p1ID, conn: conn1}
	eng.peers[p2ID] = &peerRecord{id: p2ID, conn: conn2}
	eng.peers[p3ID] = &peerRecord{id: p3ID, conn: connClosed}
	eng.peers[p4ID] = &peerRecord{id: p4ID, conn: nil}
	eng.peers[p5ID] = &peerRecord{id: p5ID, conn: connEmpty}
	eng.mu.Unlock()

	got := eng.PeerMissingPrivate()
	want := []store.Version{v1, v2, v3}
	if !slices.Equal(got, want) {
		t.Fatalf("PeerMissingPrivate = %+v, want %+v", got, want)
	}

	// Mutating the returned slice must not affect Engine state.
	got[0] = vClosed
	got2 := eng.PeerMissingPrivate()
	if !slices.Equal(got2, want) {
		t.Fatalf("PeerMissingPrivate did not return an isolated slice: got %+v, want %+v", got2, want)
	}

	// Disconnecting p2 removes its exclusive request v2 while preserving p1's requests [v1, v3].
	eng.detachConn(conn2)
	gotAfterDisconnect := eng.PeerMissingPrivate()
	wantAfterDisconnect := []store.Version{v1, v3}
	if !slices.Equal(gotAfterDisconnect, wantAfterDisconnect) {
		t.Fatalf("PeerMissingPrivate after detachConn(p2) = %+v, want %+v", gotAfterDisconnect, wantAfterDisconnect)
	}

	// Concurrent reads and updates under -race must be race-free.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					res := eng.PeerMissingPrivate()
					if len(res) > 0 {
						res[0] = store.Version{}
					}
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			conn1.mu.Lock()
			if i%2 == 0 {
				conn1.peerMissing = []store.Version{v3, v1}
			} else {
				conn1.peerMissing = []store.Version{v2}
			}
			conn1.mu.Unlock()
			eng.mu.Lock()
			if i%2 == 0 {
				eng.peers[p5ID].conn = connEmpty
			} else {
				eng.peers[p5ID].conn = nil
			}
			eng.mu.Unlock()
		}
		close(stop)
	}()
	wg.Wait()

	// 2. Live integration: PeerMissingPrivate reports real MissingPrivate versions received over have
	// and drops them when the requesting peer disconnects.
	origin := startTestNode(t, nodeConfig{name: "pmp-origin", newGroup: true})
	accKey := store.Key{Kind: store.KindAccount, Account: "pmp-alice"}
	res, err := origin.store.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     accKey,
			Value:   store.Value{Data: json.RawMessage(`{"role":"administrator"}`)},
			Private: store.Private("argon2-secret-pmp"),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := origin.store.GroupID()
	fullBatch, err := origin.store.BatchWithPrivate(ctx, res.Version)
	if err != nil {
		t.Fatal(err)
	}
	origin.stop()

	omitted := fullBatch
	omitted.Changes = append([]store.Change(nil), fullBatch.Changes...)
	omitted.Changes[0].Private = nil
	omitted.Changes[0].PrivateOmitted = true

	// Build two nodes (holder without private part, requester with private_missing=1) in the same group.
	openJoined := func() *store.Store {
		st, err := store.Open(ctx, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if _, err := st.InitGroup(ctx, gid); err != nil {
			t.Fatal(err)
		}
		if err := st.MarkFirstCopyDone(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Apply(ctx, omitted); err != nil {
			t.Fatal(err)
		}
		return st
	}
	holderStore := openJoined()
	reqStore := openJoined()

	holderEng, err := New(Options{
		Store:        holderStore,
		ServerName:   "pmp-holder",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := holderEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holderEng.Stop(context.Background()) }()

	reqEng, err := New(Options{
		Store:        reqStore,
		ServerName:   "pmp-requester",
		Listen:       "127.0.0.1:0",
		Peers:        []string{holderEng.Addr()},
		GroupSecret:  testSecretA,
		PingInterval: 100 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reqEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reqEng.Stop(context.Background()) }()

	waitFor(t, 6*time.Second, "holder PeerMissingPrivate includes requested version", func() bool {
		return slices.Contains(holderEng.PeerMissingPrivate(), res.Version)
	})

	if err := reqEng.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 6*time.Second, "holder PeerMissingPrivate clears after requester disconnects", func() bool {
		return len(holderEng.PeerMissingPrivate()) == 0
	})
}

func TestPeerMissingPrivatePaginatedOver300(t *testing.T) {
	ctx := t.Context()
	s, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	eng, err := New(Options{
		Store:       s,
		ServerName:  "pmp-paginated",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerID := store.ServerID(0x201)
	rawA, rawB := net.Pipe()
	defer func() {
		_ = rawA.Close()
		_ = rawB.Close()
	}()
	pc := &peerConn{
		engine:        eng,
		rawConn:       rawA,
		tlsConn:       tls.Server(rawA, serverTLSConfig(eng.cert)),
		peerID:        peerID,
		ctx:           ctx,
		cancel:        func() {},
		syncNotify:    make(chan struct{}, 1),
		peerHave:      map[store.ServerID]uint64{},
		sentSeq:       map[store.ServerID]uint64{},
		sentAt:        map[sentBatchKey]time.Duration{},
		resentPrivate: map[store.Version]bool{},
		pendingPings:  map[int64]time.Duration{},
	}
	eng.mu.Lock()
	eng.peers[peerID] = &peerRecord{
		id:       peerID,
		conn:     pc,
		peerHave: map[store.ServerID]uint64{},
		warnings: map[string]string{},
		served:   map[servedKey]servedTracking{},
	}
	eng.mu.Unlock()

	makeVersions := func(start uint64, count int) ([]store.Version, []string) {
		vers := make([]store.Version, count)
		strs := make([]string, count)
		for i := range count {
			v := store.Version{Time: 10_000 + start + uint64(i), Counter: 0, Server: store.ServerID(0x55)}
			vers[i] = v
			strs[i] = v.String()
		}
		return vers, strs
	}

	// 1. 320 versions paginated across 2 pages (256 + 64): ALL 320 must be preserved!
	all320, all320Strs := makeVersions(0, 320)
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[:256]}) {
		t.Fatal("handleHave page 1 failed")
	}
	if got := eng.PeerMissingPrivate(); !slices.Equal(got, all320[:256]) {
		t.Fatalf("after page 1: got %d versions, want 256", len(got))
	}

	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[256:]}) {
		t.Fatal("handleHave page 2 failed")
	}
	if got := eng.PeerMissingPrivate(); !slices.Equal(got, all320) {
		t.Fatalf("after page 2 (256+64): got %d versions, want all 320 (first page lost!)", len(got))
	}

	// 2. Next cycle: first 10 versions resolved -> 310 remain (256 + 54).
	// Mid-cycle (after page 1 of cycle 2), trailing versions from cycle 1 stay protected.
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[10:266]}) {
		t.Fatal("handleHave cycle 2 page 1 failed")
	}
	if got := eng.PeerMissingPrivate(); !slices.Equal(got, all320) {
		t.Fatalf("mid cycle 2: got %d versions, want 320 protected until cycle ends", len(got))
	}
	// End of cycle 2 (short page 54): resolved 10 versions are pruned!
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[266:]}) {
		t.Fatal("handleHave cycle 2 page 2 failed")
	}
	if got := eng.PeerMissingPrivate(); !slices.Equal(got, all320[10:]) {
		t.Fatalf("after cycle 2 completed: got %d versions, want 310 (pruned resolved 10)", len(got))
	}

	// 3. Exact multiple of 256 (512 = 256 + 256) with wrap-around detection.
	all517, all517Strs := makeVersions(1000, 517)
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all517Strs[0:256]}) {
		t.Fatal("handleHave 512 page 1 failed")
	}
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all517Strs[256:512]}) {
		t.Fatal("handleHave 512 page 2 failed")
	}
	// Cycle 2 starts with wrap-around (first 5 resolved, 5 new appended at end: [5:261], [261:517]).
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all517Strs[5:261]}) {
		t.Fatal("handleHave 512 wrap page 1 failed")
	}
	if got := eng.PeerMissingPrivate(); len(got) != 512 {
		t.Fatalf("after wrap page 1: got %d versions, want 512", len(got))
	}
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all517Strs[261:517]}) {
		t.Fatal("handleHave 512 wrap page 2 failed")
	}
	// Next wrap completes cycle 2, pruning all517[0:5] and keeping all517[5:517].
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all517Strs[5:261]}) {
		t.Fatal("handleHave 512 second wrap failed")
	}
	if got := eng.PeerMissingPrivate(); !slices.Equal(got, all517[5:517]) {
		t.Fatalf("after exact-multiple cycle wrap: got %d versions, want 512 shifted by 5", len(got))
	}

	// 4. Empty MissingPrivate clears everything immediately.
	if !pc.handleHave(msgHave{Summary: map[string]uint64{}}) {
		t.Fatal("handleHave empty failed")
	}
	if got := eng.PeerMissingPrivate(); len(got) != 0 {
		t.Fatalf("after empty have: got %d versions, want 0", len(got))
	}

	// 5. Cap enforcement at maxPeerMissingTracked (8192).
	const excessCount = maxPeerMissingTracked + 512
	_, excessStrs := makeVersions(100_000, excessCount)
	for off := 0; off < excessCount; off += maxMissingPrivatePerMsg {
		end := min(off+maxMissingPrivatePerMsg, excessCount)
		if !pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: excessStrs[off:end]}) {
			t.Fatalf("handleHave cap page at %d failed", off)
		}
	}
	if got := eng.PeerMissingPrivate(); len(got) != maxPeerMissingTracked {
		t.Fatalf("tracked versions after excess pages = %d, want cap %d", len(got), maxPeerMissingTracked)
	}

	// 6. Concurrent handleHave + PeerMissingPrivate under -race (verifies no lock inversion).
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = eng.PeerMissingPrivate()
				}
			}
		}()
	}
	for i := range 20 {
		if i%2 == 0 {
			pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[:256]})
		} else {
			pc.handleHave(msgHave{Summary: map[string]uint64{}, MissingPrivate: all320Strs[256:]})
		}
	}
	close(stop)
	wg.Wait()

	// 7. Closing peerConn immediately clears PeerMissingPrivate.
	pc.close()
	if got := eng.PeerMissingPrivate(); len(got) != 0 {
		t.Fatalf("after pc.close(): got %d versions, want 0", len(got))
	}
}

func TestSnapshotSentResetsAfterConvergence(t *testing.T) {
	ctx := t.Context()

	// 1. White-box state transition in handleHave.
	s, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	eng, err := New(Options{Store: s, ServerName: "snap-reset", NewGroup: true, GroupSecret: testSecretA})
	if err != nil {
		t.Fatal(err)
	}
	origA := store.ServerID(0xaaa1)
	pc := &peerConn{
		engine:         eng,
		peerID:         store.ServerID(0xbbb1),
		syncNotify:     make(chan struct{}, 1),
		peerHave:       map[store.ServerID]uint64{},
		sentSeq:        map[store.ServerID]uint64{},
		sentAt:         map[sentBatchKey]time.Duration{},
		resentPrivate:  map[store.Version]bool{},
		pendingPings:   map[int64]time.Duration{},
		snapshotSent:   true,
		snapshotTarget: map[store.ServerID]uint64{origA: 5},
	}

	// Below target: snapshotSent stays true.
	if !pc.handleHave(msgHave{Summary: map[string]uint64{origA.String(): 4}}) {
		t.Fatal("handleHave below target failed")
	}
	pc.mu.Lock()
	if !pc.snapshotSent {
		pc.mu.Unlock()
		t.Fatal("snapshotSent reset before peer reached snapshot target")
	}
	pc.mu.Unlock()

	// At target but still Waiting=true: snapshotSent stays true.
	if !pc.handleHave(msgHave{Summary: map[string]uint64{origA.String(): 5}, Waiting: true}) {
		t.Fatal("handleHave waiting failed")
	}
	pc.mu.Lock()
	if !pc.snapshotSent {
		pc.mu.Unlock()
		t.Fatal("snapshotSent reset while peer still waiting")
	}
	pc.mu.Unlock()

	// Reached target with Waiting=false: snapshotSent resets to false!
	if !pc.handleHave(msgHave{Summary: map[string]uint64{origA.String(): 5}, Waiting: false}) {
		t.Fatal("handleHave converged failed")
	}
	pc.mu.Lock()
	if pc.snapshotSent || pc.snapshotTarget != nil {
		pc.mu.Unlock()
		t.Fatalf("snapshotSent did not reset after convergence: sent=%v target=%v", pc.snapshotSent, pc.snapshotTarget)
	}
	pc.mu.Unlock()

	// 2. Live single-connection test: initial snapshot converges, resets snapshotSent,
	// and a subsequent retention gap triggers a second snapshot on the SAME TCP/TLS connection.
	nodeA := startTestNode(t, nodeConfig{name: "snap-a", newGroup: true})
	nodeA.createZone("initial.test.")
	gid, _ := nodeA.store.GroupID()

	nodeB := startTestNode(t, nodeConfig{name: "snap-b", peers: []string{nodeA.engine.Addr()}})
	waitFor(t, 8*time.Second, "initial snapshot synced", func() bool {
		return nodeB.store.FirstCopyDone() &&
			nodeA.engine.Status().State == StateSynchronized &&
			nodeB.engine.Status().State == StateSynchronized &&
			nodeA.engine.Stats().SnapshotsSent == 1 &&
			nodeB.engine.Stats().SnapshotsReceived == 1
	})

	// Record the exact live peerConn on nodeA and wait for snapshotSent to reset to false.
	var connBefore *peerConn
	waitFor(t, 5*time.Second, "snapshotSent resets after initial convergence", func() bool {
		nodeA.engine.mu.RLock()
		p := nodeA.engine.peers[nodeB.store.ServerID()]
		var c *peerConn
		if p != nil {
			c = p.conn
		}
		nodeA.engine.mu.RUnlock()
		if c == nil {
			return false
		}
		connBefore = c
		c.mu.Lock()
		sent := c.snapshotSent
		c.mu.Unlock()
		return !sent
	})

	// Build an offline store C in the same group whose seq 1 is purged by retention while seq 2 remains.
	clkC := newTestClock(time.Now().UTC().Add(-10 * 24 * time.Hour))
	storeC, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = storeC.Close() }()
	storeC.SetClocks(clkC.now, clkC.run)
	if _, err := storeC.InitGroup(ctx, gid); err != nil {
		t.Fatal(err)
	}
	if err := storeC.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	// seq 1: non-zone-history account (will be purged after sync_min=7d).
	if _, err := storeC.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "gap-user"},
			Value:   store.Value{Data: json.RawMessage(`{"role":"reader"}`)},
			Private: store.Private("pw-gap"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// seq 2: zone that remains after 8d purge (history = 90d).
	z2 := mustName(t, "second-snap.test.")
	if _, err := storeC.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z2), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(z2, z2, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "second-snap.test.", dns.TypeSOA, 3600, "ns1.second-snap.test. hostmaster.second-snap.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(z2, z2, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "second-snap.test.", dns.TypeNS, 3600, "ns1.second-snap.test.")}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	clkC.advance(store.DefaultRetentionSyncMin + 24*time.Hour)
	if _, err := storeC.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge storeC: %v", err)
	}

	// Import C's snapshot into nodeA so nodeA has origin[C].have=2 with seq 1 missing (retention gap!).
	var chunks []store.SnapshotChunk
	if err := storeC.ExportSnapshot(ctx, func(c store.SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := nodeA.store.ImportSnapshot(ctx, chunks); err != nil {
		t.Fatalf("ImportSnapshot into nodeA: %v", err)
	}
	_ = nodeA.engine.refreshLocalSummary(ctx)
	nodeA.engine.notifyAllPeers()

	// Node A must stream Snapshot #2 over the SAME connection and Node B must receive second-snap.test.!
	waitFor(t, 8*time.Second, "second snapshot delivered on same connection", func() bool {
		if nodeA.engine.Stats().SnapshotsSent < 2 || nodeB.engine.Stats().SnapshotsReceived < 2 {
			return false
		}
		_, err := nodeB.store.Item(ctx, store.ZoneKey(mustName(t, "second-snap.test.")))
		return err == nil
	})

	nodeA.engine.mu.RLock()
	connAfter := nodeA.engine.peers[nodeB.store.ServerID()].conn
	nodeA.engine.mu.RUnlock()
	if connAfter != connBefore {
		t.Fatalf("expected second snapshot on the same connection, but peerConn changed")
	}
}

func TestAbortStartExternalListenerAndIncompatAddrsCap(t *testing.T) {
	ctx := t.Context()

	// 1. abortStart clears e.listener when using an external opts.Listener so a subsequent Stop
	// does NOT close the caller-owned listener.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	closedStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := closedStore.Close(); err != nil {
		t.Fatal(err)
	}

	eng, err := New(Options{
		Store:       closedStore,
		Listener:    ln,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(ctx); err == nil {
		t.Fatal("expected Start to fail on closed store")
	}
	if err := eng.Stop(ctx); err != nil {
		t.Fatalf("Stop after aborted Start: %v", err)
	}

	// External listener must still be open and accepting connections!
	accepted := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if c != nil {
			_ = c.Close()
		}
		accepted <- aerr
	}()
	d := net.Dialer{Timeout: 2 * time.Second}
	c, derr := d.DialContext(ctx, "tcp", ln.Addr().String())
	if derr != nil {
		t.Fatalf("external listener was closed by abortStart/Stop: %v", derr)
	}
	_ = c.Close()
	if aerr := <-accepted; aerr != nil {
		t.Fatalf("external listener accept failed after abortStart/Stop: %v", aerr)
	}

	// 2. recordIncompatibleVersion never stores arbitrary/empty/self peerIDStr in incompatAddrs,
	// uses the actual remote address instead, and incompatAddrs stays bounded by maxWarningsKept (100).
	liveStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = liveStore.Close() }()
	capEng, err := New(Options{
		Store:       liveStore,
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Arbitrary, empty, zero, and self ServerIDs without remoteAddr must NOT pollute incompatAddrs.
	for _, bogusID := range []string{"", "not-a-server-id", "0000000000000000", capEng.selfID.String()} {
		capEng.recordIncompatibleVersion(bogusID, "spoof", "", "incompatible")
	}
	capEng.handleHandshakeError("", msgError{Code: errCodeIncompatibleVersion, Detail: "empty-addr"})
	capEng.mu.RLock()
	emptyLen := len(capEng.incompatAddrs)
	capEng.mu.RUnlock()
	if emptyLen != 0 {
		t.Fatalf("bogus/empty peerIDStr without remoteAddr polluted incompatAddrs: len=%d", emptyLen)
	}

	// With a real remoteAddr, incompatAddrs keys by remoteAddr (never peerIDStr) and enforces maxWarningsKept.
	for i := range maxWarningsKept + 30 {
		bogusID := fmt.Sprintf("not-a-server-id-%03d", i)
		switch i {
		case 0:
			bogusID = capEng.selfID.String()
		case 1:
			bogusID = ""
		}
		capEng.recordIncompatibleVersion(bogusID, "", fmt.Sprintf("10.1.0.%d:2054", i+1), fmt.Sprintf("detail-%d", i))
	}
	for i := range 30 {
		capEng.handleHandshakeError(fmt.Sprintf("10.0.0.%d:2054", i+1), msgError{
			Code:   errCodeIncompatibleVersion,
			Detail: "incompatible",
		})
	}
	capEng.mu.RLock()
	gotLen := len(capEng.incompatAddrs)
	_, hasSelfKey := capEng.incompatAddrs[capEng.selfID.String()]
	_, hasEmptyKey := capEng.incompatAddrs[""]
	_, hasBogusKey := capEng.incompatAddrs["not-a-server-id-002"]
	capEng.mu.RUnlock()
	if gotLen != maxWarningsKept {
		t.Fatalf("len(incompatAddrs) = %d, want cap %d", gotLen, maxWarningsKept)
	}
	if hasSelfKey || hasEmptyKey || hasBogusKey {
		t.Fatalf("incompatAddrs stored peerIDStr instead of remoteAddr (self=%v empty=%v bogus=%v)", hasSelfKey, hasEmptyKey, hasBogusKey)
	}
	// Updating an existing remoteAddr entry must succeed without increasing map length.
	capEng.recordIncompatibleVersion("not-a-server-id-000", "", "10.1.0.1:2054", "updated-detail")
	capEng.mu.RLock()
	gotLen2 := len(capEng.incompatAddrs)
	gotDetail := capEng.incompatAddrs["10.1.0.1:2054"]
	capEng.mu.RUnlock()
	if gotLen2 != maxWarningsKept || gotDetail != "updated-detail" {
		t.Fatalf("existing incompatAddrs update failed: len=%d detail=%q", gotLen2, gotDetail)
	}
}

func TestRefreshServerListClearsIncompatAddrsViaAddrToPeer(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	eng, err := New(Options{
		Store:       st,
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	const (
		removedPeerID store.ServerID = 0x1111222233334444
		keptPeerID    store.ServerID = 0x5555666677778888
		removedAdAddr                = "10.10.0.2:2054"
		removedAlias                 = "seed-alias.internal:2054"
		keptAdAddr                   = "10.10.0.3:2054"
		keptAlias                    = "kept-alias.internal:2054"
	)

	// Register two peers in KindServer.
	encodeSrv := func(name, addr string) []byte {
		b, mErr := json.Marshal(ServerData{Name: name, Addresses: []string{addr}, Software: "udns/test"})
		if mErr != nil {
			t.Fatal(mErr)
		}
		return b
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items: []store.EditItem{
			{Key: store.Key{Kind: store.KindServer, ID: removedPeerID.String()}, Value: store.Value{Data: encodeSrv("ns-old", removedAdAddr)}},
			{Key: store.Key{Kind: store.KindServer, ID: keptPeerID.String()}, Value: store.Value{Data: encodeSrv("ns-keep", keptAdAddr)}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.refreshServerList(ctx); err != nil {
		t.Fatalf("initial refreshServerList: %v", err)
	}

	// Map an extra seed alias (not listed in p.addresses) to removedPeerID and record
	// incompatible-version warnings on both the alias and the kept peer's alias.
	eng.mu.Lock()
	eng.addrToPeer[removedAlias] = removedPeerID
	eng.addrToPeer[keptAlias] = keptPeerID
	eng.recordIncompatAddrLocked(removedAlias, "incompatible removed seed alias")
	eng.recordIncompatAddrLocked(removedAdAddr, "incompatible removed advertised addr")
	eng.recordIncompatAddrLocked(keptAlias, "incompatible kept seed alias")
	eng.recomputeIncompatibleVersionWarningLocked()
	eng.mu.Unlock()

	if !hasWarningCode(eng.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatal("expected WarningIncompatibleVersion before peer removal")
	}

	// Remove removedPeerID from KindServer and refresh: BOTH removedAdAddr and removedAlias
	// must be cleared from incompatAddrs, while keptAlias remains until keptPeerID is removed too.
	remItem, err := st.Item(ctx, store.Key{Kind: store.KindServer, ID: removedPeerID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: remItem.Key, Base: remItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.refreshServerList(ctx); err != nil {
		t.Fatalf("refreshServerList after removing peer 1: %v", err)
	}

	eng.mu.RLock()
	_, remAliasStill := eng.incompatAddrs[removedAlias]
	_, remAdStill := eng.incompatAddrs[removedAdAddr]
	_, keptAliasStill := eng.incompatAddrs[keptAlias]
	eng.mu.RUnlock()
	if remAliasStill || remAdStill {
		t.Fatalf("removed peer entries stayed in incompatAddrs: alias=%v ad=%v", remAliasStill, remAdStill)
	}
	if !keptAliasStill {
		t.Fatal("kept peer alias was unexpectedly removed from incompatAddrs")
	}
	if !hasWarningCode(eng.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatal("expected WarningIncompatibleVersion still active for kept peer")
	}

	// Remove keptPeerID too: incompatAddrs becomes empty and Status().Warnings clears completely.
	keptItem, err := st.Item(ctx, store.Key{Kind: store.KindServer, ID: keptPeerID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: keptItem.Key, Base: keptItem.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.refreshServerList(ctx); err != nil {
		t.Fatalf("refreshServerList after removing peer 2: %v", err)
	}
	eng.mu.RLock()
	remCount := len(eng.incompatAddrs)
	eng.mu.RUnlock()
	if remCount != 0 {
		t.Fatalf("expected empty incompatAddrs after removing all incompatible peers, got %d", remCount)
	}
	if hasWarningCode(eng.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("WarningIncompatibleVersion stuck in Status().Warnings after removing all peers: %+v", eng.Status().Warnings)
	}
}

func TestHandleHaveAndAdvancePeerHaveNoRace(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	eng, err := New(Options{
		Store:       st,
		ServerName:  "have-race",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	const peerID store.ServerID = 0x1111222233334444
	origins := []store.ServerID{
		peerID,
		0x2222333344445555,
		0x3333444455556666,
		0x4444555566667777,
	}

	summary := make(map[string]uint64, len(origins))
	for _, orig := range origins {
		summary[orig.String()] = 10
	}

	pc := &peerConn{
		engine:        eng,
		peerID:        peerID,
		syncNotify:    make(chan struct{}, 1),
		peerHave:      map[store.ServerID]uint64{},
		sentSeq:       map[store.ServerID]uint64{},
		sentAt:        map[sentBatchKey]time.Duration{},
		resentPrivate: map[store.Version]bool{},
		pendingPings:  map[int64]time.Duration{},
	}

	const iterations = 500
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Concurrent advancePeerHave writers mutating c.peerHave under c.mu.
	for _, orig := range origins {
		wg.Add(1)
		go func(o store.ServerID) {
			defer wg.Done()
			batch := store.Batch{Origin: o, Seq: 11}
			for {
				select {
				case <-stop:
					return
				default:
					pc.advancePeerHave(batch)
				}
			}
		}(orig)
	}

	// Concurrent handleHave calls resetting c.peerHave and passing parsed summary to recordPeerHave.
	for range iterations {
		if !pc.handleHave(msgHave{
			Summary: summary,
			State:   StateSynchronized,
		}) {
			close(stop)
			wg.Wait()
			t.Fatal("handleHave returned false")
		}
	}

	close(stop)
	wg.Wait()

	// Verify c.peerHave and engine's p.peerHave remain isolated after a final handleHave + advancePeerHave.
	if !pc.handleHave(msgHave{Summary: summary, State: StateSynchronized}) {
		t.Fatal("final handleHave returned false")
	}
	pc.advancePeerHave(store.Batch{Origin: origins[0], Seq: 11})
	pc.mu.Lock()
	gotConnSeq := pc.peerHave[origins[0]]
	pc.mu.Unlock()
	if gotConnSeq != 11 {
		t.Fatalf("peerConn peerHave[%s] = %d, want 11", origins[0], gotConnSeq)
	}
}

func TestPreAuthMsgAuthFrameSizeCap(t *testing.T) {
	if maxAuthFrameSize != 4096 {
		t.Fatalf("maxAuthFrameSize = %d, want 4096", maxAuthFrameSize)
	}

	// 1. Direct unit checks on readFrameMax before allocation.
	const envPrefix = `{"type":"auth","body":{"pad":"`
	const envSuffix = `"}}`
	exactPad := strings.Repeat("x", maxAuthFrameSize-len(envPrefix)-len(envSuffix))
	exactPayload := []byte(envPrefix + exactPad + envSuffix)
	if len(exactPayload) != maxAuthFrameSize {
		t.Fatalf("test setup: len(exactPayload) = %d, want %d", len(exactPayload), maxAuthFrameSize)
	}
	exactFrame := make([]byte, 4+len(exactPayload))
	binary.BigEndian.PutUint32(exactFrame[:4], maxAuthFrameSize)
	copy(exactFrame[4:], exactPayload)
	if env, n, err := readFrameMax(bytes.NewReader(exactFrame), maxAuthFrameSize); err != nil || env.Type != msgTypeAuth || n != maxAuthFrameSize {
		t.Fatalf("readFrameMax exact cap = (%q, %d, %v), want (%q, %d, nil)", env.Type, n, err, msgTypeAuth, maxAuthFrameSize)
	}

	// Header-only inputs announcing oversized frames must fail immediately with errFrameTooLarge
	// (never io.ErrUnexpectedEOF), proving rejection occurs before allocating or reading payload.
	for _, announced := range []uint32{maxAuthFrameSize + 1, store.MaxWireMessageSize} {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], announced)
		if _, _, err := readFrameMax(bytes.NewReader(hdr[:]), maxAuthFrameSize); !errors.Is(err, errFrameTooLarge) {
			t.Fatalf("readFrameMax(size=%d, max=%d) err = %v, want errFrameTooLarge", announced, maxAuthFrameSize, err)
		}
	}
	// Passing maxSize > store.MaxWireMessageSize is still clamped to store.MaxWireMessageSize.
	var overWire [4]byte
	binary.BigEndian.PutUint32(overWire[:], store.MaxWireMessageSize+1)
	if _, _, err := readFrameMax(bytes.NewReader(overWire[:]), store.MaxWireMessageSize+1024); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("readFrameMax clamp err = %v, want errFrameTooLarge", err)
	}
	var zeroHdr [4]byte
	if _, _, err := readFrameMax(bytes.NewReader(zeroHdr[:]), maxAuthFrameSize); !errors.Is(err, errFrameEmpty) {
		t.Fatalf("readFrameMax zero err = %v, want errFrameEmpty", err)
	}

	// 2. End-to-end inbound (server) rejection of unauthenticated oversized auth frames.
	srv := startTestNode(t, nodeConfig{
		name:             "srv-preauth-cap",
		newGroup:         true,
		handshakeTimeout: 5 * time.Second,
	})

	for _, announced := range []uint32{maxAuthFrameSize + 1, store.MaxWireMessageSize} {
		beforeFailures := srv.engine.Stats().AuthFailures
		conn := dialRawTLS13(t, srv.engine.Addr())
		// Drain the server's auth frame and verify it fits well within maxAuthFrameSize.
		if env, n, err := readFrameMax(conn, maxAuthFrameSize); err != nil || env.Type != msgTypeAuth {
			_ = conn.Close()
			t.Fatalf("server auth frame = (%q, %d, %v), want auth within cap", env.Type, n, err)
		}

		// Send ONLY the 4-byte length header declaring an oversized frame (no payload bytes).
		// The server must reject and close the connection immediately without waiting for
		// HandshakeTimeout or attempting to allocate/read the declared payload.
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], announced)
		start := time.Now()
		if err := writeAll(conn, hdr[:]); err != nil {
			_ = conn.Close()
			t.Fatalf("write oversized header (%d): %v", announced, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		if _, err := conn.Read(one[:]); err == nil {
			_ = conn.Close()
			t.Fatalf("expected server to close connection after oversized pre-auth header (%d)", announced)
		}
		elapsed := time.Since(start)
		_ = conn.Close()
		if elapsed > time.Second {
			t.Fatalf("server took %s to reject oversized pre-auth frame (%d), want immediate close", elapsed, announced)
		}
		waitFor(t, time.Second, "auth failure counter increments for oversized pre-auth frame", func() bool {
			return srv.engine.Stats().AuthFailures > beforeFailures
		})
	}

	// 3. Outbound (client) handshake also enforces maxAuthFrameSize when reading server's auth frame.
	cert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clientRaw, serverRaw := net.Pipe()
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()
	hsCtx := t.Context()
	go func() {
		tc := tls.Server(serverRaw, serverTLSConfig(cert))
		defer func() { _ = tc.Close() }()
		if err := tc.HandshakeContext(hsCtx); err != nil {
			return
		}
		// Drain client auth frame and respond with an oversized header-only frame.
		_, _, _ = readFrameMax(tc, maxAuthFrameSize)
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], maxAuthFrameSize+1)
		_ = writeAll(tc, hdr[:])
	}()
	if _, _, hsErr := srv.engine.handshake(t.Context(), clientRaw, true, "127.0.0.1:2054"); !errors.Is(hsErr, errFrameTooLarge) {
		t.Fatalf("outbound handshake oversized server auth err = %v, want errFrameTooLarge", hsErr)
	}

	// 4. Legitimate handshakes and full synchronization continue working normally.
	peer := startTestNode(t, nodeConfig{
		name:  "peer-valid-auth",
		peers: []string{srv.engine.Addr()},
	})
	waitAllSynchronized(t, 5*time.Second, srv, peer)
}

func TestRecordIncompatibleVersionUnknownPeersBounded(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	eng, err := New(Options{
		Store:       st,
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Multiple unknown valid ServerIDs must NOT create entries in e.peers, must still
	// report WarningIncompatibleVersion, and must respect the maxWarningsKept (100) cap.
	var firstUnknownID store.ServerID
	for i := range maxWarningsKept + 40 {
		id := store.ServerID(0x2000000000000001 + uint64(i))
		if id == eng.selfID {
			id++
		}
		if i == 0 {
			firstUnknownID = id
		}
		remoteAddr := fmt.Sprintf("10.2.0.%d:2054", (i%250)+1)
		if i%2 == 1 {
			remoteAddr = "" // also cover empty remoteAddr fallback for unknown ServerIDs
		}
		eng.recordIncompatibleVersion(id.String(), fmt.Sprintf("unknown-%d", i), remoteAddr, fmt.Sprintf("v-mismatch-%d", i))
	}

	eng.mu.RLock()
	peersLen := len(eng.peers)
	incompatLen := len(eng.incompatAddrs)
	_, hasFirst := eng.incompatAddrs[incompatPeerKey(firstUnknownID)]
	eng.mu.RUnlock()

	if peersLen != 0 {
		t.Fatalf("recordIncompatibleVersion created %d entries in e.peers for unknown ServerIDs, want 0", peersLen)
	}
	if incompatLen != maxWarningsKept {
		t.Fatalf("len(incompatAddrs) = %d, want cap %d", incompatLen, maxWarningsKept)
	}
	if !hasFirst {
		t.Fatalf("expected %s to be tracked in incompatAddrs", incompatPeerKey(firstUnknownID))
	}
	if !hasWarningCode(eng.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("expected WarningIncompatibleVersion in Status().Warnings, got %+v", eng.Status().Warnings)
	}
	if gotPeers := eng.Peers(); len(gotPeers) != 0 {
		t.Fatalf("eng.Peers() = %+v, want empty slice", gotPeers)
	}

	// Updating an existing unknown peer entry updates its detail without exceeding the cap.
	eng.recordIncompatibleVersion(firstUnknownID.String(), "unknown-0", "", "updated-v-mismatch")
	eng.mu.RLock()
	incompatLen2 := len(eng.incompatAddrs)
	gotDetail := eng.incompatAddrs[incompatPeerKey(firstUnknownID)]
	eng.mu.RUnlock()
	if incompatLen2 != maxWarningsKept || gotDetail != "updated-v-mismatch" {
		t.Fatalf("update existing unknown peer in incompatAddrs = (len=%d, detail=%q), want (%d, %q)",
			incompatLen2, gotDetail, maxWarningsKept, "updated-v-mismatch")
	}

	// 2. For an already-known peer in e.peers, recordIncompatibleVersion updates its record directly.
	knownID := store.ServerID(0x3000000000000001)
	if knownID == eng.selfID {
		knownID++
	}
	srvData, err := json.Marshal(ServerData{Name: "known-old", Addresses: []string{"10.3.0.1:2054"}, Software: "udns/test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items: []store.EditItem{{
			Key:   store.Key{Kind: store.KindServer, ID: knownID.String()},
			Value: store.Value{Data: srvData},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.refreshServerList(ctx); err != nil {
		t.Fatal(err)
	}
	eng.recordIncompatibleVersion(knownID.String(), "known-renamed", "10.3.0.1:2054", "known-peer-mismatch")

	eng.mu.RLock()
	kp := eng.peers[knownID]
	knownPeersCount := len(eng.peers)
	knownName := ""
	knownWarn := ""
	if kp != nil {
		knownName = kp.name
		knownWarn = kp.warnings[WarningIncompatibleVersion]
	}
	eng.mu.RUnlock()
	if knownPeersCount != 1 || knownName != "known-renamed" || knownWarn != "known-peer-mismatch" {
		t.Fatalf("known peer record = (count=%d, name=%q, warn=%q), want (1, known-renamed, known-peer-mismatch)",
			knownPeersCount, knownName, knownWarn)
	}

	// 3. Clearing via refreshServerList when an unknown-then-registered peer is removed also clears incompatPeerKey.
	eng2Store, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng2Store.Close() }()
	eng2, err := New(Options{Store: eng2Store, NewGroup: true, GroupSecret: testSecretA})
	if err != nil {
		t.Fatal(err)
	}
	remID := store.ServerID(0x4000000000000001)
	if remID == eng2.selfID {
		remID++
	}
	eng2.recordIncompatibleVersion(remID.String(), "rem-peer", "10.4.0.1:51234", "mismatch")
	if !hasWarningCode(eng2.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatal("expected WarningIncompatibleVersion for remID before registration/removal")
	}
	remData, err := json.Marshal(ServerData{Name: "rem-peer", Addresses: []string{"10.4.0.1:2054"}, Software: "udns/test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng2Store.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: store.Key{Kind: store.KindServer, ID: remID.String()}, Value: store.Value{Data: remData}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng2.refreshServerList(ctx); err != nil {
		t.Fatal(err)
	}
	item, err := eng2Store.Item(ctx, store.Key{Kind: store.KindServer, ID: remID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng2Store.Commit(ctx, store.Edit{
		Author: "admin",
		Source: store.SourceCLI,
		Items:  []store.EditItem{{Key: item.Key, Base: item.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng2.refreshServerList(ctx); err != nil {
		t.Fatal(err)
	}
	if hasWarningCode(eng2.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("WarningIncompatibleVersion did not clear after removing peer: %+v", eng2.Status().Warnings)
	}
}

type securityLogCapture struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	preAuth  int
	byMsg    map[string]int
	sentinel map[string]bool
}

func newSecurityLogCapture() *securityLogCapture {
	return &securityLogCapture{
		byMsg:    make(map[string]int),
		sentinel: make(map[string]bool),
	}
}

func (c *securityLogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Write(p)
	for {
		data := c.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := bytes.Clone(data[:idx])
		c.buf.Next(idx + 1)

		var rec struct {
			Type string `json:"type"`
			Msg  string `json:"msg"`
		}
		if err := json.Unmarshal(line, &rec); err != nil || rec.Type != "security" {
			continue
		}
		if strings.HasPrefix(rec.Msg, "sentinel:") {
			c.sentinel[rec.Msg] = true
			continue
		}
		switch rec.Msg {
		case "sync peer sent oversized pre-auth frame",
			"sync peer sent message before authentication",
			"sync authentication failed":
			c.preAuth++
			c.byMsg[rec.Msg]++
		}
	}
	return len(p), nil
}

func (c *securityLogCapture) flushAndCount(t *testing.T, logger *ulog.Logger, tag string) (int, map[string]int) {
	t.Helper()
	sentinel := "sentinel:" + tag
	logger.Security(ulog.LevelInfo, sentinel)
	waitFor(t, 5*time.Second, "security log flush "+tag, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.sentinel[sentinel]
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := make(map[string]int, len(c.byMsg))
	for k, v := range c.byMsg {
		counts[k] = v
	}
	return c.preAuth, counts
}

func triggerPreAuthFailure(ctx context.Context, eng *Engine, clientCert tls.Certificate, wrongSecrets *secretRing, mode int) error {
	clientRaw, serverRaw := net.Pipe()
	defer func() { _ = clientRaw.Close() }()
	defer func() { _ = serverRaw.Close() }()

	done := make(chan error, 1)
	go func() {
		_, _, err := eng.handshake(ctx, serverRaw, false, "")
		done <- err
	}()

	tc := tls.Client(clientRaw, clientTLSConfig(clientCert))
	defer func() { _ = tc.Close() }()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("client TLS handshake (mode=%d): %w", mode, err)
	}
	// Drain server's auth frame before sending the invalid pre-auth frame.
	if env, _, err := readFrameMax(tc, maxAuthFrameSize); err != nil || env.Type != msgTypeAuth {
		return fmt.Errorf("read server auth frame (mode=%d): type=%q err=%w", mode, env.Type, err)
	}

	switch mode % 3 {
	case 0:
		// Oversized pre-auth frame header (> 4096 bytes).
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], maxAuthFrameSize+1)
		_ = writeAll(tc, hdr[:])
	case 1:
		// Non-auth message before authentication completes.
		frame, err := encodeFrame(msgTypeHello, msgHello{})
		if err != nil {
			return fmt.Errorf("encode pre-auth hello: %w", err)
		}
		_ = writeAll(tc, frame)
	default:
		// Invalid group secret MAC failing verifyAuth.
		ekm, err := exportKeyingMaterial(tc)
		if err != nil {
			return fmt.Errorf("export keying material: %w", err)
		}
		badAuth, err := wrongSecrets.buildAuth(ekm, roleClient)
		if err != nil {
			return fmt.Errorf("build wrong auth: %w", err)
		}
		frame, err := encodeFrame(msgTypeAuth, badAuth)
		if err != nil {
			return fmt.Errorf("encode bad auth: %w", err)
		}
		_ = writeAll(tc, frame)
	}

	// Drain any immediate error frame / TLS closeNotify until the server closes the connection
	// (net.Pipe is unbuffered, so the client must read before waiting for handshake to return).
	buf := make([]byte, 512)
	for {
		if _, err := tc.Read(buf); err != nil {
			break
		}
	}
	hsErr := <-done
	if hsErr == nil {
		return fmt.Errorf("expected pre-auth handshake failure for mode=%d, got nil", mode)
	}
	return nil
}

// TestPreAuthSecurityLogRateLimit verifies that pre-authentication handshake failures in
// Engine.handshake are bounded by a dedicated token bucket (burst=64, rate=16/s) using the
// engine's clock, without suppressing authFailures metrics or immediate connection closure.
func TestPreAuthSecurityLogRateLimit(t *testing.T) {
	newEngineWithCapture := func(t *testing.T, clk *testClock) (*Engine, *ulog.Logger, *securityLogCapture) {
		t.Helper()
		st, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		capture := newSecurityLogCapture()
		logger, err := ulog.New(ulog.Options{
			Server:   "srv-preauth-rl",
			Level:    ulog.LevelError,
			Security: []ulog.Destination{ulog.DestStdout},
			Stdout:   capture,
			Now:      clk.now,
		})
		if err != nil {
			t.Fatalf("new logger: %v", err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = logger.Shutdown(ctx)
		})

		eng, err := New(Options{
			Store:            st,
			Logger:           logger,
			ServerName:       "srv-preauth-rl",
			NewGroup:         true,
			GroupSecret:      testSecretA,
			HandshakeTimeout: 5 * time.Second,
			Now:              clk.now,
			Running:          clk.run,
		})
		if err != nil {
			t.Fatalf("New engine: %v", err)
		}
		return eng, logger, capture
	}

	clientCert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	wrongSecrets := newSecretRing(testSecretB, nil)

	runBatch := func(t *testing.T, target *Engine, count, workers int) {
		t.Helper()
		ctx := t.Context()
		errCh := make(chan error, count)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := range workers {
			go func(worker int) {
				defer wg.Done()
				for i := worker; i < count; i += workers {
					if err := triggerPreAuthFailure(ctx, target, clientCert, wrongSecrets, i); err != nil {
						errCh <- err
					}
				}
			}(w)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	}

	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(t0)
	eng, logger, capture := newEngineWithCapture(t, clk)

	// 1. Burst of 210 pre-auth failures (> 200) across all three failure modes at the same
	// instant must emit exact burst=64 security logs while counting 100% of authFailures.
	const initialBurstAttempts = 210
	runBatch(t, eng, initialBurstAttempts, 8)
	if got := eng.Stats().AuthFailures; got != initialBurstAttempts {
		t.Fatalf("after %d pre-auth failures: AuthFailures = %d, want %d", initialBurstAttempts, got, initialBurstAttempts)
	}
	logged, byMsg := capture.flushAndCount(t, logger, "phase1-burst")
	if logged != 64 {
		t.Fatalf("after %d pre-auth failures at t0: security logs = %d, want 64 (byMsg=%v)", initialBurstAttempts, logged, byMsg)
	}
	for _, wantMsg := range []string{
		"sync peer sent oversized pre-auth frame",
		"sync peer sent message before authentication",
		"sync authentication failed",
	} {
		if byMsg[wantMsg] == 0 {
			t.Fatalf("expected pre-auth security log message %q in initial burst, got byMsg=%v", wantMsg, byMsg)
		}
	}

	// 2. Advancing engine clock by +1s and sending 40 more attempts must emit exact +16
	// additional logs (total 80), catching mutations in both burst (64) and rate (16/s).
	clk.advance(time.Second)
	const secondPhaseAttempts = 40
	runBatch(t, eng, secondPhaseAttempts, 8)
	wantTotalFailures := uint64(initialBurstAttempts + secondPhaseAttempts)
	if got := eng.Stats().AuthFailures; got != wantTotalFailures {
		t.Fatalf("after +1s phase: AuthFailures = %d, want %d", got, wantTotalFailures)
	}
	logged, _ = capture.flushAndCount(t, logger, "phase2-refill-1s")
	if logged != 80 {
		t.Fatalf("after +1s and %d attempts: total security logs = %d, want 80 (+16 over 64)", secondPhaseAttempts, logged)
	}

	// 3. Advancing clock well past full refill window (+10s) caps accumulated credit at 64.
	clk.advance(10 * time.Second)
	const thirdPhaseAttempts = 80
	runBatch(t, eng, thirdPhaseAttempts, 8)
	wantTotalFailures += thirdPhaseAttempts
	if got := eng.Stats().AuthFailures; got != wantTotalFailures {
		t.Fatalf("after +10s phase: AuthFailures = %d, want %d", got, wantTotalFailures)
	}
	logged, _ = capture.flushAndCount(t, logger, "phase3-cap-64")
	if logged != 144 {
		t.Fatalf("after +10s and %d attempts: total security logs = %d, want 144 (+64 over 80)", thirdPhaseAttempts, logged)
	}

	// 4. Clock moving backward does not grant extra tokens.
	clk.advance(-5 * time.Second)
	const backwardAttempts = 10
	runBatch(t, eng, backwardAttempts, 4)
	wantTotalFailures += backwardAttempts
	if got := eng.Stats().AuthFailures; got != wantTotalFailures {
		t.Fatalf("after backward clock phase: AuthFailures = %d, want %d", got, wantTotalFailures)
	}
	logged, _ = capture.flushAndCount(t, logger, "phase4-backward")
	if logged != 144 {
		t.Fatalf("after backward clock and %d attempts: total security logs = %d, want 144 (+0)", backwardAttempts, logged)
	}

	// 5. Zero-value safety for preAuthLogBucket and Engine.now/logPreAuthSecurity.
	t.Run("zero value safe", func(t *testing.T) {
		var zb preAuthLogBucket
		allowed := 0
		for range 100 {
			if zb.allow(t0) {
				allowed++
			}
		}
		if allowed != 64 {
			t.Fatalf("zero-value bucket at t0 allowed = %d, want 64", allowed)
		}
		refilled := 0
		for range 40 {
			if zb.allow(t0.Add(time.Second)) {
				refilled++
			}
		}
		if refilled != 16 {
			t.Fatalf("zero-value bucket after +1s allowed = %d, want 16", refilled)
		}
		var ze Engine
		if ze.now().IsZero() {
			t.Fatal("zero-value Engine.now() returned zero time")
		}
		// Must be a safe no-op when logger is nil.
		ze.logPreAuthSecurity(ulog.LevelWarn, "should not panic")
	})

	// 6. Concurrent burst under -race emits exact 64 security logs and counts 100% of failures.
	t.Run("concurrent", func(t *testing.T) {
		cClk := newTestClock(t0)
		cEng, cLogger, cCap := newEngineWithCapture(t, cClk)

		const totalAttempts = 240 // > 200
		runBatch(t, cEng, totalAttempts, 16)
		if got := cEng.Stats().AuthFailures; got != totalAttempts {
			t.Fatalf("concurrent AuthFailures = %d, want %d", got, totalAttempts)
		}
		gotLogged, _ := cCap.flushAndCount(t, cLogger, "concurrent-burst")
		if gotLogged != 64 {
			t.Fatalf("concurrent security logs = %d, want 64", gotLogged)
		}
	})
}

type serviceWarnCapture struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	count    int
	sentinel map[string]bool
}

func newServiceWarnCapture() *serviceWarnCapture {
	return &serviceWarnCapture{
		sentinel: make(map[string]bool),
	}
}

func (c *serviceWarnCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Write(p)
	for {
		data := c.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := bytes.Clone(data[:idx])
		c.buf.Next(idx + 1)

		var rec struct {
			Type  string `json:"type"`
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if err := json.Unmarshal(line, &rec); err != nil || rec.Type != "service" || rec.Level != "warn" {
			continue
		}
		if strings.HasPrefix(rec.Msg, "sentinel:") {
			c.sentinel[rec.Msg] = true
			continue
		}
		if rec.Msg == "sync listener handshake limit reached; rejecting connection" {
			c.count++
		}
	}
	return len(p), nil
}

func (c *serviceWarnCapture) flushAndCount(t *testing.T, logger *ulog.Logger, tag string) int {
	t.Helper()
	sentinel := "sentinel:" + tag
	logger.Warn(sentinel)
	waitFor(t, 5*time.Second, "service warn log flush "+tag, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.sentinel[sentinel]
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

// TestAcceptLoopHandshakeLimitWarnRateLimit verifies that acceptLoop rate-limits its
// LevelWarn log when the per-source (8) or global (64) handshake slots are occupied
// (burst=64 at t0, +16 after +1s) while immediately rejecting every excess TCP connection.
func TestAcceptLoopHandshakeLimitWarnRateLimit(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(t0)

	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	capture := newServiceWarnCapture()
	logger, err := ulog.New(ulog.Options{
		Server:   "srv-accept-rl",
		Level:    ulog.LevelWarn,
		Service:  []ulog.Destination{ulog.DestStdout},
		Security: []ulog.Destination{ulog.DestStdout},
		Stdout:   capture,
		Now:      clk.now,
	})
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = logger.Shutdown(ctx)
	})

	eng, err := New(Options{
		Store:            st,
		Logger:           logger,
		ServerName:       "srv-accept-rl",
		Listen:           "127.0.0.1:0",
		NewGroup:         true,
		GroupSecret:      testSecretA,
		HandshakeTimeout: 30 * time.Second,
		Now:              clk.now,
		Running:          clk.run,
	})
	if err != nil {
		t.Fatalf("New engine: %v", err)
	}
	if eng.opts.MaxConcurrentHandshakes != 64 {
		t.Fatalf("default MaxConcurrentHandshakes = %d, want 64", eng.opts.MaxConcurrentHandshakes)
	}
	if eng.opts.MaxHandshakesPerSource != 8 {
		t.Fatalf("default MaxHandshakesPerSource = %d, want 8", eng.opts.MaxHandshakesPerSource)
	}
	if err := eng.Start(t.Context()); err != nil {
		t.Fatalf("Start engine: %v", err)
	}
	t.Cleanup(func() { _ = eng.Stop(context.Background()) })

	// Occupy all 8 per-source handshake slots for 127.0.0.1 with silent TCP connections.
	held := make([]net.Conn, 0, 8)
	closeHeld := func() {
		for _, c := range held {
			_ = c.Close()
		}
		held = nil
	}
	t.Cleanup(closeHeld)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	for i := range 8 {
		c, err := dialer.DialContext(t.Context(), "tcp", eng.Addr())
		if err != nil {
			t.Fatalf("dial holder %d: %v", i, err)
		}
		held = append(held, c)
	}
	waitFor(t, 5*time.Second, "all 8 per-source handshake slots occupied", func() bool {
		total, sources := eng.handshakeGate.counts()
		return total == 8 && sources == 1
	})

	dialAndExpectImmediateReject := func(t *testing.T, count int) {
		t.Helper()
		var one [1]byte
		for i := range count {
			start := time.Now()
			c, err := dialer.DialContext(t.Context(), "tcp", eng.Addr())
			if err != nil {
				t.Fatalf("dial excess connection %d: %v", i, err)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, readErr := c.Read(one[:])
			elapsed := time.Since(start)
			_ = c.Close()
			if readErr == nil {
				t.Fatalf("excess connection %d was not rejected when 8 per-source handshake slots were full", i)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("excess connection %d took %s to reject, want immediate close", i, elapsed)
			}
		}
	}

	// 1. Burst > 150 additional TCP connections at t0 must be rejected immediately and emit exact 64 LevelWarn logs.
	dialAndExpectImmediateReject(t, 160)
	gotT0 := capture.flushAndCount(t, logger, "accept-burst-t0")
	if gotT0 != 64 {
		t.Fatalf("after 160 excess TCP connections at t0: LevelWarn count = %d, want 64", gotT0)
	}

	// 2. Advancing clock by +1s and sending 40 more connections must emit exact +16 additional logs (total 80).
	clk.advance(time.Second)
	dialAndExpectImmediateReject(t, 40)
	gotT1 := capture.flushAndCount(t, logger, "accept-refill-t1")
	if gotT1-gotT0 != 16 || gotT1 != 80 {
		t.Fatalf("after +1s and 40 excess TCP connections: LevelWarn delta=%d total=%d, want delta=16 total=80",
			gotT1-gotT0, gotT1)
	}

	// 3. Releasing all 8 held connections must drain perSource map back to 0 without leaks.
	closeHeld()
	waitFor(t, 5*time.Second, "handshakeGate drained to zero", func() bool {
		total, sources := eng.handshakeGate.counts()
		return total == 0 && sources == 0
	})

	// 4. Zero-value Engine.logPreAuthWarn must be a safe no-op when logger is nil.
	var ze Engine
	ze.logPreAuthWarn("should not panic")
}

type nilRemoteAddrConn struct {
	net.Conn
}

func (nilRemoteAddrConn) RemoteAddr() net.Addr { return nil }

func TestRemoteAddrStringNilSafe(t *testing.T) {
	if got := remoteAddrString(nil); got != "" {
		t.Fatalf("remoteAddrString(nil) = %q, want empty", got)
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	if got := remoteAddrString(nilRemoteAddrConn{Conn: c1}); got != "" {
		t.Fatalf("remoteAddrString(nilRemoteAddrConn) = %q, want empty", got)
	}
	want := c1.RemoteAddr().String()
	if want == "" {
		t.Fatal("net.Pipe RemoteAddr returned empty string")
	}
	if got := remoteAddrString(c1); got != want {
		t.Fatalf("remoteAddrString(pipe) = %q, want %q", got, want)
	}
}

func TestPreAuthFramingErrorsCountAuthFailures(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng, err := New(Options{
		Store:            st,
		ServerName:       "srv-preauth-framing",
		NewGroup:         true,
		GroupSecret:      testSecretA,
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New engine: %v", err)
	}

	clientCert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}

	framedPayload := func(payload []byte) []byte {
		out := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(out[:4], uint32(len(payload))) //nolint:gosec // test payload < 4096
		copy(out[4:], payload)
		return out
	}

	oversizedHdr := make([]byte, 4)
	binary.BigEndian.PutUint32(oversizedHdr, 4097)

	cases := []struct {
		name           string
		wireBytes      []byte
		nilRemote      bool
		wantIncFailure uint64
	}{
		{
			name:           "oversized frame header",
			wireBytes:      oversizedHdr,
			nilRemote:      true,
			wantIncFailure: 1,
		},
		{
			name:           "empty zero-length frame",
			wireBytes:      []byte{0, 0, 0, 0},
			nilRemote:      true,
			wantIncFailure: 1,
		},
		{
			name:           "invalid utf8 payload",
			wireBytes:      framedPayload([]byte{0xff, 0xfe, 0xfd}),
			wantIncFailure: 1,
		},
		{
			name:           "malformed json envelope",
			wireBytes:      framedPayload([]byte("not-valid-json")),
			wantIncFailure: 1,
		},
		{
			name:           "wrong json type in envelope",
			wireBytes:      framedPayload([]byte(`{"type":123}`)),
			wantIncFailure: 1,
		},
		{
			name:           "missing envelope type",
			wireBytes:      framedPayload([]byte(`{"body":{}}`)),
			wantIncFailure: 1,
		},
		{
			name:           "malformed msgAuth body json",
			wireBytes:      framedPayload([]byte(`{"type":"auth","body":"not-an-object"}`)),
			wantIncFailure: 1,
		},
		{
			name:           "clean EOF before auth frame",
			wireBytes:      nil,
			wantIncFailure: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := eng.Stats().AuthFailures

			clientRaw, serverRaw := net.Pipe()
			defer func() { _ = clientRaw.Close() }()
			defer func() { _ = serverRaw.Close() }()

			srvConn := serverRaw
			if tc.nilRemote {
				srvConn = nilRemoteAddrConn{Conn: serverRaw}
			}

			done := make(chan error, 1)
			go func() {
				_, _, hsErr := eng.handshake(t.Context(), srvConn, false, "")
				done <- hsErr
			}()

			clientTLS := tls.Client(clientRaw, clientTLSConfig(clientCert))
			_ = clientTLS.SetDeadline(time.Now().Add(5 * time.Second))
			if err := clientTLS.HandshakeContext(t.Context()); err != nil {
				t.Fatalf("client TLS handshake: %v", err)
			}
			if env, _, err := readFrameMax(clientTLS, maxAuthFrameSize); err != nil || env.Type != msgTypeAuth {
				t.Fatalf("read server auth frame: type=%q err=%v", env.Type, err)
			}

			if len(tc.wireBytes) > 0 {
				if err := writeAll(clientTLS, tc.wireBytes); err != nil {
					t.Fatalf("write payload: %v", err)
				}
				var drain [256]byte
				for {
					if _, err := clientTLS.Read(drain[:]); err != nil {
						break
					}
				}
			}
			_ = clientTLS.Close()

			if hsErr := <-done; hsErr == nil {
				t.Fatalf("expected handshake error for %s, got nil", tc.name)
			}
			gotDelta := eng.Stats().AuthFailures - before
			if gotDelta != tc.wantIncFailure {
				t.Fatalf("%s: AuthFailures delta = %d, want %d", tc.name, gotDelta, tc.wantIncFailure)
			}
		})
	}
}

func TestEngineServedPausesAcrossPeerDisconnects(t *testing.T) {
	baseTime := time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)
	clk := newTestClock(baseTime)

	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng, err := New(Options{
		Store:       st,
		Listen:      "127.0.0.1:0",
		GroupSecret: testSecretA,
		NewGroup:    true,
		Now:         clk.now,
		Running:     clk.run,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := eng.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		eng.mu.Lock()
		for _, p := range eng.peers {
			p.conn = nil
		}
		eng.mu.Unlock()
		_ = eng.Stop(context.Background())
	}()

	zk := store.ZoneKey(mustName(t, "signed.example."))
	const keyID = "key-242"
	sk := servedKey{Zone: "signed.example.", Key: keyID}
	const peerID store.ServerID = 0x242

	pc1 := &peerConn{engine: eng, peerID: peerID}
	eng.mu.Lock()
	eng.peers[peerID] = &peerRecord{
		id:         peerID,
		registered: true,
		conn:       pc1,
		peerHave:   map[store.ServerID]uint64{},
		warnings:   map[string]string{},
		served:     map[servedKey]servedTracking{},
	}
	eng.mu.Unlock()

	// t0: peer announces keyID while connected -> Served == 0.
	pubs := []servedKey{sk}
	eng.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 1}, StateSynchronized, false, []servedKey{sk}, &pubs, nil)
	if got := eng.Served(zk, keyID); got != 0 {
		t.Fatalf("at t0: Served = %s, want 0", got)
	}

	// t0+5m: peer confirms keyID again while connected -> Served == 5m.
	clk.advance(5 * time.Minute)
	eng.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 2}, StateSynchronized, false, []servedKey{sk}, &pubs, nil)
	if got := eng.Served(zk, keyID); got != 5*time.Minute {
		t.Fatalf("at t0+5m: Served = %s, want %s", got, 5*time.Minute)
	}

	// t0+5m: peer disconnects and stays offline for 50m -> Served stays frozen at 5m.
	eng.detachConn(pc1)
	clk.advance(25 * time.Minute) // t0+30m
	if got := eng.Served(zk, keyID); got != 5*time.Minute {
		t.Fatalf("at t0+30m (offline): Served = %s, want %s", got, 5*time.Minute)
	}
	clk.advance(25 * time.Minute) // t0+55m
	if got := eng.Served(zk, keyID); got != 5*time.Minute {
		t.Fatalf("at t0+55m (offline): Served = %s, want %s", got, 5*time.Minute)
	}

	// t0+55m: peer reconnects. Before a new have, even a ping reply (touchPeerServed) must not unpause it.
	pc2 := &peerConn{engine: eng, peerID: peerID}
	eng.mu.Lock()
	eng.peers[peerID].conn = pc2
	eng.mu.Unlock()
	eng.touchPeerServed(peerID)
	if got := eng.Served(zk, keyID); got != 5*time.Minute {
		t.Fatalf("at t0+55m (reconnected before have): Served = %s, want %s", got, 5*time.Minute)
	}

	// t0+55m: peer announces keyID in have -> Served must remain 5m (NOT 55m!).
	eng.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 3}, StateSynchronized, false, []servedKey{sk}, &pubs, nil)
	if got := eng.Served(zk, keyID); got != 5*time.Minute {
		t.Fatalf("at t0+55m (reconnected have): Served = %s, want %s (must not count 50m offline)", got, 5*time.Minute)
	}

	// t0+58m: peer confirms keyID again (3m into the second online session) -> Served == 8m.
	clk.advance(3 * time.Minute)
	eng.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 4}, StateSynchronized, false, []servedKey{sk}, &pubs, nil)
	if got := eng.Served(zk, keyID); got != 8*time.Minute {
		t.Fatalf("at t0+58m (connected): Served = %s, want %s", got, 8*time.Minute)
	}

	// t0+60m: still connected (+5m since reconnect) -> Served == 10m (NOT 60m!).
	clk.advance(2 * time.Minute)
	if got := eng.Served(zk, keyID); got != 10*time.Minute {
		t.Fatalf("at t0+60m (connected): Served = %s, want %s", got, 10*time.Minute)
	}

	// t0+60m: second disconnect with lastConfirmed at t0+58m -> accumulates only confirmed 3m -> Served == 8m.
	eng.detachConn(pc2)
	if got := eng.Served(zk, keyID); got != 8*time.Minute {
		t.Fatalf("at t0+60m (second disconnect): Served = %s, want %s", got, 8*time.Minute)
	}

	// t0+65m: peer reconnects and sends have WITHOUT keyID -> Served == 0.
	clk.advance(5 * time.Minute)
	pc3 := &peerConn{engine: eng, peerID: peerID}
	eng.mu.Lock()
	eng.peers[peerID].conn = pc3
	eng.mu.Unlock()
	emptyPubs := []servedKey{}
	eng.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 5}, StateSynchronized, false, nil, &emptyPubs, nil)
	if got := eng.Served(zk, keyID); got != 0 {
		t.Fatalf("at t0+65m (key removed from have): Served = %s, want 0", got)
	}
}

func TestErrFrameMissingTypeSentinel(t *testing.T) {
	const payload = `{"body":{}}`
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)

	_, _, err := readFrameMax(bytes.NewReader(frame), maxAuthFrameSize)
	if !errors.Is(err, errFrameMissingType) {
		t.Fatalf("readFrameMax missing type err = %v, want errFrameMissingType", err)
	}
	if !isPreAuthFrameError(err) {
		t.Fatal("isPreAuthFrameError(errFrameMissingType) = false, want true")
	}
	if !isPreAuthFrameError(fmt.Errorf("wrapped: %w", errFrameMissingType)) {
		t.Fatal("isPreAuthFrameError(wrapped errFrameMissingType) = false, want true")
	}
	if isPreAuthFrameError(errors.New("wire message missing type")) {
		t.Fatal("isPreAuthFrameError should match sentinel via errors.Is, not arbitrary error text")
	}
}

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

type overrideRemoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c overrideRemoteAddrConn) RemoteAddr() net.Addr { return c.remote }

type scriptedRemoteAddrListener struct {
	net.Listener
	mu      sync.Mutex
	remotes []net.Addr
}

func (l *scriptedRemoteAddrListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	var override net.Addr
	if len(l.remotes) > 0 {
		override = l.remotes[0]
		l.remotes = l.remotes[1:]
	}
	l.mu.Unlock()
	if override != nil {
		return overrideRemoteAddrConn{Conn: conn, remote: override}, nil
	}
	return conn, nil
}

// TestHandshakeGatePerSourceAndGlobalLimits verifies exact per-source (8) and global (64)
// concurrency limits, IPv4 /32 (including IPv4-mapped IPv6) and IPv6 /56 grouping,
// idempotent release, and zero map leaks after release.
func TestHandshakeGatePerSourceAndGlobalLimits(t *testing.T) {
	if defaultMaxConcurrentHandshakes != 64 {
		t.Fatalf("defaultMaxConcurrentHandshakes = %d, want 64", defaultMaxConcurrentHandshakes)
	}
	if defaultMaxHandshakesPerSource != 8 {
		t.Fatalf("defaultMaxHandshakesPerSource = %d, want 8", defaultMaxHandshakesPerSource)
	}

	gate := newHandshakeGate(0, 0)
	if gate.maxTotal != 64 || gate.maxPerSource != 8 {
		t.Fatalf("newHandshakeGate(0,0) = (%d, %d), want (64, 8)", gate.maxTotal, gate.maxPerSource)
	}

	// 1. Single IPv4 source occupies 8 slots (mixing native IPv4 and IPv4-mapped IPv6); 9th is rejected.
	var releases []func()
	for i := range 8 {
		var addr net.Addr
		if i%2 == 0 {
			addr = &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 10000 + i}
		} else {
			addr = fakeAddr(fmt.Sprintf("[::ffff:198.51.100.10]:%d", 10000+i))
		}
		rel, reason := gate.acquire(addr)
		if rel == nil || reason != "" {
			t.Fatalf("IPv4 slot %d: got (acquired=%v, %q), want (true, '')", i, rel != nil, reason)
		}
		releases = append(releases, rel)
	}
	if rel, reason := gate.acquire(&net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 20000}); rel != nil || reason != "per_source" {
		t.Fatalf("9th IPv4 slot from same source: got (acquired=%v, %q), want (false, per_source)", rel != nil, reason)
	}

	// 2. A distinct IPv4 source is unaffected and acquires immediately.
	relOther, reason := gate.acquire(&net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 20001})
	if relOther == nil || reason != "" {
		t.Fatalf("distinct IPv4 source while first is saturated: got (acquired=%v, %q), want (true, '')", relOther != nil, reason)
	}
	relOther()

	// 3. IPv6 addresses in the same /56 share the 8-slot per-source quota; a different /56 succeeds.
	var v6Releases []func()
	for i := range 8 {
		addr := &net.TCPAddr{
			IP:   net.ParseIP(fmt.Sprintf("2001:db8:abcd:%02x::%d", i, i+1)),
			Port: 30000 + i,
			Zone: "en0",
		}
		rel, r := gate.acquire(addr)
		if rel == nil || r != "" {
			t.Fatalf("IPv6 /56 slot %d: got (acquired=%v, %q), want (true, '')", i, rel != nil, r)
		}
		v6Releases = append(v6Releases, rel)
	}
	if rel, r := gate.acquire(&net.TCPAddr{IP: net.ParseIP("2001:db8:abcd:00ff::99"), Port: 39999}); rel != nil || r != "per_source" {
		t.Fatalf("9th IPv6 slot in same /56: got (acquired=%v, %q), want (false, per_source)", rel != nil, r)
	}
	relDiffV6, r := gate.acquire(&net.TCPAddr{IP: net.ParseIP("2001:db8:abcd:0100::1"), Port: 40000})
	if relDiffV6 == nil || r != "" {
		t.Fatalf("IPv6 in different /56: got (acquired=%v, %q), want (true, '')", relDiffV6 != nil, r)
	}
	relDiffV6()

	for _, rel := range v6Releases {
		rel()
	}
	for _, rel := range releases {
		rel()
	}
	if total, sources := gate.counts(); total != 0 || sources != 0 {
		t.Fatalf("after releasing IPv4+IPv6 slots: total=%d sources=%d, want 0 0", total, sources)
	}

	// 4. Global cap of 64 across 8 distinct sources x 8 slots each; 65th from 9th source fails with "global".
	all := make([]func(), 0, 64)
	for src := range 8 {
		for slot := range 8 {
			addr := &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("203.0.113.%d", src+1)), Port: 41000 + slot}
			rel, r := gate.acquire(addr)
			if rel == nil || r != "" {
				t.Fatalf("global fill src=%d slot=%d: got (acquired=%v, %q), want (true, '')", src, slot, rel != nil, r)
			}
			all = append(all, rel)
		}
	}
	if total, sources := gate.counts(); total != 64 || sources != 8 {
		t.Fatalf("at global cap: total=%d sources=%d, want 64 8", total, sources)
	}
	if rel, r := gate.acquire(&net.TCPAddr{IP: net.ParseIP("203.0.113.99"), Port: 49999}); rel != nil || r != "global" {
		t.Fatalf("65th global slot from 9th source: got (acquired=%v, %q), want (false, global)", rel != nil, r)
	}

	// 5. Idempotent double-release must not underflow; releasing all drains perSource to 0.
	for _, rel := range all {
		rel()
		rel()
	}
	if total, sources := gate.counts(); total != 0 || sources != 0 {
		t.Fatalf("after releasing all 64 slots: total=%d sources=%d, want 0 0", total, sources)
	}

	// 6. Edge-case RemoteAddr formats (nil, bare IP, host:port with zone, non-IP string).
	if k := handshakeSourceKey(nil); k != (netip.Prefix{}) {
		t.Fatalf("handshakeSourceKey(nil) = %v, want zero Prefix", k)
	}
	if k := handshakeSourceKey(fakeAddr("pipe")); k != (netip.Prefix{}) {
		t.Fatalf("handshakeSourceKey(pipe) = %v, want zero Prefix", k)
	}
	if k := handshakeSourceKey(fakeAddr("192.0.2.55")); k != netip.MustParsePrefix("192.0.2.55/32") {
		t.Fatalf("handshakeSourceKey(bare IPv4) = %v, want 192.0.2.55/32", k)
	}
	if k := handshakeSourceKey(fakeAddr("[fe80::1%eth0]:2054")); k != netip.MustParsePrefix("fe80::/56") {
		t.Fatalf("handshakeSourceKey(IPv6 zone) = %v, want fe80::/56", k)
	}
}

// TestAcceptLoopHandshakePerSourceIsolation proves end-to-end that a single abusive IP
// saturating its 8 per-source handshake slots has its 9th connection rejected immediately,
// while a legitimate peer from a second distinct IP completes handshake and synchronizes data.
func TestAcceptLoopHandshakePerSourceIsolation(t *testing.T) {
	rawLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	// First 9 inbound connections are attributed to abusive source 198.51.100.1;
	// the 10th (legitimate peer) is attributed to distinct source 198.51.100.2.
	remotes := make([]net.Addr, 0, 10)
	for i := range 9 {
		remotes = append(remotes, &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 50000 + i})
	}
	remotes = append(remotes, &net.TCPAddr{IP: net.ParseIP("198.51.100.2"), Port: 51000})
	ln := &scriptedRemoteAddrListener{Listener: rawLn, remotes: remotes}

	stA, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stA.Close() })
	engA, err := New(Options{
		Store:            stA,
		ServerName:       "srv-a",
		Listener:         ln,
		Advertise:        []string{rawLn.Addr().String()},
		NewGroup:         true,
		GroupSecret:      testSecretA,
		HandshakeTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engA.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engA.Stop(context.Background()) })

	// Write a zone on A before peer B joins so we can prove real sync succeeds.
	zIsolated := mustName(t, "isolated-gate.test.")
	if _, err := stA.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zIsolated), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zIsolated, zIsolated, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "isolated-gate.test.", dns.TypeSOA, 3600, "ns1.isolated-gate.test. hostmaster.isolated-gate.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zIsolated, zIsolated, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "isolated-gate.test.", dns.TypeNS, 3600, "ns1.isolated-gate.test.")}},
		},
	}); err != nil {
		t.Fatalf("commit zone on A: %v", err)
	}

	// Occupy all 8 per-source slots of 198.51.100.1 with silent TCP connections.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	held := make([]net.Conn, 0, 8)
	closeHeld := func() {
		for _, c := range held {
			_ = c.Close()
		}
		held = nil
	}
	t.Cleanup(closeHeld)
	for i := range 8 {
		c, err := dialer.DialContext(t.Context(), "tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatalf("dial abusive holder %d: %v", i, err)
		}
		held = append(held, c)
	}
	waitFor(t, 5*time.Second, "8 slots occupied by 198.51.100.1", func() bool {
		total, sources := engA.handshakeGate.counts()
		return total == 8 && sources == 1
	})

	// 9th connection from 198.51.100.1 must be rejected immediately.
	c9, err := dialer.DialContext(t.Context(), "tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("dial 9th abusive conn: %v", err)
	}
	_ = c9.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, readErr := c9.Read(one[:]); readErr == nil {
		_ = c9.Close()
		t.Fatal("9th connection from saturated IP 198.51.100.1 was not rejected immediately")
	}
	_ = c9.Close()

	// Legitimate peer B arriving from distinct IP 198.51.100.2 must authenticate and sync!
	stB, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stB.Close() })
	engB, err := New(Options{
		Store:            stB,
		ServerName:       "srv-b",
		Listen:           "127.0.0.1:0",
		Peers:            []string{rawLn.Addr().String()},
		GroupSecret:      testSecretA,
		HandshakeTimeout: 5 * time.Second,
		ReconnectMin:     50 * time.Millisecond,
		ReconnectMax:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engB.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engB.Stop(context.Background()) })

	waitFor(t, 5*time.Second, "peer B completes first copy and syncs zone despite saturated 198.51.100.1", func() bool {
		if !stB.FirstCopyDone() {
			return false
		}
		_, err := stB.Item(t.Context(), store.ZoneKey(mustName(t, "isolated-gate.test.")))
		return err == nil
	})

	// Closing the 8 abusive silent connections drains the handshakeGate map completely.
	closeHeld()
	waitFor(t, 5*time.Second, "handshakeGate drained after closing abusive connections", func() bool {
		total, sources := engA.handshakeGate.counts()
		return total == 0 && sources == 0
	})
}

// TestAttachConnPausesServedAndCapsPeerAddresses verifies that attachConn:
// 1. unconditionally pauses any active servedTracking entries even when replaced == nil;
// 2. caps hello.Addresses indexed into p.addresses and e.addrToPeer at maxPeerAddresses (20).
func TestAttachConnPausesServedAndCapsPeerAddresses(t *testing.T) {
	if maxPeerAddresses != 20 {
		t.Fatalf("maxPeerAddresses = %d, want 20", maxPeerAddresses)
	}

	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng, err := New(Options{
		Store:       st,
		ServerName:  "srv-attach",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerID := store.ServerID(0x7777)
	sk := servedKey{Zone: "example.test.", Key: "k1"}

	// Seed a disconnected peer record with a stale active servedTracking entry (p.conn == nil).
	eng.mu.Lock()
	p := eng.ensurePeerLocked(peerID)
	p.served[sk] = servedTracking{
		accumulated:   10 * time.Second,
		activeSince:   5 * time.Second,
		lastConfirmed: 20 * time.Second,
		active:        true,
	}
	eng.mu.Unlock()

	// Build 30 advertised addresses (> maxPeerAddresses = 20).
	addrs := make([]string, 30)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("198.51.100.%d:2054", i+1)
	}

	_, digest, _, _ := eng.secrets.snapshot()
	pc := &peerConn{
		peerID:     peerID,
		secretHash: digest,
	}
	okAttach, rejCode, rejDetail := eng.attachConn(pc, &msgHello{
		ServerName: "peer-many-addrs",
		Addresses:  addrs,
		Software:   "0.3.8",
	})
	if !okAttach || rejCode != "" || rejDetail != "" {
		t.Fatalf("attachConn = (%v, %q, %q), want (true, '', '')", okAttach, rejCode, rejDetail)
	}

	eng.mu.RLock()
	defer eng.mu.RUnlock()
	tr := p.served[sk]
	if tr.active {
		t.Fatal("expected attachConn to pause pre-existing active servedTracking unconditionally")
	}
	if tr.accumulated != 25*time.Second {
		t.Fatalf("served accumulated = %s, want 25s", tr.accumulated)
	}
	if len(p.addresses) != 20 {
		t.Fatalf("len(p.addresses) = %d, want 20", len(p.addresses))
	}
	for i := range 20 {
		if got := eng.addrToPeer[addrs[i]]; got != peerID {
			t.Fatalf("addrToPeer[%s] = %v, want %v", addrs[i], got, peerID)
		}
	}
	for i := 20; i < 30; i++ {
		if _, exists := eng.addrToPeer[addrs[i]]; exists {
			t.Fatalf("addrToPeer[%s] should not be indexed beyond maxPeerAddresses (20)", addrs[i])
		}
	}
}

// TestRetryDeferredBatchesPreservesActiveClockSkew verifies that retryDeferredBatches does not
// clear WarningClockSkew on a peer when checkClockSkew reports active clock skew, and clears it
// when no clock skew is active.
func TestRetryDeferredBatchesPreservesActiveClockSkew(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(t0)

	stA, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stA.Close() })
	stB, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stB.Close() })

	// Create a valid batch on B to queue as deferred on A.
	zSkew := mustName(t, "deferred-skew.test.")
	if _, err := stB.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zSkew), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zSkew, zSkew, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "deferred-skew.test.", dns.TypeSOA, 3600, "ns1.deferred-skew.test. hostmaster.deferred-skew.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zSkew, zSkew, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "deferred-skew.test.", dns.TypeNS, 3600, "ns1.deferred-skew.test.")}},
		},
	}); err != nil {
		t.Fatalf("commit zone on B: %v", err)
	}
	batches, err := stB.Batches(t.Context(), stB.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read batches from B: err=%v len=%d", err, len(batches))
	}
	b := batches[0]

	eng, err := New(Options{
		Store:              stA,
		ServerName:         "srv-skew",
		NewGroup:           true,
		GroupSecret:        testSecretA,
		ClockSkewThreshold: 10 * time.Second,
		Now:                clk.now,
		Running:            clk.run,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerID := stB.ServerID()

	// Case 1: Peer has active clock skew (+60s) AND a deferred batch that now applies cleanly.
	eng.checkClockSkew(peerID, "peer-b", t0.Add(60*time.Second).UnixMilli())
	eng.deferAheadBatch(peerID, b, store.ErrTooFarAhead)

	eng.retryDeferredBatches(t.Context())

	eng.mu.RLock()
	p := eng.peers[peerID]
	skewWarn, hasSkewWarn := p.warnings[WarningClockSkew]
	skewedFlag := p.clockSkewed
	deferredLeft := len(eng.deferred)
	eng.mu.RUnlock()

	if deferredLeft != 0 {
		t.Fatalf("deferred left = %d, want 0", deferredLeft)
	}
	if !skewedFlag || !hasSkewWarn {
		t.Fatalf("expected WarningClockSkew to remain after retryDeferredBatches when peer clock is still skewed (skewed=%v hasWarn=%v)", skewedFlag, hasSkewWarn)
	}
	if !strings.Contains(skewWarn, "60 seconds ahead") {
		t.Fatalf("WarningClockSkew detail = %q, want clock skew message restored", skewWarn)
	}

	// Case 2: Once checkClockSkew sees aligned clocks (0s diff), a subsequent deferred batch retry clears WarningClockSkew.
	eng.checkClockSkew(peerID, "peer-b", t0.UnixMilli())
	eng.deferAheadBatch(peerID, b, store.ErrTooFarAhead)
	eng.retryDeferredBatches(t.Context())

	eng.mu.RLock()
	_, stillHasWarn := p.warnings[WarningClockSkew]
	stillSkewed := p.clockSkewed
	eng.mu.RUnlock()
	if stillSkewed || stillHasWarn {
		t.Fatalf("expected WarningClockSkew cleared when peer clock is aligned (skewed=%v hasWarn=%v)", stillSkewed, stillHasWarn)
	}
}

func TestRetryDeferredBatchesTransientErrorRetainsAndApplies(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(t0)

	stA, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stA.Close() })
	stB, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stB.Close() })

	zName := mustName(t, "deferred-transient.test.")
	if _, err := stB.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zName), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "deferred-transient.test.", dns.TypeSOA, 3600, "ns1.deferred-transient.test. hostmaster.deferred-transient.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zName, zName, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "deferred-transient.test.", dns.TypeNS, 3600, "ns1.deferred-transient.test.")}},
		},
	}); err != nil {
		t.Fatalf("commit zone on B: %v", err)
	}
	batches, err := stB.Batches(t.Context(), stB.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read batches from B: err=%v len=%d", err, len(batches))
	}
	b := batches[0]
	peerID := stB.ServerID()

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "srv-transient",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Shutdown(context.Background()) })

	eng, err := New(Options{
		Store:              stA,
		Logger:             logger,
		ServerName:         "srv-transient",
		NewGroup:           true,
		GroupSecret:        testSecretA,
		ClockSkewThreshold: 10 * time.Second,
		Now:                clk.now,
		Running:            clk.run,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng.deferAheadBatch(peerID, b, store.ErrTooFarAhead)

	transientErrs := []error{
		fmt.Errorf("disk io: %w", store.ErrIO),
		fmt.Errorf("disk full: %w", store.ErrFull),
		fmt.Errorf("stopped: %w", store.ErrWritesStopped),
		fmt.Errorf("commit unknown: %w", store.ErrCommitUnknown),
		context.DeadlineExceeded,
		context.Canceled,
		store.ErrClosed,
	}
	for _, injected := range transientErrs {
		eng.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
			return store.Result{}, injected
		}
		eng.retryDeferredBatches(t.Context())

		eng.mu.RLock()
		deferredCount := len(eng.deferred)
		_, peerWarn := eng.peers[peerID].warnings[WarningClockSkew]
		_, globalWarn := eng.globalWarnings[WarningClockSkew]
		invalidOriginsCount := len(eng.invalidOrigins)
		eng.mu.RUnlock()

		if deferredCount != 1 {
			t.Fatalf("after transient error %v: deferred count = %d, want 1 (must not drop)", injected, deferredCount)
		}
		if got := eng.Stats().InvalidBatches; got != 0 {
			t.Fatalf("after transient error %v: invalidBatches = %d, want 0", injected, got)
		}
		if invalidOriginsCount != 0 || hasWarningCode(eng.Status().Warnings, WarningIncompatibleVersion) {
			t.Fatalf("after transient error %v: unexpected WarningIncompatibleVersion (invalidOrigins=%d warnings=%+v)",
				injected, invalidOriginsCount, eng.Status().Warnings)
		}
		if !peerWarn || !globalWarn {
			t.Fatalf("after transient error %v: WarningClockSkew lost (peer=%v global=%v)", injected, peerWarn, globalWarn)
		}
		if _, err := stA.Item(t.Context(), store.ZoneKey(zName)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("after transient error %v: zone unexpectedly applied (err=%v)", injected, err)
		}
	}

	// Once the transient error clears, the next retry applies the deferred batch cleanly.
	eng.applyBatchFn = nil
	eng.retryDeferredBatches(t.Context())

	eng.mu.RLock()
	deferredLeft := len(eng.deferred)
	_, peerWarn := eng.peers[peerID].warnings[WarningClockSkew]
	_, globalWarn := eng.globalWarnings[WarningClockSkew]
	eng.mu.RUnlock()

	if deferredLeft != 0 {
		t.Fatalf("deferred left after recovery = %d, want 0", deferredLeft)
	}
	if got := eng.Stats().InvalidBatches; got != 0 {
		t.Fatalf("invalidBatches after recovery = %d, want 0", got)
	}
	if got := eng.Stats().BatchesReceived; got != 1 {
		t.Fatalf("batchesReceived after recovery = %d, want 1", got)
	}
	if peerWarn || globalWarn {
		t.Fatalf("WarningClockSkew still set after recovery (peer=%v global=%v)", peerWarn, globalWarn)
	}
	if _, err := stA.Item(t.Context(), store.ZoneKey(zName)); err != nil {
		t.Fatalf("expected deferred zone to be applied after recovery, got err=%v", err)
	}
	if err := logger.Shutdown(t.Context()); err != nil {
		t.Fatalf("logger shutdown: %v", err)
	}
	if !strings.Contains(logBuf.String(), "transient error retrying deferred batch") {
		t.Fatalf("expected descriptive warning log for transient deferred batch error, got: %s", logBuf.String())
	}
}

func TestRetryDeferredBatchesDefinitiveErrorsDropWarnAndCloseConn(t *testing.T) {
	cases := []struct {
		name              string
		applyErr          error
		wantDupWarn       bool
		wantInvalidOrigin bool
	}{
		{
			name:        "ErrDuplicateServerID",
			applyErr:    fmt.Errorf("batch 9: %w", store.ErrDuplicateServerID),
			wantDupWarn: true,
		},
		{
			name:        "ErrIdentity",
			applyErr:    fmt.Errorf("batch 9: %w", store.ErrIdentity),
			wantDupWarn: true,
		},
		{
			name:        "ErrSequence",
			applyErr:    fmt.Errorf("batch 9: %w", store.ErrSequence),
			wantDupWarn: true,
		},
		{
			name:              "InvalidError",
			applyErr:          &store.InvalidError{Items: []*store.ItemError{{Index: 0, Err: errors.New("bad item")}}},
			wantInvalidOrigin: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var blockDial atomic.Bool
			dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
				if blockDial.Load() {
					return nil, errors.New("dial paused for definitive deferred error test")
				}
				var d net.Dialer
				return d.DialContext(ctx, network, address)
			}

			n1 := startTestNode(t, nodeConfig{
				name:          "n1",
				newGroup:      true,
				dialContext:   dialFn,
				deferredRetry: time.Hour,
			})
			n2 := startTestNode(t, nodeConfig{
				name:          "n2",
				peers:         []string{n1.engine.Addr()},
				dialContext:   dialFn,
				deferredRetry: time.Hour,
			})
			waitAllSynchronized(t, 6*time.Second, n1, n2)

			peerID := n2.store.ServerID()
			n1.engine.mu.RLock()
			p := n1.engine.peers[peerID]
			var activeConn *peerConn
			if p != nil {
				activeConn = p.conn
			}
			n1.engine.mu.RUnlock()
			if activeConn == nil {
				t.Fatal("expected active peer connection between n1 and n2")
			}

			// Pause background redial so closing the peer connection stays observable.
			blockDial.Store(true)

			prevInvalid := n1.engine.Stats().InvalidBatches
			prevDup := n1.engine.Stats().DuplicateIdentities

			badBatch := store.Batch{Origin: peerID, Seq: 777}
			n1.engine.deferAheadBatch(peerID, badBatch, store.ErrTooFarAhead)
			n1.engine.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
				return store.Result{}, tc.applyErr
			}

			n1.engine.retryDeferredBatches(t.Context())
			n1.engine.applyBatchFn = nil

			n1.engine.mu.RLock()
			deferredLeft := len(n1.engine.deferred)
			_, hasPeerDupWarn := n1.engine.peers[peerID].warnings[WarningDuplicateIdentity]
			_, hasInvalidOrigin := n1.engine.invalidOrigins[badBatch.Origin]
			n1.engine.mu.RUnlock()

			if deferredLeft != 0 {
				t.Fatalf("deferred left = %d, want 0 (definitive error must drop batch)", deferredLeft)
			}
			if got := n1.engine.Stats().InvalidBatches; got != prevInvalid+1 {
				t.Fatalf("invalidBatches = %d, want %d (+1)", got, prevInvalid+1)
			}
			if tc.wantDupWarn {
				if got := n1.engine.Stats().DuplicateIdentities; got != prevDup+1 {
					t.Fatalf("duplicateIdentities = %d, want %d (+1)", got, prevDup+1)
				}
				if !hasPeerDupWarn || !hasWarningCode(n1.engine.Status().Warnings, WarningDuplicateIdentity) {
					t.Fatalf("expected WarningDuplicateIdentity on peer (%v) and global status (%+v)",
						hasPeerDupWarn, n1.engine.Status().Warnings)
				}
			}
			if tc.wantInvalidOrigin && !hasInvalidOrigin {
				t.Fatalf("expected invalidOrigins[%s] recorded for %s", badBatch.Origin, tc.name)
			}
			if activeConn.ctx.Err() == nil {
				t.Fatalf("expected active peer connection to be closed on definitive error %s", tc.name)
			}
			waitFor(t, 3*time.Second, "closed peer connection detached", func() bool {
				n1.engine.mu.RLock()
				defer n1.engine.mu.RUnlock()
				return n1.engine.peers[peerID] == nil || n1.engine.peers[peerID].conn == nil
			})
		})
	}
}

func TestRetryDeferredBatchesCommitUnknownRetainsKeepsConnAndApplies(t *testing.T) {
	var blockDial atomic.Bool
	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		if blockDial.Load() {
			return nil, errors.New("dial paused for commit unknown deferred test")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}

	n1 := startTestNode(t, nodeConfig{
		name:          "n1",
		newGroup:      true,
		dialContext:   dialFn,
		deferredRetry: time.Hour,
	})
	n2 := startTestNode(t, nodeConfig{
		name:          "n2",
		peers:         []string{n1.engine.Addr()},
		dialContext:   dialFn,
		deferredRetry: time.Hour,
	})
	waitAllSynchronized(t, 6*time.Second, n1, n2)

	// Prepare a real valid batch from a third store so n1 does not already contain it.
	stOrigin, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stOrigin.Close() })
	zName := mustName(t, "deferred-commit-unknown.test.")
	if _, err := stOrigin.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zName), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "deferred-commit-unknown.test.", dns.TypeSOA, 3600, "ns1.deferred-commit-unknown.test. hostmaster.deferred-commit-unknown.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zName, zName, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "deferred-commit-unknown.test.", dns.TypeNS, 3600, "ns1.deferred-commit-unknown.test.")}},
		},
	}); err != nil {
		t.Fatalf("commit zone on origin store: %v", err)
	}
	batches, err := stOrigin.Batches(t.Context(), stOrigin.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read batches from origin store: err=%v len=%d", err, len(batches))
	}
	realBatch := batches[0]

	peerID := n2.store.ServerID()
	n1.engine.mu.RLock()
	var activeConn *peerConn
	if p := n1.engine.peers[peerID]; p != nil {
		activeConn = p.conn
	}
	n1.engine.mu.RUnlock()
	if activeConn == nil {
		t.Fatal("expected active peer connection between n1 and n2")
	}

	// Pause background redial so any unexpected disconnect would stay observable.
	blockDial.Store(true)
	prevInvalid := n1.engine.Stats().InvalidBatches

	n1.engine.deferAheadBatch(peerID, realBatch, store.ErrTooFarAhead)
	n1.engine.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
		return store.Result{}, fmt.Errorf("tx commit: %w", store.ErrCommitUnknown)
	}

	n1.engine.retryDeferredBatches(t.Context())

	n1.engine.mu.RLock()
	deferredLeft := len(n1.engine.deferred)
	invalidOriginsCount := len(n1.engine.invalidOrigins)
	curConn := n1.engine.peers[peerID].conn
	n1.engine.mu.RUnlock()

	if deferredLeft != 1 {
		t.Fatalf("after ErrCommitUnknown: deferred left = %d, want 1", deferredLeft)
	}
	if got := n1.engine.Stats().InvalidBatches; got != prevInvalid {
		t.Fatalf("after ErrCommitUnknown: invalidBatches = %d, want %d", got, prevInvalid)
	}
	if invalidOriginsCount != 0 || hasWarningCode(n1.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("after ErrCommitUnknown: unexpected WarningIncompatibleVersion (invalidOrigins=%d warnings=%+v)",
			invalidOriginsCount, n1.engine.Status().Warnings)
	}
	if activeConn.ctx.Err() != nil || curConn != activeConn {
		t.Fatalf("after ErrCommitUnknown: healthy peer connection closed or detached (ctxErr=%v sameConn=%v)",
			activeConn.ctx.Err(), curConn == activeConn)
	}
	if _, err := n1.store.Item(t.Context(), store.ZoneKey(zName)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after ErrCommitUnknown: zone unexpectedly applied (err=%v)", err)
	}

	// Once ErrCommitUnknown clears, the next retry applies the deferred batch cleanly.
	n1.engine.applyBatchFn = nil
	n1.engine.retryDeferredBatches(t.Context())

	n1.engine.mu.RLock()
	deferredLeft = len(n1.engine.deferred)
	curConn = n1.engine.peers[peerID].conn
	n1.engine.mu.RUnlock()

	if deferredLeft != 0 {
		t.Fatalf("after ErrCommitUnknown recovery: deferred left = %d, want 0", deferredLeft)
	}
	if got := n1.engine.Stats().InvalidBatches; got != prevInvalid {
		t.Fatalf("after ErrCommitUnknown recovery: invalidBatches = %d, want %d", got, prevInvalid)
	}
	if hasWarningCode(n1.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("after ErrCommitUnknown recovery: unexpected WarningIncompatibleVersion (%+v)", n1.engine.Status().Warnings)
	}
	if hasWarningCode(n1.engine.Status().Warnings, WarningClockSkew) {
		t.Fatalf("after ErrCommitUnknown recovery: WarningClockSkew still present (%+v)", n1.engine.Status().Warnings)
	}
	if activeConn.ctx.Err() != nil || curConn != activeConn {
		t.Fatalf("after ErrCommitUnknown recovery: peer connection closed (ctxErr=%v sameConn=%v)",
			activeConn.ctx.Err(), curConn == activeConn)
	}
	if _, err := n1.store.Item(t.Context(), store.ZoneKey(zName)); err != nil {
		t.Fatalf("after ErrCommitUnknown recovery: expected deferred zone applied, got err=%v", err)
	}
}

func TestRetryDeferredBatchesLocalErrorsKeepBatchAndPeerConn(t *testing.T) {
	cases := []struct {
		name     string
		applyErr error
	}{
		{
			name:     "ErrCorrupt",
			applyErr: fmt.Errorf("sqlite page corrupt: %w", store.ErrCorrupt),
		},
		{
			name:     "GenericLocalError",
			applyErr: errors.New("unexpected local database error"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var blockDial atomic.Bool
			dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
				if blockDial.Load() {
					return nil, errors.New("dial paused for local deferred error test")
				}
				var d net.Dialer
				return d.DialContext(ctx, network, address)
			}

			n1 := startTestNode(t, nodeConfig{
				name:          "n1",
				newGroup:      true,
				dialContext:   dialFn,
				deferredRetry: time.Hour,
			})
			n2 := startTestNode(t, nodeConfig{
				name:          "n2",
				peers:         []string{n1.engine.Addr()},
				dialContext:   dialFn,
				deferredRetry: time.Hour,
			})
			waitAllSynchronized(t, 6*time.Second, n1, n2)

			peerID := n2.store.ServerID()
			n1.engine.mu.RLock()
			var activeConn *peerConn
			if p := n1.engine.peers[peerID]; p != nil {
				activeConn = p.conn
			}
			n1.engine.mu.RUnlock()
			if activeConn == nil {
				t.Fatal("expected active peer connection between n1 and n2")
			}

			blockDial.Store(true)
			prevInvalid := n1.engine.Stats().InvalidBatches
			prevDup := n1.engine.Stats().DuplicateIdentities

			localBatch := store.Batch{Origin: peerID, Seq: 888}
			n1.engine.deferAheadBatch(peerID, localBatch, store.ErrTooFarAhead)
			n1.engine.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
				return store.Result{}, tc.applyErr
			}

			n1.engine.retryDeferredBatches(t.Context())
			n1.engine.applyBatchFn = nil

			n1.engine.mu.RLock()
			deferredLeft := len(n1.engine.deferred)
			invalidOriginsCount := len(n1.engine.invalidOrigins)
			_, hasPeerDupWarn := n1.engine.peers[peerID].warnings[WarningDuplicateIdentity]
			curConn := n1.engine.peers[peerID].conn
			n1.engine.mu.RUnlock()

			if deferredLeft != 1 {
				t.Fatalf("local error %s: deferred left = %d, want 1 (must retain batch)", tc.name, deferredLeft)
			}
			if got := n1.engine.Stats().InvalidBatches; got != prevInvalid {
				t.Fatalf("local error %s: invalidBatches = %d, want %d (must not increment)", tc.name, got, prevInvalid)
			}
			if got := n1.engine.Stats().DuplicateIdentities; got != prevDup {
				t.Fatalf("local error %s: duplicateIdentities = %d, want %d", tc.name, got, prevDup)
			}
			if hasPeerDupWarn || invalidOriginsCount != 0 || hasWarningCode(n1.engine.Status().Warnings, WarningIncompatibleVersion) {
				t.Fatalf("local error %s: unexpected peer/incompatible warning (dup=%v invalidOrigins=%d warnings=%+v)",
					tc.name, hasPeerDupWarn, invalidOriginsCount, n1.engine.Status().Warnings)
			}
			if activeConn.ctx.Err() != nil || curConn != activeConn {
				t.Fatalf("local error %s: healthy peer connection closed or detached (ctxErr=%v sameConn=%v)",
					tc.name, activeConn.ctx.Err(), curConn == activeConn)
			}

			// Defense in depth: calling handleDeferredApplyError directly with a local error
			// also does not blame or disconnect the peer.
			n1.engine.handleDeferredApplyError(deferredBatch{peerID: peerID, batch: localBatch}, tc.applyErr, activeConn)
			if got := n1.engine.Stats().InvalidBatches; got != prevInvalid {
				t.Fatalf("direct handleDeferredApplyError(%s): invalidBatches = %d, want %d", tc.name, got, prevInvalid)
			}
			if hasWarningCode(n1.engine.Status().Warnings, WarningIncompatibleVersion) {
				t.Fatalf("direct handleDeferredApplyError(%s): unexpected WarningIncompatibleVersion (%+v)", tc.name, n1.engine.Status().Warnings)
			}
			if activeConn.ctx.Err() != nil {
				t.Fatalf("direct handleDeferredApplyError(%s): closed healthy peer connection", tc.name)
			}
		})
	}

	// Verify local error emits a warning log.
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var logBuf bytes.Buffer
	logger, err := ulog.New(ulog.Options{
		Server:  "srv-local-err",
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Shutdown(context.Background()) })

	eng, err := New(Options{
		Store:       st,
		Logger:      logger,
		ServerName:  "srv-local-err",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}
	peerID := store.ServerID(0x2233445566778899)
	eng.deferAheadBatch(peerID, store.Batch{Origin: peerID, Seq: 42}, store.ErrTooFarAhead)
	eng.applyBatchFn = func(context.Context, store.Batch) (store.Result, error) {
		return store.Result{}, store.ErrCorrupt
	}
	eng.retryDeferredBatches(t.Context())
	if err := logger.Shutdown(t.Context()); err != nil {
		t.Fatalf("logger shutdown: %v", err)
	}
	if !strings.Contains(logBuf.String(), "local error retrying deferred batch") {
		t.Fatalf("expected warning log for local deferred error, got: %s", logBuf.String())
	}
}

func TestRetryDeferredBatchesClearsClockSkewOnOverwrittenPeer(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(t0)

	stA, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stA.Close() })
	stOrigin, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stOrigin.Close() })

	zName := mustName(t, "deferred-overwrite-peer.test.")
	if _, err := stOrigin.Commit(t.Context(), store.Edit{
		Author: "alice",
		Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(zName), Value: store.Value{Data: json.RawMessage(`{}`)}},
			{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "deferred-overwrite-peer.test.", dns.TypeSOA, 3600, "ns1.deferred-overwrite-peer.test. hostmaster.deferred-overwrite-peer.test. 0 7200 3600 1209600 300")}},
			{Key: store.RRsetKey(zName, zName, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "deferred-overwrite-peer.test.", dns.TypeNS, 3600, "ns1.deferred-overwrite-peer.test.")}},
		},
	}); err != nil {
		t.Fatalf("commit zone on origin: %v", err)
	}
	batches, err := stOrigin.Batches(t.Context(), stOrigin.ServerID(), 0, 10)
	if err != nil || len(batches) == 0 {
		t.Fatalf("read batches: err=%v len=%d", err, len(batches))
	}
	b := batches[0]

	eng, err := New(Options{
		Store:              stA,
		ServerName:         "srv-overwrite",
		NewGroup:           true,
		GroupSecret:        testSecretA,
		ClockSkewThreshold: 10 * time.Second,
		Now:                clk.now,
		Running:            clk.run,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerX := store.ServerID(0x1111111111111111)
	peerY := store.ServerID(0x2222222222222222)
	key := sentBatchKey{origin: b.Origin, seq: b.Seq}

	// Case 1: Peer Y overwrites e.deferred[key].peerID during applyDeferredBatch;
	// WarningClockSkew must be cleared on BOTH peerX and peerY (and globally).
	eng.deferAheadBatch(peerX, b, store.ErrTooFarAhead)
	eng.applyBatchFn = func(ctx context.Context, batch store.Batch) (store.Result, error) {
		eng.deferAheadBatch(peerY, batch, store.ErrTooFarAhead)
		eng.mu.RLock()
		cur := eng.deferred[key]
		_, yWarnDuring := eng.peers[peerY].warnings[WarningClockSkew]
		eng.mu.RUnlock()
		if cur.peerID != peerY || !yWarnDuring {
			t.Errorf("expected peerY to overwrite deferred entry during retry (peerID=%s yWarn=%v)", cur.peerID, yWarnDuring)
		}
		return stA.Apply(ctx, batch)
	}
	eng.retryDeferredBatches(t.Context())
	eng.applyBatchFn = nil

	eng.mu.RLock()
	deferredLeft := len(eng.deferred)
	_, xHasWarn := eng.peers[peerX].warnings[WarningClockSkew]
	_, yHasWarn := eng.peers[peerY].warnings[WarningClockSkew]
	_, globalHasWarn := eng.globalWarnings[WarningClockSkew]
	eng.mu.RUnlock()

	if deferredLeft != 0 {
		t.Fatalf("case 1: deferred left = %d, want 0", deferredLeft)
	}
	if xHasWarn || yHasWarn || globalHasWarn || hasWarningCode(eng.Status().Warnings, WarningClockSkew) {
		t.Fatalf("case 1: WarningClockSkew leaked after peer overwrite (x=%v y=%v global=%v status=%+v)",
			xHasWarn, yHasWarn, globalHasWarn, eng.Status().Warnings)
	}

	// Case 2: Peer Y still has another deferred batch b2 -> peerX clears, peerY keeps WarningClockSkew.
	b2 := store.Batch{Origin: b.Origin, Seq: b.Seq + 1}
	eng.deferAheadBatch(peerX, b, store.ErrTooFarAhead)
	eng.deferAheadBatch(peerY, b2, store.ErrTooFarAhead)
	eng.applyBatchFn = func(ctx context.Context, batch store.Batch) (store.Result, error) {
		if batch.Seq == b2.Seq {
			return store.Result{}, store.ErrTooFarAhead
		}
		eng.deferAheadBatch(peerY, batch, store.ErrTooFarAhead)
		return stA.Apply(ctx, batch)
	}
	eng.retryDeferredBatches(t.Context())
	eng.applyBatchFn = nil

	eng.mu.RLock()
	_, xHasWarn = eng.peers[peerX].warnings[WarningClockSkew]
	_, yHasWarn = eng.peers[peerY].warnings[WarningClockSkew]
	deferredLeft = len(eng.deferred)
	delete(eng.deferred, sentBatchKey{origin: b2.Origin, seq: b2.Seq})
	delete(eng.peers[peerY].warnings, WarningClockSkew)
	delete(eng.globalWarnings, WarningClockSkew)
	eng.mu.RUnlock()

	if deferredLeft != 1 || xHasWarn || !yHasWarn {
		t.Fatalf("case 2: got (deferred=%d xWarn=%v yWarn=%v), want (1, false, true)", deferredLeft, xHasWarn, yHasWarn)
	}

	// Case 3: Peer Y has active clock skew (+60s) -> peerX clears, peerY restores its clockSkewDetail.
	eng.checkClockSkew(peerY, "peer-y", t0.Add(60*time.Second).UnixMilli())
	eng.deferAheadBatch(peerX, b, store.ErrTooFarAhead)
	eng.applyBatchFn = func(ctx context.Context, batch store.Batch) (store.Result, error) {
		eng.deferAheadBatch(peerY, batch, store.ErrTooFarAhead)
		return stA.Apply(ctx, batch)
	}
	eng.retryDeferredBatches(t.Context())
	eng.applyBatchFn = nil

	eng.mu.RLock()
	_, xHasWarn = eng.peers[peerX].warnings[WarningClockSkew]
	yDetail, yHasWarn := eng.peers[peerY].warnings[WarningClockSkew]
	eng.mu.RUnlock()
	if xHasWarn || !yHasWarn || !strings.Contains(yDetail, "60 seconds ahead") {
		t.Fatalf("case 3: got (xWarn=%v yWarn=%v yDetail=%q), want (false, true, contains '60 seconds ahead')",
			xHasWarn, yHasWarn, yDetail)
	}
}

func TestIsPeerRemovedTransientStoreErrorFailSafe(t *testing.T) {
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.InitGroup(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkFirstCopyDone(t.Context()); err != nil {
		t.Fatal(err)
	}

	eng, err := New(Options{
		Store:       st,
		ServerName:  "srv-removed-check",
		NewGroup:    true,
		GroupSecret: testSecretA,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerID := store.ServerID(0xabcdef0123456789)
	eng.mu.Lock()
	eng.localHave[peerID] = 5 // peer previously produced batches (hadBatches == true)
	p := eng.ensurePeerLocked(peerID)
	p.registered = false
	p.removed = false
	eng.mu.Unlock()

	// Transient store.Item errors must fail-safe: return false and never flip removed/registered.
	for _, transientErr := range []error{
		fmt.Errorf("read failed: %w", store.ErrIO),
		context.DeadlineExceeded,
		context.Canceled,
		store.ErrClosed,
	} {
		var calls int
		eng.storeItemFn = func(context.Context, store.Key) (store.Item, error) {
			calls++
			return store.Item{}, transientErr
		}
		if eng.isPeerRemoved(t.Context(), peerID, false) {
			t.Fatalf("isPeerRemoved returned true on transient store error %v, want false", transientErr)
		}
		if calls != 1 {
			t.Fatalf("expected storeItemFn called once for %v, got %d", transientErr, calls)
		}
		eng.mu.RLock()
		gotRemoved := eng.peers[peerID].removed
		gotRegistered := eng.peers[peerID].registered
		eng.mu.RUnlock()
		if gotRemoved || gotRegistered {
			t.Fatalf("after transient error %v: peer flags mutated (removed=%v registered=%v), want (false, false)",
				transientErr, gotRemoved, gotRegistered)
		}
	}

	// Same fail-safe check when no peerRecord exists in e.peers yet: must not create a removed record.
	unknownPeerID := store.ServerID(0x1122334455667788)
	eng.mu.Lock()
	eng.localHave[unknownPeerID] = 3
	eng.mu.Unlock()
	var unknownCalls int
	eng.storeItemFn = func(context.Context, store.Key) (store.Item, error) {
		unknownCalls++
		return store.Item{}, store.ErrIO
	}
	if eng.isPeerRemoved(t.Context(), unknownPeerID, false) {
		t.Fatal("isPeerRemoved returned true for unknownPeerID on ErrIO, want false")
	}
	if unknownCalls != 1 {
		t.Fatalf("expected storeItemFn called once for unknownPeerID, got %d", unknownCalls)
	}
	eng.mu.RLock()
	_, created := eng.peers[unknownPeerID]
	eng.mu.RUnlock()
	if created {
		t.Fatal("isPeerRemoved created e.peers entry on transient ErrIO")
	}

	// Real store.ErrNotFound (with hadBatches == true and !peerWaiting) still marks the peer removed.
	eng.storeItemFn = nil
	if !eng.isPeerRemoved(t.Context(), peerID, false) {
		t.Fatal("isPeerRemoved returned false on real store.ErrNotFound with prior batches, want true")
	}
	eng.mu.RLock()
	gotRemoved := eng.peers[peerID].removed
	gotRegistered := eng.peers[peerID].registered
	eng.mu.RUnlock()
	if !gotRemoved || gotRegistered {
		t.Fatalf("after real ErrNotFound: removed=%v registered=%v, want (true, false)", gotRemoved, gotRegistered)
	}
}

func TestFilterUnknownBatchesVersionCheckAndDuplicateDetection(t *testing.T) {
	t.Run("stored_third_party_conflict_and_identical_relay", func(t *testing.T) {
		nA := startTestNode(t, nodeConfig{name: "nA", newGroup: true})
		nB := startTestNode(t, nodeConfig{name: "nB", peers: []string{nA.engine.Addr()}})
		nC := startTestNode(t, nodeConfig{name: "nC", peers: []string{nA.engine.Addr()}})
		waitAllSynchronized(t, 6*time.Second, nA, nB, nC)

		// Produce two third-party batches on nC and sync them across the mesh.
		nC.createZone("conflict039.example.")
		nC.putA("conflict039.example.", "www.conflict039.example.", "192.0.2.10")
		waitAllSynchronized(t, 6*time.Second, nA, nB, nC)

		cID := nC.store.ServerID()
		cBatches, err := nC.store.Batches(t.Context(), cID, 0, 20)
		if err != nil || len(cBatches) < 2 {
			t.Fatalf("read nC batches: len=%d err=%v", len(cBatches), err)
		}
		knownBatch := cBatches[len(cBatches)-1]
		bID := nB.store.ServerID()

		// Stop all engines so every peerConn applyLoop and subscribeLoop finishes before mutating
		// white-box test hooks (applyBatchesFn/knownBatchesFn), keeping stores and localHave intact.
		for _, node := range []*testNode{nA, nB, nC} {
			if err := node.engine.Stop(t.Context()); err != nil {
				t.Fatalf("stop %s engine: %v", node.name, err)
			}
		}

		// Precondition: nA knows knownBatch (Seq <= localHave[nC]) with missingItems==0 && missingRes==0.
		nA.engine.mu.RLock()
		localHaveC := nA.engine.localHave[cID]
		missItems, missRes := nA.engine.missingItems, nA.engine.missingRes
		nA.engine.mu.RUnlock()
		if localHaveC < knownBatch.Seq || missItems != 0 || missRes != 0 {
			t.Fatalf("precondition failed: localHave[C]=%d known.Seq=%d miss=(%d,%d)",
				localHaveC, knownBatch.Seq, missItems, missRes)
		}

		p1, p2 := net.Pipe()
		defer func() { _ = p2.Close() }()
		pc := newPeerConn(nA.engine, p1, tls.Client(p1, clientTLSConfig(nA.engine.cert)), true, "", bID, ProtocolVersion, secretDigest{}, false)
		// Detach pc.ctx from the stopped engine's canceled context.
		pc.cancel()
		pcCtx, pcCancel := context.WithCancel(t.Context())
		defer pcCancel()
		pc.ctx, pc.cancel = pcCtx, pcCancel
		defer pc.close()

		// 1. Identical relay (same Origin, Seq, Version) MUST be skipped without calling ApplyBatches!
		var applyCalls atomic.Int32
		nA.engine.applyBatchesFn = func(ctx context.Context, batches []store.Batch) ([]store.Result, error) {
			applyCalls.Add(1)
			return nA.store.ApplyBatches(ctx, batches)
		}
		prevInvalid := nA.engine.Stats().InvalidBatches
		prevDup := nA.engine.Stats().DuplicateIdentities

		pc.applyBatches([]store.Batch{knownBatch})

		if got := applyCalls.Load(); got != 0 {
			t.Fatalf("identical relay called ApplyBatches %d times, want 0 (must skip without writer contention)", got)
		}
		if nA.engine.Stats().InvalidBatches != prevInvalid || nA.engine.Stats().DuplicateIdentities != prevDup {
			t.Fatalf("identical relay unexpectedly raised errors: stats=%+v", nA.engine.Stats())
		}

		// 2. Conflicting third-party batch (same Origin != selfID, same Seq <= localHave[Origin],
		//    divergent Version, missingItems==0 && missingRes==0) MUST reach ApplyBatches, trigger
		//    ErrSequence, increment InvalidBatches & DuplicateIdentities, and raise WarningDuplicateIdentity!
		conflicting := knownBatch
		conflicting.Version.Time += 100
		conflicting.Changes = slices.Clone(knownBatch.Changes)
		for i := range conflicting.Changes {
			if conflicting.Changes[i].Created.Zone == knownBatch.Version {
				conflicting.Changes[i].Created.Zone = conflicting.Version
			}
			if conflicting.Changes[i].Created.Account == knownBatch.Version {
				conflicting.Changes[i].Created.Account = conflicting.Version
			}
		}

		pc.applyBatches([]store.Batch{conflicting})

		if got := applyCalls.Load(); got != 1 {
			t.Fatalf("conflicting batch ApplyBatches calls = %d, want 1", got)
		}
		if got := nA.engine.Stats().InvalidBatches; got != prevInvalid+1 {
			t.Fatalf("InvalidBatches = %d, want %d (+1)", got, prevInvalid+1)
		}
		if got := nA.engine.Stats().DuplicateIdentities; got != prevDup+1 {
			t.Fatalf("DuplicateIdentities = %d, want %d (+1)", got, prevDup+1)
		}
		if !hasWarningCode(nA.engine.Status().Warnings, WarningDuplicateIdentity) {
			t.Fatalf("expected WarningDuplicateIdentity in Engine.Status().Warnings, got %+v", nA.engine.Status().Warnings)
		}

		// 3. Mixed group [knownBatch, conflicting]: knownBatch is skipped while ONLY conflicting is forwarded!
		var forwarded [][]store.Batch
		nA.engine.applyBatchesFn = func(ctx context.Context, batches []store.Batch) ([]store.Result, error) {
			forwarded = append(forwarded, slices.Clone(batches))
			return nA.store.ApplyBatches(ctx, batches)
		}
		pc.applyBatches([]store.Batch{knownBatch, conflicting})
		if len(forwarded) != 1 || len(forwarded[0]) != 1 || forwarded[0][0].Version != conflicting.Version {
			t.Fatalf("mixed group forwarded %+v, want only conflicting batch", forwarded)
		}
		if got := nA.engine.Stats().InvalidBatches; got != prevInvalid+2 {
			t.Fatalf("mixed group InvalidBatches = %d, want %d", got, prevInvalid+2)
		}

		// 4. Fail-safe on KnownBatches read error & empty group handling.
		nA.engine.applyBatchesFn = nil
		if toApply, skipped := nA.engine.filterUnknownBatches(t.Context(), nil); toApply != nil || skipped != nil {
			t.Fatalf("filterUnknownBatches(nil) = (%v, %v), want (nil, nil)", toApply, skipped)
		}
		nA.engine.knownBatchesFn = func(context.Context, []store.BatchInfo) ([]bool, error) {
			return nil, store.ErrIO
		}
		toApply, skipped := nA.engine.filterUnknownBatches(t.Context(), []store.Batch{knownBatch})
		nA.engine.knownBatchesFn = nil
		if len(toApply) != 1 || len(skipped) != 0 {
			t.Fatalf("fail-safe on KnownBatches error: toApply=%d skipped=%d, want (1, 0)", len(toApply), len(skipped))
		}
	})

	t.Run("purged_third_party_monotonicity_violation_detected", func(t *testing.T) {
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clk := newTestClock(baseTime)

		// Standalone third-party origin produces 3 batches:
		//   seq 1: zone creation (90d zone history)
		//   seq 2: account creation (7d sync_min, purged first!)
		//   seq 3: zone RRset update (90d zone history)
		originStore, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = originStore.Close() }()
		originStore.SetClocks(clk.now, clk.run)
		gid, err := originStore.InitGroup(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := originStore.MarkFirstCopyDone(t.Context()); err != nil {
			t.Fatal(err)
		}

		z := mustName(t, "purged039.example.")
		if _, err := originStore.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: store.ZoneKey(z), Value: store.Value{Data: json.RawMessage(`{}`)}},
				{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: mustRRset(t, "purged039.example.", dns.TypeSOA, 3600, "ns1.purged039.example. hostmaster.purged039.example. 1 3600 600 86400 300")}},
				{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: mustRRset(t, "purged039.example.", dns.TypeNS, 3600, "ns1.purged039.example.")}},
			},
		}); err != nil {
			t.Fatalf("commit seq 1: %v", err)
		}
		clk.advance(2 * time.Second)
		if _, err := originStore.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:     store.Key{Kind: store.KindAccount, Account: "purged-acc"},
				Value:   store.Value{Data: json.RawMessage(`{"role":"viewer"}`)},
				Private: store.Private("pw-purged-2"),
			}},
		}); err != nil {
			t.Fatalf("commit seq 2: %v", err)
		}
		clk.advance(2 * time.Second)
		if _, err := originStore.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:   store.RRsetKey(z, mustName(t, "www.purged039.example."), dns.TypeA),
				Value: store.Value{RRset: mustRRset(t, "www.purged039.example.", dns.TypeA, 300, "192.0.2.30")},
			}},
		}); err != nil {
			t.Fatalf("commit seq 3: %v", err)
		}

		origID := originStore.ServerID()
		origBatches, err := originStore.Batches(t.Context(), origID, 0, 10)
		if err != nil || len(origBatches) != 3 {
			t.Fatalf("origin batches: len=%d err=%v", len(origBatches), err)
		}
		b1, b2, b3 := origBatches[0], origBatches[1], origBatches[2]

		// Receiver applies all 3 batches, then advances 8 days and runs Purge so seq 2 is purged
		// while seq 1 and seq 3 remain and origin[origID].have stays 3.
		recvStore, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = recvStore.Close() }()
		recvStore.SetClocks(clk.now, clk.run)
		if _, err := recvStore.InitGroup(t.Context(), gid); err != nil {
			t.Fatal(err)
		}
		if err := recvStore.MarkFirstCopyDone(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := recvStore.ApplyBatches(t.Context(), origBatches); err != nil {
			t.Fatalf("apply origin batches on receiver: %v", err)
		}

		clk.advance(store.DefaultRetentionSyncMin + 24*time.Hour)
		if _, err := recvStore.Purge(t.Context(), store.RetentionOptions{}); err != nil {
			t.Fatalf("Purge receiver: %v", err)
		}
		remaining, err := recvStore.Batches(t.Context(), origID, 0, 10)
		if err != nil || len(remaining) != 2 || remaining[0].Seq != 1 || remaining[1].Seq != 3 {
			t.Fatalf("expected purged gap [1, 3], got %d batches: %+v (err=%v)", len(remaining), remaining, err)
		}

		recvEng, err := New(Options{
			Store:        recvStore,
			ServerName:   "recv-purged",
			Listen:       "127.0.0.1:0",
			GroupSecret:  testSecretA,
			Now:          clk.now,
			Running:      clk.run,
			PingInterval: 80 * time.Millisecond,
			ReconnectMin: 40 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := recvEng.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := recvEng.Stop(t.Context()); err != nil {
			t.Fatalf("stop recvEng: %v", err)
		}

		p1, p2 := net.Pipe()
		defer func() { _ = p2.Close() }()
		pc := newPeerConn(recvEng, p1, tls.Client(p1, clientTLSConfig(recvEng.cert)), true, "", 0x7777, ProtocolVersion, secretDigest{}, false)
		pc.cancel()
		pcCtx, pcCancel := context.WithCancel(t.Context())
		defer pcCancel()
		pc.ctx, pc.cancel = pcCtx, pcCancel
		defer pc.close()

		// 1. Original seq 2 (V1 < V2 < V3) is monotonically compatible -> skipped without ApplyBatches!
		var applyCalls atomic.Int32
		recvEng.applyBatchesFn = func(ctx context.Context, batches []store.Batch) ([]store.Result, error) {
			applyCalls.Add(1)
			return recvStore.ApplyBatches(ctx, batches)
		}
		pc.applyBatches([]store.Batch{b2})
		if got := applyCalls.Load(); got != 0 {
			t.Fatalf("compatible purged batch called ApplyBatches %d times, want 0", got)
		}

		// 2. Purged seq 2 with Version <= V1 (violates before neighbor) -> forwarded and triggers ErrSequence!
		badBefore := b2
		badBefore.Version = b1.Version
		badBefore.Changes = slices.Clone(b2.Changes)
		for i := range badBefore.Changes {
			badBefore.Changes[i].Created.Account = badBefore.Version
		}
		pc.applyBatches([]store.Batch{badBefore})
		if got := applyCalls.Load(); got != 1 {
			t.Fatalf("purged before-violation ApplyBatches calls = %d, want 1", got)
		}
		if recvEng.Stats().InvalidBatches != 1 || recvEng.Stats().DuplicateIdentities != 1 {
			t.Fatalf("purged before-violation stats = %+v, want InvalidBatches=1 DuplicateIdentities=1", recvEng.Stats())
		}
		if !hasWarningCode(recvEng.Status().Warnings, WarningDuplicateIdentity) {
			t.Fatalf("expected WarningDuplicateIdentity on purged before-violation, got %+v", recvEng.Status().Warnings)
		}

		// 3. Purged seq 2 with Version >= V3 (violates after neighbor) -> forwarded and triggers ErrSequence!
		badAfter := b2
		badAfter.Version = b3.Version
		badAfter.Changes = slices.Clone(b2.Changes)
		for i := range badAfter.Changes {
			badAfter.Changes[i].Created.Account = badAfter.Version
		}
		pc.applyBatches([]store.Batch{badAfter})
		if got := applyCalls.Load(); got != 2 {
			t.Fatalf("purged after-violation ApplyBatches calls = %d, want 2", got)
		}
		if recvEng.Stats().InvalidBatches != 2 || recvEng.Stats().DuplicateIdentities != 2 {
			t.Fatalf("purged after-violation stats = %+v, want InvalidBatches=2 DuplicateIdentities=2", recvEng.Stats())
		}
	})

	t.Run("task_168_missing_private_preservation", func(t *testing.T) {
		nA := startTestNode(t, nodeConfig{name: "nA-priv", newGroup: true})
		nB := startTestNode(t, nodeConfig{name: "nB-priv", peers: []string{nA.engine.Addr()}})
		waitAllSynchronized(t, 6*time.Second, nA, nB)

		// Commit an account with a private part on nB and sync to nA.
		if _, err := nB.store.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{{
				Key:     store.Key{Kind: store.KindAccount, Account: "priv-user"},
				Value:   store.Value{Data: json.RawMessage(`{"role":"viewer"}`)},
				Private: store.Private("secret-168"),
			}},
		}); err != nil {
			t.Fatalf("commit account on nB: %v", err)
		}
		waitAllSynchronized(t, 6*time.Second, nA, nB)

		// Stop both engines so subscribeLoop cannot run refreshLocalSummary concurrently
		// with the manual missingItems/missingRes overrides below.
		for _, node := range []*testNode{nA, nB} {
			if err := node.engine.Stop(t.Context()); err != nil {
				t.Fatalf("stop %s engine: %v", node.name, err)
			}
		}

		bID := nB.store.ServerID()
		bBatches, err := nB.store.Batches(t.Context(), bID, 0, 20)
		if err != nil || len(bBatches) == 0 {
			t.Fatalf("read nB batches: len=%d err=%v", len(bBatches), err)
		}
		privBatch := bBatches[len(bBatches)-1]
		if !batchHasPrivate(privBatch) {
			t.Fatal("expected privBatch to carry a private part")
		}
		noPrivBatch := privBatch
		noPrivBatch.Changes = slices.Clone(privBatch.Changes)
		for i := range noPrivBatch.Changes {
			noPrivBatch.Changes[i].Private = nil
			noPrivBatch.Changes[i].PrivateOmitted = true
		}

		// With missingItems == 0 && missingRes == 1 (task 168), known batch carrying private
		// MUST NOT be skipped, while known batch without private (same Version) IS skipped,
		// and conflicting batch without private (divergent Version) MUST NOT be skipped.
		nA.engine.mu.Lock()
		nA.engine.missingItems = 0
		nA.engine.missingRes = 1
		nA.engine.mu.Unlock()

		toApply, skipped := nA.engine.filterUnknownBatches(t.Context(), []store.Batch{privBatch})
		if len(toApply) != 1 || len(skipped) != 0 {
			t.Fatalf("missingRes=1 with private: toApply=%d skipped=%d, want (1, 0)", len(toApply), len(skipped))
		}

		toApply, skipped = nA.engine.filterUnknownBatches(t.Context(), []store.Batch{noPrivBatch})
		if len(toApply) != 0 || len(skipped) != 1 {
			t.Fatalf("missingRes=1 without private (matching version): toApply=%d skipped=%d, want (0, 1)", len(toApply), len(skipped))
		}

		conflictNoPriv := noPrivBatch
		conflictNoPriv.Version.Time += 50
		toApply, skipped = nA.engine.filterUnknownBatches(t.Context(), []store.Batch{conflictNoPriv})
		if len(toApply) != 1 || len(skipped) != 0 {
			t.Fatalf("missingRes=1 without private (conflicting version): toApply=%d skipped=%d, want (1, 0)", len(toApply), len(skipped))
		}

		// Same check for missingItems == 1 && missingRes == 0.
		nA.engine.mu.Lock()
		nA.engine.missingItems = 1
		nA.engine.missingRes = 0
		nA.engine.mu.Unlock()
		toApply, skipped = nA.engine.filterUnknownBatches(t.Context(), []store.Batch{privBatch})
		if len(toApply) != 1 || len(skipped) != 0 {
			t.Fatalf("missingItems=1 with private: toApply=%d skipped=%d, want (1, 0)", len(toApply), len(skipped))
		}
	})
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

// TestAudit035ConcurrentRRsetMetaAndZoneOptionsConvergence verifies that per-RRset metadata
// (disabled, comment, expires_at, weights) synchronizes per KindRRset (D-0008) so concurrent
// partitioned edits to different RRsets, PurgeExpiredRRsets, and KindZone transfer options
// converge with zero lost updates.
func TestAudit035ConcurrentRRsetMetaAndZoneOptionsConvergence(t *testing.T) {
	ctx := t.Context()
	netSim := newPartitionNet(0)
	n1 := startTestNode(t, nodeConfig{name: "n1", newGroup: true, dialContext: netSim.dialerFor("n1")})
	netSim.register("n1", n1.engine.Addr())
	n2 := startTestNode(t, nodeConfig{name: "n2", peers: []string{n1.engine.Addr()}, dialContext: netSim.dialerFor("n2")})
	netSim.register("n2", n2.engine.Addr())
	waitAllSynchronized(t, 6*time.Second, n1, n2)

	zone := mustName(t, "meta-sync.example.")
	xName := mustName(t, "x.meta-sync.example.")
	yName := mustName(t, "y.meta-sync.example.")
	zName := mustName(t, "z.meta-sync.example.")
	n1.createZone("meta-sync.example.")

	xRR, err := dns.ParseRRset(xName, dns.TypeA, 300, []string{"192.0.2.1"}, zone)
	if err != nil {
		t.Fatal(err)
	}
	yRR, err := dns.ParseRRset(yName, dns.TypeA, 300, []string{"192.0.2.10", "192.0.2.11"}, zone)
	if err != nil {
		t.Fatal(err)
	}
	zRR, err := dns.ParseRRset(zName, dns.TypeA, 60, []string{"192.0.2.99"}, zone)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := n1.store.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{
		{EditItem: store.EditItem{Key: store.RRsetKey(zone, xName, dns.TypeA), Value: store.Value{RRset: &xRR}}},
		{EditItem: store.EditItem{Key: store.RRsetKey(zone, yName, dns.TypeA), Value: store.Value{RRset: &yRR}}},
		{
			EditItem: store.EditItem{Key: store.RRsetKey(zone, zName, dns.TypeA), Value: store.Value{RRset: &zRR}},
			Meta:     &store.RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &past},
		},
	}, nil, nil); err != nil {
		t.Fatalf("seed RRsets: %v", err)
	}
	waitAllSynchronized(t, 6*time.Second, n1, n2)

	// Partition n1 and n2 and perform conflicting-under-KindZone edits concurrently.
	netSim.setIsolated("n2", true)
	waitFor(t, 5*time.Second, "n2 isolated", func() bool { return n2.engine.Status().State == StateIsolated })

	// Node 1: disable x with comment AND set allow_transfer on KindZone.
	xItem1, err := n1.store.Item(ctx, store.RRsetKey(zone, xName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n1.store.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{{
		EditItem: store.EditItem{Key: xItem1.Key, Base: xItem1.Version, Value: store.Value{RRset: &xRR}},
		Meta:     &store.RRsetMetaPatch{SetDisabled: true, Disabled: true, SetComment: true, Comment: "maint-n1"},
	}}, nil, nil); err != nil {
		t.Fatalf("n1 disable x: %v", err)
	}
	zi1, ok := n1.store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		t.Fatal("n1 zone missing")
	}
	if _, err := n1.store.SetZoneTransferConfig(ctx, store.ZoneTransferChange{
		Zone:   store.ZoneKey(zone),
		Base:   zi1.Version,
		Author: "admin",
		Source: store.SourceAPI,
		Transfer: &store.ZoneTransferConfig{
			AllowTransfer: []store.TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}}},
		},
	}); err != nil {
		t.Fatalf("n1 allow_transfer: %v", err)
	}

	// Node 2 (later wall-clock tick): comment+weight y AND purge expired z.
	time.Sleep(15 * time.Millisecond)
	yItem2, err := n2.store.Item(ctx, store.RRsetKey(zone, yName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n2.store.CommitRRsets(ctx, "admin", store.SourceAPI, false, []store.RRsetEdit{{
		EditItem: store.EditItem{Key: yItem2.Key, Base: yItem2.Version, Value: store.Value{RRset: &yRR}},
		Meta:     &store.RRsetMetaPatch{SetComment: true, Comment: "team-n2", SetWeights: true, Weights: []uint32{3, 7}},
	}}, nil, nil); err != nil {
		t.Fatalf("n2 comment+weight y: %v", err)
	}
	purged, err := n2.store.PurgeExpiredRRsets(ctx, time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC))
	if err != nil || purged != 1 {
		t.Fatalf("n2 PurgeExpiredRRsets: purged=%d err=%v", purged, err)
	}

	// Heal partition and verify 100% convergence without losing any change from either node.
	netSim.setIsolated("n2", false)
	waitAllSynchronized(t, 10*time.Second, n1, n2)

	for _, node := range []*testNode{n1, n2} {
		// 1. x MUST stay disabled (never silently reactivated) and absent from DNS answers.
		gotX, err := node.store.Item(ctx, store.RRsetKey(zone, xName, dns.TypeA))
		if err != nil {
			t.Fatalf("%s missing x: %v", node.name, err)
		}
		if gotX.Value.Meta == nil || !gotX.Value.Meta.Disabled || gotX.Value.Meta.Comment != "maint-n1" {
			t.Fatalf("%s x meta lost: %+v", node.name, gotX.Value.Meta)
		}
		if r := node.store.Zones().Find(zone, dns.TypeA).Lookup(xName, dns.TypeA); r.Kind != dns.NoName {
			t.Fatalf("%s disabled x leaked in DNS answers: %v", node.name, r.Kind)
		}

		// 2. y MUST retain comment + weights + active WeightedPool.
		gotY, err := node.store.Item(ctx, store.RRsetKey(zone, yName, dns.TypeA))
		if err != nil {
			t.Fatalf("%s missing y: %v", node.name, err)
		}
		if gotY.Value.Meta == nil || gotY.Value.Meta.Comment != "team-n2" || !slices.Equal(gotY.Value.Meta.Weights, []uint32{3, 7}) {
			t.Fatalf("%s y meta lost: %+v", node.name, gotY.Value.Meta)
		}
		snap := node.store.ServedSnapshot()
		if pool := snap.WeightedPool(snap.Zones.Find(zone, dns.TypeA), yName, dns.TypeA); pool == nil || pool.TotalWeight() != 10 {
			t.Fatalf("%s y WeightedPool missing or wrong: %v", node.name, pool)
		}

		// 3. z MUST be gone (purged).
		if _, err := node.store.Item(ctx, store.RRsetKey(zone, zName, dns.TypeA)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s expired z still present: %v", node.name, err)
		}

		// 4. KindZone allow_transfer MUST be intact and carry no legacy rrset_meta.
		zItem, err := node.store.Item(ctx, store.ZoneKey(zone))
		if err != nil {
			t.Fatal(err)
		}
		zd := store.ParseZoneData(zItem.Value.Data)
		if zd.Transfer == nil || len(zd.Transfer.AllowTransfer) != 1 || len(zd.Transfer.AllowTransfer[0].CIDRs) != 1 || zd.Transfer.AllowTransfer[0].CIDRs[0] != "192.0.2.0/24" {
			t.Fatalf("%s allow_transfer lost: %+v", node.name, zd.Transfer)
		}
		if len(zd.RRsetMeta) != 0 {
			t.Fatalf("%s KindZone unexpectedly contains rrset_meta: %+v", node.name, zd.RRsetMeta)
		}
	}
}

// Regression for task 038: P2P snapshot streaming exceeding the former 1,024-chunk / 128 MiB
// in-memory cap, aggregate byte caps on outbound/apply queues, and zero leftover staging files.
func TestSyncSnapshotOver1024ChunksAndBackpressure(t *testing.T) {
	t.Run("over_1024_chunks_p2p_stream", func(t *testing.T) {
		ctx := t.Context()
		joiner := startTestNode(t, nodeConfig{name: "joiner-1200", newGroup: false})
		if joiner.store.FirstCopyDone() {
			t.Fatal("joiner must start waiting")
		}

		// Connect an authenticated peer over TLS 1.3 and stream 1,200 real snapshot chunks
		// (above the old 1,024-chunk limit) using production defaults (no maxSnapChunks override).
		peerID := store.ServerID(0x3800000000000001)
		groupID := bytes.Repeat([]byte{0x38}, store.GroupIDSize)
		conn := authenticatedRawClient(t, joiner.engine.Addr())
		defer func() { _ = conn.Close() }()

		helloFrame, err := encodeFrame(msgTypeHello, msgHello{
			ProtocolMin: PreviousProtocolVersion,
			ProtocolMax: ProtocolVersion,
			GroupID:     groupID,
			ServerID:    peerID.String(),
			ServerName:  "big-sender",
			Software:    "0.0.4-test",
			TimeMS:      time.Now().UnixMilli(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(conn, helloFrame); err != nil {
			t.Fatal(err)
		}
		if env, _, err := readFrame(conn); err != nil || env.Type != msgTypeHello {
			t.Fatalf("expected joiner hello, got (%q, %v)", env.Type, err)
		}
		if env, _, err := readFrame(conn); err != nil || env.Type != msgTypeHave {
			t.Fatalf("expected joiner initial have, got (%q, %v)", env.Type, err)
		}

		const totalChunks = 1200
		baseMS := uint64(time.Now().UTC().Add(-time.Minute).UnixMilli())
		zName := mustName(t, "bigsnap.example.")
		zVer := store.Version{Time: baseMS, Server: peerID}
		accKey := store.Key{Kind: store.KindAccount, Account: "snap-admin"}
		tsigKey := store.Key{Kind: store.KindTSIGKey, Zone: zName, Account: "snap-admin", ID: "k-38"}
		soaRR, err := dns.ParseRRset(zName, dns.TypeSOA, 300, []string{"ns1.bigsnap.example. hostmaster.bigsnap.example. 1 3600 600 604800 300"}, zName)
		if err != nil {
			t.Fatal(err)
		}
		nsRR, err := dns.ParseRRset(zName, dns.TypeNS, 300, []string{"ns1.bigsnap.example."}, zName)
		if err != nil {
			t.Fatal(err)
		}

		for i := range totalChunks {
			chunk := store.SnapshotChunk{
				Seq:   i,
				Start: i == 0,
				End:   i == totalChunks-1,
			}
			switch i {
			case 0:
				chunk.Clock = store.Version{Time: baseMS + totalChunks, Server: peerID}
				chunk.Received = map[store.ServerID]uint64{peerID: 1}
				chunk.Items = []store.SnapshotItem{
					{
						Key:          store.ZoneKey(zName),
						Version:      zVer,
						Value:        store.Value{Data: []byte(`{"kind":"primary"}`)},
						Created:      store.Creations{Zone: zVer},
						OwnerCreated: zVer,
						Newest:       store.Version{Time: baseMS + totalChunks, Server: peerID},
					},
					{
						Key:          accKey,
						Version:      zVer,
						Value:        store.Value{Data: []byte(`{"role":"administrator"}`)},
						Private:      store.Private("secret-acc-1200"),
						Created:      store.Creations{Account: zVer},
						OwnerCreated: zVer,
					},
					{
						Key:     tsigKey,
						Version: zVer,
						Value:   store.Value{Data: []byte(`{"alg":"hmac-sha256"}`)},
						Private: store.Private("secret-tsig-1200"),
						Created: store.Creations{Zone: zVer, Account: zVer},
					},
				}
				chunk.RRsets = []store.SnapshotRRset{
					{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Version: zVer, Value: store.Value{RRset: &soaRR}, Created: zVer},
					{Key: store.RRsetKey(zName, zName, dns.TypeNS), Version: zVer, Value: store.Value{RRset: &nsRR}, Created: zVer},
				}
			default:
				rrName := mustName(t, fmt.Sprintf("r%04d.bigsnap.example.", i))
				rrVal, err := dns.ParseRRset(rrName, dns.TypeA, 300, []string{fmt.Sprintf("192.0.2.%d", (i%250)+1)}, zName)
				if err != nil {
					t.Fatal(err)
				}
				val := store.Value{RRset: &rrVal}
				if i == totalChunks-1 {
					val.Meta = &store.RRsetMeta{Comment: "chunk-1199-meta", Disabled: true}
				}
				chunk.RRsets = []store.SnapshotRRset{{
					Key:     store.RRsetKey(zName, rrName, dns.TypeA),
					Version: store.Version{Time: baseMS + uint64(i), Server: peerID},
					Value:   val,
					Created: zVer,
				}}
			}
			raw, err := store.MarshalWireSnapshot(chunk)
			if err != nil {
				t.Fatalf("MarshalWireSnapshot(%d): %v", i, err)
			}
			frame, err := encodeFrame(msgTypeSnapshot, raw)
			clear(raw)
			if err != nil {
				t.Fatalf("encodeFrame(%d): %v", i, err)
			}
			if err := writeAll(conn, frame); err != nil {
				t.Fatalf("writeAll(%d): %v", i, err)
			}
		}

		waitFor(t, 15*time.Second, "joiner imports 1200-chunk snapshot", func() bool {
			return joiner.store.FirstCopyDone() && joiner.engine.Stats().SnapshotsReceived == 1
		})

		if hasWarningCode(joiner.engine.Status().Warnings, WarningSnapshotFailed) {
			t.Fatalf("unexpected snapshot_failed warning after valid 1200-chunk import: %+v", joiner.engine.Status().Warnings)
		}
		lastKey := store.RRsetKey(zName, mustName(t, fmt.Sprintf("r%04d.bigsnap.example.", totalChunks-1)), dns.TypeA)
		lastItem, err := joiner.store.Item(ctx, lastKey)
		if err != nil {
			t.Fatalf("joiner missing final RRset from chunk 1199: %v", err)
		}
		if lastItem.Value.Meta == nil || !lastItem.Value.Meta.Disabled || lastItem.Value.Meta.Comment != "chunk-1199-meta" {
			t.Fatalf("joiner final RRset meta mismatch: %+v", lastItem.Value.Meta)
		}
		priv, err := joiner.store.Private(ctx, tsigKey)
		if err != nil || string(priv.Reveal()) != "secret-tsig-1200" {
			t.Fatalf("joiner TSIG private = (%q, %v), want secret-tsig-1200", priv.Reveal(), err)
		}
		// Ensure staging file in data_dir/tmp was removed after import.
		tmpDir := filepath.Join(joiner.dir, "tmp")
		entries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatalf("read joiner tmp dir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("leftover snapshot staging files in %s: %v", tmpDir, entries)
		}
	})

	t.Run("queue_byte_caps_and_backpressure", func(t *testing.T) {
		n1 := startTestNode(t, nodeConfig{name: "bp-n1", newGroup: true})
		n1.engine.outboundBytesLimit.Store(4096)
		n1.createZone("bp.example.")
		for i := range 25 {
			n1.putA("bp.example.", fmt.Sprintf("h%02d.bp.example.", i), fmt.Sprintf("192.0.2.%d", i+1))
		}

		n2 := startTestNode(t, nodeConfig{
			name:     "bp-n2",
			newGroup: false,
			peers:    []string{n1.engine.Addr()},
		})
		n2.engine.applyBytesLimit.Store(4096)

		waitAllSynchronized(t, 10*time.Second, n1, n2)
		if n1.engine.Stats().SlowPeerDrops != 0 {
			t.Fatalf("healthy backpressured snapshot caused slowPeerDrops = %d, want 0", n1.engine.Stats().SlowPeerDrops)
		}
		// Incremental batches also flow cleanly under tight outbound/apply byte caps.
		for i := range 10 {
			n1.putA("bp.example.", fmt.Sprintf("inc%02d.bp.example.", i), fmt.Sprintf("198.51.100.%d", i+1))
		}
		waitAllSynchronized(t, 8*time.Second, n1, n2)
		if _, err := n2.store.Item(t.Context(), store.RRsetKey(mustName(t, "bp.example."), mustName(t, "inc09.bp.example."), dns.TypeA)); err != nil {
			t.Fatalf("n2 missing incremental RRset under tight queue byte caps: %v", err)
		}

		// Unit check: non-blocking enqueue enforces outboundBytesLimit even when cap(c.out) has room.
		p1, p2 := net.Pipe()
		defer func() { _ = p1.Close(); _ = p2.Close() }()
		_, h, _, _ := n1.engine.secrets.snapshot()
		pc := newPeerConn(n1.engine, p1, tls.Server(p1, serverTLSConfig(n1.engine.cert)), false, "", store.ServerID(0x7777), ProtocolVersion, h, false)
		defer pc.close()
		n1.engine.outboundBytesLimit.Store(256)
		defer func() { n1.engine.outboundBytesLimit.Store(0) }()
		beforeDrops := n1.engine.Stats().SlowPeerDrops
		if !pc.enqueue(make([]byte, 300)) {
			t.Fatal("first frame on empty outbound queue should succeed even when > limit")
		}
		if pc.enqueue(make([]byte, 300)) {
			t.Fatal("second frame exceeding outboundBytesLimit should drop slow peer")
		}
		if n1.engine.Stats().SlowPeerDrops <= beforeDrops {
			t.Fatal("expected SlowPeerDrops increment when outboundBytesLimit is exceeded")
		}
	})
}

// Regression for task 038: snapshot rejection/failure preserves exponential backoff in runDialLoop
// (no 1-second reconnect loop), logs an error on the receiver, surfaces WarningSnapshotFailed in
// Engine.Status().Warnings (without leaking filesystem paths), and clears the warning upon recovery.
func TestSyncSnapshotFailureBackoffLogAndWarning(t *testing.T) {
	ctx := t.Context()

	// Start a controlled TLS peer listener that completes auth+hello+have and serves either
	// an oversized 3-chunk snapshot (triggering rejection against maxSnapChunks=2) or a valid
	// 1-chunk snapshot once recoveryMode is enabled.
	peerID := store.ServerID(0x3800000000000099)
	groupID := bytes.Repeat([]byte{0x99}, store.GroupIDSize)
	cert, err := generateEphemeralCert(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	secrets := newSecretRing(testSecretA, nil)

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var recoveryMode atomic.Bool
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, serverTLSConfig(cert))
				_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
				if err := tc.HandshakeContext(ctx); err != nil {
					return
				}
				ekm, err := exportKeyingMaterial(tc)
				if err != nil {
					return
				}
				authMsg, err := secrets.buildAuth(ekm, roleServer)
				if err != nil {
					return
				}
				if frame, err := encodeFrame(msgTypeAuth, authMsg); err != nil || writeAll(tc, frame) != nil {
					return
				}
				env, _, err := readFrameMax(tc, maxAuthFrameSize)
				if err != nil || env.Type != msgTypeAuth {
					return
				}
				// Read client hello, reply with server hello + have.
				env, _, err = readFrame(tc)
				if err != nil || env.Type != msgTypeHello {
					return
				}
				helloFrame, err := encodeFrame(msgTypeHello, msgHello{
					ProtocolMin: PreviousProtocolVersion,
					ProtocolMax: ProtocolVersion,
					GroupID:     groupID,
					ServerID:    peerID.String(),
					ServerName:  "mock-snap-peer",
					Software:    "0.0.4-test",
					TimeMS:      time.Now().UnixMilli(),
				})
				if err != nil || writeAll(tc, helloFrame) != nil {
					return
				}
				// Wait for joiner's initial have.
				env, _, err = readFrame(tc)
				if err != nil || env.Type != msgTypeHave {
					return
				}
				haveFrame, err := encodeFrame(msgTypeHave, msgHave{
					Summary: map[string]uint64{peerID.String(): 1},
					State:   StateSynchronized,
				})
				if err != nil || writeAll(tc, haveFrame) != nil {
					return
				}
				if !recoveryMode.Load() {
					// Send 3 chunks (exceeds joiner.maxSnapChunks = 2).
					for seq := range 3 {
						raw, _ := store.MarshalWireSnapshot(store.SnapshotChunk{
							Seq:   seq,
							Start: seq == 0,
							End:   seq == 2,
						})
						frame, _ := encodeFrame(msgTypeSnapshot, raw)
						if err := writeAll(tc, frame); err != nil {
							return
						}
					}
					// Wait for error frame from joiner before closing.
					_, _, _ = readFrame(tc)
					return
				}
				// Recovery mode: send a valid 1-chunk snapshot and wait for joiner's confirmation have.
				zName := mustName(t, "recovered.example.")
				ver := store.Version{Time: uint64(time.Now().UTC().UnixMilli()), Server: peerID}
				soaRR, _ := dns.ParseRRset(zName, dns.TypeSOA, 300, []string{"ns1.recovered.example. hostmaster.recovered.example. 1 3600 600 604800 300"}, zName)
				nsRR, _ := dns.ParseRRset(zName, dns.TypeNS, 300, []string{"ns1.recovered.example."}, zName)
				raw, _ := store.MarshalWireSnapshot(store.SnapshotChunk{
					Seq:      0,
					Start:    true,
					End:      true,
					Clock:    ver,
					Received: map[store.ServerID]uint64{peerID: 1},
					Items: []store.SnapshotItem{{
						Key:          store.ZoneKey(zName),
						Version:      ver,
						Value:        store.Value{Data: []byte(`{"kind":"primary"}`)},
						Created:      store.Creations{Zone: ver},
						OwnerCreated: ver,
						Newest:       ver,
					}},
					RRsets: []store.SnapshotRRset{
						{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Version: ver, Value: store.Value{RRset: &soaRR}, Created: ver},
						{Key: store.RRsetKey(zName, zName, dns.TypeNS), Version: ver, Value: store.Value{RRset: &nsRR}, Created: ver},
					},
				})
				frame, _ := encodeFrame(msgTypeSnapshot, raw)
				if err := writeAll(tc, frame); err != nil {
					return
				}
				// Keep connection open briefly while joiner imports and confirms with have.
				for {
					env, _, err := readFrame(tc)
					if err != nil {
						return
					}
					if env.Type == msgTypeHave {
						var mh msgHave
						if json.Unmarshal(env.Body, &mh) == nil && !mh.Waiting {
							return
						}
					}
				}
			}(rawConn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srvWG.Wait()
	})

	// Capture joiner logs in a thread-safe buffer and record dial timestamps.
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	logWriter := &syncBuffer{mu: &logMu, buf: &logBuf}
	logger, err := ulog.New(ulog.Options{
		Server:  "joiner-backoff",
		Level:   ulog.LevelInfo,
		Service: []ulog.Destination{ulog.DestStdout},
		Stdout:  logWriter,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Shutdown(context.Background()) })

	joinerDir := t.TempDir()
	joinerStore, err := store.Open(ctx, joinerDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = joinerStore.Close() }()

	var dialMu sync.Mutex
	var dialTimes []time.Time
	eng, err := New(Options{
		Store:            joinerStore,
		Logger:           logger,
		ServerName:       "joiner-backoff",
		Listen:           "127.0.0.1:0",
		Peers:            []string{ln.Addr().String()},
		NewGroup:         false,
		GroupSecret:      testSecretA,
		ReconnectMin:     80 * time.Millisecond,
		ReconnectMax:     800 * time.Millisecond,
		PingInterval:     200 * time.Millisecond,
		ReadTimeout:      2 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			dialMu.Lock()
			dialTimes = append(dialTimes, time.Now())
			dialMu.Unlock()
			var d net.Dialer
			return d.DialContext(dctx, network, address)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.maxSnapChunks.Store(2)
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	// Wait for 4 failed snapshot attempts (attempts 0, 1, 2, 3 -> delays ~80ms, ~160ms, ~320ms).
	waitFor(t, 8*time.Second, "4 failed snapshot dials with backoff", func() bool {
		dialMu.Lock()
		n := len(dialTimes)
		dialMu.Unlock()
		return n >= 4
	})

	dialMu.Lock()
	times := slices.Clone(dialTimes[:4])
	dialMu.Unlock()
	d0 := times[1].Sub(times[0])
	d1 := times[2].Sub(times[1])
	d2 := times[3].Sub(times[2])
	// With ReconnectMin=80ms and ±25% jitter:
	//   attempt 0: [60ms, 100ms], attempt 1: [120ms, 200ms], attempt 2: [240ms, 400ms].
	// If attempt had been reset to 0 after attach, d2 would stay around ~80ms; preserving backoff
	// keeps d2 >= 220ms regardless of first-handshake scheduling jitter in d0.
	if d2 < 220*time.Millisecond {
		t.Fatalf("expected exponential backoff across snapshot rejections, got intervals d0=%v d1=%v d2=%v", d0, d1, d2)
	}

	// Verify receiver logged an error and exposed WarningSnapshotFailed in Status() and Peers().
	waitFor(t, 2*time.Second, "snapshot_failed warning surfaced", func() bool {
		return hasWarningCode(eng.Status().Warnings, WarningSnapshotFailed)
	})
	for _, w := range eng.Status().Warnings {
		if w.Code == WarningSnapshotFailed && strings.Contains(w.Detail, joinerDir) {
			t.Fatalf("snapshot_failed detail leaked filesystem path: %q", w.Detail)
		}
	}
	foundPeerWarn := false
	for _, p := range eng.Peers() {
		if hasWarningCode(p.Warnings, WarningSnapshotFailed) {
			foundPeerWarn = true
		}
	}
	if !foundPeerWarn {
		t.Fatalf("expected WarningSnapshotFailed on peer status, got %+v", eng.Peers())
	}
	waitFor(t, 2*time.Second, "error log written for rejected snapshot", func() bool {
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		return strings.Contains(logs, "rejected snapshot stream exceeding maximum size") &&
			strings.Contains(logs, `"level":"error"`)
	})
	// Background retries may briefly open a staging file while mid-attempt, so confirm
	// the staging directory returns to empty (no leaked files) between rejected attempts.
	waitFor(t, 2*time.Second, "staging files cleaned up after snapshot rejection", func() bool {
		entries, err := os.ReadDir(filepath.Join(joinerDir, "tmp"))
		return err == nil && len(entries) == 0
	})

	// Now allow recovery: lift test chunk cap, switch mock peer to valid snapshot, and verify
	// joiner completes first copy and automatically clears WarningSnapshotFailed.
	eng.maxSnapChunks.Store(0)
	recoveryMode.Store(true)

	waitFor(t, 5*time.Second, "joiner recovers and clears snapshot_failed warning", func() bool {
		return joinerStore.FirstCopyDone() && !hasWarningCode(eng.Status().Warnings, WarningSnapshotFailed)
	})
	for _, p := range eng.Peers() {
		if hasWarningCode(p.Warnings, WarningSnapshotFailed) {
			t.Fatalf("peer %s still has snapshot_failed warning after recovery: %+v", p.ID, p.Warnings)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(joinerDir, "tmp")); err == nil && len(entries) != 0 {
		t.Fatalf("leftover staging files after recovery: %v", entries)
	}
}

type syncBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

type throttledConn struct {
	net.Conn
	chunkSize int
	delay     time.Duration
}

func (tc *throttledConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), tc.chunkSize)
		w, err := tc.Conn.Write(p[:n])
		total += w
		if err != nil {
			return total, err
		}
		p = p[w:]
		if tc.delay > 0 {
			time.Sleep(tc.delay)
		}
	}
	return total, nil
}

// Regression for task 038 review finding 1: enqueueSnapshot reserves byte and slot headroom
// so concurrent ping/pong/have control frames never trigger dropSlow during sustained
// backpressured snapshot transfers over slow healthy links.
func TestSyncSnapshotControlHeadroomNoSlowDrop(t *testing.T) {
	// 1. Unit proof of byte and slot headroom reservation.
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	eng, err := New(Options{
		Store:         s,
		ServerName:    "headroom-unit",
		NewGroup:      true,
		GroupSecret:   testSecretA,
		OutboundQueue: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.ctx, eng.cancel = context.WithCancel(t.Context())
	defer eng.cancel()
	eng.outboundBytesLimit.Store(4096) // snapMaxBytes = 3072, control headroom = 1024; snapMaxSlots = 24, slot headroom = 8

	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	_, h, _, _ := eng.secrets.snapshot()
	pc := newPeerConn(eng, p1, tls.Server(p1, serverTLSConfig(eng.cert)), false, "", store.ServerID(0x8888), ProtocolVersion, h, false)
	defer pc.close()

	// Fill snapshot byte budget up to 3000 (<= 3072): 4th 1000B snapshot chunk must wait (not allowed).
	for range 3 {
		ok, _ := pc.tryReserveSnapshotOut(1000)
		if !ok {
			t.Fatal("expected snapshot reservation within snapMaxBytes to succeed")
		}
		pc.out <- outFrame{data: make([]byte, 1000), snapshot: true}
	}
	if ok, waitCh := pc.tryReserveSnapshotOut(1000); ok || waitCh == nil {
		t.Fatalf("expected snapshot reservation exceeding snapMaxBytes (3072) to backpressure, got ok=%v waitCh=%v", ok, waitCh)
	}
	// Control frames (ping/pong/have) MUST still succeed inside the reserved 1024-byte headroom!
	for range 4 {
		if !pc.enqueue(make([]byte, 200)) {
			t.Fatal("control enqueue failed despite reserved byte headroom")
		}
	}
	if eng.Stats().SlowPeerDrops != 0 {
		t.Fatalf("SlowPeerDrops = %d, want 0 while control frames fit in headroom", eng.Stats().SlowPeerDrops)
	}
	pc.drainOutQueue()

	// Oversized single snapshot chunk (> outMax) in flight must STILL leave dedicated control headroom!
	if ok, _ := pc.tryReserveSnapshotOut(10000); !ok {
		t.Fatal("expected single oversized snapshot chunk to enter empty queue")
	}
	pc.out <- outFrame{data: make([]byte, 10000), snapshot: true}
	for range 4 {
		if !pc.enqueue(make([]byte, 200)) {
			t.Fatal("control enqueue failed while oversized snapshot chunk was in flight")
		}
	}
	if eng.Stats().SlowPeerDrops != 0 {
		t.Fatalf("SlowPeerDrops = %d, want 0 while control frames fit in dedicated headroom", eng.Stats().SlowPeerDrops)
	}
	pc.drainOutQueue()

	// Also verify slot headroom: with cap(pc.out)=32, snapMaxSlots=24 leaves 8 slots for control frames.
	eng.outboundBytesLimit.Store(1 << 20)
	for i := range 24 {
		ok, _ := pc.tryReserveSnapshotOut(32)
		if !ok {
			t.Fatalf("expected snapshot slot %d/24 to succeed", i+1)
		}
		pc.out <- outFrame{data: make([]byte, 32), snapshot: true}
	}
	if ok, waitCh := pc.tryReserveSnapshotOut(32); ok || waitCh == nil {
		t.Fatalf("expected 25th snapshot slot to backpressure for control slot headroom, got ok=%v", ok)
	}
	for i := range 8 {
		if !pc.enqueue(make([]byte, 32)) {
			t.Fatalf("control frame %d/8 failed despite reserved slot headroom", i+1)
		}
	}
	if eng.Stats().SlowPeerDrops != 0 {
		t.Fatalf("SlowPeerDrops = %d after filling control slot headroom, want 0", eng.Stats().SlowPeerDrops)
	}
	pc.drainOutQueue()

	// 2. End-to-end throttled snapshot transfer with short PingInterval (40ms) firing many
	//    concurrent ping, pong, and have control frames while snapshot chunks backpressure.
	n1 := startTestNode(t, nodeConfig{
		name:          "headroom-n1",
		newGroup:      true,
		pingInterval:  40 * time.Millisecond,
		readTimeout:   4 * time.Second,
		outboundQueue: 32,
	})
	n1.engine.outboundBytesLimit.Store(16384) // snapMaxBytes = 12 KiB, dedicated control headroom = 4 KiB
	n1.createZone("headroom.example.")
	for i := range 60 {
		n1.putA("headroom.example.", fmt.Sprintf("r%03d.headroom.example.", i), fmt.Sprintf("192.0.2.%d", (i%250)+1))
	}

	n2 := startTestNode(t, nodeConfig{
		name:         "headroom-n2",
		newGroup:     false,
		peers:        []string{n1.engine.Addr()},
		pingInterval: 40 * time.Millisecond,
		readTimeout:  4 * time.Second,
		dialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &throttledConn{Conn: c, chunkSize: 1024, delay: 2 * time.Millisecond}, nil
		},
	})

	waitAllSynchronized(t, 15*time.Second, n1, n2)
	if n1.engine.Stats().SlowPeerDrops != 0 || n2.engine.Stats().SlowPeerDrops != 0 {
		t.Fatalf("unexpected slow peer drops during throttled snapshot with concurrent pings: n1=%d n2=%d",
			n1.engine.Stats().SlowPeerDrops, n2.engine.Stats().SlowPeerDrops)
	}
	if n2.engine.Stats().SnapshotsReceived == 0 {
		t.Fatal("expected n2 to complete snapshot under headroom backpressure")
	}
}

// Regression for task 038 review improvement 4: once a full snapshot has arrived and been
// staged locally on disk, a peer closing TCP immediately after the final End chunk must not
// cancel or discard the SQLite commit in applySnapshot.
func TestSyncSnapshotCompletesAfterImmediateTCPClose(t *testing.T) {
	joiner := startTestNode(t, nodeConfig{name: "joiner-eof", newGroup: false})

	peerID := store.ServerID(0x3800000000000055)
	groupID := bytes.Repeat([]byte{0x55}, store.GroupIDSize)
	conn := authenticatedRawClient(t, joiner.engine.Addr())

	helloFrame, err := encodeFrame(msgTypeHello, msgHello{
		ProtocolMin: PreviousProtocolVersion,
		ProtocolMax: ProtocolVersion,
		GroupID:     groupID,
		ServerID:    peerID.String(),
		ServerName:  "eof-sender",
		Software:    "0.0.4-test",
		TimeMS:      time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(conn, helloFrame); err != nil {
		t.Fatal(err)
	}
	if env, _, err := readFrame(conn); err != nil || env.Type != msgTypeHello {
		t.Fatalf("expected hello, got (%q, %v)", env.Type, err)
	}
	if env, _, err := readFrame(conn); err != nil || env.Type != msgTypeHave {
		t.Fatalf("expected have, got (%q, %v)", env.Type, err)
	}

	zName := mustName(t, "aftereof.example.")
	ver := store.Version{Time: uint64(time.Now().UTC().UnixMilli()), Server: peerID}
	soaRR, _ := dns.ParseRRset(zName, dns.TypeSOA, 300, []string{"ns1.aftereof.example. hostmaster.aftereof.example. 1 3600 600 604800 300"}, zName)
	nsRR, _ := dns.ParseRRset(zName, dns.TypeNS, 300, []string{"ns1.aftereof.example."}, zName)
	raw, err := store.MarshalWireSnapshot(store.SnapshotChunk{
		Seq:      0,
		Start:    true,
		End:      true,
		Clock:    ver,
		Received: map[store.ServerID]uint64{peerID: 1},
		Items: []store.SnapshotItem{{
			Key:          store.ZoneKey(zName),
			Version:      ver,
			Value:        store.Value{Data: []byte(`{"kind":"primary"}`)},
			Created:      store.Creations{Zone: ver},
			OwnerCreated: ver,
			Newest:       ver,
		}},
		RRsets: []store.SnapshotRRset{
			{Key: store.RRsetKey(zName, zName, dns.TypeSOA), Version: ver, Value: store.Value{RRset: &soaRR}, Created: ver},
			{Key: store.RRsetKey(zName, zName, dns.TypeNS), Version: ver, Value: store.Value{RRset: &nsRR}, Created: ver},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	frame, err := encodeFrame(msgTypeSnapshot, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAll(conn, frame); err != nil {
		t.Fatal(err)
	}
	// Close TCP immediately after sending the final chunk so pc.ctx cancels while SQLite commits.
	_ = conn.Close()

	waitFor(t, 5*time.Second, "joiner finishes staged snapshot commit despite immediate TCP close", func() bool {
		return joiner.store.FirstCopyDone() && joiner.engine.Stats().SnapshotsReceived == 1
	})
	if _, err := joiner.store.Item(t.Context(), store.ZoneKey(zName)); err != nil {
		t.Fatalf("zone missing after immediate-EOF snapshot commit: %v", err)
	}
}

// TestAudit036PublishedUnpublishedP2PAndD0034 verifies task 036 across two real sync.Engines:
//   - msgHave.Published carries apex DNSKEY records (never signing-only Step 1 keys) across default
//     and named views, including outdated signed zones (z.NotSigned != nil with *dnssec.Zone).
//   - Engine.Published and Engine.Unpublished pause across peer disconnects and resume on reconnect
//     without counting offline time (task 242), reset when publication state flips, and gate
//     Unpublished strictly on peer synchronization past k.Version and !peerWaiting.
//   - Pruned batch fallback (when k.Version is absent from local batch table) and automatic pruning
//     of batchSeqCache / peer trackers on FinishDNSSEC and peer removal.
//   - D-0034 rolling-upgrade compatibility: a previous-minor peer omitting "published" in msgHave
//     emits no warning outside Algorithm Rollover, blocks Published/Unpublished with
//     WarningIncompatibleVersion during an active Algorithm Rollover, and clears immediately on upgrade.
func TestAudit036PublishedUnpublishedP2PAndD0034(t *testing.T) {
	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// Helper signer factory that lets each node control which keys are published in apex DNSKEY
	// per view (and optionally return an ErrSigningApart while keeping the signed zone serving as outdated).
	type nodeSignPolicy struct {
		mu             sync.Mutex
		skipPublishKey map[string]map[string]bool // view -> keyID -> omit from DNSKEY
		keepOutdated   map[string]bool            // view -> return (signed, ErrSigningApart)
	}
	makePolicySigner := func(pol *nodeSignPolicy) store.Signer {
		return func(_ context.Context, z store.ZoneToSign) (*dns.Zone, error) {
			if len(z.DNSSEC.Keys) == 0 {
				return nil, nil
			}
			pol.mu.Lock()
			omit := maps.Clone(pol.skipPublishKey[z.Key.View])
			outdated := pol.keepOutdated[z.Key.View]
			pol.mu.Unlock()

			var privs []*dnssec.PrivateKey
			var pubs []dnssec.PublicKey
			for i := range z.DNSSEC.Keys {
				k := &z.DNSSEC.Keys[i]
				sec, err := z.Private(k.ID)
				if err != nil {
					continue
				}
				pk, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, sec.Reveal())
				if err != nil {
					return nil, err
				}
				privs = append(privs, pk)
				if !omit[k.ID] {
					pubs = append(pubs, pk.Public())
				}
			}
			if len(privs) == 0 || len(pubs) == 0 {
				return nil, dnssec.ErrNoKey
			}
			sets, err := dnssec.ApexSets(z.Zone.Name(), 3600, dnssec.NSEC3, pubs...)
			if err != nil {
				return nil, err
			}
			withApex := z.Zone.WithApexSets(sets...)
			signing, err := dnssec.StartWithOptions(withApex, dnssec.Config{Denial: dnssec.NSEC3, Keys: privs}, dnssec.StartOptions{Published: pubs}, nil)
			if err != nil {
				return nil, err
			}
			if err := signing.Sign(baseTime, 10000); err != nil {
				return nil, err
			}
			signed, err := signing.FinishAt(baseTime)
			if err != nil {
				return nil, err
			}
			served := signed.Zone().With(signed)
			if outdated {
				return served, store.ErrSigningApart
			}
			return served, nil
		}
	}

	// 1. Standalone invariants for Published / Unpublished / HasLegacyPeerWithoutPublished.
	t.Run("StandaloneAndWaitingAndUnresolvedSeed", func(t *testing.T) {
		clk := newTestClock(baseTime)
		standalone := startTestNode(t, nodeConfig{name: "solo-036", newGroup: true, clock: clk})
		zk := store.ZoneKey(mustName(t, "solo.example."))
		if got := standalone.engine.Published(zk, "k1"); got != time.Duration(math.MaxInt64) {
			t.Fatalf("standalone Published = %s, want MaxInt64", got)
		}
		if got := standalone.engine.Unpublished(zk, "k1", store.Version{}); got != time.Duration(math.MaxInt64) {
			t.Fatalf("standalone Unpublished = %s, want MaxInt64", got)
		}
		if standalone.engine.HasLegacyPeerWithoutPublished() {
			t.Fatal("standalone HasLegacyPeerWithoutPublished = true, want false")
		}

		// Unresolved seed blocks Published and Unpublished.
		standalone.engine.mu.Lock()
		standalone.engine.seedAddrs = append(standalone.engine.seedAddrs, "198.51.100.250:2054")
		standalone.engine.mu.Unlock()
		if got := standalone.engine.Published(zk, "k1"); got != 0 {
			t.Fatalf("Published with unresolved seed = %s, want 0", got)
		}
		if got := standalone.engine.Unpublished(zk, "k1", store.Version{}); got != 0 {
			t.Fatalf("Unpublished with unresolved seed = %s, want 0", got)
		}
		standalone.engine.mu.Lock()
		standalone.engine.seedAddrs = standalone.engine.seedAddrs[:len(standalone.engine.seedAddrs)-1]
		standalone.engine.mu.Unlock()

		// Waiting node (!FirstCopyDone) returns 0 for Published and Unpublished.
		waiting := startTestNode(t, nodeConfig{name: "wait-036", newGroup: false, clock: clk})
		if got := waiting.engine.Published(zk, "k1"); got != 0 {
			t.Fatalf("waiting Published = %s, want 0", got)
		}
		if got := waiting.engine.Unpublished(zk, "k1", store.Version{}); got != 0 {
			t.Fatalf("waiting Unpublished = %s, want 0", got)
		}
	})

	// 2. Full two-Engine TLS/P2P flow across default + named view "eu":
	//    Step 1 (signing only) -> Step 2 (peer B lags/restarts then publishes def then eu)
	//    -> Step 3 ConfirmDS -> Step 4 (peer B isolated 2h, outdated signed zone still serving K1,
	//       withdraws def then eu, mid-retire disconnect pause/resume, re-publish reset)
	//    -> FinishDNSSEC pruning.
	t.Run("TwoRealEnginesMultiViewRestartPauseAndReset", func(t *testing.T) {
		clkA := newTestClock(baseTime)
		clkB := newTestClock(baseTime)
		netSim := newPartitionNet(0)

		nodeA := startTestNode(t, nodeConfig{
			name:         "alg-a",
			newGroup:     true,
			clock:        clkA,
			pingInterval: 40 * time.Millisecond,
			readTimeout:  2 * time.Second,
			dialContext:  netSim.dialerFor("alg-a"),
		})
		netSim.register("alg-a", nodeA.engine.Addr())
		nodeB := startTestNode(t, nodeConfig{
			name:         "alg-b",
			peers:        []string{nodeA.engine.Addr()},
			clock:        clkB,
			pingInterval: 40 * time.Millisecond,
			readTimeout:  2 * time.Second,
			dialContext:  netSim.dialerFor("alg-b"),
		})
		netSim.register("alg-b", nodeB.engine.Addr())
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		polA := &nodeSignPolicy{skipPublishKey: map[string]map[string]bool{}, keepOutdated: map[string]bool{}}
		polB := &nodeSignPolicy{skipPublishKey: map[string]map[string]bool{}, keepOutdated: map[string]bool{}}
		if _, err := nodeA.store.SetSigner(t.Context(), makePolicySigner(polA)); err != nil {
			t.Fatal(err)
		}
		if _, err := nodeB.store.SetSigner(t.Context(), makePolicySigner(polB)); err != nil {
			t.Fatal(err)
		}

		// Create zone + named view "eu" on A and enable DNSSEC (alg 13, K1).
		nodeA.createZone("roll.example.")
		zName := mustName(t, "roll.example.")
		defKey := store.ZoneKey(zName)
		euKey := store.ZoneViewKey(zName, "eu")
		viewData, err := json.Marshal(store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		if err != nil {
			t.Fatal(err)
		}
		rrEU, err := dns.ParseRRset(zName, dns.TypeA, 3600, []string{"198.51.100.1"}, zName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nodeA.store.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: euKey, Value: store.Value{Data: viewData}},
				{Key: store.RRsetViewKey(zName, "eu", zName, dns.TypeA), Value: store.Value{RRset: &rrEU}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		k1Priv, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		if err != nil {
			t.Fatal(err)
		}
		d0, err := nodeA.store.DNSSEC(defKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d0.Version, Action: store.EnableDNSSEC,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: k1Priv.Public().AppendData(nil), Private: store.Private(k1Priv.Secret())},
		}); err != nil {
			t.Fatal(err)
		}
		d1, _ := nodeA.store.DNSSEC(defKey)
		k1ID := d1.Keys[0].ID
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d1.Version, Action: store.ConfirmDS, DSTTL: 3600,
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		// Roll to alg 15 (K2). Initially both A and B omit K2 from apex DNSKEY (Step 1 pre-sign).
		k2Priv, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
		if err != nil {
			t.Fatal(err)
		}
		d2, _ := nodeA.store.DNSSEC(defKey)
		// Predictably omit K2 on both nodes by omitting every non-K1 key until we know K2's ID.
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d2.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgED25519, PublicKey: k2Priv.Public().AppendData(nil), Private: store.Private(k2Priv.Secret())},
		}); err != nil {
			t.Fatal(err)
		}
		d3, _ := nodeA.store.DNSSEC(defKey)
		k2ID := d3.Keys[0].ID
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		// Put both A and B into Step 1 state: signing with [K1, K2], publishing ONLY [K1] in both views.
		polA.mu.Lock()
		polA.skipPublishKey[""] = map[string]bool{k2ID: true}
		polA.skipPublishKey["eu"] = map[string]bool{k2ID: true}
		polA.mu.Unlock()
		polB.mu.Lock()
		polB.skipPublishKey[""] = map[string]bool{k2ID: true}
		polB.skipPublishKey["eu"] = map[string]bool{k2ID: true}
		polB.mu.Unlock()
		if _, err := nodeA.store.Resign(t.Context(), defKey, euKey); err != nil {
			t.Fatal(err)
		}
		if _, err := nodeB.store.Resign(t.Context(), defKey, euKey); err != nil {
			t.Fatal(err)
		}

		// Verify A observes B signing K2 in BOTH views (Served > 0) while Published(K2) == 0 in BOTH views!
		waitFor(t, 3*time.Second, "A sees B signing K2 without publishing K2", func() bool {
			clkA.advance(50 * time.Millisecond)
			clkB.advance(50 * time.Millisecond)
			return nodeA.engine.Served(defKey, k2ID) > 0 && nodeA.engine.Served(euKey, k2ID) > 0 &&
				nodeA.engine.Published(defKey, k1ID) > 0 && nodeA.engine.Published(euKey, k1ID) > 0 &&
				nodeA.engine.Published(defKey, k2ID) == 0 && nodeA.engine.Published(euKey, k2ID) == 0
		})
		clkA.advance(50 * time.Minute)
		clkB.advance(50 * time.Minute)
		if nodeA.engine.Published(defKey, k2ID) != 0 || nodeA.engine.Published(euKey, k2ID) != 0 {
			t.Fatalf("Step 1 must keep Published(K2)==0, got def=%s eu=%s",
				nodeA.engine.Published(defKey, k2ID), nodeA.engine.Published(euKey, k2ID))
		}

		// Step 2: A publishes K2 in both views, while B publishes K2 on default view ONLY (eu still lags in Step 1).
		polA.mu.Lock()
		delete(polA.skipPublishKey[""], k2ID)
		delete(polA.skipPublishKey["eu"], k2ID)
		polA.mu.Unlock()
		if _, err := nodeA.store.Resign(t.Context(), defKey, euKey); err != nil {
			t.Fatal(err)
		}
		polB.mu.Lock()
		delete(polB.skipPublishKey[""], k2ID)
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), defKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B publishing K2 on default while eu stays 0", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Published(defKey, k2ID) > 0 && nodeA.engine.Published(euKey, k2ID) == 0
		})

		// B now publishes K2 on eu as well; advance 10m, disconnect B for 30m, reconnect -> Published pauses (task 242)!
		polB.mu.Lock()
		delete(polB.skipPublishKey["eu"], k2ID)
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), euKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B publishing K2 on eu", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Published(euKey, k2ID) > 0
		})
		clkA.advance(10 * time.Minute)
		wantConfirmedPub := clkA.run()
		waitFor(t, 2*time.Second, "confirm 10m Published have from B before disconnect", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return p != nil && p.published[servedKey{Zone: "roll.example.", View: "eu", Key: k2ID}].lastConfirmed >= wantConfirmedPub
		})
		pubBeforeDrop := nodeA.engine.Published(euKey, k2ID)

		netSim.setIsolated("alg-b", true)
		waitFor(t, 4*time.Second, "A sees B disconnected mid-Step 2", func() bool {
			return nodeA.engine.Status().PeersConnected == 0
		})
		clkA.advance(30 * time.Minute)
		if got := nodeA.engine.Published(euKey, k2ID); got > pubBeforeDrop+time.Second {
			t.Fatalf("Published grew while B was offline: before=%s after30mOffline=%s", pubBeforeDrop, got)
		}
		netSim.setIsolated("alg-b", false)
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		waitFor(t, 2*time.Second, "A resumes active Published tracking after B reconnects", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return p != nil && p.published[servedKey{Zone: "roll.example.", View: "eu", Key: k2ID}].active
		})
		clkA.advance(5 * time.Minute)
		gotAfterResume := nodeA.engine.Published(euKey, k2ID)
		if gotAfterResume < pubBeforeDrop+4*time.Minute || gotAfterResume > pubBeforeDrop+10*time.Minute {
			t.Fatalf("Published after 30m offline + 5m online = %s, want ~%s (offline time excluded)",
				gotAfterResume, pubBeforeDrop+5*time.Minute)
		}

		// Step 3: ConfirmDS marks K1 DSRemoved (with k1.Version). Both nodes still publish K1.
		d4, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d4.Version, Action: store.ConfirmDS, DSTTL: 3600,
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		d5, _ := nodeA.store.DNSSEC(defKey)
		var k1Version store.Version
		for _, k := range d5.Keys {
			if k.ID == k1ID {
				k1Version = k.Version
			}
		}
		if k1Version.IsZero() {
			t.Fatal("expected non-zero k1Version after ConfirmDS")
		}

		// While B is in dsWait (including a 2h offline pause AND an outdated signed zone state where
		// z.NotSigned != nil while z.Served still answers with K1 in DNSKEY!), Unpublished MUST remain 0!
		polB.mu.Lock()
		polB.keepOutdated[""] = true
		polB.mu.Unlock()
		_, _ = nodeB.store.Resign(t.Context(), defKey)
		waitFor(t, 2*time.Second, "B outdated signed zone still reports K1 in localPublishedKeys", func() bool {
			return slices.Contains(nodeB.engine.localPublishedKeys(), servedKey{Zone: "roll.example.", Key: k1ID})
		})
		clkA.advance(10 * time.Minute)
		if got := nodeA.engine.Unpublished(defKey, k1ID, k1Version); got != 0 {
			t.Fatalf("Unpublished while B outdated-serving K1 = %s, want 0", got)
		}
		polB.mu.Lock()
		polB.keepOutdated[""] = false
		polB.mu.Unlock()
		_, _ = nodeB.store.Resign(t.Context(), defKey)

		// Isolate B for 2 hours during dsWait -> Unpublished stays 0!
		netSim.setIsolated("alg-b", true)
		waitFor(t, 4*time.Second, "A sees B isolated during dsWait", func() bool {
			return nodeA.engine.Status().PeersConnected == 0
		})
		clkA.advance(2 * time.Hour)
		if got := nodeA.engine.Unpublished(defKey, k1ID, k1Version); got != 0 {
			t.Fatalf("Unpublished while B isolated during dsWait = %s, want 0", got)
		}
		netSim.setIsolated("alg-b", false)
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		clkA.advance(5 * time.Minute)
		if got := nodeA.engine.Unpublished(defKey, k1ID, k1Version); got != 0 {
			t.Fatalf("Unpublished after B reconnects still publishing K1 = %s, want 0", got)
		}

		// Step 4: B withdraws K1 from default view ONLY (still publishing K1 in view "eu").
		polB.mu.Lock()
		polB.skipPublishKey[""][k1ID] = true
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), defKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B Unpublished K1 on default while eu stays 0", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Unpublished(defKey, k1ID, k1Version) > 0 && nodeA.engine.Unpublished(euKey, k1ID, k1Version) == 0
		})
		// Wrong since version must return 0.
		if got := nodeA.engine.Unpublished(defKey, k1ID, store.Version{Time: k1Version.Time + 99, Server: k1Version.Server}); got != 0 {
			t.Fatalf("Unpublished with mismatched since = %s, want 0", got)
		}

		// B withdraws K1 from view "eu" too; advance 15m, disconnect B for 40m, reconnect -> Unpublished pauses (task 242)!
		polB.mu.Lock()
		polB.skipPublishKey["eu"][k1ID] = true
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), euKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B Unpublished K1 on eu", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Unpublished(euKey, k1ID, k1Version) > 0
		})
		clkA.advance(15 * time.Minute)
		wantConfirmedUnpub := clkA.run()
		waitFor(t, 2*time.Second, "confirm 15m Unpublished have from B before disconnect", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return p != nil && p.unpublished[servedKey{Zone: "roll.example.", View: "eu", Key: k1ID}].lastConfirmed >= wantConfirmedUnpub
		})
		unpubBeforeDrop := nodeA.engine.Unpublished(euKey, k1ID, k1Version)

		// Also exercise touchPeerServed on active published/unpublished entries.
		nodeA.engine.touchPeerServed(nodeB.store.ServerID())

		netSim.setIsolated("alg-b", true)
		waitFor(t, 4*time.Second, "A sees B disconnected mid-Step 4", func() bool {
			return nodeA.engine.Status().PeersConnected == 0
		})
		clkA.advance(40 * time.Minute)
		if got := nodeA.engine.Unpublished(euKey, k1ID, k1Version); got > unpubBeforeDrop+time.Second {
			t.Fatalf("Unpublished grew while B was offline: before=%s after40mOffline=%s", unpubBeforeDrop, got)
		}

		// Reconnect B: Unpublished resumes from unpubBeforeDrop without counting 40m offline.
		netSim.setIsolated("alg-b", false)
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		waitFor(t, 2*time.Second, "A resumes active Unpublished tracking after B reconnects", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return p != nil && p.unpublished[servedKey{Zone: "roll.example.", View: "eu", Key: k1ID}].active
		})
		clkA.advance(5 * time.Minute)
		gotUnpubResume := nodeA.engine.Unpublished(euKey, k1ID, k1Version)
		if gotUnpubResume < unpubBeforeDrop+4*time.Minute || gotUnpubResume > unpubBeforeDrop+10*time.Minute {
			t.Fatalf("Unpublished after 40m offline + 5m online = %s, want ~%s",
				gotUnpubResume, unpubBeforeDrop+5*time.Minute)
		}

		// If B re-publishes K1 in eu, Unpublished(eu) MUST reset to 0 immediately!
		polB.mu.Lock()
		delete(polB.skipPublishKey["eu"], k1ID)
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), euKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "Unpublished(eu) resets to 0 when B re-publishes K1", func() bool {
			return nodeA.engine.Unpublished(euKey, k1ID, k1Version) == 0
		})

		// Step 5: FinishDNSSEC deletes K1 -> batchSeqCache and p.unpublished prune cleanly!
		d6, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceServer, Zone: defKey, Base: d6.Version, Action: store.FinishDNSSEC,
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		waitFor(t, 3*time.Second, "batchSeqCache and p.unpublished pruned after FinishDNSSEC", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return len(nodeA.engine.batchSeqCache) == 0 && (p == nil || len(p.unpublished) == 0)
		})
	})

	// 3. Unpublished gating on summary sequence, peerWaiting, pruned-batch fallback, and peer removal.
	t.Run("UnpublishedGatingAndPrunedBatchFallbackAndRemoval", func(t *testing.T) {
		clk := newTestClock(baseTime)
		node := startTestNode(t, nodeConfig{name: "gate-036", newGroup: true, clock: clk})
		node.createZone("gate.example.")
		zk := store.ZoneKey(mustName(t, "gate.example."))

		k1Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		k2Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
		d0, _ := node.store.DNSSEC(zk)
		_, _ = node.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d0.Version, Action: store.EnableDNSSEC,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: k1Priv.Public().AppendData(nil), Private: store.Private(k1Priv.Secret())},
		})
		d1, _ := node.store.DNSSEC(zk)
		k1ID := d1.Keys[0].ID
		_, _ = node.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d1.Version, Action: store.ConfirmDS, DSTTL: 3600,
		})
		d2, _ := node.store.DNSSEC(zk)
		_, _ = node.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d2.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgED25519, PublicKey: k2Priv.Public().AppendData(nil), Private: store.Private(k2Priv.Secret())},
		})
		d3, _ := node.store.DNSSEC(zk)
		_, _ = node.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d3.Version, Action: store.ConfirmDS, DSTTL: 3600,
		})
		d4, _ := node.store.DNSSEC(zk)
		var k1Ver store.Version
		for _, k := range d4.Keys {
			if k.ID == k1ID {
				k1Ver = k.Version
			}
		}
		orig, confirmSeq, ok, err := node.store.BatchOriginSeq(t.Context(), k1Ver)
		if err != nil || !ok || confirmSeq == 0 {
			t.Fatalf("BatchOriginSeq = (%v, %d, %v, %v)", orig, confirmSeq, ok, err)
		}

		const peerID store.ServerID = 0x3601
		pc := &peerConn{engine: node.engine, peerID: peerID}
		node.engine.mu.Lock()
		p := node.engine.ensurePeerLocked(peerID)
		p.registered = true
		p.conn = pc
		node.engine.mu.Unlock()

		empty := []servedKey{}
		// Peer has NOT received ConfirmDS batch (seq = confirmSeq-1) -> Unpublished MUST stay 0!
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{orig: confirmSeq - 1}, StateDelayed, false, nil, &empty, nil)
		clk.advance(2 * time.Hour)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 0 {
			t.Fatalf("Unpublished before peer received ConfirmDS = %s, want 0", got)
		}

		// Peer has received ConfirmDS seq, BUT peerWaiting == true -> Unpublished MUST stay 0!
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{orig: confirmSeq}, StateWaiting, true, nil, &empty, nil)
		clk.advance(2 * time.Hour)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 0 {
			t.Fatalf("Unpublished while peerWaiting=true = %s, want 0", got)
		}

		// Peer finishes waiting and confirms ConfirmDS seq without K1 in Published -> Unpublished starts!
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{orig: confirmSeq}, StateSynchronized, false, nil, &empty, nil)
		clk.advance(10 * time.Minute)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 10*time.Minute {
			t.Fatalf("Unpublished after ConfirmDS = %s, want 10m", got)
		}

		// Exercise pruned-batch fallback (known == false in batchSeqCache):
		// 1) localHave[since.Server] > 0: peer behind localHave stays 0, peer caught up advances.
		node.engine.mu.Lock()
		node.engine.batchSeqCache[k1Ver] = cachedBatchSeq{known: false}
		node.engine.localHave[k1Ver.Server] = confirmSeq
		node.engine.mu.Unlock()
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{orig: confirmSeq - 1}, StateDelayed, false, nil, &empty, nil)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 0 {
			t.Fatalf("pruned fallback with peer behind localHave = %s, want 0", got)
		}
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{orig: confirmSeq}, StateSynchronized, false, nil, &empty, nil)
		clk.advance(5 * time.Minute)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 5*time.Minute {
			t.Fatalf("pruned fallback with peer at localHave = %s, want 5m", got)
		}
		// 2) localHave[since.Server] == 0:
		//    - empty localHave MUST fail-safe to false (0), preventing false positives before refreshStoreState.
		node.engine.mu.Lock()
		delete(node.engine.localHave, k1Ver.Server)
		node.engine.mu.Unlock()
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{}, StateSynchronized, false, nil, &empty, nil)
		clk.advance(2 * time.Minute)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 0 {
			t.Fatalf("pruned fallback with empty localHave = %s, want 0", got)
		}
		//    - non-empty localHave (another origin) uses summaryDiff toSend == 0 fallback.
		const otherOrig store.ServerID = 0x3699
		node.engine.mu.Lock()
		node.engine.localHave[otherOrig] = 3
		node.engine.mu.Unlock()
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{otherOrig: 2}, StateDelayed, false, nil, &empty, nil)
		clk.advance(2 * time.Minute)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 0 {
			t.Fatalf("pruned fallback with summaryDiff toSend>0 = %s, want 0", got)
		}
		node.engine.recordPeerHave(peerID, map[store.ServerID]uint64{otherOrig: 3}, StateSynchronized, false, nil, &empty, nil)
		clk.advance(2 * time.Minute)
		if got := node.engine.Unpublished(zk, k1ID, k1Ver); got != 2*time.Minute {
			t.Fatalf("pruned fallback with summaryDiff toSend==0 = %s, want 2m", got)
		}

		// Removing peer from KindServer clears trackers & legacy state.
		node.engine.mu.Lock()
		p.conn = nil
		p.legacyNoPublished = true
		node.engine.mu.Unlock()
		if err := node.engine.refreshServerList(t.Context()); err != nil {
			t.Fatal(err)
		}
		node.engine.mu.RLock()
		removedPeer := node.engine.peers[peerID]
		if !removedPeer.removed || removedPeer.legacyNoPublished || len(removedPeer.published) != 0 || len(removedPeer.unpublished) != 0 {
			node.engine.mu.RUnlock()
			t.Fatalf("removed peer did not clear trackers: %+v", removedPeer)
		}
		node.engine.mu.RUnlock()
	})

	// 4. D-0034 rolling-upgrade compatibility with a real raw wire peer omitting "published" in msgHave.
	t.Run("D0034LegacyWirePeerWithoutPublished", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{
			name:         "d0034-srv",
			newGroup:     true,
			clock:        clk,
			pingInterval: 5 * time.Second,
			readTimeout:  10 * time.Second,
		})
		signer := newTestSigner(t, srv)
		defer func() { _ = signer.Shutdown(context.Background()) }()

		const legacyID store.ServerID = 0x3602
		rawConn := handshakeRawClient(t, srv, legacyID)
		defer func() { _ = rawConn.Close() }()

		// Send legacy msgHave WITHOUT "published" field (Published == nil) while NO Algorithm Rollover is active.
		legacyHave, err := encodeFrame(msgTypeHave, msgHave{
			Summary: map[string]uint64{legacyID.String(): 0},
			State:   StateSynchronized,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(rawConn, legacyHave); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, "srv records legacy peer without published", func() bool {
			return srv.engine.HasLegacyPeerWithoutPublished()
		})
		// Outside Algorithm Rollover: NO WarningIncompatibleVersion on Status or Peers!
		if hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) {
			t.Fatalf("unexpected incompatible_version outside Algorithm Rollover: %+v", srv.engine.Status().Warnings)
		}

		// Start an Algorithm Rollover (alg 13 -> alg 15) on srv.
		srv.createZone("d0034.example.")
		zk := store.ZoneKey(mustName(t, "d0034.example."))
		k1Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		k2Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
		d0, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d0.Version, Action: store.EnableDNSSEC,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: k1Priv.Public().AppendData(nil), Private: store.Private(k1Priv.Secret())},
		})
		d1, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d1.Version, Action: store.ConfirmDS, DSTTL: 3600,
		})
		d2, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d2.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgED25519, PublicKey: k2Priv.Public().AppendData(nil), Private: store.Private(k2Priv.Secret())},
		})
		d3, _ := srv.store.DNSSEC(zk)
		k2ID := d3.Keys[0].ID
		k1ID := d3.Keys[1].ID

		// Re-send legacy have (Published == nil) during active Algorithm Rollover:
		// Published and Unpublished MUST both return 0, and WarningIncompatibleVersion MUST appear on Status and Peer!
		if err := writeAll(rawConn, legacyHave); err != nil {
			t.Fatal(err)
		}
		clk.advance(2 * time.Hour)
		if got := srv.engine.Published(zk, k2ID); got != 0 {
			t.Fatalf("Published with legacy peer = %s, want 0", got)
		}
		if got := srv.engine.Unpublished(zk, k1ID, store.Version{}); got != 0 {
			t.Fatalf("Unpublished with legacy peer = %s, want 0", got)
		}
		if !hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) {
			t.Fatalf("expected WarningIncompatibleVersion during Algorithm Rollover with legacy peer, got %+v", srv.engine.Status().Warnings)
		}
		foundPeerWarn := false
		for _, ps := range srv.engine.Peers() {
			if ps.ID == legacyID.String() && hasWarningCode(ps.Warnings, WarningIncompatibleVersion) {
				foundPeerWarn = true
			}
		}
		if !foundPeerWarn {
			t.Fatalf("expected peer WarningIncompatibleVersion during Algorithm Rollover, peers=%+v", srv.engine.Peers())
		}

		// Peer upgrades and sends msgHave WITH "published": [K2]:
		// warning clears immediately and Published(K2) starts counting!
		upgradedPubs := []servedKey{{Zone: "d0034.example.", Key: k2ID}}
		upgradedHave, err := encodeFrame(msgTypeHave, msgHave{
			Summary:   map[string]uint64{legacyID.String(): 0},
			Published: &upgradedPubs,
			State:     StateSynchronized,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(rawConn, upgradedHave); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, "upgraded peer clears legacy warning and starts Published", func() bool {
			clk.advance(50 * time.Millisecond)
			return !srv.engine.HasLegacyPeerWithoutPublished() &&
				!hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) &&
				srv.engine.Published(zk, k2ID) > 0
		})

		// An unregistered legacy peer that sends have without "published" and then disconnects
		// must NOT leave a permanent WarningIncompatibleVersion warning on Status or Peers!
		const transientID store.ServerID = 0x3603
		transientConn := handshakeRawClient(t, srv, transientID)
		transientHave, err := encodeFrame(msgTypeHave, msgHave{
			Summary: map[string]uint64{transientID.String(): 0},
			State:   StateSynchronized,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(transientConn, transientHave); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, "transient unregistered legacy peer surfaces warning while connected", func() bool {
			return srv.engine.HasLegacyPeerWithoutPublished() &&
				hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion)
		})
		_ = transientConn.Close()
		waitFor(t, 2*time.Second, "disconnecting unregistered legacy peer clears WarningIncompatibleVersion", func() bool {
			if srv.engine.HasLegacyPeerWithoutPublished() || hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) {
				return false
			}
			for _, ps := range srv.engine.Peers() {
				if ps.ID == transientID.String() && hasWarningCode(ps.Warnings, WarningIncompatibleVersion) {
					return false
				}
			}
			return true
		})
	})
}

type gatedSnapshotListener struct {
	net.Listener
	gateRemaining atomic.Int32
	threshold     int64
	release       chan struct{}
	mu            sync.Mutex
	gated         []*pausableSnapshotConn
}

func (l *gatedSnapshotListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.gateRemaining.Add(-1) >= 0 {
		pc := &pausableSnapshotConn{
			Conn:      c,
			threshold: l.threshold,
			release:   l.release,
			closed:    make(chan struct{}),
		}
		l.mu.Lock()
		l.gated = append(l.gated, pc)
		l.mu.Unlock()
		return pc, nil
	}
	return c, nil
}

func (l *gatedSnapshotListener) blockedCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, c := range l.gated {
		if c.blocked.Load() {
			n++
		}
	}
	return n
}

type pausableSnapshotConn struct {
	net.Conn
	threshold int64
	release   <-chan struct{}
	closed    chan struct{}
	closeOnce sync.Once

	mu            sync.Mutex
	written       int64
	writeDeadline time.Time
	blocked       atomic.Bool
}

func (c *pausableSnapshotConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *pausableSnapshotConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *pausableSnapshotConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	w := c.written + int64(len(p))
	dl := c.writeDeadline
	c.mu.Unlock()

	if w >= c.threshold {
		select {
		case <-c.release:
		default:
			c.blocked.Store(true)
			var timer *time.Timer
			var deadlineC <-chan time.Time
			if !dl.IsZero() {
				wait := time.Until(dl)
				if wait <= 0 {
					return 0, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(wait)
				deadlineC = timer.C
				defer timer.Stop()
			}
			select {
			case <-c.release:
			case <-c.closed:
				return 0, net.ErrClosed
			case <-deadlineC:
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.written += int64(n)
	c.mu.Unlock()
	return n, err
}

func (c *pausableSnapshotConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	return c.Conn.Close()
}

// Regression for task 056: decoupling Phase 1 (SQLite -> encrypted SnapshotSpool bounded by
// outboundExportSem of capacity 2) from Phase 2 (spool -> TCP under backpressure) ensures:
//   - 4 slow peers pulling snapshots simultaneously never exhaust the 4-conn SQLite s.reader pool;
//     Store.Item, Store.Received, pingLoop, and local commits stay responsive (< 200 ms);
//   - a 5th healthy peer still receives its full snapshot while 4 slow peers stall in Phase 2 (RF-06);
//   - ExportSnapshot releases its SQLite WAL read transaction before Phase 2 so WAL checkpoints
//     truncate udns.db-wal even while all 4 slow peers remain blocked in TCP backpressure;
//   - zero snapshot-*.tmp files remain in data_dir/tmp on success, error, or context cancel.
func TestSyncOutboundSnapshotNoReaderOrWALStarvation(t *testing.T) {
	t.Run("four_slow_peers_no_starvation_wal_checkpoint_and_healthy_fifth_peer", func(t *testing.T) {
		var lc net.ListenConfig
		rawLn, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		releaseSlow := make(chan struct{})
		releaseOnce := sync.Once{}
		doRelease := func() {
			releaseOnce.Do(func() { close(releaseSlow) })
		}
		defer doRelease()

		gateLn := &gatedSnapshotListener{
			Listener:  rawLn,
			threshold: 16 << 10, // pause once snapshot chunk 0 enters TLS writes
			release:   releaseSlow,
		}
		gateLn.gateRemaining.Store(4) // gate the first 4 slow joiners; 5th healthy peer is ungated

		emitter := startTestNode(t, nodeConfig{
			name:          "emit-056",
			newGroup:      true,
			listener:      gateLn,
			pingInterval:  2500 * time.Millisecond, // 8 ticks x 2 frames = 16 headroom slots -> ~20s before dropSlow
			readTimeout:   30 * time.Second,
			outboundQueue: 64,
		})
		emitter.engine.outboundBytesLimit.Store(64 << 10) // snapMaxBytes = 48 KiB, dedicated control headroom = 16 KiB

		// Populate enough multi-chunk snapshot data (~3+ MiB -> >= 3 real 1 MiB chunks) plus a private TSIG key.
		zName := mustName(t, "snap056.example.")
		emitter.createZone("snap056.example.")
		accKey := store.Key{Kind: store.KindAccount, Account: "admin056"}
		tsigKey := store.Key{Kind: store.KindTSIGKey, Zone: zName, Account: "admin056", ID: "tsig-056"}
		if _, err := emitter.store.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{
					Key:     accKey,
					Value:   store.Value{Data: json.RawMessage(`{"role":"administrator"}`)},
					Private: store.Private("acc-secret-056-value"),
				},
				{
					Key:     tsigKey,
					Value:   store.Value{Data: json.RawMessage(`{"alg":"hmac-sha256"}`)},
					Private: store.Private("tsig-secret-056-value"),
				},
			},
		}); err != nil {
			t.Fatalf("commit tsig key: %v", err)
		}

		txtSeg := `"` + strings.Repeat("x", 200) + `"`
		bigTXT := strings.TrimSpace(strings.Repeat(txtSeg+" ", 40)) // ~8 KiB RDATA per TXT RRset (fewer rows, still >= 3 real 1 MiB chunks)
		const batchesCount = 4
		const rrsetsPerBatch = 45
		for b := range batchesCount {
			items := make([]store.EditItem, 0, rrsetsPerBatch)
			for i := range rrsetsPerBatch {
				owner := fmt.Sprintf("r-%02d-%03d.snap056.example.", b, i)
				rr := mustRRset(t, owner, dns.TypeTXT, 300, bigTXT)
				items = append(items, store.EditItem{
					Key:   store.RRsetKey(zName, mustName(t, owner), dns.TypeTXT),
					Value: store.Value{RRset: rr},
				})
			}
			if _, err := emitter.store.Commit(t.Context(), store.Edit{
				Author: "admin",
				Source: store.SourceAPI,
				Items:  items,
			}); err != nil {
				t.Fatalf("commit batch %d: %v", b, err)
			}
		}

		// Confirm the store genuinely exports >= 3 chunks with production snapshotChunkBudget.
		chunkCount := 0
		if err := emitter.store.ExportSnapshot(t.Context(), func(c store.SnapshotChunk) error {
			store.ClearSnapshotChunk(&c)
			chunkCount++
			return nil
		}); err != nil {
			t.Fatalf("precheck ExportSnapshot: %v", err)
		}
		if chunkCount < 3 {
			t.Fatalf("expected >= 3 snapshot chunks, got %d", chunkCount)
		}

		// Launch 4 slow peers pulling snapshots simultaneously from emitter.
		slowPeers := make([]*testNode, 4)
		for i := range 4 {
			slowPeers[i] = startTestNode(t, nodeConfig{
				name:          fmt.Sprintf("slow-056-%d", i),
				newGroup:      false,
				peers:         []string{emitter.engine.Addr()},
				disableListen: true,
				pingInterval:  5 * time.Second,
				readTimeout:   30 * time.Second,
			})
		}

		// Wait until all 4 slow peers are simultaneously paused in writeLoop AND blocked in
		// Phase 2 enqueueSnapshot backpressure (outWait != nil) with outboundExportSem completely free.
		waitFor(t, 20*time.Second, "all 4 slow peers simultaneously stalled in Phase 2 backpressure", func() bool {
			if gateLn.blockedCount() < 4 {
				return false
			}
			if len(emitter.engine.outboundExportSem) != 0 {
				return false
			}
			emitter.engine.mu.RLock()
			defer emitter.engine.mu.RUnlock()
			stalled := 0
			for _, sp := range slowPeers {
				p := emitter.engine.peers[sp.store.ServerID()]
				if p == nil || p.conn == nil {
					continue
				}
				p.conn.outMu.Lock()
				hasWait := p.conn.outWait != nil && p.conn.outSnapSlots > 0
				p.conn.outMu.Unlock()
				if hasWait {
					stalled++
				}
			}
			return stalled == 4
		})

		// (a) With all 4 slow peers blocked in Phase 2, Store.Item, Store.Received, local commits,
		//     and pingLoop must execute without s.reader starvation (< 200 ms).
		startOps := time.Now()
		var readWG sync.WaitGroup
		readErrs := make(chan error, 8)
		for range 4 {
			readWG.Add(1)
			go func() {
				defer readWG.Done()
				if _, err := emitter.store.Item(t.Context(), store.ZoneKey(zName)); err != nil {
					readErrs <- err
					return
				}
				if _, err := emitter.store.Received(t.Context()); err != nil {
					readErrs <- err
				}
			}()
		}
		readWG.Wait()
		close(readErrs)
		for err := range readErrs {
			t.Fatalf("concurrent store read failed while 4 slow peers stalled: %v", err)
		}
		emitter.putA("snap056.example.", "during-slow.snap056.example.", "192.0.2.56")
		if elapsed := time.Since(startOps); elapsed >= time.Second {
			t.Fatalf("concurrent reads + local commit took %v with 4 slow peers in Phase 2, want < 1s", elapsed)
		}

		// Verify pingLoop on emitter continues queuing ping+have control frames using s.reader
		// without triggering any slow-peer drops.
		waitFor(t, 8*time.Second, "pingLoop queues control frames on stalled peers without blocking", func() bool {
			emitter.engine.mu.RLock()
			defer emitter.engine.mu.RUnlock()
			active := 0
			for _, sp := range slowPeers {
				p := emitter.engine.peers[sp.store.ServerID()]
				if p == nil || p.conn == nil {
					continue
				}
				p.conn.outMu.Lock()
				ctrl := p.conn.outCtrlSlots
				p.conn.outMu.Unlock()
				if ctrl >= 2 {
					active++
				}
			}
			return active == 4
		})
		if drops := emitter.engine.Stats().SlowPeerDrops; drops != 0 {
			t.Fatalf("unexpected SlowPeerDrops = %d while 4 slow peers stalled within control headroom", drops)
		}

		// (c) Verify ExportSnapshot's SQLite WAL read transaction already ended before Phase 2:
		//     commit fresh data after the 4 snapshots began, confirm udns.db-wal > 0, and verify
		//     PRAGMA wal_checkpoint(TRUNCATE) reports busy=0 and truncates udns.db-wal to 0 bytes!
		emitter.putA("snap056.example.", "wal-check.snap056.example.", "192.0.2.57")
		walPath := filepath.Join(emitter.dir, "udns.db-wal")
		if info, err := os.Stat(walPath); err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty udns.db-wal before checkpoint, stat=(%v, %v)", info, err)
		}
		busy, logFrames, checkpointed, err := emitter.store.WALCheckpoint(t.Context())
		if err != nil {
			t.Fatalf("WALCheckpoint while 4 slow peers blocked in Phase 2: %v", err)
		}
		if busy != 0 || checkpointed != logFrames {
			t.Fatalf("WAL pinned by active read-mark during Phase 2: busy=%d log=%d checkpointed=%d",
				busy, logFrames, checkpointed)
		}
		if info, err := os.Stat(walPath); err == nil && info.Size() != 0 {
			t.Fatalf("udns.db-wal size = %d after TRUNCATE checkpoint during Phase 2, want 0", info.Size())
		}

		// (b) A 5th healthy peer MUST complete its full snapshot even while all 4 slow peers remain
		//     stalled in Phase 2 (specs/008 RF-06).
		healthy := startTestNode(t, nodeConfig{
			name:          "healthy-056-5th",
			newGroup:      false,
			peers:         []string{emitter.engine.Addr()},
			disableListen: true,
			pingInterval:  500 * time.Millisecond,
			readTimeout:   15 * time.Second,
		})
		waitFor(t, 25*time.Second, "5th healthy peer completes snapshot while 4 slow peers stay blocked", func() bool {
			return healthy.store.FirstCopyDone() &&
				healthy.engine.Stats().SnapshotsReceived == 1 &&
				emitter.engine.Stats().SnapshotsSent == 1
		})
		if _, ok := healthy.hasRRset("snap056.example.", "during-slow.snap056.example.", dns.TypeA); !ok {
			t.Fatal("5th healthy peer missing RRset committed while slow peers were stalled")
		}
		if priv, err := healthy.store.Private(t.Context(), tsigKey); err != nil || string(priv.Reveal()) != "tsig-secret-056-value" {
			t.Fatalf("5th healthy peer TSIG private = (%q, %v), want tsig-secret-056-value", priv.Reveal(), err)
		}

		// (d) Cancel slow peer #3 mid-Phase 2 and verify its outbound staging file is cleaned immediately.
		if beforeEntries, err := os.ReadDir(filepath.Join(emitter.dir, "tmp")); err != nil || len(beforeEntries) != 4 {
			t.Fatalf("expected 4 active outbound spools before canceling slow peer #3, got (%d, %v)", len(beforeEntries), err)
		}
		slowPeers[3].stop()
		waitFor(t, 5*time.Second, "canceled slow peer #3 staging file cleaned up", func() bool {
			entries, err := os.ReadDir(filepath.Join(emitter.dir, "tmp"))
			return err == nil && len(entries) == 3
		})

		// Release slow peers 0..2 and verify all 3 finish their snapshots cleanly with zero leftover files.
		doRelease()
		for i := range 3 {
			sp := slowPeers[i]
			waitFor(t, 15*time.Second, fmt.Sprintf("slow peer %d completes snapshot after release", i), func() bool {
				return sp.store.FirstCopyDone() && sp.engine.Stats().SnapshotsReceived == 1
			})
			if priv, err := sp.store.Private(t.Context(), tsigKey); err != nil || string(priv.Reveal()) != "tsig-secret-056-value" {
				t.Fatalf("slow peer %d TSIG private = (%q, %v), want tsig-secret-056-value", i, priv.Reveal(), err)
			}
			if _, ok := sp.hasRRset("snap056.example.", "r-03-044.snap056.example.", dns.TypeTXT); !ok {
				t.Fatalf("slow peer %d missing final TXT RRset from snapshot", i)
			}
		}

		// Zero snapshot-*.tmp files may remain on emitter or any peer.
		for _, node := range append([]*testNode{emitter, healthy}, slowPeers[:3]...) {
			waitFor(t, 3*time.Second, fmt.Sprintf("zero leftover tmp files on %s", node.name), func() bool {
				entries, err := os.ReadDir(filepath.Join(node.dir, "tmp"))
				return (err == nil && len(entries) == 0) || os.IsNotExist(err)
			})
		}
	})

	t.Run("phase1_export_semaphore_bounds_concurrency_and_error_cleanup", func(t *testing.T) {
		srv := startTestNode(t, nodeConfig{name: "sem-056", newGroup: true})
		srv.createZone("sem056.example.")
		_, curHash, _, _ := srv.engine.secrets.snapshot()

		// Hold 2 concurrent Phase 1 exports inside marshalSnapshotFn and verify:
		//   - max concurrent exports never exceeds cap(outboundExportSem) == 2;
		//   - 3rd peer waits on outboundExportSem and unblocks cleanly on c.ctx cancel
		//     without setting protocolFailure or leaking tmp files;
		//   - Store.Item and Store.Received remain fast (< 100 ms) while 2 exports hold Phase 1.
		entered := make(chan struct{}, 4)
		release := make(chan struct{})
		var active, maxActive atomic.Int32
		srv.engine.marshalSnapshotFn = func(c store.SnapshotChunk) ([]byte, error) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			entered <- struct{}{}
			<-release
			active.Add(-1)
			return store.MarshalWireSnapshot(c)
		}

		makePC := func(id store.ServerID) (*peerConn, func()) {
			p1, p2 := net.Pipe()
			pc := newPeerConn(srv.engine, p1, tls.Server(p1, serverTLSConfig(srv.engine.cert)), false, "", id, ProtocolVersion, curHash, true)
			return pc, func() {
				pc.close()
				_ = p1.Close()
				_ = p2.Close()
			}
		}

		pc1, clean1 := makePC(0x5601)
		defer clean1()
		pc2, clean2 := makePC(0x5602)
		defer clean2()
		pc3, clean3 := makePC(0x5603)
		defer clean3()

		done1 := make(chan bool, 1)
		done2 := make(chan bool, 1)
		done3 := make(chan bool, 1)
		go func() { done1 <- pc1.sendSnapshot() }()
		go func() { done2 <- pc2.sendSnapshot() }()

		<-entered
		<-entered
		// Launch 3rd export: must block on outboundExportSem rather than entering ExportSnapshot.
		go func() { done3 <- pc3.sendSnapshot() }()
		time.Sleep(40 * time.Millisecond)
		if got := maxActive.Load(); got != defaultMaxOutboundSnapshotExports {
			t.Fatalf("max concurrent Phase 1 exports = %d, want %d", got, defaultMaxOutboundSnapshotExports)
		}

		// Store reads stay unblocked while 2/2 export slots are occupied (2/4 s.reader connections free).
		startRead := time.Now()
		if _, err := srv.store.Item(t.Context(), store.ZoneKey(mustName(t, "sem056.example."))); err != nil {
			t.Fatalf("Store.Item while 2 Phase 1 exports active: %v", err)
		}
		if _, err := srv.store.Received(t.Context()); err != nil {
			t.Fatalf("Store.Received while 2 Phase 1 exports active: %v", err)
		}
		if elapsed := time.Since(startRead); elapsed >= 100*time.Millisecond {
			t.Fatalf("store reads during 2/2 Phase 1 exports took %v, want < 100ms", elapsed)
		}

		// Cancel 3rd peer while queued on outboundExportSem: must exit promptly without protocolFailure.
		pc3.close()
		select {
		case ok := <-done3:
			if ok {
				t.Fatal("canceled pc3.sendSnapshot returned true, want false")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("pc3.sendSnapshot did not unblock after c.ctx cancel while waiting on outboundExportSem")
		}
		if pc3.protocolFailure.Load() {
			t.Fatal("canceled pc3 while waiting on semaphore must not set protocolFailure")
		}

		// Cancel pc1 & pc2 while inside Phase 1, release hook, verify semaphore returns to 0 and tmp/ is clean.
		pc1.close()
		pc2.close()
		close(release)
		<-done1
		<-done2
		srv.engine.marshalSnapshotFn = nil
		if len(srv.engine.outboundExportSem) != 0 {
			t.Fatalf("outboundExportSem leaked slots: len=%d, want 0", len(srv.engine.outboundExportSem))
		}
		if entries, err := os.ReadDir(filepath.Join(srv.dir, "tmp")); err == nil && len(entries) != 0 {
			t.Fatalf("leftover tmp files after canceled Phase 1 exports: %v", entries)
		}

		// Pre-canceled context returns immediately from acquireOutboundSnapshotExport.
		pcPreCanceled, cleanPre := makePC(0x5604)
		defer cleanPre()
		pcPreCanceled.close()
		if pcPreCanceled.sendSnapshot() {
			t.Fatal("sendSnapshot on already-canceled peer must return false")
		}

		// Outbound snapshot safety cap violation (maxSnapBytes) fails Phase 1, sets protocolFailure,
		// cleans spool, and releases semaphore.
		srv.engine.maxSnapBytes.Store(1)
		pcCap, cleanCap := makePC(0x5605)
		defer cleanCap()
		if pcCap.sendSnapshot() {
			t.Fatal("sendSnapshot exceeding maxSnapBytes must return false")
		}
		srv.engine.maxSnapBytes.Store(0)
		if !pcCap.protocolFailure.Load() {
			t.Fatal("sendSnapshot exceeding maxSnapBytes must set protocolFailure")
		}
		if len(srv.engine.outboundExportSem) != 0 {
			t.Fatalf("outboundExportSem leaked after cap error: len=%d", len(srv.engine.outboundExportSem))
		}
		if entries, err := os.ReadDir(filepath.Join(srv.dir, "tmp")); err == nil && len(entries) != 0 {
			t.Fatalf("leftover tmp files after cap error: %v", entries)
		}

		// Phase 2 encodeWireFrame error closes spool, sets protocolFailure, and leaves tmp/ empty.
		srv.engine.encodeFrameFn = func(string, any) ([]byte, error) {
			return nil, errors.New("injected phase2 encode error")
		}
		pcEnc, cleanEnc := makePC(0x5606)
		defer cleanEnc()
		if pcEnc.sendSnapshot() {
			t.Fatal("sendSnapshot on Phase 2 encode error must return false")
		}
		srv.engine.encodeFrameFn = nil
		if !pcEnc.protocolFailure.Load() {
			t.Fatal("sendSnapshot on Phase 2 encode error must set protocolFailure")
		}
		if entries, err := os.ReadDir(filepath.Join(srv.dir, "tmp")); err == nil && len(entries) != 0 {
			t.Fatalf("leftover tmp files after Phase 2 encode error: %v", entries)
		}

		// NewSnapshotSpool error (tmp path blocked by regular file) closes conn, sets protocolFailure,
		// and releases semaphore.
		badNode := startTestNode(t, nodeConfig{name: "badtmp-056", newGroup: true})
		if err := os.WriteFile(filepath.Join(badNode.dir, "tmp"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, badHash, _, _ := badNode.engine.secrets.snapshot()
		bp1, bp2 := net.Pipe()
		defer func() { _ = bp1.Close(); _ = bp2.Close() }()
		bpc := newPeerConn(badNode.engine, bp1, tls.Server(bp1, serverTLSConfig(badNode.engine.cert)), false, "", 0x5607, ProtocolVersion, badHash, true)
		defer bpc.close()
		if bpc.sendSnapshot() {
			t.Fatal("sendSnapshot with broken tmp dir must return false")
		}
		if !bpc.protocolFailure.Load() {
			t.Fatal("sendSnapshot with broken tmp dir must set protocolFailure")
		}
		if len(badNode.engine.outboundExportSem) != 0 {
			t.Fatalf("outboundExportSem leaked after NewSnapshotSpool error: len=%d", len(badNode.engine.outboundExportSem))
		}
	})
}

// TestAudit066DiffAlgSpareP2PUnpublishedAndLegacyPeer verifies task 066 across two real sync.Engines:
//   - Canceling an Algorithm Rollover (alg 13 -> alg 15) in Step 2 produces a different-algorithm KeySpare
//     in DNSSECActive with non-zero d.PlanVersion() distinct from k2.Version.
//   - collectRemovedKeyMonitors tracks the KeySpare across default and named views using d.PlanVersion()
//     (and hasAlgorithmRollover returns true).
//   - While peer B shuts down at 2h into Phase A and reboots on day 30 still publishing [K1, K2], node A
//     sees B synchronized (Received(0) == true) yet keeps Unpublished == 0 until B withdraws K2 in all
//     views for TTL_DNSKEY + D_prop, after which FinishDNSSEC prunes trackers cleanly.
//   - A legacy wire peer omitting msgHave.Published emits WarningIncompatibleVersion and blocks
//     Unpublished during DNSSECActive with a different-algorithm KeySpare (but NOT for a same-algorithm
//     KeySpare), clearing immediately once upgraded.
func TestAudit066DiffAlgSpareP2PUnpublishedAndLegacyPeer(t *testing.T) {
	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	type nodeSignPolicy struct {
		mu             sync.Mutex
		skipPublishKey map[string]map[string]bool
	}
	makePolicySigner := func(pol *nodeSignPolicy) store.Signer {
		return func(_ context.Context, z store.ZoneToSign) (*dns.Zone, error) {
			if len(z.DNSSEC.Keys) == 0 {
				return nil, nil
			}
			pol.mu.Lock()
			omit := maps.Clone(pol.skipPublishKey[z.Key.View])
			pol.mu.Unlock()

			var privs []*dnssec.PrivateKey
			var pubs []dnssec.PublicKey
			for i := range z.DNSSEC.Keys {
				k := &z.DNSSEC.Keys[i]
				sec, err := z.Private(k.ID)
				if err != nil {
					continue
				}
				pk, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, sec.Reveal())
				if err != nil {
					return nil, err
				}
				privs = append(privs, pk)
				if !omit[k.ID] {
					pubs = append(pubs, pk.Public())
				}
			}
			if len(privs) == 0 || len(pubs) == 0 {
				return nil, dnssec.ErrNoKey
			}
			sets, err := dnssec.ApexSets(z.Zone.Name(), 3600, dnssec.NSEC3, pubs...)
			if err != nil {
				return nil, err
			}
			withApex := z.Zone.WithApexSets(sets...)
			signing, err := dnssec.StartWithOptions(withApex, dnssec.Config{Denial: dnssec.NSEC3, Keys: privs}, dnssec.StartOptions{Published: pubs}, nil)
			if err != nil {
				return nil, err
			}
			if err := signing.Sign(baseTime, 10000); err != nil {
				return nil, err
			}
			signed, err := signing.FinishAt(baseTime)
			if err != nil {
				return nil, err
			}
			return signed.Zone().With(signed), nil
		}
	}

	t.Run("TwoRealEnginesCancelInStep2PeerRebootDay30AndWithdraw", func(t *testing.T) {
		clkA := newTestClock(baseTime)
		clkB := newTestClock(baseTime)
		netSim := newPartitionNet(0)

		nodeA := startTestNode(t, nodeConfig{
			name:         "spare-a",
			newGroup:     true,
			clock:        clkA,
			pingInterval: 40 * time.Millisecond,
			readTimeout:  2 * time.Second,
			dialContext:  netSim.dialerFor("spare-a"),
		})
		netSim.register("spare-a", nodeA.engine.Addr())
		nodeB := startTestNode(t, nodeConfig{
			name:         "spare-b",
			peers:        []string{nodeA.engine.Addr()},
			clock:        clkB,
			pingInterval: 40 * time.Millisecond,
			readTimeout:  2 * time.Second,
			dialContext:  netSim.dialerFor("spare-b"),
		})
		netSim.register("spare-b", nodeB.engine.Addr())
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		polA := &nodeSignPolicy{skipPublishKey: map[string]map[string]bool{"": {}, "eu": {}}}
		polB := &nodeSignPolicy{skipPublishKey: map[string]map[string]bool{"": {}, "eu": {}}}
		if _, err := nodeA.store.SetSigner(t.Context(), makePolicySigner(polA)); err != nil {
			t.Fatal(err)
		}
		if _, err := nodeB.store.SetSigner(t.Context(), makePolicySigner(polB)); err != nil {
			t.Fatal(err)
		}

		// Create zone + named view "eu", enable alg 13 (K1), confirm DS, roll to alg 15 (K2) in Step 2
		// (both nodes publish [K1, K2] in default and eu views).
		nodeA.createZone("spare.example.")
		zName := mustName(t, "spare.example.")
		defKey := store.ZoneKey(zName)
		euKey := store.ZoneViewKey(zName, "eu")
		viewData, err := json.Marshal(store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
		if err != nil {
			t.Fatal(err)
		}
		rrEU, err := dns.ParseRRset(zName, dns.TypeA, 3600, []string{"198.51.100.1"}, zName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nodeA.store.Commit(t.Context(), store.Edit{
			Author: "admin",
			Source: store.SourceAPI,
			Items: []store.EditItem{
				{Key: euKey, Value: store.Value{Data: viewData}},
				{Key: store.RRsetViewKey(zName, "eu", zName, dns.TypeA), Value: store.Value{RRset: &rrEU}},
			},
		}); err != nil {
			t.Fatal(err)
		}

		k1Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		k2Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
		d0, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d0.Version, Action: store.EnableDNSSEC,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: k1Priv.Public().AppendData(nil), Private: store.Private(k1Priv.Secret())},
		}); err != nil {
			t.Fatal(err)
		}
		d1, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d1.Version, Action: store.ConfirmDS, DSTTL: 3600,
		}); err != nil {
			t.Fatal(err)
		}
		d2, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d2.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgED25519, PublicKey: k2Priv.Public().AppendData(nil), Private: store.Private(k2Priv.Secret())},
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		// CancelDNSSEC in Step 2: K2 becomes a different-algorithm KeySpare in DNSSECActive.
		d3, _ := nodeA.store.DNSSEC(defKey)
		k2ID := d3.Keys[0].ID
		k2Ver := d3.Keys[0].Version
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: defKey, Base: d3.Version, Action: store.CancelDNSSEC,
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)

		dCancel, _ := nodeA.store.DNSSEC(defKey)
		planVer := dCancel.PlanVersion()
		if dCancel.State != store.DNSSECActive || len(dCancel.Keys) != 2 || dCancel.Keys[1].Role != store.KeySpare {
			t.Fatalf("unexpected DNSSEC state after cancel: %+v", dCancel)
		}
		if planVer.IsZero() || planVer == k2Ver {
			t.Fatalf("expected non-zero PlanVersion (%v) != k2Ver (%v)", planVer, k2Ver)
		}
		if !nodeA.engine.hasAlgorithmRollover() {
			t.Fatal("hasAlgorithmRollover() = false, want true while different-algorithm KeySpare exists in DNSSECActive")
		}
		monitors := nodeA.engine.collectRemovedKeyMonitors()
		if len(monitors) != 2 {
			t.Fatalf("collectRemovedKeyMonitors() = %+v, want 2 monitors (default + eu)", monitors)
		}
		for _, m := range monitors {
			if m.sk.Key != k2ID || m.since != planVer {
				t.Fatalf("unexpected monitor %+v, want key=%s since=%v", m, k2ID, planVer)
			}
		}

		// Simulate task 066 scenario: B goes offline 2h into Phase A (still publishing [K1, K2]);
		// A withdraws K2 after Phase A, advances to Day 30; B reconnects on Day 30 still publishing [K1, K2].
		clkA.advance(2 * time.Hour)
		clkB.advance(2 * time.Hour)
		netSim.setIsolated("spare-b", true)
		waitFor(t, 4*time.Second, "A sees B offline at 2h into Phase A", func() bool {
			return nodeA.engine.Status().PeersConnected == 0
		})
		polA.mu.Lock()
		polA.skipPublishKey[""][k2ID] = true
		polA.skipPublishKey["eu"][k2ID] = true
		polA.mu.Unlock()
		if _, err := nodeA.store.Resign(t.Context(), defKey, euKey); err != nil {
			t.Fatal(err)
		}
		clkA.advance(30 * 24 * time.Hour)
		clkB.advance(30 * 24 * time.Hour)

		// B comes back online at Day 30 still publishing [K1, K2] in both views!
		netSim.setIsolated("spare-b", false)
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		waitFor(t, 3*time.Second, "A confirms B caught up while still publishing K2", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Received(time.Minute) && nodeA.engine.Published(defKey, k2ID) > 0
		})
		// Even though B is synchronized (Received == true), Unpublished MUST stay 0 on both views!
		if gotDef, gotEU := nodeA.engine.Unpublished(defKey, k2ID, planVer), nodeA.engine.Unpublished(euKey, k2ID, planVer); gotDef != 0 || gotEU != 0 {
			t.Fatalf("Unpublished while B still publishes [K1, K2] = (def=%s, eu=%s), want (0, 0)", gotDef, gotEU)
		}

		// B finishes Phase A and withdraws K2 on default view first (eu still publishes K2).
		polB.mu.Lock()
		polB.skipPublishKey[""][k2ID] = true
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), defKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B Unpublished K2 on default while eu remains 0", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Unpublished(defKey, k2ID, planVer) > 0 && nodeA.engine.Unpublished(euKey, k2ID, planVer) == 0
		})

		// B withdraws K2 on eu view too; advance TTL_DNSKEY + D_prop (61m) -> Unpublished reaches threshold!
		polB.mu.Lock()
		polB.skipPublishKey["eu"][k2ID] = true
		polB.mu.Unlock()
		if _, err := nodeB.store.Resign(t.Context(), euKey); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, "A sees B Unpublished K2 on eu", func() bool {
			clkA.advance(50 * time.Millisecond)
			return nodeA.engine.Unpublished(euKey, k2ID, planVer) > 0
		})
		const wantUnpub = time.Hour + dnssec.PropagationDelay
		clkA.advance(wantUnpub)
		if gotDef, gotEU := nodeA.engine.Unpublished(defKey, k2ID, planVer), nodeA.engine.Unpublished(euKey, k2ID, planVer); gotDef < wantUnpub || gotEU < wantUnpub {
			t.Fatalf("Unpublished after B withdrew K2 for %s = (def=%s, eu=%s), want >= %s", wantUnpub, gotDef, gotEU, wantUnpub)
		}

		// FinishDNSSEC deletes K2 -> batchSeqCache & p.unpublished prune cleanly, hasAlgorithmRollover becomes false!
		dFin, _ := nodeA.store.DNSSEC(defKey)
		if _, err := nodeA.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceServer, Zone: defKey, Base: dFin.Version, Action: store.FinishDNSSEC,
		}); err != nil {
			t.Fatal(err)
		}
		waitAllSynchronized(t, 5*time.Second, nodeA, nodeB)
		if nodeA.engine.hasAlgorithmRollover() {
			t.Fatal("hasAlgorithmRollover() = true after FinishDNSSEC removed KeySpare, want false")
		}
		waitFor(t, 3*time.Second, "batchSeqCache and p.unpublished pruned after KeySpare FinishDNSSEC", func() bool {
			nodeA.engine.mu.RLock()
			defer nodeA.engine.mu.RUnlock()
			p := nodeA.engine.peers[nodeB.store.ServerID()]
			return len(nodeA.engine.batchSeqCache) == 0 && (p == nil || len(p.unpublished) == 0)
		})
	})

	t.Run("D0034LegacyWirePeerWarningOnDiffAlgSpareAndSilentOnSameAlgSpare", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{
			name:         "d0034-066",
			newGroup:     true,
			clock:        clk,
			pingInterval: 5 * time.Second,
			readTimeout:  10 * time.Second,
		})
		signer := newTestSigner(t, srv)
		defer func() { _ = signer.Shutdown(context.Background()) }()

		const legacyID store.ServerID = 0x6601
		rawConn := handshakeRawClient(t, srv, legacyID)
		defer func() { _ = rawConn.Close() }()

		legacyHave, err := encodeFrame(msgTypeHave, msgHave{
			Summary: map[string]uint64{legacyID.String(): 0},
			State:   StateSynchronized,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(rawConn, legacyHave); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, "srv records legacy peer without published", func() bool {
			return srv.engine.HasLegacyPeerWithoutPublished()
		})

		srv.createZone("spare-d0034.example.")
		zk := store.ZoneKey(mustName(t, "spare-d0034.example."))
		k1Priv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		kSamePriv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
		kDiffPriv, _ := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)

		d0, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d0.Version, Action: store.EnableDNSSEC,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: k1Priv.Public().AppendData(nil), Private: store.Private(k1Priv.Secret())},
		})
		d1, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d1.Version, Action: store.ConfirmDS, DSTTL: 3600,
		})

		// Same-algorithm canceled roll (13 -> 13): DNSSECActive with same-alg KeySpare must NOT trigger warning!
		d2, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d2.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgECDSAP256SHA256, PublicKey: kSamePriv.Public().AppendData(nil), Private: store.Private(kSamePriv.Secret())},
		})
		d3, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d3.Version, Action: store.CancelDNSSEC,
		})
		if srv.engine.hasAlgorithmRollover() || hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) {
			t.Fatalf("same-algorithm KeySpare must not emit WarningIncompatibleVersion: warnings=%+v", srv.engine.Status().Warnings)
		}

		// Different-algorithm canceled roll (13 -> 15): DNSSECActive with diff-alg KeySpare MUST trigger
		// WarningIncompatibleVersion and hold Unpublished == 0!
		d4, _ := srv.store.DNSSEC(zk)
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d4.Version, Action: store.RollDNSSECKey,
			NewKey: store.NewDNSSECKey{Algorithm: dnssec.AlgED25519, PublicKey: kDiffPriv.Public().AppendData(nil), Private: store.Private(kDiffPriv.Secret())},
		})
		d5, _ := srv.store.DNSSEC(zk)
		kDiffID := d5.Keys[0].ID
		_, _ = srv.store.ChangeDNSSEC(t.Context(), store.DNSSECChange{
			Author: "admin", Source: store.SourceAPI, Zone: zk, Base: d5.Version, Action: store.CancelDNSSEC,
		})
		d6, _ := srv.store.DNSSEC(zk)
		planVer := d6.PlanVersion()
		orig, planSeq, ok, err := srv.store.BatchOriginSeq(t.Context(), planVer)
		if err != nil || !ok || planSeq == 0 {
			t.Fatalf("BatchOriginSeq(planVer) = (%v, %d, %v, %v)", orig, planSeq, ok, err)
		}

		if !srv.engine.hasAlgorithmRollover() {
			t.Fatal("expected hasAlgorithmRollover() == true for different-algorithm KeySpare")
		}
		if !hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) {
			t.Fatalf("expected WarningIncompatibleVersion for different-algorithm KeySpare with legacy peer, got %+v", srv.engine.Status().Warnings)
		}
		foundPeerWarn := false
		for _, ps := range srv.engine.Peers() {
			if ps.ID == legacyID.String() && hasWarningCode(ps.Warnings, WarningIncompatibleVersion) {
				foundPeerWarn = true
			}
		}
		if !foundPeerWarn {
			t.Fatalf("expected peer WarningIncompatibleVersion, peers=%+v", srv.engine.Peers())
		}
		clk.advance(2 * time.Hour)
		if got := srv.engine.Unpublished(zk, kDiffID, planVer); got != 0 {
			t.Fatalf("Unpublished with legacy peer = %s, want 0", got)
		}

		// Legacy peer upgrades, synchronizes past planSeq, and sends Published without kDiffID:
		// warning clears and Unpublished starts advancing!
		upgradedPubs := []servedKey{}
		upgradedHave, err := encodeFrame(msgTypeHave, msgHave{
			Summary:   map[string]uint64{legacyID.String(): 0, orig.String(): planSeq},
			Published: &upgradedPubs,
			State:     StateSynchronized,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAll(rawConn, upgradedHave); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, "upgraded peer clears warning and starts Unpublished for KeySpare", func() bool {
			clk.advance(50 * time.Millisecond)
			return !srv.engine.HasLegacyPeerWithoutPublished() &&
				!hasWarningCode(srv.engine.Status().Warnings, WarningIncompatibleVersion) &&
				srv.engine.Unpublished(zk, kDiffID, planVer) > 0
		})
	})
}

func TestAudit085_087_088_089SyncHardening(t *testing.T) {
	baseTime := time.Unix(1_800_000_000, 0).UTC()

	t.Run("V14a applyLoop skips queued snapshot on protocolFailure and releases slot", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{name: "s1", newGroup: true, clock: clk})
		sp, err := srv.store.NewSnapshotSpool()
		if err != nil {
			t.Fatal(err)
		}
		released := make(chan struct{}, 1)
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()
		pc := newPeerConn(srv.engine, c1, tls.Client(c1, clientTLSConfig(srv.engine.cert)), true, "", 99, ProtocolVersion, secretDigest{}, false)
		pc.protocolFailure.Store(true)
		pc.applyCh <- applyItem{
			snapshotSpool: sp,
			releaseSnap:   func() { released <- struct{}{} },
		}
		pc.wg.Add(1)
		go pc.applyLoop(t.Context())
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Fatal("applyLoop did not discard snapshotSpool and release slot on protocolFailure")
		}
		pc.close()
		pc.wg.Wait()
	})

	t.Run("V16 sendHave error sets protocolFailure and closes conn", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{name: "s1", newGroup: true, clock: clk})
		_ = srv.store.Close() // force buildHave DB read error while pc.ctx is still open
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()
		pc := newPeerConn(srv.engine, c1, tls.Client(c1, clientTLSConfig(srv.engine.cert)), true, "", 99, ProtocolVersion, secretDigest{}, false)
		if ok := pc.sendHave(t.Context()); ok {
			t.Fatal("expected sendHave to fail on closed store")
		}
		if !pc.protocolFailure.Load() {
			t.Fatal("expected protocolFailure=true after sendHave error")
		}
		if pc.ctx.Err() == nil {
			t.Fatal("expected sendHave error to close peerConn instead of leaving zombie connection")
		}
	})

	t.Run("V41a advancePeerHave does not advance caughtUpAt without msgHave", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{name: "s1", newGroup: true, clock: clk})
		peerID := store.ServerID(0x123456)
		srv.engine.recordPeerHave(peerID, map[store.ServerID]uint64{peerID: 0}, StateSynchronized, false, nil, nil, nil)
		srv.engine.mu.RLock()
		t0 := srv.engine.peers[peerID].caughtUpAt
		srv.engine.mu.RUnlock()

		clk.advance(10 * time.Second)
		srv.engine.advancePeerHave(peerID, peerID, 1)

		srv.engine.mu.RLock()
		got := srv.engine.peers[peerID].caughtUpAt
		srv.engine.mu.RUnlock()
		if got != t0 {
			t.Fatalf("advancePeerHave prematurely moved caughtUpAt from %v to %v without msgHave", t0, got)
		}
	})

	t.Run("V41b handleApplyError closes connection on transient local store error", func(t *testing.T) {
		clk := newTestClock(baseTime)
		srv := startTestNode(t, nodeConfig{name: "s1", newGroup: true, clock: clk})
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()
		pc := newPeerConn(srv.engine, c1, tls.Client(c1, clientTLSConfig(srv.engine.cert)), true, "", 99, ProtocolVersion, secretDigest{}, false)
		pc.handleApplyError(store.Batch{BatchInfo: store.BatchInfo{Origin: 99, Seq: 5}}, store.ErrIO)
		if !pc.protocolFailure.Load() {
			t.Fatal("expected protocolFailure=true on transient apply error")
		}
		if pc.ctx.Err() == nil {
			t.Fatal("expected connection closed on transient apply error to avoid permanent sequence gap")
		}
	})
}
