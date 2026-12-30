package sync

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestGenerateRollingUpgradeV3ToV4AntiHOLAndConvergence(t *testing.T) {
	ctx := t.Context()

	// Step 1: Node A (v0.18.0, proto 2..4) and Node B (v0.17.0, proto 2..3) form a synchronized group.
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-v18",
		newGroup:    true,
		protocolMin: MinProtocolVersion, // 2
		protocolMax: ProtocolVersion,    // 4
		software:    "0.18.0-test",
	})
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-v17",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,      // 2
		protocolMax: PreviousProtocolVersion, // 3 (simulating v0.17.0)
		software:    "0.17.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	rev := mustName(t, "0.2.192.in-addr.arpa.")
	fwd := mustName(t, "clients.example.com.")
	nodeA.createZone("0.2.192.in-addr.arpa.")
	nodeA.createZone("clients.example.com.")

	// Named view on fwd.
	vd, err := store.EncodeViewData(store.ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.ZoneViewKey(fwd, "internal"), Value: store.Value{Data: vd}}},
	}); err != nil {
		t.Fatal(err)
	}
	// v3 multi-tenant item replicates freely between v3 and v4 with zero warnings.
	tenant1 := store.TenantKey("t-v3")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: tenant1, Value: ValueJSON(`{"name":"Tenant V3"}`)}},
	}); err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)
	if _, err := nodeB.store.Item(ctx, tenant1); err != nil {
		t.Fatalf("nodeB (v3) missing v3 tenant before v4 writes: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("unexpected WarningIncompatibleVersion before v4 writes: %+v", nodeA.engine.Status().Warnings)
	}

	// Step 2: Node A writes a v4 KindGenerateRule (linked_pair reverse -> forward) FIRST!
	meta := store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}
	if _, _, err := nodeA.store.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID: "pair-v4", Priority: 10,
		Mode: "range", Start: 1, Stop: 254, LHS: "$", TTL: 3600, Type: "PTR",
		RHS: "host-$.clients.example.com.", LinkedPair: true, LinkedZone: "clients.example.com.",
	}, meta); err != nil {
		t.Fatalf("CreateGenerateRule on nodeA: %v", err)
	}

	waitFor(t, 5*time.Second, "nodeA emits WarningIncompatibleVersion for withheld v4 generate rule", func() bool {
		if !hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
			return false
		}
		for _, ps := range nodeA.engine.Peers() {
			if ps.ID == nodeB.store.ServerID().String() {
				return ps.Connected && hasWarningCode(ps.Warnings, WarningIncompatibleVersion)
			}
		}
		return false
	})

	// Step 3: Prove anti-HOL! Write v2 RRset AND v3 KindTenant AFTER the held v4 batch -> nodeB (v3) MUST receive both!
	nodeA.putA("clients.example.com.", "after-v4.clients.example.com.", "192.0.2.99")
	tenant2 := store.TenantKey("after-v4-tenant")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: tenant2, Value: ValueJSON(`{"name":"After V4"}`)}},
	}); err != nil {
		t.Fatal(err)
	}

	afterV4Name := mustName(t, "after-v4.clients.example.com.")
	waitFor(t, 10*time.Second, "nodeB (v3) receives v2 RRset and v3 tenant behind held v4 generate rule", func() bool {
		if _, err := nodeB.store.Item(ctx, store.RRsetKey(fwd, afterV4Name, dns.TypeA)); err != nil {
			return false
		}
		_, err := nodeB.store.Item(ctx, tenant2)
		return err == nil
	})

	// Confirm zero InvalidBatches, v4 rule still withheld from nodeB, and ZERO snapshot loop on another pure v4 write!
	if _, err := nodeB.store.Item(ctx, store.GenerateRuleKey(rev, "", "pair-v4")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nodeB (v3) unexpectedly has v4 KindGenerateRule: err=%v", err)
	}
	if nodeB.engine.Stats().InvalidBatches != 0 || nodeA.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("unexpected InvalidBatches: A=%d B=%d", nodeA.engine.Stats().InvalidBatches, nodeB.engine.Stats().InvalidBatches)
	}
	snapsStable := nodeA.engine.Stats().SnapshotsSent
	if _, _, err := nodeA.store.CreateGenerateRule(ctx, fwd, "internal", store.GenerateRule{
		ID: "view-v4", Priority: 1, Mode: "range", Start: 1, Stop: 10, LHS: "int-$", TTL: 300, Type: "A", RHS: "10.0.0.$",
	}, meta); err != nil {
		t.Fatalf("second pure v4 CreateGenerateRule: %v", err)
	}
	time.Sleep(350 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsStable {
		t.Fatalf("pure v4 KindGenerateRule write caused redundant snapshot resend: %d -> %d", snapsStable, snapsAfter)
	}

	// Step 4: Mixed batch (v2 RRset + v4 KindGenerateRule in ONE commit) delivers the v2 RRset to nodeB (v3)!
	mixedRR := mustRRset(t, "mixed.clients.example.com.", dns.TypeA, 300, "198.51.100.7")
	eiGen, _, err := store.GenerateRuleEditItem(fwd, "", store.GenerateRule{
		ID: "mixed-v4", Mode: "range", Start: 1, Stop: 5, LHS: "m-$", TTL: 300, Type: "TXT", RHS: `"m"`,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.RRsetKey(fwd, mustName(t, "mixed.clients.example.com."), dns.TypeA), Value: store.Value{RRset: mixedRR}},
			eiGen,
		},
	}); err != nil {
		t.Fatalf("commit mixed v2+v4 batch: %v", err)
	}
	waitFor(t, 10*time.Second, "nodeB (v3) receives v2 RRset from mixed v2+v4 batch", func() bool {
		_, ok := nodeB.hasRRset("clients.example.com.", "mixed.clients.example.com.", dns.TypeA)
		return ok
	})

	// Reverse direction: nodeB (v3) writes DNS RRset -> replicates cleanly to nodeA (v4)!
	nodeB.putA("clients.example.com.", "from-v17.clients.example.com.", "192.0.2.17")
	waitFor(t, 5*time.Second, "nodeA (v4) receives v2 edit from nodeB (v3)", func() bool {
		_, ok := nodeA.hasRRset("clients.example.com.", "from-v17.clients.example.com.", dns.TypeA)
		return ok
	})

	// Step 5: Upgrade Node B to v0.18.0 (proto 2..4) -> full convergence of all v4 KindGenerateRule + paired snapshot + warning cleared!
	nodeB.stop()
	nodeBUpgraded := startTestNode(t, nodeConfig{
		name:        "node-b-v18",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.18.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUpgraded)

	for _, k := range []store.Key{
		store.GenerateRuleKey(rev, "", "pair-v4"),
		store.GenerateRuleKey(fwd, "internal", "view-v4"),
		store.GenerateRuleKey(fwd, "", "mixed-v4"),
	} {
		want, err := nodeA.store.Item(ctx, k)
		if err != nil {
			t.Fatalf("nodeA missing %s: %v", k, err)
		}
		got, err := nodeBUpgraded.store.Item(ctx, k)
		if err != nil {
			t.Fatalf("nodeBUpgraded missing %s after upgrade: %v", k, err)
		}
		if got.Version != want.Version || string(got.Value.Data) != string(want.Value.Data) {
			t.Fatalf("nodeBUpgraded %s mismatch", k)
		}
	}
	// Verify compiled ServedSnapshot on nodeBUpgraded has both own AND paired rules!
	if snap := nodeBUpgraded.store.ServedSnapshot(); snap.LookupGenerate(rev, "").OwnCount() != 1 ||
		snap.LookupGenerate(fwd, "").OwnCount() != 1 ||
		snap.LookupGenerate(fwd, "").PairedCount() != 1 ||
		snap.LookupGenerate(fwd, "internal").OwnCount() != 1 {
		t.Fatalf("nodeBUpgraded ServedSnapshot generate sets incomplete")
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
	if hasWarningCode(nodeBUpgraded.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeBUpgraded unexpected WarningIncompatibleVersion: %+v", nodeBUpgraded.engine.Status().Warnings)
	}
}

func TestGeneratePrunedV4SnapshotForV3JoiningPeerAndUpgrade(t *testing.T) {
	ctx := t.Context()

	clk := newTestClock(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC))
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-pruned-v4",
		newGroup:    true,
		clock:       clk,
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.18.0-test",
	})
	rev := mustName(t, "0.2.192.in-addr.arpa.")
	fwd := mustName(t, "pruned-gen.example.")
	nodeA.createZone("0.2.192.in-addr.arpa.")
	nodeA.createZone("pruned-gen.example.")
	if _, _, err := nodeA.store.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID: "pruned-rule", Mode: "range", Start: 1, Stop: 50, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "p-$.pruned-gen.example.", LinkedPair: true, LinkedZone: "pruned-gen.example.",
	}, store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}); err != nil {
		t.Fatal(err)
	}

	// Advance clock past SyncMin (7d) and prune historical batches while keeping live KindGenerateRule item.
	clk.advance(10 * 24 * time.Hour)
	if _, err := nodeA.store.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge: %v", err)
	}

	// Node C joins fresh as v3 (proto 2..3): receives filtered snapshot without KindGenerateRule and no loop!
	nodeCDir := t.TempDir()
	nodeC := startTestNode(t, nodeConfig{
		name:        "node-c-v17",
		dir:         nodeCDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: PreviousProtocolVersion, // 3
		software:    "0.17.0-test",
	})
	waitFor(t, 10*time.Second, "nodeC (v3) completes filtered snapshot and nodeA emits WarningIncompatibleVersion", func() bool {
		return nodeC.store.FirstCopyDone() &&
			hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})
	snapsBefore := nodeA.engine.Stats().SnapshotsSent
	time.Sleep(300 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsBefore {
		t.Fatalf("filtered v3 snapshot looped: %d -> %d", snapsBefore, snapsAfter)
	}
	if _, err := nodeC.store.Item(ctx, store.GenerateRuleKey(rev, "", "pruned-rule")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("v3 nodeC unexpectedly has v4 pruned-rule: %v", err)
	}

	// Upgrade Node C to v4 -> receives full snapshot including pruned-rule and compiles paired rule on fwd!
	nodeC.stop()
	nodeCUpgraded := startTestNode(t, nodeConfig{
		name:        "node-c-v18",
		dir:         nodeCDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.18.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeCUpgraded)
	if _, err := nodeCUpgraded.store.Item(ctx, store.GenerateRuleKey(rev, "", "pruned-rule")); err != nil {
		t.Fatalf("nodeCUpgraded missing pruned-rule after upgrade: %v", err)
	}
	if nodeCUpgraded.store.ServedSnapshot().LookupGenerate(fwd, "").PairedCount() != 1 {
		t.Fatalf("nodeCUpgraded missing compiled paired rule on fwd after upgrade")
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestGenerateCluster3NodesPartitionAndPairedConvergence(t *testing.T) {
	ctx := t.Context()
	pnet := newPartitionNet(0)

	n1 := startTestNode(t, nodeConfig{
		name: "ns1", newGroup: true,
		listener: pnet.listen(t, "ns1"), dialContext: pnet.dialerFor("ns1"),
	})
	n2 := startTestNode(t, nodeConfig{
		name: "ns2", peers: []string{n1.engine.Addr()},
		listener: pnet.listen(t, "ns2"), dialContext: pnet.dialerFor("ns2"),
	})
	waitAllSynchronized(t, 10*time.Second, n1, n2)

	rev := mustName(t, "0.2.192.in-addr.arpa.")
	fwd := mustName(t, "mesh.example.")
	n1.createZone("0.2.192.in-addr.arpa.")
	n1.createZone("mesh.example.")
	meta := store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}
	rInit, resInit, err := n1.store.CreateGenerateRule(ctx, rev, "", store.GenerateRule{
		ID: "mesh-pair", Priority: 10, Mode: "range", Start: 1, Stop: 100, LHS: "$", TTL: 300, Type: "PTR",
		RHS: "n-$.mesh.example.", LinkedPair: true, LinkedZone: "mesh.example.",
	}, meta)
	if err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, n1, n2)

	// Node 3 joins late via streaming snapshot!
	n3 := startTestNode(t, nodeConfig{
		name: "ns3", peers: []string{n1.engine.Addr(), n2.engine.Addr()},
		listener: pnet.listen(t, "ns3"), dialContext: pnet.dialerFor("ns3"),
	})
	waitAllSynchronized(t, 15*time.Second, n1, n2, n3)

	// Partition ns2 and make concurrent edits to the same rule ID on ns1 and ns2!
	pnet.setIsolated("ns2", true)
	if _, _, err := n1.store.UpdateGenerateRule(ctx, rev, "", rInit.Rule.ID, store.GenerateRule{
		Priority: 10, Mode: "range", Start: 1, Stop: 150, LHS: "$", TTL: 600, Type: "PTR",
		RHS: "a-$.mesh.example.", LinkedPair: true, LinkedZone: "mesh.example.",
	}, resInit.Version, meta); err != nil {
		t.Fatalf("ns1 partitioned update: %v", err)
	}
	if _, _, err := n2.store.UpdateGenerateRule(ctx, rev, "", rInit.Rule.ID, store.GenerateRule{
		Priority: 10, Mode: "range", Start: 1, Stop: 200, LHS: "$", TTL: 900, Type: "PTR",
		RHS: "b-$.mesh.example.", LinkedPair: true, LinkedZone: "mesh.example.",
	}, resInit.Version, meta); err != nil {
		t.Fatalf("ns2 partitioned update: %v", err)
	}
	pnet.setIsolated("ns2", false)

	waitAllSynchronized(t, 15*time.Second, n1, n2, n3)

	// All 3 nodes must converge identically on both rev and paired fwd snapshots!
	wantRule, err := n1.store.GetGenerateRule(ctx, rev, "", "mesh-pair")
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := json.Marshal(wantRule)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []*testNode{n2, n3} {
		gotRule, err := node.store.GetGenerateRule(ctx, rev, "", "mesh-pair")
		if err != nil {
			t.Fatalf("%s missing mesh-pair: %v", node.name, err)
		}
		gotJSON, err := json.Marshal(gotRule)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("%s diverged: got %s, want %s", node.name, gotJSON, wantJSON)
		}
		if node.store.ServedSnapshot().LookupGenerate(fwd, "").PairedCount() != 1 {
			t.Fatalf("%s missing paired rule on fwd", node.name)
		}
	}
}
