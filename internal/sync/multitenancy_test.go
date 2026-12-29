package sync

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestMultitenancyRollingUpgradeFailClosedV2ToV3(t *testing.T) {
	ctx := t.Context()

	// Step 1: Node A (v0.16.0, proto 2..3) and Node B (v0.15.0, proto 1..2) form a synchronized group.
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-v16",
		newGroup:    true,
		protocolMin: PreviousProtocolVersion, // 2
		protocolMax: ProtocolVersion,         // 3
		software:    "0.16.0-test",
	})
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-v15",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion, // 2 (simulating v0.15.0)
		software:    "0.15.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	z := mustName(t, "corp.example.")
	nodeA.createZone("corp.example.")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "alice"},
			Value:   store.Value{Data: json.RawMessage(`{"role":"user"}`)},
			Private: store.Private("alice-hash"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceAPI, Name: "shared-web",
	}); err != nil {
		t.Fatal(err)
	}
	legacyPermKey := store.Key{Kind: store.KindPermission, Zone: z, Account: "alice"}
	legacyPermRes, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   legacyPermKey,
			Value: store.Value{Data: json.RawMessage(`{"role":"editor"}`)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	// Confirm Node B (v2) has legacy KindPermission and zero warnings.
	if _, err := nodeB.store.Item(ctx, legacyPermKey); err != nil {
		t.Fatalf("nodeB missing legacy KindPermission: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("unexpected WarningIncompatibleVersion before v3 writes: %+v", nodeA.engine.Status().Warnings)
	}

	// Step 2: Node A revokes legacy KindPermission (v2 batch) FIRST, then writes v3 multi-tenant items!
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: legacyPermKey, Base: legacyPermRes.Version}},
	}); err != nil {
		t.Fatalf("revoke legacy KindPermission: %v", err)
	}

	scopedKey := store.ScopedPermissionKey(z, "alice")
	groupPermKey := store.GroupPermissionKey("alice", "shared-web")
	tenantKey := store.TenantKey("acme")
	memberKey := store.TenantMemberKey("alice", "acme")

	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   scopedKey,
			Value: store.Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"internal":"editor"}}`)},
		}},
	}); err != nil {
		t.Fatalf("commit KindScopedPermission: %v", err)
	}
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: groupPermKey, Value: store.Value{Data: json.RawMessage(`{"role":"editor"}`)}},
			{Key: tenantKey, Value: store.Value{Data: json.RawMessage(`{"name":"Acme","max_zones":50}`)}},
			{Key: memberKey, Value: store.Value{Data: json.RawMessage(`{"role":"tenant_admin"}`)}},
		},
	}); err != nil {
		t.Fatalf("commit group-perm/tenant/tenant-member: %v", err)
	}

	// Step 3: Prove Node B (v2) IMMEDIATELY applies KindPermission revocation (fail-closed -> zero permission!),
	// does NOT receive v3 items, stays connected with ZERO InvalidBatches, and Node A emits WarningIncompatibleVersion!
	waitFor(t, 10*time.Second, "nodeB revokes legacy KindPermission and nodeA emits WarningIncompatibleVersion", func() bool {
		_, permErr := nodeB.store.Item(ctx, legacyPermKey)
		if !errors.Is(permErr, store.ErrNotFound) {
			return false
		}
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

	// Verify fail-closed state on Node B: zero legacy permission, zero v3 items, zero invalid batches!
	for _, k := range []store.Key{legacyPermKey, scopedKey, groupPermKey, tenantKey, memberKey} {
		if _, err := nodeB.store.Item(ctx, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("nodeB (v2) unexpectedly has %s (err=%v)", k, err)
		}
	}
	if got := nodeB.engine.Stats().InvalidBatches; got != 0 {
		t.Fatalf("nodeB InvalidBatches = %d, want 0", got)
	}
	if got := nodeA.engine.Stats().InvalidBatches; got != 0 {
		t.Fatalf("nodeA InvalidBatches = %d, want 0", got)
	}
	if nodeA.engine.Status().PeersConnected != 1 || nodeB.engine.Status().PeersConnected != 1 {
		t.Fatalf("nodes disconnected during v2/v3 holdback: A=%d B=%d",
			nodeA.engine.Status().PeersConnected, nodeB.engine.Status().PeersConnected)
	}

	// Verify Node B (v2) can still replicate its own v2 DNS edits to Node A while v3 batches are held!
	nodeB.putA("corp.example.", "from-v15.corp.example.", "192.0.2.15")
	waitFor(t, 5*time.Second, "nodeA receives v2 edit from nodeB", func() bool {
		_, ok := nodeA.hasRRset("corp.example.", "from-v15.corp.example.", dns.TypeA)
		return ok
	})

	// Step 4: Upgrade Node B to v0.16.0 (ProtocolMin: 2, ProtocolMax: 3) on the same data_dir!
	nodeB.stop()
	nodeBUpgraded := startTestNode(t, nodeConfig{
		name:        "node-b-v16",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion, // 2
		protocolMax: ProtocolVersion,         // 3
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUpgraded)

	// Prove full convergence of ALL 4 multi-tenant kinds and clean WarningIncompatibleVersion!
	for _, k := range []store.Key{scopedKey, groupPermKey, tenantKey, memberKey} {
		want, err := nodeA.store.Item(ctx, k)
		if err != nil {
			t.Fatalf("nodeA Item(%s): %v", k, err)
		}
		got, err := nodeBUpgraded.store.Item(ctx, k)
		if err != nil {
			t.Fatalf("nodeBUpgraded missing %s after upgrade: %v", k, err)
		}
		if got.Version != want.Version || string(got.Value.Data) != string(want.Value.Data) {
			t.Fatalf("nodeBUpgraded %s mismatch: got (%v, %s), want (%v, %s)",
				k, got.Version, got.Value.Data, want.Version, want.Value.Data)
		}
	}
	if _, err := nodeBUpgraded.store.Item(ctx, legacyPermKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy KindPermission unexpectedly resurrected after upgrade: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
	for _, ps := range nodeA.engine.Peers() {
		if hasWarningCode(ps.Warnings, WarningIncompatibleVersion) {
			t.Fatalf("nodeA peer warning did not clear after upgrade: %+v", ps)
		}
	}
	if hasWarningCode(nodeBUpgraded.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeBUpgraded unexpected WarningIncompatibleVersion: %+v", nodeBUpgraded.engine.Status().Warnings)
	}
}

func TestMultitenancySnapshotFilteringForV2JoiningPeerAndUpgrade(t *testing.T) {
	ctx := t.Context()

	// Node A (v0.16.0) already has zone, revoked KindPermission, and active v3 multi-tenant items BEFORE Node C joins!
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-v16",
		newGroup:    true,
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	z := mustName(t, "snap.example.")
	nodeA.createZone("snap.example.")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "bob"},
			Value:   store.Value{Data: json.RawMessage(`{"role":"user"}`)},
			Private: store.Private("bob-hash"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.CreateRecordGroup(ctx, store.CreateRecordGroupRequest{
		Author: "admin", Source: store.SourceAPI, Name: "snap-grp",
	}); err != nil {
		t.Fatal(err)
	}
	permKey := store.Key{Kind: store.KindPermission, Zone: z, Account: "bob"}
	pRes, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: permKey, Value: store.Value{Data: json.RawMessage(`{"role":"editor"}`)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: permKey, Base: pRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	scopedKey := store.ScopedPermissionKey(z, "bob")
	groupPermKey := store.GroupPermissionKey("bob", "snap-grp")
	tenantKey := store.TenantKey("beta")
	memberKey := store.TenantMemberKey("bob", "beta")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: scopedKey, Value: store.Value{Data: json.RawMessage(`{"views_mode":"explicit","views":{"eu":"viewer"}}`)}},
			{Key: groupPermKey, Value: store.Value{Data: json.RawMessage(`{"role":"viewer"}`)}},
			{Key: tenantKey, Value: store.Value{Data: json.RawMessage(`{"max_zones":5}`)}},
			{Key: memberKey, Value: store.Value{Data: json.RawMessage(`{"role":"tenant_editor"}`)}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Node C joins fresh as v0.15.0 (proto 1..2): receives protocol-filtered snapshot!
	nodeCDir := t.TempDir()
	nodeC := startTestNode(t, nodeConfig{
		name:        "node-c-v15",
		dir:         nodeCDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion,
		software:    "0.15.0-test",
	})
	waitFor(t, 10*time.Second, "nodeC completes filtered snapshot and nodeA emits WarningIncompatibleVersion", func() bool {
		if !nodeC.store.FirstCopyDone() {
			return false
		}
		if _, ok := nodeC.hasRRset("snap.example.", "snap.example.", dns.TypeSOA); !ok {
			return false
		}
		return hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})

	// Fail-closed check on Node C (v2): zero KindPermission, zero v3 items, zero InvalidBatches!
	for _, k := range []store.Key{permKey, scopedKey, groupPermKey, tenantKey, memberKey} {
		if _, err := nodeC.store.Item(ctx, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("joining v2 nodeC unexpectedly has %s (err=%v)", k, err)
		}
	}
	if nodeC.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("nodeC InvalidBatches = %d, want 0", nodeC.engine.Stats().InvalidBatches)
	}

	// Upgrade Node C to v0.16.0 (proto 2..3) -> receives all withheld v3 items and converges 100%!
	nodeC.stop()
	nodeCUpgraded := startTestNode(t, nodeConfig{
		name:        "node-c-v16",
		dir:         nodeCDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeCUpgraded)

	for _, k := range []store.Key{scopedKey, groupPermKey, tenantKey, memberKey} {
		if _, err := nodeCUpgraded.store.Item(ctx, k); err != nil {
			t.Fatalf("nodeCUpgraded missing %s after upgrade: %v", k, err)
		}
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after nodeC upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestMultitenancyPrunedV3SnapshotDoesNotLoopAndConvergesOnUpgrade(t *testing.T) {
	ctx := t.Context()

	// Node A (v3) creates a tenant and then prunes historical batches (simulating post-retention state).
	clk := newTestClock(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-pruned",
		newGroup:    true,
		clock:       clk,
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	nodeA.createZone("pruned.example.")
	tenantKey := store.TenantKey("pruned-tenant")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: tenantKey, Value: store.Value{Data: json.RawMessage(`{"name":"Pruned"}`)}}},
	}); err != nil {
		t.Fatal(err)
	}
	// Advance clock past SyncMin (7d) and purge the tenant sync batch while keeping the live tenant item.
	clk.advance(10 * 24 * time.Hour)
	if _, err := nodeA.store.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := nodeA.store.Item(ctx, tenantKey); err != nil {
		t.Fatalf("tenant item missing after purge: %v", err)
	}

	// Node D joins as v2: receives filtered snapshot (omitting pruned tenant), emits WarningIncompatibleVersion,
	// and MUST NOT trigger an infinite snapshot resend loop!
	nodeDDir := t.TempDir()
	nodeD := startTestNode(t, nodeConfig{
		name:        "node-d-v15",
		dir:         nodeDDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion,
		software:    "0.15.0-test",
	})
	waitFor(t, 10*time.Second, "nodeD completes filtered snapshot with warning", func() bool {
		return nodeD.store.FirstCopyDone() &&
			hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})
	snapsBefore := nodeA.engine.Stats().SnapshotsSent
	time.Sleep(300 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsBefore {
		t.Fatalf("filtered v2 snapshot looped: SnapshotsSent grew from %d to %d", snapsBefore, snapsAfter)
	}
	if _, err := nodeD.store.Item(ctx, tenantKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("v2 nodeD unexpectedly has v3 tenant item: %v", err)
	}

	// Upgrade Node D to v3: receives full v3 snapshot including pruned-tenant and converges 100%!
	nodeD.stop()
	nodeDUpgraded := startTestNode(t, nodeConfig{
		name:        "node-d-v16",
		dir:         nodeDDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeDUpgraded)
	if _, err := nodeDUpgraded.store.Item(ctx, tenantKey); err != nil {
		t.Fatalf("nodeDUpgraded missing pruned-tenant after upgrade: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after nodeD upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestMultitenancyHeadOfLineV2AfterV3FailClosed(t *testing.T) {
	ctx := t.Context()

	// Scenario A: Node A (v3) creates KindTenant("acme") (v3) BEFORE revoking KindPermission
	// (v2) and editing an RRset (v2). Node B (v2) MUST immediately receive both the revocation
	// (fail-closed) and the new RRset without head-of-line blocking, InvalidBatches, or snapshot
	// loops, and MUST converge 100% including KindTenant after upgrading to v3.
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-hol",
		newGroup:    true,
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-hol-v15",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion,
		software:    "0.15.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	z := mustName(t, "hol.example.")
	nodeA.createZone("hol.example.")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "alice"},
			Value:   store.Value{Data: json.RawMessage(`{"role":"user"}`)},
			Private: store.Private("alice-hash"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	legacyPermKey := store.Key{Kind: store.KindPermission, Zone: z, Account: "alice"}
	permRes, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   legacyPermKey,
			Value: store.Value{Data: json.RawMessage(`{"role":"editor"}`)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)
	if _, err := nodeB.store.Item(ctx, legacyPermKey); err != nil {
		t.Fatalf("nodeB missing initial legacy KindPermission: %v", err)
	}

	// 1. Write v3 KindTenant("acme") FIRST (withheld from nodeB).
	tenantAcme := store.TenantKey("acme")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   tenantAcme,
			Value: store.Value{Data: json.RawMessage(`{"name":"Acme","max_zones":10}`)},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "nodeA emits WarningIncompatibleVersion for held v3 tenant", func() bool {
		return hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})

	// 2. Write v2 OpDelete KindPermission AND a v2 RRset edit AFTER the v3 tenant batch!
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: legacyPermKey, Base: permRes.Version}},
	}); err != nil {
		t.Fatal(err)
	}
	nodeA.putA("hol.example.", "app.hol.example.", "192.0.2.77")

	appName := mustName(t, "app.hol.example.")
	// Prove nodeB (v2) immediately revokes KindPermission (fail-closed) AND receives app.hol.example.!
	waitFor(t, 10*time.Second, "nodeB receives v2 revocation and RRset behind held v3 tenant", func() bool {
		if _, err := nodeB.store.Item(ctx, legacyPermKey); !errors.Is(err, store.ErrNotFound) {
			return false
		}
		_, err := nodeB.store.Item(ctx, store.RRsetKey(z, appName, dns.TypeA))
		return err == nil
	})

	// Confirm zero InvalidBatches, tenant still withheld, and ZERO snapshot loop (including on another v3 write!).
	if _, err := nodeB.store.Item(ctx, tenantAcme); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nodeB (v2) unexpectedly has KindTenant(acme): err=%v", err)
	}
	if nodeB.engine.Stats().InvalidBatches != 0 || nodeA.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("unexpected InvalidBatches: A=%d B=%d",
			nodeA.engine.Stats().InvalidBatches, nodeB.engine.Stats().InvalidBatches)
	}
	snapsStable := nodeA.engine.Stats().SnapshotsSent
	tenantBeta := store.TenantKey("beta")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   tenantBeta,
			Value: store.Value{Data: json.RawMessage(`{"name":"Beta"}`)},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsStable {
		t.Fatalf("v3-only write or idle tick caused snapshot loop: SnapshotsSent grew from %d to %d",
			snapsStable, snapsAfter)
	}

	// Confirm a subsequent v2 edit ALSO flows promptly while still held!
	nodeA.putA("hol.example.", "app2.hol.example.", "192.0.2.88")
	waitFor(t, 10*time.Second, "nodeB receives second v2 RRset behind held v3 batches", func() bool {
		_, ok := nodeB.hasRRset("hol.example.", "app2.hol.example.", dns.TypeA)
		return ok
	})

	// 3. Upgrade nodeB to v3 -> receives KindTenant("acme") and KindTenant("beta") and converges 100%!
	nodeB.stop()
	nodeBUpgraded := startTestNode(t, nodeConfig{
		name:        "node-b-hol-v16",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUpgraded)

	for _, k := range []store.Key{tenantAcme, tenantBeta} {
		if _, err := nodeBUpgraded.store.Item(ctx, k); err != nil {
			t.Fatalf("nodeBUpgraded missing %s after upgrade: %v", k, err)
		}
	}
	if _, err := nodeBUpgraded.store.Item(ctx, legacyPermKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy KindPermission resurrected after upgrade: err=%v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestMultitenancyMixedBatchAndPartialPruneFailClosed(t *testing.T) {
	ctx := t.Context()

	// Scenario B:
	// 1. Node A (v3) commits old-tenant (pruned later by real retention) and new-tenant (kept in batch),
	//    plus zone + alice + legacy KindPermission.
	// 2. Node B (v2) joins, receives zone + legacy KindPermission (rec[nodeA] capped to 0 due to partial prune).
	// 3. Node A commits OpDelete KindPermission + OpPut KindScopedPermission in the SAME mixed batch.
	// 4. Prove Node B (v2) immediately revokes KindPermission (fail-closed!) with zero InvalidBatches
	//    and zero snapshot loops.
	// 5. Upgrade Node B to v3: prove Node B receives old-tenant, new-tenant, AND KindScopedPermission
	//    (zero permanent loss from partial pruning!) and clears WarningIncompatibleVersion.
	clk := newTestClock(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC))
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-mixed",
		newGroup:    true,
		clock:       clk,
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	oldTenant := store.TenantKey("old-tenant")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: oldTenant, Value: ValueJSON(`{"name":"Old"}`)}},
	}); err != nil {
		t.Fatal(err)
	}

	// Advance past SyncMin (7d) so old-tenant's batch is eligible for pruning, then create new-tenant
	// (fresh, kept in batch!) and purge so ONLY old-tenant's batch is pruned while new-tenant stays!
	clk.advance(10 * 24 * time.Hour)
	newTenant := store.TenantKey("new-tenant")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: newTenant, Value: ValueJSON(`{"name":"New"}`)}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.Purge(ctx, store.RetentionOptions{}); err != nil {
		t.Fatalf("Purge: %v", err)
	}

	z := mustName(t, "mixed.example.")
	nodeA.createZone("mixed.example.")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "alice"},
			Value:   ValueJSON(`{"role":"user"}`),
			Private: store.Private("alice-hash"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	legacyPermKey := store.Key{Kind: store.KindPermission, Zone: z, Account: "alice"}
	permRes, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:   legacyPermKey,
			Value: ValueJSON(`{"role":"editor"}`),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Node B joins as v2: gets initial filtered snapshot (zone + legacyPerm, old/new tenants omitted, rec[A]=0).
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-mixed-v15",
		dir:         nodeBDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion,
		software:    "0.15.0-test",
	})
	waitFor(t, 10*time.Second, "nodeB (v2) receives initial zone and legacy permission", func() bool {
		if !nodeB.store.FirstCopyDone() {
			return false
		}
		_, err := nodeB.store.Item(ctx, legacyPermKey)
		return err == nil && hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})

	// Commit OpDelete KindPermission + OpPut KindScopedPermission in ONE mixed batch!
	scopedKey := store.ScopedPermissionKey(z, "alice")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: legacyPermKey, Base: permRes.Version},
			{Key: scopedKey, Value: ValueJSON(`{"views_mode":"explicit","views":{"internal":"editor"}}`)},
		},
	}); err != nil {
		t.Fatalf("commit mixed batch: %v", err)
	}

	// Node B (v2) MUST immediately revoke KindPermission (fail-closed!) via filtered snapshot!
	waitFor(t, 10*time.Second, "nodeB (v2) revokes KindPermission from mixed batch", func() bool {
		_, err := nodeB.store.Item(ctx, legacyPermKey)
		return errors.Is(err, store.ErrNotFound)
	})

	for _, k := range []store.Key{legacyPermKey, scopedKey, oldTenant, newTenant} {
		if _, err := nodeB.store.Item(ctx, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("nodeB (v2) unexpectedly has %s (err=%v)", k, err)
		}
	}
	if nodeB.engine.Stats().InvalidBatches != 0 || nodeA.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("unexpected InvalidBatches: A=%d B=%d",
			nodeA.engine.Stats().InvalidBatches, nodeB.engine.Stats().InvalidBatches)
	}
	snapsStable := nodeA.engine.Stats().SnapshotsSent
	time.Sleep(350 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsStable {
		t.Fatalf("mixed-batch filtered snapshot looped: SnapshotsSent grew from %d to %d",
			snapsStable, snapsAfter)
	}

	// Upgrade Node B to v3: MUST recover old-tenant (pruned batch!), new-tenant (live batch!), AND scopedKey!
	nodeB.stop()
	nodeBUpgraded := startTestNode(t, nodeConfig{
		name:        "node-b-mixed-v16",
		dir:         nodeBDir,
		clock:       clk,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUpgraded)

	for _, k := range []store.Key{oldTenant, newTenant, scopedKey} {
		if _, err := nodeBUpgraded.store.Item(ctx, k); err != nil {
			t.Fatalf("nodeBUpgraded missing %s after upgrade (partial prune / mixed batch): %v", k, err)
		}
	}
	if _, err := nodeBUpgraded.store.Item(ctx, legacyPermKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy KindPermission resurrected after upgrade: err=%v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestMultitenancyMixedBatchSingleCommitFailClosed(t *testing.T) {
	ctx := t.Context()

	// Live synced v3 <-> v2 pair (no pruned batches): Node A commits OpDelete KindPermission +
	// OpPut KindScopedPermission inside ONE single mixed batch (so ProtocolClocks(2)[nodeA] == heldVer).
	// Prove Node B (v2) immediately revokes KindPermission via a protocol-filtered snapshot (fail-closed)
	// without looping, and converges 100% including KindScopedPermission upon upgrading to v3.
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-single-mixed",
		newGroup:    true,
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-single-mixed-v15",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: 1,
		protocolMax: PreviousProtocolVersion,
		software:    "0.15.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	z := mustName(t, "singlemixed.example.")
	nodeA.createZone("singlemixed.example.")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{
			Key:     store.Key{Kind: store.KindAccount, Account: "carol"},
			Value:   ValueJSON(`{"role":"user"}`),
			Private: store.Private("carol-hash"),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	permKey := store.Key{Kind: store.KindPermission, Zone: z, Account: "carol"}
	permRes, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: permKey, Value: ValueJSON(`{"role":"editor"}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	scopedKey := store.ScopedPermissionKey(z, "carol")
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: permKey, Base: permRes.Version},
			{Key: scopedKey, Value: ValueJSON(`{"views_mode":"explicit","views":{"internal":"viewer"}}`)},
		},
	}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 10*time.Second, "nodeB (v2) revokes KindPermission from single mixed batch", func() bool {
		_, err := nodeB.store.Item(ctx, permKey)
		return errors.Is(err, store.ErrNotFound) &&
			hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})
	if _, err := nodeB.store.Item(ctx, scopedKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nodeB (v2) unexpectedly has KindScopedPermission: err=%v", err)
	}
	if nodeB.engine.Stats().InvalidBatches != 0 || nodeA.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("unexpected InvalidBatches: A=%d B=%d",
			nodeA.engine.Stats().InvalidBatches, nodeB.engine.Stats().InvalidBatches)
	}
	snapsBefore := nodeA.engine.Stats().SnapshotsSent
	time.Sleep(350 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsBefore {
		t.Fatalf("single mixed batch looped snapshots: grew from %d to %d", snapsBefore, snapsAfter)
	}

	nodeB.stop()
	nodeBUpgraded := startTestNode(t, nodeConfig{
		name:        "node-b-single-mixed-v16",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: PreviousProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.16.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUpgraded)
	if _, err := nodeBUpgraded.store.Item(ctx, scopedKey); err != nil {
		t.Fatalf("nodeBUpgraded missing KindScopedPermission after upgrade: %v", err)
	}
	if _, err := nodeBUpgraded.store.Item(ctx, permKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy KindPermission resurrected after upgrade: err=%v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func ValueJSON(s string) store.Value {
	return store.Value{Data: json.RawMessage(s)}
}
