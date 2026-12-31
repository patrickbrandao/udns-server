package sync

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestZoneCertsP2PV5SyncAndPrivateReplication(t *testing.T) {
	ctx := t.Context()

	n1 := startTestNode(t, nodeConfig{name: "v5-node-1", newGroup: true, software: "0.20.0-test"})
	n2 := startTestNode(t, nodeConfig{name: "v5-node-2", peers: []string{n1.engine.Addr()}, software: "0.20.0-test"})
	n3 := startTestNode(t, nodeConfig{name: "v5-node-3", peers: []string{n1.engine.Addr()}, software: "0.20.0-test"})
	waitAllSynchronized(t, 10*time.Second, n1, n2, n3)

	z := mustName(t, "tls.example.")
	n1.createZone("tls.example.")

	now := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	exp := now.Add(90 * 24 * time.Hour)
	zoneKeySecret := []byte("P2P-V5-ZONE-KEY-SECRET-PKCS8")
	globalKeySecret := []byte("P2P-V5-GLOBAL-MLDSA65-SECRET")
	acmeSecret := []byte("P2P-V5-ACME-ACCOUNT-SECRET")

	mkZone, err := store.ManagedKeyEditItem(z, store.DefaultManagedKeyID, store.ManagedKeyData{
		Algorithm: "ecdsa-p384", CurrentVersion: 1, CreatedAt: &now,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvZone, err := store.ManagedKeyVersionEditItem(z, store.DefaultManagedKeyID, 1, store.ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive, PublicKeyPEM: "PUB-ZONE",
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(zoneKeySecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkGlobal, err := store.ManagedKeyEditItem(dns.Name{}, "corp-pqc", store.ManagedKeyData{
		Algorithm: "ml-dsa-65", CurrentVersion: 1, CreatedAt: &now,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvGlobal, err := store.ManagedKeyVersionEditItem(dns.Name{}, "corp-pqc", 1, store.ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: store.ManagedKeyStatusActive, PublicKeyPEM: "PUB-PQC",
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(globalKeySecret), PQCFormat: "seed"}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zc, err := store.ZoneCertificateEditItem(z, store.DefaultZoneCertID, store.ZoneCertificateData{
		Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true, DNS01Enabled: true,
		Profile: "letsencrypt", KeyID: store.DefaultManagedKeyID, KeyVersion: 1, Status: store.ZoneCertStatusActive,
		CurrentVersion: 1, NotBefore: &now, NotAfter: &exp,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zcv, err := store.ZoneCertificateVersionEditItem(z, store.DefaultZoneCertID, 1, store.ZoneCertificateVersionData{
		Mode: store.ZoneCertModeACME, Profile: "letsencrypt", KeyID: store.DefaultManagedKeyID, KeyVersion: 1,
		CertPEM: "CERT-PEM-1", FullchainPEM: "FULLCHAIN-1",
		Hashes: store.ZoneCertHashes{BundleSHA256: "bundle-1"},
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.ZoneCertAccountEditItem("letsencrypt", store.ZoneCertAccountData{
		Directory: "https://acme-v02.api.letsencrypt.org/directory", AccountURL: "https://acme/acct/1", Algorithm: "ecdsa-p384",
	}, &store.ZoneCertAccountPrivate{PKCS8DER: slices.Clone(acmeSecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}

	res, err := n1.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mkZone, mkvZone, mkGlobal, mkvGlobal, zc, zcv, acc},
	})
	if err != nil {
		t.Fatalf("commit v5 bundle on n1: %v", err)
	}

	// Verify WaitPeerReplication returns once n2 and n3 confirm the batch.
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := n1.engine.WaitPeerReplication(waitCtx, res.Origin, res.Seq); err != nil {
		t.Fatalf("WaitPeerReplication failed: %v", err)
	}

	for _, peer := range []*testNode{n2, n3} {
		if c, err := peer.store.GetZoneCertificateVersion(ctx, z, store.DefaultZoneCertID, 1); err != nil || c.Data.CertPEM != "CERT-PEM-1" {
			t.Fatalf("%s missing cert version: %+v, err=%v", peer.name, c, err)
		}
		if p, err := peer.store.GetManagedKeyVersionPrivate(ctx, z, store.DefaultManagedKeyID, 1); err != nil || !bytes.Equal(p.PKCS8DER, zoneKeySecret) {
			t.Fatalf("%s zone key private mismatch: %+v, err=%v", peer.name, p, err)
		} else {
			p.Clear()
		}
		if p, err := peer.store.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "corp-pqc", 1); err != nil || !bytes.Equal(p.PKCS8DER, globalKeySecret) {
			t.Fatalf("%s global key private mismatch: %+v, err=%v", peer.name, p, err)
		} else {
			p.Clear()
		}
		if p, err := peer.store.GetZoneCertAccountPrivate(ctx, "letsencrypt"); err != nil || !bytes.Equal(p.PKCS8DER, acmeSecret) {
			t.Fatalf("%s acme account private mismatch: %+v, err=%v", peer.name, p, err)
		} else {
			p.Clear()
		}
	}
}

func TestZoneCertsRollingUpgradeV4ToV5AntiHOLAndConvergence(t *testing.T) {
	ctx := t.Context()

	// Node A (v0.20.0, proto 2..5) and Node B (v0.19.x, proto 2..4) form a synchronized group.
	nodeA := startTestNode(t, nodeConfig{
		name:        "node-a-v20",
		newGroup:    true,
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion, // 5
		software:    "0.20.0-test",
	})
	nodeBDir := t.TempDir()
	nodeB := startTestNode(t, nodeConfig{
		name:        "node-b-v19",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: PreviousProtocolVersion, // 4 (simulating v0.19.x)
		software:    "0.19.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	z := mustName(t, "upgrade.example.")
	nodeA.createZone("upgrade.example.")

	// v4 KindGenerateRule replicates freely between v4 and v5 with zero warnings.
	genMeta := store.GenerateWriteMeta{Author: "admin", Source: store.SourceAPI}
	if _, _, err := nodeA.store.CreateGenerateRule(ctx, z, "", store.GenerateRule{
		ID: "v4-rule", Mode: "range", Start: 1, Stop: 5, LHS: "h-$", TTL: 300, Type: "A", RHS: "192.0.2.$",
	}, genMeta); err != nil {
		t.Fatal(err)
	}
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)
	if _, err := nodeB.store.Item(ctx, store.GenerateRuleKey(z, "", "v4-rule")); err != nil {
		t.Fatalf("nodeB (v4) missing v4 rule before v5 writes: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("unexpected WarningIncompatibleVersion before v5 writes: %+v", nodeA.engine.Status().Warnings)
	}

	// Step 2: Node A writes v5 certificate + managed key + ACME account items.
	keySecret := []byte("ROLLING-UPGRADE-KEY-SECRET")
	accSecret := []byte("ROLLING-UPGRADE-ACME-SECRET")
	mk, _ := store.ManagedKeyEditItem(z, "default", store.ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 1}, store.Version{})
	mkv, _ := store.ManagedKeyVersionEditItem(z, "default", 1, store.ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive,
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(keySecret)}, store.Version{})
	zc, _ := store.ZoneCertificateEditItem(z, "default", store.ZoneCertificateData{
		Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true, CurrentVersion: 1, Status: store.ZoneCertStatusActive,
	}, store.Version{})
	zcv, _ := store.ZoneCertificateVersionEditItem(z, "default", 1, store.ZoneCertificateVersionData{
		Mode: store.ZoneCertModeACME, KeyID: "default", KeyVersion: 1, CertPEM: "UPGRADE-CERT-1",
	}, store.Version{})
	acc, _ := store.ZoneCertAccountEditItem("letsencrypt", store.ZoneCertAccountData{
		Directory: "https://acme.example/dir", AccountURL: "https://acme.example/acct/9",
	}, &store.ZoneCertAccountPrivate{PKCS8DER: slices.Clone(accSecret)}, store.Version{})
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mk, mkv, zc, zcv, acc},
	}); err != nil {
		t.Fatalf("commit v5 batch on nodeA: %v", err)
	}

	waitFor(t, 5*time.Second, "nodeA emits WarningIncompatibleVersion for withheld v5 batch", func() bool {
		return hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})

	// Step 3: Anti-HOL! Write v2 RRset AND v4 KindGenerateRule AFTER the held v5 batch -> nodeB (v4) MUST receive both!
	nodeA.putA("upgrade.example.", "after-v5.upgrade.example.", "192.0.2.55")
	if _, _, err := nodeA.store.CreateGenerateRule(ctx, z, "", store.GenerateRule{
		ID: "after-v5-gen", Mode: "range", Start: 10, Stop: 12, LHS: "g-$", TTL: 300, Type: "TXT", RHS: `"ok"`,
	}, genMeta); err != nil {
		t.Fatal(err)
	}
	afterV5Name := mustName(t, "after-v5.upgrade.example.")
	waitFor(t, 10*time.Second, "nodeB (v4) receives v2 RRset and v4 generate rule behind held v5 batch", func() bool {
		if _, err := nodeB.store.Item(ctx, store.RRsetKey(z, afterV5Name, dns.TypeA)); err != nil {
			return false
		}
		_, err := nodeB.store.Item(ctx, store.GenerateRuleKey(z, "", "after-v5-gen"))
		return err == nil
	})

	// Confirm zero InvalidBatches, v5 items withheld from nodeB, and NO snapshot loop on another pure v5 write!
	if _, err := nodeB.store.GetZoneCertificate(ctx, z, "default"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nodeB (v4) unexpectedly received v5 zone cert: err=%v", err)
	}
	if nodeB.engine.Stats().InvalidBatches != 0 || nodeA.engine.Stats().InvalidBatches != 0 {
		t.Fatalf("unexpected InvalidBatches: A=%d B=%d", nodeA.engine.Stats().InvalidBatches, nodeB.engine.Stats().InvalidBatches)
	}
	snapsStable := nodeA.engine.Stats().SnapshotsSent
	mkGlobal, _ := store.ManagedKeyEditItem(dns.Name{}, "second-v5-key", store.ManagedKeyData{Algorithm: "ml-dsa-65"}, store.Version{})
	if _, err := nodeA.store.Commit(ctx, store.Edit{Author: "admin", Source: store.SourceAPI, Items: []store.EditItem{mkGlobal}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	if snapsAfter := nodeA.engine.Stats().SnapshotsSent; snapsAfter != snapsStable {
		t.Fatalf("pure v5 write caused redundant snapshot resend: %d -> %d", snapsStable, snapsAfter)
	}

	// Reverse direction: nodeB (v4) writes DNS RRset -> replicates cleanly to nodeA (v5).
	nodeB.putA("upgrade.example.", "from-v4.upgrade.example.", "192.0.2.44")
	waitFor(t, 5*time.Second, "nodeA (v5) receives edit from nodeB (v4)", func() bool {
		_, ok := nodeA.hasRRset("upgrade.example.", "from-v4.upgrade.example.", dns.TypeA)
		return ok
	})

	// Step 4: Upgrade nodeB to v5 -> full convergence including Private parts and warning cleared!
	nodeB.stop()
	nodeBUp := startTestNode(t, nodeConfig{
		name:        "node-b-v20",
		dir:         nodeBDir,
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.20.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeBUp)

	if cv, err := nodeBUp.store.GetZoneCertificateVersion(ctx, z, "default", 1); err != nil || cv.Data.CertPEM != "UPGRADE-CERT-1" {
		t.Fatalf("nodeBUp missing cert after upgrade: %+v, err=%v", cv, err)
	}
	if p, err := nodeBUp.store.GetManagedKeyVersionPrivate(ctx, z, "default", 1); err != nil || !bytes.Equal(p.PKCS8DER, keySecret) {
		t.Fatalf("nodeBUp missing key private after upgrade: %+v, err=%v", p, err)
	} else {
		p.Clear()
	}
	if p, err := nodeBUp.store.GetZoneCertAccountPrivate(ctx, "letsencrypt"); err != nil || !bytes.Equal(p.PKCS8DER, accSecret) {
		t.Fatalf("nodeBUp missing acme account private after upgrade: %+v, err=%v", p, err)
	} else {
		p.Clear()
	}
	if _, err := nodeBUp.store.GetManagedKey(ctx, dns.Name{}, "second-v5-key"); err != nil {
		t.Fatalf("nodeBUp missing global v5 key after upgrade: %v", err)
	}
	if hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion) {
		t.Fatalf("nodeA WarningIncompatibleVersion did not clear after upgrade: %+v", nodeA.engine.Status().Warnings)
	}
}

func TestEngineQuorumSyncedPeersAndWaitReplication(t *testing.T) {
	ctx := t.Context()

	// Single-node cluster: N=1 -> HasQuorum == true, SyncedPeerIDs empty, WaitPeerReplication immediate.
	n1 := startTestNode(t, nodeConfig{name: "q-node-1", newGroup: true})
	q1 := n1.engine.QuorumInfo()
	if !q1.SelfReady || !q1.HasQuorum || q1.TotalServers != 1 || q1.ConnectedSynced != 0 || q1.SelfID != n1.store.ServerID() {
		t.Fatalf("single-node QuorumInfo = %+v", q1)
	}
	if ids := n1.engine.ConnectedPeerIDs(); len(ids) != 0 {
		t.Fatalf("single-node ConnectedPeerIDs = %+v", ids)
	}
	if ids := n1.engine.SyncedPeerIDs(); len(ids) != 0 {
		t.Fatalf("single-node SyncedPeerIDs = %+v", ids)
	}
	if err := n1.engine.WaitPeerReplication(ctx, n1.store.ServerID(), 0); err != nil {
		t.Fatalf("WaitPeerReplication(seq=0) = %v", err)
	}
	if err := n1.engine.WaitPeerReplication(ctx, n1.store.ServerID(), 1); err != nil {
		t.Fatalf("WaitPeerReplication(single-node) = %v", err)
	}

	// 2-node cluster: N=2 -> connected gives HasQuorum == true (2 > 1).
	n2 := startTestNode(t, nodeConfig{name: "q-node-2", peers: []string{n1.engine.Addr()}})
	waitAllSynchronized(t, 10*time.Second, n1, n2)
	q2 := n1.engine.QuorumInfo()
	if !q2.HasQuorum || q2.TotalServers != 2 || q2.ConnectedSynced != 1 {
		t.Fatalf("2-node connected QuorumInfo = %+v", q2)
	}
	if ids := n1.engine.ConnectedPeerIDs(); len(ids) != 1 || ids[0] != n2.store.ServerID() {
		t.Fatalf("2-node ConnectedPeerIDs = %+v", ids)
	}
	if ids := n1.engine.SyncedPeerIDs(); len(ids) != 1 || ids[0] != n2.store.ServerID() {
		t.Fatalf("2-node SyncedPeerIDs = %+v", ids)
	}

	// 2-node cluster with 1 down: N=2, connected=0 -> (0+1)*2 > 2 is false (prevents split-brain!).
	n2.stop()
	waitFor(t, 5*time.Second, "n1 loses quorum when n2 stops in 2-node group", func() bool {
		q := n1.engine.QuorumInfo()
		return q.TotalServers == 2 && q.ConnectedSynced == 0 && !q.HasQuorum
	})

	// 3-node cluster: add n3 (and restart n2 on a new node? Simpler: start a fresh 3-node group).
	m1 := startTestNode(t, nodeConfig{name: "q3-1", newGroup: true})
	m2 := startTestNode(t, nodeConfig{name: "q3-2", peers: []string{m1.engine.Addr()}})
	m3 := startTestNode(t, nodeConfig{name: "q3-3", peers: []string{m1.engine.Addr()}})
	waitAllSynchronized(t, 10*time.Second, m1, m2, m3)

	if q := m1.engine.QuorumInfo(); !q.HasQuorum || q.TotalServers != 3 || q.ConnectedSynced != 2 {
		t.Fatalf("3-node healthy QuorumInfo = %+v", q)
	}
	// Stop m3 -> 2 of 3 still alive -> HasQuorum stays true!
	m3.stop()
	waitFor(t, 5*time.Second, "m1 sees 1 synced peer and keeps quorum in 3-node group", func() bool {
		q := m1.engine.QuorumInfo()
		return q.TotalServers == 3 && q.ConnectedSynced == 1 && q.HasQuorum
	})
	// Stop m2 too -> 1 of 3 isolated -> HasQuorum becomes false!
	m2.stop()
	waitFor(t, 5*time.Second, "m1 loses quorum when isolated in 3-node group", func() bool {
		q := m1.engine.QuorumInfo()
		return q.TotalServers == 3 && q.ConnectedSynced == 0 && !q.HasQuorum
	})

	// WaitPeerReplication context cancellation when waiting for a future sequence on a connected peer.
	p1 := startTestNode(t, nodeConfig{name: "wait-1", newGroup: true})
	p2 := startTestNode(t, nodeConfig{name: "wait-2", peers: []string{p1.engine.Addr()}})
	waitAllSynchronized(t, 10*time.Second, p1, p2)

	shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := p1.engine.WaitPeerReplication(shortCtx, p1.store.ServerID(), 999999); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitPeerReplication(future seq) = %v, want DeadlineExceeded", err)
	}

	// Stopped engine returns context.Canceled.
	p1.stop()
	if err := p1.engine.WaitPeerReplication(ctx, p1.store.ServerID(), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitPeerReplication(stopped) = %v, want Canceled", err)
	}
}
