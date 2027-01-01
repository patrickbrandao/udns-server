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

	// SelfReady == false: a joining node before FirstCopyDone must report SelfReady=false and HasQuorum=false.
	notReadyStore, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = notReadyStore.Close() }()
	notReadyEng, err := New(Options{
		Store:        notReadyStore,
		ServerName:   "not-ready-node",
		Listen:       "127.0.0.1:0",
		GroupSecret:  testSecretA,
		NewGroup:     false,
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := notReadyEng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = notReadyEng.Stop(context.Background()) }()
	if q := notReadyEng.QuorumInfo(); q.SelfReady || q.HasQuorum || q.TotalServers != 1 || q.ConnectedSynced != 0 {
		t.Fatalf("unready node QuorumInfo = %+v, want SelfReady=false HasQuorum=false TotalServers=1", q)
	}

	// isPeerRemoved waking WaitPeerReplication via notifyPeerStateLocked.
	r1 := startTestNode(t, nodeConfig{name: "rm-1", newGroup: true})
	const fakePeerID store.ServerID = 9999
	r1.engine.mu.Lock()
	r1.engine.localHave[fakePeerID] = 1
	r1.engine.peers[fakePeerID] = &peerRecord{
		id:       fakePeerID,
		conn:     &peerConn{},
		hasHave:  true,
		peerHave: map[store.ServerID]uint64{},
	}
	chBefore := r1.engine.peerStateCh
	r1.engine.mu.Unlock()
	defer func() {
		r1.engine.mu.Lock()
		delete(r1.engine.peers, fakePeerID)
		r1.engine.mu.Unlock()
	}()

	waitDone := make(chan error, 1)
	go func() {
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		waitDone <- r1.engine.WaitPeerReplication(waitCtx, r1.store.ServerID(), 999999)
	}()
	time.Sleep(30 * time.Millisecond)

	if !r1.engine.isPeerRemoved(ctx, fakePeerID, false) {
		t.Fatal("expected isPeerRemoved(fakePeerID) = true")
	}
	select {
	case <-chBefore:
	default:
		t.Fatal("isPeerRemoved did not close peerStateCh via notifyPeerStateLocked")
	}
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("WaitPeerReplication after isPeerRemoved = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitPeerReplication did not wake after isPeerRemoved")
	}
}

func TestZoneCertsMissingPrivateV5Recovery(t *testing.T) {
	ctx := t.Context()

	n1 := startTestNode(t, nodeConfig{name: "mp-v5-1", newGroup: true, software: "0.20.0-test"})
	z := mustName(t, "mp.example.")
	n1.createZone("mp.example.")

	zoneKeySecret := []byte("MP-V5-ZONE-KEY-SECRET-PKCS8")
	globalKeySecret := []byte("MP-V5-GLOBAL-KEY-SECRET-MLDSA")
	acmeSecret := []byte("MP-V5-ACME-ACCOUNT-SECRET")

	mkZone, err := store.ManagedKeyEditItem(z, "default", store.ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 1}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvZone, err := store.ManagedKeyVersionEditItem(z, "default", 1, store.ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive,
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(zoneKeySecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkGlobal, err := store.ManagedKeyEditItem(dns.Name{}, "pqc-mp", store.ManagedKeyData{Algorithm: "ml-dsa-65", CurrentVersion: 1}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	mkvGlobal, err := store.ManagedKeyVersionEditItem(dns.Name{}, "pqc-mp", 1, store.ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: store.ManagedKeyStatusActive,
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: slices.Clone(globalKeySecret), PQCFormat: "seed"}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := store.ZoneCertAccountEditItem("letsencrypt", store.ZoneCertAccountData{
		Directory: "https://acme.example/dir", AccountURL: "https://acme.example/acct/mp",
	}, &store.ZoneCertAccountPrivate{PKCS8DER: slices.Clone(acmeSecret)}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}

	res, err := n1.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mkZone, mkvZone, mkGlobal, mkvGlobal, acc},
	})
	if err != nil {
		t.Fatalf("commit v5 private items on n1: %v", err)
	}

	// Build a copy of the batch with private payloads omitted for KindManagedKeyVersion and KindZoneCertAccount.
	gid, _ := n1.store.GroupID()
	fullBatch, err := n1.store.BatchWithPrivate(ctx, res.Version)
	if err != nil {
		t.Fatalf("BatchWithPrivate: %v", err)
	}
	omitted := fullBatch
	omitted.Changes = slices.Clone(fullBatch.Changes)
	omittedCount := 0
	for i := range omitted.Changes {
		switch omitted.Changes[i].Key.Kind {
		case store.KindManagedKeyVersion, store.KindZoneCertAccount:
			omitted.Changes[i].Private = nil
			omitted.Changes[i].PrivateOmitted = true
			omittedCount++
		}
	}
	if omittedCount != 3 {
		t.Fatalf("expected 3 private changes in v5 batch, got %d", omittedCount)
	}

	// Also export the zone creation batch so n2 has the owning zone before applying the omitted v5 batch.
	var zoneBatch store.Batch
	batches, err := n1.store.Batches(ctx, n1.store.ServerID(), 0, 20)
	if err != nil {
		t.Fatalf("Batches: %v", err)
	}
	for _, b := range batches {
		if b.Version == res.Version {
			continue
		}
		for _, c := range b.Changes {
			if c.Key == store.ZoneKey(z) {
				zoneBatch = b
				break
			}
		}
		if !zoneBatch.Version.IsZero() {
			break
		}
	}
	if zoneBatch.Version.IsZero() {
		t.Fatal("zone creation batch not found on n1")
	}

	n2Store, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2Store.Close() }()
	if _, err := n2Store.InitGroup(ctx, gid); err != nil {
		t.Fatal(err)
	}
	if err := n2Store.MarkFirstCopyDone(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := n2Store.Apply(ctx, zoneBatch); err != nil {
		t.Fatalf("n2 apply zone batch: %v", err)
	}
	if _, err := n2Store.Apply(ctx, omitted); err != nil {
		t.Fatalf("n2 apply omitted v5 batch: %v", err)
	}

	// Verify private_missing = 1 on all 3 v5 private items before connecting to n1.
	if _, err := n2Store.GetManagedKeyVersionPrivate(ctx, z, "default", 1); !errors.Is(err, store.ErrPrivateMissing) {
		t.Fatalf("expected ErrPrivateMissing for zone key, got %v", err)
	}
	if _, err := n2Store.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "pqc-mp", 1); !errors.Is(err, store.ErrPrivateMissing) {
		t.Fatalf("expected ErrPrivateMissing for global key, got %v", err)
	}
	if _, err := n2Store.GetZoneCertAccountPrivate(ctx, "letsencrypt"); !errors.Is(err, store.ErrPrivateMissing) {
		t.Fatalf("expected ErrPrivateMissing for acme account, got %v", err)
	}
	if rec, err := n2Store.GetManagedKeyVersion(ctx, z, "default", 1); err != nil || !rec.PrivateMissing {
		t.Fatalf("GetManagedKeyVersion before recovery = (%+v, %v), want PrivateMissing=true", rec, err)
	}
	if rec, err := n2Store.GetZoneCertAccount(ctx, "letsencrypt"); err != nil || !rec.PrivateMissing {
		t.Fatalf("GetZoneCertAccount before recovery = (%+v, %v), want PrivateMissing=true", rec, err)
	}
	if items, _, err := n2Store.CountMissingPrivate(ctx); err != nil || items != 3 {
		t.Fatalf("CountMissingPrivate before recovery = (%d, %v), want 3", items, err)
	}

	// Connect n2 to n1 (both v5) -> n1 fulfills missing_private and populates all 3 encrypted payloads!
	n2Eng, err := New(Options{
		Store:        n2Store,
		ServerName:   "mp-v5-2",
		Listen:       "127.0.0.1:0",
		Peers:        []string{n1.engine.Addr()},
		GroupSecret:  testSecretA,
		Software:     "0.20.0-test",
		PingInterval: 80 * time.Millisecond,
		ReconnectMin: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := n2Eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n2Eng.Stop(context.Background()) }()

	waitFor(t, 10*time.Second, "n2 recovers all 3 v5 missing private parts from n1", func() bool {
		items, _, err := n2Store.CountMissingPrivate(ctx)
		return err == nil && items == 0
	})
	if p, err := n2Store.GetManagedKeyVersionPrivate(ctx, z, "default", 1); err != nil || !bytes.Equal(p.PKCS8DER, zoneKeySecret) {
		t.Fatalf("n2 recovered zone key private = (%+v, %v)", p, err)
	} else {
		p.Clear()
	}
	if p, err := n2Store.GetManagedKeyVersionPrivate(ctx, dns.Name{}, "pqc-mp", 1); err != nil || !bytes.Equal(p.PKCS8DER, globalKeySecret) {
		t.Fatalf("n2 recovered global key private = (%+v, %v)", p, err)
	} else {
		p.Clear()
	}
	if p, err := n2Store.GetZoneCertAccountPrivate(ctx, "letsencrypt"); err != nil || !bytes.Equal(p.PKCS8DER, acmeSecret) {
		t.Fatalf("n2 recovered acme account private = (%+v, %v)", p, err)
	} else {
		p.Clear()
	}
}

func TestZoneCertsSnapshotV4WithPrunedV5Batch(t *testing.T) {
	ctx := t.Context()

	s, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	z := mustName(t, "prunedv5.example.")
	soa, err := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.prunedv5.example. hostmaster.prunedv5.example. 1 3600 600 86400 300"}, z)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.prunedv5.example."}, z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{
			{Key: store.ZoneKey(z), Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{})}},
			{Key: store.RRsetKey(z, z, dns.TypeSOA), Value: store.Value{RRset: &soa}},
			{Key: store.RRsetKey(z, z, dns.TypeNS), Value: store.Value{RRset: &ns}},
		},
	}); err != nil {
		t.Fatalf("commit zone: %v", err)
	}

	// Commit v5 items (no zone content -> pruned after sync_min while live items remain in SQLite).
	mk, _ := store.ManagedKeyEditItem(z, "default", store.ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 1}, store.Version{})
	mkv, _ := store.ManagedKeyVersionEditItem(z, "default", 1, store.ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: store.ManagedKeyStatusActive,
	}, &store.ManagedKeyVersionPrivate{PKCS8DER: []byte("PRUNED-BATCH-KEY-SECRET")}, store.Version{})
	zc, _ := store.ZoneCertificateEditItem(z, store.DefaultZoneCertID, store.ZoneCertificateData{
		Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true, CurrentVersion: 1, Status: store.ZoneCertStatusActive,
	}, store.Version{})
	zcv, _ := store.ZoneCertificateVersionEditItem(z, store.DefaultZoneCertID, 1, store.ZoneCertificateVersionData{
		Mode: store.ZoneCertModeACME, KeyID: "default", KeyVersion: 1, CertPEM: "PRUNED-CERT-1",
	}, store.Version{})
	v5Res, err := s.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mk, mkv, zc, zcv},
	})
	if err != nil {
		t.Fatalf("commit v5 batch: %v", err)
	}

	// Prune the v5 sync batch via short SyncMin while live v5 items stay in SQLite.
	time.Sleep(15 * time.Millisecond)
	rep, err := s.Purge(ctx, store.RetentionOptions{SyncMin: time.Millisecond})
	if err != nil {
		t.Fatalf("Purge v5 batch: %v", err)
	}
	if rep.SyncBatches == 0 {
		t.Fatalf("expected v5 sync batch to be pruned, got report %+v", rep)
	}
	if _, _, ok, err := s.BatchOriginSeq(ctx, v5Res.Version); err != nil || ok {
		t.Fatalf("v5 batch should be pruned from batch table, got ok=%v err=%v", ok, err)
	}

	// Commit a newer v2 RRset so ProtocolClocks(4) advances past the pruned v5 batch.
	aName := mustName(t, "web.prunedv5.example.")
	aSet, err := dns.ParseRRset(aName, dns.TypeA, 300, []string{"192.0.2.88"}, z)
	if err != nil {
		t.Fatal(err)
	}
	v2Res, err := s.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, aName, dns.TypeA), Value: store.Value{RRset: &aSet}}},
	})
	if err != nil {
		t.Fatalf("commit newer v2 RRset: %v", err)
	}

	// ExportSnapshotForProtocolWithClocks(4, ...):
	// - Omitted MUST be true;
	// - Received[selfID] MUST be capped to 0 (because the v5 batch was pruned!) so upgraded v5 peers request a full snapshot;
	// - ZERO v5 items may leak into the snapshot;
	// - Clocks[selfID] MUST reflect the newer v2 RRset version (anti-HOL).
	var v4Chunks []store.SnapshotChunk
	snapRes, err := s.ExportSnapshotForProtocolWithClocks(ctx, PreviousProtocolVersion, func(ch store.SnapshotChunk) error {
		v4Chunks = append(v4Chunks, ch)
		return nil
	})
	if err != nil {
		t.Fatalf("ExportSnapshotForProtocolWithClocks(4): %v", err)
	}
	if !snapRes.Omitted {
		t.Fatalf("expected Omitted=true for pruned v5 batch, got %+v", snapRes)
	}
	if len(v4Chunks) == 0 {
		t.Fatal("expected non-empty v4 snapshot chunks")
	}
	if got := v4Chunks[0].Received[s.ServerID()]; got != 0 {
		t.Fatalf("pruned v5 snapshot Received[self] = %d, want 0", got)
	}
	if got := snapRes.Clocks[s.ServerID()]; got != v2Res.Version {
		t.Fatalf("pruned v5 snapshot Clocks[self] = %v, want %v", got, v2Res.Version)
	}
	for _, ch := range v4Chunks {
		for _, it := range ch.Items {
			if store.KindMinProtocolVersion(it.Key.Kind) > PreviousProtocolVersion {
				t.Fatalf("v4 snapshot leaked v5 item: %s", it.Key)
			}
		}
	}
}

func TestSyncedPeerIDsForProtocolExcludesV4Peers(t *testing.T) {
	// Mixed 3-node cluster: n1 (v5), n2 (v5), and n3 (v4).
	n1 := startTestNode(t, nodeConfig{
		name:        "proto-n1-v5",
		newGroup:    true,
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.20.0-test",
	})
	n2 := startTestNode(t, nodeConfig{
		name:        "proto-n2-v5",
		peers:       []string{n1.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.20.0-test",
	})
	n3 := startTestNode(t, nodeConfig{
		name:        "proto-n3-v4",
		peers:       []string{n1.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: PreviousProtocolVersion,
		software:    "0.19.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, n1, n2, n3)

	// QuorumInfo and SyncedPeerIDs MUST include both n2 (v5) and n3 (v4) to preserve
	// anti-split-brain majority during rolling upgrades.
	q := n1.engine.QuorumInfo()
	if !q.SelfReady || !q.HasQuorum || q.TotalServers != 3 || q.ConnectedSynced != 2 {
		t.Fatalf("mixed 3-node QuorumInfo = %+v, want TotalServers=3 ConnectedSynced=2 HasQuorum=true", q)
	}
	wantAll := []store.ServerID{n2.store.ServerID(), n3.store.ServerID()}
	slices.Sort(wantAll)
	if got := n1.engine.SyncedPeerIDs(); !slices.Equal(got, wantAll) {
		t.Fatalf("SyncedPeerIDs() = %v, want %v", got, wantAll)
	}
	if got := n1.engine.SyncedPeerIDsForProtocol(PreviousProtocolVersion); !slices.Equal(got, wantAll) {
		t.Fatalf("SyncedPeerIDsForProtocol(4) = %v, want %v", got, wantAll)
	}

	// SyncedPeerIDsForProtocol(5) MUST exclude v4 peer n3 and return only v5 peer n2.
	wantV5 := []store.ServerID{n2.store.ServerID()}
	if got := n1.engine.SyncedPeerIDsForProtocol(ProtocolVersion); !slices.Equal(got, wantV5) {
		t.Fatalf("SyncedPeerIDsForProtocol(5) = %v, want %v", got, wantV5)
	}
	if got := n1.engine.SyncedPeerIDsForProtocol(ProtocolVersion + 1); len(got) != 0 {
		t.Fatalf("SyncedPeerIDsForProtocol(6) = %v, want empty", got)
	}

	// Stop v5 peer n2: n1 (v5) + n3 (v4) still maintain quorum (2 of 3), while v5 election peer list becomes empty.
	n2.stop()
	waitFor(t, 5*time.Second, "n1 sees n3 (v4) keeping quorum without v5 peers", func() bool {
		q := n1.engine.QuorumInfo()
		return q.TotalServers == 3 && q.ConnectedSynced == 1 && q.HasQuorum &&
			slices.Equal(n1.engine.SyncedPeerIDs(), []store.ServerID{n3.store.ServerID()})
	})
	if got := n1.engine.SyncedPeerIDsForProtocol(ProtocolVersion); len(got) != 0 {
		t.Fatalf("SyncedPeerIDsForProtocol(5) after n2 stop = %v, want empty", got)
	}
}

func TestWaitPeerReplicationForVersionUnblocksV4PeerHeldByV5Batch(t *testing.T) {
	ctx := t.Context()

	nodeA := startTestNode(t, nodeConfig{
		name:        "waitv4-node-a-v5",
		newGroup:    true,
		protocolMin: MinProtocolVersion,
		protocolMax: ProtocolVersion,
		software:    "0.20.0-test",
	})
	nodeB := startTestNode(t, nodeConfig{
		name:        "waitv4-node-b-v4",
		peers:       []string{nodeA.engine.Addr()},
		protocolMin: MinProtocolVersion,
		protocolMax: PreviousProtocolVersion,
		software:    "0.19.0-test",
	})
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	z := mustName(t, "dns01-upgrade.example.")
	nodeA.createZone("dns01-upgrade.example.")
	waitAllSynchronized(t, 10*time.Second, nodeA, nodeB)

	// Zero seq + zero version returns nil immediately.
	if err := nodeA.engine.WaitPeerReplicationForVersion(ctx, nodeA.store.ServerID(), 0, store.Version{}); err != nil {
		t.Fatalf("WaitPeerReplicationForVersion(0, zero) = %v", err)
	}

	// Commit a v5 batch on nodeA so nodeB (v4) becomes held behind the withheld v5 batch.
	mk, err := store.ManagedKeyEditItem(z, "default", store.ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 1}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	zc, err := store.ZoneCertificateEditItem(z, store.DefaultZoneCertID, store.ZoneCertificateData{
		Scope: store.ZoneCertScopeZone, Mode: store.ZoneCertModeACME, Enabled: true, DNS01Enabled: true,
		Status: store.ZoneCertStatusIssuing,
	}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mk, zc},
	}); err != nil {
		t.Fatalf("commit v5 batch: %v", err)
	}
	waitFor(t, 5*time.Second, "nodeA marks nodeB (v4) as holding v5 batch", func() bool {
		return hasWarningCode(nodeA.engine.Status().Warnings, WarningIncompatibleVersion)
	})

	// Commit a subsequent v2 DNS-01 _acme-challenge TXT RRset on nodeA.
	challengeName := mustName(t, "_acme-challenge.dns01-upgrade.example.")
	txt1, err := dns.ParseRRset(challengeName, dns.TypeTXT, 60, []string{`"token-round-1"`}, z)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "cert-engine", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, challengeName, dns.TypeTXT), Value: store.Value{RRset: &txt1}}},
	})
	if err != nil {
		t.Fatalf("commit v2 TXT #1: %v", err)
	}

	// WaitPeerReplicationForVersion MUST return promptly (well under 15s) as soon as the
	// v4-filtered snapshot delivers the v2 TXT state, even though nodeB's peerHave stays capped.
	start := time.Now()
	waitCtx1, cancel1 := context.WithTimeout(ctx, 3*time.Second)
	defer cancel1()
	if err := nodeA.engine.WaitPeerReplicationForVersion(waitCtx1, res1.Origin, res1.Seq, res1.Version); err != nil {
		t.Fatalf("WaitPeerReplicationForVersion(v2 TXT #1 behind v5 batch) failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("WaitPeerReplicationForVersion(v2 TXT #1) took %v, expected fast return", elapsed)
	}
	waitFor(t, 3*time.Second, "nodeB (v4) serves v2 TXT #1 from filtered snapshot", func() bool {
		_, err := nodeB.store.Item(ctx, store.RRsetKey(z, challengeName, dns.TypeTXT))
		return err == nil
	})

	// A second subsequent v2 TXT update must also wait for the new version and unblock promptly.
	txt2, err := dns.ParseRRset(challengeName, dns.TypeTXT, 60, []string{`"token-round-2"`}, z)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "cert-engine", Source: store.SourceAPI,
		Items: []store.EditItem{{Key: store.RRsetKey(z, challengeName, dns.TypeTXT), Base: res1.Version, Value: store.Value{RRset: &txt2}}},
	})
	if err != nil {
		t.Fatalf("commit v2 TXT #2: %v", err)
	}
	waitCtx2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	defer cancel2()
	if err := nodeA.engine.WaitPeerReplicationForVersion(waitCtx2, res2.Origin, res2.Seq, res2.Version); err != nil {
		t.Fatalf("WaitPeerReplicationForVersion(v2 TXT #2 behind v5 batch) failed: %v", err)
	}

	// A pure v5 write after TXT #2 must NOT advance compatSnapClocks past res2.Version,
	// so waiting on the pure v5 batch version must time out rather than falsely succeeding.
	mk2, err := store.ManagedKeyEditItem(dns.Name{}, "v5-only-key", store.ManagedKeyData{Algorithm: "ml-dsa-65"}, store.Version{})
	if err != nil {
		t.Fatal(err)
	}
	v5Res, err := nodeA.store.Commit(ctx, store.Edit{
		Author: "admin", Source: store.SourceAPI,
		Items: []store.EditItem{mk2},
	})
	if err != nil {
		t.Fatalf("commit pure v5 batch: %v", err)
	}
	shortCtx, cancelShort := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancelShort()
	if err := nodeA.engine.WaitPeerReplicationForVersion(shortCtx, v5Res.Origin, v5Res.Seq, v5Res.Version); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitPeerReplicationForVersion(pure v5 batch) = %v, want DeadlineExceeded", err)
	}
}
