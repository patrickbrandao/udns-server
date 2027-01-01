package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func countTableRows(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	err := s.view(t.Context(), func(tx *txn) error {
		_, err := tx.get(query, args, &n)
		return err
	})
	if err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func TestRetentionZoneHistoryAndDroppedRRsets(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	// Create zone and add a record at T0.
	zk := ZoneKey(name(testZone))
	srv.commit(t, newZone(testZone)...)
	srv.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"))
	// Delete zone at T0+1h -> populates dropped_rrset.
	srv.clock = srv.clock.Add(time.Hour)
	deleteTime := srv.clock
	srv.commit(t, EditItem{Key: zk, Base: srv.item(t, zk).Version})

	if got := countTableRows(t, s, "SELECT count(*) FROM dropped_rrset"); got == 0 {
		t.Fatal("expected dropped_rrset rows after zone deletion")
	}
	receivedBefore, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Just before 90 days after creation (89d23h): history batches and dropped_rrset are preserved.
	srv.clock = testStart.Add(DefaultRetentionHistory - time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge before 90d: %v", err)
	}
	if rep.HistoryBatches != 0 || rep.DroppedRRsets != 0 {
		t.Fatalf("unexpected purge before 90d: %+v", rep)
	}
	if countTableRows(t, s, "SELECT count(*) FROM batch") != 3 {
		t.Fatalf("expected 3 history batches before 90d")
	}
	if countTableRows(t, s, "SELECT count(*) FROM dropped_rrset") == 0 {
		t.Fatal("dropped_rrset purged before 90d")
	}

	// Past 90 days after zone deletion: both zone history batches and dropped_rrset are purged.
	srv.clock = deleteTime.Add(DefaultRetentionHistory + time.Second)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge after 90d: %v", err)
	}
	if rep.HistoryBatches != 3 || rep.DroppedRRsets == 0 || rep.Total() < 4 {
		t.Fatalf("unexpected purge after 90d: %+v", rep)
	}
	if countTableRows(t, s, "SELECT count(*) FROM batch") != 0 {
		t.Fatalf("batches remaining after 90d: %d", countTableRows(t, s, "SELECT count(*) FROM batch"))
	}
	if countTableRows(t, s, "SELECT count(*) FROM dropped_rrset") != 0 {
		t.Fatalf("dropped_rrset remaining after 90d")
	}

	// Retention must never propagate deletions or alter origin summaries (specs/004:12).
	receivedAfter, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if receivedAfter[s.ServerID()] != receivedBefore[s.ServerID()] {
		t.Fatalf("Received changed by Purge: before=%v after=%v", receivedBefore, receivedAfter)
	}
}

func TestRetentionACMEHistory(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	srv.commit(t, newZone(testZone)...)
	// Batch with only _acme-challenge TXT.
	srv.commit(t, rr(testZone, "_acme-challenge", dns.TypeTXT, "token-1"))
	// Mixed batch with _acme-challenge TXT + normal A record.
	srv.commit(t,
		rr(testZone, "_acme-challenge.sub", dns.TypeTXT, "token-2"),
		rr(testZone, "app", dns.TypeA, "192.0.2.5"),
	)
	t0 := srv.clock

	// Before 7 days: all _acme-challenge history changes remain.
	srv.clock = t0.Add(DefaultRetentionACMEHistory - time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge before 7d: %v", err)
	}
	if rep.ACMEHistoryChanges != 0 {
		t.Fatalf("ACMEHistoryChanges before 7d = %d, want 0", rep.ACMEHistoryChanges)
	}

	// After 7 days (still < 90 days): _acme-challenge changes are purged, empty ACME-only batch removed,
	// while normal zone history (app A and zone creation) stays preserved!
	srv.clock = t0.Add(DefaultRetentionACMEHistory + time.Second)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge after 7d: %v", err)
	}
	if rep.ACMEHistoryChanges != 2 {
		t.Fatalf("ACMEHistoryChanges = %d, want 2", rep.ACMEHistoryChanges)
	}
	if rep.SyncBatches != 1 {
		t.Fatalf("emptied ACME-only batch count = %d, want 1", rep.SyncBatches)
	}
	if rep.HistoryBatches != 0 {
		t.Fatalf("normal history batches should not be purged at 7d, got %d", rep.HistoryBatches)
	}
	// Live _acme-challenge RRsets themselves are vital data and must remain untouched.
	if _, err := s.Item(ctx, RRsetKey(name(testZone), name("_acme-challenge."+testZone), dns.TypeTXT)); err != nil {
		t.Fatalf("live _acme-challenge RRset was deleted by history retention: %v", err)
	}
	// Normal A record history still present in History().
	hist, err := s.History(ctx, HistoryQuery{Kinds: []Kind{KindRRset}, Zone: name(testZone)})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range hist {
		for _, c := range b.Changes {
			if (SetID{Name: c.Key.Name, Type: c.Key.Type}).IsChallenge() {
				t.Fatalf("found unpurged _acme-challenge change in history: %+v", c.Key)
			}
		}
	}
	if len(hist) != 2 { // creation batch + mixed batch (with app A remaining)
		t.Fatalf("remaining zone history batches = %d, want 2", len(hist))
	}
}

func TestRetentionAuditAndAccess(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	t0 := srv.clock
	if _, err := s.RecordAudit(ctx, AuditEntry{Time: t0, Origin: "web", Action: "user.create", Target: "old"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAccess(ctx, AccessEntry{Time: t0, IP: "192.0.2.1", Method: "GET", Route: "/old", Status: 200}); err != nil {
		t.Fatal(err)
	}

	// Add fresh entries 200 days later.
	srv.clock = t0.Add(200 * 24 * time.Hour)
	if _, err := s.RecordAudit(ctx, AuditEntry{Time: srv.clock, Origin: "web", Action: "user.create", Target: "fresh"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAccess(ctx, AccessEntry{Time: srv.clock, IP: "192.0.2.2", Method: "GET", Route: "/fresh", Status: 200}); err != nil {
		t.Fatal(err)
	}

	// Just before 365 days from t0: both old and fresh preserved.
	srv.clock = t0.Add(DefaultRetentionAudit - time.Minute)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge before 365d: %v", err)
	}
	if rep.AuditEntries != 0 || rep.AccessEntries != 0 {
		t.Fatalf("purged before 365d: %+v", rep)
	}

	// Past 365 days from t0: old entries purged, fresh entries preserved.
	srv.clock = t0.Add(DefaultRetentionAudit + time.Minute)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge after 365d: %v", err)
	}
	if rep.AuditEntries != 1 || rep.AccessEntries != 1 {
		t.Fatalf("after 365d got audit=%d access=%d, want 1, 1", rep.AuditEntries, rep.AccessEntries)
	}
	audits, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(audits.Items) != 1 || audits.Items[0].Target != "fresh" {
		t.Fatalf("remaining audit = (%+v, %v)", audits.Items, err)
	}
	accesses, err := s.ListAccess(ctx, AccessFilter{})
	if err != nil || len(accesses.Items) != 1 || accesses.Items[0].Route != "/fresh" {
		t.Fatalf("remaining access = (%+v, %v)", accesses.Items, err)
	}
}

func TestRetentionSyncMinPeersProtectedAndTombstones(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	peerA := ServerID(0x1111111111111111)
	peerB := ServerID(0x2222222222222222)
	selfID := s.ServerID()

	// Register self + peerA + peerB in KindServer.
	srv.commit(t,
		data(Key{Kind: KindServer, ID: selfID.String()}, `{"name":"ns1"}`, ""),
		data(Key{Kind: KindServer, ID: peerA.String()}, `{"name":"ns2"}`, ""),
		data(Key{Kind: KindServer, ID: peerB.String()}, `{"name":"ns3"}`, ""),
	)

	// Create zone, record, two accounts (one kept, one deleted) and a token on the kept account
	// so we exercise all three tombstone kinds: rrset, non-owner item (token) and owner item (account).
	srv.commit(t, newZone(testZone)...)
	wwwKey := RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)
	keptAcc := Key{Kind: KindAccount, Account: "keptuser"}
	accKey := Key{Kind: KindAccount, Account: "tempuser"}
	tokKey := Key{Kind: KindToken, Account: "keptuser", ID: "t1"}
	rCreate := srv.commit(t,
		rr(testZone, "www", dns.TypeA, "192.0.2.1"),
		data(keptAcc, `{"role":"viewer"}`, "pw-kept"),
		data(accKey, `{"role":"viewer"}`, "pw"),
		data(tokKey, `{"name":"tok"}`, "tok-sec"),
	)
	rDel := srv.commit(t,
		EditItem{Key: wwwKey, Base: rCreate.Version},
		EditItem{Key: tokKey, Base: rCreate.Version},
	)
	rDelAcc := srv.commit(t, EditItem{Key: accKey, Base: rCreate.Version})
	t0 := srv.clock

	// 1. After 10 days, peerB has NOT confirmed -> NOTHING sync-bound may be purged (specs/004:46-47,72-73).
	srv.clock = t0.Add(10 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{
		PeerConfirmed: map[ServerID]map[ServerID]uint64{
			peerA: {selfID: rDelAcc.Seq},
			// peerB missing => confirmed 0
		},
	})
	if err != nil {
		t.Fatalf("Purge with unconfirmed peerB: %v", err)
	}
	if rep.SyncBatches != 0 || rep.Tombstones != 0 {
		t.Fatalf("purged despite unconfirmed peerB: %+v", rep)
	}

	// 2. Both peers confirmed, but BEFORE sync_min (6 days) -> preserved.
	srv.clock = t0.Add(DefaultRetentionSyncMin - 24*time.Hour)
	allConfirmed := map[ServerID]map[ServerID]uint64{
		peerA: {selfID: rDelAcc.Seq},
		peerB: {selfID: rDelAcc.Seq},
	}
	rep, err = s.Purge(ctx, RetentionOptions{PeerConfirmed: allConfirmed})
	if err != nil {
		t.Fatalf("Purge before sync_min: %v", err)
	}
	if rep.SyncBatches != 0 || rep.Tombstones != 0 {
		t.Fatalf("purged before sync_min: %+v", rep)
	}

	// 3. Past sync_min (8 days) with both peers confirmed, but rDelAcc is pinned in ProtectedBatches (MissingPrivate).
	srv.clock = t0.Add(DefaultRetentionSyncMin + 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{
		PeerConfirmed:    allConfirmed,
		ProtectedBatches: map[Version]struct{}{rDelAcc.Version: {}},
	})
	if err != nil {
		t.Fatalf("Purge with protected batch: %v", err)
	}
	if countTableRows(t, s, "SELECT count(*) FROM batch WHERE version = ?", rDelAcc.Version.bytes()) != 1 {
		t.Fatal("protected MissingPrivate batch was deleted")
	}
	if rep.Tombstones < 2 { // www rrset tombstone + tok1 item tombstone were confirmed and unprotected
		t.Fatalf("expected rrset and token tombstones purged, got %+v", rep)
	}

	// 4. Unpin rDelAcc and remove peerB from KindServer: now only peerA must confirm, and rDelAcc + account tombstone purge!
	srv.commit(t, EditItem{Key: Key{Kind: KindServer, ID: peerB.String()}, Base: srv.item(t, Key{Kind: KindServer, ID: peerB.String()}).Version})
	rep, err = s.Purge(ctx, RetentionOptions{
		PeerConfirmed: map[ServerID]map[ServerID]uint64{
			peerA: {selfID: rDelAcc.Seq},
		},
	})
	if err != nil {
		t.Fatalf("Purge after removing peerB: %v", err)
	}
	if rep.SyncBatches < 1 || rep.Tombstones < 1 {
		t.Fatalf("expected rDelAcc batch and account tombstone purged, got %+v", rep)
	}
	if countTableRows(t, s, "SELECT count(*) FROM batch WHERE version = ?", rDelAcc.Version.bytes()) != 0 {
		t.Fatal("rDelAcc batch should have been purged")
	}
	// Note: rDel had www (rrset -> zone history 90d), so rDel batch remains until 90d!
	if countTableRows(t, s, "SELECT count(*) FROM batch WHERE version = ?", rDel.Version.bytes()) != 1 {
		t.Fatal("rDel (zone history) should still be preserved before 90d")
	}
}

func TestRetentionReserves(t *testing.T) {
	t.Run("confirmed winner past sync_min purges reserve", func(t *testing.T) {
		ctx := t.Context()
		a := newServer(t)
		remoteA := ServerID(0xAAAAAAAAAAAAAAAA)
		remoteB := ServerID(0xBBBBBBBBBBBBBBBB)
		zk := ZoneKey(name(testZone))

		// Remote A creates zone (creation C1) and sets www at V_win (newer timestamp).
		// Remote B creates zone at C2 > C1 (recreate/newer creation) and sets www at V_res < V_win.
		// Because V_res < V_win AND C2 > C1, V_res enters reserve while V_win wins in rrset!
		c1 := Version{Time: milliseconds(testStart), Server: remoteA}
		c2 := Version{Time: milliseconds(testStart) + 10, Server: remoteB}
		vRes := Version{Time: milliseconds(testStart) + 20, Server: remoteB}
		vWin := Version{Time: milliseconds(testStart) + 30, Server: remoteA}

		wwwKey := RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)
		soaKey := RRsetKey(name(testZone), name(testZone), dns.TypeSOA)
		nsKey := RRsetKey(name(testZone), name(testZone), dns.TypeNS)
		zItems := newZone(testZone)

		// Apply batches on A to put vRes into reserve and vWin as winner.
		a.receive(t,
			madeBatch(c1, 1,
				Change{Key: zk, Op: OpCreate, Value: zItems[0].Value, Created: Creations{Zone: c1}},
				Change{Key: soaKey, Op: OpPut, Value: zItems[1].Value, Created: Creations{Zone: c1}},
				Change{Key: nsKey, Op: OpPut, Value: zItems[2].Value, Created: Creations{Zone: c1}},
			),
			madeBatch(vWin, 2,
				Change{Key: wwwKey, Op: OpPut, Value: rr(testZone, "www", dns.TypeA, "192.0.2.1").Value, Created: Creations{Zone: c1}},
			),
			madeBatch(vRes, 1,
				Change{Key: wwwKey, Op: OpPut, Value: rr(testZone, "www", dns.TypeA, "192.0.2.2").Value, Created: Creations{Zone: c2}},
			),
		)
		if got := countTableRows(t, a.Store, "SELECT count(*) FROM reserve"); got != 1 {
			t.Fatalf("expected 1 reserve row, got %d", got)
		}

		// Register peer remoteB in KindServer.
		a.commit(t, data(Key{Kind: KindServer, ID: remoteB.String()}, `{"name":"ns2"}`, ""))

		// Before 7 days: reserve preserved even if peer remoteB confirmed everything.
		a.clock = testStart.Add(DefaultRetentionSyncMin - time.Hour)
		rep, err := a.Purge(ctx, RetentionOptions{
			PeerConfirmed: map[ServerID]map[ServerID]uint64{
				remoteB: {remoteA: 10, remoteB: 10},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Reserves != 0 || countTableRows(t, a.Store, "SELECT count(*) FROM reserve") != 1 {
			t.Fatalf("reserve purged before sync_min: %+v", rep)
		}

		// After 7 days, if peer remoteB has NOT confirmed winner batch (seq 2 of remoteA), reserve stays!
		a.clock = testStart.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err = a.Purge(ctx, RetentionOptions{
			PeerConfirmed: map[ServerID]map[ServerID]uint64{
				remoteB: {remoteA: 1, remoteB: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Reserves != 0 || countTableRows(t, a.Store, "SELECT count(*) FROM reserve") != 1 {
			t.Fatalf("reserve purged before winner confirmed: %+v", rep)
		}

		// Once peer remoteB confirms winner batch (seq 2 of remoteA) past sync_min: reserve is purged!
		rep, err = a.Purge(ctx, RetentionOptions{
			PeerConfirmed: map[ServerID]map[ServerID]uint64{
				remoteB: {remoteA: 2, remoteB: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Reserves != 1 || countTableRows(t, a.Store, "SELECT count(*) FROM reserve") != 0 {
			t.Fatalf("reserve not purged after winner confirmed + sync_min: %+v", rep)
		}
	})

	t.Run("reserve never outlives owner deletion marker", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		zk := ZoneKey(name(testZone))
		rCreate := srv.commit(t, newZone(testZone)...)
		srv.commit(t, EditItem{Key: zk, Base: srv.item(t, zk).Version})

		// Plant a reserve entry belonging to the deleted zone generation (zone_created < floor).
		lateVer := Version{Time: milliseconds(srv.clock) + 1000, Server: ServerID(0x55)}
		if err := s.update(ctx, func(tx *txn) error {
			k := RRsetKey(name(testZone), name("orphan."+testZone), dns.TypeA)
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(k.changeArgs(), lateVer.bytes(), []byte{0, 0, 0, 60}, rCreate.Version.bytes(), Version{}.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if countTableRows(t, s, "SELECT count(*) FROM reserve") != 1 {
			t.Fatal("expected planted reserve")
		}

		// Advance past sync_min so the zone deletion tombstone is purged: reserve must be purged with it!
		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err := s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Tombstones == 0 || rep.Reserves != 1 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 0 {
			t.Fatalf("reserve outlived zone tombstone: rep=%+v rows=%d", rep, countTableRows(t, s, "SELECT count(*) FROM reserve"))
		}
	})

	t.Run("reserve with missing private is preserved and item reserve purges when winner confirmed", func(t *testing.T) {
		ctx := t.Context()
		srv := openServerForReserveExtra(t)
		s := srv.Store
		accKey := Key{Kind: KindAccount, Account: "alice"}
		srv.commit(t, data(accKey, `{"role":"admin"}`, "pw1"))
		tokKey := Key{Kind: KindToken, Account: "alice", ID: "t1"}
		rTok := srv.commit(t, data(tokKey, `{"name":"live"}`, "sec-live"))

		oldVer := Version{Time: milliseconds(srv.clock) - 1000, Server: ServerID(0x77)}
		missingVer := Version{Time: milliseconds(srv.clock) - 500, Server: ServerID(0x78)}
		// Insert one normal item reserve (won by rTok.Version) and one missing-private reserve.
		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(tokKey.changeArgs(), oldVer.bytes(), []byte(`{"name":"old"}`), Version{}.bytes(), rTok.Version.bytes())...); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)`,
				append(tokKey.changeArgs(), missingVer.bytes(), []byte(`{"name":"miss"}`), Version{}.bytes(), rTok.Version.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Also plant an unparseable KindServer ID to prove conservative sync retention guard.
		badPeer := Key{Kind: KindServer, ID: "not-hex-server"}
		srv.commit(t, data(badPeer, `{"name":"broken"}`, ""))

		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err := s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Reserves != 0 {
			t.Fatalf("expected 0 reserves purged while unparseable KindServer exists, got %+v", rep)
		}

		// Remove unparseable peer -> normal item reserve purges, missing-private reserve stays!
		srv.commit(t, EditItem{Key: badPeer, Base: srv.item(t, badPeer).Version})
		rep, err = s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Reserves != 1 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 1 {
			t.Fatalf("expected 1 reserve purged and 1 missing-private preserved: rep=%+v remaining=%d",
				rep, countTableRows(t, s, "SELECT count(*) FROM reserve"))
		}
	})
}

func openServerForReserveExtra(t *testing.T) *server { return newServer(t) }

func TestRetentionProfilesTempFilesAndNoSymlinkFollow(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()
	dataDir := s.dir.path

	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	veryOld := srv.clock.Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(outsideTarget, veryOld, veryOld); err != nil {
		t.Fatal(err)
	}

	// Create profiles/ and tmp/ with old files, fresh files, and symlinks to outsideTarget.
	profilesDir := filepath.Join(dataDir, "profiles")
	tmpDir := filepath.Join(dataDir, "tmp")
	for _, d := range []string{profilesDir, tmpDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	oldProf := filepath.Join(profilesDir, "cpu-old.pprof")
	freshProf := filepath.Join(profilesDir, "cpu-fresh.pprof")
	symProf := filepath.Join(profilesDir, "evil.pprof")
	oldTmpSub := filepath.Join(tmpDir, "upload-old.part")
	freshTmpSub := filepath.Join(tmpDir, "upload-fresh.part")
	symTmpSub := filepath.Join(tmpDir, "evil-tmp")
	oldTmpRoot := filepath.Join(dataDir, "work.tmp")
	freshTmpRoot := filepath.Join(dataDir, "active.tmp")
	symTmpRoot := filepath.Join(dataDir, "evil.tmp")

	writeAt := func(path string, age time.Duration) {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := srv.clock.Add(-age)
		if err := os.Chtimes(path, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	writeAt(oldProf, DefaultRetentionProfiles+time.Hour)
	writeAt(freshProf, DefaultRetentionProfiles-time.Hour)
	writeAt(oldTmpSub, DefaultRetentionTempFiles+time.Hour)
	writeAt(freshTmpSub, DefaultRetentionTempFiles-time.Hour)
	writeAt(oldTmpRoot, DefaultRetentionTempFiles+time.Hour)
	writeAt(freshTmpRoot, DefaultRetentionTempFiles-time.Hour)

	for _, link := range []string{symProf, symTmpSub, symTmpRoot} {
		if err := os.Symlink(outsideTarget, link); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge files: %v", err)
	}
	if rep.Profiles != 1 || rep.TempFiles != 2 {
		t.Fatalf("file purge counts = (profiles=%d, temp=%d), want (1, 2)", rep.Profiles, rep.TempFiles)
	}

	// Old regular files removed.
	for _, gone := range []string{oldProf, oldTmpSub, oldTmpRoot} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed (err=%v)", gone, err)
		}
	}
	// Fresh regular files and symlinks untouched, and outside target completely intact!
	for _, kept := range []string{freshProf, freshTmpSub, freshTmpRoot, outsideTarget} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s should be preserved (err=%v)", kept, err)
		}
	}

	// Negative durations are rejected.
	if _, err := s.Purge(ctx, RetentionOptions{History: -time.Second}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("negative retention duration err = %v, want ErrInvalidInput", err)
	}

	// Symlink directory in place of profiles/ is never followed.
	if err := os.RemoveAll(profilesDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, profilesDir); err != nil {
		t.Fatal(err)
	}
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with symlink profiles dir: %v", err)
	}
	if rep.Profiles != 0 {
		t.Fatalf("symlink profiles dir deleted %d files, want 0", rep.Profiles)
	}
	if _, err := os.Stat(outsideTarget); err != nil {
		t.Fatalf("outside target removed through symlink dir: %v", err)
	}
}

func TestRetentionAcmeBackupsAndProfilesTempFiles(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()
	dataDir := s.dir.path

	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideTarget, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	veryOld := srv.clock.Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(outsideTarget, veryOld, veryOld); err != nil {
		t.Fatal(err)
	}

	acmeDir := filepath.Join(dataDir, "acme")
	backupsDir := filepath.Join(dataDir, "backups")
	profilesDir := filepath.Join(dataDir, "profiles")
	for _, d := range []string{acmeDir, backupsDir, profilesDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	writeAt := func(path string, age time.Duration) {
		t.Helper()
		if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := srv.clock.Add(-age)
		if err := os.Chtimes(path, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	// acme/: old orphan temp files removed; fresh temp, real account/cert files, and symlinks preserved.
	oldAcmeDotTmp := filepath.Join(acmeDir, ".account.json.tmp.abcdef0123456789")
	oldAcmeSuffixTmp := filepath.Join(acmeDir, "order.tmp")
	freshAcmeDotTmp := filepath.Join(acmeDir, ".account.json.tmp.9999999999999999")
	realAcmeAccount := filepath.Join(acmeDir, "account.json")
	realAcmeCert := filepath.Join(acmeDir, "cert.pem")
	symAcmeTmp := filepath.Join(acmeDir, ".evil.tmp.1234")

	// backups/: old orphan temp files removed; fresh temp, real backups, and symlinks preserved.
	oldBackupDotTmp := filepath.Join(backupsDir, ".udns-backup.tmp.abcdef0123456789")
	oldBackupSuffixTmp := filepath.Join(backupsDir, "partial.tmp")
	freshBackupDotTmp := filepath.Join(backupsDir, ".udns-backup.tmp.9999999999999999")
	realBackup := filepath.Join(backupsDir, "udns-backup-20261101T000000.000Z-ns1.udnsbak")
	symBackupTmp := filepath.Join(backupsDir, ".evil.tmp.5678")

	// profiles/: temp file > 24h (but < 7d) removed as temp; normal profile < 7d preserved.
	oldProfileTmp := filepath.Join(profilesDir, ".cpu.pprof.tmp.11223344")
	freshProfile := filepath.Join(profilesDir, "cpu-recent.pprof")

	// data_dir root: .*.tmp.* > 24h removed, fresh preserved.
	oldRootDotTmp := filepath.Join(dataDir, ".state.tmp.abcdef01")
	freshRootDotTmp := filepath.Join(dataDir, ".state.tmp.99999999")

	writeAt(oldAcmeDotTmp, DefaultRetentionTempFiles+time.Hour)
	writeAt(oldAcmeSuffixTmp, DefaultRetentionTempFiles+2*time.Hour)
	writeAt(freshAcmeDotTmp, DefaultRetentionTempFiles-time.Hour)
	writeAt(realAcmeAccount, 30*24*time.Hour)
	writeAt(realAcmeCert, 30*24*time.Hour)

	writeAt(oldBackupDotTmp, DefaultRetentionTempFiles+time.Hour)
	writeAt(oldBackupSuffixTmp, DefaultRetentionTempFiles+2*time.Hour)
	writeAt(freshBackupDotTmp, DefaultRetentionTempFiles-time.Hour)
	writeAt(realBackup, 30*24*time.Hour)

	writeAt(oldProfileTmp, DefaultRetentionTempFiles+time.Hour)
	writeAt(freshProfile, DefaultRetentionTempFiles+time.Hour) // 25h < 7d profile retention

	writeAt(oldRootDotTmp, DefaultRetentionTempFiles+time.Hour)
	writeAt(freshRootDotTmp, DefaultRetentionTempFiles-time.Hour)

	for _, link := range []string{symAcmeTmp, symBackupTmp} {
		if err := os.Symlink(outsideTarget, link); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge acme/backups temp files: %v", err)
	}
	if rep.TempFiles != 6 || rep.Profiles != 0 {
		t.Fatalf("purge counts = (temp=%d, profiles=%d), want (6, 0)", rep.TempFiles, rep.Profiles)
	}

	for _, gone := range []string{
		oldAcmeDotTmp, oldAcmeSuffixTmp,
		oldBackupDotTmp, oldBackupSuffixTmp,
		oldProfileTmp, oldRootDotTmp,
	} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed (err=%v)", gone, err)
		}
	}

	for _, kept := range []string{
		freshAcmeDotTmp, realAcmeAccount, realAcmeCert, symAcmeTmp,
		freshBackupDotTmp, realBackup, symBackupTmp,
		freshProfile, freshRootDotTmp, outsideTarget,
	} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s should be preserved (err=%v)", kept, err)
		}
	}

	// Symlink directories in place of acme/ and backups/ must never be followed.
	for _, dir := range []string{acmeDir, backupsDir} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, dir); err != nil {
			t.Fatal(err)
		}
	}
	// Put an old .tmp file inside outsideDir to prove symlinked acme/backups dirs are never traversed.
	outsideTmp := filepath.Join(outsideDir, ".secret.tmp.deadbeef")
	writeAt(outsideTmp, DefaultRetentionTempFiles+48*time.Hour)

	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with symlink acme/backups dirs: %v", err)
	}
	if rep.TempFiles != 0 {
		t.Fatalf("symlink acme/backups dir deleted %d temp files, want 0", rep.TempFiles)
	}
	if _, err := os.Stat(outsideTmp); err != nil {
		t.Fatalf("outside temp file removed through symlink dir: %v", err)
	}
}

func TestRetentionScheduler(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	// Default constructor draws startup offset in [0, 24h).
	daily := NewRetentionScheduler(s, RetentionSchedulerConfig{})
	if d := daily.InitialDelay(); d < 0 || d >= 24*time.Hour {
		t.Fatalf("drawn daily offset %v outside [0, 24h)", d)
	}
	if !daily.NextRun().IsZero() {
		t.Fatalf("NextRun before Start = %v, want zero", daily.NextRun())
	}
	daily.Stop() // stopping unstarted scheduler is safe

	// Add an expired audit record so the scheduled run actually purges it.
	if _, err := s.RecordAudit(ctx, AuditEntry{
		Time: srv.clock.Add(-400 * 24 * time.Hour), Origin: "cli", Action: "test.old", Target: "x",
	}); err != nil {
		t.Fatal(err)
	}

	ran := make(chan RetentionReport, 4)
	var optCalls atomic.Int32
	sched := NewRetentionScheduler(s, RetentionSchedulerConfig{
		Interval:     25 * time.Millisecond,
		InitialDelay: 10 * time.Millisecond,
		Options: func(context.Context) RetentionOptions {
			optCalls.Add(1)
			return RetentionOptions{}
		},
		OnReport: func(rep RetentionReport, err error) {
			if err == nil {
				ran <- rep
			}
		},
	})
	sched.Start(ctx)
	sched.Start(ctx) // idempotent
	if sched.NextRun().IsZero() {
		t.Fatal("NextRun after Start is zero")
	}

	select {
	case rep := <-ran:
		if rep.AuditEntries != 1 {
			t.Fatalf("scheduled purge AuditEntries = %d, want 1", rep.AuditEntries)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for scheduled retention run")
	}
	if optCalls.Load() < 1 {
		t.Fatal("Options callback was not invoked")
	}
	sched.Stop()
}

func TestRetentionVersionConfirmedAllMissingBatchAboveMinSeq(t *testing.T) {
	t.Run("missing batch newer than remaining minSeq requires highest confirmation", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		selfID := s.ServerID()
		peerA := ServerID(0x3333333333333333)

		// seq 1: !hasZoneHistory (purged after 7d so remaining minSeq becomes 2 > 1).
		accKey := Key{Kind: KindAccount, Account: "kept"}
		rAcc := srv.commit(t,
			data(Key{Kind: KindServer, ID: peerA.String()}, `{"name":"ns2"}`, ""),
			data(accKey, `{"role":"viewer"}`, "pw"),
		)
		// seq 2: hasZoneHistory (kept for 90d -> becomes oldestSeq=2 in batch table).
		rZone := srv.commit(t, newZone(testZone)...)
		// seq 3: !hasZoneHistory (token whose version vWin will be absent from batch after 7d purge).
		tokKey := Key{Kind: KindToken, Account: "kept", ID: "tok-above"}
		rTok := srv.commit(t, data(tokKey, `{"name":"live"}`, "sec"))
		if rAcc.Seq != 1 || rZone.Seq != 2 || rTok.Seq != 3 {
			t.Fatalf("unexpected seqs: acc=%d zone=%d tok=%d", rAcc.Seq, rZone.Seq, rTok.Seq)
		}

		// Plant a reserve on tokKey defeated by rTok.Version (seq 3).
		resVer := Version{Time: milliseconds(srv.clock) - 1000, Server: selfID}
		if err := s.update(ctx, func(tx *txn) error {
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(tokKey.changeArgs(), resVer.bytes(), []byte(`{"name":"old"}`), Version{}.bytes(), rAcc.Version.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Advance past sync_min (8d) and purge seq 1 and seq 3 while pinning resVer so the reserve stays.
		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + 24*time.Hour)
		if _, err := s.Purge(ctx, RetentionOptions{
			PeerConfirmed:    map[ServerID]map[ServerID]uint64{peerA: {selfID: rTok.Seq}},
			ProtectedBatches: map[Version]struct{}{resVer: {}},
		}); err != nil {
			t.Fatalf("initial Purge: %v", err)
		}
		// Only seq 2 (zone history) must remain in batch, and reserve must still exist.
		if got := countTableRows(t, s, "SELECT count(*) FROM batch"); got != 1 {
			t.Fatalf("remaining batches = %d, want 1 (seq 2 only)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM batch WHERE seq = 2"); got != 1 {
			t.Fatalf("expected seq 2 to remain in batch")
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve"); got != 1 {
			t.Fatalf("expected reserve to remain pinned")
		}

		// Unpin resVer: peerA has only confirmed seq 1 (== minSeq-1) or seq 2 (< 3).
		// versionConfirmedAll(rTok.Version) must NOT falsely return true via minSeq-1!
		for _, peerSeq := range []uint64{1, 2} {
			rep, err := s.Purge(ctx, RetentionOptions{
				PeerConfirmed: map[ServerID]map[ServerID]uint64{peerA: {selfID: peerSeq}},
			})
			if err != nil {
				t.Fatalf("Purge with peerSeq=%d: %v", peerSeq, err)
			}
			if rep.Reserves != 0 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 1 {
				t.Fatalf("reserve falsely purged with peerSeq=%d < winner seq 3: rep=%+v", peerSeq, rep)
			}
		}

		// Once peerA confirms seq 3, versionConfirmedAll(rTok.Version) returns true and purges the reserve.
		rep, err := s.Purge(ctx, RetentionOptions{
			PeerConfirmed: map[ServerID]map[ServerID]uint64{peerA: {selfID: 3}},
		})
		if err != nil {
			t.Fatalf("Purge with peerSeq=3: %v", err)
		}
		if rep.Reserves != 1 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 0 {
			t.Fatalf("reserve not purged after peerSeq=3: rep=%+v rows=%d", rep, countTableRows(t, s, "SELECT count(*) FROM reserve"))
		}
	})

	t.Run("missing batch between remaining batches bounds by next seq minus one", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		selfID := s.ServerID()
		peerA := ServerID(0x4444444444444444)

		// seq 1: !hasZoneHistory (purged after 7d -> minSeq becomes 2).
		accKey := Key{Kind: KindAccount, Account: "kept2"}
		rAcc := srv.commit(t,
			data(Key{Kind: KindServer, ID: peerA.String()}, `{"name":"ns2"}`, ""),
			data(accKey, `{"role":"viewer"}`, "pw"),
		)
		// seq 2: hasZoneHistory (remains for 90d).
		rZone := srv.commit(t, newZone(testZone)...)
		// seq 3: !hasZoneHistory (purged after 7d -> gap between seq 2 and seq 4).
		tokKey := Key{Kind: KindToken, Account: "kept2", ID: "tok-mid"}
		rTok := srv.commit(t, data(tokKey, `{"name":"live"}`, "sec"))
		// seq 4: hasZoneHistory (remains for 90d).
		rRec := srv.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.9"))
		if rAcc.Seq != 1 || rZone.Seq != 2 || rTok.Seq != 3 || rRec.Seq != 4 {
			t.Fatalf("unexpected seqs: %d %d %d %d", rAcc.Seq, rZone.Seq, rTok.Seq, rRec.Seq)
		}

		// Plant a reserve on tokKey defeated by rTok.Version (seq 3).
		resVer := Version{Time: milliseconds(srv.clock) - 1000, Server: selfID}
		if err := s.update(ctx, func(tx *txn) error {
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(tokKey.changeArgs(), resVer.bytes(), []byte(`{"name":"old"}`), Version{}.bytes(), rAcc.Version.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Purge seq 1 and seq 3 while pinning resVer; seq 2 and seq 4 remain.
		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + 24*time.Hour)
		if _, err := s.Purge(ctx, RetentionOptions{
			PeerConfirmed:    map[ServerID]map[ServerID]uint64{peerA: {selfID: rRec.Seq}},
			ProtectedBatches: map[Version]struct{}{resVer: {}},
		}); err != nil {
			t.Fatalf("initial Purge: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM batch"); got != 2 {
			t.Fatalf("remaining batches = %d, want 2 (seq 2 and seq 4)", got)
		}

		// peerSeq=1 (== minSeq-1) and peerSeq=2 (< 3) must NOT purge the reserve.
		for _, peerSeq := range []uint64{1, 2} {
			rep, err := s.Purge(ctx, RetentionOptions{
				PeerConfirmed: map[ServerID]map[ServerID]uint64{peerA: {selfID: peerSeq}},
			})
			if err != nil {
				t.Fatalf("Purge with peerSeq=%d: %v", peerSeq, err)
			}
			if rep.Reserves != 0 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 1 {
				t.Fatalf("reserve falsely purged with peerSeq=%d < 3: rep=%+v", peerSeq, rep)
			}
		}

		// peerSeq=3 (== nextSeq-1 = 4-1) is sufficient even before peerA confirms seq 4.
		rep, err := s.Purge(ctx, RetentionOptions{
			PeerConfirmed: map[ServerID]map[ServerID]uint64{peerA: {selfID: 3}},
		})
		if err != nil {
			t.Fatalf("Purge with peerSeq=3: %v", err)
		}
		if rep.Reserves != 1 || countTableRows(t, s, "SELECT count(*) FROM reserve") != 0 {
			t.Fatalf("reserve not purged at peerSeq=3 (nextSeq-1): rep=%+v", rep)
		}
	})
}

func TestRetentionProtectsFutureReservesAndData(t *testing.T) {
	t.Run("default zone tombstone preserves future reserve and orphan data", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		zk := ZoneKey(name(testZone))
		rCreate := srv.commit(t, newZone(testZone)...)
		rDel := srv.commit(t, EditItem{Key: zk, Base: srv.item(t, zk).Version})
		floor := rDel.Version

		// Plant an out-of-order future reserve (zone_created >= floor) and an older generation reserve (< floor).
		futureCreated := Version{Time: floor.Time + 500, Server: ServerID(0x61)}
		futureVer := Version{Time: floor.Time + 600, Server: ServerID(0x61)}
		oldVer := Version{Time: floor.Time - 10, Server: ServerID(0x62)}
		kFuture := RRsetKey(name(testZone), name("future."+testZone), dns.TypeA)
		kOld := RRsetKey(name(testZone), name("old."+testZone), dns.TypeA)

		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kFuture.changeArgs(), futureVer.bytes(), []byte{0, 0, 0, 60}, futureCreated.bytes(), Version{}.bytes())...); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kOld.changeArgs(), oldVer.bytes(), []byte{0, 0, 0, 60}, rCreate.Version.bytes(), Version{}.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Even past sync_min with all peers confirmed, the zone tombstone and future reserve must survive.
		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err := s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatalf("Purge: %v", err)
		}
		if rep.Reserves != 0 {
			t.Fatalf("Purge deleted %d reserves while future reserve existed", rep.Reserves)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = ''", nameKey(zk.Zone)); got != 1 {
			t.Fatalf("default zone tombstone purged despite future reserve (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND zone_created >= ?", nameKey(zk.Zone), floor.bytes()); got != 1 {
			t.Fatalf("future reserve was deleted (count=%d)", got)
		}

		// Defense-in-depth: direct deleteOwnerPreFloorReserves with floor removes only zone_created < floor.
		if err := s.update(ctx, func(tx *txn) error {
			_, err := deleteOwnerPreFloorReserves(tx, KindZone, nameKey(zk.Zone), "", "", "", floor)
			return err
		}); err != nil {
			t.Fatalf("deleteOwnerPreFloorReserves: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND zone_created < ?", nameKey(zk.Zone), floor.bytes()); got != 0 {
			t.Fatalf("old-generation reserve was not removed (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND zone_created >= ?", nameKey(zk.Zone), floor.bytes()); got != 1 {
			t.Fatalf("purgeReserves deleted future-generation reserve (count=%d)", got)
		}

		// Also verify future orphan rrset and child item independently block default-zone tombstone removal.
		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec("DELETE FROM reserve"); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO rrset (zone, view, name, type, version, value, zone_created, active)
				VALUES (?, '', ?, ?, ?, ?, ?, 1)`,
				nameKey(zk.Zone), nameKey(name("future-rr."+testZone)), int64(dns.TypeA), futureVer.bytes(), []byte{0, 0, 0, 60}, futureCreated.bytes())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
			t.Fatalf("Purge with future rrset: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = ''", nameKey(zk.Zone)); got != 1 {
			t.Fatalf("default zone tombstone purged despite future orphan rrset")
		}

		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec("DELETE FROM rrset WHERE zone = ?", nameKey(zk.Zone)); err != nil {
				return err
			}
			dk := Key{Kind: KindDNSSEC, Zone: zk.Zone}
			_, err := tx.exec(`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
				VALUES (?, ?, '', '', '', ?, ?, NULL, 0, ?, ?, ?, ?, ?)`,
				string(dk.Kind), nameKey(zk.Zone), futureVer.bytes(), []byte(`{}`), futureCreated.bytes(), Version{}.bytes(), Version{}.bytes(), Version{}.bytes(), Version{}.bytes())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
			t.Fatalf("Purge with future child item: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = ''", nameKey(zk.Zone)); got != 1 {
			t.Fatalf("default zone tombstone purged despite future child item")
		}
	})

	t.Run("named view tombstone preserves future reserve and orphan data", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		z := name(testZone)
		srv.commit(t, newZone(testZone)...)
		vk := ZoneViewKey(z, "eu")
		rView := srv.commit(t, EditItem{Key: vk, Value: Value{Data: []byte(`{"priority":10,"countries":["DE"]}`)}})
		rDelView := srv.commit(t, EditItem{Key: vk, Base: rView.Version})
		floor := rDelView.Version

		futureCreated := Version{Time: floor.Time + 500, Server: ServerID(0x71)}
		futureVer := Version{Time: floor.Time + 600, Server: ServerID(0x71)}
		oldVer := Version{Time: floor.Time - 10, Server: ServerID(0x72)}
		kFuture := RRsetViewKey(z, "eu", name("future."+testZone), dns.TypeA)
		kOld := RRsetViewKey(z, "eu", name("old."+testZone), dns.TypeA)

		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kFuture.changeArgs(), futureVer.bytes(), []byte{0, 0, 0, 60}, futureCreated.bytes(), Version{}.bytes())...); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kOld.changeArgs(), oldVer.bytes(), []byte{0, 0, 0, 60}, rView.Version.bytes(), Version{}.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err := s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatalf("Purge: %v", err)
		}
		if rep.Reserves != 0 {
			t.Fatalf("Purge deleted %d reserves while future view reserve existed", rep.Reserves)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = 'eu'", nameKey(z)); got != 1 {
			t.Fatalf("named view tombstone purged despite future reserve (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND view = 'eu' AND zone_created >= ?", nameKey(z), floor.bytes()); got != 1 {
			t.Fatalf("future named-view reserve was deleted (count=%d)", got)
		}

		// Defense-in-depth: direct deleteOwnerPreFloorReserves for view deletes only zone_created < floor.
		if err := s.update(ctx, func(tx *txn) error {
			_, err := deleteOwnerPreFloorReserves(tx, KindZone, nameKey(z), "eu", "", "", floor)
			return err
		}); err != nil {
			t.Fatalf("deleteOwnerPreFloorReserves(view): %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND view = 'eu' AND zone_created < ?", nameKey(z), floor.bytes()); got != 0 {
			t.Fatalf("old named-view reserve not deleted (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE zone = ? AND view = 'eu' AND zone_created >= ?", nameKey(z), floor.bytes()); got != 1 {
			t.Fatalf("future named-view reserve deleted by purgeReserves (count=%d)", got)
		}

		// Also verify future orphan view rrset blocks named-view tombstone purge.
		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec("DELETE FROM reserve"); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO rrset (zone, view, name, type, version, value, zone_created, active)
				VALUES (?, 'eu', ?, ?, ?, ?, ?, 1)`,
				nameKey(z), nameKey(name("future-view-rr."+testZone)), int64(dns.TypeA), futureVer.bytes(), []byte{0, 0, 0, 60}, futureCreated.bytes())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
			t.Fatalf("Purge with future view rrset: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'zone' AND zone = ? AND view = 'eu'", nameKey(z)); got != 1 {
			t.Fatalf("named view tombstone purged despite future view rrset")
		}
	})

	t.Run("account tombstone preserves future reserve and child item", func(t *testing.T) {
		ctx := t.Context()
		srv := newServer(t)
		s := srv.Store
		accKey := Key{Kind: KindAccount, Account: "future-acc"}
		rAcc := srv.commit(t, data(accKey, `{"role":"editor"}`, "pw1"))
		rDelAcc := srv.commit(t, EditItem{Key: accKey, Base: rAcc.Version})
		floor := rDelAcc.Version

		futureCreated := Version{Time: floor.Time + 500, Server: ServerID(0x81)}
		futureVer := Version{Time: floor.Time + 600, Server: ServerID(0x81)}
		oldVer := Version{Time: floor.Time - 10, Server: ServerID(0x82)}
		kFuture := Key{Kind: KindToken, Account: "future-acc", ID: "tok-future"}
		kOld := Key{Kind: KindToken, Account: "future-acc", ID: "tok-old"}

		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kFuture.changeArgs(), futureVer.bytes(), []byte(`{"name":"future"}`), Version{}.bytes(), futureCreated.bytes())...); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO reserve (zone, view, name, type, kind, account, id, version, value, private, private_missing, zone_created, account_created)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)`,
				append(kOld.changeArgs(), oldVer.bytes(), []byte(`{"name":"old"}`), Version{}.bytes(), rAcc.Version.bytes())...)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		srv.clock = srv.clock.Add(DefaultRetentionSyncMin + time.Hour)
		rep, err := s.Purge(ctx, RetentionOptions{})
		if err != nil {
			t.Fatalf("Purge: %v", err)
		}
		if rep.Reserves != 0 {
			t.Fatalf("Purge deleted %d reserves while future account reserve existed", rep.Reserves)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'account' AND account = 'future-acc'"); got != 1 {
			t.Fatalf("account tombstone purged despite future reserve (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE account = 'future-acc' AND account_created >= ?", floor.bytes()); got != 1 {
			t.Fatalf("future account reserve was deleted (count=%d)", got)
		}

		// Defense-in-depth: direct deleteOwnerPreFloorReserves for account deletes only account_created < floor.
		if err := s.update(ctx, func(tx *txn) error {
			_, err := deleteOwnerPreFloorReserves(tx, KindAccount, nil, "", "future-acc", "", floor)
			return err
		}); err != nil {
			t.Fatalf("deleteOwnerPreFloorReserves(account): %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE account = 'future-acc' AND account_created < ?", floor.bytes()); got != 0 {
			t.Fatalf("old account reserve not deleted (count=%d)", got)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM reserve WHERE account = 'future-acc' AND account_created >= ?", floor.bytes()); got != 1 {
			t.Fatalf("future account reserve deleted by purgeReserves (count=%d)", got)
		}

		// Also verify future child item under account blocks account tombstone purge.
		if err := s.update(ctx, func(tx *txn) error {
			if _, err := tx.exec("DELETE FROM reserve"); err != nil {
				return err
			}
			_, err := tx.exec(`INSERT INTO item (kind, zone, view, account, id, version, value, private, private_missing, zone_created, account_created, floor, created, newest)
				VALUES (?, ?, '', ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?, ?)`,
				string(KindToken), []byte{}, "future-acc", "tok-future-item", futureVer.bytes(), []byte(`{"name":"future"}`),
				Version{}.bytes(), futureCreated.bytes(), Version{}.bytes(), Version{}.bytes(), Version{}.bytes())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
			t.Fatalf("Purge with future account item: %v", err)
		}
		if got := countTableRows(t, s, "SELECT count(*) FROM item WHERE kind = 'account' AND account = 'future-acc'"); got != 1 {
			t.Fatalf("account tombstone purged despite future child item")
		}
	})
}

func TestRetentionBatchHLCFloor(t *testing.T) {
	ctx := t.Context()
	// Server A and B start at T0; after B syncs A's initial batch (advancing B's HLC to T0),
	// B's wall clock falls behind by 200 days while its HLC stays floored at >= T0.
	a := newServer(t)
	b := newServer(t)
	t0 := a.clock
	b.clock = t0

	// Setup zone and account on A at T0, then sync to B so B's HLC advances to >= T0.
	accKey := Key{Kind: KindAccount, Account: "hlc-acc"}
	a.commit(t, append(newZone(testZone), data(accKey, `{"role":"editor"}`, "pw"))...)
	aBatches, err := a.Batches(ctx, a.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range aBatches {
		if _, err := b.Apply(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate B's wall clock jumping 200 days behind while HLC remains at >= T0.
	b.clock = t0.Add(-200 * 24 * time.Hour)

	// Commit 3 batches on B (all have Batch.Time = T0 - 200d, but Version.Time >= T0 from HLC):
	// 1. Non-zone-history token (sync_min = 7d)
	// 2. _acme-challenge TXT record (acme_history = 7d)
	// 3. Regular zone A record (history = 90d)
	rTok := b.commit(t, data(Key{Kind: KindToken, Account: "hlc-acc", ID: "t1"}, `{"name":"tok"}`, "sec"))
	rACME := b.commit(t, rr(testZone, "_acme-challenge", dns.TypeTXT, `"tok-hlc"`))
	rRec := b.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.42"))

	bBatches, err := b.Batches(ctx, b.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range bBatches {
		if batch.Time.After(t0.Add(-100 * 24 * time.Hour)) {
			t.Fatalf("expected lagging batch.Time (~200d old), got %v (t0=%v)", batch.Time, t0)
		}
		if batch.Version.Time < milliseconds(t0) {
			t.Fatalf("expected HLC Version.Time >= t0, got %d < %d", batch.Version.Time, milliseconds(t0))
		}
		if _, err := a.Apply(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}

	// At T0 + 1 day: wall clock time of B's batches is 201d old, but HLC Version.Time is only 1d old.
	// None of B's batches or ACME changes may be purged prematurely!
	a.clock = t0.Add(24 * time.Hour)
	rep, err := a.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge at +1d: %v", err)
	}
	if rep.SyncBatches != 0 || rep.ACMEHistoryChanges != 0 || rep.HistoryBatches != 0 {
		t.Fatalf("lagging origin clock caused premature purge at +1d: %+v", rep)
	}
	for _, v := range []Version{rTok.Version, rACME.Version, rRec.Version} {
		if got := countTableRows(t, a.Store, "SELECT count(*) FROM batch WHERE version = ?", v.bytes()); got != 1 {
			t.Fatalf("batch %s prematurely purged at +1d", v)
		}
	}

	// At T0 + 8 days (> sync_min=7d and > acme_history=7d, < history=90d):
	// token batch and ACME batch purge, while regular zone history batch MUST survive!
	a.clock = t0.Add(8 * 24 * time.Hour)
	rep, err = a.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge at +8d: %v", err)
	}
	if rep.ACMEHistoryChanges != 1 || rep.SyncBatches < 2 || rep.HistoryBatches != 0 {
		t.Fatalf("unexpected purge at +8d: %+v", rep)
	}
	if got := countTableRows(t, a.Store, "SELECT count(*) FROM batch WHERE version = ?", rRec.Version.bytes()); got != 1 {
		t.Fatalf("zone history batch %s prematurely purged at +8d", rRec.Version)
	}

	// At T0 + 91 days (> history=90d): regular zone history batch is now purged.
	a.clock = t0.Add(91 * 24 * time.Hour)
	rep, err = a.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge at +91d: %v", err)
	}
	if rep.HistoryBatches < 1 {
		t.Fatalf("expected zone history batch purged at +91d, got %+v", rep)
	}
	if got := countTableRows(t, a.Store, "SELECT count(*) FROM batch WHERE version = ?", rRec.Version.bytes()); got != 0 {
		t.Fatalf("zone history batch %s not purged at +91d", rRec.Version)
	}
}

func TestRetentionPurgeOrphanZoneViewsWithItemsRRsetsAndReserves(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s := newServer(t)
	s.clock = t0

	z := name("orphan-view.example.")
	zCreate := s.commit(t, newZone("orphan-view.example.")...)
	viewKey := ZoneViewKey(z, "eu")
	s.clock = t0.Add(time.Minute)
	vCreate := s.commit(t,
		EditItem{Key: viewKey, Value: Value{Data: []byte(`{"priority":10,"networks":["192.0.2.0/24"]}`)}},
		EditItem{
			Key:   Key{Kind: KindRRset, Zone: z, View: "eu", Name: name("a.orphan-view.example."), Type: dns.TypeA},
			Value: rr("orphan-view.example.", "a", dns.TypeA, "192.0.2.1").Value,
		},
	)
	// Delete default zone (leaving view tombstone / orphan rows).
	s.clock = t0.Add(2 * time.Minute)
	s.commit(t, EditItem{Key: ZoneKey(z)})

	// Plant an orphan RRset, orphan item, and orphan reserve row under view="eu" (as can happen
	// after concurrent edits across partitioned peers) to exercise all three scans and deletes
	// of purgeOrphanZoneViews.
	orphanVer := Version{Time: milliseconds(t0.Add(time.Minute)), Server: s.ServerID()}
	if err := s.update(ctx, func(tx *txn) error {
		if _, err := tx.exec(`INSERT OR REPLACE INTO rrset (zone, view, name, type, version, value, meta, zone_created, active)
			VALUES (?, 'eu', ?, ?, ?, NULL, '', ?, 0)`,
			nameKey(z), nameKey(name("orphan.orphan-view.example.")), dns.TypeA, orphanVer.bytes(), zCreate.Version.bytes()); err != nil {
			return err
		}
		if _, err := tx.exec(`INSERT OR REPLACE INTO reserve (zone, view, name, type, kind, account, id, version, value, meta, private, private_missing, zone_created, account_created)
			VALUES (?, 'eu', ?, ?, 'rrset', '', '', ?, ?, '', NULL, 0, ?, zeroblob(16))`,
			nameKey(z), nameKey(name("ores.orphan-view.example.")), dns.TypeA, orphanVer.bytes(), []byte{0}, vCreate.Version.bytes()); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Protected version blocks orphan view purge even after retention.sync_min.
	s.clock = t0.Add(10 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{ProtectedBatches: map[Version]struct{}{orphanVer: {}}})
	if err != nil {
		t.Fatalf("Purge with protected orphan: %v", err)
	}
	if countTableRows(t, s.Store, "SELECT count(*) FROM rrset WHERE zone = ? AND view = 'eu'", nameKey(z)) == 0 {
		t.Fatalf("protected orphan RRset was purged prematurely: %+v", rep)
	}

	// Specifically block at the orphan-RRset scan (item passes, rrset is newer than cutoff).
	freshRRVer := Version{Time: milliseconds(t0.Add(9 * 24 * time.Hour)), Server: s.ServerID()}
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec("UPDATE rrset SET version = ? WHERE zone = ? AND view = 'eu'", freshRRVer.bytes(), nameKey(z))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
		t.Fatalf("Purge with fresh orphan rrset: %v", err)
	}
	if countTableRows(t, s.Store, "SELECT count(*) FROM rrset WHERE zone = ? AND view = 'eu'", nameKey(z)) == 0 {
		t.Fatal("fresh orphan RRset was purged prematurely")
	}
	// Now age RRset back past cutoff and mark orphan reserve as private_missing=1 to hit the reserve scan guard.
	if err := s.update(ctx, func(tx *txn) error {
		if _, err := tx.exec("UPDATE rrset SET version = ? WHERE zone = ? AND view = 'eu'", orphanVer.bytes(), nameKey(z)); err != nil {
			return err
		}
		_, err := tx.exec("UPDATE reserve SET private_missing = 1 WHERE zone = ? AND view = 'eu'", nameKey(z))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx, RetentionOptions{}); err != nil {
		t.Fatalf("Purge with missing-private orphan reserve: %v", err)
	}
	if countTableRows(t, s.Store, "SELECT count(*) FROM rrset WHERE zone = ? AND view = 'eu'", nameKey(z)) == 0 {
		t.Fatal("orphan view with missing-private reserve was purged prematurely")
	}

	// Remove the blocking reserve and verify all orphan rows purge cleanly.
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec("DELETE FROM reserve WHERE zone = ? AND view = 'eu'", nameKey(z))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge orphan view rows: %v", err)
	}
	if rep.Tombstones == 0 {
		t.Fatalf("expected Tombstones > 0 after purging orphan view rows, got %+v", rep)
	}
	if got := countTableRows(t, s.Store, "SELECT count(*) FROM rrset WHERE zone = ? AND view = 'eu'", nameKey(z)); got != 0 {
		t.Fatalf("remaining orphan view rrsets = %d, want 0", got)
	}
	if got := countTableRows(t, s.Store, "SELECT count(*) FROM item WHERE zone = ? AND view = 'eu'", nameKey(z)); got != 0 {
		t.Fatalf("remaining orphan view items = %d, want 0", got)
	}
}

func TestRetentionPendingCSRFiles(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	srv := newServer(t)
	srv.clock = t0
	s := srv.Store
	dataDir := s.dir.path

	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "precious-key.enc")
	if err := os.WriteFile(outsideTarget, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	veryOld := t0.Add(-60 * 24 * time.Hour)
	if err := os.Chtimes(outsideTarget, veryOld, veryOld); err != nil {
		t.Fatal(err)
	}

	tlsDir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(tlsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeAt := func(path string, mt time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte("encrypted-material"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	pendingKey := filepath.Join(tlsDir, "pending-csr.key.enc")
	pendingMeta := filepath.Join(tlsDir, "pending-csr.json")
	managedCert := filepath.Join(tlsDir, "managed.pem")
	managedKey := filepath.Join(tlsDir, "managed.key.enc")
	orphanTmp := filepath.Join(tlsDir, ".managed.pem.tmp.deadbeef")

	writeAt(pendingKey, t0)
	writeAt(pendingMeta, t0)
	writeAt(managedCert, t0.Add(-120*24*time.Hour))
	writeAt(managedKey, t0.Add(-120*24*time.Hour))
	writeAt(orphanTmp, t0)

	// 1. Before 30 days (29d 23h) and exactly at 30 days (now.Sub(mtime) == PendingCSRMaxAge):
	// pending CSR files MUST be preserved while orphan temp file (> 24h) is purged.
	srv.clock = t0.Add(PendingCSRMaxAge - time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge before 30d: %v", err)
	}
	if rep.PendingCSRFiles != 0 || rep.TempFiles != 1 {
		t.Fatalf("Purge before 30d counts = (pendingCSR=%d, temp=%d), want (0, 1)", rep.PendingCSRFiles, rep.TempFiles)
	}
	for _, kept := range []string{pendingKey, pendingMeta, managedCert, managedKey} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s should be preserved before 30d (err=%v)", kept, err)
		}
	}
	if _, err := os.Lstat(orphanTmp); !os.IsNotExist(err) {
		t.Errorf("%s should have been removed as temp file (err=%v)", orphanTmp, err)
	}

	// Exactly at 30 days boundary (not strictly greater than PendingCSRMaxAge): still preserved.
	srv.clock = t0.Add(PendingCSRMaxAge)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge at exact 30d boundary: %v", err)
	}
	if rep.PendingCSRFiles != 0 {
		t.Fatalf("Purge at exact 30d boundary removed %d files, want 0", rep.PendingCSRFiles)
	}

	// 2. Advance clock beyond 30 days: pending-csr.key.enc and pending-csr.json MUST be purged,
	// while vital managed.pem and managed.key.enc remain untouched!
	srv.clock = t0.Add(PendingCSRMaxAge + time.Second)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge past 30d: %v", err)
	}
	if rep.PendingCSRFiles != 2 || rep.Total() < 2 {
		t.Fatalf("Purge past 30d counts = (pendingCSR=%d, total=%d), want (2, >=2)", rep.PendingCSRFiles, rep.Total())
	}
	for _, gone := range []string{pendingKey, pendingMeta} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed past 30d (err=%v)", gone, err)
		}
	}
	for _, kept := range []string{managedCert, managedKey} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("vital TLS file %s should be preserved (err=%v)", kept, err)
		}
	}

	// 3. Symlink files at tls/pending-csr.key.enc and tls/pending-csr.json are never followed or removed.
	for _, link := range []string{pendingKey, pendingMeta} {
		if err := os.Symlink(outsideTarget, link); err != nil {
			t.Fatal(err)
		}
	}
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with symlink pending-csr files: %v", err)
	}
	if rep.PendingCSRFiles != 0 {
		t.Fatalf("symlink pending-csr files removed %d, want 0", rep.PendingCSRFiles)
	}
	for _, kept := range []string{pendingKey, pendingMeta, outsideTarget} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("symlink or outside target %s unexpectedly removed (err=%v)", kept, err)
		}
	}

	// 4. Symlink directory in place of tls/ is never followed.
	outsidePending := filepath.Join(outsideDir, "pending-csr.key.enc")
	writeAt(outsidePending, veryOld)
	if err := os.RemoveAll(tlsDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, tlsDir); err != nil {
		t.Fatal(err)
	}
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with symlink tls dir: %v", err)
	}
	if rep.PendingCSRFiles != 0 {
		t.Fatalf("symlink tls dir removed %d pending CSR files, want 0", rep.PendingCSRFiles)
	}
	if _, err := os.Stat(outsidePending); err != nil {
		t.Fatalf("outside pending-csr file removed through symlink tls dir: %v", err)
	}
}

func TestRetentionMasterKeyTmpProtection(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	srv := newServer(t)
	srv.clock = t0
	s := srv.Store
	dataDir := s.dir.path

	masterPath := filepath.Join(dataDir, masterKeyFile)
	tmpPath := filepath.Join(dataDir, masterKeyFile+tmpSuffix)
	currentKeyBytes := readFile(t, masterPath)

	writeOld := func(content []byte) {
		t.Helper()
		writeFile(t, tmpPath, content)
		mt := t0.Add(-48 * time.Hour)
		if err := os.Chtimes(tmpPath, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	// 1. master.key.tmp matching server.key_check MUST be preserved by Purge even past 24h!
	writeOld(currentKeyBytes)
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with matching master.key.tmp: %v", err)
	}
	if rep.TempFiles != 0 || !exists(t, tmpPath) {
		t.Fatalf("Purge deleted matching master.key.tmp: rep=%+v exists=%v", rep, exists(t, tmpPath))
	}

	// 2. While WritesStopped() != nil, even an unmatched master.key.tmp MUST be preserved by purgeFiles!
	writeOld(hexKey())
	stoppedErr := ErrWritesStopped
	s.stopped.Store(&stoppedErr)
	var stoppedRep RetentionReport
	if err := s.purgeFiles(ctx, t0, RetentionOptions{TempFiles: DefaultRetentionTempFiles}, &stoppedRep); err != nil {
		t.Fatalf("purgeFiles while stopped: %v", err)
	}
	if stoppedRep.TempFiles != 0 || !exists(t, tmpPath) {
		t.Fatalf("purgeFiles deleted master.key.tmp while WritesStopped: rep=%+v exists=%v", stoppedRep, exists(t, tmpPath))
	}
	s.stopped.Store(nil)

	// 3. Stale pre-commit master.key.tmp (mismatched key or truncated bytes) older than 24h IS purged!
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with mismatched pre-commit master.key.tmp: %v", err)
	}
	if rep.TempFiles != 1 || exists(t, tmpPath) {
		t.Fatalf("Purge did not remove stale pre-commit master.key.tmp: rep=%+v exists=%v", rep, exists(t, tmpPath))
	}

	writeOld([]byte("truncated-pre-commit"))
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge with truncated pre-commit master.key.tmp: %v", err)
	}
	if rep.TempFiles != 1 || exists(t, tmpPath) {
		t.Fatalf("Purge did not remove truncated pre-commit master.key.tmp: rep=%+v exists=%v", rep, exists(t, tmpPath))
	}
}

func TestRetentionCertificatesValidationBounds(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()

	invalid := []time.Duration{
		-time.Second,
		-90 * 24 * time.Hour,
		89 * 24 * time.Hour,
		MinRetentionCertificates - time.Second,
		MaxRetentionCertificates + time.Second,
		31 * 365 * 24 * time.Hour,
	}
	for _, d := range invalid {
		if _, err := s.Purge(ctx, RetentionOptions{Certificates: d}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Purge(Certificates=%v) err = %v, want ErrInvalidInput", d, err)
		}
	}
	valid := []time.Duration{0, MinRetentionCertificates, DefaultRetentionCertificates, MaxRetentionCertificates}
	for _, d := range valid {
		if _, err := s.Purge(ctx, RetentionOptions{Certificates: d}); err != nil {
			t.Errorf("Purge(Certificates=%v) unexpected err = %v", d, err)
		}
	}
}

func TestRetentionCertificatesDefault5yAndBounds90d30y(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()
	z := name(testZone)
	srv.commit(t, newZone(testZone)...)

	t0 := srv.clock.UTC()
	rep90 := t0.Add(10 * 24 * time.Hour)       // replaced at T0+10d
	rep5y := t0.Add(200 * 24 * time.Hour)      // replaced at T0+200d
	rep30y := t0.Add(6 * 365 * 24 * time.Hour) // replaced at T0+6y
	expActive := t0.Add(90 * 24 * time.Hour)

	mk, _ := ManagedKeyEditItem(z, "default", ManagedKeyData{
		Algorithm: "ecdsa-p384", CurrentVersion: 4,
	}, Version{})
	// Key v1: retired at T0+10d, referenced by cert v1 (replaced at T0+200d!) -> MUST be protected until cert v1 is purged!
	mkv1, _ := ManagedKeyVersionEditItem(z, "default", 1, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &rep90,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("k1")}, Version{})
	// Key v2: retired at T0+10d, unreferenced by any certificate -> purged as soon as retention elapses after T0+10d!
	mkv2, _ := ManagedKeyVersionEditItem(z, "default", 2, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &rep90,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("k2")}, Version{})
	// Key v3: compromised at T0+6y, referenced by cert v2 (replaced at T0+6y).
	mkv3, _ := ManagedKeyVersionEditItem(z, "default", 3, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusCompromised, CompromisedAt: &rep30y,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("k3")}, Version{})
	// Key v4: official active current_version -> NEVER purged even after 50y!
	mkv4, _ := ManagedKeyVersionEditItem(z, "default", 4, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("k4")}, Version{})
	// Key v5: staged next version (> current_version) -> NEVER purged even after 50y!
	mkv5, _ := ManagedKeyVersionEditItem(z, "default", 5, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusStaged,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("k5")}, Version{})

	// Global key v1 retired at T0+10d, referenced by active record cert -> NEVER purged while active cert references it!
	mkGlobal, _ := ManagedKeyEditItem(dns.Name{}, "global-k", ManagedKeyData{
		Algorithm: "ml-dsa-65", CurrentVersion: 2,
	}, Version{})
	mkvGlobal1, _ := ManagedKeyVersionEditItem(dns.Name{}, "global-k", 1, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusRetired, ReplacedAt: &rep90,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("gk1")}, Version{})
	mkvGlobal2, _ := ManagedKeyVersionEditItem(dns.Name{}, "global-k", 2, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("gk2")}, Version{})

	zcDef, _ := ZoneCertificateEditItem(z, DefaultZoneCertID, ZoneCertificateData{
		Scope: ZoneCertScopeZone, Mode: ZoneCertModeACME, Enabled: true,
		KeyID: "default", KeyVersion: 4, Status: ZoneCertStatusActive, CurrentVersion: 3,
	}, Version{})
	// Cert v1: replaced at T0+200d, references zone key default:1.
	zcv1, _ := ZoneCertificateVersionEditItem(z, DefaultZoneCertID, 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeACME, KeyID: "default", KeyVersion: 1, CertPEM: "C1", ReplacedAt: &rep5y,
	}, Version{})
	// Cert v2: revoked at T0+6y, references zone key default:3.
	zcv2, _ := ZoneCertificateVersionEditItem(z, DefaultZoneCertID, 2, ZoneCertificateVersionData{
		Mode: ZoneCertModeACME, KeyID: "default", KeyVersion: 3, CertPEM: "C2", RevokedAt: &rep30y, RevocationReason: "superseded",
	}, Version{})
	// Cert v3: official active current_version -> NEVER purged even after 50y (even if NotAfter is in the past)!
	zcv3, _ := ZoneCertificateVersionEditItem(z, DefaultZoneCertID, 3, ZoneCertificateVersionData{
		Mode: ZoneCertModeACME, KeyID: "default", KeyVersion: 4, CertPEM: "C3", NotAfter: &expActive,
	}, Version{})

	// Record cert referencing global-k:1 as its official active version -> protects global-k:1 forever!
	zcRec, _ := ZoneCertificateEditItem(z, "mail."+testZone[:len(testZone)-1], ZoneCertificateData{
		Scope: ZoneCertScopeRecord, Mode: ZoneCertModeManual, Enabled: true,
		KeyID: "global-k", KeyIsGlobal: true, KeyVersion: 1, Status: ZoneCertStatusActive, CurrentVersion: 1,
	}, Version{})
	zcvRec1, _ := ZoneCertificateVersionEditItem(z, "mail."+testZone[:len(testZone)-1], 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, KeyID: "global-k", KeyIsGlobal: true, KeyVersion: 1, CertPEM: "REC1", NotAfter: &expActive,
	}, Version{})

	srv.commit(t, mk, mkv1, mkv2, mkv3, mkv4, mkv5, mkGlobal, mkvGlobal1, mkvGlobal2, zcDef, zcv1, zcv2, zcv3, zcRec, zcvRec1)
	receivedBefore, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Step 1: With 90d retention at T0+101d:
	// - mkv2 (replaced T0+10d, unreferenced) IS purged (91d > 90d);
	// - mkv1 (replaced T0+10d, BUT referenced by zcv1 which was replaced at T0+200d!) MUST NOT be purged!
	// - mkvGlobal1 (replaced T0+10d, BUT referenced by active zcvRec1) MUST NOT be purged!
	srv.clock = t0.Add(101 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge(90d): %v", err)
	}
	if rep.CertificateVersions != 0 || rep.ManagedKeyVersions != 1 || rep.Total() < 1 {
		t.Fatalf("Purge(90d) unexpected counts: %+v", rep)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "default", 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unreferenced mkv2 should be purged: err=%v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "default", 1); err != nil {
		t.Fatalf("mkv1 referenced by zcv1 must be preserved: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "global-k", 1); err != nil {
		t.Fatalf("mkvGlobal1 referenced by active record cert must be preserved: %v", err)
	}

	// Step 2: Default 5y retention.
	// At T0 + 200d + 5y - 1d: zcv1 is 1 day shy of 5y -> nothing purged.
	srv.clock = rep5y.Add(DefaultRetentionCertificates - 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge(5y-1d): %v", err)
	}
	if rep.CertificateVersions != 0 || rep.ManagedKeyVersions != 0 {
		t.Fatalf("Purge(5y-1d) should not purge zcv1/mkv1 yet: %+v", rep)
	}

	// At T0 + 200d + 5y + 1d: zcv1 expires and is purged in Phase 1, freeing mkv1 to be purged in Phase 2 of the SAME run!
	srv.clock = rep5y.Add(DefaultRetentionCertificates + 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge(5y+1d): %v", err)
	}
	if rep.CertificateVersions != 1 || rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge(5y+1d) expected 1 cert + 1 key purged, got %+v", rep)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, z, DefaultZoneCertID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zcv1 should be purged after 5y: err=%v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "default", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mkv1 should be purged once zcv1 is gone: err=%v", err)
	}

	// Step 3: Max 30y retention.
	// At T0 + 6y + 30y - 1d: zcv2 (revoked at T0+6y) and mkv3 are still preserved.
	srv.clock = rep30y.Add(MaxRetentionCertificates - 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{Certificates: MaxRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge(30y-1d): %v", err)
	}
	if rep.CertificateVersions != 0 || rep.ManagedKeyVersions != 0 {
		t.Fatalf("Purge(30y-1d) purged zcv2/mkv3 prematurely: %+v", rep)
	}

	// At T0 + 6y + 30y + 1d (and even +50y): zcv2 and mkv3 are purged,
	// while official active zcv3, zcvRec1, mkv4, staged mkv5, global mkvGlobal1 (referenced), and global mkvGlobal2 (official) SURVIVE!
	srv.clock = rep30y.Add(MaxRetentionCertificates + 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{Certificates: MaxRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge(30y+1d): %v", err)
	}
	if rep.CertificateVersions != 1 || rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge(30y+1d) expected 1 cert + 1 key purged, got %+v", rep)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, z, DefaultZoneCertID, 3); err != nil {
		t.Fatalf("official active zcv3 must NEVER be purged: %v", err)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, z, "mail."+testZone[:len(testZone)-1], 1); err != nil {
		t.Fatalf("official active zcvRec1 must NEVER be purged: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "default", 4); err != nil {
		t.Fatalf("official active mkv4 must NEVER be purged: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "default", 5); err != nil {
		t.Fatalf("staged mkv5 must NEVER be purged: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "global-k", 1); err != nil {
		t.Fatalf("referenced global mkvGlobal1 must NEVER be purged: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "global-k", 2); err != nil {
		t.Fatalf("official active global mkvGlobal2 must NEVER be purged: %v", err)
	}

	// Strictly local purge: origin received sequence must NOT have advanced (no sync batches created).
	receivedAfter, err := s.Received(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if receivedAfter[s.ServerID()] != receivedBefore[s.ServerID()] {
		t.Fatalf("local certificate retention unexpectedly generated sync batches: %d -> %d",
			receivedBefore[s.ServerID()], receivedAfter[s.ServerID()])
	}
}

func TestRetentionCertificatesEdgeCasesAndProtectedBatches(t *testing.T) {
	srv := newServer(t)
	s := srv.Store
	ctx := t.Context()
	z := name(testZone)
	srv.commit(t, newZone(testZone)...)

	t0 := srv.clock.UTC()
	futureExp := t0.Add(365 * 24 * time.Hour)
	pastExp := t0.Add(10 * 24 * time.Hour)

	// Explicit KeyZone helper branch.
	if got, err := resolveCertKeyZoneBytes(nameKey(z), false, testZone); err != nil || got != string(nameKey(z)) {
		t.Fatalf("resolveCertKeyZoneBytes explicit zone = (%x, %v)", got, err)
	}

	// Certificate versions covering NotAfter future (not eligible), NotAfter expired, and fallback rowVer.Time,
	// plus an unreferenced retired key with fallback rowVer.Time and a ProtectedBatches pin.
	mk, _ := ManagedKeyEditItem(z, "edge-key", ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 3}, Version{})
	mkv1, _ := ManagedKeyVersionEditItem(z, "edge-key", 1, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ek1")}, Version{})
	mkv2, _ := ManagedKeyVersionEditItem(z, "edge-key", 2, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ek2")}, Version{})
	mkv3, _ := ManagedKeyVersionEditItem(z, "edge-key", 3, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ek3")}, Version{})

	zc, _ := ZoneCertificateEditItem(z, "edge-cert", ZoneCertificateData{
		Scope: ZoneCertScopeRecord, Mode: ZoneCertModeManual, Enabled: true, CurrentVersion: 4, KeyID: "edge-key", KeyVersion: 3,
	}, Version{})
	// v1: NotAfter still in future at T0+120d -> NOT eligible yet.
	zcv1, _ := ZoneCertificateVersionEditItem(z, "edge-cert", 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, NotAfter: &futureExp,
	}, Version{})
	// v2: NotAfter at T0+10d -> expired and older than 90d at T0+120d -> eligible!
	zcv2, _ := ZoneCertificateVersionEditItem(z, "edge-cert", 2, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, NotAfter: &pastExp,
	}, Version{})
	// v3: no ReplacedAt/RevokedAt/NotAfter -> falls back to rowVer.Time (T0) -> eligible at T0+120d unless protected!
	zcv3, _ := ZoneCertificateVersionEditItem(z, "edge-cert", 3, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual,
	}, Version{})
	// v4: official current version.
	zcv4, _ := ZoneCertificateVersionEditItem(z, "edge-cert", 4, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, KeyID: "edge-key", KeyVersion: 3,
	}, Version{})

	res1 := srv.commit(t, mk, mkv1, mkv3, zc, zcv1, zcv2, zcv4)
	_ = res1
	resProtected := srv.commit(t, mkv2, zcv3)

	// At T0+120d with 90d retention and resProtected pinned in ProtectedBatches:
	// - zcv2 and mkv1 are purged;
	// - zcv1 (future NotAfter), zcv3 (protected), mkv2 (protected), zcv4/mkv3 (official) stay!
	srv.clock = t0.Add(120 * 24 * time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{
		Certificates:     MinRetentionCertificates,
		ProtectedBatches: map[Version]struct{}{resProtected.Version: {}},
	})
	if err != nil {
		t.Fatalf("Purge(edge protected): %v", err)
	}
	if rep.CertificateVersions != 1 || rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge(edge protected) = %+v, want 1 cert + 1 key", rep)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, z, "edge-cert", 1); err != nil {
		t.Fatalf("zcv1 with future NotAfter must stay: %v", err)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, z, "edge-cert", 3); err != nil {
		t.Fatalf("protected zcv3 must stay: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "edge-key", 2); err != nil {
		t.Fatalf("protected mkv2 must stay: %v", err)
	}

	// Unpin ProtectedBatches and run again -> zcv3 and mkv2 are now purged.
	rep, err = s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge(edge unpinned): %v", err)
	}
	if rep.CertificateVersions != 1 || rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge(edge unpinned) = %+v, want 1 cert + 1 key", rep)
	}

	// Direct unit checks on cutoff helpers for uncovered non-eligible fallback branch.
	if _, ok := certVersionCutoffRef(ZoneCertificateVersionData{}, Version{}, false, false, t0); ok {
		t.Error("expected non-superseded non-orphan cert without timestamps to be ineligible")
	}
	if _, ok := keyVersionCutoffRef(ManagedKeyVersionData{}, Version{}, false, false); ok {
		t.Error("expected non-superseded non-orphan key without timestamps to be ineligible")
	}
}

func TestRetentionCertificatesZeroTimestampsFailClosedAndCrossZone(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	zeroTime := time.Time{}
	futureExp := t0.Add(365 * 24 * time.Hour)
	pastRep := t0.Add(-10 * 24 * time.Hour)
	rowVer := Version{Time: uint64(t0.UnixMilli()), Server: 1}

	// 1. Direct unit checks on certVersionCutoffRef & keyVersionCutoffRef with non-nil zero time.Time{}.
	if ref, ok := certVersionCutoffRef(ZoneCertificateVersionData{
		ReplacedAt: &zeroTime,
		RevokedAt:  &zeroTime,
		NotAfter:   &futureExp,
	}, rowVer, true, false, t0); ok {
		t.Fatalf("zero ReplacedAt/RevokedAt with future NotAfter must not be eligible, got ref=%v", ref)
	}
	if ref, ok := certVersionCutoffRef(ZoneCertificateVersionData{
		ReplacedAt: &zeroTime,
		RevokedAt:  &zeroTime,
		NotAfter:   &zeroTime,
	}, rowVer, true, false, t0); !ok || !ref.Equal(t0) {
		t.Fatalf("zero timestamps on superseded cert should fall back to rowVer.Time=%v, got (%v, %v)", t0, ref, ok)
	}
	if _, ok := certVersionCutoffRef(ZoneCertificateVersionData{
		ReplacedAt: &zeroTime,
		RevokedAt:  &zeroTime,
		NotAfter:   &zeroTime,
	}, Version{}, true, false, t0); ok {
		t.Fatal("zero timestamps with zero rowVer must not be eligible")
	}
	if ref, ok := keyVersionCutoffRef(ManagedKeyVersionData{
		Status:        ManagedKeyStatusRetired,
		ReplacedAt:    &zeroTime,
		CompromisedAt: &zeroTime,
	}, rowVer, true, false); !ok || !ref.Equal(t0) {
		t.Fatalf("zero timestamps on retired key should fall back to rowVer.Time=%v, got (%v, %v)", t0, ref, ok)
	}
	if _, ok := keyVersionCutoffRef(ManagedKeyVersionData{
		Status:        ManagedKeyStatusRetired,
		ReplacedAt:    &zeroTime,
		CompromisedAt: &zeroTime,
	}, Version{}, true, false); ok {
		t.Fatal("zero timestamps with zero rowVer on key must not be eligible")
	}

	// 2. Direct unit checks on resolveCertKeyZoneBytes (global, cross-zone, same-zone, fail-closed errors).
	zA := name("zone-a.example.")
	zB := name("zone-b.example.")
	if got, err := resolveCertKeyZoneBytes(nameKey(zB), true, "bad..ignored"); err != nil || got != "" {
		t.Fatalf("resolveCertKeyZoneBytes(global) = (%q, %v), want ('', nil)", got, err)
	}
	if got, err := resolveCertKeyZoneBytes(nameKey(zB), false, "Zone-A.Example."); err != nil || got != string(nameKey(zA)) {
		t.Fatalf("resolveCertKeyZoneBytes(cross-zone) = (%x, %v), want %x", got, err, nameKey(zA))
	}
	if got, err := resolveCertKeyZoneBytes(nameKey(zB), false, ""); err != nil || got != string(nameKey(zB)) {
		t.Fatalf("resolveCertKeyZoneBytes(same-zone) = (%x, %v), want %x", got, err, nameKey(zB))
	}
	if _, err := resolveCertKeyZoneBytes(nameKey(zB), false, "bad..zone"); !errors.Is(err, ErrData) {
		t.Fatalf("resolveCertKeyZoneBytes(invalid key_zone) err = %v, want ErrData", err)
	}
	if _, err := resolveCertKeyZoneBytes(nameKey(zB), false, "."); !errors.Is(err, ErrData) {
		t.Fatalf("resolveCertKeyZoneBytes(root key_zone) err = %v, want ErrData", err)
	}

	// 3. End-to-end Purge: zero non-nil timestamps must NOT trigger immediate purge, AND
	// cross-zone key_zone + key_is_global: true protect referenced retired keys past 90d!
	srv := newServer(t)
	srv.clock = t0
	s := srv.Store
	srv.commit(t, append(newZone("zone-a.example."), newZone("zone-b.example.")...)...)

	mkA, _ := ManagedKeyEditItem(zA, "cross-key", ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 2}, Version{})
	mkvA1, _ := ManagedKeyVersionEditItem(zA, "cross-key", 1, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &pastRep,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("cross-k1")}, Version{})
	mkvA2, _ := ManagedKeyVersionEditItem(zA, "cross-key", 2, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("cross-k2")}, Version{})

	// Key version with non-nil zero ReplacedAt (must NOT purge immediately at t0+1h!).
	mkZero, _ := ManagedKeyEditItem(zA, "zero-ts-key", ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 2}, Version{})
	mkvZero1, _ := ManagedKeyVersionEditItem(zA, "zero-ts-key", 1, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &zeroTime, CompromisedAt: &zeroTime,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("zero-k1")}, Version{})
	mkvZero2, _ := ManagedKeyVersionEditItem(zA, "zero-ts-key", 2, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("zero-k2")}, Version{})

	// Global key referenced with key_is_global: true (even alongside a KeyZone value).
	mkGlob, _ := ManagedKeyEditItem(dns.Name{}, "glob-ref", ManagedKeyData{Algorithm: "ml-dsa-65", CurrentVersion: 2}, Version{})
	mkvGlob1, _ := ManagedKeyVersionEditItem(dns.Name{}, "glob-ref", 1, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusRetired, ReplacedAt: &pastRep,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("glob-k1")}, Version{})
	mkvGlob2, _ := ManagedKeyVersionEditItem(dns.Name{}, "glob-ref", 2, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("glob-k2")}, Version{})

	// Zone B cert referencing zone A's cross-key:1 via cross-zone key_zone AND having a historical
	// version with non-nil zero ReplacedAt/RevokedAt + future NotAfter.
	zcB, _ := ZoneCertificateEditItem(zB, DefaultZoneCertID, ZoneCertificateData{
		Scope: ZoneCertScopeZone, Mode: ZoneCertModeManual, Enabled: true,
		KeyZone: "zone-a.example.", KeyIsGlobal: false, KeyID: "cross-key", KeyVersion: 1,
		Status: ZoneCertStatusActive, CurrentVersion: 2,
	}, Version{})
	zcvB1, _ := ZoneCertificateVersionEditItem(zB, DefaultZoneCertID, 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, KeyZone: "zone-a.example.", KeyID: "cross-key", KeyVersion: 1,
		ReplacedAt: &zeroTime, RevokedAt: &zeroTime, NotAfter: &futureExp,
	}, Version{})
	zcvB2, _ := ZoneCertificateVersionEditItem(zB, DefaultZoneCertID, 2, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, KeyZone: "zone-a.example.", KeyID: "cross-key", KeyVersion: 1,
		NotAfter: &futureExp,
	}, Version{})

	// Zone B second cert referencing global key with key_is_global: true.
	zcBGlob, _ := ZoneCertificateEditItem(zB, "glob.zone-b.example", ZoneCertificateData{
		Scope: ZoneCertScopeRecord, Mode: ZoneCertModeManual, Enabled: true,
		KeyZone: "zone-a.example.", KeyIsGlobal: true, KeyID: "glob-ref", KeyVersion: 1,
		Status: ZoneCertStatusActive, CurrentVersion: 1,
	}, Version{})
	zcvBGlob1, _ := ZoneCertificateVersionEditItem(zB, "glob.zone-b.example", 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeManual, KeyZone: "zone-a.example.", KeyIsGlobal: true, KeyID: "glob-ref", KeyVersion: 1,
	}, Version{})

	srv.commit(t, mkA, mkvA1, mkvA2, mkZero, mkvZero1, mkvZero2, mkGlob, mkvGlob1, mkvGlob2, zcB, zcvB1, zcvB2, zcBGlob, zcvBGlob1)

	// At t0 + 1h: zero-timestamp cert version (zcvB1) and zero-timestamp retired key (mkvZero1) MUST NOT be purged!
	// Cross-zone referenced mkvA1 and global referenced mkvGlob1 MUST NOT be purged!
	srv.clock = t0.Add(time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge at t0+1h: %v", err)
	}
	if rep.CertificateVersions != 0 || rep.ManagedKeyVersions != 0 {
		t.Fatalf("Purge at t0+1h prematurely purged rows: %+v", rep)
	}

	// At t0 + 91d: mkvZero1 (unreferenced, rowVer=t0, now > 90d old) IS purged, while:
	// - zcvB1 (future NotAfter despite zero ReplacedAt) MUST STAY;
	// - mkvA1 (referenced cross-zone by zB cert) MUST STAY;
	// - mkvGlob1 (referenced via key_is_global: true by zB cert) MUST STAY!
	srv.clock = t0.Add(MinRetentionCertificates + 24*time.Hour)
	rep, err = s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge at t0+91d: %v", err)
	}
	if rep.CertificateVersions != 0 || rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge at t0+91d = %+v, want 0 cert + 1 key", rep)
	}
	if _, err := s.GetManagedKeyVersion(ctx, zA, "zero-ts-key", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mkvZero1 should be purged past 90d from rowVer: err=%v", err)
	}
	if _, err := s.GetZoneCertificateVersion(ctx, zB, DefaultZoneCertID, 1); err != nil {
		t.Fatalf("zcvB1 with future NotAfter and zero ReplacedAt must stay: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, zA, "cross-key", 1); err != nil {
		t.Fatalf("cross-zone referenced mkvA1 must stay: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "glob-ref", 1); err != nil {
		t.Fatalf("global referenced mkvGlob1 must stay: %v", err)
	}

	// 4. Fail-closed behavior on corrupt JSON or invalid key_zone in SQLite:
	// Purge MUST return ErrData and delete ZERO eligible historical cert/key versions!
	newCorruptCase := func(t *testing.T, corruptSQL string, corruptArgs ...any) {
		t.Helper()
		subCtx := t.Context()
		csrv := newServer(t)
		csrv.clock = t0
		cs := csrv.Store
		cz := name("failclosed.example.")
		csrv.commit(t, newZone("failclosed.example.")...)

		oldRep := t0.Add(-200 * 24 * time.Hour)
		cmk, _ := ManagedKeyEditItem(cz, "k", ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 2}, Version{})
		cmkv1, _ := ManagedKeyVersionEditItem(cz, "k", 1, ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &oldRep,
		}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ck1")}, Version{})
		cmkv2, _ := ManagedKeyVersionEditItem(cz, "k", 2, ManagedKeyVersionData{
			Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
		}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("ck2")}, Version{})
		czc, _ := ZoneCertificateEditItem(cz, DefaultZoneCertID, ZoneCertificateData{
			Scope: ZoneCertScopeZone, Mode: ZoneCertModeManual, Enabled: true,
			KeyID: "k", KeyVersion: 2, Status: ZoneCertStatusActive, CurrentVersion: 2,
		}, Version{})
		czcv1, _ := ZoneCertificateVersionEditItem(cz, DefaultZoneCertID, 1, ZoneCertificateVersionData{
			Mode: ZoneCertModeManual, ReplacedAt: &oldRep,
		}, Version{})
		czcv2, _ := ZoneCertificateVersionEditItem(cz, DefaultZoneCertID, 2, ZoneCertificateVersionData{
			Mode: ZoneCertModeManual, KeyID: "k", KeyVersion: 2,
		}, Version{})
		csrv.commit(t, cmk, cmkv1, cmkv2, czc, czcv1, czcv2)

		if err := cs.update(subCtx, func(tx *txn) error {
			_, err := tx.exec(corruptSQL, corruptArgs...)
			return err
		}); err != nil {
			t.Fatalf("inject corruption: %v", err)
		}

		csrv.clock = t0.Add(200 * 24 * time.Hour)
		if _, err := cs.Purge(subCtx, RetentionOptions{Certificates: MinRetentionCertificates}); !errors.Is(err, ErrData) {
			t.Fatalf("Purge on corrupted row err = %v, want ErrData", err)
		}
		// Verify the eligible historical key version row still exists in SQLite (fail-closed!).
		var mkvCount int
		if err := cs.view(subCtx, func(tx *txn) error {
			_, err := tx.get(
				"SELECT count(*) FROM item WHERE kind = ? AND zone = ? AND id = ? AND value IS NOT NULL",
				[]any{string(KindManagedKeyVersion), nameKey(cz), "k:1"}, &mkvCount,
			)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if mkvCount != 1 {
			t.Fatalf("corrupt retention deleted cmkv1 instead of failing closed: count=%d", mkvCount)
		}
	}

	t.Run("corrupt_zone_cert_parent", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?", []byte("{corrupt"), string(KindZoneCertificate), DefaultZoneCertID)
	})
	t.Run("corrupt_zone_cert_version", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?", []byte("{corrupt"), string(KindZoneCertificateVersion), DefaultZoneCertID+":1")
	})
	t.Run("corrupt_managed_key_parent", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?", []byte("{corrupt"), string(KindManagedKey), "k")
	})
	t.Run("corrupt_managed_key_version", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?", []byte("{corrupt"), string(KindManagedKeyVersion), "k:1")
	})
	t.Run("invalid_key_zone_on_cert_version", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?",
			[]byte(`{"cert_id":"default","version":2,"key_id":"k","key_version":2,"key_zone":"bad..zone"}`),
			string(KindZoneCertificateVersion), DefaultZoneCertID+":2",
		)
	})
	t.Run("invalid_key_zone_on_cert_parent", func(t *testing.T) {
		newCorruptCase(t, "UPDATE item SET value = ? WHERE kind = ? AND id = ?",
			[]byte(`{"cert_id":"default","current_version":2,"key_id":"k","key_version":2,"key_zone":"."}`),
			string(KindZoneCertificate), DefaultZoneCertID,
		)
	})
}

func TestPurgeProtectsPendingKeyVersion(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	pastRep := t0.Add(-200 * 24 * time.Hour)
	z := name("pending-key.example.")

	srv := newServer(t)
	srv.clock = t0
	s := srv.Store
	srv.commit(t, newZone("pending-key.example.")...)

	// Zone-scoped key with versions 1 (retired, unreferenced), 2 (retired, referenced ONLY by PendingKeyVersion),
	// and 3 (active CurrentVersion).
	mkZone, _ := ManagedKeyEditItem(z, "rot-key", ManagedKeyData{Algorithm: "ecdsa-p384", CurrentVersion: 3}, Version{})
	mkv1, _ := ManagedKeyVersionEditItem(z, "rot-key", 1, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &pastRep,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("rot-k1")}, Version{})
	mkv2, _ := ManagedKeyVersionEditItem(z, "rot-key", 2, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusRetired, ReplacedAt: &pastRep,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("rot-k2")}, Version{})
	mkv3, _ := ManagedKeyVersionEditItem(z, "rot-key", 3, ManagedKeyVersionData{
		Algorithm: "ecdsa-p384", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("rot-k3")}, Version{})

	// Global key with version 1 (retired, referenced ONLY by PendingKeyVersion on a cert whose KeyVersion is 0)
	// and version 2 (active CurrentVersion).
	mkGlob, _ := ManagedKeyEditItem(dns.Name{}, "glob-pending", ManagedKeyData{Algorithm: "ml-dsa-65", CurrentVersion: 2}, Version{})
	mkvGlob1, _ := ManagedKeyVersionEditItem(dns.Name{}, "glob-pending", 1, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusRetired, ReplacedAt: &pastRep,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("glob-k1")}, Version{})
	mkvGlob2, _ := ManagedKeyVersionEditItem(dns.Name{}, "glob-pending", 2, ManagedKeyVersionData{
		Algorithm: "ml-dsa-65", Status: ManagedKeyStatusActive,
	}, &ManagedKeyVersionPrivate{PKCS8DER: []byte("glob-k2")}, Version{})

	// Cert 1: active with KeyVersion=3 and PendingKeyVersion=2 on zone key.
	zcZone, _ := ZoneCertificateEditItem(z, DefaultZoneCertID, ZoneCertificateData{
		Scope: ZoneCertScopeZone, Mode: ZoneCertModeACME, Enabled: true,
		KeyID: "rot-key", KeyVersion: 3, PendingKeyVersion: 2,
		Status: ZoneCertStatusRenewing, CurrentVersion: 1,
	}, Version{})
	zcvZone, _ := ZoneCertificateVersionEditItem(z, DefaultZoneCertID, 1, ZoneCertificateVersionData{
		Mode: ZoneCertModeACME, KeyID: "rot-key", KeyVersion: 3,
	}, Version{})

	// Cert 2: initial issuance with KeyVersion=0 and PendingKeyVersion=1 on global key.
	zcGlob, _ := ZoneCertificateEditItem(z, "app.pending-key.example", ZoneCertificateData{
		Scope: ZoneCertScopeRecord, Mode: ZoneCertModeACME, Enabled: true,
		KeyIsGlobal: true, KeyID: "glob-pending", KeyVersion: 0, PendingKeyVersion: 1,
		Status: ZoneCertStatusIssuing,
	}, Version{})

	srv.commit(t, mkZone, mkv1, mkv2, mkv3, mkGlob, mkvGlob1, mkvGlob2, zcZone, zcvZone, zcGlob)

	// Purge past retention cutoff: unreferenced rot-key:1 is purged, while rot-key:2 and glob-pending:1
	// MUST be protected because they are referenced by PendingKeyVersion!
	srv.clock = t0.Add(MinRetentionCertificates + 24*time.Hour)
	rep, err := s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge with PendingKeyVersion active: %v", err)
	}
	if rep.ManagedKeyVersions != 1 {
		t.Fatalf("Purge with PendingKeyVersion = %+v, want ManagedKeyVersions=1", rep)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "rot-key", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unreferenced rot-key:1 should be purged, err=%v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "rot-key", 2); err != nil {
		t.Fatalf("rot-key:2 referenced by PendingKeyVersion must stay: %v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "glob-pending", 1); err != nil {
		t.Fatalf("glob-pending:1 referenced by PendingKeyVersion (with KeyVersion=0) must stay: %v", err)
	}

	// Clear PendingKeyVersion on both certificates: both retired versions become eligible and are purged.
	zcZoneRec, err := s.GetZoneCertificate(ctx, z, DefaultZoneCertID)
	if err != nil {
		t.Fatal(err)
	}
	zcZoneRec.Data.PendingKeyVersion = 0
	zcZoneClear, _ := ZoneCertificateEditItem(z, DefaultZoneCertID, zcZoneRec.Data, zcZoneRec.Version)

	zcGlobRec, err := s.GetZoneCertificate(ctx, z, "app.pending-key.example")
	if err != nil {
		t.Fatal(err)
	}
	zcGlobRec.Data.PendingKeyVersion = 0
	zcGlobClear, _ := ZoneCertificateEditItem(z, "app.pending-key.example", zcGlobRec.Data, zcGlobRec.Version)

	srv.commit(t, zcZoneClear, zcGlobClear)

	rep, err = s.Purge(ctx, RetentionOptions{Certificates: MinRetentionCertificates})
	if err != nil {
		t.Fatalf("Purge after clearing PendingKeyVersion: %v", err)
	}
	if rep.ManagedKeyVersions != 2 {
		t.Fatalf("Purge after clearing PendingKeyVersion = %+v, want ManagedKeyVersions=2", rep)
	}
	if _, err := s.GetManagedKeyVersion(ctx, z, "rot-key", 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rot-key:2 should be purged after clearing PendingKeyVersion, err=%v", err)
	}
	if _, err := s.GetManagedKeyVersion(ctx, dns.Name{}, "glob-pending", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("glob-pending:1 should be purged after clearing PendingKeyVersion, err=%v", err)
	}

	// Verify exported IsActiveZoneCert helper covers ACME enabled, manual active, and disabled cases.
	if !IsActiveZoneCert(ZoneCertificateData{Enabled: true}) {
		t.Fatal("IsActiveZoneCert(Enabled=true) = false, want true")
	}
	if !IsActiveZoneCert(ZoneCertificateData{Mode: ZoneCertModeManual, CurrentVersion: 1, Status: ZoneCertStatusActive}) {
		t.Fatal("IsActiveZoneCert(manual active v1) = false, want true")
	}
	if IsActiveZoneCert(ZoneCertificateData{Mode: ZoneCertModeManual, CurrentVersion: 1, Status: ZoneCertStatusDisabled}) {
		t.Fatal("IsActiveZoneCert(manual disabled) = true, want false")
	}
	if IsActiveZoneCert(ZoneCertificateData{Mode: ZoneCertModeACME, Enabled: false, CurrentVersion: 1, Status: ZoneCertStatusActive}) {
		t.Fatal("IsActiveZoneCert(acme disabled) = true, want false")
	}
}
