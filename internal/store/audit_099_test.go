package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func exportSnapshotChunks(t *testing.T, s *Store) []SnapshotChunk {
	t.Helper()
	var chunks []SnapshotChunk
	if err := s.ExportSnapshot(t.Context(), func(c SnapshotChunk) error {
		chunks = append(chunks, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	return chunks
}

func servedSOASerialOf(t *testing.T, s *Store, zone dns.Name) uint32 {
	t.Helper()
	z := s.Zones().Find(zone, dns.TypeSOA)
	if z == nil {
		t.Fatalf("zone %s not served", zone)
	}
	res := z.Lookup(zone, dns.TypeSOA)
	if res.Kind != dns.Found {
		t.Fatalf("zone %s missing SOA", zone)
	}
	for rec := range res.Set.Records() {
		soa, err := dns.ReadSOA(rec.Data)
		if err != nil {
			t.Fatalf("ReadSOA(%s): %v", zone, err)
		}
		return soa.Serial
	}
	t.Fatalf("zone %s empty SOA", zone)
	return 0
}

func TestAudit099B01SnapshotAliasTemplateTransitivePropagation(t *testing.T) {
	ctx := t.Context()
	baseTime := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	nodeA := newServer(t)
	nodeA.clock = baseTime
	nodeB := newServer(t)
	nodeB.clock = baseTime

	aName := name("a-b01.example.")
	bName := name("b-b01.example.") // alias_of: a-b01.example
	cName := name("c-b01.example.") // template: b-b01.example (transitive c -> b -> a)
	dName := name("d-b01.example.") // template: a-b01.example
	uName := name("u-b01.example.") // unrelated primary zone

	initItems := newZone("a-b01.example.", rr("a-b01.example.", "www", dns.TypeA, "192.0.2.1"))
	initItems = append(initItems, newZone("b-b01.example.")...)
	initItems = append(initItems, newZone("c-b01.example.")...)
	initItems = append(initItems, newZone("d-b01.example.")...)
	initItems = append(initItems, newZone("u-b01.example.", rr("u-b01.example.", "host", dns.TypeA, "198.51.100.1"))...)

	bInit := nodeA.commit(t, initItems...)
	if _, err := nodeB.Apply(ctx, bInit); err != nil {
		t.Fatalf("nodeB apply init: %v", err)
	}

	refA := "a-b01.example"
	refB := "b-b01.example"
	bi, _ := nodeA.ZoneInfo(ZoneKey(bName))
	rB, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(bName), Base: bi.Version,
		SetAliasOf: true, AliasOf: &refA,
	})
	if err != nil {
		t.Fatalf("set b alias_of a: %v", err)
	}
	ci, _ := nodeA.ZoneInfo(ZoneKey(cName))
	rC, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(cName), Base: ci.Version,
		SetTemplate: true, Template: &refB,
	})
	if err != nil {
		t.Fatalf("set c template b: %v", err)
	}
	di, _ := nodeA.ZoneInfo(ZoneKey(dName))
	rD, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(dName), Base: di.Version,
		SetTemplate: true, Template: &refA,
	})
	if err != nil {
		t.Fatalf("set d template a: %v", err)
	}
	for _, r := range []Result{rB, rC, rD} {
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, r)); err != nil {
			t.Fatalf("nodeB apply options: %v", err)
		}
	}

	// Helper: create a replicated edit on a-b01 and u-b01 so every zone has fresh IXFR history on nodeA.
	seedIXFR := func(label, ip string) {
		t.Helper()
		nodeA.after(time.Second)
		b := nodeA.commit(t,
			rr("a-b01.example.", label, dns.TypeA, ip),
			rr("u-b01.example.", label, dns.TypeA, ip),
		)
		if _, err := nodeB.Apply(t.Context(), b); err != nil {
			t.Fatalf("nodeB apply seed %s: %v", label, err)
		}
		for _, z := range []dns.Name{aName, bName, cName, dName, uName} {
			cnt, _, _, err := nodeA.IXFRHistorySummary(t.Context(), z)
			if err != nil || cnt == 0 {
				t.Fatalf("expected non-empty IXFR history for %s before snapshot, got (cnt=%d, err=%v)", z, cnt, err)
			}
		}
	}

	assertPropagated := func(stage string, before map[dns.Name]uint32, checkUnrelated bool) {
		t.Helper()
		for _, z := range []dns.Name{bName, cName, dName} {
			cnt, _, _, err := nodeA.IXFRHistorySummary(ctx, z)
			if err != nil || cnt != 0 {
				t.Fatalf("%s: expected local_ixfr_diff invalidated for %s, got (cnt=%d, err=%v)", stage, z, cnt, err)
			}
			afterSer := nodeA.ZoneSerial(z)
			if !dns.SerialGreater(afterSer, before[z]) {
				t.Fatalf("%s: %s serial did not advance: after=%d before=%d", stage, z, afterSer, before[z])
			}
			if served := servedSOASerialOf(t, nodeA.Store, z); served != afterSer {
				t.Fatalf("%s: %s served SOA serial = %d, want %d", stage, z, served, afterSer)
			}
		}
		if checkUnrelated {
			if got := nodeA.ZoneSerial(uName); got != before[uName] {
				t.Fatalf("%s: unrelated zone serial bumped: got %d, want %d", stage, got, before[uName])
			}
			if cnt, _, _, err := nodeA.IXFRHistorySummary(ctx, uName); err != nil || cnt == 0 {
				t.Fatalf("%s: unrelated zone IXFR history unexpectedly cleared: cnt=%d err=%v", stage, cnt, err)
			}
		}
	}

	captureSerials := func() map[dns.Name]uint32 {
		return map[dns.Name]uint32{
			aName: nodeA.ZoneSerial(aName),
			bName: nodeA.ZoneSerial(bName),
			cName: nodeA.ZoneSerial(cName),
			dName: nodeA.ZoneSerial(dName),
			uName: nodeA.ZoneSerial(uName),
		}
	}

	// 1. Target RRset edited on nodeB -> ImportSnapshot (newGroup=false) on nodeA.
	seedIXFR("s1", "192.0.2.11")
	serBefore := captureSerials()
	nodeB.clock = nodeA.clock.Add(30 * time.Second)
	_ = nodeB.commit(t, rr("a-b01.example.", "api", dns.TypeA, "192.0.2.50"))

	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target edit): %v", err)
	}
	assertPropagated("target edit", serBefore, true)
	for _, owner := range []dns.Name{name("api.b-b01.example."), name("api.c-b01.example."), name("api.d-b01.example.")} {
		z := nodeA.Zones().Find(owner, dns.TypeA)
		if z == nil || z.Lookup(owner, dns.TypeA).Kind != dns.Found {
			t.Fatalf("target edit: expected %s A to be served after snapshot", owner)
		}
	}

	// 2. Target disabled on nodeB -> ImportSnapshot (newGroup=false) on nodeA.
	seedIXFR("s2", "192.0.2.12")
	serBefore = captureSerials()
	nodeB.clock = nodeA.clock.Add(30 * time.Second)
	aiB, _ := nodeB.ZoneInfo(ZoneKey(aName))
	if _, err := nodeB.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(aName), Base: aiB.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatalf("disable target on nodeB: %v", err)
	}
	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target disabled): %v", err)
	}
	assertPropagated("target disabled", serBefore, true)
	for _, owner := range []dns.Name{name("api.b-b01.example."), name("api.c-b01.example."), name("api.d-b01.example.")} {
		z := nodeA.Zones().Find(owner, dns.TypeA)
		if z == nil || z.Lookup(owner, dns.TypeA).Kind == dns.Found {
			t.Fatalf("target disabled: %s A must no longer be served after target disabled", owner)
		}
	}

	// Re-enable target on nodeB so subsequent cases start from an active target.
	nodeB.clock = nodeB.clock.Add(5 * time.Second)
	aiB, _ = nodeB.ZoneInfo(ZoneKey(aName))
	if _, err := nodeB.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(aName), Base: aiB.Version,
		SetDisabled: true, Disabled: false,
	}); err != nil {
		t.Fatalf("re-enable target on nodeB: %v", err)
	}
	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target re-enabled): %v", err)
	}

	// 3. Target kind changed primary -> secondary on nodeB -> ImportSnapshot on nodeA.
	seedIXFR("s3", "192.0.2.13")
	serBefore = captureSerials()
	nodeB.clock = nodeA.clock.Add(30 * time.Second)
	aiB, _ = nodeB.ZoneInfo(ZoneKey(aName))
	if _, err := nodeB.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(aName), Base: aiB.Version,
		Kind: ZoneKindSecondary,
	}); err != nil {
		t.Fatalf("switch target to secondary on nodeB: %v", err)
	}
	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target kind->secondary): %v", err)
	}
	assertPropagated("target kind->secondary", serBefore, true)
	for _, owner := range []dns.Name{name("api.b-b01.example."), name("api.c-b01.example."), name("api.d-b01.example.")} {
		z := nodeA.Zones().Find(owner, dns.TypeA)
		if z == nil || z.Lookup(owner, dns.TypeA).Kind == dns.Found {
			t.Fatalf("target secondary: %s A must no longer be served", owner)
		}
	}

	// Switch target back to primary before testing deletion.
	nodeB.clock = nodeB.clock.Add(5 * time.Second)
	aiB, _ = nodeB.ZoneInfo(ZoneKey(aName))
	if _, err := nodeB.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(aName), Base: aiB.Version,
		Kind: ZoneKindPrimary,
	}); err != nil {
		t.Fatalf("switch target back to primary on nodeB: %v", err)
	}
	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target back to primary): %v", err)
	}

	// 4. Target removed (deleted) on nodeB -> ImportSnapshot on nodeA.
	seedIXFR("s4", "192.0.2.14")
	serBefore = captureSerials()
	nodeB.clock = nodeA.clock.Add(30 * time.Second)
	aiB, _ = nodeB.ZoneInfo(ZoneKey(aName))
	_ = nodeB.commit(t, EditItem{Key: ZoneKey(aName), Base: aiB.Version})
	if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
		t.Fatalf("ImportSnapshot (target deleted): %v", err)
	}
	if _, ok := nodeA.ZoneInfo(ZoneKey(aName)); ok {
		t.Fatal("target zone still exists after deletion snapshot")
	}
	assertPropagated("target deleted", serBefore, true)
	for _, owner := range []dns.Name{name("api.b-b01.example."), name("api.c-b01.example."), name("api.d-b01.example.")} {
		z := nodeA.Zones().Find(owner, dns.TypeA)
		if z == nil || z.Lookup(owner, dns.TypeA).Kind == dns.Found {
			t.Fatalf("target deleted: %s A must no longer be served", owner)
		}
	}
}

func TestAudit099A01ExpireSecondaryIfDue(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	sec := name("expire-cas.example.")
	srv.commit(t, EditItem{
		Key: ZoneKey(sec),
		Value: Value{Data: EncodeZoneData(ZoneData{
			Kind:     ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{OwnerCatalog: "cat.example", CatalogUID: "uid-1"},
		})},
	})

	target := SecondaryState{
		Zone:         sec,
		OwnerCatalog: "cat.example",
		CatalogUID:   "uid-1",
		ExpectedKind: ZoneKindSecondary,
	}

	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// No local state row yet -> no-op (false, nil).
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0, "due"); err != nil || expired {
		t.Fatalf("ExpireSecondaryIfDue(no state) = (%v, %v), want (false, nil)", expired, err)
	}

	soa1 := mustParseRR(t, sec, dns.TypeSOA, 3600, []string{"ns1.expire-cas.example. hostmaster.expire-cas.example. 100 3600 600 7200 300"}, sec)
	ns1 := mustParseRR(t, sec, dns.TypeNS, 3600, []string{"ns1.expire-cas.example."}, sec)
	initState := SecondaryState{
		Zone:         sec,
		Serial:       100,
		State:        "active",
		LastRefresh:  t0,
		LastAttempt:  t0.Add(5 * time.Minute),
		NextRefresh:  t0.Add(15 * time.Minute),
		ExpireAt:     t0.Add(2 * time.Hour),
		LastError:    "",
		ZoneMDStatus: "valid",
		OwnerCatalog: "cat.example",
		CatalogUID:   "uid-1",
		ExpectedKind: ZoneKindSecondary,
	}
	if err := s.SaveSecondaryZoneBuilt(ctx, initState, []dns.RRset{soa1, ns1}, nil); err != nil {
		t.Fatalf("SaveSecondaryZoneBuilt(initial): %v", err)
	}

	// Before ExpireAt -> no-op.
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(2*time.Hour-time.Millisecond), "too early"); err != nil || expired {
		t.Fatalf("ExpireSecondaryIfDue(before due) = (%v, %v), want (false, nil)", expired, err)
	}

	// (a) Exact ExpireAt -> transitions active -> expired preserving serial and all timers/metadata.
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(2*time.Hour), "zone expired"); err != nil || !expired {
		t.Fatalf("ExpireSecondaryIfDue(at due) = (%v, %v), want (true, nil)", expired, err)
	}
	got, found, err := s.SecondaryState(ctx, sec)
	if err != nil || !found {
		t.Fatalf("SecondaryState after expire = (%+v, %v, %v)", got, found, err)
	}
	if got.State != "expired" || got.LastError != "zone expired" ||
		got.Serial != initState.Serial ||
		!got.LastRefresh.Equal(initState.LastRefresh) ||
		!got.LastAttempt.Equal(initState.LastAttempt) ||
		!got.NextRefresh.Equal(initState.NextRefresh) ||
		!got.ExpireAt.Equal(initState.ExpireAt) ||
		got.ZoneMDStatus != initState.ZoneMDStatus ||
		got.OwnerCatalog != initState.OwnerCatalog ||
		got.CatalogUID != initState.CatalogUID {
		t.Fatalf("expired state mutated unexpected fields:\ngot:  %+v\nwant: serial=%d timers/meta preserved", got, initState.Serial)
	}
	if s.Zones().Find(sec, dns.TypeSOA) != nil {
		t.Fatal("expired secondary zone must not be served in active Zones()")
	}
	if stSnap, ok := s.ServedSnapshot().SecondaryStatus(sec); !ok || stSnap.State != "expired" {
		t.Fatalf("ServedSnapshot().SecondaryStatus(%s) = (%+v, %v), want State=expired", sec, stSnap, ok)
	}

	// Already expired -> subsequent call is a no-op.
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(3*time.Hour), "second call"); err != nil || expired {
		t.Fatalf("ExpireSecondaryIfDue(already expired) = (%v, %v), want (false, nil)", expired, err)
	}
	gotAgain, _, err := s.SecondaryState(ctx, sec)
	if err != nil || gotAgain.LastError != "zone expired" {
		t.Fatalf("second ExpireSecondaryIfDue overwrote LastError: %+v (err=%v)", gotAgain, err)
	}

	// (b) Concurrent refresh via SaveSecondaryZoneBuilt updates ExpireAt into the future and advances serial;
	// a stale expiry attempt at the old deadline must be a no-op and preserve the fresh state.
	soa2 := mustParseRR(t, sec, dns.TypeSOA, 3600, []string{"ns1.expire-cas.example. hostmaster.expire-cas.example. 200 3600 600 7200 300"}, sec)
	refreshed := SecondaryState{
		Zone:         sec,
		Serial:       200,
		State:        "active",
		LastRefresh:  t0.Add(2*time.Hour + time.Minute),
		LastAttempt:  t0.Add(2*time.Hour + time.Minute),
		NextRefresh:  t0.Add(3 * time.Hour),
		ExpireAt:     t0.Add(5 * time.Hour),
		LastError:    "",
		ZoneMDStatus: "valid",
		OwnerCatalog: "cat.example",
		CatalogUID:   "uid-1",
		ExpectedKind: ZoneKindSecondary,
	}
	if err := s.SaveSecondaryZoneBuilt(ctx, refreshed, []dns.RRset{soa2, ns1}, nil); err != nil {
		t.Fatalf("SaveSecondaryZoneBuilt(refresh): %v", err)
	}
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(3*time.Hour), "stale timer"); err != nil || expired {
		t.Fatalf("ExpireSecondaryIfDue(after concurrent refresh) = (%v, %v), want (false, nil)", expired, err)
	}
	afterRefresh, found, err := s.SecondaryState(ctx, sec)
	if err != nil || !found || afterRefresh.State != "active" || afterRefresh.Serial != 200 || !afterRefresh.ExpireAt.Equal(refreshed.ExpireAt) || afterRefresh.LastError != "" {
		t.Fatalf("concurrent refresh state corrupted: %+v (found=%v err=%v)", afterRefresh, found, err)
	}
	if s.Zones().Find(sec, dns.TypeSOA) == nil {
		t.Fatal("refreshed active secondary zone must remain served")
	}

	// Active zone with zero ExpireAt -> no-op.
	zeroExp := refreshed
	zeroExp.ExpireAt = time.Time{}
	if err := s.SaveSecondaryStateOnly(ctx, zeroExp); err != nil {
		t.Fatalf("SaveSecondaryStateOnly(zero ExpireAt): %v", err)
	}
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(10*time.Hour), "zero expire"); err != nil || expired {
		t.Fatalf("ExpireSecondaryIfDue(zero ExpireAt) = (%v, %v), want (false, nil)", expired, err)
	}
	if err := s.SaveSecondaryStateOnly(ctx, refreshed); err != nil {
		t.Fatalf("restore refreshed state: %v", err)
	}

	// (c) Stale target identity, kind change to Primary, or deleted zone -> ErrStaleSecondary.
	badUID := target
	badUID.CatalogUID = "uid-old"
	if expired, err := s.ExpireSecondaryIfDue(ctx, badUID, t0.Add(10*time.Hour), "stale"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(bad UID) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}
	badOwner := target
	badOwner.OwnerCatalog = "other-cat.example"
	if expired, err := s.ExpireSecondaryIfDue(ctx, badOwner, t0.Add(10*time.Hour), "stale"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(bad OwnerCatalog) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}
	badKind := target
	badKind.ExpectedKind = ZoneKindSecondaryCatalog
	if expired, err := s.ExpireSecondaryIfDue(ctx, badKind, t0.Add(10*time.Hour), "stale"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(bad ExpectedKind) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}
	unowned := SecondaryState{Zone: sec, ExpectedKind: ZoneKindSecondary}
	if expired, err := s.ExpireSecondaryIfDue(ctx, unowned, t0.Add(10*time.Hour), "stale"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(catalog-owned vs unowned target) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}

	// Convert zone to Primary -> ErrStaleSecondary.
	zi, _ := s.ZoneInfo(ZoneKey(sec))
	srv.commit(t,
		EditItem{Key: ZoneKey(sec), Base: zi.Version, Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindPrimary})}},
		EditItem{Key: RRsetKey(sec, sec, dns.TypeSOA), Value: Value{RRset: &soa2}},
		EditItem{Key: RRsetKey(sec, sec, dns.TypeNS), Value: Value{RRset: &ns1}},
	)
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(10*time.Hour), "now primary"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(primary zone) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}

	// Delete zone -> ErrStaleSecondary.
	zi, _ = s.ZoneInfo(ZoneKey(sec))
	srv.commit(t, EditItem{Key: ZoneKey(sec), Base: zi.Version})
	if expired, err := s.ExpireSecondaryIfDue(ctx, target, t0.Add(10*time.Hour), "deleted"); !errors.Is(err, ErrStaleSecondary) || expired {
		t.Fatalf("ExpireSecondaryIfDue(deleted zone) = (%v, %v), want (false, ErrStaleSecondary)", expired, err)
	}
}

func TestAudit099C02AutoHintsIgnoresInactiveAndDisabled(t *testing.T) {
	ctx := t.Context()
	baseTime := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)

	nodeA := newServer(t)
	nodeA.clock = baseTime
	nodeB := newServer(t)
	nodeB.clock = baseTime

	z := name("c02.example.")
	targetName := name("target.c02.example.")
	conflictHTTPS := name("svc-https.c02.example.")
	conflictSVCB := name("svc-svcb.c02.example.")
	disabledHTTPS := name("dis.c02.example.")
	activeHTTPS := name("act.c02.example.")

	bInit := nodeA.commit(t, newZone("c02.example.")...)
	if _, err := nodeB.Apply(ctx, bInit); err != nil {
		t.Fatalf("nodeB apply init: %v", err)
	}

	a1 := mustParseRR(t, targetName, dns.TypeA, 300, []string{"192.0.2.1"}, z)
	hConf := mustParseRR(t, conflictHTTPS, dns.TypeHTTPS, 300, []string{"1 target.c02.example."}, z)
	sConf := mustParseRR(t, conflictSVCB, dns.TypeSVCB, 300, []string{"1 target.c02.example."}, z)
	hDis := mustParseRR(t, disabledHTTPS, dns.TypeHTTPS, 300, []string{"1 target.c02.example."}, z)
	hAct := mustParseRR(t, activeHTTPS, dns.TypeHTTPS, 300, []string{"1 target.c02.example."}, z)

	if _, err := nodeA.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{
		{EditItem: EditItem{Key: RRsetKey(z, targetName, dns.TypeA), Value: Value{RRset: &a1}}},
		{EditItem: EditItem{Key: RRsetKey(z, conflictHTTPS, dns.TypeHTTPS), Value: Value{RRset: &hConf}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		{EditItem: EditItem{Key: RRsetKey(z, conflictSVCB, dns.TypeSVCB), Value: Value{RRset: &sConf}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		{EditItem: EditItem{Key: RRsetKey(z, disabledHTTPS, dns.TypeHTTPS), Value: Value{RRset: &hDis}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
		{EditItem: EditItem{Key: RRsetKey(z, activeHTTPS, dns.TypeHTTPS), Value: Value{RRset: &hAct}}, Meta: &RRsetMetaPatch{SetAutoHints: true, AutoHints: true}},
	}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets initial: %v", err)
	}

	// Disable dis.c02.example HTTPS while keeping auto_hints: true.
	disBefore, err := nodeA.Item(ctx, RRsetKey(z, disabledHTTPS, dns.TypeHTTPS))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: disBefore.Key, Base: disBefore.Version, Value: Value{RRset: disBefore.Value.RRset}},
		Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: true},
	}}, nil, nil); err != nil {
		t.Fatalf("disable HTTPS RRset: %v", err)
	}
	disDisabled, err := nodeA.Item(ctx, RRsetKey(z, disabledHTTPS, dns.TypeHTTPS))
	if err != nil {
		t.Fatal(err)
	}

	// On nodeB at a strictly newer timestamp, create CNAMEs at conflictHTTPS and conflictSVCB,
	// then Apply to nodeA so both HTTPS and SVCB become inactive (active = 0) under CNAME!
	nodeB.clock = baseTime.Add(30 * time.Second)
	bCNAME := nodeB.commit(t,
		rr("c02.example.", "svc-https", dns.TypeCNAME, "other.c02.example."),
		rr("c02.example.", "svc-svcb", dns.TypeCNAME, "other.c02.example."),
	)
	if _, err := nodeA.Apply(ctx, bCNAME); err != nil {
		t.Fatalf("nodeA apply conflicting CNAMEs: %v", err)
	}
	// Verify both SVCB/HTTPS rows are indeed active = 0 in SQLite.
	for _, rk := range []Key{RRsetKey(z, conflictHTTPS, dns.TypeHTTPS), RRsetKey(z, conflictSVCB, dns.TypeSVCB)} {
		it, err := nodeA.Item(ctx, rk)
		if err != nil {
			t.Fatalf("Item(%s): %v", rk, err)
		}
		if it.Active {
			t.Fatalf("expected %s to be inactive (active=0) under CNAME", rk)
		}
	}
	confHTTPSBefore, _ := nodeA.Item(ctx, RRsetKey(z, conflictHTTPS, dns.TypeHTTPS))
	confSVCBBefore, _ := nodeA.Item(ctx, RRsetKey(z, conflictSVCB, dns.TypeSVCB))

	// Edit target A record via CommitRRsets:
	// - Must NOT fail with ErrCNAMEAlone for inactive HTTPS/SVCB.
	// - Must NOT touch disabled HTTPS (meta.Disabled == true).
	// - Must still refresh active enabled HTTPS (act.c02.example).
	nodeA.clock = baseTime.Add(60 * time.Second)
	aCur, err := nodeA.Item(ctx, RRsetKey(z, targetName, dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	a2 := mustParseRR(t, targetName, dns.TypeA, 300, []string{"192.0.2.2"}, z)
	res, err := nodeA.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: aCur.Key, Base: aCur.Version, Value: Value{RRset: &a2}},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets target A update failed (spurious CNAME conflict?): %v", err)
	}
	for _, k := range res.Changed {
		if k == confHTTPSBefore.Key || k == confSVCBBefore.Key || k == disDisabled.Key {
			t.Fatalf("CommitRRsets unexpectedly edited inactive/disabled RRset %s", k)
		}
	}

	// Inactive conflict RRsets and disabled RRset keep their exact prior versions and hints.
	confHTTPSAfter, _ := nodeA.Item(ctx, confHTTPSBefore.Key)
	confSVCBAfter, _ := nodeA.Item(ctx, confSVCBBefore.Key)
	disAfter, _ := nodeA.Item(ctx, disDisabled.Key)
	if confHTTPSAfter.Version != confHTTPSBefore.Version || confSVCBAfter.Version != confSVCBBefore.Version {
		t.Fatalf("inactive HTTPS/SVCB version changed unexpectedly")
	}
	if disAfter.Version != disDisabled.Version {
		t.Fatalf("disabled HTTPS version changed unexpectedly: got %s want %s", disAfter.Version, disDisabled.Version)
	}
	// Active enabled HTTPS MUST have its ipv4hint updated to 192.0.2.2!
	actAfter, err := nodeA.Item(ctx, RRsetKey(z, activeHTTPS, dns.TypeHTTPS))
	if err != nil {
		t.Fatal(err)
	}
	gotText := ""
	for rec := range actAfter.Value.RRset.Records() {
		gotText += string(dns.AppendData(nil, dns.TypeHTTPS, rec.Data))
	}
	if !strings.Contains(gotText, "ipv4hint=192.0.2.2") {
		t.Fatalf("active HTTPS ipv4hint not updated: %q", gotText)
	}

	// Also cover legacy ZoneData.RRsetMeta referencing an inactive (active=0) HTTPS row with empty rrset.meta.
	legacyMetaBytes, err := json.Marshal(map[string]any{
		"rrset_meta": map[string]RRsetMeta{
			RRsetMetaKey(conflictHTTPS, dns.TypeHTTPS): {AutoHints: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeA.update(ctx, func(tx *txn) error {
		if _, err := tx.exec("UPDATE rrset SET meta = '' WHERE zone = ? AND view = '' AND name = ? AND type = ?",
			nameKey(z), nameKey(conflictHTTPS), int64(dns.TypeHTTPS)); err != nil {
			return err
		}
		_, err := tx.exec("UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = '' AND account = '' AND id = ''",
			legacyMetaBytes, nameKey(z))
		return err
	}); err != nil {
		t.Fatalf("seed legacyMeta inactive HTTPS: %v", err)
	}
	aCur2, _ := nodeA.Item(ctx, RRsetKey(z, targetName, dns.TypeA))
	a3 := mustParseRR(t, targetName, dns.TypeA, 300, []string{"192.0.2.3"}, z)
	if _, err := nodeA.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: aCur2.Key, Base: aCur2.Version, Value: Value{RRset: &a3}},
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets with legacyMeta inactive HTTPS failed: %v", err)
	}
}
