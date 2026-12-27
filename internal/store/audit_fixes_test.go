package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestAudit001RestartSetSignerWithPendingSecondaryNeverNilsServed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("prim.example.", rr("prim.example.", "www", dns.TypeA, "198.51.100.1")),
	}); err != nil {
		t.Fatalf("create primary: %v", err)
	}
	sec := name("sec.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneKey(sec),
			Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
		}},
	}); err != nil {
		t.Fatalf("create secondary: %v", err)
	}
	cat := name("seccat.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneKey(cat),
			Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog})},
		}},
	}); err != nil {
		t.Fatalf("create secondary_catalog: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen and attach Signer (simulates production restart).
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer func() { _ = s2.Close() }()

	if _, err := s2.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		return z.Zone, nil
	}); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}

	snap := s2.ServedSnapshot()
	if snap.Zones == nil {
		t.Fatal("ServedSnapshot().Zones became nil after SetSigner with pending secondary")
	}
	if snap.Zones.Find(name("prim.example."), dns.TypeA) == nil {
		t.Fatal("primary zone missing from ServedSnapshot after SetSigner")
	}
	if snap.Zones.Find(sec, dns.TypeSOA) != nil {
		t.Fatal("pending secondary zone unexpectedly served")
	}

	// Subsequent edit on primary must not panic and must update served zone.
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("prim.example.", "app", dns.TypeA, "198.51.100.2")},
	}); err != nil {
		t.Fatalf("subsequent Commit after SetSigner: %v", err)
	}
	if s2.ServedSnapshot().Zones == nil || s2.ServedSnapshot().Zones.Find(name("prim.example."), dns.TypeA) == nil {
		t.Fatal("primary zone missing after subsequent Commit")
	}
}

func TestAudit001RenewalEdgeCasesDisabledDeleteCreateAndRecreate(t *testing.T) {
	ctx := context.Background()
	s1 := newServer(t)
	s2 := newServer(t)

	// 1. Editing an RRset in a disabled zone must not nil ServedSnapshot().Zones.
	dis := name("disabled.example.")
	disItems := newZone("disabled.example.", rr("disabled.example.", "www", dns.TypeA, "198.51.100.10"))
	disItems[0].Value.Data = EncodeZoneData(ZoneData{Kind: ZoneKindPrimary, Disabled: true})
	if _, err := s1.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: disItems}); err != nil {
		t.Fatalf("create disabled zone: %v", err)
	}
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("alive.example.", rr("alive.example.", "www", dns.TypeA, "198.51.100.11")),
	}); err != nil {
		t.Fatalf("create alive zone: %v", err)
	}
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("disabled.example.", "api", dns.TypeA, "198.51.100.12")},
	}); err != nil {
		t.Fatalf("edit disabled zone: %v", err)
	}
	if s1.ServedSnapshot().Zones == nil {
		t.Fatal("ServedSnapshot().Zones became nil after editing disabled zone")
	}
	if s1.ServedSnapshot().Zones.Find(name("alive.example."), dns.TypeA) == nil {
		t.Fatal("alive.example missing after editing disabled zone")
	}
	if s1.ServedSnapshot().Zones.Find(dis, dns.TypeA) != nil {
		t.Fatal("disabled zone should not be served")
	}

	// 2. Same-batch delete primary + create secondary via ApplyBatches must evict deleted zone
	// and populate secondaryStatus without nil served.
	bCreateA := s1.commit(t, newZone("gone.example.", rr("gone.example.", "www", dns.TypeA, "198.51.100.20"))...)
	if _, err := s2.Apply(ctx, bCreateA); err != nil {
		t.Fatalf("s2 apply create gone: %v", err)
	}
	goneInfo, _ := s1.ZoneInfo(ZoneKey(name("gone.example.")))
	bSwap := s1.after(time.Second).commit(t,
		EditItem{Key: ZoneKey(name("gone.example.")), Base: goneInfo.Version},
		EditItem{Key: ZoneKey(name("newsec.example.")), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
	)
	if _, err := s2.Apply(ctx, bSwap); err != nil {
		t.Fatalf("s2 apply delete+create secondary: %v", err)
	}
	snap2 := s2.ServedSnapshot()
	if snap2.Zones == nil {
		t.Fatal("s2 ServedSnapshot().Zones is nil after delete primary + create secondary")
	}
	if snap2.Zones.Find(name("gone.example."), dns.TypeA) != nil {
		t.Fatal("deleted zone gone.example is still served as a ghost zone")
	}
	if _, st, ok := snap2.SecondaryStatusFor(name("newsec.example.")); !ok || st.State != "pending" {
		t.Fatalf("newsec.example secondaryStatus = (%+v, %v), want pending", st, ok)
	}

	// 3. OpRecreate (voided) of an active secondary as secondary must clear local_secondary_* and serve pending;
	// and recreating a pending secondary as primary must not nil ServedSnapshot().Zones.
	soa, _ := dns.ParseRRset(name("newsec.example."), dns.TypeSOA, 3600,
		[]string{"ns1.newsec.example. hostmaster.newsec.example. 1 3600 600 86400 300"}, name("newsec.example."))
	ns, _ := dns.ParseRRset(name("newsec.example."), dns.TypeNS, 3600,
		[]string{"ns1.newsec.example."}, name("newsec.example."))
	if err := s2.SaveSecondaryZone(ctx, SecondaryState{
		Zone: name("newsec.example."), Serial: 1, State: "active",
		ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}
	if s2.ServedSnapshot().Zones.Find(name("newsec.example."), dns.TypeSOA) == nil {
		t.Fatal("active secondary should be served before recreate")
	}
	// Delete and recreate newsec.example on s1, then apply both batches together on s2 (voided).
	secInfo, _ := s1.ZoneInfo(ZoneKey(name("newsec.example.")))
	bDelSec := s1.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("newsec.example.")), Base: secInfo.Version})
	bRecSec := s1.after(time.Second).commit(t, EditItem{
		Key:   ZoneKey(name("newsec.example.")),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
	})
	if _, err := s2.Apply(ctx, bDelSec); err != nil {
		t.Fatalf("s2 apply del sec: %v", err)
	}
	if _, err := s2.Apply(ctx, bRecSec); err != nil {
		t.Fatalf("s2 apply rec sec: %v", err)
	}
	// Also test single-batch recreation (OpRecreate) directly on a fresh active secondary on s2.
	if err := s2.SaveSecondaryZone(ctx, SecondaryState{
		Zone: name("newsec.example."), Serial: 2, State: "active",
		ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone 2: %v", err)
	}
	secInfo2, _ := s1.ZoneInfo(ZoneKey(name("newsec.example.")))
	bDelSec2 := s1.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("newsec.example.")), Base: secInfo2.Version})
	bRecSec2 := s1.after(time.Second).commit(t, EditItem{
		Key:   ZoneKey(name("newsec.example.")),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
	})
	// Deliver only the newer recreation batch with Created > old Created (triggers voided in one Apply).
	_ = bDelSec2
	if _, err := s2.Apply(ctx, bRecSec2); err != nil {
		t.Fatalf("s2 apply voided secondary recreate: %v", err)
	}
	if _, found, err := s2.SecondaryState(ctx, name("newsec.example.")); err != nil || found {
		t.Fatalf("local_secondary_state should be cleared on voided recreate, got found=%v err=%v", found, err)
	}
	if secSets, err := s2.SecondaryRRsets(ctx, name("newsec.example.")); err != nil || len(secSets) != 0 {
		t.Fatalf("local_secondary_rrset should be empty on voided recreate, got %d err=%v", len(secSets), err)
	}
	if s2.ServedSnapshot().Zones.Find(name("newsec.example."), dns.TypeSOA) != nil {
		t.Fatal("voided secondary should no longer be served")
	}

	// Now recreate pending secondary as primary in one voided Apply.
	secInfo3, _ := s1.ZoneInfo(ZoneKey(name("newsec.example.")))
	_ = s1.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("newsec.example.")), Base: secInfo3.Version})
	bRecPrim := s1.after(time.Second).commit(t, newZone("newsec.example.", rr("newsec.example.", "www", dns.TypeA, "198.51.100.30"))...)
	if _, err := s2.Apply(ctx, bRecPrim); err != nil {
		t.Fatalf("s2 apply voided secondary->primary: %v", err)
	}
	if s2.ServedSnapshot().Zones == nil || s2.ServedSnapshot().Zones.Find(name("newsec.example."), dns.TypeA) == nil {
		t.Fatal("recreated primary missing or ServedSnapshot().Zones is nil")
	}

	// 4. SetZoneTransferConfig toggling kind (primary <-> secondary <-> secondary_catalog) must never nil served.
	nsInfo, _ := s2.ZoneInfo(ZoneKey(name("newsec.example.")))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(name("newsec.example.")), Base: nsInfo.Version, Kind: ZoneKindSecondary,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig primary->secondary: %v", err)
	}
	if s2.ServedSnapshot().Zones == nil || s2.ServedSnapshot().Zones.Find(name("newsec.example."), dns.TypeA) != nil {
		t.Fatal("after primary->secondary, Zones nil or secondary unexpectedly served")
	}
	nsInfo2, _ := s2.ZoneInfo(ZoneKey(name("newsec.example.")))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(name("newsec.example.")), Base: nsInfo2.Version, Kind: ZoneKindSecondaryCatalog,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig secondary->secondary_catalog: %v", err)
	}
	nsInfo3, _ := s2.ZoneInfo(ZoneKey(name("newsec.example.")))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(name("newsec.example.")), Base: nsInfo3.Version, Kind: ZoneKindPrimary,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig secondary_catalog->primary: %v", err)
	}
	if s2.ServedSnapshot().Zones == nil || s2.ServedSnapshot().Zones.Find(name("newsec.example."), dns.TypeA) == nil {
		t.Fatal("after secondary_catalog->primary, primary missing or Zones nil")
	}

	// 5. OpRecreate of a primary zone that has a named view into a secondary must evict the named view from memory.
	bWithView := s1.after(time.Second).commit(t,
		append(newZone("viewed.example.", rr("viewed.example.", "www", dns.TypeA, "198.51.100.40")),
			EditItem{
				Key:   ZoneViewKey(name("viewed.example."), "eu"),
				Value: Value{Data: []byte(`{"priority":10,"networks":["198.51.100.0/24"]}`)},
			},
			EditItem{
				Key:   Key{Kind: KindRRset, Zone: name("viewed.example."), View: "eu", Name: name("www.viewed.example."), Type: dns.TypeA},
				Value: Value{RRset: mustRRset(t, "www.viewed.example.", dns.TypeA, "198.51.100.41")},
			},
		)...,
	)
	if _, err := s2.Apply(ctx, bWithView); err != nil {
		t.Fatalf("s2 apply viewed primary: %v", err)
	}
	if len(s2.ServedSnapshot().Views(name("viewed.example."))) != 1 {
		t.Fatalf("expected 1 named view before recreate, got %d", len(s2.ServedSnapshot().Views(name("viewed.example."))))
	}
	vInfo, _ := s1.ZoneInfo(ZoneKey(name("viewed.example.")))
	_ = s1.after(time.Second).commit(t, EditItem{Key: ZoneKey(name("viewed.example.")), Base: vInfo.Version})
	bRecViewedSec := s1.after(time.Second).commit(t, EditItem{
		Key:   ZoneKey(name("viewed.example.")),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
	})
	if _, err := s2.Apply(ctx, bRecViewedSec); err != nil {
		t.Fatalf("s2 apply voided primary-with-view->secondary: %v", err)
	}
	if vs := s2.ServedSnapshot().Views(name("viewed.example.")); len(vs) != 0 {
		t.Fatalf("stale named views leaked after OpRecreate to secondary: %d", len(vs))
	}

	// 6. ImportSnapshot onto a pre-populated store with the SAME zones (including pending secondary and
	// secondary_catalog) with Signer active must not nil ServedSnapshot().Zones or break subsequent Commit.
	s3 := newServer(t)
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(name("pending-snap.example.")), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
			{Key: ZoneKey(name("pending-cat.example.")), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog})}},
		},
	}); err != nil {
		t.Fatalf("create pending-snap zones: %v", err)
	}
	var chunks1 []SnapshotChunk
	if err := s1.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		chunks1 = append(chunks1, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot 1: %v", err)
	}
	if err := s3.ImportSnapshot(ctx, chunks1); err != nil {
		t.Fatalf("ImportSnapshot 1: %v", err)
	}
	if _, err := s3.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		return z.Zone, nil
	}); err != nil {
		t.Fatalf("s3 SetSigner: %v", err)
	}
	// Trigger another edit on s1 and re-import snapshot on s3 (same zone count, before != nil for all zones).
	if _, err := s1.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("alive.example.", "v2", dns.TypeA, "198.51.100.55")},
	}); err != nil {
		t.Fatalf("s1 edit alive: %v", err)
	}
	var chunks2 []SnapshotChunk
	if err := s1.ExportSnapshot(ctx, func(c SnapshotChunk) error {
		chunks2 = append(chunks2, c)
		return nil
	}); err != nil {
		t.Fatalf("ExportSnapshot 2: %v", err)
	}
	if err := s3.ImportSnapshot(ctx, chunks2); err != nil {
		t.Fatalf("ImportSnapshot 2: %v", err)
	}
	if s3.ServedSnapshot().Zones == nil {
		t.Fatal("s3 ServedSnapshot().Zones is nil after ImportSnapshot with existing pending secondary")
	}
	if s3.ServedSnapshot().Zones.Find(name("alive.example."), dns.TypeA) == nil {
		t.Fatal("alive.example missing on s3 after ImportSnapshot 2")
	}
	if s3.ServedSnapshot().Zones.Find(name("pending-snap.example."), dns.TypeSOA) != nil {
		t.Fatal("pending-snap.example should not be served after ImportSnapshot 2")
	}
	if _, err := s3.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("alive.example.", "v3", dns.TypeA, "198.51.100.56")},
	}); err != nil {
		t.Fatalf("s3 Commit after ImportSnapshot 2: %v", err)
	}
}

func mustRRset(t *testing.T, owner string, typ dns.Type, val string) *dns.RRset {
	t.Helper()
	o := name(owner)
	rrs, err := dns.ParseRRset(o, typ, 300, []string{val}, o)
	if err != nil {
		t.Fatalf("ParseRRset(%s, %s, %s): %v", owner, typ, val, err)
	}
	return &rrs
}

func TestAudit013DeleteLocalSecondaryClearsMemoryAndNoLostUpdate(t *testing.T) {
	ctx := context.Background()
	s := newServer(t)

	prim := name("prim13.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("prim13.example.", rr("prim13.example.", "base", dns.TypeA, "198.51.100.1")),
	}); err != nil {
		t.Fatalf("create primary: %v", err)
	}
	sec := name("sec13.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   ZoneKey(sec),
			Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
		}},
	}); err != nil {
		t.Fatalf("create secondary: %v", err)
	}

	soa, _ := dns.ParseRRset(sec, dns.TypeSOA, 3600,
		[]string{"ns1.sec13.example. hostmaster.sec13.example. 42 3600 600 86400 300"}, sec)
	ns, _ := dns.ParseRRset(sec, dns.TypeNS, 3600,
		[]string{"ns1.sec13.example."}, sec)
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone: sec, Serial: 42, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}
	if s.ServedSnapshot().Zones.Find(sec, dns.TypeSOA) == nil {
		t.Fatal("secondary should be served while active")
	}

	// DeleteLocalSecondary must immediately stop serving the zone in memory and reset status to pending.
	if err := s.DeleteLocalSecondary(ctx, sec); err != nil {
		t.Fatalf("DeleteLocalSecondary: %v", err)
	}
	snap := s.ServedSnapshot()
	if snap.Zones.Find(sec, dns.TypeSOA) != nil {
		t.Fatal("secondary zone still served in memory after DeleteLocalSecondary")
	}
	if _, st, ok := snap.SecondaryStatusFor(sec); !ok || st.State != "pending" || !st.ExpireAt.IsZero() {
		t.Fatalf("SecondaryStatusFor after DeleteLocalSecondary = (%+v, %v), want pending/zero", st, ok)
	}
	if got := s.ZoneSerial(sec); got != 0 {
		t.Fatalf("ZoneSerial after DeleteLocalSecondary = %d, want 0", got)
	}

	// SaveSecondaryZone/SaveSecondaryStateOnly targeting a Primary or unknown zone must return
	// ErrStaleSecondary and must NOT mutate memory OR write orphan rows into SQLite local_secondary_* tables.
	primSerialBefore := s.ZoneSerial(prim)
	if err := s.SaveSecondaryStateOnly(ctx, SecondaryState{
		Zone: prim, Serial: 999999, State: "expired",
	}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryStateOnly on primary: got %v, want ErrStaleSecondary", err)
	}
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone: prim, Serial: 999999, State: "active",
	}, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone on primary: got %v, want ErrStaleSecondary", err)
	}
	if got := s.ZoneSerial(prim); got != primSerialBefore {
		t.Fatalf("Primary serial mutated by SaveSecondary*: got %d, want %d", got, primSerialBefore)
	}
	if _, found, err := s.SecondaryState(ctx, prim); err != nil || found {
		t.Fatalf("Primary got orphan local_secondary_state row: found=%v err=%v", found, err)
	}
	if sets, err := s.SecondaryRRsets(ctx, prim); err != nil || len(sets) != 0 {
		t.Fatalf("Primary got orphan local_secondary_rrset rows: len=%d err=%v", len(sets), err)
	}
	ghost := name("nonexistent13.example.")
	if err := s.SaveSecondaryZone(ctx, SecondaryState{Zone: ghost, Serial: 1, State: "active"}, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone unknown: got %v, want ErrStaleSecondary", err)
	}
	if _, found, err := s.SecondaryState(ctx, ghost); err != nil || found {
		t.Fatalf("unknown zone got orphan local_secondary_state row: found=%v err=%v", found, err)
	}

	// SaveSecondaryZone with empty sets clears served to nil while keeping zone non-nil.
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone: sec, Serial: 55, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone active before clear: %v", err)
	}
	if err := s.SaveSecondaryZone(ctx, SecondaryState{Zone: sec, Serial: 0, State: ""}, nil); err != nil {
		t.Fatalf("SaveSecondaryZone empty sets: %v", err)
	}
	if s.ServedSnapshot().Zones.Find(sec, dns.TypeSOA) != nil {
		t.Fatal("secondary should not be served after SaveSecondaryZone with empty sets")
	}
	if _, st, ok := s.ServedSnapshot().SecondaryStatusFor(sec); !ok || st.State != "pending" {
		t.Fatalf("secondary status after empty State = (%+v, %v), want pending", st, ok)
	}

	// CatalogUID rotation under same OwnerCatalog atomically clears local_secondary_* and memory,
	// whereas CoO handoff to a different OwnerCatalog preserves local RRsets.
	secInfo, _ := s.ZoneInfo(ZoneKey(sec))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(sec), Base: secInfo.Version, Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{OwnerCatalog: "cat1.example", CatalogUID: "uid1"},
		Author:   "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("set owner catalog uid1: %v", err)
	}
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone: sec, Serial: 60, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone active under uid1: %v", err)
	}
	// CoO takeover (cat1 -> cat2) must preserve served zone and SQLite RRsets.
	secInfo, _ = s.ZoneInfo(ZoneKey(sec))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(sec), Base: secInfo.Version, Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{OwnerCatalog: "cat2.example", CatalogUID: "uid-new-cat"},
		Author:   "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("CoO handoff: %v", err)
	}
	if s.ServedSnapshot().Zones.Find(sec, dns.TypeSOA) == nil {
		t.Fatal("CoO handoff erroneously cleared served secondary zone")
	}
	// Same-catalog UID rotation (cat2 uid-new-cat -> uid-rot) must atomically clear memory & SQLite.
	secInfo, _ = s.ZoneInfo(ZoneKey(sec))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(sec), Base: secInfo.Version, Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{OwnerCatalog: "cat2.example", CatalogUID: "uid-rot"},
		Author:   "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("same-catalog UID rotation: %v", err)
	}
	if s.ServedSnapshot().Zones.Find(sec, dns.TypeSOA) != nil {
		t.Fatal("same-catalog UID rotation left stale secondary served in memory")
	}
	if _, found, err := s.SecondaryState(ctx, sec); err != nil || found {
		t.Fatalf("same-catalog UID rotation left local_secondary_state row: found=%v err=%v", found, err)
	}

	// Concurrent Commits on Primary + SaveSecondaryZone/SaveSecondaryStateOnly on Secondary must never lose updates.
	const n = 30
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range n {
			label := fmt.Sprintf("r%02d", i)
			ip := fmt.Sprintf("198.51.100.%d", 10+i)
			if _, err := s.Commit(ctx, Edit{
				Author: "admin", Source: SourceAPI,
				Items: []EditItem{rr("prim13.example.", label, dns.TypeA, ip)},
			}); err != nil {
				errCh <- fmt.Errorf("commit %d: %w", i, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range n {
			ser := uint32(100 + i)
			soaI, _ := dns.ParseRRset(sec, dns.TypeSOA, 3600,
				[]string{fmt.Sprintf("ns1.sec13.example. hostmaster.sec13.example. %d 3600 600 86400 300", ser)}, sec)
			if err := s.SaveSecondaryZone(ctx, SecondaryState{
				Zone: sec, Serial: ser, State: "active", ExpireAt: time.Now().Add(time.Hour),
			}, []dns.RRset{soaI, ns}); err != nil {
				errCh <- fmt.Errorf("SaveSecondaryZone %d: %w", i, err)
				return
			}
			if err := s.SaveSecondaryStateOnly(ctx, SecondaryState{
				Zone: sec, Serial: ser, State: "active", ExpireAt: time.Now().Add(time.Hour),
			}); err != nil {
				errCh <- fmt.Errorf("SaveSecondaryStateOnly %d: %w", i, err)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	finalSnap := s.ServedSnapshot()
	pz := finalSnap.Zones.Find(prim, dns.TypeA)
	if pz == nil {
		t.Fatal("primary missing from final snapshot")
	}
	for i := range n {
		qname := name(fmt.Sprintf("r%02d.prim13.example.", i))
		res := pz.Lookup(qname, dns.TypeA)
		if res.Kind != dns.Found {
			t.Fatalf("lost update in memory: %s missing from ServedSnapshot (kind=%v)", qname, res.Kind)
		}
	}
	if s.ZoneSerial(sec) != uint32(100+n-1) {
		t.Fatalf("final secondary serial = %d, want %d", s.ZoneSerial(sec), 100+n-1)
	}

	// Verify SaveSecondaryZone, SaveSecondaryStateOnly and DeleteLocalSecondary go through s.update
	// (respecting Store.Close via s.operation).
	closedStore, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("Open closedStore: %v", err)
	}
	if err := closedStore.Close(); err != nil {
		t.Fatalf("Close closedStore: %v", err)
	}
	if err := closedStore.SaveSecondaryZone(ctx, SecondaryState{Zone: sec}, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("SaveSecondaryZone on closed store = %v, want ErrClosed", err)
	}
	if err := closedStore.SaveSecondaryStateOnly(ctx, SecondaryState{Zone: sec}); !errors.Is(err, ErrClosed) {
		t.Fatalf("SaveSecondaryStateOnly on closed store = %v, want ErrClosed", err)
	}
	if err := closedStore.DeleteLocalSecondary(ctx, sec); !errors.Is(err, ErrClosed) {
		t.Fatalf("DeleteLocalSecondary on closed store = %v, want ErrClosed", err)
	}
}

func TestAudit014ImportSnapshotF15TablesAndSOASerialNoRegression(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	readServedSOASerial := func(t *testing.T, s *Store, z dns.Name) uint32 {
		t.Helper()
		zn := s.ServedSnapshot().Zones.Find(z, dns.TypeSOA)
		if zn == nil {
			t.Fatalf("zone %s not in ServedSnapshot", z)
		}
		res := zn.Lookup(z, dns.TypeSOA)
		if res.Kind != dns.Found {
			t.Fatalf("SOA lookup %s kind=%v", z, res.Kind)
		}
		for rec := range res.Set.Records() {
			soa, err := dns.ReadSOA(rec.Data)
			if err != nil {
				t.Fatalf("ReadSOA: %v", err)
			}
			return soa.Serial
		}
		t.Fatalf("no SOA record for %s", z)
		return 0
	}
	readItemsSOASerial := func(t *testing.T, s *Store, z dns.Name) uint32 {
		t.Helper()
		it, err := s.Item(ctx, RRsetKey(z, z, dns.TypeSOA))
		if err != nil {
			t.Fatalf("Item SOA %s: %v", z, err)
		}
		for rec := range it.Value.RRset.Records() {
			soa, err := dns.ReadSOA(rec.Data)
			if err != nil {
				t.Fatalf("ReadSOA item: %v", err)
			}
			return soa.Serial
		}
		t.Fatalf("no SOA in Item for %s", z)
		return 0
	}
	readDetailsSOASerial := func(t *testing.T, s *Store, z dns.Name) uint32 {
		t.Helper()
		dets, _, err := s.SetDetails(ctx, ZoneKey(z), []SetID{{Name: z, Type: dns.TypeSOA}}, 0)
		if err != nil {
			t.Fatalf("SetDetails %s: %v", z, err)
		}
		for _, d := range dets {
			if d.Key.Type == dns.TypeSOA && d.Value.RRset != nil {
				for rec := range d.Value.RRset.Records() {
					soa, err := dns.ReadSOA(rec.Data)
					if err != nil {
						t.Fatalf("ReadSOA details: %v", err)
					}
					return soa.Serial
				}
			}
		}
		t.Fatalf("no SOA in SetDetails for %s", z)
		return 0
	}
	exportAll := func(t *testing.T, s *Store) []SnapshotChunk {
		t.Helper()
		var chunks []SnapshotChunk
		if err := s.ExportSnapshot(ctx, func(c SnapshotChunk) error {
			chunks = append(chunks, c)
			return nil
		}); err != nil {
			t.Fatalf("ExportSnapshot: %v", err)
		}
		return chunks
	}

	// Case A: Snapshot brings newer newest.Serial() > local_zone_serial on Node A.
	// eachRRset / SetDetails must NOT regress SOA serial to stale local_zone_serial, and old IXFR diffs must be invalidated.
	nodeA := newServer(t)
	nodeA.clock = baseTime
	nodeB := newServer(t)
	nodeB.clock = baseTime

	z := name("snap14.example.")
	bInit := nodeA.commit(t, newZone("snap14.example.", rr("snap14.example.", "www", dns.TypeA, "198.51.100.1"))...)
	if _, err := nodeB.Apply(ctx, bInit); err != nil {
		t.Fatalf("nodeB apply init: %v", err)
	}
	// Node A does a local edit at baseTime creating local_zone_serial and local_ixfr_diff.
	sBefore := nodeA.ZoneSerial(z)
	if _, err := nodeA.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("snap14.example.", "a1", dns.TypeA, "198.51.100.2")},
	}); err != nil {
		t.Fatalf("nodeA edit: %v", err)
	}
	lsA := nodeA.ZoneSerial(z)
	if lsA != sBefore+1 {
		t.Fatalf("nodeA serial = %d, want %d", lsA, sBefore+1)
	}
	// Node B advances +100s and commits a new record.
	nodeB.clock = baseTime.Add(100 * time.Second)
	if _, err := nodeB.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("snap14.example.", "b1", dns.TypeA, "198.51.100.3")},
	}); err != nil {
		t.Fatalf("nodeB edit: %v", err)
	}
	wantMinSerial := nodeB.ZoneSerial(z)
	if !dns.SerialGreater(wantMinSerial, lsA) {
		t.Fatalf("expected nodeB serial %d > nodeA local serial %d", wantMinSerial, lsA)
	}

	if err := nodeA.ImportSnapshot(ctx, exportAll(t, nodeB.Store)); err != nil {
		t.Fatalf("nodeA ImportSnapshot (case A): %v", err)
	}
	gotZone := nodeA.ZoneSerial(z)
	gotServed := readServedSOASerial(t, nodeA.Store, z)
	gotItem := readItemsSOASerial(t, nodeA.Store, z)
	gotDetails := readDetailsSOASerial(t, nodeA.Store, z)
	if gotZone < wantMinSerial || gotServed != gotZone || gotItem != gotZone || gotDetails != gotZone {
		t.Fatalf("case A serial mismatch/regression: zone=%d served=%d item=%d details=%d want>=%d",
			gotZone, gotServed, gotItem, gotDetails, wantMinSerial)
	}
	if _, cont, err := nodeA.IXFRDiffs(ctx, z, sBefore); err != nil || cont {
		t.Fatalf("case A stale IXFR diffs must be invalidated after snapshot: cont=%v err=%v", cont, err)
	}

	// Case B: Snapshot brings changes whose newest.Serial() <= nodeA's local_zone_serial.
	// Serial must strictly advance past previous serial and invalidate stale IXFR diffs.
	nodeA.clock = baseTime.Add(100 * time.Second)
	for i := range 5 {
		if _, err := nodeA.Commit(ctx, Edit{
			Author: "admin", Source: SourceAPI,
			Items: []EditItem{rr("snap14.example.", fmt.Sprintf("burst%d", i), dns.TypeA, fmt.Sprintf("198.51.100.%d", 20+i))},
		}); err != nil {
			t.Fatalf("nodeA burst %d: %v", i, err)
		}
	}
	prevHighSerial := nodeA.ZoneSerial(z)
	nodeB.clock = baseTime.Add(101 * time.Second)
	if _, err := nodeB.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("snap14.example.", "b2", dns.TypeA, "198.51.100.99")},
	}); err != nil {
		t.Fatalf("nodeB edit b2: %v", err)
	}
	if err := nodeA.ImportSnapshot(ctx, exportAll(t, nodeB.Store)); err != nil {
		t.Fatalf("nodeA ImportSnapshot (case B): %v", err)
	}
	afterB := nodeA.ZoneSerial(z)
	if !dns.SerialGreater(afterB, prevHighSerial) {
		t.Fatalf("case B serial did not advance monotonically: after=%d prev=%d", afterB, prevHighSerial)
	}
	if got := readServedSOASerial(t, nodeA.Store, z); got != afterB {
		t.Fatalf("case B served SOA serial = %d, want %d", got, afterB)
	}
	if _, cont, err := nodeA.IXFRDiffs(ctx, z, prevHighSerial-1); err != nil || cont {
		t.Fatalf("case B stale IXFR diffs must be invalidated: cont=%v err=%v", cont, err)
	}

	// Case C: Secondary zone deleted or recreated (floor advanced) in snapshot must clear local_secondary_* on importer.
	sec := name("sec14.example.")
	bSec := nodeB.after(time.Second).commit(t, EditItem{
		Key:   ZoneKey(sec),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
	})
	if _, err := nodeA.Apply(ctx, bSec); err != nil {
		t.Fatalf("nodeA apply sec: %v", err)
	}
	soaSec, _ := dns.ParseRRset(sec, dns.TypeSOA, 3600,
		[]string{"ns1.sec14.example. hostmaster.sec14.example. 7 3600 600 86400 300"}, sec)
	nsSec, _ := dns.ParseRRset(sec, dns.TypeNS, 3600, []string{"ns1.sec14.example."}, sec)
	if err := nodeA.SaveSecondaryZone(ctx, SecondaryState{
		Zone: sec, Serial: 7, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soaSec, nsSec}); err != nil {
		t.Fatalf("nodeA SaveSecondaryZone: %v", err)
	}
	// Delete and recreate sec14.example on nodeB (advancing floor), then import snapshot on nodeA.
	secInfoB, _ := nodeB.ZoneInfo(ZoneKey(sec))
	_ = nodeB.after(time.Second).commit(t, EditItem{Key: ZoneKey(sec), Base: secInfoB.Version})
	_ = nodeB.after(time.Second).commit(t, EditItem{
		Key:   ZoneKey(sec),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})},
	})
	if err := nodeA.ImportSnapshot(ctx, exportAll(t, nodeB.Store)); err != nil {
		t.Fatalf("nodeA ImportSnapshot (case C): %v", err)
	}
	if nodeA.ServedSnapshot().Zones.Find(sec, dns.TypeSOA) != nil {
		t.Fatal("case C: recreated secondary resurrected stale active RRsets after ImportSnapshot")
	}
	if _, found, err := nodeA.SecondaryState(ctx, sec); err != nil || found {
		t.Fatalf("case C: local_secondary_state survived voidLocalUnderFloor: found=%v err=%v", found, err)
	}

	// Case D: ImportBackupSnapshot(..., newGroup=true) must wipe all 4 F15 local tables.
	if err := nodeA.SaveSecondaryZone(ctx, SecondaryState{
		Zone: sec, Serial: 8, State: "active", ExpireAt: time.Now().Add(time.Hour),
	}, []dns.RRset{soaSec, nsSec}); err != nil {
		t.Fatalf("nodeA SaveSecondaryZone before backup restore: %v", err)
	}
	cleanSrc := newServer(t)
	cleanSrc.clock = baseTime
	if _, err := cleanSrc.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("fresh.example.", rr("fresh.example.", "www", dns.TypeA, "198.51.100.50")),
	}); err != nil {
		t.Fatalf("cleanSrc create zone: %v", err)
	}
	if err := nodeA.ImportBackupSnapshot(ctx, exportAll(t, cleanSrc.Store), true); err != nil {
		t.Fatalf("ImportBackupSnapshot(newGroup=true): %v", err)
	}
	if _, found, err := nodeA.SecondaryState(ctx, sec); err != nil || found {
		t.Fatalf("case D: local_secondary_state survived newGroup restore: found=%v err=%v", found, err)
	}
	if sets, err := nodeA.SecondaryRRsets(ctx, sec); err != nil || len(sets) != 0 {
		t.Fatalf("case D: local_secondary_rrset survived newGroup restore: len=%d err=%v", len(sets), err)
	}
	if err := nodeA.view(ctx, func(tx *txn) error {
		for _, tbl := range []string{"local_zone_serial", "local_ixfr_diff", "local_secondary_state", "local_secondary_rrset"} {
			var n int
			if _, err := tx.get("SELECT count(*) FROM "+tbl, nil, &n); err != nil {
				return err
			}
			if n != 0 {
				return fmt.Errorf("table %s still has %d rows after newGroup restore", tbl, n)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("case D: %v", err)
	}

	// Case E: Directly prove eachRRset/SetDetails/loadZone never regress SOA serial when
	// local_zone_serial is stale (< newest.Serial()), and named views do not inherit default local_zone_serial.
	direct := newServer(t)
	direct.clock = baseTime.Add(500 * time.Second)
	dz := name("direct14.example.")
	if _, err := direct.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: append(newZone("direct14.example.", rr("direct14.example.", "www", dns.TypeA, "198.51.100.70")),
			EditItem{
				Key:   ZoneViewKey(dz, "eu"),
				Value: Value{Data: []byte(`{"priority":10,"networks":["198.51.100.0/24"]}`)},
			},
		),
	}); err != nil {
		t.Fatalf("case E create zone: %v", err)
	}
	realSerial := direct.ZoneSerial(dz)
	staleSerial := realSerial - 250
	if err := direct.update(ctx, func(tx *txn) error {
		return saveLocalSerial(tx, dz, staleSerial)
	}); err != nil {
		t.Fatalf("seed stale local_zone_serial: %v", err)
	}
	if got := readItemsSOASerial(t, direct.Store, dz); got != realSerial {
		t.Fatalf("case E Item() regressed SOA serial to %d, want %d", got, realSerial)
	}
	if got := readDetailsSOASerial(t, direct.Store, dz); got != realSerial {
		t.Fatalf("case E SetDetails() regressed SOA serial to %d, want %d", got, realSerial)
	}
	if err := direct.loadZones(ctx); err != nil {
		t.Fatalf("case E loadZones: %v", err)
	}
	if got := readServedSOASerial(t, direct.Store, dz); got != realSerial {
		t.Fatalf("case E loadZones regressed served SOA serial to %d, want %d", got, realSerial)
	}

	// Case F: Unchanged primary and unchanged secondary survive idempotent ImportSnapshot without
	// spurious serial bump, IXFR diff wipe, or secondary reset; deleted zones and kind/UID changes clean up F15 tables.
	peer1 := newServer(t)
	peer1.clock = baseTime
	peer2 := newServer(t)
	peer2.clock = baseTime
	keepPrim := name("keep-prim.example.")
	keepSec := name("keep-sec.example.")
	delPrim := name("del-prim.example.")
	delSec := name("del-sec.example.")
	rotSec := name("rot-sec.example.")
	flipZone := name("flip14.example.")
	bSeed := peer1.commit(t, append(
		append(
			newZone("keep-prim.example.", rr("keep-prim.example.", "www", dns.TypeA, "198.51.100.80")),
			newZone("del-prim.example.", rr("del-prim.example.", "www", dns.TypeA, "198.51.100.81"))...,
		),
		EditItem{Key: ZoneKey(keepSec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
		EditItem{Key: ZoneKey(delSec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
		EditItem{Key: ZoneKey(rotSec), Value: Value{Data: EncodeZoneData(ZoneData{
			Kind:     ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{OwnerCatalog: "cat14.example", CatalogUID: "u1"},
		})}},
		EditItem{Key: ZoneKey(flipZone), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
	)...)
	if _, err := peer2.Apply(ctx, bSeed); err != nil {
		t.Fatalf("case F peer2 apply seed: %v", err)
	}
	// Make a same-second edit on keepPrim on peer2 (and peer1) to create a valid IXFR diff on peer2.
	bKeepEdit := peer1.commit(t, rr("keep-prim.example.", "a1", dns.TypeA, "198.51.100.82"))
	keepSerBefore := peer2.ZoneSerial(keepPrim)
	if _, err := peer2.Apply(ctx, bKeepEdit); err != nil {
		t.Fatalf("case F peer2 apply keepEdit: %v", err)
	}
	keepSerAfterEdit := peer2.ZoneSerial(keepPrim)
	if _, cont, err := peer2.IXFRDiffs(ctx, keepPrim, keepSerBefore); err != nil || !cont {
		t.Fatalf("case F expected continuous IXFR diff before snapshot: cont=%v err=%v", cont, err)
	}
	// Populate active secondary data on peer2 for keepSec, delSec, rotSec, flipZone.
	for _, sz := range []dns.Name{keepSec, delSec, rotSec, flipZone} {
		sSOA, _ := dns.ParseRRset(sz, dns.TypeSOA, 3600, []string{"ns1." + sz.String() + " hostmaster." + sz.String() + " 11 3600 600 86400 300"}, sz)
		sNS, _ := dns.ParseRRset(sz, dns.TypeNS, 3600, []string{"ns1." + sz.String()}, sz)
		if err := peer2.SaveSecondaryZone(ctx, SecondaryState{
			Zone: sz, Serial: 11, State: "active", ExpireAt: time.Now().Add(time.Hour),
		}, []dns.RRset{sSOA, sNS}); err != nil {
			t.Fatalf("case F SaveSecondaryZone %s: %v", sz, err)
		}
	}
	// On peer1: delete delPrim & delSec, rotate rotSec CatalogUID u1->u2, and flip flipZone secondary->primary.
	dpInfo, _ := peer1.ZoneInfo(ZoneKey(delPrim))
	dsInfo, _ := peer1.ZoneInfo(ZoneKey(delSec))
	rsInfo, _ := peer1.ZoneInfo(ZoneKey(rotSec))
	flInfo, _ := peer1.ZoneInfo(ZoneKey(flipZone))
	peer1.after(time.Second).commit(t,
		EditItem{Key: ZoneKey(delPrim), Base: dpInfo.Version},
		EditItem{Key: ZoneKey(delSec), Base: dsInfo.Version},
	)
	if _, err := peer1.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(rotSec), Base: rsInfo.Version, Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{OwnerCatalog: "cat14.example", CatalogUID: "u2"},
		Author:   "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("case F rotate rotSec: %v", err)
	}
	if _, err := peer1.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(flipZone), Base: flInfo.Version, Kind: ZoneKindPrimary,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("case F flip secondary->primary: %v", err)
	}
	// ImportBackupSnapshot(..., newGroup=false) / ImportSnapshot into peer2.
	if err := peer2.ImportBackupSnapshot(ctx, exportAll(t, peer1.Store), false); err != nil {
		t.Fatalf("case F ImportBackupSnapshot(newGroup=false): %v", err)
	}
	// 1) Unchanged keepPrim keeps exact serial and IXFR diff!
	if got := peer2.ZoneSerial(keepPrim); got != keepSerAfterEdit {
		t.Fatalf("case F unchanged primary serial bumped: got %d, want %d", got, keepSerAfterEdit)
	}
	if _, cont, err := peer2.IXFRDiffs(ctx, keepPrim, keepSerBefore); err != nil || !cont {
		t.Fatalf("case F unchanged primary lost IXFR diff: cont=%v err=%v", cont, err)
	}
	// 2) Unchanged keepSec keeps served active data!
	if peer2.ServedSnapshot().Zones.Find(keepSec, dns.TypeSOA) == nil {
		t.Fatal("case F unchanged secondary lost served copy")
	}
	// 3) Deleted delPrim and delSec have zero rows across F15 tables.
	if _, found, err := peer2.SecondaryState(ctx, delSec); err != nil || found {
		t.Fatalf("case F deleted secondary retained local_secondary_state: found=%v err=%v", found, err)
	}
	if _, found, err := peer2.SecondaryState(ctx, rotSec); err != nil || found {
		t.Fatalf("case F UID-rotated secondary retained local_secondary_state: found=%v err=%v", found, err)
	}
	if peer2.ServedSnapshot().Zones.Find(rotSec, dns.TypeSOA) != nil {
		t.Fatal("case F UID-rotated secondary still served")
	}
	if _, found, err := peer2.SecondaryState(ctx, flipZone); err != nil || found {
		t.Fatalf("case F flipped secondary->primary retained local_secondary_state: found=%v err=%v", found, err)
	}
}

func TestAudit007ValidateTransferConfigGroupProfilesAndBounds(t *testing.T) {
	bad := []struct {
		name string
		cfg  *ZoneTransferConfig
	}{
		{"group empty allow_transfer", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {AllowTransfer: []TransferACLRule{{Transports: []string{"tcp"}}}},
		}}},
		{"group invalid zonemd_validation", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {ZoneMDValidation: "strict"},
		}}},
		{"group invalid allow_notify CIDR", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {AllowNotify: []NotifyACLRule{{CIDRs: []string{"not-a-cidr"}}}},
		}}},
		{"group empty allow_notify rule", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {AllowNotify: []NotifyACLRule{{}}},
		}}},
		{"group primary missing address", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {Primaries: []PrimaryEndpoint{{Port: 53}}},
		}}},
		{"group primary bad transport", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {Primaries: []PrimaryEndpoint{{Address: "192.0.2.1", Transport: "udp"}}},
		}}},
		{"group update_forwarding bad timeout", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, RequireTSIG: true, TimeoutSeconds: 301}},
		}}},
		{"group update_forwarding bad CIDR", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, AllowCIDRs: []string{"bad"}}},
		}}},
		{"primary port > 65535", &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: "192.0.2.1", Port: 70000}}}},
		{"primary negative port", &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: "192.0.2.1", Port: -1}}}},
		{"notify port > 65535", &ZoneTransferConfig{AlsoNotify: []NotifyTarget{{Address: "192.0.2.1", Port: 65536}}}},
		{"timeout_seconds > 300", &ZoneTransferConfig{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, RequireTSIG: true, TimeoutSeconds: 999}}},
		{"timeout_seconds negative", &ZoneTransferConfig{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, RequireTSIG: true, TimeoutSeconds: -1}}},
		{"minimum_refresh > 86400", &ZoneTransferConfig{MinimumRefresh: 86401}},
		{"max_refresh > 31536000", &ZoneTransferConfig{MaxRefresh: 31536001}},
		{"max_expire > 31536000", &ZoneTransferConfig{MaxExpire: 31536001}},
		{"group minimum_refresh > 86400", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {MinimumRefresh: 86401},
		}}},
		{"group name > 63", &ZoneTransferConfig{GroupProfiles: map[string]CatalogGroupProfile{
			strings.Repeat("a", 64): {},
		}}},
		{"allow_transfer maxItems > 64", &ZoneTransferConfig{AllowTransfer: make([]TransferACLRule, 65)}},
		{"primaries maxItems > 32", &ZoneTransferConfig{Primaries: make([]PrimaryEndpoint, 33)}},
		{"view maxLength > 63", &ZoneTransferConfig{AllowTransfer: []TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}, View: strings.Repeat("v", 64)}}}},
		{"cert_sha256 maxLength > 128", &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: "192.0.2.1", CertSHA256: strings.Repeat("a", 129)}}}},
	}
	for _, tc := range bad {
		if err := ValidateTransferConfig(ZoneKindSecondaryCatalog, tc.cfg); err == nil {
			t.Errorf("%s: ValidateTransferConfig succeeded, want error", tc.name)
		}
	}
}

func TestAudit008UpdateForwardingRequiresACLOrTSIG(t *testing.T) {
	// Root and group_profiles MUST reject enabled update_forwarding with neither allow_cidrs nor require_tsig.
	if err := ValidateTransferConfig(ZoneKindSecondary, &ZoneTransferConfig{
		UpdateForwarding: &UpdateForwardingPolicy{Enabled: true},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("root open update_forwarding err = %v, want ErrInvalidInput", err)
	}
	if err := ValidateTransferConfig(ZoneKindSecondaryCatalog, &ZoneTransferConfig{
		GroupProfiles: map[string]CatalogGroupProfile{
			"g1": {UpdateForwarding: &UpdateForwardingPolicy{Enabled: true}},
		},
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("group_profiles open update_forwarding err = %v, want ErrInvalidInput", err)
	}
	// Disabled, CIDR-restricted, or TSIG-required policies remain valid.
	for _, cfg := range []*ZoneTransferConfig{
		{UpdateForwarding: &UpdateForwardingPolicy{Enabled: false}},
		{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, AllowCIDRs: []string{"192.0.2.0/24"}}},
		{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, RequireTSIG: true}},
	} {
		if err := ValidateTransferConfig(ZoneKindSecondary, cfg); err != nil {
			t.Fatalf("valid update_forwarding rejected: %v", err)
		}
	}
}
