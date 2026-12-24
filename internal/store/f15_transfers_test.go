package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF15MonotonicSerialIXFRDiffsAndRetentionPurge(t *testing.T) {
	ctx := context.Background()
	srv := newServer(t)
	srv.clock = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	z := name("xfr.example.")
	if _, err := srv.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("xfr.example.", rr("xfr.example.", "www", dns.TypeA, "198.51.100.1")),
	}); err != nil {
		t.Fatalf("create zone: %v", err)
	}
	s1 := srv.ZoneSerial(z)
	if s1 == 0 {
		t.Fatal("initial serial is 0")
	}

	// Two edits within the EXACT same second must strictly increment serial by +1 each!
	if _, err := srv.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("xfr.example.", "a1", dns.TypeA, "198.51.100.2")},
	}); err != nil {
		t.Fatalf("edit 1: %v", err)
	}
	s2 := srv.ZoneSerial(z)
	if s2 != s1+1 {
		t.Fatalf("same-second edit 1 serial = %d, want %d", s2, s1+1)
	}

	if _, err := srv.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("xfr.example.", "a2", dns.TypeA, "198.51.100.3")},
	}); err != nil {
		t.Fatalf("edit 2: %v", err)
	}
	s3 := srv.ZoneSerial(z)
	if s3 != s2+1 {
		t.Fatalf("same-second edit 2 serial = %d, want %d", s3, s2+1)
	}
	// Update an existing RRset (a1) and delete a2 to exercise modify & remove IXFR diff paths.
	a1Item, err := srv.Item(ctx, RRsetKey(z, name("a1.xfr.example."), dns.TypeA))
	if err != nil {
		t.Fatalf("get a1: %v", err)
	}
	a2Item, err := srv.Item(ctx, RRsetKey(z, name("a2.xfr.example."), dns.TypeA))
	if err != nil {
		t.Fatalf("get a2: %v", err)
	}
	a1Mod := rr("xfr.example.", "a1", dns.TypeA, "198.51.100.99")
	a1Mod.Base = a1Item.Version
	if _, err := srv.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{a1Mod, {Key: a2Item.Key, Base: a2Item.Version}},
	}); err != nil {
		t.Fatalf("edit 3 modify+delete: %v", err)
	}
	s4 := srv.ZoneSerial(z)
	if s4 != s3+1 {
		t.Fatalf("edit 3 serial = %d, want %d", s4, s3+1)
	}
	if srv.ZoneSerial(name("missing.example.")) != 0 {
		t.Fatal("ZoneSerial of missing zone should be 0")
	}
	if b, err := encodeDiffRRsets(nil); err != nil || string(b) != "[]" {
		t.Fatalf("encodeDiffRRsets(nil) = (%q, %v)", b, err)
	}
	if dec, err := decodeDiffRRsets(nil); err != nil || dec != nil {
		t.Fatalf("decodeDiffRRsets(nil) = (%v, %v)", dec, err)
	}

	// IXFR diffs from s1 must cover s1 -> s2 -> s3 -> s4 continuously.
	diffs, ok, err := srv.IXFRDiffs(ctx, z, s1)
	if err != nil || !ok || len(diffs) != 3 {
		t.Fatalf("IXFRDiffs(%d) = (len=%d, ok=%v, err=%v), want 3 continuous diffs", s1, len(diffs), ok, err)
	}
	if diffs[0].FromSerial != s1 || diffs[0].ToSerial != s2 || diffs[1].FromSerial != s2 || diffs[1].ToSerial != s3 || diffs[2].ToSerial != s4 {
		t.Fatalf("unexpected diff chain: %+v", diffs)
	}
	cnt, oldest, newest, err := srv.IXFRHistorySummary(ctx, z)
	if err != nil || cnt != 3 || oldest != s1 || newest != s4 {
		t.Fatalf("IXFRHistorySummary = (%d, %d, %d, %v)", cnt, oldest, newest, err)
	}
	// Unknown serial returns continuous=false (triggers AXFR fallback).
	if _, ok, err := srv.IXFRDiffs(ctx, z, s1-100); err != nil || ok {
		t.Fatalf("unknown serial IXFRDiffs = (ok=%v, err=%v), want false", ok, err)
	}

	// Retention purge (specs/004, specs/019):
	// Default SOA has Refresh=3600, Retry=600 -> Refresh+Retry+300 = 4500s < 24h (IXFRMin).
	// Before 24h, diffs are preserved.
	srv.clock = srv.clock.Add(23 * time.Hour)
	rep, err := srv.Purge(ctx, RetentionOptions{IXFRMin: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Purge before 24h: %v", err)
	}
	if rep.IXFRDiffs != 0 {
		t.Fatalf("IXFRDiffs purged too early: %d", rep.IXFRDiffs)
	}
	// After 24h + 1m, all 3 diffs are purged!
	srv.clock = srv.clock.Add(2 * time.Hour)
	rep, err = srv.Purge(ctx, RetentionOptions{IXFRMin: 24 * time.Hour})
	if err != nil {
		t.Fatalf("Purge after 24h: %v", err)
	}
	if rep.IXFRDiffs != 3 {
		t.Fatalf("IXFRDiffs purged = %d, want 3", rep.IXFRDiffs)
	}
	if _, ok, _ := srv.IXFRDiffs(ctx, z, s1); ok {
		t.Fatal("expected IXFR diffs gone after retention purge")
	}
}

func TestF15SecondaryZoneAndCatalogProducerStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	z := name("sec.example.")
	zd := ZoneData{
		Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{
			Primaries:        []PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}},
			AllowNotify:      []NotifyACLRule{{CIDRs: []string{"198.51.100.10/32"}}},
			ZoneMDValidation: "enforce",
			MinimumRefresh:   60,
		},
	}
	if err := ValidateTransferConfig(zd.Kind, zd.Transfer); err != nil {
		t.Fatalf("ValidateTransferConfig: %v", err)
	}
	// Creating a secondary zone succeeds without SOA/NS RRsets in item table!
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatalf("create secondary zone: %v", err)
	}

	zi, ok := s.ZoneInfo(ZoneKey(z))
	if !ok || zi.Kind != ZoneKindSecondary || zi.Transfer == nil || len(zi.Transfer.Primaries) != 1 {
		t.Fatalf("ZoneInfo(secondary) = (%+v, %v)", zi, ok)
	}
	// Before initial transfer, zone is "pending" and NOT in served DNS zones.
	snap := s.ServedSnapshot()
	if snap.Zones.Find(z, dns.TypeSOA) != nil {
		t.Fatal("pending secondary zone should not be in ServedSnapshot.Zones yet")
	}
	if _, st, ok := snap.SecondaryStatusFor(name("www.sec.example.")); !ok || st.State != "pending" {
		t.Fatalf("SecondaryStatusFor(pending) = (%+v, %v), want pending", st, ok)
	}

	// Save transferred secondary RRsets locally.
	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.sec.example. hostmaster.sec.example. 42 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.sec.example."}, z)
	www, _ := dns.ParseRRset(name("www.sec.example."), dns.TypeA, 300, []string{"203.0.113.55"}, z)
	exp := time.Now().UTC().Add(24 * time.Hour)
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone:         z,
		Serial:       42,
		State:        "active",
		LastRefresh:  time.Now().UTC(),
		ExpireAt:     exp,
		ZoneMDStatus: "valid",
	}, []dns.RRset{soa, ns, www}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}
	if s.Zones().Find(name("www.sec.example."), dns.TypeA) == nil {
		t.Fatal("active secondary zone should be served from memory")
	}
	if s.ZoneSerial(z) != 42 {
		t.Fatalf("secondary serial = %d, want 42", s.ZoneSerial(z))
	}

	// Verify persistence across reopen (local tables).
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if s2.Zones().Find(name("www.sec.example."), dns.TypeA) == nil {
		t.Fatal("reopened active secondary zone should be served from memory")
	}
	st2, found, err := s2.SecondaryState(ctx, z)
	if err != nil || !found || st2.Serial != 42 || st2.State != "active" {
		t.Fatalf("reopened SecondaryState = (%+v, %v, %v)", st2, found, err)
	}

	// Mark expired -> no longer served in Zones, SecondaryStatusFor reports expired.
	st2.State = "expired"
	if err := s2.SaveSecondaryStateOnly(ctx, st2); err != nil {
		t.Fatalf("SaveSecondaryStateOnly: %v", err)
	}
	if s2.Zones().Find(z, dns.TypeSOA) != nil {
		t.Fatal("expired secondary zone must not be in served Zones")
	}
	if _, stExp, ok := s2.ServedSnapshot().SecondaryStatusFor(z); !ok || stExp.State != "expired" {
		t.Fatalf("SecondaryStatusFor(expired) = (%+v, %v)", stExp, ok)
	}

	// Verify DeleteLocalSecondary, SecondaryRRsets, SetZoneTransferConfig and IsCatalog.
	rrsets, err := s2.SecondaryRRsets(ctx, z)
	if err != nil || len(rrsets) != 3 {
		t.Fatalf("SecondaryRRsets = (len=%d, err=%v), want 3", len(rrsets), err)
	}
	if !ZoneKindCatalog.IsCatalog() || !ZoneKindSecondaryCatalog.IsCatalog() || ZoneKindPrimary.IsCatalog() {
		t.Fatal("IsCatalog mismatch")
	}
	zi2, _ := s2.ZoneInfo(ZoneKey(z))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z),
		Base: zi2.Version,
		Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{
			Primaries:        []PrimaryEndpoint{{Address: "198.51.100.11", Port: 853, Transport: "dot"}},
			ZoneMDValidation: "warn",
			MinimumRefresh:   120,
		},
		Author: "admin",
		Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig: %v", err)
	}
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{Zone: RRsetKey(z, z, dns.TypeA), Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetZoneTransferConfig on RRset key should fail")
	}
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{Zone: Key{Kind: KindZone, Zone: z, View: "eu"}, Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetZoneTransferConfig on named view should fail")
	}
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{Zone: ZoneKey(name("missing.example.")), Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetZoneTransferConfig on missing zone should fail")
	}
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z), Author: "admin", Source: SourceAPI,
		Allowed: func(context.Context) error { return ErrNotFound },
	}); err == nil {
		t.Fatal("SetZoneTransferConfig with failing Allowed should fail")
	}
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z), Kind: "bogus", Author: "admin", Source: SourceAPI,
	}); err == nil {
		t.Fatal("SetZoneTransferConfig with invalid kind should fail")
	}
	if err := s2.SaveSecondaryStateOnly(ctx, SecondaryState{Zone: name("unknown.example.")}); err != nil {
		t.Fatalf("SaveSecondaryStateOnly unknown: %v", err)
	}
	if err := s2.DeleteLocalSecondary(ctx, z); err != nil {
		t.Fatalf("DeleteLocalSecondary: %v", err)
	}
	if _, found, err := s2.SecondaryState(ctx, z); err != nil || found {
		t.Fatalf("SecondaryState after delete = (%v, %v), want false", found, err)
	}

	// Catalog Producer zone (RFC 9432 v2).
	cat := name("cat.example.")
	catZD := ZoneData{Kind: ZoneKindCatalog}
	catSets, err := BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets: %v", err)
	}
	catItems := []EditItem{{Key: ZoneKey(cat), Value: Value{Data: EncodeZoneData(catZD)}}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(cat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	if _, err := s2.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: catItems}); err != nil {
		t.Fatalf("create catalog zone: %v", err)
	}
	catInfo, _ := s2.ZoneInfo(ZoneKey(cat))
	coo := "newcat.example."
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone:    ZoneKey(cat),
		Base:    catInfo.Version,
		Members: []CatalogMember{{Zone: "member1.example", Group: "eu"}, {Zone: "member2.example"}},
		COO:     &coo,
		Author:  "admin",
		Source:  SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers: %v", err)
	}
	catInfo2, _ := s2.ZoneInfo(ZoneKey(cat))
	if len(catInfo2.CatalogMembers) != 2 || catInfo2.CatalogCOO != "newcat.example." {
		t.Fatalf("catalog info after update = %+v", catInfo2)
	}
	// Update catalog removing member2 and clearing COO (exercises existing RRset deletion & update paths).
	emptyCOO := ""
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone:    ZoneKey(cat),
		Base:    catInfo2.Version,
		Members: []CatalogMember{{Zone: "member1.example", Group: "us"}},
		COO:     &emptyCOO,
		Author:  "admin",
		Source:  SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers shrink: %v", err)
	}
	// Error paths for SetCatalogMembers & BuildCatalogRRsets.
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{Zone: Key{Kind: KindZone, Zone: cat, View: "eu"}, Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetCatalogMembers on view should fail")
	}
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{Zone: ZoneKey(name("missing.example.")), Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetCatalogMembers on missing zone should fail")
	}
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{Zone: ZoneKey(z), Author: "admin", Source: SourceAPI}); err == nil {
		t.Fatal("SetCatalogMembers on non-catalog zone should fail")
	}
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Author: "admin", Source: SourceAPI,
		Allowed: func(context.Context) error { return ErrNotFound },
	}); err == nil {
		t.Fatal("SetCatalogMembers with failing Allowed should fail")
	}
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Members: []CatalogMember{{Zone: "."}}, Author: "admin", Source: SourceAPI,
	}); err == nil {
		t.Fatal("SetCatalogMembers with root member should fail")
	}
	catInfoBase, _ := s2.ZoneInfo(ZoneKey(cat))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(cat), Base: catInfoBase.Version, Kind: ZoneKindPrimary, Transfer: nil, Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig back to primary: %v", err)
	}
	catInfoBase2, _ := s2.ZoneInfo(ZoneKey(cat))
	if _, err := s2.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(cat), Base: catInfoBase2.Version, Kind: ZoneKindCatalog, Transfer: nil, Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig back to catalog: %v", err)
	}
	// Exercise rrsetEqual inequality paths (len & rdata mismatch) and helper error branches.
	aSet1, _ := dns.ParseRRset(name("a.example."), dns.TypeA, 300, []string{"192.0.2.1"}, name("example."))
	aSet2, _ := dns.ParseRRset(name("a.example."), dns.TypeA, 300, []string{"192.0.2.2"}, name("example."))
	aSet3, _ := dns.ParseRRset(name("a.example."), dns.TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, name("example."))
	if rrsetEqual(aSet1, aSet2) || rrsetEqual(aSet1, aSet3) || !rrsetEqual(aSet1, aSet1) {
		t.Fatal("rrsetEqual mismatch")
	}
	if _, err := decodeDiffRRsets([]byte("not-json")); err == nil {
		t.Fatal("invalid JSON decodeDiffRRsets should fail")
	}
	if _, err := decodeDiffRRsets([]byte(`[{"o":"bad..name","t":1,"l":60,"d":[]}]`)); err == nil {
		t.Fatal("invalid owner decodeDiffRRsets should fail")
	}
	if err := recordIXFRDiff(nil, name("x.example."), nil, nil, nil, 1, 1, 0); err != nil {
		t.Fatalf("recordIXFRDiff nil/equal serial = %v", err)
	}
	if _, err := BuildCatalogRRsets(cat, []CatalogMember{{UniqueID: "bad..id", Zone: "x.example"}}, "", "", ""); err == nil {
		t.Fatal("invalid unique-id label should fail")
	}
	if err := s2.SaveSecondaryZone(ctx, SecondaryState{Zone: name("missing-sec.example.")}, nil); err != nil {
		t.Fatalf("SaveSecondaryZone empty sets on unknown zone: %v", err)
	}
	if _, err := s2.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone:    ZoneKey(cat),
		Members: []CatalogMember{{Zone: "m1.example"}, {Zone: "m1.example"}},
		Author:  "admin",
		Source:  SourceAPI,
	}); err == nil {
		t.Fatal("SetCatalogMembers duplicate should fail")
	}
	if _, err := BuildCatalogRRsets(cat, []CatalogMember{{Zone: "dup.example"}, {Zone: "dup.example"}}, "", "", ""); err == nil {
		t.Fatal("duplicate member should fail")
	}
	if _, err := BuildCatalogRRsets(cat, []CatalogMember{{UniqueID: "id1", Zone: "a.example"}, {UniqueID: "id1", Zone: "b.example"}}, "", "", ""); err == nil {
		t.Fatal("duplicate unique_id should fail")
	}
	if _, err := BuildCatalogRRsets(cat, nil, "bad..coo", "", ""); err == nil {
		t.Fatal("invalid coo should fail")
	}
	if _, err := BuildCatalogRRsets(cat, []CatalogMember{{Zone: "."}}, "", "", ""); err == nil {
		t.Fatal("root member zone should fail")
	}

	// Delete catalog zone to cover deleteLocalSerialAndDiffs.
	catInfo3, _ := s2.ZoneInfo(ZoneKey(cat))
	if _, err := s2.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(cat), Base: catInfo3.Version}},
	}); err != nil {
		t.Fatalf("delete catalog zone: %v", err)
	}

	// Transfer config validation error paths.
	badConfigs := []struct {
		kind ZoneKind
		cfg  *ZoneTransferConfig
	}{
		{"invalid", nil},
		{ZoneKindPrimary, &ZoneTransferConfig{AllowTransfer: []TransferACLRule{{}}}},
		{ZoneKindPrimary, &ZoneTransferConfig{AllowTransfer: []TransferACLRule{{CIDRs: []string{"bad"}}}}},
		{ZoneKindPrimary, &ZoneTransferConfig{AllowTransfer: []TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}, Transports: []string{"udp"}}}}},
		{ZoneKindPrimary, &ZoneTransferConfig{AlsoNotify: []NotifyTarget{{Address: ""}}}},
		{ZoneKindPrimary, &ZoneTransferConfig{AlsoNotify: []NotifyTarget{{Address: "192.0.2.1", Transport: "http"}}}},
		{ZoneKindSecondary, &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: ""}}}},
		{ZoneKindSecondary, &ZoneTransferConfig{Primaries: []PrimaryEndpoint{{Address: "192.0.2.1", Transport: "udp"}}}},
		{ZoneKindSecondary, &ZoneTransferConfig{AllowNotify: []NotifyACLRule{{CIDRs: []string{"bad"}}}}},
		{ZoneKindSecondary, &ZoneTransferConfig{ZoneMDValidation: "strict"}},
		{ZoneKindSecondary, &ZoneTransferConfig{MinimumRefresh: -1}},
		{ZoneKindSecondary, &ZoneTransferConfig{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, AllowCIDRs: []string{"bad"}}}},
		{ZoneKindSecondary, &ZoneTransferConfig{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, Transport: "udp"}}},
	}
	for i, bc := range badConfigs {
		if err := ValidateTransferConfig(bc.kind, bc.cfg); err == nil {
			b, merr := json.Marshal(bc.cfg)
			if merr != nil {
				t.Fatal(merr)
			}
			t.Errorf("badConfigs[%d] (%s %s) unexpectedly passed", i, bc.kind, string(b))
		}
	}
}
