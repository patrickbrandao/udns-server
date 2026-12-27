package store

import (
	"context"
	"encoding/json"
	"errors"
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
	if err := s2.SaveSecondaryStateOnly(ctx, SecondaryState{Zone: name("unknown.example.")}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryStateOnly unknown: got %v, want ErrStaleSecondary", err)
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
	if err := s2.SaveSecondaryZone(ctx, SecondaryState{Zone: name("missing-sec.example.")}, nil); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone empty sets on unknown zone: got %v, want ErrStaleSecondary", err)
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
		{ZoneKindSecondary, &ZoneTransferConfig{UpdateForwarding: &UpdateForwardingPolicy{Enabled: true, RequireTSIG: true, Transport: "udp"}}},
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

func TestF15SecondaryStateDoesNotReadRRsets(t *testing.T) {
	ctx := context.Background()
	s := newServer(t)
	z := name("sec-o1.example.")
	zd := ZoneData{
		Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{
			Primaries: []PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}},
		},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatalf("create secondary zone: %v", err)
	}
	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.sec-o1.example. hostmaster.sec-o1.example. 77 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.sec-o1.example."}, z)
	www, _ := dns.ParseRRset(name("www.sec-o1.example."), dns.TypeA, 300, []string{"203.0.113.77"}, z)
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	want := SecondaryState{
		Zone:         z,
		Serial:       77,
		State:        "active",
		LastRefresh:  now,
		LastAttempt:  now,
		NextRefresh:  now.Add(time.Hour),
		ExpireAt:     now.Add(24 * time.Hour),
		ZoneMDStatus: "valid",
	}
	if err := s.SaveSecondaryZone(ctx, want, []dns.RRset{soa, ns, www}); err != nil {
		t.Fatalf("SaveSecondaryZone: %v", err)
	}

	// Inject a corrupted JSON rdata row into local_secondary_rrset for the same zone.
	// Any read of local_secondary_rrset will fail to decode it.
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec(`
			INSERT INTO local_secondary_rrset (zone, owner, rrtype, ttl, rdata)
			VALUES (?, ?, ?, ?, ?)
		`, nameKey(z), []byte("corrupt.sec-o1.example."), int64(dns.TypeTXT), int64(300), []byte("{corrupt-json"))
		return err
	}); err != nil {
		t.Fatalf("inject corrupt rrset row: %v", err)
	}

	// Confirm SecondaryRRsets fails when reading the corrupted row.
	if sets, err := s.SecondaryRRsets(ctx, z); err == nil {
		t.Fatalf("SecondaryRRsets unexpectedly succeeded with corrupt row: got %d sets", len(sets))
	}

	// SecondaryState MUST read only local_secondary_state (O(1)) and succeed cleanly.
	got, found, err := s.SecondaryState(ctx, z)
	if err != nil || !found {
		t.Fatalf("SecondaryState with corrupt local_secondary_rrset = (%+v, %v, %v), want found=true err=nil", got, found, err)
	}
	if got.Serial != want.Serial || got.State != want.State || got.ZoneMDStatus != want.ZoneMDStatus ||
		!got.LastRefresh.Equal(want.LastRefresh) || !got.NextRefresh.Equal(want.NextRefresh) || !got.ExpireAt.Equal(want.ExpireAt) {
		t.Fatalf("SecondaryState mismatch: got %+v, want %+v", got, want)
	}

	// Unknown zone returns (nil, nil) from SecondaryRRsets and (zero, false, nil) from SecondaryState.
	if sets, err := s.SecondaryRRsets(ctx, name("absent.example.")); err != nil || sets != nil {
		t.Fatalf("SecondaryRRsets(absent) = (%v, %v), want (nil, nil)", sets, err)
	}
	if _, found, err := s.SecondaryState(ctx, name("absent.example.")); err != nil || found {
		t.Fatalf("SecondaryState(absent) = (found=%v, err=%v), want (false, nil)", found, err)
	}

	// DeleteLocalSecondary removes both local_secondary_state and local_secondary_rrset (including the corrupt row).
	if err := s.DeleteLocalSecondary(ctx, z); err != nil {
		t.Fatalf("DeleteLocalSecondary: %v", err)
	}
	if _, found, err := s.SecondaryState(ctx, z); err != nil || found {
		t.Fatalf("SecondaryState after delete = (found=%v, err=%v), want (false, nil)", found, err)
	}
	if sets, err := s.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
		t.Fatalf("SecondaryRRsets after delete = (len=%d, err=%v), want (0, nil)", len(sets), err)
	}
}

func TestF15SaveSecondaryZoneBuiltReusesZone(t *testing.T) {
	ctx := context.Background()
	s := newServer(t)
	z := name("sec-built.example.")
	zd := ZoneData{
		Kind: ZoneKindSecondary,
		Transfer: &ZoneTransferConfig{
			Primaries: []PrimaryEndpoint{{Address: "198.51.100.20", Port: 53, Transport: "tcp"}},
		},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}}},
	}); err != nil {
		t.Fatalf("create secondary zone: %v", err)
	}

	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.sec-built.example. hostmaster.sec-built.example. 42 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.sec-built.example."}, z)
	sets := []dns.RRset{soa, ns}
	built, _ := dns.NewZone(z, sets)
	if built == nil {
		t.Fatal("dns.NewZone returned nil")
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	st := SecondaryState{
		Zone:        z,
		Serial:      42,
		State:       "active",
		LastRefresh: now,
		LastAttempt: now,
		NextRefresh: now.Add(time.Hour),
		ExpireAt:    now.Add(24 * time.Hour),
	}
	if err := s.SaveSecondaryZoneBuilt(ctx, st, sets, built); err != nil {
		t.Fatalf("SaveSecondaryZoneBuilt: %v", err)
	}

	gotZone, _ := s.ZoneViews(z)
	if gotZone != built {
		t.Fatalf("SaveSecondaryZoneBuilt rebuilt *dns.Zone instead of reusing pre-built instance (got %p, want %p)", gotZone, built)
	}
	if s.ZoneSerial(z) != 42 {
		t.Fatalf("ZoneSerial = %d, want 42", s.ZoneSerial(z))
	}

	// Passing nil built still constructs and swaps a valid zone from sets.
	st.Serial = 43
	if err := s.SaveSecondaryZoneBuilt(ctx, st, sets, nil); err != nil {
		t.Fatalf("SaveSecondaryZoneBuilt(nil): %v", err)
	}
	gotZone2, _ := s.ZoneViews(z)
	if gotZone2 == nil || gotZone2 == built {
		t.Fatalf("SaveSecondaryZoneBuilt(nil) did not build a fresh zone: got %p", gotZone2)
	}

	// Empty sets clears served zone even if a non-nil built pointer was passed.
	if err := s.SaveSecondaryZoneBuilt(ctx, SecondaryState{Zone: z, State: "pending"}, nil, built); err != nil {
		t.Fatalf("SaveSecondaryZoneBuilt(empty): %v", err)
	}
	if served := s.Zones().Find(z, dns.TypeSOA); served != nil {
		t.Fatalf("expected nil served zone after empty sets save, got %v", served)
	}
}

func TestAudit053ZoneKindEnforcementStore(t *testing.T) {
	ctx := context.Background()
	s := newServer(t)

	// 1. Seed a primary target zone, a catalog producer, a secondary, a secondary_catalog, and a catalog reverse zone.
	prim := name("prim053.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("prim053.example.", rr("prim053.example.", "www", dns.TypeA, "192.0.2.10")),
	}); err != nil {
		t.Fatalf("create primary zone: %v", err)
	}

	cat := name("cat053.example.")
	catSets, err := BuildCatalogRRsets(cat, []CatalogMember{{Zone: "m1.example", Group: "eu"}}, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets: %v", err)
	}
	catItems := []EditItem{{
		Key:   ZoneKey(cat),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog, CatalogMembers: []CatalogMember{{UniqueID: CatalogMemberID(name("m1.example.")), Zone: "m1.example", Group: "eu"}}})},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(cat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	catCreateRes, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: catItems})
	if err != nil {
		t.Fatalf("create catalog zone: %v", err)
	}

	catRev := name("2.0.192.in-addr.arpa.")
	catRevSets, err := BuildCatalogRRsets(catRev, nil, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets rev: %v", err)
	}
	catRevItems := []EditItem{{
		Key:   ZoneKey(catRev),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})},
	}}
	for _, cs := range catRevSets {
		cp := cs
		catRevItems = append(catRevItems, EditItem{Key: RRsetKey(catRev, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: catRevItems}); err != nil {
		t.Fatalf("create catalog reverse zone: %v", err)
	}

	sec := name("sec053.example.")
	secCat := name("seccat053.example.")
	ep := []PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(sec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary, Transfer: &ZoneTransferConfig{Primaries: ep}})}},
			{Key: ZoneKey(secCat), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog, Transfer: &ZoneTransferConfig{Primaries: ep}})}},
		},
	}); err != nil {
		t.Fatalf("create secondary zones: %v", err)
	}

	nonPrimaries := []struct {
		name dns.Name
		kind ZoneKind
	}{
		{cat, ZoneKindCatalog},
		{sec, ZoneKindSecondary},
		{secCat, ZoneKindSecondaryCatalog},
	}

	// 2. Store.ChangeDNSSEC rejects EnableDNSSEC, Store.SetZoneOptions rejects routing fields (while allowing non-routing),
	//    Store.Restore/PreviewRestore and Store.CommitRRsets reject with ErrZoneReadOnly, and SecureZone exposes Kind.
	aliasTarget := "prim053.example"
	autoPTR := &AutoPTRConfig{Enabled: true, Suffix: "isp.example", Prefix: "h-", Separator: "-", TTL: 300}
	for _, tc := range nonPrimaries {
		sz, err := s.SecureZone(ZoneKey(tc.name))
		if err != nil {
			t.Fatalf("SecureZone(%s): %v", tc.name, err)
		}
		if sz.Kind != tc.kind {
			t.Fatalf("SecureZone(%s).Kind = %q, want %q", tc.name, sz.Kind, tc.kind)
		}

		d, err := s.DNSSEC(ZoneKey(tc.name))
		if err != nil {
			t.Fatalf("DNSSEC(%s): %v", tc.name, err)
		}
		if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name), Base: d.Version,
			Action: EnableDNSSEC,
			NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub"), Private: Private("priv")},
		}); !errors.Is(err, ErrDNSSECState) {
			t.Fatalf("ChangeDNSSEC(Enable, %s) err = %v, want ErrDNSSECState", tc.kind, err)
		}

		zi, _ := s.ZoneInfo(ZoneKey(tc.name))
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name), Base: zi.Version,
			SetAliasOf: true, AliasOf: &aliasTarget,
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SetZoneOptions(alias_of, %s) err = %v, want ErrInvalidInput", tc.kind, err)
		}
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name), Base: zi.Version,
			SetTemplate: true, Template: &aliasTarget,
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SetZoneOptions(template, %s) err = %v, want ErrInvalidInput", tc.kind, err)
		}

		// Non-routing options (disabled, confine_to_zone, report_channel) MUST remain allowed.
		confine := true
		rc := "agent.example"
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name), Base: zi.Version,
			SetDisabled: true, Disabled: true,
			SetConfine: true, ConfineToZone: &confine,
			SetReportChannel: true, ReportChannel: &rc,
		}); err != nil {
			t.Fatalf("SetZoneOptions(non-routing, %s) failed: %v", tc.kind, err)
		}
		ziAfter, _ := s.ZoneInfo(ZoneKey(tc.name))
		if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name), Base: ziAfter.Version,
			SetDisabled: true, Disabled: false,
		}); err != nil {
			t.Fatalf("re-enable %s failed: %v", tc.kind, err)
		}

		// Store.PreviewRestore and Store.Restore reject non-primary zones with ErrZoneReadOnly.
		ziCur, _ := s.ZoneInfo(ZoneKey(tc.name))
		if _, err := s.PreviewRestore(ctx, Restore{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name),
			Scope: RestoreBatch, Batch: catCreateRes.Version,
		}); !errors.Is(err, ErrZoneReadOnly) {
			t.Fatalf("PreviewRestore(%s) err = %v, want ErrZoneReadOnly", tc.kind, err)
		}
		if _, err := s.Restore(ctx, Restore{
			Author: "admin", Source: SourceAPI, Zone: ZoneKey(tc.name),
			Scope: RestoreBatch, Batch: catCreateRes.Version, Newest: ziCur.Newest,
		}); !errors.Is(err, ErrZoneReadOnly) {
			t.Fatalf("Restore(%s) err = %v, want ErrZoneReadOnly", tc.kind, err)
		}

		// Store.CommitRRsets rejects direct RRset edits on non-primary zones with ErrZoneReadOnly.
		txtSet, _ := dns.ParseRRset(name("bad."+tc.name.String()), dns.TypeTXT, 300, []string{`"nope"`}, tc.name)
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(tc.name, txtSet.Name, dns.TypeTXT), Value: Value{RRset: &txtSet}},
		}}, nil, nil); !errors.Is(err, ErrZoneReadOnly) {
			t.Fatalf("CommitRRsets(%s) err = %v, want ErrZoneReadOnly", tc.kind, err)
		}
	}

	// Auto-PTR on reverse catalog zone MUST be rejected with ErrInvalidInput.
	catRevInfo, _ := s.ZoneInfo(ZoneKey(catRev))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(catRev), Base: catRevInfo.Version,
		SetAutoPTR: true, AutoPTR: autoPTR,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SetZoneOptions(auto_ptr, catalog reverse) err = %v, want ErrInvalidInput", err)
	}

	// sync_ptr on a primary A record MUST NOT write PTR into a catalog reverse zone!
	aSet, _ := dns.ParseRRset(name("sync.prim053.example."), dns.TypeA, 300, []string{"192.0.2.55"}, prim)
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(prim, aSet.Name, dns.TypeA), Value: Value{RRset: &aSet}},
		Meta:     &RRsetMetaPatch{SyncPTR: true},
	}}, nil, nil); err != nil {
		t.Fatalf("CommitRRsets(sync_ptr): %v", err)
	}
	if _, err := s.Item(ctx, RRsetKey(catRev, name("55.2.0.192.in-addr.arpa."), dns.TypePTR)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sync_ptr unexpectedly wrote PTR into catalog reverse zone: err=%v", err)
	}

	// 3. Legacy non-primary zone with pre-existing DNSSEC keys:
	//    - signZone and Resign skip signing it (never invoke Signer for catalog zones)
	//    - ChangeDNSSEC blocks RollDNSSECKey and SetDenial, while allowing DisableDNSSEC -> ConfirmDSRemoved -> FinishDNSSEC cleanup!
	legacy := name("legacy-cat053.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("legacy-cat053.example."),
	}); err != nil {
		t.Fatalf("create legacy primary zone: %v", err)
	}
	ld, _ := s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("legacy-pub"), Private: Private("legacy-priv")},
	}); err != nil {
		t.Fatalf("enable DNSSEC while primary: %v", err)
	}
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: ConfirmDS,
	}); err != nil {
		t.Fatalf("confirm DS while primary: %v", err)
	}

	// Install a tracking Signer before transitioning legacy to ZoneKindCatalog.
	signedZones := map[dns.Name]int{}
	if _, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		signedZones[z.Key.Zone]++
		return z.Zone, nil
	}); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}
	if signedZones[legacy] == 0 {
		t.Fatal("expected primary legacy zone to be signed initially")
	}

	// Transition legacy zone to ZoneKindCatalog (simulating a pre-fix legacy signed catalog zone).
	lInfo, _ := s.ZoneInfo(ZoneKey(legacy))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: lInfo.Version,
		Kind: ZoneKindCatalog,
	}); err != nil {
		t.Fatalf("transition legacy to catalog: %v", err)
	}
	callsBefore := signedZones[legacy]
	if _, err := s.Resign(ctx, ZoneKey(legacy)); err != nil {
		t.Fatalf("Resign(legacy catalog): %v", err)
	}
	if signedZones[legacy] != callsBefore {
		t.Fatalf("Resign unexpectedly signed catalog zone: calls %d -> %d", callsBefore, signedZones[legacy])
	}

	// SecureZones exposes Kind == ZoneKindCatalog for the legacy zone.
	foundLegacy := false
	for _, sz := range s.SecureZones() {
		if sz.Key.Zone.Equal(legacy) {
			foundLegacy = true
			if sz.Kind != ZoneKindCatalog {
				t.Fatalf("SecureZones legacy Kind = %q, want catalog", sz.Kind)
			}
		}
	}
	if !foundLegacy {
		t.Fatal("expected legacy zone with keys in SecureZones()")
	}

	// ConfirmDS MUST be blocked on a legacy awaiting_ds catalog zone too (cannot activate DNSSEC on non-primary).
	legacyAwait := name("legacy-await053.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("legacy-await053.example."),
	}); err != nil {
		t.Fatalf("create legacy-await primary zone: %v", err)
	}
	lad, _ := s.DNSSEC(ZoneKey(legacyAwait))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacyAwait), Base: lad.Version,
		Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("await-pub"), Private: Private("await-priv")},
	}); err != nil {
		t.Fatalf("enable DNSSEC on legacyAwait while primary: %v", err)
	}
	laInfo, _ := s.ZoneInfo(ZoneKey(legacyAwait))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacyAwait), Base: laInfo.Version,
		Kind: ZoneKindCatalog,
	}); err != nil {
		t.Fatalf("transition legacyAwait to catalog: %v", err)
	}
	lad, _ = s.DNSSEC(ZoneKey(legacyAwait))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacyAwait), Base: lad.Version,
		Action: ConfirmDS,
	}); !errors.Is(err, ErrDNSSECState) {
		t.Fatalf("ChangeDNSSEC(ConfirmDS, legacy awaiting_ds catalog) err = %v, want ErrDNSSECState", err)
	}

	// RollDNSSECKey and SetDenial MUST be blocked on the legacy catalog zone.
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: RollDNSSECKey,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("roll-pub"), Private: Private("roll-priv")},
	}); !errors.Is(err, ErrDNSSECState) {
		t.Fatalf("ChangeDNSSEC(Roll, legacy catalog) err = %v, want ErrDNSSECState", err)
	}
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: SetDenial, Denial: DenialNSEC,
	}); !errors.Is(err, ErrDNSSECState) {
		t.Fatalf("ChangeDNSSEC(SetDenial, legacy catalog) err = %v, want ErrDNSSECState", err)
	}

	// Cleanup actions (DisableDNSSEC -> CancelDNSSEC -> DisableDNSSEC -> ConfirmDSRemoved -> FinishDNSSEC) MUST succeed!
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: DisableDNSSEC,
	}); err != nil {
		t.Fatalf("DisableDNSSEC on legacy catalog: %v", err)
	}
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: CancelDNSSEC,
	}); err != nil {
		t.Fatalf("CancelDNSSEC on legacy catalog: %v", err)
	}
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: DisableDNSSEC,
	}); err != nil {
		t.Fatalf("DisableDNSSEC (2nd) on legacy catalog: %v", err)
	}
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: ConfirmDSRemoved, DSTTL: 60,
	}); err != nil {
		t.Fatalf("ConfirmDSRemoved on legacy catalog: %v", err)
	}
	ld, _ = s.DNSSEC(ZoneKey(legacy))
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(legacy), Base: ld.Version,
		Action: FinishDNSSEC,
	}); err != nil {
		t.Fatalf("FinishDNSSEC on legacy catalog: %v", err)
	}
	if ldAfter, _ := s.DNSSEC(ZoneKey(legacy)); ldAfter.State != DNSSECUnsigned || len(ldAfter.Keys) != 0 {
		t.Fatalf("legacy catalog DNSSEC after cleanup = (%s, %d keys), want unsigned/0", ldAfter.State, len(ldAfter.Keys))
	}
}

func isRandomCatalogUID(uid string) bool {
	if len(uid) != 17 || uid[0] != 'm' {
		return false
	}
	for i := 1; i < len(uid); i++ {
		c := uid[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func TestAudit065CatalogSnapshotSeparationAndRandomMemberID(t *testing.T) {
	ctx := context.Background()

	// Zero-value ServedSnapshot is safe and returns nil/empty.
	if (ServedSnapshot{}).CatalogZone(name("cat065.example.")) != nil {
		t.Fatal("zero ServedSnapshot.CatalogZone returned non-nil")
	}
	for range (ServedSnapshot{}).AllCatalogZones() {
		t.Fatal("zero ServedSnapshot.AllCatalogZones yielded a zone")
	}

	// NewCatalogMemberID produces valid, non-deterministic 64-bit random labels.
	id1 := NewCatalogMemberID()
	id2 := NewCatalogMemberID()
	if !isRandomCatalogUID(id1) || !isRandomCatalogUID(id2) {
		t.Fatalf("NewCatalogMemberID format invalid: %q, %q", id1, id2)
	}
	if id1 == id2 {
		t.Fatalf("NewCatalogMemberID produced identical IDs: %q", id1)
	}

	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	// Create a primary zone alongside a catalog producer zone.
	prim := name("prim065.example.")
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: newZone("prim065.example.", rr("prim065.example.", "www", dns.TypeA, "192.0.2.1")),
	}); err != nil {
		t.Fatalf("create primary zone: %v", err)
	}

	cat := name("cat065.example.")
	catSets, err := BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets: %v", err)
	}
	catItems := []EditItem{{
		Key:   ZoneKey(cat),
		Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(cat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: catItems}); err != nil {
		t.Fatalf("create catalog zone: %v", err)
	}

	// Catalog Producer MUST NOT be in ServedSnapshot.Zones (or Store.Zones()), ONLY in CatalogZone.
	snap := s.ServedSnapshot()
	if snap.Zones.Find(prim, dns.TypeSOA) == nil {
		t.Fatal("primary zone missing from ServedSnapshot.Zones")
	}
	if snap.Zones.Find(cat, dns.TypeSOA) != nil {
		t.Fatal("catalog producer zone unexpectedly present in ServedSnapshot.Zones")
	}
	if s.Zones().Find(cat, dns.TypeSOA) != nil {
		t.Fatal("catalog producer zone unexpectedly present in Store.Zones()")
	}
	if cz := snap.CatalogZone(name("CAT065.EXAMPLE.")); cz == nil || !cz.Name().Equal(cat) {
		t.Fatalf("ServedSnapshot.CatalogZone(cat) = %v, want %s", cz, cat)
	}
	catCount := 0
	for z := range snap.AllCatalogZones() {
		if z.Name().Equal(cat) {
			catCount++
		}
	}
	if catCount != 1 {
		t.Fatalf("AllCatalogZones count = %d, want 1", catCount)
	}

	// Editing an unrelated primary zone (renewal.copies fast path) MUST preserve CatalogZone.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("prim065.example.", "api", dns.TypeA, "192.0.2.2")},
	}); err != nil {
		t.Fatalf("edit primary zone: %v", err)
	}
	snapAfterPrim := s.ServedSnapshot()
	if snapAfterPrim.CatalogZone(cat) == nil {
		t.Fatal("CatalogZone lost after fast-path primary zone edit")
	}
	if snapAfterPrim.Zones.Find(cat, dns.TypeSOA) != nil {
		t.Fatal("catalog zone leaked into Zones after primary edit")
	}

	// SetCatalogMembers generates a random (non-deterministic) unique_id for new members without explicit unique_id,
	// while preserving explicit and already-persisted unique_id values stably.
	catInfo, _ := s.ZoneInfo(ZoneKey(cat))
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat),
		Base: catInfo.Version,
		Members: []CatalogMember{
			{Zone: "rand1.example", Group: "eu"},
			{UniqueID: "explicit065", Zone: "fixed.example", Group: "us"},
		},
		Author: "admin",
		Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers add: %v", err)
	}

	catInfo2, _ := s.ZoneInfo(ZoneKey(cat))
	if len(catInfo2.CatalogMembers) != 2 {
		t.Fatalf("CatalogMembers len = %d, want 2", len(catInfo2.CatalogMembers))
	}
	var randUID, fixedUID string
	for _, m := range catInfo2.CatalogMembers {
		switch m.Zone {
		case "rand1.example":
			randUID = m.UniqueID
		case "fixed.example":
			fixedUID = m.UniqueID
		}
	}
	if !isRandomCatalogUID(randUID) {
		t.Fatalf("generated unique_id = %q, want m + 16 hex chars", randUID)
	}
	if det := CatalogMemberID(name("rand1.example.")); randUID == det {
		t.Fatalf("generated unique_id %q unexpectedly equals deterministic SHA-256 %q", randUID, det)
	}
	if fixedUID != "explicit065" {
		t.Fatalf("explicit unique_id = %q, want explicit065", fixedUID)
	}

	// Verify CatalogZone snapshot reflects the new member PTR while remaining excluded from Zones.
	snapAfterMembers := s.ServedSnapshot()
	if snapAfterMembers.Zones.Find(cat, dns.TypeSOA) != nil {
		t.Fatal("catalog zone leaked into Zones after SetCatalogMembers")
	}
	cz := snapAfterMembers.CatalogZone(cat)
	if cz == nil {
		t.Fatal("CatalogZone missing after SetCatalogMembers")
	}
	if res := cz.Lookup(name(randUID+".zones.cat065.example."), dns.TypePTR); res.Kind != dns.Found {
		t.Fatalf("CatalogZone lookup for %s.zones PTR = %v, want Found", randUID, res.Kind)
	}

	// Updating an existing member's group without re-specifying UniqueID MUST preserve its persisted UniqueID stably.
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat),
		Base: catInfo2.Version,
		Members: []CatalogMember{
			{Zone: "rand1.example", Group: "ap"},
			{Zone: "fixed.example", Group: "eu"},
		},
		Author: "admin",
		Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers group update: %v", err)
	}
	catInfo3, _ := s.ZoneInfo(ZoneKey(cat))
	for _, m := range catInfo3.CatalogMembers {
		if m.Zone == "rand1.example" && (m.UniqueID != randUID || m.Group != "ap") {
			t.Fatalf("persisted random unique_id changed on group update: got %+v, want uid=%q group=ap", m, randUID)
		}
		if m.Zone == "fixed.example" && (m.UniqueID != "explicit065" || m.Group != "eu") {
			t.Fatalf("persisted explicit unique_id changed on group update: got %+v, want uid=explicit065 group=eu", m)
		}
	}

	// Disabling catalog removes it from CatalogZone; re-enabling restores it.
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(cat), Base: catInfo3.Version, SetDisabled: true, Disabled: true,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("disable catalog: %v", err)
	}
	if s.ServedSnapshot().CatalogZone(cat) != nil {
		t.Fatal("disabled catalog zone must not appear in ServedSnapshot.CatalogZone")
	}
	catInfo4, _ := s.ZoneInfo(ZoneKey(cat))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(cat), Base: catInfo4.Version, SetDisabled: true, Disabled: false,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("re-enable catalog: %v", err)
	}
	if s.ServedSnapshot().CatalogZone(cat) == nil {
		t.Fatal("re-enabled catalog zone missing from ServedSnapshot.CatalogZone")
	}

	// Reopening the store preserves catalog separation and persisted unique_ids.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if s2.ServedSnapshot().Zones.Find(cat, dns.TypeSOA) != nil {
		t.Fatal("reopened catalog zone unexpectedly in ServedSnapshot.Zones")
	}
	if s2.ServedSnapshot().CatalogZone(cat) == nil {
		t.Fatal("reopened catalog zone missing from ServedSnapshot.CatalogZone")
	}
	reInfo, _ := s2.ZoneInfo(ZoneKey(cat))
	for _, m := range reInfo.CatalogMembers {
		if m.Zone == "rand1.example" && m.UniqueID != randUID {
			t.Fatalf("reopened rand1 unique_id = %q, want %q", m.UniqueID, randUID)
		}
	}
}

func TestAudit072SecondaryStatusExactAndDisabled(t *testing.T) {
	ctx := context.Background()

	// Zero-value ServedSnapshot is safe and returns false.
	if st, ok := (ServedSnapshot{}).SecondaryStatus(name("sec072.example.")); ok || st != (SecondaryStatus{}) {
		t.Fatalf("zero ServedSnapshot.SecondaryStatus = (%+v, %v), want (zero, false)", st, ok)
	}

	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	parentSec := name("parent072.example.")
	childPrim := name("app.parent072.example.")
	childSec := name("sub.parent072.example.")
	childSecCat := name("cat.parent072.example.")
	ep := []PrimaryEndpoint{{Address: "198.51.100.72", Port: 53, Transport: "tcp"}}

	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: append(
			newZone("app.parent072.example.", rr("app.parent072.example.", "www", dns.TypeA, "198.51.100.72")),
			EditItem{Key: ZoneKey(parentSec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary, Transfer: &ZoneTransferConfig{Primaries: ep}})}},
			EditItem{Key: ZoneKey(childSec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary, Transfer: &ZoneTransferConfig{Primaries: ep}})}},
			EditItem{Key: ZoneKey(childSecCat), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog, Transfer: &ZoneTransferConfig{Primaries: ep}})}},
		),
	}); err != nil {
		t.Fatalf("seed hierarchy: %v", err)
	}

	// Exact SecondaryStatus vs ancestral SecondaryStatusFor.
	snap := s.ServedSnapshot()
	if st, ok := snap.SecondaryStatus(name("PARENT072.EXAMPLE.")); !ok || st.State != "pending" {
		t.Fatalf("SecondaryStatus(PARENT072.EXAMPLE.) = (%+v, %v), want (pending, true)", st, ok)
	}
	if st, ok := snap.SecondaryStatus(childSec); !ok || st.State != "pending" {
		t.Fatalf("SecondaryStatus(sub.parent072.example.) = (%+v, %v), want (pending, true)", st, ok)
	}
	if st, ok := snap.SecondaryStatus(name("www.parent072.example.")); ok {
		t.Fatalf("SecondaryStatus(www.parent072.example.) = (%+v, true), want false (exact only)", st)
	}
	if z, st, ok := snap.SecondaryStatusFor(name("www.parent072.example.")); !ok || !z.Equal(parentSec) || st.State != "pending" {
		t.Fatalf("SecondaryStatusFor(www.parent072.example.) = (%s, %+v, %v), want parent pending", z, st, ok)
	}
	if st, ok := snap.SecondaryStatus(childPrim); ok {
		t.Fatalf("SecondaryStatus(primary child) = (%+v, true), want false", st)
	}
	if st, ok := snap.SecondaryStatus(childSecCat); ok {
		t.Fatalf("SecondaryStatus(secondary_catalog child) = (%+v, true), want false", st)
	}
	if z, _, ok := snap.SecondaryStatusFor(childPrim); !ok || !z.Equal(parentSec) {
		t.Fatalf("SecondaryStatusFor(primary child) = (%s, %v), want parent", z, ok)
	}

	// Activate parentSec and verify SecondaryStatus reflects active + ExpireAt.
	soa, _ := dns.ParseRRset(parentSec, dns.TypeSOA, 3600, []string{"ns1.parent072.example. hostmaster.parent072.example. 10 3600 600 86400 300"}, parentSec)
	ns, _ := dns.ParseRRset(parentSec, dns.TypeNS, 3600, []string{"ns1.parent072.example."}, parentSec)
	www, _ := dns.ParseRRset(name("www.parent072.example."), dns.TypeA, 300, []string{"203.0.113.72"}, parentSec)
	exp := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone:     parentSec,
		Serial:   10,
		State:    "active",
		ExpireAt: exp,
	}, []dns.RRset{soa, ns, www}); err != nil {
		t.Fatalf("SaveSecondaryZone(parentSec): %v", err)
	}
	snap = s.ServedSnapshot()
	if st, ok := snap.SecondaryStatus(parentSec); !ok || st.State != "active" || !st.ExpireAt.Equal(exp) {
		t.Fatalf("SecondaryStatus(active parent) = (%+v, %v), want active/%v", st, ok, exp)
	}
	if snap.Zones.Find(parentSec, dns.TypeSOA) == nil {
		t.Fatal("active parentSec must be in ServedSnapshot.Zones")
	}

	// Disabling parentSec MUST immediately remove it from BOTH ServedSnapshot.Zones and secondaryStatus.
	pi, _ := s.ZoneInfo(ZoneKey(parentSec))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(parentSec), Base: pi.Version, SetDisabled: true, Disabled: true,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("disable parentSec: %v", err)
	}
	snap = s.ServedSnapshot()
	if snap.Zones.Find(parentSec, dns.TypeSOA) != nil {
		t.Fatal("disabled parentSec must not be in ServedSnapshot.Zones")
	}
	if st, ok := snap.SecondaryStatus(parentSec); ok {
		t.Fatalf("disabled parentSec must be omitted from SecondaryStatus, got %+v", st)
	}
	if z, st, ok := snap.SecondaryStatusFor(name("www.parent072.example.")); ok {
		t.Fatalf("disabled parentSec must be omitted from SecondaryStatusFor, got (%s, %+v)", z, st)
	}
	// Child secondary remains unaffected.
	if st, ok := snap.SecondaryStatus(childSec); !ok || st.State != "pending" {
		t.Fatalf("enabled childSec SecondaryStatus = (%+v, %v), want pending", st, ok)
	}

	// Updating local secondary state to expired while disabled MUST NOT re-add it to secondaryStatus.
	if err := s.SaveSecondaryStateOnly(ctx, SecondaryState{
		Zone:     parentSec,
		Serial:   10,
		State:    "expired",
		ExpireAt: exp.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("SaveSecondaryStateOnly(expired while disabled): %v", err)
	}
	if st, ok := s.ServedSnapshot().SecondaryStatus(parentSec); ok {
		t.Fatalf("expired+disabled parentSec leaked into SecondaryStatus: %+v", st)
	}

	// Re-enabling parentSec MUST rebuild secondaryStatus and restore its expired state.
	pi, _ = s.ZoneInfo(ZoneKey(parentSec))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(parentSec), Base: pi.Version, SetDisabled: true, Disabled: false,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("re-enable parentSec: %v", err)
	}
	snap = s.ServedSnapshot()
	if snap.Zones.Find(parentSec, dns.TypeSOA) != nil {
		t.Fatal("expired re-enabled parentSec must not be served in Zones")
	}
	if st, ok := snap.SecondaryStatus(parentSec); !ok || st.State != "expired" || !st.ExpireAt.Equal(exp.Add(-time.Hour)) {
		t.Fatalf("re-enabled expired parentSec SecondaryStatus = (%+v, %v), want expired", st, ok)
	}

	// Reactivate, disable again, and verify persistence across Store.Close + Open.
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone:     parentSec,
		Serial:   11,
		State:    "active",
		ExpireAt: exp,
	}, []dns.RRset{soa, ns, www}); err != nil {
		t.Fatalf("reactivate parentSec: %v", err)
	}
	pi, _ = s.ZoneInfo(ZoneKey(parentSec))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(parentSec), Base: pi.Version, SetDisabled: true, Disabled: true,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("disable parentSec before reopen: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	snap2 := s2.ServedSnapshot()
	if snap2.Zones.Find(parentSec, dns.TypeSOA) != nil {
		t.Fatal("reopened disabled parentSec must not be in ServedSnapshot.Zones")
	}
	if st, ok := snap2.SecondaryStatus(parentSec); ok {
		t.Fatalf("reopened disabled parentSec must be omitted from SecondaryStatus, got %+v", st)
	}
	// Re-enable after reopen restores both active status and served zone.
	pi2, _ := s2.ZoneInfo(ZoneKey(parentSec))
	if _, err := s2.SetZoneOptions(ctx, ZoneOptionsChange{
		Zone: ZoneKey(parentSec), Base: pi2.Version, SetDisabled: true, Disabled: false,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("re-enable parentSec after reopen: %v", err)
	}
	snap2 = s2.ServedSnapshot()
	if st, ok := snap2.SecondaryStatus(parentSec); !ok || st.State != "active" || !st.ExpireAt.Equal(exp) {
		t.Fatalf("re-enabled reopened parentSec SecondaryStatus = (%+v, %v), want active/%v", st, ok, exp)
	}
	if snap2.Zones.Find(name("www.parent072.example."), dns.TypeA) == nil {
		t.Fatal("re-enabled active parentSec missing from ServedSnapshot.Zones")
	}
}
