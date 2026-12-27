package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestWave2AE13SecondarySetDetails(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	sec := name("sec-details.example.")
	secCat := name("seccat-details.example.")
	pend := name("pending-details.example.")

	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(sec), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
			{Key: ZoneKey(secCat), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondaryCatalog})}},
			{Key: ZoneKey(pend), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindSecondary})}},
		},
	}); err != nil {
		t.Fatalf("create secondary zones: %v", err)
	}

	// Empty pending secondary returns no details and advances read to len(sets).
	emptyDet, emptyRead, err := s.SetDetails(ctx, ZoneKey(pend), []SetID{{Name: pend, Type: dns.TypeSOA}}, 4096)
	if err != nil || len(emptyDet) != 0 || emptyRead != 1 {
		t.Fatalf("SetDetails(pending) = (len=%d, read=%d, err=%v), want (0, 1, nil)", len(emptyDet), emptyRead, err)
	}

	// Empty sets slice returns 0 immediately.
	if det, read, err := s.SetDetails(ctx, ZoneKey(sec), nil, 4096); err != nil || len(det) != 0 || read != 0 {
		t.Fatalf("SetDetails(empty sets) = (%d, %d, %v), want (0, 0, nil)", len(det), read, err)
	}

	soa, _ := dns.ParseRRset(sec, dns.TypeSOA, 3600, []string{"ns1.sec-details.example. hostmaster.sec-details.example. 4242 3600 600 86400 300"}, sec)
	ns, _ := dns.ParseRRset(sec, dns.TypeNS, 3600, []string{"ns1.sec-details.example."}, sec)
	www, _ := dns.ParseRRset(name("www.sec-details.example."), dns.TypeA, 120, []string{"198.51.100.10", "198.51.100.11"}, sec)
	dnskey, _ := dns.ParseRRset(sec, dns.TypeDNSKEY, 3600, []string{"257 3 13 " + strings.Repeat("AA", 32)}, sec)
	refreshAt := time.Date(2026, 12, 20, 10, 11, 12, 0, time.UTC)

	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone:        sec,
		Serial:      4242,
		State:       "active",
		LastRefresh: refreshAt,
		ExpireAt:    refreshAt.Add(time.Hour),
	}, []dns.RRset{soa, ns, www, dnskey}); err != nil {
		t.Fatalf("SaveSecondaryZone(sec): %v", err)
	}

	req := []SetID{
		{Name: sec, Type: dns.TypeSOA},
		{Name: sec, Type: dns.TypeNS},
		{Name: sec, Type: dns.TypeDNSKEY},
		{Name: name("missing.sec-details.example."), Type: dns.TypeA},
		{Name: name("www.sec-details.example."), Type: dns.TypeA},
	}
	details, read, err := s.SetDetails(ctx, ZoneKey(sec), req, 1<<20)
	if err != nil {
		t.Fatalf("SetDetails(sec): %v", err)
	}
	if read != len(req) || len(details) != 4 {
		t.Fatalf("SetDetails(sec) = (len=%d, read=%d), want (4, %d)", len(details), read, len(req))
	}
	for _, d := range details {
		if !d.Active {
			t.Errorf("secondary set %s %s not active", d.Key.Name, d.Key.Type)
		}
		if d.Value.Raw == nil || d.Value.RRset == nil {
			t.Errorf("secondary set %s %s missing Raw/RRset: %+v", d.Key.Name, d.Key.Type, d.Value)
		}
		verStr := d.Version.String()
		if len(verStr) != 32 {
			t.Errorf("secondary set version len = %d, want 32", len(verStr))
		}
		if parsed, perr := ParseVersion(verStr); perr != nil || parsed.IsZero() {
			t.Errorf("invalid secondary set version %q: %v", verStr, perr)
		}
		if d.Version.Time != milliseconds(refreshAt) {
			t.Errorf("secondary set version time = %d, want %d", d.Version.Time, milliseconds(refreshAt))
		}
	}
	// SOA keeps transferred serial 4242.
	for rec := range details[0].Value.RRset.Records() {
		parsed, err := dns.ReadSOA(rec.Data)
		if err != nil || parsed.Serial != 4242 {
			t.Fatalf("secondary SOA serial = %d (err=%v), want 4242", parsed.Serial, err)
		}
	}
	// www A has TTL 120 and 2 records.
	if details[3].Value.RRset.TTL != 120 || details[3].Value.RRset.Len() != 2 {
		t.Fatalf("secondary www A = (ttl=%d, len=%d), want (120, 2)", details[3].Value.RRset.TTL, details[3].Value.RRset.Len())
	}

	// Size budget == 0 returns the first matching set and stops (read == 1).
	one, readOne, err := s.SetDetails(ctx, ZoneKey(sec), req, 0)
	if err != nil || len(one) != 1 || readOne != 1 {
		t.Fatalf("SetDetails(size=0) = (len=%d, read=%d, err=%v), want (1, 1, nil)", len(one), readOne, err)
	}

	// SecondaryCatalog with zero LastRefresh falls back cleanly to zone newest version.
	catSets, err := BuildCatalogRRsets(secCat, []CatalogMember{{UniqueID: "u1", Zone: "mem.example"}}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSecondaryZone(ctx, SecondaryState{
		Zone:   secCat,
		Serial: 1,
		State:  "active",
	}, catSets); err != nil {
		t.Fatalf("SaveSecondaryZone(secCat): %v", err)
	}
	catInfo, _ := s.ZoneInfo(ZoneKey(secCat))
	catDet, catRead, err := s.SetDetails(ctx, ZoneKey(secCat), []SetID{{Name: name("u1.zones.seccat-details.example."), Type: dns.TypePTR}}, 4096)
	if err != nil || len(catDet) != 1 || catRead != 1 {
		t.Fatalf("SetDetails(secCat) = (len=%d, read=%d, err=%v), want (1, 1, nil)", len(catDet), catRead, err)
	}
	if catDet[0].Version != catInfo.Newest {
		t.Fatalf("secCat version = %s, want fallback newest %s", catDet[0].Version, catInfo.Newest)
	}

	// Corrupt rdata JSON in local_secondary_rrset returns ErrCorrupt.
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec("UPDATE local_secondary_rrset SET rdata = ? WHERE zone = ? AND rrtype = ?",
			[]byte("{bad-json"), nameKey(sec), int64(dns.TypeA))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SetDetails(ctx, ZoneKey(sec), []SetID{{Name: name("www.sec-details.example."), Type: dns.TypeA}}, 4096); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("SetDetails(corrupt rdata) = %v, want ErrCorrupt", err)
	}
}

func TestWave2AE21PreserveUnknownJSONAndRejectCorrupt(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	z := name("future-xfr.example.")
	rawWithFuture := json.RawMessage(`{"future_ext":{"enabled":true,"level":3},"query_log_enabled":true}`)
	zItems := newZone("future-xfr.example.")
	zItems[0].Value = Value{Data: rawWithFuture}
	srv.commit(t, zItems...)

	zi, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z),
		Base: zi.Version,
		Transfer: &ZoneTransferConfig{
			AllowTransfer: []TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}}},
		},
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig: %v", err)
	}
	item, err := s.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(item.Value.Data), `"future_ext":{"enabled":true,"level":3}`) {
		t.Fatalf("SetZoneTransferConfig dropped unknown future field: %s", item.Value.Data)
	}
	if !strings.Contains(string(item.Value.Data), `"query_log_enabled":true`) {
		t.Fatalf("SetZoneTransferConfig dropped existing query_log_enabled: %s", item.Value.Data)
	}

	// Clear transfer config back to nil + primary kind while preserving future_ext.
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z), Base: item.Version, Kind: ZoneKindPrimary, Transfer: nil,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig clear: %v", err)
	}
	item, err = s.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(item.Value.Data), `"future_ext":{"enabled":true,"level":3}`) ||
		strings.Contains(string(item.Value.Data), `"transfer"`) ||
		strings.Contains(string(item.Value.Data), `"kind"`) {
		t.Fatalf("SetZoneTransferConfig clear JSON = %s", item.Value.Data)
	}

	// Catalog zone with unknown future field preserved across SetCatalogMembers.
	cat := name("future-cat.example.")
	catSets, err := BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catItems := []EditItem{{
		Key:   ZoneKey(cat),
		Value: Value{Data: json.RawMessage(`{"kind":"catalog","future_cat_flag":"keep-me"}`)},
	}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(cat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	srv.commit(t, catItems...)
	ci, _ := s.ZoneInfo(ZoneKey(cat))
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone:    ZoneKey(cat),
		Base:    ci.Version,
		Members: []CatalogMember{{UniqueID: "m1", Zone: "mem.example", Group: "eu"}},
		Author:  "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers: %v", err)
	}
	// Clear all catalog members & COO while still preserving future_cat_flag.
	ci, _ = s.ZoneInfo(ZoneKey(cat))
	emptyCOO := ""
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: ci.Version, Members: nil, COO: &emptyCOO,
		Author: "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers clear: %v", err)
	}
	catItem, err := s.Item(ctx, ZoneKey(cat))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(catItem.Value.Data), `"future_cat_flag":"keep-me"`) ||
		strings.Contains(string(catItem.Value.Data), `"catalog_members"`) ||
		strings.Contains(string(catItem.Value.Data), `"catalog_coo"`) {
		t.Fatalf("SetCatalogMembers clear JSON = %s", catItem.Value.Data)
	}

	// Corrupt JSON stored in item table must return ErrCorrupt instead of silently ignoring errors.
	if err := s.update(ctx, func(tx *txn) error {
		if _, err := tx.exec("UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = ''", []byte(`{corrupt`), nameKey(z)); err != nil {
			return err
		}
		_, err := tx.exec("UPDATE item SET value = ? WHERE kind = 'zone' AND zone = ? AND view = ''", []byte(`{corrupt`), nameKey(cat))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Zone: ZoneKey(z), Base: item.Version, Author: "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("SetZoneTransferConfig on corrupt JSON = %v, want ErrCorrupt", err)
	}
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: catItem.Version, Author: "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("SetCatalogMembers on corrupt JSON = %v, want ErrCorrupt", err)
	}
}

func TestWave2AE3a2SaveWaitsRaceAndResetIdentityTTL(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	z := name("ttl-race.example.")
	highA := mustParseRR(t, name("www.ttl-race.example."), dns.TypeA, 3600, []string{"192.0.2.1"}, z)
	lowA := mustParseRR(t, name("www.ttl-race.example."), dns.TypeA, 60, []string{"192.0.2.2"}, z)
	srv.commit(t, append(newZone("ttl-race.example."), EditItem{Key: RRsetKey(z, name("www.ttl-race.example."), dns.TypeA), Value: Value{RRset: &highA}})...)

	// Race SaveWaits concurrently against lowering the TTL from 3600 -> 60.
	// Once both finish, dnssec_wait MUST retain the remembered 3600s zone TTL (never wiped by a stale pre-lock snapshot).
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = s.SaveWaits(ctx, nil)
			}
		}
	}()
	time.Sleep(5 * time.Millisecond)
	cur := srv.item(t, RRsetKey(z, name("www.ttl-race.example."), dns.TypeA))
	srv.commit(t, EditItem{Key: cur.Key, Base: cur.Version, Value: Value{RRset: &lowA}})
	time.Sleep(10 * time.Millisecond)
	close(stop)
	wg.Wait()

	if err := s.SaveWaits(ctx, nil); err != nil {
		t.Fatalf("final SaveWaits: %v", err)
	}
	var count int
	if err := s.view(ctx, func(tx *txn) error {
		_, err := tx.get("SELECT count(*) FROM dnssec_wait WHERE zone = ? AND id = ?", []any{nameKey(z), waitTTLZone}, &count)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected remembered ttl/zone row preserved in dnssec_wait, got count=%d", count)
	}
	if zl, _ := s.RememberedTTL(ZoneKey(z)); zl == 0 {
		t.Fatal("expected non-zero RememberedTTL before ResetIdentityForNewGroup")
	}

	// ResetIdentityForNewGroup must clear s.ttl.zones in memory as well as dnssec_wait in SQLite.
	if _, err := s.ResetIdentityForNewGroup(ctx); err != nil {
		t.Fatalf("ResetIdentityForNewGroup: %v", err)
	}
	if zl, sl := s.RememberedTTL(ZoneKey(z)); zl != 0 || sl != 0 {
		t.Fatalf("RememberedTTL after ResetIdentityForNewGroup = (%v, %v), want (0, 0)", zl, sl)
	}
	if err := s.SaveWaits(ctx, nil); err != nil {
		t.Fatalf("SaveWaits after reset: %v", err)
	}
	if got := countTableRows(t, s, "SELECT count(*) FROM dnssec_wait"); got != 0 {
		t.Fatalf("stale TTL rows resurrected into dnssec_wait after reset: count=%d", got)
	}
}

func TestWave2AE3a4SecondaryStaleGuards(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	sec := name("guard.example.")
	srv.commit(t, EditItem{
		Key: ZoneKey(sec),
		Value: Value{Data: EncodeZoneData(ZoneData{
			Kind:     ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{OwnerCatalog: "cat1.example", CatalogUID: "uid1"},
		})},
	})
	soa, _ := dns.ParseRRset(sec, dns.TypeSOA, 3600, []string{"ns1.guard.example. hostmaster.guard.example. 10 3600 600 86400 300"}, sec)
	ns, _ := dns.ParseRRset(sec, dns.TypeNS, 3600, []string{"ns1.guard.example."}, sec)

	// Matching catalog + ExpectedKind succeeds.
	validSt := SecondaryState{
		Zone: sec, Serial: 10, State: "active", ExpireAt: srv.clock.Add(time.Hour),
		OwnerCatalog: "cat1.example", CatalogUID: "uid1", ExpectedKind: ZoneKindSecondary,
	}
	if err := s.SaveSecondaryZone(ctx, validSt, []dns.RRset{soa, ns}); err != nil {
		t.Fatalf("SaveSecondaryZone valid: %v", err)
	}
	if err := s.SaveSecondaryStateOnly(ctx, validSt); err != nil {
		t.Fatalf("SaveSecondaryStateOnly valid: %v", err)
	}

	// Wrong CatalogUID -> ErrStaleSecondary.
	badUID := validSt
	badUID.CatalogUID = "uid-stale"
	if err := s.SaveSecondaryZone(ctx, badUID, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone stale UID = %v, want ErrStaleSecondary", err)
	}
	if err := s.SaveSecondaryStateOnly(ctx, badUID); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryStateOnly stale UID = %v, want ErrStaleSecondary", err)
	}

	// Wrong OwnerCatalog -> ErrStaleSecondary.
	badOwner := validSt
	badOwner.OwnerCatalog = "cat-old.example"
	if err := s.SaveSecondaryZone(ctx, badOwner, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone stale OwnerCatalog = %v, want ErrStaleSecondary", err)
	}

	// Wrong ExpectedKind (secondary_catalog vs secondary) -> ErrStaleSecondary.
	badKind := validSt
	badKind.ExpectedKind = ZoneKindSecondaryCatalog
	if err := s.SaveSecondaryZone(ctx, badKind, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone wrong ExpectedKind = %v, want ErrStaleSecondary", err)
	}

	// ExpectedKind set with empty OwnerCatalog/CatalogUID when zone IS catalog-owned -> ErrStaleSecondary.
	unownedExpect := SecondaryState{Zone: sec, Serial: 11, State: "active", ExpectedKind: ZoneKindSecondary}
	if err := s.SaveSecondaryStateOnly(ctx, unownedExpect); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryStateOnly adopted by catalog = %v, want ErrStaleSecondary", err)
	}

	// Zone deleted -> ErrStaleSecondary.
	zi, _ := s.ZoneInfo(ZoneKey(sec))
	srv.commit(t, EditItem{Key: ZoneKey(sec), Base: zi.Version})
	if err := s.SaveSecondaryZone(ctx, validSt, []dns.RRset{soa, ns}); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryZone deleted zone = %v, want ErrStaleSecondary", err)
	}
	if err := s.SaveSecondaryStateOnly(ctx, validSt); !errors.Is(err, ErrStaleSecondary) {
		t.Fatalf("SaveSecondaryStateOnly deleted zone = %v, want ErrStaleSecondary", err)
	}
}

func TestWave2AE3a5IXFRCapTwoQueryAndMetaNoBump(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	z := name("ixfr-cap.example.")
	srv.commit(t, newZone("ixfr-cap.example.", rr("ixfr-cap.example.", "www", dns.TypeA, "192.0.2.1"))...)
	s0 := s.ZoneSerial(z)

	// 1. Non-DNS KindZone metadata-only edits in the same second MUST NOT bump serial or break IXFR.
	srv.commit(t, rr("ixfr-cap.example.", "a1", dns.TypeA, "192.0.2.2"))
	s1 := s.ZoneSerial(z)
	if s1 != s0+1 {
		t.Fatalf("s1 = %d, want %d", s1, s0+1)
	}

	zi, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.SetZoneQueryLog(ctx, ZoneQueryLogChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, Enabled: true,
	}); err != nil {
		t.Fatalf("SetZoneQueryLog: %v", err)
	}
	zi, _ = s.ZoneInfo(ZoneKey(z))
	if _, err := s.SetZoneECS(ctx, ZoneECSChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version, Enabled: true,
	}); err != nil {
		t.Fatalf("SetZoneECS: %v", err)
	}
	zi, _ = s.ZoneInfo(ZoneKey(z))
	confine := true
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version,
		SetConfine: true, ConfineToZone: &confine,
	}); err != nil {
		t.Fatalf("SetZoneOptions: %v", err)
	}
	zi, _ = s.ZoneInfo(ZoneKey(z))
	if _, err := s.SetZoneTransferConfig(ctx, ZoneTransferChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version,
		Transfer: &ZoneTransferConfig{AllowTransfer: []TransferACLRule{{CIDRs: []string{"192.0.2.0/24"}}}},
	}); err != nil {
		t.Fatalf("SetZoneTransferConfig: %v", err)
	}
	if got := s.ZoneSerial(z); got != s1 {
		t.Fatalf("non-DNS metadata edits bumped serial: got %d, want %d", got, s1)
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, z, s0); err != nil || !cont || len(diffs) != 1 {
		t.Fatalf("IXFR broken after metadata-only edits: len=%d cont=%v err=%v", len(diffs), cont, err)
	}

	// 2. Cap/pruning: 70 edits retain at most maxIXFRDiffsPerZone (64) newest contiguous diffs.
	var serials []uint32
	serials = append(serials, s1)
	for i := range 70 {
		srv.commit(t, rr("ixfr-cap.example.", fmt.Sprintf("h%d", i), dns.TypeA, fmt.Sprintf("198.51.100.%d", i%250+1)))
		serials = append(serials, s.ZoneSerial(z))
	}
	cnt, oldest, newest, err := s.IXFRHistorySummary(ctx, z)
	if err != nil {
		t.Fatalf("IXFRHistorySummary: %v", err)
	}
	if cnt != maxIXFRDiffsPerZone {
		t.Fatalf("IXFR diff count = %d, want capped at %d", cnt, maxIXFRDiffsPerZone)
	}
	if newest != serials[len(serials)-1] {
		t.Fatalf("newest IXFR serial = %d, want %d", newest, serials[len(serials)-1])
	}
	if _, cont, err := s.IXFRDiffs(ctx, z, s0); err != nil || cont {
		t.Fatalf("pruned old serial %d should fall back to AXFR, got cont=%v err=%v", s0, cont, err)
	}
	recentFrom := serials[len(serials)-4]
	if diffs, cont, err := s.IXFRDiffs(ctx, z, recentFrom); err != nil || !cont || len(diffs) != 3 {
		t.Fatalf("recent IXFRDiffs(%d) = (len=%d, cont=%v, err=%v), want (3, true, nil)", recentFrom, len(diffs), cont, err)
	}

	// 3. 2-query IXFRDiffs skips corrupt blobs on older rows outside the needed contiguous suffix.
	if err := s.update(ctx, func(tx *txn) error {
		_, err := tx.exec("UPDATE local_ixfr_diff SET removed = ? WHERE zone = ? AND from_serial = ?", []byte("corrupt-json"), nameKey(z), int64(oldest))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, z, recentFrom); err != nil || !cont || len(diffs) != 3 {
		t.Fatalf("2-query IXFRDiffs should not decode unused older blobs: len=%d cont=%v err=%v", len(diffs), cont, err)
	}
	if _, cont, err := s.IXFRDiffs(ctx, z, s0-99); err != nil || cont {
		t.Fatalf("2-query IXFRDiffs unknown serial should not decode blobs: cont=%v err=%v", cont, err)
	}

	// 4. SetCatalogMembers records continuous IXFR diffs on catalog producer zone.
	cat := name("cat-ixfr.example.")
	catSets, err := BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	catItems := []EditItem{{Key: ZoneKey(cat), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})}}}
	for _, cs := range catSets {
		cp := cs
		catItems = append(catItems, EditItem{Key: RRsetKey(cat, cs.Name, cs.Type), Value: Value{RRset: &cp}})
	}
	srv.commit(t, catItems...)
	catS0 := s.ZoneSerial(cat)
	ci, _ := s.ZoneInfo(ZoneKey(cat))
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: ci.Version,
		Members: []CatalogMember{{UniqueID: "m1", Zone: "mem1.example", Group: "eu"}},
		Author:  "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers: %v", err)
	}
	if diffs, cont, err := s.IXFRDiffs(ctx, cat, catS0); err != nil || !cont || len(diffs) != 1 {
		t.Fatalf("SetCatalogMembers IXFRDiffs = (len=%d, cont=%v, err=%v), want (1, true, nil)", len(diffs), cont, err)
	}

	// 5. Byte-budget pruning helper keeps contiguous suffix within byte cap.
	if err := s.update(ctx, func(tx *txn) error {
		return pruneIXFRDiffs(tx, z, maxIXFRDiffsPerZone, 500)
	}); err != nil {
		t.Fatalf("pruneIXFRDiffs byte cap: %v", err)
	}
	cntAfterBytes, _, _, err := s.IXFRHistorySummary(ctx, z)
	if err != nil {
		t.Fatal(err)
	}
	if cntAfterBytes >= maxIXFRDiffsPerZone {
		t.Fatalf("byte-budget prune did not shrink rows: got %d", cntAfterBytes)
	}
}

func TestWave2AE3a6CatalogValidationWireTXTAndSOAPreserve(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	cat := name("cat-val.example.")

	// Invalid unique_id cases return ErrInvalidInput.
	for _, badUID := range []string{
		"a.b", "sub.label", strings.Repeat("a", 64), "-leading", "trailing-",
		"has space", "bad/char", "ctrl\nchar", "star*", "\xff",
	} {
		if _, err := BuildCatalogRRsets(cat, []CatalogMember{{UniqueID: badUID, Zone: "m.example"}}, "", "", ""); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("BuildCatalogRRsets(badUID=%q) = %v, want ErrInvalidInput", badUID, err)
		}
	}

	// Invalid group cases return ErrInvalidInput.
	for _, badGrp := range []string{
		"line\nbreak", "cr\rbreak", "null\x00byte", "tab\tchar", "\x7fdel",
		strings.Repeat("g", 64), string([]byte{0xff, 0xfe}),
	} {
		if _, err := BuildCatalogRRsets(cat, []CatalogMember{{UniqueID: "m1", Zone: "m.example", Group: badGrp}}, "", "", ""); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("BuildCatalogRRsets(badGrp=%q) = %v, want ErrInvalidInput", badGrp, err)
		}
	}

	// Group with quotes & backslashes is wire-encoded safely as a single character-string without quoting injection!
	trickyGroup := `eu" "injected\group`
	sets, err := BuildCatalogRRsets(cat, []CatalogMember{{UniqueID: "uid_1-a", Zone: "m.example", Group: trickyGroup}}, "", "", "")
	if err != nil {
		t.Fatalf("BuildCatalogRRsets(trickyGroup): %v", err)
	}
	foundTXT := false
	for _, rrs := range sets {
		if rrs.Type == dns.TypeTXT && rrs.Name.Equal(name("group.uid_1-a.zones.cat-val.example.")) {
			foundTXT = true
			for rec := range rrs.Records() {
				wantWire := append([]byte{byte(len(trickyGroup))}, trickyGroup...) //nolint:gosec // G115: len(trickyGroup) <= 63
				if !bytes.Equal(rec.Data, wantWire) {
					t.Fatalf("group TXT wire = %x, want single char-string %x", rec.Data, wantWire)
				}
			}
		}
	}
	if !foundTXT {
		t.Fatal("missing group TXT record in BuildCatalogRRsets")
	}

	// SetCatalogMembers preserves existing custom apex SOA (MNAME, RNAME, Refresh, Retry, Expire, Minimum, TTL).
	customSOA, err := dns.ParseRRset(cat, dns.TypeSOA, 900, []string{"ns1.custom.example. ops.custom.example. 1 1800 300 604800 60"}, cat)
	if err != nil {
		t.Fatal(err)
	}
	initSets, err := BuildCatalogRRsets(cat, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	initItems := []EditItem{{Key: ZoneKey(cat), Value: Value{Data: EncodeZoneData(ZoneData{Kind: ZoneKindCatalog})}}}
	for _, cs := range initSets {
		cp := cs
		if cp.Type == dns.TypeSOA {
			cp = customSOA
		}
		initItems = append(initItems, EditItem{Key: RRsetKey(cat, cp.Name, cp.Type), Value: Value{RRset: &cp}})
	}
	srv.commit(t, initItems...)

	ci, _ := s.ZoneInfo(ZoneKey(cat))
	// Reject invalid group/uid via SetCatalogMembers too.
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: ci.Version,
		Members: []CatalogMember{{UniqueID: "bad.uid", Zone: "mem.example"}},
		Author:  "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SetCatalogMembers invalid uid = %v, want ErrInvalidInput", err)
	}
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: ci.Version,
		Members: []CatalogMember{{UniqueID: "good1", Zone: "mem.example", Group: "bad\r\n"}},
		Author:  "admin", Source: SourceAPI,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SetCatalogMembers invalid group = %v, want ErrInvalidInput", err)
	}

	// Valid member addition preserves custom apex SOA fields and advances serial.
	serBefore := s.ZoneSerial(cat)
	if _, err := s.SetCatalogMembers(ctx, CatalogMembersChange{
		Zone: ZoneKey(cat), Base: ci.Version,
		Members: []CatalogMember{{UniqueID: "good1", Zone: "mem.example", Group: trickyGroup}},
		Author:  "admin", Source: SourceAPI,
	}); err != nil {
		t.Fatalf("SetCatalogMembers valid: %v", err)
	}
	if got := s.ZoneSerial(cat); !dns.SerialGreater(got, serBefore) {
		t.Fatalf("catalog serial did not advance: got %d after %d", got, serBefore)
	}
	soaItem, err := s.Item(ctx, RRsetKey(cat, cat, dns.TypeSOA))
	if err != nil {
		t.Fatal(err)
	}
	if soaItem.Value.RRset.TTL != 900 {
		t.Fatalf("custom catalog SOA TTL overwritten: got %d, want 900", soaItem.Value.RRset.TTL)
	}
	for rec := range soaItem.Value.RRset.Records() {
		parsed, err := dns.ReadSOA(rec.Data)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.MName.String() != "ns1.custom.example." || parsed.RName.String() != "ops.custom.example." ||
			parsed.Refresh != 1800 || parsed.Retry != 300 || parsed.Expire != 604800 || parsed.Minimum != 60 {
			t.Fatalf("custom catalog SOA fields overwritten: %+v", parsed)
		}
	}
}

func TestWave2AE4a6AliasTemplatePublishSerialAndRenewDedup(t *testing.T) {
	ctx := t.Context()
	nodeA := newServer(t)
	nodeB := newServer(t)

	target := name("target4a6.example.")
	alias := name("alias4a6.example.")
	tpl := name("tpl4a6.example.")

	// Create target, alias (with view), and template zones on nodeA and replicate to nodeB.
	bCreate := nodeA.commit(t, append(
		append(
			newZone("target4a6.example.", rr("target4a6.example.", "www", dns.TypeA, "192.0.2.1")),
			newZone("alias4a6.example.")...,
		),
		newZone("tpl4a6.example.")...,
	)...)
	if _, err := nodeB.Apply(ctx, bCreate); err != nil {
		t.Fatalf("nodeB apply create: %v", err)
	}

	ref := "target4a6.example"
	ai, _ := nodeA.ZoneInfo(ZoneKey(alias))
	ti, _ := nodeA.ZoneInfo(ZoneKey(tpl))
	rOpt1, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: ai.Version,
		SetAliasOf: true, AliasOf: &ref,
	})
	if err != nil {
		t.Fatalf("set alias_of: %v", err)
	}
	rOpt2, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(tpl), Base: ti.Version,
		SetTemplate: true, Template: &ref,
	})
	if err != nil {
		t.Fatalf("set template: %v", err)
	}
	// Add a named view on alias zone.
	bView := nodeA.commit(t, EditItem{
		Key:   ZoneViewKey(alias, "eu"),
		Value: Value{Data: []byte(`{"priority":10,"networks":["198.51.100.0/24"]}`)},
	})
	for _, b := range []Batch{nodeA.batch(t, rOpt1), nodeA.batch(t, rOpt2), bView} {
		if _, err := nodeB.Apply(ctx, b); err != nil {
			t.Fatalf("nodeB apply setup: %v", err)
		}
	}

	// Delete local_zone_serial row for alias on nodeA to test before.serial fallback + batch timestamp!
	aliasSerBefore := nodeA.ZoneSerial(alias)
	if err := nodeA.update(ctx, func(tx *txn) error {
		_, err := tx.exec("DELETE FROM local_zone_serial WHERE zone = ?", nameKey(alias))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Subscribe on both nodeA (Commit) and nodeB (Apply).
	subA := nodeA.Subscribe()
	defer subA.Close()
	subB := nodeB.Subscribe()
	defer subB.Close()

	// Advance clock by +120s and edit target only!
	nodeA.after(120 * time.Second)
	res, err := nodeA.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{rr("target4a6.example.", "api", dns.TypeA, "192.0.2.99")},
	})
	if err != nil {
		t.Fatalf("commit target edit: %v", err)
	}

	// Result.Changed contains ONLY the directly edited key (not dependent zones).
	if slices.Contains(res.Changed, ZoneKey(alias)) || slices.Contains(res.Changed, ZoneKey(tpl)) {
		t.Fatalf("Result.Changed unexpectedly included dependent zones: %+v", res.Changed)
	}
	// Subscription on nodeA MUST receive dependent ZoneKeys!
	<-subA.Ready()
	pubA := subA.Take().Keys
	if !slices.Contains(pubA, ZoneKey(alias)) || !slices.Contains(pubA, ZoneKey(tpl)) {
		t.Fatalf("Commit publish missing dependent zones: got %+v", pubA)
	}

	// Alias serial must advance to batch timestamp (even though local_zone_serial was missing),
	// AND alias's named view SOA serial must match max(def.serial, effectiveNewest.Serial())!
	aliasSerAfter := nodeA.ZoneSerial(alias)
	wantMinSer := uint32(nodeA.clock.Unix()) //nolint:gosec // G115: test clock year is 2026
	if aliasSerAfter < wantMinSer || !dns.SerialGreater(aliasSerAfter, aliasSerBefore) {
		t.Fatalf("alias serial after target edit = %d, want >= %d (before=%d)", aliasSerAfter, wantMinSer, aliasSerBefore)
	}
	_, viewRules := nodeA.ZoneViews(alias)
	if len(viewRules) != 1 {
		t.Fatalf("expected 1 view rule on alias, got %d", len(viewRules))
	}
	soaRes := viewRules[0].Zone.Lookup(alias, dns.TypeSOA)
	if soaRes.Kind != dns.Found {
		t.Fatal("alias view missing SOA")
	}
	for rec := range soaRes.Set.Records() {
		parsed, err := dns.ReadSOA(rec.Data)
		if err != nil || parsed.Serial != aliasSerAfter {
			t.Fatalf("alias view SOA serial = %d (err=%v), want %d", parsed.Serial, err, aliasSerAfter)
		}
	}
	// Continuous IXFR diff was recorded for alias when target changed.
	if diffs, cont, err := nodeA.IXFRDiffs(ctx, alias, aliasSerBefore); err != nil || !cont || len(diffs) != 1 {
		t.Fatalf("alias IXFRDiffs after target edit = (len=%d, cont=%v, err=%v), want (1, true, nil)", len(diffs), cont, err)
	}

	// Replicate batch to nodeB: Subscription on nodeB MUST also receive dependent ZoneKeys!
	if _, err := nodeB.Apply(ctx, nodeA.batch(t, res)); err != nil {
		t.Fatalf("nodeB apply target edit: %v", err)
	}
	<-subB.Ready()
	pubB := subB.Take().Keys
	if !slices.Contains(pubB, ZoneKey(alias)) || !slices.Contains(pubB, ZoneKey(tpl)) {
		t.Fatalf("Apply publish missing dependent zones: got %+v", pubB)
	}

	// Renew deduplication: edit BOTH alias (first!) and target (second!) in a single Commit
	// with DNSSEC enabled on alias, and verify Signer is called ONCE for alias with its original
	// pre-transaction Signed snapshot, serial bumps ONCE, and IXFR diff is single-step.
	d, _ := nodeA.DNSSEC(ZoneKey(alias))
	if _, err := nodeA.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: d.Version,
		Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("pub-alias"), Private: Private("priv-alias")},
	}); err != nil {
		t.Fatalf("enable DNSSEC on alias: %v", err)
	}
	var aliasSignCalls atomic.Int32
	var sawOrigSigned atomic.Bool
	if _, err := nodeA.SetSigner(ctx, func(_ context.Context, in ZoneToSign) (*dns.Zone, error) {
		if in.Key == ZoneKey(alias) {
			aliasSignCalls.Add(1)
			if in.Signed != nil {
				sawOrigSigned.Store(true)
			}
		}
		return in.Zone, nil
	}); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}
	aliasSignCalls.Store(0)
	sawOrigSigned.Store(false)
	aliasSerPreBatch := nodeA.ZoneSerial(alias)
	aliasNS := srvItemVersion(t, nodeA.Store, RRsetKey(alias, alias, dns.TypeNS))
	if _, err := nodeA.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{
			{Key: RRsetKey(alias, alias, dns.TypeNS), Base: aliasNS, Value: Value{RRset: ptrRR(mustParseRR(t, alias, dns.TypeNS, 3600, []string{"ns1.alias4a6.example.", "ns2.alias4a6.example."}, alias))}},
			rr("target4a6.example.", "web", dns.TypeA, "192.0.2.100"),
		},
	}); err != nil {
		t.Fatalf("combined alias+target commit: %v", err)
	}
	if got := aliasSignCalls.Load(); got != 1 {
		t.Fatalf("alias Signer calls in single combined batch = %d, want 1 (renew dedup)", got)
	}
	if !sawOrigSigned.Load() {
		t.Fatal("alias Signer did not receive original pre-transaction Signed snapshot")
	}
	if got := nodeA.ZoneSerial(alias); got != aliasSerPreBatch+1 {
		t.Fatalf("alias serial after combined batch = %d, want %d (no double bump)", got, aliasSerPreBatch+1)
	}
	if diffs, cont, err := nodeA.IXFRDiffs(ctx, alias, aliasSerPreBatch); err != nil || !cont || len(diffs) != 1 {
		t.Fatalf("combined batch alias IXFRDiffs = (len=%d, cont=%v, err=%v), want (1, true, nil)", len(diffs), cont, err)
	}

	// Clearing alias_of removes rewritten records from alias and records a whole-zone IXFR diff with removals.
	aliasSerBeforeClear := nodeA.ZoneSerial(alias)
	aiCur, _ := nodeA.ZoneInfo(ZoneKey(alias))
	emptyRef := ""
	if _, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(alias), Base: aiCur.Version,
		SetAliasOf: true, AliasOf: &emptyRef,
	}); err != nil {
		t.Fatalf("clear alias_of: %v", err)
	}
	if diffs, cont, err := nodeA.IXFRDiffs(ctx, alias, aliasSerBeforeClear); err != nil || !cont || len(diffs) != 1 || len(diffs[0].Removed) == 0 {
		t.Fatalf("clear alias_of IXFRDiffs = (len=%d, cont=%v, err=%v), want 1 diff with removals", len(diffs), cont, err)
	}

	// AutoPTR option change on a reverse zone updates autoPTR without bumping serial in the same second.
	rev := name("2.0.192.in-addr.arpa.")
	nodeA.commit(t, newZone("2.0.192.in-addr.arpa.")...)
	revSer := nodeA.ZoneSerial(rev)
	ri, _ := nodeA.ZoneInfo(ZoneKey(rev))
	if _, err := nodeA.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: ri.Version,
		SetAutoPTR: true, AutoPTR: &AutoPTRConfig{Enabled: true, Prefix: "h-", Suffix: "isp.example.", Separator: "-", TTL: 300},
	}); err != nil {
		t.Fatalf("enable auto_ptr: %v", err)
	}
	if got := nodeA.ZoneSerial(rev); got != revSer {
		t.Fatalf("auto_ptr option bumped serial: got %d, want %d", got, revSer)
	}
	_ = target
}

func srvItemVersion(t *testing.T, s *Store, k Key) Version {
	t.Helper()
	it, err := s.Item(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	return it.Version
}

func TestWave2AE3b1EditClearsOpenedPrivate(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	accKey := Key{Kind: KindAccount, Account: "hygiene-acc"}
	secret := []byte("super-secret-password-hash-bytes")
	r1 := srv.commit(t, EditItem{
		Key:     accKey,
		Value:   Value{Data: []byte(`{"role":"viewer"}`)},
		Private: Private(bytes.Clone(secret)),
	})

	// Exercise editor.changes directly inside a write transaction to inspect the opened buffer after clearOpenedPrivate.
	var captured []byte
	if err := s.rehearse(ctx, func(tx *txn) error {
		ver, err := nextVersion(r1.Version, s.now(), s.ServerID())
		if err != nil {
			return err
		}
		ed := editor{applier: s.newApplier(tx, ver), store: s}
		changes, err := ed.changes([]EditItem{{
			Key:   accKey,
			Base:  r1.Version,
			Value: Value{Data: []byte(`{"role":"editor"}`)},
			// Private == nil triggers e.keys.open(...) to preserve existing private part.
		}})
		if err != nil {
			return err
		}
		if len(ed.openedPrivate) != 1 || !bytes.Equal(changes[0].Private, secret) {
			return fmt.Errorf("expected 1 opened private matching secret, got len=%d", len(ed.openedPrivate))
		}
		captured = ed.openedPrivate[0]
		ed.clearOpenedPrivate()
		return nil
	}); err != nil {
		t.Fatalf("rehearse editor: %v", err)
	}
	for i, b := range captured {
		if b != 0 {
			t.Fatalf("openedPrivate byte %d = %#x, want 0 after clearOpenedPrivate", i, b)
		}
	}

	// Normal Commit updating account metadata while preserving private part still succeeds and keeps private intact.
	if _, err := s.Commit(ctx, Edit{
		Author: "admin", Source: SourceAPI,
		Items: []EditItem{{
			Key:   accKey,
			Base:  r1.Version,
			Value: Value{Data: []byte(`{"role":"editor"}`)},
		}},
	}); err != nil {
		t.Fatalf("Commit preserving private: %v", err)
	}
	gotPriv, err := s.Private(ctx, accKey)
	if err != nil || !bytes.Equal(gotPriv.Reveal(), secret) {
		t.Fatalf("preserved Private = (%q, %v), want %q", gotPriv.Reveal(), err, secret)
	}
}

func TestWave2AE3b2AccessLogSafetyCap(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	// Negative AccessMaxRows rejected with ErrInvalidInput.
	if _, err := s.Purge(ctx, RetentionOptions{AccessMaxRows: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Purge(AccessMaxRows=-1) = %v, want ErrInvalidInput", err)
	}
	// Default preserves 1-year time retention and 1,000,000 row cap.
	defCfg, err := (RetentionOptions{}).withDefaults()
	if err != nil || defCfg.Access != DefaultRetentionAccess || defCfg.AccessMaxRows != defaultAccessLogMaxRows {
		t.Fatalf("default RetentionOptions = %+v (err=%v)", defCfg, err)
	}

	// Insert 120 fresh access_log rows (all within 1-year retention).
	entries := make([]AccessEntry, 120)
	for i := range entries {
		entries[i] = AccessEntry{
			Time:   srv.clock.Add(time.Duration(i) * time.Second),
			IP:     "192.0.2.10",
			Method: "GET",
			Route:  fmt.Sprintf("/v1/zones/%d", i),
			Status: 200,
		}
	}
	if err := s.RecordAccessBatch(ctx, entries); err != nil {
		t.Fatalf("RecordAccessBatch: %v", err)
	}
	srv.clock = srv.clock.Add(10 * time.Minute) // well under 1-year retention

	// Purge with default cap keeps all 120 fresh rows.
	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge default cap: %v", err)
	}
	if rep.AccessEntries != 0 || countTableRows(t, s, "SELECT count(*) FROM access_log") != 120 {
		t.Fatalf("default cap purged fresh rows: rep=%+v remaining=%d", rep, countTableRows(t, s, "SELECT count(*) FROM access_log"))
	}

	// Purge with AccessMaxRows=50 deletes 70 oldest FIFO rows and preserves newest 50.
	rep, err = s.Purge(ctx, RetentionOptions{AccessMaxRows: 50})
	if err != nil {
		t.Fatalf("Purge cap=50: %v", err)
	}
	if rep.AccessEntries != 70 {
		t.Fatalf("Purge cap=50 deleted %d rows, want 70", rep.AccessEntries)
	}
	if got := countTableRows(t, s, "SELECT count(*) FROM access_log"); got != 50 {
		t.Fatalf("remaining access_log rows = %d, want 50", got)
	}
	page, err := s.ListAccess(ctx, AccessFilter{Limit: 100})
	if err != nil || len(page.Items) != 50 {
		t.Fatalf("ListAccess = (%d, %v), want 50", len(page.Items), err)
	}
	// Newest is /v1/zones/119, oldest remaining is /v1/zones/70.
	if page.Items[0].Route != "/v1/zones/119" || page.Items[49].Route != "/v1/zones/70" {
		t.Fatalf("FIFO cap kept wrong routes: newest=%q oldest=%q", page.Items[0].Route, page.Items[49].Route)
	}
}

func TestWave2AE3b3OrphanRestoreDirCleanup(t *testing.T) {
	ctx := t.Context()
	dataDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Startup cleanup in Store.prepareFiles removes real .udns-restore-* dirs but NEVER follows symlinks.
	orphanStartup := filepath.Join(dataDir, ".udns-restore-orphan1")
	if err := os.MkdirAll(filepath.Join(orphanStartup, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanStartup, "nested", "udns.db"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	symStartup := filepath.Join(dataDir, ".udns-restore-symlink")
	if err := os.Symlink(outsideDir, symStartup); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, dataDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if _, err := os.Lstat(orphanStartup); !os.IsNotExist(err) {
		t.Fatalf("startup prepareFiles did not remove %s (err=%v)", orphanStartup, err)
	}
	if _, err := os.Lstat(symStartup); err != nil {
		t.Fatalf("startup prepareFiles touched symlink %s: %v", symStartup, err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside target removed through symlink: %v", err)
	}

	// 2. Purge cleanup in purgeFiles removes old real .udns-restore-* dirs, preserves fresh ones and symlinks.
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }

	oldOrphan := filepath.Join(dataDir, ".udns-restore-old")
	freshOrphan := filepath.Join(dataDir, ".udns-restore-fresh")
	for _, d := range []string{oldOrphan, freshOrphan} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "file"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-(DefaultRetentionTempFiles + time.Hour))
	freshTime := now.Add(-(DefaultRetentionTempFiles - time.Hour))
	if err := os.Chtimes(oldOrphan, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(freshOrphan, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if rep.TempFiles != 1 {
		t.Fatalf("Purge TempFiles = %d, want 1", rep.TempFiles)
	}
	if _, err := os.Lstat(oldOrphan); !os.IsNotExist(err) {
		t.Fatalf("Purge did not remove old orphan dir %s (err=%v)", oldOrphan, err)
	}
	if _, err := os.Lstat(freshOrphan); err != nil {
		t.Fatalf("Purge removed fresh orphan dir %s: %v", freshOrphan, err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("Purge touched outside symlink target: %v", err)
	}
}

func TestWave2AE3b4ChunkedPurgeAndIncrementalVacuum(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	// 1. Brand-new database MUST have PRAGMA auto_vacuum = 2 (INCREMENTAL).
	var autoVacuum int
	if err := s.view(ctx, func(tx *txn) error {
		_, err := tx.get("PRAGMA auto_vacuum", nil, &autoVacuum)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if autoVacuum != 2 {
		t.Fatalf("new DB PRAGMA auto_vacuum = %d, want 2 (INCREMENTAL)", autoVacuum)
	}

	// 2. Insert > purgeChunkSize (6,200) old rows into audit_log and access_log so multi-chunk
	// deletion and incremental_vacuum(200) both exercise real page reclamation.
	oldTime := srv.clock.Add(-400 * 24 * time.Hour).UnixNano()
	const totalRows = purgeChunkSize + 1200
	padding := strings.Repeat("x", 200)
	if err := s.update(ctx, func(tx *txn) error {
		for i := range totalRows {
			if _, err := tx.exec(`INSERT INTO audit_log (time, account, ip, origin, action, target, detail)
				VALUES (?, 'admin', '192.0.2.1', 'api', 'test', 'zone', ?)`, oldTime, padding); err != nil {
				return err
			}
			if _, err := tx.exec(`INSERT INTO access_log (time, account, ip, method, route, status)
				VALUES (?, 'admin', '192.0.2.1', 'GET', ?, 200)`, oldTime, fmt.Sprintf("/v1/z/%d/%s", i, padding)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed chunked purge rows: %v", err)
	}

	var pagesBefore int
	if err := s.view(ctx, func(tx *txn) error {
		_, err := tx.get("PRAGMA page_count", nil, &pagesBefore)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	rep, err := s.Purge(ctx, RetentionOptions{})
	if err != nil {
		t.Fatalf("chunked Purge: %v", err)
	}
	if rep.AuditEntries != totalRows || rep.AccessEntries != totalRows {
		t.Fatalf("chunked Purge deleted (audit=%d, access=%d), want (%d, %d)",
			rep.AuditEntries, rep.AccessEntries, totalRows, totalRows)
	}
	if got := countTableRows(t, s, "SELECT count(*) FROM audit_log"); got != 0 {
		t.Fatalf("remaining audit_log = %d, want 0", got)
	}
	if got := countTableRows(t, s, "SELECT count(*) FROM access_log"); got != 0 {
		t.Fatalf("remaining access_log = %d, want 0", got)
	}

	var pagesAfter int
	if err := s.view(ctx, func(tx *txn) error {
		_, err := tx.get("PRAGMA page_count", nil, &pagesAfter)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if pagesAfter >= pagesBefore {
		t.Fatalf("incremental_vacuum did not reclaim pages: before=%d after=%d", pagesBefore, pagesAfter)
	}

	// 3. Verify opening an existing DB with auto_vacuum = NONE (0) keeps auto_vacuum = 0
	// and Purge's incremental_vacuum(200) is a harmless no-op.
	legacyDir := s.dir.path
	if _, err := s.writer.ExecContext(ctx, "PRAGMA auto_vacuum = NONE; VACUUM"); err != nil {
		t.Fatalf("switch to auto_vacuum=NONE: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, legacyDir)
	if err != nil {
		t.Fatalf("reopen auto_vacuum=NONE DB: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if err := s2.view(ctx, func(tx *txn) error {
		_, err := tx.get("PRAGMA auto_vacuum", nil, &autoVacuum)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if autoVacuum != 0 {
		t.Fatalf("expected auto_vacuum=0 after reopen, got %d", autoVacuum)
	}
	if _, err := s2.Purge(ctx, RetentionOptions{}); err != nil {
		t.Fatalf("Purge on auto_vacuum=NONE DB failed: %v", err)
	}
	// Multi-chunk FIFO access_log cap (> purgeChunkSize fresh rows) + incrementalVacuum(0) no-op.
	if err := s2.incrementalVacuum(ctx, 0); err != nil {
		t.Fatalf("incrementalVacuum(0) = %v", err)
	}
	freshTime := time.Now().UTC().UnixNano()
	const capSeed = purgeChunkSize + 300
	if err := s2.update(ctx, func(tx *txn) error {
		for i := range capSeed {
			if _, err := tx.exec(`INSERT INTO access_log (time, account, ip, method, route, status)
				VALUES (?, 'admin', '192.0.2.1', 'GET', ?, 200)`, freshTime, fmt.Sprintf("/v1/cap/%d", i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repCap, err := s2.Purge(ctx, RetentionOptions{AccessMaxRows: 25})
	if err != nil {
		t.Fatalf("multi-chunk AccessMaxRows Purge: %v", err)
	}
	if repCap.AccessEntries != capSeed-25 || countTableRows(t, s2, "SELECT count(*) FROM access_log") != 25 {
		t.Fatalf("multi-chunk AccessMaxRows = (deleted=%d, remaining=%d), want (%d, 25)",
			repCap.AccessEntries, countTableRows(t, s2, "SELECT count(*) FROM access_log"), capSeed-25)
	}
}

func TestAudit103AutoHintTargetCheck(t *testing.T) {
	ctx := t.Context()
	srv := newServer(t)
	s := srv.Store

	z := name("hints.example.")
	secret := name("secret-db.hints.example.")
	app := name("app.hints.example.")
	srv.commit(t, newZone("hints.example.",
		rr("hints.example.", "secret-db", dns.TypeA, "192.0.2.77"),
		rr("hints.example.", "app", dns.TypeA, "192.0.2.10"),
		rr("hints.example.", "app", dns.TypeAAAA, "2001:db8::10"),
	)...)

	errDenied := errors.New("target denied")
	allowOnlyApp := RRsetCommitOptions{
		CheckAutoHintTarget: func(target dns.Name) error {
			if target.Equal(app) {
				return nil
			}
			return errDenied
		},
	}

	httpsSecret, err := dns.ParseRRset(app, dns.TypeHTTPS, 300, []string{`1 secret-db.hints.example. alpn="h2"`}, z)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Denied target fails in both dry=true and dry=false (and also for nonexistent targets: zero oracle).
	httpsMissing, err := dns.ParseRRset(app, dns.TypeHTTPS, 300, []string{`1 nope.hints.example. alpn="h2"`}, z)
	if err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		for _, rrs := range []dns.RRset{httpsSecret, httpsMissing} {
			rrCopy := rrs
			_, cerr := s.CommitRRsets(ctx, "editor", SourceAPI, dry, []RRsetEdit{{
				EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Value: Value{RRset: &rrCopy}},
				Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
			}}, nil, nil, allowOnlyApp)
			if !errors.Is(cerr, errDenied) {
				t.Fatalf("dry=%v target=%v: err = %v, want %v", dry, dns.SVCBHintTargets(rrCopy), cerr, errDenied)
			}
		}
	}

	// 2. Admin saves app HTTPS with auto_hints: true pointing to secret-db (no restriction callback).
	adminRes, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Value: Value{RRset: &httpsSecret}},
		Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("admin seed auto_hints HTTPS: %v", err)
	}

	// 3. Editing existing auto_hints=true RRset WITHOUT setting auto_hints=false inherits auto_hints=true
	//    and MUST still be rejected by CheckAutoHintTarget in both dry=true and dry=false.
	httpsSecretEdited, err := dns.ParseRRset(app, dns.TypeHTTPS, 300, []string{`1 secret-db.hints.example. alpn="h2,h3"`}, z)
	if err != nil {
		t.Fatal(err)
	}
	for _, dry := range []bool{true, false} {
		_, cerr := s.CommitRRsets(ctx, "editor", SourceAPI, dry, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Base: adminRes.Version, Value: Value{RRset: &httpsSecretEdited}},
		}}, nil, nil, allowOnlyApp)
		if !errors.Is(cerr, errDenied) {
			t.Fatalf("inherited auto_hints dry=%v: err = %v, want %v", dry, cerr, errDenied)
		}
	}

	// 4. Turning auto_hints off explicitly allows saving the edit.
	offRes, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Base: adminRes.Version, Value: Value{RRset: &httpsSecretEdited}},
		Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: false},
	}}, nil, nil, allowOnlyApp)
	if err != nil {
		t.Fatalf("save with auto_hints=false failed: %v", err)
	}

	// 5. Self-target "." resolves to app.hints.example. (allowed) and refreshes ipv4hint + ipv6hint.
	httpsSelf, err := dns.ParseRRset(app, dns.TypeHTTPS, 300, []string{`1 . alpn="h2"`}, z)
	if err != nil {
		t.Fatal(err)
	}
	selfRes, err := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Base: offRes.Version, Value: Value{RRset: &httpsSelf}},
		Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
	}}, nil, nil, allowOnlyApp)
	if err != nil {
		t.Fatalf("allowed self-target auto_hints failed: %v", err)
	}
	if len(selfRes.Changes) == 0 || selfRes.Changes[0].Value.RRset == nil {
		t.Fatalf("missing updated RRset in result: %+v", selfRes)
	}
	gotText := ""
	for rec := range selfRes.Changes[0].Value.RRset.Records() {
		gotText = string(dns.AppendData(nil, rec.Type, rec.Data))
	}
	if !strings.Contains(gotText, "ipv4hint=192.0.2.10") || !strings.Contains(gotText, "ipv6hint=2001:db8::10") {
		t.Fatalf("self-target hints not refreshed: %q", gotText)
	}

	// 6. Disabled zone still invokes CheckAutoHintTarget before previewZone check.
	zi, _ := s.ZoneInfo(ZoneKey(z))
	if _, err := s.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(z), Base: zi.Version,
		SetDisabled: true, Disabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, cerr := s.CommitRRsets(ctx, "editor", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z, app, dns.TypeHTTPS), Base: selfRes.Version, Value: Value{RRset: &httpsSecret}},
		Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
	}}, nil, nil, allowOnlyApp)
	if !errors.Is(cerr, errDenied) {
		t.Fatalf("disabled zone CheckAutoHintTarget err = %v, want %v", cerr, errDenied)
	}
	_ = secret
}
