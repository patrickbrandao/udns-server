package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestPurgeExpiredRRsetsAndZoneDisabled(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	zone := name("example.com.")
	soa, _ := dns.ParseRRset(zone, dns.TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, zone)
	ns, _ := dns.ParseRRset(zone, dns.TypeNS, 3600, []string{"ns1.example.com."}, zone)
	tmpName := name("temp.example.com.")
	tmpA, _ := dns.ParseRRset(tmpName, dns.TypeA, 60, []string{"192.0.2.99"}, zone)

	past := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	future := past.Add(2 * time.Hour)
	zd := ZoneData{
		RRsetMeta: map[string]RRsetMeta{
			RRsetMetaKey(tmpName, dns.TypeA): {Comment: "temporary", ExpiresAt: &past},
		},
	}
	res, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(zone), Value: Value{Data: EncodeZoneData(zd)}},
			{Key: RRsetKey(zone, zone, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(zone, zone, dns.TypeNS), Value: Value{RRset: &ns}},
			{Key: RRsetKey(zone, tmpName, dns.TypeA), Value: Value{RRset: &tmpA}},
		},
	})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	if z := s.Zones().Find(tmpName, dns.TypeA); z == nil {
		t.Fatal("zone should be served when enabled")
	}

	// Purge at future removes expired temp.example.com A record via synchronized batch.
	removed, err := s.PurgeExpiredRRsets(ctx, future)
	if err != nil || removed != 1 {
		t.Fatalf("PurgeExpiredRRsets: removed=%d err=%v", removed, err)
	}
	if _, err := s.Item(ctx, RRsetKey(zone, tmpName, dns.TypeA)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired RRset should be not found, got err=%v", err)
	}

	// Disabling the zone omits it from Zones() while keeping it stored.
	zItem, err := s.Item(ctx, ZoneKey(zone))
	if err != nil {
		t.Fatal(err)
	}
	zd2 := ParseZoneData(zItem.Value.Data)
	zd2.Disabled = true
	if _, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items:  []EditItem{{Key: ZoneKey(zone), Base: zItem.Version, Value: Value{Data: EncodeZoneData(zd2)}}},
	}); err != nil {
		t.Fatalf("disable zone: %v", err)
	}
	if z := s.Zones().Find(zone, dns.TypeSOA); z != nil {
		t.Fatalf("disabled zone should not be served: %v (prev version %s)", z.Name(), res.Version)
	}
}

func TestPurgeExpiredLegacyRRsetMetaRFC2317Slash(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	rev := name("2.0.192.in-addr.arpa.")
	soa, _ := dns.ParseRRset(rev, dns.TypeSOA, 3600, []string{"ns1.example.net. admin.example.net. 1 3600 600 86400 300"}, rev)
	ns, _ := dns.ParseRRset(rev, dns.TypeNS, 3600, []string{"ns1.example.net."}, rev)
	slashOwner := name("0/25.2.0.192.in-addr.arpa.")
	slashCNAME, _ := dns.ParseRRset(slashOwner, dns.TypeCNAME, 300, []string{"sub.example.net."}, rev)

	past := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	future := past.Add(time.Hour)
	zd := ZoneData{
		RRsetMeta: map[string]RRsetMeta{
			RRsetMetaKey(slashOwner, dns.TypeCNAME): {Comment: "rfc2317", ExpiresAt: &past},
		},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(rev), Value: Value{Data: EncodeZoneData(zd)}},
			{Key: RRsetKey(rev, rev, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(rev, rev, dns.TypeNS), Value: Value{RRset: &ns}},
			{Key: RRsetKey(rev, slashOwner, dns.TypeCNAME), Value: Value{RRset: &slashCNAME}},
		},
	}); err != nil {
		t.Fatalf("seed RFC 2317 zone: %v", err)
	}

	removed, err := s.PurgeExpiredRRsets(ctx, future)
	if err != nil || removed != 1 {
		t.Fatalf("PurgeExpiredRRsets on RFC 2317 owner with '/': removed=%d err=%v", removed, err)
	}
	if _, err := s.Item(ctx, RRsetKey(rev, slashOwner, dns.TypeCNAME)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired RFC 2317 CNAME still present: %v", err)
	}
	zItem, err := s.Item(ctx, ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	if len(ParseZoneData(zItem.Value.Data).RRsetMeta) != 0 {
		t.Fatalf("legacy RFC 2317 RRsetMeta entry not cleaned: %s", zItem.Value.Data)
	}
}

func TestPurgeExpiredRRsetsApexAndLegacyCleanupBranches(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	z := name("exp-branches.example.")
	soa, _ := dns.ParseRRset(z, dns.TypeSOA, 3600, []string{"ns1.exp-branches.example. admin.exp-branches.example. 1 3600 600 86400 300"}, z)
	ns, _ := dns.ParseRRset(z, dns.TypeNS, 3600, []string{"ns1.exp-branches.example."}, z)
	webName := name("web.exp-branches.example.")
	webRR, _ := dns.ParseRRset(webName, dns.TypeA, 300, []string{"192.0.2.10"}, z)
	nativeName := name("native.exp-branches.example.")
	nativeRR, _ := dns.ParseRRset(nativeName, dns.TypeA, 300, []string{"192.0.2.11"}, z)

	past := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	future := past.Add(time.Hour)

	// Seed zone with legacy RRsetMeta covering:
	// - malformed key,
	// - apex NS with expires_at + comment (must strip expires_at and keep comment),
	// - apex SOA with expires_at only (must remove entry from legacy map),
	// - missing RRset (must clean up legacy entry),
	// - RRset that also has native rrset.meta (must clean legacy entry without deleting),
	// - regular expired RRset (must delete).
	zd := ZoneData{
		RRsetMeta: map[string]RRsetMeta{
			"invalidkey":                                      {ExpiresAt: &past},
			RRsetMetaKey(z, dns.TypeNS):                       {Comment: "keep-ns", ExpiresAt: &past},
			RRsetMetaKey(z, dns.TypeSOA):                      {ExpiresAt: &past},
			RRsetMetaKey(name("gone."+z.String()), dns.TypeA): {ExpiresAt: &past},
			RRsetMetaKey(nativeName, dns.TypeA):               {ExpiresAt: &past},
			RRsetMetaKey(webName, dns.TypeA):                  {ExpiresAt: &past},
		},
	}
	if _, err := s.Commit(ctx, Edit{
		Author: "admin",
		Source: SourceAPI,
		Items: []EditItem{
			{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}},
			{Key: RRsetKey(z, z, dns.TypeSOA), Value: Value{RRset: &soa}},
			{Key: RRsetKey(z, z, dns.TypeNS), Value: Value{RRset: &ns, Meta: &RRsetMeta{Comment: "native-ns", ExpiresAt: &past}}},
			{Key: RRsetKey(z, webName, dns.TypeA), Value: Value{RRset: &webRR}},
			{Key: RRsetKey(z, nativeName, dns.TypeA), Value: Value{RRset: &nativeRR, Meta: &RRsetMeta{Comment: "native-override"}}},
		},
	}); err != nil {
		t.Fatalf("seed exp-branches zone: %v", err)
	}

	removed, err := s.PurgeExpiredRRsets(ctx, future)
	if err != nil {
		t.Fatalf("PurgeExpiredRRsets: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1 (web only)", removed)
	}
	// Apex NS must remain intact with native expires_at stripped and comment preserved.
	nsItem, err := s.Item(ctx, RRsetKey(z, z, dns.TypeNS))
	if err != nil {
		t.Fatalf("apex NS missing: %v", err)
	}
	if nsItem.Value.Meta == nil || nsItem.Value.Meta.ExpiresAt != nil || nsItem.Value.Meta.Comment != "native-ns" {
		t.Fatalf("apex NS meta after purge = %+v", nsItem.Value.Meta)
	}
	// Native-overridden RRset must not be deleted by legacy map.
	if _, err := s.Item(ctx, RRsetKey(z, nativeName, dns.TypeA)); err != nil {
		t.Fatalf("native-overridden RRset unexpectedly deleted: %v", err)
	}
	// Legacy map must keep only apex NS comment (with expires_at cleared).
	zItem, err := s.Item(ctx, ZoneKey(z))
	if err != nil {
		t.Fatal(err)
	}
	gotZD := ParseZoneData(zItem.Value.Data)
	nsMeta, ok := gotZD.RRsetMeta[RRsetMetaKey(z, dns.TypeNS)]
	if !ok || nsMeta.Comment != "keep-ns" || nsMeta.ExpiresAt != nil || len(gotZD.RRsetMeta) != 1 {
		t.Fatalf("legacy RRsetMeta after cleanup = %+v", gotZD.RRsetMeta)
	}
}

func TestAudit090PurgeExpiredChunkedBisectionAndZoneIsolation(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s)

	now := time.Now().UTC().Truncate(time.Second)
	past := now.Add(-time.Hour)

	z1 := name("bulk-exp.example.")
	z2 := name("bigtxt-exp.example.")
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: newZone(z1.String())}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(ctx, Edit{Author: "admin", Source: SourceAPI, Items: newZone(z2.String())}); err != nil {
		t.Fatal(err)
	}

	// 1. Create > purgeChunkMaxItems (270) expired A RRsets in z1 plus an HTTPS record with auto_hints: true.
	const totalBulk = 270
	for start := 0; start < totalBulk; start += 90 {
		var edits []RRsetEdit
		for i := start; i < min(start+90, totalBulk); i++ {
			hn := name(fmt.Sprintf("a%d.bulk-exp.example.", i))
			rr, err := dns.ParseRRset(hn, dns.TypeA, 300, []string{fmt.Sprintf("192.0.2.%d", (i%250)+1)}, z1)
			if err != nil {
				t.Fatal(err)
			}
			edits = append(edits, RRsetEdit{
				EditItem: EditItem{Key: RRsetKey(z1, hn, dns.TypeA), Value: Value{RRset: &rr}},
				Meta:     &RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &past},
			})
		}
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, edits, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	httpsName := name("a0.bulk-exp.example.")
	httpsRR, err := dns.ParseRRset(httpsName, dns.TypeHTTPS, 300, []string{`1 . ipv4hint=192.0.2.1`}, z1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
		EditItem: EditItem{Key: RRsetKey(z1, httpsName, dns.TypeHTTPS), Value: Value{RRset: &httpsRR}},
		Meta:     &RRsetMetaPatch{SetAutoHints: true, AutoHints: true},
	}}, nil, nil); err != nil {
		t.Fatal(err)
	}

	// 2. Create 60 large TXT RRsets (~20 KiB each, total ~1.2 MiB > MaxBatchSize 1 MiB) in z2.
	bigRecs := make([]string, 100)
	for i := range bigRecs {
		bigRecs[i] = fmt.Sprintf(`"%03d-%s"`, i, strings.Repeat("x", 190))
	}
	const totalBig = 60
	for i := range totalBig {
		tn := name(fmt.Sprintf("t%d.bigtxt-exp.example.", i))
		rr, err := dns.ParseRRset(tn, dns.TypeTXT, 300, bigRecs, z2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitRRsets(ctx, "admin", SourceAPI, false, []RRsetEdit{{
			EditItem: EditItem{Key: RRsetKey(z2, tn, dns.TypeTXT), Value: Value{RRset: &rr}},
			Meta:     &RRsetMetaPatch{SetExpiresAt: true, ExpiresAt: &past},
		}}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := s.PurgeExpiredRRsets(ctx, now)
	if err != nil {
		t.Fatalf("PurgeExpiredRRsets: %v", err)
	}
	if removed != totalBulk+totalBig {
		t.Fatalf("PurgeExpiredRRsets removed = %d, want %d", removed, totalBulk+totalBig)
	}
}
