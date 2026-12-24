package store

import (
	"errors"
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
