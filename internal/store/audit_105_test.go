package store

import (
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func audit105MakeCatalogRRsets(t *testing.T, zone dns.Name, serial uint32, member string) []dns.RRset {
	t.Helper()
	soa := mustParseRR(t, zone, dns.TypeSOA, 3600, []string{
		"invalid. hostmaster.invalid. " + formatUint32(serial) + " 3600 600 86400 300",
	}, zone)
	ns := mustParseRR(t, zone, dns.TypeNS, 3600, []string{"invalid."}, zone)
	ver := mustParseRR(t, name("version."+zone.String()), dns.TypeTXT, 0, []string{`"2"`}, zone)
	ptr := mustParseRR(t, name("m1.zones."+zone.String()), dns.TypePTR, 0, []string{member}, zone)
	return []dns.RRset{soa, ns, ver, ptr}
}

func audit105MakeSecondaryRRsets(t *testing.T, zone dns.Name, serial uint32, host, ip string) []dns.RRset {
	t.Helper()
	soa := mustParseRR(t, zone, dns.TypeSOA, 3600, []string{
		"ns1." + zone.String() + " hostmaster." + zone.String() + " " + formatUint32(serial) + " 3600 600 86400 300",
	}, zone)
	ns := mustParseRR(t, zone, dns.TypeNS, 3600, []string{"ns1." + zone.String()}, zone)
	a := mustParseRR(t, name(host+"."+zone.String()), dns.TypeA, 300, []string{ip}, zone)
	return []dns.RRset{soa, ns, a}
}

func formatUint32(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestAudit105B301SecondaryTransitionsAndConcurrentOpCreate(t *testing.T) {
	baseTime := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	exp := baseTime.Add(24 * time.Hour)

	t.Run("a_concurrent_opcreate_secondary_catalog_loses_to_secondary", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime.Add(5 * time.Second)

		z := name("cat-race.example.")
		// nodeA creates secondary_catalog at V1 and stores private catalog RRsets locally.
		_ = nodeA.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondaryCatalog,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		catSets := audit105MakeCatalogRRsets(t, z, 100, "secret-customer.example.")
		if err := nodeA.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 100, State: "active", ExpireAt: exp,
		}, catSets); err != nil {
			t.Fatalf("SaveSecondaryZone(catalog): %v", err)
		}
		if nodeA.ServedSnapshot().Zones.Find(z, dns.TypeSOA) != nil {
			t.Fatal("secondary_catalog must not be served before concurrent OpCreate")
		}

		// nodeB concurrently creates the same zone name as secondary at V2 > V1 (OpCreate).
		bV2 := nodeB.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.20", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		if len(bV2.Changes) != 1 || bV2.Changes[0].Op != OpCreate {
			t.Fatalf("expected single OpCreate batch, got %+v", bV2.Changes)
		}

		// Apply V2 on nodeA: V2 wins over V1 without OpDelete/OpRecreate (not voided).
		if _, err := nodeA.Apply(ctx, bV2); err != nil {
			t.Fatalf("nodeA.Apply(bV2): %v", err)
		}

		zi, ok := nodeA.ZoneInfo(ZoneKey(z))
		if !ok || zi.Kind != ZoneKindSecondary || zi.Transfer == nil || len(zi.Transfer.Primaries) != 1 || zi.Transfer.Primaries[0].Address != "198.51.100.20" {
			t.Fatalf("unexpected ZoneInfo after V2 win: %+v (ok=%v)", zi, ok)
		}
		if st, found, err := nodeA.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("local_secondary_state must be cleared, got (%+v, found=%v, err=%v)", st, found, err)
		}
		if sets, err := nodeA.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("local_secondary_rrset must be empty, got len=%d err=%v", len(sets), err)
		}
		if gotSerial := nodeA.ZoneSerial(z); gotSerial != 0 {
			t.Fatalf("ZoneSerial = %d, want 0", gotSerial)
		}
		snap := nodeA.ServedSnapshot()
		if snap.Zones.Find(z, dns.TypeSOA) != nil || snap.Zones.Find(name("m1.zones."+z.String()), dns.TypePTR) != nil {
			t.Fatal("private catalog RRsets leaked into ServedSnapshot.Zones!")
		}
		if st, ok := snap.SecondaryStatus(z); !ok || st.State != "pending" {
			t.Fatalf("SecondaryStatus = (%+v, %v), want (pending, true)", st, ok)
		}
		if zc := nodeA.copies.Load().zones[ZoneKey(z)]; zc == nil || zc.served != nil {
			t.Fatalf("zoneCopy.served = %v, want nil", zc)
		}
	})

	t.Run("b_concurrent_opcreate_secondary_loses_to_secondary_other_primary", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime.Add(5 * time.Second)

		z := name("sec-race.example.")
		_ = nodeA.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.1", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		oldSets := audit105MakeSecondaryRRsets(t, z, 500, "old", "203.0.113.1")
		if err := nodeA.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 500, State: "active", ExpireAt: exp,
		}, oldSets); err != nil {
			t.Fatalf("SaveSecondaryZone(old): %v", err)
		}
		if nodeA.ServedSnapshot().Zones.Find(name("old."+z.String()), dns.TypeA) == nil {
			t.Fatal("expected old RRset served before V2 Apply")
		}

		// nodeB concurrently creates the same secondary zone pointing at another primary (V2 > V1).
		bV2 := nodeB.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.2", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		if _, err := nodeA.Apply(ctx, bV2); err != nil {
			t.Fatalf("nodeA.Apply(bV2): %v", err)
		}

		if st, found, err := nodeA.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("local_secondary_state must be cleared, got (%+v, found=%v, err=%v)", st, found, err)
		}
		if sets, err := nodeA.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("local_secondary_rrset must be empty, got len=%d err=%v", len(sets), err)
		}
		if gotSerial := nodeA.ZoneSerial(z); gotSerial != 0 {
			t.Fatalf("stale serial preserved: got %d, want 0", gotSerial)
		}
		snap := nodeA.ServedSnapshot()
		if snap.Zones.Find(z, dns.TypeSOA) != nil || snap.Zones.Find(name("old."+z.String()), dns.TypeA) != nil {
			t.Fatal("stale RRsets from V1 still served after V2 OpCreate won")
		}
		if st, ok := snap.SecondaryStatus(z); !ok || st.State != "pending" {
			t.Fatalf("SecondaryStatus = (%+v, %v), want (pending, true)", st, ok)
		}
		if zc := nodeA.copies.Load().zones[ZoneKey(z)]; zc == nil || zc.served != nil {
			t.Fatalf("zoneCopy.served = %v, want nil", zc)
		}
	})

	t.Run("c_out_of_order_older_opcreate_does_not_wipe_winner", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime.Add(5 * time.Second)
		nodeC := newServer(t)
		nodeC.clock = baseTime.Add(2 * time.Second)

		z := name("sec-ooo.example.")
		// V1 (oldest, secondary_catalog) and V1b (older, secondary) created concurrently before V2.
		bV1 := nodeA.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondaryCatalog,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.1", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		bV1b := nodeC.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.3", Port: 53, Transport: "tcp"}},
				},
			})},
		})

		// V2 (newest) created on nodeB and already transferred and active.
		_ = nodeB.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.20", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		liveSets := audit105MakeSecondaryRRsets(t, z, 777, "live", "203.0.113.77")
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 777, State: "active", ExpireAt: exp,
		}, liveSets); err != nil {
			t.Fatalf("SaveSecondaryZone(live): %v", err)
		}

		// Out-of-order older OpCreates arrive on winner nodeB: local_secondary_* MUST remain intact.
		for _, oldBatch := range []Batch{bV1, bV1b} {
			if _, err := nodeB.Apply(ctx, oldBatch); err != nil {
				t.Fatalf("nodeB.Apply(older OpCreate): %v", err)
			}
			st, found, err := nodeB.SecondaryState(ctx, z)
			if err != nil || !found || st.Serial != 777 || st.State != "active" {
				t.Fatalf("older OpCreate disrupted local_secondary_state: (%+v, found=%v, err=%v)", st, found, err)
			}
			sets, err := nodeB.SecondaryRRsets(ctx, z)
			if err != nil || len(sets) != 3 {
				t.Fatalf("older OpCreate disrupted local_secondary_rrset: len=%d err=%v", len(sets), err)
			}
			snap := nodeB.ServedSnapshot()
			if snap.Zones.Find(name("live."+z.String()), dns.TypeA) == nil {
				t.Fatal("winner served RRset disappeared after older OpCreate arrived")
			}
			if sSt, ok := snap.SecondaryStatus(z); !ok || sSt.State != "active" {
				t.Fatalf("winner SecondaryStatus = (%+v, %v), want active", sSt, ok)
			}
		}
	})

	t.Run("d_set_zone_transfer_config_secondary_catalog_toggle_apply_and_snapshot", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime

		z := name("toggle-sec.example.")
		ep := []PrimaryEndpoint{{Address: "198.51.100.30", Port: 53, Transport: "tcp"}}
		bInit := nodeA.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind:     ZoneKindSecondaryCatalog,
				Transfer: &ZoneTransferConfig{Primaries: ep},
			})},
		})
		if _, err := nodeB.Apply(ctx, bInit); err != nil {
			t.Fatalf("nodeB.Apply(init): %v", err)
		}

		// 1. Apply: secondary_catalog -> secondary clears local_secondary_*.
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 200, State: "active", ExpireAt: exp,
		}, audit105MakeCatalogRRsets(t, z, 200, "private-a.example.")); err != nil {
			t.Fatalf("SaveSecondaryZone(cat): %v", err)
		}
		zi, _ := nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		resToSec, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{Primaries: ep},
			Author:   "admin", Source: SourceAPI,
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(->secondary): %v", err)
		}
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, resToSec)); err != nil {
			t.Fatalf("nodeB.Apply(->secondary): %v", err)
		}
		if st, found, err := nodeB.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("Apply(secondary_catalog->secondary): state not cleared (%+v, %v, %v)", st, found, err)
		}
		if sets, err := nodeB.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("Apply(secondary_catalog->secondary): rrsets not cleared (%d, %v)", len(sets), err)
		}
		if nodeB.ServedSnapshot().Zones.Find(z, dns.TypeSOA) != nil {
			t.Fatal("Apply(secondary_catalog->secondary): catalog leaked into ServedSnapshot.Zones")
		}
		if st, ok := nodeB.ServedSnapshot().SecondaryStatus(z); !ok || st.State != "pending" {
			t.Fatalf("Apply(secondary_catalog->secondary): status = (%+v, %v), want pending", st, ok)
		}

		// 2. Apply: secondary -> secondary_catalog clears local_secondary_*.
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 201, State: "active", ExpireAt: exp,
		}, audit105MakeSecondaryRRsets(t, z, 201, "www", "203.0.113.201")); err != nil {
			t.Fatalf("SaveSecondaryZone(sec): %v", err)
		}
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		resToCat, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondaryCatalog,
			Transfer: &ZoneTransferConfig{Primaries: ep},
			Author:   "admin", Source: SourceAPI,
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(->secondary_catalog): %v", err)
		}
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, resToCat)); err != nil {
			t.Fatalf("nodeB.Apply(->secondary_catalog): %v", err)
		}
		if st, found, err := nodeB.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("Apply(secondary->secondary_catalog): state not cleared (%+v, %v, %v)", st, found, err)
		}
		if sets, err := nodeB.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("Apply(secondary->secondary_catalog): rrsets not cleared (%d, %v)", len(sets), err)
		}
		if nodeB.ServedSnapshot().Zones.Find(z, dns.TypeSOA) != nil {
			t.Fatal("Apply(secondary->secondary_catalog): zone still served in Zones")
		}

		// 3. ImportSnapshot (newGroup=false): secondary_catalog -> secondary clears local_secondary_*.
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 202, State: "active", ExpireAt: exp,
		}, audit105MakeCatalogRRsets(t, z, 202, "private-snap.example.")); err != nil {
			t.Fatalf("SaveSecondaryZone(cat snap): %v", err)
		}
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		if _, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{Primaries: ep},
			Author:   "admin", Source: SourceAPI,
		}); err != nil {
			t.Fatalf("SetZoneTransferConfig(snap ->secondary): %v", err)
		}
		if err := nodeB.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeA.Store)); err != nil {
			t.Fatalf("ImportSnapshot(secondary_catalog->secondary): %v", err)
		}
		if st, found, err := nodeB.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("ImportSnapshot(secondary_catalog->secondary): state not cleared (%+v, %v, %v)", st, found, err)
		}
		if sets, err := nodeB.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("ImportSnapshot(secondary_catalog->secondary): rrsets not cleared (%d, %v)", len(sets), err)
		}
		if nodeB.ServedSnapshot().Zones.Find(z, dns.TypeSOA) != nil {
			t.Fatal("ImportSnapshot(secondary_catalog->secondary): catalog leaked into ServedSnapshot.Zones")
		}
		if st, ok := nodeB.ServedSnapshot().SecondaryStatus(z); !ok || st.State != "pending" {
			t.Fatalf("ImportSnapshot(secondary_catalog->secondary): status = (%+v, %v), want pending", st, ok)
		}

		// 4. ImportSnapshot (newGroup=false): secondary -> secondary_catalog clears local_secondary_*.
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 203, State: "active", ExpireAt: exp,
		}, audit105MakeSecondaryRRsets(t, z, 203, "www", "203.0.113.203")); err != nil {
			t.Fatalf("SaveSecondaryZone(sec snap): %v", err)
		}
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		if _, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondaryCatalog,
			Transfer: &ZoneTransferConfig{Primaries: ep},
			Author:   "admin", Source: SourceAPI,
		}); err != nil {
			t.Fatalf("SetZoneTransferConfig(snap ->secondary_catalog): %v", err)
		}
		if err := nodeB.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeA.Store)); err != nil {
			t.Fatalf("ImportSnapshot(secondary->secondary_catalog): %v", err)
		}
		if st, found, err := nodeB.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("ImportSnapshot(secondary->secondary_catalog): state not cleared (%+v, %v, %v)", st, found, err)
		}
		if sets, err := nodeB.SecondaryRRsets(ctx, z); err != nil || len(sets) != 0 {
			t.Fatalf("ImportSnapshot(secondary->secondary_catalog): rrsets not cleared (%d, %v)", len(sets), err)
		}
		if nodeB.ServedSnapshot().Zones.Find(z, dns.TypeSOA) != nil {
			t.Fatal("ImportSnapshot(secondary->secondary_catalog): zone still served")
		}
	})

	t.Run("e_put_transfer_and_change_of_ownership_preserve_local_secondary", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime

		z := name("preserve-sec.example.")
		bInit := nodeA.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries:    []PrimaryEndpoint{{Address: "198.51.100.40", Port: 53, Transport: "tcp"}},
					OwnerCatalog: "cat-a.example.",
					CatalogUID:   "uid-1",
				},
			})},
		})
		if _, err := nodeB.Apply(ctx, bInit); err != nil {
			t.Fatalf("nodeB.Apply(init): %v", err)
		}
		if err := nodeB.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 300, State: "active", ExpireAt: exp,
		}, audit105MakeSecondaryRRsets(t, z, 300, "www", "203.0.113.40")); err != nil {
			t.Fatalf("SaveSecondaryZone: %v", err)
		}

		assertPreserved := func(step string) {
			t.Helper()
			st, found, err := nodeB.SecondaryState(ctx, z)
			if err != nil || !found || st.Serial != 300 || st.State != "active" {
				t.Fatalf("%s: local_secondary_state lost: (%+v, found=%v, err=%v)", step, st, found, err)
			}
			sets, err := nodeB.SecondaryRRsets(ctx, z)
			if err != nil || len(sets) != 3 {
				t.Fatalf("%s: local_secondary_rrset lost: len=%d err=%v", step, len(sets), err)
			}
			if nodeB.ServedSnapshot().Zones.Find(name("www."+z.String()), dns.TypeA) == nil {
				t.Fatalf("%s: served RRset disappeared", step)
			}
		}

		// 1. Normal PUT /transfer (same kind, same created, updated primary & minimum_refresh) via Apply.
		zi, _ := nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		resPut, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{
				Primaries:      []PrimaryEndpoint{{Address: "198.51.100.41", Port: 853, Transport: "dot"}},
				MinimumRefresh: 120,
				OwnerCatalog:   "cat-a.example.",
				CatalogUID:     "uid-1",
			},
			Author: "admin", Source: SourceAPI,
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(normal put): %v", err)
		}
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, resPut)); err != nil {
			t.Fatalf("nodeB.Apply(normal put): %v", err)
		}
		assertPreserved("normal PUT /transfer via Apply")

		// 2. Change of Ownership (ownerCatalog changes, same kind, same created) via Apply.
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		resCOO, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{
				Primaries:    []PrimaryEndpoint{{Address: "198.51.100.41", Port: 853, Transport: "dot"}},
				OwnerCatalog: "cat-b.example.",
				CatalogUID:   "uid-coo",
			},
			Author: "admin", Source: SourceAPI,
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(COO): %v", err)
		}
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, resCOO)); err != nil {
			t.Fatalf("nodeB.Apply(COO): %v", err)
		}
		assertPreserved("Change of Ownership via Apply")

		// 3. Normal PUT /transfer + COO via ImportSnapshot (newGroup=false) also preserve local_secondary_*.
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		if _, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{
				Primaries:    []PrimaryEndpoint{{Address: "198.51.100.42", Port: 53, Transport: "tcp"}},
				OwnerCatalog: "cat-c.example.",
				CatalogUID:   "uid-coo-2",
			},
			Author: "admin", Source: SourceAPI,
		}); err != nil {
			t.Fatalf("SetZoneTransferConfig(COO snap): %v", err)
		}
		if err := nodeB.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeA.Store)); err != nil {
			t.Fatalf("ImportSnapshot(COO): %v", err)
		}
		assertPreserved("Change of Ownership via ImportSnapshot")

		// 4. Sanity check: UID rotation within the SAME ownerCatalog still resets local_secondary_* (RFC 9432 §4.1).
		zi, _ = nodeA.ZoneInfo(ZoneKey(z))
		nodeA.after(time.Second)
		resRot, err := nodeA.SetZoneTransferConfig(ctx, ZoneTransferChange{
			Zone: ZoneKey(z), Base: zi.Version, Kind: ZoneKindSecondary,
			Transfer: &ZoneTransferConfig{
				Primaries:    []PrimaryEndpoint{{Address: "198.51.100.42", Port: 53, Transport: "tcp"}},
				OwnerCatalog: "cat-c.example.",
				CatalogUID:   "uid-rotated",
			},
			Author: "admin", Source: SourceAPI,
		})
		if err != nil {
			t.Fatalf("SetZoneTransferConfig(uid rotation): %v", err)
		}
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, resRot)); err != nil {
			t.Fatalf("nodeB.Apply(uid rotation): %v", err)
		}
		if st, found, err := nodeB.SecondaryState(ctx, z); err != nil || found {
			t.Fatalf("UID rotation should clear local_secondary_state, got (%+v, %v, %v)", st, found, err)
		}
	})
}

func TestAudit105B3L1AutoPTRRecompiledWhenDNSSECDisabled(t *testing.T) {
	ctx := t.Context()
	baseTime := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)

	nodeA := newServer(t)
	nodeA.clock = baseTime
	nodeB := newServer(t)
	nodeB.clock = baseTime

	rev := name("2.0.192.in-addr.arpa.")
	bInit := nodeA.commit(t, newZone("2.0.192.in-addr.arpa.")...)
	if _, err := nodeB.Apply(ctx, bInit); err != nil {
		t.Fatalf("nodeB.Apply(init): %v", err)
	}

	// Concurrently: nodeA enables DNSSEC while nodeB enables Auto-PTR on the same reverse zone.
	nodeA.after(time.Second)
	dState, err := nodeA.DNSSEC(ZoneKey(rev))
	if err != nil {
		t.Fatalf("DNSSEC(rev): %v", err)
	}
	resDNSSEC, err := nodeA.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dState.Version,
		Action: EnableDNSSEC, Denial: DenialNSEC3,
		NewKey: NewDNSSECKey{
			Algorithm: 13,
			PublicKey: make([]byte, 68),
			Private:   Private("dummy-secret-material-32-bytes!!"),
		},
	})
	if err != nil {
		t.Fatalf("EnableDNSSEC on nodeA: %v", err)
	}

	nodeB.after(2 * time.Second)
	ziB, _ := nodeB.ZoneInfo(ZoneKey(rev))
	resAutoPTR, err := nodeB.SetZoneOptions(ctx, ZoneOptionsChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: ziB.Version,
		SetAutoPTR: true,
		AutoPTR:    &AutoPTRConfig{Enabled: true, Prefix: "dyn-", Suffix: "isp.example.", Separator: "-", TTL: 300},
	})
	if err != nil {
		t.Fatalf("SetZoneOptions(auto_ptr) on nodeB: %v", err)
	}
	if nodeB.ServedSnapshot().AutoPTR(rev) == nil {
		t.Fatal("expected AutoPTR active on nodeB before DNSSEC sync")
	}

	// Apply nodeB's Auto-PTR onto nodeA (which already has DNSSEC enabled): under D-0072,
	// AutoPTR coexists with DNSSEC via on-the-fly signing and is compiled immediately on nodeA.
	if _, err := nodeA.Apply(ctx, nodeB.batch(t, resAutoPTR)); err != nil {
		t.Fatalf("nodeA.Apply(auto_ptr): %v", err)
	}
	if ap := nodeA.ServedSnapshot().AutoPTR(rev); ap == nil || ap.TTL != 300 {
		t.Fatalf("AutoPTR must be active alongside DNSSEC on nodeA (D-0072), got %+v", ap)
	}
	if ziA, ok := nodeA.ZoneInfo(ZoneKey(rev)); !ok || ziA.AutoPTR == nil || !ziA.AutoPTR.Enabled {
		t.Fatalf("expected persisted AutoPTR enabled in nodeA zone metadata, got %+v", ziA)
	}

	// Apply nodeA's DNSSEC onto nodeB (which had AutoPTR active): AutoPTR stays active alongside DNSSEC (D-0072)!
	if _, err := nodeB.Apply(ctx, nodeA.batch(t, resDNSSEC)); err != nil {
		t.Fatalf("nodeB.Apply(dnssec): %v", err)
	}
	if ap := nodeB.ServedSnapshot().AutoPTR(rev); ap == nil || ap.TTL != 300 {
		t.Fatalf("AutoPTR must remain active alongside DNSSEC on nodeB (D-0072), got %+v", ap)
	}

	// Disable and finish DNSSEC on nodeA (leaving zone metadata untouched: AutoPTR is still enabled in DB).
	nodeA.after(time.Second)
	dState, err = nodeA.DNSSEC(ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	resDis, err := nodeA.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dState.Version,
		Action: DisableDNSSEC,
	})
	if err != nil {
		t.Fatalf("DisableDNSSEC: %v", err)
	}
	nodeA.after(time.Second)
	dState, err = nodeA.DNSSEC(ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	resRmDS, err := nodeA.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dState.Version,
		Action: ConfirmDSRemoved,
	})
	if err != nil {
		t.Fatalf("ConfirmDSRemoved: %v", err)
	}
	nodeA.after(time.Second)
	dState, err = nodeA.DNSSEC(ZoneKey(rev))
	if err != nil {
		t.Fatal(err)
	}
	resFin, err := nodeA.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "admin", Source: SourceAPI, Zone: ZoneKey(rev), Base: dState.Version,
		Action: FinishDNSSEC,
	})
	if err != nil {
		t.Fatalf("FinishDNSSEC: %v", err)
	}

	// Without reopening Store, AutoPTR MUST be recompiled immediately on nodeA.
	apA := nodeA.ServedSnapshot().AutoPTR(rev)
	if apA == nil {
		t.Fatal("ServedSnapshot.AutoPTR(rev) remained nil after DNSSEC disabled on nodeA")
	}
	if apA.TTL != 300 {
		t.Fatalf("recompiled AutoPTR.TTL = %d, want 300", apA.TTL)
	}

	// Replicating Disable+ConfirmDSRemoved+Finish to nodeB must also recompile AutoPTR immediately on nodeB.
	for _, r := range []Result{resDis, resRmDS, resFin} {
		if _, err := nodeB.Apply(ctx, nodeA.batch(t, r)); err != nil {
			t.Fatalf("nodeB.Apply(disable step): %v", err)
		}
	}
	apB := nodeB.ServedSnapshot().AutoPTR(rev)
	if apB == nil || apB.TTL != 300 {
		t.Fatalf("ServedSnapshot.AutoPTR(rev) on nodeB after DNSSEC disable = %+v, want TTL=300", apB)
	}
}
