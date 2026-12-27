package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestAudit108B401OrphanNamedViewsIgnoredOnNonPrimaryZones(t *testing.T) {
	baseTime := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	exp := baseTime.Add(24 * time.Hour)

	viewPayload := func(t *testing.T) []byte {
		t.Helper()
		b, err := EncodeViewData(ViewData{
			Priority:  10,
			Networks:  []string{"198.51.100.0/24"},
			Countries: []string{"BR"},
			Private:   true,
		})
		if err != nil {
			t.Fatalf("EncodeViewData: %v", err)
		}
		return b
	}

	t.Run("a_concurrent_opcreate_primary_with_view_loses_to_secondary_apply_and_reopen", func(t *testing.T) {
		ctx := t.Context()
		dirA := t.TempDir()
		sA, err := Open(ctx, dirA)
		if err != nil {
			t.Fatalf("Open(dirA): %v", err)
		}
		nodeA := &server{Store: sA, clock: baseTime}
		sA.now = func() time.Time { return nodeA.clock }

		nodeB := newServer(t)
		nodeB.clock = baseTime.Add(5 * time.Second)

		z := name("view-race-sec.example.")
		// nodeA creates primary zone, named view "eu" (with country+private), and view override.
		_ = nodeA.commit(t, newZone(z.String())...)
		nodeA.after(time.Second)
		_ = nodeA.commit(t, EditItem{
			Key:   ZoneViewKey(z, "eu"),
			Value: Value{Data: viewPayload(t)},
		})
		nodeA.after(time.Second)
		overrideSet := mustParseRR(t, name("www."+z.String()), dns.TypeA, 300, []string{"192.0.2.99"}, z)
		_ = nodeA.commit(t, EditItem{
			Key:   RRsetViewKey(z, "eu", name("www."+z.String()), dns.TypeA),
			Value: Value{RRset: &overrideSet},
		})
		if got := nodeA.ServedSnapshot().Views(z); len(got) != 1 || got[0].Name != "eu" {
			t.Fatalf("expected active view eu on primary before race, got %+v", got)
		}
		if !nodeA.HasCountryViews() {
			t.Fatal("expected HasCountryViews() == true before race")
		}

		// nodeB concurrently creates the same zone as secondary (V_B > V_A, OpCreate does not advance floor).
		bSec := nodeB.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.10", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		if _, err := nodeA.Apply(ctx, bSec); err != nil {
			t.Fatalf("nodeA.Apply(bSec): %v", err)
		}

		assertNoViews := func(step string, st *Store) {
			t.Helper()
			snap := st.ServedSnapshot()
			if vs := snap.Views(z); len(vs) != 0 {
				t.Fatalf("%s: ServedSnapshot().Views(%s) = %+v, want empty", step, z, vs)
			}
			if st.HasCountryViews() {
				t.Fatalf("%s: HasCountryViews() = true, want false", step)
			}
			if vi, ok := st.ViewInfo(z, "eu"); ok {
				t.Fatalf("%s: ViewInfo(%s, eu) = (%+v, true), want false", step, z, vi)
			}
			list, lerr := st.ListViews(ctx, z)
			if lerr != nil || len(list) != 0 {
				t.Fatalf("%s: ListViews(%s) = (%+v, %v), want empty, nil", step, z, list, lerr)
			}
		}

		assertNoViews("after Apply(secondary)", nodeA.Store)

		// AXFR completes on nodeA with authoritative secondary data.
		secSets := audit105MakeSecondaryRRsets(t, z, 200, "www", "203.0.113.10")
		if err := nodeA.SaveSecondaryZone(ctx, SecondaryState{
			Zone: z, Serial: 200, State: "active", ExpireAt: exp,
		}, secSets); err != nil {
			t.Fatalf("SaveSecondaryZone: %v", err)
		}
		assertNoViews("after SaveSecondaryZone", nodeA.Store)
		if got := nodeA.ServedSnapshot().Zones.Find(name("www."+z.String()), dns.TypeA); got == nil {
			t.Fatal("expected secondary www A RRset served after SaveSecondaryZone")
		}

		// Close and reopen from disk to exercise loadAllZones().
		if err := nodeA.Close(); err != nil {
			t.Fatalf("Close(nodeA): %v", err)
		}
		reopened, err := Open(ctx, dirA)
		if err != nil {
			t.Fatalf("reopen(dirA): %v", err)
		}
		t.Cleanup(func() { closeTest(t, reopened) })

		assertNoViews("after reopen (loadAllZones)", reopened)
		if got := reopened.ServedSnapshot().Zones.Find(name("www."+z.String()), dns.TypeA); got == nil {
			t.Fatal("expected secondary www A RRset served after reopen")
		}
	})

	t.Run("b_concurrent_opcreate_primary_with_view_loses_to_catalog_and_secondary_catalog", func(t *testing.T) {
		for _, kind := range []ZoneKind{ZoneKindCatalog, ZoneKindSecondaryCatalog} {
			t.Run(string(kind), func(t *testing.T) {
				ctx := t.Context()
				nodeA := newServer(t)
				nodeA.clock = baseTime
				nodeB := newServer(t)
				nodeB.clock = baseTime.Add(5 * time.Second)

				z := name("view-race-" + strings.ReplaceAll(string(kind), "_", "-") + ".example.")
				_ = nodeA.commit(t, newZone(z.String())...)
				nodeA.after(time.Second)
				_ = nodeA.commit(t, EditItem{
					Key:   ZoneViewKey(z, "eu"),
					Value: Value{Data: viewPayload(t)},
				})

				zd := ZoneData{Kind: kind}
				if kind == ZoneKindSecondaryCatalog {
					zd.Transfer = &ZoneTransferConfig{
						Primaries: []PrimaryEndpoint{{Address: "198.51.100.11", Port: 53, Transport: "tcp"}},
					}
				}
				items := []EditItem{{Key: ZoneKey(z), Value: Value{Data: EncodeZoneData(zd)}}}
				if kind == ZoneKindCatalog {
					catSets, cerr := BuildCatalogRRsets(z, nil, "", "", "")
					if cerr != nil {
						t.Fatalf("BuildCatalogRRsets: %v", cerr)
					}
					for _, cs := range catSets {
						cp := cs
						items = append(items, EditItem{Key: RRsetKey(z, cs.Name, cs.Type), Value: Value{RRset: &cp}})
					}
				}
				bOther := nodeB.commit(t, items...)

				// Apply path: nodeA receives winning non-primary zone.
				if _, err := nodeA.Apply(ctx, bOther); err != nil {
					t.Fatalf("nodeA.Apply(%s): %v", kind, err)
				}
				if vs := nodeA.ServedSnapshot().Views(z); len(vs) != 0 {
					t.Fatalf("Apply(%s): Views = %+v, want empty", kind, vs)
				}
				if nodeA.HasCountryViews() {
					t.Fatalf("Apply(%s): HasCountryViews() = true, want false", kind)
				}
				if _, ok := nodeA.ViewInfo(z, "eu"); ok {
					t.Fatalf("Apply(%s): ViewInfo(eu) = true, want false", kind)
				}
				if list, err := nodeA.ListViews(ctx, z); err != nil || len(list) != 0 {
					t.Fatalf("Apply(%s): ListViews = (%+v, %v), want empty, nil", kind, list, err)
				}

				// ImportSnapshot path: sync snapshot containing both non-primary zone and stale view row.
				nodeC := newServer(t)
				nodeC.clock = baseTime
				if err := nodeC.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeA.Store)); err != nil {
					t.Fatalf("nodeC.ImportSnapshot(%s): %v", kind, err)
				}
				if vs := nodeC.ServedSnapshot().Views(z); len(vs) != 0 {
					t.Fatalf("ImportSnapshot(%s): Views = %+v, want empty", kind, vs)
				}
				if nodeC.HasCountryViews() {
					t.Fatalf("ImportSnapshot(%s): HasCountryViews() = true, want false", kind)
				}
				if _, ok := nodeC.ViewInfo(z, "eu"); ok {
					t.Fatalf("ImportSnapshot(%s): ViewInfo(eu) = true, want false", kind)
				}
			})
		}
	})

	t.Run("c_import_snapshot_primary_with_view_to_secondary", func(t *testing.T) {
		ctx := t.Context()
		nodeA := newServer(t)
		nodeA.clock = baseTime
		nodeB := newServer(t)
		nodeB.clock = baseTime.Add(5 * time.Second)

		z := name("snap-view-sec.example.")
		bPrim := nodeA.commit(t, newZone(z.String())...)
		nodeA.after(time.Second)
		bView := nodeA.commit(t, EditItem{
			Key:   ZoneViewKey(z, "eu"),
			Value: Value{Data: viewPayload(t)},
		})
		_ = nodeB.commit(t, EditItem{
			Key: ZoneKey(z),
			Value: Value{Data: EncodeZoneData(ZoneData{
				Kind: ZoneKindSecondary,
				Transfer: &ZoneTransferConfig{
					Primaries: []PrimaryEndpoint{{Address: "198.51.100.12", Port: 53, Transport: "tcp"}},
				},
			})},
		})
		// Deliver nodeA's older primary and view batches to nodeB so SQLite holds the orphan view row.
		if _, err := nodeB.Apply(ctx, bPrim); err != nil {
			t.Fatalf("nodeB.Apply(bPrim): %v", err)
		}
		if _, err := nodeB.Apply(ctx, bView); err != nil {
			t.Fatalf("nodeB.Apply(bView): %v", err)
		}
		if vs := nodeB.ServedSnapshot().Views(z); len(vs) != 0 {
			t.Fatalf("nodeB after late view batch: Views = %+v, want empty", vs)
		}
		if nodeB.HasCountryViews() {
			t.Fatal("nodeB after late view batch: HasCountryViews() = true, want false")
		}

		// Snapshot transfer from nodeB to nodeA carries both secondary zone and orphan view row.
		if err := nodeA.ImportSnapshot(ctx, exportSnapshotChunks(t, nodeB.Store)); err != nil {
			t.Fatalf("nodeA.ImportSnapshot(nodeB): %v", err)
		}
		if vs := nodeA.ServedSnapshot().Views(z); len(vs) != 0 {
			t.Fatalf("nodeA after ImportSnapshot: Views = %+v, want empty", vs)
		}
		if nodeA.HasCountryViews() {
			t.Fatal("nodeA after ImportSnapshot: HasCountryViews() = true, want false")
		}
		if list, err := nodeA.ListViews(ctx, z); err != nil || len(list) != 0 {
			t.Fatalf("nodeA ListViews = (%+v, %v), want empty, nil", list, err)
		}
	})
}

func TestAudit108C4L3BuildCatalogRRsetsLongNamesReturnInvalidInput(t *testing.T) {
	// 4 labels of 60 chars = 4*(1+60) + 1 = 245 wire bytes + "version." (8) = 253 <= 255.
	// 4 labels of 61 chars = 4*(1+61) + 1 = 249 wire bytes -> "version.<cat>" = 257 > 255.
	lbl61 := strings.Repeat("a", 61)
	tooLongForVersion := name(lbl61 + "." + lbl61 + "." + lbl61 + "." + lbl61 + ".")
	if _, err := BuildCatalogRRsets(tooLongForVersion, nil, "", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("BuildCatalogRRsets(tooLongForVersion) = %v, want ErrInvalidInput", err)
	}

	// Catalog name where "version." fits (<= 255), "<uid>.zones." fits, but "group.<uid>.zones." exceeds 255.
	// 3*62 + 53 = 239 wire bytes:
	//   "version." (8) + 239 = 247 <= 255
	//   "u1.zones." (3+6=9) + 239 = 248 <= 255
	//   "group.u1.zones." (6+9=15) + 239 = 254 <= 255
	// Use uid of length 4 ("uid1", 5 bytes):
	//   "uid1.zones." (11) + 239 = 250 <= 255
	//   "group.uid1.zones." (17) + 239 = 256 > 255!
	lbl61b := strings.Repeat("b", 61)
	lbl52 := strings.Repeat("c", 52)
	catForGroup := name(lbl61b + "." + lbl61b + "." + lbl61b + "." + lbl52 + ".")
	if _, err := BuildCatalogRRsets(catForGroup, []CatalogMember{{UniqueID: "uid1", Zone: "m.example.", Group: "eu"}}, "", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("BuildCatalogRRsets(group name overflow) = %v, want ErrInvalidInput", err)
	}
}
