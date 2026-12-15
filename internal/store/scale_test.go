package store

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// BenchmarkScale measures the store with the data of RNF-01 of specs/000: 500 zones with 100
// sets each. `go test -run=- -bench=Scale ./internal/store`
func BenchmarkScale(b *testing.B) {
	s, err := Open(b.Context(), b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	srv := &server{Store: s, clock: testStart}
	commit := func(b *testing.B, items []EditItem) {
		b.Helper()
		if _, err := s.Commit(b.Context(), Edit{Author: "ana", Source: SourceAPI, Items: items}); err != nil {
			b.Fatal(err)
		}
	}
	hosts := func(zone, prefix string, n int) (items []EditItem) {
		for i := range n {
			items = append(items, rr(zone, fmt.Sprintf("%s%d", prefix, i), dns.TypeA, "192.0.2.1"))
		}
		return items
	}
	for z := range 500 {
		zone := fmt.Sprintf("zone%d.example.", z)
		commit(b, newZone(zone, hosts(zone, "host", 98)...))
	}
	size := int64(0)
	for _, file := range []string{databaseFile, databaseFile + "-wal"} {
		if info, err := os.Stat(filepath.Join(s.dir.path, file)); err == nil {
			size += info.Size()
		}
	}
	b.Logf("500 zones of 100 sets: %d KiB on disk", size>>10)

	const zone = "zone250.example."
	z := name(zone)
	b.Run("commit of 1 item", func(b *testing.B) {
		for i := range b.N {
			if _, err := srv.tryCommit(b.Context(), rr(zone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i%256))); err != nil {
				b.Fatal(err)
			}
		}
	})
	round := 0
	b.Run("commit of 1000 items", func(b *testing.B) {
		for range b.N {
			round++
			commit(b, hosts(zone, fmt.Sprintf("h%d-", round), 1000))
		}
	})
	b.Run("apply of 1000 items", func(b *testing.B) {
		last, err := s.Received(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		batches, err := s.Batches(b.Context(), s.ServerID(), last[s.ServerID()]-1, 1)
		if err != nil {
			b.Fatal(err)
		}
		other := batches[0]
		for range b.N {
			round++
			other.Origin, other.Seq = ServerID(round), 1 //nolint:gosec // G115: a few
			other.Version = Version{Time: other.Version.Time + 1, Server: other.Origin}
			if _, err := s.Apply(b.Context(), other); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("history, 100 batches", func(b *testing.B) {
		for range b.N {
			h, err := s.History(b.Context(), HistoryQuery{Kinds: []Kind{KindRRset}, Zone: z, Name: new(name("www." + zone)), Limit: 100})
			if err != nil || len(h) == 0 {
				b.Fatal(len(h), err)
			}
		}
	})
	b.Run("list of 100 sets", func(b *testing.B) {
		for range b.N {
			if items, err := s.Items(b.Context(), Query{Kind: KindRRset, Zone: &z, Limit: 100}); err != nil || len(items) != 100 {
				b.Fatal(len(items), err)
			}
		}
	})
	b.Run("every set of every zone", func(b *testing.B) {
		for range b.N {
			zones, err := s.Items(b.Context(), Query{Kind: KindZone})
			if err != nil || len(zones) != 500 {
				b.Fatal(len(zones), err)
			}
			for _, zone := range zones {
				if _, err := s.Items(b.Context(), Query{Kind: KindRRset, Zone: &zone.Key.Zone}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("zone at an instant", func(b *testing.B) {
		for range b.N {
			if _, sets, err := s.ZoneAt(b.Context(), ZoneKey(name("zone7.example.")), VersionAt(testStart.AddDate(1, 0, 0))); err != nil || len(sets) != 100 {
				b.Fatal(len(sets), err)
			}
		}
	})
}

// BenchmarkZones measures the zones in memory with 50 thousand sets, in 500 zones and in a single
// one: how long the server takes to start, what it keeps, and how long an edit takes to be in the
// answers. `go test -run=- -bench=Zones ./internal/store`
func BenchmarkZones(b *testing.B) {
	for _, zones := range []int{500, 1} {
		b.Run(fmt.Sprintf("%d zones", zones), func(b *testing.B) {
			dir := b.TempDir()
			s, err := Open(b.Context(), dir)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			srv := &server{Store: s, clock: testStart}
			for z := range zones {
				zone := fmt.Sprintf("zone%d.example.", z)
				items := newZone(zone)
				for i := range 50000/zones - 2 {
					host := fmt.Sprintf("host%d", i/2)
					if i%2 == 0 {
						items = append(items, rr(zone, host, dns.TypeA, fmt.Sprintf("192.0.2.%d", i%256)))
					} else {
						items = append(items, rr(zone, host, dns.TypeMX, "10 "+host))
					}
				}
				for part := range slices.Chunk(items, MaxBatchItems) {
					if _, err := s.Commit(b.Context(), Edit{Author: "ana", Source: SourceAPI, Items: part}); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.Run("start", func(b *testing.B) {
				var before, after runtime.MemStats
				for range b.N {
					if err := s.Close(); err != nil {
						b.Fatal(err)
					}
					s.copies.Store(nil)
					runtime.GC()
					runtime.ReadMemStats(&before)
					if s, err = Open(b.Context(), dir); err != nil {
						b.Fatal(err)
					}
					srv.Store = s
				}
				b.StopTimer()
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "MiB-kept")
			})
			const zone = "zone0.example."
			b.Run("edit", func(b *testing.B) {
				for i := range b.N {
					if _, err := srv.tryCommit(b.Context(), rr(zone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i%256))); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("edit, only the zones", func(b *testing.B) {
				old := s.copies.Load().zones[ZoneKey(name(zone))].zone
				www := old.Lookup(name("www."+zone), dns.TypeA).Set
				for range b.N {
					old.Patch([]dns.RRset{www, old.Lookup(name(zone), dns.TypeSOA).Set})
				}
			})
		})
	}
}
