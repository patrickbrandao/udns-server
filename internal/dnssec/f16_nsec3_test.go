package dnssec

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestF16IncrementalNSEC3Coverage(t *testing.T) {
	origin := mustName(t, "example.net")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 300, NSEC3, key.Public())
	if err != nil {
		t.Fatal(err)
	}

	makeSet := func(name string, typ dns.Type, text string) dns.RRset {
		t.Helper()
		s, err := dns.ParseRRset(mustName(t, name), typ, 300, []string{text}, origin)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	baseSets := []dns.RRset{
		makeSet("example.net", dns.TypeSOA, "ns1.example.net. hostmaster.example.net. 1 3600 600 86400 60"),
		makeSet("example.net", dns.TypeNS, "ns1.example.net."),
		makeSet("ns1.example.net", dns.TypeA, "192.0.2.1"),
	}
	for i := range 200 {
		baseSets = append(baseSets, makeSet(fmt.Sprintf("h%03d.example.net", i), dns.TypeA, "192.0.2.10"))
	}
	z0, _ := dns.NewZone(origin, baseSets)
	z0Apex := z0.WithApexSets(apexSets...)

	now := time.Unix(1_800_000_000, 0).UTC()
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}
	signFull := func(z *dns.Zone, old *Zone) *Zone {
		s, err := Start(z, cfg, old)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sign(now, s.Missing()); err != nil {
			t.Fatal(err)
		}
		signed, err := s.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	signed0 := signFull(z0Apex, nil)

	// Point edit 1: modify an existing record + bump SOA serial (chain unchanged!).
	z1, _ := z0.Patch([]dns.RRset{
		makeSet("example.net", dns.TypeSOA, "ns1.example.net. hostmaster.example.net. 2 3600 600 86400 60"),
		makeSet("h042.example.net", dns.TypeA, "192.0.2.42"),
	})
	z1Apex := z1.WithApexSets(apexSets...)
	s1Inc, err := Start(z1Apex, cfg, signed0)
	if err != nil {
		t.Fatal(err)
	}
	// Only 2 RRsets (SOA + h042 A) should need re-signing; 0 NSEC3 records re-signed!
	if s1Inc.Missing() != 2 {
		t.Fatalf("same-type edit missing signatures = %d, want 2", s1Inc.Missing())
	}
	if err := s1Inc.Sign(now, s1Inc.Missing()); err != nil {
		t.Fatal(err)
	}
	signed1Inc, err := s1Inc.Finish()
	if err != nil {
		t.Fatal(err)
	}
	signed1Full := signFull(z1Apex, nil)
	assertChainsEqual(t, signed1Inc, signed1Full)

	// Point edit 2: insert a new nested name (creates ENT + leaf NSEC3 links) and remove another.
	z2, _ := z1.Patch([]dns.RRset{
		makeSet("example.net", dns.TypeSOA, "ns1.example.net. hostmaster.example.net. 3 3600 600 86400 60"),
		makeSet("leaf.newsub.example.net", dns.TypeA, "192.0.2.99"),
		{Name: mustName(t, "h010.example.net"), Type: dns.TypeA},
	})
	z2Apex := z2.WithApexSets(apexSets...)
	s2Inc, err := Start(z2Apex, cfg, signed1Inc)
	if err != nil {
		t.Fatal(err)
	}
	// Should only re-sign SOA + leaf A + affected NSEC3 links (~6 total, not 400+).
	if s2Inc.Missing() > 12 {
		t.Fatalf("insert/delete point edit re-signed too many items: %d", s2Inc.Missing())
	}
	if err := s2Inc.Sign(now, s2Inc.Missing()); err != nil {
		t.Fatal(err)
	}
	signed2Inc, err := s2Inc.Finish()
	if err != nil {
		t.Fatal(err)
	}
	signed2Full := signFull(z2Apex, nil)
	assertChainsEqual(t, signed2Inc, signed2Full)

	// Verify O(1) precompiled node coverage lookup matches Find() for every node.
	for i := range z2Apex.NumNames() {
		n := z2Apex.NameAt(i)
		link, ok := signed2Inc.FindNode(i)
		if n.Place == dns.Delegated {
			if ok {
				t.Fatalf("delegated node %d returned link", i)
			}
			continue
		}
		if !ok {
			t.Fatalf("FindNode(%d) failed for %s", i, n.Name)
		}
		wantLink, matched := signed2Inc.Find(n.Name)
		if !matched || link.i != wantLink.i {
			t.Fatalf("FindNode(%d)=%d != Find(%s)=%d", i, link.i, n.Name, wantLink.i)
		}
	}
}

func assertChainsEqual(t *testing.T, got, want *Zone) {
	t.Helper()
	if got.NumLinks() != want.NumLinks() {
		t.Fatalf("NSEC3 chain len = %d, want %d", got.NumLinks(), want.NumLinks())
	}
	for i := range want.NumLinks() {
		gl, wl := got.Link(i), want.Link(i)
		if !gl.Name().Equal(wl.Name()) {
			t.Fatalf("link %d name = %s, want %s", i, gl.Name(), wl.Name())
		}
		if gl.TTL() != wl.TTL() {
			t.Fatalf("link %d ttl = %d, want %d", i, gl.TTL(), wl.TTL())
		}
		if !bytes.Equal(gl.AppendData(nil), wl.AppendData(nil)) {
			t.Fatalf("link %d data mismatch", i)
		}
	}
}

func assertNSEC3StateEqual(t *testing.T, got, want *Zone, extraProbes ...dns.Name) {
	t.Helper()
	assertChainsEqual(t, got, want)

	if !slices.Equal(got.owned, want.owned) {
		t.Fatalf("owned mismatch: got %v, want %v", got.owned, want.owned)
	}
	if !slices.Equal(got.chain.nodeLinks, want.chain.nodeLinks) {
		t.Fatalf("nodeLinks mismatch: got %v, want %v", got.chain.nodeLinks, want.chain.nodeLinks)
	}

	z := want.Zone()
	if got.Zone().NumNames() != z.NumNames() {
		t.Fatalf("zone NumNames = %d, want %d", got.Zone().NumNames(), z.NumNames())
	}

	probes := make([]dns.Name, 0, z.NumNames()+len(extraProbes))
	for i := range z.NumNames() {
		n := z.NameAt(i)
		probes = append(probes, n.Name)

		gl, gOK := got.FindNode(i)
		wl, wOK := want.FindNode(i)
		if gOK != wOK {
			t.Fatalf("FindNode(%d, %s) ok = %v, want %v (place=%v)", i, n.Name, gOK, wOK, n.Place)
		}
		if gOK {
			if gl.i != wl.i || !gl.Name().Equal(wl.Name()) || gl.Position() != wl.Position() {
				t.Fatalf("FindNode(%d, %s) = (idx=%d, name=%s, pos=%d), want (idx=%d, name=%s, pos=%d)",
					i, n.Name, gl.i, gl.Name(), gl.Position(), wl.i, wl.Name(), wl.Position())
			}
			fl, matched := got.Find(n.Name)
			if !matched || fl.i != gl.i {
				t.Fatalf("FindNode(%d, %s) = %d != Find() = (%d, matched=%v)", i, n.Name, gl.i, fl.i, matched)
			}
		}
	}

	probes = append(probes, extraProbes...)
	for _, name := range probes {
		gPos, gMatch, gOK := got.FindProof(name)
		wPos, wMatch, wOK := want.FindProof(name)
		if gPos != wPos || gMatch != wMatch || gOK != wOK {
			t.Fatalf("FindProof(%s) = (pos=%d, match=%v, ok=%v), want (pos=%d, match=%v, ok=%v)",
				name, gPos, gMatch, gOK, wPos, wMatch, wOK)
		}
		if gOK {
			if !got.LinkName(gPos).Equal(want.LinkName(wPos)) {
				t.Fatalf("FindProof(%s) link name = %s, want %s", name, got.LinkName(gPos), want.LinkName(wPos))
			}
			if !bytes.Equal(got.AppendLinkData(nil, gPos), want.AppendLinkData(nil, wPos)) {
				t.Fatalf("FindProof(%s) link data mismatch", name)
			}
		}
	}
}

func TestF16IncrementalNSEC3WildcardNS(t *testing.T) {
	origin := mustName(t, "example")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 300, NSEC3, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}

	makeSet := func(name string, typ dns.Type, text string) dns.RRset {
		t.Helper()
		s, err := dns.ParseRRset(mustName(t, name), typ, 300, []string{text}, origin)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sign := func(z *dns.Zone, old *Zone) *Zone {
		t.Helper()
		s, err := Start(z, cfg, old)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sign(now, s.Missing()); err != nil {
			t.Fatal(err)
		}
		signed, err := s.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	cases := []struct {
		name        string
		wildOwner   string
		children    []string
		keepWildA   bool
		extraProbes []string
	}{
		{
			name:        "apex_wildcard_ns_only",
			wildOwner:   "*.example",
			children:    []string{"a.*.example", "b.*.example", "c.*.example"},
			keepWildA:   false,
			extraProbes: []string{"*.example", "d.*.example", "missing.example"},
		},
		{
			name:        "apex_wildcard_ns_with_existing_A",
			wildOwner:   "*.example",
			children:    []string{"a.*.example", "b.*.example", "c.*.example"},
			keepWildA:   true,
			extraProbes: []string{"*.example", "d.*.example", "missing.example"},
		},
		{
			name:        "subdomain_wildcard_ns_only",
			wildOwner:   "*.sub.example",
			children:    []string{"a.*.sub.example", "b.*.sub.example", "c.*.sub.example"},
			keepWildA:   false,
			extraProbes: []string{"sub.example", "*.sub.example", "d.*.sub.example", "missing.sub.example"},
		},
		{
			name:        "subdomain_wildcard_ns_with_existing_A",
			wildOwner:   "*.sub.example",
			children:    []string{"a.*.sub.example", "b.*.sub.example", "c.*.sub.example"},
			keepWildA:   true,
			extraProbes: []string{"sub.example", "*.sub.example", "d.*.sub.example", "missing.sub.example"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sets := []dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 1 3600 600 86400 60"),
				makeSet("example", dns.TypeNS, "ns1.example."),
				makeSet("ns1.example", dns.TypeA, "192.0.2.1"),
				makeSet("d.example", dns.TypeA, "192.0.2.4"),
				makeSet("m.example", dns.TypeA, "192.0.2.5"),
				makeSet("z.example", dns.TypeA, "192.0.2.6"),
			}
			if tc.keepWildA {
				sets = append(sets, makeSet(tc.wildOwner, dns.TypeA, "192.0.2.9"))
			}
			for idx, child := range tc.children {
				sets = append(sets, makeSet(child, dns.TypeA, fmt.Sprintf("192.0.2.%d", 10+idx)))
			}

			probes := make([]dns.Name, 0, len(tc.extraProbes))
			for _, p := range tc.extraProbes {
				probes = append(probes, mustName(t, p))
			}

			// Baseline without wildcard NS: all three children are InZone.
			z0, _ := dns.NewZone(origin, sets)
			z0Apex := z0.WithApexSets(apexSets...)
			signed0 := sign(z0Apex, nil)

			// Step 1: add wildcard NS via Zone.Patch (all three children become Delegated).
			z1, _ := z0.Patch([]dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 2 3600 600 86400 60"),
				makeSet(tc.wildOwner, dns.TypeNS, "ns1.other.test."),
			})
			z1Apex := z1.WithApexSets(apexSets...)
			if changed, ok := z1Apex.IncrementalFrom(z0Apex); !ok || len(changed) == 0 {
				t.Fatalf("expected incremental patch provenance after adding %s NS", tc.wildOwner)
			}
			signed1Inc := sign(z1Apex, signed0)
			signed1Full := sign(z1Apex, nil)
			assertNSEC3StateEqual(t, signed1Inc, signed1Full, probes...)

			// Verify all children are hidden from NSEC3 while wildcard NS is present.
			for _, child := range tc.children {
				if _, matched, ok := signed1Inc.FindProof(mustName(t, child)); !ok || matched {
					t.Fatalf("child %s unexpectedly matched NSEC3 while %s NS is active", child, tc.wildOwner)
				}
			}

			// Step 2: remove wildcard NS via Zone.Patch (all three children return to InZone).
			z2, _ := z1.Patch([]dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 3 3600 600 86400 60"),
				{Name: mustName(t, tc.wildOwner), Type: dns.TypeNS},
			})
			z2Apex := z2.WithApexSets(apexSets...)
			if changed, ok := z2Apex.IncrementalFrom(z1Apex); !ok || len(changed) == 0 {
				t.Fatalf("expected incremental patch provenance after removing %s NS", tc.wildOwner)
			}
			signed2Inc := sign(z2Apex, signed1Inc)
			signed2Full := sign(z2Apex, nil)
			assertNSEC3StateEqual(t, signed2Inc, signed2Full, probes...)

			// Verify all children exist in NSEC3 again after wildcard NS removal.
			for _, child := range tc.children {
				if _, matched, ok := signed2Inc.FindProof(mustName(t, child)); !ok || !matched {
					t.Fatalf("child %s missing from NSEC3 after removing %s NS", child, tc.wildOwner)
				}
			}
		})
	}
}

func TestF16IncrementalNSEC3DelegatedGlueSwap(t *testing.T) {
	origin := mustName(t, "example")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 300, NSEC3, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}

	makeSet := func(name string, typ dns.Type, text string) dns.RRset {
		t.Helper()
		s, err := dns.ParseRRset(mustName(t, name), typ, 300, []string{text}, origin)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sign := func(z *dns.Zone, old *Zone) *Zone {
		t.Helper()
		s, err := Start(z, cfg, old)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sign(now, s.Missing()); err != nil {
			t.Fatal(err)
		}
		signed, err := s.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	buildBaseSets := func(serial int, glueAtZ bool, aDelegTarget string) []dns.RRset {
		sets := []dns.RRset{
			makeSet("example", dns.TypeSOA, fmt.Sprintf("ns1.example. hostmaster.example. %d 3600 600 86400 60", serial)),
			makeSet("example", dns.TypeNS, "ns1.example."),
			makeSet("ns1.example", dns.TypeA, "192.0.2.1"),
			makeSet("a.example", dns.TypeNS, aDelegTarget),
			makeSet("b.example", dns.TypeA, "192.0.2.2"),
			makeSet("c.example", dns.TypeA, "192.0.2.3"),
			makeSet("d.example", dns.TypeA, "192.0.2.4"),
			makeSet("m.example", dns.TypeA, "192.0.2.5"),
			makeSet("z.example", dns.TypeNS, "ns1.z.example."),
		}
		if glueAtZ {
			sets = append(sets, makeSet("ns1.z.example", dns.TypeA, "192.0.2.20"))
		} else {
			sets = append(sets, makeSet("ns1.a.example", dns.TypeA, "192.0.2.10"))
		}
		return sets
	}

	probes := []dns.Name{
		mustName(t, "ns1.a.example"),
		mustName(t, "ns1.z.example"),
		mustName(t, "w.example"),
		mustName(t, "missing.example"),
	}

	t.Run("patchLayoutIncremental", func(t *testing.T) {
		z0, _ := dns.NewZone(origin, buildBaseSets(1, false, "ns1.a.example."))
		z0Apex := z0.WithApexSets(apexSets...)
		signed0 := sign(z0Apex, nil)

		// Swap delegated glue ns1.a.example -> ns1.z.example keeping NumNames() constant.
		z1, _ := z0.Patch([]dns.RRset{
			makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 2 3600 600 86400 60"),
			{Name: mustName(t, "ns1.a.example"), Type: dns.TypeA},
			makeSet("ns1.z.example", dns.TypeA, "192.0.2.20"),
		})
		z1Apex := z1.WithApexSets(apexSets...)
		if z1Apex.NumNames() != z0Apex.NumNames() {
			t.Fatalf("NumNames changed from %d to %d", z0Apex.NumNames(), z1Apex.NumNames())
		}
		changed, ok := z1Apex.IncrementalFrom(z0Apex)
		if !ok || len(changed) == 0 || len(changed) > z1Apex.NumNames()/8+4 {
			t.Fatalf("expected patchLayoutIncremental eligibility, ok=%v changed=%v", ok, changed)
		}
		if _, incOK := patchLayoutIncremental(z1Apex, hashName, signed0, changed); !incOK {
			t.Fatal("expected patchLayoutIncremental to handle delegated glue swap")
		}

		signed1Inc := sign(z1Apex, signed0)
		signed1Full := sign(z1Apex, nil)
		assertNSEC3StateEqual(t, signed1Inc, signed1Full, probes...)

		// Follow-up incremental edit adding w.example must not propagate stale nodeLinks.
		z2, _ := z1.Patch([]dns.RRset{
			makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 3 3600 600 86400 60"),
			makeSet("w.example", dns.TypeA, "192.0.2.30"),
		})
		z2Apex := z2.WithApexSets(apexSets...)
		if _, ok := z2Apex.IncrementalFrom(z1Apex); !ok {
			t.Fatal("expected incremental patch provenance for w.example edit")
		}
		signed2Inc := sign(z2Apex, signed1Inc)
		signed2Full := sign(z2Apex, nil)
		assertNSEC3StateEqual(t, signed2Inc, signed2Full, probes...)
	})

	t.Run("patchLayout_direct", func(t *testing.T) {
		z0, _ := dns.NewZone(origin, buildBaseSets(1, false, "ns1.a.example."))
		z0Apex := z0.WithApexSets(apexSets...)
		signed0 := sign(z0Apex, nil)

		// Rebuild via NewZone (no IncrementalFrom provenance) so newLayout goes straight to patchLayout.
		z1, _ := dns.NewZone(origin, buildBaseSets(2, true, "ns1.a.example."))
		z1Apex := z1.WithApexSets(apexSets...)
		if z1Apex.NumNames() != z0Apex.NumNames() {
			t.Fatalf("NumNames changed from %d to %d", z0Apex.NumNames(), z1Apex.NumNames())
		}
		if _, ok := z1Apex.IncrementalFrom(z0Apex); ok {
			t.Fatal("expected no incremental provenance for NewZone rebuild")
		}
		if _, pOK := patchLayout(z1Apex, hashName, signed0); !pOK {
			t.Fatal("expected patchLayout to succeed")
		}

		signed1Patch := sign(z1Apex, signed0)
		signed1Full := sign(z1Apex, nil)
		assertNSEC3StateEqual(t, signed1Patch, signed1Full, probes...)

		// Follow-up incremental edit adding w.example.
		z2, _ := z1.Patch([]dns.RRset{
			makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 3 3600 600 86400 60"),
			makeSet("w.example", dns.TypeA, "192.0.2.30"),
		})
		z2Apex := z2.WithApexSets(apexSets...)
		if _, ok := z2Apex.IncrementalFrom(z1Apex); !ok {
			t.Fatal("expected incremental patch provenance for w.example edit")
		}
		signed2Inc := sign(z2Apex, signed1Patch)
		signed2Full := sign(z2Apex, nil)
		assertNSEC3StateEqual(t, signed2Inc, signed2Full, probes...)
	})

	t.Run("patchLayout_fallback_from_delegation_edit", func(t *testing.T) {
		z0, _ := dns.NewZone(origin, buildBaseSets(1, false, "ns1.a.example."))
		z0Apex := z0.WithApexSets(apexSets...)
		signed0 := sign(z0Apex, nil)

		// Patch both swaps delegated glues and updates a.example NS RDATA (same NumNames, same NSEC3 chain),
		// causing patchLayoutIncremental to fall back to patchLayout.
		z1, _ := z0.Patch([]dns.RRset{
			makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 2 3600 600 86400 60"),
			makeSet("a.example", dns.TypeNS, "ns2.other.test."),
			{Name: mustName(t, "ns1.a.example"), Type: dns.TypeA},
			makeSet("ns1.z.example", dns.TypeA, "192.0.2.20"),
		})
		z1Apex := z1.WithApexSets(apexSets...)
		if z1Apex.NumNames() != z0Apex.NumNames() {
			t.Fatalf("NumNames changed from %d to %d", z0Apex.NumNames(), z1Apex.NumNames())
		}
		changed, ok := z1Apex.IncrementalFrom(z0Apex)
		if !ok {
			t.Fatal("expected incremental patch provenance")
		}
		if _, incOK := patchLayoutIncremental(z1Apex, hashName, signed0, changed); incOK {
			t.Fatal("expected patchLayoutIncremental to fall back on delegation edit")
		}

		signed1Fallback := sign(z1Apex, signed0)
		signed1Full := sign(z1Apex, nil)
		assertNSEC3StateEqual(t, signed1Fallback, signed1Full, probes...)

		// Follow-up incremental edit adding w.example.
		z2, _ := z1.Patch([]dns.RRset{
			makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 3 3600 600 86400 60"),
			makeSet("w.example", dns.TypeA, "192.0.2.30"),
		})
		z2Apex := z2.WithApexSets(apexSets...)
		signed2Inc := sign(z2Apex, signed1Fallback)
		signed2Full := sign(z2Apex, nil)
		assertNSEC3StateEqual(t, signed2Inc, signed2Full, probes...)
	})
}

func BenchmarkF16IncrementalNSEC3Edit(b *testing.B) {
	origin := mustName(b, "example.net")
	key, err := GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 300, NSEC3, key.Public())
	if err != nil {
		b.Fatal(err)
	}
	sets := make([]dns.RRset, 0, 5005)
	soa, _ := dns.ParseRRset(origin, dns.TypeSOA, 300, []string{"ns1.example.net. hostmaster.example.net. 1 3600 600 86400 60"}, origin)
	ns, _ := dns.ParseRRset(origin, dns.TypeNS, 300, []string{"ns1.example.net."}, origin)
	sets = append(sets, soa, ns)
	for i := range 5000 {
		s, _ := dns.ParseRRset(mustName(b, fmt.Sprintf("host%05d.example.net", i)), dns.TypeA, 300, []string{"192.0.2.1"}, origin)
		sets = append(sets, s)
	}
	z0, _ := dns.NewZone(origin, sets)
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}
	now := time.Unix(1_800_000_000, 0).UTC()
	s0, _ := Start(z0.WithApexSets(apexSets...), cfg, nil)
	_ = s0.Sign(now, s0.Missing())
	signed0, _ := s0.Finish()

	soa2, _ := dns.ParseRRset(origin, dns.TypeSOA, 300, []string{"ns1.example.net. hostmaster.example.net. 2 3600 600 86400 60"}, origin)
	added, _ := dns.ParseRRset(mustName(b, "new-entry.example.net"), dns.TypeA, 300, []string{"192.0.2.99"}, origin)
	z1, _ := z0.Patch([]dns.RRset{soa2, added})
	z1Apex := z1.WithApexSets(apexSets...)

	b.ResetTimer()
	for b.Loop() {
		s, err := Start(z1Apex, cfg, signed0)
		if err != nil {
			b.Fatal(err)
		}
		if s.Missing() > 10 {
			b.Fatalf("unexpected missing signatures: %d", s.Missing())
		}
	}
}

func TestF16IncrementalNSEC3DNAMECutBoundary(t *testing.T) {
	origin := mustName(t, "example")
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	apexSets, err := ApexSets(origin, 300, NSEC3, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	cfg := Config{Denial: NSEC3, Keys: []*PrivateKey{key}}

	makeSet := func(name string, typ dns.Type, text string) dns.RRset {
		t.Helper()
		s, err := dns.ParseRRset(mustName(t, name), typ, 300, []string{text}, origin)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sign := func(z *dns.Zone, old *Zone) *Zone {
		t.Helper()
		s, err := Start(z, cfg, old)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sign(now, s.Missing()); err != nil {
			t.Fatal(err)
		}
		signed, err := s.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	cases := []struct {
		name       string
		dnameOwner string
		nsOwner    string
		children   []string
	}{
		{
			name:       "non_apex_dname_above_delegation",
			dnameOwner: "a.example",
			nsOwner:    "sub.a.example",
			children:   []string{"c1.sub.a.example", "c2.sub.a.example", "c3.sub.a.example"},
		},
		{
			name:       "apex_dname_above_delegation",
			dnameOwner: "example",
			nsOwner:    "sub.example",
			children:   []string{"c1.sub.example", "c2.sub.example"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sets := []dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 1 3600 600 86400 60"),
				makeSet("example", dns.TypeNS, "ns1.example."),
				makeSet("ns1.example", dns.TypeA, "192.0.2.1"),
				makeSet(tc.nsOwner, dns.TypeNS, "ns1.other.test."),
				makeSet("b.example", dns.TypeNS, "ns1.other.test."),
				makeSet("z.example", dns.TypeA, "192.0.2.9"),
			}
			for i, child := range tc.children {
				sets = append(sets, makeSet(child, dns.TypeA, fmt.Sprintf("192.0.2.%d", 20+i)))
			}
			probes := []dns.Name{
				mustName(t, tc.dnameOwner),
				mustName(t, tc.nsOwner),
				mustName(t, "b.example"),
				mustName(t, "missing.example"),
			}
			for _, child := range tc.children {
				probes = append(probes, mustName(t, child))
			}

			z0, _ := dns.NewZone(origin, sets)
			z0Apex := z0.WithApexSets(apexSets...)
			signed0 := sign(z0Apex, nil)

			// Step 1: add DNAME via Zone.Patch above the NS delegation.
			z1, _ := z0.Patch([]dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 2 3600 600 86400 60"),
				makeSet(tc.dnameOwner, dns.TypeDNAME, "target.other.test."),
			})
			z1Apex := z1.WithApexSets(apexSets...)
			changed, ok := z1Apex.IncrementalFrom(z0Apex)
			if !ok || len(changed) == 0 {
				t.Fatalf("expected incremental patch provenance after adding %s DNAME", tc.dnameOwner)
			}
			if _, incOK := patchLayoutIncremental(z1Apex, hashName, signed0, changed); incOK {
				t.Fatalf("expected patchLayoutIncremental to fall back on %s DNAME boundary change", tc.dnameOwner)
			}
			signed1Inc := sign(z1Apex, signed0)
			signed1Full := sign(z1Apex, nil)
			assertNSEC3StateEqual(t, signed1Inc, signed1Full, probes...)

			// Verify DNAME itself is authoritative and signed.
			dnameRes := z1Apex.Lookup(mustName(t, tc.dnameOwner), dns.TypeDNAME)
			if dnameRes.Kind != dns.Found || signed1Inc.Signatures(dnameRes.Position).Len() == 0 {
				t.Fatalf("DNAME at %s must be authoritative and signed (kind=%v sigs=%d)",
					tc.dnameOwner, dnameRes.Kind, signed1Inc.Signatures(dnameRes.Position).Len())
			}

			// Step 2: remove DNAME via Zone.Patch (NS delegation and its delegated children return).
			z2, _ := z1.Patch([]dns.RRset{
				makeSet("example", dns.TypeSOA, "ns1.example. hostmaster.example. 3 3600 600 86400 60"),
				{Name: mustName(t, tc.dnameOwner), Type: dns.TypeDNAME},
			})
			z2Apex := z2.WithApexSets(apexSets...)
			changed2, ok2 := z2Apex.IncrementalFrom(z1Apex)
			if !ok2 || len(changed2) == 0 {
				t.Fatalf("expected incremental patch provenance after removing %s DNAME", tc.dnameOwner)
			}
			if _, incOK := patchLayoutIncremental(z2Apex, hashName, signed1Inc, changed2); incOK {
				t.Fatalf("expected patchLayoutIncremental to fall back on %s DNAME removal", tc.dnameOwner)
			}
			signed2Inc := sign(z2Apex, signed1Inc)
			signed2Full := sign(z2Apex, nil)
			assertNSEC3StateEqual(t, signed2Inc, signed2Full, probes...)

			// Children under restored delegation must be hidden from NSEC3 again.
			for _, child := range tc.children {
				if _, matched, ok := signed2Inc.FindProof(mustName(t, child)); !ok || matched {
					t.Fatalf("child %s unexpectedly matched NSEC3 after removing %s DNAME", child, tc.dnameOwner)
				}
			}
		})
	}
}
