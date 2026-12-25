package dnssec

import (
	"fmt"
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
		if string(gl.AppendData(nil)) != string(wl.AppendData(nil)) {
			t.Fatalf("link %d data mismatch", i)
		}
	}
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
