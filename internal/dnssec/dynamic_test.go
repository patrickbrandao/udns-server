package dnssec_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
)

func parseNameT(t testing.TB, s string) dns.Name {
	t.Helper()
	n, err := dns.ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

func rrsetToRecords(sets ...dns.RRset) []dns.Record {
	var out []dns.Record
	for _, s := range sets {
		if s.Type == 0 {
			continue
		}
		for r := range s.Records() {
			out = append(out, r)
		}
	}
	return out
}

func makeApexSOA(t testing.TB, zone dns.Name) dns.RRset {
	t.Helper()
	soaWire, err := dns.ParseData(dns.TypeSOA, "ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300", zone)
	if err != nil {
		t.Fatalf("ParseData SOA: %v", err)
	}
	rr, err := dns.NewRRset(zone, dns.TypeSOA, 300, [][]byte{soaWire})
	if err != nil {
		t.Fatalf("NewRRset SOA: %v", err)
	}
	return rr
}

func validateNXDOMAIN(t testing.TB, v *validate.Validator, soa dns.RRset, soaSig dns.RRset, qname dns.Name, proof []dnssec.SignedRRset) {
	t.Helper()
	auth := rrsetToRecords(soa, soaSig)
	for _, p := range proof {
		auth = append(auth, rrsetToRecords(p.RRset, p.RRSIG)...)
	}
	kind, err := v.Response(dns.Question{Name: qname, Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNXDomain, nil, auth, nil)
	if err != nil {
		t.Fatalf("validate NXDOMAIN(%s): %v", qname, err)
	}
	if kind != validate.NoName {
		t.Fatalf("validate NXDOMAIN(%s): kind = %q, want %q", qname, kind, validate.NoName)
	}
}

func validateNODATA(t testing.TB, v *validate.Validator, soa dns.RRset, soaSig dns.RRset, qname dns.Name, qtype dns.Type, proof dnssec.SignedRRset) {
	t.Helper()
	auth := rrsetToRecords(soa, soaSig, proof.RRset, proof.RRSIG)
	kind, err := v.Response(dns.Question{Name: qname, Type: qtype, Class: dns.ClassIN}, dns.RCodeNoError, nil, auth, nil)
	if err != nil {
		t.Fatalf("validate NODATA(%s %s): %v", qname, qtype, err)
	}
	if kind != validate.NoData {
		t.Fatalf("validate NODATA(%s %s): kind = %q, want %q", qname, qtype, kind, validate.NoData)
	}
}

func TestCanonicalNameNeighborsAndRFC4470Invariants(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	key, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer key.Clear()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{key},
		GlobalSignRate: 100000,
		PerNetSignRate: 100000,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner: %v", err)
	}
	defer ds.Clear()

	soa := makeApexSOA(t, zone)
	soaSig, limited, err := ds.SignRRset(soa, netip.Addr{})
	if err != nil || limited {
		t.Fatalf("SignRRset SOA: limited=%v err=%v", limited, err)
	}
	v := &validate.Validator{
		Zone: zone,
		Keys: [][]byte{key.Public().AppendData(nil)},
		Now:  now,
	}

	childMust := func(parent dns.Name, lbl string) dns.Name {
		c, err := parent.Child(lbl)
		if err != nil {
			t.Fatalf("Child(%q): %v", lbl, err)
		}
		return c
	}

	// Build extreme max-length (255-byte) names and boundary-byte labels.
	max255 := zone
	for max255.Len()+2 <= dns.MaxNameLen {
		max255 = childMust(max255, "a")
	}
	max255Zero := zone
	for max255Zero.Len()+64 <= dns.MaxNameLen {
		max255Zero = childMust(max255Zero, strings.Repeat("b", 63))
	}
	// Fill remaining bytes down to 253, then prepend 1-byte "\x00" for 255 bytes total.
	if rem := dns.MaxNameLen - 2 - max255Zero.Len() - 1; rem > 0 && rem <= dns.MaxLabelLen {
		max255Zero = childMust(max255Zero, strings.Repeat("c", rem))
	}
	max255ZeroLead := childMust(max255Zero, "\x00")

	// 255-byte name whose leftmost label is "*\x00" (tests wildcard owner collision avoidance!).
	max252 := zone
	for max252.Len()+64 <= dns.MaxNameLen-3 {
		max252 = childMust(max252, strings.Repeat("d", 63))
	}
	if rem := dns.MaxNameLen - 3 - max252.Len() - 1; rem > 0 && rem <= dns.MaxLabelLen {
		max252 = childMust(max252, strings.Repeat("e", rem))
	}
	max255StarNull := childMust(max252, "*\x00")

	allFF63 := strings.Repeat("\xff", 63)
	allNull63 := strings.Repeat("\x00", 63)
	allA63 := strings.Repeat("a", 63)

	names := []dns.Name{
		parseNameT(t, "a.example.com."),
		parseNameT(t, "HoSt-42.ExAmPlE.CoM."),
		parseNameT(t, "sub.deep.host.example.com."),
		parseNameT(t, "*.example.com."),
		parseNameT(t, "a.*.example.com."),
		childMust(zone, "\x00"),
		childMust(zone, "\x00\x00"),
		childMust(zone, "a\x00"),
		childMust(zone, "*\x00"),
		childMust(zone, "@"),
		childMust(zone, "["),
		childMust(zone, "`"),
		childMust(zone, "z"),
		childMust(zone, "{"),
		childMust(zone, "\xff"),
		childMust(zone, allFF63),
		childMust(childMust(zone, "a"), allFF63),
		childMust(childMust(zone, allFF63), allFF63),
		childMust(zone, allNull63),
		childMust(zone, allA63),
		max255,
		max255ZeroLead,
		max255StarNull,
	}

	for _, q := range names {
		prev := dnssec.PrevCanonicalName(zone, q)
		next := dnssec.NextCanonicalName(zone, q)

		if !prev.IsSubdomainOf(zone) || !next.IsSubdomainOf(zone) {
			t.Fatalf("q=%s: prev=%s or next=%s outside zone", q, prev, next)
		}
		if prev.Len() > dns.MaxNameLen || next.Len() > dns.MaxNameLen {
			t.Fatalf("q=%s: invalid wire lengths prev=%d next=%d", q, prev.Len(), next.Len())
		}
		if zone.Compare(prev) > 0 {
			t.Fatalf("q=%s: prev=%s < zone", q, prev)
		}
		if prev.Compare(q) >= 0 {
			t.Fatalf("q=%s: prev=%s >= q", q, prev)
		}
		if q.Compare(next) >= 0 && !next.Equal(zone) {
			t.Fatalf("q=%s: next=%s <= q and not wrap-around", q, next)
		}
		if next.IsSubdomainOf(q) {
			t.Fatalf("q=%s: next=%s is subdomain of q (would prove q exists as ENT!)", q, next)
		}

		// Validate full signed NXDOMAIN response via independent validator!
		nxProof, limited, err := ds.SignNXDOMAIN(q, dns.Name{}, 300, netip.Addr{})
		if err != nil || limited {
			t.Fatalf("SignNXDOMAIN(%s): limited=%v err=%v", q, limited, err)
		}
		validateNXDOMAIN(t, v, soa, soaSig, q, nxProof)

		// Validate signed NODATA (existing type A, querying AAAA) and ENT (empty types)!
		ndProof, limited, err := ds.SignNODATA(q, []dns.Type{dns.TypeA}, 300, netip.Addr{})
		if err != nil || limited {
			t.Fatalf("SignNODATA(%s): limited=%v err=%v", q, limited, err)
		}
		validateNODATA(t, v, soa, soaSig, q, dns.TypeAAAA, ndProof)

		entProof, limited, err := ds.SignNODATA(q, nil, 300, netip.Addr{})
		if err != nil || limited {
			t.Fatalf("SignNODATA ENT(%s): limited=%v err=%v", q, limited, err)
		}
		validateNODATA(t, v, soa, soaSig, q, dns.TypeA, entProof)
	}

	// Edge cases: PrevCanonicalName/NextCanonicalName on zone apex or outside zone.
	if p := dnssec.PrevCanonicalName(zone, zone); !p.Equal(zone) {
		t.Fatalf("PrevCanonicalName(zone, zone) = %s, want %s", p, zone)
	}
	if n := dnssec.NextCanonicalName(zone, zone); !n.IsSubdomainOf(zone) || zone.Compare(n) >= 0 {
		t.Fatalf("NextCanonicalName(zone, zone) = %s", n)
	}
	outside := parseNameT(t, "other.org.")
	if p := dnssec.PrevCanonicalName(zone, outside); !p.Equal(zone) {
		t.Fatalf("PrevCanonicalName outside = %s, want %s", p, zone)
	}
	if n := dnssec.NextCanonicalName(zone, outside); !n.Equal(zone) {
		t.Fatalf("NextCanonicalName outside = %s, want %s", n, zone)
	}
	if _, err := dnssec.MinimalNSECForNXDOMAIN(zone, zone, 300); !errors.Is(err, dnssec.ErrOutsideZoneName) {
		t.Fatalf("MinimalNSECForNXDOMAIN(zone, zone): expected ErrOutsideZoneName, got %v", err)
	}
	if _, err := dnssec.MinimalNSECForWildcard(zone, outside, 300); !errors.Is(err, dnssec.ErrOutsideZoneName) {
		t.Fatalf("MinimalNSECForWildcard(zone, outside): expected ErrOutsideZoneName, got %v", err)
	}
	if _, err := dnssec.MinimalNSECForNODATA(zone, outside, nil, 300); !errors.Is(err, dnssec.ErrOutsideZoneName) {
		t.Fatalf("MinimalNSECForNODATA(zone, outside): expected ErrOutsideZoneName, got %v", err)
	}
}

func TestDynamicSignerAllSixAlgorithmsAndWildcards(t *testing.T) {
	algs := []struct {
		name string
		alg  uint8
		bits int
	}{
		{"RSASHA256-2048", dnssec.AlgRSASHA256, 2048},
		{"RSASHA512-2048", dnssec.AlgRSASHA512, 2048},
		{"ECDSAP256SHA256", dnssec.AlgECDSAP256SHA256, 0},
		{"ECDSAP384SHA384", dnssec.AlgECDSAP384SHA384, 0},
		{"ED25519", dnssec.AlgED25519, 0},
		{"ED448", dnssec.AlgED448, 0},
	}

	zone := parseNameT(t, "clients.example.com.")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	client := netip.MustParseAddr("192.0.2.10")

	for _, tc := range algs {
		t.Run(tc.name, func(t *testing.T) {
			key, err := dnssec.GenerateKeyWithAlgorithm(tc.alg, tc.bits)
			if err != nil {
				t.Fatalf("GenerateKeyWithAlgorithm(%d): %v", tc.alg, err)
			}
			defer key.Clear()

			ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
				Zone: zone,
				Keys: []*dnssec.PrivateKey{key},
				Now:  func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewDynamicSigner: %v", err)
			}
			defer ds.Clear()

			v := &validate.Validator{
				Zone: zone,
				Keys: [][]byte{key.Public().AppendData(nil)},
				Now:  now,
			}

			// 1. Positive synthesized A record.
			qPos := parseNameT(t, "host-42.clients.example.com.")
			aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.42", zone)
			posRR, _ := dns.NewRRset(qPos, dns.TypeA, 3600, [][]byte{aWire})
			posSig, limited, err := ds.SignRRset(posRR, client)
			if err != nil || limited {
				t.Fatalf("SignRRset: limited=%v err=%v", limited, err)
			}
			kind, err := v.Response(dns.Question{Name: qPos, Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNoError, rrsetToRecords(posRR, posSig), nil, nil)
			if err != nil || kind != validate.Positive {
				t.Fatalf("validate positive: kind=%q err=%v", kind, err)
			}

			// 2. NXDOMAIN with explicit closest encloser (multi-label non-existent).
			soa := makeApexSOA(t, zone)
			soaSig, _, err := ds.SignRRset(soa, client)
			if err != nil {
				t.Fatalf("SignRRset SOA: %v", err)
			}
			qNX := parseNameT(t, "deep.missing.clients.example.com.")
			nxProof, limited, err := ds.SignNXDOMAIN(qNX, zone, 300, client)
			if err != nil || limited {
				t.Fatalf("SignNXDOMAIN: limited=%v err=%v", limited, err)
			}
			validateNXDOMAIN(t, v, soa, soaSig, qNX, nxProof)

			// 3. NODATA on leaf and on ENT.
			ndProof, limited, err := ds.SignNODATA(qPos, []dns.Type{dns.TypeA}, 300, client)
			if err != nil || limited {
				t.Fatalf("SignNODATA leaf: limited=%v err=%v", limited, err)
			}
			validateNODATA(t, v, soa, soaSig, qPos, dns.TypeAAAA, ndProof)

			qENT := parseNameT(t, "pool.clients.example.com.")
			entProof, limited, err := ds.SignNODATA(qENT, nil, 300, client)
			if err != nil || limited {
				t.Fatalf("SignNODATA ENT: limited=%v err=%v", limited, err)
			}
			validateNODATA(t, v, soa, soaSig, qENT, dns.TypeA, entProof)

			// 4. Expanded wildcard answer + RFC 4470 no-closer proof!
			wildOwner := parseNameT(t, "*.clients.example.com.")
			qWild := parseNameT(t, "a.b.clients.example.com.")
			wildRR, _ := dns.NewRRset(qWild, dns.TypeA, 300, [][]byte{aWire})
			wildSig, limited, err := ds.SignWildcardRRset(wildOwner, wildRR, client)
			if err != nil || limited {
				t.Fatalf("SignWildcardRRset: limited=%v err=%v", limited, err)
			}
			wildProof, limited, err := ds.SignWildcardProof(qWild, zone, 300, client)
			if err != nil || limited {
				t.Fatalf("SignWildcardProof: limited=%v err=%v", limited, err)
			}
			kind, err = v.Response(
				dns.Question{Name: qWild, Type: dns.TypeA, Class: dns.ClassIN},
				dns.RCodeNoError,
				rrsetToRecords(wildRR, wildSig),
				rrsetToRecords(wildProof.RRset, wildProof.RRSIG),
				nil,
			)
			if err != nil || kind != validate.Positive {
				t.Fatalf("validate wildcard: kind=%q err=%v", kind, err)
			}
		})
	}
}

func TestDynamicSignerCSKAndAlgorithmRollover(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	k1, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
	if err != nil {
		t.Fatalf("k1: %v", err)
	}
	defer k1.Clear()
	// Same-algorithm CSK rollover (P-256 + P-256) and Algorithm Rollover (P-256 + Ed25519).
	k2Same, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0, k1.Public())
	if err != nil {
		t.Fatalf("k2Same: %v", err)
	}
	defer k2Same.Clear()
	k2Diff, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0, k1.Public())
	if err != nil {
		t.Fatalf("k2Diff: %v", err)
	}
	defer k2Diff.Clear()

	for _, tc := range []struct {
		name string
		k2   *dnssec.PrivateKey
	}{
		{"CSK-rollover-same-alg", k2Same},
		{"Algorithm-rollover-P256-to-Ed25519", k2Diff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
				Zone: zone,
				Keys: []*dnssec.PrivateKey{k1, tc.k2},
				Now:  func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("NewDynamicSigner: %v", err)
			}
			defer ds.Clear()

			if got := ds.Keys(); len(got) != 2 {
				t.Fatalf("Keys len = %d, want 2", len(got))
			}

			q := parseNameT(t, "host-7.example.com.")
			aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.7", zone)
			rr, _ := dns.NewRRset(q, dns.TypeA, 3600, [][]byte{aWire})
			sig, limited, err := ds.SignRRset(rr, netip.Addr{})
			if err != nil || limited {
				t.Fatalf("SignRRset: limited=%v err=%v", limited, err)
			}
			if sig.Len() != 2 {
				t.Fatalf("expected 2 RRSIGs during rollover, got %d", sig.Len())
			}

			// Validator trusting ONLY k1, ONLY k2, and BOTH must all validate!
			for _, trusted := range [][][]byte{
				{k1.Public().AppendData(nil)},
				{tc.k2.Public().AppendData(nil)},
				{k1.Public().AppendData(nil), tc.k2.Public().AppendData(nil)},
			} {
				v := &validate.Validator{Zone: zone, Keys: trusted, Now: now}
				kind, err := v.Response(dns.Question{Name: q, Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNoError, rrsetToRecords(rr, sig), nil, nil)
				if err != nil || kind != validate.Positive {
					t.Fatalf("rollover validation failed: kind=%q err=%v", kind, err)
				}
			}
		})
	}
}

func TestDynamicSignerCacheReuseEvictionAndInvalidate(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	key, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer key.Clear()

	var curTime atomic.Int64
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	curTime.Store(t0.UnixNano())

	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{key},
		SigTTL:         6 * time.Hour,
		CacheSize:      128, // 2 entries per shard
		GlobalSignRate: 100000,
		PerNetSignRate: 100000,
		Now:            func() time.Time { return time.Unix(0, curTime.Load()).UTC() },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner: %v", err)
	}
	defer ds.Clear()

	q := parseNameT(t, "host-1.example.com.")
	aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.1", zone)
	rr, _ := dns.NewRRset(q, dns.TypeA, 3600, [][]byte{aWire})

	// First call: cache miss -> signs.
	sig1, limited, err := ds.SignRRset(rr, netip.Addr{})
	if err != nil || limited {
		t.Fatalf("first SignRRset: limited=%v err=%v", limited, err)
	}
	if st := ds.Stats(); st.Signatures != 1 || st.CacheHits != 0 {
		t.Fatalf("after 1st sign: %+v", st)
	}
	if ds.MemoryBytes() <= 0 {
		t.Fatalf("MemoryBytes should be > 0, got %d", ds.MemoryBytes())
	}

	// At t0 + 2h59m (remaining 3h01m > halfTTL 3h): MUST reuse cache!
	curTime.Store(t0.Add(2*time.Hour + 59*time.Minute).UnixNano())
	sig2, limited, err := ds.SignRRset(rr, netip.Addr{})
	if err != nil || limited || !sig1.Equal(&sig2) {
		t.Fatalf("expected cache reuse at +2h59m")
	}
	if st := ds.Stats(); st.Signatures != 1 || st.CacheHits != 1 {
		t.Fatalf("after cache hit: %+v", st)
	}

	// At t0 + 3h00m (remaining 3h00m <= halfTTL 3h): MUST re-sign!
	curTime.Store(t0.Add(3 * time.Hour).UnixNano())
	if _, limited, err := ds.SignRRset(rr, netip.Addr{}); err != nil || limited {
		t.Fatalf("re-sign at +3h: limited=%v err=%v", limited, err)
	}
	if st := ds.Stats(); st.Signatures != 2 || st.CacheHits != 1 {
		t.Fatalf("after expiry re-sign: %+v", st)
	}

	// Clock step backwards before inception -> MUST re-sign!
	curTime.Store(t0.Add(-2 * time.Hour).UnixNano())
	if _, limited, err := ds.SignRRset(rr, netip.Addr{}); err != nil || limited {
		t.Fatalf("re-sign after backward clock step: limited=%v err=%v", limited, err)
	}
	if st := ds.Stats(); st.Signatures != 3 {
		t.Fatalf("expected 3 signatures after clock step back, got %+v", st)
	}

	// Bounded LRU eviction: insert 400 unique RRsets with CacheSize=128 -> MemoryBytes stays bounded.
	curTime.Store(t0.UnixNano())
	for i := range 400 {
		name := parseNameT(t, fmt.Sprintf("evict-%d.example.com.", i))
		set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
		if _, limited, err := ds.SignRRset(set, netip.Addr{}); err != nil || limited {
			t.Fatalf("evict sign %d: limited=%v err=%v", i, limited, err)
		}
	}
	memAfter := ds.MemoryBytes()
	if memAfter <= 0 || memAfter > 128*1024 {
		t.Fatalf("unexpected MemoryBytes after bounded eviction: %d", memAfter)
	}

	// Invalidate resets cache and MemoryBytes to 0.
	ds.Invalidate()
	if ds.MemoryBytes() != 0 {
		t.Fatalf("MemoryBytes after Invalidate = %d, want 0", ds.MemoryBytes())
	}

	// Concurrent stress test under -race (including SignRRset, SignNXDOMAIN, SignNODATA, Invalidate).
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.MustParseAddr(fmt.Sprintf("198.51.%d.1", id+1))
			for i := range 40 {
				name := parseNameT(t, fmt.Sprintf("conc-%d-%d.example.com.", id, i%10))
				set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
				_, _, _ = ds.SignRRset(set, ip)
				_, _, _ = ds.SignNXDOMAIN(parseNameT(t, fmt.Sprintf("nx-%d-%d.example.com.", id, i%10)), zone, 300, ip)
				_, _, _ = ds.SignNODATA(name, []dns.Type{dns.TypeA}, 300, ip)
			}
		}(g)
	}
	wg.Wait()
}

func TestDynamicSignerWaterTortureRateLimiter(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	key, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer key.Clear()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{key},
		GlobalSignRate: 12,
		PerNetSignRate: 5,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner: %v", err)
	}
	defer ds.Clear()

	aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.1", zone)
	// Warm 1 entry into cache from a clean network first (costs 1 global, 1 net).
	cachedName := parseNameT(t, "hot.example.com.")
	cachedRR, _ := dns.NewRRset(cachedName, dns.TypeA, 300, [][]byte{aWire})
	if _, limited, err := ds.SignRRset(cachedRR, netip.MustParseAddr("10.0.0.1")); err != nil || limited {
		t.Fatalf("warm cache failed: limited=%v err=%v", limited, err)
	}

	// 1. Water torture from single IPv4 /24 (203.0.113.1 and 203.0.113.200 share the same /24).
	allowedV4 := 0
	limitedV4 := 0
	for i := range 15 {
		ip := netip.MustParseAddr("203.0.113.1")
		if i%2 == 1 {
			ip = netip.MustParseAddr("203.0.113.200")
		}
		name := parseNameT(t, fmt.Sprintf("wt-v4-%d.example.com.", i))
		set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
		_, limited, err := ds.SignRRset(set, ip)
		if err != nil {
			t.Fatalf("SignRRset: %v", err)
		}
		if limited {
			limitedV4++
		} else {
			allowedV4++
		}
	}
	if allowedV4 != 5 || limitedV4 != 10 {
		t.Fatalf("IPv4 /24 limit: allowed=%d limited=%d, want 5/10", allowedV4, limitedV4)
	}

	// 2. IPv6 /56 bucket isolation: two addresses in same /56 share PerNetSignRate=5.
	allowedV6 := 0
	for i := range 8 {
		ip := netip.MustParseAddr("2001:db8:abcd:1200::1")
		if i%2 == 1 {
			ip = netip.MustParseAddr("2001:db8:abcd:12ff::9999")
		}
		name := parseNameT(t, fmt.Sprintf("wt-v6-%d.example.com.", i))
		set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
		_, limited, err := ds.SignRRset(set, ip)
		if err != nil {
			t.Fatalf("SignRRset v6: %v", err)
		}
		if !limited {
			allowedV6++
		}
	}
	if allowedV6 != 5 {
		t.Fatalf("IPv6 /56 limit: allowed=%d, want 5 (global still had 6 tokens left)", allowedV6)
	}

	// 3. Global budget now has only 12 - 1 - 5 - 5 = 1 token left! A fresh /56 gets only 1.
	freshV6 := netip.MustParseAddr("2001:db8:abcd:1300::1")
	freshAllowed := 0
	for i := range 3 {
		name := parseNameT(t, fmt.Sprintf("wt-global-%d.example.com.", i))
		set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
		_, limited, _ := ds.SignRRset(set, freshV6)
		if !limited {
			freshAllowed++
		}
	}
	if freshAllowed != 1 {
		t.Fatalf("global cap remaining: allowed=%d, want 1", freshAllowed)
	}

	// 4. Even with global AND per-net budgets at 0, cache hit NEVER consumes quota and succeeds!
	if _, limited, err := ds.SignRRset(cachedRR, netip.MustParseAddr("203.0.113.1")); err != nil || limited {
		t.Fatalf("cache hit should bypass exhausted rate limiter: limited=%v err=%v", limited, err)
	}

	// 5. Advancing clock by 1 second refills both global and per-net buckets.
	now = now.Add(time.Second)
	freshName := parseNameT(t, "after-refill.example.com.")
	freshSet, _ := dns.NewRRset(freshName, dns.TypeA, 300, [][]byte{aWire})
	if _, limited, err := ds.SignRRset(freshSet, netip.MustParseAddr("203.0.113.1")); err != nil || limited {
		t.Fatalf("expected signing to succeed after 1s refill: limited=%v err=%v", limited, err)
	}

	// 6. Distributed attack across > 4096 distinct /24s triggers bounded LRU eviction of net buckets.
	for i := range 4200 {
		ip := netip.AddrFrom4([4]byte{198, byte((i >> 8) & 0xff), byte(i & 0xff), 1})
		name := parseNameT(t, fmt.Sprintf("dist-%d.example.com.", i))
		set, _ := dns.NewRRset(name, dns.TypeA, 300, [][]byte{aWire})
		_, _, _ = ds.SignRRset(set, ip)
	}
	if ds.Stats().Limited == 0 {
		t.Fatal("expected Limited counter > 0 under distributed attack")
	}
}

func TestDynamicSignerClearZoneIntegrationAndConfigErrors(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	k, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	defer k.Clear()
	origSecret := slices.Clone(k.Secret())

	// Validation errors.
	if _, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{Zone: zone}); !errors.Is(err, dnssec.ErrNoKey) {
		t.Fatalf("empty keys: expected ErrNoKey, got %v", err)
	}
	if _, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{Zone: zone, Keys: []*dnssec.PrivateKey{nil}}); !errors.Is(err, dnssec.ErrPrivateKey) {
		t.Fatalf("nil key: expected ErrPrivateKey, got %v", err)
	}
	if _, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{Zone: zone, Keys: []*dnssec.PrivateKey{k, k}}); !errors.Is(err, dnssec.ErrSameKey) {
		t.Fatalf("dup key: expected ErrSameKey, got %v", err)
	}
	for _, bad := range []dnssec.DynamicSignerConfig{
		{Zone: zone, Keys: []*dnssec.PrivateKey{k}, SigTTL: 30 * time.Minute},
		{Zone: zone, Keys: []*dnssec.PrivateKey{k}, SigTTL: 25 * time.Hour},
		{Zone: zone, Keys: []*dnssec.PrivateKey{k}, CacheSize: -1},
		{Zone: zone, Keys: []*dnssec.PrivateKey{k}, GlobalSignRate: -1},
		{Zone: zone, Keys: []*dnssec.PrivateKey{k}, PerNetSignRate: -1},
	} {
		if _, err := dnssec.NewDynamicSigner(bad); !errors.Is(err, dnssec.ErrDynamicConfig) {
			t.Fatalf("expected ErrDynamicConfig for %+v, got %v", bad, err)
		}
	}

	// Build a signed dnssec.Zone with DynamicSigner attached and verify ZoneMemoryBytes!
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone: zone,
		Keys: []*dnssec.PrivateKey{k},
		Now:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner: %v", err)
	}

	apexSets, err := dnssec.ApexSets(zone, 3600, dnssec.NSEC, k.Public())
	if err != nil {
		t.Fatalf("ApexSets: %v", err)
	}
	soa := makeApexSOA(t, zone)
	nsWire, _ := dns.ParseData(dns.TypeNS, "ns1.example.com.", zone)
	nsSet, _ := dns.NewRRset(zone, dns.TypeNS, 3600, [][]byte{nsWire})
	rawZone, _ := dns.NewZone(zone, append([]dns.RRset{soa, nsSet}, apexSets...))

	signing, err := dnssec.StartWithOptions(rawZone, dnssec.Config{Denial: dnssec.NSEC, Keys: []*dnssec.PrivateKey{k}}, dnssec.StartOptions{DynamicSigner: ds}, nil)
	if err != nil {
		t.Fatalf("StartWithOptions: %v", err)
	}
	if err := signing.Sign(now, 100); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	signedZone, err := signing.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if signedZone.DynamicSigner() != ds {
		t.Fatal("signedZone.DynamicSigner() != ds")
	}
	zWithAtt := rawZone.With(signedZone)
	memBefore := dnssec.ZoneMemoryBytes(zWithAtt)

	// Populate dynamic cache and confirm ZoneMemoryBytes increases by ds.MemoryBytes().
	aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.99", zone)
	rr, _ := dns.NewRRset(parseNameT(t, "dyn.example.com."), dns.TypeA, 300, [][]byte{aWire})
	if _, _, err := ds.SignRRset(rr, netip.Addr{}); err != nil {
		t.Fatalf("SignRRset: %v", err)
	}
	memAfter := dnssec.ZoneMemoryBytes(zWithAtt)
	if memAfter-memBefore != ds.MemoryBytes() {
		t.Fatalf("ZoneMemoryBytes delta = %d, want ds.MemoryBytes() = %d", memAfter-memBefore, ds.MemoryBytes())
	}

	// WithDynamicSigner(nil) returns a copy without mutating signedZone.
	detached := signedZone.WithDynamicSigner(nil)
	if detached.DynamicSigner() != nil || signedZone.DynamicSigner() != ds {
		t.Fatal("WithDynamicSigner did not preserve immutability")
	}

	// Clear() zeroes owned private keys and cache without harming caller's key k.
	ds.Clear()
	ds.Clear() // idempotent
	(*dnssec.DynamicSigner)(nil).Clear()
	if ds.MemoryBytes() != 0 {
		t.Fatalf("MemoryBytes after Clear = %d, want 0", ds.MemoryBytes())
	}
	if _, _, err := ds.SignRRset(rr, netip.Addr{}); !errors.Is(err, dnssec.ErrSignerCleared) {
		t.Fatalf("SignRRset after Clear: expected ErrSignerCleared, got %v", err)
	}
	if !slices.Equal(k.Secret(), origSecret) {
		t.Fatal("ds.Clear() unexpectedly mutated caller's key")
	}
}

func TestDynamicSignerReviewRegressionsRFC8198ClearRaceAndRolloverRate(t *testing.T) {
	zone := parseNameT(t, "example.com.")
	sub := parseNameT(t, "sub.example.com.")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	k1, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatalf("k1: %v", err)
	}
	defer k1.Clear()

	// Regression #1 (HIGH): RFC 8198 aggressive NSEC caching safety when PrevCanonicalName falls
	// back to an existing owner ("\000.<zone>" -> "<zone>", "\000.<existing-parent>" -> "<existing-parent>")
	// and "+" at max wire length (255 bytes) never emits "*.<parent>".
	ownerTypesMap := map[string][]dns.Type{
		zone.Lower().String(): {dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY},
		sub.Lower().String():  {dns.TypeA, dns.TypeTXT},
	}
	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{k1},
		GlobalSignRate: 100000,
		PerNetSignRate: 100000,
		OwnerTypes: func(owner dns.Name) []dns.Type {
			return ownerTypesMap[owner.Lower().String()]
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner: %v", err)
	}
	defer ds.Clear()

	soa := makeApexSOA(t, zone)
	soaSig, _, err := ds.SignRRset(soa, netip.Addr{})
	if err != nil {
		t.Fatalf("SignRRset SOA: %v", err)
	}
	v := &validate.Validator{
		Zone: zone,
		Keys: [][]byte{k1.Public().AppendData(nil)},
		Now:  now,
	}

	// 1a. \000.example.com. -> NSEC owner is example.com., MUST preserve SOA NS DNSKEY in bitmap!
	qNullApex, err := zone.Child("\x00")
	if err != nil {
		t.Fatalf("Child null apex: %v", err)
	}
	nxApex, limited, err := ds.SignNXDOMAIN(qNullApex, zone, 300, netip.Addr{})
	if err != nil || limited || len(nxApex) == 0 {
		t.Fatalf("SignNXDOMAIN(\\000.example.com.): len=%d limited=%v err=%v", len(nxApex), limited, err)
	}
	if !nxApex[0].RRset.Name.Equal(zone) {
		t.Fatalf("expected NSEC owner = %s, got %s", zone, nxApex[0].RRset.Name)
	}
	var nsecText string
	for r := range nxApex[0].RRset.Records() {
		nsecText = string(dns.AppendData(nil, r.Type, r.Data))
	}
	for _, want := range []string{"NS", "SOA", "RRSIG", "NSEC", "DNSKEY"} {
		if !strings.Contains(nsecText, want) {
			t.Fatalf("apex NSEC for \\000.<zone> missing %s in bitmap: %q", want, nsecText)
		}
	}
	validateNXDOMAIN(t, v, soa, soaSig, qNullApex, nxApex)

	// 1b. \000.sub.example.com. -> NSEC owner is sub.example.com., MUST preserve A TXT in bitmap!
	qNullSub, err := sub.Child("\x00")
	if err != nil {
		t.Fatalf("Child null sub: %v", err)
	}
	nxSub, limited, err := ds.SignNXDOMAIN(qNullSub, sub, 300, netip.Addr{})
	if err != nil || limited || len(nxSub) == 0 {
		t.Fatalf("SignNXDOMAIN(\\000.sub): len=%d limited=%v err=%v", len(nxSub), limited, err)
	}
	if !nxSub[0].RRset.Name.Equal(sub) {
		t.Fatalf("expected NSEC owner = %s, got %s", sub, nxSub[0].RRset.Name)
	}
	var subNSECText string
	for r := range nxSub[0].RRset.Records() {
		subNSECText = string(dns.AppendData(nil, r.Type, r.Data))
	}
	for _, want := range []string{"A", "TXT", "RRSIG", "NSEC"} {
		if !strings.Contains(subNSECText, want) {
			t.Fatalf("parent NSEC for \\000.sub missing %s in bitmap: %q", want, subNSECText)
		}
	}
	validateNXDOMAIN(t, v, soa, soaSig, qNullSub, nxSub)

	// 1c. Wildcard proof for \000.example.com. also preserves real apex types!
	wpApex, limited, err := ds.SignWildcardProof(qNullApex, zone, 300, netip.Addr{})
	if err != nil || limited {
		t.Fatalf("SignWildcardProof(\\000.example.com.): limited=%v err=%v", limited, err)
	}
	var wpText string
	for r := range wpApex.RRset.Records() {
		wpText = string(dns.AppendData(nil, r.Type, r.Data))
	}
	if !strings.Contains(wpText, "SOA") || !strings.Contains(wpText, "DNSKEY") {
		t.Fatalf("wildcard proof at apex missing real types: %q", wpText)
	}

	// 1d. "+" at max wire length (255 bytes): PrevCanonicalName MUST NOT emit "*.<parent>"!
	parent253 := zone
	for parent253.Len()+64 <= dns.MaxNameLen-2 {
		parent253, err = parent253.Child(strings.Repeat("p", 63))
		if err != nil {
			t.Fatalf("Child p63: %v", err)
		}
	}
	if rem := dns.MaxNameLen - 2 - parent253.Len() - 1; rem > 0 && rem <= dns.MaxLabelLen {
		parent253, err = parent253.Child(strings.Repeat("q", rem))
		if err != nil {
			t.Fatalf("Child pad: %v", err)
		}
	}
	plus255, err := parent253.Child("+")
	if err != nil || plus255.Len() != dns.MaxNameLen {
		t.Fatalf("plus255: len=%d err=%v", plus255.Len(), err)
	}
	prevPlus := dnssec.PrevCanonicalName(zone, plus255)
	wildParent, _ := parent253.Child("*")
	if prevPlus.Equal(wildParent) {
		t.Fatalf("PrevCanonicalName(plus255) emitted exact wildcard owner %s", prevPlus)
	}
	nxPlus, limited, err := ds.SignNXDOMAIN(plus255, parent253, 300, netip.Addr{})
	if err != nil || limited {
		t.Fatalf("SignNXDOMAIN(plus255): limited=%v err=%v", limited, err)
	}
	validateNXDOMAIN(t, v, soa, soaSig, plus255, nxPlus)

	// 1e. Round-2 regression: len(enc)==251, qname=")\xff\x00.<enc>" (255 bytes wire).
	// Both nextCloser and "*.<enc>" have the exact same canonical predecessor ")\xff.<enc>".
	// SignNXDOMAIN MUST merge them into a single NSEC (len(proof)==1) covering both!
	enc251 := zone
	for enc251.Len()+64 <= 251 {
		enc251, err = enc251.Child(strings.Repeat("r", 63))
		if err != nil {
			t.Fatalf("Child r63: %v", err)
		}
	}
	if rem := 251 - enc251.Len() - 1; rem > 0 && rem <= dns.MaxLabelLen {
		enc251, err = enc251.Child(strings.Repeat("s", rem))
		if err != nil {
			t.Fatalf("Child enc251 pad: %v", err)
		}
	}
	if enc251.Len() != 251 {
		t.Fatalf("enc251.Len() = %d, want 251", enc251.Len())
	}
	qSameOwner, err := enc251.Child(")\xff\x00")
	if err != nil || qSameOwner.Len() != dns.MaxNameLen {
		t.Fatalf("qSameOwner: len=%d err=%v", qSameOwner.Len(), err)
	}
	nxMerged, limited, err := ds.SignNXDOMAIN(qSameOwner, enc251, 300, netip.Addr{})
	if err != nil || limited {
		t.Fatalf("SignNXDOMAIN(qSameOwner): limited=%v err=%v", limited, err)
	}
	if len(nxMerged) != 1 {
		t.Fatalf("SignNXDOMAIN(qSameOwner): len(proof) = %d, want 1 merged NSEC", len(nxMerged))
	}
	validateNXDOMAIN(t, v, soa, soaSig, qSameOwner, nxMerged)

	// Regression #14: Rate limiter charges len(keys) tokens per signed RRset during rollover!
	k2, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0, k1.Public())
	if err != nil {
		t.Fatalf("k2: %v", err)
	}
	defer k2.Clear()
	dsRoll, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{k1, k2},
		GlobalSignRate: 100,
		PerNetSignRate: 4, // 2 keys * 2 RRsets = 4 cryptographic signatures -> 3rd RRset must be limited!
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewDynamicSigner rollover: %v", err)
	}
	defer dsRoll.Clear()
	aWire, _ := dns.ParseData(dns.TypeA, "192.0.2.1", zone)
	client := netip.MustParseAddr("198.51.100.7")
	allowedRoll := 0
	for i := range 5 {
		set, _ := dns.NewRRset(parseNameT(t, fmt.Sprintf("roll-%d.example.com.", i)), dns.TypeA, 300, [][]byte{aWire})
		_, lim, err := dsRoll.SignRRset(set, client)
		if err != nil {
			t.Fatalf("SignRRset rollover: %v", err)
		}
		if !lim {
			allowedRoll++
		}
	}
	if allowedRoll != 2 {
		t.Fatalf("rollover rate limiter with 2 keys and PerNetSignRate=4 allowed %d RRsets, want 2", allowedRoll)
	}

	// Regression #5: Concurrent Clear() / Invalidate() vs shard.put() never leaves stale entries
	// in cache; MemoryBytes() MUST be 0 after Clear() and concurrent signers complete.
	for round := range 5 {
		dsRace, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
			Zone:           zone,
			Keys:           []*dnssec.PrivateKey{k1},
			GlobalSignRate: 1_000_000,
			PerNetSignRate: 1_000_000,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("round %d NewDynamicSigner: %v", round, err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := range 12 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				for i := range 60 {
					nm := parseNameT(t, fmt.Sprintf("race-%d-%d-%d.example.com.", round, id, i))
					set, _ := dns.NewRRset(nm, dns.TypeA, 300, [][]byte{aWire})
					_, _, _ = dsRace.SignRRset(set, netip.Addr{})
					_, _, _ = dsRace.SignNXDOMAIN(nm, zone, 300, netip.Addr{})
					_, _, _ = dsRace.SignNODATA(nm, nil, 300, netip.Addr{})
				}
			}(g)
		}
		close(start)
		dsRace.Invalidate()
		dsRace.Clear()
		wg.Wait()
		if mem := dsRace.MemoryBytes(); mem != 0 {
			t.Fatalf("round %d: MemoryBytes() after concurrent Clear() = %d, want 0", round, mem)
		}
	}
}

func FuzzMinimalNSEC(f *testing.F) {
	f.Add([]byte("host-42"), []byte("clients"))
	f.Add([]byte{0x00}, []byte{})
	f.Add([]byte{0x00, 0x00}, []byte("a"))
	f.Add([]byte{'*', 0x00}, []byte("sub"))
	f.Add([]byte{'@'}, []byte{'['})
	f.Add([]byte("`"), []byte("a"))
	f.Add(slices.Repeat([]byte{0xff}, 63), []byte{})
	f.Add([]byte("*"), []byte{})

	zone, err := dns.ParseName("example.com.")
	if err != nil {
		f.Fatal(err)
	}
	key, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		f.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
		Zone:           zone,
		Keys:           []*dnssec.PrivateKey{key},
		CacheSize:      256,
		GlobalSignRate: 1_000_000,
		PerNetSignRate: 1_000_000,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}
	soaWire, _ := dns.ParseData(dns.TypeSOA, "ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300", zone)
	soa, _ := dns.NewRRset(zone, dns.TypeSOA, 300, [][]byte{soaWire})
	soaSig, _, err := ds.SignRRset(soa, netip.Addr{})
	if err != nil {
		f.Fatal(err)
	}
	v := &validate.Validator{
		Zone: zone,
		Keys: [][]byte{key.Public().AppendData(nil)},
		Now:  now,
	}

	f.Fuzz(func(t *testing.T, l1, l2 []byte) {
		if len(l1) == 0 || len(l1) > dns.MaxLabelLen {
			return
		}
		q := zone
		if len(l2) > 0 && len(l2) <= dns.MaxLabelLen {
			var err error
			q, err = q.Child(string(l2))
			if err != nil {
				return
			}
		}
		q, err := q.Child(string(l1))
		if err != nil {
			return
		}

		prev := dnssec.PrevCanonicalName(zone, q)
		next := dnssec.NextCanonicalName(zone, q)

		if !prev.IsSubdomainOf(zone) || !next.IsSubdomainOf(zone) {
			t.Fatalf("q=%s: prev=%s or next=%s outside zone", q, prev, next)
		}
		if zone.Compare(prev) > 0 || prev.Compare(q) >= 0 {
			t.Fatalf("q=%s: invalid prev=%s", q, prev)
		}
		if q.Compare(next) >= 0 && !next.Equal(zone) {
			t.Fatalf("q=%s: invalid next=%s", q, next)
		}
		if next.IsSubdomainOf(q) {
			t.Fatalf("q=%s: next=%s is subdomain of q", q, next)
		}

		nxProof, limited, err := ds.SignNXDOMAIN(q, dns.Name{}, 300, netip.Addr{})
		if err != nil || limited {
			t.Fatalf("SignNXDOMAIN(%s): limited=%v err=%v", q, limited, err)
		}
		auth := rrsetToRecords(soa, soaSig)
		for _, p := range nxProof {
			auth = append(auth, rrsetToRecords(p.RRset, p.RRSIG)...)
		}
		if kind, err := v.Response(dns.Question{Name: q, Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNXDomain, nil, auth, nil); err != nil || kind != validate.NoName {
			t.Fatalf("validate NXDOMAIN(%s): kind=%q err=%v", q, kind, err)
		}

		ndProof, limited, err := ds.SignNODATA(q, nil, 300, netip.Addr{})
		if err != nil || limited {
			t.Fatalf("SignNODATA(%s): limited=%v err=%v", q, limited, err)
		}
		ndAuth := rrsetToRecords(soa, soaSig, ndProof.RRset, ndProof.RRSIG)
		if kind, err := v.Response(dns.Question{Name: q, Type: dns.TypeA, Class: dns.ClassIN}, dns.RCodeNoError, nil, ndAuth, nil); err != nil || kind != validate.NoData {
			t.Fatalf("validate NODATA(%s): kind=%q err=%v", q, kind, err)
		}
	})
}

func TestDynamicSignerExplicitZeroSemantics(t *testing.T) {
	zone, err := dns.ParseName("example.com.")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := dns.ParseName("host-1.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	k1, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatalf("k1: %v", err)
	}
	defer k1.Clear()

	rr, err := dns.ParseRRset(owner, dns.TypeA, 300, []string{"192.0.2.1"}, zone)
	if err != nil {
		t.Fatalf("ParseRRset: %v", err)
	}
	client := netip.MustParseAddr("198.51.100.10")

	t.Run("CacheSize=0 with CacheSizeSet disables LRU cache", func(t *testing.T) {
		ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
			Zone:              zone,
			Keys:              []*dnssec.PrivateKey{k1},
			CacheSize:         0,
			CacheSizeSet:      true,
			GlobalSignRate:    0,
			GlobalSignRateSet: true,
			PerNetSignRate:    0,
			PerNetSignRateSet: true,
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewDynamicSigner: %v", err)
		}
		defer ds.Clear()

		for range 5 {
			_, limited, err := ds.SignRRset(rr, client)
			if err != nil || limited {
				t.Fatalf("SignRRset: limited=%v err=%v", limited, err)
			}
		}
		st := ds.Stats()
		if st.Signatures != 5 || st.CacheHits != 0 || st.Limited != 0 || ds.MemoryBytes() != 0 {
			t.Fatalf("expected 5 fresh signatures, 0 cache hits, 0 limited, 0 bytes; got stats=%+v mem=%d", st, ds.MemoryBytes())
		}
		ds.Invalidate()
		if ds.MemoryBytes() != 0 {
			t.Fatalf("MemoryBytes after Invalidate = %d, want 0", ds.MemoryBytes())
		}
	})

	t.Run("GlobalSignRate=0 unlimited while PerNetSignRate=2 still limits", func(t *testing.T) {
		ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
			Zone:              zone,
			Keys:              []*dnssec.PrivateKey{k1},
			CacheSize:         0,
			CacheSizeSet:      true,
			GlobalSignRate:    0,
			GlobalSignRateSet: true,
			PerNetSignRate:    2,
			PerNetSignRateSet: true,
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewDynamicSigner: %v", err)
		}
		defer ds.Clear()

		for i := range 3 {
			_, limited, err := ds.SignRRset(rr, client)
			if err != nil {
				t.Fatalf("SignRRset %d: %v", i, err)
			}
			if i < 2 && limited {
				t.Fatalf("call %d unexpectedly limited", i)
			}
			if i == 2 && !limited {
				t.Fatalf("call 2 should be limited by PerNetSignRate=2")
			}
		}
		// Another /24 still succeeds because GlobalSignRate is disabled (0).
		otherNet := netip.MustParseAddr("203.0.113.5")
		if _, limited, err := ds.SignRRset(rr, otherNet); err != nil || limited {
			t.Fatalf("other /24 should not be limited: limited=%v err=%v", limited, err)
		}
	})

	t.Run("PerNetSignRate=0 unlimited while GlobalSignRate=2 still limits", func(t *testing.T) {
		ds, err := dnssec.NewDynamicSigner(dnssec.DynamicSignerConfig{
			Zone:              zone,
			Keys:              []*dnssec.PrivateKey{k1},
			CacheSize:         0,
			CacheSizeSet:      true,
			GlobalSignRate:    2,
			GlobalSignRateSet: true,
			PerNetSignRate:    0,
			PerNetSignRateSet: true,
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewDynamicSigner: %v", err)
		}
		defer ds.Clear()

		for i := range 3 {
			_, limited, err := ds.SignRRset(rr, client)
			if err != nil {
				t.Fatalf("SignRRset %d: %v", i, err)
			}
			if i < 2 && limited {
				t.Fatalf("call %d unexpectedly limited", i)
			}
			if i == 2 && !limited {
				t.Fatalf("call 2 should be limited by GlobalSignRate=2")
			}
		}
	})
}
