package dns

import (
	"errors"
	"net/netip"
	"testing"
)

func TestF11WeightedPool(t *testing.T) {
	origin := mustName(t, "example.com.")
	a1, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 60, []string{"192.0.2.1"}, origin)
	a2, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 60, []string{"192.0.2.2"}, origin)
	txt, _ := ParseRRset(mustName(t, "www.example.com."), TypeTXT, 60, []string{`"hi"`}, origin)

	if _, err := NewWeightedPool(nil); !errors.Is(err, ErrWeightedEmpty) {
		t.Fatalf("empty pool: %v", err)
	}
	if _, err := NewWeightedPool([]WeightedCandidate{{Weight: 0, RRset: a1}}); !errors.Is(err, ErrWeightedWeight) {
		t.Fatalf("zero weight: %v", err)
	}
	if _, err := NewWeightedPool([]WeightedCandidate{{Weight: 10, RRset: txt}}); !errors.Is(err, ErrWeightedType) {
		t.Fatalf("TXT weight: %v", err)
	}

	pool, err := NewWeightedPool([]WeightedCandidate{
		{Weight: 1, RRset: a1},
		{Weight: 999, RRset: a2}, // < 0.1% weight preserved without rounding bias!
	})
	if err != nil || pool.TotalWeight() != 1000 {
		t.Fatalf("pool: total=%d err=%v", pool.TotalWeight(), err)
	}
	idx0, _, err := pool.PickAt(0)
	if err != nil || idx0 != 0 {
		t.Fatalf("PickAt(0) = %d, err=%v", idx0, err)
	}
	idx1, _, err := pool.PickAt(1)
	if err != nil || idx1 != 1 {
		t.Fatalf("PickAt(1) = %d, err=%v", idx1, err)
	}
	if _, _, err := pool.Pick(); err != nil {
		t.Fatalf("Pick: %v", err)
	}
}

func TestF11AutoPTR(t *testing.T) {
	if _, err := NewAutoPTR(mustName(t, "example.com."), "ip-", "dyn.example.net.", "-", 300); !errors.Is(err, ErrAutoPTRZone) {
		t.Fatalf("non-reverse zone: %v", err)
	}
	ap4, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "host-", "isp.example.net.", "-", 300)
	if err != nil {
		t.Fatalf("NewAutoPTR v4: %v", err)
	}
	rr, ok, err := ap4.Synthesize(mustName(t, "42.2.0.192.in-addr.arpa."), TypePTR)
	if err != nil || !ok || rr.Type != TypePTR {
		t.Fatalf("Synthesize v4 PTR: ok=%v err=%v", ok, err)
	}
	var got string
	for rec := range rr.Records() {
		got = string(AppendData(nil, rec.Type, rec.Data))
	}
	if got != "host-192-0-2-42.isp.example.net." {
		t.Fatalf("PTR target = %q, want host-192-0-2-42.isp.example.net.", got)
	}
	// Non-PTR query returns exists=true, empty RRset (authoritative NODATA).
	nd, ok, err := ap4.Synthesize(mustName(t, "42.2.0.192.in-addr.arpa."), TypeTXT)
	if err != nil || !ok || nd.Type != 0 {
		t.Fatalf("Synthesize NODATA: ok=%v type=%v err=%v", ok, nd.Type, err)
	}

	ap6, err := NewAutoPTR(mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa."), "v6-", "isp.example.net.", "-", 300)
	if err != nil {
		t.Fatalf("NewAutoPTR v6: %v", err)
	}
	v6Name, err := ReversePTRName(netip.MustParseAddr("2001:db8::1"))
	must(t, err)
	rr6, ok, err := ap6.Synthesize(v6Name, TypePTR)
	if err != nil || !ok || rr6.Type != TypePTR {
		t.Fatalf("Synthesize v6 PTR: ok=%v err=%v", ok, err)
	}
	var gotV6 string
	for rec := range rr6.Records() {
		gotV6 = string(AppendData(nil, rec.Type, rec.Data))
	}
	if gotV6 != "v6-2001-0db8-0000-0000-0000-0000-0000-0001.isp.example.net." {
		t.Fatalf("v6 PTR target = %q, want expanded 8-group hostname", gotV6)
	}

	// Dot separator on IPv6 must NOT turn "::" into ".." (invalid DNS label).
	ap6Dot, err := NewAutoPTR(mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa."), "v6-", "isp.example.net.", ".", 300)
	if err != nil {
		t.Fatalf("NewAutoPTR v6 dot: %v", err)
	}
	rr6Dot, ok, err := ap6Dot.Synthesize(v6Name, TypePTR)
	if err != nil || !ok || rr6Dot.Type != TypePTR {
		t.Fatalf("Synthesize v6 dot PTR: ok=%v err=%v", ok, err)
	}
	var gotV6Dot string
	for rec := range rr6Dot.Records() {
		gotV6Dot = string(AppendData(nil, rec.Type, rec.Data))
	}
	if gotV6Dot != "v6-2001.0db8.0000.0000.0000.0000.0000.0001.isp.example.net." {
		t.Fatalf("v6 dot PTR target = %q", gotV6Dot)
	}

	// Suffix validation rejects spoofed non-reverse zones like evil-in-addr.arpa. and myip6.arpa.
	for _, bad := range []string{"evil-in-addr.arpa.", "myip6.arpa.", "example.org."} {
		if _, err := NewAutoPTR(mustName(t, bad), "h-", "isp.example.net.", "-", 300); !errors.Is(err, ErrAutoPTRZone) {
			t.Fatalf("NewAutoPTR(%q): got err=%v, want ErrAutoPTRZone", bad, err)
		}
	}
	if _, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "bad space", "isp.example.net.", "-", 300); !errors.Is(err, ErrAutoPTRConfig) {
		t.Fatalf("invalid prefix should fail with ErrAutoPTRConfig, got %v", err)
	}

	// RFC 8020 Empty Non-Terminals: valid intermediate reverse names return NODATA (exists=true, Type=0).
	ap16, err := NewAutoPTR(mustName(t, "0.192.in-addr.arpa."), "h-", "isp.example.net.", "-", 300)
	must(t, err)
	ent4, ok, err := ap16.Synthesize(mustName(t, "2.0.192.in-addr.arpa."), TypePTR)
	if err != nil || !ok || ent4.Type != 0 {
		t.Fatalf("IPv4 ENT: ok=%v type=%v err=%v, want ok=true type=0", ok, ent4.Type, err)
	}
	// Leading-zero octet is NOT a valid reverse name -> NXDOMAIN (ok=false).
	if _, ok, err := ap4.Synthesize(mustName(t, "01.2.0.192.in-addr.arpa."), TypePTR); err != nil || ok {
		t.Fatalf("leading zero octet: ok=%v err=%v, want ok=false", ok, err)
	}
	// IPv6 ENT returns NODATA.
	ent6, ok, err := ap6.Synthesize(mustName(t, "0.0.8.b.d.0.1.0.0.2.ip6.arpa."), TypePTR)
	if err != nil || !ok || ent6.Type != 0 {
		t.Fatalf("IPv6 ENT: ok=%v type=%v err=%v, want ok=true type=0", ok, ent6.Type, err)
	}
	// Invalid label under reverse zone returns NXDOMAIN (ok=false).
	if _, ok, err := ap6.Synthesize(mustName(t, "zz.8.b.d.0.1.0.0.2.ip6.arpa."), TypePTR); err != nil || ok {
		t.Fatalf("invalid hex label: ok=%v err=%v, want ok=false", ok, err)
	}
}

func TestWave2AAutoPTRWireAndAllocs(t *testing.T) {
	// Multi-label prefix, multi-dot separator, case preservation, mixed-case qname, and TypeANY.
	apMulti, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "Dyn.Host-", "ISP.Example.Net", ".x.", 300)
	must(t, err)
	rr, ok, err := apMulti.Synthesize(mustName(t, "42.2.0.192.IN-ADDR.ARPA."), TypeANY)
	if err != nil || !ok || rr.Type != TypePTR {
		t.Fatalf("Synthesize multi: ok=%v err=%v", ok, err)
	}
	for rec := range rr.Records() {
		if err := ValidateData(TypePTR, rec.Data); err != nil {
			t.Fatalf("synthesized PTR wire invalid: %v", err)
		}
		if got := string(AppendData(nil, rec.Type, rec.Data)); got != "Dyn.Host-192.x.0.x.2.x.42.isp.example.net." {
			t.Fatalf("multi target = %q", got)
		}
	}

	// Trailing-dot prefix and leading-dot separator.
	apLead, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "pool.", "isp.example.net.", ".s", 0)
	must(t, err)
	if apLead.TTL != 3600 {
		t.Fatalf("default TTL = %d, want 3600", apLead.TTL)
	}
	rrLead, ok, err := apLead.Synthesize(mustName(t, "9.2.0.192.in-addr.arpa."), TypePTR)
	if err != nil || !ok {
		t.Fatalf("Synthesize lead: ok=%v err=%v", ok, err)
	}
	for rec := range rrLead.Records() {
		if got := string(AppendData(nil, rec.Type, rec.Data)); got != "pool.192.s0.s2.s9.isp.example.net." {
			t.Fatalf("lead target = %q", got)
		}
	}

	// Uppercase IPv6 hex nibbles and mixed-case ip6.arpa.
	ap6, err := NewAutoPTR(mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa."), "v6-", "isp.example.net.", "-", 300)
	must(t, err)
	upperV6 := mustName(t, "F.E.D.C.B.A.9.8.7.6.5.4.3.2.1.0.0.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.IP6.ARPA.")
	rr6, ok, err := ap6.Synthesize(upperV6, TypePTR)
	if err != nil || !ok {
		t.Fatalf("Synthesize upper v6: ok=%v err=%v", ok, err)
	}
	for rec := range rr6.Records() {
		if err := ValidateData(TypePTR, rec.Data); err != nil {
			t.Fatalf("v6 wire invalid: %v", err)
		}
		if got := string(AppendData(nil, rec.Type, rec.Data)); got != "v6-2001-0db8-0000-0000-0123-4567-89ab-cdef.isp.example.net." {
			t.Fatalf("v6 target = %q", got)
		}
	}

	// Edge rejections in NewAutoPTR (label > 63 bytes, name > 255 bytes, invalid suffix/TTL).
	if _, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "isp.example.net.", "-", 300); !errors.Is(err, ErrAutoPTRConfig) {
		t.Fatalf("overlong label err = %v, want ErrAutoPTRConfig", err)
	}
	longSuffix := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd.net."
	if _, err := NewAutoPTR(mustName(t, "8.b.d.0.1.0.0.2.ip6.arpa."), "v6-", longSuffix, "-", 300); !errors.Is(err, ErrAutoPTRConfig) {
		t.Fatalf("overlong total name err = %v, want ErrAutoPTRConfig", err)
	}
	if _, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "h-", ".", "-", 300); !errors.Is(err, ErrAutoPTRSuffix) {
		t.Fatalf("root suffix err = %v, want ErrAutoPTRSuffix", err)
	}
	if _, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "h-", "isp.example.net.", "-", MaxTTL+1); !errors.Is(err, ErrTTL) {
		t.Fatalf("oversize TTL err = %v, want ErrTTL", err)
	}

	// Edge rejections in Synthesize (nil, apex, out-of-zone, octet > 255, > 4 labels, invalid IPv6).
	var nilAP *AutoPTR
	if _, ok, err := nilAP.Synthesize(mustName(t, "42.2.0.192.in-addr.arpa."), TypePTR); err != nil || ok {
		t.Fatalf("nil AutoPTR: ok=%v err=%v", ok, err)
	}
	for _, bad := range []string{
		"2.0.192.in-addr.arpa.",
		"example.com.",
		"256.2.0.192.in-addr.arpa.",
		"1.42.2.0.192.in-addr.arpa.",
		"1a.2.0.192.in-addr.arpa.",
	} {
		if _, ok, err := apMulti.Synthesize(mustName(t, bad), TypePTR); err != nil || ok {
			t.Fatalf("bad v4 qname %q: ok=%v err=%v", bad, ok, err)
		}
	}
	for _, bad := range []string{
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", // 33 nibbles
		"g.8.b.d.0.1.0.0.2.ip6.arpa.",
		"aaa.8.b.d.0.1.0.0.2.ip6.arpa.",
	} {
		if _, ok, err := ap6.Synthesize(mustName(t, bad), TypePTR); err != nil || ok {
			t.Fatalf("bad v6 qname %q: ok=%v err=%v", bad, ok, err)
		}
	}

	// Hot-path allocation verification: 0 allocs on ENT/NODATA/NXDOMAIN, <= 2 allocs on PTR synthesis.
	ap4, err := NewAutoPTR(mustName(t, "2.0.192.in-addr.arpa."), "host-", "isp.example.net.", "-", 300)
	must(t, err)
	q4 := mustName(t, "42.2.0.192.in-addr.arpa.")
	q4Bad := mustName(t, "256.2.0.192.in-addr.arpa.")
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = ap4.Synthesize(q4, TypeTXT)
	}); allocs != 0 {
		t.Fatalf("AutoPTR v4 NODATA allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = ap4.Synthesize(q4Bad, TypePTR)
	}); allocs != 0 {
		t.Fatalf("AutoPTR v4 NXDOMAIN allocs = %.1f, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = ap4.Synthesize(q4, TypePTR)
	}); allocs > 2 {
		t.Fatalf("AutoPTR v4 PTR allocs = %.1f, want <= 2", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = ap6.Synthesize(upperV6, TypePTR)
	}); allocs > 2 {
		t.Fatalf("AutoPTR v6 PTR allocs = %.1f, want <= 2", allocs)
	}
}

func BenchmarkAutoPTRSynthesizeV4(b *testing.B) {
	ap, err := NewAutoPTR(mustName(b, "2.0.192.in-addr.arpa."), "host-", "isp.example.net.", "-", 300)
	if err != nil {
		b.Fatal(err)
	}
	q := mustName(b, "42.2.0.192.in-addr.arpa.")
	b.ReportAllocs()
	for b.Loop() {
		if _, ok, err := ap.Synthesize(q, TypePTR); err != nil || !ok {
			b.Fatalf("ok=%v err=%v", ok, err)
		}
	}
}

func BenchmarkAutoPTRSynthesizeV6(b *testing.B) {
	ap, err := NewAutoPTR(mustName(b, "8.b.d.0.1.0.0.2.ip6.arpa."), "v6-", "isp.example.net.", "-", 300)
	if err != nil {
		b.Fatal(err)
	}
	q, err := ReversePTRName(netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, ok, err := ap.Synthesize(q, TypePTR); err != nil || !ok {
			b.Fatalf("ok=%v err=%v", ok, err)
		}
	}
}

func TestF11WeightedPoolHelpers(t *testing.T) {
	origin := mustName(t, "example.com.")
	a1, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 86400*10, []string{"192.0.2.1"}, origin)
	a2, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 86400*10, []string{"192.0.2.2"}, origin)
	p, err := NewWeightedPool([]WeightedCandidate{{Weight: 1, RRset: a1}, {Weight: 2, RRset: a2}})
	must(t, err)
	c0 := p.Candidate(0)
	if p.Len() != 2 || !c0.RRset.Equal(&a1) {
		t.Fatalf("unexpected pool candidates: len=%d", p.Len())
	}
	capped := p.CapTTL(345600)
	if capped.Candidate(0).RRset.TTL != 345600 || capped.Equal(p) {
		t.Fatalf("CapTTL did not cap TTL: %d", capped.Candidate(0).RRset.TTL)
	}
	if !capped.Equal(capped.CapTTL(345600)) {
		t.Fatal("CapTTL no-op should return equal pool")
	}
	var nilPool *WeightedPool
	if nilPool.Len() != 0 || nilPool.CapTTL(60) != nil || !nilPool.Equal(nil) || nilPool.Equal(p) {
		t.Fatal("nil WeightedPool helpers misbehaved")
	}
}

func TestF11TemplateAndZoneAlias(t *testing.T) {
	origin := mustName(t, "example.com.")
	tplOrigin := mustName(t, "template.local.")
	aliasOrigin := mustName(t, "example.net.")

	soa, _ := ParseRRset(origin, TypeSOA, 3600, []string{"ns1.example.com. admin.example.com. 1 3600 600 86400 300"}, origin)
	ns, _ := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	www, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 300, []string{"192.0.2.1"}, origin)

	tplCAA, _ := ParseRRset(tplOrigin, TypeCAA, 3600, []string{`0 issue "letsencrypt.org"`}, tplOrigin)
	tplWWW, _ := ParseRRset(mustName(t, "www.template.local."), TypeA, 300, []string{"192.0.2.99"}, tplOrigin)

	merged, err := ApplyZoneTemplate(origin, []RRset{soa, ns, www}, tplOrigin, []RRset{tplCAA, tplWWW})
	if err != nil {
		t.Fatalf("ApplyZoneTemplate: %v", err)
	}
	// CAA added from template; www.example.com NOT overridden by template's 192.0.2.99.
	if len(merged) != 4 {
		t.Fatalf("merged len = %d, want 4", len(merged))
	}

	aliased, err := RewriteZoneAlias(aliasOrigin, origin, merged)
	if err != nil || len(aliased) != 4 {
		t.Fatalf("RewriteZoneAlias: len=%d err=%v", len(aliased), err)
	}
	foundWWW := false
	for _, s := range aliased {
		if s.Name.Equal(mustName(t, "www.example.net.")) && s.Type == TypeA {
			foundWWW = true
		}
	}
	if !foundWWW {
		t.Fatal("aliased zone missing www.example.net. A")
	}
}
