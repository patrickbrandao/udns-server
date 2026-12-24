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
