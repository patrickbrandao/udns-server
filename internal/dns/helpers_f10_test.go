package dns

import (
	"net/netip"
	"strings"
	"testing"
)

func TestReversePTRName(t *testing.T) {
	v4, err := ReversePTRName(netip.MustParseAddr("192.0.2.42"))
	if err != nil || v4.String() != "42.2.0.192.in-addr.arpa." {
		t.Fatalf("v4 PTR = %s, err=%v", v4, err)
	}
	v6, err := ReversePTRName(netip.MustParseAddr("2001:db8::1"))
	if err != nil || v6.String() != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." {
		t.Fatalf("v6 PTR = %s, err=%v", v6, err)
	}
}

func TestUpdateSVCBHints(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, _ := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, origin)
	ns, _ := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	a, _ := ParseRRset(mustName(t, "www.example.com."), TypeA, 300, []string{"192.0.2.10"}, origin)
	aaaa, _ := ParseRRset(mustName(t, "www.example.com."), TypeAAAA, 300, []string{"2001:db8::10"}, origin)
	httpsRR, err := ParseRRset(mustName(t, "www.example.com."), TypeHTTPS, 300, []string{`1 . alpn="h2,h3"`}, origin)
	must(t, err)

	z, _ := NewZone(origin, []RRset{soa, ns, a, aaaa, httpsRR})
	updated, changed, err := UpdateSVCBHints(httpsRR, z)
	if err != nil || !changed {
		t.Fatalf("UpdateSVCBHints: changed=%v err=%v", changed, err)
	}
	var got string
	for rec := range updated.Records() {
		got = string(AppendData(nil, rec.Type, rec.Data))
	}
	if !strings.Contains(got, "ipv4hint=192.0.2.10") || !strings.Contains(got, "ipv6hint=2001:db8::10") || !strings.Contains(got, `alpn="h2,h3"`) {
		t.Fatalf("unexpected updated HTTPS: %s", got)
	}
}
