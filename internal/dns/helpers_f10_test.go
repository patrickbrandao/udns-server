package dns

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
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

	// Idempotent second call must report changed=false.
	if _, changed2, err := UpdateSVCBHints(updated, z); err != nil || changed2 {
		t.Fatalf("second UpdateSVCBHints: changed=%v err=%v, want false, nil", changed2, err)
	}
}

func TestUpdateSVCBHintsWireOrderingMandatoryAndOpaqueParams(t *testing.T) {
	origin := mustName(t, "example.com.")
	soa, _ := ParseRRset(origin, TypeSOA, 3600, []string{"ns1 admin 1 3600 600 86400 300"}, origin)
	ns, _ := ParseRRset(origin, TypeNS, 3600, []string{"ns1.example.com."}, origin)
	www := mustName(t, "www.example.com.")
	svc := mustName(t, "svc.example.com.")
	a, _ := ParseRRset(www, TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, origin)
	aaaa, _ := ParseRRset(www, TypeAAAA, 300, []string{"2001:db8::1"}, origin)
	svcA, _ := ParseRRset(svc, TypeA, 300, []string{"198.51.100.7"}, origin)

	// Build a valid SVCB wire record with mandatory, alpn, port, ech (key 5), dohpath (key 7),
	// and unknown key65280 containing spaces and non-ASCII raw bytes.
	echVal := []byte{0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb}
	opaqueVal := []byte("hello world\x00\xff")
	var wire []byte
	wire = binary.BigEndian.AppendUint16(wire, 1) // priority 1
	wire = append(wire, 0)                        // target "."
	appendParam := func(k uint16, v []byte) {
		wire = binary.BigEndian.AppendUint16(wire, k)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(v)&0xffff))
		wire = append(wire, v...)
	}
	appendParam(paramMandatory, []byte{0, paramALPN, 0, paramIPv4Hint, 0, paramIPv6Hint})
	appendParam(paramALPN, []byte{2, 'h', '2', 2, 'h', '3'})
	appendParam(paramPort, []byte{0x01, 0xbb})
	appendParam(paramIPv4Hint, []byte{192, 0, 2, 99})
	appendParam(paramECH, echVal)
	appendParam(paramIPv6Hint, make([]byte, 16))
	appendParam(paramDOHPath, []byte("/dns-query{?dns}"))
	appendParam(65280, opaqueVal)

	// Include an AliasMode record alongside the ServiceMode record in a separate RRset test and explicit target.
	httpsRR, err := NewRRset(www, TypeHTTPS, 300, [][]byte{wire})
	must(t, err)

	// 1. Both A and AAAA present: hints updated in strict numeric order (4 before 5, 6 after 5),
	// ech and key65280 preserved byte-for-byte.
	zBoth, _ := NewZone(origin, []RRset{soa, ns, a, aaaa, httpsRR})
	upBoth, changed, err := UpdateSVCBHints(httpsRR, zBoth)
	if err != nil || !changed {
		t.Fatalf("UpdateSVCBHints(both): changed=%v err=%v", changed, err)
	}
	recBoth := upBoth.data[0]
	var keys []uint16
	gotParams := map[uint16][]byte{}
	for rem := recBoth[3:]; len(rem) > 0; {
		k, v, rest, ok := nextParam(rem)
		if !ok {
			t.Fatal("malformed param after UpdateSVCBHints")
		}
		keys = append(keys, k)
		gotParams[k] = v
		rem = rest
	}
	wantKeys := []uint16{paramMandatory, paramALPN, paramPort, paramIPv4Hint, paramECH, paramIPv6Hint, paramDOHPath, 65280}
	if len(keys) != len(wantKeys) {
		t.Fatalf("param keys = %v, want %v", keys, wantKeys)
	}
	for i := range wantKeys {
		if keys[i] != wantKeys[i] {
			t.Fatalf("param keys[%d] = %d, want %d (all: %v)", i, keys[i], wantKeys[i], keys)
		}
	}
	if !bytes.Equal(gotParams[paramECH], echVal) {
		t.Fatalf("ech modified: got %x, want %x", gotParams[paramECH], echVal)
	}
	if !bytes.Equal(gotParams[65280], opaqueVal) {
		t.Fatalf("key65280 modified: got %x, want %x", gotParams[65280], opaqueVal)
	}
	if !bytes.Equal(gotParams[paramIPv4Hint], []byte{192, 0, 2, 1, 192, 0, 2, 2}) {
		t.Fatalf("ipv4hint = %x", gotParams[paramIPv4Hint])
	}

	// 2. Remove AAAA: ipv6hint removed AND removed from mandatory (mandatory keeps alpn + ipv4hint).
	zOnlyV4, _ := NewZone(origin, []RRset{soa, ns, a, upBoth})
	upV4, changed, err := UpdateSVCBHints(upBoth, zOnlyV4)
	if err != nil || !changed {
		t.Fatalf("UpdateSVCBHints(onlyV4): changed=%v err=%v", changed, err)
	}
	gotV4Text := string(AppendData(nil, TypeHTTPS, upV4.data[0]))
	if !strings.Contains(gotV4Text, "mandatory=alpn,ipv4hint ") || strings.Contains(gotV4Text, "ipv6hint") {
		t.Fatalf("expected ipv6hint stripped from mandatory & params, got: %s", gotV4Text)
	}

	// 3. Record where mandatory ONLY listed ipv4hint and ipv6hint; removing both A & AAAA drops mandatory completely.
	mandOnly, err := ParseRRset(www, TypeSVCB, 300, []string{"1 . mandatory=ipv4hint,ipv6hint ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"}, origin)
	must(t, err)
	zNoAddr, _ := NewZone(origin, []RRset{soa, ns, mandOnly})
	upNone, changed, err := UpdateSVCBHints(mandOnly, zNoAddr)
	if err != nil || !changed {
		t.Fatalf("UpdateSVCBHints(noAddr): changed=%v err=%v", changed, err)
	}
	if got := string(AppendData(nil, TypeSVCB, upNone.data[0])); got != "1 ." {
		t.Fatalf("expected mandatory and hints fully removed, got %q", got)
	}

	// 4. AliasMode (priority 0) untouched; explicit target uses target's A record.
	mixed, err := ParseRRset(www, TypeSVCB, 300, []string{"0 alias.example.com.", "2 svc.example.com. port=8443"}, origin)
	must(t, err)
	zSvc, _ := NewZone(origin, []RRset{soa, ns, svcA, mixed})
	upMixed, changed, err := UpdateSVCBHints(mixed, zSvc)
	if err != nil || !changed {
		t.Fatalf("UpdateSVCBHints(mixed): changed=%v err=%v", changed, err)
	}
	if got0 := string(AppendData(nil, TypeSVCB, upMixed.data[0])); got0 != "0 alias.example.com." {
		t.Fatalf("AliasMode modified: %q", got0)
	}
	if got1 := string(AppendData(nil, TypeSVCB, upMixed.data[1])); got1 != "2 svc.example.com. port=8443 ipv4hint=198.51.100.7" {
		t.Fatalf("explicit target SVCB = %q", got1)
	}

	// 5. Non-SVCB/HTTPS or nil zone returns unchanged.
	if _, ch, err := UpdateSVCBHints(a, zSvc); err != nil || ch {
		t.Fatalf("non-SVCB: ch=%v err=%v", ch, err)
	}
	if _, ch, err := UpdateSVCBHints(httpsRR, nil); err != nil || ch {
		t.Fatalf("nil zone: ch=%v err=%v", ch, err)
	}
}

func TestSVCBHintTargets(t *testing.T) {
	origin := mustName(t, "example.com.")
	owner := mustName(t, "App.Example.COM.")

	// Non-SVCB/HTTPS returns nil.
	aRR, err := ParseRRset(owner, TypeA, 300, []string{"192.0.2.1"}, origin)
	must(t, err)
	if got := SVCBHintTargets(aRR); got != nil {
		t.Fatalf("SVCBHintTargets(A) = %v, want nil", got)
	}

	// AliasMode (priority 0) is skipped.
	aliasRR, err := ParseRRset(owner, TypeHTTPS, 300, []string{"0 target.example.com."}, origin)
	must(t, err)
	if got := SVCBHintTargets(aliasRR); len(got) != 0 {
		t.Fatalf("SVCBHintTargets(AliasMode) = %v, want empty", got)
	}

	// ServiceMode root target "." resolves to lowercased owner; mixed-case explicit targets are
	// lowercased and deduplicated; AliasMode alongside ServiceMode is skipped.
	mixedRR, err := ParseRRset(owner, TypeHTTPS, 300, []string{
		"0 alias.example.com.",
		`1 . alpn="h2"`,
		`2 . alpn="h3"`,
		`3 Secret-DB.Example.COM. port=8443`,
		`4 secret-db.example.com. port=9443`,
	}, origin)
	must(t, err)
	got := SVCBHintTargets(mixedRR)
	want := []Name{mustName(t, "app.example.com."), mustName(t, "secret-db.example.com.")}
	if !slices.Equal(got, want) {
		t.Fatalf("SVCBHintTargets(mixed) = %v, want %v", got, want)
	}

	// SVCB type behaves identically.
	svcbRR, err := ParseRRset(owner, TypeSVCB, 300, []string{"1 target.example.com. port=443"}, origin)
	must(t, err)
	if got := SVCBHintTargets(svcbRR); !slices.Equal(got, []Name{mustName(t, "target.example.com.")}) {
		t.Fatalf("SVCBHintTargets(SVCB) = %v", got)
	}
}
