package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

func TestF16RRtypesAndSvcParams(t *testing.T) {
	origin := mustName(t, "example.net")

	// DSYNC (RFC 9859)
	if !TypeDSYNC.Editable() || TypeDSYNC.Obsolete() || TypeDSYNC != 66 || TypeDSYNC.String() != "DSYNC" {
		t.Fatalf("TypeDSYNC properties wrong: editable=%v obsolete=%v num=%d str=%q",
			TypeDSYNC.Editable(), TypeDSYNC.Obsolete(), TypeDSYNC, TypeDSYNC.String())
	}
	dsyncData, err := ParseData(TypeDSYNC, "CDS NOTIFY 5359 scanner.example.net.", origin)
	if err != nil {
		t.Fatalf("ParseData DSYNC: %v", err)
	}
	if got := string(AppendData(nil, TypeDSYNC, dsyncData)); got != "CDS NOTIFY 5359 scanner.example.net." {
		t.Fatalf("AppendData DSYNC = %q", got)
	}
	// Numeric scheme round-trip (e.g. scheme 0 or 200)
	dsyncNum, err := ParseData(TypeDSYNC, "CSYNC 200 53 target.example.net.", origin)
	if err != nil {
		t.Fatalf("ParseData DSYNC numeric scheme: %v", err)
	}
	if got := string(AppendData(nil, TypeDSYNC, dsyncNum)); got != "CSYNC 200 53 target.example.net." {
		t.Fatalf("AppendData DSYNC numeric = %q", got)
	}

	// HHIT (67) and BRID (68) (RFC 9886)
	for _, tc := range []struct {
		typ  Type
		name string
	}{
		{TypeHHIT, "HHIT"},
		{TypeBRID, "BRID"},
	} {
		if !tc.typ.Editable() || tc.typ.Obsolete() || tc.typ.String() != tc.name {
			t.Fatalf("%s properties wrong", tc.name)
		}
		raw, err := ParseData(tc.typ, "AQID BAUG", origin)
		if err != nil {
			t.Fatalf("ParseData %s: %v", tc.name, err)
		}
		if !bytes.Equal(raw, []byte{1, 2, 3, 4, 5, 6}) {
			t.Fatalf("decoded %s = %x", tc.name, raw)
		}
		if got := string(AppendData(nil, tc.typ, raw)); got != "AQIDBAUG" {
			t.Fatalf("AppendData %s = %q", tc.name, got)
		}
	}

	// NXNAME (128, RFC 9824): meta-type not editable, allowed in NSEC type bitmaps.
	if TypeNXNAME != 128 || TypeNXNAME.String() != "NXNAME" || TypeNXNAME.Editable() {
		t.Fatalf("TypeNXNAME properties wrong: num=%d str=%q editable=%v",
			TypeNXNAME, TypeNXNAME.String(), TypeNXNAME.Editable())
	}
	nsecData, err := ParseData(TypeNSEC, "next.example.net. RRSIG NSEC NXNAME", origin)
	if err != nil {
		t.Fatalf("ParseData NSEC with NXNAME: %v", err)
	}
	if got := string(AppendData(nil, TypeNSEC, nsecData)); got != "next.example.net. RRSIG NSEC NXNAME" {
		t.Fatalf("AppendData NSEC with NXNAME = %q", got)
	}

	// SvcParams: dohpath, ohttp, tls-supported-groups, docpath, pvd, oots.
	svcbIn := `1 . alpn=h2,h3 dohpath="/dns-query{?dns}" ohttp tls-supported-groups=29,23 docpath="/coap" pvd oots=100`
	svcbData, err := ParseData(TypeHTTPS, svcbIn, origin)
	if err != nil {
		t.Fatalf("ParseData HTTPS SvcParams: %v", err)
	}
	gotText := string(AppendData(nil, TypeHTTPS, svcbData))
	wantText := `1 . alpn="h2,h3" dohpath="/dns-query{?dns}" ohttp tls-supported-groups=29,23 docpath="/coap" pvd oots=100`
	if gotText != wantText {
		t.Fatalf("AppendData HTTPS = %q, want %q", gotText, wantText)
	}

	// Invalid SvcParams wire checks
	if err := checkParamValue(paramOOTS, []byte{101}); err == nil {
		t.Error("expected error for oots > 100")
	}
	if err := checkParamValue(paramOOTS, nil); err == nil {
		t.Error("expected error for empty oots")
	}
	if err := checkParamValue(paramTLSSupportedGroups, []byte{0}); err == nil {
		t.Error("expected error for odd-length tls-supported-groups")
	}
	if err := checkParamValue(paramTLSSupportedGroups, []byte{0, 29, 0, 29}); err == nil {
		t.Error("expected error for duplicate tls-supported-groups")
	}
	if err := checkParamValue(paramDOHPath, nil); err == nil {
		t.Error("expected error for empty dohpath")
	}
	if err := checkParamValue(paramDOCPath, nil); err == nil {
		t.Error("expected error for empty docpath")
	}
	if err := checkParamValue(paramOHTTP, []byte{1}); err == nil {
		t.Error("expected error for non-empty ohttp")
	}
	if err := checkParamValue(paramPVD, []byte{1}); err == nil {
		t.Error("expected error for non-empty pvd")
	}
}

func TestF16EDNSOptions(t *testing.T) {
	// EDNS Zone Version (RFC 9660, code 19)
	reqOpts, err := Options(nil).Append(OptionZoneVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	found, err := reqOpts.FirstZoneVersionRequest()
	if !found || err != nil {
		t.Fatalf("FirstZoneVersionRequest = (%v, %v), want (true, nil)", found, err)
	}
	badReqOpts, _ := Options(nil).Append(OptionZoneVersion, []byte{1, 2})
	if found, err := badReqOpts.FirstZoneVersionRequest(); !found || !errors.Is(err, ErrFormat) {
		t.Fatalf("non-empty ZONEVERSION request = (%v, %v), want (true, ErrFormat)", found, err)
	}

	zvWire := AppendZoneVersionSOASerialWire(nil, 2, 2026122501)
	lc, vt, ver, ok, err := Options(zvWire).FirstZoneVersion()
	if !ok || err != nil || lc != 2 || vt != ZoneVersionTypeSOASerial || len(ver) != 4 || binary.BigEndian.Uint32(ver) != 2026122501 {
		t.Fatalf("FirstZoneVersion = (%d, %d, %x, %v, %v)", lc, vt, ver, ok, err)
	}
	// Malformed ZONEVERSION response lengths
	badZV1, _ := Options(nil).Append(OptionZoneVersion, []byte{2})
	if _, _, _, ok, err := badZV1.FirstZoneVersion(); !ok || !errors.Is(err, ErrFormat) {
		t.Fatalf("short ZONEVERSION = (%v, %v)", ok, err)
	}
	badZV2, _ := Options(nil).Append(OptionZoneVersion, []byte{2, 0, 1, 2})
	if _, _, _, ok, err := badZV2.FirstZoneVersion(); !ok || !errors.Is(err, ErrFormat) {
		t.Fatalf("bad SOA-SERIAL len = (%v, %v)", ok, err)
	}

	// EDNS Report Channel (RFC 9567, code 18)
	rcReq, _ := Options(nil).Append(OptionReportChannel, nil)
	if !rcReq.HasReportChannelRequest() {
		t.Fatal("expected HasReportChannelRequest() == true")
	}
	rcNonEmptyReq, _ := Options(nil).Append(OptionReportChannel, []byte{0})
	if rcNonEmptyReq.HasReportChannelRequest() {
		t.Fatal("non-empty Report-Channel query option must be ignored per RFC 9567 §4.2")
	}
	agent := mustName(t, "report.example.net")
	rcWire := AppendReportChannelWire(nil, agent)
	gotAgent, found, err := Options(rcWire).FirstReportChannel()
	if !found || err != nil || !gotAgent.Equal(agent) {
		t.Fatalf("FirstReportChannel = (%v, %v, %v), want %v", gotAgent, found, err, agent)
	}
	if len(AppendReportChannelWire(nil, Name{})) != 0 {
		t.Fatal("root agent must not emit Report-Channel option")
	}
	badRC, _ := Options(nil).Append(OptionReportChannel, []byte{0xc0, 0x0c})
	if _, found, err := badRC.FirstReportChannel(); !found || !errors.Is(err, ErrFormat) {
		t.Fatalf("compressed Report-Channel = (%v, %v), want (true, ErrFormat)", found, err)
	}

	// EDNS Padding (RFC 7830 / RFC 8467, code 12) in Builder
	padReq, _ := Options(nil).Append(OptionPadding, make([]byte, 8))
	if !padReq.HasPadding() {
		t.Fatal("expected HasPadding() == true")
	}
	if plen, ok := padReq.FirstPaddingLen(); !ok || plen != 8 {
		t.Fatalf("FirstPaddingLen = (%d, %v), want (8, true)", plen, ok)
	}

	var b Builder
	buf := make([]byte, MaxMessageLen)
	qname := mustName(t, "www.example.net")
	for _, reserve := range []int{0, 88} {
		b.Reset(buf, Header{ID: 0x1234, Response: true, Authoritative: true})
		if reserve > 0 {
			if err := b.Reserve(reserve); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.SetEDNSInline(1232, true, zvWire, rcWire); err != nil {
			t.Fatal(err)
		}
		if err := b.SetPadding(PaddingBlockSize); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(Question{Name: qname, Type: TypeA, Class: ClassIN}); err != nil {
			t.Fatal(err)
		}
		if err := b.AddRecord(SectionAnswer, Record{Name: qname, Type: TypeA, Class: ClassIN, TTL: 300, Data: []byte{192, 0, 2, 1}}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		if (len(wire)+reserve)%PaddingBlockSize != 0 {
			t.Fatalf("reserve=%d: padded total %d is not a multiple of %d", reserve, len(wire)+reserve, PaddingBlockSize)
		}
		var m Message
		if err := m.Unpack(wire); err != nil {
			t.Fatalf("Unpack padded message: %v", err)
		}
		if !m.HasEDNS || !m.EDNS.Options.HasPadding() {
			t.Fatal("padded message missing PADDING option")
		}
		for optCode, data := range m.EDNS.Options.All() {
			if optCode == OptionPadding {
				for _, bt := range data {
					if bt != 0 {
						t.Fatal("PADDING option contains non-zero byte")
					}
				}
			}
		}
	}
}

func TestF16DenseCompressionAndAtomicRollback(t *testing.T) {
	ct := NewCompressTable(256)
	ct.Ensure(500)
	var b Builder
	buf := make([]byte, 200) // tight UDP buffer to force truncation rollback
	b.Reset(buf, Header{ID: 0x5678, Response: true, Authoritative: true})
	b.SetCompressTable(ct)

	name1 := mustName(t, "alpha.example.net")
	name2 := mustName(t, "beta.example.net")
	if err := b.AddQuestion(Question{Name: name1, Type: TypeA, Class: ClassIN}); err != nil {
		t.Fatal(err)
	}
	// Add two records with dense ID 10 -> second should compress in O(1) via CompressTable.
	if err := b.AddRecordWithID(SectionAnswer, Record{Name: name1, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{192, 0, 2, 1}}, 10); err != nil {
		t.Fatal(err)
	}
	beforeSecond := b.pos
	if err := b.AddRecordWithID(SectionAnswer, Record{Name: name1, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{192, 0, 2, 2}}, 10); err != nil {
		t.Fatal(err)
	}
	if b.pos-beforeSecond != 2+recordFixedLen+4 {
		t.Fatalf("second record with same dense ID not compressed to 2-byte pointer: wrote %d bytes", b.pos-beforeSecond)
	}

	// Mark before adding a set that will overflow and trigger atomic rollback.
	mark := b.Mark()
	if err := b.AddRecordWithID(SectionAdditional, Record{Name: name2, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{192, 0, 2, 9}}, 20); err != nil {
		t.Fatal(err)
	}
	if b.lookupDense(20) == 0 {
		t.Fatal("expected dense ID 20 to be recorded before rollback")
	}
	// Try adding a huge TXT record that overflows buf, then rollback mark.
	huge := make([]byte, 180)
	huge[0] = 179
	if err := b.AddRecordWithID(SectionAdditional, Record{Name: name2, Type: TypeTXT, Class: ClassIN, TTL: 60, Data: huge}, 20); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("expected ErrNoSpace, got %v", err)
	}
	b.Rollback(mark)
	if b.lookupDense(20) != 0 {
		t.Fatalf("atomic rollback failed to clear dense ID 20 (still %d)", b.lookupDense(20))
	}
	if b.lookupDense(10) == 0 {
		t.Fatal("atomic rollback wrongly cleared dense ID 10 before mark")
	}
	// Adding name2 again after rollback must write a valid message without dangling pointers.
	if err := b.AddRecordWithID(SectionAdditional, Record{Name: name2, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{192, 0, 2, 10}}, 20); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var m Message
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("Unpack after atomic rollback failed: %v", err)
	}
	if m.Len(SectionAnswer) != 2 || m.Len(SectionAdditional) != 1 {
		t.Fatalf("unexpected counts: answer=%d additional=%d", m.Len(SectionAnswer), m.Len(SectionAdditional))
	}

	// Regression test: overflowing hashUndo (>32 names), triggering cut() on truncation, and
	// reusing the same Builder via Reset() (as AXFR streamRecords does) must clear stale entries.
	buf2 := make([]byte, 512)
	b.Reset(buf2, Header{ID: 2, Response: true, Authoritative: true})
	for i := range 60 {
		nm := mustName(t, fmt.Sprintf("host-%02d.sub-%02d.example.", i, i))
		_ = b.AddRecord(SectionAnswer, Record{Name: nm, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{192, 0, 2, byte(i)}})
	}
	b.Reset(buf2, Header{ID: 3, Response: true, Authoritative: true})
	soa := mustParseRRset(t, mustName(t, "example."), TypeSOA, 3600, []string{"ns1.example. hostmaster.example. 1 3600 600 86400 300"}, mustName(t, "example."))
	for r := range soa.Records() {
		if err := b.AddRecord(SectionAnswer, r); err != nil {
			t.Fatalf("AddRecord after overflow+cut+Reset: %v", err)
		}
	}
	if _, err := b.Finish(); err != nil {
		t.Fatalf("Finish reused builder: %v", err)
	}
}

func TestF16WildcardO1Lookup(t *testing.T) {
	origin := mustName(t, "example.net")
	sets := []RRset{
		mustParseRRset(t, origin, TypeSOA, 300, []string{"ns1.example.net. hostmaster.example.net. 42 3600 600 86400 60"}, origin),
		mustParseRRset(t, origin, TypeNS, 300, []string{"ns1.example.net."}, origin),
		mustParseRRset(t, mustName(t, "*.example.net"), TypeA, 300, []string{"192.0.2.10"}, origin),
		mustParseRRset(t, mustName(t, "sub.example.net"), TypeTXT, 300, []string{`"sub"`}, origin),
		mustParseRRset(t, mustName(t, "*.sub.example.net"), TypeA, 300, []string{"192.0.2.20"}, origin),
		mustParseRRset(t, mustName(t, "a.sub.example.net"), TypeA, 300, []string{"192.0.2.21"}, origin),
		mustParseRRset(t, mustName(t, "deep.*.ent.example.net"), TypeA, 300, []string{"192.0.2.30"}, origin),
	}
	z, _ := NewZone(origin, sets)
	if serial, ok := z.SOASerial(); !ok || serial != 42 {
		t.Fatalf("SOASerial = (%d, %v), want (42, true)", serial, ok)
	}
	if !z.hasWild || z.apexWild < 0 {
		t.Fatalf("expected precomputed apex wildcard, got hasWild=%v apexWild=%d", z.hasWild, z.apexWild)
	}

	// Direct apex wildcard hit
	r := z.Lookup(mustName(t, "random.example.net"), TypeA)
	if r.Kind != Found || !r.Wildcard {
		t.Fatalf("apex wildcard lookup: kind=%v wild=%v", r.Kind, r.Wildcard)
	}
	// Sibling under sub.example.net (walks parent pointer to sub.example.net -> O(1) wild pointer!)
	r = z.Lookup(mustName(t, "zzz.sub.example.net"), TypeA)
	if r.Kind != Found || !r.Wildcard {
		t.Fatalf("sub wildcard lookup: kind=%v wild=%v", r.Kind, r.Wildcard)
	}
	// Wildcard ENT (RFC 4592 §4.9): *.ent.example.net exists only as ENT -> NODATA with Wildcard=true
	r = z.Lookup(mustName(t, "foo.ent.example.net"), TypeA)
	if r.Kind != NoData || !r.Wildcard {
		t.Fatalf("ENT wildcard lookup: kind=%v wild=%v, want (NoData, true)", r.Kind, r.Wildcard)
	}
}

func BenchmarkF16WildcardLookup(b *testing.B) {
	origin := mustName(b, "example.net")
	sets := make([]RRset, 0, 1004)
	sets = append(sets,
		mustParseRRset(b, origin, TypeSOA, 300, []string{"ns1.example.net. hostmaster.example.net. 1 3600 600 86400 60"}, origin),
		mustParseRRset(b, origin, TypeNS, 300, []string{"ns1.example.net."}, origin),
		mustParseRRset(b, mustName(b, "*.example.net"), TypeA, 300, []string{"192.0.2.1"}, origin),
	)
	for i := range 1000 {
		n := mustName(b, fmt.Sprintf("host%04d.example.net", i))
		sets = append(sets, mustParseRRset(b, n, TypeA, 300, []string{"192.0.2.2"}, origin))
	}
	z, _ := NewZone(origin, sets)
	qname := mustName(b, "missing-host.example.net")
	b.ReportAllocs()
	for b.Loop() {
		r := z.Lookup(qname, TypeA)
		if r.Kind != Found || !r.Wildcard {
			b.Fatal("expected wildcard hit")
		}
	}
}

func mustParseRRset(tb testing.TB, name Name, typ Type, ttl uint32, texts []string, origin Name) RRset {
	tb.Helper()
	s, err := ParseRRset(name, typ, ttl, texts, origin)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}
