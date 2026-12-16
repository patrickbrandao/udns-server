package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func buildUpdateMsg(t testing.TB, zone Name, ztype Type, zclass Class, prereqs, updates []Record, extra ...Record) []byte {
	t.Helper()
	var b Builder
	b.Reset(make([]byte, MaxMessageLen), Header{ID: 0x4242, Opcode: OpcodeUpdate})
	if ztype != 0 || zclass != 0 || !zone.IsRoot() {
		must(t, b.AddQuestion(Question{Name: zone, Type: ztype, Class: zclass}))
	}
	for _, r := range prereqs {
		must(t, b.AddRecord(SectionAnswer, r))
	}
	for _, r := range updates {
		must(t, b.AddRecord(SectionAuthority, r))
	}
	for _, r := range extra {
		must(t, b.AddRecord(SectionAdditional, r))
	}
	return finish(t, &b)
}

func TestIsDNSSECGenerated(t *testing.T) {
	generated := []Type{TypeRRSIG, TypeNSEC, TypeDNSKEY, TypeNSEC3, TypeNSEC3PARAM, TypeCDS, TypeCDNSKEY}
	for _, typ := range generated {
		if !typ.IsDNSSECGenerated() {
			t.Errorf("%s (%d): IsDNSSECGenerated = false, want true", typ, typ)
		}
	}
	allowed := []Type{TypeA, TypeAAAA, TypeNS, TypeCNAME, TypeSOA, TypePTR, TypeMX, TypeTXT, TypeSRV, TypeDS, TypeCAA, TypeTLSA, TypeSSHFP, TypeSVCB, TypeHTTPS, TypeANY}
	for _, typ := range allowed {
		if typ.IsDNSSECGenerated() {
			t.Errorf("%s (%d): IsDNSSECGenerated = true, want false", typ, typ)
		}
	}
}

func TestParseUpdateZone(t *testing.T) {
	zone := mustName(t, "example.com")

	// Valid zone section (IN and CH).
	for _, cls := range []Class{ClassIN, ClassCH} {
		var m Message
		must(t, m.Unpack(buildUpdateMsg(t, zone, TypeSOA, cls, nil, nil)))
		gotZone, gotClass, err := ParseUpdateZone(&m)
		must(t, err)
		if !gotZone.Equal(zone) || gotClass != cls {
			t.Fatalf("ParseUpdateZone = (%s, %s), want (%s, %s)", gotZone, gotClass, zone, cls)
		}
		if m.HasTSIG() {
			t.Error("HasTSIG = true on unsigned message")
		}
	}

	// Non-UPDATE opcode.
	var q Message
	must(t, q.Unpack([]byte(header(0x0100, 1)+question)))
	assertUpdateErr(t, func() error { _, _, err := ParseUpdateZone(&q); return err }(), RCodeFormErr)

	// Zero questions (ZOCOUNT = 0).
	var noZone Message
	must(t, noZone.Unpack([]byte(header(0x2800, 0, 0, 0, 0))))
	assertUpdateErr(t, func() error { _, _, err := ParseUpdateZone(&noZone); return err }(), RCodeFormErr)

	// ZTYPE != SOA.
	var badType Message
	must(t, badType.Unpack(buildUpdateMsg(t, zone, TypeA, ClassIN, nil, nil)))
	assertUpdateErr(t, func() error { _, _, err := ParseUpdateZone(&badType); return err }(), RCodeFormErr)

	// Invalid zone classes: 0, ANY, NONE.
	for _, cls := range []Class{0, ClassANY, ClassNONE} {
		var badClass Message
		must(t, badClass.Unpack(buildUpdateMsg(t, zone, TypeSOA, cls, nil, nil)))
		assertUpdateErr(t, func() error { _, _, err := ParseUpdateZone(&badClass); return err }(), RCodeFormErr)
	}
}

func assertUpdateErr(t *testing.T, err error, want RCode) {
	t.Helper()
	var ue *UpdateError
	if !errors.As(err, &ue) {
		t.Fatalf("error = %v, want *UpdateError(%s)", err, want)
	}
	if ue.RCode != want {
		t.Fatalf("RCode = %s, want %s (err=%v)", ue.RCode, want, ue)
	}
	if !strings.HasPrefix(ue.Error(), "dns: update: ") {
		t.Errorf("unexpected error text: %q", ue.Error())
	}
}

func TestParseUpdateValidAndErrors(t *testing.T) {
	zone := mustName(t, "example.com")
	www := mustName(t, "www.example.com")
	acme := mustName(t, "_acme-challenge.example.com")
	outside := mustName(t, "www.other.com")
	sibling := mustName(t, "notexample.com")
	ip1 := []byte{192, 0, 2, 1}
	ip2 := []byte{192, 0, 2, 2}
	txtData := []byte("\x05token")

	// Valid message containing all 5 prerequisite kinds and all 4 update kinds.
	raw := buildUpdateMsg(t, zone, TypeSOA, ClassIN,
		[]Record{
			{Name: www, Type: TypeANY, Class: ClassANY},                 // Name is in use
			{Name: acme, Type: TypeANY, Class: ClassNONE},               // Name is not in use
			{Name: www, Type: TypeA, Class: ClassANY},                   // RRset exists (value independent)
			{Name: acme, Type: TypeTXT, Class: ClassNONE},               // RRset does not exist
			{Name: www, Type: TypeA, Class: ClassIN, TTL: 0, Data: ip1}, // RRset exists (value dependent)
		},
		[]Record{
			{Name: acme, Type: TypeTXT, Class: ClassIN, TTL: 60, Data: txtData}, // Add RR
			{Name: www, Type: TypeTXT, Class: ClassANY},                         // Delete RRset
			{Name: www, Type: TypeANY, Class: ClassANY},                         // Delete all RRsets at name
			{Name: www, Type: TypeA, Class: ClassNONE, Data: ip2},               // Delete specific RR
		},
	)
	var m Message
	must(t, m.Unpack(raw))
	u, err := ParseUpdate(&m)
	must(t, err)
	if !u.Zone.Equal(zone) || u.ZoneClass != ClassIN {
		t.Fatalf("Zone = %s/%s", u.Zone, u.ZoneClass)
	}
	wantPrereqs := []PrerequisiteKind{
		PrereqNameExists, PrereqNameNotExists, PrereqRRsetExists, PrereqRRsetNotExists, PrereqRRsetMatch,
	}
	if len(u.Prerequisites) != len(wantPrereqs) {
		t.Fatalf("got %d prerequisites, want %d", len(u.Prerequisites), len(wantPrereqs))
	}
	for i, wk := range wantPrereqs {
		if u.Prerequisites[i].Kind != wk {
			t.Errorf("prereq[%d].Kind = %d, want %d", i, u.Prerequisites[i].Kind, wk)
		}
	}
	wantOps := []UpdateOpKind{UpdateAdd, UpdateDeleteRRset, UpdateDeleteAll, UpdateDeleteRR}
	if len(u.Updates) != len(wantOps) {
		t.Fatalf("got %d updates, want %d", len(u.Updates), len(wantOps))
	}
	for i, wk := range wantOps {
		if u.Updates[i].Kind != wk {
			t.Errorf("update[%d].Kind = %d, want %d", i, u.Updates[i].Kind, wk)
		}
	}
	if u.Updates[0].TTL != 60 || !bytes.Equal(u.Updates[0].Data, txtData) {
		t.Errorf("add op = %+v", u.Updates[0])
	}

	// Prescan errors for Prerequisite section.
	for _, tt := range []struct {
		name string
		rec  Record
		want RCode
	}{
		{"prereq non-zero TTL", Record{Name: www, Type: TypeA, Class: ClassANY, TTL: 1}, RCodeFormErr},
		{"prereq outside zone", Record{Name: outside, Type: TypeA, Class: ClassANY}, RCodeNotZone},
		{"prereq sibling domain", Record{Name: sibling, Type: TypeA, Class: ClassANY}, RCodeNotZone},
		{"prereq ANY with non-empty RDATA", Record{Name: www, Type: TypeA, Class: ClassANY, Data: ip1}, RCodeFormErr},
		{"prereq ANY with meta-type", Record{Name: www, Type: TypeAXFR, Class: ClassANY}, RCodeFormErr},
		{"prereq ANY with type 0", Record{Name: www, Type: 0, Class: ClassANY}, RCodeFormErr},
		{"prereq NONE with non-empty RDATA", Record{Name: www, Type: TypeA, Class: ClassNONE, Data: ip1}, RCodeFormErr},
		{"prereq NONE with meta-type", Record{Name: www, Type: TypeIXFR, Class: ClassNONE}, RCodeFormErr},
		{"prereq IN with ANY", Record{Name: www, Type: TypeANY, Class: ClassIN}, RCodeFormErr},
		{"prereq IN with meta-type", Record{Name: www, Type: TypeAXFR, Class: ClassIN}, RCodeFormErr},
		{"prereq IN with invalid A RDATA", Record{Name: www, Type: TypeA, Class: ClassIN, Data: []byte{1, 2}}, RCodeFormErr},
		{"prereq wrong class CH", Record{Name: www, Type: TypeA, Class: ClassCH, Data: ip1}, RCodeFormErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var msg Message
			must(t, msg.Unpack(buildUpdateMsg(t, zone, TypeSOA, ClassIN, []Record{tt.rec}, nil)))
			_, err := ParseUpdate(&msg)
			assertUpdateErr(t, err, tt.want)
		})
	}

	// Prescan errors for Update section.
	for _, tt := range []struct {
		name string
		rec  Record
		want RCode
	}{
		{"update outside zone", Record{Name: outside, Type: TypeA, Class: ClassIN, TTL: 60, Data: ip1}, RCodeNotZone},
		{"update sibling domain", Record{Name: sibling, Type: TypeA, Class: ClassANY}, RCodeNotZone},
		{"update add ANY", Record{Name: www, Type: TypeANY, Class: ClassIN, TTL: 60}, RCodeFormErr},
		{"update add meta-type", Record{Name: www, Type: TypeAXFR, Class: ClassIN, TTL: 60}, RCodeFormErr},
		{"update add invalid RDATA", Record{Name: www, Type: TypeA, Class: ClassIN, TTL: 60, Data: []byte{1}}, RCodeFormErr},
		{"update ANY non-zero TTL", Record{Name: www, Type: TypeA, Class: ClassANY, TTL: 10}, RCodeFormErr},
		{"update ANY non-empty RDATA", Record{Name: www, Type: TypeA, Class: ClassANY, Data: ip1}, RCodeFormErr},
		{"update ANY meta-type", Record{Name: www, Type: TypeAXFR, Class: ClassANY}, RCodeFormErr},
		{"update NONE non-zero TTL", Record{Name: www, Type: TypeA, Class: ClassNONE, TTL: 10, Data: ip1}, RCodeFormErr},
		{"update NONE ANY", Record{Name: www, Type: TypeANY, Class: ClassNONE}, RCodeFormErr},
		{"update NONE meta-type", Record{Name: www, Type: TypeIXFR, Class: ClassNONE}, RCodeFormErr},
		{"update NONE invalid RDATA", Record{Name: www, Type: TypeA, Class: ClassNONE, Data: []byte{1, 2, 3}}, RCodeFormErr},
		{"update wrong class CH", Record{Name: www, Type: TypeA, Class: ClassCH, TTL: 60, Data: ip1}, RCodeFormErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var msg Message
			must(t, msg.Unpack(buildUpdateMsg(t, zone, TypeSOA, ClassIN, nil, []Record{tt.rec})))
			_, err := ParseUpdate(&msg)
			assertUpdateErr(t, err, tt.want)
		})
	}

	// High-bit TTL (0x80000000) must still be rejected as non-zero in prerequisites and deletes,
	// even though RFC 2181 clamps it to 0 for normal records.
	t.Run("high-bit TTL rejected in prereq and delete", func(t *testing.T) {
		pRaw := []byte(header(0x2800, 1, 1, 0, 0) + qname + "\x00\x06\x00\x01" +
			rr("\x03www"+toQName, TypeA, ClassANY, 0x80000000, ""))
		var pm Message
		must(t, pm.Unpack(pRaw))
		_, err := ParseUpdate(&pm)
		assertUpdateErr(t, err, RCodeFormErr)

		uRaw := []byte(header(0x2800, 1, 0, 1, 0) + qname + "\x00\x06\x00\x01" +
			rr("\x03www"+toQName, TypeA, ClassANY, 0x80000000, ""))
		var um Message
		must(t, um.Unpack(uRaw))
		_, err = ParseUpdate(&um)
		assertUpdateErr(t, err, RCodeFormErr)

		// In UpdateAdd, RFC 2181 clamps high-bit TTL to 0.
		addRaw := []byte(header(0x2800, 1, 0, 1, 0) + qname + "\x00\x06\x00\x01" +
			rr("\x03www"+toQName, TypeA, ClassIN, 0x80000000, "\xc0\x00\x02\x01"))
		var am Message
		must(t, am.Unpack(addRaw))
		upd, err := ParseUpdate(&am)
		must(t, err)
		if len(upd.Updates) != 1 || upd.Updates[0].TTL != 0 {
			t.Fatalf("high-bit add TTL = %+v, want 0", upd.Updates)
		}
	})

	// ParseUpdate fails cleanly if underlying buffer was mutated after Unpack.
	t.Run("mutated raw buffer", func(t *testing.T) {
		rawCopy := bytes.Clone(raw)
		var mm Message
		must(t, mm.Unpack(rawCopy))
		// Corrupt first label length of first prerequisite record.
		rawCopy[mm.sect[SectionAnswer].off] = 0x40
		_, err := ParseUpdate(&mm)
		assertUpdateErr(t, err, RCodeFormErr)

		rawCopy2 := bytes.Clone(raw)
		var mm2 Message
		must(t, mm2.Unpack(rawCopy2))
		// Remove prereqs, corrupt first update record.
		uOnly := buildUpdateMsg(t, zone, TypeSOA, ClassIN, nil, []Record{
			{Name: acme, Type: TypeTXT, Class: ClassIN, TTL: 60, Data: txtData},
		})
		var mm3 Message
		must(t, mm3.Unpack(uOnly))
		uOnly[mm3.sect[SectionAuthority].off] = 0x40
		_, err = ParseUpdate(&mm3)
		assertUpdateErr(t, err, RCodeFormErr)
	})

	// ParseUpdate on non-UPDATE message propagates ParseUpdateZone error.
	var nonUpd Message
	must(t, nonUpd.Unpack([]byte(header(0x0100, 1)+question)))
	_, err = ParseUpdate(&nonUpd)
	assertUpdateErr(t, err, RCodeFormErr)
}

func TestCheckPrerequisites(t *testing.T) {
	zone := mustName(t, "example.com")
	www := mustName(t, "www.example.com")
	mail := mustName(t, "mail.example.com")
	missing := mustName(t, "missing.example.com")

	aSet, err := ParseRRset(www, TypeA, 300, []string{"192.0.2.1", "192.0.2.2"}, zone)
	must(t, err)
	txtSet, err := ParseRRset(www, TypeTXT, 300, []string{`"Hello"`}, zone)
	must(t, err)
	mxSet, err := ParseRRset(mail, TypeMX, 300, []string{"10 mail.example.com."}, zone)
	must(t, err)

	sets := map[Name]map[Type]RRset{
		www.Lower():  {TypeA: aSet, TypeTXT: txtSet},
		mail.Lower(): {TypeMX: mxSet},
	}
	hasName := func(n Name) bool { return len(sets[n]) > 0 }
	getSet := func(n Name, typ Type) (RRset, bool) {
		s, ok := sets[n][typ]
		return s, ok
	}

	mxUpper, err := ParseData(TypeMX, "10 MAIL.EXAMPLE.COM.", zone)
	must(t, err)
	txtLower, err := ParseData(TypeTXT, `"hello"`, zone)
	must(t, err)
	txtExact, err := ParseData(TypeTXT, `"Hello"`, zone)
	must(t, err)

	for _, tt := range []struct {
		name    string
		prereqs []Prerequisite
		want    RCode
	}{
		{"empty", nil, RCodeNoError},
		{"name exists ok", []Prerequisite{{Kind: PrereqNameExists, Name: mustName(t, "WWW.example.com"), Type: TypeANY}}, RCodeNoError},
		{"name exists fail", []Prerequisite{{Kind: PrereqNameExists, Name: missing, Type: TypeANY}}, RCodeNXDomain},
		{"name not exists ok", []Prerequisite{{Kind: PrereqNameNotExists, Name: missing, Type: TypeANY}}, RCodeNoError},
		{"name not exists fail", []Prerequisite{{Kind: PrereqNameNotExists, Name: www, Type: TypeANY}}, RCodeYXDomain},
		{"rrset exists ok", []Prerequisite{{Kind: PrereqRRsetExists, Name: www, Type: TypeA}}, RCodeNoError},
		{"rrset exists fail missing type", []Prerequisite{{Kind: PrereqRRsetExists, Name: www, Type: TypeAAAA}}, RCodeNXRRSet},
		{"rrset exists fail missing name", []Prerequisite{{Kind: PrereqRRsetExists, Name: missing, Type: TypeA}}, RCodeNXRRSet},
		{"rrset not exists ok", []Prerequisite{{Kind: PrereqRRsetNotExists, Name: www, Type: TypeAAAA}}, RCodeNoError},
		{"rrset not exists fail", []Prerequisite{{Kind: PrereqRRsetNotExists, Name: www, Type: TypeA}}, RCodeYXRRSet},
		{"value dependent exact multi-RR reversed order and duplicate", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 2}},
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 1}},
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 1}},
		}, RCodeNoError},
		{"value dependent missing one RR", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 1}},
		}, RCodeNXRRSet},
		{"value dependent wrong RR value", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 1}},
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeA, Data: []byte{192, 0, 2, 99}},
		}, RCodeNXRRSet},
		{"value dependent missing rrset", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: missing, Type: TypeA, Data: []byte{192, 0, 2, 1}},
		}, RCodeNXRRSet},
		{"value dependent canonical case insensitive MX", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: mail, Type: TypeMX, Data: mxUpper},
		}, RCodeNoError},
		{"value dependent case sensitive TXT fails", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeTXT, Data: txtLower},
		}, RCodeNXRRSet},
		{"value dependent case sensitive TXT ok", []Prerequisite{
			{Kind: PrereqRRsetMatch, Name: www, Type: TypeTXT, Data: txtExact},
		}, RCodeNoError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := &Update{Zone: zone, ZoneClass: ClassIN, Prerequisites: tt.prereqs}
			if got := u.CheckPrerequisites(hasName, getSet); got != tt.want {
				t.Errorf("CheckPrerequisites = %s, want %s", got, tt.want)
			}
		})
	}
}

// FuzzParseUpdate feeds arbitrary network bytes through Unpack -> ParseUpdate -> CheckPrerequisites.
func FuzzParseUpdate(f *testing.F) {
	f.Add([]byte(updateMessage()))
	f.Add([]byte(header(0x2800, 1, 1, 1, 0) + qname + "\x00\x06\x00\x01" +
		rr("\x03www"+toQName, TypeA, ClassANY, 0, "") +
		rr("\x03www"+toQName, TypeA, ClassIN, 60, "\xc0\x00\x02\x01")))
	f.Add([]byte(header(0x2800, 1, 1, 1, 0) + qname + "\x00\x06\x00\x01" +
		rr("\x03www"+toQName, TypeANY, ClassNONE, 0, "") +
		rr("\x03www"+toQName, TypeANY, ClassANY, 0, "")))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var m Message
		if err := m.Unpack(raw); err != nil {
			return
		}
		if m.Header.Opcode != OpcodeUpdate {
			return
		}
		u, err := ParseUpdate(&m)
		if err != nil {
			var ue *UpdateError
			if !errors.As(err, &ue) || (ue.RCode != RCodeFormErr && ue.RCode != RCodeNotZone) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		// Every accepted prerequisite and update must be within u.Zone.
		for _, p := range u.Prerequisites {
			if !p.Name.IsSubdomainOf(u.Zone) {
				t.Fatalf("prerequisite %s outside zone %s", p.Name, u.Zone)
			}
		}
		for _, op := range u.Updates {
			if !op.Name.IsSubdomainOf(u.Zone) {
				t.Fatalf("update %s outside zone %s", op.Name, u.Zone)
			}
		}
		// CheckPrerequisites must never panic and must return a valid RFC 2136 RCode.
		rc := u.CheckPrerequisites(
			func(Name) bool { return false },
			func(Name, Type) (RRset, bool) { return RRset{}, false },
		)
		switch rc {
		case RCodeNoError, RCodeNXDomain, RCodeYXDomain, RCodeNXRRSet, RCodeYXRRSet:
		default:
			t.Fatalf("unexpected prereq RCode %s", rc)
		}
		// Verify HasTSIG agrees with TSIG().
		_, _, ok := m.TSIG()
		if m.HasTSIG() != ok {
			// Only possible if raw changed, which it did not.
			t.Fatalf("HasTSIG=%v, TSIG ok=%v", m.HasTSIG(), ok)
		}
		_ = binary.BigEndian.Uint16(raw)
	})
}
