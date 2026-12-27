package dns

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// wireOf returns the uncompressed names, one after the other.
func wireOf(t testing.TB, names ...string) []byte {
	t.Helper()
	var b []byte
	for _, n := range names {
		b = mustName(t, n).AppendWire(b)
	}
	return b
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func finish(t testing.TB, b *Builder) []byte {
	t.Helper()
	msg, err := b.Finish()
	must(t, err)
	return msg
}

// TestBuilderBytes compares a whole message with one written by hand.
func TestBuilderBytes(t *testing.T) {
	name := mustName(t, "example.com")
	var b Builder
	b.Reset(bytes.Repeat([]byte{0xee}, 512), Header{ID: 0x1234, Response: true, RecursionDesired: true})
	must(t, b.AddQuestion(Question{name, TypeMX, ClassIN}))
	must(t, b.SetEDNS(EDNS{UDPSize: 1232, DO: true, Options: Options("\xff\xf0\x00\x01x")}))
	must(t, b.AddRecord(SectionAnswer, Record{name, TypeMX, ClassIN, 300, append([]byte{0, 10}, wireOf(t, "mail.example.com")...)}))
	must(t, b.AddRecord(SectionAuthority, Record{name, TypeNS, ClassIN, 300, wireOf(t, "ns.mail.example.com")}))
	must(t, b.AddRecord(SectionAdditional, Record{mustName(t, "mail.example.com"), TypeA, ClassIN, 60, []byte{1, 2, 3, 4}}))
	must(t, b.AddRecord(SectionAdditional, Record{mustName(t, "net"), TypeSRV, ClassIN, 1 << 31, append(make([]byte, 6), wireOf(t, "a.example.com")...)}))
	b.Header.Authoritative = true
	b.Header.RCode = 0xab3
	got := finish(t, &b)
	// mail.example.com is first written at 43: header 12, question 17, record 12, preference 2.
	want := header(0x8503, 1, 1, 1, 3) + qname + "\x00\x0f\x00\x01" +
		rr(toQName, TypeMX, ClassIN, 300, "\x00\x0a\x04mail"+toQName) +
		rr(toQName, TypeNS, ClassIN, 300, "\x02ns\xc0\x2b") +
		rr("\xc0\x2b", TypeA, ClassIN, 60, "\x01\x02\x03\x04") +
		// SRV is not compressed (RFC 2782), and a TTL with the first bit set is zero.
		rr("\x03net\x00", TypeSRV, ClassIN, 0, "\x00\x00\x00\x00\x00\x00\x01a"+qname) +
		opt(1232, 0xab00_8000, "\xff\xf0\x00\x01x")
	if string(got) != want {
		t.Errorf("got  %x\nwant %x", got, want)
	}
}

// TestCompressionKeepsCase checks that a name only becomes a pointer to one with the same
// letters, so that each name is read as it was written.
func TestCompressionKeepsCase(t *testing.T) {
	var b Builder
	b.Reset(make([]byte, 512), Header{})
	must(t, b.AddQuestion(Question{mustName(t, "wWw.eXample.com"), TypeA, ClassIN}))
	names := []string{"www.example.com", "a.www.example.com", "wWw.eXample.com", "WWW.eXample.com"}
	for _, n := range names {
		must(t, b.AddRecord(SectionAnswer, Record{Name: mustName(t, n), Type: TypeA}))
	}
	msg := finish(t, &b)
	var got []string
	for r := range unpack(t, string(msg)).Records(SectionAnswer) {
		got = append(got, strings.TrimSuffix(r.Name.String(), "."))
	}
	if !slices.Equal(got, names) {
		t.Errorf("names = %v, want %v", got, names)
	}
	// 4: the question (21); www.example + pointer to com, 14; a + pointer, 4; pointer, 2;
	// WWW + pointer, 6; and the 10 bytes of each record.
	if want := headerLen + 21 + 14 + 4 + 2 + 6 + 40; len(msg) != want {
		t.Errorf("%d bytes, want %d", len(msg), want)
	}
}

func TestBuilderTruncation(t *testing.T) {
	name := mustName(t, "example.com")
	q := Question{name, TypeTXT, ClassIN}
	edns := EDNS{UDPSize: 1232, Options: Options("\x00\x0a\x00\x02ab")}
	txt := func(size int) Record { return Record{name, TypeTXT, ClassIN, 0, make([]byte, size)} }
	// Every record of 88 bytes: pointer, fixed part and 76 bytes.
	fixed := headerLen + len(question) + optFixedLen + 6

	for limit := fixed; limit < fixed+400; limit++ {
		var b Builder
		b.Reset(make([]byte, limit), Header{})
		must(t, b.AddQuestion(q))
		must(t, b.SetEDNS(edns))
		fit := (limit - fixed) / 88
		for i := range 3 {
			err := b.AddRecord(SectionAnswer, txt(76))
			if (err == nil) != (i < fit) || err != nil && !errors.Is(err, ErrNoSpace) {
				t.Fatalf("limit %d, record %d: %v", limit, i, err)
			}
		}
		// A smaller record does not take the place of the one left out.
		err := b.AddRecord(SectionAnswer, txt(0))
		if fit < 3 && !errors.Is(err, ErrNoSpace) {
			t.Fatalf("limit %d: record after truncation: %v", limit, err)
		}
		msg := finish(t, &b)
		if len(msg) > limit {
			t.Fatalf("%d bytes, limit %d", len(msg), limit)
		}
		m := unpack(t, string(msg))
		if all := limit >= fixed+3*88+12; m.Header.Truncated == all { // 12 is the empty record
			t.Fatalf("limit %d: TC = %v with %d records", limit, m.Header.Truncated, m.Len(SectionAnswer))
		}
		if !m.HasEDNS || !reflect.DeepEqual(m.EDNS, edns) || m.Question != q {
			t.Fatalf("limit %d: lost the question or OPT: %+v", limit, m)
		}
	}
}

func TestBuilderAdditionalDoesNotTruncate(t *testing.T) {
	var b Builder
	b.Reset(make([]byte, 100), Header{})
	big := Record{Name: mustName(t, "a"), Type: TypeA, Data: make([]byte, 100)}
	if err := b.AddRecord(SectionAdditional, big); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("error = %v", err)
	}
	must(t, b.AddRecord(SectionAdditional, Record{Name: mustName(t, "a"), Type: TypeA}))
	if m := unpack(t, string(finish(t, &b))); m.Header.Truncated || m.Len(SectionAdditional) != 1 {
		t.Errorf("TC = %v, %d records", m.Header.Truncated, m.Len(SectionAdditional))
	}
}

func TestBuilderRollback(t *testing.T) {
	a, sub := mustName(t, "a.example"), mustName(t, "sub.other.test")
	var b Builder
	b.Reset(make([]byte, 80), Header{})
	b.Rollback(b.Mark()) // of nothing
	b.Rollback(Mark{})
	must(t, b.AddRecord(SectionAnswer, Record{Name: a, Type: TypeA, Data: []byte{1, 2, 3, 4}}))
	mark := b.Mark()
	// The name is written, and the data does not fit: neither stays, and nothing later
	// points to where the name was.
	must(t, b.AddRecord(SectionAuthority, Record{Name: sub, Type: TypeA}))
	if err := b.AddRecord(SectionAuthority, Record{Name: sub, Type: TypeA, Data: make([]byte, 60)}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("error = %v", err)
	}
	b.Rollback(mark)
	if !b.Header.Truncated {
		t.Error("Rollback cleared TC")
	}
	b.Header.Truncated = false
	must(t, b.AddRecord(SectionAnswer, Record{Name: sub, Type: TypeA}))
	m := unpack(t, string(finish(t, &b)))
	var names []Name
	for r := range m.Records(SectionAnswer) {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, []Name{a, sub}) || m.Len(SectionAuthority) != 0 {
		t.Errorf("names = %v, %d of authority", names, m.Len(SectionAuthority))
	}
}

// TestRollbackMarks uses marks in ways that mean something, and in others that do not: the
// message is always well formed.
func TestRollbackMarks(t *testing.T) {
	q := Question{mustName(t, "example.com"), TypeA, ClassIN}
	add := func(b *Builder, s Section, names ...string) {
		t.Helper()
		for _, n := range names {
			must(t, b.AddRecord(s, Record{Name: mustName(t, n), Type: TypeA, Data: []byte{1, 2, 3, 4}}))
		}
	}
	// check finishes the message, and returns the first label of each record.
	check := func(b *Builder) string {
		t.Helper()
		m := unpack(t, string(finish(t, b)))
		if m.Question != q {
			t.Errorf("question = %+v", m.Question)
		}
		var got []string
		for s := range Section(numSections) {
			for r := range m.Records(s) {
				got = append(got, strconv.Itoa(int(s))+r.Name.label(0))
			}
		}
		return strings.Join(got, " ")
	}
	var b Builder
	buf := make([]byte, 512)

	// A mark from before the question takes out the records, and neither it nor EDNS.
	b.Reset(buf, Header{})
	mark := b.Mark()
	must(t, b.AddQuestion(q))
	must(t, b.SetEDNS(EDNS{}))
	b.Rollback(mark)
	add(&b, SectionAnswer, "a", "b")
	add(&b, SectionAdditional, "c")
	b.Rollback(mark)
	add(&b, SectionAnswer, "d")
	if got := check(&b); got != "0d" {
		t.Errorf("records %q after a mark from before the question", got)
	}

	// Marks one inside the other, from the last to the first.
	b.Reset(buf, Header{})
	must(t, b.AddQuestion(q))
	add(&b, SectionAnswer, "a")
	first := b.Mark()
	add(&b, SectionAuthority, "b.example.com")
	second := b.Mark()
	add(&b, SectionAuthority, "c.example.com")
	add(&b, SectionAdditional, "d")
	b.Rollback(second)
	add(&b, SectionAuthority, "e")
	b.Rollback(second)
	add(&b, SectionAdditional, "f")
	if got := check(&b); got != "0a 1b 2f" {
		t.Errorf("records %q after the second mark", got)
	}
	b.Reset(buf, Header{})
	must(t, b.AddQuestion(q))
	add(&b, SectionAnswer, "a")
	add(&b, SectionAuthority, "b.example.com")
	add(&b, SectionAdditional, "d")
	b.Rollback(first)
	add(&b, SectionAnswer, "g")
	if got := check(&b); got != "0a 0g" {
		t.Errorf("records %q after the first mark", got)
	}

	// Any order: also marks that were undone, or that are of another message.
	rnd := random(1)
	marks := []Mark{{}}
	for range 300 {
		b.Reset(buf, Header{})
		must(t, b.AddQuestion(q))
		var want []Section
		for range rnd.IntN(30) {
			switch rnd.IntN(4) {
			case 0:
				b.Rollback(marks[rnd.IntN(len(marks))])
				left := 0
				for _, n := range b.counts {
					left += int(n)
				}
				want = want[:left]
			case 1:
				marks = append(marks, b.Mark())
			default:
				s := b.section + Section(rnd.IntN(8)/7&1)
				name := strings.Repeat("x", 1+rnd.IntN(20)) + []string{"", ".example.com", ".y.net"}[rnd.IntN(3)]
				if b.AddRecord(min(s, SectionAdditional), Record{Name: mustName(t, name), Type: TypeNS, Data: wireOf(t, name)}) == nil {
					want = append(want, min(s, SectionAdditional))
				}
			}
		}
		m := unpack(t, string(finish(t, &b)))
		var got []Section
		for s := range Section(numSections) {
			for r := range m.Records(s) {
				got = append(got, s)
				if string(r.Name.AppendWire(nil)) != string(r.Data) {
					t.Fatalf("record %+v", r)
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("sections of the records %v, want %v", got, want)
		}
	}
}

// TestResetClearsTruncated answers with the header of a query that has TC set.
func TestResetClearsTruncated(t *testing.T) {
	var b Builder
	b.Reset(make([]byte, 512), readHeader([]byte(header(0x0300))))
	must(t, b.AddRecord(SectionAnswer, Record{Type: TypeA}))
	if m := unpack(t, string(finish(t, &b))); m.Header != (Header{ID: 0x1234, RecursionDesired: true}) || m.Len(SectionAnswer) != 1 {
		t.Errorf("header %+v, %d records", m.Header, m.Len(SectionAnswer))
	}
	b.Reset(make([]byte, 512), Header{})
	b.Header.Truncated = true
	if m := unpack(t, string(finish(t, &b))); !m.Header.Truncated {
		t.Error("TC set after Reset was lost")
	}
}

// TestCompressedTypes checks in which types the names of the data are compressed when writing:
// the ones of RFC 1035, and no other (RFC 3597, section 4).
func TestCompressedTypes(t *testing.T) {
	compressed := []Type{
		TypeNS, TypeMD, TypeMF, TypeCNAME, TypeSOA, TypeMB, TypeMG, TypeMR, TypePTR, TypeMINFO, TypeMX,
	}
	name := mustName(t, "example.com")
	for typ := range Type(300) {
		l, ok := layoutOf(typ)
		if !ok {
			continue
		}
		data := bytes.Repeat([]byte{0}, l.prefix+l.strings)
		for range l.names {
			data = name.AppendWire(data)
		}
		data = append(data, make([]byte, max(l.suffix, 0))...)
		var b Builder
		b.Reset(make([]byte, 512), Header{})
		must(t, b.AddQuestion(Question{Name: name}))
		must(t, b.AddRecord(SectionAnswer, Record{Name: name, Type: typ, Data: data}))
		want := headerLen + len(question) + 2 + recordFixedLen + len(data)
		if slices.Contains(compressed, typ) {
			want -= l.names * (name.Len() - 2)
		}
		if msg := finish(t, &b); len(msg) != want {
			t.Errorf("%s: %d bytes, want %d", typ, len(msg), want)
		}
	}
}

func TestBuilderErrors(t *testing.T) {
	q := Question{mustName(t, "example.com"), TypeA, ClassIN}
	a := Record{Name: q.Name, Type: TypeA, Class: ClassIN, Data: []byte{1, 2, 3, 4}}
	build := func(size int) *Builder {
		b := new(Builder)
		b.Reset(make([]byte, size), Header{})
		return b
	}
	want := func(what string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}

	for size := range headerLen {
		b := build(size)
		want("question in a tiny buffer", b.AddQuestion(q), ErrNoSpace)
		want("root in a tiny buffer", b.AddQuestion(Question{}), ErrNoSpace)
		want("EDNS in a tiny buffer", b.SetEDNS(EDNS{}), ErrNoSpace)
		want("record in a tiny buffer", b.AddRecord(SectionAnswer, a), ErrNoSpace)
		_, err := b.Finish()
		want("message in a tiny buffer", err, ErrNoSpace)
	}
	for size := headerLen; size < headerLen+len(question); size++ {
		b := build(size)
		want("question that does not fit", b.AddQuestion(q), ErrNoSpace)
		if msg := finish(t, b); len(msg) != headerLen || unpack(t, string(msg)).HasQuestion {
			t.Errorf("a question that does not fit left %x", msg)
		}
	}

	b := build(512)
	must(t, b.AddQuestion(q))
	want("second question", b.AddQuestion(q), ErrOrder)
	want("cut options", b.SetEDNS(EDNS{Options: Options("\x00")}), ErrOptions)
	want("long options", b.SetEDNS(EDNS{Options: make(Options, MaxMessageLen+1)}), ErrOptions)
	want("options that do not fit", b.SetEDNS(EDNS{Options: make(Options, 512)}), ErrNoSpace)
	free := b.free()
	want("reserving too much", b.Reserve(free+1), ErrNoSpace)
	want("reserving a negative size", b.Reserve(-1), ErrOrder)
	must(t, b.SetEDNS(EDNS{Options: make(Options, free-optFixedLen)}))
	must(t, b.SetEDNS(EDNS{}))
	must(t, b.Reserve(10))
	if got := free - optFixedLen - 10; b.free() != got {
		t.Errorf("free = %d, want %d", b.free(), got)
	}
	want("section that does not exist", b.AddRecord(numSections, a), ErrOrder)
	must(t, b.AddRecord(SectionAuthority, a))
	want("answer after authority", b.AddRecord(SectionAnswer, a), ErrOrder)
	want("question after a record", b.AddQuestion(q), ErrOrder)
	want("EDNS after a record", b.SetEDNS(EDNS{}), ErrOrder)
	want("reserve after a record", b.Reserve(1), ErrOrder)
	want("OPT as a record", b.AddRecord(SectionAdditional, Record{Type: TypeOPT}), ErrPseudoRecord)
	want("TSIG as a record", b.AddRecord(SectionAdditional, Record{Type: TypeTSIG}), ErrPseudoRecord)

	before := b.Mark()
	for _, r := range []Record{
		{Type: TypeNS, Data: []byte("\x01a")},
		{Type: TypeNS, Data: []byte(toQName)},
		{Type: TypeNS, Data: []byte("\x00\x00")},
		{Type: TypeNS, Data: bytes.Repeat([]byte("\x01a"), 200)},
		{Type: TypeNS, Data: []byte("\x40" + strings.Repeat("a", 64) + "\x00")},
		{Type: TypeNS, Data: []byte("\xbf" + strings.Repeat("a", 191) + "\x00")},
		{Type: TypeNS, Data: []byte(strings.Repeat("\x3f"+strings.Repeat("a", 63), 3) + "\x3e" + strings.Repeat("a", 62) + "\x00")}, // 256 bytes
		{Type: TypeMX, Data: []byte("\x00")},
		{Type: TypeMX, Data: []byte("\x00\x01")},
		{Type: TypeSOA, Data: make([]byte, 21)},
		{Type: TypeNAPTR, Data: []byte("\x00\x00\x00\x00\x05a")},
		{Type: TypeTXT, Data: make([]byte, MaxMessageLen+1)},
	} {
		want(r.Type.String()+" with bad data", b.AddRecord(SectionAuthority, r), ErrData)
	}
	if b.Mark() != before || b.Header.Truncated {
		t.Error("a refused record left something in the message")
	}

	// Each place where a record may stop fitting.
	srv := Record{Name: mustName(t, "b"), Type: TypeNAPTR, Data: append([]byte("\x00\x00\x00\x00\x00\x00\x00"), wireOf(t, "c")...)}
	for size := headerLen; size < headerLen+3+recordFixedLen+len(srv.Data); size++ {
		b := build(size)
		want("record that does not fit", b.AddRecord(SectionAnswer, srv), ErrNoSpace)
		if msg := finish(t, b); len(msg) != headerLen || !b.Header.Truncated {
			t.Errorf("a record that does not fit left %x", msg)
		}
	}

	b = build(512)
	b.Header.RCode = RCodeBadVers
	_, err := b.Finish()
	want("extended code without EDNS", err, ErrRCode)
	must(t, b.SetEDNS(EDNS{}))
	b.Header.RCode = 4096
	_, err = b.Finish()
	want("code of 13 bits", err, ErrRCode)
	b.Header.RCode = RCodeBadVers
	if m := unpack(t, string(finish(t, b))); m.Header.RCode != RCodeBadVers {
		t.Errorf("RCode = %v", m.Header.RCode)
	}
}

func TestAppendRecord(t *testing.T) {
	key := Record{mustName(t, "key.example.com"), TypeTSIG, ClassANY, 0, []byte("mac")}
	var b Builder
	b.Reset(make([]byte, 512), Header{ID: 0x1234})
	must(t, b.AddQuestion(Question{mustName(t, "example.com"), TypeA, ClassIN}))
	must(t, b.SetEDNS(EDNS{UDPSize: 512}))
	msg := finish(t, &b)
	signed, err := AppendRecord(slices.Clone(msg), key)
	must(t, err)
	want := string(msg) + rr("\x03key"+qname, TypeTSIG, ClassANY, 0, "mac")
	want = want[:11] + "\x02" + want[12:]
	if string(signed) != want {
		t.Errorf("got  %x\nwant %x", signed, want)
	}

	full := []byte(header(0, 0, 0, 0, 0xffff))
	for _, tt := range []struct {
		msg []byte
		r   Record
		err error
	}{
		{msg, Record{Type: TypeOPT}, ErrPseudoRecord},
		{msg[:11], key, ErrHeader},
		{msg, Record{Type: TypeTXT, Data: make([]byte, MaxMessageLen+1)}, ErrData},
		{msg, Record{Type: TypeTXT, Data: make([]byte, MaxMessageLen-len(msg)-10)}, ErrNoSpace},
		{full, key, ErrNoSpace},
	} {
		before := slices.Clone(tt.msg)
		got, err := AppendRecord(tt.msg, tt.r)
		if !errors.Is(err, tt.err) || !bytes.Equal(got, before) {
			t.Errorf("AppendRecord = %d bytes, %v, want %v", len(got), err, tt.err)
		}
	}
}

// TestLargeMessage goes past the reach of compression pointers and past the size of the table
// of names.
func TestLargeMessage(t *testing.T) {
	want := parts{Question: []Question{{mustName(t, "example.com"), TypeNS, ClassIN}}}
	for i := range 700 {
		n := mustName(t, strings.Repeat("x", i%40+1)+"."+Type(i&0xffff).String()+".example.com")
		want.Records[SectionAuthority] = append(want.Records[SectionAuthority],
			Record{n, TypeNS, ClassIN, 60, n.AppendWire(nil)})
	}
	msg, full := want.write(t, make([]byte, MaxMessageLen))
	if !full {
		t.Fatal("the message does not fit")
	}
	if got := partsOf(unpack(t, string(msg))); !reflect.DeepEqual(got, want) {
		t.Error("the message is not the same after writing and reading")
	}
	if plain := want.plainLen(); len(msg) > plain*3/4 {
		t.Errorf("%d bytes, %d without compression", len(msg), plain)
	}
}

// random is a small generator (SplitMix64), so that a seed gives the same message in any
// version of Go.
type random uint64

func (r *random) Uint32() uint32 {
	*r += 0x9e3779b97f4a7c15
	z := uint64(*r)
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return uint32(z >> 32)
}

func (r *random) Uint32N(n uint32) uint32 { return r.Uint32() % n }

func (r *random) IntN(n int) int { return int(r.Uint32()) % n }

// randomParts makes a message with any combination of what a message may have.
func randomParts(rnd *random) parts {
	names := make([]Name, 1+rnd.IntN(6))
	randomBytes := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rnd.Uint32() >> 24)
		}
		return b
	}
	for i := range names {
		var parent Name
		if i > 0 && rnd.IntN(4) > 0 {
			parent = names[rnd.IntN(i)]
		}
		for range rnd.IntN(4) {
			label := randomBytes(1 + rnd.IntN(rnd.IntN(MaxLabelLen)+1))
			if rnd.IntN(2) == 0 { // the same labels in different cases
				label = []byte([]string{"a", "A", "example", "eXample"}[rnd.IntN(4)])
			}
			if wire := string([]byte{byte(len(label) & 63)}) + string(label) + parent.wire; len(wire) <= maxWire {
				parent = Name{wire: wire}
			}
		}
		names[i] = parent
	}
	name := func() Name { return names[rnd.IntN(len(names))] }
	u16 := func() uint16 { return uint16(rnd.Uint32() >> 16) }

	p := parts{Header: readHeader(randomBytes(headerLen))}
	if rnd.IntN(8) > 0 {
		p.Question = []Question{{name(), Type(u16()), Class(u16())}}
	}
	if rnd.IntN(2) == 0 {
		e := EDNS{UDPSize: u16(), DO: rnd.IntN(2) == 0}
		if rnd.IntN(8) == 0 {
			e.Version = 1
		}
		for range rnd.IntN(3) * (1 - int(e.Version)) {
			e.Options, _ = e.Options.Append(u16(), randomBytes(rnd.IntN(20)))
		}
		p.EDNS = []EDNS{e}
		p.Header.RCode |= RCode(rnd.Uint32N(256) << 4 & 0xff0)
	}
	types := []Type{
		TypeNS, TypeCNAME, TypeSOA, TypeMINFO, TypeMX, TypeRP, TypeAFSDB, TypeSIG, TypePX, TypeNXT,
		TypeSRV, TypeNAPTR, TypeA, TypeTXT, TypeSVCB, TypeRRSIG, 731,
	}
	for s := range p.Records {
		for range rnd.IntN(8) {
			r := Record{Name: name(), Type: types[rnd.IntN(len(types))], Class: Class(u16()), TTL: rnd.Uint32N(1 << 31), Data: []byte{}}
			l, known := layoutOf(r.Type)
			switch {
			case rnd.IntN(8) == 0: // no data, as in DNS UPDATE
			case !known:
				r.Data = randomBytes(rnd.IntN(64))
			default:
				r.Data = append(r.Data, randomBytes(l.prefix)...)
				for range l.strings {
					n := rnd.IntN(256)
					r.Data = append(append(r.Data, byte(n&0xff)), randomBytes(n)...)
				}
				for range l.names {
					r.Data = name().AppendWire(r.Data)
				}
				suffix := l.suffix
				if suffix == anyLength {
					suffix = rnd.IntN(40)
				}
				r.Data = append(r.Data, randomBytes(suffix)...)
			}
			p.Records[s] = append(p.Records[s], r)
		}
	}
	if rnd.IntN(4) == 0 {
		p.TSIG = []Record{{name(), TypeTSIG, ClassANY, 0, randomBytes(rnd.IntN(90))}}
	}
	return p
}

// TestRoundTrip checks that any valid message is the same after writing and reading, and that
// what is cut to fit is still a valid message.
func TestRoundTrip(t *testing.T) {
	for seed := range uint64(250) {
		rnd := random(seed << 32)
		want := randomParts(&rnd)
		msg, full := want.write(t, make([]byte, MaxMessageLen))
		if !full {
			t.Fatalf("seed %d: the message does not fit", seed)
		}
		m := new(Message)
		if err := m.Unpack(msg); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if got := partsOf(m); !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d:\ngot  %+v\nwant %+v", seed, got, want)
		}
		checkRoundTrip(t, m, rnd.IntN(len(msg)+20))

		// Any byte changed: an error or another message, never a panic.
		for range 10 {
			bad := slices.Clone(msg)
			bad[rnd.IntN(len(bad))] = byte(rnd.Uint32() >> 24)
			bad = bad[:len(bad)-rnd.IntN(2)*rnd.IntN(len(bad))]
			if m.Unpack(bad) == nil {
				checkRoundTrip(t, m, MaxMessageLen)
			}
		}
	}
}

// response writes a typical answer: two addresses, two name servers, their addresses and EDNS.
func response(b *Builder, buf []byte, q Question, records *[numSections][]Record) ([]byte, error) {
	b.Reset(buf, Header{ID: 1, Response: true, Authoritative: true})
	if err := b.AddQuestion(q); err != nil {
		return nil, err
	}
	if err := b.SetEDNS(EDNS{UDPSize: 1232, DO: true}); err != nil {
		return nil, err
	}
	for s := range Section(numSections) {
		mark := b.Mark()
		for _, r := range records[s] {
			if err := b.AddRecord(s, r); err != nil {
				b.Rollback(mark)
				break
			}
		}
	}
	return b.Finish()
}

func typicalResponse(t testing.TB) (q Question, records [numSections][]Record) {
	www, zone := mustName(t, "www.example.com"), mustName(t, "example.com")
	ns1, ns2 := mustName(t, "ns1.example.com"), mustName(t, "ns2.example.com")
	addr := []byte{192, 0, 2, 1}
	return Question{www, TypeA, ClassIN}, [numSections][]Record{
		{{www, TypeA, ClassIN, 300, addr}, {www, TypeA, ClassIN, 300, addr}},
		{{zone, TypeNS, ClassIN, 300, ns1.AppendWire(nil)}, {zone, TypeNS, ClassIN, 300, ns2.AppendWire(nil)}},
		{{ns1, TypeA, ClassIN, 300, addr}, {ns2, TypeA, ClassIN, 300, addr}},
	}
}

// TestBuilderAllocations keeps the hot path free of allocations, also when the answer is cut.
func TestBuilderAllocations(t *testing.T) {
	q, records := typicalResponse(t)
	b := new(Builder)
	buf := make([]byte, 1232)
	for _, limit := range []int{1232, 100} {
		if n := testing.AllocsPerRun(100, func() {
			if _, err := response(b, buf[:limit], q, &records); err != nil {
				t.Error(err)
			}
		}); n != 0 {
			t.Errorf("limit %d: %v allocations, want none", limit, n)
		}
	}
}

func TestBuilderEDNSInlineReportChannel(t *testing.T) {
	// Maximum RFC 9567 report-channel name (255 B wire -> 259 B option) plus ECS (8 B),
	// EXPIRE (8 B), ZONEVERSION (10 B) in opt2 and EDE (6 B) in opt1 (~291 B total)
	// must fit inside Builder.ednsInline without ErrOptions or heap allocations.
	agent, err := ParseName(
		strings.Repeat("a", 63) + "." +
			strings.Repeat("b", 63) + "." +
			strings.Repeat("c", 63) + "." +
			strings.Repeat("d", 61) + ".",
	)
	if err != nil {
		t.Fatal(err)
	}
	if agent.Len() != 255 {
		t.Fatalf("agent wire len = %d, want 255", agent.Len())
	}
	opt1 := Options{0, 15, 0, 2, 0, byte(EDENotReady)}
	var opt2 []byte
	opt2 = (ECS{Family: 1, SourcePrefix: 24, ScopePrefix: 24, Addr: netip.MustParseAddr("192.0.2.0")}).AppendWire(opt2)
	opt2 = AppendExpireWire(opt2, true, 3600)
	opt2 = AppendZoneVersionSOASerialWire(opt2, 2, 12345)
	opt2 = AppendReportChannelWire(opt2, agent)
	if len(opt2) <= 192 {
		t.Fatalf("expected combined opt2 > 192 B, got %d", len(opt2))
	}

	b := new(Builder)
	buf := make([]byte, 1232)
	q := Question{Name: mustName(t, "www.example."), Type: TypeA, Class: ClassIN}
	if n := testing.AllocsPerRun(50, func() {
		b.Reset(buf, Header{ID: 1, Response: true, Authoritative: true})
		if err := b.SetEDNSInline(1232, true, opt1, opt2); err != nil {
			t.Fatal(err)
		}
		if err := b.AddQuestion(q); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Finish(); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("SetEDNSInline with max report_channel allocated %v times, want 0", n)
	}
}

func BenchmarkBuildResponse(b *testing.B) {
	q, records := typicalResponse(b)
	builder := new(Builder)
	buf := make([]byte, 1232)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := response(builder, buf, q, &records); err != nil {
			b.Fatal(err)
		}
	}
}
