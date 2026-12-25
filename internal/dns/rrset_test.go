package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestParseRelativeName(t *testing.T) {
	origin := mustName(t, "Example.com")
	for in, want := range map[string]string{
		"@": "Example.com.", "www": "www.Example.com.", "a.b": "a.b.Example.com.", "www.": "www.", ".": ".",
		`a\.`: `a\..Example.com.`, `a\\.`: `a\\.`, `a\\\.`: `a\\\..Example.com.`, `\@`: `\@.Example.com.`,
		`a\046`: `a\..Example.com.`, "*": "*.Example.com.",
	} {
		if got, err := ParseRelativeName(in, origin); err != nil || got.String() != want {
			t.Errorf("ParseRelativeName(%q) = %v, %v, want %s", in, got, err, want)
		}
	}
	for in, want := range map[string]string{"@": ".", "www": "www.", "www.": "www."} {
		if got, err := ParseRelativeName(in, Name{}); err != nil || got.String() != want {
			t.Errorf("ParseRelativeName(%q, root) = %v, %v, want %s", in, got, err, want)
		}
	}
	// "Example.com." has 13 bytes: 255 in all with a name of 242 without its final zero.
	if n, err := ParseRelativeName(strings.TrimSuffix(longText(243), "."), origin); err != nil || n.Len() != 255 {
		t.Errorf("name of %d bytes, %v, want 255", n.Len(), err)
	}
	if _, err := ParseRelativeName(strings.TrimSuffix(longText(244), "."), origin); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("name of 256 bytes: %v", err)
	}
	for in, want := range map[string]error{"": ErrNameEmpty, "a..": ErrLabelEmpty, "@.": ErrNameChar, "a.@": ErrNameChar} {
		if _, err := ParseRelativeName(in, origin); !errors.Is(err, want) {
			t.Errorf("ParseRelativeName(%q): %v, want %v", in, err, want)
		}
	}
}

// TestNameCompare has the example of RFC 4034, section 6.1.
func TestNameCompare(t *testing.T) {
	var names []Name
	for _, s := range []string{
		".", "example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example",
		`\001.z.example`, "*.z.example", `\200.z.example`, "za.example",
	} {
		names = append(names, mustName(t, s))
	}
	for i, a := range names {
		for j, b := range names {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := a.Compare(b); got != want {
				t.Errorf("%s with %s = %d, want %d", a, b, got, want)
			}
		}
	}
	if c := mustName(t, "A.Example").Compare(mustName(t, "a.eXAMPLE")); c != 0 {
		t.Errorf("same name in another case = %d", c)
	}
	long, same := mustName(t, strings.Repeat("a.", maxLabels)), mustName(t, strings.Repeat("A.", maxLabels))
	if long.Compare(same) != 0 || long.Compare(long.Parent()) != 1 {
		t.Error("wrong order of a name with the most labels")
	}
}

func TestCanonicalData(t *testing.T) {
	tests := []struct {
		t        Type
		in, want string
	}{
		{TypeNS, "Ns.Example.", "ns.example."},
		{TypeCNAME, `\065\200Z.Example.`, `a\200z.example.`},
		{TypePTR, "X.", "x."},
		{TypeSOA, "NS. Admin.X. 1094795585 2 3 4 1515870810", "ns. admin.x. 1094795585 2 3 4 1515870810"}, // 0x41414141 stays
		{TypeMX, "16705 Mail.X.", "16705 mail.x."},
		{TypeSRV, "16705 16705 16705 Host.X.", "16705 16705 16705 host.x."},
		{TypeRRSIG, "TYPE16705 65 65 1 1 1 1 Example. QUFB", "TYPE16705 65 65 1 19700101000001 19700101000001 1 example. QUFB"},
		// RFC 6840, section 5.1, and RFC 3597, section 7.
		{TypeNSEC, "Host.Example. A", "Host.Example. A"},
		{TypeSVCB, `1 Svc.X. key669="A"`, `1 Svc.X. key669="A"`},
		{TypeHTTPS, "0 Svc.X.", "0 Svc.X."},
		{TypeTXT, `"ABC"`, `"ABC"`},
		{TypeCAA, `0 Issue "CA"`, `0 Issue "CA"`},
		{TypeDNAME, `\# 4 02414200`, `ab.`},
		{TypeRP, `\# 6 014100 014200`, `a. b.`},
		{TypeNAPTR, `\# 13 41414141 0141 0141 0141 014100`, `16705 16705 "A" "A" "A" a.`},
		{TypeKX, `10 KX.Example.`, `10 kx.example.`},
		{731, `\# 4 02414200`, `\# 4 02414200`},
	}
	for _, tt := range tests {
		data, err := ParseData(tt.t, tt.in, Name{})
		if err != nil {
			t.Errorf("%s %s: %v", tt.t, tt.in, err)
			continue
		}
		given := bytes.Clone(data)
		form := AppendCanonicalData([]byte("AB"), tt.t, data)
		if !bytes.HasPrefix(form, []byte("AB")) || !bytes.Equal(data, given) {
			t.Errorf("%s: what was there before was changed", tt.t)
		}
		if got := string(AppendData(nil, tt.t, form[2:])); got != tt.want {
			t.Errorf("%s %s\n got %s\nwant %s", tt.t, tt.in, got, tt.want)
		}
	}
	if got := AppendCanonicalData(nil, TypeNS, []byte("\x02AB")); string(got) != "\x02AB" {
		t.Errorf("malformed data became %x", got)
	}
}

func TestRRset(t *testing.T) {
	origin := mustName(t, "Example.com")
	name := mustName(t, "Www.Example.com")
	s, err := ParseRRset(name, TypeMX, 300, []string{"20 b", "10 B", "10 a.x.", "10 a"}, origin)
	must(t, err)
	var got []string
	for r := range s.Records() {
		if r.Name != name || r.Type != TypeMX || r.Class != ClassIN || r.TTL != 300 {
			t.Errorf("record %+v", r)
		}
		got = append(got, string(AppendData(nil, r.Type, r.Data)))
	}
	// The length of the first label comes first, then its letters, in lower case.
	if want := []string{"10 a.x.", "10 a.Example.com.", "10 B.Example.com.", "20 b.Example.com."}; !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
	for range s.Records() {
		break
	}
	other, err := ParseRRset(name, TypeMX, 300, []string{"10 a", "10 B", "20 b", "10 a.x."}, origin)
	if must(t, err); !reflect.DeepEqual(s, other) {
		t.Error("another order made another set")
	}
	one, err := ParseRRset(name, TypeMX, 1, []string{"10 A"}, origin)
	must(t, err)
	want := "\x03www\x07example\x03com\x00" + "\x00\x0f\x00\x01\x00\x00\x00\x01\x00\x11" + "\x00\x0a\x01a\x07example\x03com\x00"
	if form := one.AppendCanonical([]byte("x")); string(form) != "x"+want {
		t.Errorf("canonical form\n got %q\nwant %q", form, want)
	}
	if form := s.AppendCanonical(nil); bytes.Count(form, []byte("\x03www")) != 4 {
		t.Errorf("canonical form of 4 records: %q", form)
	}
}

// TestRRsetOwnsData changes the slices of who makes a set and of who reads it.
func TestRRsetOwnsData(t *testing.T) {
	name := mustName(t, "example.com")
	buf := []byte("\x02bb\x02aa\x02cc")
	data := [][]byte{buf[0:3], buf[3:6], buf[6:9]} // each with room for what comes after it
	s, err := NewRRset(name, TypeTXT, 1, data)
	must(t, err)
	want := "\x02aa\x02bb\x02cc"
	check := func(what string) {
		t.Helper()
		var got []byte
		for r := range s.Records() {
			got = append(got, r.Data...)
		}
		if string(got) != want {
			t.Errorf("%s changed the set to %q", what, got)
		}
	}
	check("nothing")
	clear(buf)
	clear(data)
	check("who made it")
	shared := s
	for r := range shared.Records() {
		_ = append(r.Data, "xyz"...)
		clear(r.Data)
	}
	check("who read it")
	// Another name is of the copy only.
	other := mustName(t, "other.example")
	renamed := s.WithName(other)
	if s.Name != name || renamed.Name != other || renamed.Type != s.Type || renamed.TTL != s.TTL ||
		!reflect.DeepEqual(renamed.data, s.data) {
		t.Errorf("%+v became %+v", s, renamed)
	}
	// An append to a record inside the package does not reach the next one.
	for _, d := range s.data {
		_ = append(d, "xyz"...)
	}
	check("an append")
	// What was read stays as it was while the next ones are read.
	var read [][]byte
	for r := range s.Records() {
		read = append(read, r.Data)
	}
	if got := string(slices.Concat(read...)); got != want {
		t.Errorf("records kept: %q", got)
	}
	// Data without bytes is data too.
	if empty, err := NewRRset(name, 731, 1, [][]byte{nil}); err != nil || len(slices.Collect(empty.Records())) != 1 {
		t.Errorf("record without data: %v", err)
	}
}

// TestRRsetFits compares what fits says with what AddTo does, with one byte less than the set needs
// and with all of them. The set begins before, at or after the last offset that a pointer reaches,
// and its name is in the message whole, in part, or not at all.
func TestRRsetFits(t *testing.T) {
	set := func(owner Name, typ Type, text ...string) RRset {
		s, err := ParseRRset(owner, typ, 1, text, Name{})
		must(t, err)
		return s
	}
	many := make([]string, 60)
	for i := range many {
		many[i] = "192.0.2." + strconv.Itoa(i)
	}
	parent := mustName(t, "Example.com")
	for _, owner := range []Name{{}, mustName(t, "a"), parent, mustName(t, "www.Example.com"), mustName(t, "example.com"), mustName(t, longText(255))} {
		for _, s := range []RRset{
			set(owner, TypeA, "192.0.2.1"), set(owner, TypeA, many...), set(owner, TypeAAAA, "2001:db8::1", "2001:db8::2"),
			set(owner, TypeHTTPS, "1 www.example.com.", "2 . port=443", "3 www.example.com. alpn=h2"),
		} {
			for _, before := range []int{0, 1000, maxPointer - 12, maxPointer - 11, maxPointer - 10, maxPointer, maxPointer + 1, 2 * maxPointer} {
				start := func(size int) *Builder {
					b := new(Builder)
					b.Reset(make([]byte, size), Header{})
					must(t, b.AddQuestion(Question{parent, TypeA, ClassIN}))
					if filler := before - b.pos - 1 - recordFixedLen; filler > 0 {
						must(t, b.AddRecord(SectionAnswer, Record{Type: TypeTXT, Class: ClassIN, Data: make([]byte, filler)}))
					}
					if before >= 1000 && b.pos != before {
						t.Fatalf("the set begins at %d, want %d", b.pos, before)
					}
					return b
				}
				b := start(MaxMessageLen)
				must(t, s.AddTo(b, SectionAdditional))
				need := b.pos
				for _, size := range []int{need - 1, need, need + 1, need + 300, MaxMessageLen, need - len(s.data), need - len(s.data)*owner.Len()/2} {
					b, same := start(min(max(size, start(MaxMessageLen).pos), MaxMessageLen)), start(MaxMessageLen)
					fits := s.fits(b)
					for i := range b.names { // a place that cut made free keeps its hash, which nothing reads
						if b.names[i].off == 0 {
							b.names[i] = nameTable{}[0]
						}
					}
					if b.pos != same.pos || b.names != same.names || b.counts != same.counts || b.Header != same.Header {
						t.Fatalf("%s %s after %d bytes: the message changed", owner, s.Type, before)
					}
					if err := s.AddTo(b, SectionAdditional); fits != (err == nil) || fits != (size >= need) {
						t.Errorf("%s, %d of type %s after %d bytes, %d of %d bytes: fits %v, and AddTo gives %v", owner, len(s.data), s.Type, before, size, need, fits, err)
					}
				}
			}
		}
	}
}

func TestRRsetAddTo(t *testing.T) {
	name := mustName(t, "www.example.com")
	s, err := ParseRRset(name, TypeMX, 300, []string{"20 b", "10 a"}, name.Parent())
	must(t, err)
	var b Builder
	buf := make([]byte, 512)
	b.Reset(buf, Header{})
	must(t, s.AddTo(&b, SectionAnswer))
	if err := s.AddTo(&b, SectionAdditional); err != nil {
		t.Errorf("another section: %v", err)
	}
	if err := s.AddTo(&b, SectionAnswer); !errors.Is(err, ErrOrder) {
		t.Errorf("a section before: %v", err)
	}
	m := unpack(t, string(finish(t, &b)))
	for _, section := range []Section{SectionAnswer, SectionAdditional} {
		if got, want := slices.Collect(m.Records(section)), slices.Collect(s.Records()); !reflect.DeepEqual(got, want) {
			t.Errorf("section %d\n got %+v\nwant %+v", section, got, want)
		}
	}
	// Room for the first record: 17 bytes of the name, 10, and "10 a" compressed in 6.
	b.Reset(buf[:headerLen+17+recordFixedLen+6], Header{})
	if err := s.AddTo(&b, SectionAnswer); !errors.Is(err, ErrNoSpace) || !b.Header.Truncated {
		t.Errorf("short message: %v, truncated %v", err, b.Header.Truncated)
	}
	if m := unpack(t, string(finish(t, &b))); len(slices.Collect(m.Records(SectionAnswer))) != 1 {
		t.Error("the record that fits is not there")
	}
	if n := testing.AllocsPerRun(100, func() {
		b.Reset(buf, Header{})
		if s.AddTo(&b, SectionAnswer) != nil {
			t.Error("the set does not fit")
		}
	}); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

// TestRRsetAddToNames writes sets in messages where the name is new, has a part that is new, is
// all there, or is past the last offset that a pointer holds.
func TestRRsetAddToNames(t *testing.T) {
	long := strings.Repeat("a.", 118) + "example.com"
	for _, owner := range []string{".", "a", "example.com", "www.example.com", long} {
		for _, before := range []int{0, 100, maxPointer - headerLen - 30, 20000} {
			s, err := ParseRRset(mustName(t, owner), TypeMX, 300, []string{"1 a", "2 b." + strings.TrimPrefix(owner, "."), "3 c", "4 d"}, Name{})
			must(t, err)
			s2 := s.WithName(mustName(t, "x.example.com"))
			var b Builder
			b.Reset(make([]byte, MaxMessageLen), Header{})
			must(t, b.AddQuestion(Question{Name: mustName(t, "example.com"), Type: TypeMX, Class: ClassIN}))
			var want []Record
			// Enough names to fill the table of the ones that are known.
			for i := 0; b.pos < before; i++ {
				r := Record{Name: mustName(t, strconv.Itoa(i)+".net"), Type: TypeTXT, Class: ClassIN, Data: []byte("\x01a")}
				must(t, b.AddRecord(SectionAnswer, r))
				want = append(want, r)
			}
			for _, s := range []RRset{s, s2, s} {
				// The same records, one by one, in a copy of the message.
				single := b
				single.buf = slices.Clone(b.buf)
				for r := range s.Records() {
					must(t, single.AddRecord(SectionAnswer, r))
				}
				start := b.pos
				must(t, s.AddTo(&b, SectionAnswer))
				if b.pos > single.pos {
					t.Errorf("%s after %d bytes: %d bytes, and %d one by one", owner, start, b.pos-start, single.pos-start)
				}
				want = slices.AppendSeq(want, s.Records())
				// The name of the set once, the one that its data has once, and then 2 bytes for
				// each record. The data has 6 or 7 bytes.
				if size, limit := b.pos-start, 2*len(long)+4*(2+recordFixedLen+7); start <= maxPointer && size > limit {
					t.Errorf("%s after %d bytes: %d bytes, more than %d", owner, start, size, limit)
				}
			}
			// A name that is in the question takes 2 bytes in each record, wherever the set is, and
			// the pointer leads to the question, and not to another pointer.
			if owner == "example.com" {
				start := b.pos
				must(t, s.AddTo(&b, SectionAnswer))
				want = slices.AppendSeq(want, s.Records())
				for pos := start; pos < b.pos; pos = b.recordEnd(pos) {
					if got := string(b.buf[pos : pos+2]); got != pointerTo(headerLen) {
						t.Errorf("after %d bytes: the name of a record begins with %x", pos, got)
					}
				}
			}
			m := unpack(t, string(finish(t, &b)))
			if got := slices.Collect(m.Records(SectionAnswer)); !reflect.DeepEqual(got, want) {
				t.Errorf("%s after %d bytes: other records came out", owner, before)
			}
		}
	}
}

func TestRRsetErrors(t *testing.T) {
	name := mustName(t, "example.com")
	tests := []struct {
		t     Type
		ttl   uint32
		texts []string
		want  string
	}{
		{TypeA, 1, nil, ErrRRsetEmpty.Error()},
		{TypeA, MaxTTL + 1, []string{"10.0.0.1"}, ErrTTL.Error()},
		{TypeANY, 1, []string{`\# 0`}, ErrRRsetType.Error()},
		{TypeOPT, 1, []string{`\# 0`}, ErrRRsetType.Error()},
		{TypeTSIG, 1, []string{`\# 0`}, ErrRRsetType.Error()},
		{0, 1, []string{`\# 0`}, ErrRRsetType.Error()},
		{TypeCNAME, 1, []string{"a", "b"}, ErrRRsetSingle.Error()},
		{TypeSOA, 1, []string{"a b 1 2 3 4 5", "a b 2 2 3 4 5"}, ErrRRsetSingle.Error()},
		{TypeA, 1, []string{"10.0.0.1", "10.0.0"}, "record 2: A address: " + string(errIPv4)},
		{TypeA, 1, []string{"10.0.0.2", "10.0.0.1", "10.0.0.2"}, "record 3: the same as record 1"},
		{TypeNS, 1, []string{"a", "b", "A"}, "record 3: the same as record 1"},
		{TypeTXT, 1, slices.Repeat([]string{strings.Repeat("a", 250)}, 200), ErrRRsetLen.Error()},
	}
	for _, tt := range tests {
		_, err := ParseRRset(name, tt.t, tt.ttl, tt.texts, name)
		if err == nil || err.Error() != tt.want {
			t.Errorf("%s: %v, want %s", tt.t, err, tt.want)
		}
	}
	_, err := NewRRset(name, TypeA, 1, [][]byte{{10, 0, 0, 1}, {10}})
	var record *RecordError
	var data *DataError
	if !errors.As(err, &record) || record.Index != 1 || !errors.As(err, &data) || data.Field != "address" {
		t.Errorf("bad record: %v", err)
	}
	_, err = NewRRset(name, TypeA, 1, [][]byte{{10, 0, 0, 1}, {10, 0, 0, 1}})
	var duplicate *DuplicateError
	if !errors.As(err, &record) || record.Index != 1 || !errors.As(err, &duplicate) || duplicate.Index != 0 {
		t.Errorf("duplicate: %v", err)
	}
	// What is wrong with the set as a whole is checked by NewRRset too, and not only before it.
	a, alias := []byte{10, 0, 0, 1}, []byte("\x01a\x00")
	for _, tt := range []struct {
		t    Type
		ttl  uint32
		data [][]byte
		want error
	}{
		{TypeA, 1, nil, ErrRRsetEmpty},
		{TypeA, MaxTTL + 1, [][]byte{a}, ErrTTL},
		{TypeCNAME, 1, [][]byte{alias, []byte("\x01b\x00")}, ErrRRsetSingle},
		{TypeOPT, 1, [][]byte{nil}, ErrRRsetType},
	} {
		if _, err := NewRRset(name, tt.t, tt.ttl, tt.data); !errors.Is(err, tt.want) {
			t.Errorf("NewRRset of %s: %v, want %v", tt.t, err, tt.want)
		}
	}
	// SVCB is compared byte by byte (RFC 3597, section 6).
	if _, err := ParseRRset(name, TypeSVCB, 1, []string{"1 a", "1 A"}, name); err != nil {
		t.Errorf("SVCB in two cases: %v", err)
	}
	if _, err := ParseRRset(name, TypeCNAME, 0, []string{"a"}, name); err != nil {
		t.Errorf("CNAME: %v", err)
	}
}

// TestRRsetAllocations has one allocation for the data of all the records. The other ones are the
// canonical form of each record, the list of them and the list in the set.
func TestRRsetAllocations(t *testing.T) {
	name := mustName(t, "example.com")
	var data [][]byte
	for i := range 100 {
		data = append(data, append([]byte{99, byte(i)}, make([]byte, 98)...))
	}
	if n := testing.AllocsPerRun(20, func() {
		if _, err := NewRRset(name, TypeTXT, 1, data); err != nil {
			t.Error(err)
		}
	}); n != 100+3 {
		t.Errorf("%v allocations for 100 records", n)
	}
}

// TestRRsetLimit makes the largest set, which has to fit a message with room for a signature.
func TestRRsetLimit(t *testing.T) {
	name := mustName(t, "example.com") // 13 bytes, and 10 of the fixed part
	var data [][]byte
	for i := range 32 {
		data = append(data, append(binary.BigEndian.AppendUint16([]byte{2}, uint16(i&0xffff)), bytes.Repeat([]byte("\x01a"), 499)...))
	}
	last := MaxRRsetLen - 32*(23+1001)
	if last != 0 {
		t.Fatalf("the records leave %d bytes", last)
	}
	s, err := NewRRset(name, TypeTXT, MaxTTL, data)
	must(t, err)
	var b Builder
	b.Reset(make([]byte, MaxMessageLen/2+headerLen+1), Header{})
	for r := range s.Records() {
		must(t, b.AddRecord(SectionAnswer, r))
	}
	data[31] = append(data[31], 0)
	if _, err := NewRRset(name, TypeTXT, MaxTTL, data); !errors.Is(err, ErrRRsetLen) {
		t.Errorf("one byte above the limit: %v", err)
	}
}

func TestDataTarget(t *testing.T) {
	for typ, text := range map[Type]string{
		TypeNS: "a.example.", TypeCNAME: "a.example.", TypePTR: "a.example.", TypeMX: "1 a.example.",
		TypeSRV: "1 2 3 a.example.", TypeSVCB: "1 a.example. port=1", TypeHTTPS: "0 a.example.",
	} {
		data, err := ParseData(typ, text, Name{})
		must(t, err)
		if n, ok := DataTarget(typ, data); !ok || n.String() != "a.example." {
			t.Errorf("%s: %s, %v", typ, n, ok)
		}
		for _, bad := range [][]byte{nil, {5}, data[:len(data)/2]} {
			if n, ok := DataTarget(typ, bad); ok || !n.IsRoot() {
				t.Errorf("%s %x: %s, %v", typ, bad, n, ok)
			}
		}
	}
	if _, ok := DataTarget(TypeSOA, make([]byte, 22)); ok {
		t.Error("SOA has a target")
	}
}

func TestSOA(t *testing.T) {
	data, err := ParseData(TypeSOA, "ns.example. admin.example. 1 2 3 4 5", Name{})
	must(t, err)
	s, err := ReadSOA(data)
	must(t, err)
	if want := (SOA{mustName(t, "ns.example"), mustName(t, "admin.example"), 1, 2, 3, 4, 5}); s != want {
		t.Errorf("SOA %+v, want %+v", s, want)
	}
	if got := s.AppendData(nil); !bytes.Equal(got, data) {
		t.Errorf("SOA came out as %x, want %x", got, data)
	}
	var e *DataError
	if _, err := ReadSOA(data[1:]); !errors.As(err, &e) {
		t.Errorf("malformed SOA: %v", err)
	}
}
