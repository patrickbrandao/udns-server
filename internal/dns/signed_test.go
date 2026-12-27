package dns

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// marks are signatures that only say of what they are, and whose length is fixed.
type marks struct{ count, size int }

func (m marks) NumSignatures(int) int { return m.count }

func (m marks) AppendSignature(dst []byte, position, i int) []byte {
	return append(dst, fmt.Sprintf("%-*s", m.size, fmt.Sprintf("%d/%d", position, i))...)
}

// fixedSignatures is a zero-allocation Signatures implementation that writes each signature
// across two appends (mirroring dnssec.Signature.AppendData) to verify capacity bounds and
// happy-path allocation counts.
type fixedSignatures struct {
	count int
	data  []byte
}

func (f fixedSignatures) NumSignatures(int) int { return f.count }

func (f fixedSignatures) AppendSignature(dst []byte, _, _ int) []byte {
	if len(f.data) > 18 {
		dst = append(dst, f.data[:18]...)
		return append(dst, f.data[18:]...)
	}
	return append(dst, f.data...)
}

func TestAttached(t *testing.T) {
	z, _ := zoneOf(t, "example", apex+"www A 192.0.2.1")
	with := z.With("a").With("b")
	if z.Attached() != nil || with.Attached() != "b" {
		t.Errorf("%v, %v", z.Attached(), with.Attached())
	}
	if r := with.Lookup(mustName(t, "www.example"), TypeA); r.Kind != Found {
		t.Error(show(&r))
	}
	if with.WithApexSets().Attached() != nil {
		t.Error("what was attached goes to another zone")
	}
}

// allSets has every set of a zone by its position, which is the one that each way to it gives.
func allSets(t *testing.T, z *Zone) (out []string) {
	t.Helper()
	for i := range z.NumSets() {
		s := z.Set(i)
		out = append(out, fmt.Sprintf("%s %s %d", s.Name, s.Type, s.TTL))
		r := z.Lookup(s.Name, s.Type)
		if (r.Kind == Found || r.Kind == Referral && s.Type == TypeNS) && r.Position != i {
			t.Errorf("%s %s is at %d, and Lookup says %d", s.Name, s.Type, i, r.Position)
		}
		if r.Kind == NoData || r.Kind == NoName {
			t.Errorf("%s %s: %s", s.Name, s.Type, show(&r))
		}
	}
	return out
}

// TestWithApexSets compares with the zone made from all the sets.
func TestWithApexSets(t *testing.T) {
	origin := mustName(t, "example")
	key := "@ DNSKEY 257 3 13 " + strings.Repeat("A", 86) + "=="
	params := "@ NSEC3PARAM 1 0 0 -"
	for _, tt := range []struct{ what, zone, more string }{
		{"none", apex + "www A 192.0.2.1", ""},
		{"both", wildcards, key + "\n" + params},
		{"the first type and the last one", apex + "@ TXT x\nmail MX 1 www\nwww A 192.0.2.1", "@ A 192.0.2.1\n@ CAA 0 issue x"},
		{"no name at the top", "www A 192.0.2.1\nb.a NS www", key},
	} {
		z, _ := zoneOf(t, "example", tt.zone)
		before := allSets(t, z)
		got := z.WithApexSets(setsOf(t, origin, tt.more)...)
		want, _ := zoneOf(t, "example", tt.zone+"\n"+tt.more)
		if a, b := allSets(t, got), allSets(t, want); !slices.Equal(a, b) {
			t.Errorf("%s:\n got %q\nwant %q", tt.what, a, b)
		}
		if !slices.Equal(allSets(t, z), before) {
			t.Errorf("%s: the zone changed", tt.what)
		}
	}

	// In the place of the ones of the same type.
	z, _ := zoneOf(t, "example", apex+key+"\nwww A 192.0.2.1")
	set, err := ParseRRset(origin, TypeDNSKEY, 60, []string{"257 3 13 " + strings.Repeat("B", 85) + "A=="}, origin)
	must(t, err)
	got := z.WithApexSets(set)
	if r := got.Lookup(origin, TypeDNSKEY); r.Set.TTL != 60 || got.NumSets() != z.NumSets() {
		t.Errorf("TTL %d, %d sets", r.Set.TTL, got.NumSets())
	}
	allSets(t, got)

	// ANY gets the same with them, although they may be the shortest (RFC 8482, section 4.1).
	z, _ = zoneOf(t, "example", "@ SOA ns1.example.net. admin.example.net. 1 7200 600 3600000 60\n@ NS a.very.long.name.of.a.server.example.net.")
	r := z.WithApexSets(setsOf(t, origin, params)...).Lookup(origin, TypeANY)
	if r.Set.Type != TypeNS && r.Set.Type != TypeSOA {
		t.Errorf("ANY: %s", show(&r))
	}
}

func TestAllZones(t *testing.T) {
	a, _ := zoneOf(t, "b.example", apex)
	b, _ := zoneOf(t, "a.example", apex)
	if got := slices.Collect(NewZones([]*Zone{a, b}).All()); !slices.Equal(got, []*Zone{b, a}) {
		t.Errorf("%v", got)
	}
}

func TestZoneNameType(t *testing.T) {
	z, _ := zoneOf(t, "example", apex)
	if n := z.NameAt(0); n.Type(0) != TypeNS || n.Type(1) != TypeSOA {
		t.Errorf("%s, %s", n.Type(0), n.Type(1))
	}
}

func TestInLettersOf(t *testing.T) {
	for _, tt := range []struct{ name, other, want string }{
		{"www.example", "www.example", "www.example."},
		{"www.example", "WWW.Example", "WWW.Example."},
		{"a.www.example", "b.WWW.Example", "a.WWW.Example."},
		{"www.example", "x.y.WWW.Example", "WWW.Example."},
		{"xwww.example", "WWW.Example", "xwww.Example."},
		{"www.example", "xWWW.Example", "www.Example."},
		{`\003www.example`, "WWW.Example", `\003www.Example.`}, // the bytes are alike, and the labels are not
		{"www.example", "www.other", "www.example."},
		{"example", ".", "example."},
		{".", "Example", "."},
	} {
		n, o := mustName(t, tt.name), mustName(t, tt.other)
		got := n.InLettersOf(o)
		if got.String() != tt.want || !got.Equal(n) {
			t.Errorf("%s in the letters of %s: %s, want %s", tt.name, tt.other, got, tt.want)
		}
	}
	n := mustName(t, "a.www.example")
	if got := testing.AllocsPerRun(10, func() { n.InLettersOf(n) }); got > 0 {
		t.Errorf("%v allocations", got)
	}
}

// TestAddSignatures adds them after a set, in messages of every size.
func TestAddSignatures(t *testing.T) {
	owner := mustName(t, "www.example")
	q := Question{Name: owner, Type: TypeA, Class: ClassIN}
	from := marks{count: 2, size: 20}
	const whole = headerLen + 13 + 4 + 2*(2+recordFixedLen+20)
	for _, s := range []Section{SectionAnswer, SectionAuthority, SectionAdditional} {
		for size := headerLen + 17; size <= whole+1; size++ {
			var b Builder
			b.Reset(make([]byte, size), Header{Response: true})
			must(t, b.AddQuestion(q))
			err := b.AddSignatures(s, owner, 300, 7, from)
			var m Message
			must(t, m.Unpack(finish(t, &b)))
			want := 2
			if size < whole {
				want = (size - (whole - 2*(2+recordFixedLen+20))) / (2 + recordFixedLen + 20)
			}
			if m.Len(s) != want || (err == nil) != (want == 2) || err != nil && !errors.Is(err, ErrNoSpace) ||
				m.Header.Truncated != (err != nil && s != SectionAdditional) {
				t.Fatalf("%v, %d bytes: %d signatures, TC %v, %v", s, size, m.Len(s), m.Header.Truncated, err)
			}
			i := 0
			for r := range m.Records(s) {
				if data := fmt.Sprintf("%-20s", fmt.Sprintf("7/%d", i)); r.Type != TypeRRSIG || r.TTL != 300 || !r.Name.Equal(owner) ||
					r.Class != ClassIN || !bytes.Equal(r.Data, []byte(data)) {
					t.Fatalf("%+v", r)
				}
				i++
			}
			if err != nil && s != SectionAdditional && !errors.Is(b.AddSignatures(s, owner, 300, 7, from), ErrNoSpace) {
				t.Fatal("more after TC")
			}
		}
	}
	var b Builder
	b.Reset(make([]byte, 512), Header{Response: true})
	must(t, b.AddSignatures(SectionAuthority, owner, 300, 0, marks{}))
	must(t, b.AddSignatures(SectionAuthority, owner, 300, 0, from))
	for _, s := range []Section{SectionAnswer, Section(numSections)} {
		if err := b.AddSignatures(s, owner, 300, 0, from); !errors.Is(err, ErrOrder) {
			t.Errorf("section %d: %v", s, err)
		}
	}
}

// TestAdditionalSignatures has two addresses that go along with an answer, each one with its signature or not
// at all.
func TestAdditionalSignatures(t *testing.T) {
	z, _ := zoneOf(t, "example", apex+"@ MX 1 a\n@ MX 2 b\na A 192.0.2.1\nb A 192.0.2.2")
	position := map[string]int{}
	for i := range z.NumSets() {
		if s := z.Set(i); s.Type == TypeA {
			position[s.Name.String()] = i
		}
	}
	r := z.Lookup(z.Name(), TypeMX)
	// Each address has 2 bytes of a label, 2 of a pointer, 10 and 4; and a signature 2, 10 and 20.
	const set, signature = 18, 32
	for size := range 2*(set+signature) + 2 {
		for _, partial := range []bool{false, true} {
			var b Builder
			b.Reset(make([]byte, headerLen+13+size), Header{Response: true})
			must(t, b.AddQuestion(Question{Name: z.Name(), Type: TypeMX, Class: ClassIN}))
			err := r.AddAdditional(&b, partial, marks{1, 20})
			var m Message
			must(t, m.Unpack(finish(t, &b)))
			var got []string
			for rec := range m.Records(SectionAdditional) {
				got = append(got, rec.Name.String()+" "+rec.Type.String())
				if rec.Type == TypeRRSIG && !strings.HasPrefix(string(rec.Data), fmt.Sprintf("%d/0 ", position[rec.Name.String()])) {
					t.Fatalf("%s has the signature %q", rec.Name, rec.Data)
				}
			}
			want := []string{"a.example. A", "a.example. RRSIG", "b.example. A", "b.example. RRSIG"}[:size/(set+signature)*2]
			if !slices.Equal(got, want) || err != nil && !errors.Is(err, ErrNoSpace) {
				t.Fatalf("%d bytes: %q, %v", size, got, err)
			}
		}
	}
}

func TestAddSignaturesSlabBounds(t *testing.T) {
	const (
		udpLimit = 1232
		slabSize = 2048
		sentinel = byte(0xAA)
	)
	owner := mustName(t, "www.example")
	q := Question{Name: owner, Type: TypeTXT, Class: ClassIN}
	sigBytes := bytes.Repeat([]byte{0x5A}, 128)
	var from Signatures = fixedSignatures{count: 1, data: sigBytes}

	assertSentinel := func(t *testing.T, label string, region []byte) {
		t.Helper()
		for i, v := range region {
			if v != sentinel {
				t.Fatalf("%s corrupted at offset %d: got 0x%02x, want 0x%02x", label, i, v, sentinel)
			}
		}
	}

	// fillToRemaining appends compressed TXT records so that b.free() equals wantFree.
	// Each TXT RR using a compressed owner pointer takes 2 + 10 + (1 + textLen) = 13 + textLen bytes.
	fillToRemaining := func(t *testing.T, b *Builder, sec Section, wantFree int) {
		t.Helper()
		for b.free() > wantFree {
			diff := b.free() - wantFree
			if diff < 13 {
				t.Fatalf("cannot pad remaining diff %d bytes with a TXT RR", diff)
			}
			// Keep at least 13 bytes left if another record is needed.
			recLen := min(diff, 268) // 13 + 255
			if rem := diff - recLen; rem > 0 && rem < 13 {
				recLen = diff - 13
			}
			txtLen := recLen - 13
			rdata := make([]byte, 1+txtLen)
			rdata[0] = byte(txtLen & 0xff)
			for i := 1; i < len(rdata); i++ {
				rdata[i] = 'x'
			}
			must(t, b.AddRecord(sec, Record{Name: owner, Type: TypeTXT, Class: ClassIN, TTL: 60, Data: rdata}))
		}
		if b.free() != wantFree {
			t.Fatalf("b.free() = %d, want %d", b.free(), wantFree)
		}
	}

	t.Run("oversized signature never touches OPT/TSIG area or bytes past len(buf)", func(t *testing.T) {
		for _, sec := range []Section{SectionAnswer, SectionAuthority, SectionAdditional} {
			for _, reserved := range []int{0, 64} {
				// 2-byte compressed owner + 10-byte RR fixed header = 12 bytes before AppendSignature.
				// Cover: 0 free bytes for RDATA (b.pos == 1221 when reserved == 0), <18 bytes,
				// >18 bytes (first append in fixedSignatures fits, second overflows), and 127 (off-by-one).
				for _, wantFree := range []int{12, 16, 35, 139} {
					slab := bytes.Repeat([]byte{sentinel}, slabSize)
					var b Builder
					// Pass a 2-index subslice with cap == slabSize to test Builder.Reset clipping.
					b.Reset(slab[:udpLimit], Header{Response: true})
					if cap(b.buf) != udpLimit || len(b.buf) != udpLimit {
						t.Fatalf("Reset buf len=%d cap=%d, want %d/%d", len(b.buf), cap(b.buf), udpLimit, udpLimit)
					}
					must(t, b.SetEDNS(EDNS{UDPSize: udpLimit, DO: true}))
					if reserved > 0 {
						must(t, b.Reserve(reserved))
					}
					must(t, b.AddQuestion(q))
					fillToRemaining(t, &b, sec, wantFree)

					reservedStart := udpLimit - b.ednsLen - b.reserved
					err := b.AddSignatures(sec, owner, 60, 0, from)
					if !errors.Is(err, ErrNoSpace) {
						t.Fatalf("sec=%v reserved=%d free=%d: got err=%v, want ErrNoSpace", sec, reserved, wantFree, err)
					}
					if wantTC := sec != SectionAdditional; b.Header.Truncated != wantTC {
						t.Fatalf("sec=%v reserved=%d free=%d: TC=%v, want %v", sec, reserved, wantFree, b.Header.Truncated, wantTC)
					}
					assertSentinel(t, fmt.Sprintf("pre-Finish reserved OPT/TSIG (sec=%v reserved=%d free=%d)", sec, reserved, wantFree), slab[reservedStart:udpLimit])
					assertSentinel(t, fmt.Sprintf("pre-Finish slab tail (sec=%v reserved=%d free=%d)", sec, reserved, wantFree), slab[udpLimit:])

					msg, ferr := b.Finish()
					must(t, ferr)
					var m Message
					must(t, m.Unpack(msg))
					if !m.HasEDNS || !m.EDNS.DO {
						t.Fatalf("sec=%v reserved=%d free=%d: missing EDNS DO after Finish", sec, reserved, wantFree)
					}
					if reserved > 0 {
						assertSentinel(t, fmt.Sprintf("post-Finish TSIG reserved (sec=%v free=%d)", sec, wantFree), slab[udpLimit-reserved:udpLimit])
					}
					assertSentinel(t, fmt.Sprintf("post-Finish slab tail (sec=%v reserved=%d free=%d)", sec, reserved, wantFree), slab[udpLimit:])
				}
			}
		}
	})

	t.Run("exact fit succeeds without touching reserved area or slab tail", func(t *testing.T) {
		slab := bytes.Repeat([]byte{sentinel}, slabSize)
		var b Builder
		b.Reset(slab[:udpLimit], Header{Response: true})
		must(t, b.SetEDNS(EDNS{UDPSize: udpLimit, DO: true}))
		must(t, b.Reserve(48))
		must(t, b.AddQuestion(q))
		// Exact room for 2-byte compressed owner + 10-byte fixed header + 128-byte RRSIG RDATA.
		fillToRemaining(t, &b, SectionAnswer, 2+recordFixedLen+len(sigBytes))

		reservedStart := udpLimit - b.ednsLen - b.reserved
		must(t, b.AddSignatures(SectionAnswer, owner, 60, 0, from))
		if b.Header.Truncated {
			t.Fatal("exact fit unexpectedly set TC")
		}
		assertSentinel(t, "pre-Finish reserved OPT/TSIG", slab[reservedStart:udpLimit])
		assertSentinel(t, "pre-Finish slab tail", slab[udpLimit:])

		msg, err := b.Finish()
		must(t, err)
		var m Message
		must(t, m.Unpack(msg))
		var sawSig bool
		for r := range m.Records(SectionAnswer) {
			if r.Type == TypeRRSIG {
				if !bytes.Equal(r.Data, sigBytes) {
					t.Fatalf("RRSIG data mismatch: got %d bytes", len(r.Data))
				}
				sawSig = true
			}
		}
		if !sawSig {
			t.Fatal("expected RRSIG record in answer section")
		}
		assertSentinel(t, "post-Finish TSIG reserved", slab[udpLimit-48:udpLimit])
		assertSentinel(t, "post-Finish slab tail", slab[udpLimit:])
	})

	t.Run("happy path zero allocations", func(t *testing.T) {
		slab := make([]byte, slabSize)
		var b Builder
		allocs := testing.AllocsPerRun(100, func() {
			b.Reset(slab[:udpLimit], Header{Response: true})
			if err := b.SetEDNS(EDNS{UDPSize: udpLimit, DO: true}); err != nil {
				t.Fatal(err)
			}
			if err := b.AddQuestion(q); err != nil {
				t.Fatal(err)
			}
			if err := b.AddSignatures(SectionAnswer, owner, 60, 0, from); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Finish(); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("AddSignatures happy path allocated %v times, want 0", allocs)
		}
	})
}
