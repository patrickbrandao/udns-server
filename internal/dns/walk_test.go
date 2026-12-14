package dns

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestZoneNames(t *testing.T) {
	z, _ := zoneOf(t, "Example", apex+`
z.y.x A 192.0.2.1
w.y.x A 192.0.2.1
w.y.x AAAA ::1
v.x A 192.0.2.1
cut NS ns.cut
cut DS 1 13 2 d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a
b.a.cut A 192.0.2.1
*.wild NS a
a.*.wild A 192.0.2.1
`)
	var got []string
	sets := 0
	for i := range z.NumNames() {
		n := z.NameAt(i)
		if n.FirstSet != sets {
			t.Errorf("%s begins at set %d, want %d", n.Name, n.FirstSet, sets)
		}
		types := ""
		for j := range n.NumSets() {
			s, same := n.Set(j), z.Set(sets)
			if !s.Equal(&same) {
				t.Errorf("set %d is %s %s, want %s %s", sets, same.Name, same.Type, s.Name, s.Type)
			}
			types += " " + s.Type.String()
			sets++
		}
		got = append(got, fmt.Sprintf("%s %q%s: %d, %d shared", n.Name, n.Order, types, n.Place, z.SharedLabels(i)))
		if i > 0 && n.Order <= z.NameAt(i-1).Order {
			t.Errorf("%q is out of order", n.Order)
		}
	}
	want := []string{
		`Example. "" NS SOA: 0, 0 shared`,
		`cut.Example. "cut\x00" NS DS: 1, 0 shared`,
		`b.a.cut.Example. "cut\x00a\x00b\x00" A: 2, 1 shared`,
		`*.wild.Example. "wild\x00*\x00" NS: 0, 0 shared`,
		`a.*.wild.Example. "wild\x00*\x00a\x00" A: 2, 2 shared`,
		`v.x.Example. "x\x00v\x00" A: 0, 0 shared`,
		`w.y.x.Example. "x\x00y\x00w\x00" A AAAA: 0, 1 shared`,
		`z.y.x.Example. "x\x00y\x00z\x00" A: 0, 2 shared`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("names\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if z.NumSets() != sets {
		t.Errorf("%d sets, want %d", z.NumSets(), sets)
	}
	if ttl, ok := z.NegativeTTL(); ttl != 60 || !ok {
		t.Errorf("negative TTL %d, %v", ttl, ok)
	}

	empty, _ := NewZone(mustName(t, "example"), nil)
	if _, ok := empty.NegativeTTL(); ok || empty.NumNames() != 0 || empty.NumSets() != 0 {
		t.Error("an empty zone has something")
	}
}

func TestRRsetEqual(t *testing.T) {
	one := setsOf(t, mustName(t, "example"), "a MX 10 b\na MX 20 c\n")[0]
	same := setsOf(t, mustName(t, "Example"), "A MX 20 c.example.\nA MX 10 b.example.\n")[0]
	if !one.Equal(&one) || !one.Equal(&same) || !same.Equal(&one) {
		t.Error("equal sets are not")
	}
	ttl := one
	ttl.TTL++
	for what, other := range map[string]RRset{
		"the TTL":  ttl,
		"the name": one.WithName(mustName(t, "b.example")),
		"the type": setsOf(t, mustName(t, "example"), "a TYPE1000 \\# 1 00\na TYPE1000 \\# 1 01\n")[0],
		"a record": setsOf(t, mustName(t, "example"), "a MX 10 b\na MX 20 d\n")[0],
		"a count":  setsOf(t, mustName(t, "example"), "a MX 10 b\n")[0],
		"the case": setsOf(t, mustName(t, "example"), "a MX 10 B\na MX 20 c\n")[0],
	} {
		if one.Equal(&other) || other.Equal(&one) {
			t.Errorf("sets that differ in %s are equal", what)
		}
	}
	if none := new(RRset); !none.Equal(&RRset{}) {
		t.Error("two empty sets are not equal")
	}
}

func TestChild(t *testing.T) {
	zone := mustName(t, "example.com")
	for label, want := range map[string]string{"*": "*.example.com.", "a.b\x00": `a\.b\000.example.com.`, strings.Repeat("A", 63): strings.Repeat("A", 63) + ".example.com."} {
		if n, err := zone.Child(label); err != nil || n.String() != want || n != mustName(t, want) {
			t.Errorf("Child(%q) = %s, %v; want %s", label, n, err, want)
		}
	}
	if n, err := (Name{}).Child("com"); err != nil || n != mustName(t, "com") {
		t.Errorf("a name below the root is %s, %v", n, err)
	}
	long := mustName(t, strings.Repeat(strings.Repeat("a", 62)+".", 3)+strings.Repeat("a", 60)) // 251 bytes
	for _, c := range []struct {
		name  Name
		label string
		want  error
	}{
		{zone, "", ErrLabelEmpty}, {zone, strings.Repeat("a", 64), ErrLabelTooLong},
		{long, "aaa", nil}, {long, "aaaa", ErrNameTooLong},
	} {
		if n, err := c.name.Child(c.label); !errors.Is(err, c.want) {
			t.Errorf("Child(%q) of %d bytes: %d bytes, %v; want %v", c.label, c.name.Len(), n.Len(), err, c.want)
		}
	}
}

// TestAppendTypeBitmaps compares with what ParseData makes, and with the example of RFC 4034, section
// 4.3.
func TestAppendTypeBitmaps(t *testing.T) {
	example := append([]byte{0, 6, 0x40, 1, 0, 0, 0, 3, 4, 0x1b}, make([]byte, 26)...)
	if got := AppendTypeBitmaps([]byte("x"), []Type{TypeA, TypeMX, TypeRRSIG, TypeNSEC, 1234}); string(got) != "x"+string(append(example, 0x20)) {
		t.Errorf("the example is % x", got)
	}
	var all []Type
	for i := range 1 << 16 {
		if typ := Type(i); !isMeta(typ) {
			all = append(all, typ)
		}
	}
	for _, types := range [][]Type{nil, {1}, {127, 256}, {1, 7, 8, 255 + 1, 511, 512, 65535}, {65280}, all} {
		text := ". "
		for _, typ := range types {
			text += " " + typ.String()
		}
		want, err := ParseData(TypeNSEC, text+" NSEC", Name{})
		got := AppendTypeBitmaps([]byte{0}, slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(types), TypeNSEC)))))
		if err != nil || string(got) != string(want) {
			t.Errorf("%d types are % .40x, want % .40x (%v)", len(types), got, want, err)
		}
	}
	if got := AppendTypeBitmaps(nil, nil); len(got) != 0 {
		t.Errorf("no types are % x", got)
	}
}
