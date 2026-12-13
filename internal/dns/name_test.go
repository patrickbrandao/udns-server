package dns

import (
	"errors"
	"strings"
	"testing"
)

func mustName(t testing.TB, s string) Name {
	t.Helper()
	n, err := ParseName(s)
	if err != nil {
		t.Fatalf("ParseName(%q): %v", s, err)
	}
	return n
}

// longText returns a name that takes size bytes in a message, from 3 to 255, or 256 to have
// one that is too long.
func longText(size int) string {
	var labels []string
	for size--; size > 0; {
		n := min(size, 64)
		if size-n == 1 { // a label has at least two bytes
			n--
		}
		labels = append(labels, strings.Repeat("a", n-1))
		size -= n
	}
	return strings.Join(labels, ".")
}

func TestParseName(t *testing.T) {
	tests := []struct{ in, wire, out string }{
		{".", "\x00", "."},
		{"example.com", "\x07example\x03com\x00", "example.com."},
		{"Example.COM.", "\x07Example\x03COM\x00", "Example.COM."},
		{"*.example", "\x01*\x07example\x00", "*.example."},
		{"_acme-challenge.a", "\x0f_acme-challenge\x01a\x00", "_acme-challenge.a."},
		// RFC 4343, section 2.2.
		{`Donald\032E\.\032Eastlake\0323rd.example.`, "\x16Donald E. Eastlake 3rd\x07example\x00",
			`Donald\032E\.\032Eastlake\0323rd.example.`},
		{`a\000\\\255z.example.`, "\x05a\x00\\\xffz\x07example\x00", `a\000\\\255z.example.`},
		// RFC 4343, section 2.1: four digits are an escape and a character.
		{`\0651`, "\x02A1\x00", "A1."},
		{`\"\;\(\)\@\$x`, "\x07\";()@$x\x00", `\"\;\(\)\@\$x.`},
		{`$x\ `, "\x03$x \x00", `\$x\032.`},
	}
	for _, tt := range tests {
		n, err := ParseName(tt.in)
		if err != nil {
			t.Errorf("ParseName(%q): %v", tt.in, err)
			continue
		}
		if got := string(n.AppendWire(nil)); got != tt.wire {
			t.Errorf("ParseName(%q) = %q, want %q", tt.in, got, tt.wire)
		}
		if got := n.String(); got != tt.out {
			t.Errorf("ParseName(%q).String() = %q, want %q", tt.in, got, tt.out)
		}
		if n.Len() != len(tt.wire) {
			t.Errorf("ParseName(%q).Len() = %d, want %d", tt.in, n.Len(), len(tt.wire))
		}
	}
}

func TestParseNameErrors(t *testing.T) {
	label := strings.Repeat("x", 63)
	tests := []struct {
		in  string
		err error
	}{
		{"", ErrNameEmpty},
		{"..", ErrLabelEmpty},
		{".a", ErrLabelEmpty},
		{"a..b", ErrLabelEmpty},
		{"a..", ErrLabelEmpty},
		{label, nil},
		{label + "x", ErrLabelTooLong},
		{label + "x.com", ErrLabelTooLong},
		{longText(255), nil},
		{longText(255) + ".", nil},
		{longText(256), ErrNameTooLong},
		{longText(255) + "..", ErrLabelEmpty},
		{longText(255) + ".a", ErrNameTooLong},
		{longText(254) + ".", nil},
		{longText(254) + ".a", ErrNameTooLong},
		{strings.Repeat("a.", 127), nil},
		{strings.Repeat("a.", 128), ErrNameTooLong},
		{"a b", ErrNameChar},
		{"a\tb", ErrNameChar},
		{"a\x00b", ErrNameChar},
		{"a\x7f", ErrNameChar},
		{"café.example", ErrNameChar},
		{"admin@example.com", ErrNameChar},
		{"a;b", ErrNameChar},
		{`"a"`, ErrNameChar},
		{"(a)", ErrNameChar},
		{`a\`, ErrNameEscape},
		{`a\1`, ErrNameEscape},
		{`a\12`, ErrNameEscape},
		{`a\12x`, ErrNameEscape},
		{`a\1x2`, ErrNameEscape},
		{`a\256`, ErrNameEscape},
		{`a\999`, ErrNameEscape},
		{"a\\\x01", ErrNameEscape},
		{"a\\é", ErrNameEscape},
	}
	for _, tt := range tests {
		if _, err := ParseName(tt.in); !errors.Is(err, tt.err) {
			t.Errorf("ParseName(%q) = %v, want %v", tt.in, err, tt.err)
		}
	}
}

func TestNameRelations(t *testing.T) {
	a := mustName(t, "www.Example.com")
	if !a.Equal(mustName(t, "WWW.eXAMPLE.com.")) || a.Equal(mustName(t, "www.example.net")) || a.Equal(Name{}) {
		t.Error("Equal does not compare names ignoring only case")
	}
	if a == mustName(t, "www.example.com") || a.Lower() != mustName(t, "www.example.com") {
		t.Error("== must tell case apart, and Lower must not")
	}
	// RFC 4343, section 3: only ASCII letters fold; nor do the characters next to them.
	if mustName(t, `\221`).Equal(mustName(t, `\253`)) || mustName(t, `\@[`).Equal(mustName(t, "`{")) {
		t.Error("Equal folds bytes that are not ASCII letters")
	}

	// Each letter folds, and nothing else does.
	for c := range 256 {
		n := Name{wire: "\x01" + string([]byte{byte(c & 0xff)})}
		want := n
		if i := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZ", byte(c&0xff)); i >= 0 {
			want = Name{wire: "\x01" + "abcdefghijklmnopqrstuvwxyz"[i:i+1]}
		}
		if n.Lower() != want || !n.Equal(want) {
			t.Errorf("%s in lower case is %s, want %s", n, n.Lower(), want)
		}
	}

	tests := []struct {
		name, parent string
		want         bool
	}{
		{"www.example.com", "EXAMPLE.com", true},
		{"example.com", "example.com", true},
		{"example.com", ".", true},
		{".", ".", true},
		{".", "com", false},
		{"com", "example.com", false},
		{"badexample.com", "example.com", false},
		// The bytes of the parent are at the end of the name, but inside a label.
		{`a\003com`, "com", false},
	}
	for _, tt := range tests {
		if got := mustName(t, tt.name).IsSubdomainOf(mustName(t, tt.parent)); got != tt.want {
			t.Errorf("%q.IsSubdomainOf(%q) = %v", tt.name, tt.parent, got)
		}
	}

	if n := a.NumLabels(); n != 3 {
		t.Errorf("NumLabels = %d, want 3", n)
	}
	var up []string
	for n := a; ; n = n.Parent() {
		up = append(up, n.String())
		if n.IsRoot() {
			break
		}
	}
	if got := strings.Join(up, " "); got != "www.Example.com. Example.com. com. ." {
		t.Errorf("parents: %s", got)
	}
	if !(Name{}).Parent().IsRoot() || (Name{}).NumLabels() != 0 || (Name{}).Len() != 1 {
		t.Error("the zero Name is not the root")
	}
}

// at builds a message whose header is followed by parts.
func at(parts ...string) []byte {
	return []byte(strings.Repeat("\xee", headerLen) + strings.Join(parts, ""))
}

func TestReadName(t *testing.T) {
	label63 := "\x3f" + strings.Repeat("a", 63)
	// 255 bytes: three labels of 63, one of 61 and the zero.
	name255 := strings.Repeat(label63, 3) + "\x3d" + strings.Repeat("b", 61) + "\x00"
	// At 12 a zero, at 13 a pointer to it, at 15 a pointer to 13, and so on.
	chain := "\x00"
	for i := range 200 {
		target := 12
		if i > 0 {
			target = 13 + 2*(i-1)
		}
		chain += string([]byte{0xc0 | byte(target>>8), byte(target)})
	}
	// At 12 "a" and a zero, at 15 "a" and a pointer to 12, at 19 "a" and a pointer to 15...
	labels := "\x01a\x00"
	for i := range 127 {
		target := 12
		if i > 0 {
			target = 15 + 4*(i-1)
		}
		labels += string([]byte{1, 'a', 0xc0 | byte(target>>8), byte(target)})
	}
	tests := []struct {
		name string
		msg  []byte
		off  int
		want string // ParseName form
		next int
		err  error
	}{
		{"root", at("\x00"), 12, ".", 13, nil},
		{"plain", at("\x01a\x02bc\x00", "xx"), 12, "a.bc", 18, nil},
		// RFC 1035, section 4.1.4, with the names 8 bytes earlier.
		{"pointer after labels", at("\x01F\x03ISI\x04ARPA\x00", "\x03FOO\xc0\x0c"), 24, "FOO.F.ISI.ARPA", 30, nil},
		{"only a pointer, to the middle", at("\x01F\x03ISI\x04ARPA\x00", "\xc0\x12"), 24, "ARPA", 26, nil},
		{"pointer to the root", at("\x00", "\xc0\x0c"), 13, ".", 15, nil},
		{"label of 63", at(label63, "\x00"), 12, strings.Repeat("a", 63), 77, nil},
		{"label of 64", at("\x40", strings.Repeat("a", 64), "\x00"), 12, "", 0, errLabelType},
		{"label type 10", at("\x80\x00"), 12, "", 0, errLabelType},
		{"name of 255", at(name255), 12, longText(255)[:192] + strings.Repeat("b", 61), 267, nil},
		{"name of 256", at(strings.Repeat(label63, 3), "\x3e", strings.Repeat("b", 62), "\x00"), 12, "", 0, errNameLen},
		{"name of 256 through a pointer", at(name255, "\x01a", "\xc0\x0c"), 267, "", 0, errNameLen},
		{"empty", at(), 12, "", 0, errShort},
		{"no zero at the end", at("\x01a"), 12, "", 0, errShort},
		{"cut label", at("\x05abc"), 12, "", 0, errShort},
		{"cut pointer", at("\x01a", "\xc0"), 12, "", 0, errShort},
		{"pointer to itself", at("\xc0\x0c"), 12, "", 0, errPointer},
		{"pointer to its own labels", at("\x01a", "\xc0\x0c"), 12, "", 0, errPointer},
		{"pointer into its own labels", at("\x03\x01a\x00", "\xc0\x0d"), 12, "", 0, errPointer},
		{"pointer forward", at("\xc0\x0e", "\x00"), 12, "", 0, errPointer},
		{"two pointers to each other", at("\xc0\x0e", "\xc0\x0c"), 14, "", 0, errPointer},
		{"pointer to the header", at("\xc0\x00"), 12, "", 0, errPointer},
		{"pointer to the end of the header", at("\xc0\x0b"), 12, "", 0, errPointer},
		// What the pointer leads to has no end before the name that has the pointer.
		{"target runs into the name", at("\x01a", "\xc0\x0c"), 14, "", 0, errPointer},
		{"target label runs over the name", at("\x09a", "\xc0\x0c", "aaaaaaa\x00"), 14, "", 0, errPointer},
		{"127 pointers", at(chain), 13 + 2*126, ".", 13 + 2*127, nil},
		{"128 pointers", at(chain), 13 + 2*127, "", 0, errPointers},
		{"127 labels, 126 pointers", at(labels), 15 + 4*125, strings.Repeat("a.", 127), 15 + 4*126, nil},
		{"128 labels", at(labels), 15 + 4*126, "", 0, errNameLen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf nameBuffer
			n, next, err := readName(tt.msg, tt.off, len(tt.msg), &buf, nil)
			if !errors.Is(err, tt.err) {
				t.Fatalf("error = %v, want %v", err, tt.err)
			}
			if err != nil {
				return
			}
			if got := (Name{wire: string(buf[:n])}); got != mustName(t, tt.want) {
				t.Errorf("name = %s, want %s", got, tt.want)
			}
			if next != tt.next {
				t.Errorf("next = %d, want %d", next, tt.next)
			}
		})
	}
}

// checkName fails when n breaks what every Name promises.
func checkName(t *testing.T, n Name) {
	t.Helper()
	wire := n.AppendWire(nil)
	if size, ok := plainName(wire); !ok || size+1 != len(wire) || len(wire) > MaxNameLen || len(wire) != n.Len() {
		t.Fatalf("invalid name %q", wire)
	}
	if back := mustName(t, n.String()); back != n {
		t.Fatalf("%q in text is %s, which reads as %q", wire, n, back.wire)
	}
	low := n.Lower()
	if !low.Equal(n) || low.Lower() != low || !n.IsSubdomainOf(low.Parent()) {
		t.Fatalf("%s and its lower case %s are not the same name", n, low)
	}
}

func FuzzParseName(f *testing.F) {
	for _, s := range []string{".", "example.com.", `a\000\\\255z.example`, longText(255), longText(256), `\`, "a..b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := ParseName(s); err == nil {
			checkName(t, n)
		}
	})
}

// FuzzReadName reads a name at any offset of any message.
func FuzzReadName(f *testing.F) {
	f.Add(at("\x01F\x03ISI\x04ARPA\x00", "\x03FOO\xc0\x0c"), uint16(24))
	f.Add(at("\xc0\x0c"), uint16(12))
	f.Fuzz(func(t *testing.T, msg []byte, off uint16) {
		if int(off) > len(msg) {
			return
		}
		var buf nameBuffer
		n, next, err := readName(msg, int(off), len(msg), &buf, nil)
		if err != nil {
			if !errors.Is(err, ErrFormat) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if next <= int(off) || next > len(msg) {
			t.Fatalf("next = %d after a name at %d, in %d bytes", next, off, len(msg))
		}
		checkName(t, Name{wire: string(buf[:n])})
	})
}
