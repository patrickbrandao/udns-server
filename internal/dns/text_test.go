package dns

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestTypesInText(t *testing.T) {
	for typ, name := range typeNames {
		if got := typ.String(); got != name {
			t.Errorf("Type(%d) = %s, want %s", typ, got, name)
		}
		if got, err := ParseType(name); err != nil || got != typ {
			t.Errorf("ParseType(%q) = %d, %v", name, got, err)
		}
	}
	for in, want := range map[string]Type{
		"aaaa": TypeAAAA, "TYPE1": TypeA, "type731": 731, "TYPE65535": 65535, "TYPE0": 0,
	} {
		if got, err := ParseType(in); err != nil || got != want {
			t.Errorf("ParseType(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "TYPE", "TYPE65536", "TYPE-1", "TYPE+1", "TYPE1_0", "TYPEA", "FOO", "1", "CLASS1", "TYPE000000000000001",
		"ſOA", "DſS", "DNſKEY", "TYPE\u0661"} { // strings.ToUpper makes an S of the long s
		if got, err := ParseType(in); !errors.Is(err, ErrType) {
			t.Errorf("ParseType(%q) = %d, %v, want ErrType", in, got, err)
		}
	}
	for in, want := range map[string]Class{"in": ClassIN, "ANY": ClassANY, "CLASS32": 32} {
		if got, err := ParseClass(in); err != nil || got != want {
			t.Errorf("ParseClass(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	if _, err := ParseClass("TYPE1"); !errors.Is(err, ErrClass) {
		t.Errorf("ParseClass: %v, want ErrClass", err)
	}
	if _, err := ParseClass("ın"); !errors.Is(err, ErrClass) { // and an I of the dotless i
		t.Errorf("ParseClass: %v, want ErrClass", err)
	}
	got := fmt.Sprint(Type(731), Class(32), ClassIN, OpcodeUpdate, Opcode(15), RCodeBadVers, RCode(4095))
	if want := "TYPE731 CLASS32 IN UPDATE OPCODE15 BADVERS RCODE4095"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestUnknownData(t *testing.T) {
	// RFC 3597, section 5.
	tests := []struct {
		in   string
		data []byte
		out  string
	}{
		{`\# 6 abcd ef 01 23 45`, []byte("\xab\xcd\xef\x01\x23\x45"), `\# 6 abcdef012345`},
		{`\# 0`, []byte{}, `\# 0`},
		{" \\#\t4\n0A000001\r\n", []byte{10, 0, 0, 1}, `\# 4 0a000001`},
	}
	for _, tt := range tests {
		data, err := ParseUnknownData(tt.in)
		if err != nil || !bytes.Equal(data, tt.data) {
			t.Errorf("ParseUnknownData(%q) = %x, %v, want %x", tt.in, data, err, tt.data)
		}
		if got := string(AppendUnknownData(nil, data)); got != tt.out {
			t.Errorf("AppendUnknownData(%x) = %q, want %q", data, got, tt.out)
		}
	}
	for _, in := range []string{
		"", `\#`, `\ 1 00`, `# 1 00`, `\# x`, `\# -1 00`, `\# 1`, `\# 1 0`, `\# 1 0000`, `\# 2 0 000`,
		`\# 1 zz`, `\# 65535 00`, `\# 65536`, `\# 0 00`, "\\#\u00a00",
	} {
		if data, err := ParseUnknownData(in); !errors.Is(err, ErrUnknownData) {
			t.Errorf("ParseUnknownData(%q) = %x, %v, want ErrUnknownData", in, data, err)
		}
	}
}

func FuzzParseUnknownData(f *testing.F) {
	f.Add(`\# 6 abcd ef 01 23 45`)
	f.Add(`\# 0`)
	f.Fuzz(func(t *testing.T, s string) {
		data, err := ParseUnknownData(s)
		if err != nil {
			return
		}
		if back, err := ParseUnknownData(string(AppendUnknownData(nil, data))); err != nil || !bytes.Equal(back, data) {
			t.Fatalf("%x became %x, %v", data, back, err)
		}
	})
}
