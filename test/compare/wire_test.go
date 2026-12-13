package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// unhex reads bytes written in hexadecimal, with spaces.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	must(t, err)
	return b
}

func wire(t testing.TB, name string) []byte {
	t.Helper()
	b, err := packName(name)
	must(t, err)
	return b
}

// The messages are written by hand, so that nothing of the project has a part in them.
func TestReadMessage(t *testing.T) {
	t.Parallel()
	b := unhex(t, `
		1234 8500 0001 0002 0001 0001
		01 41 02 6463 00 000f 0001
		c00c 000f 0001 0000012c 0007 000a 02 4d78 c00e
		c00c 0021 0001 0000012c 0009 0001 0002 0003 c00c 00
		c00e 0006 0001 00000e10 0019 02 6e73 c00e c00c 00000001 00000002 00000003 00000004 00000005
		00 0029 04d0 01 00 8000 0006 000a 0002 abcd`)
	// The SOA above has 2 names of 5 and 2 bytes and 20 bytes: 27, not 25.
	b = bytes.Replace(b, unhex(t, "00000e10 0019"), unhex(t, "00000e10 001b"), 1)
	m, err := readMessage(b)
	must(t, err)
	if m.id != 0x1234 || m.flags != flagQR|flagAA|flagRD || m.opcode != 0 || m.rcode != 16 || m.size != len(b) {
		t.Errorf("header: %+v", m)
	}
	if !bytes.Equal(m.question, unhex(t, "01 41 02 6463 00 000f 0001")) {
		t.Errorf("question %x", m.question)
	}
	if want := (edns{size: 1232, do: true, options: "000a0002abcd"}); m.edns == nil || *m.edns != want {
		t.Errorf("EDNS %+v", m.edns)
	}
	for _, c := range []struct {
		got  record
		name string
		data string
		text string
	}{
		{m.sections[answer][0], "A.dc.", "000a 02 4d78 02 6463 00", "A.dc. 300 MX 000a Mx.dc."},
		// RFC 2782: the target of SRV is not compressed. A pointer there is not followed.
		{m.sections[answer][1], "A.dc.", "0001 0002 0003 c00c 00", "A.dc. 300 SRV 000100020003c00c00"},
		{
			m.sections[authority][0], "dc.", "02 6e73 02 6463 00 01 41 02 6463 00 00000001 00000002 00000003 00000004 00000005",
			"dc. 3600 SOA ns.dc. A.dc. 0000000100000002000000030000000400000005",
		},
	} {
		if nameText(c.got.name) != c.name || !bytes.Equal(c.got.data, unhex(t, c.data)) || c.got.String() != c.text {
			t.Errorf("got %s with %x, want %s", c.got, c.got.data, c.text)
		}
	}
	low := m.sections[answer][0].lower()
	if low.String() != "a.dc. 300 MX 000a mx.dc." || m.sections[answer][0].String() != "A.dc. 300 MX 000a Mx.dc." {
		t.Errorf("lower gives %s, from %s", low, m.sections[answer][0])
	}
	for _, part := range []string{"BADVERS", " qr aa rd", "EDNS {size:1232", "authority: dc. 3600 SOA"} {
		if !strings.Contains(m.String(), part) {
			t.Errorf("no %q in\n%s", part, m)
		}
	}
}

func TestReadMessageRefuses(t *testing.T) {
	t.Parallel()
	const asked = "0000 8000 0001 0000 0000 0000  01 61 00 0001 0001"
	one := func(rest string) string {
		return strings.Replace(asked, "0001 0000 0000 0000", "0001 0001 0000 0000", 1) + rest
	}
	for name, s := range map[string]string{
		"short":                    "0000 8000 0000 0000 0000",
		"two questions":            "0000 8000 0002 0000 0000 0000  00 0001 0001  00 0001 0001",
		"compressed question":      "0000 8000 0001 0000 0000 0000  c000 0001 0001",
		"question cut":             "0000 8000 0001 0000 0000 0000  00 0001",
		"name cut":                 "0000 8000 0001 0000 0000 0000  05 61",
		"name without an end":      "0000 8000 0001 0000 0000 0000  01 61",
		"bytes after":              asked + "00",
		"no record":                one(""),
		"record cut":               one("00 0001 0001 0000"),
		"data cut":                 one("00 0001 0001 00000000 0004 0102"),
		"pointer to itself":        one("c013 0001 0001 00000000 0000"),
		"pointer forward":          one("c020 0001 0001 00000000 0000"),
		"pointer to the header":    one("c002 0001 0001 00000000 0000"),
		"pointer cut":              one("c0"),
		"label of another type":    one("41 00 0001 0001 00000000 0000"),
		"MX without a name":        one("00 000f 0001 00000000 0001 00"),
		"name past the data":       one("00 0002 0001 00000000 0001 01 61 00"),
		"OPT in the answer":        one("00 0029 04d0 00000000 0000"),
		"two OPT":                  "0000 8000 0000 0000 0000 0002  00 0029 04d0 00000000 0000  00 0029 04d0 00000000 0000",
		"OPT with a name":          "0000 8000 0000 0000 0000 0001  01 61 00 0029 04d0 00000000 0000",
		"name longer than allowed": "0000 8000 0001 0000 0000 0000" + strings.Repeat("3f"+strings.Repeat("61", 63), 4) + "00 0001 0001",
	} {
		if m, err := readMessage(unhex(t, s)); err == nil {
			t.Errorf("%s: read as\n%s", name, m)
		}
	}
	if _, err := readMessage(unhex(t, asked)); err != nil {
		t.Errorf("the message that the others differ from: %v", err)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		".":                           "00",
		"a.bc.":                       "01 61 02 6263 00",
		`a\.b.\000\255.`:              "03 61 2e 62 02 00 ff 00",
		`\097.`:                       "01 61 00",
		strings.Repeat("a", 63) + ".": "3f" + strings.Repeat("61", 63) + "00",
	} {
		b, err := packName(text)
		if err != nil || !bytes.Equal(b, unhex(t, want)) {
			t.Errorf("packName(%q) = %x, %v", text, b, err)
		}
		again, err := packName(nameText(b))
		if err != nil || !bytes.Equal(again, b) {
			t.Errorf("%q comes back as %q: %x, %v", text, nameText(b), again, err)
		}
	}
	for _, text := range []string{"", "a", "a..b.", `\256.`, strings.Repeat("a", 64) + ".", strings.Repeat("abcdefg.", 32)} {
		if b, err := packName(text); err == nil {
			t.Errorf("packName(%q) = %x", text, b)
		}
	}
}

func TestPackQuery(t *testing.T) {
	t.Parallel()
	q := query{id: 0xabcd, flags: flagRD, name: wire(t, "a."), typ: typeSOA, class: classIN, hasEDNS: true, size: 1232, do: true}
	if want := unhex(t, "abcd 0100 0001 0000 0000 0001  01 61 00 0006 0001  00 0029 04d0 00 00 8000 0000"); !bytes.Equal(q.pack(), want) {
		t.Errorf("got %x, want %x", q.pack(), want)
	}
	q.hasEDNS = false
	if want := unhex(t, "abcd 0100 0001 0000 0000 0000  01 61 00 0006 0001"); !bytes.Equal(q.pack(), want) {
		t.Errorf("got %x, want %x", q.pack(), want)
	}
}
