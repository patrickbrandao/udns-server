package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// What follows reads and writes DNS messages without internal/dns, which is what is being tested:
// with its reader, a defect that writes and reads the same wrong bytes would not show. It knows
// only what the comparison needs, from RFC 1035, section 4, and RFC 6891, section 6.1, and is
// stricter than a client: what no server may write is an error.

// Types and the only class whose numbers are used here.
const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
	typeOPT   = 41
	typeDS    = 43
	typeSVCB  = 64
	typeHTTPS = 65
	typeIXFR  = 251
	typeAXFR  = 252
	typeANY   = 255

	classIN = 1
	classCH = 3
)

// Bits of the second word of the header.
const (
	flagQR = 1 << 15
	flagAA = 1 << 10
	flagTC = 1 << 9
	flagRD = 1 << 8
	flagRA = 1 << 7
	flagZ  = 1 << 6
	flagAD = 1 << 5
	flagCD = 1 << 4
)

// flagNames has the flags of a message, from the first bit.
var flagNames = []struct {
	bit  uint16
	name string
}{
	{flagQR, "qr"}, {flagAA, "aa"}, {flagTC, "tc"}, {flagRD, "rd"},
	{flagRA, "ra"}, {flagZ, "z"}, {flagAD, "ad"}, {flagCD, "cd"},
}

const (
	headerLen  = 12
	maxNameLen = 255
)

// rcodes has the response codes of the answers that are compared.
var rcodes = map[int]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH", 16: "BADVERS",
}

func rcodeText(rcode int) string {
	if s := rcodes[rcode]; s != "" {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

// record is a record as read, with every name whole: no pointer is left in it.
type record struct {
	name  []byte // in wire format, in the letters of the message
	typ   uint16
	class uint16
	ttl   uint32
	data  []byte
	// names has the place of the names inside data, for the types where they are compressed.
	names []span
}

type span struct{ start, end int }

// edns is the OPT record of a message.
type edns struct {
	size    uint16
	version uint8
	do      bool
	z       uint16 // the other flags
	options string // in hexadecimal
}

// withoutOptions returns the same without options. Ours has none (rules), and the ones that the
// others add are out of the scope of specs/005: the reason of an error in words (RFC 8914).
func (e edns) withoutOptions() edns {
	e.options = ""
	return e
}

// section is the index of a section in message.sections.
type section int

const (
	answer section = iota
	authority
	additional
)

func (s section) String() string { return [...]string{"answer", "authority", "additional"}[s] }

// message is a message as read.
type message struct {
	size     int
	id       uint16
	flags    uint16 // those of flagNames
	opcode   int
	rcode    int    // with the bits of the OPT record
	question []byte // name, type and class, without compression; empty when there is none
	sections [3][]record
	edns     *edns
}

// errMessage is the reason of every error of readMessage.
var errMessage = errors.New("not a valid DNS message")

func bad(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errMessage, fmt.Sprintf(format, args...))
}

// readMessage reads a whole message.
func readMessage(b []byte) (*message, error) {
	if len(b) < headerLen {
		return nil, bad("%d bytes", len(b))
	}
	word := func(i int) int { return int(binary.BigEndian.Uint16(b[2*i:])) }
	m := &message{
		size: len(b), id: binary.BigEndian.Uint16(b), opcode: word(1) >> 11 & 0xf, rcode: word(1) & 0xf,
		flags: binary.BigEndian.Uint16(b[2:]) &^ 0x780f,
	}
	pos := headerLen
	if word(2) > 1 {
		return nil, bad("%d questions", word(2))
	}
	if word(2) == 1 {
		name, next, err := readName(b, pos)
		if err != nil {
			return nil, fmt.Errorf("question: %w", err)
		}
		if next-pos != len(name) {
			return nil, bad("compressed question")
		}
		if len(b) < next+4 {
			return nil, bad("question cut")
		}
		m.question, pos = b[pos:next+4], next+4
	}
	for s := range m.sections {
		for range word(3 + s) {
			r, next, err := readRecord(b, pos)
			if err != nil {
				return nil, fmt.Errorf("%s, at byte %d: %w", section(s), pos, err)
			}
			pos = next
			if r.typ != typeOPT {
				m.sections[s] = append(m.sections[s], r)
				continue
			}
			if section(s) != additional || m.edns != nil || len(r.name) != 1 {
				return nil, bad("OPT record out of its place")
			}
			m.rcode |= int(r.ttl>>24) << 4
			m.edns = &edns{
				size: r.class, version: uint8(r.ttl >> 16 & 0xff), do: r.ttl&0x8000 != 0,
				z: uint16(r.ttl & 0x7fff), options: hex.EncodeToString(r.data),
			}
		}
	}
	if pos != len(b) {
		return nil, bad("%d bytes after the last record", len(b)-pos)
	}
	return m, nil
}

// readRecord reads the record at pos and returns where the next one is.
func readRecord(b []byte, pos int) (record, int, error) {
	name, pos, err := readName(b, pos)
	if err != nil {
		return record{}, 0, err
	}
	if len(b) < pos+10 {
		return record{}, 0, bad("record cut")
	}
	r := record{
		name: name, typ: binary.BigEndian.Uint16(b[pos:]), class: binary.BigEndian.Uint16(b[pos+2:]),
		ttl: binary.BigEndian.Uint32(b[pos+4:]),
	}
	start := pos + 10
	end := start + int(binary.BigEndian.Uint16(b[pos+8:]))
	if len(b) < end {
		return record{}, 0, bad("data cut")
	}
	// The only types whose names a server may compress (RFC 3597, section 4). In any other one,
	// a pointer stays in the data as it is, and so differs from the name that it stands for.
	before, names := 0, 0
	switch r.typ {
	case typeNS, typeCNAME, typePTR:
		names = 1
	case typeMX:
		before, names = 2, 1
	case typeSOA:
		names = 2
	}
	if end < start+before {
		return record{}, 0, bad("data of type %d with %d bytes", r.typ, end-start)
	}
	r.data = bytes.Clone(b[start : start+before])
	at := start + before
	for range names {
		name, next, err := readName(b[:end], at)
		if err != nil {
			return record{}, 0, fmt.Errorf("name in the data: %w", err)
		}
		r.names = append(r.names, span{len(r.data), len(r.data) + len(name)})
		r.data = append(r.data, name...)
		at = next
	}
	r.data = append(r.data, b[at:end]...)
	return r, end, nil
}

// readName reads the name at pos, following its pointers, and returns where it ends there.
func readName(b []byte, pos int) (name []byte, next int, err error) {
	limit := pos // a pointer leads to before where the name, or its last pointer, began
	for {
		if pos >= len(b) {
			return nil, 0, bad("name cut")
		}
		n := int(b[pos])
		switch {
		case n >= 0xc0:
			if pos+1 >= len(b) {
				return nil, 0, bad("pointer cut")
			}
			to := (n&0x3f)<<8 | int(b[pos+1])
			if to < headerLen || to >= limit {
				return nil, 0, bad("pointer from byte %d to byte %d", pos, to)
			}
			if next == 0 {
				next = pos + 2
			}
			pos, limit = to, to
			continue
		case n > 63:
			return nil, 0, bad("label of type %d", n>>6)
		case pos+1+n > len(b):
			return nil, 0, bad("label cut")
		}
		name = append(name, b[pos:pos+1+n]...)
		if len(name) > maxNameLen {
			return nil, 0, bad("name longer than %d bytes", maxNameLen)
		}
		pos += 1 + n
		if n == 0 {
			if next == 0 {
				next = pos
			}
			return name, next, nil
		}
	}
}

// lowerASCII returns b with its letters in lower case. In a name, the length of a label is at
// most 63, below every letter.
func lowerASCII(b []byte) []byte {
	b = bytes.Clone(b)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return b
}

// lower returns the record with all its names in lower case.
func (r record) lower() record {
	r.name = lowerASCII(r.name)
	r.data = bytes.Clone(r.data)
	for _, s := range r.names {
		copy(r.data[s.start:], lowerASCII(r.data[s.start:s.end]))
	}
	return r
}

// target returns the name that the data of a record leads to, whose addresses may go along with it,
// or nil when there is none. In SVCB and HTTPS, "." is the name of the record itself, except in an
// alias, where it is no name at all (RFC 9460, section 2.5).
func (r record) target() []byte {
	before := 0
	switch r.typ {
	case typeNS:
	case typeMX, typeSVCB, typeHTTPS:
		before = 2
	case typeSRV:
		before = 6
	default:
		return nil
	}
	if len(r.data) <= before {
		return nil
	}
	name := r.data[before:]
	end := 0
	for end < len(name) && name[end] != 0 {
		end += 1 + int(name[end])
	}
	if end >= len(name) {
		return nil
	}
	if end == 0 && (r.typ == typeSVCB || r.typ == typeHTTPS) {
		if r.data[0]|r.data[1] == 0 {
			return nil
		}
		return r.name
	}
	return name[:end+1]
}

// packName writes a name given in text, where a byte may be \DDD or after a backslash. It is how
// a question gets its name, so it accepts only whole names and fails on anything odd.
func packName(s string) ([]byte, error) {
	if s == "." {
		return []byte{0}, nil
	}
	var out, label []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.':
			if len(label) == 0 || len(label) > 63 {
				return nil, fmt.Errorf("name %q: label of %d bytes", s, len(label))
			}
			out = append(append(out, byte(len(label)&63)), label...)
			label = label[:0]
			continue
		case c == '\\' && i+3 < len(s) && '0' <= s[i+1] && s[i+1] <= '9':
			n := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if n > 255 {
				return nil, fmt.Errorf("name %q: \\%d", s, n)
			}
			c = byte(n & 255)
			i += 3
		case c == '\\' && i+1 < len(s):
			i++
			c = s[i]
		}
		label = append(label, c)
	}
	if len(label) != 0 || s == "" {
		return nil, fmt.Errorf("name %q: no dot at the end", s)
	}
	if len(out) >= maxNameLen {
		return nil, fmt.Errorf("name %q: %d bytes", s, len(out)+1)
	}
	return append(out, 0), nil
}

// nameText returns a name in text, as packName reads it.
func nameText(wire []byte) string {
	if len(wire) == 1 {
		return "."
	}
	var s strings.Builder
	for len(wire) > 1 {
		n := int(wire[0])
		for _, c := range wire[1 : 1+n] {
			switch {
			case c == '.' || c == '\\':
				s.WriteByte('\\')
				s.WriteByte(c)
			case c <= ' ' || c > '~':
				fmt.Fprintf(&s, "\\%03d", c)
			default:
				s.WriteByte(c)
			}
		}
		s.WriteByte('.')
		wire = wire[1+n:]
	}
	return s.String()
}

// String returns the record in one line: its names in text and the rest of the data in
// hexadecimal.
func (r record) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s %d", nameText(r.name), r.ttl)
	if r.class != classIN {
		fmt.Fprintf(&s, " CLASS%d", r.class)
	}
	fmt.Fprintf(&s, " %s", typeText(r.typ))
	at := 0
	for _, n := range r.names {
		if n.start > at {
			fmt.Fprintf(&s, " %x", r.data[at:n.start])
		}
		fmt.Fprintf(&s, " %s", nameText(r.data[n.start:n.end]))
		at = n.end
	}
	if at < len(r.data) || len(r.data) == 0 {
		fmt.Fprintf(&s, " %x", r.data[at:])
	}
	if s.Len() > 400 {
		return s.String()[:400] + fmt.Sprintf("... (%d bytes)", len(r.data))
	}
	return s.String()
}

// String returns the message in lines, for who has to understand a difference.
func (m *message) String() string {
	if m == nil {
		return "no answer\n"
	}
	var s strings.Builder
	fmt.Fprintf(&s, "%s, opcode %d, flags%s, %d bytes", rcodeText(m.rcode), m.opcode, flagsText(m.flags), m.size)
	if len(m.question) == 0 {
		s.WriteString(", no question")
	}
	if m.edns != nil {
		fmt.Fprintf(&s, ", EDNS %+v", *m.edns)
	}
	s.WriteByte('\n')
	const most = 8
	for i, records := range m.sections {
		for j, r := range records {
			if j == most {
				fmt.Fprintf(&s, "%s: %d more\n", section(i), len(records)-most)
				break
			}
			fmt.Fprintf(&s, "%s: %s\n", section(i), r)
		}
	}
	return s.String()
}

func flagsText(flags uint16) string {
	s := ""
	for _, f := range flagNames {
		if flags&f.bit != 0 {
			s += " " + f.name
		}
	}
	return s
}

// pack writes the message, without compression.
func (m *message) pack() []byte {
	b := make([]byte, headerLen, m.size+512)
	binary.BigEndian.PutUint16(b, m.id)
	binary.BigEndian.PutUint16(b[2:], m.flags|uint16(m.opcode&0xf)<<11|uint16(m.rcode&0xf))
	count := func(i, n int) { binary.BigEndian.PutUint16(b[4+2*i:], uint16(n&0xffff)) }
	if len(m.question) > 0 {
		count(0, 1)
		b = append(b, m.question...)
	}
	for s, records := range m.sections {
		n := len(records)
		for _, r := range records {
			b = append(b, r.name...)
			b = binary.BigEndian.AppendUint16(b, r.typ)
			b = binary.BigEndian.AppendUint16(b, r.class)
			b = binary.BigEndian.AppendUint32(b, r.ttl)
			b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)&0xffff))
			b = append(b, r.data...)
		}
		if section(s) == additional && m.edns != nil {
			n++
			flags := m.edns.z
			if m.edns.do {
				flags |= 0x8000
			}
			b = append(b, 0, 0, typeOPT)
			b = binary.BigEndian.AppendUint16(b, m.edns.size)
			b = append(b, byte(m.rcode>>4&0xff), m.edns.version)
			b = binary.BigEndian.AppendUint16(b, flags)
			b = append(b, 0, 0)
		}
		count(1+s, n)
	}
	return b
}

// query is a query to be written.
type query struct {
	id      uint16
	flags   uint16
	name    []byte
	typ     uint16
	class   uint16
	hasEDNS bool
	size    uint16 // of UDP, in the OPT record
	do      bool
}

func (q *query) pack() []byte {
	b := make([]byte, headerLen, 512)
	binary.BigEndian.PutUint16(b, q.id)
	binary.BigEndian.PutUint16(b[2:], q.flags)
	b[5] = 1
	b = append(b, q.name...)
	b = binary.BigEndian.AppendUint16(b, q.typ)
	b = binary.BigEndian.AppendUint16(b, q.class)
	if q.hasEDNS {
		b[11] = 1
		var flags byte
		if q.do {
			flags = 0x80
		}
		b = append(b, 0, 0, typeOPT, byte(q.size>>8), byte(q.size&0xff), 0, 0, flags, 0, 0, 0)
	}
	return b
}
