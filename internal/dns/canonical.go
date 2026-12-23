package dns

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"strings"
)

// ParseRelativeName reads a name as it is written in a zone file (RFC 1035, section 5.1): one
// without a dot at the end is relative to origin, and a single @ is origin. When origin is the
// root, it reads the same names as ParseName, and the @.
func ParseRelativeName(s string, origin Name) (Name, error) {
	if s == "@" {
		return origin, nil
	}
	n, err := ParseName(s)
	if err != nil || origin.IsRoot() {
		return n, err
	}
	if s, dot := strings.CutSuffix(s, "."); dot {
		// The dot ends the name, unless it is escaped: after an odd number of backslashes.
		if (len(s)-len(strings.TrimRight(s, `\`)))%2 == 0 {
			return n, nil
		}
	}
	if len(n.wire)+len(origin.wire) > maxWire {
		return Name{}, ErrNameTooLong
	}
	return Name{wire: n.wire + origin.wire}, nil
}

// Compare returns -1, 0 or 1 for the canonical order of names (RFC 4034, section 6.1): by
// label, from the last one, ignoring the case of ASCII letters. A name comes just before the
// ones below it. It is zero when Equal is true.
func (n Name) Compare(o Name) int {
	var a, b [maxLabels]uint8 // where each label begins
	i, j := n.labelStarts(&a), o.labelStarts(&b)
	for i > 0 && j > 0 {
		i--
		j--
		if c := compareLabels(n.label(a[i]), o.label(b[j])); c != 0 {
			return c
		}
	}
	return cmp.Compare(i, j)
}

func (n Name) labelStarts(starts *[maxLabels]uint8) (count int) {
	for i := uint8(0); int(i) < len(n.wire); i += 1 + n.wire[i] {
		starts[count] = i
		count++
	}
	return count
}

// label returns the label whose length byte is at start.
func (n Name) label(start uint8) string {
	s := n.wire[int(start):]
	return s[1 : 1+int(s[0])]
}

func compareLabels(a, b string) int {
	for i := range min(len(a), len(b)) {
		if c := cmp.Compare(lower(a[i]), lower(b[i])); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// canonicalLayout returns where the names that go in lower case are in the data of type t (RFC
// 4034, section 6.2, with the corrections of RFC 6840, section 5.1: RRSIG is in the list, NSEC
// is not). No type newer than RFC 3597 is there, such as SVCB. KX and A6, which are, have no
// use in this server.
func canonicalLayout(t Type) (nameLayout, bool) {
	switch t {
	case TypeRRSIG:
		return nameLayout{prefix: 18, names: 1, suffix: anyLength}, true
	case TypeDNAME:
		return nameLayout{names: 1}, true
	case TypeKX:
		return nameLayout{prefix: 2, names: 1}, true
	default:
		return layoutOf(t)
	}
}

// plainFits reports whether data, with its names not compressed, fits the layout, and returns
// where the names begin and end: there is nothing between them.
func (l nameLayout) plainFits(data []byte) (start, end int, ok bool) {
	if start, ok = l.firstName(data, 0, len(data)); !ok {
		return 0, 0, false
	}
	end = start
	for range l.names {
		n, ok := plainName(data[end:])
		if !ok {
			return 0, 0, false
		}
		end += n + 1
	}
	return start, end, l.suffixFits(len(data) - end)
}

// AppendCanonicalData appends to dst the data of a record of type t in the canonical form of
// DNSSEC (RFC 4034, section 6.2). It only differs from data in the case of the names of some
// types. Data that does not fit its type is appended as it is.
func AppendCanonicalData(dst []byte, t Type, data []byte) []byte {
	l, ok := canonicalLayout(t)
	start := len(dst)
	dst = append(dst, data...)
	if !ok {
		return dst
	}
	data = dst[start:]
	if first, end, ok := l.plainFits(data); ok {
		// The length bytes of the labels are below the letters.
		for i := first; i < end; i++ {
			data[i] = lower(data[i])
		}
	}
	return dst
}

// AppendCanonical appends to dst the records of the set in the canonical form and order (RFC
// 4034, sections 6.2 and 6.3), with the TTL of the set: what a signature is made of, after the
// data of the RRSIG record (RFC 4034, section 3.1.8.1). The set has to come from NewRRset.
func (s *RRset) AppendCanonical(dst []byte) []byte {
	owner := s.Name.Lower()
	for _, data := range s.data {
		dst = owner.AppendWire(dst)
		dst = binary.BigEndian.AppendUint16(dst, uint16(s.Type))
		dst = binary.BigEndian.AppendUint16(dst, uint16(ClassIN))
		dst = binary.BigEndian.AppendUint32(dst, s.TTL)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)&0xffff))
		dst = AppendCanonicalData(dst, s.Type, data)
	}
	return dst
}

// canonicalRecord is the data of a record of a set being made.
type canonicalRecord struct {
	index int    // in the list given
	data  []byte // as given
	form  []byte // canonical
}

func compareRecords(a, b canonicalRecord) int { return bytes.Compare(a.form, b.form) }
