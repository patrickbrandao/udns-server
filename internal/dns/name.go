package dns

import (
	"encoding/binary"
	"strings"
)

// Limits of a name (RFC 1035, section 2.3.4; RFC 2181, section 11).
const (
	// MaxNameLen is the largest length of a name in a message, uncompressed, counting the
	// length byte of each label and the zero at the end.
	MaxNameLen = 255
	// MaxLabelLen is the largest length of a label.
	MaxLabelLen = 63

	// maxWire is the largest length of Name.wire, which leaves out the final zero.
	maxWire = MaxNameLen - 1
	// maxLabels is the largest number of labels of a name, without the root: each one
	// takes at least two bytes.
	maxLabels = maxWire / 2
)

// Name is an absolute domain name. It is immutable, keeps the case of its letters and may
// hold any byte. The zero value is the root.
//
// Two names are == only when the case is the same too. Equal follows the DNS rule, which
// ignores the case of ASCII letters (RFC 4343); for a map key, use the result of Lower.
type Name struct {
	// wire has the labels as they are in a message, each after its length byte, without
	// the zero at the end. It is always valid: labels of 1 to 63 bytes, 254 in total.
	wire string
}

// ParseName reads a name in text form (RFC 1035, section 5.1; RFC 4343, section 2.1). The
// name is always absolute: the dot at the end is optional. Characters that mean something in
// a zone file, spaces and bytes outside printable ASCII are only accepted as escapes.
func ParseName(s string) (Name, error) {
	switch s {
	case "":
		return Name{}, ErrNameEmpty
	case ".":
		return Name{}, nil
	}
	var buf [maxWire]byte
	start := 0  // where the current label begins: its length byte
	end := 1    // where its next byte goes
	var n uint8 // how many bytes it has
	for i := 0; i < len(s); {
		c := s[i]
		i++
		switch {
		case c == '.':
			if n == 0 {
				return Name{}, ErrLabelEmpty
			}
			buf[start] = n
			start, end, n = end, end+1, 0
			continue
		case c == '\\':
			var size int
			if c, size = unescape(s[i:]); size == 0 {
				return Name{}, ErrNameEscape
			}
			i += size
		case c <= ' ' || c > '~' || strings.IndexByte(`"();@`, c) >= 0:
			return Name{}, ErrNameChar
		}
		if n == MaxLabelLen {
			return Name{}, ErrLabelTooLong
		}
		if end >= len(buf) {
			return Name{}, ErrNameTooLong
		}
		buf[end] = c
		end++
		n++
	}
	if n == 0 { // the name ends in a dot
		return Name{wire: string(buf[:start])}, nil
	}
	buf[start] = n
	return Name{wire: string(buf[:end])}, nil
}

// unescape reads what follows a backslash: three decimal digits, up to 255, or a printable
// character that is not a digit. It returns the byte and how many characters it took, zero
// when they are not an escape.
func unescape(s string) (c byte, size int) {
	if s == "" || s[0] < ' ' || s[0] > '~' {
		return 0, 0
	}
	if !isDigit(s[0]) {
		return s[0], 1
	}
	if len(s) < 3 || !isDigit(s[1]) || !isDigit(s[2]) || s[:3] > "255" {
		return 0, 0
	}
	return (s[0]-'0')*100 + (s[1]-'0')*10 + s[2] - '0', 3
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// String returns the name in the form that ParseName reads, with the dot at the end. The
// characters that mean something in a zone file are escaped.
func (n Name) String() string {
	if n.wire == "" {
		return "."
	}
	var b strings.Builder
	b.Grow(len(n.wire))
	for rest := n.wire; rest != ""; {
		end := 1 + int(rest[0])
		for _, c := range []byte(rest[1:end]) {
			switch {
			case c <= ' ' || c > '~':
				b.Write([]byte{'\\', '0' + c/100, '0' + c/10%10, '0' + c%10})
			case strings.IndexByte(`."();@$\`, c) >= 0:
				b.Write([]byte{'\\', c})
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('.')
		rest = rest[end:]
	}
	return b.String()
}

// IsRoot reports whether n is the root.
func (n Name) IsRoot() bool { return n.wire == "" }

// Len returns the length of the name in a message, uncompressed: 1 for the root.
func (n Name) Len() int { return len(n.wire) + 1 }

// NumLabels returns the number of labels of the name, without counting the root.
func (n Name) NumLabels() int {
	count := 0
	for i := 0; i < len(n.wire); i += 1 + int(n.wire[i]) {
		count++
	}
	return count
}

// Parent returns the name without its first label. The parent of the root is the root.
func (n Name) Parent() Name {
	if n.wire == "" {
		return n
	}
	return Name{wire: n.wire[1+int(n.wire[0]):]}
}

// AppendWire appends the name to dst as it is in a message, uncompressed.
func (n Name) AppendWire(dst []byte) []byte {
	return append(append(dst, n.wire...), 0)
}

// Lower returns the name with its ASCII letters in lower case. It allocates only when there
// is an upper case letter.
func (n Name) Lower() Name {
	for i := range len(n.wire) {
		if n.wire[i] != lower(n.wire[i]) {
			var buf [maxWire]byte
			return Name{wire: string(n.appendLower(buf[:0]))}
		}
	}
	return n
}

// appendLower appends the labels of the name to dst, in lower case. A length byte is at most
// 63, below the letters, so the bytes need no telling apart.
func (n Name) appendLower(dst []byte) []byte {
	for i := range len(n.wire) {
		dst = append(dst, lower(n.wire[i]))
	}
	return dst
}

// Equal reports whether the names are the same, ignoring the case of ASCII letters.
func (n Name) Equal(o Name) bool { return equalFold(n.wire, o.wire) }

// IsSubdomainOf reports whether n is parent or a name below it, ignoring the case of ASCII
// letters.
func (n Name) IsSubdomainOf(parent Name) bool {
	i := 0
	for len(n.wire)-i > len(parent.wire) {
		i += 1 + int(n.wire[i])
	}
	return equalFold(n.wire[i:], parent.wire)
}

// equalFold compares labels: as in appendLower, the length bytes are not letters.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if a[i] != b[i] && lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// lower maps only the ASCII letters (RFC 4343, section 3).
func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// nameBuffer receives the labels of a name read from a message.
type nameBuffer [maxWire]byte

// readName reads the name at msg[off:end], following its compression pointers, into buf, or
// only checks it when buf is nil. It returns the length of its labels, without the final
// zero, and the offset after the name.
//
// A compressed name ends in a pointer to "a prior occurrence of the same name" (RFC 1035,
// section 4.1.4). So what a pointer leads to must lie whole before the labels that came
// before the pointer: each jump narrows the part of the message left to read, and there is
// no loop. The number of jumps is limited as well, because a chain of pointers to pointers
// would otherwise cost thousands of steps per name: a name that has a label per jump never
// reaches the limit.
//
// With cost, the steps are counted, and limited for all the names of the message together.
func readName(msg []byte, off, end int, buf *nameBuffer, cost *nameCost) (n, next int, err error) {
	begin := off
	first := 0 // where the first pointer leads to
	steps, jumps := 0, 0
	for {
		start := off // of the labels being read
		for off < end && isLabel(msg[off]) {
			off += 1 + int(msg[off])
			steps++
		}
		if off >= end {
			if jumps > 0 {
				return 0, 0, errPointer
			}
			return 0, 0, errShort
		}
		if n += off - start; n > maxWire {
			return 0, 0, errNameLen
		}
		if buf != nil {
			copy(buf[n-(off-start):], msg[start:off])
		}
		switch c := msg[off]; {
		case c == 0:
			if jumps == 0 {
				next = off + 1
			}
			return n, next, cost.add(msg, begin, first, n, jumps, steps)
		case c < 0xc0: // 01 and 10: never assigned, or deprecated (RFC 6891, section 5)
			return 0, 0, errLabelType
		case off+1 >= end:
			return 0, 0, errShort
		}
		target := int(binary.BigEndian.Uint16(msg[off:]) & maxPointer)
		steps++
		if jumps++; jumps > maxLabels {
			return 0, 0, errPointers
		}
		if target < headerLen || target >= start {
			return 0, 0, errPointer
		}
		if jumps == 1 {
			first, next = target, off+2
			if size, more, ok := cost.find(target); ok {
				if n += size; n > maxWire {
					return 0, 0, errNameLen
				}
				if jumps += more; jumps > maxLabels {
					return 0, 0, errPointers
				}
				return n, next, cost.add(msg, begin, first, n, jumps, steps)
			}
		}
		off, end = target, start
	}
}

// isLabel reports whether c is the length byte of a label, and not of the root.
func isLabel(c byte) bool { return c-1 < MaxLabelLen }

// nameCost limits the work of checking the names of a message: without it, each 2 bytes of a
// hostile message can be a pointer that costs 254 steps. A step is a label or a pointer that
// is looked at.
//
// A message is first read without known, with up to half a step per byte, which is more than
// most take. One that needs more is read again with known, which remembers what each label and
// pointer of the names already read leads to. The limit is then one step per byte, and no
// message that a program writes reaches it:
//
//   - A pointer to a name that the message has before, where Unpack looks for names (an owner,
//     the question, or the data of the types in layoutOf), costs one step. So a name costs as
//     many steps as it has labels and pointers written in it, and each takes 2 bytes or more:
//     all the names together cost less than half a step per byte, however long they are and
//     however they were compressed.
//   - A pointer to any other place, such as a name in the data of a type that is not in
//     layoutOf, costs the labels that are there, but only once for each place. Some programs
//     may do that. To go from half a step to one step per byte, though, nearly all the message
//     would have to be pointers, each to a place of its own with many labels.
//
// The methods do nothing on a nil nameCost.
type nameCost struct {
	left  int         // steps
	known *knownNames // may be nil
}

// knownNames has what was read at each offset that a pointer reaches: the length of the labels
// from there to the end of the name, and the number of pointers. Both are zero when it is not
// known, and at the root, where there is nothing to save.
//
// The names have to be read in the order of the message. So the name that leads to an entry is
// after the one that made the entry, which was after all that the entry stands for.
type knownNames [maxPointer + 1]struct{ size, jumps uint8 }

// find returns what is known of the name at target, or false.
func (c *nameCost) find(target int) (size, jumps int, ok bool) {
	if c == nil || c.known == nil {
		return 0, 0, false
	}
	e := c.known[target]
	return int(e.size), int(e.jumps), e.size != 0 || e.jumps != 0
}

// add counts the steps of the name read at msg[begin:], of n bytes, whose first pointer, if
// jumps is not zero, leads to first. It returns errSteps when they are more than those left.
func (c *nameCost) add(msg []byte, begin, first, n, jumps, steps int) error {
	if c == nil {
		return nil
	}
	if c.left -= steps; c.left < 0 {
		return errSteps
	}
	if c.known == nil {
		return nil
	}
	off := begin
	for ; isLabel(msg[off]); off += 1 + int(msg[off]) {
		c.known.set(off, n-(off-begin), jumps)
	}
	if jumps > 0 {
		c.known.set(off, n-(off-begin), jumps)
		c.known.set(first, n-(off-begin), jumps-1)
	}
	return nil
}

func (t *knownNames) set(off, size, jumps int) {
	if off < len(t) {
		t[off].size, t[off].jumps = uint8(size&0xff), uint8(jumps&0xff)
	}
}

// plainName returns the length of the labels of the uncompressed name at the start of data,
// without the final zero, or false when there is none.
func plainName(data []byte) (n int, ok bool) {
	for n < len(data) && n <= maxWire {
		if data[n] == 0 {
			return n, true
		}
		if data[n] > MaxLabelLen {
			return 0, false
		}
		n += 1 + int(data[n])
	}
	return 0, false
}
