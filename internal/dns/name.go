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
		if n.wire[i]-'A' <= 'Z'-'A' { // a list goes through all the names of a zone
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
func equalFold[T string | []byte](a T, b string) bool {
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
// With cost, the steps are counted, and limited for all the names of the message together. Do not
// give buf together with a cost that has a table of known names: buf would not receive the labels
// that the table saves from being read, and n would count them all the same.
func readName(msg []byte, off, end int, buf *nameBuffer, cost *nameCost) (n, next int, err error) {
	begin := off
	first, own := 0, 0 // where the first pointer leads to, and the length of the labels before it
	steps, jumps := 0, 0
	known := cost.table()
	var ends *knownNames // known, only for the labels that the first pointer leads to
	for {
		start := off // of the labels being read
		for off < end && isLabel(msg[off]) {
			steps++
			if ends != nil {
				if size := ends.zero(off); size > 0 {
					off += size
					break
				}
			}
			off += 1 + int(msg[off])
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
			return n, next, cost.add(msg, begin, first, own, n, jumps, steps)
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
		ends = nil
		if jumps == 1 {
			first, own, next = target, n, off+2
			// A name over a limit is read to the end, which tells which limit comes first.
			if size, more := known.find(target); n+size <= maxWire && jumps+more <= maxLabels && size+more > 0 {
				return n + size, next, cost.add(msg, begin, first, own, n+size, jumps+more, steps)
			}
			ends = known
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
// most take. One that needs more is read again with known, which remembers what the labels and
// pointers already read lead to. The limit is then one step per byte, and no message that
// follows the RFCs reaches it. Each label and each pointer, of 2 bytes or more, costs one step
// where it is written, however many names lead to it, and a pointer may cost one more, for what
// is known of the place that it leads to:
//
//   - A pointer to a name that the message has before, where Unpack looks for names (an owner,
//     or the data of the types in layoutOf), costs one step, and nothing for what it leads to.
//   - A pointer to a name in another place, such as the question or the target of an SVCB
//     record, costs the labels from there to the first one that is known, or to the end, and
//     one step for that one. All of them are known from then on. This holds for a name that is
//     whole, as RFC 3597, section 4, and RFC 9460, section 2.2, ask in that data, whatever the
//     order in which its levels are used.
//
// So a name of 2 bytes, which is only a pointer, may cost 3 steps: itself, a label that no name
// went through before, and the next one, which is known. The label had 2 bytes or more of its own,
// and each record has at most 3 names and 10 bytes that are not of names, which make up for the
// other step. All the names together cost half a step per byte at most.
//
// What costs more is a pointer to data that is not looked into and that has pointers itself: only
// the labels up to the first of these are remembered.
//
// The methods do nothing on a nil nameCost.
type nameCost struct {
	left  int         // steps
	known *knownNames // may be nil
}

// knownNames has what was read at each offset that a pointer reaches: the length of the labels
// from there to the end of the name, and the number of pointers. Both are zero when it is not
// known, and at the root, where there is nothing to save. It has a place for every offset, so
// it is never full.
//
// The names have to be read in the order of the message. So the name that leads to an entry is
// after the one that made the entry, which was after all that the entry stands for.
//
// When a label is known, so are the ones after it, up to the pointer or the zero.
type knownNames [maxPointer + 1]struct{ size, jumps uint8 }

// table returns the known names, which may be nil.
func (c *nameCost) table() *knownNames {
	if c == nil {
		return nil
	}
	return c.known
}

// find returns what is known of the name at target, or zeros. It is only for the first pointer
// of a name. What the next ones lead to has to end before the labels that came before them, and
// an entry does not tell where its pointers go.
func (t *knownNames) find(target int) (size, jumps int) {
	if t == nil {
		return 0, 0
	}
	return int(t[target].size), int(t[target].jumps)
}

// zero returns the length of the labels from off to the zero that ends them, or zero when it
// is not known or they end in a pointer. It is the same for any name that goes through off.
func (t *knownNames) zero(off int) int {
	if off < len(t) && t[off].jumps == 0 {
		return int(t[off].size)
	}
	return 0
}

// add counts the steps of the name read at msg[begin:], of n bytes, whose first pointer, if
// jumps is not zero, comes after own bytes and leads to first. It returns errSteps when they
// are more than those left.
func (c *nameCost) add(msg []byte, begin, first, own, n, jumps, steps int) error {
	if c == nil {
		return nil
	}
	if c.left -= steps; c.left < 0 {
		return errSteps
	}
	if c.known == nil {
		return nil
	}
	c.known.set(msg, begin, n, jumps)
	if jumps > 0 {
		c.known.set(msg, first, n-own, jumps-1)
	}
	return nil
}

// set remembers the labels at msg[off:] and the pointer after them, which lead to size bytes
// through jumps pointers. It stops at the first one that is known, so it goes no further than
// what was paid for.
func (t *knownNames) set(msg []byte, off, size, jumps int) {
	for off < len(t) && t[off].size == 0 && t[off].jumps == 0 {
		t[off].size, t[off].jumps = uint8(size&0xff), uint8(jumps&0xff)
		if !isLabel(msg[off]) {
			return
		}
		size -= 1 + int(msg[off])
		off += 1 + int(msg[off])
	}
}

// ParseWireName decodes an uncompressed DNS wire-format domain name (ending with a 0 root label).
func ParseWireName(data []byte) (Name, error) {
	n, ok := plainName(data)
	if !ok || n+1 != len(data) {
		return Name{}, ErrFormat
	}
	return Name{wire: string(data[:n])}, nil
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
