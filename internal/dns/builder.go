package dns

import (
	"encoding/binary"
	"errors"
)

// Builder writes a message into a buffer of the caller, without allocating. It can be used
// again for another message, after Reset, and is worth keeping: it has about 1 KB.
//
// The items are added in the order of the message: question, then records by section. EDNS
// and Reserve come before the records, because they take their space from them.
//
// Names are compressed (RFC 1035, section 4.1.4) when the same labels, with the same case,
// are already in the message: so the names that come out are exactly those that came in.
type Builder struct {
	// Header can be changed at any time before Finish. Truncated is also set by AddRecord.
	Header Header

	buf           []byte // of the caller; its length is the limit
	pos           int    // where the next item goes
	edns          EDNS
	ednsInline    [MaxECSOptionLen + 16]byte
	ednsInlineLen uint8
	ednsLen       int // space kept for the OPT record; zero without EDNS
	reserved      int
	question      bool
	body          int // where the records begin
	section       Section
	counts        [numSections]uint16
	names         nameTable
}

// Reset starts a message with header h in buf. The length of buf is the limit of the message,
// up to MaxMessageLen; its content does not matter.
//
// Header.Truncated begins as false, whatever it is in h: it says something about this message,
// and in a header copied from a query it would make AddRecord refuse every record. To send a
// message that is cut on purpose, set it after Reset.
func (b *Builder) Reset(buf []byte, h Header) {
	h.Truncated = false
	*b = Builder{Header: h, buf: buf[:min(len(buf), MaxMessageLen)], pos: headerLen, body: headerLen}
}

// free returns how many bytes are left for questions and records. It is negative when the
// buffer does not fit the header.
func (b *Builder) free() int { return len(b.buf) - b.pos - b.ednsLen - b.reserved }

// started reports whether there is a record in the message.
func (b *Builder) started() bool { return b.counts != [numSections]uint16{} }

// SetEDNS adds an OPT record to the message, and keeps its space from now on: it is there
// however many records are left out. The options are read in Finish, and must not change
// until then. Calling it again replaces the record.
func (b *Builder) SetEDNS(e EDNS) error {
	if b.started() {
		return ErrOrder
	}
	if len(e.Options) > MaxMessageLen || !e.Options.valid() {
		return ErrOptions
	}
	size := optFixedLen + len(e.Options)
	if size > b.free()+b.ednsLen {
		return ErrNoSpace
	}
	b.edns, b.ednsInlineLen, b.ednsLen = e, 0, size
	return nil
}

// SetEDNSInline adds an OPT record whose options are copied from opt1 and opt2 into the Builder's
// inline buffer so the caller's option slices do not escape to the heap.
func (b *Builder) SetEDNSInline(udpSize uint16, do bool, opt1, opt2 []byte) error {
	if b.started() {
		return ErrOrder
	}
	n := len(opt1) + len(opt2)
	if n > len(b.ednsInline) {
		return ErrOptions
	}
	k := copy(b.ednsInline[:], opt1)
	k += copy(b.ednsInline[k:], opt2)
	if !Options(b.ednsInline[:k]).valid() {
		return ErrOptions
	}
	size := optFixedLen + k
	if size > b.free()+b.ednsLen {
		return ErrNoSpace
	}
	b.edns = EDNS{UDPSize: udpSize, DO: do}
	b.ednsInlineLen = uint8(k & 0xff)
	b.ednsLen = size
	return nil
}

// Reserve keeps n bytes of the limit free, for a record that is added after Finish, such as
// TSIG. Calling it again adds to what is kept.
func (b *Builder) Reserve(n int) error {
	if b.started() || n < 0 {
		return ErrOrder
	}
	if n > b.free() {
		return ErrNoSpace
	}
	b.reserved += n
	return nil
}

// AddQuestion adds the question. A message has at most one.
func (b *Builder) AddQuestion(q Question) error {
	if b.question || b.started() {
		return ErrOrder
	}
	start := b.pos
	if !putName(b, q.Name.wire, true) || b.free() < 4 {
		b.cut(start)
		return ErrNoSpace
	}
	b.put16(uint16(q.Type))
	b.put16(uint16(q.Class))
	b.question = true
	b.body = b.pos
	return nil
}

// AddRecord adds a record to a section, whole or not at all. The data must have its names
// uncompressed; they are compressed where the type allows it.
//
// When a record of the answer or authority section does not fit, AddRecord sets
// Header.Truncated, and from then on every record is refused with ErrNoSpace, so that a
// smaller one does not take the place of the one left out. A record of the additional section
// that does not fit only returns ErrNoSpace (RFC 2181, section 9): if it was required, as the
// addresses in a referral are, the caller sets Header.Truncated.
//
// To leave out a whole set of records when one does not fit, use Mark and Rollback.
func (b *Builder) AddRecord(s Section, r Record) error { return b.addRecord(s, r, 0) }

// addRecord is AddRecord for a record whose name is the one that begins at offset owner of the
// message, or is not known to be there, with zero.
func (b *Builder) addRecord(s Section, r Record, owner int) error {
	switch {
	case s < b.section || int(s) >= numSections:
		return ErrOrder
	case r.Type == TypeOPT || r.Type == TypeTSIG:
		return ErrPseudoRecord
	case b.Header.Truncated:
		return ErrNoSpace
	}
	start := b.pos
	if err := b.putRecord(r, owner); err != nil {
		b.cut(start)
		if errors.Is(err, ErrNoSpace) && s != SectionAdditional {
			b.Header.Truncated = true
		}
		return err
	}
	b.section = s
	b.counts[s]++
	return nil
}

// Signatures has the signatures of a zone.
type Signatures interface {
	// NumSignatures returns how many there are of what is at that position of the zone, as in
	// Zone.Set.
	NumSignatures(position int) int
	// AppendSignature appends to dst the data of one of them.
	AppendSignature(dst []byte, position, i int) []byte
}

// AddSignatures adds the signatures of a set that is in the same section, or in one before it, with the
// name and the TTL that the set has there (RFC 4034, section 3). The errors are the ones of
// AddRecord. The signatures before one that does not fit stay, unless the caller uses Mark and
// Rollback.
func (b *Builder) AddSignatures(s Section, name Name, ttl uint32, position int, from Signatures) error {
	n := from.NumSignatures(position)
	if n > 0 && (s < b.section || int(s) >= numSections) {
		return ErrOrder
	}
	for i := range n {
		start := b.pos
		fits := !b.Header.Truncated && putName(b, name.wire, true) && b.free() >= recordFixedLen
		if fits {
			b.put16(uint16(TypeRRSIG))
			b.put16(uint16(ClassIN))
			b.put32(validTTL(ttl))
			b.pos += 2 // the length, below
			// The name of the signer is never compressed (RFC 4034, section 3.1.7), so the data is
			// written here at once. If it is longer than the buffer, it is somewhere else.
			data := from.AppendSignature(b.buf[b.pos:b.pos], position, i)
			if fits = len(data) <= b.free(); fits {
				binary.BigEndian.PutUint16(b.buf[b.pos-2:], uint16(len(data)&0xffff))
				b.pos += len(data)
			}
		}
		if !fits {
			b.cut(start)
			if s != SectionAdditional {
				b.Header.Truncated = true
			}
			return ErrNoSpace
		}
		b.section = s
		b.counts[s]++
	}
	return nil
}

// Mark is a point of a message being written.
type Mark struct{ pos int }

// Mark returns the current point of the message, for Rollback.
func (b *Builder) Mark() Mark { return Mark{b.pos} }

// Rollback removes the records added since m was taken from this message. The question, EDNS
// and what was reserved stay, also when they are newer than m. It leaves Header alone: if
// Truncated was set because a set that could be left out did not fit, the caller clears it.
//
// A mark means nothing after a Rollback to an older one, or after Reset. With such a mark the
// message is still well formed, but which records are left is not defined.
func (b *Builder) Rollback(m Mark) {
	if m.pos >= b.pos {
		return
	}
	// The records that end at the mark or before it stay. They are read again, instead of
	// trusting the mark, because a mark that means nothing may be in the middle of a record.
	pos, section := b.body, Section(0)
	var counts [numSections]uint16
	for s := range counts {
		for range b.counts[s] {
			end := b.recordEnd(pos)
			if end > m.pos {
				b.cut(pos)
				b.section, b.counts = section, counts
				return
			}
			pos, section = end, Section(s&3)
			counts[s]++
		}
	}
}

// recordEnd returns where the record that begins at pos ends.
func (b *Builder) recordEnd(pos int) int {
	for isLabel(b.buf[pos]) {
		pos += 1 + int(b.buf[pos])
	}
	if b.buf[pos] != 0 {
		pos++ // a pointer has two bytes
	}
	pos += 1 + recordFixedLen
	return pos + int(binary.BigEndian.Uint16(b.buf[pos-2:]))
}

// Finish writes the OPT record and the header, and returns the message, which is the start of
// the buffer given to Reset. After it, the Builder is only good for another Reset.
func (b *Builder) Finish() ([]byte, error) {
	if b.free() < 0 {
		return nil, ErrNoSpace
	}
	if b.Header.RCode > 0xfff || b.Header.RCode > 0xf && b.ednsLen == 0 {
		return nil, ErrRCode
	}
	additional := b.counts[SectionAdditional]
	if b.ednsLen > 0 {
		additional++
		ttl := uint32(b.Header.RCode>>4)<<24 | uint32(b.edns.Version)<<16
		if b.edns.DO {
			ttl |= bitDO
		}
		b.buf[b.pos] = 0
		b.pos++
		b.put16(uint16(TypeOPT))
		b.put16(b.edns.UDPSize)
		b.put32(ttl)
		if b.ednsInlineLen > 0 {
			b.put16(uint16(b.ednsInlineLen))
			b.pos += copy(b.buf[b.pos:], b.ednsInline[:b.ednsInlineLen])
		} else {
			b.put16(uint16(len(b.edns.Options) & 0xffff))
			b.pos += copy(b.buf[b.pos:], b.edns.Options)
		}
		b.ednsLen = 0
		b.ednsInlineLen = 0
	}
	b.Header.put(b.buf)
	var questions uint16
	if b.question {
		questions = 1
	}
	for i, count := range [...]uint16{questions, b.counts[SectionAnswer], b.counts[SectionAuthority], additional} {
		binary.BigEndian.PutUint16(b.buf[4+2*i:], count)
	}
	return b.buf[:b.pos], nil
}

// putRecord writes a record. When it fails, the caller removes what it wrote.
func (b *Builder) putRecord(r Record, owner int) error {
	if !b.putOwner(r.Name, owner) || b.free() < recordFixedLen {
		return ErrNoSpace
	}
	b.put16(uint16(r.Type))
	b.put16(uint16(r.Class))
	b.put32(validTTL(r.TTL))
	b.pos += 2 // the length, below
	start := b.pos
	if err := b.putData(r.Type, r.Data); err != nil {
		return err
	}
	// The length is at most the one of the message.
	binary.BigEndian.PutUint16(b.buf[start-2:], uint16((b.pos-start)&0xffff))
	return nil
}

// putOwner writes the name of a record, which begins at offset owner of the message if that is not
// zero. Names of two bytes or less are written again: a pointer to them saves nothing.
func (b *Builder) putOwner(name Name, owner int) bool {
	isPointer := owner != 0 && b.buf[owner] > MaxLabelLen
	if owner == 0 || owner > maxPointer && !isPointer || name.Len() <= 2 {
		return putName(b, name.wire, true)
	}
	if b.free() < 2 {
		return false
	}
	if isPointer {
		b.pos += copy(b.buf[b.pos:], b.buf[owner:owner+2])
	} else {
		b.put16(uint16(owner&maxPointer) | 0xc000)
	}
	return true
}

// putData writes the data of a record of type t, checking and compressing its names.
func (b *Builder) putData(t Type, data []byte) error {
	if len(data) > MaxMessageLen {
		return ErrData
	}
	l, ok := layoutOf(t)
	if !ok || len(data) == 0 {
		return b.putBytes(data)
	}
	first, ok := l.firstName(data, 0, len(data))
	if !ok {
		return ErrData
	}
	if err := b.putBytes(data[:first]); err != nil {
		return err
	}
	data = data[first:]
	for range l.names {
		n, ok := plainName(data)
		if !ok {
			return ErrData
		}
		if !putName(b, data[:n], l.compress) {
			return ErrNoSpace
		}
		data = data[n+1:]
	}
	if !l.suffixFits(len(data)) {
		return ErrData
	}
	return b.putBytes(data)
}

func (b *Builder) putBytes(data []byte) error {
	if len(data) > b.free() {
		return ErrNoSpace
	}
	b.pos += copy(b.buf[b.pos:], data)
	return nil
}

// put16 and put32 write without looking at the space: the caller has.
func (b *Builder) put16(v uint16) {
	binary.BigEndian.PutUint16(b.buf[b.pos:], v)
	b.pos += 2
}

func (b *Builder) put32(v uint32) {
	binary.BigEndian.PutUint32(b.buf[b.pos:], v)
	b.pos += 4
}

// cut removes what is written from pos on.
func (b *Builder) cut(pos int) {
	b.pos = pos
	b.names.cut(pos)
}

// maxPointer is the largest offset that a compression pointer holds.
const maxPointer = 1<<14 - 1

// putName writes a name, whose labels are in wire without the final zero, or returns false
// when it does not fit. With compress, the longest end of it that is already in the message
// becomes a pointer, and its new labels become known to the next names.
func putName[T string | []byte](b *Builder, wire T, compress bool) bool {
	var (
		starts [maxLabels]uint8  // of each label, in wire
		hashes [maxLabels]uint32 // of the name from each label to the end
		labels int
	)
	known, pointer := len(wire), 0 // where the part already in the message begins
	if compress && len(wire) > 0 {
		for i := uint8(0); int(i) < len(wire); i += 1 + wire[i] {
			starts[labels] = i
			labels++
		}
		hash, end := uint32(2166136261), len(wire) // FNV-1a, by label from the last one
		for i := labels - 1; i >= 0; i-- {
			for j := int(starts[i]); j < end; j++ {
				hash = (hash ^ uint32(wire[j])) * 16777619
			}
			hashes[i], end = hash, int(starts[i])
		}
		for i := range labels {
			if pointer = findName(b, hashes[i], wire[starts[i]:]); pointer != 0 {
				known, labels = int(starts[i]), i
				break
			}
		}
	}
	size := known + 1
	if pointer != 0 {
		size++
	}
	if size > b.free() {
		return false
	}
	start := b.pos
	b.pos += copy(b.buf[start:], wire[:known])
	if pointer != 0 {
		b.put16(uint16(pointer&maxPointer) | 0xc000)
	} else {
		b.buf[b.pos] = 0
		b.pos++
	}
	for i := range labels {
		if off := start + int(starts[i]); off <= maxPointer {
			b.names.add(hashes[i], off)
		}
	}
	return true
}

// nameTable remembers where names begin in the message being written, by their hash. It has a
// fixed size and looks at a fixed number of places: a name that finds no place is only not
// used for compression.
type nameTable [256]struct {
	hash uint16 // the upper half; the lower one gives the place
	off  uint16 // zero in a free place
}

// maxProbes is the number of places where a name can be, from the one its hash gives.
const maxProbes = 8

func (t *nameTable) add(hash uint32, off int) {
	for i := range uint32(maxProbes) {
		if e := &t[(hash+i)%uint32(len(t))]; e.off == 0 {
			e.hash, e.off = uint16(hash>>16), uint16(off&maxPointer)
			return
		}
	}
}

// cut forgets the names from offset pos on, which are no longer in the message.
func (t *nameTable) cut(pos int) {
	for i := range t {
		if int(t[i].off) >= pos {
			t[i].off = 0
		}
	}
}

// findName returns the offset of the name in the message being written, or zero. A place
// freed by cut does not end the search, so every place is looked at.
func findName[T string | []byte](b *Builder, hash uint32, wire T) int {
	for i := range uint32(maxProbes) {
		e := b.names[(hash+i)%uint32(len(b.names))]
		if e.off != 0 && e.hash == uint16(hash>>16) && sameName(b.buf, int(e.off), wire) {
			return int(e.off)
		}
	}
	return 0
}

// sameName reports whether the name that putName wrote at off is the one in wire. Its
// pointers only lead to names written before.
func sameName[T string | []byte](msg []byte, off int, wire T) bool {
	for i := 0; ; {
		c := int(msg[off])
		switch {
		case c > MaxLabelLen:
			off = int(binary.BigEndian.Uint16(msg[off:]) & maxPointer)
			continue
		case c == 0 || i == len(wire):
			return c == 0 && i == len(wire)
		}
		// Equal length bytes mean labels of the same length, so i stays within wire.
		for end := i + 1 + c; i < end; i++ {
			if msg[off] != wire[i] {
				return false
			}
			off++
		}
	}
}

// AppendRecord appends a record to the additional section of a finished message, without
// compression, as the TSIG record needs (RFC 8945, section 4.2): after it, the message is the
// same but for the count of records. It allocates when msg has no capacity left. The record
// may be of any type but OPT.
func AppendRecord(msg []byte, r Record) ([]byte, error) {
	if r.Type == TypeOPT {
		return msg, ErrPseudoRecord
	}
	if len(msg) < headerLen {
		return msg, ErrHeader
	}
	if len(r.Data) > MaxMessageLen {
		return msg, ErrData
	}
	if len(msg)+r.Name.Len()+recordFixedLen+len(r.Data) > MaxMessageLen {
		return msg, ErrNoSpace
	}
	count := binary.BigEndian.Uint16(msg[10:])
	if count == 0xffff {
		return msg, ErrNoSpace
	}
	binary.BigEndian.PutUint16(msg[10:], count+1)
	msg = r.Name.AppendWire(msg)
	msg = binary.BigEndian.AppendUint16(msg, uint16(r.Type))
	msg = binary.BigEndian.AppendUint16(msg, uint16(r.Class))
	msg = binary.BigEndian.AppendUint32(msg, validTTL(r.TTL))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(r.Data)&0xffff))
	return append(msg, r.Data...), nil
}
