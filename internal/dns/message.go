package dns

import (
	"encoding/binary"
	"iter"
)

// recordFixedLen is the length of a record after its name and before its data: type, class,
// TTL and length of the data.
const recordFixedLen = 10

// Question is what a query asks for. In DNS UPDATE, it is the zone (RFC 2136, section 2.3).
type Question struct {
	Name  Name
	Type  Type
	Class Class
}

// Record is a resource record.
type Record struct {
	Name  Name
	Type  Type
	Class Class
	// TTL goes up to 2147483647. A larger one counts as zero, when reading and when
	// writing (RFC 2181, section 8).
	TTL uint32
	// Data is the RDATA, with any name in it uncompressed.
	Data []byte
}

// Section is one of the three sections of records of a message.
type Section uint8

// Sections of records, in the order of the message. In DNS UPDATE they are the
// prerequisites, the updates and the additional data (RFC 2136, section 2).
const (
	SectionAnswer Section = iota
	SectionAuthority
	SectionAdditional
	numSections = iota
)

// Message is a message that was read. It is a view of the bytes given to Unpack, which must
// not change while it is in use. The zero value is ready for Unpack, and the same Message can
// be used again for another message.
//
// Neither OPT nor TSIG is a common record: OPT is in EDNS, TSIG is returned by its own
// method, and Records and Len leave both out.
type Message struct {
	Header Header
	// Question is valid when HasQuestion is true. There is at most one: a query with more
	// is malformed (RFC 9619), and no other operation has a use for a second one.
	Question    Question
	HasQuestion bool
	// EDNS is valid when HasEDNS is true.
	EDNS    EDNS
	HasEDNS bool

	raw  []byte
	sect [numSections]struct {
		off    int // of the first record
		total  int // records
		common int // records other than OPT and TSIG
	}
	tsig int // offset of the TSIG record, or zero
}

// Unpack reads msg into m, checking all of it: names, the place of each OPT and TSIG record,
// and the names inside the data of the records. It allocates only the name of the question.
//
// When the error is ErrHeader there is no header and the message can only be dropped. With
// any other error, which matches ErrFormat, the message deserves a FORMERR and m holds what
// the answer needs: Header; Question, if HasQuestion; and HasEDNS, if the message had an OPT
// record, even a bad one, up to the point of the error (the answer needs one too: RFC 6891,
// section 7). Of a malformed message, there are no records.
//
// The messages of some operations have another format (DSO, for one). A server has to look
// at Header.Opcode before the error: an operation it does not know deserves a NOTIMP.
func (m *Message) Unpack(msg []byte) error {
	*m = Message{}
	if len(msg) < headerLen {
		return ErrHeader
	}
	m.Header = readHeader(msg)
	if len(msg) > MaxMessageLen {
		return errTooLong
	}
	if err := m.unpackBody(msg); err != nil {
		clear(m.sect[:])
		m.tsig = 0
		return err
	}
	m.raw = msg
	return nil
}

// unpackBody reads what comes after the header.
func (m *Message) unpackBody(msg []byte) error {
	off, err := m.unpackQuestion(msg)
	if err != nil {
		return err
	}
	for s := range m.sect {
		sect := &m.sect[s]
		sect.off = off
		// The count is only a claim: nothing is allocated for it, and the loop stops at
		// the first record that is not there.
		sect.total = int(binary.BigEndian.Uint16(msg[6+2*s:]))
		for range sect.total {
			if off, err = m.checkRecord(msg, off, Section(s)); err != nil {
				return err
			}
		}
	}
	if off != len(msg) {
		return errTrailing
	}
	return nil
}

func (m *Message) unpackQuestion(msg []byte) (next int, err error) {
	switch binary.BigEndian.Uint16(msg[4:]) {
	case 0:
		return headerLen, nil
	case 1:
	default:
		return 0, errQuestions
	}
	var buf nameBuffer
	n, off, err := readName(msg, headerLen, len(msg), &buf)
	if err != nil {
		return 0, err
	}
	if len(msg)-off < 4 {
		return 0, errShort
	}
	m.HasQuestion = true
	m.Question = Question{
		Name:  Name{wire: string(buf[:n])},
		Type:  Type(binary.BigEndian.Uint16(msg[off:])),
		Class: Class(binary.BigEndian.Uint16(msg[off+2:])),
	}
	return off + 4, nil
}

// fixedPart is what comes between the name and the data of a record, and where the data is.
type fixedPart struct {
	typ      Type
	class    Class
	ttl      uint32
	off, end int // of the data
}

// readFixed reads the part of a record that begins at off, after its name.
func readFixed(msg []byte, off int) (fixedPart, error) {
	if len(msg)-off < recordFixedLen {
		return fixedPart{}, errShort
	}
	f := fixedPart{
		typ:   Type(binary.BigEndian.Uint16(msg[off:])),
		class: Class(binary.BigEndian.Uint16(msg[off+2:])),
		ttl:   binary.BigEndian.Uint32(msg[off+4:]),
		off:   off + recordFixedLen,
	}
	f.end = f.off + int(binary.BigEndian.Uint16(msg[off+8:]))
	if f.end > len(msg) {
		return fixedPart{}, errShort
	}
	return f, nil
}

// checkRecord checks the record at off and returns the offset of the next one.
func (m *Message) checkRecord(msg []byte, off int, s Section) (next int, err error) {
	if m.tsig != 0 { // RFC 8945, section 5.1: TSIG is the last record of the message
		return 0, errTSIGPlace
	}
	n, after, err := readName(msg, off, len(msg), nil)
	if err != nil {
		return 0, err
	}
	f, err := readFixed(msg, after)
	if err != nil {
		return 0, err
	}
	switch f.typ {
	case TypeOPT:
		return f.end, m.unpackOPT(msg, n, f, s)
	case TypeTSIG:
		if s != SectionAdditional {
			return 0, errTSIGPlace
		}
		m.tsig = off
		return f.end, nil
	default:
		m.sect[s].common++
		return f.end, checkData(msg, f.off, f.end, f.typ)
	}
}

// unpackOPT reads an OPT record whose name has nameLen bytes of labels.
func (m *Message) unpackOPT(msg []byte, nameLen int, f fixedPart, s Section) error {
	again := m.HasEDNS
	m.HasEDNS = true
	switch {
	case s != SectionAdditional:
		return errOPTPlace
	case again:
		return errOPTTwice
	case nameLen != 0:
		return errOPTName
	}
	// The TTL has the upper bits of the response code, the version and the flags.
	m.EDNS = EDNS{
		UDPSize: uint16(f.class),
		Version: uint8(f.ttl >> 16 & 0xff),
		DO:      f.ttl&bitDO != 0,
	}
	m.Header.RCode |= RCode(f.ttl >> 24 << 4)
	// The answer to a version that is not known is BADVERS, whatever its options look like.
	if m.EDNS.Version != 0 || f.off == f.end {
		return nil
	}
	options := Options(msg[f.off:f.end:f.end])
	if !options.valid() {
		return errOPTOptions
	}
	m.EDNS.Options = options
	return nil
}

// Len returns the number of records of a section, without OPT and TSIG.
func (m *Message) Len(s Section) int {
	if int(s) >= numSections {
		return 0
	}
	return m.sect[s].common
}

// Records goes through the records of a section, without OPT and TSIG, in order. The records
// are copies, and can be kept. Each one takes at most 1 KB more than in the message, for the
// names that came compressed: a caller that keeps the records of a message that it has not
// authenticated has to account for that.
func (m *Message) Records(s Section) iter.Seq[Record] {
	return func(yield func(Record) bool) {
		if int(s) >= numSections {
			return
		}
		off := m.sect[s].off
		for range m.sect[s].total {
			r, next, ok := m.record(off)
			if !ok {
				return
			}
			off = next
			if r.Type == TypeOPT || r.Type == TypeTSIG {
				continue
			}
			if !yield(r) {
				return
			}
		}
	}
}

// TSIG returns the TSIG record of the message and the offset where it begins, if it has one.
// What was signed is the message up to that offset, without the record in the count of the
// additional section (RFC 8945, section 4.3.2). Its data is not checked.
func (m *Message) TSIG() (r Record, off int, ok bool) {
	if m.tsig == 0 {
		return Record{}, 0, false
	}
	r, _, ok = m.record(m.tsig)
	return r, m.tsig, ok
}

// record returns the record at off, which Unpack has checked.
func (m *Message) record(off int) (r Record, next int, ok bool) {
	var buf nameBuffer
	n, off, err := readName(m.raw, off, len(m.raw), &buf)
	if err != nil {
		return Record{}, 0, false
	}
	f, err := readFixed(m.raw, off)
	if err != nil {
		return Record{}, 0, false
	}
	return Record{
		Name:  Name{wire: string(buf[:n])},
		Type:  f.typ,
		Class: f.class,
		TTL:   validTTL(f.ttl),
		Data:  expandData(m.raw, f.off, f.end, f.typ),
	}, f.end, true
}

// validTTL returns ttl, or zero when its first bit is set (RFC 2181, section 8).
func validTTL(ttl uint32) uint32 {
	if ttl > maxTTL {
		return 0
	}
	return ttl
}
