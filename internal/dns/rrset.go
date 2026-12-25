package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"iter"
	"slices"
	"strconv"
)

const (
	// MaxRRsetLen is the largest length of a set of records (specs/005): of its records as
	// they are in a message, with their names, uncompressed. So a set always fits a message
	// over TCP, with its signature.
	MaxRRsetLen = 32 << 10
	// MaxTTL is the largest TTL (RFC 2181, section 8).
	MaxTTL = maxTTL
)

// Errors of NewRRset that are of the set and not of one record. Their text is for the user of
// the API.
var (
	ErrRRsetEmpty  = errors.New("the set has no records")
	ErrRRsetLen    = errors.New("the set of records is longer than 32 KB")
	ErrRRsetType   = errors.New("the type is not of records that a zone has")
	ErrRRsetSingle = errors.New("a name has at most one record of this type")
	ErrTTL         = errors.New("the TTL must be from 0 to 2147483647")
)

// RecordError says which record of a set is wrong.
type RecordError struct {
	Index int // from zero, in the list given
	// Err is a *DataError or, when the record is the same as a previous one, a
	// *DuplicateError.
	Err error
}

// The number in the text begins at 1.
func (e *RecordError) Error() string {
	return "record " + strconv.Itoa(e.Index+1) + ": " + e.Err.Error()
}

// Unwrap returns the reason.
func (e *RecordError) Unwrap() error { return e.Err }

// DuplicateError means that a record is the same as another one of the set: names in the data
// of the types of RFC 4034, section 6.2, are the same in any case.
type DuplicateError struct {
	Index int // of the other record, from zero
}

func (e *DuplicateError) Error() string { return "the same as record " + strconv.Itoa(e.Index+1) }

// RRset is a set of records of class IN with the same name, type and TTL (RFC 2181, section 5).
// Use NewRRset or ParseRRset to make one. Its data cannot be changed afterwards, so copies of a
// set may share it, in any goroutine.
//
// The fields are to be read, not changed: what NewRRset checked is true only of the three of
// them together with the data. The one change that has a use is the name, and WithName makes it.
type RRset struct {
	Name Name
	Type Type
	TTL  uint32
	// data has the data of each record, as in Record.Data, in the canonical order of DNSSEC
	// (RFC 4034, section 6.3). So the same records always make the same set, whatever the
	// order in which they came. It never leaves the package: who gets it could change it.
	data [][]byte
	// nameID is an optional dense domain ID within a Zone for O(1) Builder compression (F16).
	nameID uint32
}

// NewRRset makes a set of records, checking all of it: the data of each one, as in
// ValidateData; duplicates; its length; the TTL; and that there is a single record for CNAME
// and SOA (RFC 1034, section 3.6.2; RFC 2181, section 6.1). It accepts any type that a zone may
// have: the ones that users can edit are told by Type.Editable.
//
// The error of a record is a *RecordError. The set has its own copy of data.
func NewRRset(name Name, t Type, ttl uint32, data [][]byte) (RRset, error) {
	if err := checkRRset(t, ttl, len(data)); err != nil {
		return RRset{}, err
	}
	size, dataSize := 0, 0
	for _, d := range data {
		dataSize += len(d)
		if size += recordLen(name, d); size > MaxRRsetLen {
			return RRset{}, ErrRRsetLen
		}
	}
	records := make([]canonicalRecord, len(data))
	own := make([]byte, 0, dataSize) // of all the records
	for i, d := range data {
		start := len(own)
		own = append(own, d...)
		// What is checked is what the set keeps. Without room after it, an append to one record
		// never writes on the next one.
		d = own[start:len(own):len(own)]
		if err := ValidateData(t, d); err != nil {
			return RRset{}, &RecordError{Index: i, Err: err}
		}
		records[i] = canonicalRecord{i, d, AppendCanonicalData(nil, t, d)}
	}
	slices.SortStableFunc(records, compareRecords)
	s := RRset{Name: name, Type: t, TTL: ttl, data: make([][]byte, len(data))}
	for i, r := range records {
		if i > 0 && compareRecords(records[i-1], r) == 0 {
			return RRset{}, &RecordError{Index: r.index, Err: &DuplicateError{Index: records[i-1].index}}
		}
		s.data[i] = r.data
	}
	return s, nil
}

// ParseRRset makes a set from the text of the data of each record, read as in ParseData, with
// the same checks as NewRRset.
func ParseRRset(name Name, t Type, ttl uint32, texts []string, origin Name) (RRset, error) {
	if err := checkRRset(t, ttl, len(texts)); err != nil {
		return RRset{}, err
	}
	var data [][]byte
	size := 0
	for i, text := range texts {
		d, err := ParseData(t, text, origin)
		if err != nil {
			return RRset{}, &RecordError{Index: i, Err: err}
		}
		// Checked here too, so that a long list is not read to the end.
		if size += recordLen(name, d); size > MaxRRsetLen {
			return RRset{}, ErrRRsetLen
		}
		data = append(data, d)
	}
	return NewRRset(name, t, ttl, data)
}

func checkRRset(t Type, ttl uint32, count int) error {
	switch {
	case isMeta(t):
		return ErrRRsetType
	case ttl > MaxTTL:
		return ErrTTL
	case count == 0:
		return ErrRRsetEmpty
	case count > 1 && (t == TypeCNAME || t == TypeSOA || t == TypeDNAME):
		return ErrRRsetSingle
	default:
		return nil
	}
}

// WithName returns the same records with another name, sharing the data: the one of the question,
// to answer from a wildcard or to repeat its letters. The result is for a message only. A longer
// name takes it past MaxRRsetLen, and a signature is made of the set as it is in the zone (RFC
// 4035, section 5.3.2).
func (s *RRset) WithName(name Name) RRset {
	id := uint32(0)
	if name.wire == s.Name.wire {
		id = s.nameID
	}
	return RRset{Name: name, Type: s.Type, TTL: s.TTL, data: s.data, nameID: id}
}

func recordLen(name Name, data []byte) int { return name.Len() + recordFixedLen + len(data) }

// Len returns the number of records in the set.
func (s *RRset) Len() int { return len(s.data) }

// AddToShuffled adds the records of the set to a section of the message in b in a
// pseudo-random order derived from seed, without heap allocations for sets up to 32 records
// (falling back to a cyclic rotation for larger sets). Used for A, AAAA and NS round-robin
// load distribution (specs/005, F8).
func (s *RRset) AddToShuffled(b *Builder, section Section, seed uint64) error {
	n := len(s.data)
	if n <= 1 {
		return s.AddTo(b, section)
	}
	first, owner := b.pos, 0
	if n <= 32 {
		var order [32]int
		for i := range n {
			order[i] = i
		}
		x := seed
		if x == 0 {
			x = 0x9e3779b97f4a7c15
		}
		for i := n - 1; i > 0; i-- {
			// xorshift64*
			x ^= x >> 12
			x ^= x << 25
			x ^= x >> 27
			j := int(((x * 0x2545f4914f6cdd1d) % uint64(i+1)) & 0x1f)
			order[i], order[j] = order[j], order[i]
		}
		for _, idx := range order[:n] {
			if err := b.addRecord(section, s.record(s.data[idx]), owner, s.nameID); err != nil {
				return err
			}
			owner = first
		}
		return nil
	}
	start := int((seed % uint64(n)) & 0x7fffffff)
	for i := range n {
		if err := b.addRecord(section, s.record(s.data[(start+i)%n]), owner, s.nameID); err != nil {
			return err
		}
		owner = first
	}
	return nil
}

// AddTo adds the records of the set to a section of the message in b, in order and without
// allocating. It stops at the first one that Builder.AddRecord refuses and returns that error:
// the ones before stay in the message, unless the caller uses Builder.Mark and Rollback.
//
// It writes the same bytes as AddRecord, or fewer. The other records have a pointer to the name of
// the first one, however many names the message has, or the same pointer as it. Only past the first
// 16 KB of the message, which is as far as a pointer reaches, is a name that the message does not
// have whole written again in each record, with as much compression as AddRecord finds.
func (s *RRset) AddTo(b *Builder, section Section) error {
	first, owner := b.pos, 0
	for _, d := range s.data {
		if err := b.addRecord(section, s.record(d), owner, s.nameID); err != nil {
			return err
		}
		owner = first
	}
	return nil
}

// fits reports whether AddTo has room for the whole set, without writing it. It is for sets whose
// data has no name that a message compresses, as the ones of the additional section.
func (s *RRset) fits(b *Builder) bool {
	n, data := len(s.data), 0
	if isAddress(s.Type) && n > 0 {
		data = n * len(s.data[0]) // there may be many sets of many addresses
	} else {
		data = s.dataLen()
	}
	// The name may take less in the records after the first one.
	size := func(first, others int) int { return first + (n-1)*others + n*recordFixedLen + data }
	whole := s.Name.Len()
	pointer := min(whole, 2)
	switch free := b.free(); {
	case size(whole, whole) <= free: // as nearly always
		return true
	case size(pointer, pointer) > free:
		return false
	}
	start := b.pos
	if !putName(b, s.Name.wire, true) {
		return false
	}
	name := b.pos - start
	b.cut(start)
	if start <= maxPointer {
		return size(name, pointer) <= b.free()
	}
	return size(name, name) <= b.free()
}

func (s *RRset) record(data []byte) Record {
	return Record{Name: s.Name, Type: s.Type, Class: ClassIN, TTL: s.TTL, Data: data}
}

// Records goes through the records of the set. The data of each one is a copy, which the caller
// may keep and change; to write a message, AddTo makes none.
func (s *RRset) Records() iter.Seq[Record] {
	return func(yield func(Record) bool) {
		for _, d := range s.data {
			if !yield(s.record(bytes.Clone(d))) {
				return
			}
		}
	}
}

// DataTarget returns the name that the data of an NS, CNAME, PTR, MX, SRV, SVCB or HTTPS record
// leads to: its addresses may go in the additional section. It returns false for other types,
// and for data that ValidateData would refuse because of that name.
func DataTarget(t Type, data []byte) (Name, bool) {
	prefix, ok := targetPrefix(t)
	if !ok || len(data) < prefix {
		return Name{}, false
	}
	var buf [MaxNameLen]byte // what is checked is what goes in the name
	size := copy(buf[:], data[prefix:])
	n, ok := plainName(buf[:size])
	return Name{wire: string(buf[:n])}, ok
}

// targetPrefix returns where the name that DataTarget returns begins in the data, or false for a
// type that has none.
func targetPrefix(t Type) (prefix int, ok bool) {
	switch t {
	case TypeNS, TypeCNAME, TypePTR:
		return 0, true
	case TypeMX, TypeSVCB, TypeHTTPS:
		return 2, true
	case TypeSRV:
		return 6, true
	default:
		return 0, false
	}
}

// SOA is the data of a SOA record (RFC 1035, section 3.3.13).
type SOA struct {
	MName, RName                            Name
	Serial, Refresh, Retry, Expire, Minimum uint32
}

// ReadSOA reads the data of a SOA record. The error is a *DataError.
func ReadSOA(data []byte) (SOA, error) {
	data = bytes.Clone(data)
	if err := ValidateData(TypeSOA, data); err != nil {
		return SOA{}, err
	}
	var s SOA
	for _, name := range []*Name{&s.MName, &s.RName} {
		n, _ := plainName(data)
		*name = Name{wire: string(data[:n])}
		data = data[n+1:]
	}
	for i, v := range []*uint32{&s.Serial, &s.Refresh, &s.Retry, &s.Expire, &s.Minimum} {
		*v = binary.BigEndian.Uint32(data[4*i:])
	}
	return s, nil
}

// AppendData appends to dst the data of the SOA record, as in Record.Data.
func (s *SOA) AppendData(dst []byte) []byte {
	dst = s.RName.AppendWire(s.MName.AppendWire(dst))
	for _, v := range []uint32{s.Serial, s.Refresh, s.Retry, s.Expire, s.Minimum} {
		dst = binary.BigEndian.AppendUint32(dst, v)
	}
	return dst
}
