package validate

import (
	"crypto/sha1" //nolint:gosec // the only hash that NSEC3 has (RFC 5155, section 11)
	"encoding/base32"
	"encoding/binary"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// maxIterations is the most that is computed: RFC 9276, section 3.2, lets who checks refuse more
// than it wants to.
const maxIterations = 150

// typeSet has the bit maps of types of an NSEC or NSEC3 record.
type typeSet []byte

func (s typeSet) has(t dns.Type) bool {
	for rest := s; len(rest) >= 2; {
		window, size := int(rest[0]), int(rest[1])
		if len(rest) < 2+size {
			return false
		}
		if window == int(t>>8) {
			at := int(t) % 256 / 8
			return at < size && rest[2+at]&(0x80>>(int(t)%8)) != 0
		}
		rest = rest[2+size:]
	}
	return false
}

// cut reports whether the record is an "ancestor delegation" one (RFC 6840, section 4.1): it says
// nothing of what is at the name, but for DS, nor of what is below.
func (s typeSet) cut() bool { return s.has(dns.TypeNS) && !s.has(dns.TypeSOA) }

// hides reports whether the record cannot prove anything about the names below its own.
func (s typeSet) hides() bool { return s.cut() || s.has(dns.TypeDNAME) }

// lacks checks that the record, which is of the name asked for or of the wildcard that covers it,
// proves that there are no records of type t (RFC 4035, section 5.4; RFC 5155, sections 8.5 to 8.7;
// RFC 6840, sections 4.1 and 4.3).
func (s typeSet) lacks(t dns.Type, atTop bool) error {
	switch {
	case s.has(t):
		return bogus("the proof says that there are %s records", t)
	case s.has(dns.TypeCNAME):
		return bogus("the proof says that the name is an alias")
	case s.cut() && t != dns.TypeDS:
		return bogus("the proof is of the zone above a delegation")
	case t == dns.TypeDS && s.has(dns.TypeSOA) && !atTop:
		return bogus("the proof that there is no DS is of the zone below")
	}
	return nil
}

// denial is what the NSEC or the NSEC3 records of an answer prove.
type denial interface {
	// noName proves that the name does not exist, and returns the closest one above it that does.
	noName(n name) (encloser name, err error)
	// noCloser proves that no name between n and a wildcard right below encloser exists, nor n.
	noCloser(n, encloser name) error
	// noType proves that a name exists without records of that type.
	noType(n name, t dns.Type) error
	// noDS proves that a delegation exists, or may, and has no DS records.
	noDS(n name) error
}

// newDenial reads the records that prove something, whose signatures were checked.
func newDenial(zone name, sets []*set) (denial, error) {
	var plain nsecs
	var hashed *nsec3s
	for _, s := range sets {
		if s.typ != dns.TypeNSEC && s.typ != dns.TypeNSEC3 {
			continue
		}
		if len(s.data) != 1 {
			return nil, bogus("%s has more than one record", s)
		}
		data := s.data[0]
		if err := dns.ValidateData(s.typ, data); err != nil {
			return nil, bogus("%s: %v", s, err)
		}
		if s.typ == dns.TypeNSEC {
			next, size, _ := readName(data)
			if !next.within(zone) {
				return nil, bogus("%s leads out of the zone", s)
			}
			plain = append(plain, nsec{s.owner, next, data[size:]})
			continue
		}
		if hashed == nil {
			hashed = &nsec3s{zone: zone}
		}
		if err := hashed.add(s, data); err != nil {
			return nil, err
		}
	}
	switch {
	case hashed == nil && plain == nil:
		return nil, bogus("there is no proof: no NSEC nor NSEC3 records")
	case plain == nil:
		return hashed, nil
	case hashed == nil:
		return noNSEC3{plain, zone}, nil
	default:
		return nil, bogus("there are NSEC and NSEC3 records together")
	}
}

type nsec struct {
	owner, next name
	types       typeSet
}

type nsecs []nsec

// noNSEC3 is the proof with NSEC records.
type noNSEC3 struct {
	nsecs
	zone name
}

// covering returns the record whose names the name n is between, or nil.
func (p noNSEC3) covering(n name) *nsec {
	for i := range p.nsecs {
		r := &p.nsecs[i]
		if r.owner.compare(n) < 0 && (n.compare(r.next) < 0 || r.next.equal(p.zone)) {
			return r
		}
	}
	return nil
}

func (p noNSEC3) noName(n name) (name, error) {
	r := p.covering(n)
	switch {
	case r == nil:
		return nil, bogus("no NSEC record covers %s", n)
	case r.next.within(n):
		return nil, bogus("%s exists, because %s is below it", n, r.next)
	case n.within(r.owner) && r.types.hides():
		return nil, bogus("the NSEC record of %s does not tell what is below it", r.owner)
	}
	encloser, other := n.common(r.owner), n.common(r.next)
	if len(other) > len(encloser) {
		encloser = other
	}
	return encloser, nil
}

func (p noNSEC3) noCloser(n, encloser name) error {
	closest, err := p.noName(n)
	if err == nil && !closest.equal(encloser) {
		return bogus("the wildcard below %s does not cover %s, because %s exists", encloser, n, closest)
	}
	return err
}

func (p noNSEC3) noType(n name, t dns.Type) error {
	for _, r := range p.nsecs {
		if r.owner.equal(n) {
			return r.types.lacks(t, n.equal(p.zone))
		}
	}
	if r := p.covering(n); r != nil && r.next.within(n) && (!n.within(r.owner) || !r.types.hides()) {
		return nil // it is only the parent of the next one
	}
	return bogus("no NSEC record is of %s", n)
}

func (p noNSEC3) noDS(n name) error {
	for _, r := range p.nsecs {
		if r.owner.equal(n) {
			return unsigned(r.types)
		}
	}
	return bogus("no NSEC record is of the delegation %s", n)
}

// unsigned checks that a record is of a delegation without DS (RFC 5155, section 8.9; RFC 6840,
// section 4.4).
func unsigned(s typeSet) error {
	if !s.cut() || s.has(dns.TypeDS) {
		return bogus("the proof is not of a delegation without DS")
	}
	return nil
}

type nsec3 struct {
	hash, next string // of 20 bytes
	optOut     bool
	types      typeSet
}

// nsec3s is the proof with NSEC3 records, all of them with the same settings (RFC 5155, section 8.2).
type nsec3s struct {
	zone    name
	records []nsec3
	params  string // iterations and salt, as in the records
}

var hashText = base32.HexEncoding.WithPadding(base32.NoPadding)

// add reads a record whose data has the form of its type.
func (p *nsec3s) add(s *set, data []byte) error {
	if len(s.owner) != len(p.zone)+1 || !s.owner.within(p.zone) {
		return bogus("%s is not right below the zone", s)
	}
	hash, err := hashText.DecodeString(strings.ToUpper(s.owner[0]))
	if err != nil || len(hash) != sha1.Size {
		return bogus("%s: the name is not a hash", s)
	}
	saltEnd := 5 + int(data[4])
	params := string(data[2:saltEnd])
	switch {
	case data[0] != 1 || data[1] > 1:
		return bogus("%s has an unknown hash or unknown flags", s)
	case binary.BigEndian.Uint16(data[2:]) > maxIterations:
		return bogus("%s has too many iterations", s)
	case len(p.records) > 0 && p.params != params:
		return bogus("%s has other settings than the others", s)
	}
	p.params = params
	nextEnd := saltEnd + 1 + sha1.Size
	p.records = append(p.records, nsec3{
		hash: string(hash), next: string(data[saltEnd+1 : nextEnd]), optOut: data[1] == 1, types: data[nextEnd:],
	})
	return nil
}

// hash is the one of RFC 5155, section 5: IH(0) = H(x || salt), IH(k) = H(IH(k-1) || salt).
func (p *nsec3s) hash(n name) string {
	salt, iterations := p.params[3:], int(p.params[0])<<8|int(p.params[1])
	x := string(n.wire())
	for range iterations + 1 {
		h := sha1.Sum([]byte(x + salt)) //nolint:gosec // see the import
		x = string(h[:])
	}
	return x
}

func (p *nsec3s) matching(n name) *nsec3 {
	h := p.hash(n)
	for i := range p.records {
		if p.records[i].hash == h {
			return &p.records[i]
		}
	}
	return nil
}

func (p *nsec3s) covering(n name) *nsec3 {
	h := p.hash(n)
	for i := range p.records {
		r := &p.records[i]
		if r.hash < r.next {
			if r.hash < h && h < r.next {
				return r
			}
		} else if h != r.hash && (h > r.hash || h < r.next) { // the last one of the chain, or the only one
			return r
		}
	}
	return nil
}

// enclose finds the closest encloser of n (RFC 5155, section 8.3), and the record that covers the
// name one label longer.
func (p *nsec3s) enclose(n name) (encloser name, closer *nsec3, err error) {
	for count := len(n) - 1; count >= len(p.zone); count-- {
		r := p.matching(n.last(count))
		if r == nil {
			continue
		}
		if closer = p.covering(n.last(count + 1)); closer == nil {
			return nil, nil, bogus("%s exists, and no NSEC3 record covers %s", n.last(count), n.last(count+1))
		}
		if r.types.hides() {
			return nil, nil, bogus("the NSEC3 record of %s does not tell what is below it", n.last(count))
		}
		return n.last(count), closer, nil
	}
	return nil, nil, bogus("no NSEC3 record is of a name above %s", n)
}

func (p *nsec3s) noName(n name) (name, error) {
	if p.matching(n) != nil {
		return nil, bogus("%s exists", n)
	}
	encloser, _, err := p.enclose(n)
	return encloser, err
}

func (p *nsec3s) noCloser(n, encloser name) error {
	if p.covering(n.last(len(encloser)+1)) == nil {
		return bogus("no NSEC3 record covers %s", n.last(len(encloser)+1))
	}
	return nil
}

func (p *nsec3s) noType(n name, t dns.Type) error {
	r := p.matching(n)
	if r == nil {
		if t == dns.TypeDS {
			return p.optedOut(n)
		}
		return bogus("no NSEC3 record is of %s", n)
	}
	return r.types.lacks(t, n.equal(p.zone))
}

func (p *nsec3s) noDS(n name) error {
	if r := p.matching(n); r != nil {
		return unsigned(r.types)
	}
	return p.optedOut(n)
}

// optedOut proves that there may be a delegation that the zone says nothing about (RFC 5155,
// sections 8.6 and 8.9).
func (p *nsec3s) optedOut(n name) error {
	_, closer, err := p.enclose(n)
	if err == nil && !closer.optOut {
		return bogus("no NSEC3 record is of %s, and the one that covers it does not let it be left out", n)
	}
	return err
}
