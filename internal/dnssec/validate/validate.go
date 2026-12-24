// Package validate checks the signatures and the proofs of DNSSEC (RFC 4035, section 5; RFC 5155,
// section 8; RFC 6840), as a resolver does. Nothing that the server does depends on it: it is to
// check, in tests, what the server signs and answers.
//
// It is made from the text of the RFCs, apart from the code that signs. It does not import
// internal/dnssec, and takes from internal/dns only names and records as they are in a message: the
// canonical form, the order of names, the key tag and the hash of NSEC3 are written again here. So
// a defect in one of them is not in both places.
//
// It is stricter than a resolver where a server has no reason to differ, such as in records that an
// answer has without need. It only knows the algorithm that the server signs with.
package validate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Validator checks what the servers of a zone say. It trusts the keys that it is given.
type Validator struct {
	Zone dns.Name
	Keys [][]byte // the data of the DNSKEY records
	Now  time.Time

	// algorithms has others than the one of the server, for the examples of the RFCs.
	algorithms map[byte]func(key, data, signature []byte) bool
}

// ErrBogus is in every error: what was checked is not proven.
var ErrBogus = errors.New("bogus")

func bogus(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBogus}, args...)...)
}

// name is the labels of a name, in lower case, from the first to the last, without the root.
type name []string

func lowerCase(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b | 0x20
	}
	return b
}

// readName reads the name that data begins with, which has no compression.
func readName(data []byte) (n name, size int, ok bool) {
	for {
		if size >= len(data) || size >= dns.MaxNameLen {
			return nil, 0, false
		}
		length := int(data[size])
		size++
		if length == 0 {
			return n, size, true
		}
		if length > dns.MaxLabelLen || size+length > len(data) {
			return nil, 0, false
		}
		label := []byte(string(data[size : size+length]))
		for i := range label {
			label[i] = lowerCase(label[i])
		}
		n = append(n, string(label))
		size += length
	}
}

func nameOf(d dns.Name) name {
	n, _, _ := readName(d.AppendWire(nil))
	return n
}

func (n name) wire() []byte {
	var b []byte
	for _, label := range n {
		b = append(append(b, byte(len(label)&0xff)), label...)
	}
	return append(b, 0)
}

func (n name) String() string { return fmt.Sprintf("%q", strings.Join(n, ".")+".") }

func (n name) equal(o name) bool { return slices.Equal(n, o) }

// within reports whether n is o or a name below it.
func (n name) within(o name) bool { return len(n) >= len(o) && n[len(n)-len(o):].equal(o) }

// last returns the name with only the last labels, as many as count.
func (n name) last(count int) name { return n[len(n)-count:] }

// wildcard returns the name of the wildcard right below n.
func (n name) wildcard() name { return append(name{"*"}, n...) }

// common returns the closest name that is above both or is one of them.
func (n name) common(o name) name {
	count := 0
	for count < len(n) && count < len(o) && n[len(n)-1-count] == o[len(o)-1-count] {
		count++
	}
	return n.last(count)
}

// compare returns the canonical order (RFC 4034, section 6.1).
func (n name) compare(o name) int {
	common := len(n.common(o))
	switch {
	case common == len(n) && common == len(o):
		return 0
	case common == len(n):
		return -1
	case common == len(o):
		return 1
	}
	return strings.Compare(n[len(n)-1-common], o[len(o)-1-common]) // by bytes
}

// set is a set of records with its signatures.
type set struct {
	owner      name
	typ        dns.Type
	ttl        uint32
	data       [][]byte
	signatures []signature
	used       bool
}

func (s *set) String() string { return s.owner.String() + " " + s.typ.String() }

// signature is the data of an RRSIG record (RFC 4034, section 3.1).
type signature struct {
	recordTTL             uint32 // of the RRSIG record itself
	head                  []byte // all that comes before the name of the signer
	algorithm             byte
	labels                int
	ttl                   uint32
	expiration, inception uint32
	tag                   uint16
	signer                name
	value                 []byte
}

// newSets puts the records of a section together in sets, in the order of the first record of each.
func newSets(records []dns.Record) ([]*set, error) {
	var sets []*set
	index := map[string]*set{}
	key := func(n name, t dns.Type) string { return t.String() + " " + string(n.wire()) }
	for _, r := range records {
		if r.Class != dns.ClassIN {
			return nil, bogus("%s %s has class %s", r.Name, r.Type, r.Class)
		}
		if r.Type == dns.TypeRRSIG {
			continue
		}
		n := nameOf(r.Name)
		s := index[key(n, r.Type)]
		if s == nil {
			s = &set{owner: n, typ: r.Type, ttl: r.TTL}
			index[key(n, r.Type)] = s
			sets = append(sets, s)
		}
		if s.ttl != r.TTL {
			return nil, bogus("%s has records with different TTLs", s)
		}
		s.data = append(s.data, r.Data)
	}
	for _, r := range records {
		if r.Type != dns.TypeRRSIG {
			continue
		}
		if len(r.Data) < 18 {
			return nil, bogus("%s has a cut RRSIG", r.Name)
		}
		signer, size, ok := readName(r.Data[18:])
		if !ok {
			return nil, bogus("%s has an RRSIG without a signer", r.Name)
		}
		covered := dns.Type(binary.BigEndian.Uint16(r.Data))
		s := index[key(nameOf(r.Name), covered)]
		if s == nil {
			return nil, bogus("%s has a signature of %s records that are not there", r.Name, covered)
		}
		s.signatures = append(s.signatures, signature{
			recordTTL:  r.TTL,
			head:       r.Data[:18],
			algorithm:  r.Data[2],
			labels:     int(r.Data[3]),
			ttl:        binary.BigEndian.Uint32(r.Data[4:]),
			expiration: binary.BigEndian.Uint32(r.Data[8:]),
			inception:  binary.BigEndian.Uint32(r.Data[12:]),
			tag:        binary.BigEndian.Uint16(r.Data[16:]),
			signer:     signer,
			value:      r.Data[18+size:],
		})
	}
	return sets, nil
}

// verify checks a set. One good signature is enough (RFC 6840, section 5.4). When the records come
// from a wildcard, encloser is the name that the wildcard is right below.
func (v *Validator) verify(s *set) (encloser name, expanded bool, err error) {
	s.used = true
	err = bogus("%s has no signature", s)
	for i := range s.signatures {
		if encloser, expanded, err = v.verifyOne(s, &s.signatures[i]); err == nil {
			return encloser, expanded, nil
		}
	}
	return nil, false, err
}

// verifyOne checks a set with one signature (RFC 4035, section 5.3).
func (v *Validator) verifyOne(s *set, sig *signature) (encloser name, expanded bool, err error) {
	zone, now := nameOf(v.Zone), uint32(v.Now.Unix()&0xffffffff)
	labels := len(s.owner)
	if labels > 0 && s.owner[0] == "*" {
		labels--
	}
	switch {
	case !s.owner.within(zone):
		return nil, false, bogus("%s is not in the zone", s)
	case !sig.signer.equal(zone):
		return nil, false, bogus("%s: signed by %s, which is not the zone", s, sig.signer)
	case sig.labels > labels || sig.labels < labels && sig.labels < len(zone):
		return nil, false, bogus("%s: the signature says %d labels", s, sig.labels)
	case sig.recordTTL != s.ttl:
		return nil, false, bogus("%s: the TTL of the RRSIG is not the one of the set", s)
	case s.ttl > sig.ttl:
		return nil, false, bogus("%s: the TTL is above the one that was signed", s)
	// Serial number arithmetic (RFC 1982): half of the numbers are after each one.
	case now-sig.inception >= 1<<31:
		return nil, false, bogus("%s: the signature is not good yet", s)
	case sig.expiration-now >= 1<<31:
		return nil, false, bogus("%s: the signature has expired", s)
	}

	owner := s.owner
	if expanded = sig.labels < labels; expanded {
		encloser = owner.last(sig.labels)
		owner = encloser.wildcard()
	}
	signed := append([]byte(string(sig.head)), sig.signer.wire()...)
	var forms []string
	for _, data := range s.data {
		form, ok := canonicalData(s.typ, data)
		if !ok {
			return nil, false, bogus("%s has data that does not fit the type", s)
		}
		forms = append(forms, string(form))
	}
	slices.Sort(forms)
	for i, form := range forms {
		if i > 0 && form == forms[i-1] {
			return nil, false, bogus("%s has the same record twice", s)
		}
		signed = append(signed, owner.wire()...)
		signed = binary.BigEndian.AppendUint16(signed, uint16(s.typ))
		signed = append(signed, 0, 1) // IN
		signed = binary.BigEndian.AppendUint32(signed, sig.ttl)
		signed = binary.BigEndian.AppendUint16(signed, uint16(len(form)&0xffff))
		signed = append(signed, form...)
	}

	err = bogus("%s: no key of the zone has tag %d and algorithm %d", s, sig.tag, sig.algorithm)
	for _, key := range v.Keys {
		if !signsZone(key) || key[3] != sig.algorithm || tagOf(key) != sig.tag {
			continue
		}
		if v.check(sig.algorithm, key[4:], signed, sig.value) {
			return encloser, expanded, nil
		}
		err = bogus("%s: the signature does not match", s)
	}
	return nil, false, err
}

// signsZone reports whether a DNSKEY record is of a key of a zone (RFC 4034, section 2.1), and not
// revoked (RFC 5011, section 2.1).
func signsZone(key []byte) bool {
	return len(key) > 4 && key[0]&1 != 0 && key[1]&0x80 == 0 && key[2] == 3
}

// tagOf is the key tag (RFC 4034, appendix B), as a sum of numbers of 16 bits.
func tagOf(key []byte) uint16 {
	sum := uint64(0)
	for len(key) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(key))
		key = key[2:]
	}
	if len(key) == 1 {
		sum += uint64(key[0]) * 256
	}
	return uint16((sum + sum/65536) % 65536)
}

func (v *Validator) check(algorithm byte, key, data, signature []byte) bool {
	if f := v.algorithms[algorithm]; f != nil {
		return f(key, data, signature)
	}
	switch algorithm {
	case 8, 10: // RSASHA256 / RSASHA512 (RFC 5702)
		pub, ok := parseRSAPub(key)
		if !ok {
			return false
		}
		if algorithm == 10 {
			h := sha512.Sum512(data)
			return rsa.VerifyPKCS1v15(pub, crypto.SHA512, h[:], signature) == nil
		}
		h := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], signature) == nil
	case 13: // ECDSAP256SHA256 (RFC 6605)
		if len(key) != 64 || len(signature) != 64 {
			return false
		}
		public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, key...))
		if err != nil {
			return false
		}
		digest := sha256.Sum256(data)
		return ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	case 14: // ECDSAP384SHA384 (RFC 6605)
		if len(key) != 96 || len(signature) != 96 {
			return false
		}
		public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), append([]byte{4}, key...))
		if err != nil {
			return false
		}
		digest := sha512.Sum384(data)
		return ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:]))
	case 15: // ED25519 (RFC 8080)
		if len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(key), data, signature)
	case 16: // ED448 (RFC 8080)
		if len(key) != ed448.PublicKeySize || len(signature) != ed448.SignatureSize {
			return false
		}
		return ed448.Verify(ed448.PublicKey(key), data, signature, "")
	default:
		return false
	}
}

func parseRSAPub(key []byte) (*rsa.PublicKey, bool) {
	if len(key) < 4 {
		return nil, false
	}
	var expLen, off int
	if key[0] != 0 {
		expLen = int(key[0])
		off = 1
	} else {
		expLen = int(binary.BigEndian.Uint16(key[1:3]))
		off = 3
		if expLen < 256 {
			return nil, false
		}
	}
	if expLen == 0 || expLen > 4 || off+expLen >= len(key) {
		return nil, false
	}
	var e int
	for _, b := range key[off : off+expLen] {
		e = (e << 8) | int(b)
	}
	if e < 3 || e%2 == 0 {
		return nil, false
	}
	n := new(big.Int).SetBytes(key[off+expLen:])
	if n.BitLen() < 2048 || n.BitLen() > 4096 {
		return nil, false
	}
	return &rsa.PublicKey{N: n, E: e}, true
}

// namesIn says where the names that go in lower case are in the data of the types of RFC 4034,
// section 6.2, as RFC 6840, section 5.1, corrects it: after some bytes and some strings, one after
// the other. A6 is not here.
var namesIn = map[dns.Type]struct{ bytes, strings, names int }{
	dns.TypeNS: {0, 0, 1}, dns.TypeMD: {0, 0, 1}, dns.TypeMF: {0, 0, 1}, dns.TypeCNAME: {0, 0, 1},
	dns.TypeMB: {0, 0, 1}, dns.TypeMG: {0, 0, 1}, dns.TypeMR: {0, 0, 1}, dns.TypePTR: {0, 0, 1},
	dns.TypeDNAME: {0, 0, 1}, dns.TypeNXT: {0, 0, 1},
	dns.TypeSOA: {0, 0, 2}, dns.TypeMINFO: {0, 0, 2}, dns.TypeRP: {0, 0, 2},
	dns.TypeMX: {2, 0, 1}, dns.TypeAFSDB: {2, 0, 1}, dns.TypeRT: {2, 0, 1}, 36: {2, 0, 1}, // KX
	dns.TypePX: {2, 0, 2}, dns.TypeSRV: {6, 0, 1}, dns.TypeNAPTR: {4, 3, 1},
	dns.TypeSIG: {18, 0, 1}, dns.TypeRRSIG: {18, 0, 1},
}

func canonicalData(t dns.Type, data []byte) ([]byte, bool) {
	where, ok := namesIn[t]
	if !ok {
		return data, true
	}
	at := where.bytes
	for range where.strings {
		if at >= len(data) {
			return nil, false
		}
		at += 1 + int(data[at])
	}
	if at > len(data) {
		return nil, false
	}
	form := append([]byte{}, data[:at]...)
	for range where.names {
		n, size, ok := readName(data[at:])
		if !ok {
			return nil, false
		}
		form = append(form, n.wire()...)
		at += size
	}
	return append(form, data[at:]...), true
}

// TrustedKeys returns the keys of a zone, from its DNSKEY records with their signatures, for a
// Validator. ds is the data of the DS records that the zone above has. One of them, with
// SHA-256 (type 2) or SHA-384 (type 4), has to lead to a key that signs all the others (RFC 4035, section 5.2).
func TrustedKeys(zone dns.Name, ds [][]byte, records []dns.Record, now time.Time) ([][]byte, error) {
	sets, err := newSets(records)
	if err != nil {
		return nil, err
	}
	if len(sets) != 1 || sets[0].typ != dns.TypeDNSKEY || !sets[0].owner.equal(nameOf(zone)) {
		return nil, bogus("the records are not the DNSKEY ones of %s", zone)
	}
	for _, d := range ds {
		for _, key := range sets[0].data {
			if len(d) < 4 || !signsZone(key) || binary.BigEndian.Uint16(d) != tagOf(key) || d[2] != key[3] {
				continue
			}
			wire := append(nameOf(zone).wire(), key...)
			var matched bool
			switch d[3] {
			case 2:
				if len(d) == 4+sha256.Size {
					digest := sha256.Sum256(wire)
					matched = string(digest[:]) == string(d[4:])
				}
			case 4:
				if len(d) == 4+sha512.Size384 {
					digest := sha512.Sum384(wire)
					matched = string(digest[:]) == string(d[4:])
				}
			}
			if !matched {
				continue
			}
			v := Validator{Zone: zone, Keys: [][]byte{key}, Now: now}
			if _, _, err := v.verify(sets[0]); err == nil {
				return sets[0].data, nil
			}
		}
	}
	return nil, bogus("no DS record leads to a key that signs the DNSKEY records of %s", zone)
}
