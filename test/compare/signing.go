package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: NSEC3 has no other hash (RFC 5155, section 11)
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What follows is the part of DNSSEC that the validation needs to make good zones wrong in one point and right in
// all the others, and to read the proofs that the server sends: it is written apart from internal/dnssec, from
// RFC 4034 and RFC 5155.

const (
	typeRRSIG      = 46
	typeNSEC       = 47
	typeDNSKEY     = 48
	typeNSEC3      = 50
	typeNSEC3PARAM = 51
	typeNothing    = 65399 // no name has it

	algorithmP256 = 13
	digestSHA256  = 2
	// The places in the data of an RRSIG record (RFC 4034, section 3.1).
	rrsigExpiration = 8
	rrsigInception  = 12
	rrsigTag        = 16
	rrsigSigner     = 18
)

// signingKey is a key of a zone, with its private part.
type signingKey struct {
	zone    []byte // the name
	dnskey  []byte // the data of the record
	private *ecdsa.PrivateKey
}

func newSigningKey(zoneName string, dnskey, secret []byte) (signingKey, error) {
	name, err := packName(zoneName)
	if err != nil {
		return signingKey{}, err
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), secret)
	if err != nil {
		return signingKey{}, err
	}
	return signingKey{zone: name, dnskey: dnskey, private: private}, nil
}

func (k *signingKey) tag() uint16 { return keyTag(k.dnskey) }

// keyTag returns the key tag of the data of a DNSKEY record (RFC 4034, appendix B).
func keyTag(dnskey []byte) uint16 {
	sum := uint32(0)
	for i, b := range dnskey {
		if i%2 == 0 {
			sum += uint32(b) << 8
		} else {
			sum += uint32(b)
		}
	}
	sum += sum >> 16
	return uint16(sum & 0xffff)
}

// dsOf returns the data of the DS record of a key (RFC 4509).
func dsOf(zone, dnskey []byte) []byte {
	digest := sha256.Sum256(append(lowerASCII(zone), dnskey...))
	return append(binary.BigEndian.AppendUint16(nil, keyTag(dnskey)), append([]byte{algorithmP256, digestSHA256}, digest[:]...)...)
}

// labels returns the labels of a name, without the root one.
func labels(name []byte) (all [][]byte) {
	for len(name) > 1 {
		n := 1 + int(name[0])
		all, name = append(all, name[:n]), name[n:]
	}
	return all
}

// parentOf returns a name without its first label.
func parentOf(name []byte) []byte { return name[1+int(name[0]):] }

// inZone reports whether a name is the one of the zone or below it.
func inZone(name, zone []byte) bool {
	a, b := labels(lowerASCII(name)), labels(lowerASCII(zone))
	return len(a) >= len(b) && slices.EqualFunc(a[len(a)-len(b):], b, bytes.Equal)
}

// compareNames is the canonical order of names (RFC 4034, section 6.1).
func compareNames(a, b []byte) int {
	x, y := labels(lowerASCII(a)), labels(lowerASCII(b))
	slices.Reverse(x)
	slices.Reverse(y)
	return slices.CompareFunc(x, y, func(a, b []byte) int { return bytes.Compare(a[1:], b[1:]) })
}

// sign returns the signature of a set, in the place of the one whose data is rrsig: with its fields, except for the
// key and, when they are not zero, the times (RFC 4034, section 3.1.8.1).
func (k *signingKey) sign(rrsig []byte, set []record, inception, expiration time.Time) ([]byte, error) {
	if len(set) == 0 || len(rrsig) < rrsigSigner+len(k.zone) {
		return nil, errors.New("no set to sign, or no signature to take the fields of")
	}
	head := bytes.Clone(rrsig[:rrsigSigner])
	binary.BigEndian.PutUint16(head[rrsigTag:], k.tag())
	if !inception.IsZero() {
		binary.BigEndian.PutUint32(head[rrsigInception:], uint32(inception.Unix()&0xffffffff))
		binary.BigEndian.PutUint32(head[rrsigExpiration:], uint32(expiration.Unix()&0xffffffff))
	}
	head = append(head, lowerASCII(k.zone)...)
	owner := lowerASCII(set[0].name)
	if all := labels(owner); len(all) > int(head[3]) { // a wildcard (RFC 4035, section 5.3.2)
		owner = append([]byte{1, '*'}, append(bytes.Join(all[len(all)-int(head[3]):], nil), 0)...)
	}
	var data [][]byte
	for _, r := range set {
		data = append(data, r.lower().data)
	}
	slices.SortFunc(data, bytes.Compare)
	signed := bytes.Clone(head)
	for _, d := range data {
		signed = append(signed, owner...)
		signed = binary.BigEndian.AppendUint16(signed, set[0].typ)
		signed = append(signed, 0, classIN)
		signed = append(signed, rrsig[4:8]...) // the original TTL
		signed = binary.BigEndian.AppendUint16(signed, uint16(len(d)&0xffff))
		signed = append(signed, d...)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		return nil, err
	}
	var point [64]byte
	r.FillBytes(point[:32])
	s.FillBytes(point[32:])
	return append(head, point[:]...), nil
}

// covered returns the type that an RRSIG record signs, or zero for another record.
func (r *record) covered() uint16 {
	if r.typ != typeRRSIG || len(r.data) < rrsigSigner {
		return 0
	}
	return binary.BigEndian.Uint16(r.data)
}

// nsec3 is the alphabet of the hashes in a name (RFC 5155, section 1.3).
var nsec3 = base32.HexEncoding.WithPadding(base32.NoPadding)

// hashName returns the NSEC3 hash of a name, as this product makes it: no salt and no iterations.
func hashName(name []byte) []byte {
	h := sha1.Sum(lowerASCII(name)) //nolint:gosec // G401: see the import
	return h[:]
}

// linkHash returns the hash in the name of an NSEC3 record.
func linkHash(r *record) ([]byte, error) {
	h, err := nsec3.DecodeString(strings.ToUpper(string(r.name[1 : 1+int(r.name[0])])))
	if err != nil || len(h) != sha1.Size {
		return nil, fmt.Errorf("%s: not the name of an NSEC3 record", nameText(r.name))
	}
	return h, nil
}

// nextOf returns what comes after an NSEC or NSEC3 record in its chain, a name or a hash, and where its types begin.
func nextOf(r *record) (next []byte, types int, err error) {
	bad := fmt.Errorf("%s %s: data that cannot be read", nameText(r.name), typeText(r.typ))
	if r.typ == typeNSEC3 {
		if len(r.data) < 5+sha1.Size || r.data[4] != 0 || r.data[5] != sha1.Size {
			return nil, 0, bad
		}
		return r.data[6 : 6+sha1.Size], 6 + sha1.Size, nil
	}
	name, end, err := readName(r.data, 0)
	if err != nil {
		return nil, 0, errors.Join(bad, err)
	}
	return name, end, nil
}

// typesIn returns the types of a bitmap (RFC 4034, section 4.1.2).
func typesIn(b []byte) (types []uint16) {
	for len(b) >= 2 && len(b) >= 2+int(b[1]) {
		for i, bits := range b[2 : 2+int(b[1])] {
			for bit := range 8 {
				if bits&(0x80>>bit) != 0 {
					types = append(types, uint16(b[0])<<8|uint16((8*i+bit)&0xff))
				}
			}
		}
		b = b[2+int(b[1]):]
	}
	return types
}

// fileName returns a name as every program reads it in a zone file: with the number of each byte that is not usual in a
// name.
func fileName(name []byte) string {
	if len(name) == 1 {
		return "."
	}
	var s strings.Builder
	for _, l := range labels(name) {
		for _, c := range l[1:] {
			if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_*/", c) >= 0 {
				s.WriteByte(c)
			} else {
				fmt.Fprintf(&s, "\\%03d", c)
			}
		}
		s.WriteByte('.')
	}
	return s.String()
}

// zoneLineOf returns a record that DNSSEC adds to a zone as a line of a zone file.
func zoneLineOf(r *record) (string, error) {
	types := func(b []byte) string {
		var s strings.Builder
		for _, t := range typesIn(b) {
			fmt.Fprintf(&s, " %s", typeText(t))
		}
		return s.String()
	}
	var data string
	switch r.typ {
	case typeRRSIG:
		signer, end, err := readName(r.data, rrsigSigner)
		if err != nil {
			return "", err
		}
		word := func(i int) uint32 { return binary.BigEndian.Uint32(r.data[i:]) }
		data = fmt.Sprintf("%s %d %d %d %d %d %d %s %s", typeText(r.covered()), r.data[2], r.data[3], word(4), word(rrsigExpiration),
			word(rrsigInception), binary.BigEndian.Uint16(r.data[rrsigTag:]), fileName(signer), base64.StdEncoding.EncodeToString(r.data[end:]))
	case typeDNSKEY:
		data = fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(r.data), r.data[2], r.data[3], base64.StdEncoding.EncodeToString(r.data[4:]))
	case typeDS:
		data = dsText(r.data)
	case typeNSEC3PARAM:
		data = fmt.Sprintf("%d %d %d -", r.data[0], r.data[1], binary.BigEndian.Uint16(r.data[2:]))
	case typeNSEC, typeNSEC3:
		next, at, err := nextOf(r)
		if err != nil {
			return "", err
		}
		if r.typ == typeNSEC {
			data = fileName(next) + types(r.data[at:])
		} else {
			data = fmt.Sprintf("%d %d %d - %s%s", r.data[0], r.data[1], binary.BigEndian.Uint16(r.data[2:]), nsec3.EncodeToString(next), types(r.data[at:]))
		}
	default:
		return "", fmt.Errorf("%s: not a record of DNSSEC", r)
	}
	return fmt.Sprintf("%s %d IN %s %s", fileName(r.name), r.ttl, typeText(r.typ), data), nil
}

func dsText(data []byte) string {
	return fmt.Sprintf("%d %d %d %X", binary.BigEndian.Uint16(data), data[2], data[3], data[4:])
}
