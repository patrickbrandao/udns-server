package dns

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"slices"
)

// ZONEMD constants (RFC 8976, section 5).
const (
	ZONEMDSchemeSimple uint8 = 1
	ZONEMDHashSHA384   uint8 = 1
	ZONEMDHashSHA512   uint8 = 2
)

var (
	ErrZONEMDNoSOA    = errors.New("zone has no SOA record")
	ErrZONEMDScheme   = errors.New("unsupported ZONEMD scheme")
	ErrZONEMDHashAlg  = errors.New("unsupported ZONEMD hash algorithm")
	ErrZONEMDNotFound = errors.New("zone has no ZONEMD record at apex")
	ErrZONEMDSerial   = errors.New("ZONEMD serial does not match zone SOA serial")
	ErrZONEMDMismatch = errors.New("ZONEMD digest mismatch")
)

type zonemdRecord struct {
	owner Name
	typ   Type
	ttl   uint32
	form  []byte // canonical RDATA
}

// ComputeZONEMD computes the RFC 8976 ZONEMD RDATA (serial || scheme || hashAlg || digest)
// for zone z plus any extraSets (such as DNSSEC RRSIG/NSEC/NSEC3 sets). Apex ZONEMD records
// and apex RRSIG records covering ZONEMD are excluded per RFC 8976, section 3.1.1.
func ComputeZONEMD(z *Zone, scheme, hashAlg uint8, extraSets ...RRset) ([]byte, error) {
	if scheme != ZONEMDSchemeSimple {
		return nil, ErrZONEMDScheme
	}
	var h hash.Hash
	switch hashAlg {
	case ZONEMDHashSHA384:
		h = sha512.New384()
	case ZONEMDHashSHA512:
		h = sha512.New()
	default:
		return nil, ErrZONEMDHashAlg
	}
	soaSet := z.apex(TypeSOA)
	if soaSet == nil || len(soaSet.data) == 0 {
		return nil, ErrZONEMDNoSOA
	}
	soa, err := ReadSOA(soaSet.data[0])
	if err != nil {
		return nil, err
	}

	var recs []zonemdRecord
	appendSet := func(s RRset) {
		atApex := s.Name.Equal(z.name)
		if atApex && s.Type == TypeZONEMD {
			return
		}
		for _, d := range s.data {
			if atApex && s.Type == TypeRRSIG && len(d) >= 2 && Type(binary.BigEndian.Uint16(d[:2])) == TypeZONEMD {
				continue
			}
			ttl := s.TTL
			if s.Type == TypeRRSIG && len(d) >= 8 {
				// RFC 4034 §3/§3.1.4: in an authoritative zone an RRSIG RR's TTL equals
				// the Original TTL of its covered RRset. Reading Original TTL preserves
				// exact per-RRset TTLs when RRSIGs at the same owner name are stored in
				// one (owner, RRSIG) RRset (e.g. SOA alongside NSEC3PARAM TTL 0).
				ttl = binary.BigEndian.Uint32(d[4:8])
			}
			recs = append(recs, zonemdRecord{
				owner: s.Name.Lower(),
				typ:   s.Type,
				ttl:   ttl,
				form:  AppendCanonicalData(nil, s.Type, d),
			})
		}
	}
	for i := range z.nodes {
		for j := range z.nodes[i].sets {
			appendSet(z.nodes[i].sets[j].RRset)
		}
	}
	for _, s := range extraSets {
		appendSet(s)
	}

	// RFC 8976, section 3.3: sort by canonical owner name, then RRTYPE, then canonical RDATA.
	slices.SortFunc(recs, func(a, b zonemdRecord) int {
		if c := a.owner.Compare(b.owner); c != 0 {
			return c
		}
		if a.typ != b.typ {
			if a.typ < b.typ {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.form, b.form)
	})

	var wire []byte
	for _, r := range recs {
		wire = r.owner.AppendWire(wire[:0])
		wire = binary.BigEndian.AppendUint16(wire, uint16(r.typ))
		wire = binary.BigEndian.AppendUint16(wire, uint16(ClassIN))
		wire = binary.BigEndian.AppendUint32(wire, r.ttl)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(r.form)&0xffff))
		wire = append(wire, r.form...)
		_, _ = h.Write(wire)
	}

	out := make([]byte, 0, 6+h.Size())
	out = binary.BigEndian.AppendUint32(out, soa.Serial)
	out = append(out, scheme, hashAlg)
	out = h.Sum(out)
	return out, nil
}

type zonemdSchemeAlg struct {
	scheme  uint8
	hashAlg uint8
}

// VerifyZONEMD validates the apex ZONEMD RRset of z (with optional DNSSEC extraSets)
// according to RFC 8976, section 3.4. Returns nil if at least one supported ZONEMD record
// with a unique (scheme, hash algorithm) pair matches the computed digest.
func VerifyZONEMD(z *Zone, extraSets ...RRset) error {
	s := z.apex(TypeZONEMD)
	if s == nil || len(s.data) == 0 {
		return ErrZONEMDNotFound
	}
	soaSet := z.apex(TypeSOA)
	if soaSet == nil || len(soaSet.data) == 0 {
		return ErrZONEMDNoSOA
	}
	soa, err := ReadSOA(soaSet.data[0])
	if err != nil {
		return err
	}
	counts := make(map[zonemdSchemeAlg]int, len(s.data))
	for _, d := range s.data {
		if len(d) >= 6 {
			counts[zonemdSchemeAlg{scheme: d[4], hashAlg: d[5]}]++
		}
	}
	var lastErr error
	for _, d := range s.data {
		if len(d) < 6 {
			lastErr = ErrZONEMDMismatch
			continue
		}
		scheme, alg := d[4], d[5]
		if counts[zonemdSchemeAlg{scheme: scheme, hashAlg: alg}] > 1 {
			// RFC 8976 §3.1.1 / §3.4: ignore all ZONEMD RRs sharing a duplicate (scheme, hashAlg) pair.
			lastErr = ErrZONEMDMismatch
			continue
		}
		serial := binary.BigEndian.Uint32(d[0:4])
		if serial != soa.Serial {
			lastErr = ErrZONEMDSerial
			continue
		}
		want, err := ComputeZONEMD(z, scheme, alg, extraSets...)
		if err != nil {
			lastErr = err
			continue
		}
		if bytes.Equal(d, want) {
			return nil
		}
		lastErr = ErrZONEMDMismatch
	}
	if lastErr != nil {
		return lastErr
	}
	return ErrZONEMDMismatch
}

// RecomputeZONEMD recomputes every supported apex ZONEMD record (scheme 1, SHA-384 or SHA-512)
// in z using z's current SOA serial and optional extraSets (DNSSEC NSEC/NSEC3 and non-ZONEMD RRSIGs).
// Unsupported ZONEMD records are preserved untouched. If z has no apex ZONEMD or no SOA, it returns
// (z, false, nil). When any digest or serial changes, it returns a new *Zone with the updated apex
// ZONEMD RRset and changed=true.
func RecomputeZONEMD(z *Zone, extraSets ...RRset) (*Zone, bool, error) {
	if z == nil {
		return nil, false, nil
	}
	s := z.apex(TypeZONEMD)
	if s == nil || len(s.data) == 0 {
		return z, false, nil
	}
	if z.apex(TypeSOA) == nil {
		return z, false, nil
	}
	seen := make(map[zonemdSchemeAlg]struct{}, len(s.data))
	newData := make([][]byte, 0, len(s.data))
	for _, d := range s.data {
		if len(d) >= 6 && d[4] == ZONEMDSchemeSimple && (d[5] == ZONEMDHashSHA384 || d[5] == ZONEMDHashSHA512) {
			key := zonemdSchemeAlg{scheme: d[4], hashAlg: d[5]}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			want, err := ComputeZONEMD(z, d[4], d[5], extraSets...)
			if err != nil {
				return nil, false, err
			}
			newData = append(newData, want)
			continue
		}
		newData = append(newData, bytes.Clone(d))
	}
	updated, err := NewRRset(s.Name, TypeZONEMD, s.TTL, newData)
	if err != nil {
		return nil, false, err
	}
	if updated.Equal(&s.RRset) {
		return z, false, nil
	}
	return z.WithApexSets(updated), true, nil
}
