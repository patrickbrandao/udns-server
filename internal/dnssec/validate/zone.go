package validate

import (
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Records checks a whole signed zone, from all its records: that each set which has to be signed is,
// that no other one is, that every signature is good, and that the chain of NSEC or NSEC3 records
// is whole, with the types of each name and nothing else (RFC 4035, section 2; RFC 5155, section
// 7.1; RFC 9077).
func (v *Validator) Records(records []dns.Record) error {
	zone := nameOf(v.Zone)
	sets, err := newSets(records)
	if err != nil {
		return err
	}

	// The names of the zone, with the types that the proof has to say. The ones that are only the
	// parents of others have none.
	types := map[string][]dns.Type{}
	names := map[string]name{}
	cuts := map[string]bool{}
	for _, s := range sets {
		if !s.owner.within(zone) {
			return bogus("%s is not in the zone", s)
		}
		if s.typ == dns.TypeNS && !s.owner.equal(zone) {
			cuts[string(s.owner.wire())] = true
		}
	}
	above := func(n name) (cut name) { // the delegation that a name is at or below
		for count := len(zone) + 1; count <= len(n); count++ {
			if cuts[string(n.last(count).wire())] {
				return n.last(count)
			}
		}
		return nil
	}
	var soa *set
	var chain []*set
	for _, s := range sets {
		cut := above(s.owner)
		key := string(s.owner.wire())
		signed := cut == nil || s.owner.equal(cut) && s.typ == dns.TypeDS
		switch s.typ {
		case dns.TypeNSEC, dns.TypeNSEC3:
			signed = true
			chain = append(chain, s)
		case dns.TypeSOA:
			if s.owner.equal(zone) {
				soa = s
			}
		}
		if s.typ != dns.TypeNSEC3 && s.typ != dns.TypeNSEC && (signed || s.owner.equal(cut) && s.typ == dns.TypeNS) {
			names[key] = s.owner
			types[key] = append(types[key], s.typ)
		}
		if !signed {
			if len(s.signatures) > 0 {
				return bogus("%s is not of the zone, and is signed", s)
			}
			continue
		}
		if s.typ != dns.TypeNSEC3 && s.typ != dns.TypeNSEC && !slices.Contains(types[key], dns.TypeRRSIG) {
			types[key] = append(types[key], dns.TypeRRSIG)
		}
		if len(s.signatures) == 0 {
			return bogus("%s has no signature", s)
		}
		for i := range s.signatures {
			_, expanded, err := v.verifyOne(s, &s.signatures[i])
			if err != nil {
				return err
			}
			if expanded {
				return bogus("%s: the signature is of a wildcard", s)
			}
		}
	}
	if soa == nil {
		return bogus("the zone has no SOA")
	}

	ttl := soa.ttl
	if fields, err := dns.ReadSOA(soa.data[0]); err != nil {
		return bogus("%s: %v", soa, err)
	} else if fields.Minimum < ttl {
		ttl = fields.Minimum
	}
	for _, s := range chain {
		if s.ttl != ttl {
			return bogus("%s has a TTL of %d, and not of %d", s, s.ttl, ttl)
		}
	}
	proof, err := newDenial(zone, chain)
	if err != nil {
		return err
	}
	if p, ok := proof.(*nsec3s); ok {
		for _, n := range names {
			for count := len(n) - 1; count >= len(zone); count-- {
				names[string(n.last(count).wire())] = n.last(count)
			}
		}
		return checkNSEC3(p, names, types)
	}
	for key := range names {
		types[key] = append(types[key], dns.TypeNSEC)
		if !slices.Contains(types[key], dns.TypeRRSIG) {
			types[key] = append(types[key], dns.TypeRRSIG)
		}
	}
	p, _ := proof.(noNSEC3)
	return checkNSEC(p, names, types)
}

// checkNSEC checks that the chain has the names, in order, each with its types.
func checkNSEC(p noNSEC3, names map[string]name, types map[string][]dns.Type) error {
	var order []name
	for _, n := range names {
		order = append(order, n)
	}
	slices.SortFunc(order, name.compare)
	records := map[string]nsec{}
	for _, r := range p.nsecs {
		records[string(r.owner.wire())] = r
	}
	if len(order) != len(p.nsecs) {
		return bogus("there are %d names and %d NSEC records", len(order), len(p.nsecs))
	}
	for i, n := range order {
		r, ok := records[string(n.wire())]
		if !ok {
			return bogus("%s has no NSEC record", n)
		}
		if next := order[(i+1)%len(order)]; !r.next.equal(next) {
			return bogus("the NSEC record of %s leads to %s, and not to %s", n, r.next, next)
		}
		if err := checkTypes(n, r.types, types[string(n.wire())]); err != nil {
			return err
		}
	}
	return nil
}

// checkNSEC3 is checkNSEC for NSEC3 records. With opt-out, a delegation without DS, and the names that
// exist only because of it, may have no record.
func checkNSEC3(p *nsec3s, names map[string]name, types map[string][]dns.Type) error {
	records := map[string]nsec3{}
	var order []string
	for _, r := range p.records {
		records[r.hash] = r
		order = append(order, r.hash)
	}
	slices.Sort(order)
	for i, hash := range order {
		if next := order[(i+1)%len(order)]; records[hash].next != next {
			return bogus("the NSEC3 record of %x leads to %x, and not to %x", hash, records[hash].next, next)
		}
	}
	found := 0
	for key, n := range names {
		r, ok := records[p.hash(n)]
		if !ok {
			if list := types[key]; len(list) == 0 || slices.Equal(list, []dns.Type{dns.TypeNS}) {
				if closer := p.covering(n); closer != nil && closer.optOut {
					continue
				}
			}
			return bogus("%s has no NSEC3 record", n)
		}
		found++
		if err := checkTypes(n, r.types, types[key]); err != nil {
			return err
		}
	}
	if found != len(p.records) {
		return bogus("there are %d NSEC3 records of names that do not exist", len(p.records)-found)
	}
	return nil
}

// checkTypes checks that the bit maps have those types and no other.
func checkTypes(n name, got typeSet, want []dns.Type) error {
	count := 0
	for rest := got; len(rest) >= 2; rest = rest[2+int(rest[1]):] {
		for _, b := range rest[2 : 2+int(rest[1])] {
			for ; b != 0; b &= b - 1 {
				count++
			}
		}
	}
	for _, t := range want {
		if !got.has(t) {
			return bogus("the proof does not say that %s has %s records", n, t)
		}
	}
	if count != len(want) {
		return bogus("the proof says that %s has %d types, and it has %d", n, count, len(want))
	}
	return nil
}
