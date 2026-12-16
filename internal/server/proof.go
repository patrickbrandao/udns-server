package server

import (
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// proof is what an answer has of DNSSEC besides the signatures of its sets.
type proof struct {
	// zone is the signed zone, or nil when the client did not ask for DNSSEC or the zone is not signed.
	zone *dnssec.Zone
	// absent has the names that the answer has to prove that do not exist, because their records come
	// from a wildcard. They wait here for the authority section.
	absent  [dns.MaxAliases + 1]dns.Name
	waiting int
	// links are the records of the chain that are in the answer: each one goes only once.
	links [dns.MaxAliases + 4]dnssec.Link
	count int
}

// signedZone returns the signatures of a zone, or nil when it has none.
func signedZone(zone *dns.Zone) *dnssec.Zone {
	z, _ := zone.Attached().(*dnssec.Zone)
	return z
}

// withheld is attached to a zone that has to be signed, because the zone above it says so, and is not:
// see Signer. Whoever checks would take any answer without signatures as forged.
type withheld struct{}

// Withheld lets internal/store recognize withheld zones without importing this package.
func (withheld) Withheld() bool { return true }

func isWithheld(zone *dns.Zone) bool {
	_, ok := zone.Attached().(withheld)
	return ok
}

// lookedUp returns the type to look up in a zone for a question of type t. With NSEC3, no name has an NSEC
// record, and an alias takes the place of that type as of any other: the proof of "no data" at an alias
// is refused, because it says that the name is one. No name has a set of type NSEC3 either.
func lookedUp(zone *dns.Zone, t dns.Type) dns.Type {
	if z := signedZone(zone); t == dns.TypeNSEC && z != nil && z.Denial() == dnssec.NSEC3 {
		return dns.TypeNSEC3
	}
	return t
}

// wildcardOf returns the name of the wildcard right below the closest encloser of a name.
func wildcardOf(r *dns.Result) dns.Name {
	n, _ := r.Encloser.Child("*") // which fits: it takes the place of a label
	return n
}

// nextCloser returns the name right below the closest encloser, or the name itself (RFC 5155, section
// 1.3).
func nextCloser(name dns.Name, r *dns.Result) dns.Name {
	for above := name.Parent(); above.Len() > r.Encloser.Len(); above = name.Parent() {
		name = above
	}
	return name
}

// expanded keeps, when the records of r come from a wildcard, the name to prove that does not exist:
// without it, anyone could use the signature of the wildcard for a name that has other records
// (RFC 4035, section 3.1.3.3; RFC 5155, section 7.2.6).
func (a *answer) expanded(name dns.Name, r *dns.Result) {
	if a.proof.zone == nil || !r.Wildcard {
		return
	}
	if a.proof.zone.Denial() != dnssec.NSEC {
		name = nextCloser(name, r)
	}
	a.proof.absent[a.proof.waiting] = name
	a.proof.waiting++
}

// proveExpanded adds the proofs that expanded left for the authority section, and reports whether one
// did not fit.
func (a *answer) proveExpanded() (full bool) {
	for _, name := range a.proof.absent[:a.proof.waiting] {
		if a.prove(name) {
			return true
		}
	}
	return false
}

// proveNegative adds the proof of a NoData or of a NoName (RFC 4035, sections 3.1.3.1, 3.1.3.2 and
// 3.1.3.4; RFC 5155, sections 7.2.2 to 7.2.5), and reports whether it did not fit.
func (a *answer) proveNegative(name dns.Name, r *dns.Result) (full bool) {
	exists := r.Encloser.Len() == name.Len()
	switch {
	case a.proof.zone == nil:
		return false
	case exists:
		return a.prove(name)
	case a.proof.zone.Denial() == dnssec.NSEC:
		return a.prove(name) || a.prove(wildcardOf(r))
	default:
		return a.prove(r.Encloser) || a.prove(nextCloser(name, r)) || a.prove(wildcardOf(r))
	}
}

// proveDelegation adds the DS records of a delegation, or the proof that it has none (RFC 4035, section
// 3.1.4; RFC 5155, section 7.2.7), and reports whether they did not fit.
func (a *answer) proveDelegation(zone *dns.Zone, name dns.Name) (full bool) {
	if a.proof.zone == nil {
		return false
	}
	if ds := zone.Lookup(name, dns.TypeDS); ds.Kind == dns.Found {
		return a.add(dns.SectionAuthority, &ds)
	}
	return a.prove(name)
}

// prove adds the record of the chain that has a name, or the one that proves that none has it, with its
// signatures, unless it is already there. It reports whether it did not fit.
func (a *answer) prove(name dns.Name) (full bool) {
	p := &a.proof
	link, _ := p.zone.Find(name)
	for _, l := range p.links[:p.count] {
		if l == link {
			return false
		}
	}
	p.links[p.count] = link
	p.count++
	return a.addLink(dns.SectionAuthority, link, link.Name().InLettersOf(a.query.Question.Name), true)
}

// addLink adds a record of the chain, with its signatures or not.
func (a *answer) addLink(s dns.Section, link dnssec.Link, name dns.Name, signed bool) (full bool) {
	var buf [512]byte
	err := a.b.AddRecord(s, dns.Record{Name: name, Type: link.Type(), Class: dns.ClassIN, TTL: link.TTL(), Data: link.AppendData(buf[:0])})
	if err == nil && signed {
		err = a.b.AddSignatures(s, name, link.TTL(), link.Position(), a.proof.zone)
	}
	return a.isFull(err)
}

// resolveOwn answers a question for records that a signed zone has, but not among its sets: the RRSIG
// ones and, with NSEC, the NSEC one of a name. It is false when there are none, or when the question
// is another one. They go to whoever asks for them, also without DO (RFC 4035, section 3.1).
//
// All the signatures of a name could be a lot: there are the ones of a single set, the one that answers
// ANY (RFC 8482, section 7).
func (a *answer) resolveOwn(zone *dns.Zone, r *dns.Result) (reply Reply, ok bool) {
	q, z := &a.query.Question, signedZone(zone)
	if z == nil || r.Kind != dns.NoData {
		return Reply{}, false
	}
	var full bool
	switch q.Type {
	case dns.TypeRRSIG:
		set := zone.Lookup(q.Name, dns.TypeANY)
		if set.Kind != dns.Found || z.NumSignatures(set.Position) == 0 {
			return Reply{}, false
		}
		full = a.isFull(a.b.AddSignatures(dns.SectionAnswer, set.Set.Name, set.Set.TTL, set.Position, z))
	case dns.TypeNSEC:
		owner := q.Name
		if r.Wildcard {
			owner = wildcardOf(r)
		}
		link, matches := z.Find(owner)
		if z.Denial() != dnssec.NSEC || !matches {
			return Reply{}, false
		}
		full = a.addLink(dns.SectionAnswer, link, q.Name, a.proof.zone != nil)
	default:
		return Reply{}, false
	}
	a.expanded(q.Name, r)
	if full || a.proveExpanded() {
		return a.truncated(), true
	}
	return a.finish(), true
}
