package server

import (
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// proofZone is the common read-only DNSSEC view implemented by both locally signed
// *dnssec.Zone (Primary) and transferred *dnssec.PresignedZone (Secondary).
type proofZone interface {
	dns.Signatures
	Denial() dnssec.Denial
	HasChain() bool
	HasOptOut() bool
	FindProof(name dns.Name) (pos int, matches bool, ok bool)
	LinkName(pos int) dns.Name
	LinkType(pos int) dns.Type
	LinkTTL(pos int) uint32
	AppendLinkData(dst []byte, pos int) []byte
}

// proof is what an answer has of DNSSEC besides the signatures of its sets.
type proof struct {
	// zone is the signed or presigned zone, or nil when the client did not ask for DNSSEC or the zone is not signed.
	zone proofZone
	// absent has the names that the answer has to prove that do not exist, because their records come
	// from a wildcard. They wait here for the authority section.
	absent  [dns.MaxAliases + 1]dns.Name
	waiting int
	// links are the positions of chain records already added to the answer: each one goes only once.
	links [dns.MaxAliases + 4]int
	count int
}

// signedZone returns the locally signed DNSSEC state of a zone, or nil when it is not locally signed.
func signedZone(zone *dns.Zone) *dnssec.Zone {
	z, _ := zone.Attached().(*dnssec.Zone)
	return z
}

// proofZoneOf returns the DNSSEC proof/signature view of a locally signed or presigned zone, or nil.
func proofZoneOf(zone *dns.Zone) proofZone {
	z, _ := zone.Attached().(proofZone)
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
	if z := proofZoneOf(zone); t == dns.TypeNSEC && z != nil && z.HasChain() && z.Denial() == dnssec.NSEC3 {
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
func (a *answer) proveNegative(zoneName, name dns.Name, r *dns.Result) (full bool) {
	exists := r.Encloser.Len() == name.Len()
	switch {
	case a.proof.zone == nil || !a.proof.zone.HasChain():
		return false
	case exists:
		if a.proof.zone.Denial() == dnssec.NSEC3 {
			pos, matches, ok := a.proof.zone.FindProof(name)
			if !ok {
				return false
			}
			if matches {
				return a.provePos(pos)
			}
			// Opt-Out NODATA (e.g. DS query at an opted-out delegation or opted-out ENT,
			// RFC 5155 §7.2.3, §7.2.4, §7.2.7): emit closest provable encloser + covering next closer.
			return a.proveClosestEncloser(zoneName, name, pos, true, false)
		}
		return a.prove(name)
	case a.proof.zone.Denial() == dnssec.NSEC:
		return a.prove(name) || a.prove(wildcardOf(r))
	default:
		// NSEC3 NXDOMAIN or Wildcard NODATA (RFC 5155 §7.2.2, §7.2.5): start at nextCloser(name, r)
		// so non-Opt-Out zones match r.Encloser on the first step, while Opt-Out zones walk up past
		// any opted-out empty non-terminals to the closest provable encloser.
		return a.proveClosestEncloser(zoneName, nextCloser(name, r), 0, false, true)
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
	if !a.proof.zone.HasChain() {
		return false
	}
	if a.proof.zone.Denial() == dnssec.NSEC3 {
		pos, matches, ok := a.proof.zone.FindProof(name)
		if !ok {
			return false
		}
		if matches {
			return a.provePos(pos)
		}
		// Opt-Out unsigned delegation (RFC 5155 §7.2.7).
		return a.proveClosestEncloser(zone.Name(), name, pos, true, false)
	}
	return a.prove(name)
}

// proveClosestEncloser emits the RFC 5155 §7.2.1 closest encloser proof for NSEC3 starting at
// startNext (whose parent is the initial candidate closest encloser): matching NSEC3 for the
// closest provable encloser, covering NSEC3 for the next closer name, and optionally the NSEC3
// matching or covering the wildcard below the closest provable encloser.
//
// When hasStartNextPos is true, startNextPos is the chain link already returned by
// FindProof(startNext) by the caller, avoiding a redundant iterated NSEC3 hash.
func (a *answer) proveClosestEncloser(zoneName, startNext dns.Name, startNextPos int, hasStartNextPos, withWildcard bool) (full bool) {
	if startNext.Len() <= zoneName.Len() {
		if hasStartNextPos {
			return a.provePos(startNextPos)
		}
		return a.prove(startNext)
	}

	// Fast path: test the immediate parent (matches on the first step for all non-Opt-Out zones
	// and for any name directly below a provable encloser in Opt-Out zones).
	ce := startNext.Parent()
	cePos, matches, ok := a.proof.zone.FindProof(ce)
	if !ok {
		return false
	}
	if matches {
		if a.provePos(cePos) {
			return true
		}
		if hasStartNextPos {
			if a.provePos(startNextPos) {
				return true
			}
		} else if a.prove(startNext) {
			return true
		}
		if withWildcard {
			if wc, err := ce.Child("*"); err == nil && a.prove(wc) {
				return true
			}
		}
		return false
	}

	// Without Opt-Out, every existing ancestor has an NSEC3 record (RFC 5155 §7.1); if ce did not
	// match, the chain is incomplete — stop immediately rather than hashing every ancestor.
	// Likewise if ce is already the zone apex, there are no shallower ancestors to probe.
	if !a.proof.zone.HasOptOut() || ce.Len() <= zoneName.Len() {
		return false
	}
	return a.proveClosestEncloserOptOut(zoneName, startNext, cePos, withWildcard)
}

// proveClosestEncloserOptOut locates the closest provable encloser in an Opt-Out NSEC3 chain via
// binary search over the ancestor chain in O(log D) FindProof calls and zero heap allocations
// (RFC 5155 §7.1 monotonicity: every ancestor of a hashed name is also hashed).
func (a *answer) proveClosestEncloserOptOut(zoneName, startNext dns.Name, cePos int, withWildcard bool) (full bool) {
	var buf [dns.MaxNameLen/2 + 1]dns.Name
	idx := len(buf)
	for cur := startNext; ; cur = cur.Parent() {
		idx--
		buf[idx] = cur
		if cur.Len() <= zoneName.Len() || idx == 0 {
			break
		}
	}
	chain := buf[idx:]
	if len(chain) < 3 || !chain[0].Equal(zoneName) {
		return false
	}

	loPos, loMatch, ok := a.proof.zone.FindProof(chain[0])
	if !ok || !loMatch {
		return false
	}
	lo, hi := 0, len(chain)-2
	hiPos := cePos // chain[hi] == startNext.Parent() already failed FindProof; cePos covers it.
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		midPos, midMatch, ok := a.proof.zone.FindProof(chain[mid])
		if !ok {
			return false
		}
		if midMatch {
			lo, loPos = mid, midPos
		} else {
			hi, hiPos = mid, midPos
		}
	}

	if a.provePos(loPos) || a.provePos(hiPos) {
		return true
	}
	if withWildcard {
		if wc, err := chain[lo].Child("*"); err == nil && a.prove(wc) {
			return true
		}
	}
	return false
}

// prove adds the record of the chain that has a name, or the one that proves that none has it, with its
// signatures, unless it is already there. It reports whether it did not fit.
func (a *answer) prove(name dns.Name) (full bool) {
	pos, _, ok := a.proof.zone.FindProof(name)
	if !ok {
		return false
	}
	return a.provePos(pos)
}

// provePos adds the chain record at pos with its signatures unless it was already added.
func (a *answer) provePos(pos int) (full bool) {
	p := &a.proof
	for _, l := range p.links[:p.count] {
		if l == pos {
			return false
		}
	}
	if p.count < len(p.links) {
		p.links[p.count] = pos
		p.count++
	}
	return a.addLink(dns.SectionAuthority, p.zone, pos, p.zone.LinkName(pos).InLettersOf(a.query.Question.Name), true)
}

// addLink adds a record of the chain, with its signatures or not.
func (a *answer) addLink(s dns.Section, z proofZone, pos int, name dns.Name, signed bool) (full bool) {
	var buf [512]byte
	ttl := z.LinkTTL(pos)
	err := a.b.AddRecord(s, dns.Record{Name: name, Type: z.LinkType(pos), Class: dns.ClassIN, TTL: ttl, Data: z.AppendLinkData(buf[:0], pos)})
	if err == nil && signed {
		err = a.b.AddSignatures(s, name, ttl, pos, z)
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
	q, z := &a.query.Question, proofZoneOf(zone)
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
		a.reply.category = rrlRRSIG
		full = a.isFull(a.b.AddSignatures(dns.SectionAnswer, set.Set.Name, set.Set.TTL, set.Position, z))
	case dns.TypeNSEC:
		owner := q.Name
		if r.Wildcard {
			owner = wildcardOf(r)
		}
		pos, matches, found := z.FindProof(owner)
		if !found || z.Denial() != dnssec.NSEC || !matches {
			return Reply{}, false
		}
		if r.Wildcard {
			a.reply.category = rrlWildcard
		} else {
			a.reply.category = rrlPositive
		}
		full = a.addLink(dns.SectionAnswer, z, pos, q.Name, a.proof.zone != nil)
	default:
		return Reply{}, false
	}
	a.expanded(q.Name, r)
	if full || a.proveExpanded() {
		return a.truncated(), true
	}
	return a.finish(), true
}
