package dnssec

import (
	"bytes"
	"cmp"
	queue "container/heap"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Errors of ApexSets, Start and Finish.
var (
	ErrZoneName   = errors.New("dnssec: the name of the zone is longer than 222 bytes, which leaves no room for the names of NSEC3 records; use NSEC")
	ErrNoKey      = errors.New("dnssec: no key to sign with")
	ErrSameKey    = errors.New("dnssec: the same key twice")
	ErrApex       = errors.New("dnssec: the zone does not have the DNSKEY records of its keys, or its NSEC3PARAM record does not match")
	ErrUnfinished = errors.New("dnssec: the zone still has records without a signature")
)

// Config is how a zone is signed.
type Config struct {
	Denial Denial
	// Keys are the ones that sign, each one all that there is to sign: one or, while the key is
	// changed, two. The zone may have DNSKEY records of other keys.
	//
	// Two of them may have the same tag, which GenerateKey avoids but two servers apart cannot. The
	// signatures do not say then of which one they are, and who checks them tries both (RFC 4034,
	// appendix B).
	Keys []*PrivateKey
}

// StartOptions holds optional signing overrides for StartWithOptions.
type StartOptions struct {
	// Published overrides the apex DNSKEY set when it differs from Config.Keys
	// (e.g. during step 1 and step 4 of a conservative Algorithm Rollover, RFC 6781 §4.1.4).
	Published []PublicKey
	// Weighted holds optional pre-compiled weighted round-robin pools (F11, D-0057) whose
	// individual candidate RRsets are pre-signed alongside the zone (specs/006).
	Weighted []*dns.WeightedPool
	// DynamicSigner attaches an optional on-the-fly signer for zones with dynamic synthesis
	// ($GENERATE or Auto-PTR) under RFC 4470 (specs/023, D-0072).
	DynamicSigner *DynamicSigner
}

// ApexSets returns the sets that a zone has at its own name because it is signed, to be given to
// dns.NewZone with the others: the DNSKEY records, with that TTL, and with NSEC3 the NSEC3PARAM one
// (RFC 5155, section 4). That one is only for other servers that would answer with the zone, so its
// TTL is zero.
func ApexSets(zone dns.Name, ttl uint32, d Denial, keys ...PublicKey) ([]dns.RRset, error) {
	if len(keys) == 0 {
		return nil, ErrNoKey
	}
	if d != NSEC && zone.Len() > maxNSEC3Zone {
		return nil, ErrZoneName
	}
	data := make([][]byte, len(keys))
	for i, k := range keys {
		data[i] = k.AppendData(nil)
	}
	set, err := dns.NewRRset(zone, dns.TypeDNSKEY, ttl, data)
	if err != nil {
		return nil, err
	}
	sets := []dns.RRset{set}
	if d != NSEC {
		set, err = dns.NewRRset(zone, dns.TypeNSEC3PARAM, 0, [][]byte{nsec3Param})
		sets = append(sets, set)
	}
	return sets, err
}

type weightedZonePool struct {
	pos      int32
	pool     *dns.WeightedPool
	firstIdx int
}

// Zone is a signed zone: the signatures of the sets of a dns.Zone, and the chain that proves what it
// does not have, with its own signatures. It never changes, so any number of goroutines may use it.
type Zone struct {
	zone *dns.Zone
	name dns.Name // in lower case
	keys []PublicKey
	layout
	weighted      []weightedZonePool // sorted by pos
	weightedCands []dns.RRset        // flattened candidates in weighted order
	// signatures has one of each key for each of owned, then each record of the chain,
	// and finally each pre-signed weighted round-robin candidate RRset.
	signatures signatureStore
	// All the signatures are good from begins to ends, as they have them.
	begins, ends uint32
	// dynamic holds the optional on-the-fly RFC 4470 signer for hybrid dynamic zones (D-0072).
	dynamic *DynamicSigner
}

// DynamicSigner returns the optional on-the-fly signer attached to z, or nil for static zones.
func (z *Zone) DynamicSigner() *DynamicSigner {
	if z == nil {
		return nil
	}
	return z.dynamic
}

// WithDynamicSigner returns a shallow copy of z with ds attached (or cleared if nil).
func (z *Zone) WithDynamicSigner(ds *DynamicSigner) *Zone {
	if z == nil {
		return nil
	}
	cp := *z
	cp.dynamic = ds
	return &cp
}

// Zone returns the zone that is signed.
func (z *Zone) Zone() *dns.Zone { return z.zone }

// Keys returns the keys that sign the zone.
func (z *Zone) Keys() []PublicKey { return slices.Clone(z.keys) }

// Denial returns how the zone proves what it does not have.
func (z *Zone) Denial() Denial { return z.chain.denial }

// Signatures returns the signatures of the set at that position in the zone (dns.Zone.Set). There is
// none for what the zone has only to lead to other servers: the NS records of a delegation, and
// what is at or below it, except for the DS ones.
func (z *Zone) Signatures(set int) Signatures {
	i, ok := slices.BinarySearch(z.owned, int32(set&0x7fffffff))
	if !ok {
		return Signatures{}
	}
	return Signatures{z, i}
}

// items returns how many sets, chain links, and weighted candidates are signed.
func (z *Zone) items() int { return len(z.owned) + z.chain.len() + len(z.weightedCands) }

// HasWeighted reports whether this signed zone has any pre-signed weighted round-robin pools.
func (z *Zone) HasWeighted() bool { return z != nil && len(z.weighted) > 0 }

// WeightedPool returns the pre-compiled weighted pool and starting signature position for the
// RRset at setPos in z.Zone(), or false if setPos has no weighted pool (0 allocations).
func (z *Zone) WeightedPool(setPos int) (pool *dns.WeightedPool, firstPos int, ok bool) {
	if z == nil || len(z.weighted) == 0 {
		return nil, 0, false
	}
	target := int32(setPos & 0x7fffffff)
	i, found := slices.BinarySearchFunc(z.weighted, target, func(e weightedZonePool, pos int32) int {
		return cmp.Compare(e.pos, pos)
	})
	if !found {
		return nil, 0, false
	}
	e := z.weighted[i]
	return e.pool, z.zone.NumSets() + z.chain.len() + e.firstIdx, true
}

// WeightedPools returns the pre-compiled weighted pools attached to z, in canonical set order.
func (z *Zone) WeightedPools() []*dns.WeightedPool {
	if z == nil || len(z.weighted) == 0 {
		return nil
	}
	out := make([]*dns.WeightedPool, len(z.weighted))
	for i := range z.weighted {
		out[i] = z.weighted[i].pool
	}
	return out
}

// TimeLeft returns for how long all the signatures will still be good: zero when one of them no
// longer is, or is not yet. It takes no time, whatever the size of the zone.
func (z *Zone) TimeLeft(now time.Time) time.Duration {
	return min(timeLeft(z.begins, z.ends, now), Validity)
}

// Find returns the record of the chain that has a name of the zone or, when none has it, the one that
// proves that: the name would be between it and the next one. With NSEC, a name that exists only
// as the parent of others has no record; the next one of what is returned is then below it.
func (z *Zone) Find(name dns.Name) (l Link, matches bool) {
	i, matches := z.chain.find(name)
	return Link{z, i}, matches
}

// FindNode returns the precompiled NSEC3 link for nodeIdx (from dns.Zone) in O(1), or false
// if the zone uses NSEC or nodeIdx is delegated/out-of-range (specs/006, F16, D-0063).
func (z *Zone) FindNode(nodeIdx int) (Link, bool) {
	if z.chain.denial != NSEC3 || nodeIdx < 0 || nodeIdx >= len(z.chain.nodeLinks) {
		return Link{}, false
	}
	idx := z.chain.nodeLinks[nodeIdx]
	if idx < 0 || int(idx) >= len(z.chain.hashed) {
		return Link{}, false
	}
	return Link{z, int(idx)}, true
}

// NumLinks returns the number of records of the chain.
func (z *Zone) NumLinks() int { return z.chain.len() }

// HasChain reports whether the zone has a denial-of-existence chain.
func (z *Zone) HasChain() bool { return z.chain.len() > 0 }

// HasOptOut reports whether the zone's NSEC3 chain uses Opt-Out (always false for locally signed zones).
func (z *Zone) HasOptOut() bool { return false }

// FindProof returns the chain link position (>= z.Zone().NumSets()) matching or covering name,
// whether it matched name exactly, and whether a chain exists.
func (z *Zone) FindProof(name dns.Name) (pos int, matches bool, ok bool) {
	if z.chain.len() == 0 {
		return 0, false, false
	}
	i, m := z.chain.find(name)
	return z.zone.NumSets() + i, m, true
}

// LinkName returns the owner name of the chain link at pos (as returned by FindProof or Link.Position).
func (z *Zone) LinkName(pos int) dns.Name { return z.Link(pos - z.zone.NumSets()).Name() }

// LinkType returns the RR type of the chain link at pos (NSEC or NSEC3).
func (z *Zone) LinkType(pos int) dns.Type { return z.chain.denial.Type() }

// LinkTTL returns the TTL of the chain link at pos.
func (z *Zone) LinkTTL(pos int) uint32 { return z.chain.ttl }

// AppendLinkData appends the wire RDATA of the chain link at pos to dst.
func (z *Zone) AppendLinkData(dst []byte, pos int) []byte {
	return z.Link(pos - z.zone.NumSets()).AppendData(dst)
}

// Link returns a record of the chain, by its position.
func (z *Zone) Link(i int) Link { return Link{z, i} }

// Link is an NSEC or NSEC3 record of a signed zone. Two of them are == when they are the same one.
type Link struct {
	z *Zone
	i int
}

// Name returns the name of the record.
func (l Link) Name() dns.Name { return l.z.chain.name(l.z.name, l.i) }

// Type returns the type of the record.
func (l Link) Type() dns.Type { return l.z.chain.denial.Type() }

// TTL returns the TTL of the record (RFC 9077), which is zero in a zone without a SOA.
func (l Link) TTL() uint32 { return l.z.chain.ttl }

// AppendData appends to dst the data of the record.
func (l Link) AppendData(dst []byte) []byte { return l.z.chain.appendData(dst, l.i) }

// Position returns the position that AppendSignature takes for the record.
func (l Link) Position() int { return l.z.zone.NumSets() + l.i }

// Signatures returns the signatures of the record.
func (l Link) Signatures() Signatures { return Signatures{l.z, len(l.z.owned) + l.i} }

// Signing is a zone that is being signed. It is for one goroutine at a time.
type Signing struct {
	z       *Zone
	keys    []*PrivateKey
	add     adder
	missing int       // signatures
	next    int       // the first signature that may be missing
	lastNow time.Time // last timestamp passed to Sign
	buf     []byte    // of what is signed
}

// Start prepares a zone to be signed. The signatures of old that are of the same data, by the same
// key, are kept: old is the same zone as it was signed before, or nil. The zone has to have the
// sets of ApexSets.
//
// Start does not look at the time: see Renew.
func Start(zone *dns.Zone, c Config, old *Zone) (*Signing, error) {
	return start(zone, c, StartOptions{}, old, hashName)
}

// StartWithPublished is Start when the set of DNSKEY records published in the apex differs from
// c.Keys (for example during step 1 and step 4 of a conservative Algorithm Rollover, RFC 6781 §4.1.4).
func StartWithPublished(zone *dns.Zone, c Config, published []PublicKey, old *Zone) (*Signing, error) {
	return start(zone, c, StartOptions{Published: published}, old, hashName)
}

// StartWithOptions is Start with optional published-key and weighted-pool overrides.
func StartWithOptions(zone *dns.Zone, c Config, opts StartOptions, old *Zone) (*Signing, error) {
	return start(zone, c, opts, old, hashName)
}

// Restart is Start for a zone that has changed, or that is to be signed in another way, before its
// signatures were all made: the ones that were and that are still right are kept.
func (s *Signing) Restart(zone *dns.Zone, c Config) (*Signing, error) {
	return start(zone, c, StartOptions{}, s.z, hashName)
}

func start(zone *dns.Zone, c Config, opts StartOptions, old *Zone, hash func(dns.Name) hash) (*Signing, error) {
	z := &Zone{zone: zone, name: zone.Name().Lower(), dynamic: opts.DynamicSigner}
	for _, k := range c.Keys {
		if slices.Contains(z.keys, k.public) {
			return nil, ErrSameKey
		}
		z.keys = append(z.keys, k.public)
	}
	requiredPublished := z.keys
	if len(opts.Published) > 0 {
		requiredPublished = opts.Published
	}
	if err := checkApex(zone, c.Denial, z.keys, requiredPublished); err != nil {
		return nil, err
	}
	if old != nil && old.zone == zone && old.chain.denial == c.Denial {
		z.layout = old.layout // to renew it, or to change the keys that sign
	} else {
		z.layout = newLayout(zone, c.Denial, hash, old)
	}
	z.initWeighted(opts.Weighted)
	z.signatures.at = make([]uint32, z.items()*len(z.keys))
	if old != nil && old.name == z.name {
		z.keep(old)
	}
	s := &Signing{z: z, keys: slices.Clone(c.Keys)}
	wantBytes := 0
	for idx, place := range z.signatures.at {
		if place == 0 {
			s.missing++
			wantBytes += 2 + signerAt + z.keys[idx%len(z.keys)].SignatureBytes()
		}
	}
	s.add = adder{to: &z.signatures, first: len(z.signatures.blocks), wantBytes: wantBytes}
	return s, nil
}

// checkApex checks that the zone has what ApexSets makes.
func checkApex(zone *dns.Zone, d Denial, signingKeys, requiredPublished []PublicKey) error {
	switch {
	case len(signingKeys) == 0:
		return ErrNoKey
	case d != NSEC && zone.Name().Len() > maxNSEC3Zone:
		return ErrZoneName
	case zone.NumNames() == 0:
		return ErrApex
	}
	signingAlgs := make(map[uint8]bool, len(signingKeys))
	for _, k := range signingKeys {
		signingAlgs[k.Algorithm()] = true
	}
	published, params := map[string]bool{}, d == NSEC
	if top := zone.NameAt(0); top.Order == "" {
		for i := range top.NumSets() {
			switch set := top.Set(i); set.Type {
			case dns.TypeDNSKEY:
				for r := range set.Records() {
					if len(r.Data) < 4 || !signingAlgs[r.Data[3]] {
						return ErrApex
					}
					published[string(r.Data)] = true
				}
			case dns.TypeNSEC3PARAM:
				params = false
				for r := range set.Records() {
					params = d != NSEC && bytes.Equal(r.Data, nsec3Param)
				}
			}
		}
	}
	for _, k := range requiredPublished {
		if !published[string(k.AppendData(nil))] {
			return ErrApex
		}
	}
	if !params {
		return ErrApex
	}
	return nil
}

// keep takes from old the signatures that are still right. Both zones are in the same order, so each
// one is gone through once.
func (z *Zone) keep(old *Zone) {
	type pair struct{ key, old int }
	var keys []pair // the ones that sign both
	for i, k := range z.keys {
		if j := slices.Index(old.keys, k); j >= 0 {
			keys = append(keys, pair{i, j})
		}
	}
	if len(keys) == 0 {
		return
	}
	z.signatures.blocks = slices.Clone(old.signatures.blocks) // the list, and not what they have
	take := func(i, j int) {
		for _, k := range keys {
			z.signatures.at[i*len(z.keys)+k.key] = old.signatures.at[j*len(old.keys)+k.old]
		}
	}

	a, b := setWalk{z: z}, setWalk{z: old}
	for more := a.next() && b.next(); more; {
		switch order := a.compare(&b); {
		case order < 0:
			more = a.next()
		case order > 0:
			more = b.next()
		default:
			if a.set.Equal(&b.set) {
				take(a.i, b.i)
			}
			more = a.next() && b.next()
		}
	}
	if z.chain.denial != old.chain.denial {
		return
	}
	// Fast path when incremental NSEC3 update left the hashed chain identical (same backing slice)
	// and negative TTL unchanged: bulk-copy all NSEC3 signatures directly.
	if z.chain.denial == NSEC3 && z.chain.ttl == old.chain.ttl &&
		len(z.chain.hashed) > 0 && len(z.chain.hashed) == len(old.chain.hashed) &&
		&z.chain.hashed[0] == &old.chain.hashed[0] {
		for i := range z.chain.hashed {
			take(len(z.owned)+i, len(old.owned)+i)
		}
	} else {
		for i, j := 0, 0; i < z.chain.len() && j < old.chain.len(); {
			order := z.chain.compareLinks(i, &old.chain, j)
			if order == 0 && z.chain.sameLink(i, &old.chain, j) {
				take(len(z.owned)+i, len(old.owned)+j)
			}
			if order <= 0 {
				i++
			}
			if order >= 0 {
				j++
			}
		}
	}
	if len(z.weightedCands) > 0 && len(old.weightedCands) > 0 {
		zBase := len(z.owned) + z.chain.len()
		oBase := len(old.owned) + old.chain.len()
		for i := range z.weightedCands {
			for j := range old.weightedCands {
				if z.weightedCands[i].Equal(&old.weightedCands[j]) {
					take(zBase+i, oBase+j)
					break
				}
			}
		}
	}
}

func (z *Zone) initWeighted(pools []*dns.WeightedPool) {
	if len(pools) == 0 {
		return
	}
	entries := make([]weightedZonePool, 0, len(pools))
	seen := make(map[int32]bool, len(pools))
	for _, p := range pools {
		if p == nil || p.Len() == 0 {
			continue
		}
		c0 := p.Candidate(0).RRset
		pos, ok := findOwnedSetPos(z.zone, z.owned, c0.Name, c0.Type)
		if !ok || seen[pos] {
			continue
		}
		if !weightedMatchesSet(p, z.zone.Set(int(pos))) {
			continue
		}
		seen[pos] = true
		entries = append(entries, weightedZonePool{pos: pos, pool: p})
	}
	if len(entries) == 0 {
		return
	}
	slices.SortFunc(entries, func(a, b weightedZonePool) int { return cmp.Compare(a.pos, b.pos) })
	total := 0
	for i := range entries {
		entries[i].firstIdx = total
		total += entries[i].pool.Len()
	}
	cands := make([]dns.RRset, 0, total)
	for _, e := range entries {
		for j := range e.pool.Len() {
			cands = append(cands, e.pool.Candidate(j).RRset)
		}
	}
	z.weighted = entries
	z.weightedCands = cands
}

// weightedMatchesSet reports whether p's single-record candidates match every record of set.
func weightedMatchesSet(p *dns.WeightedPool, set dns.RRset) bool {
	if p.Len() != set.Len() {
		return false
	}
	idx := 0
	for rec := range set.Records() {
		cand := p.Candidate(idx).RRset
		idx++
		if cand.Type != set.Type || !cand.Name.Equal(set.Name) || cand.Len() != 1 {
			return false
		}
		matched := false
		for crec := range cand.Records() {
			matched = bytes.Equal(crec.Data, rec.Data)
		}
		if !matched {
			return false
		}
	}
	return idx == p.Len()
}

func findOwnedSetPos(zone *dns.Zone, owned []int32, name dns.Name, typ dns.Type) (int32, bool) {
	n := zone.NumNames()
	lo, hi := 0, n
	target := name.Lower()
	for lo < hi {
		mid := int(uint(lo+hi) / 2)
		if zone.NameAt(mid).Name.Lower().Compare(target) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= n {
		return 0, false
	}
	zn := zone.NameAt(lo)
	if !zn.Name.Equal(target) {
		return 0, false
	}
	for j := range zn.NumSets() {
		if zn.Type(j) == typ {
			pos := int32((zn.FirstSet + j) & 0x7fffffff)
			if _, ok := slices.BinarySearch(owned, pos); ok {
				return pos, true
			}
			return 0, false
		}
	}
	return 0, false
}

// setWalk goes through the sets of a zone that are signed.
type setWalk struct {
	z     *Zone
	i     int // in owned
	set   dns.RRset
	begun bool
	name  dns.ZoneName
	names int // how many were gone through, with this one
}

func (w *setWalk) next() bool {
	if w.begun {
		w.i++
	}
	w.begun = true
	if w.i == len(w.z.owned) {
		return false
	}
	set := int(w.z.owned[w.i])
	for w.names == 0 || set >= w.name.FirstSet+w.name.NumSets() {
		w.name = w.z.zone.NameAt(w.names)
		w.names++
	}
	w.set = w.name.Set(set - w.name.FirstSet)
	return true
}

// compare returns the order of two sets, of the same zone at different times.
func (w *setWalk) compare(o *setWalk) int {
	return cmp.Or(strings.Compare(w.name.Order, o.name.Order), cmp.Compare(w.set.Type, o.set.Type))
}

// Missing returns the number of signatures that have to be made before Finish.
func (s *Signing) Missing() int { return s.missing }

// Sign makes the signatures that are missing, up to limit of them. It is all the time that signing a
// zone takes, so a large zone is signed in parts, with what else there is to do between them.
func (s *Signing) Sign(now time.Time, limit int) error {
	s.lastNow = now
	for ; s.next < len(s.z.signatures.at) && limit > 0; s.next++ {
		if s.z.signatures.at[s.next] != 0 {
			continue
		}
		if err := s.sign(s.next, now); err != nil {
			return err
		}
		s.missing--
		limit--
	}
	return nil
}

// Renew leaves to be made again, by Sign, the signatures that will not be good for as long as within, up to limit of
// them: the ones that end first or, of the ones that end together, the first ones. It returns how many of
// these are left. The ones that are missing already are not counted.
func (s *Signing) Renew(now time.Time, within time.Duration, limit int) (left int) {
	first := make(dueHeap, 0, min(limit, len(s.z.signatures.at)))
	for i := range s.z.signatures.at {
		sig := s.z.signatures.get(i)
		if len(sig.data) < signerAt {
			continue
		}
		d := due{sig.TimeLeft(now), i}
		switch {
		case d.left >= within:
			continue
		case len(first) < limit:
			queue.Push(&first, d)
		case limit > 0 && first[0].after(d):
			first[0] = d
			queue.Fix(&first, 0)
		}
		left++
	}
	wantBytes := 0
	for _, d := range first {
		s.z.signatures.at[d.at] = 0
		s.next = min(s.next, d.at)
		wantBytes += 2 + signerAt + s.z.keys[d.at%len(s.z.keys)].SignatureBytes()
	}
	s.missing += len(first)
	s.add.wantBytes += wantBytes
	return left - len(first)
}

// due is a signature that has to be made again.
type due struct {
	left time.Duration
	at   int
}

func (d due) after(o due) bool { return d.left > o.left || d.left == o.left && d.at > o.at }

// dueHeap is a queue.Interface with the last one in the first place.
type dueHeap []due

func (h dueHeap) Len() int           { return len(h) }
func (h dueHeap) Less(i, j int) bool { return h[i].after(h[j]) }
func (h dueHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *dueHeap) Push(d any)        { *h = append(*h, d.(due)) } //nolint:errcheck,forcetypeassert // only Renew uses it
func (h *dueHeap) Pop() any          { return nil }               // never used

// sign makes a signature (RFC 4034, section 3.1.8.1; RFC 5702; RFC 6605; RFC 8080).
func (s *Signing) sign(at int, now time.Time) error {
	z := s.z
	item, key := at/len(z.keys), s.keys[at%len(z.keys)]
	var head [signerAt]byte
	ownedEnd := len(z.owned)
	chainEnd := ownedEnd + z.chain.len()
	switch {
	case item < ownedEnd:
		set := z.zone.Set(int(z.owned[item]))
		writeSignatureHeader(head[:], set.Type, key.public.algorithm, set.TTL, signedLabels(set.Name), now, key.public.tag)
		s.buf = z.name.AppendWire(append(s.buf[:0], head[:]...))
		s.buf = set.AppendCanonical(s.buf)
	case item < chainEnd:
		link := item - ownedEnd
		// All the names of NSEC3 records have one more label than the zone.
		labels := z.name.NumLabels() + 1
		if z.chain.denial == NSEC {
			labels = signedLabels(z.chain.named[link].name)
		}
		writeSignatureHeader(head[:], z.chain.denial.Type(), key.public.algorithm, z.chain.ttl, labels, now, key.public.tag)
		s.buf = z.name.AppendWire(append(s.buf[:0], head[:]...))
		s.buf = z.chain.appendLinkRecord(s.buf, z.name, link)
	default:
		cand := z.weightedCands[item-chainEnd]
		writeSignatureHeader(head[:], cand.Type, key.public.algorithm, cand.TTL, signedLabels(cand.Name), now, key.public.tag)
		s.buf = z.name.AppendWire(append(s.buf[:0], head[:]...))
		s.buf = cand.AppendCanonical(s.buf)
	}
	value, err := key.sign(s.buf)
	if err != nil {
		return err
	}
	s.add.add(at, head[:], value)
	return nil
}

// Finish returns the signed zone. The error is ErrUnfinished when there are signatures missing: an
// answer without one that should be there is refused by who checks it. Signing is of no more use
// after that.
func (s *Signing) Finish() (*Zone, error) {
	return s.FinishAt(s.lastNow)
}

// FinishAt finalizes the signed zone using now if apex ZONEMD must be recomputed and re-signed
// over the complete signed zone (specs/006, RFC 8976 §3.1).
func (s *Signing) FinishAt(now time.Time) (*Zone, error) {
	if s.missing > 0 {
		return nil, ErrUnfinished
	}
	z := s.z
	if err := s.finalizeZONEMD(now); err != nil {
		return nil, err
	}
	*s = Signing{z: &Zone{}}
	z.signatures.tidy()
	z.begins, z.ends = z.signatures.span()
	return z, nil
}

func (s *Signing) finalizeZONEMD(now time.Time) error {
	z := s.z
	if z.zone.NumNames() == 0 {
		return nil
	}
	top := z.zone.NameAt(0)
	if top.Order != "" {
		return nil
	}
	zonemdItem := -1
	for j := range top.NumSets() {
		if top.Type(j) == dns.TypeZONEMD {
			pos := int32((top.FirstSet + j) & 0x7fffffff)
			if idx, ok := slices.BinarySearch(z.owned, pos); ok {
				zonemdItem = idx
			}
			break
		}
	}
	if zonemdItem < 0 {
		return nil
	}
	// Collect all DNSSEC extraSets (all owned non-ZONEMD RRSIGs + all NSEC/NSEC3 links + link RRSIGs).
	extraSets := make([]dns.RRset, 0, len(z.owned)+2*z.chain.len())
	nKeys := len(z.keys)
	for item := range len(z.owned) {
		if item == zonemdItem {
			continue
		}
		set := z.zone.Set(int(z.owned[item]))
		sigs := make([][]byte, 0, nKeys)
		for k := range nKeys {
			sig := z.signatures.get(item*nKeys + k)
			if len(sig.data) >= signerAt {
				sigs = append(sigs, sig.AppendData(nil, z.name))
			}
		}
		if len(sigs) > 0 {
			if rrs, err := dns.NewRRset(set.Name, dns.TypeRRSIG, set.TTL, sigs); err == nil {
				extraSets = append(extraSets, rrs)
			}
		}
	}
	for linkIdx := range z.chain.len() {
		link := z.Link(linkIdx)
		linkName := link.Name()
		linkTTL := link.TTL()
		if linkRR, err := dns.NewRRset(linkName, link.Type(), linkTTL, [][]byte{link.AppendData(nil)}); err == nil {
			extraSets = append(extraSets, linkRR)
		}
		sigs := make([][]byte, 0, nKeys)
		base := (len(z.owned) + linkIdx) * nKeys
		for k := range nKeys {
			sig := z.signatures.get(base + k)
			if len(sig.data) >= signerAt {
				sigs = append(sigs, sig.AppendData(nil, z.name))
			}
		}
		if len(sigs) > 0 {
			if rrs, err := dns.NewRRset(linkName, dns.TypeRRSIG, linkTTL, sigs); err == nil {
				extraSets = append(extraSets, rrs)
			}
		}
	}
	updated, changed, err := dns.RecomputeZONEMD(z.zone, extraSets...)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	z.zone = updated
	signTime := now
	if signTime.IsZero() {
		signTime = s.lastNow
	}
	if signTime.IsZero() {
		signTime = time.Now()
	}
	for k := range nKeys {
		slot := zonemdItem*nKeys + k
		z.signatures.at[slot] = 0
		if err := s.sign(slot, signTime); err != nil {
			return err
		}
	}
	return nil
}
