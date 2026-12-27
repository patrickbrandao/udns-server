package dnssec

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"slices"
	"sort"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// MaxPresignedNSEC3Iterations caps NSEC3 hash iterations computed while answering queries for
// externally signed secondary zones (RFC 9276 §3.2, matching validate.maxIterations).
const MaxPresignedNSEC3Iterations = 150

type presignedSigSet struct {
	ttl  uint32   // wire TTL received from primary (for faithful AXFR re-export)
	sigs [][]byte // raw RRSIG RDATAs (including uncompressed signer name)
}

type presignedNSECLink struct {
	owner dns.Name // lower case
	ttl   uint32
	data  []byte // raw NSEC RDATA
	sigs  presignedSigSet
}

type presignedNSEC3Link struct {
	owner  dns.Name // lower case (<b32hex>.<zone>)
	hash   hash     // decoded 20-byte owner hash
	optOut bool
	ttl    uint32
	data   []byte // raw NSEC3 RDATA
	sigs   presignedSigSet
}

// PresignedZone is an immutable DNSSEC index attached to a transferred Secondary *dns.Zone
// built from received RRSIG, NSEC, and NSEC3 records (specs/019, D-0062).
//
// Separating NSEC, NSEC3, and RRSIG from the main dns.Zone tree prevents NSEC3 owner hashes
// from polluting dns.Zone.Lookup (RFC 5155 §7.2.8) while providing O(1) signature lookup by
// set position and O(log N) NSEC/NSEC3 proof resolution (including Opt-Out).
// It never mutates after construction and is safe for concurrent use without locks.
type PresignedZone struct {
	zone       *dns.Zone
	denial     Denial
	hasChain   bool
	setSigs    []presignedSigSet
	nsecs      []presignedNSECLink
	nsec3s     []presignedNSEC3Link
	iterations int
	salt       []byte
	hasOptOut  bool
	apexPos    int
	hasApex    bool
	// extraRecords retains any transferred DNSSEC records outside the active chain or owned sets
	// (e.g. a secondary NSEC3 salt chain during rollover) so outbound AXFR preserves them verbatim.
	extraRecords []dns.Record
	memBytes     int64
}

type presignedSigKey struct {
	owner   dns.Name
	covered dns.Type
}

type nsec3ParamKey struct {
	iterations uint16
	salt       string
}

type parsedNSEC3 struct {
	link       presignedNSEC3Link
	iterations uint16
	salt       string
}

// BuildPresigned constructs a *dns.Zone from transferred RRsets of a Secondary zone.
//
// When sets contain no in-zone RRSIG, NSEC, or NSEC3 records, BuildPresigned returns a plain
// dns.NewZone(zname, sets) with Attached() == nil (zero overhead for unsigned zones).
// Otherwise it excludes RRSIG, NSEC, and NSEC3 from the main lookup tree and attaches an
// immutable *PresignedZone via Zone.With.
func BuildPresigned(zname dns.Name, sets []dns.RRset) *dns.Zone {
	zname = zname.Lower()
	var (
		dataSets     []dns.RRset
		sigGroups    map[presignedSigKey]*presignedSigSet
		sigOrder     []presignedSigKey
		rawNSECs     []presignedNSECLink
		rawNSEC3s    []parsedNSEC3
		extraRecords []dns.Record
	)
	for _, s := range sets {
		switch s.Type {
		case dns.TypeRRSIG:
			if !s.Name.IsSubdomainOf(zname) {
				continue
			}
			owner := s.Name.Lower()
			for r := range s.Records() {
				if len(r.Data) < signerAt+1 {
					continue
				}
				covered := dns.Type(binary.BigEndian.Uint16(r.Data[:2]))
				k := presignedSigKey{owner: owner, covered: covered}
				if sigGroups == nil {
					sigGroups = make(map[presignedSigKey]*presignedSigSet)
				}
				g, ok := sigGroups[k]
				if !ok {
					g = &presignedSigSet{ttl: r.TTL}
					sigGroups[k] = g
					sigOrder = append(sigOrder, k)
				}
				if !containsBytes(g.sigs, r.Data) {
					g.sigs = append(g.sigs, r.Data)
				}
			}
		case dns.TypeNSEC:
			if !s.Name.IsSubdomainOf(zname) {
				continue
			}
			owner := s.Name.Lower()
			for r := range s.Records() {
				rawNSECs = append(rawNSECs, presignedNSECLink{
					owner: owner,
					ttl:   r.TTL,
					data:  r.Data,
				})
			}
		case dns.TypeNSEC3:
			if !s.Name.IsSubdomainOf(zname) {
				continue
			}
			owner := s.Name.Lower()
			for r := range s.Records() {
				if parsed, ok := parsePresignedNSEC3(zname, owner, r.TTL, r.Data); ok {
					rawNSEC3s = append(rawNSEC3s, parsed)
				} else {
					extraRecords = append(extraRecords, dns.Record{
						Name:  owner,
						Type:  dns.TypeNSEC3,
						Class: dns.ClassIN,
						TTL:   r.TTL,
						Data:  r.Data,
					})
				}
			}
		default:
			dataSets = append(dataSets, s)
		}
	}

	if len(sigGroups) == 0 && len(rawNSECs) == 0 && len(rawNSEC3s) == 0 && len(extraRecords) == 0 {
		base, _ := dns.NewZone(zname, dataSets)
		return base
	}

	base, _ := dns.NewZone(zname, dataSets)
	pz := &PresignedZone{
		zone:    base,
		setSigs: make([]presignedSigSet, base.NumSets()),
	}

	usedSigs := make(map[presignedSigKey]bool, len(sigGroups))
	takeSigs := func(owner dns.Name, covered dns.Type) presignedSigSet {
		k := presignedSigKey{owner: owner, covered: covered}
		g, ok := sigGroups[k]
		if !ok {
			return presignedSigSet{}
		}
		usedSigs[k] = true
		return *g
	}

	// Bind received RRSIGs to every authoritative RRset position in base.
	// RFC 4035 §2.2: delegation NS and records below a delegation cut are never signed.
	for i := range base.NumNames() {
		n := base.NameAt(i)
		owner := n.Name.Lower()
		for j := range n.NumSets() {
			t := n.Type(j)
			if !isSigned(&n, t) {
				continue
			}
			pz.setSigs[n.FirstSet+j] = takeSigs(owner, t)
		}
	}

	// Select the active NSEC3 chain (if any) matching apex NSEC3PARAM or the largest valid group.
	activeNSEC3, activeParam, hasParam, otherNSEC3 := selectNSEC3Chain(base, rawNSEC3s)

	// Decide active denial chain (prefer NSEC3 when apex NSEC3PARAM exists or no NSEC exists).
	useNSEC3 := len(activeNSEC3) > 0 && (hasParam || len(rawNSECs) == 0)
	switch {
	case useNSEC3:
		pz.denial = NSEC3
		pz.hasChain = true
		pz.iterations = int(activeParam.iterations)
		if len(activeParam.salt) > 0 {
			pz.salt = []byte(activeParam.salt)
		}
		slices.SortFunc(activeNSEC3, func(a, b presignedNSEC3Link) int {
			return bytes.Compare(a.hash[:], b.hash[:])
		})
		dedup := activeNSEC3[:0]
		for _, l := range activeNSEC3 {
			if len(dedup) > 0 && dedup[len(dedup)-1].hash == l.hash {
				extraRecords = append(extraRecords, dns.Record{
					Name: l.owner, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
				})
				continue
			}
			l.sigs = takeSigs(l.owner, dns.TypeNSEC3)
			if l.optOut {
				pz.hasOptOut = true
			}
			dedup = append(dedup, l)
		}
		pz.nsec3s = dedup
		apexHash := iteratedHash(base.Name(), pz.salt, pz.iterations)
		if idx, m := sort.Find(len(pz.nsec3s), func(i int) int { return bytes.Compare(apexHash[:], pz.nsec3s[i].hash[:]) }); m {
			pz.apexPos, pz.hasApex = base.NumSets()+idx, true
		}
		for _, r := range rawNSECs {
			extraRecords = append(extraRecords, dns.Record{
				Name: r.owner, Type: dns.TypeNSEC, Class: dns.ClassIN, TTL: r.ttl, Data: r.data,
			})
		}
		for _, l := range otherNSEC3 {
			extraRecords = append(extraRecords, dns.Record{
				Name: l.owner, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
			})
		}
	case len(rawNSECs) > 0:
		pz.denial = NSEC
		pz.hasChain = true
		slices.SortFunc(rawNSECs, func(a, b presignedNSECLink) int {
			return a.owner.Compare(b.owner)
		})
		dedup := rawNSECs[:0]
		for _, l := range rawNSECs {
			if len(dedup) > 0 && dedup[len(dedup)-1].owner == l.owner {
				extraRecords = append(extraRecords, dns.Record{
					Name: l.owner, Type: dns.TypeNSEC, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
				})
				continue
			}
			l.sigs = takeSigs(l.owner, dns.TypeNSEC)
			dedup = append(dedup, l)
		}
		pz.nsecs = dedup
		for _, l := range activeNSEC3 {
			extraRecords = append(extraRecords, dns.Record{
				Name: l.owner, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
			})
		}
		for _, l := range otherNSEC3 {
			extraRecords = append(extraRecords, dns.Record{
				Name: l.owner, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
			})
		}
	default:
		// No active chain (e.g. RRSIG-only or unsupported NSEC3 iterations): preserve for AXFR.
		for _, l := range otherNSEC3 {
			extraRecords = append(extraRecords, dns.Record{
				Name: l.owner, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: l.ttl, Data: l.data,
			})
		}
	}

	// Preserve any unattached RRSIGs (e.g. covering extraRecords) for faithful AXFR re-export.
	for _, k := range sigOrder {
		if usedSigs[k] {
			continue
		}
		g := sigGroups[k]
		for _, d := range g.sigs {
			extraRecords = append(extraRecords, dns.Record{
				Name:  k.owner,
				Type:  dns.TypeRRSIG,
				Class: dns.ClassIN,
				TTL:   g.ttl,
				Data:  d,
			})
		}
	}
	pz.extraRecords = extraRecords
	pz.memBytes = pz.computeEstimatedBytes()
	return base.With(pz)
}

func containsBytes(list [][]byte, target []byte) bool {
	for _, b := range list {
		if bytes.Equal(b, target) {
			return true
		}
	}
	return false
}

func parsePresignedNSEC3(zname, owner dns.Name, ttl uint32, data []byte) (parsedNSEC3, bool) {
	if owner.NumLabels() != zname.NumLabels()+1 || !owner.Parent().Equal(zname) {
		return parsedNSEC3{}, false
	}
	var wireBuf [dns.MaxNameLen]byte
	wire := owner.AppendWire(wireBuf[:0])
	if len(wire) < 1+hashLabelLen || wire[0] != hashLabelLen {
		return parsedNSEC3{}, false
	}
	var ownerHash hash
	n, err := base32Hex.Decode(ownerHash[:], wire[1:1+hashLabelLen])
	if err != nil || n != hashLen {
		return parsedNSEC3{}, false
	}
	// NSEC3 RDATA: hashAlg(1) | flags(1) | iterations(2) | saltLen(1) | salt | nextHashLen(1) | nextHash | bitmaps
	if len(data) < 6 {
		return parsedNSEC3{}, false
	}
	hashAlg := data[0]
	flags := data[1]
	iterations := binary.BigEndian.Uint16(data[2:4])
	saltLen := int(data[4])
	if hashAlg != hashSHA1 || flags > 1 || iterations > MaxPresignedNSEC3Iterations {
		return parsedNSEC3{}, false
	}
	nextLenOff := 5 + saltLen
	if nextLenOff >= len(data) {
		return parsedNSEC3{}, false
	}
	nextHashLen := int(data[nextLenOff])
	if nextHashLen != hashLen || nextLenOff+1+nextHashLen > len(data) {
		return parsedNSEC3{}, false
	}
	salt := string(data[5:nextLenOff])
	return parsedNSEC3{
		link: presignedNSEC3Link{
			owner:  owner,
			hash:   ownerHash,
			optOut: flags == 1,
			ttl:    ttl,
			data:   data,
		},
		iterations: iterations,
		salt:       salt,
	}, true
}

func selectNSEC3Chain(base *dns.Zone, raw []parsedNSEC3) (active []presignedNSEC3Link, chosen nsec3ParamKey, hasApexParam bool, other []presignedNSEC3Link) {
	if len(raw) == 0 {
		return nil, nsec3ParamKey{}, false, nil
	}
	groups := make(map[nsec3ParamKey][]presignedNSEC3Link)
	var keys []nsec3ParamKey
	for _, r := range raw {
		k := nsec3ParamKey{iterations: r.iterations, salt: r.salt}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], r.link)
	}

	// RFC 5155 §4 / §7.2: prefer the NSEC3 chain matching an apex NSEC3PARAM record.
	if paramSet, ok := base.FindSet(base.Name(), dns.TypeNSEC3PARAM); ok {
		for r := range paramSet.Records() {
			if len(r.Data) < 5 || r.Data[0] != hashSHA1 || r.Data[1] != 0 {
				continue
			}
			iters := binary.BigEndian.Uint16(r.Data[2:4])
			saltLen := int(r.Data[4])
			if iters > MaxPresignedNSEC3Iterations || 5+saltLen != len(r.Data) {
				continue
			}
			k := nsec3ParamKey{iterations: iters, salt: string(r.Data[5:])}
			if list := groups[k]; len(list) > 0 {
				chosen = k
				hasApexParam = true
				break
			}
		}
	}

	if !hasApexParam {
		// Deterministic selection: largest group, then fewest iterations, then lexicographic salt.
		slices.SortFunc(keys, func(a, b nsec3ParamKey) int {
			return cmp.Or(
				cmp.Compare(len(groups[b]), len(groups[a])),
				cmp.Compare(a.iterations, b.iterations),
				cmp.Compare(a.salt, b.salt),
			)
		})
		chosen = keys[0]
	}

	active = groups[chosen]
	for _, k := range keys {
		if k != chosen {
			other = append(other, groups[k]...)
		}
	}
	return active, chosen, hasApexParam, other
}

// Zone returns the base dns.Zone (without RRSIG/NSEC/NSEC3 nodes) to which p is attached.
func (p *PresignedZone) Zone() *dns.Zone { return p.zone }

// Denial returns the active denial-of-existence scheme (NSEC or NSEC3).
func (p *PresignedZone) Denial() Denial { return p.denial }

// HasChain reports whether p has an active NSEC or NSEC3 denial-of-existence chain.
func (p *PresignedZone) HasChain() bool { return p.hasChain }

// HasOptOut reports whether any link in p's active NSEC3 chain sets the Opt-Out flag.
func (p *PresignedZone) HasOptOut() bool { return p.hasOptOut }

// NSEC3Params returns the active NSEC3 hash parameters and whether any link sets Opt-Out.
func (p *PresignedZone) NSEC3Params() (iterations int, salt []byte, hasOptOut bool) {
	return p.iterations, slices.Clone(p.salt), p.hasOptOut
}

// NumLinks returns the number of links in the active NSEC or NSEC3 chain.
func (p *PresignedZone) NumLinks() int {
	if p.denial == NSEC {
		return len(p.nsecs)
	}
	return len(p.nsec3s)
}

// NumSignatures implements dns.Signatures for base RRsets and active chain links.
func (p *PresignedZone) NumSignatures(position int) int {
	if position < 0 {
		return 0
	}
	if position < len(p.setSigs) {
		return len(p.setSigs[position].sigs)
	}
	linkIdx := position - p.zone.NumSets()
	if p.denial == NSEC {
		if linkIdx >= 0 && linkIdx < len(p.nsecs) {
			return len(p.nsecs[linkIdx].sigs.sigs)
		}
		return 0
	}
	if linkIdx >= 0 && linkIdx < len(p.nsec3s) {
		return len(p.nsec3s[linkIdx].sigs.sigs)
	}
	return 0
}

// AppendSignature implements dns.Signatures by appending the i-th raw RRSIG RDATA for position.
func (p *PresignedZone) AppendSignature(dst []byte, position, i int) []byte {
	if position < 0 || i < 0 {
		return dst
	}
	if position < len(p.setSigs) {
		sigs := p.setSigs[position].sigs
		if i < len(sigs) {
			return append(dst, sigs[i]...)
		}
		return dst
	}
	linkIdx := position - p.zone.NumSets()
	if p.denial == NSEC {
		if linkIdx >= 0 && linkIdx < len(p.nsecs) && i < len(p.nsecs[linkIdx].sigs.sigs) {
			return append(dst, p.nsecs[linkIdx].sigs.sigs[i]...)
		}
		return dst
	}
	if linkIdx >= 0 && linkIdx < len(p.nsec3s) && i < len(p.nsec3s[linkIdx].sigs.sigs) {
		return append(dst, p.nsec3s[linkIdx].sigs.sigs[i]...)
	}
	return dst
}

// SetSignatureTTL returns the original wire TTL received for the RRSIGs covering base set position.
func (p *PresignedZone) SetSignatureTTL(position int) uint32 {
	if position >= 0 && position < len(p.setSigs) {
		return p.setSigs[position].ttl
	}
	return 0
}

// LinkSignatureTTL returns the original wire TTL received for the RRSIGs covering chain link pos.
func (p *PresignedZone) LinkSignatureTTL(pos int) uint32 {
	linkIdx := pos - p.zone.NumSets()
	if p.denial == NSEC {
		if linkIdx >= 0 && linkIdx < len(p.nsecs) {
			return p.nsecs[linkIdx].sigs.ttl
		}
		return 0
	}
	if linkIdx >= 0 && linkIdx < len(p.nsec3s) {
		return p.nsec3s[linkIdx].sigs.ttl
	}
	return 0
}

// FindProof locates the active chain link matching or covering name in O(log N) time.
// The returned pos is >= p.Zone().NumSets() when ok is true.
func (p *PresignedZone) FindProof(name dns.Name) (pos int, matches bool, ok bool) {
	if !p.hasChain {
		return 0, false, false
	}
	if p.denial == NSEC {
		i, m := sort.Find(len(p.nsecs), func(i int) int { return name.Compare(p.nsecs[i].owner) })
		if !m {
			if i == 0 {
				i = len(p.nsecs) - 1
			} else {
				i--
			}
		}
		return p.zone.NumSets() + i, m, true
	}
	if p.hasApex && name.Equal(p.zone.Name()) {
		return p.apexPos, true, true
	}
	h := iteratedHash(name, p.salt, p.iterations)
	i, m := sort.Find(len(p.nsec3s), func(i int) int { return bytes.Compare(h[:], p.nsec3s[i].hash[:]) })
	if !m {
		if i == 0 {
			i = len(p.nsec3s) - 1
		} else {
			i--
		}
	}
	return p.zone.NumSets() + i, m, true
}

// LinkName returns the owner name of the active chain link at pos.
func (p *PresignedZone) LinkName(pos int) dns.Name {
	linkIdx := pos - p.zone.NumSets()
	if p.denial == NSEC {
		return p.nsecs[linkIdx].owner
	}
	return p.nsec3s[linkIdx].owner
}

// LinkType returns the RR type of the active chain link at pos (NSEC or NSEC3).
func (p *PresignedZone) LinkType(_ int) dns.Type { return p.denial.Type() }

// LinkTTL returns the wire TTL of the active chain link at pos.
func (p *PresignedZone) LinkTTL(pos int) uint32 {
	linkIdx := pos - p.zone.NumSets()
	if p.denial == NSEC {
		return p.nsecs[linkIdx].ttl
	}
	return p.nsec3s[linkIdx].ttl
}

// AppendLinkData appends the wire RDATA of the active chain link at pos to dst.
func (p *PresignedZone) AppendLinkData(dst []byte, pos int) []byte {
	linkIdx := pos - p.zone.NumSets()
	if p.denial == NSEC {
		return append(dst, p.nsecs[linkIdx].data...)
	}
	return append(dst, p.nsec3s[linkIdx].data...)
}

// ExtraRecords returns any preserved DNSSEC records outside the active chain and owned sets
// (used by outbound AXFR re-export).
func (p *PresignedZone) ExtraRecords() []dns.Record { return slices.Clip(p.extraRecords) }

// EstimatedBytes returns the estimated in-memory footprint of the presigned DNSSEC index in bytes.
func (p *PresignedZone) EstimatedBytes() int64 {
	if p == nil {
		return 0
	}
	return p.memBytes
}

func (p *PresignedZone) computeEstimatedBytes() int64 {
	const (
		structSize   = 160
		sigSetSize   = 32
		nsecSize     = 80
		nsec3Size    = 104
		recordSize   = 64
		sliceHdrSize = 24
	)
	total := int64(structSize + len(p.salt))
	total += int64(len(p.setSigs)) * sigSetSize
	for i := range p.setSigs {
		for _, d := range p.setSigs[i].sigs {
			total += sliceHdrSize + int64(len(d))
		}
	}
	total += int64(len(p.nsecs)) * nsecSize
	for i := range p.nsecs {
		l := &p.nsecs[i]
		total += int64(l.owner.Len() + len(l.data))
		for _, d := range l.sigs.sigs {
			total += sliceHdrSize + int64(len(d))
		}
	}
	total += int64(len(p.nsec3s)) * nsec3Size
	for i := range p.nsec3s {
		l := &p.nsec3s[i]
		total += int64(l.owner.Len() + len(l.data))
		for _, d := range l.sigs.sigs {
			total += sliceHdrSize + int64(len(d))
		}
	}
	total += int64(len(p.extraRecords)) * recordSize
	for i := range p.extraRecords {
		r := &p.extraRecords[i]
		total += int64(r.Name.Len() + len(r.Data))
	}
	return total
}
