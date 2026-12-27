package dnssec

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // the only hash that NSEC3 has (RFC 5155, section 11); it hides names, and signs nothing
	"encoding/base32"
	"encoding/binary"
	"slices"
	"sort"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Denial is how a zone proves what it does not have (D-0016).
type Denial uint8

// Kinds of denial. The zero value is the default.
const (
	// NSEC3 is RFC 5155, with the settings of RFC 9276: no iterations, no salt and no opt-out.
	NSEC3 Denial = iota
	// NSEC is RFC 4034, section 4. Anyone can list the names of the zone.
	NSEC
)

// Type returns the type of the records of the chain.
func (d Denial) Type() dns.Type {
	if d == NSEC {
		return dns.TypeNSEC
	}
	return dns.TypeNSEC3
}

// String returns the name of the type.
func (d Denial) String() string { return d.Type().String() }

const (
	// hashSHA1 is the number of SHA-1 in an NSEC3 record.
	hashSHA1 = 1
	hashLen  = sha1.Size
	// hashLabelLen is the length of a hash as the label of a name, in Base32.
	hashLabelLen = 32
	// maxNSEC3Zone is the largest length of the name of a zone that has NSEC3 records, whose names
	// have one more label (RFC 5155, section 10.1).
	maxNSEC3Zone = dns.MaxNameLen - 1 - hashLabelLen
)

// nsec3Param is the data of the NSEC3PARAM record (RFC 5155, section 4.2), and what the one of an
// NSEC3 record begins with: the hash, no flags, no iterations, and a salt of length zero.
var nsec3Param = []byte{hashSHA1, 0, 0, 0, 0}

type hash [hashLen]byte

// hashName returns the hash of a name with the settings of nsec3Param.
func hashName(name dns.Name) hash { return iteratedHash(name, nil, 0) }

// iteratedHash is the hash of RFC 5155, section 5.
func iteratedHash(name dns.Name, salt []byte, iterations int) hash {
	var buf [dns.MaxNameLen + 255]byte
	h := hash(sha1.Sum(append(name.Lower().AppendWire(buf[:0]), salt...))) //nolint:gosec // see the import
	for range iterations {
		h = sha1.Sum(append(append(buf[:0], h[:]...), salt...)) //nolint:gosec // the same
	}
	return h
}

// base32Hex is the form of a hash in a name (RFC 5155, section 3), in lower case as in the canonical
// form of the name.
var base32Hex = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

// chain has the NSEC3 or the NSEC records of a zone, in order. Each one leads to the next, and the
// last one to the first.
type chain struct {
	denial Denial
	hashed []hashedLink // with NSEC3
	named  []namedLink  // with NSEC
	// nodeLinks precompiles, for each zone node index, the matching NSEC3 link index in hashed
	// (or -1 for delegated nodes), updated incrementally on point edits (specs/006, F16, D-0063).
	nodeLinks []int32
	// bitmaps has the bit maps of types, each one once: most names have the same few.
	bitmaps []string
	ttl     uint32
	merged  bool // two names have the same hash
}

// hashedLink has no pointer, so that a large zone gives the garbage collector nothing to look at.
type hashedLink struct {
	hash  hash
	types uint32 // in bitmaps
}

type namedLink struct {
	name  dns.Name // in lower case
	types uint32
}

func (c *chain) len() int { return len(c.hashed) + len(c.named) }

// types returns the bit maps of the record at i.
func (c *chain) types(i int) string {
	if c.denial == NSEC {
		return c.bitmaps[c.named[i].types]
	}
	return c.bitmaps[c.hashed[i].types]
}

// appendData appends to dst the data of the record at i. In the one of an NSEC record, the name is in
// lower case, although RFC 6840, section 5.1, lets it be in any: so it is the same for who
// follows RFC 4034, which is the other way.
func (c *chain) appendData(dst []byte, i int) []byte {
	next := i + 1
	if next == c.len() {
		next = 0
	}
	if c.denial == NSEC {
		dst = c.named[next].name.AppendWire(dst)
	} else {
		dst = append(append(dst, nsec3Param...), hashLen)
		dst = append(dst, c.hashed[next].hash[:]...)
	}
	return append(dst, c.types(i)...)
}

// find returns the record that has the name (matches) or, when none does, the one that proves that
// it does not have one: the one before the place where it would be (RFC 5155, section 1.3).
func (c *chain) find(name dns.Name) (i int, matches bool) {
	if c.denial == NSEC {
		i, matches = sort.Find(len(c.named), func(i int) int { return name.Compare(c.named[i].name) })
	} else {
		h := hashName(name)
		i, matches = sort.Find(len(c.hashed), func(i int) int { return bytes.Compare(h[:], c.hashed[i].hash[:]) })
	}
	switch {
	case matches:
		return i, true
	case i == 0: // the last one goes around to the first
		return c.len() - 1, false
	default:
		return i - 1, false
	}
}

// layout is what a zone has to have signed.
type layout struct {
	// owned has the positions, in the zone, of the sets that are signed, in order: not the NS
	// records of a delegation, nor what is below it (RFC 4035, section 2.2).
	owned []int32
	chain chain
}

// chainBuilder makes the chain of a zone while its names are looked at.
type chainBuilder struct {
	chain
	hash  func(dns.Name) hash // hashName, but in a test
	known map[string]uint32   // the place of each of bitmaps
	buf   []byte
	types []dns.Type
	gone  []hash // of the records that the chain before has, and this one does not
}

// newLayout looks at a zone. old is the same zone as it was before, or nil: with NSEC3, only the names
// that are not the same are hashed, and the rest of the chain is copied. On point edits from dns.Zone.Patch,
// patchLayoutIncremental updates only the affected NSEC3 hash intervals and precompiled coverage pointers
// without scanning the full zone (specs/006, F16, D-0063).
func newLayout(zone *dns.Zone, d Denial, hashOf func(dns.Name) hash, old *Zone) layout {
	if old != nil && d == NSEC3 && old.chain.denial == NSEC3 && !old.chain.merged && old.name == zone.Name().Lower() {
		if changed, ok := zone.IncrementalFrom(old.zone); ok &&
			len(changed) > 0 && len(changed) <= zone.NumNames()/8+4 && len(old.chain.nodeLinks) == old.zone.NumNames() {
			if l, ok := patchLayoutIncremental(zone, hashOf, old, changed); ok {
				return l
			}
		}
		if l, ok := patchLayout(zone, hashOf, old); ok {
			return l
		}
	}
	b := chainBuilder{chain: chain{denial: d}, hash: hashOf, known: map[string]uint32{}}
	b.ttl, _ = zone.NegativeTTL()
	owned := make([]int32, 0, zone.NumSets())
	if d == NSEC {
		b.named = make([]namedLink, 0, zone.NumNames())
	} else {
		size := 0 // exactly, because some zones have many more names without records than with them
		for i := range zone.NumNames() {
			if zone.NameAt(i).Place != dns.Delegated {
				size += 1 + emptyAbove(zone, i)
			}
		}
		b.hashed = make([]hashedLink, 0, size)
	}
	for i := range zone.NumNames() {
		n := zone.NameAt(i)
		owned = appendOwned(owned, &n)
		b.addName(zone, i, &n)
	}
	if d == NSEC3 {
		slices.SortFunc(b.hashed, compareHashes)
		b.merge()
		b.nodeLinks = buildNodeLinks(zone, b.hashed, hashOf)
	}
	return layout{owned: owned, chain: b.chain}
}

func findOrderIndex(zone *dns.Zone, order string) (int, bool) {
	i := sort.Search(zone.NumNames(), func(i int) bool {
		return zone.NameAt(i).Order >= order
	})
	return i, i < zone.NumNames() && zone.NameAt(i).Order == order
}

func findHashIndex(hashed []hashedLink, h hash) int32 {
	i, ok := sort.Find(len(hashed), func(i int) int { return bytes.Compare(h[:], hashed[i].hash[:]) })
	if !ok {
		return -1
	}
	return int32(i & 0x7fffffff)
}

func buildNodeLinks(zone *dns.Zone, hashed []hashedLink, hashOf func(dns.Name) hash) []int32 {
	links := make([]int32, zone.NumNames())
	for i := range zone.NumNames() {
		n := zone.NameAt(i)
		if n.Place == dns.Delegated {
			links[i] = -1
			continue
		}
		links[i] = findHashIndex(hashed, hashOf(n.Name))
	}
	return links
}

func hasNodeType(n *dns.ZoneName, t dns.Type) bool {
	for i := range n.NumSets() {
		if n.Type(i) == t {
			return true
		}
	}
	return false
}

func isCutBoundary(n *dns.ZoneName) bool {
	return n.Place == dns.Delegation ||
		(n.Order != "" && n.Name.IsWildcard() && hasNodeType(n, dns.TypeNS)) ||
		hasNodeType(n, dns.TypeDNAME)
}

// patchLayoutIncremental updates only the NSEC3 links and precompiled node coverage pointers
// touched by a point edit from dns.Zone.Patch (specs/006, F16, D-0063).
func patchLayoutIncremental(zone *dns.Zone, hashOf func(dns.Name) hash, old *Zone, changedKeys []string) (layout, bool) {
	oldAffected := make([]int, 0, len(changedKeys)*2)
	newAffected := make([]int, 0, len(changedKeys)*2)
	oldCount, newCount := old.zone.NumNames(), zone.NumNames()

	for _, ck := range changedKeys {
		oi, oFound := findOrderIndex(old.zone, ck)
		ni, nFound := findOrderIndex(zone, ck)
		var on, nn dns.ZoneName
		if oFound {
			on = old.zone.NameAt(oi)
		}
		if nFound {
			nn = zone.NameAt(ni)
		}
		if oFound && isCutBoundary(&on) || nFound && isCutBoundary(&nn) || (oFound && nFound && on.Place != nn.Place) {
			// Delegation boundary change may affect an entire subtree; fall back to patchLayout.
			return layout{}, false
		}
		if oFound {
			oldAffected = append(oldAffected, oi)
			if oi+1 < oldCount {
				oldAffected = append(oldAffected, oi+1)
			}
		} else if oi < oldCount {
			oldAffected = append(oldAffected, oi)
		}
		if nFound {
			newAffected = append(newAffected, ni)
			if ni+1 < newCount {
				newAffected = append(newAffected, ni+1)
			}
		} else if ni < newCount {
			newAffected = append(newAffected, ni)
		}
	}
	slices.Sort(oldAffected)
	oldAffected = slices.Compact(oldAffected)
	slices.Sort(newAffected)
	newAffected = slices.Compact(newAffected)

	b := chainBuilder{chain: chain{denial: NSEC3, bitmaps: slices.Clip(old.chain.bitmaps)}, hash: hashOf, known: map[string]uint32{}}
	for i, types := range b.bitmaps {
		b.known[types] = uint32(i & 0xffffffff)
	}
	b.ttl, _ = zone.NegativeTTL()

	// Pair up affected old/new indices by canonical Order and skip unchanged nodes.
	ai, bi := 0, 0
	sameStructure := oldCount == newCount && old.zone.NumSets() == zone.NumSets()
	for ai < len(oldAffected) && bi < len(newAffected) {
		oi, ni := oldAffected[ai], newAffected[bi]
		o := old.zone.NameAt(oi)
		n := zone.NameAt(ni)
		switch {
		case o.Order < n.Order:
			b.remove(old.zone, oi, &o)
			sameStructure = false
			ai++
		case o.Order > n.Order:
			b.addName(zone, ni, &n)
			sameStructure = false
			bi++
		default:
			if sameTypes(&n, &o) && emptyAbove(zone, ni) == emptyAbove(old.zone, oi) {
				if oi != ni || n.FirstSet != o.FirstSet {
					sameStructure = false
				}
			} else {
				sameStructure = false
				b.remove(old.zone, oi, &o)
				b.addName(zone, ni, &n)
			}
			ai++
			bi++
		}
	}
	for ; ai < len(oldAffected); ai++ {
		oi := oldAffected[ai]
		o := old.zone.NameAt(oi)
		b.remove(old.zone, oi, &o)
		sameStructure = false
	}
	for ; bi < len(newAffected); bi++ {
		ni := newAffected[bi]
		n := zone.NameAt(ni)
		b.addName(zone, ni, &n)
		sameStructure = false
	}

	var owned []int32
	if sameStructure {
		owned = old.owned
	} else {
		owned = make([]int32, 0, zone.NumSets())
		for i := range newCount {
			n := zone.NameAt(i)
			owned = appendOwned(owned, &n)
		}
	}

	added := b.hashed
	if len(added)+len(b.gone) == 0 {
		b.hashed = old.chain.hashed
		if sameStructure {
			b.nodeLinks = old.chain.nodeLinks
		} else {
			b.nodeLinks = buildNodeLinks(zone, b.hashed, hashOf)
		}
		return layout{owned: owned, chain: b.chain}, true
	}

	slices.SortFunc(added, compareHashes)
	slices.SortFunc(b.gone, func(a, b hash) int { return bytes.Compare(a[:], b[:]) })

	// Track old->new index remapping in O(len(old.chain.hashed)) so unchanged nodes update their
	// precompiled NSEC3 coverage pointer in O(1) without rehashing any unchanged name!
	oldToNew := make([]int32, len(old.chain.hashed))
	b.hashed = make([]hashedLink, 0, max(0, len(old.chain.hashed)-len(b.gone)+len(added)))
	gone := b.gone
	put := func(l hashedLink) bool {
		if n := len(b.hashed); n > 0 && b.hashed[n-1].hash == l.hash {
			return false
		}
		b.hashed = append(b.hashed, l)
		return true
	}
	for oldIdx, l := range old.chain.hashed {
		if len(gone) > 0 && gone[0] == l.hash {
			oldToNew[oldIdx] = -1
			gone = gone[1:]
			continue
		}
		for len(added) > 0 && bytes.Compare(added[0].hash[:], l.hash[:]) < 0 {
			if !put(added[0]) {
				return layout{}, false
			}
			added = added[1:]
		}
		oldToNew[oldIdx] = int32(len(b.hashed) & 0x7fffffff)
		if !put(l) {
			return layout{}, false
		}
	}
	for _, l := range added {
		if !put(l) {
			return layout{}, false
		}
	}
	if len(gone) != 0 {
		return layout{}, false
	}

	// Update precompiled nodeLinks using oldToNew for unchanged nodes (by canonical Order alignment)
	// and findHashIndex only for newly inserted/changed nodes.
	newLinks := make([]int32, newCount)
	oj := 0
	for ni := range newCount {
		n := zone.NameAt(ni)
		if n.Place == dns.Delegated {
			newLinks[ni] = -1
			continue
		}
		for oj < oldCount && old.zone.NameAt(oj).Order < n.Order {
			oj++
		}
		if oj < oldCount && old.zone.NameAt(oj).Order == n.Order {
			if oldLink := old.chain.nodeLinks[oj]; oldLink >= 0 && int(oldLink) < len(oldToNew) && oldToNew[oldLink] >= 0 {
				newLinks[ni] = oldToNew[oldLink]
				oj++
				continue
			}
			oj++
		}
		newLinks[ni] = findHashIndex(b.hashed, hashOf(n.Name))
	}
	b.nodeLinks = newLinks
	return layout{owned: owned, chain: b.chain}, true
}

// patchLayout makes the layout of a zone from the one that it had before. It is false when two names
// have the same hash, which is for newLayout to solve.
func patchLayout(zone *dns.Zone, hashOf func(dns.Name) hash, old *Zone) (layout, bool) {
	b := chainBuilder{chain: chain{denial: NSEC3, bitmaps: slices.Clip(old.chain.bitmaps)}, hash: hashOf, known: map[string]uint32{}}
	for i, types := range b.bitmaps {
		b.known[types] = uint32(i & 0xffffffff)
	}
	b.ttl, _ = zone.NegativeTTL()
	owned := make([]int32, 0, zone.NumSets())
	j := 0 // in the names of old
	sameNodes := old.zone.NumNames() == zone.NumNames()
	for i := range zone.NumNames() {
		n := zone.NameAt(i)
		owned = appendOwned(owned, &n)
		same := false
		for ; j < old.zone.NumNames(); j++ {
			o := old.zone.NameAt(j)
			if o.Order > n.Order {
				break
			}
			if o.Order == n.Order && sameTypes(&n, &o) && emptyAbove(zone, i) == emptyAbove(old.zone, j) {
				if i != j {
					sameNodes = false
				}
				same = true
				j++
				break
			}
			sameNodes = false
			b.remove(old.zone, j, &o)
		}
		if !same {
			sameNodes = false
			b.addName(zone, i, &n)
		}
	}
	for ; j < old.zone.NumNames(); j++ {
		o := old.zone.NameAt(j)
		sameNodes = false
		b.remove(old.zone, j, &o)
	}

	added := b.hashed
	if len(added)+len(b.gone) == 0 {
		b.hashed = old.chain.hashed
		if sameNodes && len(old.chain.nodeLinks) == zone.NumNames() {
			b.nodeLinks = old.chain.nodeLinks
		} else {
			b.nodeLinks = buildNodeLinks(zone, b.hashed, hashOf)
		}
		return layout{owned: owned, chain: b.chain}, true
	}
	slices.SortFunc(added, compareHashes)
	slices.SortFunc(b.gone, func(a, b hash) int { return bytes.Compare(a[:], b[:]) })
	b.hashed = make([]hashedLink, 0, max(0, len(old.chain.hashed)-len(b.gone)+len(added)))
	gone := b.gone
	put := func(l hashedLink) bool {
		if n := len(b.hashed); n > 0 && b.hashed[n-1].hash == l.hash {
			return false
		}
		b.hashed = append(b.hashed, l)
		return true
	}
	for _, l := range old.chain.hashed {
		if len(gone) > 0 && gone[0] == l.hash {
			gone = gone[1:]
			continue
		}
		for len(added) > 0 && bytes.Compare(added[0].hash[:], l.hash[:]) < 0 {
			if !put(added[0]) {
				return layout{}, false
			}
			added = added[1:]
		}
		if !put(l) {
			return layout{}, false
		}
	}
	for _, l := range added {
		if !put(l) {
			return layout{}, false
		}
	}
	if len(gone) == 0 {
		b.nodeLinks = buildNodeLinks(zone, b.hashed, hashOf)
		return layout{owned: owned, chain: b.chain}, true
	}
	return layout{}, false
}

// sameTypes reports whether a name has the same types of records, of the same zone, at two times.
func sameTypes(a, b *dns.ZoneName) bool {
	if a.Place != b.Place || a.NumSets() != b.NumSets() {
		return false
	}
	for i := range a.NumSets() {
		if a.Type(i) != b.Type(i) {
			return false
		}
	}
	return true
}

// isSigned reports whether the zone signs its records of type t at a name.
func isSigned(n *dns.ZoneName, t dns.Type) bool {
	// Only the server makes the records of the chain, and not in the zone.
	return !isDenial(t) && (n.Place == dns.InZone || n.Place == dns.Delegation && t == dns.TypeDS)
}

// appendOwned appends to owned the sets of a name that are signed.
func appendOwned(owned []int32, n *dns.ZoneName) []int32 {
	for i := range n.NumSets() {
		if isSigned(n, n.Type(i)) {
			owned = append(owned, int32((n.FirstSet+i)&0x7fffffff))
		}
	}
	return owned
}

// addName adds the records of the name at position i of the zone and, with NSEC3, the ones of the names
// above it that have no others.
func (b *chainBuilder) addName(zone *dns.Zone, i int, n *dns.ZoneName) {
	if n.Place == dns.Delegated {
		return
	}
	if b.denial == NSEC3 {
		above := n.Name
		for range emptyAbove(zone, i) {
			above = above.Parent()
			b.add(above, nil)
		}
	}
	types := b.types[:0]
	signed := false
	for j := range n.NumSets() {
		t := n.Type(j)
		switch {
		case isSigned(n, t):
			signed = true
		case isDenial(t) || t != dns.TypeNS: // the last ones are addresses of the delegated zone
			continue
		}
		types = append(types, t)
	}
	if b.denial == NSEC {
		types = append(types, dns.TypeRRSIG, dns.TypeNSEC) // of the NSEC record itself
	} else if signed {
		types = append(types, dns.TypeRRSIG)
	}
	slices.Sort(types)
	b.add(n.Name, types)
	b.types = types
}

// remove takes away the same that addName adds.
func (b *chainBuilder) remove(zone *dns.Zone, i int, n *dns.ZoneName) {
	if n.Place == dns.Delegated {
		return
	}
	name := n.Name
	for range 1 + emptyAbove(zone, i) {
		b.gone = append(b.gone, b.hash(name))
		name = name.Parent()
	}
}

// emptyAbove returns how many names exist only as parents of the name at that position, without the
// ones that are above the name before it too. Each one has an NSEC3 record (RFC 5155, section
// 7.1).
func emptyAbove(zone *dns.Zone, i int) int {
	if i == 0 { // the name of the zone
		return 0
	}
	return strings.Count(zone.NameAt(i).Order, "\x00") - 1 - zone.SharedLabels(i)
}

// isDenial reports whether t is of the records that go along with the ones of the zone. They are never
// signed as if they were of the zone, nor said to be there by it.
func isDenial(t dns.Type) bool {
	return t == dns.TypeRRSIG || t == dns.TypeNSEC || t == dns.TypeNSEC3
}

// add adds the record of a name, out of order with NSEC3.
func (b *chainBuilder) add(name dns.Name, types []dns.Type) {
	b.buf = dns.AppendTypeBitmaps(b.buf[:0], types)
	if b.denial == NSEC {
		b.named = append(b.named, namedLink{name.Lower(), b.bitmap()})
	} else {
		b.hashed = append(b.hashed, hashedLink{b.hash(name), b.bitmap()})
	}
}

// bitmap returns the place of the bit maps in buf.
func (b *chainBuilder) bitmap() uint32 {
	at, ok := b.known[string(b.buf)]
	if !ok {
		at = uint32(len(b.bitmaps) & 0xffffffff)
		b.bitmaps = append(b.bitmaps, string(b.buf))
		b.known[b.bitmaps[at]] = at
	}
	return at
}

func compareHashes(a, b hashedLink) int { return bytes.Compare(a.hash[:], b.hash[:]) }

// merge leaves a single NSEC3 record for two names with the same hash, with the types of both (RFC
// 5155, section 7.1, step 6). The RFC asks for another salt then, which this server does not have
// (RFC 9276, section 3.1), but no two names like that are known. The zone still works: at worst,
// each of them is said to have the types of the other.
func (b *chainBuilder) merge() {
	kept := b.hashed[:0]
	for _, l := range b.hashed {
		if n := len(kept); n > 0 && kept[n-1].hash == l.hash {
			b.merged = true
			types := append(bitmapTypes(b.bitmaps[kept[n-1].types]), bitmapTypes(b.bitmaps[l.types])...)
			slices.Sort(types)
			b.buf = dns.AppendTypeBitmaps(b.buf[:0], slices.Compact(types))
			kept[n-1].types = b.bitmap()
			continue
		}
		kept = append(kept, l)
	}
	b.hashed = kept
}

// bitmapTypes returns the types in bit maps that AppendTypeBitmaps made.
func bitmapTypes(bitmaps string) (types []dns.Type) {
	for len(bitmaps) > 0 {
		window, size := dns.Type(bitmaps[0])<<8, int(bitmaps[1])
		for i := range 8 * size {
			if bitmaps[2+i/8]&(0x80>>(i%8)) != 0 {
				types = append(types, window|dns.Type(i&0xff))
			}
		}
		bitmaps = bitmaps[2+size:]
	}
	return types
}

// appendLinkRecord appends to dst the record at i in the canonical form (RFC 4034, section 6.2).
// zone is in lower case.
func (c *chain) appendLinkRecord(dst []byte, zone dns.Name, i int) []byte {
	if c.denial == NSEC {
		dst = c.named[i].name.AppendWire(dst)
	} else {
		dst = append(dst, hashLabelLen)
		dst = base32Hex.AppendEncode(dst, c.hashed[i].hash[:])
		dst = zone.AppendWire(dst)
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(c.denial.Type()))
	dst = binary.BigEndian.AppendUint16(dst, uint16(dns.ClassIN))
	dst = binary.BigEndian.AppendUint32(dst, c.ttl)
	at := len(dst)
	dst = c.appendData(append(dst, 0, 0), i)
	binary.BigEndian.PutUint16(dst[at:], uint16((len(dst)-at-2)&0xffff))
	return dst
}

// name returns the name of the record at i.
func (c *chain) name(zone dns.Name, i int) dns.Name {
	if c.denial == NSEC {
		return c.named[i].name
	}
	var label [hashLabelLen]byte
	base32Hex.Encode(label[:], c.hashed[i].hash[:])
	name, _ := zone.Child(string(label[:])) // which fits: see maxNSEC3Zone
	return name
}

// sameLink reports whether the record at i is the same as the one of another chain at j.
func (c *chain) sameLink(i int, o *chain, j int) bool {
	next, other := (i+1)%c.len(), (j+1)%o.len()
	if c.denial != o.denial || c.ttl != o.ttl || c.types(i) != o.types(j) {
		return false
	}
	if c.denial == NSEC {
		return c.named[i].name == o.named[j].name && c.named[next].name == o.named[other].name
	}
	return c.hashed[i].hash == o.hashed[j].hash && c.hashed[next].hash == o.hashed[other].hash
}

// compareLinks returns the order of the names of two records, of chains of the same kind.
func (c *chain) compareLinks(i int, o *chain, j int) int {
	if c.denial == NSEC {
		if c.named[i].name == o.named[j].name {
			return 0
		}
		return c.named[i].name.Compare(o.named[j].name)
	}
	return bytes.Compare(c.hashed[i].hash[:], o.hashed[j].hash[:])
}
