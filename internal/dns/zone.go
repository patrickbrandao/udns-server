package dns

import (
	"cmp"
	"errors"
	"iter"
	"math"
	"slices"
	"strings"
)

// MaxAliases is the largest number of CNAME records that an answer has. The client goes on from
// the last one with another query, so a longer chain still works, and a loop costs little.
const MaxAliases = 8

// Zone is a zone ready to be looked up. It never changes, so any number of goroutines may use it
// without a lock: an edit makes another Zone.
//
// Names are in the canonical order of DNSSEC (RFC 4034, section 6.1), each with a key whose
// bytes have that order. In it, a name comes right before all the names below it. So one binary
// search tells whether a name exists, with or without records of its own, and which is the
// closest one above it that does. It is one search whatever the number of labels, so a name costs
// what its bytes do, to make its key and to compare it: the longest one, of 127 labels, takes
// about ten times as long as a common one.
type Zone struct {
	name      Name
	keys      []string // of the names that have records, without the part of the zone
	nodes     []node   // in the same order
	soa       RRset    // as it goes in a negative answer; without Type when there is none
	soaSerial uint32   // cached SOA serial for O(1) EDNS Zone Version (RFC 9660)
	hasSOA    bool
	apexWild  int32  // O(1) wildcard child directly below apex: node index, wildENT, or none
	hasWild   bool   // true if the zone contains any wildcard label
	links     []link // in order; see Patch
	// problems has first what is of no node, and then the ones of each node, in order.
	problems []Problem

	attached any // see With
}

// node is a name that has records.
type node struct {
	sets []zoneSet // in order of type
	// cut is the index of the delegation that the name is at or below, or none. Of two, one
	// below the other, it is the one above.
	cut int32
	// dname is the index of the highest DNAME ancestor (or self) not under a delegation, or none.
	dname int32
	// parent is the index of the closest ancestor node in z.nodes, or none.
	parent int32
	// wild is the O(1) wildcard child directly below this node: node index, wildENT, or none (F16).
	wild int32
	// short is the index of the shortest set, which is the answer to ANY: of those with the same
	// length, the one of the lowest type.
	short int32
	// first is the position of its first set among the ones of the zone.
	first int32
	// problems is how many of the problems of the zone are of its sets.
	problems int32
}

const (
	none    = -1
	wildENT = -2 // wildcard exists only as an Empty Non-Terminal (RFC 4592 §4.9)
)

// zoneSet is a set of records of a zone, with what goes along with it in an answer.
type zoneSet struct {
	RRset
	extra []extra
	glue  int // how many of extra, from the first, a referral is of no use without
}

// extra is a set for the additional section.
type extra struct {
	set  RRset
	self bool // its name is the one of the set it goes along with
}

// NewZone makes the zone called name from its sets of records, which have to come from NewRRset.
//
// It always makes one. The servers of a group accept edits at the same time, and the result of
// two edits that are good may not be (specs/008): a zone with problems has to answer with what it
// has. Records that have no place in it are left out, and without a SOA there are no negative
// answers. The problems are all that is wrong with the sets: to accept an edit is to have none
// whose Warning is false.
func NewZone(name Name, sets []RRset) (*Zone, []Problem) {
	z := &Zone{name: name, apexWild: none}
	c := checker{z: z}
	entries, names := c.sortSets(sets, false)
	all := make([]zoneSet, len(entries))
	z.keys, z.nodes = make([]string, 0, names), make([]node, 0, names)
	for i := range entries {
		e := &entries[i]
		all[i].RRset = sets[e.index]
		n := len(z.keys) - 1
		if n < 0 || z.keys[n] != e.key {
			z.keys = append(z.keys, e.key)
			z.nodes = append(z.nodes, node{first: int32(i), parent: none, wild: none})
			n++
		}
		first := i - len(z.nodes[n].sets)
		z.nodes[n].sets = all[first : i+1 : i+1]
	}
	for i := range z.nodes {
		z.nodes[i].short = z.nodes[i].shortest()
	}
	z.setCuts(0, len(z.nodes))
	z.setWildcards()
	z.setSOA()
	c.linkAll()
	c.checkApex()
	for i := range z.nodes {
		c.checkNode(i)
	}
	z.problems = c.problems
	return z, z.Problems()
}

func hasWildcardLabel(key string) bool {
	for i := 0; i+1 < len(key); {
		if key[i] == '*' && key[i+1] == 0 {
			return true
		}
		next := strings.IndexByte(key[i:], 0)
		if next < 0 {
			return false
		}
		i += next + 1
	}
	return false
}

// setWildcards precomputes the O(1) parent and direct wildcard child pointers for every node
// in a single linear pass over the canonically ordered keys (specs/005, F16, D-0063).
func (z *Zone) setWildcards() {
	z.apexWild = none
	z.hasWild = false
	var stack [maxLabels]int
	top := 0
	for i, k := range z.keys {
		z.nodes[i].wild = none
		for top > 0 && !under(k, z.keys[stack[top-1]]) {
			top--
		}
		if top > 0 {
			z.nodes[i].parent = int32(stack[top-1] & 0x7fffffff)
		} else {
			z.nodes[i].parent = none
		}
		if strings.HasPrefix(k, "*\x00") {
			z.hasWild = true
			if len(k) == 2 {
				z.apexWild = int32(i & 0x7fffffff)
			} else if z.apexWild == none {
				z.apexWild = wildENT
			}
		}
		if top > 0 {
			p := stack[top-1]
			pk := z.keys[p]
			if pk != "" && len(k) >= len(pk)+2 && k[len(pk)] == '*' && k[len(pk)+1] == 0 {
				z.hasWild = true
				if len(k) == len(pk)+2 {
					z.nodes[p].wild = int32(i & 0x7fffffff)
				} else if z.nodes[p].wild == none {
					z.nodes[p].wild = wildENT
				}
			}
		}
		if !z.hasWild && hasWildcardLabel(k) {
			z.hasWild = true
		}
		if top < len(stack) {
			stack[top] = i
			top++
		}
	}
}

// Problems returns all that is wrong with the zone, as NewZone and Patch found it. It is not to be changed.
func (z *Zone) Problems() []Problem { return slices.Clip(z.problems) }

// setCuts finds the delegation and DNAME ancestor of the nodes from one to before another.
// The ones before them have to be right.
func (z *Zone) setCuts(from, to int) {
	cut, dname := none, none
	if from > 0 {
		cut = int(z.nodes[from-1].cut)
		dname = int(z.nodes[from-1].dname)
	}
	for i := from; i < to; i++ {
		if cut != none && !under(z.keys[i], z.keys[cut]) {
			cut = none
		}
		if dname != none && !under(z.keys[i], z.keys[dname]) {
			dname = none
		}
		if cut == none && dname == none && z.keys[i] != "" && z.nodes[i].set(TypeNS) != nil {
			cut = i
		}
		if cut == none && dname == none && z.nodes[i].set(TypeDNAME) != nil {
			dname = i
		}
		z.nodes[i].cut = int32(cut)
		z.nodes[i].dname = int32(dname)
	}
}

// setSOA makes the SOA of the negative answers and caches its serial for O(1) ZONEVERSION.
func (z *Zone) setSOA() {
	z.soa = RRset{}
	z.soaSerial = 0
	z.hasSOA = false
	if s := z.apex(TypeSOA); s != nil {
		z.soa = s.RRset
		if soa, err := ReadSOA(s.data[0]); err == nil {
			z.soa.TTL = min(s.TTL, soa.Minimum) // RFC 2308, section 3
			z.soaSerial = soa.Serial
			z.hasSOA = true
		}
	}
}

// SOASerial returns the cached SOA serial of the zone in O(1), or false when the zone has no SOA.
func (z *Zone) SOASerial() (uint32, bool) { return z.soaSerial, z.hasSOA }

// MaxNameID returns the largest dense domain ID assigned within this zone.
func (z *Zone) MaxNameID() int { return len(z.nodes) }

// keyedSet is a set of a zone that is being made.
type keyedSet struct {
	first uint64 // what the key begins with, which is enough to tell most of them apart
	key   string
	index int // of the set, in the list given
}

// sortSets returns the sets that have a place in the zone, in the order of their names and types,
// and how many names they have. It reports the other ones. Of two that are equal in both, the first
// one stays. The ones without records are left out, unless empty.
func (c *checker) sortSets(sets []RRset, empty bool) (entries []keyedSet, names int) {
	size := 0 // of the keys that are left, at least
	below := func(s *RRset) int { return max(0, len(s.Name.wire)-len(c.z.name.wire)) }
	for i := range sets {
		size += below(&sets[i])
	}
	entries = make([]keyedSet, 0, len(sets))
	var (
		buf  keyBuffer
		keys strings.Builder // of many keys, which are parts of the same string; it never grows
	)
	for i := range sets {
		s := &sets[i]
		key, ok := appendKey(buf[:0], s.Name.wire, c.z.name)
		err := ErrOutOfZone
		if ok {
			err = checkType(len(key) == 0, s.Type)
		}
		switch {
		case err != nil && empty && len(s.data) == 0: // it was never there
		case err != nil:
			c.report(s, err)
		case len(s.data) > 0 || empty:
			if keys.Cap()-keys.Len() < len(key) {
				keys = strings.Builder{}
				keys.Grow(max(len(key), min(size, 1<<20)))
			}
			start := keys.Len()
			keys.Write(key)
			e := keyedSet{key: keys.String()[start:], index: i}
			for j := range 8 {
				e.first <<= 8
				if j < len(key) {
					e.first |= uint64(key[j])
				}
			}
			entries = append(entries, e)
		}
		size -= below(s)
	}
	slices.SortFunc(entries, func(a, b keyedSet) int {
		if a.first != b.first {
			return cmp.Compare(a.first, b.first)
		}
		if order := strings.Compare(a.key, b.key); order != 0 {
			return order
		}
		return cmp.Or(cmp.Compare(sets[a.index].Type, sets[b.index].Type), a.index-b.index)
	})
	kept := entries[:0]
	for _, e := range entries {
		n := len(kept)
		switch {
		case n == 0 || kept[n-1].key != e.key:
			names++
		case sets[kept[n-1].index].Type == sets[e.index].Type:
			c.report(&sets[e.index], ErrRepeatedSet)
			continue
		}
		kept = append(kept, e)
	}
	return kept, names
}

// Name returns the name of the zone.
func (z *Zone) Name() Name { return z.name }

// With returns the same zone with something attached to it, in the place of what it had: its
// signatures, for instance. This package does not look at it.
func (z *Zone) With(attached any) *Zone {
	c := *z
	c.attached = attached
	return &c
}

// Attached returns what With attached to the zone, or nil.
func (z *Zone) Attached() any { return z.attached }

// CapTTL returns a zone whose sets, additional records and negative SOA have TTLs of at most
// limit. Nothing is attached to it. When nothing exceeds limit, it returns z unchanged.
func (z *Zone) CapTTL(limit uint32) *Zone {
	capped := z.soa.TTL > limit
	for i := range z.nodes {
		if capped {
			break
		}
		for j := range z.nodes[i].sets {
			if z.nodes[i].sets[j].TTL > limit {
				capped = true
				break
			}
		}
	}
	if !capped {
		return z
	}
	c := *z
	c.attached = nil
	c.soa.TTL = min(c.soa.TTL, limit)
	c.nodes = slices.Clone(z.nodes)
	for i := range c.nodes {
		n := &c.nodes[i]
		need := false
		for j := range n.sets {
			s := &n.sets[j]
			if s.TTL > limit || slices.ContainsFunc(s.extra, func(e extra) bool { return e.set.TTL > limit }) {
				need = true
				break
			}
		}
		if !need {
			continue
		}
		n.sets = slices.Clone(n.sets)
		for j := range n.sets {
			s := &n.sets[j]
			s.TTL = min(s.TTL, limit)
			if slices.ContainsFunc(s.extra, func(e extra) bool { return e.set.TTL > limit }) {
				s.extra = slices.Clone(s.extra)
				for k := range s.extra {
					s.extra[k].set.TTL = min(s.extra[k].set.TTL, limit)
				}
			}
		}
	}
	return &c
}

// WithApexSets returns the zone with more sets at its own name, each one in the place of the one of
// the same type, if there is one. They must be the ones that a zone has because it is signed,
// DNSKEY and NSEC3PARAM, which change nothing in the rest of it: so nearly all of the memory is
// the one of z, and none of the checks is made again. Nothing is attached to it.
func (z *Zone) WithApexSets(sets ...RRset) *Zone {
	if z.apexNode() == nil { // a zone without SOA and NS records, after edits in two servers
		all := slices.Clone(sets)
		for i := range z.nodes {
			for j := range z.nodes[i].sets {
				all = append(all, z.nodes[i].sets[j].RRset)
			}
		}
		made, _ := NewZone(z.name, all)
		return made
	}
	c := *z
	c.attached = nil
	c.nodes = slices.Clone(z.nodes)
	top := &c.nodes[0]
	top.sets = slices.Clone(top.sets)
	for _, s := range sets {
		i, found := top.search(s.Type)
		if found {
			top.sets[i] = zoneSet{RRset: s}
		} else {
			top.sets = slices.Insert(top.sets, i, zoneSet{RRset: s})
		}
	}
	top.short = top.shortest()
	more := int32((len(top.sets) - len(z.nodes[0].sets)) & 0x7fffffff)
	for i := range c.nodes[1:] {
		c.nodes[1+i].first += more
	}
	out := &c
	recordZoneAlias(z, out)
	return out
}

// apex returns a set of the name of the zone, or nil.
func (z *Zone) apex(t Type) *zoneSet {
	if n := z.apexNode(); n != nil {
		return n.set(t)
	}
	return nil
}

// apexNode returns the node of the name of the zone, or nil.
func (z *Zone) apexNode() *node {
	if len(z.keys) == 0 || z.keys[0] != "" {
		return nil
	}
	return &z.nodes[0]
}

// set returns the set of type t, or nil.
func (n *node) set(t Type) *zoneSet {
	if i, found := n.search(t); found {
		return &n.sets[i]
	}
	return nil
}

// search returns the index of the set of type t, or the one where it would be.
func (n *node) search(t Type) (i int, found bool) {
	i, end := 0, len(n.sets)
	for i < end {
		m := int(uint(i+end) / 2)
		if n.sets[m].Type < t {
			i = m + 1
		} else {
			end = m
		}
	}
	return i, i < len(n.sets) && n.sets[i].Type == t
}

// shortest returns what goes in short. The sets that the name of the zone only has because it is
// signed do not count: who asks for ANY gets the same with DNSSEC and without it.
func (n *node) shortest() (short int32) {
	if len(n.sets) == 1 { // as nearly always, and then there is no need to look at the data
		return 0
	}
	least := math.MaxInt
	for i := range n.sets {
		if t := n.sets[i].Type; t == TypeDNSKEY || t == TypeNSEC3PARAM {
			continue
		}
		if size := n.sets[i].dataLen(); size < least {
			short, least = int32(i), size
		}
	}
	return short
}

// answer returns the index of the set that answers a question of type t. With alias, it is a CNAME,
// and the question goes on with its target. A CNAME takes the place of every other type (RFC
// 1034, section 4.3.2, step 3a), also when there are others at the name, which should not be.
func (n *node) answer(t Type) (i int, found, alias bool) {
	if i, found = n.search(TypeCNAME); found && !besideCNAME(t) {
		return i, true, t != TypeCNAME && t != TypeANY
	}
	if t == TypeANY { // RFC 8482, section 4.1: one set, the shortest
		return int(n.short), true, false
	}
	i, found = n.search(t)
	return i, found, false
}

// besideCNAME reports whether a name may have a set of type t together with a CNAME (RFC 4034,
// sections 3 and 4).
func besideCNAME(t Type) bool { return t == TypeRRSIG || t == TypeNSEC }

func (s *RRset) dataLen() (n int) {
	for _, d := range s.data {
		n += len(d)
	}
	return n
}

// Kind says what a zone has for a question, and so which answer it gets.
type Kind uint8

// Kinds of Result.
const (
	// NotInZone means that the name is not in the zone.
	NotInZone Kind = iota
	// Found means that Set answers the question.
	Found
	// Alias means that the name is an alias: Set is its CNAME, and the question goes on with
	// the target.
	Alias
	// Redirect means that a strict ancestor has a DNAME record (RFC 6672): Set is that DNAME,
	// and the caller synthesizes a CNAME for the queried name.
	Redirect
	// Referral means that the name is in a zone delegated to other servers: Set has its NS
	// records, for the authority section, in an answer that has no authority.
	Referral
	// NoData means that the name exists without records of that type, or only as the parent of
	// another one. Set is the SOA, for the authority section, with the TTL of a negative answer
	// (RFC 2308, section 3).
	NoData
	// NoName means that the name does not exist. Set is as in NoData.
	NoName
	// NoSOA means the same as NoData or NoName, in a zone that cannot say it because it has no
	// SOA. NewZone has reported it.
	NoSOA
)

// Result is what a zone has for a question. The proof that DNSSEC gives of a NoData, of a NoName
// and of an answer from a wildcard needs Encloser and Wildcard.
type Result struct {
	Kind Kind
	// Set has its name in the letters of the question.
	Set RRset
	// Position is the one of Set in the zone, as in Zone.Set, for its signatures.
	Position int
	// Encloser is the longest name that exists among the one of the question and the ones above
	// it (RFC 4592, section 3.3.1), in the letters of the question. It is not set in a Referral:
	// the zone does not know the names there.
	Encloser Name
	// Wildcard means that the name does not exist, but a wildcard covers it: the one right below
	// Encloser.
	Wildcard bool

	zone  *Zone
	extra []extra
	glue  int
}

// Lookup returns what the zone has for a question of class IN (RFC 1034, section 4.3.2, step 3;
// RFC 4592). Its cost grows with the length of the name, and only with the logarithm of the number
// of names of the zone and of types of the name. It does not allocate.
func (z *Zone) Lookup(name Name, t Type) Result {
	var buf keyBuffer
	key, ok := appendKey(buf[:0], name.wire, z.name)
	if !ok {
		return Result{}
	}
	p := z.find(key)
	if p.cut != none && (t != TypeDS || p.cut != p.node) { // RFC 4035, section 3.1.4.1: the DS is of this zone
		n := &z.nodes[p.cut]
		i, _ := n.search(TypeNS)
		s := &n.sets[i]
		set := s.WithName(name.suffixAs(s.Name))
		if set.Name.wire == n.sets[0].Name.wire {
			set.nameID = uint32((p.cut + 1) & 0xffffffff)
		}
		return Result{Kind: Referral, Set: set, Position: int(n.first) + i, zone: z, extra: s.extra, glue: s.glue}
	}
	if p.dname != none { // RFC 6672, section 3.2: strict descendant of a DNAME
		n := &z.nodes[p.dname]
		i, _ := n.search(TypeDNAME)
		s := &n.sets[i]
		set := s.WithName(name.suffixAs(s.Name))
		if set.Name.wire == n.sets[0].Name.wire {
			set.nameID = uint32((p.dname + 1) & 0xffffffff)
		}
		return Result{Kind: Redirect, Set: set, Position: int(n.first) + i, zone: z}
	}
	r := Result{Encloser: name, Wildcard: p.wildcard, zone: z}
	for range p.below {
		r.Encloser = r.Encloser.Parent()
	}
	if p.node != none {
		n := &z.nodes[p.node]
		var i int
		var found, alias bool
		if p.cut == p.node { // RFC 4035, section 3.1.4.1: at a delegation, only DS belongs to this zone
			i, found = n.search(t)
		} else {
			i, found, alias = n.answer(t)
		}
		if found {
			s := &n.sets[i]
			set := s.WithName(name)
			if !p.wildcard && set.Name.wire == n.sets[0].Name.wire {
				set.nameID = uint32((p.node + 1) & 0xffffffff)
			}
			r.Kind, r.Set, r.Position = Found, set, int(n.first)+i
			switch {
			case alias:
				r.Kind = Alias
			case t != TypeANY: // whose answer is kept short
				r.extra = s.extra
			}
			return r
		}
	}
	switch {
	case z.soa.Type == 0:
		r.Kind = NoSOA
		return r
	case p.exists:
		r.Kind = NoData
	default:
		r.Kind = NoName
	}
	r.Set = z.soa.WithName(name.suffixAs(z.name))
	if r.Set.Name.wire == z.nodes[0].sets[0].Name.wire {
		r.Set.nameID = 1
	}
	r.Position, _ = z.nodes[0].search(TypeSOA)
	return r
}

// Target returns the name that an Alias leads to.
func (r *Result) Target() Name {
	target, _ := DataTarget(TypeCNAME, r.Set.data[0])
	return target
}

// SynthesizeCNAME builds the synthesized CNAME for a Redirect (DNAME) result (RFC 6672,
// section 3.2). If the substituted target exceeds MaxNameLen, it returns ErrNameTooLong
// (caller must respond with RCodeYXDomain).
func (r *Result) SynthesizeCNAME(qname Name) (RRset, Name, error) {
	ownerLen := len(r.Set.Name.wire)
	if len(qname.wire) <= ownerLen {
		return RRset{}, Name{}, ErrNameTooLong
	}
	prefix := qname.wire[:len(qname.wire)-ownerLen]
	raw := r.Set.data[0]
	n, ok := plainName(raw)
	if !ok {
		return RRset{}, Name{}, ErrNameTooLong
	}
	targetWire := string(raw[:n])
	if len(prefix)+len(targetWire) > maxWire {
		return RRset{}, Name{}, ErrNameTooLong
	}
	synth := Name{wire: prefix + targetWire}
	cname := RRset{
		Name: qname,
		Type: TypeCNAME,
		TTL:  r.Set.TTL,
		data: [][]byte{synth.AppendWire(nil)},
	}
	return cname, synth, nil
}

// AddAdditional adds to the additional section of the message in b what goes along with Set: the
// addresses of the names that it leads to, when they are in the zone. A set that does not fit is
// left out whole. The error is ErrNoSpace only when that is a set that the answer is of no use
// without: an address, in a referral, of a server whose name is inside the zone referred to (RFC
// 9471, section 3.1).
//
// It stops at the first set that does not fit. With partial, for an answer that goes out also
// without some of them, it goes on, and every set that fits after the ones before it is there. A
// set that does not fit is not written. So one of addresses costs little, whatever its size; for
// SVCB and HTTPS, whose records have different lengths, the cost grows with how many there are.
//
// With signatures, which may be nil, a set goes with its own or not at all. RFC 4035, section 3.1.1,
// lets it go without them when only they do not fit, but who checks could not use it.
func (r *Result) AddAdditional(b *Builder, partial bool, signatures Signatures) error {
	var missing error
	var last Name // the one that is at node
	node := none
	for i := range r.extra {
		s := r.extra[i].set
		if r.extra[i].self {
			s.Name = r.Set.Name
			s.nameID = r.Set.nameID
		}
		err := ErrNoSpace
		if s.fits(b) {
			m := b.Mark()
			if err = s.AddTo(b, SectionAdditional); err == nil && signatures != nil {
				if node == none || s.Name != last {
					node, last = r.zone.nodeOf(s.Name), s.Name
				}
				err = b.AddSignatures(SectionAdditional, s.Name, s.TTL, r.zone.position(node, s.Type), signatures)
			}
			if err != nil {
				b.Rollback(m)
			}
		}
		switch {
		case err == nil:
			continue
		case !errors.Is(err, ErrNoSpace):
			return err
		case i < r.glue:
			missing = err
		}
		if !partial {
			break
		}
	}
	return missing
}

// nodeOf returns the node whose records answer for a name, which is of an extra.
func (z *Zone) nodeOf(name Name) int {
	var buf keyBuffer
	key, _ := appendKey(buf[:0], name.wire, z.name)
	return z.find(key).node
}

// position returns the position in the zone of a set that a node has.
func (z *Zone) position(node int, t Type) int {
	n := &z.nodes[node]
	i, _ := n.search(t)
	return int(n.first) + i
}

// place is where a name is in a zone.
type place struct {
	node     int  // whose records answer for the name, or none
	cut      int  // the delegation that the name is at or below, or none
	dname    int  // strict DNAME ancestor, or none
	exists   bool // the name does, or a wildcard covers it
	wildcard bool // a wildcard covers it: node is of the wildcard
	below    int  // how many labels the name has below its closest encloser
}

// find looks for a name by its key, which it changes. Below a delegation, it only tells the
// delegation and the records that the zone has for the name itself.
func (z *Zone) find(key []byte) place {
	i, found := searchKey(z.keys, key)
	if found {
		dn := none
		if z.nodes[i].cut == none && z.nodes[i].dname != none && int(z.nodes[i].dname) != i {
			dn = int(z.nodes[i].dname)
		}
		return place{node: i, cut: int(z.nodes[i].cut), dname: dn, exists: true}
	}
	p := place{node: none, cut: none, dname: none}
	// The names above this one that exist have names below them, or are, right before or right
	// after it.
	encloser, prevCommon := 0, 0
	if i > 0 {
		// All the names between a delegation and the one before this are below it.
		if cut := int(z.nodes[i-1].cut); cut != none && under(key, z.keys[cut]) {
			p.cut = cut
			return p
		}
		if dn := int(z.nodes[i-1].dname); dn != none && under(key, z.keys[dn]) {
			p.dname = dn
			return p
		}
		prevCommon = commonKey(key, z.keys[i-1])
		encloser = prevCommon
	}
	if i < len(z.keys) {
		encloser = max(encloser, commonKey(key, z.keys[i]))
	}
	if encloser == len(key) {
		p.exists = true // only as the parent of another name (RFC 8020, section 3.1)
		return p
	}
	for _, c := range key[encloser:] {
		if c == 0 {
			p.below++
		}
	}
	// O(1) wildcard child lookup using precomputed pointers (specs/005, F16, D-0063).
	if !z.hasWild {
		return p
	}
	if encloser == 0 {
		switch w := z.apexWild; {
		case w >= 0:
			p.node, p.wildcard, p.exists = int(w), true, true
		case w == wildENT:
			p.wildcard, p.exists = true, true
		}
		return p
	}
	if i > 0 && prevCommon == encloser {
		encNode := i - 1
		for encNode != none && len(z.keys[encNode]) > encloser {
			encNode = int(z.nodes[encNode].parent)
		}
		if encNode != none && len(z.keys[encNode]) == encloser {
			switch w := z.nodes[encNode].wild; {
			case w >= 0:
				p.node, p.wildcard, p.exists = int(w), true, true
			case w == wildENT:
				p.wildcard, p.exists = true, true
			}
			return p
		}
	}
	// Fallback when the closest encloser is an Empty Non-Terminal (no node in z.keys).
	key = append(key[:encloser], '*', 0) // not longer than before: it replaces a label or more
	i, found = searchKey(z.keys, key)
	if found {
		p.node = i
	}
	p.wildcard = found || i < len(z.keys) && under(z.keys[i], key)
	p.exists = p.wildcard
	return p
}

// Zones has all the zones of a server. Like Zone, it never changes.
type Zones struct {
	keys   []string // of the whole names
	zones  []*Zone
	parent []int // the index of the closest zone above each one, or none
}

// NewZones returns the set of these zones. Of two with the same name, the last one counts.
func NewZones(zones []*Zone) *Zones {
	type entry struct {
		key  string
		zone *Zone
	}
	entries := make([]entry, len(zones))
	for i, zone := range zones {
		var buf keyBuffer
		key, _ := appendKey(buf[:0], zone.name.wire, Name{})
		entries[i] = entry{string(key), zone}
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.key, b.key) })
	z := &Zones{}
	for i, e := range entries {
		if i+1 < len(entries) && entries[i+1].key == e.key {
			continue
		}
		parent := len(z.keys) - 1
		for parent != none && !under(e.key, z.keys[parent]) {
			parent = z.parent[parent]
		}
		z.keys = append(z.keys, e.key)
		z.zones = append(z.zones, e.zone)
		z.parent = append(z.parent, parent)
	}
	return z
}

// Replace returns the same zones with some in the place of the ones that have their names. It is nil when one of
// them is not there. It costs little, whatever the number of zones.
func (z *Zones) Replace(zones ...*Zone) *Zones {
	out := &Zones{keys: z.keys, zones: slices.Clone(z.zones), parent: z.parent}
	for _, zone := range zones {
		var buf keyBuffer
		key, _ := appendKey(buf[:0], zone.name.wire, Name{})
		i, found := searchKey(z.keys, key)
		if !found {
			return nil
		}
		out.zones[i] = zone
	}
	return out
}

// All goes through the zones, in the canonical order of their names.
func (z *Zones) All() iter.Seq[*Zone] { return slices.Values(z.zones) }

// Find returns the zone that answers a question: the closest one to the name, or nil when there
// is none. The DS of a delegation is in the zone above it (RFC 4035, section 3.1.4.1), if this
// server has that zone and the delegation is there; if not, the zone itself says that it has no
// DS. It does not allocate.
func (z *Zones) Find(name Name, t Type) *Zone {
	var buf keyBuffer
	key, _ := appendKey(buf[:0], name.wire, Name{})
	i, found := searchKey(z.keys, key)
	if !found {
		i--
	}
	// All the zones that have the name are above the one right before it, or are that one.
	for i != none && !under(key, z.keys[i]) {
		i = z.parent[i]
	}
	if i == none {
		return nil
	}
	if found && t == TypeDS && z.parent[i] != none {
		parent := z.zones[z.parent[i]]
		key, _ = appendKey(buf[:0], name.wire, parent.name)
		if p := parent.find(key); p.cut != none && p.cut == p.node {
			return parent
		}
	}
	return z.zones[i]
}

// keyBuffer has room for the key of any name.
type keyBuffer [2 * maxWire]byte

// appendKey appends to dst a key for the labels that the name in wire, without the final zero, has
// below the name zone. It returns false when it is not there, or is not a valid name. The order of the keys, by bytes, is the
// canonical order of the names (RFC 4034, section 6.1), and the key of a name begins with the one
// of each name above it. It has the labels from the last to the first, in lower case, each with a
// zero after it, and 0 and 1 inside a label become 1 1 and 1 2.
func appendKey[T string | []byte](dst []byte, wire T, zone Name) (key []byte, ok bool) {
	start := len(dst)
	end := len(wire) - len(zone.wire) // of the part of the key that is left to write
	if end < 0 || !equalFold(wire[end:], zone.wire) {
		return dst, false
	}
	dst = append(dst, wire[:end]...) // for the length: each label takes the same
	key = dst[start:]
	for i := 0; end > 0; {
		n := int(wire[i])
		if n == 1 && end >= 2 { // the same as below; the longest names are of these labels
			c := keyBytes[wire[i+1]]
			if c == 0 {
				return appendLongKey(dst[:start], wire[:len(wire)-len(zone.wire)])
			}
			end -= 2
			key[end], key[end+1] = c, 0
			i += 2
			continue
		}
		if n == 0 || n > MaxLabelLen || n+1 > end { // in the last case, zone would begin inside a label
			return dst[:start], false
		}
		end -= n + 1
		label, out := wire[i+1:i+1+n], key[end:end+n+1]
		for j := range len(label) {
			c := keyBytes[label[j]]
			if c == 0 {
				return appendLongKey(dst[:start], wire[:len(wire)-len(zone.wire)])
			}
			out[j] = c
		}
		out[n] = 0
		i += n + 1
	}
	return dst, true
}

// keyBytes has what each byte of a label is in a key, or zero for the ones that take two bytes.
var keyBytes = func() (t [256]byte) {
	for i := 2; i < len(t); i++ {
		t[i] = lower(byte(i))
	}
	return t
}()

// appendLongKey is appendKey for any labels, all of them below the zone. The other one is faster,
// and serves nearly all.
func appendLongKey[T string | []byte](dst []byte, wire T) (key []byte, ok bool) {
	var buf keyBuffer // written from the end
	at := len(buf)
	for i := 0; i < len(wire); {
		n := int(wire[i])
		if n == 0 || n > MaxLabelLen || i+n >= len(wire) {
			return dst, false
		}
		at-- // for the zero
		for j := i + n; j > i; j-- {
			c := lower(wire[j])
			if c <= 1 {
				at--
				buf[at] = c + 1
				c = 1
			}
			at--
			buf[at] = c
		}
		if n == 1 { // as in appendKey
			i += 2
		} else {
			i += n + 1
		}
	}
	return append(dst, buf[at:]...), true
}

// searchKey returns the index of key in a sorted list, or the one where it would be.
func searchKey(keys []string, key []byte) (i int, found bool) {
	i, end := 0, len(keys)
	for i < end {
		m := int(uint(i+end) / 2)
		if keys[m] < string(key) {
			i = m + 1
		} else {
			end = m
		}
	}
	return i, i < len(keys) && keys[i] == string(key)
}

// under reports whether key is above or the same as the key of another name: what that one
// begins with.
func under[T, U string | []byte](other T, key U) bool {
	return len(other) >= len(key) && string(other[:len(key)]) == string(key)
}

// commonKey returns the length of the key of the closest name that is above both, or is one of
// them.
func commonKey[T string | []byte](key T, other string) (n int) {
	for i := range min(len(key), len(other)) {
		if key[i] != other[i] {
			break
		}
		if key[i] == 0 {
			n = i + 1
		}
	}
	return n
}

// suffixAs returns the name above, in the letters of n.
func (n Name) suffixAs(above Name) Name { return Name{n.wire[len(n.wire)-len(above.wire):]} }

// InLettersOf returns the same name with the labels that it has in common with o, from the last one,
// in the letters of o. A message that already has o then only needs a pointer for them. It only
// allocates when the letters are not the same.
func (n Name) InLettersOf(o Name) Name {
	same := 0 // bytes from the end, in any case
	for same < min(len(n.wire), len(o.wire)) && lower(n.wire[len(n.wire)-1-same]) == lower(o.wire[len(o.wire)-1-same]) {
		same++
	}
	a, b := n, o // without the first labels, until what is left is the same
	for len(a.wire) != len(b.wire) || len(a.wire) > same {
		if len(a.wire) >= len(b.wire) {
			a = a.Parent()
		} else {
			b = b.Parent()
		}
	}
	if a.wire == b.wire {
		return n
	}
	return Name{n.wire[:len(n.wire)-len(a.wire)] + b.wire}
}

// NumRecords returns the total number of resource records stored in the zone.
func (z *Zone) NumRecords() int {
	if z == nil {
		return 0
	}
	n := 0
	for i := range z.nodes {
		for j := range z.nodes[i].sets {
			n += z.nodes[i].sets[j].Len()
		}
	}
	return n
}

// EstimatedBytes returns the estimated in-memory footprint of the unsigned zone structures,
// names, RRsets, RDATA payloads, and additional-section links in bytes (F17, specs/014, D-0064).
func (z *Zone) EstimatedBytes() int64 {
	if z == nil {
		return 0
	}
	const (
		zoneStructSize = 192
		nodeStructSize = 56
		setStructSize  = 80
		extraSize      = 56
		linkStructSize = 32
	)
	total := int64(zoneStructSize + len(z.name.wire))
	total += int64(len(z.keys))*16 + int64(len(z.nodes))*nodeStructSize
	for _, k := range z.keys {
		total += int64(len(k))
	}
	for i := range z.nodes {
		nd := &z.nodes[i]
		total += int64(len(nd.sets)) * setStructSize
		for j := range nd.sets {
			s := &nd.sets[j]
			total += int64(len(s.Name.wire))
			for _, d := range s.data {
				total += 24 + int64(len(d))
			}
			total += int64(len(s.extra)) * extraSize
		}
	}
	total += int64(len(z.links)) * linkStructSize
	return total
}
