package dns

import (
	"cmp"
	"errors"
	"slices"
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
// closest one above it that does; and a name of 127 labels costs the same as one of 3.
type Zone struct {
	name  Name
	keys  []string // of the names that have records, without the part of the zone
	nodes []node   // in the same order
	soa   RRset    // as it goes in a negative answer; without Type when there is none
}

// node is a name that has records.
type node struct {
	sets []zoneSet // in order of length, so that the first one is the answer to ANY
	// cut is the index of the delegation that the name is at or below, or none. Of two, one
	// below the other, it is the one above.
	cut int
}

const none = -1

// zoneSet is a set of records of a zone, with what goes along with it in an answer. It is the
// place for its signature too.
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
	z := &Zone{name: name}
	c := checker{z: z}
	type entry struct {
		start, end int // of its key
		key        string
		set        *RRset
	}
	var (
		entries = make([]entry, 0, len(sets))
		arena   []byte // of all the keys, so that they are a single string
	)
	for i := range sets {
		s := &sets[i]
		rel, ok := s.Name.relativeTo(name)
		switch {
		case !ok:
			c.report(s, ErrOutOfZone)
		case s.Type == TypeCNAME && rel == "":
			c.report(s, ErrApexCNAME)
		case len(s.data) > 0:
			start := len(arena)
			arena = appendKey(arena, rel)
			entries = append(entries, entry{start: start, end: len(arena), set: s})
		}
	}
	keys := string(arena)
	for i := range entries {
		e := &entries[i]
		e.key = keys[e.start:e.end]
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.set.Type, b.set.Type))
	})

	all := make([]zoneSet, 0, len(entries))
	for i, e := range entries {
		if i > 0 && entries[i-1].key == e.key && entries[i-1].set.Type == e.set.Type {
			c.report(e.set, ErrRepeatedSet)
			continue
		}
		all = append(all, zoneSet{RRset: *e.set})
		if n := len(z.keys); n == 0 || z.keys[n-1] != e.key {
			z.keys = append(z.keys, e.key)
			z.nodes = append(z.nodes, node{cut: none})
		}
		n := &z.nodes[len(z.nodes)-1]
		n.sets = all[len(all)-len(n.sets)-1:] // all never grows past its capacity
	}
	cut := none
	for i := range z.nodes {
		n := &z.nodes[i]
		n.sets = slices.Clip(n.sets)
		slices.SortStableFunc(n.sets, func(a, b zoneSet) int { return cmp.Compare(a.dataLen(), b.dataLen()) })
		if cut != none && !under(z.keys[i], z.keys[cut]) {
			cut = none
		}
		if cut == none && z.keys[i] != "" && n.set(TypeNS) != nil {
			cut = i
		}
		n.cut = cut
	}
	if s := z.apex(TypeSOA); s != nil {
		z.soa = s.RRset
		if soa, err := ReadSOA(s.data[0]); err == nil {
			z.soa.TTL = min(s.TTL, soa.Minimum) // RFC 2308, section 3
		}
	}
	c.check()
	return z, c.problems
}

// Name returns the name of the zone.
func (z *Zone) Name() Name { return z.name }

// apex returns a set of the name of the zone, or nil.
func (z *Zone) apex(t Type) *zoneSet {
	if len(z.keys) == 0 || z.keys[0] != "" {
		return nil
	}
	return z.nodes[0].set(t)
}

// set returns the set of type t, or nil.
func (n *node) set(t Type) *zoneSet {
	for i := range n.sets {
		if n.sets[i].Type == t {
			return &n.sets[i]
		}
	}
	return nil
}

// answer returns the set that answers a question of type t, or nil. With alias, it is a CNAME,
// and the question goes on with its target. A CNAME takes the place of every other type (RFC
// 1034, section 4.3.2, step 3a), also when there are others at the name, which should not be.
func (n *node) answer(t Type) (s *zoneSet, alias bool) {
	if s = n.set(TypeCNAME); s != nil && !besideCNAME(t) {
		return s, t != TypeCNAME && t != TypeANY
	}
	if t == TypeANY { // RFC 8482, section 4.1: one set, the shortest
		return &n.sets[0], false
	}
	return n.set(t), false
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
	// Encloser is the longest name that exists among the one of the question and the ones above
	// it (RFC 4592, section 3.3.1), in the letters of the question. It is not set in a Referral:
	// the zone does not know the names there.
	Encloser Name
	// Wildcard means that the name does not exist, but a wildcard covers it: the one right below
	// Encloser.
	Wildcard bool

	extra []extra
	glue  int
}

// Lookup returns what the zone has for a question of class IN (RFC 1034, section 4.3.2, step 3;
// RFC 4592). Its cost does not depend on the number of labels of the name, and grows only with
// the logarithm of the size of the zone. It does not allocate.
func (z *Zone) Lookup(name Name, t Type) Result {
	rel, ok := name.relativeTo(z.name)
	if !ok {
		return Result{}
	}
	var buf keyBuffer
	p := z.find(appendKey(buf[:0], rel))
	if p.cut != none && (t != TypeDS || p.cut != p.node) { // RFC 4035, section 3.1.4.1: the DS is of this zone
		s := z.nodes[p.cut].set(TypeNS)
		return Result{Kind: Referral, Set: s.WithName(name.suffixAs(s.Name)), extra: s.extra, glue: s.glue}
	}
	r := Result{Encloser: name, Wildcard: p.wildcard}
	for range p.below {
		r.Encloser = r.Encloser.Parent()
	}
	if p.node != none {
		if s, alias := z.nodes[p.node].answer(t); s != nil {
			r.Kind, r.Set = Found, s.WithName(name)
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
	return r
}

// Target returns the name that an Alias leads to.
func (r *Result) Target() Name {
	target, _ := DataTarget(TypeCNAME, r.Set.data[0])
	return target
}

// AddAdditional adds to the additional section of the message in b what goes along with Set: the
// addresses of the names that it leads to, when they are in the zone. It stops at the first set
// that does not fit, which is left out whole. The error is ErrNoSpace only when that is a set
// that the answer is of no use without: an address, in a referral, of a server whose name is
// inside the zone referred to (RFC 9471, section 3.1).
func (r *Result) AddAdditional(b *Builder) error {
	for i := range r.extra {
		s := r.extra[i].set
		if r.extra[i].self {
			s.Name = r.Set.Name
		}
		m := b.Mark()
		if err := s.AddTo(b, SectionAdditional); err != nil {
			b.Rollback(m)
			if i >= r.glue && errors.Is(err, ErrNoSpace) {
				return nil
			}
			return err
		}
	}
	return nil
}

// place is where a name is in a zone.
type place struct {
	node     int  // whose records answer for the name, or none
	cut      int  // the delegation that the name is at or below, or none
	exists   bool // the name does, or a wildcard covers it
	wildcard bool // a wildcard covers it: node is of the wildcard
	below    int  // how many labels the name has below its closest encloser
}

// find looks for a name by its key, which it changes. Below a delegation, it only tells the
// delegation and the records that the zone has for the name itself.
func (z *Zone) find(key []byte) place {
	i, found := searchKey(z.keys, key)
	if found {
		return place{node: i, cut: z.nodes[i].cut, exists: true}
	}
	p := place{node: none, cut: none}
	// The names above this one that exist have names below them, or are, right before or right
	// after it.
	encloser := 0
	if i > 0 {
		// All the names between a delegation and the one before this are below it.
		if cut := z.nodes[i-1].cut; cut != none && under(key, z.keys[cut]) {
			p.cut = cut
			return p
		}
		encloser = commonKey(key, z.keys[i-1])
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
	// The wildcard that is right below the closest encloser is the only one that counts, even if
	// it has no records of that type, or none at all (RFC 4592, sections 3.3 and 4.9).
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
		entries[i] = entry{string(appendKey(buf[:0], zone.name.wire)), zone}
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

// Find returns the zone that answers a question: the closest one to the name, or nil when there
// is none. The DS of a delegation is in the zone above it (RFC 4035, section 3.1.4.1), if this
// server has that zone and the delegation is there; if not, the zone itself says that it has no
// DS. It does not allocate.
func (z *Zones) Find(name Name, t Type) *Zone {
	var buf keyBuffer
	key := appendKey(buf[:0], name.wire)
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
		rel, _ := name.relativeTo(parent.name)
		if p := parent.find(appendKey(buf[:0], rel)); p.cut != none && p.cut == p.node {
			return parent
		}
	}
	return z.zones[i]
}

// keyBuffer has room for the key of any name.
type keyBuffer [2 * maxWire]byte

// appendKey appends to dst a key for the name whose labels are in wire. The order of the keys, by
// bytes, is the canonical order of the names (RFC 4034, section 6.1), and the key of a name
// begins with the one of each name above it. It has the labels from the last to the first, in
// lower case, each with a zero after it, and 0 and 1 inside a label become 1 1 and 1 2.
func appendKey(dst []byte, wire string) []byte {
	var starts [maxLabels]uint8
	n := Name{wire}
	for i := n.labelStarts(&starts) - 1; i >= 0; i-- {
		label := n.label(starts[i])
		for j := range len(label) {
			c := lower(label[j])
			if c <= 1 {
				dst = append(dst, 1)
				c++
			}
			dst = append(dst, c)
		}
		dst = append(dst, 0)
	}
	return dst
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
func commonKey(key []byte, other string) (n int) {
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

// relativeTo returns the labels that n has below the name zone, or false when it is not there.
func (n Name) relativeTo(zone Name) (wire string, ok bool) {
	if !n.IsSubdomainOf(zone) {
		return "", false
	}
	return n.wire[:len(n.wire)-len(zone.wire)], true
}

// suffixAs returns the name above, in the letters of n.
func (n Name) suffixAs(above Name) Name { return Name{n.wire[len(n.wire)-len(above.wire):]} }
