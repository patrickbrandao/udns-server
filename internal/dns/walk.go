package dns

import (
	"bytes"
	"sort"
	"strings"
)

// What internal/dnssec needs of a zone, to sign it and to make the chain that proves what it does
// not have.

// Place says whose the records of a name of a zone are.
type Place uint8

// Places.
const (
	// InZone means that all the records of the name are of the zone.
	InZone Place = iota
	// Delegation means that the name is delegated to other servers: of its records, only the DS
	// ones are of this zone (RFC 4035, section 2.2).
	Delegation
	// Delegated means that the name is below a delegation: none of its records is of this zone.
	Delegated
)

// ZoneName is a name of a zone that has records.
type ZoneName struct {
	Name Name // as it is in the first of its sets
	// Order has the order of the names of a zone, by bytes: the canonical one of DNSSEC (RFC 4034,
	// section 6.1). It is empty only for the name of the zone.
	Order string
	// Place is InZone for a wildcard with NS records, which delegates nothing (RFC 4592, section
	// 4.2). The names below it are Delegated all the same, as in Lookup.
	Place Place
	// FirstSet is the position in the zone of the first of its sets, as in Zone.Set.
	FirstSet int

	sets []zoneSet
}

// NumSets returns the number of sets of the name.
func (n *ZoneName) NumSets() int { return len(n.sets) }

// Type returns the type of a set of the name, in their order.
func (n *ZoneName) Type(i int) Type { return n.sets[i].Type }

// TTL returns the TTL of a set of the name, in the order of their types.
func (n *ZoneName) TTL(i int) uint32 { return n.sets[i].TTL }

// Set returns a set of the name, in the order of their types.
func (n *ZoneName) Set(i int) RRset { return n.sets[i].RRset }

// NumNames returns the number of names that have records.
func (z *Zone) NumNames() int { return len(z.nodes) }

// NameAt returns a name that has records, by its position, in the canonical order of DNSSEC.
func (z *Zone) NameAt(i int) ZoneName {
	n := &z.nodes[i]
	name := ZoneName{Name: n.sets[0].Name, Order: z.keys[i], FirstSet: int(n.first), sets: n.sets}
	switch {
	case n.cut == none || int(n.cut) == i && name.Name.IsWildcard():
	case int(n.cut) == i:
		name.Place = Delegation
	default:
		name.Place = Delegated
	}
	return name
}

// SharedLabels returns how many labels, below the name of the zone, the name at position i has in
// common with the one before it. The names above it with more labels than that, if any, exist
// without records, only as its parents.
func (z *Zone) SharedLabels(i int) int {
	if i == 0 {
		return 0
	}
	key := z.keys[i]
	return strings.Count(key[:commonKey(key, z.keys[i-1])], "\x00")
}

// NumSets returns the number of sets of the zone.
func (z *Zone) NumSets() int {
	if len(z.nodes) == 0 {
		return 0
	}
	last := &z.nodes[len(z.nodes)-1]
	return int(last.first) + len(last.sets)
}

// Set returns a set by its position in the zone, in the order of the names and then of the types.
func (z *Zone) Set(i int) RRset {
	n := sort.Search(len(z.nodes), func(n int) bool { return int(z.nodes[n].first) > i }) - 1
	return z.nodes[n].sets[i-int(z.nodes[n].first)].RRset
}

// FindSet returns the exact RRset for (name, t) in the zone if present, in O(log N) time.
func (z *Zone) FindSet(name Name, t Type) (RRset, bool) {
	var buf keyBuffer
	key, ok := appendKey(buf[:0], name.wire, z.name)
	if !ok {
		return RRset{}, false
	}
	ni, found := searchKey(z.keys, key)
	if !found {
		return RRset{}, false
	}
	si, ok := z.nodes[ni].search(t)
	if !ok {
		return RRset{}, false
	}
	return z.nodes[ni].sets[si].RRset, true
}

// NegativeTTL returns the TTL of the proof that something does not exist: the lowest of the one of
// the SOA and of its last field (RFC 9077, section 3), as in a negative answer. It is false
// when the zone has no SOA.
func (z *Zone) NegativeTTL() (ttl uint32, ok bool) { return z.soa.TTL, z.soa.Type != 0 }

// Equal reports whether the sets have the same name, in any case, type, TTL and data. Names in the
// data in another case make another set.
func (s *RRset) Equal(o *RRset) bool {
	if s.Type != o.Type || s.TTL != o.TTL || len(s.data) != len(o.data) || !s.Name.Equal(o.Name) {
		return false
	}
	if len(s.data) == 0 || &s.data[0] == &o.data[0] { // the same set, as most are after an edit of the zone
		return true
	}
	for i := range s.data {
		if !bytes.Equal(s.data[i], o.data[i]) {
			return false
		}
	}
	return true
}

// Child returns the name with one more label, which may have any byte, at the beginning. The error
// is ErrLabelEmpty, ErrLabelTooLong or ErrNameTooLong.
func (n Name) Child(label string) (Name, error) {
	switch {
	case label == "":
		return Name{}, ErrLabelEmpty
	case len(label) > MaxLabelLen:
		return Name{}, ErrLabelTooLong
	case 1+len(label)+len(n.wire) > maxWire:
		return Name{}, ErrNameTooLong
	}
	return Name{wire: string([]byte{byte(len(label) & 0xff)}) + label + n.wire}, nil
}

// AppendTypeBitmaps appends to dst the bit maps of types that NSEC and NSEC3 records have (RFC 4034,
// section 4.1.2). The types have to be in ascending order.
func AppendTypeBitmaps(dst []byte, types []Type) []byte {
	start, window := 0, Type(0) // the bit map of the current window, after its number and its length
	for _, t := range types {
		if start == 0 || t>>8 != window {
			window = t >> 8
			dst = append(dst, byte(window), 0)
			start = len(dst)
		}
		at := start + int(t&0xff)/8
		for len(dst) <= at {
			dst = append(dst, 0)
		}
		dst[at] |= 0x80 >> (t % 8)
		dst[start-1] = byte((len(dst) - start) & 0xff)
	}
	return dst
}
