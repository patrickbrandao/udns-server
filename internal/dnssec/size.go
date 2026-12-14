package dnssec

import "github.com/patrickbrandao/udns-server/internal/dns"

// Size is how much there is to sign in a zone, with each key.
type Size struct {
	// Sets and Links are the sets of records and the records of the chain that are signed.
	Sets, Links int
	denial      Denial
	keys        int
}

// SizeOf returns the size of a zone signed with that denial and that number of keys. It neither hashes a name
// nor signs: it takes some milliseconds for fifty thousand names.
func SizeOf(zone *dns.Zone, d Denial, keys int) Size {
	s := Size{denial: d, keys: keys}
	for i := range zone.NumNames() {
		n := zone.NameAt(i)
		if n.Place == dns.Delegated {
			continue
		}
		s.Links++
		if d == NSEC3 {
			s.Links += emptyAbove(zone, i)
		}
		for j := range n.NumSets() {
			if isSigned(&n, n.Type(j)) {
				s.Sets++
			}
		}
	}
	return s
}

// Size returns the size of the zone.
func (z *Zone) Size() Size {
	return Size{Sets: len(z.owned), Links: z.chain.len(), denial: z.chain.denial, keys: len(z.keys)}
}

// Signatures returns how many signatures the zone has.
func (s Size) Signatures() int { return (s.Sets + s.Links) * s.keys }

// Bytes of memory that each thing takes.
const (
	linkSize = 24 // hashedLink and, with NSEC, namedLink
	// PlaceSize is for the place of each signature, in signatureStore.at, and of each set, in layout.owned.
	PlaceSize = 4
	// SignatureSize is for each signature, besides its place.
	SignatureSize = signatureLen
)

// Memory returns how many bytes the signed zone takes, besides its records.
func (s Size) Memory() int64 {
	return int64(s.Signatures())*SignatureSize + s.Index()
}

// Index returns the part of Memory that is not the signatures.
func (s Size) Index() int64 {
	return int64(s.Signatures()+s.Sets)*PlaceSize + int64(s.Links)*linkSize
}

// Beyond returns how many signatures there are to make, at least, when the zone was signed with the size old before: the
// ones of what is in both are kept. old is the zero value when the zone was not signed.
func (s Size) Beyond(old Size) int {
	same := min(s.Sets, old.Sets)
	if s.denial == old.denial {
		same += min(s.Links, old.Links)
	}
	return s.Signatures() - same*min(s.keys, old.keys)
}
