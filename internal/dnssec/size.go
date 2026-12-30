package dnssec

import "github.com/patrickbrandao/udns-server/internal/dns"

// Size is how much there is to sign in a zone, with each key.
type Size struct {
	// Sets and Links are the sets of records and the records of the chain that are signed.
	Sets, Links int
	denial      Denial
	keys        int
	sigBytes    int // sum of per-signature entry bytes across all keys, or 0 for default P-256
}

// SizeOf returns the size of a zone signed with that denial and that number of keys. It neither hashes a name
// nor signs: it takes some milliseconds for fifty thousand names.
func SizeOf(zone *dns.Zone, d Denial, keys int) Size {
	s := Size{denial: d, keys: keys, sigBytes: keys * SignatureSize}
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

// SizeOfKeys is SizeOf with exact per-key signature sizes (for RSA, P-384, Ed448, etc.).
func SizeOfKeys(zone *dns.Zone, d Denial, keys []PublicKey) Size {
	return SizeOfKeysWeighted(zone, d, keys, nil)
}

// SizeOfKeysWeighted is SizeOfKeys including pre-signed weighted round-robin candidate RRsets.
func SizeOfKeysWeighted(zone *dns.Zone, d Denial, keys []PublicKey, weighted []*dns.WeightedPool) Size {
	s := SizeOf(zone, d, len(keys))
	for _, p := range weighted {
		if p != nil {
			s.Sets += p.Len()
		}
	}
	s.sigBytes = 0
	for _, k := range keys {
		s.sigBytes += 2 + signerAt + k.SignatureBytes()
	}
	return s
}

// Size returns the size of the zone.
func (z *Zone) Size() Size {
	s := Size{Sets: len(z.owned) + len(z.weightedCands), Links: z.chain.len(), denial: z.chain.denial, keys: len(z.keys)}
	for _, k := range z.keys {
		s.sigBytes += 2 + signerAt + k.SignatureBytes()
	}
	return s
}

// Signatures returns how many signatures the zone has.
func (s Size) Signatures() int { return (s.Sets + s.Links) * s.keys }

// Bytes of memory that each thing takes.
const (
	linkSize = 24 // hashedLink and, with NSEC, namedLink
	// PlaceSize is for the place of each signature, in signatureStore.at, and of each set, in layout.owned.
	PlaceSize = 4
	// SignatureSize is the baseline byte size per signature for ECDSA P-256, besides its place.
	SignatureSize = 2 + signatureLen
)

// AverageSignatureBytes returns the average stored byte size per signature for this Size.
func (s Size) AverageSignatureBytes() int64 {
	if s.keys == 0 || s.sigBytes == 0 {
		return SignatureSize
	}
	return int64((s.sigBytes + s.keys - 1) / s.keys)
}

// Memory returns how many bytes the signed zone takes, besides its records.
func (s Size) Memory() int64 {
	if s.sigBytes > 0 {
		return int64(s.Sets+s.Links)*int64(s.sigBytes) + s.Index()
	}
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

// ZoneMemoryBytes returns the estimated total in-memory footprint of z in bytes, including
// its attached DNSSEC signatures and denial chain if the zone is currently signed (F17, D-0064).
func ZoneMemoryBytes(z *dns.Zone) int64 {
	if z == nil {
		return 0
	}
	total := z.EstimatedBytes()
	switch att := z.Attached().(type) {
	case *Zone:
		if att != nil {
			total += att.Size().Memory()
			if ds := att.DynamicSigner(); ds != nil {
				total += ds.MemoryBytes()
			}
		}
	case *PresignedZone:
		if att != nil {
			total += att.EstimatedBytes()
		}
	}
	return total
}

// EstimateZoneMemory returns the unsigned, DNSSEC, and total estimated memory in bytes for z
// when signed with denial d and keys active keys (F17, specs/006, specs/016, D-0064).
func EstimateZoneMemory(z *dns.Zone, d Denial, keys int) (unsigned, dnssecBytes, total int64) {
	if z == nil {
		return 0, 0, 0
	}
	unsigned = z.EstimatedBytes()
	if keys > 0 {
		dnssecBytes = SizeOf(z, d, keys).Memory()
	}
	return unsigned, dnssecBytes, unsigned + dnssecBytes
}
