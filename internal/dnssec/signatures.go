package dnssec

import "encoding/binary"

// blockLen is how many signatures a block has: as many as fit in 32 KB, which is a size that Go does
// not round up.
const blockLen = 32 << 10 / signatureLen

// signatureStore has the signatures of a zone, in blocks that never change once the zone is ready.
// The zone that an edit makes has the same blocks, and one more with the new signatures: while both
// are in memory, as they are until no answer uses the older one, the signatures are there only
// once. They are most of what a signed zone takes.
type signatureStore struct {
	blocks [][]Signature
	// at has the place of each signature, one for each key of each thing that is signed: the index
	// of the block, times blockLen, plus the index in it, plus one. Zero is a signature that is
	// missing.
	at []uint32
}

// get returns the signature i, or nil when it is missing.
func (s *signatureStore) get(i int) *Signature {
	place := int(s.at[i]) - 1
	if place < 0 {
		return nil
	}
	return &s.blocks[place/blockLen][place%blockLen]
}

// adder adds signatures to a store, in blocks of its own.
type adder struct {
	to    *signatureStore
	first int // the index of its first block
	want  int // how many are still to come, as far as is known
}

// add puts a signature at i, in the place of the one that is there.
func (a *adder) add(i int, sig *Signature) {
	s := a.to
	last := len(s.blocks) - 1
	if last < a.first || len(s.blocks[last]) == blockLen {
		s.blocks = append(s.blocks, make([]Signature, 0, max(1, min(a.want, blockLen))))
		last++
	}
	a.want--
	s.blocks[last] = append(s.blocks[last], *sig)
	s.at[i] = uint32((last*blockLen + len(s.blocks[last])) & 0xffffffff)
}

// tidy takes away the blocks that are no longer of use, and puts together what is left of the ones
// that have few signatures, or that are more than a quarter out of use. So what is kept in vain
// is at most a third of what is of use, after any number of edits.
func (s *signatureStore) tidy() {
	live := make([]int, len(s.blocks))
	for _, place := range s.at {
		if place != 0 {
			live[(place-1)/blockLen]++
		}
	}
	const moves = -1
	to := make([]int, len(s.blocks)) // the new index of each block, or moves
	kept, moved := signatureStore{at: make([]uint32, len(s.at))}, 0
	for i, b := range s.blocks {
		if to[i] = moves; len(b) >= blockLen/2 && live[i]*4 >= len(b)*3 {
			to[i] = len(kept.blocks)
			kept.blocks = append(kept.blocks, b)
		} else {
			moved += live[i]
		}
	}
	a := adder{&kept, len(kept.blocks), moved}
	for i, place := range s.at {
		if place == 0 {
			continue
		}
		block, rest := int(place-1)/blockLen, int(place-1)%blockLen
		if to[block] == moves {
			a.add(i, &s.blocks[block][rest])
		} else {
			kept.at[i] = uint32((to[block]*blockLen + rest + 1) & 0xffffffff)
		}
	}
	*s = kept
}

// span returns the part of time when all the signatures are good, as they have it: from the last one
// that begins to the first one that ends.
func (s *signatureStore) span() (begins, ends uint32) {
	for i := range s.at {
		sig := s.get(i)
		if sig == nil {
			continue
		}
		b, e := binary.BigEndian.Uint32(sig[inceptionAt:]), binary.BigEndian.Uint32(sig[expirationAt:])
		if ends == 0 && begins == 0 {
			begins, ends = b, e
		}
		if before(begins, b) {
			begins = b
		}
		if before(e, ends) {
			ends = e
		}
	}
	return begins, ends
}

// Signatures are the signatures of a set, or of a record of the chain: one of each key that signs the
// zone. The zero value has none.
type Signatures struct {
	z    *Zone
	item int // in the order of Zone.signatures
}

// Len returns how many they are.
func (s Signatures) Len() int {
	if s.z == nil {
		return 0
	}
	return len(s.z.keys)
}

// at returns the signatures of the set at that position of the zone or, after all the sets, of a record
// of the chain (Link.Position).
func (z *Zone) at(position int) Signatures {
	if link := position - z.zone.NumSets(); link >= 0 {
		return z.Link(link).Signatures()
	}
	return z.Signatures(position)
}

// NumSignatures is for dns.Builder.AddSignatures, as AppendSignature: how many signatures there are of
// the set at that position of the zone, or of the record of the chain (Link.Position).
func (z *Zone) NumSignatures(position int) int { return z.at(position).Len() }

// AppendSignature appends to dst the data of the RRSIG record of one of them.
func (z *Zone) AppendSignature(dst []byte, position, i int) []byte {
	return z.at(position).At(i).AppendData(dst, z.name)
}

// At returns one of them, which is not to be changed.
func (s Signatures) At(i int) *Signature { return s.z.signatures.get(s.item*len(s.z.keys) + i) }
