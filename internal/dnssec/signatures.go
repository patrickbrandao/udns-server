package dnssec

import "encoding/binary"

// blockBytes is the target byte size of each signature block (32 KiB, pointer-free for zero GC scan).
const blockBytes = 32 << 10

// blockLen is the approximate number of P-256 signatures per block, kept for tests and estimates.
const blockLen = blockBytes / (2 + signatureLen)

// signatureStore stores the signatures of a zone in immutable byte blocks once the zone is ready.
// Each entry inside a block is encoded as: [uint16 big-endian dataLen][data (18-byte header + sig)].
// The zone created by an edit shares unchanged blocks with the previous zone.
type signatureStore struct {
	blocks [][]byte
	// at holds the encoded location of each signature: blockIdx*blockBytes + offset + 1.
	// Zero means the signature is missing.
	at []uint32
}

// get returns the signature i, or the zero Signature when it is missing.
func (s *signatureStore) get(i int) Signature {
	place := int(s.at[i]) - 1
	if place < 0 {
		return Signature{}
	}
	b := s.blocks[place/blockBytes]
	off := place % blockBytes
	n := int(binary.BigEndian.Uint16(b[off : off+2]))
	return Signature{data: b[off+2 : off+2+n : off+2+n]}
}

// adder appends signatures to a store, in blocks of its own.
type adder struct {
	to        *signatureStore
	first     int // index of its first block
	wantBytes int // estimated bytes still to come
}

// add stores head (18 bytes) + sigValue at slot i.
func (a *adder) add(i int, head, sigValue []byte) {
	s := a.to
	entryLen := 2 + len(head) + len(sigValue)
	last := len(s.blocks) - 1
	if last < a.first || len(s.blocks[last])+entryLen > blockBytes {
		capBytes := min(max(entryLen, a.wantBytes), blockBytes)
		s.blocks = append(s.blocks, make([]byte, 0, capBytes))
		last++
	}
	off := len(s.blocks[last])
	dataLen := len(head) + len(sigValue)
	b := binary.BigEndian.AppendUint16(s.blocks[last], uint16(dataLen&0xffff))
	b = append(b, head...)
	b = append(b, sigValue...)
	s.blocks[last] = b
	if a.wantBytes > entryLen {
		a.wantBytes -= entryLen
	} else {
		a.wantBytes = 0
	}
	s.at[i] = uint32((last*blockBytes + off + 1) & 0xffffffff)
}

// addRaw stores an already-assembled signature slice (header + value) at slot i.
func (a *adder) addRaw(i int, data []byte) {
	a.add(i, data, nil)
}

// tidy drops unused blocks and compacts blocks that are less than half full or more than a quarter
// obsolete, bounding wasted signature memory to at most a third after any number of edits.
func (s *signatureStore) tidy() {
	liveBytes := make([]int, len(s.blocks))
	for _, place := range s.at {
		if place == 0 {
			continue
		}
		block := int(place-1) / blockBytes
		off := int(place-1) % blockBytes
		n := int(binary.BigEndian.Uint16(s.blocks[block][off : off+2]))
		liveBytes[block] += 2 + n
	}
	const moves = -1
	to := make([]int, len(s.blocks))
	kept, movedBytes := signatureStore{at: make([]uint32, len(s.at))}, 0
	for i, b := range s.blocks {
		if to[i] = moves; len(b) >= blockBytes/2 && liveBytes[i]*4 >= len(b)*3 {
			to[i] = len(kept.blocks)
			kept.blocks = append(kept.blocks, b)
		} else {
			movedBytes += liveBytes[i]
		}
	}
	a := adder{to: &kept, first: len(kept.blocks), wantBytes: movedBytes}
	for i, place := range s.at {
		if place == 0 {
			continue
		}
		block, off := int(place-1)/blockBytes, int(place-1)%blockBytes
		if to[block] == moves {
			n := int(binary.BigEndian.Uint16(s.blocks[block][off : off+2]))
			a.addRaw(i, s.blocks[block][off+2:off+2+n])
		} else {
			kept.at[i] = uint32((to[block]*blockBytes + off + 1) & 0xffffffff)
		}
	}
	*s = kept
}

// span returns the time interval during which all signatures are valid: from the latest inception
// to the earliest expiration.
func (s *signatureStore) span() (begins, ends uint32) {
	for i := range s.at {
		sig := s.get(i)
		if len(sig.data) < signerAt {
			continue
		}
		b, e := binary.BigEndian.Uint32(sig.data[inceptionAt:]), binary.BigEndian.Uint32(sig.data[expirationAt:])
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

// at returns the signatures of the set at that position of the zone, of a record of the chain
// (Link.Position), or of a pre-signed weighted round-robin candidate (WeightedPool firstPos+idx).
func (z *Zone) at(position int) Signatures {
	if w := position - z.zone.NumSets() - z.chain.len(); w >= 0 {
		if w < len(z.weightedCands) {
			return Signatures{z, len(z.owned) + z.chain.len() + w}
		}
		return Signatures{}
	}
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
func (s Signatures) At(i int) Signature { return s.z.signatures.get(s.item*len(s.z.keys) + i) }
