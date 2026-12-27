package dns

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
)

var (
	ErrWeightedEmpty  = errors.New("weighted pool must have at least one candidate with positive weight")
	ErrWeightedType   = errors.New("weighted round robin supports only A and AAAA")
	ErrWeightedWeight = errors.New("candidate weight must be greater than zero")
)

// WeightedCandidate is one pre-built RRset candidate with its selection weight (F11, D-0057).
// Because each candidate is a standalone RRset, each candidate can be pre-signed with DNSSEC
// (specs/006) without on-the-fly signing.
type WeightedCandidate struct {
	Weight uint32
	RRset  RRset
}

// WeightedPool is a pre-compiled weighted round-robin selector drawing uniformly from
// [0, TotalWeight) with crypto/rand (no integer-percentage rounding bias, D-0057).
type WeightedPool struct {
	candidates []WeightedCandidate
	total      uint64
}

// NewWeightedPool validates and pre-compiles a weighted round-robin pool.
func NewWeightedPool(candidates []WeightedCandidate) (*WeightedPool, error) {
	if len(candidates) == 0 {
		return nil, ErrWeightedEmpty
	}
	var total uint64
	out := make([]WeightedCandidate, len(candidates))
	for i, c := range candidates {
		if c.Weight == 0 {
			return nil, ErrWeightedWeight
		}
		switch c.RRset.Type {
		case TypeA, TypeAAAA:
		default:
			return nil, ErrWeightedType
		}
		total += uint64(c.Weight)
		out[i] = c
	}
	return &WeightedPool{candidates: out, total: total}, nil
}

// TotalWeight returns the sum of all candidate weights.
func (p *WeightedPool) TotalWeight() uint64 { return p.total }

// Len returns the number of candidates in the pool.
func (p *WeightedPool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.candidates)
}

// Candidate returns the i-th candidate in the pool.
func (p *WeightedPool) Candidate(i int) WeightedCandidate { return p.candidates[i] }

// CapTTL returns a copy of p whose candidate RRset TTLs do not exceed maxTTL, or p itself if unchanged.
func (p *WeightedPool) CapTTL(maxTTL uint32) *WeightedPool {
	if p == nil {
		return nil
	}
	changed := false
	for _, c := range p.candidates {
		if c.RRset.TTL > maxTTL {
			changed = true
			break
		}
	}
	if !changed {
		return p
	}
	out := make([]WeightedCandidate, len(p.candidates))
	for i, c := range p.candidates {
		if c.RRset.TTL > maxTTL {
			c.RRset.TTL = maxTTL
		}
		out[i] = c
	}
	return &WeightedPool{candidates: out, total: p.total}
}

// Equal reports whether p and o hold identical weighted candidates in the same order.
func (p *WeightedPool) Equal(o *WeightedPool) bool {
	if p == o {
		return true
	}
	if p == nil || o == nil || p.total != o.total || len(p.candidates) != len(o.candidates) {
		return false
	}
	for i := range p.candidates {
		if p.candidates[i].Weight != o.candidates[i].Weight || !p.candidates[i].RRset.Equal(&o.candidates[i].RRset) {
			return false
		}
	}
	return true
}

// AlignWeights reorders weights (given in the caller's input record order) to match the canonical
// RDATA sort order produced by ParseRRset/NewRRset so weights[i] always corresponds to record i.
func AlignWeights(t Type, texts []string, zone Name, weights []uint32) ([]uint32, error) {
	if len(texts) != len(weights) {
		return nil, ErrWeightedWeight
	}
	type pair struct {
		canonical []byte
		weight    uint32
	}
	pairs := make([]pair, len(texts))
	for i, text := range texts {
		if weights[i] == 0 {
			return nil, ErrWeightedWeight
		}
		data, err := ParseData(t, text, zone)
		if err != nil {
			return nil, err
		}
		pairs[i] = pair{
			canonical: AppendCanonicalData(nil, t, data),
			weight:    weights[i],
		}
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		return bytes.Compare(a.canonical, b.canonical)
	})
	out := make([]uint32, len(pairs))
	for i, p := range pairs {
		out[i] = p.weight
	}
	return out, nil
}

// Pick selects one candidate index using a uniform draw in [0, TotalWeight) via crypto/rand.
func (p *WeightedPool) Pick() (int, RRset, error) {
	if p == nil || len(p.candidates) == 0 {
		return -1, RRset{}, ErrWeightedEmpty
	}
	if len(p.candidates) == 1 {
		return 0, p.candidates[0].RRset, nil
	}
	n, err := rand.Int(rand.Reader, new(big.Int).SetUint64(p.total))
	if err != nil {
		return 0, p.candidates[0].RRset, err
	}
	return p.PickAt(n.Uint64())
}

// PickAt deterministically selects the candidate covering draw in [0, TotalWeight).
func (p *WeightedPool) PickAt(draw uint64) (int, RRset, error) {
	if p == nil || len(p.candidates) == 0 {
		return -1, RRset{}, ErrWeightedEmpty
	}
	draw %= p.total
	var acc uint64
	for i, c := range p.candidates {
		acc += uint64(c.Weight)
		if draw < acc {
			return i, c.RRset, nil
		}
	}
	last := len(p.candidates) - 1
	return last, p.candidates[last].RRset, nil
}
