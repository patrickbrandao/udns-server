package dns

import (
	"crypto/rand"
	"errors"
	"math/big"
)

var (
	ErrWeightedEmpty  = errors.New("weighted pool must have at least one candidate with positive weight")
	ErrWeightedType   = errors.New("weighted round robin supports only A, AAAA and CNAME")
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
		case TypeA, TypeAAAA, TypeCNAME:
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
