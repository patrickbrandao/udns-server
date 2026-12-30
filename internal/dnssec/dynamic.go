package dnssec

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Defaults and bounds for on-the-fly DNSSEC signing with RFC 4470 Minimally Covering NSEC
// (specs/023 section 4.A, D-0072).
const (
	DefaultDynamicSigTTL         = 6 * time.Hour
	MinDynamicSigTTL             = 1 * time.Hour
	MaxDynamicSigTTL             = 24 * time.Hour
	DefaultDynamicCacheSize      = 16384
	DefaultDynamicGlobalSignRate = 2000
	DefaultDynamicPerNetSignRate = 50

	dynamicCacheShards = 64
	dynamicRateNetCap  = 4096
)

// Errors returned by DynamicSigner and RFC 4470 minimal NSEC helpers.
var (
	ErrDynamicConfig   = errors.New("dnssec: invalid dynamic signer configuration")
	ErrSignerCleared   = errors.New("dnssec: dynamic signer has been cleared")
	ErrOutsideZoneName = errors.New("dnssec: name is outside the signed zone")
)

// DynamicSignerConfig configures an on-the-fly DNSSEC signer for zones with dynamic
// synthesis ($GENERATE or Auto-PTR) under D-0072.
type DynamicSignerConfig struct {
	Zone dns.Name
	// Keys are the active CSK signing keys (1 normally, 2 during CSK or Algorithm Rollover).
	// NewDynamicSigner clones each key internally so Clear() zeroes owned copies safely.
	Keys []*PrivateKey
	// SigTTL is the validity window of dynamically created RRSIGs (default 6h; range 1h..24h).
	SigTTL time.Duration
	// CacheSize is the maximum total entries in the 64-shard LRU cache (default 16384; 0 disables caching when CacheSizeSet is true).
	CacheSize    int
	CacheSizeSet bool
	// GlobalSignRate limits new cryptographic signatures per second globally (default 2000; 0 disables the global limit when GlobalSignRateSet is true).
	GlobalSignRate    int
	GlobalSignRateSet bool
	// PerNetSignRate limits new cryptographic signatures per second per /24 IPv4 or /56 IPv6 (default 50; 0 disables the per-network limit when PerNetSignRateSet is true).
	PerNetSignRate    int
	PerNetSignRateSet bool
	// OwnerTypes optionally returns the real authoritative RR types present at owner
	// (e.g. SOA, NS, DNSKEY at the zone apex or explicit records at a parent/sibling name).
	// When PrevCanonicalName falls back to an existing name (such as "\000.<zone>" -> "<zone>"
	// or a 255-byte name where "\xff" cannot be appended), including those types prevents
	// poisoning RFC 8198 aggressive NSEC caches with false NODATA.
	OwnerTypes func(owner dns.Name) []dns.Type
	// Now overrides time.Now for deterministic testing.
	Now func() time.Time
}

// DynamicSignerStats reports atomic operational counters for a DynamicSigner.
type DynamicSignerStats struct {
	Signatures uint64
	CacheHits  uint64
	Limited    uint64
}

// SignedRRset pairs an RRset (e.g. a synthesized RFC 4470 NSEC) with its RRSIG RRset.
type SignedRRset struct {
	RRset dns.RRset
	RRSIG dns.RRset
}

// --- RFC 4470 / RFC 4471 Minimally Covering NSEC (White Lies) ---

func incCanonicalByte(b byte) (byte, bool) {
	if b == 0xff {
		return 0, false
	}
	next := b + 1
	if next >= 'A' && next <= 'Z' {
		next = '[' // 0x5b: skip uppercase ASCII range mapped to 'a'..'z' in RFC 4034 §6.1
	}
	return next, true
}

func decCanonicalByte(b byte) (byte, bool) {
	if b == 0x00 {
		return 0, false
	}
	prev := b - 1
	if prev >= 'A' && prev <= 'Z' {
		prev = '@' // 0x40: skip uppercase ASCII range mapped to 'a'..'z' in RFC 4034 §6.1
	}
	return prev, true
}

// firstLabelOf returns the first wire label bytes of n (normalized lowercase) and its parent.
func firstLabelOf(n dns.Name) ([]byte, dns.Name) {
	low := n.Lower()
	if low.IsRoot() {
		return nil, low
	}
	wire := low.AppendWire(nil)
	l := int(wire[0])
	return wire[1 : 1+l], low.Parent()
}

// PrevCanonicalName computes the minimal canonical predecessor of qname strictly inside zone
// following RFC 4470 section 3.1 and DNSSEC canonical order (RFC 4034 section 6.1).
//
// For any valid qname strictly below zone, it guarantees:
//   - prev is a valid DNS name (labels 1..63 bytes, wire <= 255 bytes),
//   - prev.IsSubdomainOf(zone),
//   - zone <= prev < qname in canonical order,
//   - the closest common ancestor of qname and prev is qname.Parent().
func PrevCanonicalName(zone, qname dns.Name) dns.Name {
	z := zone.Lower()
	q := qname.Lower()
	if !q.IsSubdomainOf(z) || q.Equal(z) {
		return z
	}
	label, parent := firstLabelOf(q)
	if len(label) == 0 {
		return z
	}

	// Case 1: "\000.<parent>" has no valid DNS name between parent and itself.
	if len(label) == 1 && label[0] == 0x00 {
		return parent
	}

	// Case 2: label ends in 0x00 with length > 1 (e.g. "a\000.<parent>").
	if label[len(label)-1] == 0x00 {
		short := label[:len(label)-1]
		// Avoid emitting exact wildcard owner "*.<parent>" when at max name length (255 bytes).
		if len(short) == 1 && short[0] == '*' && q.Len() >= dns.MaxNameLen {
			if cand, err := parent.Child(")"); err == nil {
				return cand
			}
		}
		base, err := parent.Child(string(short))
		if err != nil {
			return parent
		}
		// Place "\xff" below base when it fits so real records at base are not shadowed (RFC 8198).
		if cand, err := base.Child("\xff"); err == nil {
			return cand
		}
		return base
	}

	// Case 3: last byte > 0x00 -> decrement canonically (skipping 'A'..'Z') and append 0xff
	// to isolate the interval tightly around qname without colliding with sibling ASCII names.
	pb, _ := decCanonicalByte(label[len(label)-1])
	dec := make([]byte, len(label), min(len(label)+1, dns.MaxLabelLen))
	copy(dec, label[:len(label)-1])
	dec[len(dec)-1] = pb

	if len(dec) < dns.MaxLabelLen && q.Len() < dns.MaxNameLen {
		dec = append(dec, 0xff)
		if cand, err := parent.Child(string(dec)); err == nil {
			return cand
		}
	}
	// Avoid emitting exact wildcard owner "*.<parent>" when "+" is decremented at max name length (255 bytes).
	if len(dec) == 1 && dec[0] == '*' && q.Len() >= dns.MaxNameLen {
		if cand, err := parent.Child(")"); err == nil {
			return cand
		}
	}
	base, err := parent.Child(string(dec))
	if err != nil {
		return parent
	}
	if len(dec) == dns.MaxLabelLen {
		if cand, err := base.Child("\xff"); err == nil {
			return cand
		}
	}
	return base
}

// NextCanonicalName computes the minimal non-descendant canonical successor of qname inside zone
// following RFC 4470 section 3.1 and DNSSEC canonical order (RFC 4034 section 6.1).
//
// For any valid qname strictly below zone, it guarantees:
//   - next is a valid DNS name (labels 1..63 bytes, wire <= 255 bytes),
//   - next.IsSubdomainOf(zone),
//   - qname < next in canonical order (or next == zone on wrap-around at max label bytes),
//   - !next.IsSubdomainOf(qname) so validators never infer that qname exists as an ENT.
func NextCanonicalName(zone, qname dns.Name) dns.Name {
	z := zone.Lower()
	q := qname.Lower()
	if !q.IsSubdomainOf(z) {
		return z
	}
	if q.Equal(z) {
		if child, err := z.Child("\x00"); err == nil {
			return child
		}
		return z
	}

	for cur := q; !cur.Equal(z); cur = cur.Parent() {
		label, parent := firstLabelOf(cur)
		// Fast path (RFC 4470 §3.1): append 0x00 to the leftmost label.
		if len(label) < dns.MaxLabelLen && cur.Len() < dns.MaxNameLen {
			ext := make([]byte, len(label)+1)
			copy(ext, label)
			ext[len(label)] = 0x00
			if cand, err := parent.Child(string(ext)); err == nil {
				return cand
			}
		}
		// Label is 63 bytes or name is 255 bytes: increment rightmost byte < 0xff and truncate.
		for i := len(label) - 1; i >= 0; i-- {
			if nb, ok := incCanonicalByte(label[i]); ok {
				inc := make([]byte, i+1)
				copy(inc, label[:i])
				inc[i] = nb
				if cand, err := parent.Child(string(inc)); err == nil {
					return cand
				}
			}
		}
		// All bytes of label were 0xff: ascend to parent and try again.
	}
	// Wrap around to the zone apex when every label below zone is maximally filled with 0xff.
	return z
}

// BuildMinimalNSEC builds a single NSEC RRset with owner, next domain name, and sorted
// type bitmap (always including RRSIG and NSEC per RFC 4034 section 4.1.2).
func BuildMinimalNSEC(owner, next dns.Name, types []dns.Type, ttl uint32) (dns.RRset, error) {
	all := make([]dns.Type, 0, len(types)+2)
	all = append(all, types...)
	all = append(all, dns.TypeRRSIG, dns.TypeNSEC)
	slices.Sort(all)
	all = slices.Compact(all)
	rdata := dns.AppendTypeBitmaps(next.Lower().AppendWire(nil), all)
	return dns.NewRRset(owner.Lower(), dns.TypeNSEC, ttl, [][]byte{rdata})
}

// MinimalNSECForNXDOMAIN constructs the RFC 4470 section 3.1 minimally covering NSEC record
// proving that qname does not exist in zone (bitmap: RRSIG NSEC).
func MinimalNSECForNXDOMAIN(zone, qname dns.Name, ttl uint32) (dns.RRset, error) {
	return MinimalNSECForNXDOMAINWithTypes(zone, qname, nil, ttl)
}

// MinimalNSECForNXDOMAINWithTypes constructs the RFC 4470 section 3.1 minimally covering NSEC
// record proving that qname does not exist in zone, including ownerTypes in the bitmap when
// PrevCanonicalName falls back to an existing owner name (RFC 8198 safe).
func MinimalNSECForNXDOMAINWithTypes(zone, qname dns.Name, ownerTypes []dns.Type, ttl uint32) (dns.RRset, error) {
	z := zone.Lower()
	q := qname.Lower()
	if !q.IsSubdomainOf(z) || q.Equal(z) {
		return dns.RRset{}, ErrOutsideZoneName
	}
	owner := PrevCanonicalName(z, q)
	next := NextCanonicalName(z, q)
	return BuildMinimalNSEC(owner, next, ownerTypes, ttl)
}

// MinimalNSECForWildcard constructs the RFC 4470 section 3.2 minimally covering NSEC record
// proving that *.encloser does not exist in zone (bitmap: RRSIG NSEC).
func MinimalNSECForWildcard(zone, encloser dns.Name, ttl uint32) (dns.RRset, error) {
	return MinimalNSECForWildcardWithTypes(zone, encloser, nil, ttl)
}

// MinimalNSECForWildcardWithTypes constructs the RFC 4470 section 3.2 minimally covering NSEC
// record proving that *.encloser does not exist in zone, including ownerTypes when its owner exists.
func MinimalNSECForWildcardWithTypes(zone, encloser dns.Name, ownerTypes []dns.Type, ttl uint32) (dns.RRset, error) {
	z := zone.Lower()
	enc := encloser.Lower()
	if !enc.IsSubdomainOf(z) {
		return dns.RRset{}, ErrOutsideZoneName
	}
	wild, err := enc.Child("*")
	if err != nil {
		return dns.RRset{}, err
	}
	return MinimalNSECForNXDOMAINWithTypes(z, wild, ownerTypes, ttl)
}

// MinimalNSECForNODATA constructs the RFC 4470 minimally covering NSEC record proving that
// qname exists with existingTypes (empty for RFC 8020 ENT) and lacks the queried type.
// Next domain name is "\000.<qname>", falling back to NextCanonicalName when "\000.<qname>"
// would exceed 255 wire bytes.
func MinimalNSECForNODATA(zone, qname dns.Name, existingTypes []dns.Type, ttl uint32) (dns.RRset, error) {
	z := zone.Lower()
	q := qname.Lower()
	if !q.IsSubdomainOf(z) {
		return dns.RRset{}, ErrOutsideZoneName
	}
	next, err := q.Child("\x00")
	if err != nil {
		next = NextCanonicalName(z, q)
	}
	return BuildMinimalNSEC(q, next, existingTypes, ttl)
}

// nextCloserName returns the ancestor of qname that has exactly encloser.NumLabels()+1 labels.
func nextCloserName(qname, encloser dns.Name) dns.Name {
	q := qname.Lower()
	want := encloser.NumLabels() + 1
	for q.NumLabels() > want {
		q = q.Parent()
	}
	return q
}

func nsecCoversName(zone, owner, next, target dns.Name) bool {
	if owner.Compare(target) >= 0 {
		return false
	}
	if target.Compare(next) >= 0 && !next.Equal(zone) {
		return false
	}
	return !next.IsSubdomainOf(target)
}

// --- Sharded LRU cache (64 shards, bounded entries, atomic memory accounting) ---

type dynamicCacheKey [sha256.Size]byte

type dynamicCacheEntry struct {
	key        dynamicCacheKey
	prev, next *dynamicCacheEntry
	rrsig      dns.RRset     // RRSIG RRset (for SignRRset / SignWildcardRRset)
	proof      []SignedRRset // signed NSEC proof(s) (for SignNXDOMAIN / SignNODATA / SignWildcardProof)
	inception  time.Time
	expiration time.Time
	sizeBytes  int64
}

type dynamicCacheShard struct {
	mu      sync.Mutex
	cap     int
	entries map[dynamicCacheKey]*dynamicCacheEntry
	head    *dynamicCacheEntry // most recently used
	tail    *dynamicCacheEntry // least recently used
}

func (s *dynamicCacheShard) init(capacity int) {
	if capacity <= 0 {
		s.cap = 0
		return
	}
	s.cap = capacity
	s.entries = make(map[dynamicCacheKey]*dynamicCacheEntry, min(s.cap, 256))
}

func (s *dynamicCacheShard) get(key dynamicCacheKey, now time.Time, halfTTL time.Duration, mem *atomic.Int64) (*dynamicCacheEntry, bool) {
	if s.cap <= 0 {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.entries[key]
	if !ok {
		return nil, false
	}
	// Reuse while strictly more than half of SigTTL remains and clock has not stepped before inception.
	if now.Before(ent.inception) || ent.expiration.Sub(now) <= halfTTL {
		s.unlink(ent)
		delete(s.entries, key)
		mem.Add(-ent.sizeBytes)
		return nil, false
	}
	s.moveToFront(ent)
	return ent, true
}

func (s *dynamicCacheShard) put(ent *dynamicCacheEntry, gen *atomic.Uint64, startGen uint64, mem *atomic.Int64) {
	if s.cap <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen.Load() != startGen {
		return
	}
	if old, ok := s.entries[ent.key]; ok {
		s.unlink(old)
		mem.Add(-old.sizeBytes)
	}
	s.entries[ent.key] = ent
	s.pushFront(ent)
	mem.Add(ent.sizeBytes)
	for len(s.entries) > s.cap && s.tail != nil {
		victim := s.tail
		s.unlink(victim)
		delete(s.entries, victim.key)
		mem.Add(-victim.sizeBytes)
	}
}

func (s *dynamicCacheShard) clear(mem *atomic.Int64) {
	if s.cap <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var freed int64
	for _, ent := range s.entries {
		freed += ent.sizeBytes
	}
	s.entries = make(map[dynamicCacheKey]*dynamicCacheEntry, min(s.cap, 256))
	s.head = nil
	s.tail = nil
	if freed != 0 {
		mem.Add(-freed)
	}
}

func (s *dynamicCacheShard) pushFront(e *dynamicCacheEntry) {
	e.prev = nil
	e.next = s.head
	if s.head != nil {
		s.head.prev = e
	} else {
		s.tail = e
	}
	s.head = e
}

func (s *dynamicCacheShard) unlink(e *dynamicCacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		s.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		s.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (s *dynamicCacheShard) moveToFront(e *dynamicCacheEntry) {
	if s.head == e {
		return
	}
	s.unlink(e)
	s.pushFront(e)
}

// --- Bounded Token Bucket Rate Limiter (Global + Per /24 IPv4 or /56 IPv6) ---

type netBucketKey [8]byte

type netBucket struct {
	key        netBucketKey
	tokens     float64
	last       time.Time
	prev, next *netBucket
}

type dynamicRateLimiter struct {
	mu           sync.Mutex
	globalRate   float64
	globalTokens float64
	globalLast   time.Time

	perNetRate float64
	netCap     int
	nets       map[netBucketKey]*netBucket
	head, tail *netBucket
}

func newDynamicRateLimiter(globalRate, perNetRate int, now time.Time) *dynamicRateLimiter {
	return &dynamicRateLimiter{
		globalRate:   float64(globalRate),
		globalTokens: float64(globalRate),
		globalLast:   now,
		perNetRate:   float64(perNetRate),
		netCap:       dynamicRateNetCap,
		nets:         make(map[netBucketKey]*netBucket, 128),
	}
}

func clientNetKey(addr netip.Addr) (netBucketKey, bool) {
	if !addr.IsValid() {
		return netBucketKey{}, false
	}
	addr = addr.Unmap()
	var k netBucketKey
	if addr.Is4() {
		a := addr.As4()
		k[0] = 4
		k[1], k[2], k[3] = a[0], a[1], a[2] // /24 prefix
		return k, true
	}
	a := addr.As16()
	k[0] = 6
	copy(k[1:8], a[0:7]) // /56 prefix (7 bytes = 56 bits)
	return k, true
}

// allow atomically checks and consumes cost tokens from both the per-net bucket and the
// global bucket. If either bucket lacks tokens, neither is debited (so one abusive /24
// cannot drain the global budget of legitimate callers).
func (rl *dynamicRateLimiter) allow(now time.Time, clientIP netip.Addr, cost float64) bool {
	if rl.globalRate <= 0 && rl.perNetRate <= 0 {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()

	var effectiveCost float64
	if rl.globalRate > 0 {
		// Refill global bucket.
		if elapsed := now.Sub(rl.globalLast); elapsed > 0 {
			rl.globalTokens = min(rl.globalRate, rl.globalTokens+elapsed.Seconds()*rl.globalRate)
			rl.globalLast = now
		} else if elapsed < 0 {
			rl.globalLast = now
		}
		// Ensure burst accommodates cost even when rate < cost (e.g. small rate with 2 rollover keys).
		effectiveCost = min(cost, rl.globalRate)
	}

	var nb *netBucket
	var netCost float64
	if rl.perNetRate > 0 {
		if key, ok := clientNetKey(clientIP); ok {
			netCost = min(cost, rl.perNetRate)
			nb = rl.getOrCreateNet(key, now)
			if elapsed := now.Sub(nb.last); elapsed > 0 {
				nb.tokens = min(rl.perNetRate, nb.tokens+elapsed.Seconds()*rl.perNetRate)
				nb.last = now
			} else if elapsed < 0 {
				nb.last = now
			}
			if nb.tokens < netCost {
				return false
			}
		}
	}

	if rl.globalRate > 0 && rl.globalTokens < effectiveCost {
		return false
	}

	if rl.globalRate > 0 {
		rl.globalTokens -= effectiveCost
	}
	if nb != nil {
		nb.tokens -= netCost
	}
	return true
}

func (rl *dynamicRateLimiter) getOrCreateNet(key netBucketKey, now time.Time) *netBucket {
	if b, ok := rl.nets[key]; ok {
		rl.moveToFront(b)
		return b
	}
	b := &netBucket{
		key:    key,
		tokens: rl.perNetRate,
		last:   now,
	}
	rl.nets[key] = b
	rl.pushFront(b)
	for len(rl.nets) > rl.netCap && rl.tail != nil {
		victim := rl.tail
		rl.unlink(victim)
		delete(rl.nets, victim.key)
	}
	return b
}

func (rl *dynamicRateLimiter) pushFront(b *netBucket) {
	b.prev = nil
	b.next = rl.head
	if rl.head != nil {
		rl.head.prev = b
	} else {
		rl.tail = b
	}
	rl.head = b
}

func (rl *dynamicRateLimiter) unlink(b *netBucket) {
	if b.prev != nil {
		b.prev.next = b.next
	} else {
		rl.head = b.next
	}
	if b.next != nil {
		b.next.prev = b.prev
	} else {
		rl.tail = b.prev
	}
	b.prev = nil
	b.next = nil
}

func (rl *dynamicRateLimiter) moveToFront(b *netBucket) {
	if rl.head == b {
		return
	}
	rl.unlink(b)
	rl.pushFront(b)
}

// --- DynamicSigner ---

// DynamicSigner performs on-the-fly DNSSEC signing for dynamically synthesized RRsets
// and RFC 4470 Minimally Covering NSEC proofs, protected by a 64-shard bounded LRU cache
// and a global + per-/24|/56 token-bucket rate limiter (specs/023, D-0072).
type DynamicSigner struct {
	zone         dns.Name
	sigTTL       time.Duration
	halfTTL      time.Duration
	nowFn        func() time.Time
	ownerTypesFn func(dns.Name) []dns.Type

	keysMu  sync.RWMutex
	keys    []*PrivateKey
	pubKeys []PublicKey
	cleared bool

	gen      atomic.Uint64
	shards   [dynamicCacheShards]dynamicCacheShard
	memBytes atomic.Int64
	limiter  *dynamicRateLimiter

	statSignatures atomic.Uint64
	statCacheHits  atomic.Uint64
	statLimited    atomic.Uint64
}

// NewDynamicSigner validates cfg, clones the active CSK private keys for isolated lifecycle
// and explicit Clear() hygiene (D-0064), and initializes the sharded LRU cache and rate limiter.
func NewDynamicSigner(cfg DynamicSignerConfig) (*DynamicSigner, error) {
	if len(cfg.Keys) == 0 {
		return nil, ErrNoKey
	}
	sigTTL := cfg.SigTTL
	if sigTTL == 0 {
		sigTTL = DefaultDynamicSigTTL
	}
	if sigTTL < MinDynamicSigTTL || sigTTL > MaxDynamicSigTTL {
		return nil, ErrDynamicConfig
	}
	cacheSize := cfg.CacheSize
	if cacheSize == 0 && !cfg.CacheSizeSet {
		cacheSize = DefaultDynamicCacheSize
	}
	if cacheSize < 0 {
		return nil, ErrDynamicConfig
	}
	globalRate := cfg.GlobalSignRate
	if globalRate == 0 && !cfg.GlobalSignRateSet {
		globalRate = DefaultDynamicGlobalSignRate
	}
	if globalRate < 0 {
		return nil, ErrDynamicConfig
	}
	perNetRate := cfg.PerNetSignRate
	if perNetRate == 0 && !cfg.PerNetSignRateSet {
		perNetRate = DefaultDynamicPerNetSignRate
	}
	if perNetRate < 0 {
		return nil, ErrDynamicConfig
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	clonedKeys := make([]*PrivateKey, 0, len(cfg.Keys))
	pubKeys := make([]PublicKey, 0, len(cfg.Keys))
	cleanup := func() {
		for _, k := range clonedKeys {
			k.Clear()
		}
	}
	for _, k := range cfg.Keys {
		if k == nil {
			cleanup()
			return nil, ErrPrivateKey
		}
		pub := k.Public()
		if slices.Contains(pubKeys, pub) {
			cleanup()
			return nil, ErrSameKey
		}
		sec := k.Secret()
		clone, err := ParsePrivateKeyWithAlgorithm(pub.Algorithm(), sec)
		clear(sec)
		if err != nil {
			cleanup()
			return nil, err
		}
		clonedKeys = append(clonedKeys, clone)
		pubKeys = append(pubKeys, clone.Public())
	}

	d := &DynamicSigner{
		zone:         cfg.Zone.Lower(),
		sigTTL:       sigTTL,
		halfTTL:      sigTTL / 2,
		nowFn:        nowFn,
		ownerTypesFn: cfg.OwnerTypes,
		keys:         clonedKeys,
		pubKeys:      pubKeys,
		limiter:      newDynamicRateLimiter(globalRate, perNetRate, nowFn()),
	}
	if cacheSize > 0 {
		baseCap := cacheSize / dynamicCacheShards
		rem := cacheSize % dynamicCacheShards
		for i := range dynamicCacheShards {
			c := baseCap
			if i < rem {
				c++
			}
			if c < 1 {
				c = 1
			}
			d.shards[i].init(c)
		}
	}
	return d, nil
}

// Zone returns the lowercased zone name signed by d.
func (d *DynamicSigner) Zone() dns.Name { return d.zone }

// Keys returns the public keys of the active CSK signing keys held by d.
func (d *DynamicSigner) Keys() []PublicKey {
	d.keysMu.RLock()
	defer d.keysMu.RUnlock()
	return slices.Clone(d.pubKeys)
}

// Stats returns a snapshot of atomic signing, cache hit, and rate-limit counters.
func (d *DynamicSigner) Stats() DynamicSignerStats {
	return DynamicSignerStats{
		Signatures: d.statSignatures.Load(),
		CacheHits:  d.statCacheHits.Load(),
		Limited:    d.statLimited.Load(),
	}
}

// MemoryBytes returns the approximate in-memory byte footprint of cached signatures and proofs.
func (d *DynamicSigner) MemoryBytes() int64 {
	if d == nil {
		return 0
	}
	return d.memBytes.Load()
}

// Invalidate immediately purges all cached dynamic signatures and RFC 4470 proofs.
func (d *DynamicSigner) Invalidate() {
	if d == nil {
		return
	}
	d.gen.Add(1)
	for i := range dynamicCacheShards {
		d.shards[i].clear(&d.memBytes)
	}
}

// Clear zeroes all in-memory private keys (D-0064) and purges the LRU cache.
// It is idempotent and safe to call on a nil DynamicSigner.
func (d *DynamicSigner) Clear() {
	if d == nil {
		return
	}
	d.keysMu.Lock()
	for _, k := range d.keys {
		k.Clear()
	}
	clear(d.keys)
	d.keys = nil
	d.cleared = true
	d.gen.Add(1)
	d.keysMu.Unlock()
	d.Invalidate()
}

func (d *DynamicSigner) lookupOwnerTypes(owner dns.Name) []dns.Type {
	if d.ownerTypesFn == nil {
		return nil
	}
	raw := d.ownerTypesFn(owner)
	if len(raw) == 0 {
		return nil
	}
	norm := slices.Clone(raw)
	slices.Sort(norm)
	return slices.Compact(norm)
}

func (d *DynamicSigner) activeKeyCount() (int, error) {
	d.keysMu.RLock()
	defer d.keysMu.RUnlock()
	if d.cleared || len(d.keys) == 0 {
		return 0, ErrSignerCleared
	}
	return len(d.keys), nil
}

func (d *DynamicSigner) shardFor(key dynamicCacheKey) *dynamicCacheShard {
	return &d.shards[key[0]&(dynamicCacheShards-1)]
}

const (
	cacheKindRRset    byte = 1
	cacheKindWildRR   byte = 2
	cacheKindNXDOMAIN byte = 3
	cacheKindNODATA   byte = 4
	cacheKindWildPrf  byte = 5
)

func cacheKeyRRset(kind byte, signOwner dns.Name, rrset dns.RRset) dynamicCacheKey {
	h := sha256.New()
	var hdr [10]byte
	hdr[0] = kind
	binary.BigEndian.PutUint16(hdr[1:3], uint16(rrset.Type))
	binary.BigEndian.PutUint32(hdr[3:7], rrset.TTL)
	_, _ = h.Write(hdr[:7])
	_, _ = h.Write(signOwner.Lower().AppendWire(nil))
	_, _ = h.Write(rrset.AppendCanonical(nil))
	var out dynamicCacheKey
	h.Sum(out[:0])
	return out
}

func cacheKeyName(kind byte, a, b dns.Name, ttl uint32, types []dns.Type) dynamicCacheKey {
	h := sha256.New()
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], ttl)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(a.Lower().AppendWire(nil))
	_, _ = h.Write(b.Lower().AppendWire(nil))
	for _, t := range types {
		var tb [2]byte
		binary.BigEndian.PutUint16(tb[:], uint16(t))
		_, _ = h.Write(tb[:])
	}
	var out dynamicCacheKey
	h.Sum(out[:0])
	return out
}

// signSetUnlocked signs rrset (using signOwner for canonical owner and label count) with every
// active CSK key under keysMu.RLock.
func (d *DynamicSigner) signSet(signOwner dns.Name, rrset dns.RRset, now time.Time) (dns.RRset, time.Time, time.Time, error) {
	d.keysMu.RLock()
	defer d.keysMu.RUnlock()
	if d.cleared || len(d.keys) == 0 {
		return dns.RRset{}, time.Time{}, time.Time{}, ErrSignerCleared
	}
	inception := now.Add(-Backdate)
	expiration := now.Add(d.sigTTL)
	labels := signedLabels(signOwner)

	// Build canonical RRset data under signOwner (equals rrset.Name except for wildcard expansion).
	canonicalSet := rrset
	if !signOwner.Equal(rrset.Name) {
		canonicalSet = rrset.WithName(signOwner)
	}
	canonicalBody := canonicalSet.AppendCanonical(nil)
	zoneWire := d.zone.AppendWire(nil)

	sigs := make([][]byte, 0, len(d.keys))
	buf := make([]byte, 0, signerAt+len(zoneWire)+len(canonicalBody))
	for _, k := range d.keys {
		pub := k.Public()
		var head [signerAt]byte
		binary.BigEndian.PutUint16(head[0:2], uint16(rrset.Type))
		head[algorithmAt] = pub.Algorithm()
		head[labelsAt] = byte(labels & 0xff)
		binary.BigEndian.PutUint32(head[ttlAt:], rrset.TTL)
		binary.BigEndian.PutUint32(head[expirationAt:], seconds(expiration))
		binary.BigEndian.PutUint32(head[inceptionAt:], seconds(inception))
		binary.BigEndian.PutUint16(head[tagAt:], pub.Tag())

		buf = buf[:0]
		buf = append(buf, head[:]...)
		buf = append(buf, zoneWire...)
		buf = append(buf, canonicalBody...)

		sigVal, err := k.sign(buf)
		if err != nil {
			return dns.RRset{}, time.Time{}, time.Time{}, err
		}
		rdata := make([]byte, 0, signerAt+len(zoneWire)+len(sigVal))
		rdata = append(rdata, head[:]...)
		rdata = append(rdata, zoneWire...)
		rdata = append(rdata, sigVal...)
		sigs = append(sigs, rdata)
	}
	d.statSignatures.Add(uint64(len(sigs)))
	rrsig, err := dns.NewRRset(rrset.Name, dns.TypeRRSIG, rrset.TTL, sigs)
	if err != nil {
		return dns.RRset{}, time.Time{}, time.Time{}, err
	}
	return rrsig, inception, expiration, nil
}

// SignRRset signs rrset on-the-fly with all active CSK keys (serving from the LRU cache when warm).
// Cache hits never consume rate-limiter tokens.
func (d *DynamicSigner) SignRRset(rrset dns.RRset, clientIP netip.Addr) (rrsig dns.RRset, limited bool, err error) {
	if !rrset.Name.IsSubdomainOf(d.zone) {
		return dns.RRset{}, false, ErrOutsideZoneName
	}
	startGen := d.gen.Load()
	now := d.nowFn()
	key := cacheKeyRRset(cacheKindRRset, rrset.Name, rrset)
	shard := d.shardFor(key)
	if ent, ok := shard.get(key, now, d.halfTTL, &d.memBytes); ok {
		d.statCacheHits.Add(1)
		return ent.rrsig.WithName(rrset.Name), false, nil
	}
	nKeys, err := d.activeKeyCount()
	if err != nil {
		return dns.RRset{}, false, err
	}
	if !d.limiter.allow(now, clientIP, float64(nKeys)) {
		d.statLimited.Add(1)
		return dns.RRset{}, true, nil
	}
	sig, inc, exp, err := d.signSet(rrset.Name, rrset, now)
	if err != nil {
		return dns.RRset{}, false, err
	}
	ent := &dynamicCacheEntry{
		key:        key,
		rrsig:      sig,
		inception:  inc,
		expiration: exp,
		sizeBytes:  estimateEntryBytes(sig, nil),
	}
	shard.put(ent, &d.gen, startGen, &d.memBytes)
	return sig, false, nil
}

// SignWildcardRRset signs an RRset expanded from wildcardOwner (e.g. "*.example.com.") at
// rrset.Name, setting the RFC 4034 §3.1.3 label count from wildcardOwner.
func (d *DynamicSigner) SignWildcardRRset(wildcardOwner dns.Name, rrset dns.RRset, clientIP netip.Addr) (rrsig dns.RRset, limited bool, err error) {
	if !wildcardOwner.IsSubdomainOf(d.zone) || !rrset.Name.IsSubdomainOf(d.zone) {
		return dns.RRset{}, false, ErrOutsideZoneName
	}
	startGen := d.gen.Load()
	now := d.nowFn()
	key := cacheKeyRRset(cacheKindWildRR, wildcardOwner, rrset.WithName(wildcardOwner))
	shard := d.shardFor(key)
	if ent, ok := shard.get(key, now, d.halfTTL, &d.memBytes); ok {
		d.statCacheHits.Add(1)
		return ent.rrsig.WithName(rrset.Name), false, nil
	}
	nKeys, err := d.activeKeyCount()
	if err != nil {
		return dns.RRset{}, false, err
	}
	if !d.limiter.allow(now, clientIP, float64(nKeys)) {
		d.statLimited.Add(1)
		return dns.RRset{}, true, nil
	}
	sig, inc, exp, err := d.signSet(wildcardOwner, rrset, now)
	if err != nil {
		return dns.RRset{}, false, err
	}
	ent := &dynamicCacheEntry{
		key:        key,
		rrsig:      sig.WithName(wildcardOwner.Lower()),
		inception:  inc,
		expiration: exp,
		sizeBytes:  estimateEntryBytes(sig, nil),
	}
	shard.put(ent, &d.gen, startGen, &d.memBytes)
	return sig, false, nil
}

// SignNXDOMAIN synthesizes and signs minimally covering RFC 4470 NSEC proof(s) for an
// NXDOMAIN response to qname. If closestEncloser is zero, qname.Parent() is used.
func (d *DynamicSigner) SignNXDOMAIN(qname, closestEncloser dns.Name, ttl uint32, clientIP netip.Addr) (proof []SignedRRset, limited bool, err error) {
	q := qname.Lower()
	if !q.IsSubdomainOf(d.zone) || q.Equal(d.zone) {
		return nil, false, ErrOutsideZoneName
	}
	enc := closestEncloser.Lower()
	if closestEncloser.IsRoot() && !d.zone.IsRoot() {
		enc = q.Parent()
	}
	if !enc.IsSubdomainOf(d.zone) || !q.IsSubdomainOf(enc) || q.Equal(enc) {
		return nil, false, ErrOutsideZoneName
	}
	nextCloser := nextCloserName(q, enc)
	startGen := d.gen.Load()
	now := d.nowFn()

	owner1 := PrevCanonicalName(d.zone, nextCloser)
	next1 := NextCanonicalName(d.zone, nextCloser)
	ownerTypes1 := d.lookupOwnerTypes(owner1)

	// Check whether we also need a separate wildcard non-existence NSEC for *.enc.
	needWild := false
	mergedNext := next1
	wild, wildErr := enc.Child("*")
	var ownerTypes2 []dns.Type
	if wildErr == nil && !nsecCoversName(d.zone, owner1, next1, wild) {
		owner2 := PrevCanonicalName(d.zone, wild)
		if owner2.Equal(owner1) {
			// Both nextCloser and *.enc share the exact same canonical predecessor owner1
			// (e.g. len(enc)==251, nextCloser=")\xff\x00.<enc>" -> owner1=owner2=")\xff.<enc>").
			// Merge into a single NSEC covering both so we never emit two NSECs at one owner (RFC 4034 §4.1.1).
			next2 := NextCanonicalName(d.zone, wild)
			if nsecCoversName(d.zone, owner1, next2, nextCloser) || next2.Equal(d.zone) || (!next1.Equal(d.zone) && next2.Compare(next1) > 0) {
				mergedNext = next2
			}
		} else {
			needWild = true
			ownerTypes2 = d.lookupOwnerTypes(owner2)
		}
	}

	var keyTypes []dns.Type
	if len(ownerTypes1) > 0 || len(ownerTypes2) > 0 {
		keyTypes = make([]dns.Type, 0, len(ownerTypes1)+1+len(ownerTypes2))
		keyTypes = append(keyTypes, ownerTypes1...)
		if len(ownerTypes2) > 0 {
			keyTypes = append(keyTypes, 0xffff)
			keyTypes = append(keyTypes, ownerTypes2...)
		}
	}
	key := cacheKeyName(cacheKindNXDOMAIN, nextCloser, enc, ttl, keyTypes)
	shard := d.shardFor(key)
	if ent, ok := shard.get(key, now, d.halfTTL, &d.memBytes); ok {
		d.statCacheHits.Add(1)
		return slices.Clone(ent.proof), false, nil
	}

	// Build minimal NSEC covering nextCloser (and *.enc when merged onto the same owner1).
	nsec1, err := BuildMinimalNSEC(owner1, mergedNext, ownerTypes1, ttl)
	if err != nil {
		return nil, false, err
	}

	var nsec2 dns.RRset
	if needWild {
		nsec2, err = MinimalNSECForWildcardWithTypes(d.zone, enc, ownerTypes2, ttl)
		if err != nil {
			return nil, false, err
		}
	}

	// Reuse cached wildcard NSEC independently when available so water-torture queries sharing
	// the same encloser only sign 1 NSEC instead of 2!
	var signedWild SignedRRset
	var wildInc, wildExp time.Time
	haveCachedWild := false
	var wildKey dynamicCacheKey
	var wildShard *dynamicCacheShard
	if needWild {
		wildKey = cacheKeyName(cacheKindWildPrf, wild, enc, ttl, ownerTypes2)
		wildShard = d.shardFor(wildKey)
		if went, ok := wildShard.get(wildKey, now, d.halfTTL, &d.memBytes); ok && len(went.proof) == 1 {
			signedWild = went.proof[0]
			wildInc = went.inception
			wildExp = went.expiration
			haveCachedWild = true
		}
	}

	nKeys, err := d.activeKeyCount()
	if err != nil {
		return nil, false, err
	}
	rrsetsToSign := 1
	if needWild && !haveCachedWild {
		rrsetsToSign = 2
	}
	if !d.limiter.allow(now, clientIP, float64(rrsetsToSign*nKeys)) {
		d.statLimited.Add(1)
		return nil, true, nil
	}

	sig1, inc1, exp1, err := d.signSet(nsec1.Name, nsec1, now)
	if err != nil {
		return nil, false, err
	}
	out := make([]SignedRRset, 0, 2)
	out = append(out, SignedRRset{RRset: nsec1, RRSIG: sig1})
	inc, exp := inc1, exp1

	if needWild {
		if !haveCachedWild {
			sig2, inc2, exp2, err := d.signSet(nsec2.Name, nsec2, now)
			if err != nil {
				return nil, false, err
			}
			signedWild = SignedRRset{RRset: nsec2, RRSIG: sig2}
			went := &dynamicCacheEntry{
				key:        wildKey,
				proof:      []SignedRRset{signedWild},
				inception:  inc2,
				expiration: exp2,
				sizeBytes:  estimateEntryBytes(dns.RRset{}, []SignedRRset{signedWild}),
			}
			wildShard.put(went, &d.gen, startGen, &d.memBytes)
			if inc2.After(inc) {
				inc = inc2
			}
			if exp2.Before(exp) {
				exp = exp2
			}
		} else {
			if wildInc.After(inc) {
				inc = wildInc
			}
			if wildExp.Before(exp) {
				exp = wildExp
			}
		}
		out = append(out, signedWild)
	}

	ent := &dynamicCacheEntry{
		key:        key,
		proof:      out,
		inception:  inc,
		expiration: exp,
		sizeBytes:  estimateEntryBytes(dns.RRset{}, out),
	}
	shard.put(ent, &d.gen, startGen, &d.memBytes)
	return slices.Clone(out), false, nil
}

// SignNODATA synthesizes and signs a minimally covering RFC 4470 NSEC proof for a NODATA
// response at qname (pass empty existingTypes for RFC 8020 Empty Non-Terminals).
func (d *DynamicSigner) SignNODATA(qname dns.Name, existingTypes []dns.Type, ttl uint32, clientIP netip.Addr) (proof SignedRRset, limited bool, err error) {
	q := qname.Lower()
	if !q.IsSubdomainOf(d.zone) {
		return SignedRRset{}, false, ErrOutsideZoneName
	}
	normTypes := slices.Clone(existingTypes)
	slices.Sort(normTypes)
	normTypes = slices.Compact(normTypes)

	startGen := d.gen.Load()
	now := d.nowFn()
	key := cacheKeyName(cacheKindNODATA, q, d.zone, ttl, normTypes)
	shard := d.shardFor(key)
	if ent, ok := shard.get(key, now, d.halfTTL, &d.memBytes); ok && len(ent.proof) == 1 {
		d.statCacheHits.Add(1)
		return ent.proof[0], false, nil
	}
	nKeys, err := d.activeKeyCount()
	if err != nil {
		return SignedRRset{}, false, err
	}
	if !d.limiter.allow(now, clientIP, float64(nKeys)) {
		d.statLimited.Add(1)
		return SignedRRset{}, true, nil
	}
	nsec, err := MinimalNSECForNODATA(d.zone, q, normTypes, ttl)
	if err != nil {
		return SignedRRset{}, false, err
	}
	sig, inc, exp, err := d.signSet(nsec.Name, nsec, now)
	if err != nil {
		return SignedRRset{}, false, err
	}
	res := SignedRRset{RRset: nsec, RRSIG: sig}
	ent := &dynamicCacheEntry{
		key:        key,
		proof:      []SignedRRset{res},
		inception:  inc,
		expiration: exp,
		sizeBytes:  estimateEntryBytes(dns.RRset{}, []SignedRRset{res}),
	}
	shard.put(ent, &d.gen, startGen, &d.memBytes)
	return res, false, nil
}

// SignWildcardProof synthesizes and signs the RFC 4470 NSEC record proving that no closer
// match than encloser exists for qname when answering from an explicit wildcard *.encloser.
func (d *DynamicSigner) SignWildcardProof(qname, encloser dns.Name, ttl uint32, clientIP netip.Addr) (proof SignedRRset, limited bool, err error) {
	q := qname.Lower()
	enc := encloser.Lower()
	if !q.IsSubdomainOf(d.zone) || !enc.IsSubdomainOf(d.zone) || !q.IsSubdomainOf(enc) || q.Equal(enc) {
		return SignedRRset{}, false, ErrOutsideZoneName
	}
	nextCloser := nextCloserName(q, enc)
	startGen := d.gen.Load()
	now := d.nowFn()
	owner := PrevCanonicalName(d.zone, nextCloser)
	ownerTypes := d.lookupOwnerTypes(owner)
	key := cacheKeyName(cacheKindWildPrf, nextCloser, enc, ttl, ownerTypes)
	shard := d.shardFor(key)
	if ent, ok := shard.get(key, now, d.halfTTL, &d.memBytes); ok && len(ent.proof) == 1 {
		d.statCacheHits.Add(1)
		return ent.proof[0], false, nil
	}
	nKeys, err := d.activeKeyCount()
	if err != nil {
		return SignedRRset{}, false, err
	}
	if !d.limiter.allow(now, clientIP, float64(nKeys)) {
		d.statLimited.Add(1)
		return SignedRRset{}, true, nil
	}
	nsec, err := MinimalNSECForNXDOMAINWithTypes(d.zone, nextCloser, ownerTypes, ttl)
	if err != nil {
		return SignedRRset{}, false, err
	}
	sig, inc, exp, err := d.signSet(nsec.Name, nsec, now)
	if err != nil {
		return SignedRRset{}, false, err
	}
	res := SignedRRset{RRset: nsec, RRSIG: sig}
	ent := &dynamicCacheEntry{
		key:        key,
		proof:      []SignedRRset{res},
		inception:  inc,
		expiration: exp,
		sizeBytes:  estimateEntryBytes(dns.RRset{}, []SignedRRset{res}),
	}
	shard.put(ent, &d.gen, startGen, &d.memBytes)
	return res, false, nil
}

func estimateEntryBytes(sig dns.RRset, proof []SignedRRset) int64 {
	// Fixed entry + map bucket overhead (~160 bytes) plus RRset wire payloads.
	n := int64(160)
	addSet := func(s dns.RRset) {
		if s.Type == 0 {
			return
		}
		n += int64(s.Name.Len()) + 48
		for r := range s.Records() {
			n += int64(len(r.Data)) + 24
		}
	}
	addSet(sig)
	for _, p := range proof {
		addSet(p.RRset)
		addSet(p.RRSIG)
	}
	return n
}
