package server

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
)

// rrlCategory classifies DNS answers semantically for RRL aggregation (specs/005, F16, D-0063).
type rrlCategory uint8

const (
	rrlPositive rrlCategory = iota
	rrlNXDomain
	rrlError
	rrlReferral
	rrlAny
	rrlRRSIG
	rrlWildcard
	rrlNoData
	rrlDNSKEY
)

func (c rrlCategory) String() string {
	switch c {
	case rrlNXDomain:
		return "nxdomain"
	case rrlError:
		return "error"
	case rrlReferral:
		return "referral"
	case rrlAny:
		return "any"
	case rrlRRSIG:
		return "rrsig"
	case rrlWildcard:
		return "wildcard"
	case rrlNoData:
		return "nodata"
	case rrlDNSKEY:
		return "dnskey"
	default:
		return "positive"
	}
}

type rrlTransition uint8

const (
	rrlNoTransition rrlTransition = iota
	rrlBlockTransition
	rrlUnblockTransition
)

const (
	limitSets = 8 << 10 // sets of the table
	limitWays = 8       // entries of each set

	// rrlTransitionLogBurst is the maximum burst of RRL block/unblock transition service log
	// records emitted per limiter before global anti-flood rate limiting kicks in.
	rrlTransitionLogBurst = 16
	// rrlTransitionLogRate is the sustained refill rate (events per second) for RRL
	// block/unblock transition service log records.
	rrlTransitionLogRate = 2
)

// verdict is what to do with an answer.
type verdict uint8

const (
	pass     verdict = iota // send it
	truncate                // send it without records and with TC
	drop                    // send nothing
)

// limiter limits the answers over UDP to the same network (specs/005), whose address may be forged
// to flood it: the ones that are equal, and all of them, since who knows many names needs few equal
// ones. Its memory is fixed.
type limiter struct {
	exempt []netip.Prefix
	now    func() time.Time
	start  time.Time
	seed   maphash.Seed   // random, so that no one can choose the set
	log    Logger         // optional; logs only block/unblock state transitions (F16, D-0063)
	logLim logTokenBucket // global anti-flood cap on transition logs across all source networks
	logSup atomic.Int64   // suppressed transition logs since the last emitted record
	equal  rateTable      // by network, category, name and response code
	all    rateTable      // by network

	truncated, dropped atomic.Uint64
}

// rateTable counts answers by the hash of what they have in common. When a set of the table is
// full, the entry nearest to being as good as new leaves. So a flood of forged sources, each with a
// few answers, does not make the table forget a source that is at its limit, and an entry never
// counts the answers of two sources.
type rateTable struct {
	interval time.Duration // between two answers at the limit; zero without a limit
	sets     []limitSet
}

type limitSet struct {
	mu      sync.Mutex
	entries [limitWays]limitEntry
}

// limitEntry tracks per-key rate state, EWMA smoothed rate (fixed-point *256) and block state
// packed into 24 bytes so the 8192x8 table stays under 2 MB (specs/005, F16).
type limitEntry struct {
	key     uint64
	full    time.Duration
	ewma    uint32 // exponentially weighted moving average of QPS (scaled by 256)
	drop    bool   // the next answer over the limit
	blocked bool   // currently in RRL blocked state (for block/unblock transition logging)
}

func newRateTable(rate int) rateTable {
	if rate <= 0 {
		return rateTable{}
	}
	return rateTable{interval: time.Second / time.Duration(rate), sets: make([]limitSet, limitSets)}
}

// newLimiter returns a limiter of equal answers and of all answers to a network in a second. Zero
// is no limit.
func newLimiter(equal, all int, exempt []netip.Prefix, now func() time.Time) *limiter {
	return newLimiterWithLogger(equal, all, exempt, now, nil)
}

func newLimiterWithLogger(equal, all int, exempt []netip.Prefix, now func() time.Time, logger Logger) *limiter {
	l := &limiter{
		now:    now,
		start:  now(),
		seed:   maphash.MakeSeed(),
		log:    logger,
		logLim: newLogTokenBucket(rrlTransitionLogBurst, rrlTransitionLogRate),
		equal:  newRateTable(equal),
		all:    newRateTable(all),
	}
	for _, p := range exempt {
		l.exempt = append(l.exempt, normalizePrefix(p))
	}
	return l
}

// tsigCost returns how many rate-limit units a message that underwent TSIG verification costs.
// Without TSIG (tsigBytes <= 0) each answer costs 1 unit. With TSIG, verifying HMAC scales with
// message length (~1.3 us for 148 B up to ~47-84 us for 64 KB), so each signed request draws
// proportionally more from the per-network UDP rate budget.
func tsigCost(tsigBytes int) int {
	if tsigBytes <= 0 {
		return 1
	}
	return 2 + tsigBytes/512
}

// check counts an answer and says what to do with it. Over the limit, one answer has TC and the
// next one is not sent, so that a real client can go on over TCP.
//
// Each limit counts only the answers that it lets pass whole, and the limit of all answers sees only
// the ones that passed the other. So a flood of one name takes 20 answers of its network, and the
// other names still have the rest.
func (l *limiter) check(source netip.Addr, r *Reply) verdict {
	if l.isExempt(source) {
		return pass
	}
	now := l.now().Sub(l.start)
	cost := tsigCost(r.tsigBytes)
	if r.committedUpdate {
		if l.all.interval > 0 {
			l.all.chargeExtra(l.networkKey(source), now, cost)
		}
		return pass
	}
	v := pass
	var tr rrlTransition
	var ewma uint32
	if l.equal.interval > 0 {
		v, tr, ewma = l.equal.countCostTransition(l.key(source, r), now, cost)
		if tr != rrlNoTransition {
			l.logTransition(tr, source, r, ewma, "equal")
		}
	}
	if v == pass && l.all.interval > 0 {
		v, tr, ewma = l.all.countCostTransition(l.networkKey(source), now, cost)
		if tr != rrlNoTransition {
			l.logTransition(tr, source, r, ewma, "network")
		}
	}
	switch v {
	case truncate:
		l.truncated.Add(1)
	case drop:
		l.dropped.Add(1)
	}
	return v
}

func (l *limiter) logTransition(tr rrlTransition, source netip.Addr, r *Reply, ewma uint32, scope string) {
	if l.log == nil {
		return
	}
	if !l.logLim.allow(l.now()) {
		l.logSup.Add(1)
		return
	}
	suppressed := l.logSup.Swap(0)
	netPrefix := sourceNetwork(source, 24).String()
	action := "unblock"
	level := log.LevelInfo
	if tr == rrlBlockTransition {
		action = "block"
		level = log.LevelWarn
	}
	qps := int(ewma >> 8)
	var fields [7]log.Field
	f := append(fields[:0],
		log.String("action", action),
		log.String("scope", scope),
		log.String("network", netPrefix),
		log.String("category", r.category.String()),
		log.Int("smoothed_qps", qps),
	)
	if !r.Name.IsRoot() {
		f = append(f, log.String("name", plainName(r.Name.Lower())))
	}
	if suppressed > 0 {
		f = append(f, log.Int64("not_logged", suppressed))
	}
	l.log.Log(log.TypeService, level, "DNS response rate limit "+action, f...)
}

// checkPreCharged finishes UDP rate-limit accounting for a reply whose source already passed
// preAllow (with base cost 1). When preCharged is false it behaves identically to check.
// A committed DNS UPDATE reply is never truncated or dropped so the client always receives
// NOERROR after persistence (specs/013), while its TSIG cost is still charged to the
// per-network bucket so subsequent requests trip preAllow before committing.
func (l *limiter) checkPreCharged(source netip.Addr, r *Reply, preCharged bool) verdict {
	if l == nil {
		return pass
	}
	if !preCharged {
		return l.check(source, r)
	}
	now := l.now().Sub(l.start)
	cost := tsigCost(r.tsigBytes)
	if r.committedUpdate {
		if !l.isExempt(source) && l.all.interval > 0 && cost > 1 {
			l.all.chargeExtra(l.networkKey(source), now, cost-1)
		}
		return pass
	}
	v := pass
	if l.equal.interval > 0 {
		var tr rrlTransition
		var ewma uint32
		v, tr, ewma = l.equal.countCostTransition(l.key(source, r), now, cost)
		if tr != rrlNoTransition {
			l.logTransition(tr, source, r, ewma, "equal")
		}
	}
	if v != pass {
		if l.all.interval > 0 {
			if cost > 1 {
				l.all.chargeExtra(l.networkKey(source), now, cost-1)
			} else {
				l.all.refund(l.networkKey(source), now, 1)
			}
		}
		switch v {
		case truncate:
			l.truncated.Add(1)
		case drop:
			l.dropped.Add(1)
		}
		return v
	}
	if l.all.interval > 0 && cost > 1 {
		l.all.chargeExtra(l.networkKey(source), now, cost-1)
	}
	return pass
}

// countCost counts an answer of the given cost at the time now, since limiter.start.
func (t *rateTable) countCost(key uint64, now time.Duration, cost int) verdict {
	v, _, _ := t.countCostTransition(key, now, cost)
	return v
}

// countCostTransition updates the token bucket + EWMA smoothed burst estimator and reports
// block/unblock state transitions so logs are emitted only on state changes (specs/005, F16).
func (t *rateTable) countCostTransition(key uint64, now time.Duration, cost int) (verdict, rrlTransition, uint32) {
	set := &t.sets[key%uint64(len(t.sets))]
	set.mu.Lock()
	defer set.mu.Unlock()
	e := &set.entries[0]
	for i := range set.entries {
		if c := &set.entries[i]; c.key == key {
			e = c
			break
		} else if c.full < e.full {
			e = c
		}
	}
	if e.key != key {
		*e = limitEntry{key: key}
	}
	// Update EWMA smoothed rate (alpha = 1/4 per event, decaying by elapsed seconds when idle).
	if e.full < now {
		idle := now - e.full
		if idle >= 4*time.Second {
			e.ewma = 0
		} else if idle >= time.Second {
			e.ewma >>= uint(min(idle/time.Second, 4))
		}
	}
	e.full = max(e.full, now)
	backlog := int64(0)
	if t.interval > 0 {
		backlog = int64((e.full-now)/t.interval) + int64(cost)
	}
	inst := uint32(min(max(backlog, 0), 0x7fffff)) << 8
	e.ewma = (e.ewma*3 + inst) >> 2

	if e.full-now <= time.Second-t.interval {
		e.full += time.Duration(cost) * t.interval
		if e.blocked {
			e.blocked = false
			return pass, rrlUnblockTransition, e.ewma
		}
		return pass, rrlNoTransition, e.ewma
	}
	tr := rrlNoTransition
	if !e.blocked {
		e.blocked = true
		tr = rrlBlockTransition
	}
	e.drop = !e.drop
	if e.drop {
		return truncate, tr, e.ewma
	}
	return drop, tr, e.ewma
}

// key identifies the answers that are equal, to one network, including semantic RRL category
// (specs/005, F16, D-0063). Negative/error categories aggregate at the zone apex to mitigate
// random-subdomain water-torture attacks. The letters of the name may be in any case.
func (l *limiter) key(source netip.Addr, r *Reply) uint64 {
	var b [16 + 1 + 2 + dns.MaxNameLen]byte
	network := sourceNetwork(source, 24).Addr().As16()
	out := append(b[:0], network[:]...)
	out = append(out, byte(r.category))
	out = binary.BigEndian.AppendUint16(out, uint16(r.RCode))
	name := r.Name
	if r.Zone != nil && (r.category == rrlNXDomain || r.category == rrlNoData || r.category == rrlError) {
		name = r.Zone.Name()
	}
	at := len(out)
	out = name.AppendWire(out)
	for i, c := range out[at:] { // no length byte is as high as a letter
		if 'A' <= c && c <= 'Z' {
			out[at+i] = c + 'a' - 'A'
		}
	}
	return maphash.Bytes(l.seed, out)
}

// sourceNetwork returns the network that counts as one source: for IPv6 a /56, which is what one
// customer gets, and for IPv4 as many bits as bits4.
func sourceNetwork(a netip.Addr, bits4 int) netip.Prefix {
	bits := 56
	if a.Is4() {
		bits = bits4
	}
	p, _ := a.Prefix(bits) // it only fails for an address that is not valid
	return p
}
