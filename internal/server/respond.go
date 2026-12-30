package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"math/bits"
	"net/netip"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// MaxUDPSize is the largest answer over UDP, and the size of UDP message that the server
	// says it takes (specs/005; RFC 9715).
	MaxUDPSize = 1232
	// headerLen is the length of the header of a message.
	headerLen = 12
	// maxRefusedRecords is the number of records above which a message whose operation the
	// server does not know is not read: the answer then has only the header. A NOTIFY has up to
	// three: SOA, OPT and TSIG.
	maxRefusedRecords = 4
	// logInterval is the shortest time between two records of the same kind in the log.
	logInterval = time.Minute
	// defaultSecurityLogBurst is the default maximum burst of security log events emitted per
	// Responder token bucket before rate limiting kicks in.
	defaultSecurityLogBurst = 64
	// defaultSecurityLogRate is the default sustained refill rate (events per second) for
	// security log token buckets.
	defaultSecurityLogRate = 16
	// tsigFailLogBurst is the maximum burst of TSIG verification failure security log events
	// emitted per Responder before rate limiting kicks in.
	tsigFailLogBurst = 64
	// tsigFailLogRate is the sustained refill rate (events per second) for TSIG verification
	// failure security log events.
	tsigFailLogRate = 16
	// updateRefusedLogBurst is the maximum burst of DNS UPDATE refusal security log events
	// emitted per Responder bucket before rate limiting kicks in.
	updateRefusedLogBurst = 64
	// updateRefusedLogRate is the sustained refill rate (events per second) for DNS UPDATE
	// refusal security log events.
	updateRefusedLogRate = 16
)

// Source is where the zones come from.
type Source interface {
	// Zones returns the zones as they are now, or nil when the server does not have its first
	// whole copy yet (specs/008). An answer uses only what one call returns, so an edit of
	// several sets is seen whole or not at all.
	Zones() *dns.Zones
}

// ViewSource is an optional extension of Source that returns an atomic snapshot of default zones
// and their active named views (specs/017). *store.Store implements this interface.
type ViewSource interface {
	Source
	ServedSnapshot() store.ServedSnapshot
}

// GeoIP resolves a client IP address to an uppercase ISO 3166-1 alpha-2 country code (specs/017).
// Implementations must be safe for concurrent use and should avoid heap allocations on the hot path.
type GeoIP interface {
	Country(ip netip.Addr) (string, bool)
}

// GeoIPPrefix is an optional extension of GeoIP that also returns the matched MMDB
// network prefix length in bits for RFC 7871 ECS SCOPE PREFIX-LENGTH calculation (specs/017, D-0060).
type GeoIPPrefix interface {
	CountryPrefix(ip netip.Addr) (country string, prefixLen int, ok bool)
}

// Logger is the part of log.Logger that is used here.
type Logger interface {
	Log(t log.Type, level log.Level, msg string, fields ...log.Field)
}

// Transport is how a message came.
type Transport uint8

// Transports.
const (
	UDP Transport = iota
	TCP
	DoT
	DoH
	DoHH3
	DoQ
	transports = iota // how many there are

	// TransportDoT, TransportDoH, TransportDoHH3 and TransportDoQ are explicit aliases (specs/018).
	TransportDoT   = DoT
	TransportDoH   = DoH
	TransportDoHH3 = DoHH3
	TransportDoQ   = DoQ
)

// String returns the name of the transport, in lower case.
func (t Transport) String() string {
	switch t {
	case UDP:
		return "udp"
	case TCP:
		return "tcp"
	case DoT:
		return "dot"
	case DoH:
		return "doh"
	case DoHH3:
		return "doh-h3"
	case DoQ:
		return "doq"
	default:
		return "tcp"
	}
}

// Query is a message that came to the server.
type Query struct {
	// Message must not change during Respond, which does not keep it.
	Message   []byte
	Source    netip.Addr // who sent it
	Port      uint16     // source port of the client, when known
	Transport Transport
}

// Reply is what to do with a message.
type Reply struct {
	// Message is the answer, or nil to send none.
	Message []byte
	// RCode is the whole response code of the answer.
	RCode dns.RCode
	// Type is the type of the question that the answer repeats, or zero without one. It only serves
	// to count the answers.
	Type dns.Type
	// Zone is the zone that answered, or nil.
	Zone *dns.Zone
	// View is the name of the matched named view, or empty for the default view (specs/017).
	View string
	// ECS is the privacy-truncated client subnet prefix (max /24 IPv4, /56 IPv6) when ECS is
	// enabled on the answering zone and the query carried a non-zero ECS option (specs/017, D-0060).
	ECS netip.Prefix
	// Name and RCode tell the answers that are the same to who receives them, for the limit of
	// answers. Name is the name of the question, unless the answer is the same for a whole part
	// of the zone. It is then the delegation, the name above the ones that a wildcard covers, or
	// the zone, for names that do not exist, NODATA, or errors.
	Name dns.Name

	// category is the semantic RRL category of this answer (specs/005, F16, D-0063).
	category rrlCategory
	// tsigBytes is the length of a request that underwent TSIG verification, for rate-limit cost accounting.
	tsigBytes int
	// committedUpdate is true only when respondUpdate authenticated, accepted, and committed
	// a DNS UPDATE with NOERROR (specs/013). Rate limiters must never drop, truncate, close,
	// or return HTTP 429 for a committed UPDATE reply; they still charge its TSIG cost to the
	// per-network bucket so subsequent requests trip preAllow before committing.
	committedUpdate bool
	// tsig and tsigTime keep what truncateAnswer needs to re-sign a UDP answer truncated by the rate limiter.
	tsig     *dns.TSIG
	tsigTime time.Time
}

// ResponderOptions configures a Responder.
type ResponderOptions struct {
	Source Source
	Logger Logger
	// Keys finds TSIG keys for signed QUERY and UPDATE messages.
	Keys TSIGKeys
	// Auth optionally authorizes locally verified TSIG keys (e.g. during Secondary Update Forwarding).
	Auth KeyAuthorizer
	// Update applies authenticated DNS UPDATE messages.
	Update UpdateHandler
	// GeoIP optionally resolves client IP addresses to country codes for country-based view selection
	// (specs/017). When nil, country conditions in view rules never match.
	GeoIP GeoIP
	// Now replaces time.Now when non-nil (for tests).
	Now func() time.Time
	// QueryLogEnabled enables global DNS query logging from startup (specs/014).
	// Can be toggled at runtime via Responder.SetLogging.
	QueryLogEnabled bool
	// DebugEnabled enables DNS debug logging from startup (specs/014).
	// Can be toggled at runtime via Responder.SetLogging.
	DebugEnabled bool
	// ZoneQueryLog reports whether per-zone query logging is active for zone.
	// Evaluated on the hot path only when OnQueryLog is non-nil and global query logging
	// is disabled; it must be lock-free and allocation-free (e.g. store.Store.ZoneQueryLogActive).
	ZoneQueryLog func(zone dns.Name) bool
	// OnQueryLog receives each logged DNS query when global or per-zone query logging is active.
	// It must not block.
	OnQueryLog func(QueryLogEvent)
	// CaptureDNSTAPWire causes emitQueryLog to clone raw query/response wire packets and timestamps
	// into QueryLogEvent for DNSTAP export (F17, D-0064). Only incurs work when query logging is active.
	CaptureDNSTAPWire bool
	// OnDebug receives decoded DNS requests and responses when debug logging is active.
	// It must not block.
	OnDebug func(DebugEvent)
	// RateLimit is the number of equal DoH answers to the same network in a second (specs/018).
	// Zero turns the equal-answer limit off.
	RateLimit int
	// RateLimitNetwork is the number of DoH answers, equal or not, to the same network in a
	// second (specs/018). Zero turns the per-network limit off.
	RateLimitNetwork int
	// RateLimitExempt has the networks exempt from DoH rate limits.
	RateLimitExempt []netip.Prefix
	// Firewall optionally drops matching DNS queries silently before answering (D-0056).
	Firewall *Firewall
	// Transfers optionally handles AXFR/IXFR/XoT/XoQ, DNS NOTIFY, EDNS EXPIRE, Secondary zones,
	// Update Forwarding, and Catalog Zones (F15, specs/019, D-0062).
	Transfers *TransferManager
	// ConfineToZone sets the server-wide default for local zone isolation (F16, D-0063).
	ConfineToZone bool
	// ReportChannel sets the optional server-wide RFC 9567 monitoring agent domain (F16, D-0063).
	ReportChannel string
}

// Responder answers queries and DNS UPDATE messages. It may be used by any number of goroutines.
type Responder struct {
	source        Source
	viewSource    ViewSource
	geoip         GeoIP
	log           Logger
	keys          TSIGKeys
	auth          KeyAuthorizer
	update        UpdateHandler
	transfers     *TransferManager
	replay        *replayTracker
	now           func() time.Time
	updateTimeout time.Duration
	dohLimiter    *limiter
	dohTally      *tally
	dohH3Tally    *tally

	dohUpdateSlots      chan struct{}
	dohUpdateQueueLimit int32
	dohUpdateWaiting    atomic.Int32

	globalQueryLog    atomic.Bool
	debugLog          atomic.Bool
	confineToZone     atomic.Bool
	reportChannel     atomic.Pointer[dns.Name]
	firewall          atomic.Pointer[Firewall]
	zoneQueryLog      func(dns.Name) bool
	onQueryLog        func(QueryLogEvent)
	captureDNSTAPWire bool
	onDebug           func(DebugEvent)

	panics                   occasional
	tsigFailLog              logTokenBucket
	unsignedUpdateRefusedLog logTokenBucket
	authUpdateRefusedLog     logTokenBucket
	shuffleSeq               atomic.Uint64
	shuffleSeed              maphash.Seed
	compressPool             sync.Pool
}

// NewResponder returns a Responder for the zones of source.
func NewResponder(source Source, logger Logger) *Responder {
	return NewResponderWithOptions(ResponderOptions{Source: source, Logger: logger})
}

// NewResponderWithOptions returns a Responder configured with o.
func NewResponderWithOptions(o ResponderOptions) *Responder {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	vs, _ := o.Source.(ViewSource)
	r := &Responder{
		source:                   o.Source,
		viewSource:               vs,
		geoip:                    o.GeoIP,
		log:                      o.Logger,
		keys:                     o.Keys,
		auth:                     o.Auth,
		update:                   o.Update,
		transfers:                o.Transfers,
		replay:                   newReplayTracker(now()),
		now:                      now,
		updateTimeout:            defaultUpdateTimeout,
		dohLimiter:               newLimiter(o.RateLimit, o.RateLimitNetwork, o.RateLimitExempt, now),
		dohTally:                 &tally{transport: DoH},
		dohH3Tally:               &tally{transport: DoHH3},
		dohUpdateSlots:           make(chan struct{}, updateWorkers),
		dohUpdateQueueLimit:      updateQueue,
		zoneQueryLog:             o.ZoneQueryLog,
		onQueryLog:               o.OnQueryLog,
		captureDNSTAPWire:        o.CaptureDNSTAPWire,
		onDebug:                  o.OnDebug,
		tsigFailLog:              newLogTokenBucket(tsigFailLogBurst, tsigFailLogRate),
		unsignedUpdateRefusedLog: newLogTokenBucket(updateRefusedLogBurst, updateRefusedLogRate),
		authUpdateRefusedLog:     newLogTokenBucket(updateRefusedLogBurst, updateRefusedLogRate),
		shuffleSeed:              maphash.MakeSeed(),
	}
	r.globalQueryLog.Store(o.QueryLogEnabled)
	r.debugLog.Store(o.DebugEnabled)
	r.confineToZone.Store(o.ConfineToZone)
	r.SetReportChannel(o.ReportChannel)
	r.firewall.Store(o.Firewall)
	return r
}

func (r *Responder) keyAuthorizer() KeyAuthorizer {
	if r == nil {
		return nil
	}
	if r.auth != nil {
		return r.auth
	}
	if su, ok := r.update.(*storeUpdater); ok {
		return su.auth
	}
	return nil
}

// SetConfineToZone atomically updates the server-wide confine-to-zone default (SIGHUP, F16).
func (r *Responder) SetConfineToZone(enabled bool) {
	r.confineToZone.Store(enabled)
}

// SetReportChannel atomically updates the server-wide RFC 9567 Report-Channel agent domain (SIGHUP, F16).
func (r *Responder) SetReportChannel(domain string) {
	if domain == "" {
		r.reportChannel.Store(nil)
		return
	}
	if n, err := dns.ParseName(domain); err == nil && !n.IsRoot() {
		lower := n.Lower()
		r.reportChannel.Store(&lower)
		return
	}
	r.reportChannel.Store(nil)
}

// SetFirewall atomically replaces the edge DNS firewall rules (used on SIGHUP reload, D-0056).
func (r *Responder) SetFirewall(fw *Firewall) {
	r.firewall.Store(fw)
}

// FirewallDropped returns the number of DNS queries silently dropped by the active firewall.
func (r *Responder) FirewallDropped() uint64 {
	return r.firewall.Load().Dropped()
}

// Respond answers a message. The answer is written in buf, whose length is its limit: MaxUDPSize
// over UDP, where the client may ask for less, and dns.MaxMessageLen over TCP. It must have at
// least dns.MinUDPSize bytes, and no part of the message.
//
// A panic does not go past it: the answer is SERVFAIL, and the log says why (specs/005, RF-03).
func (r *Responder) Respond(buf []byte, q Query) (reply Reply) {
	return r.respondContext(context.Background(), buf, q)
}

func (r *Responder) respondContext(ctx context.Context, buf []byte, q Query) (reply Reply) {
	if fw := r.firewall.Load(); fw != nil && fw.Match(plainAddr(q.Source), q.Message) {
		return Reply{}
	}
	logQuery := r.onQueryLog != nil && (r.globalQueryLog.Load() || r.zoneQueryLog != nil)
	logDebug := r.onDebug != nil && r.debugLog.Load()
	var start time.Time
	if logQuery {
		start = r.now()
	}
	var skipDebugReqRecords bool
	encrypted := q.Transport == DoT || q.Transport == DoH || q.Transport == DoHH3 || q.Transport == DoQ
	buf = buf[:len(buf):len(buf)]
	a := answer{buf: buf, tcp: q.Transport != UDP, encrypted: encrypted, transport: q.Transport, shuffle: r.nextShuffleSeed()} // it holds the message, so that neither is on the heap
	m := &a.query
	defer func() {
		if v := recover(); v != nil {
			r.logPanic(v, m)
			reply = a.recovered(q.Message)
		}
		if logQuery {
			r.emitQueryLog(q, m, reply, start)
		}
		if logDebug {
			r.emitDebug(q, reply, skipDebugReqRecords)
		}
	}()
	h, err := dns.CheckHeader(q.Message)
	switch {
	case errors.Is(err, dns.ErrFormat):
		return bare(buf, q.Message, dns.RCodeFormErr)
	case err != nil: // too short, or itself an answer: one to it could go on forever
		return Reply{}
	}
	if h.Opcode == dns.OpcodeUpdate {
		skipDebugReqRecords = true
	}
	if h.Opcode != dns.OpcodeQuery && h.Opcode != dns.OpcodeUpdate && (h.Opcode != dns.OpcodeNotify || r.transfers == nil) {
		// The messages of an operation that is not known may have another format (RFC 8906,
		// section 3.1.4). So what cannot be read does not matter.
		if recordCount(q.Message) > maxRefusedRecords || m.Unpack(q.Message) != nil {
			return bare(buf, q.Message, dns.RCodeNotImp)
		}
		return a.failEDE(dns.RCodeNotImp, dns.EDENotSupported)
	}
	if err := m.Unpack(q.Message); err != nil {
		return a.fail(dns.RCodeFormErr)
	}
	if a.encrypted && m.HasEDNS && m.EDNS.Options.HasPadding() {
		a.wantPadding = true
	}
	if !a.tcp {
		limit := dns.MinUDPSize
		if m.HasEDNS {
			limit = m.EDNS.MaxUDP()
		}
		n := min(len(buf), limit)
		a.buf = buf[:n:n]
	}
	// Secondary Update Forwarding (RFC 2136, specs/019 RF-07): supports local TSIG, passthrough TSIG,
	// or CIDR-authorized forwarding without requiring the external Primary's TSIG key locally.
	if h.Opcode == dns.OpcodeUpdate && r.transfers != nil && m.HasQuestion && r.transfers.IsSecondaryZone(m.Question.Name) {
		return r.transfers.ForwardUpdate(ctx, &a, q, r)
	}
	var key TSIGKey
	var hasKey bool
	if m.HasTSIG() {
		a.now = r.now()
		a.reply.tsigBytes = len(q.Message)
		ts, found, fail, verr := r.verifyTSIG(m, a.now)
		if errors.Is(verr, dns.ErrFormat) {
			return a.fail(dns.RCodeFormErr)
		}
		a.tsig = ts
		if verr != nil {
			r.logTSIGFailure(q, h.Opcode, m, fail)
			return a.fail(dns.RCodeNotAuth)
		}
		key, hasKey = found, true
		if key.Key != nil {
			a.tsigKey = key
			a.hasTSIGKey = true
		}
		skipDebugReqRecords = false
	} else if h.Opcode == dns.OpcodeUpdate {
		// specs/013: DNS UPDATE without TSIG is REFUSED before looking at any records.
		r.logUpdateRefused(q, queryZoneName(m), "", dns.RCodeRefused, "missing TSIG", false)
		return a.fail(dns.RCodeRefused)
	}
	if h.Opcode == dns.OpcodeUpdate {
		return r.respondUpdate(ctx, &a, q, key, hasKey)
	}
	if h.Opcode == dns.OpcodeNotify {
		if r.transfers != nil {
			return r.transfers.HandleNotify(ctx, &a, q, key, hasKey)
		}
		return a.failEDE(dns.RCodeNotImp, dns.EDENotSupported)
	}
	rep := r.respond(&a, q.Source)
	if a.clearedSigner {
		// The snapshot's DynamicSigner was cleared concurrently during a rollover/transition
		// after we loaded ServedSnapshot; reset all per-attempt/per-zone state and re-read a
		// fresh snapshot once so hybrid->static transitions never retain stale genSet/autoPTR.
		a.clearedSigner = false
		a.proof = proof{}
		a.ede, a.hasEDE = 0, false
		a.ecsResp, a.hasECSResp = dns.ECS{}, false
		a.wantExpire, a.expireResp, a.hasExpireResp = false, 0, false
		a.wantZoneVersion, a.hasZoneVersionResp, a.zoneVersionLabels, a.zoneVersionSerial = false, false, 0, 0
		a.confineToZone = false
		a.hasReportChannelResp, a.reportChannelResp = false, dns.Name{}
		a.source = netip.Addr{}
		a.snap = store.ServedSnapshot{}
		a.genSet = nil
		a.autoPTR = nil
		a.weighted = nil
		a.reply = Reply{tsigBytes: rep.tsigBytes}
		return r.respond(&a, q.Source)
	}
	return rep
}

var dohBuffers sync.Pool

func getDoHBuffer() *[dns.MaxMessageLen]byte {
	if b, ok := dohBuffers.Get().(*[dns.MaxMessageLen]byte); ok {
		return b
	}
	return new([dns.MaxMessageLen]byte)
}

// RespondDoH answers a wire-format DNS query received over HTTPS (RFC 8484, specs/018).
// It uses the same response engine as TCP (answers up to dns.MaxMessageLen, DNSSEC,
// EDNS(0), TSIG, and REFUSED for unhosted zones), applies the per-source rate limit,
// records DoH metrics, and emits QueryLogEvent/DebugEvent with TransportDoH.
//
// When the per-source rate limit holds back the answer, RespondDoH returns (nil, true, false)
// so the HTTP layer can reply with 429 Too Many Requests. When the message produces no DNS
// reply (too short, oversized, a DNS response packet, or canceled context), it returns
// (nil, false, false).
func (r *Responder) RespondDoH(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, limited bool, ok bool) {
	return r.respondDoHTransport(ctx, source, port, query, DoH)
}

// RespondDoHHTTP3 answers a wire-format DNS query received over HTTP/3 (RFC 8484 + RFC 9114, D-0061),
// recording query logs and Prometheus metrics under transport "doh-h3".
func (r *Responder) RespondDoHHTTP3(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, limited bool, ok bool) {
	return r.respondDoHTransport(ctx, source, port, query, DoHH3)
}

func (r *Responder) respondDoHTransport(ctx context.Context, source netip.Addr, port uint16, query []byte, transport Transport) (reply []byte, limited bool, ok bool) {
	if ctx.Err() != nil {
		return nil, false, false
	}
	if len(query) > dns.MaxMessageLen {
		return nil, false, false
	}
	src := plainAddr(source)
	if fw := r.firewall.Load(); fw != nil && fw.Match(src, query) {
		return nil, false, false
	}
	start := r.now()
	preCharged, allowed := r.dohLimiter.preAllow(src)
	if !allowed {
		return nil, true, false
	}

	var rep Reply
	var bareBuf [headerLen]byte
	queueFull := false
	if isUpdateMessage(query) {
		var acquired bool
		acquired, queueFull = r.acquireDoHUpdateSlot(ctx)
		if !acquired {
			if !queueFull {
				if preCharged {
					r.dohLimiter.refund(src)
				}
				return nil, false, false
			}
			rep = bare(bareBuf[:], query, dns.RCodeServFail)
		} else {
			defer r.releaseDoHUpdateSlot()
			if ctx.Err() != nil {
				if preCharged {
					r.dohLimiter.refund(src)
				}
				return nil, false, false
			}
		}
	}
	if !queueFull {
		buf := getDoHBuffer()
		defer dohBuffers.Put(buf)
		rep = r.respondContext(ctx, buf[:], Query{
			Message:   query,
			Source:    src,
			Port:      port,
			Transport: transport,
		})
	}
	if rep.Message == nil {
		if preCharged {
			r.dohLimiter.refund(src)
		}
		return nil, false, false
	}
	if !r.dohLimiter.postAllow(src, &rep, preCharged) {
		return nil, true, false
	}
	out := bytes.Clone(rep.Message)
	took := max(r.now().Sub(start), 0)
	if transport == DoHH3 {
		r.dohH3Tally.add(rep.Type, rep.RCode, took)
		r.dohH3Tally.addFlags(msgFlagsByte(out))
	} else {
		r.dohTally.add(rep.Type, rep.RCode, took)
		r.dohTally.addFlags(msgFlagsByte(out))
	}
	return out, false, true
}

// acquireDoHUpdateSlot acquires one of the bounded DoH DNS UPDATE execution slots, allowing at
// most dohUpdateQueueLimit callers to wait concurrently while respecting ctx cancellation.
func (r *Responder) acquireDoHUpdateSlot(ctx context.Context) (acquired, queueFull bool) {
	select {
	case r.dohUpdateSlots <- struct{}{}:
		return true, false
	default:
	}
	for {
		cur := r.dohUpdateWaiting.Load()
		if cur >= r.dohUpdateQueueLimit {
			return false, true
		}
		if r.dohUpdateWaiting.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	defer r.dohUpdateWaiting.Add(-1)

	select {
	case r.dohUpdateSlots <- struct{}{}:
		return true, false
	case <-ctx.Done():
		return false, false
	}
}

func (r *Responder) releaseDoHUpdateSlot() {
	<-r.dohUpdateSlots
}

func (l *limiter) isExempt(source netip.Addr) bool {
	for _, p := range l.exempt {
		if p.Contains(source) {
			return true
		}
	}
	return false
}

func (l *limiter) networkKey(source netip.Addr) uint64 {
	network := sourceNetwork(source, 24).Addr().As16()
	return maphash.Bytes(l.seed, network[:])
}

// preAllow checks the per-network DoT/DoH rate limit with base cost 1 before parsing or
// answering the DNS wire message so rate-limited clients cannot burn CPU on Unpack, TSIG HMAC,
// DNSSEC lookups, DNS UPDATE execution, or query/debug logging.
func (l *limiter) preAllow(source netip.Addr) (preCharged, allowed bool) {
	if l == nil || l.all.interval == 0 || l.isExempt(source) {
		return false, true
	}
	now := l.now().Sub(l.start)
	if l.all.countCost(l.networkKey(source), now, 1) != pass {
		l.dropped.Add(1)
		return false, false
	}
	return true, true
}

// refund releases the base unit previously reserved by preAllow when a DoT/DoH request
// produces no DNS reply or is canceled while waiting in the UPDATE queue.
func (l *limiter) refund(source netip.Addr) {
	l.all.refund(l.networkKey(source), l.now().Sub(l.start), 1)
}

// postAllow enforces the equal-answer limit and charges any TSIG cost beyond the base unit
// already reserved by preAllow. A committed DNS UPDATE reply is never dropped so the client
// always receives NOERROR after persistence (specs/013), while its TSIG cost is still charged
// to the per-network bucket so subsequent requests trip preAllow before committing.
func (l *limiter) postAllow(source netip.Addr, r *Reply, preCharged bool) bool {
	if l == nil || (l.equal.interval == 0 && l.all.interval == 0) || l.isExempt(source) {
		return true
	}
	now := l.now().Sub(l.start)
	cost := tsigCost(r.tsigBytes)
	if r.committedUpdate {
		if l.all.interval > 0 {
			extra := cost
			if preCharged {
				extra = cost - 1
			}
			if extra > 0 {
				l.all.chargeExtra(l.networkKey(source), now, extra)
			}
		}
		return true
	}
	if l.equal.interval > 0 && l.equal.countCost(l.key(source, r), now, cost) != pass {
		if preCharged {
			if cost > 1 {
				// TSIG verification already consumed CPU; charge the remaining cost to the
				// per-network bucket so repeated large signed packets quickly trip preAllow.
				l.all.chargeExtra(l.networkKey(source), now, cost-1)
			} else {
				// Preserve the equal-vs-network contract: an unsigned flood of one name uses
				// only its equal-answer quota while other names retain the rest of the network budget.
				l.all.refund(l.networkKey(source), now, 1)
			}
		}
		l.dropped.Add(1)
		return false
	}
	if l.all.interval > 0 && preCharged && cost > 1 {
		l.all.chargeExtra(l.networkKey(source), now, cost-1)
	}
	return true
}

// allowXFRPost enforces per-zone equal-query rate limiting and proportional TSIG cost on
// encrypted XFR requests (DoT/XoT and DoQ/XoQ) after preAllow has succeeded.
func (l *limiter) allowXFRPost(source netip.Addr, msg []byte, preCharged bool) bool {
	if l == nil || (l.equal.interval == 0 && l.all.interval == 0) || l.isExempt(source) {
		return true
	}
	now := l.now().Sub(l.start)
	cost := 1
	if hasWireTSIG(msg) {
		cost = tsigCost(len(msg))
	}
	if l.equal.interval > 0 {
		if l.equal.countCost(l.xfrKey(source, msg), now, cost) != pass {
			// Rejected before Unpack/TSIG HMAC executes: always refund preAllow so one noisy
			// zone cannot poison the shared per-network bucket (equal-vs-network contract).
			if preCharged {
				l.all.refund(l.networkKey(source), now, 1)
			}
			l.dropped.Add(1)
			return false
		}
	}
	if l.all.interval > 0 && preCharged && cost > 1 {
		l.all.chargeExtra(l.networkKey(source), now, cost-1)
	}
	return true
}

// hasWireTSIG reports without heap allocations whether a raw DNS QUERY wire message carries
// a TypeTSIG record in its additional section.
func hasWireTSIG(msg []byte) bool {
	if len(msg) < headerLen {
		return false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	if ar == 0 || qd > 1 || an > 0 || ns > 1 || ar > 2 {
		return false
	}
	pos := headerLen
	for range qd {
		var ok bool
		pos, ok = skipWireName(msg, pos)
		if !ok || pos+4 > len(msg) {
			return false
		}
		pos += 4
	}
	for range an + ns {
		var ok bool
		pos, ok = skipWireName(msg, pos)
		if !ok || pos+10 > len(msg) {
			return false
		}
		rdlen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10 + rdlen
		if pos > len(msg) {
			return false
		}
	}
	for range ar {
		var ok bool
		pos, ok = skipWireName(msg, pos)
		if !ok || pos+10 > len(msg) {
			return false
		}
		rrtype := dns.Type(binary.BigEndian.Uint16(msg[pos : pos+2]))
		rdlen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10 + rdlen
		if pos > len(msg) {
			return false
		}
		if rrtype == dns.TypeTSIG {
			return true
		}
	}
	return false
}

func skipWireName(msg []byte, pos int) (int, bool) {
	start := pos
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			return pos + 1, true
		}
		if l&0xc0 == 0xc0 {
			if pos+2 > len(msg) {
				return 0, false
			}
			return pos + 2, true
		}
		if l >= 64 || pos+1+l >= len(msg) || (pos-start)+1+l >= dns.MaxNameLen {
			return 0, false
		}
		pos += 1 + l
	}
	return 0, false
}

func (l *limiter) xfrKey(source netip.Addr, msg []byte) uint64 {
	var qnameBuf [dns.MaxNameLen]byte
	qlen, qtype, _ := peekWireQuestion(msg, &qnameBuf)
	var b [16 + 1 + 2 + dns.MaxNameLen]byte
	network := sourceNetwork(source, 24).Addr().As16()
	out := append(b[:0], network[:]...)
	out = append(out, 0xff) // distinct tag separating XFR buckets from regular RRL categories
	out = binary.BigEndian.AppendUint16(out, uint16(qtype))
	out = append(out, qnameBuf[:qlen]...)
	return maphash.Bytes(l.seed, out)
}

func (t *rateTable) refund(key uint64, now time.Duration, cost int) {
	set := &t.sets[key%uint64(len(t.sets))]
	set.mu.Lock()
	defer set.mu.Unlock()
	for i := range set.entries {
		if e := &set.entries[i]; e.key == key {
			delta := time.Duration(cost) * t.interval
			if e.full > now+delta {
				e.full -= delta
			} else {
				e.full = now
			}
			return
		}
	}
}

func (t *rateTable) chargeExtra(key uint64, now time.Duration, extra int) {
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
	e.full = max(e.full, now) + time.Duration(extra)*t.interval
}

// DoHStats returns the DoH answer counts, latency histogram, and rate-limit drops recorded
// by RespondDoH.
func (r *Responder) DoHStats() Stats {
	var s Stats
	if r.dohLimiter != nil {
		s.AnswersDropped = r.dohLimiter.dropped.Load()
	}
	collectTallies([]*tally{r.dohTally, r.dohH3Tally}, &s)
	return s
}

type tsigFailure struct {
	keyName string // plain lowercase TSIG key name only; never MAC or secret
	errCode string // "BADKEY", "BADSIG", "BADTIME", or "replay"
	reason  string // optional detail, e.g. "key expired"
}

// verifyTSIG enforces the strict order: Unpack -> VerifyTSIG -> replay check -> Records.
// When a valid message fails the replay check, Repeated() is called before Reserve so Len()
// includes the 6 bytes of server time.
func (r *Responder) verifyTSIG(m *dns.Message, now time.Time) (dns.TSIG, TSIGKey, tsigFailure, error) {
	var matched TSIGKey
	var hasMatched bool
	var expired bool
	var lookedUpName dns.Name
	var lookedUp bool
	find := func(name dns.Name) *dns.TSIGKey {
		lookedUpName, lookedUp = name, true
		if r.keys == nil {
			return nil
		}
		k, ok := r.keys.LookupTSIGKey(name)
		if !ok || k.Key == nil {
			return nil
		}
		if !k.Expires.IsZero() && !now.Before(k.Expires) {
			expired = true
			return nil
		}
		matched, hasMatched = k, true
		return k.Key
	}
	ts, err := m.VerifyTSIG(now, find)
	if err != nil {
		if errors.Is(err, dns.ErrFormat) {
			return ts, TSIGKey{}, tsigFailure{}, err
		}
		fail := tsigFailure{
			keyName: tsigKeyNameFromMessage(m, lookedUpName, lookedUp),
			errCode: tsigErrorCode(err),
		}
		if expired {
			fail.reason = "key expired"
		}
		return ts, TSIGKey{}, fail, err
	}
	stamp, ok := ts.Stamp()
	if !ok || !r.replay.accept(stamp, now) || !hasMatched {
		keyName := tsigKeyNameFromMessage(m, lookedUpName, lookedUp)
		if ok {
			keyName = plainName(stamp.Key)
		}
		return ts, TSIGKey{}, tsigFailure{
			keyName: keyName,
			errCode: "replay",
		}, ts.Repeated()
	}
	return ts, matched, tsigFailure{}, nil
}

func tsigKeyNameFromMessage(m *dns.Message, lookedUp dns.Name, hasLookedUp bool) string {
	if hasLookedUp {
		return plainName(lookedUp)
	}
	if rec, _, ok := m.TSIG(); ok {
		return plainName(rec.Name.Lower())
	}
	return ""
}

func tsigErrorCode(err error) string {
	var te dns.TSIGError
	if errors.As(err, &te) {
		return tsigErrorName(uint16(te))
	}
	return "unknown"
}

func queryZoneName(m *dns.Message) string {
	if m.HasQuestion {
		return plainName(m.Question.Name.Lower())
	}
	return ""
}

// respondUpdate handles an authenticated DNS UPDATE message (RFC 2136, RFC 3007, specs/013).
func (r *Responder) respondUpdate(ctx context.Context, a *answer, q Query, key TSIGKey, hasKey bool) Reply {
	keyName := ""
	if hasKey && key.Key != nil {
		keyName = plainName(key.Key.Name())
	}
	if a.query.HasEDNS && a.query.EDNS.Version != 0 {
		return a.fail(dns.RCodeBadVers)
	}
	zname, zclass, err := dns.ParseUpdateZone(&a.query)
	if err != nil {
		return a.fail(dns.RCodeFormErr)
	}
	var zones *dns.Zones
	var snap store.ServedSnapshot
	if r.viewSource != nil {
		snap = r.viewSource.ServedSnapshot()
		zones = snap.Zones
	} else {
		zones = r.source.Zones()
	}
	if zones == nil {
		return a.fail(dns.RCodeServFail)
	}
	zoneStr := plainName(zname.Lower())
	if zclass != dns.ClassIN {
		r.logUpdateRefused(q, zoneStr, keyName, dns.RCodeNotAuth, "non-IN zone class", hasKey)
		return a.fail(dns.RCodeNotAuth)
	}
	if r.viewSource != nil {
		if catZone := snap.CatalogZone(zname); catZone != nil {
			a.reply.Zone = catZone
			r.logUpdateRefused(q, plainName(catZone.Name()), keyName, dns.RCodeRefused, "zone kind does not accept DNS UPDATE", hasKey)
			return a.fail(dns.RCodeRefused)
		}
	}
	zone := zones.Find(zname, dns.TypeSOA)
	if zone == nil || !zone.Name().Equal(zname) {
		if r.transfers != nil {
			if kind, ok := r.transfers.ZoneKind(zname); ok && kind == store.ZoneKindCatalog {
				r.logUpdateRefused(q, zoneStr, keyName, dns.RCodeRefused, "zone kind does not accept DNS UPDATE", hasKey)
				return a.fail(dns.RCodeRefused)
			}
		}
		r.logUpdateRefused(q, zoneStr, keyName, dns.RCodeNotAuth, "zone not hosted", hasKey)
		return a.fail(dns.RCodeNotAuth)
	}
	a.reply.Zone = zone
	if r.transfers != nil {
		if kind, ok := r.transfers.ZoneKind(zone.Name()); ok && kind != store.ZoneKindPrimary {
			r.logUpdateRefused(q, plainName(zone.Name()), keyName, dns.RCodeRefused, "zone kind does not accept DNS UPDATE", hasKey)
			return a.fail(dns.RCodeRefused)
		}
	}
	upd, err := dns.ParseUpdate(&a.query)
	if err != nil {
		var ue *dns.UpdateError
		if errors.As(err, &ue) {
			return a.fail(ue.RCode)
		}
		return a.fail(dns.RCodeFormErr)
	}
	if !hasKey || r.update == nil {
		r.logUpdateRefused(q, plainName(zone.Name()), keyName, dns.RCodeRefused, "updates unavailable", hasKey)
		return a.fail(dns.RCodeRefused)
	}
	uctx, cancel := context.WithTimeout(ctx, r.updateTimeout)
	defer cancel()
	var outcome updateOutcome
	if du, ok := r.update.(detailedUpdater); ok {
		outcome = du.applyUpdateDetailed(uctx, key, upd)
	} else {
		rc := r.update.ApplyUpdate(uctx, key, upd)
		outcome = updateOutcome{rcode: rc, changes: len(upd.Updates)}
		if rc == dns.RCodeRefused || rc == dns.RCodeNotAuth {
			outcome.reason = rc.String()
		}
	}
	switch outcome.rcode {
	case dns.RCodeNoError:
		a.reply.committedUpdate = true
		r.logUpdateApplied(q, plainName(zone.Name()), keyName, outcome.changes)
	case dns.RCodeRefused, dns.RCodeNotAuth:
		r.logUpdateRefused(q, plainName(zone.Name()), keyName, outcome.rcode, outcome.reason, hasKey)
	}
	return a.fail(outcome.rcode)
}

func (r *Responder) currentTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *Responder) logTSIGFailure(q Query, opcode dns.Opcode, m *dns.Message, fail tsigFailure) {
	if r.log == nil || !r.tsigFailLog.allow(r.currentTime()) {
		return
	}
	var buf [8]log.Field
	fields := append(buf[:0],
		log.IP("source", plainAddr(q.Source)),
		log.String("transport", q.Transport.String()),
		log.String("opcode", opcode.String()),
		log.String("error", fail.errCode),
		log.String("rcode", dns.RCodeNotAuth.String()),
	)
	if fail.keyName != "" {
		fields = append(fields, log.String("tsig_key_name", fail.keyName))
	}
	if opcode == dns.OpcodeUpdate && m.HasQuestion {
		fields = append(fields, log.String("zone", plainName(m.Question.Name.Lower())))
	}
	if fail.reason != "" {
		fields = append(fields, log.String("reason", fail.reason))
	}
	r.log.Log(log.TypeSecurity, log.LevelWarn, "TSIG verification failed", fields...)
}

func (r *Responder) logUpdateRefused(q Query, zone, keyName string, rcode dns.RCode, reason string, authenticated bool) {
	if r.log == nil {
		return
	}
	bucket := &r.unsignedUpdateRefusedLog
	if authenticated {
		bucket = &r.authUpdateRefusedLog
	}
	if !bucket.allow(r.currentTime()) {
		return
	}
	var buf [6]log.Field
	fields := append(buf[:0],
		log.IP("source", plainAddr(q.Source)),
		log.String("transport", q.Transport.String()),
		log.String("rcode", rcode.String()),
	)
	if zone != "" {
		fields = append(fields, log.String("zone", zone))
	}
	if keyName != "" {
		fields = append(fields, log.String("tsig_key_name", keyName))
	}
	if reason != "" {
		fields = append(fields, log.String("reason", reason))
	}
	r.log.Log(log.TypeSecurity, log.LevelWarn, "DNS UPDATE refused", fields...)
}

func (r *Responder) logUpdateApplied(q Query, zone, keyName string, changes int) {
	if r.log == nil {
		return
	}
	var buf [5]log.Field
	fields := append(buf[:0],
		log.IP("source", plainAddr(q.Source)),
		log.String("transport", q.Transport.String()),
		log.String("zone", zone),
		log.String("tsig_key_name", keyName),
		log.Int("changes", changes),
	)
	r.log.Log(log.TypeSecurity, log.LevelInfo, "DNS UPDATE applied", fields...)
}

// respond answers a message that could be read.
func (r *Responder) respond(a *answer, source netip.Addr) Reply {
	q := &a.query.Question
	switch {
	case a.query.HasEDNS && a.query.EDNS.Version != 0:
		return a.fail(dns.RCodeBadVers) // RFC 6891, section 6.1.3
	case !a.query.HasQuestion:
		return a.fail(dns.RCodeFormErr)
	case q.Class != dns.ClassIN:
		return a.failEDE(dns.RCodeRefused, dns.EDENotSupported)
	case q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR:
		if r.transfers != nil && !a.tcp {
			return r.transfers.HandleUDPTransfer(a, source, a.tsigKey, a.hasTSIGKey)
		}
		return a.failEDE(dns.RCodeRefused, dns.EDENotSupported)
	}
	var ecs dns.ECS
	var hasECS bool
	var hasExpireOpt bool
	var hasZoneVersionOpt bool
	var hasReportChannelOpt bool
	if a.query.HasEDNS {
		var ecsErr error
		ecs, hasECS, ecsErr = a.query.EDNS.Options.FirstECS()
		if ecsErr != nil {
			return a.fail(dns.RCodeFormErr)
		}
		var expErr error
		_, _, hasExpireOpt, expErr = a.query.EDNS.Options.FirstExpire()
		if expErr != nil {
			return a.fail(dns.RCodeFormErr)
		}
		var zvErr error
		hasZoneVersionOpt, zvErr = a.query.EDNS.Options.FirstZoneVersionRequest()
		if zvErr != nil {
			return a.fail(dns.RCodeFormErr)
		}
		hasReportChannelOpt = a.query.EDNS.Options.HasReportChannelRequest()
	}
	var zones *dns.Zones
	var snap store.ServedSnapshot
	if r.viewSource != nil {
		snap = r.viewSource.ServedSnapshot()
		zones = snap.Zones
	} else {
		zones = r.source.Zones()
	}
	if zones == nil {
		return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
	}
	var defZone *dns.Zone
	catalogSOA := false
	if r.viewSource != nil && q.Type == dns.TypeSOA && r.transfers != nil {
		if catZone := snap.CatalogZone(q.Name); catZone != nil &&
			r.transfers.AllowCatalogSOA(catZone.Name(), source, a.tsigKey, a.hasTSIGKey, a.transport) {
			defZone = catZone
			catalogSOA = true
		}
	}
	if defZone == nil {
		defZone = zones.Find(q.Name, q.Type)
	}
	if !catalogSOA && r.viewSource != nil {
		if secZone, secSt, ok := snap.SecondaryStatusFor(q.Name); ok {
			if defZone == nil || secZone.NumLabels() > defZone.Name().NumLabels() {
				// RFC 4035 §3.1.4.1: DS at a delegation cut belongs to the parent zone.
				isParentDS := false
				if defZone != nil && q.Type == dns.TypeDS && q.Name.Equal(secZone) {
					dr := defZone.Lookup(secZone, dns.TypeNS)
					isParentDS = dr.Kind == dns.Referral && dr.Set.Name.Equal(secZone)
				}
				if !isParentDS {
					if secSt.State == "expired" || (!secSt.ExpireAt.IsZero() && !r.currentTime().Before(secSt.ExpireAt)) {
						return a.failEDE(dns.RCodeServFail, dns.EDEExpired)
					}
					return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
				}
			}
		}
	}
	if defZone == nil {
		return a.failEDE(dns.RCodeRefused, dns.EDENotAuthoritative)
	}
	if !catalogSOA && r.viewSource != nil {
		if secSt, ok := snap.SecondaryStatus(defZone.Name()); ok {
			if secSt.State == "expired" || (!secSt.ExpireAt.IsZero() && !r.currentTime().Before(secSt.ExpireAt)) {
				return a.failEDE(dns.RCodeServFail, dns.EDEExpired)
			}
		}
	}
	// Resolve hybrid global + per-zone confine_to_zone and report_channel settings (F16, D-0063).
	confine := r.confineToZone.Load()
	if r.viewSource != nil {
		if ov, hasOv := snap.ConfineToZone(defZone.Name()); hasOv {
			confine = ov
		}
	}
	a.confineToZone = confine
	a.wantZoneVersion = hasZoneVersionOpt
	if hasReportChannelOpt {
		var agent dns.Name
		if r.viewSource != nil {
			if ovAgent, hasOv := snap.ReportChannel(defZone.Name()); hasOv {
				agent = ovAgent
			} else if gp := r.reportChannel.Load(); gp != nil {
				agent = *gp
			}
		} else if gp := r.reportChannel.Load(); gp != nil {
			agent = *gp
		}
		if !agent.IsRoot() {
			a.hasReportChannelResp = true
			a.reportChannelResp = agent
		}
	}
	zone := defZone
	ecsEnabled := r.viewSource != nil && snap.ECSEnabled(defZone.Name())
	views := snap.Views(defZone.Name())

	if ecsEnabled && hasECS && ecs.SourcePrefix > 0 {
		ecsPrefix, _ := ecs.Truncated()
		ecsAddr := ecsPrefix.Addr()
		a.reply.ECS = ecsPrefix
		maxPriv := dns.ECSMaxIPv4Prefix
		if ecs.Family == dns.ECSFamIPv6 {
			maxPriv = dns.ECSMaxIPv6Prefix
		}

		src := plainAddr(source)
		var srcCountry, ecsCountry string
		var srcCountryLookedUp, ecsCountryLookedUp bool
		var ecsMMDBBits int
		var scope uint8
		matchedView := false

		for i := range views {
			rule := &views[i]
			if rule.Private {
				// Private/split-horizon views NEVER evaluate ECS (D-0060, specs/017).
				matched := len(rule.Networks) > 0 && rule.Match(src, "")
				if !matched && len(rule.Countries) > 0 && r.geoip != nil && src.IsValid() {
					if !srcCountryLookedUp {
						srcCountryLookedUp = true
						srcCountry, _ = r.geoip.Country(src)
					}
					matched = srcCountry != "" && rule.Match(netip.Addr{}, srcCountry)
				}
				if matched {
					a.reply.View = rule.Name
					if rule.Zone == nil {
						a.reply.Zone = defZone
						return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
					}
					zone = rule.Zone
					// Never leak private-view granularity, while still distinguishing
					// higher-priority public views (returns 0 when none sit above).
					scope = defaultECSScope(views[:i], ecsAddr, maxPriv, ecsMMDBBits, ecsCountryLookedUp)
					matchedView = true
					break
				}
				continue
			}

			// Public view evaluated with privacy-truncated ECS prefix (D-0060).
			// Cap matching at maxPriv (/24 IPv4, /56 IPv6) per D-0060 so host-bit
			// truncation cannot falsely match narrower views, while honoring
			// RFC 7871 §7.3.1 (SCOPE > SOURCE) when ecsAddr falls inside a public
			// view narrower than SOURCE.
			if len(rule.Networks) > 0 {
				if cidrBits, ok := rule.MatchECSPrefix(ecsAddr, int(maxPriv)); ok {
					a.reply.View = rule.Name
					if rule.Zone == nil {
						a.reply.Zone = defZone
						return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
					}
					zone = rule.Zone
					// RFC 7871 §7.3.1: combine baseScope with higher-priority public views
					// capped at maxPriv (allowing SCOPE > SOURCE) so cache entries cannot
					// cover more-specific overlapping views.
					baseScope := uint8(min(max(cidrBits, 0), int(maxPriv)))
					higherScope := defaultECSScope(views[:i], ecsAddr, maxPriv, ecsMMDBBits, ecsCountryLookedUp)
					scope = max(baseScope, higherScope)
					matchedView = true
					break
				}
			}
			if len(rule.Countries) > 0 && r.geoip != nil && ecsAddr.IsValid() {
				if !ecsCountryLookedUp {
					ecsCountryLookedUp = true
					ecsCountry, ecsMMDBBits = r.lookupCountryPrefix(ecsAddr, int(maxPriv))
				}
				if ecsCountry != "" && ecsMMDBBits <= int(maxPriv) && rule.Match(netip.Addr{}, ecsCountry) {
					a.reply.View = rule.Name
					if rule.Zone == nil {
						a.reply.Zone = defZone
						return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
					}
					zone = rule.Zone
					baseScope := uint8(min(max(ecsMMDBBits, 0), int(maxPriv)))
					higherScope := defaultECSScope(views[:i], ecsAddr, maxPriv, ecsMMDBBits, ecsCountryLookedUp)
					scope = max(baseScope, higherScope)
					matchedView = true
					break
				}
			}
		}
		if !matchedView {
			scope = defaultECSScope(views, ecsAddr, maxPriv, ecsMMDBBits, ecsCountryLookedUp)
		}
		a.hasECSResp = true
		a.ecsResp = dns.ECS{
			Family:       ecs.Family,
			SourcePrefix: ecs.SourcePrefix,
			ScopePrefix:  scope,
			Addr:         ecs.Addr,
		}
	} else {
		if ecsEnabled && hasECS && ecs.SourcePrefix == 0 {
			// RFC 7871 §7.2.2: SOURCE=0 must not use ECS for view selection and echoes SCOPE=0.
			a.hasECSResp = true
			a.ecsResp = dns.ECS{
				Family:       ecs.Family,
				SourcePrefix: 0,
				ScopePrefix:  0,
				Addr:         ecs.Addr,
			}
		}
		if len(views) > 0 {
			src := plainAddr(source)
			var country string
			countryLookedUp := false
			for i := range views {
				rule := &views[i]
				matched := len(rule.Networks) > 0 && rule.Match(src, "")
				if !matched && len(rule.Countries) > 0 && r.geoip != nil && src.IsValid() {
					if !countryLookedUp {
						countryLookedUp = true
						country, _ = r.geoip.Country(src)
					}
					matched = country != "" && rule.Match(netip.Addr{}, country)
				}
				if matched {
					a.reply.View = rule.Name
					if rule.Zone == nil {
						a.reply.Zone = defZone
						return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
					}
					zone = rule.Zone
					break
				}
			}
		}
	}
	if hasExpireOpt && q.Type == dns.TypeSOA && q.Name.Equal(defZone.Name()) && r.transfers != nil {
		if sec, ok := r.transfers.EDNSExpireSeconds(zone, source, a.tsigKey, a.hasTSIGKey); ok {
			a.wantExpire = true
			a.expireResp = sec
		}
	}
	a.source = plainAddr(source)
	a.snap = snap
	if proofZoneOf(zone) == nil || (signedZone(zone) != nil && signedZone(zone).DynamicSigner() != nil) {
		a.genSet = snap.LookupGenerate(zone.Name(), a.reply.View)
		a.autoPTR = snap.AutoPTR(zone.Name())
	} else {
		a.genSet = nil
		a.autoPTR = nil
	}
	a.weighted = snap.WeightedMap(zone)
	if zone.MaxNameID() >= 4096 {
		var ct *dns.CompressTable
		if pooled, ok := r.compressPool.Get().(*dns.CompressTable); ok && pooled != nil {
			ct = pooled
			ct.Ensure(zone.MaxNameID())
		} else {
			ct = dns.NewCompressTable(zone.MaxNameID() + 1)
		}
		a.b.SetCompressTable(ct)
		res := a.resolve(zones, defZone, zone)
		a.b.SetCompressTable(nil)
		r.compressPool.Put(ct)
		return res
	}
	return a.resolve(zones, defZone, zone)
}

func (r *Responder) lookupCountryPrefix(ip netip.Addr, fallbackBits int) (string, int) {
	if gp, ok := r.geoip.(GeoIPPrefix); ok {
		country, pLen, found := gp.CountryPrefix(ip)
		if !found {
			return "", pLen
		}
		return country, pLen
	}
	country, found := r.geoip.Country(ip)
	if !found {
		return "", fallbackBits
	}
	return country, fallbackBits
}

// defaultECSScope computes the shortest prefix length distinguishing ecsAddr from all public
// views in views, capped at maxScope (D-0060 privacy ceiling: /24 IPv4, /56 IPv6) rather than
// SOURCE PREFIX-LENGTH so RFC 7871 §7.3.1 SCOPE > SOURCE prevents cache poisoning when the
// query prefix is shorter than a view or MMDB boundary. Zero allocations.
func defaultECSScope(views []store.ViewRule, ecsAddr netip.Addr, maxScope uint8, mmdbBits int, mmdbLookedUp bool) uint8 {
	if len(views) == 0 || !ecsAddr.IsValid() || maxScope == 0 {
		return 0
	}
	var scope uint8
	for i := range views {
		rule := &views[i]
		if rule.Private {
			continue
		}
		for _, p := range rule.Networks {
			d := distinguishingPrefixLen(ecsAddr, p)
			if d > 0 {
				scope = max(scope, min(maxScope, uint8(min(d, 128))))
			}
		}
		if len(rule.Countries) > 0 && mmdbLookedUp && mmdbBits > 0 {
			scope = max(scope, min(maxScope, uint8(min(mmdbBits, 128))))
		}
	}
	return scope
}

// distinguishingPrefixLen returns the smallest prefix length (1..p.Bits()) at which addr
// differs from prefix p, or 0 if families differ or p is /0.
func distinguishingPrefixLen(addr netip.Addr, p netip.Prefix) int {
	pBits := p.Bits()
	if pBits <= 0 {
		return 0
	}
	if addr.Is4() && p.Addr().Is4() {
		a := addr.As4()
		b := p.Addr().As4()
		for i := range 4 {
			if diff := a[i] ^ b[i]; diff != 0 {
				pos := i*8 + bits.LeadingZeros8(diff) + 1
				if pos <= pBits {
					return pos
				}
				return pBits
			}
		}
		return pBits
	}
	if addr.Is6() && p.Addr().Is6() {
		a := addr.As16()
		b := p.Addr().As16()
		for i := range 16 {
			if diff := a[i] ^ b[i]; diff != 0 {
				pos := i*8 + bits.LeadingZeros8(diff) + 1
				if pos <= pBits {
					return pos
				}
				return pBits
			}
		}
		return pBits
	}
	return 0
}

// answer is an answer being written.
type answer struct {
	buf                  []byte
	tcp                  bool
	encrypted            bool
	transport            Transport
	wantPadding          bool
	wantZoneVersion      bool
	confineToZone        bool
	query                dns.Message
	tsig                 dns.TSIG
	tsigKey              TSIGKey
	hasTSIGKey           bool
	now                  time.Time
	b                    dns.Builder
	start                dns.Mark // of the records
	proof                proof
	reply                Reply
	ede                  uint16
	hasEDE               bool
	ecsResp              dns.ECS
	hasECSResp           bool
	wantExpire           bool
	expireResp           uint32
	hasExpireResp        bool
	hasZoneVersionResp   bool
	zoneVersionLabels    uint8
	zoneVersionSerial    uint32
	hasReportChannelResp bool
	reportChannelResp    dns.Name
	shuffle              uint64
	source               netip.Addr
	snap                 store.ServedSnapshot
	genSet               *store.CompiledGenerateSet
	autoPTR              *dns.AutoPTR
	weighted             map[store.SetID]*dns.WeightedPool
	clearedSigner        bool
}

func (r *Responder) nextShuffleSeed() uint64 {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], r.shuffleSeq.Add(1))
	return maphash.Bytes(r.shuffleSeed, b[:])
}

var (
	edeOptNotReady         = dns.Options{0, 15, 0, 2, 0, byte(dns.EDENotReady)}
	edeOptNotAuthoritative = dns.Options{0, 15, 0, 2, 0, byte(dns.EDENotAuthoritative)}
	edeOptNotSupported     = dns.Options{0, 15, 0, 2, 0, byte(dns.EDENotSupported)}
	edeOptProhibited       = dns.Options{0, 15, 0, 2, 0, byte(dns.EDEProhibited)}
	edeOptBlocked          = dns.Options{0, 15, 0, 2, 0, byte(dns.EDEBlocked)}
	edeOptExpired          = dns.Options{0, 15, 0, 2, 0, byte(dns.EDEExpired)}
	edeOptNetworkError     = dns.Options{0, 15, 0, 2, 0, byte(dns.EDENetworkError)}
	edeOptOther            = dns.Options{0, 15, 0, 2, 0, byte(dns.EDEOther)}
)

func staticEDEOption(code uint16) dns.Options {
	switch code {
	case dns.EDENotReady:
		return edeOptNotReady
	case dns.EDENotAuthoritative:
		return edeOptNotAuthoritative
	case dns.EDENotSupported:
		return edeOptNotSupported
	case dns.EDEProhibited:
		return edeOptProhibited
	case dns.EDEBlocked:
		return edeOptBlocked
	case dns.EDEExpired:
		return edeOptExpired
	case dns.EDENetworkError:
		return edeOptNetworkError
	default:
		return edeOptOther
	}
}

// begin starts the answer, reserving space for TSIG right after Reset (RFC 8945, section 5.3.1),
// repeating the question and adding the OPT record if the query has one (RFC 6891, sections 6.1.1
// and 7). Of the header, only the identifier, the operation and RD come from the query (RFC 1035,
// section 4.1.1; for CD, RFC 4035, section 3.1.6).
func (a *answer) begin(rcode dns.RCode) error {
	h := &a.query.Header
	a.b.Reset(a.buf, dns.Header{
		ID: h.ID, Response: true, Opcode: h.Opcode, RecursionDesired: h.RecursionDesired, RCode: rcode,
	})
	questionLen := 0
	if a.query.HasQuestion {
		questionLen = a.query.Question.Name.Len() + 4
	}
	ednsLen := 0
	var opt1, opt2 []byte
	if a.query.HasEDNS {
		ednsLen = 11 // OPT record without options
		if a.hasEDE {
			opt := staticEDEOption(a.ede)
			if headerLen+questionLen+ednsLen+len(opt)+a.tsig.Len() <= len(a.buf) {
				opt1 = opt
				ednsLen += len(opt)
			}
		}
		if a.hasECSResp || a.hasExpireResp || a.hasZoneVersionResp || a.hasReportChannelResp {
			var optBuf [320]byte
			var scratch [264]byte
			cand := optBuf[:0]
			tryAppend := func(opt []byte) {
				if len(opt) == 0 || len(cand)+len(opt) > len(optBuf) {
					return
				}
				if headerLen+questionLen+ednsLen+len(cand)+len(opt)+a.tsig.Len() <= len(a.buf) {
					cand = append(cand, opt...)
				}
			}
			if a.hasECSResp {
				tryAppend(a.ecsResp.AppendWire(scratch[:0]))
			}
			if a.hasExpireResp {
				tryAppend(dns.AppendExpireWire(scratch[:0], true, a.expireResp))
			}
			if a.hasZoneVersionResp {
				tryAppend(dns.AppendZoneVersionSOASerialWire(scratch[:0], a.zoneVersionLabels, a.zoneVersionSerial))
			}
			if a.hasReportChannelResp {
				tryAppend(dns.AppendReportChannelWire(scratch[:0], a.reportChannelResp))
			}
			if len(cand) > 0 {
				opt2 = cand
				ednsLen += len(cand)
			}
		}
	}
	if tsLen := a.tsig.Len(); tsLen > 0 {
		if headerLen+ednsLen+tsLen <= len(a.buf) {
			if err := a.b.Reserve(tsLen); err != nil {
				return err
			}
		} else {
			// Even Header + OPT + TSIG exceeds the UDP limit (e.g. a 255 B key name and a 255 B
			// unknown algorithm name in BADKEY on 512 B UDP). Drop TSIG and set TC for TCP retry.
			a.tsig = dns.TSIG{}
			a.b.Header.Truncated = true
		}
	}
	if a.query.HasEDNS {
		if err := a.b.SetEDNSInline(MaxUDPSize, a.query.EDNS.DO, opt1, opt2); err != nil { // RFC 3225, section 3; RFC 8914; RFC 7871; RFC 9567; RFC 9660
			return err
		}
		if a.encrypted && a.wantPadding {
			_ = a.b.SetPadding(dns.PaddingBlockSize) // RFC 7830 / RFC 8467 (468 B blocks on DoT/DoH/DoQ)
		}
	}
	if a.query.HasQuestion {
		if err := a.b.AddQuestion(a.query.Question); err != nil {
			if errors.Is(err, dns.ErrNoSpace) && a.tsig.Len() > 0 {
				// Header + OPT + TSIG fit, but Question + TSIG exceeded the limit (near-255 B names
				// on 512 B UDP). Omit the question and set TC so the signed answer fits and the client
				// retries over TCP.
				a.b.Header.Truncated = true
				a.start = a.b.Mark()
				return nil
			}
			return err
		}
		a.reply.Type = a.query.Question.Type
	}
	a.start = a.b.Mark()
	return nil
}

// fail returns an answer that has only a response code.
func (a *answer) fail(rcode dns.RCode) Reply {
	a.reply.RCode, a.reply.Name = rcode, dns.Name{}
	if rcode != dns.RCodeNoError {
		a.reply.category = rrlError
		a.hasExpireResp = false
		if rcode == dns.RCodeServFail {
			a.hasZoneVersionResp = false
		}
	}
	if err := a.begin(rcode); err != nil {
		return a.broken(err)
	}
	return a.finish()
}

// failEDE returns an error answer with an Extended DNS Error option (RFC 8914) when the query
// included EDNS(0).
func (a *answer) failEDE(rcode dns.RCode, ede uint16) Reply {
	a.ede, a.hasEDE = ede, true
	return a.fail(rcode)
}

func (a *answer) finish() Reply {
	msg, err := a.b.Finish()
	if err != nil {
		return a.broken(err)
	}
	if a.tsig.Len() > 0 {
		msg, err = a.tsig.Sign(msg, a.now)
		if err != nil {
			return a.broken(err)
		}
		if !a.tcp {
			ts := a.tsig
			a.reply.tsig = &ts
			a.reply.tsigTime = a.now
		}
	}
	a.reply.Message = msg
	return a.reply
}

// broken is for what only a defect of the program brings about: a buffer that is too small, or
// records that are not valid. Respond handles it like any other panic.
func (a *answer) broken(err error) Reply { panic(err) }

// recovered returns the answer after a panic. It repeats what was already read of the query: the
// question, without which a client may ignore the answer, and the OPT record (RFC 6891, section
// 6.1.1). If that fails too, or nothing was read, it has only a header.
func (a *answer) recovered(msg []byte) (reply Reply) {
	defer func() {
		if recover() != nil {
			reply = bare(a.buf, msg, dns.RCodeServFail)
		}
	}()
	if !a.query.HasQuestion && !a.query.HasEDNS {
		return bare(a.buf, msg, dns.RCodeServFail)
	}
	a.tsig = dns.TSIG{}
	a.reply = Reply{}
	a.hasEDE = false
	a.hasECSResp = false
	a.wantExpire = false
	a.hasExpireResp = false
	a.hasZoneVersionResp = false
	a.hasReportChannelResp = false
	return a.fail(dns.RCodeServFail)
}

// resolve answers the question from zone (RFC 1034, section 4.3.2, steps 3 and 6).
// defZone is the default-view zone pointer inside zones, used to detect zone boundaries when following CNAMEs.
func (a *answer) resolve(zones *dns.Zones, defZone, zone *dns.Zone) Reply {
	q := &a.query.Question
	a.reply.Zone = zone
	if isWithheld(zone) {
		return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
	}
	name := q.Name // that r is about
	typ := lookedUp(zone, q.Type)
	r, synthetic := a.lookupStep(zone, name, typ)
	// EDNS EXPIRE (RFC 7314 §7.3.1): attach only on authoritative NOERROR apex SOA answers.
	if a.wantExpire && r.Kind == dns.Found {
		a.hasExpireResp = true
	}
	// EDNS Zone Version (RFC 9660, code 19): emit (label_count, 0, SOA serial) on authoritative answers.
	if a.wantZoneVersion && r.Kind != dns.Referral {
		if serial, ok := zone.SOASerial(); ok {
			a.hasZoneVersionResp = true
			a.zoneVersionLabels = uint8(zone.Name().NumLabels() & 0xff)
			a.zoneVersionSerial = serial
		}
	}
	if err := a.begin(dns.RCodeNoError); err != nil {
		return a.broken(err)
	}
	var dynSigner *dnssec.DynamicSigner
	if sz := signedZone(zone); sz != nil {
		dynSigner = sz.DynamicSigner()
	}
	if a.query.HasEDNS && a.query.EDNS.DO {
		a.proof.zone = proofZoneOf(zone)
		a.proof.dynamic = dynSigner
	}
	a.reply.Name = sameAnswer(name, zone, &r)
	// It is about the first name, whatever comes after an alias (RFC 6604, section 2.1).
	a.b.Header.Authoritative = r.Kind != dns.Referral
	if dynSigner != nil {
		if reply, ok := a.resolveOwnDynamic(zone, name, &r, dynSigner); ok {
			return reply
		}
	} else if reply, ok := a.resolveOwn(zone, &r); ok {
		return reply
	}
	var followed [dns.MaxAliases]dns.Name
	for i := 0; r.Kind == dns.Alias || r.Kind == dns.Redirect; i++ {
		// Where the answer stops, the client goes on with another query: after too many
		// aliases, at one that is already there, and at a name of another zone.
		if i == len(followed) || slices.ContainsFunc(followed[:i], name.Equal) {
			a.reply.category = classifyReply(q.Type, &r, a.b.Header.RCode)
			return a.finishAliases(zone)
		}
		followed[i] = name
		if r.Kind == dns.Redirect {
			// RFC 6672, section 3.2: include DNAME (with RRSIG if DO=1) and synthesized CNAME (unsigned).
			if synthetic {
				if st := a.addSynthetic(dns.SectionAnswer, r.Set); st != proofOK {
					return a.failProof(st)
				}
			} else if a.add(dns.SectionAnswer, &r) {
				return a.truncated()
			}
			var (
				cname  dns.RRset
				target dns.Name
				err    error
			)
			if synthetic {
				cname, target, err = synthesizeDNAME(r.Set, name)
			} else {
				cname, target, err = r.SynthesizeCNAME(name)
			}
			if err != nil {
				a.b.Header.RCode = dns.RCodeYXDomain
				a.reply.RCode = dns.RCodeYXDomain
				a.reply.category = rrlError
				return a.finishAliases(zone)
			}
			if a.isFull(cname.AddTo(&a.b, dns.SectionAnswer)) {
				return a.truncated()
			}
			name = target
		} else {
			if synthetic {
				if st := a.addSynthetic(dns.SectionAnswer, r.Set); st != proofOK {
					return a.failProof(st)
				}
			} else {
				a.expanded(name, &r)
				if a.add(dns.SectionAnswer, &r) {
					return a.truncated()
				}
			}
			name = r.Target()
		}
		if a.confineToZone {
			// confine-to-zone (F16, D-0063): never consult other hosted zones on this server.
			if !name.IsSubdomainOf(zone.Name()) {
				a.reply.category = classifyReply(q.Type, &r, a.b.Header.RCode)
				return a.finishAliases(zone)
			}
		} else if zones.Find(name, q.Type) != defZone {
			a.reply.category = classifyReply(q.Type, &r, a.b.Header.RCode)
			return a.finishAliases(zone)
		}
		r, synthetic = a.lookupStep(zone, name, typ)
	}

	section := dns.SectionAuthority
	switch r.Kind {
	case dns.Found:
		section = dns.SectionAnswer
		if !synthetic {
			a.expanded(name, &r)
			a.applyWeighted(zone, &r)
		}
	case dns.NoName:
		a.b.Header.RCode = dns.RCodeNXDomain // of the last name (RFC 6604, section 3)
	case dns.NoSOA, dns.NotInZone:
		return a.fail(dns.RCodeServFail)
	}
	a.reply.RCode = a.b.Header.RCode
	a.reply.category = classifyReply(q.Type, &r, a.b.Header.RCode)
	var st proofStatus
	if synthetic {
		st = a.addSynthetic(section, r.Set)
	} else if a.add(section, &r) {
		st = proofFull
	}
	if st != proofOK {
		return a.failProof(st)
	}
	switch r.Kind {
	case dns.Referral:
		st = a.proveDelegation(zone, r.Set.Name)
	case dns.NoData, dns.NoName:
		st = a.proveNegative(zone, name, &r)
	}
	if st != proofOK {
		return a.failProof(st)
	}
	if st = a.proveExpanded(zone); st != proofOK {
		return a.failProof(st)
	}
	if !synthetic {
		var signatures dns.Signatures
		if a.proof.zone != nil {
			signatures = a.proof.zone
		}
		switch err := r.AddAdditional(&a.b, a.tcp, signatures); {
		case errors.Is(err, dns.ErrNoSpace) && a.tcp:
			// The client has no larger transport to ask over, but it can go on with the servers and
			// the addresses that fit. TC says that there are more (RFC 9471, section 3.1).
			a.b.Header.Truncated = true
		case errors.Is(err, dns.ErrNoSpace):
			return a.truncated() // RFC 9471, section 3.1
		case err != nil:
			return a.broken(err)
		}
	}
	return a.finish()
}

// lookupStep resolves (name, typ) in zone applying the strict precedence order of specs/023 §3:
// (1) explicit tree (delegations, DNAME, CNAME, exact RRtype), (2) cross-zone suppress_paired_override,
// (3) $GENERATE rules (own -> paired) -> Auto-PTR, (4) explicit wildcards (*) only when no concrete
// generated name or closer generated ancestor exists.
func (a *answer) lookupStep(zone *dns.Zone, name dns.Name, typ dns.Type) (r dns.Result, synthetic bool) {
	r = zone.Lookup(name, typ)
	if a.genSet == nil && a.autoPTR == nil {
		return r, false
	}
	switch r.Kind {
	case dns.Referral, dns.Redirect, dns.NoSOA, dns.NotInZone:
		return r, false
	case dns.Found, dns.Alias:
		if !r.Wildcard {
			return r, false
		}
	}

	capDNSSEC := proofZoneOf(zone) != nil
	if anc := findDynamicAncestorCutOrDNAME(a.snap, zone, a.genSet, name, capDNSSEC); anc.kind != dynNone {
		if anc.kind == dynReferral {
			return dns.Result{Kind: dns.Referral, Set: anc.set}, true
		}
		return dns.Result{Kind: dns.Redirect, Set: anc.set}, true
	}

	hasExplicitRRsets := false
	if !r.Wildcard && r.Kind == dns.NoData {
		if typ == dns.TypeDS {
			if chk := zone.Lookup(name, dns.TypeNS); chk.Kind == dns.Referral {
				return r, false
			}
		}
		if anyRes := zone.Lookup(name, dns.TypeANY); anyRes.Kind == dns.Found && !anyRes.Wildcard {
			if anyRes.Set.Type == dns.TypeCNAME {
				return r, false
			}
			hasExplicitRRsets = true
		}
	}

	m := synthesizeAt(a.snap, a.genSet, a.autoPTR, name, typ, hasExplicitRRsets, capDNSSEC)
	switch m.kind {
	case dynFound:
		return dns.Result{Kind: dns.Found, Set: m.set, Encloser: name}, true
	case dynAlias:
		return dns.Result{Kind: dns.Alias, Set: m.set, Encloser: name}, true
	case dynReferral:
		return dns.Result{Kind: dns.Referral, Set: m.set}, true
	case dynNoData:
		if r.Kind == dns.NoData && !r.Wildcard {
			return r, false
		}
		return makeNegativeResult(zone, name, dns.NoData, name), false
	}

	if r.Wildcard {
		closer := closestDynamicEncloser(a.snap, zone, a.genSet, a.autoPTR, name, r.Encloser)
		if closer.NumLabels() > r.Encloser.NumLabels() {
			return makeNegativeResult(zone, name, dns.NoName, closer), false
		}
		return r, false
	}

	if r.Kind == dns.NoName {
		r.Encloser = closestDynamicEncloser(a.snap, zone, a.genSet, a.autoPTR, name, r.Encloser)
	}
	return r, false
}

func makeNegativeResult(zone *dns.Zone, name dns.Name, kind dns.Kind, encloser dns.Name) dns.Result {
	soaRes := zone.Lookup(zone.Name(), dns.TypeSOA)
	if soaRes.Kind != dns.Found {
		return dns.Result{Kind: dns.NoSOA, Encloser: encloser}
	}
	negTTL, _ := zone.NegativeTTL()
	soaSet := soaRes.Set.WithName(soaRes.Set.Name.InLettersOf(name))
	soaSet.TTL = negTTL
	return dns.Result{
		Kind:     kind,
		Set:      soaSet,
		Position: soaRes.Position,
		Encloser: encloser,
	}
}

func (a *answer) failProof(st proofStatus) Reply {
	switch st {
	case proofLimited:
		return a.failEDE(dns.RCodeServFail, dns.EDEOther)
	case proofCleared:
		a.clearedSigner = true
		return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
	default:
		return a.truncated()
	}
}

func (a *answer) addSynthetic(s dns.Section, rr dns.RRset) proofStatus {
	var err error
	if s == dns.SectionAnswer && rr.Len() > 1 &&
		(rr.Type == dns.TypeA || rr.Type == dns.TypeAAAA || rr.Type == dns.TypeNS) {
		err = rr.AddToShuffled(&a.b, s, a.shuffle)
	} else {
		err = rr.AddTo(&a.b, s)
	}
	if a.isFull(err) {
		return proofFull
	}
	if a.proof.dynamic != nil && s == dns.SectionAnswer {
		sig, limited, serr := a.proof.dynamic.SignRRset(rr, a.source)
		if st := a.handleDynamicErr(limited, serr); st != proofOK {
			return st
		}
		if a.isFull(sig.AddTo(&a.b, s)) {
			return proofFull
		}
	}
	return proofOK
}

// finishAliases ends an answer that only has aliases.
func (a *answer) finishAliases(zone *dns.Zone) Reply {
	if st := a.proveExpanded(zone); st != proofOK {
		return a.failProof(st)
	}
	return a.finish()
}

// applyWeighted replaces r.Set (and r.Position when signed) with a single candidate drawn from
// a pre-compiled WeightedPool when one is configured for this RRset (F11, D-0057, specs/006).
func (a *answer) applyWeighted(zone *dns.Zone, r *dns.Result) {
	if r.Kind != dns.Found {
		return
	}
	if r.Set.Type != dns.TypeA && r.Set.Type != dns.TypeAAAA {
		return
	}
	if sz := signedZone(zone); sz != nil {
		if !sz.HasWeighted() {
			return
		}
		if pool, firstPos, ok := sz.WeightedPool(r.Position); ok {
			if idx, cand, err := pool.Pick(); err == nil {
				r.Set = cand.WithName(r.Set.Name)
				r.Position = firstPos + idx
			}
		}
		return
	}
	if len(a.weighted) == 0 {
		return
	}
	orig := zone.Set(r.Position)
	if pool := a.weighted[store.SetID{Name: orig.Name.Lower(), Type: r.Set.Type}]; pool != nil {
		if _, cand, err := pool.Pick(); err == nil {
			r.Set = cand.WithName(r.Set.Name)
		}
	}
}

// add adds the set of r to a section, with its signatures if the client asked for them, and reports
// whether it did not all fit. Multi-record A, AAAA and NS sets in the answer section are shuffled
// for round-robin distribution (specs/005, F8).
func (a *answer) add(s dns.Section, r *dns.Result) (full bool) {
	var err error
	if s == dns.SectionAnswer && r.Set.Len() > 1 &&
		(r.Set.Type == dns.TypeA || r.Set.Type == dns.TypeAAAA || r.Set.Type == dns.TypeNS) {
		err = r.Set.AddToShuffled(&a.b, s, a.shuffle)
	} else {
		err = r.Set.AddTo(&a.b, s)
	}
	if err == nil && a.proof.zone != nil {
		err = a.b.AddSignatures(s, r.Set.Name, r.Set.TTL, r.Position, a.proof.zone)
	}
	return a.isFull(err)
}

// isFull reports whether err says that something did not fit the answer. Any other one is a defect.
func (a *answer) isFull(err error) bool {
	if err != nil && !errors.Is(err, dns.ErrNoSpace) {
		a.broken(err)
	}
	return err != nil
}

// truncated returns the answer without any record and with TC. A client ignores what is there
// and asks again over TCP (RFC 2181, section 9), so there is no use in sending more bytes than
// the query had to an address that may be forged.
func (a *answer) truncated() Reply {
	a.b.Rollback(a.start)
	a.b.Header.Truncated = true
	return a.finish()
}

// sameAnswer returns what goes in Reply.Name.
func sameAnswer(name dns.Name, _ *dns.Zone, r *dns.Result) dns.Name {
	switch {
	case r.Kind == dns.NoName, r.Kind == dns.Referral, r.Kind == dns.Redirect:
		return r.Set.Name // of the SOA, NS, or DNAME
	case r.Wildcard:
		return r.Encloser
	default:
		return name
	}
}

// classifyReply maps a resolved DNS response to its semantic RRL category (specs/005, F16, D-0063).
func classifyReply(qtype dns.Type, r *dns.Result, rcode dns.RCode) rrlCategory {
	switch {
	case rcode == dns.RCodeNXDomain:
		return rrlNXDomain
	case rcode != dns.RCodeNoError:
		return rrlError
	case r != nil && r.Kind == dns.Referral:
		return rrlReferral
	case r != nil && r.Kind == dns.NoData:
		return rrlNoData
	case qtype == dns.TypeANY:
		return rrlAny
	case qtype == dns.TypeRRSIG:
		return rrlRRSIG
	case r != nil && r.Wildcard:
		return rrlWildcard
	case qtype == dns.TypeDNSKEY:
		return rrlDNSKEY
	default:
		return rrlPositive
	}
}

// bare returns an answer that has only a header, for when the rest of the message was not read,
// or is what went wrong. It uses nothing that can fail.
func bare(buf, msg []byte, rcode dns.RCode) Reply {
	if len(buf) < headerLen || len(msg) < headerLen {
		return Reply{}
	}
	buf = buf[:headerLen:headerLen]
	clear(buf)
	copy(buf, msg[:2])
	const keep = 0x79 // the operation and RD
	buf[2] = 0x80 | msg[2]&keep
	buf[3] = byte(rcode & 0xf)
	return Reply{Message: buf, RCode: rcode, category: rrlError}
}

// recordCount returns how many records the header of msg declares.
func recordCount(msg []byte) (n int) {
	for i := 6; i < headerLen; i += 2 {
		n += int(binary.BigEndian.Uint16(msg[i:]))
	}
	return n
}

// logPanic writes a panic to the log. The address of the client is not there, because it is
// personal data that does not help to find the defect.
func (r *Responder) logPanic(v any, m *dns.Message) {
	defer func() { _ = recover() }() // it runs after the recover of Respond: nothing else would stop a panic here
	skipped, ok := r.panics.allow(r.now())
	if !ok {
		return
	}
	r.log.Log(log.TypeService, log.LevelError, "panic while answering a DNS message",
		log.String("panic", fmt.Sprint(v)),
		log.String("name", m.Question.Name.String()),
		log.String("record_type", m.Question.Type.String()),
		log.Int64("not_logged", skipped),
		log.String("stack", string(debug.Stack())))
}

// occasional limits the records of one kind in the log: a client that found what causes one can do
// it as many times as it wants.
type occasional struct {
	// last is when one was logged, or nil. It is kept as it came, so that the time since then does
	// not depend on changes to the clock of the machine: one set back would silence the log.
	last    atomic.Pointer[time.Time]
	skipped atomic.Int64 // since then, that were not logged
}

// allow reports whether to log another one, and how many were left out since the last one.
func (o *occasional) allow(now time.Time) (skipped int64, ok bool) {
	if last := o.last.Load(); last == nil || now.Sub(*last) >= logInterval {
		logged := now // a copy, so that only here is there an allocation
		if o.last.CompareAndSwap(last, &logged) {
			return o.skipped.Swap(0), true
		}
	}
	o.skipped.Add(1)
	return 0, false
}

// logTokenBucket is a lightweight thread-safe token bucket that bounds log bursts using a
// supplied clock (shared by Responder security logs and limiter RRL transition logs).
type logTokenBucket struct {
	mu       sync.Mutex
	last     time.Time
	credit   time.Duration
	interval time.Duration
	capacity time.Duration
}

func newLogTokenBucket(burst, rate int) logTokenBucket {
	interval := time.Second / time.Duration(rate)
	capacity := time.Duration(burst) * interval
	return logTokenBucket{
		credit:   capacity,
		interval: interval,
		capacity: capacity,
	}
}

func (b *logTokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.interval <= 0 || b.capacity <= 0 {
		b.interval = time.Second / time.Duration(defaultSecurityLogRate)
		b.capacity = time.Duration(defaultSecurityLogBurst) * b.interval
		b.credit = b.capacity
	}
	if b.last.IsZero() {
		b.last = now
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		if elapsed >= b.capacity-b.credit {
			b.credit = b.capacity
		} else {
			b.credit += elapsed
		}
		b.last = now
	} else if elapsed < 0 {
		b.last = now
	}
	if b.credit < b.interval {
		return false
	}
	b.credit -= b.interval
	return true
}
