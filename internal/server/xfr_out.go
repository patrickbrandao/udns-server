package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	defaultTransferMaxConcurrent = 16
	defaultTransferTimeout       = 30 * time.Second
	defaultTransferMaxZoneSize   = 64 << 20
	defaultIXFRFallbackTTL       = 24 * time.Hour
	defaultNotifyDebounce        = 5 * time.Second
	defaultMinimumRefresh        = 60
	defaultUpdateForwardTimeout  = 5 * time.Second
	maxXFRMessageTarget          = 60000 // leave comfortable headroom for OPT + TSIG under 65535
)

var defaultNotifyBackoff = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	45 * time.Second,
	120 * time.Second,
	300 * time.Second,
}

// XFRCounterSample holds one labeled counter sample for outbound or inbound zone transfers.
type XFRCounterSample struct {
	Protocol string
	Type     string
	Result   string
	Count    uint64
}

// ResultCounterSample holds one result-labeled counter sample.
type ResultCounterSample struct {
	Result string
	Count  uint64
}

// SecondaryExpireSample holds remaining seconds until local expiration for a Secondary zone.
type SecondaryExpireSample struct {
	Zone    string
	Seconds float64
}

// CatalogMembersSample holds the member count for one Catalog Producer or Consumer zone.
type CatalogMembersSample struct {
	Zone    string
	Members int
}

// TransferStats holds a snapshot of all F15 transfer, NOTIFY, Secondary, Catalog, and Update Forwarding metrics.
type TransferStats struct {
	XFROut          []XFRCounterSample
	XFRIn           []XFRCounterSample
	NotifySent      []ResultCounterSample
	SecondaryExpire []SecondaryExpireSample
	CatalogMembers  []CatalogMembersSample
	UpdateForwarded []ResultCounterSample
}

type xfrMetricKey struct {
	protocol string
	typ      string
	result   string
}

// TransferOptions configures a TransferManager (specs/019, D-0062, D-0063).
type TransferOptions struct {
	Store           *store.Store
	Keys            TSIGKeys
	Auth            KeyAuthorizer
	Logger          Logger
	MaxConcurrent   int
	Timeout         time.Duration
	MaxZoneSize     int64
	IXFRFallbackTTL time.Duration
	MinRefresh      time.Duration
	MaxRefresh      time.Duration
	MinRetry        time.Duration
	MaxRetry        time.Duration
	MinExpire       time.Duration
	MaxExpire       time.Duration
	// MaxXFRExpand caps the maximum total synthetic $GENERATE records expanded during outbound
	// AXFR for active rules with expand_in_xfr: true (default 4096 when 0 and !MaxXFRExpandSet;
	// 0 with MaxXFRExpandSet or negative disables expansion; specs/023 §4.B, D-0072).
	MaxXFRExpand    int
	MaxXFRExpandSet bool
	NotifyDebounce  time.Duration
	NotifyBackoff   []time.Duration
	DialTLSConfig   *tls.Config
	Now             func() time.Time
	RandFloat       func() float64 // optional [0.0, 1.0) source for SOA timer jitter tests
}

type ixfrNegKey struct {
	zone    string
	primary string
}

type secSyncFlight struct {
	done   chan struct{}
	cancel context.CancelFunc
}

// TransferManager coordinates Primary outbound transfers (AXFR/IXFR/XoT/XoQ), DNS NOTIFY,
// Secondary inbound transfers (AXFR/IXFR/XoT/XoQ + EDNS EXPIRE + ZONEMD), Update Forwarding,
// and Catalog Zones (RFC 9432 v2) (specs/019, D-0062, D-0063).
type TransferManager struct {
	store                    *store.Store
	keys                     TSIGKeys
	auth                     KeyAuthorizer
	log                      Logger
	sem                      chan struct{}
	timeout                  time.Duration
	maxZoneSize              int64
	ixfrFallbackTTL          time.Duration
	minRefreshSec            int
	maxRefreshSec            int
	minRetrySec              int
	maxRetrySec              int
	minExpireSec             int
	maxExpireSec             int
	maxXFRExpand             int
	notifyDebounce           time.Duration
	notifyBackoff            []time.Duration
	dialTLSConfig            *tls.Config
	now                      func() time.Time
	randFloat                func() float64
	loadSecondaryRRsets      func(context.Context, dns.Name) ([]dns.RRset, error) // test hook; nil uses m.store.SecondaryRRsets
	saveSecondaryZoneBuiltFn func(context.Context, store.SecondaryState, []dns.RRset, *dns.Zone) error
	saveSecondaryStateOnlyFn func(context.Context, store.SecondaryState) error
	expireSecondaryIfDueFn   func(context.Context, store.SecondaryState, time.Time, string) (bool, error)
	xotPool                  *xotConnPool

	mu                sync.Mutex
	xfrOut            map[xfrMetricKey]uint64
	xfrIn             map[xfrMetricKey]uint64
	notifySent        map[string]uint64
	updateFwd         map[string]uint64
	notifyFailed      map[string]int
	catalogMembers    map[string]int
	catalogCOO        map[string]dns.Name
	catalogList       map[string]map[dns.Name]catalogParsedMember
	notifyTimers      map[string]*time.Timer
	lastNotified      map[string]uint32
	lastNotifiedViews map[notifyViewKey]notifyViewState
	inFlightSec       map[string]*secSyncFlight
	resyncPending     map[string]bool
	ixfrNegCache      map[ixfrNegKey]time.Time
	ixfrAxfrFallbacks map[ixfrNegKey]int
	cancels           map[uint64]context.CancelFunc
	cancelSeq         uint64
	closed            bool

	resyncCh chan dns.Name
	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	wg       sync.WaitGroup
}

// NewTransferManager creates a TransferManager with safe defaults from specs/019.
func NewTransferManager(o TransferOptions) *TransferManager {
	maxConc := o.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultTransferMaxConcurrent
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = defaultTransferTimeout
	}
	maxSize := o.MaxZoneSize
	if maxSize <= 0 {
		maxSize = defaultTransferMaxZoneSize
	}
	ixfrTTL := o.IXFRFallbackTTL
	if ixfrTTL <= 0 {
		ixfrTTL = defaultIXFRFallbackTTL
	}
	debounce := o.NotifyDebounce
	if debounce <= 0 {
		debounce = defaultNotifyDebounce
	}
	backoff := o.NotifyBackoff
	if len(backoff) == 0 {
		backoff = defaultNotifyBackoff
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	rf := o.RandFloat
	if rf == nil {
		rf = rand.Float64
	}
	maxXFRExpand := o.MaxXFRExpand
	switch {
	case o.MaxXFRExpandSet:
		if maxXFRExpand < 0 {
			maxXFRExpand = 0
		}
	case maxXFRExpand == 0:
		maxXFRExpand = dns.DefaultGenerateMaxExpand
	case maxXFRExpand < 0:
		maxXFRExpand = 0
	}
	tm := &TransferManager{
		store:             o.Store,
		keys:              o.Keys,
		auth:              o.Auth,
		log:               o.Logger,
		sem:               make(chan struct{}, maxConc),
		timeout:           timeout,
		maxZoneSize:       maxSize,
		ixfrFallbackTTL:   ixfrTTL,
		minRefreshSec:     int(o.MinRefresh / time.Second),
		maxRefreshSec:     int(o.MaxRefresh / time.Second),
		minRetrySec:       int(o.MinRetry / time.Second),
		maxRetrySec:       int(o.MaxRetry / time.Second),
		minExpireSec:      int(o.MinExpire / time.Second),
		maxExpireSec:      int(o.MaxExpire / time.Second),
		maxXFRExpand:      maxXFRExpand,
		notifyDebounce:    debounce,
		notifyBackoff:     backoff,
		dialTLSConfig:     o.DialTLSConfig,
		now:               now,
		randFloat:         rf,
		xfrOut:            make(map[xfrMetricKey]uint64),
		xfrIn:             make(map[xfrMetricKey]uint64),
		notifySent:        make(map[string]uint64),
		updateFwd:         make(map[string]uint64),
		notifyFailed:      make(map[string]int),
		catalogMembers:    make(map[string]int),
		catalogCOO:        make(map[string]dns.Name),
		catalogList:       make(map[string]map[dns.Name]catalogParsedMember),
		notifyTimers:      make(map[string]*time.Timer),
		lastNotified:      make(map[string]uint32),
		lastNotifiedViews: make(map[notifyViewKey]notifyViewState),
		inFlightSec:       make(map[string]*secSyncFlight),
		resyncPending:     make(map[string]bool),
		ixfrNegCache:      make(map[ixfrNegKey]time.Time),
		ixfrAxfrFallbacks: make(map[ixfrNegKey]int),
		cancels:           make(map[uint64]context.CancelFunc),
		resyncCh:          make(chan dns.Name, 128),
		stopCh:            make(chan struct{}),
		doneCh:            make(chan struct{}),
	}
	tm.xotPool = newXoTConnPool(tm)
	return tm
}

// cancelOnShutdown returns a child of ctx that is also canceled immediately when m shuts down.
func (m *TransferManager) cancelOnShutdown(ctx context.Context) (context.Context, context.CancelFunc) {
	cctx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		return cctx, cancel
	}
	if m.cancels == nil {
		m.cancels = make(map[uint64]context.CancelFunc)
	}
	m.cancelSeq++
	id := m.cancelSeq
	m.cancels[id] = cancel
	m.mu.Unlock()
	return cctx, func() {
		m.mu.Lock()
		delete(m.cancels, id)
		m.mu.Unlock()
		cancel()
	}
}

// Start launches the background NOTIFY watcher and Secondary/Catalog scheduler loops.
func (m *TransferManager) Start(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	if m.cancels == nil {
		m.cancels = make(map[uint64]context.CancelFunc)
	}
	m.cancelSeq++
	id := m.cancelSeq
	m.cancels[id] = cancel
	m.wg.Add(2)
	m.mu.Unlock()

	cleanup := func() {
		m.mu.Lock()
		delete(m.cancels, id)
		m.mu.Unlock()
		cancel()
	}
	m.hydrateCatalogState(runCtx)
	go func() {
		defer m.wg.Done()
		defer cleanup()
		m.watchStore(runCtx)
	}()
	go func() {
		defer m.wg.Done()
		defer cleanup()
		m.runSecondaryLoop(runCtx)
	}()
}

// Close stops all background transfer loops and waits for them to finish.
func (m *TransferManager) Close() {
	_ = m.Shutdown(context.Background())
}

// Shutdown stops background transfer loops and waits until they finish or ctx expires.
func (m *TransferManager) Shutdown(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		for k, t := range m.notifyTimers {
			t.Stop()
			delete(m.notifyTimers, k)
		}
		cancels := make([]context.CancelFunc, 0, len(m.cancels))
		for _, c := range m.cancels {
			cancels = append(cancels, c)
		}
		clear(m.cancels)
		m.mu.Unlock()

		for _, cancel := range cancels {
			cancel()
		}
		close(m.stopCh)
		if m.xotPool != nil {
			m.xotPool.closeAll()
		}
		go func() {
			m.wg.Wait()
			close(m.doneCh)
		}()
	})
	select {
	case <-m.doneCh:
		return nil
	default:
	}
	select {
	case <-m.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *TransferManager) recordXFROut(proto, typ, result string) {
	m.mu.Lock()
	m.xfrOut[xfrMetricKey{proto, typ, result}]++
	m.mu.Unlock()
}

func (m *TransferManager) recordXFRIn(proto, typ, result string) {
	m.mu.Lock()
	m.xfrIn[xfrMetricKey{proto, typ, result}]++
	m.mu.Unlock()
}

func (m *TransferManager) recordNotifySent(result string) {
	m.mu.Lock()
	m.notifySent[result]++
	m.mu.Unlock()
}

func (m *TransferManager) recordUpdateForwarded(result string) {
	m.mu.Lock()
	m.updateFwd[result]++
	m.mu.Unlock()
}

// NotifyFailed returns the number of consecutive failed NOTIFY targets recorded for zone.
func (m *TransferManager) NotifyFailed(zone dns.Name) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.notifyFailed[plainName(zone.Lower())]
}

// pruneZoneState removes per-zone cached state from in-memory maps when a zone is deleted
// or changes kind so removed zones do not leak memory.
func (m *TransferManager) pruneZoneState(zKey string, keepCatalog, keepNotify bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !keepCatalog {
		delete(m.catalogMembers, zKey)
		delete(m.catalogCOO, zKey)
		delete(m.catalogList, zKey)
	}
	if !keepNotify {
		delete(m.notifyFailed, zKey)
		delete(m.lastNotified, zKey)
		for vk := range m.lastNotifiedViews {
			if vk.zone == zKey {
				delete(m.lastNotifiedViews, vk)
			}
		}
		if t, ok := m.notifyTimers[zKey]; ok {
			t.Stop()
			delete(m.notifyTimers, zKey)
		}
	}
	m.mu.Unlock()
}

// pruneStaleZones sweeps TransferManager maps against current store ZoneInfos and deletes
// entries for zones that were removed or changed kind.
func (m *TransferManager) pruneStaleZones() {
	if m == nil || m.store == nil {
		return
	}
	infos := m.store.ZoneInfos()
	secCats := make(map[string]struct{})
	primaries := make(map[string]struct{})
	for _, zi := range infos {
		zKey := plainName(zi.Zone.Lower())
		if zi.Kind == store.ZoneKindSecondaryCatalog {
			secCats[zKey] = struct{}{}
		}
		if !zi.Kind.IsSecondary() {
			primaries[zKey] = struct{}{}
		}
	}
	m.mu.Lock()
	for k := range m.catalogMembers {
		if _, ok := secCats[k]; !ok {
			delete(m.catalogMembers, k)
		}
	}
	for k := range m.catalogCOO {
		if _, ok := secCats[k]; !ok {
			delete(m.catalogCOO, k)
		}
	}
	for k := range m.catalogList {
		if _, ok := secCats[k]; !ok {
			delete(m.catalogList, k)
		}
	}
	for k := range m.notifyFailed {
		if _, ok := primaries[k]; !ok {
			delete(m.notifyFailed, k)
		}
	}
	for k := range m.lastNotified {
		if _, ok := primaries[k]; !ok {
			delete(m.lastNotified, k)
		}
	}
	for vk := range m.lastNotifiedViews {
		if _, ok := primaries[vk.zone]; !ok {
			delete(m.lastNotifiedViews, vk)
		}
	}
	for k, t := range m.notifyTimers {
		if _, ok := primaries[k]; !ok {
			t.Stop()
			delete(m.notifyTimers, k)
		}
	}
	m.mu.Unlock()
}

// Stats collects a deterministic snapshot of all F15 transfer metrics.
func (m *TransferManager) Stats() TransferStats {
	var out TransferStats
	if m == nil {
		return out
	}
	if m.store != nil {
		m.pruneStaleZones()
	}
	m.mu.Lock()
	for k, v := range m.xfrOut {
		out.XFROut = append(out.XFROut, XFRCounterSample{Protocol: k.protocol, Type: k.typ, Result: k.result, Count: v})
	}
	for k, v := range m.xfrIn {
		out.XFRIn = append(out.XFRIn, XFRCounterSample{Protocol: k.protocol, Type: k.typ, Result: k.result, Count: v})
	}
	for k, v := range m.notifySent {
		out.NotifySent = append(out.NotifySent, ResultCounterSample{Result: k, Count: v})
	}
	for k, v := range m.updateFwd {
		out.UpdateForwarded = append(out.UpdateForwarded, ResultCounterSample{Result: k, Count: v})
	}
	catCounts := make(map[string]int, len(m.catalogMembers))
	for k, v := range m.catalogMembers {
		catCounts[k] = v
	}
	m.mu.Unlock()

	if m.store != nil {
		now := m.now().UTC()
		snap := m.store.ServedSnapshot()
		for _, zi := range m.store.ZoneInfos() {
			zStr := plainName(zi.Zone.Lower())
			if zi.Kind.IsSecondary() {
				rem := 0.0
				if st, ok := snap.SecondaryStatus(zi.Zone); ok && !st.ExpireAt.IsZero() {
					if d := st.ExpireAt.Sub(now); d > 0 {
						rem = d.Seconds()
					}
				}
				out.SecondaryExpire = append(out.SecondaryExpire, SecondaryExpireSample{Zone: zStr, Seconds: rem})
			}
			if zi.Kind == store.ZoneKindCatalog {
				catCounts[zStr] = len(zi.CatalogMembers)
			}
		}
	}
	for z, cnt := range catCounts {
		out.CatalogMembers = append(out.CatalogMembers, CatalogMembersSample{Zone: z, Members: cnt})
	}
	slices.SortFunc(out.XFROut, func(a, b XFRCounterSample) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		return strings.Compare(a.Result, b.Result)
	})
	slices.SortFunc(out.XFRIn, func(a, b XFRCounterSample) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		return strings.Compare(a.Result, b.Result)
	})
	slices.SortFunc(out.NotifySent, func(a, b ResultCounterSample) int { return strings.Compare(a.Result, b.Result) })
	slices.SortFunc(out.UpdateForwarded, func(a, b ResultCounterSample) int { return strings.Compare(a.Result, b.Result) })
	slices.SortFunc(out.SecondaryExpire, func(a, b SecondaryExpireSample) int { return strings.Compare(a.Zone, b.Zone) })
	slices.SortFunc(out.CatalogMembers, func(a, b CatalogMembersSample) int { return strings.Compare(a.Zone, b.Zone) })
	return out
}

// isXFRMessage quickly checks (zero-alloc) if raw wire msg is a QUERY for AXFR or IXFR.
func isXFRMessage(msg []byte) bool {
	if len(msg) < headerLen+5 {
		return false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 { // response
		return false
	}
	opcode := dns.Opcode((flags >> 11) & 0xf)
	if opcode != dns.OpcodeQuery {
		return false
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	if qdcount != 1 {
		return false
	}
	// Walk QNAME to reach QTYPE, enforcing the same RFC 1035 / peekWireQuestion 255-byte limit.
	pos := headerLen
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			pos++
			if pos+4 > len(msg) {
				return false
			}
			qtype := dns.Type(binary.BigEndian.Uint16(msg[pos : pos+2]))
			return qtype == dns.TypeAXFR || qtype == dns.TypeIXFR
		}
		if l >= 64 || pos+1+l >= len(msg) || (pos-headerLen)+1+l >= dns.MaxNameLen {
			return false
		}
		pos += 1 + l
	}
	return false
}

func xfrProtocolLabel(tr Transport) string {
	switch tr {
	case DoT:
		return "xot"
	case DoQ:
		return "xoq"
	default:
		return "tcp"
	}
}

func matchCIDRs(cidrs []string, src netip.Addr) bool {
	if !src.IsValid() {
		return false
	}
	src = plainAddr(src)
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err == nil && normalizePrefix(p).Contains(src) {
			return true
		}
	}
	return false
}

func matchTSIGName(names []string, keyName dns.Name, hasKey bool) bool {
	if !hasKey {
		return false
	}
	got := plainName(keyName.Lower())
	for _, n := range names {
		want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if want == got {
			return true
		}
	}
	return false
}

// matchTransferACL checks whether a transfer request is authorized by the zone's allow_transfer rules.
// Secure by default: an empty allow_transfer list always denies (specs/019 RF-04).
func matchTransferACL(cfg *store.ZoneTransferConfig, src netip.Addr, proto string, keyName dns.Name, hasKey bool) (matched store.TransferACLRule, ok bool) {
	if cfg == nil || len(cfg.AllowTransfer) == 0 {
		return store.TransferACLRule{}, false
	}
	for _, rule := range cfg.AllowTransfer {
		if len(rule.CIDRs) == 0 && len(rule.TSIGKeyNames) == 0 {
			continue
		}
		if len(rule.Transports) > 0 && proto != "" && !slices.Contains(rule.Transports, proto) {
			continue
		}
		if len(rule.CIDRs) > 0 && !matchCIDRs(rule.CIDRs, src) {
			continue
		}
		if len(rule.TSIGKeyNames) > 0 && !matchTSIGName(rule.TSIGKeyNames, keyName, hasKey) {
			continue
		}
		return rule, true
	}
	return store.TransferACLRule{}, false
}

// matchNotifyACL checks whether an incoming DNS NOTIFY is authorized by allow_notify rules.
func matchNotifyACL(cfg *store.ZoneTransferConfig, src netip.Addr, keyName dns.Name, hasKey bool) bool {
	if cfg == nil || len(cfg.AllowNotify) == 0 {
		return false
	}
	for _, rule := range cfg.AllowNotify {
		if len(rule.CIDRs) == 0 && len(rule.TSIGKeyNames) == 0 {
			continue
		}
		if len(rule.CIDRs) > 0 && !matchCIDRs(rule.CIDRs, src) {
			continue
		}
		if len(rule.TSIGKeyNames) > 0 && !matchTSIGName(rule.TSIGKeyNames, keyName, hasKey) {
			continue
		}
		return true
	}
	return false
}

func catalogSOATransportLabel(tr Transport) string {
	switch tr {
	case DoT:
		return "xot"
	case DoQ:
		return "xoq"
	case DoH, DoHH3:
		return "doh"
	default: // UDP, TCP
		return "tcp"
	}
}

// AllowCatalogSOA reports whether src/key/tr is authorized by the catalog producer zone's
// allow_transfer ACL to receive an apex SOA answer (RFC 9432 §4/§7, specs/019).
func (m *TransferManager) AllowCatalogSOA(zone dns.Name, src netip.Addr, key TSIGKey, hasKey bool, tr Transport) bool {
	if m == nil || m.store == nil {
		return false
	}
	zname := zone.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zname))
	if !ok || zi.Kind != store.ZoneKindCatalog || zi.Disabled {
		return false
	}
	var keyName dns.Name
	if hasKey && key.Key != nil {
		if !tsigKeyAllowedForTransfer(key, zname, dns.Name{}) {
			return false
		}
		keyName = key.Key.Name()
	}
	_, allowed := matchTransferACL(zi.Transfer, src, catalogSOATransportLabel(tr), keyName, hasKey && key.Key != nil)
	return allowed
}

// EDNSExpireSeconds computes the RFC 7314 EDNS EXPIRE option value for an authorized SOA query.
func (m *TransferManager) EDNSExpireSeconds(zone *dns.Zone, src netip.Addr, key TSIGKey, hasKey bool) (uint32, bool) {
	if m == nil || m.store == nil || zone == nil {
		return 0, false
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zone.Name()))
	if !ok || zi.Disabled {
		return 0, false
	}
	var keyName dns.Name
	if hasKey && key.Key != nil {
		ownerCat, _ := m.ownerCatalogFor(zi)
		if !tsigKeyAllowedForTransfer(key, zi.Zone.Lower(), ownerCat) {
			return 0, false
		}
		keyName = key.Key.Name()
	}
	if _, allowed := matchTransferACL(zi.Transfer, src, "", keyName, hasKey && key.Key != nil); !allowed {
		return 0, false
	}
	if zi.Kind.IsSecondary() {
		snap := m.store.ServedSnapshot()
		if st, exists := snap.SecondaryStatus(zone.Name()); exists && !st.ExpireAt.IsZero() {
			rem := st.ExpireAt.Sub(m.now().UTC())
			if rem <= 0 {
				return 0, true
			}
			sec := uint64(rem.Seconds())
			if sec > 0xffffffff {
				sec = 0xffffffff
			}
			return uint32(sec), true
		}
		return 0, true
	}
	// Primary/Catalog: RFC 7314 §7.3 returns SOA.Expire.
	if soa, ok := zoneSOA(zone); ok {
		return soa.Expire, true
	}
	return 0, false
}

func zoneSOA(z *dns.Zone) (dns.SOA, bool) {
	if z == nil {
		return dns.SOA{}, false
	}
	for i := range z.NumNames() {
		n := z.NameAt(i)
		if !n.Name.Equal(z.Name()) {
			continue
		}
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA {
				for r := range set.Records() {
					if soa, err := dns.ReadSOA(r.Data); err == nil {
						return soa, true
					}
				}
			}
		}
		break
	}
	return dns.SOA{}, false
}

func zoneSOARecord(z *dns.Zone) (dns.Record, uint32, bool) {
	if z == nil {
		return dns.Record{}, 0, false
	}
	for i := range z.NumNames() {
		n := z.NameAt(i)
		if !n.Name.Equal(z.Name()) {
			continue
		}
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA {
				for r := range set.Records() {
					if soa, err := dns.ReadSOA(r.Data); err == nil {
						return r, soa.Serial, true
					}
				}
			}
		}
		break
	}
	return dns.Record{}, 0, false
}

// HandleUDPTransfer handles UDP IXFR (RFC 1995 §2) and rejects UDP AXFR.
func (m *TransferManager) HandleUDPTransfer(a *answer, src netip.Addr, key TSIGKey, hasKey bool) Reply {
	q := &a.query.Question
	if q.Type == dns.TypeAXFR || m == nil || m.store == nil {
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	zi, ok := m.store.ZoneInfo(store.ZoneKey(q.Name))
	if !ok || zi.Disabled {
		return a.failEDE(dns.RCodeRefused, dns.EDENotAuthoritative)
	}
	var keyName dns.Name
	if hasKey && key.Key != nil {
		ownerCat, _ := m.ownerCatalogFor(zi)
		if !tsigKeyAllowedForTransfer(key, zi.Zone.Lower(), ownerCat) {
			return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
		}
		keyName = key.Key.Name()
	}
	rule, allowed := matchTransferACL(zi.Transfer, src, "tcp", keyName, hasKey && key.Key != nil)
	if !allowed {
		return a.failEDE(dns.RCodeRefused, dns.EDEProhibited)
	}
	z, ede := m.resolveTransferZone(q.Name, rule.View)
	if z == nil || isWithheld(z) {
		if ede == 0 {
			ede = dns.EDENotReady
		}
		return a.failEDE(dns.RCodeServFail, ede)
	}
	soaRec, _, ok := zoneSOARecord(z)
	if !ok {
		return a.failEDE(dns.RCodeServFail, dns.EDENotReady)
	}
	if err := a.begin(dns.RCodeNoError); err != nil {
		return a.fail(dns.RCodeServFail)
	}
	a.b.Header.Authoritative = true
	if err := a.b.AddRecord(dns.SectionAnswer, soaRec); err != nil {
		return a.fail(dns.RCodeServFail)
	}
	a.reply.Zone = z
	return a.finish()
}

// HandleDoQStream implements DoQStreamHandler to serve XoQ (RFC 9250) AXFR/IXFR transfers.
func (m *TransferManager) HandleDoQStream(ctx context.Context, stream *quic.Stream, msg []byte, src netip.Addr, _ uint16) bool {
	if !isXFRMessage(msg) {
		return false
	}
	m.HandleStreamTransfer(ctx, stream, msg, src, DoQ)
	return true
}

// HandleTCPTransfer intercepts AXFR/IXFR on plain TCP and DoT (XoT) connections.
func (m *TransferManager) HandleTCPTransfer(ctx context.Context, w io.Writer, msg []byte, src netip.Addr, tr Transport) bool {
	if !isXFRMessage(msg) {
		return false
	}
	m.HandleStreamTransfer(ctx, w, msg, src, tr)
	return true
}

// HandleStreamTransfer processes one AXFR or IXFR request and writes one or more 2-byte-framed
// DNS response messages to w (supporting TCP, XoT, and XoQ).
func (m *TransferManager) HandleStreamTransfer(ctx context.Context, w io.Writer, rawMsg []byte, src netip.Addr, tr Transport) {
	proto := xfrProtocolLabel(tr)
	timeout := m.timeout
	if timeout <= 0 {
		timeout = defaultTransferTimeout
	}
	xctx, cancelShutdown := m.cancelOnShutdown(ctx)
	defer cancelShutdown()
	xctx, cancelTimeout := context.WithTimeout(xctx, timeout)
	defer cancelTimeout()
	if xctx.Err() != nil {
		m.recordXFROut(proto, "axfr", "error")
		return
	}
	if tw, ok := w.(interface{ tightenWriteDeadline(time.Time) }); ok {
		tw.tightenWriteDeadline(m.now().Add(timeout))
	}
	var dlMu sync.Mutex
	dlClosed := false
	dl, hasDL := w.(interface{ SetWriteDeadline(time.Time) error })
	if hasDL {
		stop := context.AfterFunc(xctx, func() {
			dlMu.Lock()
			if !dlClosed {
				_ = dl.SetWriteDeadline(past)
			}
			dlMu.Unlock()
		})
		defer func() {
			dlMu.Lock()
			dlClosed = true
			dlMu.Unlock()
			stop()
		}()
	}

	var req dns.Message
	if err := req.Unpack(rawMsg); err != nil {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeFormErr, dns.EDEOther, dns.TSIG{}, false, 0)
		m.recordXFROut(proto, "axfr", "error")
		return
	}
	qtypeStr := "axfr"
	if req.HasQuestion && req.Question.Type == dns.TypeIXFR {
		qtypeStr = "ixfr"
	}
	if !req.HasQuestion || req.Question.Class != dns.ClassIN {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeFormErr, dns.EDEOther, dns.TSIG{}, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}
	if req.HasEDNS && req.EDNS.Version != 0 {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeBadVers, 0, dns.TSIG{}, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}

	// Verify TSIG if present.
	now := m.now()
	var ts dns.TSIG
	var matched TSIGKey
	hasKey := false
	if req.HasTSIG() {
		find := func(name dns.Name) *dns.TSIGKey {
			if m.keys == nil {
				return nil
			}
			k, ok := m.keys.LookupTSIGKey(name)
			if !ok || k.Key == nil {
				return nil
			}
			if !k.Expires.IsZero() && !now.Before(k.Expires) {
				return nil
			}
			matched = k
			return k.Key
		}
		var verr error
		ts, verr = req.VerifyTSIG(now, find)
		if verr != nil {
			rc := dns.RCodeNotAuth
			if errors.Is(verr, dns.ErrFormat) {
				rc = dns.RCodeFormErr
			}
			m.writeSimpleXFRReply(w, &req, rawMsg, rc, 0, ts, false, 0)
			m.recordXFROut(proto, qtypeStr, "refused")
			return
		}
		if matched.Key != nil {
			hasKey = true
		}
	}

	if m.store == nil {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeServFail, dns.EDENotReady, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}
	zname := req.Question.Name.Lower()
	zi, ok := m.store.ZoneInfo(store.ZoneKey(zname))
	if !ok || zi.Disabled {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeRefused, dns.EDENotAuthoritative, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "refused")
		return
	}
	var keyName dns.Name
	if hasKey {
		ownerCat, _ := m.ownerCatalogFor(zi)
		if !tsigKeyAllowedForTransfer(matched, zname, ownerCat) {
			m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeRefused, dns.EDEProhibited, ts, false, 0)
			m.recordXFROut(proto, qtypeStr, "refused")
			return
		}
		keyName = matched.Key.Name()
	}
	rule, allowed := matchTransferACL(zi.Transfer, src, proto, keyName, hasKey)
	if !allowed {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeRefused, dns.EDEProhibited, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "refused")
		return
	}
	// Concurrency gate (specs/019 RNF-02).
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	default:
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeServFail, dns.EDENotReady, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}

	if hasDL {
		dlMu.Lock()
		if !dlClosed && xctx.Err() == nil {
			_ = dl.SetWriteDeadline(m.now().Add(timeout))
		}
		dlMu.Unlock()
	}
	if xctx.Err() != nil {
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}

	snap, z, ede := m.resolveTransferZoneWithSnapshot(zname, rule.View)
	if z == nil || isWithheld(z) {
		if ede == 0 {
			ede = dns.EDENotReady
		}
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeServFail, ede, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}
	soaRec, curSerial, ok := zoneSOARecord(z)
	if !ok {
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeServFail, dns.EDENotReady, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}

	var genSet *store.CompiledGenerateSet
	if zi.Kind == store.ZoneKindPrimary && m.maxXFRExpand > 0 {
		genSet = snap.LookupGenerate(zname, rule.View)
	}

	wantExpire := false
	var expireSec uint32
	if req.HasEDNS {
		_, _, hasExp, expErr := req.EDNS.Options.FirstExpire()
		if expErr != nil {
			m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeFormErr, 0, ts, false, 0)
			m.recordXFROut(proto, qtypeStr, "error")
			return
		}
		if hasExp {
			if sec, ok := m.EDNSExpireSeconds(z, src, matched, hasKey); ok {
				wantExpire = true
				expireSec = sec
			}
		}
	}

	// IXFR path (RFC 1995): check client serial in Authority section.
	if req.Question.Type == dns.TypeIXFR {
		clientSerial, hasClientSOA := extractClientIXFRSerial(&req)
		if hasClientSOA {
			if dns.SerialCompare(clientSerial, curSerial) >= 0 {
				// Client is already up-to-date: single SOA response (RFC 1995 §2).
				if err := m.streamRecords(xctx, w, &req, []dns.Record{soaRec}, ts, wantExpire, expireSec); err != nil {
					m.recordXFROut(proto, "ixfr", "error")
					return
				}
				m.recordXFROut(proto, "ixfr", "ok")
				return
			}
			// Try continuous IXFR diff chain (only for default view of primary/catalog zones
			// without active expand_in_xfr rules, whose synthetic expansions are not in IXFR diffs).
			if rule.View == "" && !zi.Kind.IsSecondary() && !hasExpandInXFR(genSet) {
				diffs, continuous, err := m.store.IXFRDiffs(xctx, zname, clientSerial)
				if err == nil && continuous && len(diffs) > 0 {
					if ixfrRecords, ok := buildIXFRRecords(z, soaRec, diffs); ok {
						axfrRecords := buildAXFRRecords(z, soaRec)
						if len(ixfrRecords) < len(axfrRecords) {
							if err := m.streamRecords(xctx, w, &req, ixfrRecords, ts, wantExpire, expireSec); err != nil {
								m.recordXFROut(proto, "ixfr", "error")
								return
							}
							m.recordXFROut(proto, "ixfr", "ok")
							return
						}
					}
				}
			}
		}
		// Automatic fallback to full AXFR (RFC 1995 §2).
	}

	axfrRecords, expandEDE, ok := m.buildExpandedAXFRRecords(xctx, snap, z, genSet, soaRec)
	if !ok {
		if expandEDE == 0 {
			expandEDE = dns.EDEOther
		}
		m.writeSimpleXFRReply(w, &req, rawMsg, dns.RCodeServFail, expandEDE, ts, false, 0)
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}
	if err := m.streamRecords(xctx, w, &req, axfrRecords, ts, wantExpire, expireSec); err != nil {
		m.recordXFROut(proto, qtypeStr, "error")
		return
	}
	m.recordXFROut(proto, qtypeStr, "ok")
}

func (m *TransferManager) resolveTransferZone(zname dns.Name, view string) (*dns.Zone, uint16) {
	_, z, ede := m.resolveTransferZoneWithSnapshot(zname, view)
	return z, ede
}

func (m *TransferManager) resolveTransferZoneWithSnapshot(zname dns.Name, view string) (store.ServedSnapshot, *dns.Zone, uint16) {
	snap := m.store.ServedSnapshot()
	if snap.Zones == nil {
		return snap, nil, dns.EDENotReady
	}
	if secSt, ok := snap.SecondaryStatus(zname); ok {
		if secSt.State == "expired" || (!secSt.ExpireAt.IsZero() && !m.now().Before(secSt.ExpireAt)) {
			return snap, nil, dns.EDEExpired
		}
	}
	defZone := snap.Zones.Find(zname, dns.TypeSOA)
	if defZone == nil || !defZone.Name().Equal(zname) {
		defZone = snap.CatalogZone(zname)
	}
	if defZone == nil || !defZone.Name().Equal(zname) {
		return snap, nil, dns.EDENotReady
	}
	if view == "" {
		if isWithheld(defZone) {
			return snap, nil, dns.EDENotReady
		}
		return snap, defZone, 0
	}
	for _, vr := range snap.Views(zname) {
		if vr.Name == view {
			if isWithheld(vr.Zone) {
				return snap, nil, dns.EDENotReady
			}
			return snap, vr.Zone, 0
		}
	}
	return snap, nil, dns.EDENotReady
}

type xfrOwnerType struct {
	owner string
	typ   dns.Type
}

func hasExpandInXFR(genSet *store.CompiledGenerateSet) bool {
	if genSet == nil {
		return false
	}
	for i := range genSet.Rules {
		if genSet.Rules[i].ExpandInXFR && genSet.Rules[i].Rule != nil {
			return true
		}
	}
	return false
}

func estimateAXFRWireBytes(records []dns.Record) int64 {
	var total int64
	for i := range records {
		total += int64(records[i].Name.Len()) + 10 + int64(len(records[i].Data))
	}
	return total
}

// buildExpandedAXFRRecords builds the full AXFR record stream for z, expanding active
// $GENERATE rules marked expand_in_xfr: true within m.maxXFRExpand and m.maxZoneSize while
// omitting explicit overrides and suppress_paired_override collisions. For DNSSEC-signed
// primary zones, expanded RRsets and a coherent NSEC chain over the exported zone are signed
// with the zone's active CSK keys (clearing private keys immediately on return per D-0064).
func (m *TransferManager) buildExpandedAXFRRecords(
	ctx context.Context,
	snap store.ServedSnapshot,
	z *dns.Zone,
	genSet *store.CompiledGenerateSet,
	soaRec dns.Record,
) ([]dns.Record, uint16, bool) {
	if !hasExpandInXFR(genSet) || m.maxXFRExpand <= 0 {
		return buildAXFRRecords(z, soaRec), 0, true
	}

	remaining := m.maxXFRExpand
	sz := signedZone(z)
	isSigned := sz != nil
	expandedByOwnerType := make(map[xfrOwnerType]bool)
	expandedOwners := make(map[string]bool)
	expandedCNAMEOwners := make(map[string]bool)
	var expandedSets []dns.RRset

	for i := range genSet.Rules {
		entry := &genSet.Rules[i]
		if !entry.ExpandInXFR || entry.Rule == nil {
			continue
		}
		if remaining <= 0 {
			break
		}
		total, exact := entry.Rule.RangeCount()
		if !exact || total > uint64(m.maxXFRExpand) {
			continue
		}
		skip := func(owner dns.Name, typ dns.Type) bool {
			low := owner.Lower()
			res := z.Lookup(low, dns.TypeANY)
			switch res.Kind {
			case dns.Referral, dns.Redirect:
				return true
			case dns.Found:
				if !res.Wildcard {
					if res.Set.Type == dns.TypeCNAME {
						return true
					}
					if entry.OverrideMode == dns.GenerateOverrideOwner {
						return true
					}
					if typ == dns.TypeCNAME {
						return true
					}
					if _, hasSame := z.FindSet(low, typ); hasSame {
						return true
					}
				}
			}
			if entry.SuppressPairedOverride && !entry.LinkedZone.IsRoot() && isSuppressedByPairedOverride(snap, entry, low) {
				return true
			}
			lowStr := low.String()
			if expandedCNAMEOwners[lowStr] {
				return true
			}
			if typ == dns.TypeCNAME && expandedOwners[lowStr] {
				return true
			}
			return expandedByOwnerType[xfrOwnerType{owner: lowStr, typ: typ}]
		}
		sets, err := entry.Rule.Expand(remaining, skip)
		if err != nil {
			continue
		}
		nRecs := 0
		for j := range sets {
			nRecs += sets[j].Len()
		}
		if nRecs == 0 || nRecs > remaining {
			continue
		}
		remaining -= nRecs
		for j := range sets {
			s := sets[j]
			lowStr := s.Name.Lower().String()
			expandedByOwnerType[xfrOwnerType{owner: lowStr, typ: s.Type}] = true
			expandedOwners[lowStr] = true
			if s.Type == dns.TypeCNAME {
				expandedCNAMEOwners[lowStr] = true
			}
			if isSigned && s.TTL > dnssec.MaxTTL {
				s.TTL = dnssec.MaxTTL
			}
			expandedSets = append(expandedSets, s)
		}
	}

	if len(expandedSets) == 0 {
		return buildAXFRRecords(z, soaRec), 0, true
	}

	expandedZone, _ := z.Patch(expandedSets)
	if !isSigned {
		if updated, changed, err := dns.RecomputeZONEMD(expandedZone); err == nil && changed {
			expandedZone = updated
		}
		if m.maxZoneSize > 0 && expandedZone.EstimatedBytes() > m.maxZoneSize {
			return nil, dns.EDEOther, false
		}
		recs := buildAXFRRecords(expandedZone, soaRec)
		if m.maxZoneSize > 0 && estimateAXFRWireBytes(recs) > m.maxZoneSize {
			return nil, dns.EDEOther, false
		}
		return recs, 0, true
	}

	// DNSSEC-signed primary zone: load active signing keys, sign expanded RRsets and a coherent
	// closed NSEC chain over explicit + expanded records, then immediately clear private keys (D-0064).
	privKeys, published, ok := m.loadActiveSigningKeys(ctx, z, sz)
	defer func() {
		for _, pk := range privKeys {
			pk.Clear()
		}
		clear(privKeys)
	}()
	if !ok {
		return nil, dns.EDENotReady, false
	}

	signing, err := dnssec.StartWithOptions(
		expandedZone,
		dnssec.Config{Denial: dnssec.NSEC, Keys: privKeys},
		dnssec.StartOptions{Published: published},
		sz,
	)
	if err != nil {
		return nil, dns.EDEOther, false
	}
	const xfrSignSlice = 64
	now := m.now()
	for signing.Missing() > 0 {
		if ctx.Err() != nil {
			return nil, dns.EDEOther, false
		}
		if err := signing.Sign(now, min(xfrSignSlice, signing.Missing())); err != nil {
			return nil, dns.EDEOther, false
		}
	}
	if ctx.Err() != nil {
		return nil, dns.EDEOther, false
	}
	expandedSigned, err := signing.FinishAt(now)
	if err != nil {
		return nil, dns.EDEOther, false
	}
	finalZone := expandedSigned.Zone().With(expandedSigned)
	if m.maxZoneSize > 0 && dnssec.ZoneMemoryBytes(finalZone) > m.maxZoneSize {
		return nil, dns.EDEOther, false
	}
	finalSOA := soaRec
	if sr, _, found := zoneSOARecord(finalZone); found {
		finalSOA = sr
	}
	recs := buildAXFRRecords(finalZone, finalSOA)
	if m.maxZoneSize > 0 && estimateAXFRWireBytes(recs) > m.maxZoneSize {
		return nil, dns.EDEOther, false
	}
	return recs, 0, true
}

func (m *TransferManager) loadActiveSigningKeys(ctx context.Context, z *dns.Zone, sz *dnssec.Zone) ([]*dnssec.PrivateKey, []dnssec.PublicKey, bool) {
	if m.store == nil || z == nil || sz == nil {
		return nil, nil, false
	}
	dkRes := z.Lookup(z.Name(), dns.TypeDNSKEY)
	if dkRes.Kind != dns.Found {
		return nil, nil, false
	}
	var published []dnssec.PublicKey
	for rec := range dkRes.Set.Records() {
		pk, err := dnssec.ParsePublicKey(rec.Data)
		if err != nil {
			return nil, nil, false
		}
		if !slices.Contains(published, pk) {
			published = append(published, pk)
		}
	}
	if len(published) == 0 {
		return nil, nil, false
	}

	zk := store.ZoneKey(z.Name())
	secZone, err := m.store.SecureZone(zk)
	if err != nil {
		return nil, nil, false
	}
	wantKeys := sz.Keys()
	privKeys := make([]*dnssec.PrivateKey, 0, len(wantKeys))
	cleanup := func() {
		for _, pk := range privKeys {
			pk.Clear()
		}
		clear(privKeys)
	}
	for _, pub := range wantKeys {
		pubWire := pub.AppendData(nil)
		var matched *store.DNSSECKey
		for i := range secZone.DNSSEC.Keys {
			if bytes.Equal(secZone.DNSSEC.Keys[i].PublicKey, pubWire) {
				matched = &secZone.DNSSEC.Keys[i]
				break
			}
		}
		if matched == nil {
			cleanup()
			return nil, nil, false
		}
		meta, priv, perr := m.store.DNSSECKeyPrivate(ctx, zk, matched.ID)
		if perr != nil {
			cleanup()
			return nil, nil, false
		}
		alg := meta.Algorithm
		if alg == 0 {
			alg = pub.Algorithm()
		}
		raw := priv.Reveal()
		pk, kerr := dnssec.ParsePrivateKeyWithAlgorithm(alg, raw)
		clear(raw)
		if kerr != nil || pk.Public() != pub {
			if pk != nil {
				pk.Clear()
			}
			cleanup()
			return nil, nil, false
		}
		privKeys = append(privKeys, pk)
	}
	return privKeys, published, true
}

func extractClientIXFRSerial(req *dns.Message) (uint32, bool) {
	if req == nil {
		return 0, false
	}
	for r := range req.Records(dns.SectionAuthority) {
		if r.Type == dns.TypeSOA {
			if soa, err := dns.ReadSOA(r.Data); err == nil {
				return soa.Serial, true
			}
		}
	}
	return 0, false
}

func zoneSignatures(z *dns.Zone) dns.Signatures {
	if z == nil {
		return nil
	}
	sigs, _ := z.Attached().(dns.Signatures)
	return sigs
}

// buildAXFRRecords returns the full AXFR record stream: [SOA, ...all non-SOA records + RRSIGs..., SOA].
func buildAXFRRecords(z *dns.Zone, soaRec dns.Record) []dns.Record {
	if pz, ok := z.Attached().(*dnssec.PresignedZone); ok && pz != nil {
		return buildPresignedAXFRRecords(z, pz, soaRec)
	}
	sigs := zoneSignatures(z)
	out := make([]dns.Record, 0, z.NumSets()+8)
	out = append(out, soaRec)
	// Emit SOA's RRSIGs if signed.
	pos := 0
	for i := range z.NumNames() {
		n := z.NameAt(i)
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA && set.Name.Equal(z.Name()) {
				out = appendSetSignatures(out, z, set, pos, sigs)
			}
			pos++
		}
	}
	pos = 0
	for i := range z.NumNames() {
		n := z.NameAt(i)
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA && set.Name.Equal(z.Name()) {
				pos++
				continue
			}
			for r := range set.Records() {
				out = append(out, r)
			}
			out = appendSetSignatures(out, z, set, pos, sigs)
			pos++
		}
	}
	if sz := signedZone(z); sz != nil {
		for i := range sz.NumLinks() {
			link := sz.Link(i)
			out = append(out, dns.Record{
				Name:  link.Name(),
				Type:  link.Type(),
				Class: dns.ClassIN,
				TTL:   link.TTL(),
				Data:  link.AppendData(nil),
			})
			lpos := link.Position()
			for k := range sz.NumSignatures(lpos) {
				out = append(out, dns.Record{
					Name:  link.Name(),
					Type:  dns.TypeRRSIG,
					Class: dns.ClassIN,
					TTL:   link.TTL(),
					Data:  sz.AppendSignature(nil, lpos, k),
				})
			}
		}
	}
	out = append(out, soaRec)
	return out
}

func buildPresignedAXFRRecords(z *dns.Zone, pz *dnssec.PresignedZone, soaRec dns.Record) []dns.Record {
	extra := pz.ExtraRecords()
	out := make([]dns.Record, 0, z.NumSets()*2+pz.NumLinks()*2+len(extra)+2)
	out = append(out, soaRec)
	appendPresignedSigs := func(owner dns.Name, pos int, ttl uint32) {
		for k := range pz.NumSignatures(pos) {
			out = append(out, dns.Record{
				Name:  owner,
				Type:  dns.TypeRRSIG,
				Class: dns.ClassIN,
				TTL:   ttl,
				Data:  pz.AppendSignature(nil, pos, k),
			})
		}
	}
	pos := 0
	for i := range z.NumNames() {
		n := z.NameAt(i)
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA && set.Name.Equal(z.Name()) {
				appendPresignedSigs(set.Name, pos, pz.SetSignatureTTL(pos))
			}
			pos++
		}
	}
	pos = 0
	for i := range z.NumNames() {
		n := z.NameAt(i)
		for j := range n.NumSets() {
			set := n.Set(j)
			if set.Type == dns.TypeSOA && set.Name.Equal(z.Name()) {
				pos++
				continue
			}
			for r := range set.Records() {
				out = append(out, r)
			}
			appendPresignedSigs(set.Name, pos, pz.SetSignatureTTL(pos))
			pos++
		}
	}
	baseSets := z.NumSets()
	for i := range pz.NumLinks() {
		lpos := baseSets + i
		lname := pz.LinkName(lpos)
		out = append(out, dns.Record{
			Name:  lname,
			Type:  pz.LinkType(lpos),
			Class: dns.ClassIN,
			TTL:   pz.LinkTTL(lpos),
			Data:  pz.AppendLinkData(nil, lpos),
		})
		appendPresignedSigs(lname, lpos, pz.LinkSignatureTTL(lpos))
	}
	out = append(out, extra...)
	out = append(out, soaRec)
	return out
}

func appendSetSignatures(out []dns.Record, _ *dns.Zone, set dns.RRset, pos int, sigs dns.Signatures) []dns.Record {
	if sigs == nil {
		return out
	}
	n := sigs.NumSignatures(pos)
	for k := range n {
		data := sigs.AppendSignature(nil, pos, k)
		out = append(out, dns.Record{
			Name:  set.Name,
			Type:  dns.TypeRRSIG,
			Class: dns.ClassIN,
			TTL:   set.TTL,
			Data:  data,
		})
	}
	return out
}

// buildIXFRRecords condenses continuous IXFR diffs into an RFC 1995 record sequence:
// [SOA_new, SOA_old, removed..., SOA_new, added..., SOA_new].
// Returns ok=false if the zone is DNSSEC-signed (signatures change across edits, so AXFR is safer)
// or if the diff chain does not reach curSOA's exact serial continuously (preventing a race where
// Store.IXFRDiffs advances past the ServedSnapshot being streamed).
func buildIXFRRecords(z *dns.Zone, curSOA dns.Record, diffs []store.IXFRDiff) ([]dns.Record, bool) {
	if zoneSignatures(z) != nil {
		// Pre-signed zones have RRSIGs/NSEC3 updates not stored in raw RRset diffs; fall back to AXFR.
		return nil, false
	}
	if len(diffs) == 0 {
		return nil, false
	}
	curSOAData, err := dns.ReadSOA(curSOA.Data)
	if err != nil {
		return nil, false
	}
	endIdx := -1
	var prevTo uint32
	for i, d := range diffs {
		if i > 0 && d.FromSerial != prevTo {
			return nil, false
		}
		prevTo = d.ToSerial
		if d.ToSerial == curSOAData.Serial {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return nil, false
	}
	diffs = diffs[:endIdx+1]

	// Condense sequential diffs cleanly.
	out := make([]dns.Record, 0, 16)
	out = append(out, curSOA)
	for _, d := range diffs {
		var stepOldSOA, stepNewSOA dns.Record
		var hasOld, hasNew bool
		var stepRem, stepAdd []dns.Record
		for _, s := range d.Removed {
			if s.Type == dns.TypeSOA && s.Name.Equal(z.Name()) {
				for r := range s.Records() {
					stepOldSOA, hasOld = r, true
				}
				continue
			}
			for r := range s.Records() {
				stepRem = append(stepRem, r)
			}
		}
		for _, s := range d.Added {
			if s.Type == dns.TypeSOA && s.Name.Equal(z.Name()) {
				for r := range s.Records() {
					stepNewSOA, hasNew = r, true
				}
				continue
			}
			for r := range s.Records() {
				stepAdd = append(stepAdd, r)
			}
		}
		if !hasOld || !hasNew {
			return nil, false
		}
		oldSOAData, err := dns.ReadSOA(stepOldSOA.Data)
		if err != nil || oldSOAData.Serial != d.FromSerial {
			return nil, false
		}
		newSOAData, err := dns.ReadSOA(stepNewSOA.Data)
		if err != nil || newSOAData.Serial != d.ToSerial {
			return nil, false
		}
		out = append(out, stepOldSOA)
		out = append(out, stepRem...)
		out = append(out, stepNewSOA)
		out = append(out, stepAdd...)
	}
	out = append(out, curSOA)
	return out, true
}

func (m *TransferManager) streamRecords(ctx context.Context, w io.Writer, req *dns.Message, records []dns.Record, ts dns.TSIG, wantExpire bool, expireSec uint32) error {
	buf := make([]byte, dns.MaxMessageLen)
	var b dns.Builder
	now := m.now()
	idx := 0
	msgNum := 0

	for idx < len(records) || msgNum == 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.Reset(buf[:maxXFRMessageTarget], dns.Header{
			ID:            req.Header.ID,
			Response:      true,
			Opcode:        dns.OpcodeQuery,
			Authoritative: true,
			RCode:         dns.RCodeNoError,
		})
		if msgNum == 0 && req.HasEDNS {
			var optBuf [16]byte
			var opt []byte
			if wantExpire {
				opt = dns.AppendExpireWire(optBuf[:0], true, expireSec)
			}
			if err := b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: req.EDNS.DO, Options: opt}); err != nil {
				return err
			}
		}
		if tsLen := ts.Len(); tsLen > 0 {
			if err := b.Reserve(tsLen); err != nil {
				return err
			}
		}
		// Include Question in the first message (RFC 5936 §2.2.1).
		if msgNum == 0 && req.HasQuestion {
			if err := b.AddQuestion(req.Question); err != nil {
				return err
			}
		}
		added := 0
		for idx < len(records) {
			mark := b.Mark()
			if err := b.AddRecord(dns.SectionAnswer, records[idx]); err != nil {
				b.Rollback(mark)
				b.Header.Truncated = false
				if added == 0 {
					return err
				}
				break
			}
			idx++
			added++
		}
		wire, err := b.Finish()
		if err != nil {
			return err
		}
		if ts.Len() > 0 {
			wire, err = ts.SignChain(wire, now)
			if err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := writeFramedDNS(w, wire); err != nil {
			return err
		}
		msgNum++
	}
	return nil
}

func (m *TransferManager) writeSimpleXFRReply(w io.Writer, req *dns.Message, rawMsg []byte, rcode dns.RCode, ede uint16, ts dns.TSIG, wantExpire bool, expireSec uint32) {
	var buf [4096]byte
	var id uint16
	if len(rawMsg) >= 2 {
		id = binary.BigEndian.Uint16(rawMsg[0:2])
	}
	var b dns.Builder
	b.Reset(buf[:], dns.Header{
		ID:       id,
		Response: true,
		Opcode:   dns.OpcodeQuery,
		RCode:    rcode,
	})
	if req != nil && req.HasEDNS {
		var opts []byte
		if ede != 0 {
			opts = append(opts, staticEDEOption(ede)...)
		}
		if wantExpire {
			opts = dns.AppendExpireWire(opts, true, expireSec)
		}
		_ = b.SetEDNS(dns.EDNS{UDPSize: MaxUDPSize, DO: req.EDNS.DO, Options: opts})
	}
	if tsLen := ts.Len(); tsLen > 0 {
		_ = b.Reserve(tsLen)
	}
	if req != nil && req.HasQuestion {
		_ = b.AddQuestion(req.Question)
	}
	wire, err := b.Finish()
	if err != nil {
		return
	}
	if ts.Len() > 0 {
		if signed, serr := ts.Sign(wire, m.now()); serr == nil {
			wire = signed
		}
	}
	_ = writeFramedDNS(w, wire)
}

func writeFramedDNS(w io.Writer, msg []byte) error {
	if len(msg) > dns.MaxMessageLen {
		return dns.ErrNoSpace
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)&0xffff))
	// Coalesce 2-byte prefix + DNS payload: single writev syscall on *net.TCPConn,
	// single atomic frame on lockedFrameWriter / TLS (specs/005, F16, D-0063).
	if _, ok := w.(*net.TCPConn); ok {
		bufs := net.Buffers{hdr[:], msg}
		_, err := bufs.WriteTo(w)
		return err
	}
	frame := make([]byte, 2+len(msg))
	frame[0], frame[1] = hdr[0], hdr[1]
	copy(frame[2:], msg)
	_, err := w.Write(frame)
	return err
}

func readFramedDNS(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
