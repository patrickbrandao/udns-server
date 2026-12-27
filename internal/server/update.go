package server

import (
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// defaultUpdateTimeout bounds how long a single DNS UPDATE waits on storage operations.
	defaultUpdateTimeout = 5 * time.Second
	// maxUpdateAttempts bounds optimistic-concurrency retries on store.ConflictError.
	maxUpdateAttempts = 5

	// Replay tracker bounds (fixed upper bound on memory).
	maxReplayKeys       = 4096
	maxDigestsPerSecond = 64
	maxDigestsPerKey    = 1024
)

// TSIGKey is an active TSIG key known to the server, with its cryptographic material and scope.
type TSIGKey struct {
	// Key holds the lowercase key name, algorithm and secret (never revealed in text or JSON).
	Key *dns.TSIGKey
	// Zone is the zone the key belongs to (specs/013).
	Zone dns.Name
	// Account is the account that created the key. If it loses permission, the key stops working.
	Account string
	// ID is the optional store item ID (KindTSIGKey). When non-empty, DNS UPDATE re-checks
	// inside the write turn that the key still exists in the store.
	ID string
	// ACMEOnly restricts the key to TXT records whose first label is _acme-challenge.
	ACMEOnly bool
	// ACMEName optionally narrows ACMEOnly to names under this domain (root means the whole zone).
	ACMEName dns.Name
	// Expires is when the key stops being valid; zero means no expiration.
	Expires time.Time
	// Rules optionally restricts DNS UPDATE operations to specific domain patterns (exact or
	// "*.sub") and allowed record types (F11, specs/013, D-0057).
	Rules []UpdateRule
}

// UpdateRule restricts a TSIG key to updates matching Pattern and Types (F11, D-0057).
type UpdateRule struct {
	// Pattern is an exact DNS name (e.g. "home.example.com.") or wildcard ("*.dyn.example.com.").
	Pattern string
	// Types is the non-empty list of allowed RRtypes.
	Types []dns.Type
}

// TSIGKeys looks up TSIG keys by their lowercase DNS name.
type TSIGKeys interface {
	// LookupTSIGKey returns the TSIG key for name (already in lowercase), or false if none
	// exists, its private part is missing, or it has expired.
	LookupTSIGKey(name dns.Name) (TSIGKey, bool)
}

// TSIGKeyStatus is an optional extension of TSIGKeys that reports whether a TSIG key name
// belongs to the local store (even when expired, revoked, or missing its private secret) and
// whether the server is still waiting for its initial group copy.
type TSIGKeyStatus interface {
	HasLocalTSIGKey(name dns.Name) (known bool, waiting bool)
}

// UpdateStore is the subset of store.Store used to apply DNS UPDATE messages atomically.
type UpdateStore interface {
	Item(ctx context.Context, k store.Key) (store.Item, error)
	Items(ctx context.Context, q store.Query) ([]store.Item, error)
	Commit(ctx context.Context, e store.Edit) (store.Result, error)
	WritesStopped() error
}

// KeyAuthorizer is the subset of auth.Manager used to authorize TSIG keys at write time.
type KeyAuthorizer interface {
	Key(account string, scope auth.Scope) *auth.Caller
}

// UpdateHandler applies an authenticated, prescanned DNS UPDATE message and returns
// the RFC 2136 response code.
type UpdateHandler interface {
	ApplyUpdate(ctx context.Context, key TSIGKey, update *dns.Update) dns.RCode
}

// NewUpdateHandler returns an UpdateHandler backed by store and auth.Manager.
// Every accepted update is applied as a single atomic store.Commit whose Allowed hook
// re-checks account permissions, key existence/expiration and prerequisites in the write turn.
func NewUpdateHandler(s UpdateStore, a KeyAuthorizer, logger Logger) UpdateHandler {
	return &storeUpdater{
		store: s,
		auth:  a,
		log:   logger,
		now:   time.Now,
	}
}

type storeUpdater struct {
	store UpdateStore
	auth  KeyAuthorizer
	log   Logger
	now   func() time.Time

	errors occasional
}

type prereqFailedError struct {
	rcode  dns.RCode
	reason string
}

func (e prereqFailedError) Error() string { return "prerequisite failed: " + e.rcode.String() }

// updateOutcome carries the RFC 2136 response code plus non-sensitive metadata for security logging.
type updateOutcome struct {
	rcode   dns.RCode
	reason  string // non-empty when refused for security, permission, or policy
	changes int    // number of RRset changes committed when rcode == RCodeNoError
}

type detailedUpdater interface {
	applyUpdateDetailed(ctx context.Context, key TSIGKey, update *dns.Update) updateOutcome
}

// ApplyUpdate enforces specs/013 and RFC 2136 rules and commits all changes in a single batch.
func (h *storeUpdater) ApplyUpdate(ctx context.Context, key TSIGKey, u *dns.Update) dns.RCode {
	return h.applyUpdateDetailed(ctx, key, u).rcode
}

func (h *storeUpdater) applyUpdateDetailed(ctx context.Context, key TSIGKey, u *dns.Update) updateOutcome {
	if h.store == nil || h.auth == nil {
		return updateOutcome{rcode: dns.RCodeRefused, reason: "update handler not configured"}
	}
	if !key.Expires.IsZero() && !h.now().Before(key.Expires) {
		return updateOutcome{rcode: dns.RCodeRefused, reason: "key expired"}
	}

	zone := u.Zone.Lower()
	scope := auth.Scope{
		Role:     auth.Editor,
		Zones:    []dns.Name{key.Zone.Lower()},
		ACMEOnly: key.ACMEOnly,
		ACMEName: key.ACMEName.Lower(),
	}
	caller := h.auth.Key(key.Account, scope)

	if rc, reason := h.checkAuthorization(ctx, caller, key, zone, u); rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc, reason: reason}
	}
	if rc, reason := checkUpdatePolicies(zone, u); rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc, reason: reason}
	}
	if rc, reason := checkUpdateKeyRules(key.Rules, u); rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc, reason: reason}
	}

	for range maxUpdateAttempts {
		out, retry := h.tryApply(ctx, caller, key, zone, u)
		if !retry {
			return out
		}
	}
	return updateOutcome{rcode: dns.RCodeServFail}
}

// checkAuthorization verifies the account is active, has Editor role on zone, and every
// prerequisite and update RR is within the key's scope (including ACME restriction).
func (h *storeUpdater) checkAuthorization(ctx context.Context, caller *auth.Caller, key TSIGKey, zone dns.Name, u *dns.Update) (dns.RCode, string) {
	role, err := caller.Role(ctx, zone)
	if err != nil {
		rc := mapAuthError(err)
		if rc == dns.RCodeRefused {
			return rc, "account unauthorized"
		}
		return rc, ""
	}
	if !role.AtLeast(auth.Editor) {
		if !key.Zone.Equal(zone) {
			return dns.RCodeRefused, "zone outside key scope"
		}
		return dns.RCodeRefused, "insufficient permission"
	}
	for _, p := range u.Prerequisites {
		if err := caller.Check(ctx, auth.Request{
			Action: auth.ReadRecords, Zone: zone, Name: p.Name.Lower(), Type: p.Type,
		}); err != nil {
			return scopeAuthRefusal(key, err)
		}
	}
	for _, op := range u.Updates {
		if err := caller.Check(ctx, auth.Request{
			Action: auth.EditRecords, Zone: zone, Name: op.Name.Lower(), Type: op.Type,
		}); err != nil {
			return scopeAuthRefusal(key, err)
		}
	}
	return dns.RCodeNoError, ""
}

func scopeAuthRefusal(key TSIGKey, err error) (dns.RCode, string) {
	rc := mapAuthError(err)
	if rc != dns.RCodeRefused {
		return rc, ""
	}
	if key.ACMEOnly {
		return rc, "acme_only scope violation"
	}
	return rc, "permission denied"
}

// checkUpdatePolicies rejects updates targeting apex SOA/NS, DNSSEC-generated types,
// or non-editable record types (specs/013, D-0045).
func checkUpdatePolicies(zone dns.Name, u *dns.Update) (dns.RCode, string) {
	for _, op := range u.Updates {
		if op.Kind == dns.UpdateDeleteAll {
			// DeleteAll at the zone apex preserves SOA and NS per RFC 2136, section 3.4.2.3.
			continue
		}
		if op.Type.IsDNSSECGenerated() {
			return dns.RCodeRefused, "DNSSEC-generated record type forbidden"
		}
		if op.Name.Equal(zone) && (op.Type == dns.TypeSOA || op.Type == dns.TypeNS) {
			return dns.RCodeRefused, "apex SOA/NS modification forbidden"
		}
		if op.Kind == dns.UpdateAdd && (!op.Type.Editable() || op.Type == dns.TypeSOA) {
			return dns.RCodeRefused, "record type not editable"
		}
	}
	return dns.RCodeNoError, ""
}

// checkUpdateACMEScope enforces the ACMEOnly / ACMEName restriction (specs/013) on every
// prerequisite and update operation, independent of auth.Manager availability.
func checkUpdateACMEScope(key TSIGKey, u *dns.Update) (dns.RCode, string) {
	if !key.ACMEOnly {
		return dns.RCodeNoError, ""
	}
	const label = "\x0f_acme-challenge"
	acmeName := key.ACMEName.Lower()
	allowed := func(name dns.Name, typ dns.Type) bool {
		if typ != dns.TypeTXT {
			return false
		}
		lower := name.Lower()
		return bytes.HasPrefix(lower.AppendWire(nil), []byte(label)) && lower.IsSubdomainOf(acmeName)
	}
	for _, p := range u.Prerequisites {
		if !allowed(p.Name, p.Type) {
			return dns.RCodeRefused, "acme_only scope violation"
		}
	}
	for _, op := range u.Updates {
		if !allowed(op.Name, op.Type) {
			return dns.RCodeRefused, "acme_only scope violation"
		}
	}
	return dns.RCodeNoError, ""
}

// checkUpdateKeyRules enforces optional granular TSIG update rules (F11, specs/013, D-0057)
// across both prerequisites and update operations so restricted keys cannot probe forbidden
// names or record types via RFC 2136 prerequisites.
func checkUpdateKeyRules(rules []UpdateRule, u *dns.Update) (dns.RCode, string) {
	if len(rules) == 0 {
		return dns.RCodeNoError, ""
	}
	for _, p := range u.Prerequisites {
		if p.Kind == dns.PrereqNameExists || p.Kind == dns.PrereqNameNotExists || isMetaUpdateType(p.Type) {
			return dns.RCodeRefused, "granular update rule forbids ANY/meta prerequisite"
		}
		if !matchesAnyUpdateRule(rules, p.Name, p.Type) {
			return dns.RCodeRefused, "prerequisite outside granular TSIG policy rules"
		}
	}
	for _, op := range u.Updates {
		if op.Kind == dns.UpdateDeleteAll || isMetaUpdateType(op.Type) {
			return dns.RCodeRefused, "granular update rule forbids DeleteAll"
		}
		if !matchesAnyUpdateRule(rules, op.Name, op.Type) {
			return dns.RCodeRefused, "update outside granular TSIG policy rules"
		}
	}
	return dns.RCodeNoError, ""
}

func isMetaUpdateType(t dns.Type) bool {
	return t == 0 || t == dns.TypeOPT || (t >= 128 && t <= 255)
}

func parseUpdateRulePattern(raw string) (base dns.Name, wild bool, ok bool) {
	pat := strings.TrimSpace(raw)
	if pat == "" {
		return dns.Name{}, false, false
	}
	check := pat
	if strings.HasPrefix(pat, "*.") {
		wild = true
		check = pat[2:]
	}
	if strings.Contains(check, "*") {
		return dns.Name{}, false, false
	}
	n, err := dns.ParseName(check)
	if err != nil || n.IsRoot() {
		return dns.Name{}, false, false
	}
	return n.Lower(), wild, true
}

func matchesAnyUpdateRule(rules []UpdateRule, name dns.Name, typ dns.Type) bool {
	target := name.Lower()
	for _, rule := range rules {
		if len(rule.Types) == 0 || !slices.Contains(rule.Types, typ) {
			continue
		}
		base, wild, ok := parseUpdateRulePattern(rule.Pattern)
		if !ok {
			continue
		}
		if wild {
			if target.IsSubdomainOf(base) && !target.Equal(base) {
				return true
			}
			continue
		}
		if target.Equal(base) {
			return true
		}
	}
	return false
}

type rrsetKey struct {
	name dns.Name // lower case
	typ  dns.Type
}

type canonicalEntry struct {
	raw   []byte
	canon []byte
}

type mutableRRset struct {
	name    dns.Name
	typ     dns.Type
	ttl     uint32
	records []canonicalEntry
	dirty   bool
}

type zoneSnapshot struct {
	base     map[rrsetKey]store.Version
	orig     map[rrsetKey]dns.RRset
	hasMeta  map[rrsetKey]bool
	disabled map[rrsetKey]bool
	active   map[rrsetKey]*mutableRRset
	names    map[dns.Name]int
}

func (h *storeUpdater) checkZonePrimary(ctx context.Context, zone dns.Name) (dns.RCode, string, error) {
	zoneItem, err := h.store.Item(ctx, store.ZoneKey(zone))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return dns.RCodeNotAuth, "zone not hosted", nil
		}
		return dns.RCodeServFail, "", err
	}
	if store.NormalizeZoneKind(store.ParseZoneData(zoneItem.Value.Data).Kind) != store.ZoneKindPrimary {
		return dns.RCodeRefused, "zone kind does not accept DNS UPDATE", nil
	}
	return dns.RCodeNoError, "", nil
}

func (h *storeUpdater) loadSnapshot(ctx context.Context, zone dns.Name) (*zoneSnapshot, dns.RCode, string, error) {
	if rc, reason, err := h.checkZonePrimary(ctx, zone); err != nil || rc != dns.RCodeNoError {
		return nil, rc, reason, err
	}
	items, err := h.store.Items(ctx, store.Query{Kind: store.KindRRset, Zone: &zone})
	if err != nil {
		return nil, dns.RCodeServFail, "", err
	}
	snap := &zoneSnapshot{
		base:     make(map[rrsetKey]store.Version, len(items)),
		orig:     make(map[rrsetKey]dns.RRset, len(items)),
		hasMeta:  make(map[rrsetKey]bool),
		disabled: make(map[rrsetKey]bool),
		active:   make(map[rrsetKey]*mutableRRset, len(items)),
		names:    make(map[dns.Name]int),
	}
	for _, item := range items {
		k := rrsetKey{name: item.Key.Name.Lower(), typ: item.Key.Type}
		snap.base[k] = item.Version
		if !item.Active || item.Value.RRset == nil {
			continue
		}
		if item.Value.Meta != nil && !item.Value.Meta.IsZero() {
			snap.hasMeta[k] = true
			if item.Value.Meta.Disabled {
				// Disabled RRsets are absent from DNS answers and RFC 2136 prerequisites (D-0008, D-0057).
				snap.disabled[k] = true
				continue
			}
		}
		set := *item.Value.RRset
		snap.orig[k] = set
		m := &mutableRRset{name: k.name, typ: k.typ, ttl: set.TTL}
		for r := range set.Records() {
			m.records = append(m.records, canonicalEntry{
				raw:   r.Data,
				canon: dns.AppendCanonicalData(nil, k.typ, r.Data),
			})
		}
		snap.active[k] = m
		snap.names[k.name]++
	}
	return snap, dns.RCodeNoError, "", nil
}

func (s *zoneSnapshot) checkPrerequisites(u *dns.Update) dns.RCode {
	return u.CheckPrerequisites(
		func(n dns.Name) bool { return s.names[n] > 0 },
		func(n dns.Name, t dns.Type) (dns.RRset, bool) {
			set, ok := s.orig[rrsetKey{name: n, typ: t}]
			return set, ok
		},
	)
}

func (h *storeUpdater) tryApply(ctx context.Context, caller *auth.Caller, key TSIGKey, zone dns.Name, u *dns.Update) (out updateOutcome, retry bool) {
	snap, rc, reason, err := h.loadSnapshot(ctx, zone)
	if err != nil {
		h.logError("reading zone for DNS UPDATE failed", err)
		return updateOutcome{rcode: dns.RCodeServFail}, false
	}
	if rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc, reason: reason}, false
	}
	if rc := snap.checkPrerequisites(u); rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc}, false
	}

	deleted := make(map[rrsetKey]bool)
	for _, op := range u.Updates {
		applyOp(zone, snap, deleted, op)
	}

	items, rc := buildEditItems(zone, snap, deleted)
	if rc != dns.RCodeNoError {
		return updateOutcome{rcode: rc, reason: "invalid record data"}, false
	}
	if h.store.WritesStopped() != nil {
		return updateOutcome{rcode: dns.RCodeServFail}, false
	}
	if len(items) == 0 {
		// Re-check key existence/expiration for no-op updates as well.
		if err := h.checkKeyLive(ctx, key); err != nil {
			rc := mapAuthError(err)
			if rc == dns.RCodeRefused {
				return updateOutcome{rcode: rc, reason: h.authRefusalReason(key, err)}, false
			}
			return updateOutcome{rcode: rc}, false
		}
		return updateOutcome{rcode: dns.RCodeNoError, changes: 0}, false
	}

	edit := caller.Edit(items...)
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := baseAllowed(ctx); err != nil {
			return err
		}
		if err := h.checkKeyLive(ctx, key); err != nil {
			return err
		}
		if len(u.Prerequisites) > 0 {
			s, rc, reason, err := h.loadSnapshot(ctx, zone)
			if err != nil {
				return err
			}
			if rc != dns.RCodeNoError {
				return prereqFailedError{rcode: rc, reason: reason}
			}
			if rc := s.checkPrerequisites(u); rc != dns.RCodeNoError {
				return prereqFailedError{rcode: rc}
			}
		} else {
			rc, reason, err := h.checkZonePrimary(ctx, zone)
			if err != nil {
				return err
			}
			if rc != dns.RCodeNoError {
				return prereqFailedError{rcode: rc, reason: reason}
			}
		}
		return nil
	}

	_, err = h.store.Commit(ctx, edit)
	if err == nil {
		return updateOutcome{rcode: dns.RCodeNoError, changes: len(items)}, false
	}
	var conflict *store.ConflictError
	if errors.As(err, &conflict) {
		return updateOutcome{rcode: dns.RCodeServFail}, true
	}
	var pf prereqFailedError
	if errors.As(err, &pf) {
		return updateOutcome{rcode: pf.rcode, reason: pf.reason}, false
	}
	if isAuthError(err) {
		return updateOutcome{rcode: dns.RCodeRefused, reason: h.authRefusalReason(key, err)}, false
	}
	var invalid *store.InvalidError
	if errors.As(err, &invalid) {
		return updateOutcome{rcode: dns.RCodeRefused, reason: "invalid update"}, false
	}
	h.logError("DNS UPDATE commit failed", err)
	return updateOutcome{rcode: dns.RCodeServFail}, false
}

func (h *storeUpdater) authRefusalReason(key TSIGKey, err error) string {
	if !key.Expires.IsZero() && !h.now().Before(key.Expires) {
		return "key expired"
	}
	if errors.Is(err, auth.ErrUnauthenticated) {
		return "key or account revoked"
	}
	return "permission denied"
}

func (h *storeUpdater) checkKeyLive(ctx context.Context, key TSIGKey) error {
	if !key.Expires.IsZero() && !h.now().Before(key.Expires) {
		return auth.ErrUnauthenticated
	}
	if key.ID == "" {
		return nil
	}
	tk := store.Key{Kind: store.KindTSIGKey, Zone: key.Zone.Lower(), Account: key.Account, ID: key.ID}
	if _, err := h.store.Item(ctx, tk); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return auth.ErrUnauthenticated
		}
		return err
	}
	return nil
}

func applyOp(zone dns.Name, snap *zoneSnapshot, deleted map[rrsetKey]bool, op dns.UpdateOp) {
	nl := op.Name.Lower()
	switch op.Kind {
	case dns.UpdateAdd:
		k := rrsetKey{name: nl, typ: op.Type}
		canon := dns.AppendCanonicalData(nil, op.Type, op.Data)
		cur := snap.active[k]
		if cur == nil {
			snap.active[k] = &mutableRRset{
				name:    nl,
				typ:     op.Type,
				ttl:     op.TTL,
				records: []canonicalEntry{{raw: bytes.Clone(op.Data), canon: canon}},
				dirty:   true,
			}
			snap.names[nl]++
			delete(deleted, k)
			delete(snap.disabled, k)
			return
		}
		if op.Type == dns.TypeCNAME {
			// RFC 2136, section 3.4.2.2: adding a CNAME replaces an existing CNAME.
			if len(cur.records) == 1 && bytes.Equal(cur.records[0].canon, canon) && cur.ttl == op.TTL {
				return
			}
			cur.records = []canonicalEntry{{raw: bytes.Clone(op.Data), canon: canon}}
			cur.ttl = op.TTL
			cur.dirty = true
			return
		}
		for i := range cur.records {
			if bytes.Equal(cur.records[i].canon, canon) {
				if cur.ttl != op.TTL || !bytes.Equal(cur.records[i].raw, op.Data) {
					cur.records[i].raw = bytes.Clone(op.Data)
					cur.ttl = op.TTL
					cur.dirty = true
				}
				return
			}
		}
		cur.records = append(cur.records, canonicalEntry{raw: bytes.Clone(op.Data), canon: canon})
		cur.ttl = op.TTL
		cur.dirty = true

	case dns.UpdateDeleteRRset:
		k := rrsetKey{name: nl, typ: op.Type}
		if snap.active[k] != nil {
			delete(snap.active, k)
			snap.names[nl]--
			deleted[k] = true
		} else if snap.disabled[k] {
			delete(snap.disabled, k)
			deleted[k] = true
		}

	case dns.UpdateDeleteAll:
		for k := range snap.active {
			if k.name != nl {
				continue
			}
			if nl == zone && (k.typ == dns.TypeSOA || k.typ == dns.TypeNS) {
				continue
			}
			delete(snap.active, k)
			snap.names[nl]--
			deleted[k] = true
		}
		for k := range snap.disabled {
			if k.name != nl {
				continue
			}
			if nl == zone && (k.typ == dns.TypeSOA || k.typ == dns.TypeNS) {
				continue
			}
			delete(snap.disabled, k)
			deleted[k] = true
		}

	case dns.UpdateDeleteRR:
		k := rrsetKey{name: nl, typ: op.Type}
		cur := snap.active[k]
		if cur == nil {
			return
		}
		canon := dns.AppendCanonicalData(nil, op.Type, op.Data)
		idx := slices.IndexFunc(cur.records, func(e canonicalEntry) bool {
			return bytes.Equal(e.canon, canon)
		})
		if idx < 0 {
			return
		}
		cur.records = slices.Delete(cur.records, idx, idx+1)
		cur.dirty = true
		if len(cur.records) == 0 {
			delete(snap.active, k)
			snap.names[nl]--
			deleted[k] = true
		}
	}
}

func buildEditItems(zone dns.Name, snap *zoneSnapshot, deleted map[rrsetKey]bool) ([]store.EditItem, dns.RCode) {
	var items []store.EditItem
	for k, cur := range snap.active {
		if !cur.dirty {
			continue
		}
		raws := make([][]byte, len(cur.records))
		for i, e := range cur.records {
			raws[i] = e.raw
		}
		set, err := dns.NewRRset(cur.name, cur.typ, cur.ttl, raws)
		if err != nil {
			return nil, dns.RCodeRefused
		}
		if orig, ok := snap.orig[k]; ok && !snap.hasMeta[k] && equalRRset(orig, set) {
			continue
		}
		items = append(items, store.EditItem{
			Key:   store.RRsetKey(zone, cur.name, cur.typ),
			Base:  snap.base[k],
			Value: store.Value{RRset: &set},
		})
	}
	for k := range deleted {
		if snap.active[k] != nil {
			continue
		}
		base, existed := snap.base[k]
		if !existed {
			continue
		}
		items = append(items, store.EditItem{
			Key:  store.RRsetKey(zone, k.name, k.typ),
			Base: base,
		})
	}
	return items, dns.RCodeNoError
}

func equalRRset(a, b dns.RRset) bool {
	if a.TTL != b.TTL || a.Type != b.Type || !a.Name.Equal(b.Name) {
		return false
	}
	var da, db [][]byte
	for r := range a.Records() {
		da = append(da, r.Data)
	}
	for r := range b.Records() {
		db = append(db, r.Data)
	}
	if len(da) != len(db) {
		return false
	}
	for i := range da {
		if !bytes.Equal(da[i], db[i]) {
			return false
		}
	}
	return true
}

func isAuthError(err error) bool {
	return errors.Is(err, auth.ErrUnauthenticated) ||
		errors.Is(err, auth.ErrForbidden) ||
		errors.Is(err, auth.ErrNotFound) ||
		errors.Is(err, auth.ErrPasswordChange)
}

func mapAuthError(err error) dns.RCode {
	if isAuthError(err) {
		return dns.RCodeRefused
	}
	return dns.RCodeServFail
}

func (h *storeUpdater) logError(msg string, err error) {
	if h.log == nil {
		return
	}
	if skipped, ok := h.errors.allow(h.now()); ok {
		h.log.Log(log.TypeService, log.LevelError, msg, log.Err(err), log.Int64("not_logged", skipped))
	}
}

// replayTracker rejects repeated TSIG messages within the 300 s clock-skew window,
// messages signed before server startup (post-restart replay protection), and bursts
// exceeding the per-second digest limit. Its memory is strictly bounded.
type replayTracker struct {
	mu          sync.Mutex
	startedAt   int64 // Unix seconds when the server started
	globalFloor int64 // Unix seconds of the newest evicted key, or 0
	keys        map[dns.Name]*keyReplay

	// Limits (default to package constants; tests may shrink them).
	maxKeys      int
	maxPerSecond int
	maxPerKey    int
}

type keyReplay struct {
	floor   int64                         // any message with sec <= floor is rejected
	latest  int64                         // newest accepted sec for this key
	total   int                           // total digests across all buckets
	buckets map[int64][][sha512.Size]byte // Unix seconds -> accepted digests
}

func newReplayTracker(started time.Time) *replayTracker {
	return &replayTracker{
		startedAt:    started.UTC().Truncate(time.Second).Unix(),
		keys:         make(map[dns.Name]*keyReplay),
		maxKeys:      maxReplayKeys,
		maxPerSecond: maxDigestsPerSecond,
		maxPerKey:    maxDigestsPerKey,
	}
}

// reset updates startedAt and clears tracked stamps (used when tests install a controlled clock).
func (r *replayTracker) reset(started time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.startedAt = started.UTC().Truncate(time.Second).Unix()
	r.globalFloor = 0
	clear(r.keys)
}

// accept atomically verifies that stamp has not been seen before and records it.
// Returns false if the message must be refused with BADTIME via ts.Repeated().
func (r *replayTracker) accept(stamp dns.TSIGStamp, now time.Time) bool {
	sec := stamp.Time.Unix()
	cutoff := now.Add(-dns.TSIGTolerance).Truncate(time.Second).Unix()

	r.mu.Lock()
	defer r.mu.Unlock()

	if sec < r.startedAt {
		return false
	}

	entry := r.keys[stamp.Key]
	if entry == nil {
		if r.globalFloor != 0 && sec <= r.globalFloor {
			return false
		}
		if len(r.keys) >= r.maxKeys {
			r.evictKeys(cutoff)
			if r.globalFloor != 0 && sec <= r.globalFloor {
				return false
			}
		}
		entry = &keyReplay{buckets: make(map[int64][][sha512.Size]byte)}
		r.keys[stamp.Key] = entry
	} else {
		entry.purge(cutoff)
	}

	if entry.floor != 0 && sec <= entry.floor {
		return false
	}

	bucket := entry.buckets[sec]
	if slices.Contains(bucket, stamp.Digest) {
		return false
	}
	if len(bucket) >= r.maxPerSecond {
		return false
	}

	if entry.total >= r.maxPerKey {
		oldest := entry.oldestSec()
		if sec <= oldest {
			return false
		}
		entry.total -= len(entry.buckets[oldest])
		delete(entry.buckets, oldest)
		if oldest > entry.floor {
			entry.floor = oldest
		}
	}

	entry.buckets[sec] = append(bucket, stamp.Digest)
	entry.total++
	if sec > entry.latest {
		entry.latest = sec
	}
	return true
}

func (k *keyReplay) purge(cutoff int64) {
	for sec, digests := range k.buckets {
		if sec < cutoff {
			k.total -= len(digests)
			delete(k.buckets, sec)
		}
	}
}

func (k *keyReplay) oldestSec() int64 {
	var oldest int64
	first := true
	for sec := range k.buckets {
		if first || sec < oldest {
			oldest, first = sec, false
		}
	}
	return oldest
}

// evictKeys removes expired keys first; if still at capacity, evicts the key with the
// oldest latest timestamp and advances globalFloor so evicted keys cannot be replayed.
func (r *replayTracker) evictKeys(cutoff int64) {
	for name, entry := range r.keys {
		entry.purge(cutoff)
		if entry.total == 0 && entry.latest < cutoff {
			delete(r.keys, name)
		}
	}
	if len(r.keys) < r.maxKeys {
		return
	}
	var victim dns.Name
	var victimLatest int64
	first := true
	for name, entry := range r.keys {
		if first || entry.latest < victimLatest {
			victim, victimLatest, first = name, entry.latest, false
		}
	}
	delete(r.keys, victim)
	if victimLatest > r.globalFloor {
		r.globalFloor = victimLatest
	}
}
