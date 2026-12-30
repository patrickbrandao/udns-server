package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Limits for named views (specs/017, D-0053).
const (
	MinViewPriority  = 1
	MaxViewPriority  = 10000
	MaxViewNetworks  = 1000
	MaxViewCountries = 256
	MaxViewsPerZone  = 32
)

// Errors returned for invalid view names, payloads, limits, or forbidden overrides.
var (
	ErrViewData          = errors.New("invalid view configuration")
	ErrTooManyViews      = fmt.Errorf("a zone may have at most %d named views", MaxViewsPerZone)
	ErrViewNoDefaultZone = fmt.Errorf("the default zone does not exist: %w", ErrNoOwner)
	ErrViewForbiddenType = errors.New("named views cannot override SOA or DNSSEC records")
)

// ZoneViewKey returns the key of a zone in the given view (empty for default).
func ZoneViewKey(zone dns.Name, view string) Key {
	return Key{Kind: KindZone, Zone: zone.Lower(), View: view}
}

// RRsetViewKey returns the key of a set of records in the given view (empty for default).
func RRsetViewKey(zone dns.Name, view string, name dns.Name, t dns.Type) Key {
	return Key{Kind: KindRRset, Zone: zone.Lower(), View: view, Name: name.Lower(), Type: t}
}

// ValidViewName reports whether s is a valid named-view identifier:
// [a-z0-9][a-z0-9_-]{0,62} and never "default" or empty (D-0053).
func ValidViewName(s string) bool {
	if len(s) == 0 || len(s) > 63 || s == "default" {
		return false
	}
	c0 := s[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < '0' || c0 > '9') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ViewData is the synchronized JSON payload stored in Value.Data of a named
// view item Key{Kind: KindZone, Zone: z, View: v} where v != "" (specs/017, D-0053, D-0060).
type ViewData struct {
	Priority  int      `json:"priority"`
	Networks  []string `json:"networks,omitempty"`
	Countries []string `json:"countries,omitempty"`
	// Private marks a split-horizon/internal view that NEVER evaluates EDNS Client Subnet (D-0060).
	Private bool `json:"private,omitempty"`
	// RecordGroups lists ordered Record Group names attached specifically to this view (specs/021, D-0069).
	RecordGroups []string `json:"record_groups,omitempty"`
}

// ParseViewData decodes, validates, and canonically normalizes a ViewData JSON object.
func ParseViewData(data json.RawMessage) (ViewData, error) {
	vd, _, _, err := compileViewData(data)
	return vd, err
}

// EncodeViewData validates, canonically normalizes, and encodes v as compact JSON.
func EncodeViewData(v ViewData) (json.RawMessage, error) {
	clean, _, _, err := normalizeViewData(v)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrViewData, err)
	}
	return json.RawMessage(b), nil
}

// mergeViewDataJSON validates and normalizes v while preserving unknown top-level JSON fields
// from existing raw bytes (D-0034 forward compatibility).
func mergeViewDataJSON(raw []byte, v ViewData) (json.RawMessage, error) {
	clean, _, _, err := normalizeViewData(v)
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrViewData, err)
		}
	}
	if obj == nil {
		obj = make(map[string]json.RawMessage, 5)
	}
	knownBytes, err := json.Marshal(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrViewData, err)
	}
	var known map[string]json.RawMessage
	if err := json.Unmarshal(knownBytes, &known); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrViewData, err)
	}
	for _, field := range []string{"priority", "networks", "countries", "private", "record_groups"} {
		if val, ok := known[field]; ok {
			obj[field] = val
		} else {
			delete(obj, field)
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrViewData, err)
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func compileViewData(data json.RawMessage) (ViewData, []netip.Prefix, map[string]struct{}, error) {
	if len(data) == 0 {
		return ViewData{}, nil, nil, fmt.Errorf("%w: empty payload", ErrViewData)
	}
	var raw ViewData
	if err := json.Unmarshal(data, &raw); err != nil {
		return ViewData{}, nil, nil, fmt.Errorf("%w: %w", ErrViewData, err)
	}
	return normalizeViewData(raw)
}

// NormalizeViewPrefix masks p and converts IPv4-mapped IPv6 prefixes
// (::ffff:x.x.x.x/N with 96 <= N <= 128) into their equivalent IPv4 prefix
// (x.x.x.x/(N-96)) so unmapped IPv4 clients match properly.
func NormalizeViewPrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p
}

func normalizeViewData(raw ViewData) (ViewData, []netip.Prefix, map[string]struct{}, error) {
	if raw.Priority < MinViewPriority || raw.Priority > MaxViewPriority {
		return ViewData{}, nil, nil, fmt.Errorf("%w: priority must be between %d and %d", ErrViewData, MinViewPriority, MaxViewPriority)
	}
	if len(raw.Networks) > MaxViewNetworks {
		return ViewData{}, nil, nil, fmt.Errorf("%w: at most %d networks are allowed", ErrViewData, MaxViewNetworks)
	}
	if len(raw.Countries) > MaxViewCountries {
		return ViewData{}, nil, nil, fmt.Errorf("%w: at most %d countries are allowed", ErrViewData, MaxViewCountries)
	}

	var normNets []string
	var prefixes []netip.Prefix
	if len(raw.Networks) > 0 {
		seenNets := make(map[string]struct{}, len(raw.Networks))
		normNets = make([]string, 0, len(raw.Networks))
		prefixes = make([]netip.Prefix, 0, len(raw.Networks))
		for _, s := range raw.Networks {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
				return ViewData{}, nil, nil, fmt.Errorf("%w: invalid CIDR network %q", ErrViewData, s)
			}
			p = NormalizeViewPrefix(p)
			canon := p.String()
			if _, dup := seenNets[canon]; dup {
				continue
			}
			seenNets[canon] = struct{}{}
			normNets = append(normNets, canon)
			prefixes = append(prefixes, p)
		}
		slices.Sort(normNets)
		slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
			return cmp.Compare(a.String(), b.String())
		})
	}

	var normCountries []string
	var countrySet map[string]struct{}
	if len(raw.Countries) > 0 {
		countrySet = make(map[string]struct{}, len(raw.Countries))
		normCountries = make([]string, 0, len(raw.Countries))
		for _, s := range raw.Countries {
			code, ok := normalizeCountryCode(s)
			if !ok {
				return ViewData{}, nil, nil, fmt.Errorf("%w: invalid ISO 3166-1 alpha-2 country code %q", ErrViewData, s)
			}
			if _, dup := countrySet[code]; dup {
				continue
			}
			countrySet[code] = struct{}{}
			normCountries = append(normCountries, code)
		}
		slices.Sort(normCountries)
	}

	if len(normNets) == 0 && len(normCountries) == 0 {
		return ViewData{}, nil, nil, fmt.Errorf("%w: a view requires at least one network or country", ErrViewData)
	}

	var normGroups []string
	if len(raw.RecordGroups) > 0 {
		if err := validateRecordGroupList(raw.RecordGroups); err != nil {
			return ViewData{}, nil, nil, fmt.Errorf("%w: %w", ErrViewData, err)
		}
		// Preserve exact order: index 0 has highest precedence (specs/021 §3).
		normGroups = slices.Clone(raw.RecordGroups)
	}

	return ViewData{
		Priority:     raw.Priority,
		Networks:     normNets,
		Countries:    normCountries,
		Private:      raw.Private,
		RecordGroups: normGroups,
	}, prefixes, countrySet, nil
}

func normalizeCountryCode(s string) (string, bool) {
	if len(s) != 2 {
		return "", false
	}
	u := strings.ToUpper(s)
	if u[0] < 'A' || u[0] > 'Z' || u[1] < 'A' || u[1] > 'Z' {
		return "", false
	}
	return u, true
}

// ViewRule is an immutable, pre-compiled named view ready for lock-free query
// evaluation in internal/server (specs/017, D-0060).
type ViewRule struct {
	Name      string
	Priority  int
	Networks  []netip.Prefix
	Countries map[string]struct{}
	Private   bool
	Zone      *dns.Zone
}

// MatchPrefix reports whether ip matches any configured CIDR prefix in r and returns
// the matching prefix's bit length (longest match if multiple prefixes match).
// MatchPrefix allocates zero bytes.
func (r *ViewRule) MatchPrefix(ip netip.Addr) (prefixLen int, matched bool) {
	if r == nil || !ip.IsValid() {
		return 0, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	for _, p := range r.Networks {
		if p.Contains(ip) {
			if !matched || p.Bits() > prefixLen {
				prefixLen = p.Bits()
				matched = true
			}
		}
	}
	return prefixLen, matched
}

// MatchECSPrefix reports whether ip matches any configured CIDR prefix in r whose
// bit length does not exceed maxBits (the D-0060 privacy ceiling: /24 IPv4, /56 IPv6,
// preventing host-bit truncation from falsely matching narrower CIDRs while allowing
// shorter ECS SOURCE prefixes to match and return SCOPE > SOURCE per RFC 7871 §7.3.1).
// When multiple eligible prefixes match, it returns the shortest prefix length to
// maximize safe RFC 7871 ECS cacheability. Allocates zero bytes.
func (r *ViewRule) MatchECSPrefix(ip netip.Addr, maxBits int) (prefixLen int, matched bool) {
	if r == nil || !ip.IsValid() {
		return 0, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	for _, p := range r.Networks {
		if p.Bits() <= maxBits && p.Contains(ip) {
			if !matched || p.Bits() < prefixLen {
				prefixLen = p.Bits()
				matched = true
			}
		}
	}
	return prefixLen, matched
}

// Match reports whether an incoming query from ip (and optional uppercase ISO
// country code) satisfies this view rule. Matching either a network prefix or a
// country code is sufficient (specs/017). Match allocates zero bytes.
func (r *ViewRule) Match(ip netip.Addr, country string) bool {
	if r == nil {
		return false
	}
	if ip.IsValid() {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		for _, p := range r.Networks {
			if p.Contains(ip) {
				return true
			}
		}
	}
	if country != "" && len(r.Countries) > 0 {
		_, ok := r.Countries[country]
		return ok
	}
	return false
}

// ServedSnapshot is an atomic, immutable snapshot of the served default zones
// and their active named views, read from a single atomic load (0 allocations).
type ServedSnapshot struct {
	Zones           *dns.Zones
	catalogs        map[dns.Name]*dns.Zone
	views           map[dns.Name][]ViewRule
	ecsZones        map[dns.Name]bool
	confineZones    map[dns.Name]bool
	reportChannels  map[dns.Name]dns.Name
	secondaryStatus map[dns.Name]SecondaryStatus
	autoPTR         map[dns.Name]*dns.AutoPTR
	weighted        map[*dns.Zone]map[SetID]*dns.WeightedPool
	generate        map[zoneViewID]*CompiledGenerateSet
}

// CatalogZone returns the served Catalog Producer zone matching name exactly, or nil.
// Zero allocations when no catalog zones exist.
func (s ServedSnapshot) CatalogZone(name dns.Name) *dns.Zone {
	if len(s.catalogs) == 0 {
		return nil
	}
	return s.catalogs[name.Lower()]
}

// AllCatalogZones iterates over all served Catalog Producer zones in this snapshot.
// Zero allocations.
func (s ServedSnapshot) AllCatalogZones() iter.Seq[*dns.Zone] {
	return func(yield func(*dns.Zone) bool) {
		for _, z := range s.catalogs {
			if z != nil && !yield(z) {
				return
			}
		}
	}
}

// Views returns the active named views for zone, ordered by (Priority ASC, Name ASC),
// or nil if the zone has no named views. The returned slice must not be modified.
func (s ServedSnapshot) Views(zone dns.Name) []ViewRule {
	if len(s.views) == 0 {
		return nil
	}
	return s.views[zone.Lower()]
}

// ECSEnabled reports whether EDNS Client Subnet (RFC 7871, D-0060) is opted in for zone.
// Zero allocations.
func (s ServedSnapshot) ECSEnabled(zone dns.Name) bool {
	if len(s.ecsZones) == 0 {
		return false
	}
	return s.ecsZones[zone.Lower()]
}

// ConfineToZone returns the per-zone confine_to_zone override for zone, if set (F16, D-0063).
// When hasOverride is false, callers apply the server's global dns.confine_to_zone setting.
func (s ServedSnapshot) ConfineToZone(zone dns.Name) (val, hasOverride bool) {
	if len(s.confineZones) == 0 {
		return false, false
	}
	val, hasOverride = s.confineZones[zone.Lower()]
	return val, hasOverride
}

// ReportChannel returns the per-zone RFC 9567 monitoring agent domain override for zone (F16, D-0063).
// When hasOverride is false, callers apply the server's global dns.report_channel setting.
// When hasOverride is true and agent.IsRoot() is true, reporting is explicitly disabled for this zone.
func (s ServedSnapshot) ReportChannel(zone dns.Name) (agent dns.Name, hasOverride bool) {
	if len(s.reportChannels) == 0 {
		return dns.Name{}, false
	}
	agent, hasOverride = s.reportChannels[zone.Lower()]
	return agent, hasOverride
}

// SecondaryStatus returns the SecondaryStatus of the exact enabled secondary zone, if any.
// Zero allocations.
func (s ServedSnapshot) SecondaryStatus(zone dns.Name) (st SecondaryStatus, ok bool) {
	if len(s.secondaryStatus) == 0 {
		return SecondaryStatus{}, false
	}
	st, ok = s.secondaryStatus[zone.Lower()]
	return st, ok
}

// SecondaryStatusFor returns the SecondaryStatus of the deepest secondary zone enclosing qname,
// if any (specs/019, D-0062). Zero allocations when no secondary zones exist.
func (s ServedSnapshot) SecondaryStatusFor(qname dns.Name) (zone dns.Name, st SecondaryStatus, ok bool) {
	if len(s.secondaryStatus) == 0 {
		return dns.Name{}, SecondaryStatus{}, false
	}
	cur := qname.Lower()
	for {
		if status, exists := s.secondaryStatus[cur]; exists {
			return cur, status, true
		}
		if cur.IsRoot() {
			return dns.Name{}, SecondaryStatus{}, false
		}
		cur = cur.Parent()
	}
}

// AutoPTR returns the pre-compiled AutoPTR synthesizer for a reverse zone (including DNSSEC-enabled
// zones under D-0072), or nil. Zero allocations.
func (s ServedSnapshot) AutoPTR(zone dns.Name) *dns.AutoPTR {
	if len(s.autoPTR) == 0 {
		return nil
	}
	return s.autoPTR[zone.Lower()]
}

// LookupGenerate returns the immutable pre-compiled $GENERATE rule set (own rules sorted by
// (Priority, ID) followed by active inherited paired rules) for (zone, view), or nil if none
// are active. Lock-free and zero-allocation on the hot path (specs/023, D-0072).
func (s ServedSnapshot) LookupGenerate(zone dns.Name, view string) *CompiledGenerateSet {
	if len(s.generate) == 0 {
		return nil
	}
	return s.generate[zoneViewID{zone: zone.Lower(), view: view}]
}

// ZoneForView returns the served *dns.Zone for exact (zone, view) in this atomic snapshot,
// or nil if the zone or named view does not exist or is not served (e.g. disabled or secondary
// pending). Used by internal/server to evaluate suppress_paired_override in O(log N) directly
// against the paired zone's immutable tree in the same atomic snapshot with zero allocations.
func (s ServedSnapshot) ZoneForView(zone dns.Name, view string) *dns.Zone {
	if view == "" {
		if s.Zones == nil {
			return nil
		}
		z := s.Zones.Find(zone, dns.TypeSOA)
		if z == nil || !z.Name().Equal(zone) {
			return nil
		}
		return z
	}
	for _, vr := range s.Views(zone) {
		if vr.Name == view {
			return vr.Zone
		}
	}
	return nil
}

// WeightedMap returns the pre-compiled weighted round-robin pools for served zone z, or nil.
// Zero allocations.
func (s ServedSnapshot) WeightedMap(z *dns.Zone) map[SetID]*dns.WeightedPool {
	if z == nil || len(s.weighted) == 0 {
		return nil
	}
	return s.weighted[z]
}

// WeightedPool returns the pre-compiled weighted pool for (owner, typ) in served zone z, or nil.
func (s ServedSnapshot) WeightedPool(z *dns.Zone, owner dns.Name, typ dns.Type) *dns.WeightedPool {
	m := s.WeightedMap(z)
	if len(m) == 0 {
		return nil
	}
	return m[SetID{Name: owner.Lower(), Type: typ}]
}

// ServedSnapshot returns an atomic snapshot of the default zones and their
// active named views without locking or allocating.
func (s *Store) ServedSnapshot() ServedSnapshot {
	c := s.copies.Load()
	if c == nil {
		return ServedSnapshot{}
	}
	return ServedSnapshot{
		Zones:           c.served,
		catalogs:        c.catalogs,
		views:           c.views,
		ecsZones:        c.ecsZones,
		confineZones:    c.confineZones,
		reportChannels:  c.reportChannels,
		secondaryStatus: c.secondaryStatus,
		autoPTR:         c.autoPTR,
		weighted:        c.weighted,
		generate:        c.generate,
	}
}

// ZoneViews returns the served default zone and its active named views ordered
// by (Priority ASC, Name ASC) from a single atomic load, with zero allocations.
// If the default zone does not exist, it returns (nil, nil).
func (s *Store) ZoneViews(zone dns.Name) (*dns.Zone, []ViewRule) {
	c := s.copies.Load()
	if c == nil {
		return nil, nil
	}
	lower := zone.Lower()
	def := c.zones[Key{Kind: KindZone, Zone: lower}]
	if def == nil {
		return nil, nil
	}
	return def.served, c.views[lower]
}

// HasCountryViews reports whether at least one active named view across all
// zones has country conditions configured. Used by GET /api/v1/status to emit
// geoip_unavailable only when country views exist (specs/017, D-0053).
func (s *Store) HasCountryViews() bool {
	c := s.copies.Load()
	return c != nil && c.hasCountryViews
}

// ViewInfo describes an active named view of a zone.
type ViewInfo struct {
	Zone                     dns.Name
	View                     string
	Version                  Version
	Newest                   Version
	Floor                    Version
	Priority                 int
	Networks                 []string
	Countries                []string
	Private                  bool
	RecordGroups             []string
	GroupWarnings            []dns.CompositionWarning
	GenerateWarnings         []GenerateWarning
	GenerateRulesCount       int
	PairedGenerateRulesCount int
	// Sets is the number of overridden RRsets stored in this view (active + inactive),
	// and Inactive is how many of those overridden RRsets are not active.
	Sets     int
	Inactive int
}

func (c *zoneCopy) viewInfo(copies *zoneCopies, zone dns.Name, view string) ViewInfo {
	inactive := 0
	for j := range c.marked {
		if !c.marked[j].active {
			inactive++
		}
	}
	zk := ZoneViewKey(zone, view)
	pairedCount := 0
	if copies != nil && copies.generate != nil {
		pairedCount = copies.generate[zoneViewID{zone: zone.Lower(), view: view}].PairedCount()
	}
	return ViewInfo{
		Zone:                     zone,
		View:                     view,
		Version:                  c.head.version,
		Newest:                   c.head.newest,
		Floor:                    c.head.floor,
		Priority:                 c.viewData.Priority,
		Networks:                 slices.Clone(c.viewData.Networks),
		Countries:                slices.Clone(c.viewData.Countries),
		Private:                  c.viewData.Private,
		RecordGroups:             slices.Clone(c.viewData.RecordGroups),
		GroupWarnings:            slices.Clone(c.groupWarnings),
		GenerateWarnings:         zoneGenerateWarnings(copies, zk, c, dns.DefaultGenerateMaxExpand),
		GenerateRulesCount:       len(c.ownGenerate),
		PairedGenerateRulesCount: pairedCount,
		Sets:                     len(c.ownSets) + len(c.disabled) + inactive,
		Inactive:                 inactive,
	}
}

// ViewInfo returns metadata for a single active named view of zone without
// reading the database.
func (s *Store) ViewInfo(zone dns.Name, view string) (ViewInfo, bool) {
	if view == "" {
		return ViewInfo{}, false
	}
	c := s.copies.Load()
	if c == nil {
		return ViewInfo{}, false
	}
	lower := zone.Lower()
	def := c.zones[Key{Kind: KindZone, Zone: lower}]
	if def == nil || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
		return ViewInfo{}, false
	}
	vc := c.zones[Key{Kind: KindZone, Zone: lower, View: view}]
	if vc == nil {
		return ViewInfo{}, false
	}
	return vc.viewInfo(c, lower, view), true
}

// ListViews returns all active named views of zone, ordered by (Priority ASC, View ASC).
// It returns ErrNotFound if the default zone does not exist.
func (s *Store) ListViews(ctx context.Context, zone dns.Name) ([]ViewInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer done()

	lower := zone.Lower()
	c := s.copies.Load()
	if c == nil {
		return nil, fmt.Errorf("%s: %w", ZoneKey(lower), ErrNotFound)
	}
	def := c.zones[Key{Kind: KindZone, Zone: lower}]
	if def == nil {
		return nil, fmt.Errorf("%s: %w", ZoneKey(lower), ErrNotFound)
	}
	if NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
		return nil, nil
	}
	names := c.allViews[lower]
	if len(names) == 0 {
		return nil, nil
	}
	out := make([]ViewInfo, 0, len(names))
	for _, vn := range names {
		if vc := c.zones[Key{Kind: KindZone, Zone: lower, View: vn}]; vc != nil {
			out = append(out, vc.viewInfo(c, lower, vn))
		}
	}
	slices.SortFunc(out, func(a, b ViewInfo) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.View, b.View))
	})
	return out, nil
}
