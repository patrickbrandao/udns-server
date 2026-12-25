package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
			p = p.Masked()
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

	return ViewData{
		Priority:  raw.Priority,
		Networks:  normNets,
		Countries: normCountries,
		Private:   raw.Private,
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
	views           map[dns.Name][]ViewRule
	ecsZones        map[dns.Name]bool
	confineZones    map[dns.Name]bool
	reportChannels  map[dns.Name]dns.Name
	secondaryStatus map[dns.Name]SecondaryStatus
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

// ServedSnapshot returns an atomic snapshot of the default zones and their
// active named views without locking or allocating.
func (s *Store) ServedSnapshot() ServedSnapshot {
	c := s.copies.Load()
	if c == nil {
		return ServedSnapshot{}
	}
	return ServedSnapshot{
		Zones:           c.served,
		views:           c.views,
		ecsZones:        c.ecsZones,
		confineZones:    c.confineZones,
		reportChannels:  c.reportChannels,
		secondaryStatus: c.secondaryStatus,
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
	Zone      dns.Name
	View      string
	Version   Version
	Newest    Version
	Floor     Version
	Priority  int
	Networks  []string
	Countries []string
	Private   bool
	// Sets is the number of overridden RRsets stored in this view (active + inactive),
	// and Inactive is how many of those overridden RRsets are not active.
	Sets     int
	Inactive int
}

func (c *zoneCopy) viewInfo(zone dns.Name, view string) ViewInfo {
	inactive := 0
	for j := range c.marked {
		if !c.marked[j].active {
			inactive++
		}
	}
	return ViewInfo{
		Zone:      zone,
		View:      view,
		Version:   c.head.version,
		Newest:    c.head.newest,
		Floor:     c.head.floor,
		Priority:  c.viewData.Priority,
		Networks:  slices.Clone(c.viewData.Networks),
		Countries: slices.Clone(c.viewData.Countries),
		Private:   c.viewData.Private,
		Sets:      len(c.ownSets) + inactive,
		Inactive:  inactive,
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
	if c.zones[Key{Kind: KindZone, Zone: lower}] == nil {
		return ViewInfo{}, false
	}
	vc := c.zones[Key{Kind: KindZone, Zone: lower, View: view}]
	if vc == nil {
		return ViewInfo{}, false
	}
	return vc.viewInfo(lower, view), true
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
	if c == nil || c.zones[Key{Kind: KindZone, Zone: lower}] == nil {
		return nil, fmt.Errorf("%s: %w", ZoneKey(lower), ErrNotFound)
	}
	var out []ViewInfo
	for k, vc := range c.zones {
		if k.View != "" && k.Zone == lower {
			out = append(out, vc.viewInfo(lower, k.View))
		}
	}
	slices.SortFunc(out, func(a, b ViewInfo) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.View, b.View))
	})
	return out, nil
}
