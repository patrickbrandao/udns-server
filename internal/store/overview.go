package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"slices"
	"sort"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// What the lists of zones and of records show. Which zones and sets there are comes from the zones in memory, so
// that a list of a large zone does not read all of it from the database for each page.

// SetID tells a set of records from the others of its zone.
type SetID struct {
	Name dns.Name // in lower case
	Type dns.Type
}

// compare orders the sets of a zone as Query does.
func (a SetID) compare(b SetID) int {
	return cmp.Or(a.Name.Compare(b.Name), cmp.Compare(a.Type, b.Type))
}

// markedSet is a set of which the copy of its zone has to know more than its records: one that is not in the answers,
// or that is for an ACME challenge.
type markedSet struct {
	SetID
	active  bool
	version Version
}

// mark adds a set to the list, if it is one to have there. Nothing of its value is kept.
func mark(marked []markedSet, item Item) []markedSet {
	id := SetID{item.Key.Name, item.Key.Type}
	if item.Active && !id.IsChallenge() {
		return marked
	}
	return append(marked, markedSet{id, item.Active, item.Version})
}

// IsChallenge reports whether the set is of the TXT records of an ACME challenge (specs/013).
func (a SetID) IsChallenge() bool {
	const label = "\x0f_acme-challenge" // with its length, as in a message
	return a.Type == dns.TypeTXT && bytes.HasPrefix(a.Name.Lower().AppendWire(nil), []byte(label))
}

// RRsetMeta stores optional synchronized metadata for one RRset in a zone (D-0057).
type RRsetMeta struct {
	Disabled  bool       `json:"disabled,omitempty"`
	Comment   string     `json:"comment,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	AutoHints bool       `json:"auto_hints,omitempty"`
	Weights   []uint32   `json:"weights,omitempty"`
}

// AutoPTRConfig configures dynamic PTR synthesis for an unsigned reverse zone (F11, D-0057).
type AutoPTRConfig struct {
	Enabled   bool   `json:"enabled,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	Suffix    string `json:"suffix,omitempty"`
	Separator string `json:"separator,omitempty"`
	TTL       uint32 `json:"ttl,omitempty"`
}

// ZoneData is the synchronized JSON payload stored in a KindZone item (Value.Data).
// Legacy zones whose value is "{}" decode cleanly with all fields at their zero values.
type ZoneData struct {
	QueryLogEnabled bool                 `json:"query_log_enabled,omitempty"`
	QueryLogUntil   *time.Time           `json:"query_log_until,omitempty"`
	Disabled        bool                 `json:"disabled,omitempty"`
	RRsetMeta       map[string]RRsetMeta `json:"rrset_meta,omitempty"`
	AliasOf         string               `json:"alias_of,omitempty"`
	AutoPTR         *AutoPTRConfig       `json:"auto_ptr,omitempty"`
	Template        string               `json:"template,omitempty"`
	ECSEnabled      bool                 `json:"ecs_enabled,omitempty"`
	ConfineToZone   *bool                `json:"confine_to_zone,omitempty"`
	ReportChannel   *string              `json:"report_channel,omitempty"`
	Kind            ZoneKind             `json:"kind,omitempty"`
	Transfer        *ZoneTransferConfig  `json:"transfer,omitempty"`
	CatalogMembers  []CatalogMember      `json:"catalog_members,omitempty"`
	CatalogCOO      string               `json:"catalog_coo,omitempty"`
}

// ParseZoneData decodes the JSON value of a KindZone item. Unknown fields are ignored
// for forward compatibility (D-0034).
func ParseZoneData(data json.RawMessage) ZoneData {
	if len(data) == 0 {
		return ZoneData{}
	}
	var z ZoneData
	if err := json.Unmarshal(data, &z); err != nil {
		return ZoneData{}
	}
	if !z.QueryLogEnabled {
		z.QueryLogUntil = nil
	} else if z.QueryLogUntil != nil {
		u := z.QueryLogUntil.UTC()
		z.QueryLogUntil = &u
	}
	return z
}

// EncodeZoneData encodes ZoneData as a compact JSON object suitable for Value.Data of KindZone.
func EncodeZoneData(z ZoneData) json.RawMessage {
	clean := z
	if !clean.QueryLogEnabled {
		clean.QueryLogUntil = nil
	} else if clean.QueryLogUntil != nil {
		u := clean.QueryLogUntil.UTC()
		clean.QueryLogUntil = &u
	}
	if len(clean.RRsetMeta) == 0 {
		clean.RRsetMeta = nil
	}
	if !clean.QueryLogEnabled && !clean.Disabled && clean.RRsetMeta == nil &&
		clean.AliasOf == "" && clean.AutoPTR == nil && clean.Template == "" && !clean.ECSEnabled &&
		clean.ConfineToZone == nil && clean.ReportChannel == nil &&
		clean.Kind == "" && clean.Transfer == nil && len(clean.CatalogMembers) == 0 && clean.CatalogCOO == "" {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(b)
}

// zoneHead is what the item of a zone has besides its sets. All fields are comparable with ==.
type zoneHead struct {
	version, newest, floor, created Version
	queryLogEnabled                 bool
	hasQueryLogUntil                bool
	queryLogUntilNano               int64
	disabled                        bool
	ecsEnabled                      bool
	hasConfineOverride              bool
	confineToZone                   bool
	hasReportChannelOverride        bool
	reportChannel                   string
	kind                            ZoneKind
	rawValue                        string
}

func headFromZoneData(version, newest, floor, created Version, value []byte) zoneHead {
	zd := ParseZoneData(value)
	h := zoneHead{
		version:         version,
		newest:          newest,
		floor:           floor,
		created:         created,
		queryLogEnabled: zd.QueryLogEnabled,
		disabled:        zd.Disabled,
		ecsEnabled:      zd.ECSEnabled,
		kind:            NormalizeZoneKind(zd.Kind),
		rawValue:        string(value),
	}
	if zd.ConfineToZone != nil {
		h.hasConfineOverride = true
		h.confineToZone = *zd.ConfineToZone
	}
	if zd.ReportChannel != nil {
		h.hasReportChannelOverride = true
		h.reportChannel = *zd.ReportChannel
	}
	if zd.QueryLogEnabled && zd.QueryLogUntil != nil {
		h.hasQueryLogUntil = true
		h.queryLogUntilNano = zd.QueryLogUntil.UTC().UnixNano()
	}
	return h
}

func (h zoneHead) queryLogAt(now time.Time) (enabled bool, until *time.Time) {
	if !h.queryLogEnabled {
		return false, nil
	}
	if h.hasQueryLogUntil {
		u := time.Unix(0, h.queryLogUntilNano).UTC()
		if !now.Before(u) {
			return false, nil
		}
		return true, &u
	}
	return true, nil
}

func loadHead(t *txn, zone Key) (h zoneHead, err error) {
	var version, newest, floor, created Version
	var value []byte
	_, err = t.get("SELECT version, newest, floor, created, value FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		zone.itemArgs(), &version, &newest, &floor, &created, &value)
	if err != nil {
		return zoneHead{}, err
	}
	return headFromZoneData(version, newest, floor, created, value), nil
}

// renewHead gives to a zone the versions and zone metadata that the batch left in its item.
func (z *renewedZone) renewHead(r *row) {
	head := headFromZoneData(r.version, r.newest, r.floor, r.created, r.value)
	if z.after == z.before {
		if z.before.head == head {
			return
		}
		after := *z.before
		z.after = &after
	}
	z.after.head = head
}

// ZoneInfo is a zone as the answers have it. It never changes.
type ZoneInfo struct {
	Zone dns.Name
	// Version and Newest are the ones of Item.
	Version, Newest Version
	// Floor is the version of the last deletion of the zone, or of the creation after it; zero if it was never
	// deleted. What was made before it, or later on a creation before it, was of another zone with the same name: see
	// Change.Created.
	Floor Version
	// Sets is how many sets of records the zone has, and Inactive how many of them are not in the answers.
	Sets, Inactive int
	DNSSEC         DNSSECState
	// QueryLogEnabled and QueryLogUntil reflect the effective synchronized per-zone query logging
	// state at the time ZoneInfo was read (automatically expiring once now >= QueryLogUntil).
	QueryLogEnabled bool
	QueryLogUntil   *time.Time
	// ECSEnabled reports whether EDNS Client Subnet (RFC 7871, D-0060) is opted in for this zone.
	ECSEnabled bool
	// ConfineToZone is the optional per-zone override for local zone isolation (F16, D-0063).
	// Nil inherits the server's global dns.confine_to_zone setting.
	ConfineToZone *bool
	// ReportChannel is the optional per-zone override for RFC 9567 DNS Error Reporting (F16, D-0063).
	// Nil inherits dns.report_channel; empty string explicitly disables it for this zone.
	ReportChannel *string
	// Kind is primary, secondary, catalog, or secondary_catalog (specs/019, D-0062).
	Kind ZoneKind
	// Serial is the strictly monotonic SOA serial (primary/catalog) or local transferred serial (secondary).
	Serial uint32
	// Transfer holds the synchronized transfer/secondary/catalog configuration (nil if default/none).
	Transfer *ZoneTransferConfig
	// CatalogMembers and CatalogCOO hold RFC 9432 v2 Producer metadata when Kind == ZoneKindCatalog.
	CatalogMembers []CatalogMember
	CatalogCOO     string

	copy *zoneCopy
}

func (c *zoneCopy) info(zone dns.Name, now time.Time) ZoneInfo {
	qlEnabled, qlUntil := c.head.queryLogAt(now)
	zd := ParseZoneData([]byte(c.head.rawValue))
	serial := c.serial
	if serial == 0 && !c.head.kind.IsSecondary() {
		serial = c.head.newest.Serial()
	}
	dnssecState := c.dnssec.State
	if dnssecState == "" {
		dnssecState = DNSSECUnsigned
	}
	i := ZoneInfo{
		Zone:            zone,
		Version:         c.head.version,
		Newest:          c.head.newest,
		Floor:           c.head.floor,
		DNSSEC:          dnssecState,
		QueryLogEnabled: qlEnabled,
		QueryLogUntil:   qlUntil,
		ECSEnabled:      c.head.ecsEnabled,
		ConfineToZone:   zd.ConfineToZone,
		ReportChannel:   zd.ReportChannel,
		Kind:            NormalizeZoneKind(c.head.kind),
		Serial:          serial,
		Transfer:        zd.Transfer,
		CatalogMembers:  zd.CatalogMembers,
		CatalogCOO:      zd.CatalogCOO,
		copy:            c,
	}
	for j := range c.marked {
		if !c.marked[j].active {
			i.Inactive++
		}
	}
	if c.isView {
		i.Sets = len(c.ownSets) + i.Inactive
	} else if c.zone != nil {
		i.Sets = c.zone.NumSets() + i.Inactive
	}
	return i
}

// ZoneInfo returns a zone, and whether it exists. It does not read the database.
func (s *Store) ZoneInfo(zone Key) (ZoneInfo, bool) {
	c := s.copies.Load().zones[zone.normalized()]
	if c == nil {
		return ZoneInfo{}, false
	}
	return c.info(zone.Zone.Lower(), s.now()), true
}

// ZoneQueryLogActive reports whether synchronized per-zone query logging is currently active
// for the given zone in the default view, without reading the database.
func (s *Store) ZoneQueryLogActive(zone dns.Name) bool {
	c := s.copies.Load().zones[ZoneKey(zone)]
	if c == nil {
		return false
	}
	enabled, _ := c.head.queryLogAt(s.now())
	return enabled
}

// ZoneInfos returns the zones of the default view, in the canonical order of their names. It does not read the
// database.
func (s *Store) ZoneInfos() []ZoneInfo {
	now := s.now()
	var out []ZoneInfo
	for k, c := range s.copies.Load().zones {
		if k.View == "" {
			out = append(out, c.info(k.Zone, now))
		}
	}
	slices.SortFunc(out, func(a, b ZoneInfo) int { return a.Zone.Compare(b.Zone) })
	return out
}

// Challenges goes through the names that have TXT records of an ACME challenge, in order, with the version of each
// set.
func (i *ZoneInfo) Challenges() iter.Seq2[dns.Name, Version] {
	return func(yield func(dns.Name, Version) bool) {
		for _, m := range i.copy.marked {
			if m.IsChallenge() && !yield(m.Name, m.version) {
				return
			}
		}
	}
}

// SetsAfter goes through the sets of the zone that come after one, which does not have to exist, and says whether each
// one is in the answers. The zero value comes before all of them.
func (i *ZoneInfo) SetsAfter(after SetID) iter.Seq2[SetID, bool] {
	zone, marked := i.copy.zone, i.copy.marked
	isView, ownSets := i.copy.isView, i.copy.ownSets
	return func(yield func(SetID, bool) bool) {
		m, found := slices.BinarySearchFunc(marked, after, func(m markedSet, id SetID) int { return m.compare(id) })
		if found {
			m++
		}
		// inactive goes through the ones that are not in the zone, up to a set of it.
		inactive := func(until *SetID) bool {
			for ; m < len(marked) && (until == nil || marked[m].compare(*until) < 0); m++ {
				if !marked[m].active && !yield(marked[m].SetID, false) {
					return false
				}
			}
			return true
		}
		if isView {
			start, found := slices.BinarySearchFunc(ownSets, after, func(a, b SetID) int { return a.compare(b) })
			if found {
				start++
			}
			for _, id := range ownSets[start:] {
				if !inactive(&id) || !yield(id, true) {
					return
				}
			}
			inactive(nil)
			return
		}
		names := zone.NumNames()
		for n := sort.Search(names, func(n int) bool { return zone.NameAt(n).Name.Compare(after.Name) >= 0 }); n < names; n++ {
			name := zone.NameAt(n)
			for j := range name.NumSets() {
				set := name.Set(j)
				id := SetID{set.Name.Lower(), set.Type}
				if id.compare(after) <= 0 {
					continue
				}
				if !inactive(&id) || !yield(id, true) {
					return
				}
			}
		}
		inactive(nil)
	}
}

// SetDetails is a set of records with what is around it.
type SetDetails struct {
	Item
	// Author made the last change of the set. It is empty when that batch is no longer in the history.
	Author string
	// Superseded: the set lost to others of its name (D-0017), which are SupersededBy. One that is not active without
	// this has Value.Rejected.
	Superseded   bool
	SupersededBy []dns.Type
	// Supersedes are the types of the sets of the name that would be active again without this one.
	Supersedes []dns.Type
}

// maxOthers is how many sets that nobody asked for are read before looking for the next one by its key, which takes as
// long as reading some of them.
const maxOthers = 8

// errEnough ends the reading of rows before their end.
var errEnough = errors.New("no more rows are needed")

// SetDetails reads sets of a zone, given in order, all from the same state of the database. The ones that do not exist
// are left out. It ends with the one that takes the values past size bytes, and read says how many of the sets it
// looked for.
func (s *Store) SetDetails(ctx context.Context, zone Key, sets []SetID, size int) (out []SetDetails, read int, err error) {
	zone = zone.normalized()
	disputed := map[dns.Name]struct{}{} // the names with sets that lost to others
	if c := s.copies.Load().zones[zone]; c != nil {
		for _, m := range c.marked {
			if !m.active {
				disputed[m.Name] = struct{}{}
			}
		}
	}
	err = s.view(ctx, func(t *txn) error {
		newest, exists, err := activeZoneNewest(t, zone)
		if err != nil || !exists {
			read = len(sets)
			return err
		}
		others := 0 // since the last one asked for
		row := func(scan func(...any) error) error {
			d := SetDetails{Item: Item{Key: Key{Kind: KindRRset, Zone: zone.Zone, View: zone.View}}}
			var value, author []byte
			if err := scan(nameColumn{&d.Key.Name}, &d.Key.Type, &d.Version, &value, &d.Active, &author); err != nil {
				return t.fail(err)
			}
			id := SetID{d.Key.Name, d.Key.Type}
			for read < len(sets) && sets[read].compare(id) < 0 {
				read++ // it does not exist
			}
			switch {
			case read == len(sets) || size < 0:
				return errEnough
			case sets[read].compare(id) > 0:
				if others++; others > maxOthers {
					return errEnough
				}
				return nil
			}
			read, others, size = read+1, 0, size-len(value)
			var err error
			if d.Value, err = s.decode(d.Key, value); err != nil {
				return err
			}
			if d.Key.Type == dns.TypeSOA {
				serial := newest.Serial()
				if ls, ok, lerr := loadLocalSerial(t, zone.Zone.Lower()); lerr == nil && ok {
					serial = ls
				}
				d.Value = s.withSerial(d.Key, d.Value, serial)
			}
			d.Author = string(author)
			out = append(out, d)
			return nil
		}
		for read < len(sets) && size >= 0 {
			others = 0
			from := Key{Zone: zone.Zone, View: zone.View, Name: sets[read].Name.Lower(), Type: sets[read].Type}
			err := t.each("SELECT r.name, r.type, r.version, r.value, r.active, b.author FROM rrset AS r LEFT JOIN batch AS b ON b.version = r.version "+
				"WHERE r.zone = ? AND r.view = ? AND (r.name, r.type) >= (?, ?) AND r.value IS NOT NULL ORDER BY r.name, r.type", from.rrsetArgs(), row)
			if err == nil {
				read = len(sets) // there are no more
			} else if !errors.Is(err, errEnough) {
				return err
			}
		}
		a := s.newApplier(t, Version{})
		for i := range out {
			d := &out[i]
			if _, ok := disputed[d.Key.Name]; ok || !d.Active { // nearly no name of a zone is
				states, err := a.setsOf(d.Key)
				if err != nil {
					return err
				}
				d.SupersededBy, d.Supersedes = around(d.Key, d.Active, states)
			}
			d.Superseded = !d.Active
			d.Active = d.Active && d.Value.Rejected == nil
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, read, nil
}

// around returns the sets of a name that took the place of one, and the ones that it keeps out.
func around(k Key, active bool, states []setState) (by, over []dns.Type) {
	others := slices.DeleteFunc(slices.Clone(states), func(set setState) bool { return set.key == k })
	cname, rest := newestOf(others)
	for _, set := range others {
		switch {
		case !active && set.active:
			by = append(by, set.key.Type)
		case active && !set.active && wins(set.key, cname, rest):
			over = append(over, set.key.Type)
		}
	}
	return by, over
}

// size returns how many bytes the value has, with some more for each record.
func (v Value) size() (n int) {
	if v.Raw == nil {
		return len(v.Data)
	}
	for _, d := range v.Raw.Data {
		n += 16 + len(d)
	}
	return n
}
