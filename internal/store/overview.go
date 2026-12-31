package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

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

// RRsetMeta stores optional synchronized metadata for one RRset in a zone (D-0008, D-0057, D-0069, D-0074).
type RRsetMeta struct {
	Disabled             bool       `json:"disabled,omitempty"`
	Comment              string     `json:"comment,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	AutoHints            bool       `json:"auto_hints,omitempty"`
	Weights              []uint32   `json:"weights,omitempty"`
	OverrideGroups       bool       `json:"override_groups,omitempty"`
	AutoCertificate      bool       `json:"auto_certificate,omitempty"`
	CertificateKeyID     string     `json:"certificate_key_id,omitempty"`
	CertificateProfile   string     `json:"certificate_profile,omitempty"`
	CertificateExtraSANs []string   `json:"certificate_extra_sans,omitempty"`
}

// IsZero reports whether m carries no persisted F10/F11/F18/F23 metadata.
func (m RRsetMeta) IsZero() bool {
	return !m.Disabled && m.Comment == "" && m.ExpiresAt == nil && !m.AutoHints && len(m.Weights) == 0 && !m.OverrideGroups &&
		!m.AutoCertificate && m.CertificateKeyID == "" && m.CertificateProfile == "" && len(m.CertificateExtraSANs) == 0
}

// ParseRRsetMeta decodes the JSON value of KindRRset metadata. Unknown fields are ignored
// for forward compatibility (D-0034).
func ParseRRsetMeta(data []byte) RRsetMeta {
	if len(data) == 0 {
		return RRsetMeta{}
	}
	var m RRsetMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return RRsetMeta{}
	}
	if m.ExpiresAt != nil {
		u := m.ExpiresAt.UTC()
		m.ExpiresAt = &u
	}
	if len(m.Weights) == 0 {
		m.Weights = nil
	}
	if len(m.CertificateExtraSANs) == 0 {
		m.CertificateExtraSANs = nil
	}
	return m
}

// EncodeRRsetMeta encodes m as a compact JSON object, returning nil when m is zero.
func EncodeRRsetMeta(m RRsetMeta) json.RawMessage {
	clean := cloneRRsetMeta(m)
	if len(clean.Weights) == 0 {
		clean.Weights = nil
	}
	if len(clean.CertificateExtraSANs) == 0 {
		clean.CertificateExtraSANs = nil
	}
	if clean.IsZero() {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return nil
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// EqualRRsetMeta reports whether two optional RRsetMeta pointers carry identical metadata.
func EqualRRsetMeta(a, b *RRsetMeta) bool {
	var ma, mb RRsetMeta
	if a != nil {
		ma = *a
	}
	if b != nil {
		mb = *b
	}
	if ma.Disabled != mb.Disabled || ma.Comment != mb.Comment || ma.AutoHints != mb.AutoHints || ma.OverrideGroups != mb.OverrideGroups ||
		ma.AutoCertificate != mb.AutoCertificate || ma.CertificateKeyID != mb.CertificateKeyID || ma.CertificateProfile != mb.CertificateProfile {
		return false
	}
	if (ma.ExpiresAt == nil) != (mb.ExpiresAt == nil) {
		return false
	}
	if ma.ExpiresAt != nil && !ma.ExpiresAt.Equal(*mb.ExpiresAt) {
		return false
	}
	return slices.Equal(ma.Weights, mb.Weights) && slices.Equal(ma.CertificateExtraSANs, mb.CertificateExtraSANs)
}

// compactMetaJSON validates and compacts raw RRset metadata JSON (preserving unknown fields
// from newer versions per D-0034, as well as "{}" explicit-clear markers).
func compactMetaJSON(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if !utf8.Valid(raw) || !json.Valid(raw) || len(trimmed) == 0 || trimmed[0] != '{' {
		return "", ErrData
	}
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		return "", err
	}
	return out.String(), nil
}

// mergeRRsetMetaJSON updates the known F10/F11 fields of existing RRset metadata JSON while
// preserving any unknown fields from newer versions (D-0034). Returns nil when empty.
func mergeRRsetMetaJSON(existing string, m RRsetMeta) (json.RawMessage, error) {
	clean := cloneRRsetMeta(m)
	if len(clean.Weights) == 0 {
		clean.Weights = nil
	}
	if len(clean.CertificateExtraSANs) == 0 {
		clean.CertificateExtraSANs = nil
	}
	if existing == "" || existing == "{}" {
		return EncodeRRsetMeta(clean), nil
	}
	obj := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(existing), &obj); err != nil {
		return nil, fmt.Errorf("decode rrset metadata: %w", ErrCorrupt)
	}
	hasUnknown := false
	for k := range obj {
		switch k {
		case "disabled", "comment", "expires_at", "auto_hints", "weights", "override_groups",
			"auto_certificate", "certificate_key_id", "certificate_profile", "certificate_extra_sans":
		default:
			hasUnknown = true
		}
	}
	if !hasUnknown {
		return EncodeRRsetMeta(clean), nil
	}
	if clean.Disabled {
		obj["disabled"] = json.RawMessage("true")
	} else {
		delete(obj, "disabled")
	}
	if clean.Comment != "" {
		b, err := json.Marshal(clean.Comment)
		if err != nil {
			return nil, err
		}
		obj["comment"] = b
	} else {
		delete(obj, "comment")
	}
	if clean.ExpiresAt != nil {
		b, err := json.Marshal(clean.ExpiresAt.UTC())
		if err != nil {
			return nil, err
		}
		obj["expires_at"] = b
	} else {
		delete(obj, "expires_at")
	}
	if clean.AutoHints {
		obj["auto_hints"] = json.RawMessage("true")
	} else {
		delete(obj, "auto_hints")
	}
	if len(clean.Weights) > 0 {
		b, err := json.Marshal(clean.Weights)
		if err != nil {
			return nil, err
		}
		obj["weights"] = b
	} else {
		delete(obj, "weights")
	}
	if clean.OverrideGroups {
		obj["override_groups"] = json.RawMessage("true")
	} else {
		delete(obj, "override_groups")
	}
	if clean.AutoCertificate {
		obj["auto_certificate"] = json.RawMessage("true")
	} else {
		delete(obj, "auto_certificate")
	}
	if clean.CertificateKeyID != "" {
		b, err := json.Marshal(clean.CertificateKeyID)
		if err != nil {
			return nil, err
		}
		obj["certificate_key_id"] = b
	} else {
		delete(obj, "certificate_key_id")
	}
	if clean.CertificateProfile != "" {
		b, err := json.Marshal(clean.CertificateProfile)
		if err != nil {
			return nil, err
		}
		obj["certificate_profile"] = b
	} else {
		delete(obj, "certificate_profile")
	}
	if len(clean.CertificateExtraSANs) > 0 {
		b, err := json.Marshal(clean.CertificateExtraSANs)
		if err != nil {
			return nil, err
		}
		obj["certificate_extra_sans"] = b
	} else {
		delete(obj, "certificate_extra_sans")
	}
	if len(obj) == 0 {
		return nil, nil
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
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
	RecordGroups    []string             `json:"record_groups,omitempty"`
	TenantID        string               `json:"tenant_id,omitempty"`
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
	if len(clean.RecordGroups) == 0 {
		clean.RecordGroups = nil
	}
	if !clean.QueryLogEnabled && !clean.Disabled && clean.RRsetMeta == nil &&
		clean.AliasOf == "" && clean.AutoPTR == nil && clean.Template == "" && !clean.ECSEnabled &&
		clean.ConfineToZone == nil && clean.ReportChannel == nil &&
		clean.Kind == "" && clean.Transfer == nil && len(clean.CatalogMembers) == 0 && clean.CatalogCOO == "" &&
		len(clean.RecordGroups) == 0 && clean.TenantID == "" {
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
	ownerCatalog                    string
	catalogUID                      string
	tenantID                        string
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
		tenantID:        zd.TenantID,
		rawValue:        string(value),
	}
	if zd.Transfer != nil {
		h.ownerCatalog = zd.Transfer.OwnerCatalog
		h.catalogUID = zd.Transfer.CatalogUID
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
	// Disabled, AliasOf, Template, AutoPTR, RecordGroups, GroupWarnings, GenerateWarnings, and TenantID hold F10/F11/F18/F19/F21 synchronized zone metadata.
	Disabled                 bool
	AliasOf                  string
	Template                 string
	AutoPTR                  *AutoPTRConfig
	RecordGroups             []string
	GroupWarnings            []dns.CompositionWarning
	GenerateWarnings         []GenerateWarning
	GenerateRulesCount       int
	PairedGenerateRulesCount int
	TenantID                 string

	copy *zoneCopy
}

func cloneAutoPTRConfig(c *AutoPTRConfig) *AutoPTRConfig {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func cloneRRsetMeta(m RRsetMeta) RRsetMeta {
	if m.ExpiresAt != nil {
		t := m.ExpiresAt.UTC()
		m.ExpiresAt = &t
	}
	if len(m.Weights) > 0 {
		m.Weights = slices.Clone(m.Weights)
	}
	if len(m.CertificateExtraSANs) > 0 {
		m.CertificateExtraSANs = slices.Clone(m.CertificateExtraSANs)
	}
	return m
}

func (c *zoneCopy) info(copies *zoneCopies, zk Key, now time.Time) ZoneInfo {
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
	pairedCount := 0
	if copies != nil && copies.generate != nil {
		pairedCount = copies.generate[zoneViewID{zone: zk.Zone.Lower(), view: zk.View}].PairedCount()
	}
	i := ZoneInfo{
		Zone:                     zk.Zone.Lower(),
		Version:                  c.head.version,
		Newest:                   c.head.newest,
		Floor:                    c.head.floor,
		DNSSEC:                   dnssecState,
		QueryLogEnabled:          qlEnabled,
		QueryLogUntil:            qlUntil,
		ECSEnabled:               c.head.ecsEnabled,
		ConfineToZone:            zd.ConfineToZone,
		ReportChannel:            zd.ReportChannel,
		Kind:                     NormalizeZoneKind(c.head.kind),
		Serial:                   serial,
		Transfer:                 zd.Transfer,
		CatalogMembers:           zd.CatalogMembers,
		CatalogCOO:               zd.CatalogCOO,
		Disabled:                 c.head.disabled,
		AliasOf:                  zd.AliasOf,
		Template:                 zd.Template,
		AutoPTR:                  cloneAutoPTRConfig(zd.AutoPTR),
		RecordGroups:             slices.Clone(c.recordGroups),
		GroupWarnings:            slices.Clone(c.groupWarnings),
		GenerateWarnings:         zoneGenerateWarnings(copies, zk, c, dns.DefaultGenerateMaxExpand),
		GenerateRulesCount:       len(c.ownGenerate),
		PairedGenerateRulesCount: pairedCount,
		TenantID:                 zd.TenantID,
		copy:                     c,
	}
	i.Sets, i.Inactive = c.ownRRsetCounts()
	return i
}

// ownRRsetCounts returns the total own RRsets (active + disabled + inactive) and inactive count
// stored directly in this zone or named view (never counting inherited records).
func (c *zoneCopy) ownRRsetCounts() (sets, inactive int) {
	for j := range c.marked {
		if !c.marked[j].active {
			inactive++
		}
	}
	switch {
	case c.isView || c.hasOwnSets:
		sets = len(c.ownSets) + len(c.disabled) + inactive
	case c.zone != nil:
		sets = c.zone.NumSets() + len(c.disabled) + inactive
	default:
		sets = inactive
	}
	return sets, inactive
}

// ZoneViewRRsetCount returns the number of direct own RRsets stored in zoneKey (either a
// named view or a default zone), without reading the database and without counting inherited
// records from the default view, Record Groups, or templates (specs/022 §1.B, D-0070).
func (s *Store) ZoneViewRRsetCount(zoneKey Key) int {
	zoneKey = zoneKey.normalized()
	if zoneKey.Kind != KindZone {
		return 0
	}
	c := s.copies.Load()
	if c == nil {
		return 0
	}
	if zoneKey.View != "" {
		def := c.zones[ZoneKey(zoneKey.Zone)]
		if def == nil || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
			return 0
		}
	}
	zc := c.zones[zoneKey]
	if zc == nil {
		return 0
	}
	sets, _ := zc.ownRRsetCounts()
	return sets
}

// TenantResourceCounts returns the in-memory counts of default zones, direct RRsets (across
// the tenant's default zones, their named views, and the tenant's Record Groups), and Record
// Groups belonging to tenantSlug in O(Z + G) without querying SQLite (specs/022 §2, D-0070).
func (s *Store) TenantResourceCounts(tenantSlug string) (zones, rrsets, groups int) {
	if tenantSlug == "" {
		return 0, 0, 0
	}
	c := s.copies.Load()
	if c == nil {
		return 0, 0, 0
	}
	for k, zc := range c.zones {
		if k.View == "" {
			if zc.head.tenantID != tenantSlug {
				continue
			}
			zones++
			sets, _ := zc.ownRRsetCounts()
			rrsets += sets
			continue
		}
		def := c.zones[ZoneKey(k.Zone)]
		if def == nil || def.head.tenantID != tenantSlug || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
			continue
		}
		sets, _ := zc.ownRRsetCounts()
		rrsets += sets
	}
	for _, g := range c.groups {
		if g.data.TenantID == tenantSlug {
			groups++
			rrsets += g.totalSets
		}
	}
	return zones, rrsets, groups
}

// ZoneInfo returns a zone, and whether it exists. It does not read the database.
func (s *Store) ZoneInfo(zone Key) (ZoneInfo, bool) {
	copies := s.copies.Load()
	zk := zone.normalized()
	c := copies.zones[zk]
	if c == nil {
		return ZoneInfo{}, false
	}
	return c.info(copies, zk, s.now()), true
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
	copies := s.copies.Load()
	var out []ZoneInfo
	for k, c := range copies.zones {
		if k.View == "" {
			out = append(out, c.info(copies, k, now))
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
// one is in the answers (or stored active while disabled via F10 metadata). The zero value comes before all of them.
func (i *ZoneInfo) SetsAfter(after SetID) iter.Seq2[SetID, bool] {
	zone, marked, disabled := i.copy.zone, i.copy.marked, i.copy.disabled
	useOwnSets, ownSets := i.copy.isView || i.copy.hasOwnSets, i.copy.ownSets
	return func(yield func(SetID, bool) bool) {
		m, found := slices.BinarySearchFunc(marked, after, func(m markedSet, id SetID) int { return m.compare(id) })
		if found {
			m++
		}
		d, dFound := slices.BinarySearchFunc(disabled, after, func(a, b SetID) int { return a.compare(b) })
		if dFound {
			d++
		}
		// side goes through disabled active sets (active=true) and inactive marked sets (active=false)
		// in canonical SetID order up to until.
		side := func(until *SetID) bool {
			for {
				for m < len(marked) && marked[m].active {
					m++
				}
				hasM := m < len(marked) && (until == nil || marked[m].compare(*until) < 0)
				hasD := d < len(disabled) && (until == nil || disabled[d].compare(*until) < 0)
				switch {
				case !hasM && !hasD:
					return true
				case hasD && (!hasM || disabled[d].compare(marked[m].SetID) <= 0):
					id := disabled[d]
					d++
					if !yield(id, true) {
						return false
					}
				default:
					id := marked[m].SetID
					m++
					if !yield(id, false) {
						return false
					}
				}
			}
		}
		if useOwnSets {
			start, found := slices.BinarySearchFunc(ownSets, after, func(a, b SetID) int { return a.compare(b) })
			if found {
				start++
			}
			for _, id := range ownSets[start:] {
				if !side(&id) || !yield(id, true) {
					return
				}
			}
			side(nil)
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
				if !side(&id) || !yield(id, true) {
					return
				}
			}
		}
		side(nil)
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
	// Meta holds optional synchronized F10/F11 metadata (disabled, comment, expires_at, auto_hints, weights).
	Meta RRsetMeta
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
		newest, zoneVal, exists, err := activeZoneState(t, zone)
		if err != nil || !exists {
			read = len(sets)
			return err
		}
		if zone.View == "" && NormalizeZoneKind(ParseZoneData(zoneVal).Kind).IsSecondary() {
			return s.secondarySetDetails(t, zone, newest, sets, size, &out, &read)
		}
		var legacyMeta map[string]RRsetMeta
		if zone.View == "" && bytes.Contains(zoneVal, []byte(`"rrset_meta"`)) {
			legacyMeta = ParseZoneData(zoneVal).RRsetMeta
		}
		others := 0 // since the last one asked for
		row := func(scan func(...any) error) error {
			d := SetDetails{Item: Item{Key: Key{Kind: KindRRset, Zone: zone.Zone, View: zone.View}}}
			var value, author []byte
			var metaStr string
			if err := scan(nameColumn{&d.Key.Name}, &d.Key.Type, &d.Version, &value, &metaStr, &d.Active, &author); err != nil {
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
			read, others, size = read+1, 0, size-len(value)-len(metaStr)
			var err error
			if d.Value, err = s.decodeWithMeta(d.Key, value, metaStr); err != nil {
				return err
			}
			applyLegacyRRsetMeta(&d.Value, d.Key, metaStr, legacyMeta)
			if d.Key.Type == dns.TypeSOA {
				serial := newest.Serial()
				if zone.View == "" {
					ls, ok, lerr := loadLocalSerial(t, zone.Zone.Lower())
					if lerr != nil {
						return lerr
					}
					if ok && dns.SerialGreater(ls, serial) {
						serial = ls
					}
				}
				d.Value = s.withSerial(d.Key, d.Value, serial)
			}
			d.Author = string(author)
			if d.Value.Meta != nil && !d.Value.Meta.IsZero() {
				d.Meta = cloneRRsetMeta(*d.Value.Meta)
			}
			out = append(out, d)
			return nil
		}
		metaExpr := "r.meta"
		if !s.hasRRsetMeta {
			metaExpr = "''"
		}
		for read < len(sets) && size >= 0 {
			others = 0
			from := Key{Zone: zone.Zone, View: zone.View, Name: sets[read].Name.Lower(), Type: sets[read].Type}
			err := t.each("SELECT r.name, r.type, r.version, r.value, "+metaExpr+", r.active, b.author FROM rrset AS r LEFT JOIN batch AS b ON b.version = r.version "+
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

func (s *Store) secondarySetDetails(t *txn, zone Key, newest Version, sets []SetID, size int, out *[]SetDetails, read *int) error {
	if len(sets) == 0 {
		return nil
	}
	ok, err := hasTable(t, "local_secondary_rrset")
	if err != nil || !ok {
		*read = len(sets)
		return err
	}
	ver := newest
	if st, found, serr := loadLocalSecondaryState(t, zone.Zone); serr != nil {
		return serr
	} else if found && !st.LastRefresh.IsZero() {
		ver = Version{
			Time:    milliseconds(st.LastRefresh),
			Counter: uint16(st.Serial & 0xffff),
			Server:  s.ServerID(),
		}
	}
	zk := nameKey(zone.Zone)
	for *read < len(sets) && size >= 0 {
		id := sets[*read]
		*read++
		owner := id.Name.Lower()
		var ttl uint64
		var rdataJSON []byte
		exists, err := t.get(`
			SELECT ttl, rdata FROM local_secondary_rrset
			WHERE zone = ? AND owner = ? AND rrtype = ? AND covered_type = 0
		`, []any{zk, []byte(owner.String()), int64(id.Type)}, &ttl, &rdataJSON)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		var rdata [][]byte
		if err := json.Unmarshal(rdataJSON, &rdata); err != nil {
			return fmt.Errorf("%w: decode secondary rrset %s %s: %w", ErrCorrupt, owner, id.Type, err)
		}
		raw := &RawRRset{TTL: uint32(ttl & 0x7fffffff), Data: rdata}
		val := Value{Raw: raw}
		if rrs, rerr := dns.NewRRset(owner, id.Type, raw.TTL, rdata); rerr == nil {
			val.RRset = &rrs
		}
		size -= max(1, val.size())
		*out = append(*out, SetDetails{
			Item: Item{
				Key:     Key{Kind: KindRRset, Zone: zone.Zone, Name: owner, Type: id.Type},
				Version: ver,
				Value:   val,
				Active:  true,
			},
		})
	}
	return nil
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
		n = len(v.Data)
		if v.Meta != nil && !v.Meta.IsZero() {
			n += len(EncodeRRsetMeta(*v.Meta))
		}
		return n
	}
	for _, d := range v.Raw.Data {
		n += 16 + len(d)
	}
	if len(v.Raw.Meta) > 0 {
		n += len(v.Raw.Meta)
	} else if v.Meta != nil && !v.Meta.IsZero() {
		n += len(EncodeRRsetMeta(*v.Meta))
	}
	return n
}
