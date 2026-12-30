package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// MaxRecordGroupDescriptionLen is the maximum byte length of a Record Group description (specs/021 §1).
const MaxRecordGroupDescriptionLen = 500

// RecordGroupData is the synchronized JSON payload stored in a KindRecordGroup item (specs/021 §1, D-0069).
type RecordGroupData struct {
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	AllowApexNS bool   `json:"allow_apex_ns,omitempty"`
	TenantID    string `json:"tenant_id,omitempty"`
}

// ParseRecordGroupData decodes the JSON object value of a KindRecordGroup item.
// Non-object payloads return zero value; unknown fields are ignored for forward compatibility (D-0034).
func ParseRecordGroupData(data json.RawMessage) RecordGroupData {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(data) {
		return RecordGroupData{}
	}
	var d RecordGroupData
	if err := json.Unmarshal(data, &d); err != nil {
		return RecordGroupData{}
	}
	return d
}

func encodeCompactNoEscape(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// mergeRecordGroupDataJSON updates known RecordGroupData fields while preserving any unknown
// top-level JSON fields stored by newer versions (D-0034).
func mergeRecordGroupDataJSON(raw []byte, cur RecordGroupData) (json.RawMessage, error) {
	if err := ValidateRecordGroupData(cur); err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if trimmed := bytes.TrimLeft(raw, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("decode record group metadata: %w", ErrCorrupt)
		}
	}
	if obj == nil {
		obj = make(map[string]json.RawMessage, 3)
	}
	if cur.Description != "" {
		b, err := encodeCompactNoEscape(cur.Description)
		if err != nil {
			return nil, err
		}
		obj["description"] = b
	} else {
		delete(obj, "description")
	}
	if cur.Disabled {
		obj["disabled"] = json.RawMessage("true")
	} else {
		delete(obj, "disabled")
	}
	if cur.AllowApexNS {
		obj["allow_apex_ns"] = json.RawMessage("true")
	} else {
		delete(obj, "allow_apex_ns")
	}
	if cur.TenantID != "" {
		b, err := encodeCompactNoEscape(cur.TenantID)
		if err != nil {
			return nil, err
		}
		obj["tenant_id"] = b
	} else {
		delete(obj, "tenant_id")
	}
	if len(obj) == 0 {
		return json.RawMessage(`{}`), nil
	}
	return encodeCompactNoEscape(obj)
}

// mergeGroupRRsetDataJSON encodes ttl, records, and known GroupRRsetMeta fields while preserving
// any unknown top-level and unknown meta JSON fields from existing raw bytes (D-0034).
func mergeGroupRRsetDataJSON(raw []byte, ttl uint32, records []string, meta GroupRRsetMeta) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if trimmed := bytes.TrimLeft(raw, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, fmt.Errorf("decode group rrset payload: %w", ErrCorrupt)
		}
	}
	if obj == nil {
		obj = make(map[string]json.RawMessage, 3)
	}
	ttlJSON, err := encodeCompactNoEscape(ttl)
	if err != nil {
		return nil, err
	}
	recSlice := slices.Clone(records)
	if recSlice == nil {
		recSlice = []string{}
	}
	recsJSON, err := encodeCompactNoEscape(recSlice)
	if err != nil {
		return nil, err
	}
	obj["ttl"] = ttlJSON
	obj["records"] = recsJSON

	var metaObj map[string]json.RawMessage
	if rawMeta, ok := obj["meta"]; ok {
		if trimmed := bytes.TrimLeft(rawMeta, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
			_ = json.Unmarshal(rawMeta, &metaObj)
		}
	}
	if metaObj == nil {
		metaObj = make(map[string]json.RawMessage)
	}
	cleanMeta := cloneGroupRRsetMeta(meta)
	knownMetaBytes, err := encodeCompactNoEscape(cleanMeta)
	if err != nil {
		return nil, err
	}
	var knownMeta map[string]json.RawMessage
	if err := json.Unmarshal(knownMetaBytes, &knownMeta); err != nil {
		return nil, err
	}
	for _, field := range []string{"merge", "disabled", "comment", "expires_at", "auto_hints", "weights"} {
		if val, ok := knownMeta[field]; ok {
			metaObj[field] = val
		} else {
			delete(metaObj, field)
		}
	}
	if len(metaObj) == 0 {
		delete(obj, "meta")
	} else {
		mBytes, err := encodeCompactNoEscape(metaObj)
		if err != nil {
			return nil, err
		}
		obj["meta"] = mBytes
	}
	return encodeCompactNoEscape(obj)
}

func filterResultByCanSeeZone(res *Result, canSee func(dns.Name) bool) {
	if canSee == nil {
		return
	}
	if len(res.Warnings) > 0 {
		filtered := make([]ZoneProblem, 0, len(res.Warnings))
		for _, w := range res.Warnings {
			if canSee(w.Zone.Zone) {
				filtered = append(filtered, w)
			}
		}
		res.Warnings = filtered
	}
	if len(res.NotSigned) > 0 {
		filtered := make([]NotSigned, 0, len(res.NotSigned))
		for _, ns := range res.NotSigned {
			if canSee(ns.Zone.Zone) {
				filtered = append(filtered, ns)
			}
		}
		res.NotSigned = filtered
	}
}

// ValidateRecordGroupData validates RecordGroupData fields on local writes (specs/021 §1, specs/022 §2).
func ValidateRecordGroupData(d RecordGroupData) error {
	if len(d.Description) > MaxRecordGroupDescriptionLen || !utf8.ValidString(d.Description) ||
		strings.IndexFunc(d.Description, unicode.IsControl) >= 0 {
		return fmt.Errorf("description must be valid UTF-8 up to %d bytes without control characters: %w", MaxRecordGroupDescriptionLen, ErrInvalidInput)
	}
	if d.TenantID != "" && !ValidTenantSlug(d.TenantID) {
		return fmt.Errorf("invalid tenant_id %q: %w", d.TenantID, ErrInvalidInput)
	}
	return nil
}

// EncodeRecordGroupData validates and encodes d as compact JSON suitable for KindRecordGroup.
func EncodeRecordGroupData(d RecordGroupData) (json.RawMessage, error) {
	if err := ValidateRecordGroupData(d); err != nil {
		return nil, err
	}
	if d.Description == "" && !d.Disabled && !d.AllowApexNS && d.TenantID == "" {
		return json.RawMessage(`{}`), nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// GroupRRsetMeta stores optional synchronized metadata for one KindGroupRRset (specs/021 §1, §3).
type GroupRRsetMeta struct {
	Merge     bool       `json:"merge,omitempty"`
	Disabled  bool       `json:"disabled,omitempty"`
	Comment   string     `json:"comment,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	AutoHints bool       `json:"auto_hints,omitempty"`
	Weights   []uint32   `json:"weights,omitempty"`
}

// IsZero reports whether m carries no persisted Record Group RRset metadata.
func (m GroupRRsetMeta) IsZero() bool {
	return !m.Merge && !m.Disabled && m.Comment == "" && m.ExpiresAt == nil && !m.AutoHints && len(m.Weights) == 0
}

func cloneGroupRRsetMeta(m GroupRRsetMeta) GroupRRsetMeta {
	if m.ExpiresAt != nil {
		t := m.ExpiresAt.UTC()
		m.ExpiresAt = &t
	}
	if len(m.Weights) > 0 {
		m.Weights = slices.Clone(m.Weights)
	} else {
		m.Weights = nil
	}
	return m
}

// GroupRRsetData is the synchronized JSON payload stored in a KindGroupRRset row (specs/021 §1).
type GroupRRsetData struct {
	TTL     uint32          `json:"ttl"`
	Records []string        `json:"records"`
	Meta    *GroupRRsetMeta `json:"meta,omitempty"`
}

// ParseGroupRRsetData decodes a KindGroupRRset JSON payload.
// Unknown fields are ignored for forward compatibility (D-0034).
func ParseGroupRRsetData(data json.RawMessage) (GroupRRsetData, error) {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(data) {
		return GroupRRsetData{}, ErrData
	}
	var d GroupRRsetData
	if err := json.Unmarshal(data, &d); err != nil {
		return GroupRRsetData{}, fmt.Errorf("%w: %w", ErrData, err)
	}
	if d.Meta != nil {
		clean := cloneGroupRRsetMeta(*d.Meta)
		if clean.IsZero() {
			d.Meta = nil
		} else {
			d.Meta = &clean
		}
	}
	return d, nil
}

// EncodeGroupRRsetData encodes d as compact JSON without HTML escaping.
func EncodeGroupRRsetData(d GroupRRsetData) (json.RawMessage, error) {
	clean := GroupRRsetData{
		TTL:     d.TTL,
		Records: slices.Clone(d.Records),
	}
	if d.Meta != nil {
		m := cloneGroupRRsetMeta(*d.Meta)
		if !m.IsZero() {
			clean.Meta = &m
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func validateGroupRRsetData(relName dns.Name, typ dns.Type, d GroupRRsetData, allowApexNS bool) error {
	in := dns.GroupRRsetInput{
		Owner:       dns.FormatGroupOwner(relName.Lower()),
		Type:        typ,
		TTL:         d.TTL,
		Records:     d.Records,
		AllowApexNS: allowApexNS,
	}
	if d.Meta != nil {
		if d.Meta.AutoHints && typ != dns.TypeSVCB && typ != dns.TypeHTTPS {
			return fmt.Errorf("auto_hints is only supported on SVCB and HTTPS records: %w", ErrInvalidInput)
		}
		in.Merge = d.Meta.Merge
		in.Disabled = d.Meta.Disabled
		in.AutoHints = d.Meta.AutoHints
		in.Weights = d.Meta.Weights
	}
	return dns.ValidateGroupRRset(in)
}

func validateRecordGroupList(groups []string) error {
	if len(groups) > dns.MaxRecordGroupsPerTarget {
		return ErrTooManyRecordGroups
	}
	seen := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if !dns.ValidRecordGroupName(g) {
			return fmt.Errorf("record group %q: %w", g, dns.ErrGroupName)
		}
		if _, dup := seen[g]; dup {
			return fmt.Errorf("record group %q: %w", g, ErrDuplicateRecordGroup)
		}
		seen[g] = struct{}{}
	}
	return nil
}

func dedupKeepOrder(groups []string) []string {
	if len(groups) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(groups))
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if !dns.ValidRecordGroupName(g) {
			continue
		}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
		if len(out) >= dns.MaxRecordGroupsPerTarget {
			break
		}
	}
	return out
}

// Layer composition helpers shared by loadZone, loadViewZone, ZoneEffectiveRRsets, and DetachRecordGroup.

func buildDirectLayer(kind dns.LayerKind, zoneName dns.Name, sets []dns.RRset, meta map[SetID]RRsetMeta, serial uint32) dns.CompositionLayer {
	layer := dns.CompositionLayer{
		Kind: kind,
		Sets: make([]dns.CompositionSet, 0, len(sets)),
	}
	for _, set := range sets {
		if set.Type == dns.TypeSOA && serial != 0 {
			set = withSOASerial(set, serial)
		}
		id := SetID{Name: set.Name.Lower(), Type: set.Type}
		cs := dns.CompositionSet{RRset: set}
		if m, ok := meta[id]; ok {
			if !isApexProtected(zoneName, set.Name, set.Type) {
				cs.Disabled = m.Disabled
			}
			cs.OverrideGroups = m.OverrideGroups
			cs.AutoHints = m.AutoHints
			cs.Weights = m.Weights
		}
		layer.Sets = append(layer.Sets, cs)
	}
	return layer
}

func buildGroupLayer(kind dns.LayerKind, g *recordGroupCopy) dns.CompositionLayer {
	layer := dns.CompositionLayer{
		Kind:      kind,
		GroupName: g.name,
		Disabled:  g.data.Disabled,
	}
	if g.data.Disabled || len(g.sets) == 0 {
		return layer
	}
	layer.Sets = make([]dns.CompositionSet, 0, len(g.sets))
	for _, gs := range g.sets {
		in := dns.GroupRRsetInput{
			Owner:       gs.relOwner,
			Type:        gs.typ,
			TTL:         gs.data.TTL,
			Records:     gs.data.Records,
			AllowApexNS: g.data.AllowApexNS,
		}
		if gs.data.Meta != nil {
			in.Merge = gs.data.Meta.Merge
			in.Disabled = gs.data.Meta.Disabled
			in.AutoHints = gs.data.Meta.AutoHints
			in.Weights = gs.data.Meta.Weights
		}
		layer.Sets = append(layer.Sets, dns.CompositionSet{Group: &in})
	}
	return layer
}

func buildTemplateLayer(zoneName dns.Name, template string, allZones map[Key]*zoneCopy) (dns.CompositionLayer, bool) {
	if template == "" || len(allZones) == 0 {
		return dns.CompositionLayer{}, false
	}
	tplName, err := dns.ParseName(template)
	if err != nil || tplName.IsRoot() || tplName.Equal(zoneName) {
		return dns.CompositionLayer{}, false
	}
	tplCopy := allZones[ZoneKey(tplName)]
	if tplCopy == nil || NormalizeZoneKind(tplCopy.head.kind) != ZoneKindPrimary || tplCopy.head.disabled || tplCopy.zone == nil {
		return dns.CompositionLayer{}, false
	}
	if hasZoneDepCycle(zoneName, tplName, allZones) {
		return dns.CompositionLayer{}, false
	}
	tplSets := zoneSetsOf(tplCopy.zone)
	layer := dns.CompositionLayer{
		Kind:           dns.LayerTemplate,
		TemplateOrigin: tplName.Lower(),
		Sets:           make([]dns.CompositionSet, 0, len(tplSets)),
	}
	for _, s := range tplSets {
		if s.Type == dns.TypeSOA || s.Type == dns.TypeZONEMD || !s.Type.Editable() {
			continue
		}
		layer.Sets = append(layer.Sets, dns.CompositionSet{RRset: s})
	}
	return layer, true
}

func buildDefaultZoneLayers(
	zoneName dns.Name,
	ownSets []dns.RRset,
	ownMeta map[SetID]RRsetMeta,
	groupNames []string,
	template string,
	allZones map[Key]*zoneCopy,
	allGroups map[string]*recordGroupCopy,
	serial uint32,
) []dns.CompositionLayer {
	layers := make([]dns.CompositionLayer, 0, 2+len(groupNames))
	layers = append(layers, buildDirectLayer(dns.LayerZoneOwn, zoneName, ownSets, ownMeta, serial))
	for _, gName := range groupNames {
		if g := allGroups[gName]; g != nil {
			layers = append(layers, buildGroupLayer(dns.LayerZoneGroup, g))
		}
	}
	if tplLayer, ok := buildTemplateLayer(zoneName, template, allZones); ok {
		layers = append(layers, tplLayer)
	}
	return layers
}

func buildNamedViewLayers(
	zoneName dns.Name,
	viewSets []dns.RRset,
	viewMeta map[SetID]RRsetMeta,
	viewGroups []string,
	zoneSets []dns.RRset,
	zoneMeta map[SetID]RRsetMeta,
	zoneGroups []string,
	template string,
	allZones map[Key]*zoneCopy,
	allGroups map[string]*recordGroupCopy,
	serial uint32,
) []dns.CompositionLayer {
	layers := make([]dns.CompositionLayer, 0, 3+len(viewGroups)+len(zoneGroups))
	layers = append(layers, buildDirectLayer(dns.LayerViewOwn, zoneName, viewSets, viewMeta, 0))
	for _, gName := range viewGroups {
		if g := allGroups[gName]; g != nil {
			layers = append(layers, buildGroupLayer(dns.LayerViewGroup, g))
		}
	}
	layers = append(layers, buildDirectLayer(dns.LayerZoneOwn, zoneName, zoneSets, zoneMeta, serial))
	for _, gName := range zoneGroups {
		if g := allGroups[gName]; g != nil {
			layers = append(layers, buildGroupLayer(dns.LayerZoneGroup, g))
		}
	}
	if tplLayer, ok := buildTemplateLayer(zoneName, template, allZones); ok {
		layers = append(layers, tplLayer)
	}
	return layers
}

func buildIsolatedViewLayers(
	zoneName dns.Name,
	viewSets []dns.RRset,
	viewMeta map[SetID]RRsetMeta,
	viewGroups []string,
	allGroups map[string]*recordGroupCopy,
) []dns.CompositionLayer {
	layers := make([]dns.CompositionLayer, 0, 1+len(viewGroups))
	layers = append(layers, buildDirectLayer(dns.LayerViewOwn, zoneName, viewSets, viewMeta, 0))
	for _, gName := range viewGroups {
		if g := allGroups[gName]; g != nil {
			layers = append(layers, buildGroupLayer(dns.LayerViewGroup, g))
		}
	}
	return layers
}

func zonesEqualIgnoringSOASerial(a, b *dns.Zone) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.NumNames() != b.NumNames() || a.NumSets() != b.NumSets() {
		return false
	}
	for i := range a.NumNames() {
		na, nb := a.NameAt(i), b.NameAt(i)
		if !na.Name.Equal(nb.Name) || na.NumSets() != nb.NumSets() {
			return false
		}
		for j := range na.NumSets() {
			sa, sb := na.Set(j), nb.Set(j)
			if sa.Type != sb.Type || sa.TTL != sb.TTL || sa.Len() != sb.Len() {
				return false
			}
			if sa.Type == dns.TypeSOA {
				sa = withSOASerial(sa, 0)
				sb = withSOASerial(sb, 0)
			}
			if !rrsetEqual(sa, sb) {
				return false
			}
		}
	}
	return true
}

func weightedPoolsEqual(a, b map[SetID]*dns.WeightedPool) bool {
	if len(a) != len(b) {
		return false
	}
	for id, pa := range a {
		if pb, ok := b[id]; !ok || !pa.Equal(pb) {
			return false
		}
	}
	return true
}

// RecordGroupInfo describes a Record Group read from the immutable in-memory snapshot (no DB read).
type RecordGroupInfo struct {
	Name        string
	Description string
	Disabled    bool
	AllowApexNS bool
	TenantID    string
	Version     Version
	Newest      Version
	Floor       Version
	Created     Version
	CreatedAt   time.Time
	UpdatedAt   time.Time
	RRsetsCount int
	Inactive    int
	ZonesCount  int
}

func (g *recordGroupCopy) info(zonesCount int) RecordGroupInfo {
	var createdAt, updatedAt time.Time
	if !g.created.IsZero() {
		createdAt = time.UnixMilli(int64(g.created.Time)).UTC() //nolint:gosec // G115: Time <= maxVersionTime
	}
	if up := newer(g.version, g.newest); !up.IsZero() {
		updatedAt = time.UnixMilli(int64(up.Time)).UTC() //nolint:gosec // G115: Time <= maxVersionTime
	}
	return RecordGroupInfo{
		Name:        g.name,
		Description: g.data.Description,
		Disabled:    g.data.Disabled,
		AllowApexNS: g.data.AllowApexNS,
		TenantID:    g.data.TenantID,
		Version:     g.version,
		Newest:      g.newest,
		Floor:       g.floor,
		Created:     g.created,
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		RRsetsCount: g.totalSets,
		Inactive:    g.inactive,
		ZonesCount:  zonesCount,
	}
}

// RecordGroup returns metadata for one Record Group without reading the database.
func (s *Store) RecordGroup(name string) (RecordGroupInfo, bool) {
	c := s.copies.Load()
	if c == nil || len(c.groups) == 0 {
		return RecordGroupInfo{}, false
	}
	g := c.groups[name]
	if g == nil {
		return RecordGroupInfo{}, false
	}
	return g.info(len(c.groupDeps[name])), true
}

// RecordGroups returns all Record Groups matching the optional case-insensitive search
// substring (on name or description), sorted alphabetically by Name. It does not read the database.
func (s *Store) RecordGroups(search string) []RecordGroupInfo {
	c := s.copies.Load()
	if c == nil || len(c.groups) == 0 {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(search))
	out := make([]RecordGroupInfo, 0, len(c.groups))
	for name, g := range c.groups {
		if q != "" && !strings.Contains(strings.ToLower(name), q) &&
			!strings.Contains(strings.ToLower(g.data.Description), q) {
			continue
		}
		out = append(out, g.info(len(c.groupDeps[name])))
	}
	slices.SortFunc(out, func(a, b RecordGroupInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// GroupZoneRef identifies a zone or named view linked to a Record Group and its 0-based precedence position.
type GroupZoneRef struct {
	Zone     dns.Name
	View     string
	Position int
}

// GroupZones returns all zones and named views currently referencing group, in canonical (Zone, View) order.
func (s *Store) GroupZones(group string) []GroupZoneRef {
	c := s.copies.Load()
	if c == nil || len(c.groupDeps[group]) == 0 {
		return nil
	}
	deps := c.groupDeps[group]
	out := make([]GroupZoneRef, 0, len(deps))
	for _, k := range deps {
		pos := -1
		if zc := c.zones[k]; zc != nil {
			pos = slices.Index(zc.recordGroups, group)
		}
		if pos < 0 {
			continue
		}
		out = append(out, GroupZoneRef{
			Zone:     k.Zone,
			View:     k.View,
			Position: pos,
		})
	}
	return out
}

// ZoneGroupWarnings returns the composition warnings currently recorded for zone (or named view),
// without reading the database.
func (s *Store) ZoneGroupWarnings(zone Key) []dns.CompositionWarning {
	c := s.copies.Load()
	if c == nil {
		return nil
	}
	zc := c.zones[zone.normalized()]
	if zc == nil || len(zc.groupWarnings) == 0 {
		return nil
	}
	return slices.Clone(zc.groupWarnings)
}

// GroupRRsetItem describes one RRset stored inside a Record Group.
type GroupRRsetItem struct {
	Group        string
	Owner        string
	RelName      dns.Name
	Type         dns.Type
	TTL          uint32
	Records      []string
	Meta         GroupRRsetMeta
	Version      Version
	Active       bool
	Superseded   bool
	SupersededBy []dns.Type
	Supersedes   []dns.Type
	Author       string
}

// GroupRRset reads one RRset from a Record Group, returning ErrNotFound if the group or RRset does not exist.
func (s *Store) GroupRRset(ctx context.Context, group, relOwner string, typ dns.Type) (GroupRRsetItem, error) {
	if !dns.ValidRecordGroupName(group) {
		return GroupRRsetItem{}, fmt.Errorf("record group %q: %w", group, dns.ErrGroupName)
	}
	relName, err := dns.ParseGroupOwner(relOwner)
	if err != nil {
		return GroupRRsetItem{}, err
	}
	if typ == 0 {
		return GroupRRsetItem{}, dns.ErrRRsetType
	}
	relLower := relName.Lower()
	var item GroupRRsetItem
	err = s.view(ctx, func(t *txn) error {
		exists, err := t.get(
			"SELECT 1 FROM item WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ? AND created <> zeroblob(16)",
			[]any{group}, new(int),
		)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("record group %q: %w", group, ErrNotFound)
		}
		var ver Version
		var val, author []byte
		var active bool
		found, err := t.get(
			`SELECT g.version, g.value, g.active, b.author
			 FROM group_rrset AS g LEFT JOIN batch AS b ON b.version = g.version
			 WHERE g.id = ? AND g.name = ? AND g.type = ? AND g.value IS NOT NULL`,
			[]any{group, nameKey(relLower), int64(typ)}, &ver, &val, &active, &author,
		)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%s: %w", GroupRRsetKey(group, relLower, typ), ErrNotFound)
		}
		gd, err := ParseGroupRRsetData(val)
		if err != nil {
			return err
		}
		item = GroupRRsetItem{
			Group:      group,
			Owner:      dns.FormatGroupOwner(relLower),
			RelName:    relLower,
			Type:       typ,
			TTL:        gd.TTL,
			Records:    gd.Records,
			Version:    ver,
			Active:     active,
			Superseded: !active,
			Author:     string(author),
		}
		if gd.Meta != nil {
			item.Meta = cloneGroupRRsetMeta(*gd.Meta)
		}
		a := s.newApplier(t, Version{})
		states, err := a.setsOf(GroupRRsetKey(group, relLower, typ))
		if err != nil {
			return err
		}
		item.SupersededBy, item.Supersedes = around(GroupRRsetKey(group, relLower, typ), active, states)
		return nil
	})
	if err != nil {
		return GroupRRsetItem{}, err
	}
	return item, nil
}

// GroupRRsets lists all RRsets of group in canonical (owner, type) order, filtered by optional
// case-insensitive search substring (matching owner, record text, or comment) and optional RRtype.
func (s *Store) GroupRRsets(ctx context.Context, group, search string, typ dns.Type) ([]GroupRRsetItem, error) {
	if !dns.ValidRecordGroupName(group) {
		return nil, fmt.Errorf("record group %q: %w", group, dns.ErrGroupName)
	}
	q := strings.ToLower(strings.TrimSpace(search))
	var out []GroupRRsetItem
	err := s.view(ctx, func(t *txn) error {
		exists, err := t.get(
			"SELECT 1 FROM item WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ? AND created <> zeroblob(16)",
			[]any{group}, new(int),
		)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("record group %q: %w", group, ErrNotFound)
		}
		var where condition
		where.and("g.id = ? AND g.value IS NOT NULL", group)
		if typ != 0 {
			where.and("g.type = "+typeParam, int64(typ))
		}
		query := where.limited(
			"SELECT g.name, g.type, g.version, g.value, g.active, b.author FROM group_rrset AS g LEFT JOIN batch AS b ON b.version = g.version",
			"g.name, g.type", 0,
		)
		disputed := map[dns.Name]struct{}{}
		err = t.each(query, where.args, func(scan func(...any) error) error {
			var relName dns.Name
			var rtyp dns.Type
			var ver Version
			var val, author []byte
			var active bool
			if err := scan(nameColumn{&relName}, &rtyp, &ver, &val, &active, &author); err != nil {
				return dbError("list group rrsets", err)
			}
			gd, perr := ParseGroupRRsetData(val)
			if perr != nil {
				return perr
			}
			relLower := relName.Lower()
			ownerStr := dns.FormatGroupOwner(relLower)
			if q != "" {
				matched := strings.Contains(strings.ToLower(ownerStr), q)
				if !matched && gd.Meta != nil && strings.Contains(strings.ToLower(gd.Meta.Comment), q) {
					matched = true
				}
				if !matched {
					for _, rec := range gd.Records {
						if strings.Contains(strings.ToLower(rec), q) {
							matched = true
							break
						}
					}
				}
				if !matched {
					return nil
				}
			}
			it := GroupRRsetItem{
				Group:      group,
				Owner:      ownerStr,
				RelName:    relLower,
				Type:       rtyp,
				TTL:        gd.TTL,
				Records:    gd.Records,
				Version:    ver,
				Active:     active,
				Superseded: !active,
				Author:     string(author),
			}
			if gd.Meta != nil {
				it.Meta = cloneGroupRRsetMeta(*gd.Meta)
			}
			if !active {
				disputed[relLower] = struct{}{}
			}
			out = append(out, it)
			return nil
		})
		if err != nil {
			return err
		}
		if len(disputed) > 0 {
			a := s.newApplier(t, Version{})
			for i := range out {
				if _, ok := disputed[out[i].RelName]; ok || !out[i].Active {
					k := GroupRRsetKey(group, out[i].RelName, out[i].Type)
					states, serr := a.setsOf(k)
					if serr != nil {
						return serr
					}
					out[i].SupersededBy, out[i].Supersedes = around(k, out[i].Active, states)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateRecordGroupRequest creates a new Record Group (specs/021 §1, specs/022 §2).
type CreateRecordGroupRequest struct {
	Author      string
	Source      Source
	Name        string
	Description string
	Disabled    bool
	AllowApexNS bool
	TenantID    string
	Allowed     func(context.Context) error
}

// CreateRecordGroup creates a new Record Group. Returns *ConflictError if a group with the same name exists.
func (s *Store) CreateRecordGroup(ctx context.Context, req CreateRecordGroupRequest) (Result, error) {
	if !dns.ValidRecordGroupName(req.Name) {
		return Result{}, fmt.Errorf("record group %q: %w", req.Name, dns.ErrGroupName)
	}
	encoded, err := EncodeRecordGroupData(RecordGroupData{
		Description: req.Description,
		Disabled:    req.Disabled,
		AllowApexNS: req.AllowApexNS,
		TenantID:    req.TenantID,
	})
	if err != nil {
		return Result{}, err
	}
	return s.Commit(ctx, Edit{
		Author:  req.Author,
		Source:  req.Source,
		Allowed: req.Allowed,
		Items: []EditItem{{
			Key:   RecordGroupKey(req.Name),
			Base:  Version{},
			Value: Value{Data: encoded},
		}},
	})
}

// UpdateRecordGroupRequest updates metadata of an existing Record Group.
type UpdateRecordGroupRequest struct {
	Author         string
	Source         Source
	Name           string
	Base           Version
	SetDescription bool
	Description    string
	SetDisabled    bool
	Disabled       bool
	SetAllowApexNS bool
	AllowApexNS    bool
	SetTenantID    bool
	TenantID       string
	Allowed        func(context.Context) error
	CanSeeZone     func(dns.Name) bool
}

// UpdateRecordGroup atomically updates Record Group metadata and recompiles all attached zones/views.
// Dependent-zone DNSSEC signing failures never abort the group update (D-0067); Warnings and NotSigned
// are filtered through req.CanSeeZone when provided.
func (s *Store) UpdateRecordGroup(ctx context.Context, req UpdateRecordGroupRequest) (Result, error) {
	if !dns.ValidRecordGroupName(req.Name) {
		return Result{}, fmt.Errorf("record group %q: %w", req.Name, dns.ErrGroupName)
	}
	gk := RecordGroupKey(req.Name)
	res, err := s.editWithOptions(ctx, req.Author, req.Source, false, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(gk)
		if err != nil {
			return nil, err
		}
		if !r.exists(gk) {
			return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
		}
		cur := ParseRecordGroupData(r.value)
		if req.SetDescription {
			cur.Description = req.Description
		}
		if req.SetDisabled {
			cur.Disabled = req.Disabled
		}
		if req.SetAllowApexNS {
			cur.AllowApexNS = req.AllowApexNS
		}
		if req.SetTenantID {
			cur.TenantID = req.TenantID
		}
		encoded, err := mergeRecordGroupDataJSON(r.value, cur)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   gk,
			Base:  req.Base,
			Value: Value{Data: encoded},
		}}, nil
	}, nil)
	if err != nil {
		return Result{}, err
	}
	filterResultByCanSeeZone(&res, req.CanSeeZone)
	return res, nil
}

// DeleteRecordGroupRequest deletes a Record Group, optionally detaching it from all linked zones/views.
type DeleteRecordGroupRequest struct {
	Author      string
	Source      Source
	Name        string
	Base        Version
	Force       bool
	Allowed     func(context.Context) error
	CanSeeZone  func(dns.Name) bool
	CanEditZone func(Key) error
}

var groupDeleteMaxInline = MaxBatchItems

// DeleteRecordGroup removes a Record Group. When attached to any zone or named view:
//   - if Force is false, returns *GroupInUseError (wrapping ErrGroupInUse) with TotalZones and
//     only the zones visible to CanSeeZone (D-0067);
//   - if Force is true, checks CanEditZone for every attached target, removes the group from
//     their record_groups lists, and deletes the group (in a single atomic batch whenever <= 999 targets).
func (s *Store) DeleteRecordGroup(ctx context.Context, req DeleteRecordGroupRequest) (Result, error) {
	if !dns.ValidRecordGroupName(req.Name) {
		return Result{}, fmt.Errorf("record group %q: %w", req.Name, dns.ErrGroupName)
	}
	gk := RecordGroupKey(req.Name)

	// Fast check when Force is true and more than groupDeleteMaxInline-1 targets are attached:
	// pre-verify permissions, group existence, and req.Base == current version BEFORE detaching
	// any target, and re-verify req.Base inside each chunked detach transaction to prevent
	// destructive detaches on stale Base or concurrent group updates.
	if req.Force {
		curDeps := slices.Clone(s.copies.Load().groupDeps[req.Name])
		if len(curDeps) >= groupDeleteMaxInline {
			if req.Allowed != nil {
				if err := req.Allowed(ctx); err != nil {
					return Result{}, err
				}
			}
			for _, dep := range curDeps {
				if req.CanEditZone != nil {
					if err := req.CanEditZone(dep); err != nil {
						return Result{}, err
					}
				}
			}
			if err := s.view(ctx, func(t *txn) error {
				found, lerr := s.listItems(t, gk.query())
				if lerr != nil {
					return lerr
				}
				if len(found) == 0 {
					return fmt.Errorf("%s: %w", gk, ErrNotFound)
				}
				if req.Base != found[0].Version {
					return &ConflictError{Items: []Conflict{{Index: 0, Key: gk, Current: &found[0]}}}
				}
				return nil
			}); err != nil {
				return Result{}, err
			}
			// Detach in bounded chunks until remaining targets + group delete fit in one batch.
			guardBase := req.Base
			for len(curDeps) >= groupDeleteMaxInline {
				chunk := curDeps[:groupDeleteMaxInline-1]
				curDeps = curDeps[groupDeleteMaxInline-1:]
				targets := make([]GroupTarget, len(chunk))
				for i, k := range chunk {
					targets[i] = GroupTarget{Zone: k.Zone, View: k.View}
				}
				if _, err := s.detachRecordGroup(ctx, DetachGroupRequest{
					Author:        req.Author,
					Source:        req.Source,
					Group:         req.Name,
					Targets:       targets,
					Allowed:       req.Allowed,
					CanEditTarget: req.CanEditZone,
				}, &guardBase); err != nil {
					return Result{}, err
				}
			}
		}
	}

	return s.edit(ctx, req.Author, req.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		r, err := ed.load(gk)
		if err != nil {
			return nil, err
		}
		if !r.exists(gk) {
			return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
		}
		if req.Base != r.version {
			found, lerr := s.listItems(ed.t, gk.query())
			if lerr != nil {
				return nil, lerr
			}
			return nil, &ConflictError{Items: []Conflict{{Index: 0, Key: gk, Current: &found[0]}}}
		}

		deps := slices.Clone(s.copies.Load().groupDeps[req.Name])
		if len(deps) > 0 && !req.Force {
			var visible []Key
			for _, dep := range deps {
				if req.CanSeeZone == nil || req.CanSeeZone(dep.Zone) {
					visible = append(visible, dep)
				}
			}
			return nil, &GroupInUseError{
				Group:      req.Name,
				TotalZones: len(deps),
				Zones:      visible,
			}
		}

		items := make([]EditItem, 0, len(deps)+1)
		for _, dep := range deps {
			if req.CanEditZone != nil {
				if err := s.permitted(ctx, func(context.Context) error { return req.CanEditZone(dep) }); err != nil {
					return nil, err
				}
			}
			dr, derr := ed.load(dep)
			if derr != nil {
				return nil, derr
			}
			if !dr.exists(dep) {
				continue
			}
			updated, changed, uerr := removeGroupFromTargetJSON(dep, dr.value, req.Name)
			if uerr != nil {
				return nil, uerr
			}
			if !changed {
				continue
			}
			items = append(items, EditItem{
				Key:   dep,
				Base:  dr.version,
				Value: Value{Data: updated},
			})
		}
		items = append(items, EditItem{Key: gk, Base: req.Base})
		return items, nil
	})
}

func removeGroupFromTargetJSON(target Key, raw []byte, group string) (json.RawMessage, bool, error) {
	if target.View != "" {
		vd, err := ParseViewData(raw)
		if err != nil {
			return nil, false, err
		}
		idx := slices.Index(vd.RecordGroups, group)
		if idx < 0 {
			return nil, false, nil
		}
		vd.RecordGroups = slices.Delete(slices.Clone(vd.RecordGroups), idx, idx+1)
		enc, err := mergeViewDataJSON(raw, vd)
		return enc, true, err
	}
	zd := ParseZoneData(raw)
	idx := slices.Index(zd.RecordGroups, group)
	if idx < 0 {
		return nil, false, nil
	}
	nextGroups := slices.Delete(slices.Clone(zd.RecordGroups), idx, idx+1)
	obj := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, false, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
		}
	}
	if len(nextGroups) == 0 {
		delete(obj, "record_groups")
	} else {
		enc, err := json.Marshal(nextGroups)
		if err != nil {
			return nil, false, err
		}
		obj["record_groups"] = enc
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, false, err
	}
	return json.RawMessage(data), true, nil
}

// GroupRRsetMetaPatch specifies optional metadata updates applied atomically to a KindGroupRRset.
type GroupRRsetMetaPatch struct {
	SetMerge     bool
	Merge        bool
	SetDisabled  bool
	Disabled     bool
	SetComment   bool
	Comment      string
	SetExpiresAt bool
	ExpiresAt    *time.Time
	SetAutoHints bool
	AutoHints    bool
	SetWeights   bool
	Weights      []uint32
}

// GroupRRsetEdit describes one create, update, or delete operation inside a Record Group batch.
type GroupRRsetEdit struct {
	Owner   string
	Type    dns.Type
	Base    Version
	Delete  bool
	TTL     uint32
	Records []string
	Meta    *GroupRRsetMetaPatch
}

// GroupBatchRequest commits or previews (DryRun: true) one or more RRset edits in a Record Group.
type GroupBatchRequest struct {
	Author     string
	Source     Source
	Group      string
	DryRun     bool
	Edits      []GroupRRsetEdit
	Allowed    func(context.Context) error
	CanSeeZone func(dns.Name) bool
}

// GroupZoneImpact reports the composition warnings and DNS zone problems observed on one
// linked zone or named view during a Record Group batch commit or dry-run preview.
type GroupZoneImpact struct {
	Zone     dns.Name
	View     string
	Warnings []dns.CompositionWarning
	Problems []ZoneProblem
}

// GroupBatchResult pairs the store Result with the impacted zones summary filtered by CanSeeZone.
type GroupBatchResult struct {
	Result
	ImpactedZonesCount int
	ImpactedZones      []GroupZoneImpact
}

// CommitGroupRRsets atomically commits (or previews when req.DryRun is true) edits to RRsets of
// req.Group, computing exact impact across all linked zones and views while filtering ImpactedZones
// and Warnings through req.CanSeeZone so zero cross-zone names ever leak (specs/021 §3, D-0067).
func (s *Store) CommitGroupRRsets(ctx context.Context, req GroupBatchRequest) (GroupBatchResult, error) {
	if !dns.ValidRecordGroupName(req.Group) {
		return GroupBatchResult{}, fmt.Errorf("record group %q: %w", req.Group, dns.ErrGroupName)
	}
	if len(req.Edits) == 0 {
		return GroupBatchResult{}, invalidBatch(ErrNoItems)
	}
	if len(req.Edits) > MaxBatchItems {
		return GroupBatchResult{}, invalidBatch(ErrTooManyItems)
	}
	gk := RecordGroupKey(req.Group)
	var out GroupBatchResult
	res, err := s.editWithOptions(ctx, req.Author, req.Source, req.DryRun, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		gr, err := ed.load(gk)
		if err != nil {
			return nil, err
		}
		if !gr.exists(gk) {
			return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
		}
		var errs itemErrors
		items := make([]EditItem, 0, len(req.Edits))
		for i, e := range req.Edits {
			relName, perr := dns.ParseGroupOwner(e.Owner)
			if perr != nil {
				errs.add(preparedChange{index: i, Change: Change{Key: Key{Kind: KindGroupRRset, ID: req.Group, Type: e.Type}}}, "name", perr)
				continue
			}
			k := GroupRRsetKey(req.Group, relName, e.Type)
			if e.Delete {
				items = append(items, EditItem{Key: k, Base: e.Base})
				continue
			}
			row, lerr := ed.load(k)
			if lerr != nil {
				return nil, lerr
			}
			var existingRaw []byte
			var meta GroupRRsetMeta
			if row.exists(k) {
				existingRaw = row.value
				if prev, derr := ParseGroupRRsetData(row.value); derr == nil && prev.Meta != nil {
					meta = cloneGroupRRsetMeta(*prev.Meta)
				}
			}
			if e.Meta != nil {
				if e.Meta.SetMerge {
					meta.Merge = e.Meta.Merge
				}
				if e.Meta.SetDisabled {
					meta.Disabled = e.Meta.Disabled
				}
				if e.Meta.SetComment {
					meta.Comment = e.Meta.Comment
				}
				if e.Meta.SetExpiresAt {
					if e.Meta.ExpiresAt == nil {
						meta.ExpiresAt = nil
					} else {
						t := e.Meta.ExpiresAt.UTC()
						meta.ExpiresAt = &t
					}
				}
				if e.Meta.SetAutoHints {
					meta.AutoHints = e.Meta.AutoHints
				}
				if e.Meta.SetWeights {
					if len(e.Meta.Weights) == 0 {
						meta.Weights = nil
					} else {
						meta.Weights = slices.Clone(e.Meta.Weights)
					}
				}
			}
			if (e.Meta == nil || !e.Meta.SetWeights) && len(meta.Weights) > 0 && len(meta.Weights) != len(e.Records) {
				meta.Weights = nil
			}
			enc, merr := mergeGroupRRsetDataJSON(existingRaw, e.TTL, e.Records, meta)
			if merr != nil {
				return nil, merr
			}
			items = append(items, EditItem{
				Key:   k,
				Base:  e.Base,
				Value: Value{Data: enc},
			})
		}
		if len(errs) > 0 {
			return nil, errs.err()
		}
		return items, nil
	}, func(next *renewal, problems []foundProblem) {
		byZoneProblems := make(map[Key][]ZoneProblem)
		for _, p := range problems {
			byZoneProblems[p.Zone] = append(byZoneProblems[p.Zone], p.ZoneProblem)
		}
		out.ImpactedZonesCount = len(next.renewed)
		for _, z := range next.renewed {
			if req.CanSeeZone != nil && !req.CanSeeZone(z.key.Zone) {
				continue
			}
			var warns []dns.CompositionWarning
			if z.after != nil && len(z.after.groupWarnings) > 0 {
				warns = slices.Clone(z.after.groupWarnings)
			}
			out.ImpactedZones = append(out.ImpactedZones, GroupZoneImpact{
				Zone:     z.key.Zone,
				View:     z.key.View,
				Warnings: warns,
				Problems: slices.Clone(byZoneProblems[z.key]),
			})
		}
		slices.SortFunc(out.ImpactedZones, func(a, b GroupZoneImpact) int {
			return cmp.Or(a.Zone.Compare(b.Zone), cmp.Compare(a.View, b.View))
		})
	})
	if err != nil {
		return GroupBatchResult{}, err
	}
	filterResultByCanSeeZone(&res, req.CanSeeZone)
	out.Result = res
	return out, nil
}

// GroupTarget identifies a zone (View == "") or a named view of a zone for attach/detach operations.
type GroupTarget struct {
	Zone dns.Name
	View string
	// DefaultViewReadable controls whether DetachRecordGroup with Materialize: true on a
	// named view (View != "") may include @default zone records, @default groups, and the
	// zone template layer during materialization composition. Nil or *true treats @default
	// as readable (preserving backward compatibility for global/internal callers); *false
	// enforces strict view isolation (specs/022 §1.B, D-0067).
	DefaultViewReadable *bool
}

// AttachGroupRequest attaches a Record Group to one or more primary zones or named views atomically.
// AttachRecordGroup returns ErrDuplicateRecordGroup if Group is already attached to any target.
type AttachGroupRequest struct {
	Author        string
	Source        Source
	Group         string
	Targets       []GroupTarget
	Position      *int // optional 0-based insertion index; nil appends at the end
	Allowed       func(context.Context) error
	CanEditTarget func(Key) error
}

func validateGroupTargets(targets []GroupTarget) ([]Key, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("at least one target zone/view is required: %w", ErrInvalidInput)
	}
	if len(targets) > MaxBatchItems {
		return nil, invalidBatch(ErrTooManyItems)
	}
	seenTargets := make(map[Key]struct{}, len(targets))
	targetKeys := make([]Key, len(targets))
	for i, tgt := range targets {
		if tgt.Zone.IsRoot() {
			return nil, fmt.Errorf("target %d: invalid zone name: %w", i, ErrInvalidInput)
		}
		if tgt.View != "" && !ValidViewName(tgt.View) {
			return nil, fmt.Errorf("target %d: invalid view name %q: %w", i, tgt.View, ErrInvalidInput)
		}
		k := ZoneViewKey(tgt.Zone, tgt.View)
		if _, dup := seenTargets[k]; dup {
			return nil, fmt.Errorf("duplicate target %s: %w", k, ErrInvalidInput)
		}
		seenTargets[k] = struct{}{}
		targetKeys[i] = k
	}
	return targetKeys, nil
}

// AttachRecordGroup attaches req.Group to all specified primary zones/views in one atomic batch.
func (s *Store) AttachRecordGroup(ctx context.Context, req AttachGroupRequest) (Result, error) {
	if !dns.ValidRecordGroupName(req.Group) {
		return Result{}, fmt.Errorf("record group %q: %w", req.Group, dns.ErrGroupName)
	}
	if req.Position != nil && *req.Position < 0 {
		return Result{}, fmt.Errorf("position must not be negative: %w", ErrInvalidInput)
	}
	targetKeys, err := validateGroupTargets(req.Targets)
	if err != nil {
		return Result{}, err
	}

	gk := RecordGroupKey(req.Group)
	return s.edit(ctx, req.Author, req.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		for _, k := range targetKeys {
			if req.CanEditTarget != nil {
				if err := s.permitted(ctx, func(context.Context) error { return req.CanEditTarget(k) }); err != nil {
					return nil, err
				}
			}
		}
		gr, err := ed.load(gk)
		if err != nil {
			return nil, err
		}
		if !gr.exists(gk) {
			return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
		}

		items := make([]EditItem, 0, len(targetKeys))
		for _, k := range targetKeys {
			defKey := ZoneKey(k.Zone)
			defRow, err := ed.load(defKey)
			if err != nil {
				return nil, err
			}
			if !defRow.exists(defKey) {
				return nil, fmt.Errorf("%s: %w", defKey, ErrNotFound)
			}
			defZD := ParseZoneData(defRow.value)
			if kind := NormalizeZoneKind(defZD.Kind); kind != ZoneKindPrimary {
				return nil, fmt.Errorf("%s (%s): %w", defKey, kind, ErrZoneReadOnly)
			}
			if defZD.AliasOf != "" {
				return nil, fmt.Errorf("%s: %w", defKey, ErrAliasReadOnly)
			}

			if k.View == "" {
				if slices.Contains(defZD.RecordGroups, req.Group) {
					return nil, fmt.Errorf("%s already attaches %q: %w", k, req.Group, ErrDuplicateRecordGroup)
				}
				if len(defZD.RecordGroups) >= dns.MaxRecordGroupsPerTarget {
					return nil, fmt.Errorf("%s: %w", k, ErrTooManyRecordGroups)
				}
				nextGroups := insertGroupAt(defZD.RecordGroups, req.Group, req.Position)
				obj := map[string]json.RawMessage{}
				if len(defRow.value) > 0 {
					if err := json.Unmarshal(defRow.value, &obj); err != nil {
						return nil, fmt.Errorf("decode zone metadata: %w", ErrCorrupt)
					}
				}
				encGroups, err := json.Marshal(nextGroups)
				if err != nil {
					return nil, err
				}
				obj["record_groups"] = encGroups
				data, err := json.Marshal(obj)
				if err != nil {
					return nil, err
				}
				items = append(items, EditItem{
					Key:   k,
					Base:  defRow.version,
					Value: Value{Data: json.RawMessage(data)},
				})
				continue
			}

			active, err := ed.viewActive(k)
			if err != nil {
				return nil, err
			}
			if !active {
				return nil, fmt.Errorf("%s: %w", k, ErrNotFound)
			}
			vr, err := ed.load(k)
			if err != nil {
				return nil, err
			}
			vd, err := ParseViewData(vr.value)
			if err != nil {
				return nil, err
			}
			if slices.Contains(vd.RecordGroups, req.Group) {
				return nil, fmt.Errorf("%s already attaches %q: %w", k, req.Group, ErrDuplicateRecordGroup)
			}
			if len(vd.RecordGroups) >= dns.MaxRecordGroupsPerTarget {
				return nil, fmt.Errorf("%s: %w", k, ErrTooManyRecordGroups)
			}
			vd.RecordGroups = insertGroupAt(vd.RecordGroups, req.Group, req.Position)
			enc, err := mergeViewDataJSON(vr.value, vd)
			if err != nil {
				return nil, err
			}
			items = append(items, EditItem{
				Key:   k,
				Base:  vr.version,
				Value: Value{Data: enc},
			})
		}
		return items, nil
	})
}

func insertGroupAt(existing []string, group string, pos *int) []string {
	idx := len(existing)
	if pos != nil && *pos < idx {
		idx = *pos
	}
	out := make([]string, 0, len(existing)+1)
	out = append(out, existing[:idx]...)
	out = append(out, group)
	out = append(out, existing[idx:]...)
	return out
}

// DetachGroupRequest detaches a Record Group from one or more zones or named views atomically.
type DetachGroupRequest struct {
	Author        string
	Source        Source
	Group         string
	Targets       []GroupTarget
	Materialize   bool
	Allowed       func(context.Context) error
	CanEditTarget func(Key) error
	// CanSeeGroup optionally filters which Record Groups are visible to the caller when
	// Materialize is true, preventing cross-group exfiltration of hidden groups (especially
	// merge: true groups) into materialized direct RRsets (D-0067, specs/021, specs/022).
	// When nil, all groups are visible.
	CanSeeGroup func(group string) bool
}

// DetachRecordGroup removes req.Group from all target record_groups lists in one atomic batch.
// When req.Materialize is true, all effective records currently contributed by req.Group on each
// target are materialized into the target's own RRsets in the SAME atomic batch, guaranteeing
// zero DNS downtime and identical answers before and after detachment (specs/021 §5).
func (s *Store) DetachRecordGroup(ctx context.Context, req DetachGroupRequest) (Result, error) {
	return s.detachRecordGroup(ctx, req, nil)
}

func (s *Store) detachRecordGroup(ctx context.Context, req DetachGroupRequest, guardGroupBase *Version) (Result, error) {
	if !dns.ValidRecordGroupName(req.Group) {
		return Result{}, fmt.Errorf("record group %q: %w", req.Group, dns.ErrGroupName)
	}
	targetKeys, err := validateGroupTargets(req.Targets)
	if err != nil {
		return Result{}, err
	}

	return s.edit(ctx, req.Author, req.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		if guardGroupBase != nil {
			gk := RecordGroupKey(req.Group)
			gr, gerr := ed.load(gk)
			if gerr != nil {
				return nil, gerr
			}
			if !gr.exists(gk) {
				return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
			}
			if gr.version != *guardGroupBase {
				found, lerr := s.listItems(ed.t, gk.query())
				if lerr != nil {
					return nil, lerr
				}
				return nil, &ConflictError{Items: []Conflict{{Index: 0, Key: gk, Current: &found[0]}}}
			}
		}
		for _, k := range targetKeys {
			if req.CanEditTarget != nil {
				if err := s.permitted(ctx, func(context.Context) error { return req.CanEditTarget(k) }); err != nil {
					return nil, err
				}
			}
		}

		copies := s.copies.Load()
		items := make([]EditItem, 0, len(targetKeys))
		for i, k := range targetKeys {
			defKey := ZoneKey(k.Zone)
			defRow, err := ed.load(defKey)
			if err != nil {
				return nil, err
			}
			if !defRow.exists(defKey) {
				return nil, fmt.Errorf("%s: %w", defKey, ErrNotFound)
			}
			defZD := ParseZoneData(defRow.value)
			if kind := NormalizeZoneKind(defZD.Kind); kind != ZoneKindPrimary {
				return nil, fmt.Errorf("%s (%s): %w", defKey, kind, ErrZoneReadOnly)
			}

			var targetRow *row
			if k.View == "" {
				targetRow = defRow
			} else {
				active, err := ed.viewActive(k)
				if err != nil {
					return nil, err
				}
				if !active {
					return nil, fmt.Errorf("%s: %w", k, ErrNotFound)
				}
				targetRow, err = ed.load(k)
				if err != nil {
					return nil, err
				}
			}

			updated, changed, err := removeGroupFromTargetJSON(k, targetRow.value, req.Group)
			if err != nil {
				return nil, err
			}
			if !changed {
				return nil, fmt.Errorf("record group %q is not attached to %s: %w", req.Group, k, ErrNotFound)
			}
			items = append(items, EditItem{
				Key:   k,
				Base:  targetRow.version,
				Value: Value{Data: updated},
			})

			if req.Materialize {
				defaultViewReadable := true
				if req.Targets[i].DefaultViewReadable != nil {
					defaultViewReadable = *req.Targets[i].DefaultViewReadable
				}
				matEdits, err := s.materializeDetachEdits(ed, k, defRow.value, targetRow.value, req.Group, copies, req.CanSeeGroup, defaultViewReadable)
				if err != nil {
					return nil, err
				}
				items = append(items, matEdits...)
			}
		}
		if len(items) > MaxBatchItems {
			return nil, invalidBatch(ErrTooManyItems)
		}
		return items, nil
	})
}

// materializeDetachEdits computes the exact own-RRset edits needed on target k so that removing
// groupName from k's record_groups preserves identical effective DNS answers without overwriting
// unrelated own records, introducing CNAME conflicts, or exfiltrating records from hidden groups
// (canSeeGroup == false) or an unreadable @default view (!defaultViewReadable) (specs/021 §5,
// specs/022 §1.B, D-0067).
func (s *Store) materializeDetachEdits(
	ed *editor,
	target Key,
	defVal, targetVal []byte,
	groupName string,
	copies *zoneCopies,
	canSeeGroup func(string) bool,
	defaultViewReadable bool,
) ([]EditItem, error) {
	if copies == nil {
		return nil, nil
	}
	if canSeeGroup != nil && !canSeeGroup(groupName) {
		return nil, nil
	}
	g := copies.groups[groupName]
	if g == nil || g.data.Disabled || len(g.sets) == 0 {
		return nil, nil
	}

	readDirect := func(zk Key) ([]dns.RRset, map[SetID]RRsetMeta, map[SetID]Item, map[dns.Name]bool, map[dns.Name]bool, error) {
		var sets []dns.RRset
		var meta map[SetID]RRsetMeta
		byID := make(map[SetID]Item)
		ownCNAME := make(map[dns.Name]bool)
		ownNonCNAME := make(map[dns.Name]bool)
		err := s.eachRRset(ed.t, zk.setsQuery(), func(it Item) {
			if it.Value.Rejected != nil || !it.Active || it.Value.RRset == nil {
				return
			}
			id := SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type}
			sets = append(sets, *it.Value.RRset)
			byID[id] = it
			if it.Value.Meta != nil && !it.Value.Meta.IsZero() {
				if meta == nil {
					meta = make(map[SetID]RRsetMeta)
				}
				meta[id] = *it.Value.Meta
			}
			if it.Key.Type == dns.TypeCNAME {
				ownCNAME[id.Name] = true
			} else {
				ownNonCNAME[id.Name] = true
			}
		})
		return sets, meta, byID, ownCNAME, ownNonCNAME, err
	}

	filterVisibleGroups := func(names []string) []string {
		if canSeeGroup == nil {
			return names
		}
		out := make([]string, 0, len(names))
		for _, n := range names {
			if canSeeGroup(n) {
				out = append(out, n)
			}
		}
		return out
	}

	defZD := ParseZoneData(defVal)
	var beforeLayers, afterLayers []dns.CompositionLayer
	var targetByID map[SetID]Item
	var targetCNAME, targetNonCNAME map[dns.Name]bool

	if target.View == "" {
		zoneSets, zoneMeta, zoneByID, zoneCNAME, zoneNonCNAME, err := readDirect(ZoneKey(target.Zone))
		if err != nil {
			return nil, err
		}
		groupsBefore := filterVisibleGroups(dedupKeepOrder(defZD.RecordGroups))
		groupsAfter := slices.DeleteFunc(slices.Clone(groupsBefore), func(n string) bool { return n == groupName })
		beforeLayers = buildDefaultZoneLayers(target.Zone, zoneSets, zoneMeta, groupsBefore, defZD.Template, copies.zones, copies.groups, 0)
		afterLayers = buildDefaultZoneLayers(target.Zone, zoneSets, zoneMeta, groupsAfter, defZD.Template, copies.zones, copies.groups, 0)
		targetByID, targetCNAME, targetNonCNAME = zoneByID, zoneCNAME, zoneNonCNAME
	} else {
		viewSets, viewMeta, viewByID, viewCNAME, viewNonCNAME, verr := readDirect(target)
		if verr != nil {
			return nil, verr
		}
		vd, verr := ParseViewData(targetVal)
		if verr != nil {
			return nil, verr
		}
		vBefore := filterVisibleGroups(dedupKeepOrder(vd.RecordGroups))
		vAfter := slices.DeleteFunc(slices.Clone(vBefore), func(n string) bool { return n == groupName })
		if defaultViewReadable {
			zoneSets, zoneMeta, _, _, _, zerr := readDirect(ZoneKey(target.Zone))
			if zerr != nil {
				return nil, zerr
			}
			zGroups := filterVisibleGroups(dedupKeepOrder(defZD.RecordGroups))
			beforeLayers = buildNamedViewLayers(target.Zone, viewSets, viewMeta, vBefore, zoneSets, zoneMeta, zGroups, defZD.Template, copies.zones, copies.groups, 0)
			afterLayers = buildNamedViewLayers(target.Zone, viewSets, viewMeta, vAfter, zoneSets, zoneMeta, zGroups, defZD.Template, copies.zones, copies.groups, 0)
		} else {
			beforeLayers = buildIsolatedViewLayers(target.Zone, viewSets, viewMeta, vBefore, copies.groups)
			afterLayers = buildIsolatedViewLayers(target.Zone, viewSets, viewMeta, vAfter, copies.groups)
		}
		targetByID, targetCNAME, targetNonCNAME = viewByID, viewCNAME, viewNonCNAME
	}

	beforeComp := dns.ComposeZoneLayers(target.Zone, beforeLayers)
	afterComp := dns.ComposeZoneLayers(target.Zone, afterLayers)

	afterByKey := make(map[dns.ComposedSetKey]dns.ComposedEntry, len(afterComp.Entries))
	for _, e := range afterComp.Entries {
		if !e.Overridden && !e.Disabled {
			afterByKey[dns.ComposedSetKey{Owner: e.Owner.Lower(), Type: e.Type}] = e
		}
	}

	// Pre-index groupName's own comments by resolved (owner, type) for metadata preservation.
	groupComments := make(map[dns.ComposedSetKey]string, len(g.sets))
	for _, gs := range g.sets {
		if gs.data.Meta == nil || gs.data.Meta.Comment == "" {
			continue
		}
		if full, rerr := dns.ResolveGroupOwner(gs.relName, target.Zone.Lower()); rerr == nil {
			groupComments[dns.ComposedSetKey{Owner: full.Lower(), Type: gs.typ}] = gs.data.Meta.Comment
		}
	}

	var edits []EditItem
	for _, eb := range beforeComp.Entries {
		if eb.Overridden || eb.Disabled || eb.Type == dns.TypeSOA {
			continue
		}
		ck := dns.ComposedSetKey{Owner: eb.Owner.Lower(), Type: eb.Type}
		fromG := (eb.Origin == dns.OriginGroup && eb.SourceGroup == groupName) || slices.Contains(eb.MergedFrom, groupName)
		if !fromG {
			continue
		}
		ea, hasAfter := afterByKey[ck]
		if hasAfter && rrsetEqual(eb.RRset, ea.RRset) && slices.Equal(eb.Weights, ea.Weights) && eb.AutoHints == ea.AutoHints {
			continue
		}

		id := SetID{Name: ck.Owner, Type: eb.Type}
		rrKey := RRsetViewKey(target.Zone, target.View, ck.Owner, eb.Type)
		existing, hasOwn := targetByID[id]

		// Case 1: target already owns an active RRset at (owner, type) and groupName merged into it.
		if hasOwn && eb.Origin == dns.OriginDirect && slices.Contains(eb.MergedFrom, groupName) {
			if existing.Value.Meta != nil && existing.Value.Meta.Disabled {
				continue
			}
			// Append only records contributed by groupName (present in eb but absent in ea).
			afterCanon := map[string]struct{}{}
			if hasAfter {
				for rec := range ea.RRset.Records() {
					afterCanon[string(dns.AppendCanonicalData(nil, eb.Type, rec.Data))] = struct{}{}
				}
			}
			mergedData := make([][]byte, 0, eb.RRset.Len())
			seenCanon := map[string]struct{}{}
			for rec := range existing.Value.RRset.Records() {
				cKey := string(dns.AppendCanonicalData(nil, eb.Type, rec.Data))
				seenCanon[cKey] = struct{}{}
				mergedData = append(mergedData, rec.Data)
			}
			addedAny := false
			for rec := range eb.RRset.Records() {
				cKey := string(dns.AppendCanonicalData(nil, eb.Type, rec.Data))
				if _, dup := seenCanon[cKey]; dup {
					continue
				}
				if _, stillThere := afterCanon[cKey]; stillThere {
					continue
				}
				seenCanon[cKey] = struct{}{}
				mergedData = append(mergedData, rec.Data)
				addedAny = true
			}
			if !addedAny {
				continue
			}
			rebuilt, rerr := dns.NewRRset(ck.Owner, eb.Type, existing.Value.RRset.TTL, mergedData)
			if rerr != nil {
				continue
			}
			var metaPtr *RRsetMeta
			if existing.Value.Meta != nil {
				cp := cloneRRsetMeta(*existing.Value.Meta)
				if len(cp.Weights) > 0 && len(cp.Weights) != rebuilt.Len() {
					cp.Weights = nil
				}
				if !cp.IsZero() {
					metaPtr = &cp
				}
			}
			edits = append(edits, EditItem{
				Key:   rrKey,
				Base:  existing.Version,
				Value: Value{RRset: &rebuilt, Meta: metaPtr},
			})
			continue
		}

		// Never overwrite an existing direct RRset (e.g. a disabled or inactive own RRset).
		if hasOwn {
			continue
		}
		row, lerr := ed.load(rrKey)
		if lerr != nil {
			return nil, lerr
		}
		if row.exists(rrKey) {
			continue
		}
		// Avoid creating an intra-layer CNAME conflict with existing own records on this target.
		if eb.Type == dns.TypeCNAME && targetNonCNAME[ck.Owner] {
			continue
		}
		if eb.Type != dns.TypeCNAME && targetCNAME[ck.Owner] {
			continue
		}

		rrCopy := eb.RRset
		var meta RRsetMeta
		if eb.AutoHints {
			meta.AutoHints = true
		}
		if len(eb.Weights) == rrCopy.Len() && len(eb.Weights) > 0 {
			meta.Weights = slices.Clone(eb.Weights)
		}
		if comment := groupComments[ck]; comment != "" && len(eb.MergedFrom) == 0 {
			meta.Comment = comment
		}
		var metaPtr *RRsetMeta
		if !meta.IsZero() {
			cp := cloneRRsetMeta(meta)
			metaPtr = &cp
		}
		edits = append(edits, EditItem{
			Key:   rrKey,
			Base:  Version{},
			Value: Value{RRset: &rrCopy, Meta: metaPtr},
		})
		if eb.Type == dns.TypeCNAME {
			targetCNAME[ck.Owner] = true
		} else {
			targetNonCNAME[ck.Owner] = true
		}
	}
	return edits, nil
}

// ViewOptionsChange creates or updates a named view with atomic Record Group existence validation.
type ViewOptionsChange struct {
	Author     string
	Source     Source
	Zone       dns.Name
	View       string
	Base       Version // zero when creating a new view
	Data       ViewData
	Allowed    func(context.Context) error
	CheckGroup func(ctx context.Context, group string) error
}

// SetViewOptions atomically creates or updates a named view, validating that all listed
// Record Groups exist in the store at commit time (specs/021 §2) while preserving unknown
// JSON fields on updates (D-0034).
func (s *Store) SetViewOptions(ctx context.Context, c ViewOptionsChange) (Result, error) {
	if c.Zone.IsRoot() || !ValidViewName(c.View) {
		return Result{}, fmt.Errorf("invalid zone or view name: %w", ErrInvalidInput)
	}
	if _, err := EncodeViewData(c.Data); err != nil {
		return Result{}, err
	}
	vk := ZoneViewKey(c.Zone, c.View)
	return s.edit(ctx, c.Author, c.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, c.Allowed); err != nil {
			return nil, err
		}
		for _, g := range c.Data.RecordGroups {
			if c.CheckGroup != nil {
				if err := s.permitted(ctx, func(pctx context.Context) error { return c.CheckGroup(pctx, g) }); err != nil {
					return nil, err
				}
			}
			gk := RecordGroupKey(g)
			gr, gerr := ed.load(gk)
			if gerr != nil {
				return nil, gerr
			}
			if !gr.exists(gk) {
				return nil, fmt.Errorf("record group %q: %w", g, ErrNotFound)
			}
		}
		var existingRaw []byte
		vr, err := ed.load(vk)
		if err != nil {
			return nil, err
		}
		if vr.exists(vk) {
			existingRaw = vr.value
		}
		encoded, err := mergeViewDataJSON(existingRaw, c.Data)
		if err != nil {
			return nil, err
		}
		return []EditItem{{
			Key:   vk,
			Base:  c.Base,
			Value: Value{Data: encoded},
		}}, nil
	})
}

// EffectiveRRset describes one direct or inherited RRset of a zone or named view (specs/021).
type EffectiveRRset struct {
	Owner          dns.Name
	Type           dns.Type
	TTL            uint32
	RRset          dns.RRset
	Origin         dns.ComposedOrigin
	SourceGroup    string
	MergedFrom     []string
	Overridden     bool
	Merge          bool
	OverrideGroups bool
	Meta           RRsetMeta
	Version        Version
	Active         bool
	Disabled       bool
	Author         string
	Superseded     bool
	SupersededBy   []dns.Type
	Supersedes     []dns.Type
}

// EffectiveRRsetOptions controls inheritance and multi-tenant view/group visibility
// when listing effective RRsets of a zone or named view (specs/021, specs/022 §1.B, D-0070).
type EffectiveRRsetOptions struct {
	// IncludeInherited includes RRsets inherited from attached Record Groups, default view
	// (when IncludeDefaultView is true), and legacy template/alias sources.
	IncludeInherited bool
	// IncludeDefaultView controls whether a named view (zoneKey.View != "") may include
	// RRsets inherited from the default view (LayerZoneOwn, LayerZoneGroup, LayerTemplate).
	// When false (caller has role "none" on @default per specs/022 §1.B), NO records from
	// the default view, default-view groups, or default-view template are ever included.
	IncludeDefaultView bool
	// CanSeeGroup, when non-nil, filters which attached Record Groups are visible to the
	// caller. Groups for which CanSeeGroup returns false are omitted from inherited results.
	CanSeeGroup func(group string) bool
}

// ZoneEffectiveRRsets returns the direct RRsets of zoneKey (a default zone or named view) and,
// when includeInherited is true, also all RRsets inherited from attached Record Groups and any
// legacy template, annotated with origin, source_group, merged_from, and overridden status.
// Composed entries are computed on demand without retaining per-zone entry slices in RAM (RNF-01).
func (s *Store) ZoneEffectiveRRsets(ctx context.Context, zoneKey Key, includeInherited bool) ([]EffectiveRRset, error) {
	return s.ZoneEffectiveRRsetsWithOptions(ctx, zoneKey, EffectiveRRsetOptions{
		IncludeInherited:   includeInherited,
		IncludeDefaultView: true,
	})
}

// ZoneEffectiveRRsetsWithOptions returns the effective RRsets of zoneKey subject to opts,
// enforcing strict named-view isolation when opts.IncludeDefaultView is false (specs/022 §1.B)
// and Record Group visibility filtering when opts.CanSeeGroup is non-nil.
func (s *Store) ZoneEffectiveRRsetsWithOptions(ctx context.Context, zoneKey Key, opts EffectiveRRsetOptions) ([]EffectiveRRset, error) {
	zoneKey = zoneKey.normalized()
	if _, err := zoneKey.check(); err != nil || zoneKey.Kind != KindZone {
		return nil, errors.Join(ErrKind, err)
	}
	filterVisibleGroups := func(names []string) []string {
		if opts.CanSeeGroup == nil || len(names) == 0 {
			return names
		}
		visible := make([]string, 0, len(names))
		for _, g := range names {
			if opts.CanSeeGroup(g) {
				visible = append(visible, g)
			}
		}
		return visible
	}
	var out []EffectiveRRset
	err := s.view(ctx, func(t *txn) error {
		copies := s.copies.Load()
		newest, targetVal, exists, err := activeZoneState(t, zoneKey)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%s: %w", zoneKey, ErrNotFound)
		}
		var defVal []byte
		if zoneKey.View == "" {
			defVal = targetVal
		} else {
			var defExists bool
			_, defVal, defExists, err = activeZoneState(t, ZoneKey(zoneKey.Zone))
			if err != nil {
				return err
			}
			if !defExists {
				return fmt.Errorf("%s: %w", zoneKey, ErrNotFound)
			}
		}
		defZD := ParseZoneData(defVal)
		if zoneKey.View != "" && NormalizeZoneKind(defZD.Kind) != ZoneKindPrimary {
			return fmt.Errorf("%s: %w", zoneKey, ErrNotFound)
		}

		// Secondary / SecondaryCatalog zones have no inherited group records.
		if zoneKey.View == "" && NormalizeZoneKind(defZD.Kind).IsSecondary() {
			_, secSets, found, serr := loadLocalSecondary(t, zoneKey.Zone)
			if serr != nil || !found {
				return serr
			}
			for _, rr := range secSets {
				out = append(out, EffectiveRRset{
					Owner:   rr.Name.Lower(),
					Type:    rr.Type,
					TTL:     rr.TTL,
					RRset:   rr,
					Origin:  dns.OriginDirect,
					Version: newest,
					Active:  true,
				})
			}
			return nil
		}

		type directInfo struct {
			item   Item
			author string
		}
		readDirect := func(zk Key) ([]dns.RRset, map[SetID]RRsetMeta, map[SetID]directInfo, []directInfo, error) {
			authors := make(map[Version]string)
			if err := t.each(
				`SELECT DISTINCT r.version, coalesce(b.author, '')
				 FROM rrset AS r LEFT JOIN batch AS b ON b.version = r.version
				 WHERE r.zone = ? AND r.view = ? AND r.value IS NOT NULL`,
				[]any{nameKey(zk.Zone), zk.View},
				func(scan func(...any) error) error {
					var v Version
					var a string
					if err := scan(&v, &a); err != nil {
						return err
					}
					authors[v] = a
					return nil
				},
			); err != nil {
				return nil, nil, nil, nil, err
			}
			var activeSets []dns.RRset
			var metaMap map[SetID]RRsetMeta
			byID := make(map[SetID]directInfo)
			var inactive []directInfo
			err := s.eachRRset(t, zk.setsQuery(), func(it Item) {
				if it.Value.Rejected != nil || it.Value.RRset == nil {
					return
				}
				di := directInfo{item: it, author: authors[it.Version]}
				id := SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type}
				if !it.Active {
					inactive = append(inactive, di)
					return
				}
				activeSets = append(activeSets, *it.Value.RRset)
				byID[id] = di
				if it.Value.Meta != nil && !it.Value.Meta.IsZero() {
					if metaMap == nil {
						metaMap = make(map[SetID]RRsetMeta)
					}
					metaMap[id] = *it.Value.Meta
				}
			})
			return activeSets, metaMap, byID, inactive, err
		}

		targetSets, targetMeta, targetByID, targetInactive, err := readDirect(zoneKey)
		if err != nil {
			return err
		}

		ap := s.newApplier(t, Version{})
		makeDirectEntry := func(di directInfo, superseded bool) EffectiveRRset {
			var m RRsetMeta
			if di.item.Value.Meta != nil {
				m = cloneRRsetMeta(*di.item.Value.Meta)
			}
			disabled := m.Disabled && !isApexProtected(zoneKey.Zone, di.item.Key.Name, di.item.Key.Type)
			e := EffectiveRRset{
				Owner:          di.item.Key.Name.Lower(),
				Type:           di.item.Key.Type,
				TTL:            di.item.Value.RRset.TTL,
				RRset:          *di.item.Value.RRset,
				Origin:         dns.OriginDirect,
				OverrideGroups: m.OverrideGroups,
				Meta:           m,
				Version:        di.item.Version,
				Active:         di.item.Active,
				Disabled:       disabled,
				Author:         di.author,
				Superseded:     superseded,
			}
			if superseded || len(targetInactive) > 0 {
				if states, serr := ap.setsOf(di.item.Key); serr == nil {
					e.SupersededBy, e.Supersedes = around(di.item.Key, di.item.Active, states)
				}
			}
			return e
		}

		if !opts.IncludeInherited {
			for _, rr := range targetSets {
				id := SetID{Name: rr.Name.Lower(), Type: rr.Type}
				out = append(out, makeDirectEntry(targetByID[id], false))
			}
			for _, di := range targetInactive {
				out = append(out, makeDirectEntry(di, true))
			}
			sortEffectiveRRsets(out)
			return nil
		}

		// opts.IncludeInherited == true: compose layers on demand respecting view/group visibility.
		var groups map[string]*recordGroupCopy
		var allZones map[Key]*zoneCopy
		if copies != nil {
			groups = copies.groups
			allZones = copies.zones
		}
		var serial uint32
		if zc := allZones[zoneKey]; zc != nil {
			serial = zc.serial
		}

		var layers []dns.CompositionLayer
		var zoneByID map[SetID]directInfo
		if zoneKey.View == "" {
			if defZD.AliasOf != "" {
				// Alias zone: own apex sets + rewritten target sets.
				effSets := applyAliasOrTemplate(zoneKey.Zone, defZD, targetSets, allZones, serial)
				for _, rr := range effSets {
					id := SetID{Name: rr.Name.Lower(), Type: rr.Type}
					if di, ok := targetByID[id]; ok {
						out = append(out, makeDirectEntry(di, false))
					} else {
						out = append(out, EffectiveRRset{
							Owner:  rr.Name.Lower(),
							Type:   rr.Type,
							TTL:    rr.TTL,
							RRset:  rr,
							Origin: dns.OriginTemplate,
							Active: true,
						})
					}
				}
				for _, di := range targetInactive {
					out = append(out, makeDirectEntry(di, true))
				}
				sortEffectiveRRsets(out)
				return nil
			}
			visibleZoneGroups := filterVisibleGroups(dedupKeepOrder(defZD.RecordGroups))
			layers = buildDefaultZoneLayers(zoneKey.Zone, targetSets, targetMeta, visibleZoneGroups, defZD.Template, allZones, groups, serial)
			zoneByID = targetByID
		} else {
			var viewDataBytes []byte
			_, err := t.get("SELECT value FROM item WHERE kind = 'zone' AND zone = ? AND view = ? AND account = '' AND id = ''",
				[]any{nameKey(zoneKey.Zone), zoneKey.View}, &viewDataBytes)
			if err != nil {
				return err
			}
			vd, verr := ParseViewData(viewDataBytes)
			if verr != nil {
				return verr
			}
			visibleViewGroups := filterVisibleGroups(dedupKeepOrder(vd.RecordGroups))
			if !opts.IncludeDefaultView {
				// Strict view isolation (specs/022 §1.B): never expose default-view own records,
				// default-view Record Groups, or default-view templates when @default == none.
				layers = make([]dns.CompositionLayer, 0, 1+len(visibleViewGroups))
				layers = append(layers, buildDirectLayer(dns.LayerViewOwn, zoneKey.Zone, targetSets, targetMeta, 0))
				for _, gName := range visibleViewGroups {
					if g := groups[gName]; g != nil {
						layers = append(layers, buildGroupLayer(dns.LayerViewGroup, g))
					}
				}
			} else {
				zSets, zMeta, zByID, _, err := readDirect(ZoneKey(zoneKey.Zone))
				if err != nil {
					return err
				}
				zoneByID = zByID
				visibleZoneGroups := filterVisibleGroups(dedupKeepOrder(defZD.RecordGroups))
				layers = buildNamedViewLayers(
					zoneKey.Zone,
					targetSets, targetMeta, visibleViewGroups,
					zSets, zMeta, visibleZoneGroups,
					defZD.Template, allZones, groups, serial,
				)
			}
		}

		composed := dns.ComposeZoneLayers(zoneKey.Zone, layers)

		// Build an O(1) index of group RRset metadata/versions for the attached layers,
		// cloning every RRsetMeta (including *time.Time ExpiresAt) so internal pointers never escape.
		type groupSetIdxKey struct {
			group string
			owner dns.Name
			typ   dns.Type
		}
		type groupSetIdxVal struct {
			version Version
			meta    RRsetMeta
		}
		groupSetIndex := make(map[groupSetIdxKey]groupSetIdxVal)
		zoneLower := zoneKey.Zone.Lower()
		indexedGroups := make(map[string]bool)
		for _, layer := range layers {
			if (layer.Kind != dns.LayerViewGroup && layer.Kind != dns.LayerZoneGroup) || indexedGroups[layer.GroupName] {
				continue
			}
			indexedGroups[layer.GroupName] = true
			g := groups[layer.GroupName]
			if g == nil {
				continue
			}
			for _, gs := range g.sets {
				resolved, rerr := dns.ResolveGroupOwner(gs.relName, zoneLower)
				if rerr != nil {
					continue
				}
				var m RRsetMeta
				if gs.data.Meta != nil {
					m = cloneRRsetMeta(RRsetMeta{
						Disabled:  gs.data.Meta.Disabled,
						Comment:   gs.data.Meta.Comment,
						ExpiresAt: gs.data.Meta.ExpiresAt,
						AutoHints: gs.data.Meta.AutoHints,
						Weights:   gs.data.Meta.Weights,
					})
				}
				groupSetIndex[groupSetIdxKey{group: g.name, owner: resolved.Lower(), typ: gs.typ}] = groupSetIdxVal{
					version: gs.version,
					meta:    m,
				}
			}
		}

		for _, ce := range composed.Entries {
			id := SetID{Name: ce.Owner.Lower(), Type: ce.Type}
			er := EffectiveRRset{
				Owner:          id.Name,
				Type:           ce.Type,
				TTL:            ce.TTL,
				RRset:          ce.RRset,
				Origin:         ce.Origin,
				SourceGroup:    ce.SourceGroup,
				MergedFrom:     slices.Clone(ce.MergedFrom),
				Overridden:     ce.Overridden,
				Merge:          ce.Merge,
				OverrideGroups: ce.OverrideGroups,
				Active:         true,
				Disabled:       ce.Disabled,
			}
			switch ce.Origin {
			case dns.OriginDirect:
				if di, ok := targetByID[id]; ok {
					if di.item.Value.Meta != nil {
						er.Meta = cloneRRsetMeta(*di.item.Value.Meta)
					}
					er.Version = di.item.Version
					er.Author = di.author
				} else if di, ok := zoneByID[id]; ok {
					if di.item.Value.Meta != nil {
						er.Meta = cloneRRsetMeta(*di.item.Value.Meta)
					}
					er.Version = di.item.Version
					er.Author = di.author
				}
			case dns.OriginGroup:
				if info, ok := groupSetIndex[groupSetIdxKey{group: ce.SourceGroup, owner: id.Name, typ: ce.Type}]; ok {
					er.Version = info.version
					er.Meta = cloneRRsetMeta(info.meta)
				}
				if len(ce.Weights) > 0 {
					er.Meta.Weights = slices.Clone(ce.Weights)
				}
				er.Meta.AutoHints = ce.AutoHints
			}
			out = append(out, er)
		}
		for _, di := range targetInactive {
			out = append(out, makeDirectEntry(di, true))
		}
		sortEffectiveRRsets(out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func sortEffectiveRRsets(items []EffectiveRRset) {
	slices.SortStableFunc(items, func(a, b EffectiveRRset) int {
		if c := a.Owner.Compare(b.Owner); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		if a.Overridden != b.Overridden {
			if !a.Overridden {
				return -1
			}
			return 1
		}
		return 0
	})
}

// GroupHistoryQuery filters the change history of one Record Group (specs/021).
type GroupHistoryQuery struct {
	Group  string
	Owner  *string
	Type   dns.Type
	Before Version
	Limit  int
	Size   int
}

// GroupHistory lists the kept batches touching q.Group, from newest to oldest.
func (s *Store) GroupHistory(ctx context.Context, q GroupHistoryQuery) ([]HistoryBatch, error) {
	if !dns.ValidRecordGroupName(q.Group) {
		return nil, fmt.Errorf("record group %q: %w", q.Group, dns.ErrGroupName)
	}
	hq := HistoryQuery{
		Kinds:  []Kind{KindRecordGroup, KindGroupRRset},
		ID:     q.Group,
		Type:   q.Type,
		Before: q.Before,
		Limit:  q.Limit,
		Size:   q.Size,
	}
	if q.Owner != nil {
		rel, err := dns.ParseGroupOwner(*q.Owner)
		if err != nil {
			return nil, err
		}
		relLower := rel.Lower()
		hq.Name = &relLower
		hq.Kinds = []Kind{KindGroupRRset}
	} else if q.Type != 0 {
		hq.Kinds = []Kind{KindGroupRRset}
	}
	return s.History(ctx, hq)
}

// pastGroupSet is one RRset of a Record Group at some historical version.
type pastGroupSet struct {
	Item
	wins bool
}

func groupStateAt(t *txn, group string, at Version) (data []byte, created, floor Version, err error) {
	_, err = t.get(`
		WITH past (version, op) AS (
			SELECT version, op FROM change WHERE kind = 'record-group' AND id = ?1
			UNION ALL SELECT created, 'create' FROM item WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ?1
			UNION ALL SELECT floor, 'delete' FROM item WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ?1
			UNION ALL SELECT dropped, 'delete' FROM dropped_group_rrset WHERE id = ?1
		)
		SELECT coalesce((SELECT max(version) FROM past WHERE version <= ?2 AND op IN ('create', 'recreate')), zeroblob(16)),
			coalesce((SELECT max(version) FROM past WHERE version <= ?2 AND op IN ('delete', 'recreate')), zeroblob(16))`,
		[]any{group, at.bytes()}, &created, &floor)
	if err != nil {
		return nil, Version{}, Version{}, err
	}
	_, err = t.get(`
		WITH past (version, value, group_created) AS (
			SELECT version, value, group_created FROM change WHERE kind = 'record-group' AND id = ?1
			UNION ALL SELECT previous_version, previous, min(previous_version, group_created) FROM change
				WHERE kind = 'record-group' AND id = ?1
			UNION ALL SELECT version, value, zone_created FROM item
				WHERE kind = 'record-group' AND zone = x'' AND view = '' AND account = '' AND id = ?1
		)
		SELECT value FROM past WHERE version <= ?2 AND group_created >= ?3 AND value IS NOT NULL ORDER BY version DESC LIMIT 1`,
		[]any{group, at.bytes(), floor.bytes()}, &data)
	if err != nil {
		return nil, Version{}, Version{}, err
	}
	return data, created, floor, nil
}

func (s *Store) groupAt(t *txn, group string, at Version, only *dns.Name) (RecordGroupData, []pastGroupSet, error) {
	data, created, floor, err := groupStateAt(t, group, at)
	if err != nil {
		return RecordGroupData{}, nil, err
	}
	if data == nil || created.Less(floor) {
		return RecordGroupData{}, nil, fmt.Errorf("record group %q: %w", group, ErrNotFound)
	}
	args := []any{group, at.bytes(), floor.bytes()}
	one := ""
	if only != nil {
		one = " AND name = ?4"
		args = append(args, nameKey(*only))
	}
	var sets []pastGroupSet
	err = t.each(`
		WITH past (name, type, version, value, group_created) AS (
			SELECT name, type, version, value, group_created FROM group_rrset WHERE id = ?1`+one+`
			UNION ALL SELECT name, type, version, value, group_created FROM dropped_group_rrset WHERE id = ?1`+one+`
			UNION ALL SELECT name, type, version, value, group_created FROM change WHERE kind = 'group-rrset' AND id = ?1`+one+`
			UNION ALL SELECT name, type, previous_version, previous, min(previous_version, group_created) FROM change
				WHERE kind = 'group-rrset' AND id = ?1`+one+`
		)
		SELECT name, type, max(version), value FROM past WHERE version <= ?2 AND group_created >= ?3
		GROUP BY name, type ORDER BY name, type`,
		args, func(scan func(...any) error) error {
			item := Item{Key: Key{Kind: KindGroupRRset, ID: group}}
			var b []byte
			if err := scan(nameColumn{&item.Key.Name}, &item.Key.Type, &item.Version, &b); err != nil || b == nil {
				return err
			}
			item.Value = Value{Data: bytes.Clone(b)}
			sets = append(sets, pastGroupSet{Item: item})
			return nil
		})
	if err != nil {
		return RecordGroupData{}, nil, err
	}
	for start := 0; start < len(sets); {
		var states []setState
		for _, set := range sets[start:] {
			if set.Key.Name != sets[start].Key.Name {
				break
			}
			states = append(states, setState{key: set.Key, version: set.Version})
		}
		cname, others := newestOf(states)
		for i := range states {
			sets[start+i].wins = wins(states[i].key, cname, others)
		}
		start += len(states)
	}
	return ParseRecordGroupData(data), sets, nil
}

// GroupAt returns a Record Group's metadata and RRsets as they were at version at (or VersionAt(t)).
// Returns ErrNotFound if the group did not exist at that version.
func (s *Store) GroupAt(ctx context.Context, group string, at Version) (RecordGroupData, []GroupRRsetItem, error) {
	if !dns.ValidRecordGroupName(group) {
		return RecordGroupData{}, nil, fmt.Errorf("record group %q: %w", group, dns.ErrGroupName)
	}
	var gd RecordGroupData
	var out []GroupRRsetItem
	err := s.view(ctx, func(t *txn) error {
		var past []pastGroupSet
		var err error
		gd, past, err = s.groupAt(t, group, at, nil)
		if err != nil {
			return err
		}
		for _, p := range past {
			rd, derr := ParseGroupRRsetData(p.Value.Data)
			if derr != nil {
				continue
			}
			relLower := p.Key.Name.Lower()
			it := GroupRRsetItem{
				Group:      group,
				Owner:      dns.FormatGroupOwner(relLower),
				RelName:    relLower,
				Type:       p.Key.Type,
				TTL:        rd.TTL,
				Records:    rd.Records,
				Version:    p.Version,
				Active:     p.wins,
				Superseded: !p.wins,
			}
			if rd.Meta != nil {
				it.Meta = cloneGroupRRsetMeta(*rd.Meta)
			}
			out = append(out, it)
		}
		return nil
	})
	if err != nil {
		return RecordGroupData{}, nil, err
	}
	return gd, out, nil
}

// GroupRestore asks to restore older RRset values of an existing Record Group (specs/021).
type GroupRestore struct {
	Author     string
	Source     Source
	Group      string
	Scope      RestoreScope                // RestoreSet, RestoreBatch, or RestoreInstant
	Batch      Version                     // batch version (or VersionAt(t) for RestoreInstant)
	Owner      string                      // relative owner, only for RestoreSet
	Type       dns.Type                    // only for RestoreSet
	After      bool                        // restore values written by Batch instead of values before it
	Newest     Version                     // Restoration.Newest from PreviewRestoreGroup (required when committing)
	Allowed    func(context.Context) error `json:"-"`
	CanSeeZone func(dns.Name) bool         `json:"-"`
}

// RestoreGroup writes older RRset values of a Record Group in a new synchronized batch,
// automatically recompiling and re-signing all linked zones/views (specs/021).
// Dependent-zone DNSSEC signing failures never abort the restoration (D-0067); Warnings and
// NotSigned are filtered through r.CanSeeZone when provided.
func (s *Store) RestoreGroup(ctx context.Context, r GroupRestore) (Restoration, error) {
	return s.restoreGroup(ctx, r, false)
}

// PreviewRestoreGroup previews RestoreGroup without modifying the database or signing zones.
func (s *Store) PreviewRestoreGroup(ctx context.Context, r GroupRestore) (Restoration, error) {
	return s.restoreGroup(ctx, r, true)
}

func (s *Store) restoreGroup(ctx context.Context, r GroupRestore, dry bool) (Restoration, error) {
	if !dns.ValidRecordGroupName(r.Group) {
		return Restoration{}, fmt.Errorf("record group %q: %w", r.Group, dns.ErrGroupName)
	}
	if r.Scope != RestoreSet && r.Scope != RestoreBatch && r.Scope != RestoreInstant {
		return Restoration{}, ErrScope
	}
	var relName dns.Name
	if r.Scope == RestoreSet {
		if r.Type == 0 {
			return Restoration{}, ErrScope
		}
		var err error
		if relName, err = dns.ParseGroupOwner(r.Owner); err != nil {
			return Restoration{}, err
		}
		relName = relName.Lower()
	}

	gk := RecordGroupKey(r.Group)
	out := groupRestorer{GroupRestore: r, relName: relName, gk: gk}
	result, err := s.editWithOptions(ctx, r.Author, r.Source, dry, false, func(e *editor) ([]EditItem, error) {
		out.editor = e
		if err := s.permitted(ctx, r.Allowed); err != nil {
			return nil, err
		}
		grp, err := e.load(gk)
		if err != nil {
			return nil, err
		}
		if !grp.exists(gk) {
			return nil, fmt.Errorf("%s: %w", gk, ErrNotFound)
		}
		if out.out.Newest = grp.newest; !dry && r.Newest != grp.newest {
			return nil, e.zoneConflict(gk)
		}
		return out.items()
	}, nil)
	if err != nil {
		return Restoration{}, out.sized(err)
	}
	for _, p := range result.Problems {
		p.Err = out.sized(p.Err)
	}
	filterResultByCanSeeZone(&result, r.CanSeeZone)
	out.out.Result = result
	if !dry {
		out.out.Newest = result.Version
	}
	return out.out, nil
}

type groupRestorer struct {
	*editor
	GroupRestore
	relName dns.Name
	gk      Key
	out     Restoration

	names map[dns.Name][]target
	count int
}

func (r *groupRestorer) sized(err error) error {
	var invalid *InvalidError
	switch {
	case errors.As(err, &invalid):
		for _, item := range invalid.Items {
			item.Err = r.sized(item.Err)
		}
	case err == ErrBatchSize || err == ErrTooManyItems: //nolint:errorlint // sentinel check
		return &RestoreTooLargeError{Items: r.count, Err: err, scope: r.Scope}
	}
	return err
}

func (r *groupRestorer) add(t target) { r.names[t.key.Name] = append(r.names[t.key.Name], t) }

func (r *groupRestorer) leave(k Key, why error) {
	r.out.NotRestored = append(r.out.NotRestored, NotRestored{Key: k, Err: why})
}

func (r *groupRestorer) was(set pastGroupSet) target {
	if set.wins {
		return target{key: set.Key, value: set.Value}
	}
	r.leave(set.Key, ErrWasInactive)
	return target{key: set.Key}
}

func (r *groupRestorer) items() ([]EditItem, error) {
	r.names = map[dns.Name][]target{}
	var err error
	if r.Scope == RestoreInstant {
		err = r.instant(r.Batch)
	} else {
		err = r.batch()
	}
	if err != nil {
		return nil, err
	}
	var items []EditItem
	for name, targets := range r.names {
		found, err := r.name(name, targets)
		if err != nil {
			return nil, err
		}
		items = append(items, found...)
	}
	slices.SortFunc(items, func(a, b EditItem) int { return compareSets(a.Key, b.Key) })
	slices.SortFunc(r.out.Later, func(a, b LaterChange) int { return compareSets(a.Key, b.Key) })
	slices.SortStableFunc(r.out.NotRestored, func(a, b NotRestored) int { return compareSets(a.Key, b.Key) })
	if r.count = len(items); r.count == 0 {
		return nil, invalidBatch(ErrNothingToRestore)
	}
	return items, nil
}

func (r *groupRestorer) instant(at Version) error {
	_, past, err := r.store.groupAt(r.t, r.Group, at, nil)
	if err != nil {
		return fmt.Errorf("at that instant: %w", err)
	}
	there := map[Key]struct{}{}
	for _, set := range past {
		there[set.Key] = struct{}{}
		r.add(r.was(set))
	}
	err = r.t.each("SELECT name, type FROM group_rrset WHERE id = ? AND value IS NOT NULL", []any{r.Group},
		func(scan func(...any) error) error {
			set := Key{Kind: KindGroupRRset, ID: r.Group}
			err := scan(nameColumn{&set.Name}, &set.Type)
			if _, ok := there[set]; !ok {
				r.add(target{key: set})
			}
			return err
		})
	if err != nil {
		return err
	}
	return r.t.each("SELECT DISTINCT kind FROM change WHERE id = ? AND version > ? AND kind = 'record-group'",
		[]any{r.Group, at.bytes()}, func(scan func(...any) error) error {
			var kind Kind
			if err := scan(&kind); err != nil {
				return err
			}
			r.leave(r.gk, ErrNotRestorable)
			return nil
		})
}

func (r *groupRestorer) batch() error {
	changes, err := r.store.readChanges(r.t, r.Batch, "id = ? AND kind IN ('record-group', 'group-rrset')", []any{r.Group})
	if err != nil {
		return err
	}
	if !r.After && slices.ContainsFunc(changes, func(c Change) bool { return c.Key.Kind == KindRecordGroup && c.Op == OpDelete }) {
		if r.Scope == RestoreSet {
			return r.droppedSet()
		}
		return r.instant(r.Batch.before())
	}
	byName := map[dns.Name][]Change{}
	for _, c := range changes {
		switch {
		case r.Scope == RestoreSet && (c.Key.Kind != KindGroupRRset || c.Key.Name != r.relName || c.Key.Type != r.Type):
			continue
		case c.Key.Kind != KindGroupRRset:
			r.leave(c.Key, ErrNotRestorable)
			continue
		}
		if err := r.later(c.Key); err != nil {
			return err
		}
		byName[c.Key.Name] = append(byName[c.Key.Name], c)
	}
	if len(byName) == 0 && len(r.out.NotRestored) == 0 {
		return fmt.Errorf("batch %s in %s: %w", r.Batch, r.gk, ErrNotFound)
	}
	for name, cs := range byName {
		if r.After {
			for _, c := range cs {
				r.add(target{key: c.Key, value: c.Value})
			}
		} else if err := r.before(name, cs); err != nil {
			return err
		}
	}
	return nil
}

func (r *groupRestorer) droppedSet() error {
	_, past, err := r.store.groupAt(r.t, r.Group, r.Batch.before(), &r.relName)
	if err != nil {
		return fmt.Errorf("at that instant: %w", err)
	}
	i := slices.IndexFunc(past, func(set pastGroupSet) bool { return set.Key.Type == r.Type })
	if i < 0 {
		return fmt.Errorf("batch %s in %s: %w", r.Batch, r.gk, ErrNotFound)
	}
	set := past[i]
	cur, err := r.load(set.Key)
	if err != nil {
		return err
	}
	if r.Batch.Less(cur.version) {
		r.out.Later = append(r.out.Later, LaterChange{Key: set.Key, Version: cur.version})
	}
	r.add(r.was(set))
	return nil
}

func (r *groupRestorer) later(k Key) error {
	set, err := r.load(k)
	if err != nil {
		return err
	}
	grp, err := r.load(r.gk)
	if err != nil {
		return err
	}
	if last := set.known(grp.floor); r.Batch.Less(last) {
		r.out.Later = append(r.out.Later, LaterChange{Key: k, Version: last})
	}
	return nil
}

func (r *groupRestorer) before(name dns.Name, changes []Change) error {
	var past []pastGroupSet
	sets, err := r.setsOf(changes[0].Key)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(changes, func(c Change) bool { return c.Key.Type == dns.TypeCNAME }) ||
		slices.ContainsFunc(sets, func(set setState) bool { return set.key.Type == dns.TypeCNAME }) {
		if _, past, err = r.store.groupAt(r.t, r.Group, r.Batch.before(), &name); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	back := map[bool]bool{}
	for _, c := range changes {
		i := slices.IndexFunc(past, func(set pastGroupSet) bool { return set.Key == c.Key && set.Version == c.PreviousVersion })
		if i >= 0 {
			r.add(r.was(past[i]))
		} else {
			r.add(target{key: c.Key, value: c.Previous})
		}
		if !c.Previous.IsZero() && (i < 0 || past[i].wins) {
			back[c.Key.Type == dns.TypeCNAME] = true
		}
	}
	for _, set := range past {
		if set.wins || !back[set.Key.Type != dns.TypeCNAME] || slices.ContainsFunc(changes, func(c Change) bool { return c.Key == set.Key }) {
			continue
		}
		if slices.ContainsFunc(sets, func(now setState) bool { return now.active && now.key == set.Key && now.version == set.Version }) {
			r.add(r.was(set))
		}
	}
	return nil
}

func (r *groupRestorer) name(name dns.Name, targets []target) (items []EditItem, err error) {
	at := Key{Kind: KindGroupRRset, ID: r.Group, Name: name}
	sets, err := r.setsOf(at)
	if err != nil {
		return nil, err
	}
	var inactive []Key
	for _, t := range targets {
		i := slices.IndexFunc(sets, func(set setState) bool { return set.key == t.key })
		var base Version
		if i >= 0 {
			base = sets[i].version
		}
		if t.value.IsZero() {
			switch {
			case i < 0:
			case sets[i].active:
				items = append(items, EditItem{Key: t.key, Base: base})
				sets = slices.Delete(sets, i, i+1)
			default:
				inactive = append(inactive, t.key)
			}
			continue
		}
		if i >= 0 && sets[i].active {
			now, err := r.load(t.key)
			if err != nil {
				return nil, err
			}
			want, err := t.value.encode(t.key)
			if err != nil {
				return nil, err
			}
			if bytes.Equal(want, now.value) {
				continue
			}
		}
		items = append(items, EditItem{Key: t.key, Base: base, Value: t.value})
		if i < 0 {
			i, sets = len(sets), append(sets, setState{key: t.key})
		}
		sets[i].version = r.version
	}
	for again := true; again; {
		again = false
		cname, others := newestOf(sets)
		for i, set := range sets {
			if slices.Contains(inactive, set.key) && wins(set.key, cname, others) {
				items = append(items, EditItem{Key: set.key, Base: set.version})
				sets = slices.Delete(sets, i, i+1)
				again = true
				break
			}
		}
	}
	return items, nil
}
