package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// ErrInvalidRegex is returned by SearchRecords when a regex search query is malformed
// or uses syntax outside RE2 linear regular expressions (specs/024 §3).
var ErrInvalidRegex = errors.New("invalid regular expression")

// Limits and defaults for cross-zone record search and lazy domain tree expansion (specs/024).
const (
	DefaultMaxSearchResults = 5000
	MaxSearchQueryLen       = 255

	DefaultZoneTreeDepth = 1
	MaxZoneTreeDepth     = 4
	DefaultZoneTreeLimit = 100
	MaxZoneTreeLimit     = 1000
	MaxTreeRecordPreview = 3
)

// SearchMatchMode selects how SearchRecords matches names and/or values (specs/024 §3).
type SearchMatchMode string

const (
	SearchMatchAuto      SearchMatchMode = "auto"
	SearchMatchExact     SearchMatchMode = "exact"
	SearchMatchSubstring SearchMatchMode = "substring"
	SearchMatchWildcard  SearchMatchMode = "wildcard"
	SearchMatchRegex     SearchMatchMode = "regex"
)

// SearchScope selects which record fields SearchRecords evaluates (specs/024 §3).
type SearchScope string

const (
	SearchScopeName  SearchScope = "name"
	SearchScopeValue SearchScope = "value"
	SearchScopeBoth  SearchScope = "both"
)

// SearchSource restricts SearchRecords to specific record origins (specs/024 §3).
type SearchSource string

const (
	SearchSourceAll      SearchSource = "all"
	SearchSourceDirect   SearchSource = "direct"
	SearchSourceGroup    SearchSource = "group"
	SearchSourceGenerate SearchSource = "generate"
)

// SearchResultKind identifies whether a SearchRecordMatch came from a zone/view or a Record Group definition.
type SearchResultKind string

const (
	SearchKindZoneRecord  SearchResultKind = "zone_record"
	SearchKindGroupRecord SearchResultKind = "group_record"
)

// SearchOrigin identifies the provenance of a record in search and tree responses.
type SearchOrigin string

const (
	SearchOriginDirect   SearchOrigin = SearchOrigin(dns.OriginDirect)
	SearchOriginGroup    SearchOrigin = SearchOrigin(dns.OriginGroup)
	SearchOriginGenerate SearchOrigin = "generate"
	SearchOriginTemplate SearchOrigin = SearchOrigin(dns.OriginTemplate)
)

// SearchZoneScope defines one pre-authorized (zone, view) visible to the caller (specs/022, specs/024 RF-05).
type SearchZoneScope struct {
	Zone dns.Name
	// View is "" for @default or the name of a named view.
	View string
	// DefaultViewReadable must be false when the caller has role "none" on @default in
	// views_mode "explicit" (specs/022 §1.B); when false, SearchRecords never returns or
	// exposes records inherited from @default, default-view groups, or default-view templates.
	DefaultViewReadable bool
}

// SearchRecordsRequest configures an in-memory cross-zone record search (specs/024 §3).
type SearchRecordsRequest struct {
	Query                   string
	MatchMode               SearchMatchMode // defaults to SearchMatchAuto
	Scope                   SearchScope     // defaults to SearchScopeName
	Type                    dns.Type        // 0 = any type
	Source                  SearchSource    // defaults to SearchSourceAll
	IncludeDisabled         bool
	IncludeGroupDefinitions bool
	MaxResults              int // <= 0 defaults to DefaultMaxSearchResults (5000)

	// Pre-filtered authorized caller scope (specs/022, specs/024 RF-05).
	Zones          []SearchZoneScope
	Groups         []string
	CanSeeGroup    func(group string) bool
	CanSeeZoneView func(zone dns.Name, view string) bool
	// CanSeeRecord optionally enforces fine-grained record-level authorization (specs/022
	// record_rules) before items are emitted or counted against MaxResults/Truncated.
	// When nil, all records within the authorized (zone, view) scope are visible.
	// Any non-nil error aborts SearchRecords immediately.
	CanSeeRecord func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error)
}

// SearchRecordMatch is one matching zone RRset, group definition RRset, or O(1) synthesized
// $GENERATE record returned by SearchRecords.
type SearchRecordMatch struct {
	Kind           SearchResultKind `json:"kind"`
	Zone           dns.Name         `json:"zone,omitempty"`
	View           string           `json:"view,omitempty"`
	FQDN           dns.Name         `json:"fqdn,omitempty"`
	RelativeName   string           `json:"relative_name"`
	Type           dns.Type         `json:"type"`
	TTL            uint32           `json:"ttl"`
	Records        []string         `json:"records"`
	Active         bool             `json:"active"`
	Disabled       bool             `json:"disabled,omitempty"`
	Origin         SearchOrigin     `json:"origin"`
	SourceGroup    string           `json:"source_group,omitempty"`
	MergedFrom     []string         `json:"merged_from,omitempty"`
	Overridden     bool             `json:"overridden,omitempty"`
	GenerateRuleID string           `json:"generate_rule_id,omitempty"`
	InheritedPair  bool             `json:"inherited_pair,omitempty"`
	ExactMatch     bool             `json:"exact_match,omitempty"`
	MatchedOn      string           `json:"matched_on,omitempty"`
}

// SearchRecordsResult holds the deterministic matches and truncation metadata of SearchRecords.
type SearchRecordsResult struct {
	Items              []SearchRecordMatch `json:"items"`
	TotalCount         int                 `json:"total_count"`
	Truncated          bool                `json:"truncated"`
	EffectiveMatchMode SearchMatchMode     `json:"effective_match_mode"`
}

// ZoneTreeRequest configures lazy hierarchical right-to-left expansion of one zone/view (specs/024 §2).
type ZoneTreeRequest struct {
	Zone                dns.Name
	View                string
	DefaultViewReadable bool
	Prefix              string // relative subtree path ("" for zone root, "k8s", "prod.k8s", ...)
	Depth               int    // 1..MaxZoneTreeDepth (default 1)
	IncludeInherited    bool
	IncludeDisabled     bool
	Limit               int    // 1..MaxZoneTreeLimit (default 100)
	Cursor              string // canonical label key of last returned child
	CanSeeGroup         func(group string) bool
	// CanSeeRecord optionally enforces fine-grained record-level authorization (specs/022
	// record_rules) before creating tree nodes or incrementing any node, ancestor, or total
	// counters. When nil, all records within the authorized (zone, view) are visible.
	// Any non-nil error aborts ZoneTreeBranch immediately.
	CanSeeRecord func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error)
}

// TreeRRsetSummary describes one RRset attached directly to a ZoneTreeNode.
type TreeRRsetSummary struct {
	Type        dns.Type     `json:"type"`
	TTL         uint32       `json:"ttl"`
	RecordCount int          `json:"record_count"`
	Preview     []string     `json:"preview,omitempty"`
	Active      bool         `json:"active"`
	Disabled    bool         `json:"disabled,omitempty"`
	Origin      SearchOrigin `json:"origin"`
	SourceGroup string       `json:"source_group,omitempty"`
	MergedFrom  []string     `json:"merged_from,omitempty"`
	Overridden  bool         `json:"overridden,omitempty"`
}

// ZoneTreeNode represents one hierarchical label node inside a zone or named view.
type ZoneTreeNode struct {
	Label           string             `json:"label"`
	RelativeName    string             `json:"relative_name"`
	FQDN            dns.Name           `json:"fqdn"`
	HasChildren     bool               `json:"has_children"`
	ChildCount      int                `json:"child_count"`
	RRsetCount      int                `json:"rrset_count"`
	OwnRRsetCount   int                `json:"own_rrset_count"`
	GroupRRsetCount int                `json:"group_rrset_count"`
	Records         []TreeRRsetSummary `json:"records,omitempty"`
	Children        []ZoneTreeNode     `json:"children,omitempty"`
	NextCursor      string             `json:"next_cursor,omitempty"`
}

// ZoneTreeResult is the paginated lazy-expansion response of Store.ZoneTreeBranch.
type ZoneTreeResult struct {
	Zone              dns.Name           `json:"zone"`
	View              string             `json:"view,omitempty"`
	Prefix            string             `json:"prefix,omitempty"`
	Disabled          bool               `json:"disabled,omitempty"`
	TotalChildren     int                `json:"total_children"`
	TotalRRsetCount   int                `json:"total_rrset_count"`
	NextCursor        string             `json:"next_cursor,omitempty"`
	Children          []ZoneTreeNode     `json:"children,omitempty"`
	Records           []TreeRRsetSummary `json:"records,omitempty"`
	GenerateRuleCount int                `json:"generate_rule_count"`
	LinkedGroups      []string           `json:"linked_groups,omitempty"`
}

// --- Query compilation and matching (RE2 linear, zero-allocation fast paths) ---

type searchMatcher struct {
	mode            SearchMatchMode
	scope           SearchScope
	qLower          []byte
	qNorm           []byte
	qLowerStr       string
	qNormStr        string
	re              *regexp.Regexp
	reLower         *regexp.Regexp // ASCII-lowercased DFA fast path for wildcard name matching
	wantTrailingDot bool
	concreteFQDN    dns.Name
	hasConcreteFQDN bool
	concreteIP      netip.Addr
	hasConcreteIP   bool
	concreteIPBytes []byte
	concreteIPStr   string
}

func compileSearchMatcher(q string, mode SearchMatchMode, scope SearchScope) (searchMatcher, error) {
	if scope == "" {
		scope = SearchScopeName
	}
	switch scope {
	case SearchScopeName, SearchScopeValue, SearchScopeBoth:
	default:
		return searchMatcher{}, fmt.Errorf("invalid search scope %q: %w", scope, ErrInvalidInput)
	}

	if mode == "" {
		mode = SearchMatchAuto
	}
	switch mode {
	case SearchMatchAuto, SearchMatchExact, SearchMatchSubstring, SearchMatchWildcard, SearchMatchRegex:
	default:
		return searchMatcher{}, fmt.Errorf("invalid search match mode %q: %w", mode, ErrInvalidInput)
	}

	if len(q) > MaxSearchQueryLen*4 || utf8.RuneCountInString(q) > MaxSearchQueryLen {
		return searchMatcher{}, fmt.Errorf("search query exceeds %d characters: %w", MaxSearchQueryLen, ErrInvalidInput)
	}

	resolvedMode := mode
	pattern := q
	if mode == SearchMatchAuto && len(q) > 0 {
		switch {
		case len(q) >= 2 && q[0] == '/' && q[len(q)-1] == '/':
			resolvedMode = SearchMatchRegex
			pattern = q[1 : len(q)-1]
			if pattern == "" {
				return searchMatcher{}, fmt.Errorf("%w: empty pattern", ErrInvalidRegex)
			}
		case strings.ContainsAny(q, "*?"):
			resolvedMode = SearchMatchWildcard
		}
	}

	m := searchMatcher{
		mode:  resolvedMode,
		scope: scope,
	}
	if len(q) == 0 {
		return m, nil
	}

	switch resolvedMode {
	case SearchMatchRegex:
		re, err := compileRE2CaseInsensitive(pattern)
		if err != nil {
			return searchMatcher{}, err
		}
		m.re = re
		m.wantTrailingDot = strings.Contains(pattern, `\.`) &&
			(strings.HasSuffix(pattern, `\.`) || strings.Contains(pattern, `\.$`))
		return m, nil

	case SearchMatchWildcard:
		re, reLower, err := compileWildcardRE2(pattern)
		if err != nil {
			return searchMatcher{}, err
		}
		m.re = re
		m.reLower = reLower
		m.wantTrailingDot = len(pattern) > 1 && strings.HasSuffix(pattern, ".")
		return m, nil

	default:
		trimmed := strings.TrimSpace(pattern)
		if (resolvedMode == SearchMatchExact || resolvedMode == SearchMatchAuto) && trimmed != "" {
			m.qLowerStr = strings.ToLower(trimmed)
		} else {
			m.qLowerStr = strings.ToLower(pattern)
		}
		m.qLower = []byte(m.qLowerStr)
		m.qNormStr = trimUnescapedTrailingDot(strings.ToLower(trimmed))
		m.qNorm = []byte(m.qNormStr)

		if addr, err := netip.ParseAddr(trimmed); err == nil && addr.IsValid() && addr.Zone() == "" {
			addr = addr.Unmap()
			m.concreteIP = addr
			m.hasConcreteIP = true
			m.concreteIPStr = addr.String()
			m.concreteIPBytes = []byte(m.concreteIPStr)
		}
		if (resolvedMode == SearchMatchAuto || resolvedMode == SearchMatchExact) &&
			trimmed != "" && !strings.ContainsAny(trimmed, " \t\r\n") {
			if n, err := dns.ParseName(trimmed); err == nil && !n.IsRoot() {
				m.concreteFQDN = n.Lower()
				m.hasConcreteFQDN = true
			}
		}
		return m, nil
	}
}

func trimUnescapedTrailingDot(s string) string {
	if s == "." {
		return "."
	}
	if trimmed, ok := strings.CutSuffix(s, "."); ok {
		if (len(trimmed)-len(strings.TrimRight(trimmed, `\`)))%2 == 0 {
			return trimmed
		}
	}
	return s
}

func compileRE2CaseInsensitive(pattern string) (*regexp.Regexp, error) {
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		var synErr *syntax.Error
		if errors.As(err, &synErr) {
			return nil, fmt.Errorf("%w: %s", ErrInvalidRegex, synErr.Code)
		}
		return nil, ErrInvalidRegex
	}
	return re, nil
}

func compileWildcardRE2(pattern string) (re *regexp.Regexp, reLower *regexp.Regexp, err error) {
	var b strings.Builder
	b.Grow(len(pattern)*2 + 8)
	b.WriteString("(?is)^")
	asciiOnly := true
	for _, r := range pattern {
		if r >= utf8.RuneSelf {
			asciiOnly = false
		}
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteByte('$')
	re, err = regexp.Compile(b.String())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: wildcard compilation failed", ErrInvalidRegex)
	}
	if asciiOnly {
		var lb strings.Builder
		lb.Grow(len(pattern)*2 + 6)
		lb.WriteString("(?s)^")
		for i := range len(pattern) {
			c := pattern[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			switch c {
			case '*':
				lb.WriteString(".*")
			case '?':
				lb.WriteByte('.')
			default:
				lb.WriteString(regexp.QuoteMeta(string(c)))
			}
		}
		lb.WriteByte('$')
		reLower, _ = regexp.Compile(lb.String())
	}
	return re, reLower, nil
}

func (m *searchMatcher) matchFQDN(fqdnNoDot, fqdnWithDot []byte) (matched, exact bool) {
	switch m.mode {
	case SearchMatchExact:
		if bytes.Equal(fqdnNoDot, m.qNorm) {
			return true, true
		}
		return false, false
	case SearchMatchAuto:
		if bytes.Equal(fqdnNoDot, m.qNorm) {
			return true, true
		}
		if bytes.Contains(fqdnWithDot, m.qLower) {
			return true, false
		}
		return false, false
	case SearchMatchSubstring:
		return bytes.Contains(fqdnWithDot, m.qLower), false
	case SearchMatchWildcard:
		target := fqdnNoDot
		if m.wantTrailingDot {
			target = fqdnWithDot
		}
		if m.reLower != nil {
			return m.reLower.Match(target), false
		}
		return m.re.Match(target), false
	case SearchMatchRegex:
		if m.re.Match(fqdnNoDot) {
			return true, false
		}
		if m.wantTrailingDot && m.re.Match(fqdnWithDot) {
			return true, false
		}
		return false, false
	default:
		return false, false
	}
}

func (m *searchMatcher) matchGroupOwner(relOwner string) (matched, exact bool) {
	switch m.mode {
	case SearchMatchExact:
		if strings.ToLower(relOwner) == m.qNormStr {
			return true, true
		}
		return false, false
	case SearchMatchAuto:
		low := strings.ToLower(relOwner)
		if low == m.qNormStr {
			return true, true
		}
		return strings.Contains(low, m.qLowerStr), false
	case SearchMatchSubstring:
		return strings.Contains(strings.ToLower(relOwner), m.qLowerStr), false
	case SearchMatchWildcard, SearchMatchRegex:
		return m.re.MatchString(relOwner), false
	default:
		return false, false
	}
}

func (m *searchMatcher) matchValueBytes(raw []byte, lowerScratch *[]byte) (matched, exact bool) {
	switch m.mode {
	case SearchMatchRegex, SearchMatchWildcard:
		if m.re.Match(raw) {
			return true, false
		}
		if len(raw) > 1 && raw[len(raw)-1] == '.' && !m.wantTrailingDot && m.re.Match(raw[:len(raw)-1]) {
			return true, false
		}
		return false, false

	default:
		low := lowerBytesInto(raw, lowerScratch)
		if m.mode == SearchMatchExact || m.mode == SearchMatchAuto {
			if bytes.Equal(low, m.qLower) ||
				(len(low) > 1 && low[len(low)-1] == '.' && bytes.Equal(low[:len(low)-1], m.qNorm)) ||
				(m.hasConcreteIP && bytes.Equal(low, m.concreteIPBytes)) {
				return true, true
			}
			if m.mode == SearchMatchExact {
				return false, false
			}
		}
		if bytes.Contains(low, m.qLower) || (m.hasConcreteIP && bytes.Contains(low, m.concreteIPBytes)) {
			return true, false
		}
		return false, false
	}
}

func lowerBytesInto(src []byte, scratch *[]byte) []byte {
	ascii := true
	for _, b := range src {
		if b >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if !ascii {
		low := bytes.ToLower(src)
		*scratch = append((*scratch)[:0], low...)
		return *scratch
	}
	buf := (*scratch)[:0]
	if cap(buf) < len(src) {
		buf = make([]byte, len(src))
	} else {
		buf = buf[:len(src)]
	}
	for i, b := range src {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		buf[i] = b
	}
	*scratch = buf
	return buf
}

// --- Zero-allocation wire/name/RDATA formatting helpers ---

// appendLowerNameText appends the canonical lowercased dotted text of wire (from Name.AppendWire)
// into dst without heap allocation. The output always ends with '.'.
func appendLowerNameText(dst, wire []byte) []byte {
	if len(wire) <= 1 {
		return append(dst, '.')
	}
	for i := 0; i < len(wire)-1; {
		l := int(wire[i])
		end := i + 1 + l
		for j := i + 1; j < end; j++ {
			c := wire[j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			switch {
			case c <= ' ' || c > '~':
				dst = append(dst, '\\', '0'+c/100, '0'+c/10%10, '0'+c%10)
			case c == '.' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$' || c == '\\':
				dst = append(dst, '\\', c)
			default:
				dst = append(dst, c)
			}
		}
		dst = append(dst, '.')
		i = end
	}
	return dst
}

// appendRecordText appends presentation-format RDATA for (typ, data) into dst, with a
// zero-allocation fast path for A and AAAA addresses.
func appendRecordText(dst []byte, typ dns.Type, data []byte) []byte {
	switch typ {
	case dns.TypeA:
		if len(data) == 4 {
			return netip.AddrFrom4([4]byte(data)).AppendTo(dst)
		}
	case dns.TypeAAAA:
		if len(data) == 16 {
			return netip.AddrFrom16([16]byte(data)).AppendTo(dst)
		}
	}
	return dns.AppendData(dst, typ, data)
}

func formatRRsetRecords(rr dns.RRset, limit int) []string {
	n := rr.Len()
	if n == 0 {
		return nil
	}
	if limit > 0 && n > limit {
		n = limit
	}
	out := make([]string, 0, n)
	var buf []byte
	for rec := range rr.Records() {
		buf = appendRecordText(buf[:0], rr.Type, rec.Data)
		out = append(out, string(buf))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func formatValueRecords(typ dns.Type, val Value, limit int) (records []string, count int) {
	if val.RRset != nil {
		return formatRRsetRecords(*val.RRset, limit), val.RRset.Len()
	}
	if val.Raw == nil || len(val.Raw.Data) == 0 {
		return nil, 0
	}
	count = len(val.Raw.Data)
	n := count
	if limit > 0 && n > limit {
		n = limit
	}
	out := make([]string, 0, n)
	var buf []byte
	for i := range n {
		buf = appendRecordText(buf[:0], typ, val.Raw.Data[i])
		out = append(out, string(buf))
	}
	return out, count
}

func valueTTL(val Value) uint32 {
	if val.RRset != nil {
		return val.RRset.TTL
	}
	if val.Raw != nil {
		return val.Raw.TTL
	}
	return 0
}

func relativeOwnerString(owner, zone dns.Name) string {
	ownerLow := owner.Lower()
	zoneLow := zone.Lower()
	if ownerLow.Equal(zoneLow) {
		return "@"
	}
	var ownerWireBuf, zoneWireBuf [dns.MaxNameLen]byte
	ow := ownerLow.AppendWire(ownerWireBuf[:0])
	zw := zoneLow.AppendWire(zoneWireBuf[:0])
	if len(ow) <= len(zw) {
		return strings.TrimSuffix(ownerLow.String(), ".")
	}
	relLen := len(ow) - len(zw)
	ow[relLen] = 0
	var txt [dns.MaxNameLen * 4]byte
	formatted := appendLowerNameText(txt[:0], ow[:relLen+1])
	return string(formatted[:len(formatted)-1])
}

// escapeDNSLabel formats one raw wire label with the exact escaping rules of dns.Name.String().
func escapeDNSLabel(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch {
		case c <= ' ' || c > '~':
			b.Write([]byte{'\\', '0' + c/100, '0' + c/10%10, '0' + c%10})
		case c == '.' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$' || c == '\\':
			b.Write([]byte{'\\', c})
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// relativeLabelsBelow extracts the lowercased escaped labels of owner strictly below parent
// in left-to-right order (empty slice when owner == parent).
func relativeLabelsBelow(owner, parent dns.Name, ownerBuf, parentBuf *[dns.MaxNameLen]byte) []string {
	ow := owner.AppendWire(ownerBuf[:0])
	pw := parent.AppendWire(parentBuf[:0])
	if len(ow) <= len(pw) {
		return nil
	}
	body := ow[:len(ow)-len(pw)]
	count := 0
	for i := 0; i < len(body); i += 1 + int(body[i]) {
		count++
	}
	labels := make([]string, 0, count)
	for i := 0; i < len(body); {
		l := int(body[i])
		labels = append(labels, escapeDNSLabel(body[i+1:i+1+l]))
		i += 1 + l
	}
	return labels
}

// --- In-memory layer attribution (0 SQLite reads for active records) ---

type groupSetRef struct {
	group   string
	visible bool
	merge   bool
	set     *recordGroupRRset
	allowNS bool
}

type setGroupOverlay struct {
	entries []groupSetRef // in strict precedence order for one tier (view groups or zone groups)
}

type zoneAttrIndex struct {
	zoneLower           dns.Name
	view                string
	defaultViewReadable bool
	zc                  *zoneCopy
	def                 *zoneCopy
	canSeeGroup         func(string) bool
	copies              *zoneCopies

	// fastDirect is true when every active RRset in zc.zone is unconditionally OriginDirect
	// with zero attached groups, templates, or view isolation restrictions.
	fastDirect bool

	viewOwnSet map[SetID]struct{}
	defOwnSet  map[SetID]struct{} // nil when !def.hasOwnSets (checked directly on def.zone)
	viewGroups map[SetID]setGroupOverlay
	defGroups  map[SetID]setGroupOverlay
}

func newZoneAttrIndex(
	copies *zoneCopies,
	zoneLower dns.Name,
	view string,
	zc, def *zoneCopy,
	defaultViewReadable bool,
	canSeeGroup func(string) bool,
) *zoneAttrIndex {
	idx := &zoneAttrIndex{
		zoneLower:           zoneLower,
		view:                view,
		defaultViewReadable: defaultViewReadable,
		zc:                  zc,
		def:                 def,
		canSeeGroup:         canSeeGroup,
		copies:              copies,
	}

	if view == "" {
		if len(zc.recordGroups) == 0 && !zc.hasOwnSets {
			idx.fastDirect = true
			return idx
		}
		if zc.hasOwnSets {
			idx.viewOwnSet = make(map[SetID]struct{}, len(zc.ownSets))
			for _, id := range zc.ownSets {
				idx.viewOwnSet[id] = struct{}{}
			}
		}
		idx.viewGroups = buildGroupOverlay(copies, zoneLower, zc.recordGroups, canSeeGroup)
		return idx
	}

	// Named view.
	if defaultViewReadable && len(zc.recordGroups) == 0 && len(def.recordGroups) == 0 && !def.hasOwnSets {
		idx.fastDirect = true
		return idx
	}

	idx.viewOwnSet = make(map[SetID]struct{}, len(zc.ownSets))
	for _, id := range zc.ownSets {
		idx.viewOwnSet[id] = struct{}{}
	}
	idx.viewGroups = buildGroupOverlay(copies, zoneLower, zc.recordGroups, canSeeGroup)
	// Always index def.recordGroups too: when !defaultViewReadable we inspect it solely to
	// detect whether a default-view merge:true group contaminated zc.zone's merged RRset so we
	// can strip/recompose cleanly without leaking default-view records!
	idx.defGroups = buildGroupOverlay(copies, zoneLower, def.recordGroups, canSeeGroup)
	if defaultViewReadable && def.hasOwnSets {
		idx.defOwnSet = make(map[SetID]struct{}, len(def.ownSets))
		for _, id := range def.ownSets {
			idx.defOwnSet[id] = struct{}{}
		}
	}
	return idx
}

func buildGroupOverlay(copies *zoneCopies, zoneLower dns.Name, groupNames []string, canSeeGroup func(string) bool) map[SetID]setGroupOverlay {
	if len(groupNames) == 0 || copies == nil || len(copies.groups) == 0 {
		return nil
	}
	var out map[SetID]setGroupOverlay
	for _, gName := range groupNames {
		g := copies.groups[gName]
		if g == nil || g.data.Disabled || len(g.sets) == 0 {
			continue
		}
		visible := canSeeGroup == nil || canSeeGroup(gName)
		for i := range g.sets {
			gs := &g.sets[i]
			if gs.data.Meta != nil && gs.data.Meta.Disabled {
				continue
			}
			if gs.relName.IsRoot() && gs.typ == dns.TypeNS && !g.data.AllowApexNS {
				continue
			}
			resolved, err := dns.ResolveGroupOwner(gs.relName, zoneLower)
			if err != nil {
				continue
			}
			id := SetID{Name: resolved.Lower(), Type: gs.typ}
			if out == nil {
				out = make(map[SetID]setGroupOverlay)
			}
			ov := out[id]
			ov.entries = append(ov.entries, groupSetRef{
				group:   gName,
				visible: visible,
				merge:   gs.data.Meta != nil && gs.data.Meta.Merge,
				set:     gs,
				allowNS: g.data.AllowApexNS,
			})
			out[id] = ov
		}
	}
	return out
}

type setAttribution struct {
	origin      SearchOrigin
	sourceGroup string
	mergedFrom  []string
	overridden  bool
	hidden      bool
	// cleanRRset, when non-nil, replaces zc.zone's RRset (used when recomposing strictly
	// visible group layers in memory without @default or invisible merge contamination).
	cleanRRset *dns.RRset
	// needSQLiteOwn is true only in the rare edge case where a direct own RRset in zc.zone was
	// merged with an invisible group or (under !defaultViewReadable) a default-view merge group.
	needSQLiteOwn bool
	// fromDefOwn is true when a named view (DefaultViewReadable: true) inherited this direct
	// RRset from Tier 3 (LayerZoneOwn on @default), so SQLite hydration and clean recomposition
	// must read ZoneKey(zone) and compose solely LayerZoneOwn + def.recordGroups.
	fromDefOwn bool
}

func (idx *zoneAttrIndex) hasDefOwn(id SetID) bool {
	if idx.defOwnSet != nil {
		_, ok := idx.defOwnSet[id]
		return ok
	}
	if idx.def == nil || idx.def.zone == nil {
		return false
	}
	_, ok := idx.def.zone.FindSet(id.Name, id.Type)
	return ok
}

func (idx *zoneAttrIndex) isDirectOwn(id SetID) bool {
	if idx.view == "" {
		if !idx.zc.hasOwnSets {
			return true
		}
		_, ok := idx.viewOwnSet[id]
		return ok
	}
	_, ok := idx.viewOwnSet[id]
	return ok
}

// attribute computes origin, source_group, merged_from, overridden, and visibility for one
// active RRset from zc.zone in memory.
func (idx *zoneAttrIndex) attribute(id SetID, rr dns.RRset) setAttribution {
	if idx.fastDirect {
		return setAttribution{origin: SearchOriginDirect}
	}

	// Default view (or named view with !DefaultViewReadable -> handled via isolated scan too).
	if idx.view == "" {
		if idx.isDirectOwn(id) {
			return idx.attributeDirect(id, rr, idx.viewGroups[id].entries, nil)
		}
		return idx.attributeFromGroups(id, rr, idx.viewGroups[id].entries, nil, true)
	}

	// Named view with DefaultViewReadable == false: ONLY view own + view groups.
	if !idx.defaultViewReadable {
		if idx.isDirectOwn(id) {
			attr := idx.attributeDirect(id, rr, idx.viewGroups[id].entries, nil)
			if hasAnyMergeEntry(idx.defGroups[id].entries) {
				attr.needSQLiteOwn = true
			}
			return attr
		}
		return idx.attributeFromGroups(id, rr, idx.viewGroups[id].entries, idx.defGroups[id].entries, false)
	}

	// Named view with DefaultViewReadable == true: full 5-tier precedence.
	// Tier 1: LayerViewOwn
	if idx.isDirectOwn(id) {
		return idx.attributeDirect(id, rr, idx.viewGroups[id].entries, idx.defGroups[id].entries)
	}
	// Tier 2: LayerViewGroup
	if vEntries := idx.viewGroups[id].entries; len(vEntries) > 0 {
		return idx.attributeFromGroups(id, rr, vEntries, idx.defGroups[id].entries, true)
	}
	// Tier 3: LayerZoneOwn
	if idx.hasDefOwn(id) {
		attr := idx.attributeDirect(id, rr, idx.defGroups[id].entries, nil)
		attr.fromDefOwn = true
		return attr
	}
	// Tier 4: LayerZoneGroup
	if dEntries := idx.defGroups[id].entries; len(dEntries) > 0 {
		return idx.attributeFromGroups(id, rr, dEntries, nil, true)
	}
	// Tier 5: LayerTemplate / alias
	return setAttribution{origin: SearchOriginTemplate}
}

func (idx *zoneAttrIndex) attributeDirect(id SetID, rr dns.RRset, tier1Groups, tier2Groups []groupSetRef) setAttribution {
	attr := setAttribution{origin: SearchOriginDirect}
	isSingleton := id.Type == dns.TypeCNAME || id.Type == dns.TypeDNAME || id.Type == dns.TypeSOA
	var merged []string
	seenMerged := map[string]struct{}{}
	inspect := func(entries []groupSetRef) {
		for _, ref := range entries {
			if !ref.visible {
				if !isSingleton && ref.merge && groupRefPresentInRRset(ref, idx.zoneLower, rr) {
					attr.needSQLiteOwn = true
				}
				continue
			}
			if !ref.merge || isSingleton {
				attr.overridden = true
				continue
			}
			if groupRefPresentInRRset(ref, idx.zoneLower, rr) {
				if _, dup := seenMerged[ref.group]; !dup {
					seenMerged[ref.group] = struct{}{}
					merged = append(merged, ref.group)
				}
			} else {
				// Direct set had override_groups: true, blocking merge.
				attr.overridden = true
			}
		}
	}
	inspect(tier1Groups)
	inspect(tier2Groups)
	attr.mergedFrom = merged
	return attr
}

func (idx *zoneAttrIndex) attributeFromGroups(
	id SetID,
	rr dns.RRset,
	primaryGroups []groupSetRef,
	secondaryGroups []groupSetRef,
	allowSecondaryMerge bool,
) setAttribution {
	if len(primaryGroups) == 0 {
		return setAttribution{origin: SearchOriginTemplate}
	}

	// Find the first visible winning group in primaryGroups, matching ZoneEffectiveRRsetsWithOptions
	// where invisible groups are filtered out prior to composition.
	winIdx := -1
	hasInvisibleHigher := false
	hasInvisibleMerge := false
	for i, ref := range primaryGroups {
		if !ref.visible {
			if winIdx < 0 {
				hasInvisibleHigher = true
			} else if ref.merge {
				hasInvisibleMerge = true
			}
			continue
		}
		if winIdx < 0 {
			winIdx = i
		}
	}
	if winIdx < 0 {
		// Exclusively provided by invisible group(s).
		return setAttribution{hidden: true}
	}

	winRef := primaryGroups[winIdx]
	attr := setAttribution{
		origin:      SearchOriginGroup,
		sourceGroup: winRef.group,
	}

	var merged []string
	seenMerged := map[string]struct{}{winRef.group: {}}
	for _, ref := range primaryGroups[winIdx+1:] {
		if !ref.visible {
			if ref.merge {
				hasInvisibleMerge = true
			}
			continue
		}
		if ref.merge {
			if _, dup := seenMerged[ref.group]; !dup {
				seenMerged[ref.group] = struct{}{}
				merged = append(merged, ref.group)
			}
		}
	}
	if allowSecondaryMerge {
		for _, ref := range secondaryGroups {
			if !ref.visible {
				if ref.merge {
					hasInvisibleMerge = true
				}
				continue
			}
			if ref.merge {
				if _, dup := seenMerged[ref.group]; !dup {
					seenMerged[ref.group] = struct{}{}
					merged = append(merged, ref.group)
				}
			}
		}
	} else if hasAnyMergeEntry(secondaryGroups) {
		hasInvisibleMerge = true
	}
	attr.mergedFrom = merged

	// Recompose strictly visible group layers in memory (0 SQLite reads) whenever an invisible
	// or @default merge group could have contaminated zc.zone's compiled RRset, evaluating all
	// visible RRsets at id.Name so RFC 1034 §3.6.2 CNAME exclusivity across groups is preserved.
	if hasInvisibleHigher || hasInvisibleMerge || rr.Len() == 0 {
		recomposed, ok := recomposeVisibleOwnerGroupRRset(idx, id, allowSecondaryMerge)
		if !ok {
			return setAttribution{hidden: true}
		}
		attr.cleanRRset = &recomposed
	}
	return attr
}

func hasAnyMergeEntry(entries []groupSetRef) bool {
	for _, ref := range entries {
		if ref.merge {
			return true
		}
	}
	return false
}

func groupRefPresentInRRset(ref groupSetRef, zoneLower dns.Name, rr dns.RRset) bool {
	compiled, err := compileGroupRefRRset(ref, zoneLower)
	if err != nil || compiled.Len() == 0 {
		return false
	}
	// Check whether at least one canonical record from the group exists in rr.
	want := make(map[string]struct{}, compiled.Len())
	for rec := range compiled.Records() {
		want[string(dns.AppendCanonicalData(nil, compiled.Type, rec.Data))] = struct{}{}
	}
	for rec := range rr.Records() {
		if _, ok := want[string(dns.AppendCanonicalData(nil, rr.Type, rec.Data))]; ok {
			return true
		}
	}
	return false
}

func compileGroupRefRRset(ref groupSetRef, zoneLower dns.Name) (dns.RRset, error) {
	gs := ref.set
	in := dns.GroupRRsetInput{
		Owner:       gs.relOwner,
		Type:        gs.typ,
		TTL:         gs.data.TTL,
		Records:     gs.data.Records,
		AllowApexNS: ref.allowNS,
	}
	if gs.data.Meta != nil {
		in.Merge = gs.data.Meta.Merge
		in.Disabled = gs.data.Meta.Disabled
		in.AutoHints = gs.data.Meta.AutoHints
		in.Weights = gs.data.Meta.Weights
	}
	return dns.CompileGroupRRset(in, zoneLower)
}

// recomposeVisibleOwnerGroupRRset composes all visible group sets at id.Name across the
// applicable group tiers so both multi-group merging and RFC 1034 §3.6.2 CNAME exclusivity
// between visible groups are evaluated identically to ZoneEffectiveRRsetsWithOptions.
func recomposeVisibleOwnerGroupRRset(
	idx *zoneAttrIndex,
	id SetID,
	allowSecondaryMerge bool,
) (dns.RRset, bool) {
	if idx == nil || idx.copies == nil {
		return dns.RRset{}, false
	}
	var layers []dns.CompositionLayer
	appendOwnerSets := func(kind dns.LayerKind, groupNames []string) {
		for _, gName := range groupNames {
			if idx.canSeeGroup != nil && !idx.canSeeGroup(gName) {
				continue
			}
			g := idx.copies.groups[gName]
			if g == nil || g.data.Disabled || len(g.sets) == 0 {
				continue
			}
			var ownerSets []dns.CompositionSet
			for i := range g.sets {
				gs := &g.sets[i]
				if gs.data.Meta != nil && gs.data.Meta.Disabled {
					continue
				}
				if gs.relName.IsRoot() && gs.typ == dns.TypeNS && !g.data.AllowApexNS {
					continue
				}
				resolved, err := dns.ResolveGroupOwner(gs.relName, idx.zoneLower)
				if err != nil || !resolved.Equal(id.Name) {
					continue
				}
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
				ownerSets = append(ownerSets, dns.CompositionSet{Group: &in})
			}
			if len(ownerSets) > 0 {
				layers = append(layers, dns.CompositionLayer{
					Kind:      kind,
					GroupName: gName,
					Sets:      ownerSets,
				})
			}
		}
	}

	if idx.view == "" {
		appendOwnerSets(dns.LayerZoneGroup, idx.zc.recordGroups)
	} else {
		// If id comes from Tier 2 (viewGroups) vs Tier 4 (defGroups):
		if len(idx.viewGroups[id].entries) > 0 {
			appendOwnerSets(dns.LayerViewGroup, idx.zc.recordGroups)
			if allowSecondaryMerge && idx.def != nil {
				appendOwnerSets(dns.LayerZoneGroup, idx.def.recordGroups)
			}
		} else if idx.def != nil {
			appendOwnerSets(dns.LayerZoneGroup, idx.def.recordGroups)
		}
	}
	if len(layers) == 0 {
		return dns.RRset{}, false
	}
	composed := dns.ComposeZoneLayers(idx.zoneLower, layers)
	for _, s := range composed.Sets {
		if s.Name.Lower().Equal(id.Name) && s.Type == id.Type {
			return s, true
		}
	}
	return dns.RRset{}, false
}

// --- $GENERATE O(1) synthesis, suppress_paired_override, and D-0067 redaction ---

const (
	navInAddrArpaSuffix = "\x07in-addr\x04arpa\x00"
	navIP6ArpaSuffix    = "\x03ip6\x04arpa\x00"
)

var (
	navInAddrArpaRoot, _ = dns.ParseName("in-addr.arpa.")
	navIP6ArpaRoot, _    = dns.ParseName("ip6.arpa.")
)

// opaqueInheritedGenerateRuleID mirrors internal/api.opaqueInheritedGenerateRuleID (D-0067) so
// cross-tenant search results produce the exact same opaque "paired-<12 hex>" identifier as
// GET /zones/{zone}/generate without leaking foreign rule UUIDs.
func opaqueInheritedGenerateRuleID(zone dns.Name, view string, sourceZone dns.Name, sourceView, realID string) string {
	zoneNoDot := strings.TrimSuffix(zone.Lower().String(), ".")
	sourceWithDot := sourceZone.Lower().String()
	sum := sha256.Sum256([]byte("udns-paired-rule\x00" + zoneNoDot + "\x00" + view + "\x00" + sourceWithDot + "\x00" + sourceView + "\x00" + realID))
	return "paired-" + hex.EncodeToString(sum[:6])
}

func sanitizeGenerateRuleID(
	zone dns.Name,
	view string,
	ent *CompiledGenerateEntry,
	canSeeZoneView func(dns.Name, string) bool,
	visibleZoneViews map[zoneViewID]bool,
) string {
	if !ent.InheritedPair {
		return ent.ID
	}
	canSee := false
	if canSeeZoneView != nil {
		canSee = canSeeZoneView(ent.SourceZone, ent.SourceView)
	} else if visibleZoneViews != nil {
		canSee = visibleZoneViews[zoneViewID{zone: ent.SourceZone.Lower(), view: ent.SourceView}]
	}
	if canSee {
		return ent.ID
	}
	return opaqueInheritedGenerateRuleID(zone, view, ent.SourceZone, ent.SourceView, ent.ID)
}

func navParseReverseHostIP(name dns.Name) (ip []byte, rrtype dns.Type, ok bool) {
	var buf [dns.MaxNameLen]byte
	w := name.Lower().AppendWire(buf[:0])
	if len(w) > len(navInAddrArpaSuffix) && string(w[len(w)-len(navInAddrArpaSuffix):]) == navInAddrArpaSuffix {
		body := w[:len(w)-len(navInAddrArpaSuffix)]
		var octs [4]byte
		count := 0
		for i := 0; i < len(body); {
			n := int(body[i])
			if n == 0 || n > 3 || i+1+n > len(body) || count == 4 {
				return nil, 0, false
			}
			if n > 1 && body[i+1] == '0' {
				return nil, 0, false
			}
			var v uint16
			for j := range n {
				c := body[i+1+j]
				if c < '0' || c > '9' {
					return nil, 0, false
				}
				v = v*10 + uint16(c-'0')
			}
			if v > 255 {
				return nil, 0, false
			}
			octs[count] = byte(v)
			count++
			i += 1 + n
		}
		if count != 4 {
			return nil, 0, false
		}
		return []byte{octs[3], octs[2], octs[1], octs[0]}, dns.TypeA, true
	}
	if len(w) > len(navIP6ArpaSuffix) && string(w[len(w)-len(navIP6ArpaSuffix):]) == navIP6ArpaSuffix {
		body := w[:len(w)-len(navIP6ArpaSuffix)]
		if len(body) != 64 {
			return nil, 0, false
		}
		var nibs [32]byte
		for k := range 32 {
			if body[2*k] != 1 {
				return nil, 0, false
			}
			c := body[2*k+1]
			var v byte
			switch {
			case c >= '0' && c <= '9':
				v = c - '0'
			case c >= 'a' && c <= 'f':
				v = c - 'a' + 10
			default:
				return nil, 0, false
			}
			nibs[k] = v
		}
		out := make([]byte, 16)
		for i := range 16 {
			out[i] = (nibs[31-2*i] << 4) | nibs[30-2*i]
		}
		return out, dns.TypeAAAA, true
	}
	return nil, 0, false
}

// navSuppressedByPairedOverride mirrors internal/server.isSuppressedByPairedOverride (specs/023 §3.2).
func navSuppressedByPairedOverride(snap ServedSnapshot, entry *CompiledGenerateEntry, qname dns.Name) bool {
	if entry == nil || !entry.SuppressPairedOverride || entry.LinkedZone.IsRoot() || entry.Rule == nil {
		return false
	}
	_, pairedOwner, ok := entry.Rule.PairedOwner(qname)
	if !ok {
		return false
	}
	pairedZone := snap.ZoneForView(entry.LinkedZone, entry.LinkedView)
	if pairedZone == nil {
		return false
	}
	pairedRes := pairedZone.Lookup(pairedOwner, dns.TypeANY)
	switch pairedRes.Kind {
	case dns.Referral, dns.Redirect:
		return true
	case dns.Found:
		if pairedRes.Wildcard {
			return false
		}
		if pairedRes.Set.Type == dns.TypeCNAME {
			return true
		}
		if entry.OverrideMode == dns.GenerateOverrideOwner {
			return true
		}
	default:
		return false
	}

	switch entry.Rule.Type() {
	case dns.TypeA, dns.TypeAAAA:
		compSet, hasComp := pairedZone.FindSet(pairedOwner, dns.TypePTR)
		if !hasComp {
			return false
		}
		for rec := range compSet.Records() {
			if target, tok := dns.DataTarget(dns.TypePTR, rec.Data); tok && target.Equal(qname) {
				return false
			}
		}
		return true
	case dns.TypePTR:
		wantIP, compType, ok := navParseReverseHostIP(qname)
		if !ok {
			return false
		}
		compSet, hasComp := pairedZone.FindSet(pairedOwner, compType)
		if !hasComp {
			return false
		}
		for rec := range compSet.Records() {
			if bytes.Equal(rec.Data, wantIP) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func findZoneNode(z *dns.Zone, target dns.Name) (dns.ZoneName, bool) {
	if z == nil {
		return dns.ZoneName{}, false
	}
	n := z.NumNames()
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) / 2)
		if z.NameAt(mid).Name.Lower().Compare(target) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= n {
		return dns.ZoneName{}, false
	}
	zn := z.NameAt(lo)
	if !zn.Name.Equal(target) {
		return dns.ZoneName{}, false
	}
	return zn, true
}

func explicitOwnerState(z *dns.Zone, owner dns.Name) (types []dns.Type, blocked bool) {
	zn, ok := findZoneNode(z, owner)
	if ok {
		if zn.Place == dns.Delegation || zn.Place == dns.Delegated {
			return nil, true
		}
		types = make([]dns.Type, zn.NumSets())
		for j := range zn.NumSets() {
			t := zn.Type(j)
			if t == dns.TypeCNAME {
				return nil, true
			}
			types[j] = t
		}
		return types, false
	}
	if z != nil {
		chk := z.Lookup(owner, dns.TypeNS)
		if chk.Kind == dns.Referral || chk.Kind == dns.Redirect {
			return nil, true
		}
	}
	return nil, false
}

// --- Store.SearchRecords ---

type genDedupKey struct {
	zone dns.Name
	view string
	fqdn dns.Name
	typ  dns.Type
}

type sqliteRRsetCandidate struct {
	zoneKey             Key
	zoneDisabled        bool
	defaultViewReadable bool
	setID               SetID
	isCleanMerge        bool // direct active set whose zc.zone had merge contamination
	fromDefOwn          bool // active direct set inherited from @default (read ZoneKey, compose LayerZoneOwn)
	fromDisabled        bool // from zc.disabled
	fromInactive        bool // from zc.marked (!active)
}

func (s *Store) viewHeld(ctx context.Context, fn func(*txn) error) error {
	return view(ctx, s.reader, s.inTurn(func(t *txn) error {
		if err := s.bindViewKeys(t); err != nil {
			return err
		}
		return fn(t)
	}))
}

// SearchRecords searches across all pre-authorized zones, named views, Record Groups, and O(1)
// dynamic $GENERATE rules directly over the in-memory snapshot with zero idle RAM overhead and
// zero DNS hot-path impact (specs/024 §3, specs/022, D-0073).
func (s *Store) SearchRecords(ctx context.Context, req SearchRecordsRequest) (SearchRecordsResult, error) {
	if err := ctx.Err(); err != nil {
		return SearchRecordsResult{}, err
	}
	done, err := s.operation()
	if err != nil {
		return SearchRecordsResult{}, err
	}
	defer done()

	src := req.Source
	if src == "" {
		src = SearchSourceAll
	}
	switch src {
	case SearchSourceAll, SearchSourceDirect, SearchSourceGroup, SearchSourceGenerate:
	default:
		return SearchRecordsResult{}, fmt.Errorf("invalid search source %q: %w", src, ErrInvalidInput)
	}

	matcher, err := compileSearchMatcher(req.Query, req.MatchMode, req.Scope)
	if err != nil {
		return SearchRecordsResult{}, err
	}
	if req.Query == "" {
		return SearchRecordsResult{EffectiveMatchMode: matcher.mode}, nil
	}
	if len(req.Zones) == 0 && (!req.IncludeGroupDefinitions || len(req.Groups) == 0) {
		return SearchRecordsResult{EffectiveMatchMode: matcher.mode}, nil
	}

	maxResults := req.MaxResults
	if maxResults <= 0 {
		maxResults = DefaultMaxSearchResults
	}

	copies := s.copies.Load()
	if copies == nil {
		return SearchRecordsResult{EffectiveMatchMode: matcher.mode}, nil
	}
	snap := ServedSnapshot{
		Zones:           copies.served,
		catalogs:        copies.catalogs,
		views:           copies.views,
		ecsZones:        copies.ecsZones,
		confineZones:    copies.confineZones,
		reportChannels:  copies.reportChannels,
		secondaryStatus: copies.secondaryStatus,
		autoPTR:         copies.autoPTR,
		weighted:        copies.weighted,
		generate:        copies.generate,
	}

	// Deduplicate and canonically sort authorized (zone, view) scopes.
	zones, visibleZoneViews := normalizeZoneScopes(req.Zones)
	groups := normalizeGroupScopes(req.Groups, req.CanSeeGroup)

	allowDirect := src == SearchSourceAll || src == SearchSourceDirect
	allowGroup := src == SearchSourceAll || src == SearchSourceGroup
	allowGenerate := src == SearchSourceAll || src == SearchSourceGenerate

	res := SearchRecordsResult{EffectiveMatchMode: matcher.mode}
	items := make([]SearchRecordMatch, 0, min(64, maxResults))
	truncated := false
	addItem := func(m SearchRecordMatch) bool {
		if len(items) >= maxResults {
			truncated = true
			return false
		}
		items = append(items, m)
		return true
	}

	var (
		wireBuf       [dns.MaxNameLen]byte
		fqdnBuf       [dns.MaxNameLen * 4]byte
		rdataBuf      []byte
		rdataLowerBuf []byte
		sqliteCands   []sqliteRRsetCandidate
		inactiveGrps  []string
		emittedGen    map[genDedupKey]struct{}
	)

	// Collect active zone records (0 SQLite reads in the normal path).
	if allowDirect || allowGroup {
		for _, zs := range zones {
			if err := ctx.Err(); err != nil {
				return SearchRecordsResult{}, err
			}
			if truncated {
				break
			}
			def := copies.zones[ZoneKey(zs.Zone)]
			if def == nil {
				continue
			}
			if def.head.disabled && !req.IncludeDisabled {
				continue
			}
			var zc *zoneCopy
			if zs.View == "" {
				zc = def
			} else {
				if NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
					continue
				}
				zc = copies.zones[ZoneViewKey(zs.Zone, zs.View)]
				if zc == nil {
					continue
				}
			}

			// Fast skip when caller only wants group-origin records and this zone/view has none.
			if src == SearchSourceGroup && len(zc.recordGroups) == 0 &&
				(zs.View == "" || !zs.DefaultViewReadable || len(def.recordGroups) == 0) {
				continue
			}

			attrIdx := newZoneAttrIndex(copies, zs.Zone, zs.View, zc, def, zs.DefaultViewReadable, req.CanSeeGroup)
			zoneDisabled := def.head.disabled

			emitActiveRRset := func(rr dns.RRset, nameMatched, nameExact bool) (bool, error) {
				if req.Type != 0 && rr.Type != req.Type {
					return true, nil
				}
				id := SetID{Name: rr.Name.Lower(), Type: rr.Type}
				attr := attrIdx.attribute(id, rr)
				if attr.hidden {
					return true, nil
				}
				if attr.needSQLiteOwn {
					if allowDirect {
						allowed, err := checkCanSeeRecord(req.CanSeeRecord, zs.Zone, zs.View, id.Name, id.Type)
						if err != nil {
							return false, err
						}
						if !allowed {
							return true, nil
						}
						sqliteCands = append(sqliteCands, sqliteRRsetCandidate{
							zoneKey:             ZoneViewKey(zs.Zone, zs.View),
							zoneDisabled:        zoneDisabled,
							defaultViewReadable: zs.DefaultViewReadable,
							setID:               id,
							isCleanMerge:        true,
							fromDefOwn:          attr.fromDefOwn,
						})
					}
					return true, nil
				}
				if attr.cleanRRset != nil {
					rr = *attr.cleanRRset
				}
				if !sourceAllowsOrigin(src, attr.origin) {
					return true, nil
				}

				valMatched := false
				valExact := false
				if matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth {
					for rec := range rr.Records() {
						rdataBuf = appendRecordText(rdataBuf[:0], rr.Type, rec.Data)
						vm, ve := matcher.matchValueBytes(rdataBuf, &rdataLowerBuf)
						if vm {
							valMatched = true
							if ve {
								valExact = true
								break
							}
						}
					}
				}
				if !nameMatched && !valMatched {
					return true, nil
				}
				allowed, err := checkCanSeeRecord(req.CanSeeRecord, zs.Zone, zs.View, id.Name, rr.Type)
				if err != nil {
					return false, err
				}
				if !allowed {
					return true, nil
				}
				matchedOn := matchedOnLabel(nameMatched, valMatched)
				exact := nameExact || (valExact && (matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth))

				return addItem(SearchRecordMatch{
					Kind:         SearchKindZoneRecord,
					Zone:         zs.Zone,
					View:         zs.View,
					FQDN:         id.Name,
					RelativeName: relativeOwnerString(id.Name, zs.Zone),
					Type:         rr.Type,
					TTL:          rr.TTL,
					Records:      formatRRsetRecords(rr, 0),
					Active:       true,
					Disabled:     zoneDisabled,
					Origin:       attr.origin,
					SourceGroup:  attr.sourceGroup,
					MergedFrom:   attr.mergedFrom,
					Overridden:   attr.overridden,
					ExactMatch:   exact,
					MatchedOn:    matchedOn,
				}), nil
			}

			// Isolated named view (!DefaultViewReadable): iterate ONLY zc.ownSets + viewGroups.
			switch {
			case zs.View != "" && !zs.DefaultViewReadable:
				if _, err := scanIsolatedViewActive(ctx, zc, attrIdx, &matcher, &wireBuf, &fqdnBuf, emitActiveRRset); err != nil {
					return SearchRecordsResult{}, err
				}
			case matcher.mode == SearchMatchExact && matcher.scope == SearchScopeName && matcher.hasConcreteFQDN:
				// O(log N) exact-FQDN fast path.
				if matcher.concreteFQDN.IsSubdomainOf(zs.Zone) && zc.zone != nil {
					if zn, ok := findZoneNode(zc.zone, matcher.concreteFQDN); ok {
						for j := range zn.NumSets() {
							keep, err := emitActiveRRset(zn.Set(j), true, true)
							if err != nil {
								return SearchRecordsResult{}, err
							}
							if !keep {
								break
							}
						}
					}
				}
			case zc.zone != nil:
				numNames := zc.zone.NumNames()
				for i := range numNames {
					if i&0xff == 0 {
						if err := ctx.Err(); err != nil {
							return SearchRecordsResult{}, err
						}
					}
					zn := zc.zone.NameAt(i)
					nameMatched := false
					nameExact := false
					if matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth {
						wire := zn.Name.AppendWire(wireBuf[:0])
						fqdnWithDot := appendLowerNameText(fqdnBuf[:0], wire)
						fqdnNoDot := fqdnWithDot[:len(fqdnWithDot)-1]
						nameMatched, nameExact = matcher.matchFQDN(fqdnNoDot, fqdnWithDot)
						if !nameMatched && matcher.scope == SearchScopeName {
							continue
						}
					}
					stop := false
					for j := range zn.NumSets() {
						keep, err := emitActiveRRset(zn.Set(j), nameMatched, nameExact)
						if err != nil {
							return SearchRecordsResult{}, err
						}
						if !keep {
							stop = true
							break
						}
					}
					if stop {
						break
					}
				}
			}

			// Collect disabled and inactive direct candidates for single-txn SQLite hydration.
			if !truncated && allowDirect && (len(zc.disabled) > 0 || len(zc.marked) > 0) {
				if err := collectZoneSideCandidates(
					ZoneViewKey(zs.Zone, zs.View),
					zoneDisabled,
					zs.DefaultViewReadable,
					zc,
					req.Type,
					req.IncludeDisabled,
					req.CanSeeRecord,
					&matcher,
					&wireBuf,
					&fqdnBuf,
					&sqliteCands,
				); err != nil {
					return SearchRecordsResult{}, err
				}
			}
		}
	}

	// Collect Record Group definitions (kind: "group_record").
	if !truncated && req.IncludeGroupDefinitions && allowGroup && len(groups) > 0 && len(copies.groups) > 0 {
		for _, gName := range groups {
			if err := ctx.Err(); err != nil {
				return SearchRecordsResult{}, err
			}
			if truncated {
				break
			}
			g := copies.groups[gName]
			if g == nil {
				continue
			}
			if g.data.Disabled && !req.IncludeDisabled {
				continue
			}
			for i := range g.sets {
				gs := &g.sets[i]
				if req.Type != 0 && gs.typ != req.Type {
					continue
				}
				recDisabled := g.data.Disabled || (gs.data.Meta != nil && gs.data.Meta.Disabled)
				if recDisabled && !req.IncludeDisabled {
					continue
				}
				nameMatched, nameExact := false, false
				if matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth {
					nameMatched, nameExact = matcher.matchGroupOwner(gs.relOwner)
					if !nameMatched && matcher.scope == SearchScopeName {
						continue
					}
				}
				valMatched, valExact := false, false
				if matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth {
					for _, txt := range gs.data.Records {
						vm, ve := matcher.matchValueBytes([]byte(txt), &rdataLowerBuf)
						if vm {
							valMatched = true
							if ve {
								valExact = true
								break
							}
						}
					}
				}
				if !nameMatched && !valMatched {
					continue
				}
				exact := nameExact || (valExact && (matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth))
				if !addItem(SearchRecordMatch{
					Kind:         SearchKindGroupRecord,
					RelativeName: gs.relOwner,
					Type:         gs.typ,
					TTL:          gs.data.TTL,
					Records:      slices.Clone(gs.data.Records),
					Active:       true,
					Disabled:     recDisabled,
					Origin:       SearchOriginGroup,
					SourceGroup:  g.name,
					ExactMatch:   exact,
					MatchedOn:    matchedOnLabel(nameMatched, valMatched),
				}) {
					break
				}
			}
			if !truncated && g.inactive > 0 {
				inactiveGrps = append(inactiveGrps, g.name)
			}
		}
	}

	// Single on-demand read transaction ONLY if disabled/inactive/clean-merge candidates exist.
	if !truncated && (len(sqliteCands) > 0 || len(inactiveGrps) > 0) {
		if err := s.hydrateSearchSQLite(
			ctx,
			copies,
			sqliteCands,
			inactiveGrps,
			req.Type,
			req.IncludeDisabled,
			req.CanSeeGroup,
			&matcher,
			&wireBuf,
			&fqdnBuf,
			&rdataBuf,
			&rdataLowerBuf,
			addItem,
		); err != nil {
			return SearchRecordsResult{}, err
		}
	}

	// O(1) $GENERATE synthesis for concrete FQDNs (auto/exact, name/both) and concrete IPs (value/both).
	if !truncated && allowGenerate && len(copies.generate) > 0 {
		tryFQDN := matcher.hasConcreteFQDN &&
			(matcher.mode == SearchMatchAuto || matcher.mode == SearchMatchExact) &&
			(matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth)
		tryIP := matcher.hasConcreteIP &&
			matcher.mode != SearchMatchRegex && matcher.mode != SearchMatchWildcard &&
			(matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth)

		if tryFQDN || tryIP {
			var revIPName dns.Name
			var wantIPType dns.Type
			if tryIP {
				if rn, rerr := dns.ReversePTRName(matcher.concreteIP); rerr == nil {
					revIPName = rn.Lower()
				}
				if matcher.concreteIP.Is4() {
					wantIPType = dns.TypeA
				} else {
					wantIPType = dns.TypeAAAA
				}
				if req.Type != 0 && req.Type != wantIPType {
					tryIP = false
				}
			}

			for _, zs := range zones {
				if err := ctx.Err(); err != nil {
					return SearchRecordsResult{}, err
				}
				if truncated {
					break
				}
				def := copies.zones[ZoneKey(zs.Zone)]
				if def == nil || def.head.disabled {
					continue
				}
				zc := copies.zones[ZoneViewKey(zs.Zone, zs.View)]
				if zc == nil {
					continue
				}
				genSet := snap.LookupGenerate(zs.Zone, zs.View)
				if genSet.Empty() {
					continue
				}

				if tryFQDN && matcher.concreteFQDN.IsSubdomainOf(zs.Zone) {
					keep, err := searchGenerateAtFQDN(
						snap,
						zc,
						genSet,
						zs.Zone,
						zs.View,
						matcher.concreteFQDN,
						req.Type,
						"name",
						req.CanSeeZoneView,
						req.CanSeeRecord,
						visibleZoneViews,
						&emittedGen,
						addItem,
					)
					if err != nil {
						return SearchRecordsResult{}, err
					}
					if !keep {
						break
					}
				}

				if tryIP && !revIPName.IsRoot() {
					keep, err := searchGenerateAtIP(
						copies,
						snap,
						zc,
						genSet,
						zs.Zone,
						zs.View,
						matcher.concreteIP,
						revIPName,
						wantIPType,
						req.CanSeeZoneView,
						req.CanSeeRecord,
						visibleZoneViews,
						&emittedGen,
						addItem,
					)
					if err != nil {
						return SearchRecordsResult{}, err
					}
					if !keep {
						break
					}
				}
			}
		}
	}

	// In auto mode, if truncation occurred before reaching a zone or group containing an exact match,
	// ensure exact FQDN / group_record matches are still surfaced at the top without exceeding maxResults.
	if truncated && matcher.mode == SearchMatchAuto &&
		(matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth) &&
		(matcher.hasConcreteFQDN || (req.IncludeGroupDefinitions && allowGroup && len(groups) > 0)) &&
		(allowDirect || allowGroup || allowGenerate) {
		exactExtras, err := s.collectMissingExactMatches(
			ctx, copies, snap, zones, groups, &matcher, req.Type, src,
			req.IncludeDisabled, req.IncludeGroupDefinitions,
			req.CanSeeGroup, req.CanSeeZoneView, req.CanSeeRecord, visibleZoneViews, items,
		)
		if err != nil {
			return SearchRecordsResult{}, err
		}
		if len(exactExtras) > 0 {
			items = append(items, exactExtras...)
		}
	}

	sortSearchMatches(items)
	if len(items) > maxResults {
		items = items[:maxResults]
		truncated = true
	}

	res.Items = items
	res.TotalCount = len(items)
	res.Truncated = truncated
	return res, nil
}

func hasViewOwnConflict(zc *zoneCopy, id SetID) bool {
	for _, own := range zc.ownSets {
		if !own.Name.Equal(id.Name) {
			continue
		}
		if own.Type == dns.TypeCNAME || id.Type == dns.TypeCNAME {
			return true
		}
	}
	return false
}

func checkCanSeeRecord(
	canSee func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error),
	zone dns.Name,
	view string,
	owner dns.Name,
	typ dns.Type,
) (bool, error) {
	if canSee == nil {
		return true, nil
	}
	return canSee(zone, view, owner, typ)
}

func scanIsolatedViewActive(
	ctx context.Context,
	zc *zoneCopy,
	attrIdx *zoneAttrIndex,
	matcher *searchMatcher,
	wireBuf *[dns.MaxNameLen]byte,
	fqdnBuf *[dns.MaxNameLen * 4]byte,
	emit func(rr dns.RRset, nameMatched, nameExact bool) (bool, error),
) (bool, error) {
	seen := make(map[SetID]struct{}, len(zc.ownSets)+len(attrIdx.viewGroups))
	checkAndEmit := func(id SetID, rr dns.RRset) (bool, error) {
		nameMatched, nameExact := false, false
		if matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth {
			wire := id.Name.AppendWire(wireBuf[:0])
			fqdnWithDot := appendLowerNameText(fqdnBuf[:0], wire)
			fqdnNoDot := fqdnWithDot[:len(fqdnWithDot)-1]
			nameMatched, nameExact = matcher.matchFQDN(fqdnNoDot, fqdnWithDot)
			if !nameMatched && matcher.scope == SearchScopeName {
				return true, nil
			}
		}
		return emit(rr, nameMatched, nameExact)
	}

	for i, id := range zc.ownSets {
		if i&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		seen[id] = struct{}{}
		if zc.zone == nil {
			continue
		}
		rr, ok := zc.zone.FindSet(id.Name, id.Type)
		if !ok {
			continue
		}
		keep, err := checkAndEmit(id, rr)
		if err != nil {
			return false, err
		}
		if !keep {
			return false, nil
		}
	}

	if len(attrIdx.viewGroups) > 0 {
		groupIDs := make([]SetID, 0, len(attrIdx.viewGroups))
		for id := range attrIdx.viewGroups {
			if _, ok := seen[id]; !ok {
				groupIDs = append(groupIDs, id)
			}
		}
		slices.SortFunc(groupIDs, func(a, b SetID) int { return a.compare(b) })
		for i, id := range groupIDs {
			if i&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return false, err
				}
			}
			var rr dns.RRset
			found := false
			if zc.zone != nil {
				rr, found = zc.zone.FindSet(id.Name, id.Type)
			}
			if !found {
				if attrIdx.canSeeGroup == nil || hasViewOwnConflict(zc, id) {
					continue
				}
				rr = dns.RRset{Name: id.Name, Type: id.Type}
			}
			keep, err := checkAndEmit(id, rr)
			if err != nil {
				return false, err
			}
			if !keep {
				return false, nil
			}
		}
	}
	return true, nil
}

func collectZoneSideCandidates(
	zoneKey Key,
	zoneDisabled bool,
	defaultViewReadable bool,
	zc *zoneCopy,
	filterType dns.Type,
	includeDisabled bool,
	canSeeRecord func(dns.Name, string, dns.Name, dns.Type) (bool, error),
	matcher *searchMatcher,
	wireBuf *[dns.MaxNameLen]byte,
	fqdnBuf *[dns.MaxNameLen * 4]byte,
	out *[]sqliteRRsetCandidate,
) error {
	seen := map[SetID]struct{}{}
	namePass := func(id SetID) bool {
		if filterType != 0 && id.Type != filterType {
			return false
		}
		if matcher.scope == SearchScopeName {
			wire := id.Name.AppendWire(wireBuf[:0])
			fqdnWithDot := appendLowerNameText(fqdnBuf[:0], wire)
			fqdnNoDot := fqdnWithDot[:len(fqdnWithDot)-1]
			ok, _ := matcher.matchFQDN(fqdnNoDot, fqdnWithDot)
			return ok
		}
		return true
	}
	var disabledLookup map[SetID]struct{}
	if includeDisabled {
		for _, id := range zc.disabled {
			if !namePass(id) {
				continue
			}
			seen[id] = struct{}{}
			allowed, err := checkCanSeeRecord(canSeeRecord, zoneKey.Zone, zoneKey.View, id.Name.Lower(), id.Type)
			if err != nil {
				return err
			}
			if !allowed {
				continue
			}
			*out = append(*out, sqliteRRsetCandidate{
				zoneKey:             zoneKey,
				zoneDisabled:        zoneDisabled,
				defaultViewReadable: defaultViewReadable,
				setID:               id,
				fromDisabled:        true,
			})
		}
	} else if len(zc.disabled) > 0 {
		disabledLookup = make(map[SetID]struct{}, len(zc.disabled))
		for _, id := range zc.disabled {
			disabledLookup[id] = struct{}{}
		}
	}
	for _, m := range zc.marked {
		if m.active {
			continue
		}
		if _, dup := seen[m.SetID]; dup {
			continue
		}
		if _, isDis := disabledLookup[m.SetID]; isDis {
			continue
		}
		if !namePass(m.SetID) {
			continue
		}
		seen[m.SetID] = struct{}{}
		allowed, err := checkCanSeeRecord(canSeeRecord, zoneKey.Zone, zoneKey.View, m.Name.Lower(), m.Type)
		if err != nil {
			return err
		}
		if !allowed {
			continue
		}
		*out = append(*out, sqliteRRsetCandidate{
			zoneKey:             zoneKey,
			zoneDisabled:        zoneDisabled,
			defaultViewReadable: defaultViewReadable,
			setID:               m.SetID,
			fromInactive:        true,
		})
	}
	return nil
}

func (s *Store) readSideRRset(
	t *txn,
	rrQuery string,
	zoneKey Key,
	id SetID,
	legacyMeta map[string]RRsetMeta,
) (rk Key, val Value, active, recDisabled, found bool, err error) {
	var rawVal []byte
	var metaStr string
	var rowActive bool
	found, err = t.get(rrQuery, []any{nameKey(zoneKey.Zone), zoneKey.View, nameKey(id.Name), int64(id.Type)}, &rawVal, &metaStr, &rowActive)
	if err != nil || !found {
		return Key{}, Value{}, false, false, false, err
	}
	rk = RRsetViewKey(zoneKey.Zone, zoneKey.View, id.Name, id.Type)
	val, err = s.decodeWithMeta(rk, rawVal, metaStr)
	if err != nil {
		return Key{}, Value{}, false, false, false, err
	}
	applyLegacyRRsetMeta(&val, rk, metaStr, legacyMeta)
	recDisabled = val.Meta != nil && val.Meta.Disabled && !isApexProtected(zoneKey.Zone, rk.Name, rk.Type)
	active = rowActive && val.Rejected == nil
	return rk, val, active, recDisabled, true, nil
}

func (s *Store) sideRRsetQuery() string {
	metaExpr := "meta"
	if !s.hasRRsetMeta {
		metaExpr = "''"
	}
	return "SELECT value, " + metaExpr + ", active FROM rrset WHERE zone = ? AND view = ? AND name = ? AND type = " + typeParam + " AND value IS NOT NULL"
}

func (s *Store) hydrateSearchSQLite(
	ctx context.Context,
	copies *zoneCopies,
	cands []sqliteRRsetCandidate,
	inactiveGrps []string,
	filterType dns.Type,
	includeDisabled bool,
	canSeeGroup func(string) bool,
	matcher *searchMatcher,
	wireBuf *[dns.MaxNameLen]byte,
	fqdnBuf *[dns.MaxNameLen * 4]byte,
	rdataBuf *[]byte,
	rdataLowerBuf *[]byte,
	addItem func(SearchRecordMatch) bool,
) error {
	return s.viewHeld(ctx, func(t *txn) error {
		type zoneSQLState struct {
			exists     bool
			legacyMeta map[string]RRsetMeta
		}
		zStates := make(map[Key]zoneSQLState)
		rrQuery := s.sideRRsetQuery()

		for _, c := range cands {
			if err := ctx.Err(); err != nil {
				return err
			}
			readZoneKey := c.zoneKey
			if c.fromDefOwn {
				readZoneKey = ZoneKey(c.zoneKey.Zone)
			}
			zs, loaded := zStates[readZoneKey]
			if !loaded {
				_, zoneVal, exists, err := activeZoneState(t, readZoneKey)
				if err != nil {
					return err
				}
				zs = zoneSQLState{
					exists:     exists,
					legacyMeta: legacyZoneRRsetMeta(zoneVal),
				}
				zStates[readZoneKey] = zs
			}
			if !zs.exists {
				continue
			}

			rk, val, active, recDisabled, found, err := s.readSideRRset(t, rrQuery, readZoneKey, c.setID, zs.legacyMeta)
			if err != nil {
				return err
			}
			if !found {
				continue
			}

			effDisabled := recDisabled || c.zoneDisabled
			if effDisabled && !includeDisabled {
				continue
			}

			// If this was a clean-merge recompose of an active direct own set, merge strictly
			// visible allowed groups in memory without leaking invisible or @default groups.
			// When c.fromDefOwn is true, readZoneKey is ZoneKey(zone) (view == ""), so
			// recomposeCleanOwnRRset composes strictly LayerZoneOwn + visible def.recordGroups.
			var mergedFrom []string
			overridden := false
			var records []string
			ttl := valueTTL(val)
			if c.isCleanMerge && active && !recDisabled && val.RRset != nil {
				rr, mf, ov := recomposeCleanOwnRRset(copies, readZoneKey, c.defaultViewReadable, true, *val.RRset, val.Meta, canSeeGroup)
				mergedFrom = mf
				overridden = ov
				ttl = rr.TTL
				records = formatRRsetRecords(rr, 0)
			} else {
				records, _ = formatValueRecords(rk.Type, val, 0)
				if val.Meta != nil && val.Meta.OverrideGroups {
					overridden = hasVisibleAttachedGroupForSet(copies, readZoneKey, c.defaultViewReadable, c.setID, canSeeGroup)
				}
			}

			nameMatched, nameExact := false, false
			if matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth {
				wire := rk.Name.AppendWire(wireBuf[:0])
				fqdnWithDot := appendLowerNameText(fqdnBuf[:0], wire)
				fqdnNoDot := fqdnWithDot[:len(fqdnWithDot)-1]
				nameMatched, nameExact = matcher.matchFQDN(fqdnNoDot, fqdnWithDot)
				if !nameMatched && matcher.scope == SearchScopeName {
					continue
				}
			}
			valMatched, valExact := false, false
			if matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth {
				for _, txt := range records {
					*rdataBuf = append((*rdataBuf)[:0], txt...)
					vm, ve := matcher.matchValueBytes(*rdataBuf, rdataLowerBuf)
					if vm {
						valMatched = true
						if ve {
							valExact = true
							break
						}
					}
				}
			}
			if !nameMatched && !valMatched {
				continue
			}
			exact := nameExact || (valExact && (matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth))
			if !addItem(SearchRecordMatch{
				Kind:         SearchKindZoneRecord,
				Zone:         c.zoneKey.Zone,
				View:         c.zoneKey.View,
				FQDN:         rk.Name,
				RelativeName: relativeOwnerString(rk.Name, c.zoneKey.Zone),
				Type:         rk.Type,
				TTL:          ttl,
				Records:      records,
				Active:       active,
				Disabled:     effDisabled,
				Origin:       SearchOriginDirect,
				MergedFrom:   mergedFrom,
				Overridden:   overridden,
				ExactMatch:   exact,
				MatchedOn:    matchedOnLabel(nameMatched, valMatched),
			}) {
				return nil
			}
		}

		// Inactive Record Group RRsets (only when g.inactive > 0).
		for _, gName := range inactiveGrps {
			if err := ctx.Err(); err != nil {
				return err
			}
			g := copies.groups[gName]
			if g == nil || (g.data.Disabled && !includeDisabled) {
				continue
			}
			stopped := false
			err := t.each(
				"SELECT name, type, value FROM group_rrset WHERE id = ? AND active = 0 AND value IS NOT NULL ORDER BY name, type",
				[]any{gName},
				func(scan func(...any) error) error {
					var relName dns.Name
					var typ dns.Type
					var raw []byte
					if err := scan(nameColumn{&relName}, &typ, &raw); err != nil {
						return dbError("read inactive group rrset", err)
					}
					if filterType != 0 && typ != filterType {
						return nil
					}
					gd, perr := ParseGroupRRsetData(raw)
					if perr != nil {
						return nil //nolint:nilerr // skip unreadable newer-version payload
					}
					recDisabled := g.data.Disabled || (gd.Meta != nil && gd.Meta.Disabled)
					if recDisabled && !includeDisabled {
						return nil
					}
					relOwner := dns.FormatGroupOwner(relName.Lower())
					nameMatched, nameExact := false, false
					if matcher.scope == SearchScopeName || matcher.scope == SearchScopeBoth {
						nameMatched, nameExact = matcher.matchGroupOwner(relOwner)
						if !nameMatched && matcher.scope == SearchScopeName {
							return nil
						}
					}
					valMatched, valExact := false, false
					if matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth {
						for _, txt := range gd.Records {
							vm, ve := matcher.matchValueBytes([]byte(txt), rdataLowerBuf)
							if vm {
								valMatched = true
								if ve {
									valExact = true
									break
								}
							}
						}
					}
					if !nameMatched && !valMatched {
						return nil
					}
					exact := nameExact || (valExact && (matcher.scope == SearchScopeValue || matcher.scope == SearchScopeBoth))
					if !addItem(SearchRecordMatch{
						Kind:         SearchKindGroupRecord,
						RelativeName: relOwner,
						Type:         typ,
						TTL:          gd.TTL,
						Records:      slices.Clone(gd.Records),
						Active:       false,
						Disabled:     recDisabled,
						Origin:       SearchOriginGroup,
						SourceGroup:  gName,
						ExactMatch:   exact,
						MatchedOn:    matchedOnLabel(nameMatched, valMatched),
					}) {
						stopped = true
						return errStop
					}
					return nil
				},
			)
			if err != nil && !errors.Is(err, errStop) {
				return err
			}
			if stopped {
				return nil
			}
		}
		return nil
	})
}

func recomposeCleanOwnRRset(
	copies *zoneCopies,
	zoneKey Key,
	defaultViewReadable bool,
	includeInherited bool,
	ownRR dns.RRset,
	ownMeta *RRsetMeta,
	canSeeGroup func(string) bool,
) (rr dns.RRset, mergedFrom []string, overridden bool) {
	if copies == nil || !includeInherited {
		return ownRR, nil, false
	}
	zc := copies.zones[zoneKey]
	if zc == nil {
		return ownRR, nil, false
	}
	var m RRsetMeta
	if ownMeta != nil {
		m = *ownMeta
	}
	ownLayerKind := dns.LayerZoneOwn
	groupLayerKind := dns.LayerZoneGroup
	if zoneKey.View != "" {
		ownLayerKind = dns.LayerViewOwn
		groupLayerKind = dns.LayerViewGroup
	}
	layers := []dns.CompositionLayer{{
		Kind: ownLayerKind,
		Sets: []dns.CompositionSet{{
			RRset:          ownRR,
			OverrideGroups: m.OverrideGroups,
			AutoHints:      m.AutoHints,
			Weights:        m.Weights,
		}},
	}}
	addGroupNames := func(kind dns.LayerKind, names []string) {
		for _, gName := range names {
			if canSeeGroup != nil && !canSeeGroup(gName) {
				continue
			}
			if g := copies.groups[gName]; g != nil && !g.data.Disabled {
				layers = append(layers, buildGroupLayer(kind, g))
			}
		}
	}
	addGroupNames(groupLayerKind, zc.recordGroups)
	if zoneKey.View != "" && defaultViewReadable {
		if def := copies.zones[ZoneKey(zoneKey.Zone)]; def != nil {
			addGroupNames(dns.LayerZoneGroup, def.recordGroups)
		}
	}

	composed := dns.ComposeZoneLayers(zoneKey.Zone, layers)
	id := SetID{Name: ownRR.Name.Lower(), Type: ownRR.Type}
	rr = ownRR
	for _, ce := range composed.Entries {
		if !ce.Owner.Lower().Equal(id.Name) || ce.Type != id.Type {
			continue
		}
		if ce.Origin == dns.OriginDirect && !ce.Overridden {
			rr = ce.RRset
			mergedFrom = slices.Clone(ce.MergedFrom)
		} else if ce.Origin == dns.OriginGroup && ce.Overridden {
			overridden = true
		}
	}
	return rr, mergedFrom, overridden
}

func hasVisibleAttachedGroupForSet(
	copies *zoneCopies,
	zoneKey Key,
	defaultViewReadable bool,
	id SetID,
	canSeeGroup func(string) bool,
) bool {
	if copies == nil {
		return false
	}
	zc := copies.zones[zoneKey]
	if zc == nil {
		return false
	}
	ov := buildGroupOverlay(copies, zoneKey.Zone, zc.recordGroups, canSeeGroup)
	for _, ref := range ov[id].entries {
		if ref.visible {
			return true
		}
	}
	if zoneKey.View != "" && defaultViewReadable {
		if def := copies.zones[ZoneKey(zoneKey.Zone)]; def != nil {
			dov := buildGroupOverlay(copies, zoneKey.Zone, def.recordGroups, canSeeGroup)
			for _, ref := range dov[id].entries {
				if ref.visible {
					return true
				}
			}
		}
	}
	return false
}

func searchGenerateAtFQDN(
	snap ServedSnapshot,
	zc *zoneCopy,
	genSet *CompiledGenerateSet,
	zone dns.Name,
	view string,
	qname dns.Name,
	filterType dns.Type,
	matchedOn string,
	canSeeZoneView func(dns.Name, string) bool,
	canSeeRecord func(dns.Name, string, dns.Name, dns.Type) (bool, error),
	visibleZoneViews map[zoneViewID]bool,
	emitted *map[genDedupKey]struct{},
	addItem func(SearchRecordMatch) bool,
) (bool, error) {
	explicitTypes, blocked := explicitOwnerState(zc.zone, qname)
	if blocked {
		return true, nil
	}
	hasExplicit := len(explicitTypes) > 0
	hasNonCNAME := hasExplicit
	seenCNAME := false
	seenSynth := map[dns.Type]bool{}

	for i := range genSet.Rules {
		ent := &genSet.Rules[i]
		if ent.Rule == nil {
			continue
		}
		rt := ent.Rule.Type()
		if hasExplicit && (ent.OverrideMode == dns.GenerateOverrideOwner || rt == dns.TypeCNAME || slices.Contains(explicitTypes, rt)) {
			continue
		}
		if rt == dns.TypeCNAME && hasNonCNAME {
			continue
		}
		if seenCNAME {
			break
		}
		if seenSynth[rt] {
			continue
		}
		rr, matched, isENT, err := ent.Rule.Synthesize(qname, rt)
		if err != nil || !matched || isENT || rr.Len() == 0 {
			continue
		}
		if ent.SuppressPairedOverride && !ent.LinkedZone.IsRoot() && navSuppressedByPairedOverride(snap, ent, qname) {
			continue
		}
		seenSynth[rt] = true
		if rt == dns.TypeCNAME {
			seenCNAME = true
		} else {
			hasNonCNAME = true
		}

		if filterType != 0 && rt != filterType {
			continue
		}
		allowed, err := checkCanSeeRecord(canSeeRecord, zone, view, qname, rt)
		if err != nil {
			return false, err
		}
		if !allowed {
			continue
		}
		dk := genDedupKey{zone: zone, view: view, fqdn: qname, typ: rt}
		if *emitted == nil {
			*emitted = make(map[genDedupKey]struct{})
		}
		if _, dup := (*emitted)[dk]; dup {
			continue
		}
		(*emitted)[dk] = struct{}{}

		if !addItem(SearchRecordMatch{
			Kind:           SearchKindZoneRecord,
			Zone:           zone,
			View:           view,
			FQDN:           qname,
			RelativeName:   relativeOwnerString(qname, zone),
			Type:           rt,
			TTL:            rr.TTL,
			Records:        formatRRsetRecords(rr, 0),
			Active:         true,
			Origin:         SearchOriginGenerate,
			GenerateRuleID: sanitizeGenerateRuleID(zone, view, ent, canSeeZoneView, visibleZoneViews),
			InheritedPair:  ent.InheritedPair,
			ExactMatch:     true,
			MatchedOn:      matchedOn,
		}) {
			return false, nil
		}
	}
	return true, nil
}

func searchGenerateAtIP(
	copies *zoneCopies,
	snap ServedSnapshot,
	zc *zoneCopy,
	genSet *CompiledGenerateSet,
	zone dns.Name,
	view string,
	addr netip.Addr,
	revIPName dns.Name,
	wantType dns.Type,
	canSeeZoneView func(dns.Name, string) bool,
	canSeeRecord func(dns.Name, string, dns.Name, dns.Type) (bool, error),
	visibleZoneViews map[zoneViewID]bool,
	emitted *map[genDedupKey]struct{},
	addItem func(SearchRecordMatch) bool,
) (bool, error) {
	revRoot := navInAddrArpaRoot
	if addr.Is6() {
		revRoot = navIP6ArpaRoot
	}
	rawIP := addr.AsSlice()

	for i := range genSet.Rules {
		ent := &genSet.Rules[i]
		if ent.Rule == nil || ent.Rule.Type() != wantType {
			continue
		}

		var targetOwner dns.Name
		if ent.InheritedPair {
			// O(1) inverse lookup directly through the owning reverse PTR rule.
			if !revIPName.IsSubdomainOf(ent.SourceZone) {
				continue
			}
			srcCopy := copies.zones[ZoneViewKey(ent.SourceZone, ent.SourceView)]
			if srcCopy == nil {
				continue
			}
			var srcRule *dns.CompiledGenerateRule
			for j := range srcCopy.ownGenerate {
				if srcCopy.ownGenerate[j].rule.ID == ent.ID && !srcCopy.ownGenerate[j].rule.Disabled {
					srcRule = srcCopy.ownGenerate[j].compiled
					break
				}
			}
			if srcRule == nil {
				continue
			}
			ptrRR, matched, isENT, err := srcRule.Synthesize(revIPName, dns.TypePTR)
			if err != nil || !matched || isENT || ptrRR.Len() == 0 {
				continue
			}
			for rec := range ptrRR.Records() {
				if t, ok := dns.DataTarget(dns.TypePTR, rec.Data); ok {
					targetOwner = t.Lower()
					break
				}
			}
		} else {
			// O(1) bounding-prefix skip + inverse pairing lookup for own forward A/AAAA rules.
			if pfx, ok := ent.Rule.TargetPrefix(); ok && !pfx.Contains(addr) {
				continue
			}
			if !ent.Rule.Invertible() {
				continue
			}
			revPaired, err := ent.Rule.CompilePairedRule(revRoot)
			if err != nil {
				continue
			}
			ptrRR, matched, isENT, err := revPaired.Synthesize(revIPName, dns.TypePTR)
			if err != nil || !matched || isENT || ptrRR.Len() == 0 {
				continue
			}
			for rec := range ptrRR.Records() {
				if t, ok := dns.DataTarget(dns.TypePTR, rec.Data); ok {
					targetOwner = t.Lower()
					break
				}
			}
		}

		if targetOwner.IsRoot() || !targetOwner.IsSubdomainOf(zone) {
			continue
		}

		// Verify precedence at targetOwner (never duplicate explicit overrides or violate
		// priority/override_mode/suppress_paired_override).
		explicitTypes, blocked := explicitOwnerState(zc.zone, targetOwner)
		if blocked {
			continue
		}
		hasExplicit := len(explicitTypes) > 0
		if hasExplicit && (ent.OverrideMode == dns.GenerateOverrideOwner || slices.Contains(explicitTypes, wantType)) {
			continue
		}
		// Ensure no higher-priority rule in genSet already synthesized wantType (or an unblocked CNAME) at targetOwner.
		hasNonCNAME := hasExplicit
		shadowed := false
		for prevIdx := range i {
			prev := &genSet.Rules[prevIdx]
			if prev.Rule == nil {
				continue
			}
			prt := prev.Rule.Type()
			if hasExplicit && (prev.OverrideMode == dns.GenerateOverrideOwner || prt == dns.TypeCNAME || slices.Contains(explicitTypes, prt)) {
				continue
			}
			if prt == dns.TypeCNAME && hasNonCNAME {
				continue
			}
			if prr, pm, pENT, perr := prev.Rule.Synthesize(targetOwner, prt); perr == nil && pm && !pENT && prr.Len() > 0 {
				if !prev.SuppressPairedOverride || prev.LinkedZone.IsRoot() || !navSuppressedByPairedOverride(snap, prev, targetOwner) {
					if prt == wantType || prt == dns.TypeCNAME {
						shadowed = true
						break
					}
					hasNonCNAME = true
				}
			}
		}
		if shadowed {
			continue
		}

		rr, matched, isENT, err := ent.Rule.Synthesize(targetOwner, wantType)
		if err != nil || !matched || isENT || rr.Len() == 0 {
			continue
		}
		if ent.SuppressPairedOverride && !ent.LinkedZone.IsRoot() && navSuppressedByPairedOverride(snap, ent, targetOwner) {
			continue
		}
		ipMatches := false
		for rec := range rr.Records() {
			if bytes.Equal(rec.Data, rawIP) {
				ipMatches = true
				break
			}
		}
		if !ipMatches {
			continue
		}
		allowed, err := checkCanSeeRecord(canSeeRecord, zone, view, targetOwner, wantType)
		if err != nil {
			return false, err
		}
		if !allowed {
			continue
		}

		dk := genDedupKey{zone: zone, view: view, fqdn: targetOwner, typ: wantType}
		if *emitted == nil {
			*emitted = make(map[genDedupKey]struct{})
		}
		if _, dup := (*emitted)[dk]; dup {
			continue
		}
		(*emitted)[dk] = struct{}{}

		if !addItem(SearchRecordMatch{
			Kind:           SearchKindZoneRecord,
			Zone:           zone,
			View:           view,
			FQDN:           targetOwner,
			RelativeName:   relativeOwnerString(targetOwner, zone),
			Type:           wantType,
			TTL:            rr.TTL,
			Records:        formatRRsetRecords(rr, 0),
			Active:         true,
			Origin:         SearchOriginGenerate,
			GenerateRuleID: sanitizeGenerateRuleID(zone, view, ent, canSeeZoneView, visibleZoneViews),
			InheritedPair:  ent.InheritedPair,
			ExactMatch:     true,
			MatchedOn:      "value",
		}) {
			return false, nil
		}
	}
	return true, nil
}

type exactMatchDedupKey struct {
	kind        SearchResultKind
	zone        dns.Name
	view        string
	fqdn        dns.Name
	relName     string
	typ         dns.Type
	sourceGroup string
	active      bool
	disabled    bool
}

func exactDedupKeyOf(m SearchRecordMatch) exactMatchDedupKey {
	return exactMatchDedupKey{
		kind:        m.Kind,
		zone:        m.Zone,
		view:        m.View,
		fqdn:        m.FQDN,
		relName:     m.RelativeName,
		typ:         m.Type,
		sourceGroup: m.SourceGroup,
		active:      m.Active,
		disabled:    m.Disabled,
	}
}

func (s *Store) collectMissingExactMatches(
	ctx context.Context,
	copies *zoneCopies,
	snap ServedSnapshot,
	zones []SearchZoneScope,
	groups []string,
	matcher *searchMatcher,
	filterType dns.Type,
	src SearchSource,
	includeDisabled bool,
	includeGroupDefs bool,
	canSeeGroup func(string) bool,
	canSeeZoneView func(dns.Name, string) bool,
	canSeeRecord func(dns.Name, string, dns.Name, dns.Type) (bool, error),
	visibleZoneViews map[zoneViewID]bool,
	existing []SearchRecordMatch,
) ([]SearchRecordMatch, error) {
	seen := make(map[exactMatchDedupKey]struct{}, len(existing))
	for i := range existing {
		if existing[i].ExactMatch {
			seen[exactDedupKeyOf(existing[i])] = struct{}{}
		}
	}
	allowDirect := src == SearchSourceAll || src == SearchSourceDirect
	allowGroup := src == SearchSourceAll || src == SearchSourceGroup
	allowGenerate := src == SearchSourceAll || src == SearchSourceGenerate

	var (
		extras        []SearchRecordMatch
		emittedGen    map[genDedupKey]struct{}
		sqliteCands   []sqliteRRsetCandidate
		inactiveGrps  []string
		wireBuf       [dns.MaxNameLen]byte
		fqdnBuf       [dns.MaxNameLen * 4]byte
		rdataBuf      []byte
		rdataLowerBuf []byte
	)

	if matcher.hasConcreteFQDN {
		exactFQDN := matcher.concreteFQDN
		for _, zs := range zones {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !exactFQDN.IsSubdomainOf(zs.Zone) {
				continue
			}
			def := copies.zones[ZoneKey(zs.Zone)]
			if def == nil || (def.head.disabled && !includeDisabled) {
				continue
			}
			zc := def
			if zs.View != "" {
				if NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
					continue
				}
				zc = copies.zones[ZoneViewKey(zs.Zone, zs.View)]
				if zc == nil {
					continue
				}
			}

			zoneKey := ZoneViewKey(zs.Zone, zs.View)
			if (allowDirect || allowGroup) && zc.zone != nil {
				attrIdx := newZoneAttrIndex(copies, zs.Zone, zs.View, zc, def, zs.DefaultViewReadable, canSeeGroup)
				if zn, ok := findZoneNode(zc.zone, exactFQDN); ok {
					for j := range zn.NumSets() {
						rr := zn.Set(j)
						if filterType != 0 && rr.Type != filterType {
							continue
						}
						id := SetID{Name: exactFQDN, Type: rr.Type}
						if zs.View != "" && !zs.DefaultViewReadable {
							if !attrIdx.isDirectOwn(id) && len(attrIdx.viewGroups[id].entries) == 0 {
								continue
							}
						}
						attr := attrIdx.attribute(id, rr)
						if attr.hidden {
							continue
						}
						if attr.needSQLiteOwn {
							if allowDirect {
								allowed, err := checkCanSeeRecord(canSeeRecord, zs.Zone, zs.View, exactFQDN, id.Type)
								if err != nil {
									return nil, err
								}
								if !allowed {
									continue
								}
								sqliteCands = append(sqliteCands, sqliteRRsetCandidate{
									zoneKey:             zoneKey,
									zoneDisabled:        def.head.disabled,
									defaultViewReadable: zs.DefaultViewReadable,
									setID:               id,
									isCleanMerge:        true,
									fromDefOwn:          attr.fromDefOwn,
								})
							}
							continue
						}
						if attr.cleanRRset != nil {
							rr = *attr.cleanRRset
						}
						if !sourceAllowsOrigin(src, attr.origin) {
							continue
						}
						allowed, err := checkCanSeeRecord(canSeeRecord, zs.Zone, zs.View, exactFQDN, rr.Type)
						if err != nil {
							return nil, err
						}
						if !allowed {
							continue
						}
						m := SearchRecordMatch{
							Kind:         SearchKindZoneRecord,
							Zone:         zs.Zone,
							View:         zs.View,
							FQDN:         exactFQDN,
							RelativeName: relativeOwnerString(exactFQDN, zs.Zone),
							Type:         rr.Type,
							TTL:          rr.TTL,
							Records:      formatRRsetRecords(rr, 0),
							Active:       true,
							Disabled:     def.head.disabled,
							Origin:       attr.origin,
							SourceGroup:  attr.sourceGroup,
							MergedFrom:   attr.mergedFrom,
							Overridden:   attr.overridden,
							ExactMatch:   true,
							MatchedOn:    "name",
						}
						dk := exactDedupKeyOf(m)
						if _, dup := seen[dk]; dup {
							continue
						}
						seen[dk] = struct{}{}
						extras = append(extras, m)
					}
				}
			}

			// Exact-FQDN disabled and inactive direct RRsets.
			if allowDirect && (len(zc.disabled) > 0 || len(zc.marked) > 0) {
				seenSide := map[SetID]struct{}{}
				var disabledLookup map[SetID]struct{}
				if includeDisabled {
					for _, id := range zc.disabled {
						if !id.Name.Equal(exactFQDN) || (filterType != 0 && id.Type != filterType) {
							continue
						}
						seenSide[id] = struct{}{}
						allowed, err := checkCanSeeRecord(canSeeRecord, zs.Zone, zs.View, exactFQDN, id.Type)
						if err != nil {
							return nil, err
						}
						if !allowed {
							continue
						}
						sqliteCands = append(sqliteCands, sqliteRRsetCandidate{
							zoneKey:             zoneKey,
							zoneDisabled:        def.head.disabled,
							defaultViewReadable: zs.DefaultViewReadable,
							setID:               id,
							fromDisabled:        true,
						})
					}
				} else if len(zc.disabled) > 0 {
					disabledLookup = make(map[SetID]struct{}, len(zc.disabled))
					for _, id := range zc.disabled {
						disabledLookup[id] = struct{}{}
					}
				}
				for _, mk := range zc.marked {
					if mk.active || !mk.Name.Equal(exactFQDN) || (filterType != 0 && mk.Type != filterType) {
						continue
					}
					if _, dup := seenSide[mk.SetID]; dup {
						continue
					}
					if _, isDis := disabledLookup[mk.SetID]; isDis {
						continue
					}
					seenSide[mk.SetID] = struct{}{}
					allowed, err := checkCanSeeRecord(canSeeRecord, zs.Zone, zs.View, exactFQDN, mk.Type)
					if err != nil {
						return nil, err
					}
					if !allowed {
						continue
					}
					sqliteCands = append(sqliteCands, sqliteRRsetCandidate{
						zoneKey:             zoneKey,
						zoneDisabled:        def.head.disabled,
						defaultViewReadable: zs.DefaultViewReadable,
						setID:               mk.SetID,
						fromInactive:        true,
					})
				}
			}

			if allowGenerate && !def.head.disabled {
				if genSet := snap.LookupGenerate(zs.Zone, zs.View); !genSet.Empty() {
					if _, err := searchGenerateAtFQDN(
						snap, zc, genSet, zs.Zone, zs.View, exactFQDN, filterType, "name",
						canSeeZoneView, canSeeRecord, visibleZoneViews, &emittedGen,
						func(m SearchRecordMatch) bool {
							dk := exactDedupKeyOf(m)
							if _, dup := seen[dk]; dup {
								return true
							}
							seen[dk] = struct{}{}
							extras = append(extras, m)
							return true
						},
					); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	// Exact group_record definitions when IncludeGroupDefinitions and Source permit groups.
	if includeGroupDefs && allowGroup && len(groups) > 0 && len(copies.groups) > 0 {
		for _, gName := range groups {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			g := copies.groups[gName]
			if g == nil || (g.data.Disabled && !includeDisabled) {
				continue
			}
			for i := range g.sets {
				gs := &g.sets[i]
				if filterType != 0 && gs.typ != filterType {
					continue
				}
				recDisabled := g.data.Disabled || (gs.data.Meta != nil && gs.data.Meta.Disabled)
				if recDisabled && !includeDisabled {
					continue
				}
				if strings.ToLower(gs.relOwner) != matcher.qNormStr {
					continue
				}
				m := SearchRecordMatch{
					Kind:         SearchKindGroupRecord,
					RelativeName: gs.relOwner,
					Type:         gs.typ,
					TTL:          gs.data.TTL,
					Records:      slices.Clone(gs.data.Records),
					Active:       true,
					Disabled:     recDisabled,
					Origin:       SearchOriginGroup,
					SourceGroup:  g.name,
					ExactMatch:   true,
					MatchedOn:    "name",
				}
				dk := exactDedupKeyOf(m)
				if _, dup := seen[dk]; dup {
					continue
				}
				seen[dk] = struct{}{}
				extras = append(extras, m)
			}
			if g.inactive > 0 {
				inactiveGrps = append(inactiveGrps, g.name)
			}
		}
	}

	if len(sqliteCands) > 0 || len(inactiveGrps) > 0 {
		exactMatcher := *matcher
		exactMatcher.mode = SearchMatchExact
		exactMatcher.scope = SearchScopeName
		if err := s.hydrateSearchSQLite(
			ctx, copies, sqliteCands, inactiveGrps, filterType, includeDisabled, canSeeGroup,
			&exactMatcher, &wireBuf, &fqdnBuf, &rdataBuf, &rdataLowerBuf,
			func(m SearchRecordMatch) bool {
				dk := exactDedupKeyOf(m)
				if _, dup := seen[dk]; dup {
					return true
				}
				seen[dk] = struct{}{}
				extras = append(extras, m)
				return true
			},
		); err != nil {
			return nil, err
		}
	}

	return extras, nil
}

func normalizeZoneScopes(in []SearchZoneScope) ([]SearchZoneScope, map[zoneViewID]bool) {
	if len(in) == 0 {
		return nil, nil
	}
	byKey := make(map[zoneViewID]SearchZoneScope, len(in))
	visible := make(map[zoneViewID]bool, len(in))
	for _, zs := range in {
		if zs.Zone.IsRoot() {
			continue
		}
		zl := zs.Zone.Lower()
		id := zoneViewID{zone: zl, view: zs.View}
		if prev, exists := byKey[id]; exists {
			// Fail-closed if duplicate scopes disagree on DefaultViewReadable.
			prev.DefaultViewReadable = prev.DefaultViewReadable && zs.DefaultViewReadable
			byKey[id] = prev
			continue
		}
		zs.Zone = zl
		byKey[id] = zs
		visible[id] = true
	}
	out := make([]SearchZoneScope, 0, len(byKey))
	for _, zs := range byKey {
		out = append(out, zs)
	}
	slices.SortFunc(out, func(a, b SearchZoneScope) int {
		return cmp.Or(a.Zone.Compare(b.Zone), cmp.Compare(a.View, b.View))
	})
	return out, visible
}

func normalizeGroupScopes(in []string, canSeeGroup func(string) bool) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		if g == "" {
			continue
		}
		if canSeeGroup != nil && !canSeeGroup(g) {
			continue
		}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	slices.Sort(out)
	return out
}

func sourceAllowsOrigin(src SearchSource, origin SearchOrigin) bool {
	if src == SearchSourceAll {
		return true
	}
	return string(src) == string(origin)
}

func matchedOnLabel(nameMatched, valMatched bool) string {
	switch {
	case nameMatched && valMatched:
		return "both"
	case valMatched:
		return "value"
	default:
		return "name"
	}
}

func sortSearchMatches(items []SearchRecordMatch) {
	slices.SortStableFunc(items, func(a, b SearchRecordMatch) int {
		if a.ExactMatch != b.ExactMatch {
			if a.ExactMatch {
				return -1
			}
			return 1
		}
		return cmp.Or(
			a.Zone.Compare(b.Zone),
			cmp.Compare(a.View, b.View),
			cmp.Compare(a.Kind, b.Kind),
			a.FQDN.Compare(b.FQDN),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.SourceGroup, b.SourceGroup),
			cmp.Compare(a.RelativeName, b.RelativeName),
			cmp.Compare(a.GenerateRuleID, b.GenerateRuleID),
			boolDesc(a.Active, b.Active),
			boolAsc(a.Disabled, b.Disabled),
		)
	})
}

func boolDesc(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return -1
	}
	return 1
}

func boolAsc(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

// --- Store.ZoneTreeBranch ---

type treeSideRef struct {
	id           SetID
	fromDisabled bool
	fromInactive bool
	cleanMerge   bool
	fromDefOwn   bool
}

type treeBucket struct {
	parent      *treeBucket
	label       string
	relName     string
	fqdn        dns.Name
	rrsetCount  int
	ownCount    int
	groupCount  int
	children    map[string]*treeBucket
	childLabels map[string]struct{} // populated only at max depth to compute exact ChildCount
	records     []TreeRRsetSummary
	sideRefs    []treeSideRef
}

func (b *treeBucket) decrementOwn() {
	for cur := b; cur != nil; cur = cur.parent {
		if cur.rrsetCount > 0 {
			cur.rrsetCount--
		}
		if cur.ownCount > 0 {
			cur.ownCount--
		}
	}
}

// ZoneTreeBranch performs lazy right-to-left hierarchical expansion of the relative labels inside
// one zone or named view directly over s.copies.Load(), touching SQLite only when disabled or
// inactive RRsets fall on the returned paginated nodes (specs/024 §2, specs/022 §1.B, D-0073).
func (s *Store) ZoneTreeBranch(ctx context.Context, req ZoneTreeRequest) (ZoneTreeResult, error) {
	if err := ctx.Err(); err != nil {
		return ZoneTreeResult{}, err
	}
	done, err := s.operation()
	if err != nil {
		return ZoneTreeResult{}, err
	}
	defer done()

	zoneLow := req.Zone.Lower()
	if zoneLow.IsRoot() {
		return ZoneTreeResult{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if req.View != "" && !ValidViewName(req.View) {
		return ZoneTreeResult{}, fmt.Errorf("invalid view %q: %w", req.View, ErrViewData)
	}

	depth := req.Depth
	if depth <= 0 {
		depth = DefaultZoneTreeDepth
	} else if depth > MaxZoneTreeDepth {
		depth = MaxZoneTreeDepth
	}
	limit := req.Limit
	if limit <= 0 {
		limit = DefaultZoneTreeLimit
	} else if limit > MaxZoneTreeLimit {
		limit = MaxZoneTreeLimit
	}

	prefixNorm, prefixFQDN, prefixApexOnly, err := parseTreePrefix(req.Prefix, zoneLow)
	if err != nil {
		return ZoneTreeResult{}, err
	}

	copies := s.copies.Load()
	if copies == nil {
		return ZoneTreeResult{}, fmt.Errorf("%s: %w", ZoneViewKey(zoneLow, req.View), ErrNotFound)
	}
	def := copies.zones[ZoneKey(zoneLow)]
	if def == nil {
		return ZoneTreeResult{}, fmt.Errorf("%s: %w", ZoneKey(zoneLow), ErrNotFound)
	}
	zc := def
	if req.View != "" {
		if NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
			return ZoneTreeResult{}, fmt.Errorf("%s: %w", ZoneViewKey(zoneLow, req.View), ErrNotFound)
		}
		zc = copies.zones[ZoneViewKey(zoneLow, req.View)]
		if zc == nil {
			return ZoneTreeResult{}, fmt.Errorf("%s: %w", ZoneViewKey(zoneLow, req.View), ErrNotFound)
		}
	}

	zoneDisabled := def.head.disabled
	res := ZoneTreeResult{
		Zone:              zoneLow,
		View:              req.View,
		Prefix:            prefixNorm,
		Disabled:          zoneDisabled,
		GenerateRuleCount: copies.generate[zoneViewID{zone: zoneLow, view: req.View}].Len(),
		LinkedGroups:      collectTreeLinkedGroups(copies, zc, def, req.View, req.DefaultViewReadable, req.IncludeInherited, req.IncludeDisabled, req.CanSeeGroup),
	}
	if zoneDisabled && !req.IncludeDisabled {
		return res, nil
	}

	attrIdx := newZoneAttrIndex(copies, zoneLow, req.View, zc, def, req.DefaultViewReadable, req.CanSeeGroup)
	root := &treeBucket{
		relName:  prefixNorm,
		fqdn:     prefixFQDN,
		children: map[string]*treeBucket{},
	}

	var ownerWireBuf, prefixWireBuf [dns.MaxNameLen]byte
	inPrefix := func(owner dns.Name) bool {
		if prefixApexOnly {
			return owner.Equal(prefixFQDN)
		}
		return owner.IsSubdomainOf(prefixFQDN)
	}

	addToTree := func(owner dns.Name, origin SearchOrigin, summary *TreeRRsetSummary, side *treeSideRef) {
		if !owner.IsSubdomainOf(prefixFQDN) {
			return
		}
		relLabels := relativeLabelsBelow(owner, prefixFQDN, &ownerWireBuf, &prefixWireBuf)
		if len(relLabels) == 0 {
			root.rrsetCount++
			if prefixNorm == "" {
				// Apex "@" node at zone root.
				apex := root.children["@"]
				if apex == nil {
					apex = &treeBucket{parent: root, label: "@", relName: "@", fqdn: zoneLow}
					root.children["@"] = apex
				}
				apex.rrsetCount++
				switch origin {
				case SearchOriginDirect:
					apex.ownCount++
				case SearchOriginGroup:
					apex.groupCount++
				}
				if summary != nil {
					apex.records = append(apex.records, *summary)
				}
				if side != nil {
					apex.sideRefs = append(apex.sideRefs, *side)
				}
			} else {
				if summary != nil {
					root.records = append(root.records, *summary)
				}
				if side != nil {
					root.sideRefs = append(root.sideRefs, *side)
				}
			}
			return
		}
		if prefixApexOnly {
			return
		}

		root.rrsetCount++
		// Right-to-left traversal from label closest to prefixFQDN outward to leaf.
		cur := root
		curRel := prefixNorm
		curFQDN := prefixFQDN
		maxSteps := min(len(relLabels), depth)
		for step := range maxSteps {
			lbl := relLabels[len(relLabels)-1-step]
			if curRel == "" {
				curRel = lbl
			} else {
				curRel = lbl + "." + curRel
			}
			nextFQDN := childFQDN(curFQDN, lbl)
			if cur.children == nil {
				cur.children = map[string]*treeBucket{}
			}
			child := cur.children[lbl]
			if child == nil {
				child = &treeBucket{
					parent:  cur,
					label:   lbl,
					relName: curRel,
					fqdn:    nextFQDN,
				}
				cur.children[lbl] = child
			}
			child.rrsetCount++
			switch origin {
			case SearchOriginDirect:
				child.ownCount++
			case SearchOriginGroup:
				child.groupCount++
			}
			cur = child
			curFQDN = nextFQDN
		}

		if len(relLabels) <= depth {
			if summary != nil {
				cur.records = append(cur.records, *summary)
			}
			if side != nil {
				cur.sideRefs = append(cur.sideRefs, *side)
			}
		} else {
			nextLbl := relLabels[len(relLabels)-1-depth]
			if cur.childLabels == nil {
				cur.childLabels = map[string]struct{}{}
			}
			cur.childLabels[nextLbl] = struct{}{}
		}
	}

	addActiveRRset := func(rr dns.RRset) error {
		id := SetID{Name: rr.Name.Lower(), Type: rr.Type}
		attr := attrIdx.attribute(id, rr)
		if attr.hidden {
			return nil
		}
		if !req.IncludeInherited && attr.origin != SearchOriginDirect {
			return nil
		}
		allowed, err := checkCanSeeRecord(req.CanSeeRecord, zoneLow, req.View, id.Name, id.Type)
		if err != nil {
			return err
		}
		if !allowed {
			return nil
		}
		if attr.needSQLiteOwn || (!req.IncludeInherited && len(attr.mergedFrom) > 0) {
			addToTree(id.Name, SearchOriginDirect, nil, &treeSideRef{id: id, cleanMerge: true, fromDefOwn: attr.fromDefOwn})
			return nil
		}
		if attr.cleanRRset != nil {
			rr = *attr.cleanRRset
		}
		sum := TreeRRsetSummary{
			Type:        rr.Type,
			TTL:         rr.TTL,
			RecordCount: rr.Len(),
			Preview:     formatRRsetRecords(rr, MaxTreeRecordPreview),
			Active:      true,
			Disabled:    zoneDisabled,
			Origin:      attr.origin,
			SourceGroup: attr.sourceGroup,
			MergedFrom:  attr.mergedFrom,
			Overridden:  attr.overridden,
		}
		addToTree(id.Name, attr.origin, &sum, nil)
		return nil
	}

	// Feed active RRsets into treeBuilder respecting view isolation and IncludeInherited.
	switch {
	case req.View != "" && !req.IncludeInherited:
		// Only this named view's own active sets.
		for i, id := range zc.ownSets {
			if i&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return ZoneTreeResult{}, err
				}
			}
			if !inPrefix(id.Name) || zc.zone == nil {
				continue
			}
			if rr, ok := zc.zone.FindSet(id.Name, id.Type); ok {
				if err := addActiveRRset(rr); err != nil {
					return ZoneTreeResult{}, err
				}
			}
		}

	case req.View != "" && !req.DefaultViewReadable:
		// Strict view isolation: own sets + visible view-attached group sets only.
		seen := make(map[SetID]struct{}, len(zc.ownSets)+len(attrIdx.viewGroups))
		for i, id := range zc.ownSets {
			if i&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return ZoneTreeResult{}, err
				}
			}
			seen[id] = struct{}{}
			if !inPrefix(id.Name) || zc.zone == nil {
				continue
			}
			if rr, ok := zc.zone.FindSet(id.Name, id.Type); ok {
				if err := addActiveRRset(rr); err != nil {
					return ZoneTreeResult{}, err
				}
			}
		}
		if len(attrIdx.viewGroups) > 0 {
			groupIDs := make([]SetID, 0, len(attrIdx.viewGroups))
			for id := range attrIdx.viewGroups {
				if _, ok := seen[id]; !ok && inPrefix(id.Name) {
					groupIDs = append(groupIDs, id)
				}
			}
			slices.SortFunc(groupIDs, func(a, b SetID) int { return a.compare(b) })
			for i, id := range groupIDs {
				if i&0xff == 0 {
					if err := ctx.Err(); err != nil {
						return ZoneTreeResult{}, err
					}
				}
				var rr dns.RRset
				found := false
				if zc.zone != nil {
					rr, found = zc.zone.FindSet(id.Name, id.Type)
				}
				if !found {
					if attrIdx.canSeeGroup == nil || hasViewOwnConflict(zc, id) {
						continue
					}
					rr = dns.RRset{Name: id.Name, Type: id.Type}
				}
				if err := addActiveRRset(rr); err != nil {
					return ZoneTreeResult{}, err
				}
			}
		}

	default:
		if zc.zone != nil {
			numNames := zc.zone.NumNames()
			for i := range numNames {
				if i&0xff == 0 {
					if err := ctx.Err(); err != nil {
						return ZoneTreeResult{}, err
					}
				}
				zn := zc.zone.NameAt(i)
				if !inPrefix(zn.Name) {
					continue
				}
				for j := range zn.NumSets() {
					if err := addActiveRRset(zn.Set(j)); err != nil {
						return ZoneTreeResult{}, err
					}
				}
			}
		}
	}

	// Feed disabled and inactive direct sets (in memory: 0 SQLite reads until page is sliced,
	// except when !IncludeDisabled and zc.marked has inactive entries whose Meta.Disabled must
	// be verified before creating nodes or incrementing ancestor counts).
	seenSide := map[SetID]struct{}{}
	var disabledLookup map[SetID]struct{}
	if req.IncludeDisabled {
		for _, id := range zc.disabled {
			if !inPrefix(id.Name) {
				continue
			}
			seenSide[id] = struct{}{}
			allowed, err := checkCanSeeRecord(req.CanSeeRecord, zoneLow, req.View, id.Name.Lower(), id.Type)
			if err != nil {
				return ZoneTreeResult{}, err
			}
			if !allowed {
				continue
			}
			addToTree(id.Name, SearchOriginDirect, nil, &treeSideRef{id: id, fromDisabled: true})
		}
	} else if len(zc.disabled) > 0 {
		disabledLookup = make(map[SetID]struct{}, len(zc.disabled))
		for _, id := range zc.disabled {
			disabledLookup[id] = struct{}{}
		}
	}
	var inactiveToCheck []SetID
	for _, m := range zc.marked {
		if m.active {
			continue
		}
		if _, dup := seenSide[m.SetID]; dup {
			continue
		}
		if _, isDis := disabledLookup[m.SetID]; isDis {
			continue
		}
		if !inPrefix(m.Name) {
			continue
		}
		seenSide[m.SetID] = struct{}{}
		allowed, err := checkCanSeeRecord(req.CanSeeRecord, zoneLow, req.View, m.Name.Lower(), m.Type)
		if err != nil {
			return ZoneTreeResult{}, err
		}
		if !allowed {
			continue
		}
		if req.IncludeDisabled {
			addToTree(m.Name, SearchOriginDirect, nil, &treeSideRef{id: m.SetID, fromInactive: true})
		} else {
			inactiveToCheck = append(inactiveToCheck, m.SetID)
		}
	}
	if len(inactiveToCheck) > 0 {
		zoneKey := ZoneViewKey(zoneLow, req.View)
		entries, ierr := s.loadNonDisabledInactiveTreeEntries(ctx, copies, zoneKey, req.DefaultViewReadable, req.CanSeeGroup, inactiveToCheck)
		if ierr != nil {
			return ZoneTreeResult{}, ierr
		}
		for i := range entries {
			addToTree(entries[i].owner, SearchOriginDirect, &entries[i].summary, nil)
		}
	}

	// Sort and paginate top-level children under Prefix.
	allTop := make([]*treeBucket, 0, len(root.children))
	for _, child := range root.children {
		allTop = append(allTop, child)
	}
	slices.SortFunc(allTop, func(a, b *treeBucket) int {
		return compareTreeChildLabel(a.label, b.label)
	})
	res.TotalChildren = len(allTop)

	start := 0
	if req.Cursor != "" {
		for start < len(allTop) && compareTreeChildLabel(allTop[start].label, req.Cursor) <= 0 {
			start++
		}
	}
	end := min(start+limit, len(allTop))
	page := allTop[start:end]
	if end < len(allTop) && len(page) > 0 {
		res.NextCursor = page[len(page)-1].label
	}

	// Hydrate disabled/inactive/clean-merge RRsets ONLY for nodes on the returned page (+ prefix root).
	var needHydrate []*treeBucket
	if len(root.sideRefs) > 0 {
		needHydrate = append(needHydrate, root)
	}
	collectPageBucketsForHydration(page, depth, limit, &needHydrate)
	if len(needHydrate) > 0 {
		if err := s.hydrateTreeBuckets(ctx, copies, ZoneViewKey(zoneLow, req.View), zoneDisabled, req.DefaultViewReadable, req.IncludeInherited, req.IncludeDisabled, req.CanSeeGroup, needHydrate); err != nil {
			return ZoneTreeResult{}, err
		}
	}
	res.TotalRRsetCount = root.rrsetCount

	if len(root.records) > 0 {
		sortTreeRecords(root.records)
		res.Records = root.records
	}
	if len(page) > 0 {
		res.Children = make([]ZoneTreeNode, len(page))
		for i, b := range page {
			res.Children[i] = materializeTreeNode(b, 1, depth, limit)
		}
	}
	return res, nil
}

func parseTreePrefix(raw string, zoneLow dns.Name) (norm string, fqdn dns.Name, apexOnly bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", zoneLow, false, nil
	}
	if s == "@" {
		return "@", zoneLow, true, nil
	}
	if trimmed, dot := strings.CutSuffix(s, "."); dot {
		if (len(trimmed)-len(strings.TrimRight(trimmed, `\`)))%2 == 0 {
			s = trimmed
		}
	}
	rel, perr := dns.ParseGroupOwner(s)
	if perr != nil {
		return "", dns.Name{}, false, fmt.Errorf("invalid tree prefix %q: %w", raw, ErrInvalidInput)
	}
	relLow := rel.Lower()
	if relLow.IsRoot() {
		return "@", zoneLow, true, nil
	}
	resolved, rerr := dns.ResolveGroupOwner(relLow, zoneLow)
	if rerr != nil {
		return "", dns.Name{}, false, fmt.Errorf("invalid tree prefix %q: %w", raw, ErrInvalidInput)
	}
	return dns.FormatGroupOwner(relLow), resolved.Lower(), false, nil
}

func childFQDN(parent dns.Name, escapedLabel string) dns.Name {
	n, err := dns.ParseRelativeName(escapedLabel, parent)
	if err != nil {
		return parent
	}
	return n.Lower()
}

func compareTreeChildLabel(a, b string) int {
	if a == b {
		return 0
	}
	if a == "@" {
		return -1
	}
	if b == "@" {
		return 1
	}
	return cmp.Compare(a, b)
}

func collectTreeLinkedGroups(
	copies *zoneCopies,
	zc, def *zoneCopy,
	view string,
	defaultViewReadable bool,
	includeInherited bool,
	includeDisabled bool,
	canSeeGroup func(string) bool,
) []string {
	var raw []string
	if view == "" {
		raw = zc.recordGroups
	} else {
		raw = append(raw, zc.recordGroups...)
		if defaultViewReadable && includeInherited && def != nil {
			raw = append(raw, def.recordGroups...)
		}
	}
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, gName := range raw {
		if _, dup := seen[gName]; dup {
			continue
		}
		if canSeeGroup != nil && !canSeeGroup(gName) {
			continue
		}
		if g := copies.groups[gName]; g != nil && g.data.Disabled && !includeDisabled {
			continue
		}
		seen[gName] = struct{}{}
		out = append(out, gName)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func collectPageBucketsForHydration(buckets []*treeBucket, maxDepth, limit int, out *[]*treeBucket) {
	var walk func(list []*treeBucket, level int)
	walk = func(list []*treeBucket, level int) {
		for _, b := range list {
			if len(b.sideRefs) > 0 {
				*out = append(*out, b)
			}
			if level < maxDepth && len(b.children) > 0 {
				kids := sortedChildBuckets(b)
				if len(kids) > limit {
					kids = kids[:limit]
				}
				walk(kids, level+1)
			}
		}
	}
	walk(buckets, 1)
}

func sortedChildBuckets(b *treeBucket) []*treeBucket {
	if len(b.children) == 0 {
		return nil
	}
	kids := make([]*treeBucket, 0, len(b.children))
	for _, c := range b.children {
		kids = append(kids, c)
	}
	slices.SortFunc(kids, func(a, b *treeBucket) int {
		return compareTreeChildLabel(a.label, b.label)
	})
	return kids
}

type preloadedTreeEntry struct {
	owner   dns.Name
	summary TreeRRsetSummary
}

func (s *Store) loadNonDisabledInactiveTreeEntries(
	ctx context.Context,
	copies *zoneCopies,
	zoneKey Key,
	defaultViewReadable bool,
	canSeeGroup func(string) bool,
	ids []SetID,
) ([]preloadedTreeEntry, error) {
	var out []preloadedTreeEntry
	err := s.viewHeld(ctx, func(t *txn) error {
		_, zoneVal, exists, err := activeZoneState(t, zoneKey)
		if err != nil || !exists {
			return err
		}
		legacyMeta := legacyZoneRRsetMeta(zoneVal)
		rrQuery := s.sideRRsetQuery()
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			rk, val, active, recDisabled, found, err := s.readSideRRset(t, rrQuery, zoneKey, id, legacyMeta)
			if err != nil {
				return err
			}
			if !found || recDisabled {
				continue
			}
			preview, recCount := formatValueRecords(rk.Type, val, MaxTreeRecordPreview)
			overridden := val.Meta != nil && val.Meta.OverrideGroups &&
				hasVisibleAttachedGroupForSet(copies, zoneKey, defaultViewReadable, id, canSeeGroup)
			out = append(out, preloadedTreeEntry{
				owner: rk.Name,
				summary: TreeRRsetSummary{
					Type:        rk.Type,
					TTL:         valueTTL(val),
					RecordCount: recCount,
					Preview:     preview,
					Active:      active,
					Disabled:    false,
					Origin:      SearchOriginDirect,
					Overridden:  overridden,
				},
			})
		}
		return nil
	})
	return out, err
}

func (s *Store) hydrateTreeBuckets(
	ctx context.Context,
	copies *zoneCopies,
	zoneKey Key,
	zoneDisabled bool,
	defaultViewReadable bool,
	includeInherited bool,
	includeDisabled bool,
	canSeeGroup func(string) bool,
	buckets []*treeBucket,
) error {
	return s.viewHeld(ctx, func(t *txn) error {
		type treeSQLState struct {
			exists     bool
			legacyMeta map[string]RRsetMeta
		}
		zStates := make(map[Key]treeSQLState, 2)
		loadState := func(zk Key) (treeSQLState, error) {
			if st, ok := zStates[zk]; ok {
				return st, nil
			}
			_, zoneVal, exists, err := activeZoneState(t, zk)
			if err != nil {
				return treeSQLState{}, err
			}
			st := treeSQLState{exists: exists, legacyMeta: legacyZoneRRsetMeta(zoneVal)}
			zStates[zk] = st
			return st, nil
		}
		rrQuery := s.sideRRsetQuery()

		for _, b := range buckets {
			if err := ctx.Err(); err != nil {
				return err
			}
			for _, ref := range b.sideRefs {
				readZoneKey := zoneKey
				if ref.fromDefOwn {
					readZoneKey = ZoneKey(zoneKey.Zone)
				}
				zs, err := loadState(readZoneKey)
				if err != nil {
					return err
				}
				if !zs.exists {
					b.decrementOwn()
					continue
				}
				rk, val, active, recDisabled, found, err := s.readSideRRset(t, rrQuery, readZoneKey, ref.id, zs.legacyMeta)
				if err != nil {
					return err
				}
				if !found {
					b.decrementOwn()
					continue
				}
				effDisabled := recDisabled || zoneDisabled
				if effDisabled && !includeDisabled {
					b.decrementOwn()
					continue
				}

				if ref.cleanMerge && active && !recDisabled && val.RRset != nil {
					rr, mf, ov := recomposeCleanOwnRRset(copies, readZoneKey, defaultViewReadable, includeInherited, *val.RRset, val.Meta, canSeeGroup)
					b.records = append(b.records, TreeRRsetSummary{
						Type:        rr.Type,
						TTL:         rr.TTL,
						RecordCount: rr.Len(),
						Preview:     formatRRsetRecords(rr, MaxTreeRecordPreview),
						Active:      true,
						Disabled:    zoneDisabled,
						Origin:      SearchOriginDirect,
						MergedFrom:  mf,
						Overridden:  ov,
					})
					continue
				}

				preview, recCount := formatValueRecords(rk.Type, val, MaxTreeRecordPreview)
				overridden := val.Meta != nil && val.Meta.OverrideGroups &&
					hasVisibleAttachedGroupForSet(copies, readZoneKey, defaultViewReadable, ref.id, canSeeGroup)
				b.records = append(b.records, TreeRRsetSummary{
					Type:        rk.Type,
					TTL:         valueTTL(val),
					RecordCount: recCount,
					Preview:     preview,
					Active:      active,
					Disabled:    effDisabled,
					Origin:      SearchOriginDirect,
					Overridden:  overridden,
				})
			}
		}
		return nil
	})
}

func materializeTreeNode(b *treeBucket, level, maxDepth, limit int) ZoneTreeNode {
	var childCount int
	var children []ZoneTreeNode
	var nextCursor string

	if level < maxDepth {
		kids := sortedChildBuckets(b)
		childCount = len(kids)
		if childCount > 0 {
			page := kids
			if len(page) > limit {
				page = kids[:limit]
				nextCursor = page[len(page)-1].label
			}
			children = make([]ZoneTreeNode, len(page))
			for i, kb := range page {
				children[i] = materializeTreeNode(kb, level+1, maxDepth, limit)
			}
		}
	} else {
		childCount = len(b.childLabels)
	}

	var recs []TreeRRsetSummary
	if len(b.records) > 0 {
		sortTreeRecords(b.records)
		recs = b.records
	}

	return ZoneTreeNode{
		Label:           b.label,
		RelativeName:    b.relName,
		FQDN:            b.fqdn,
		HasChildren:     childCount > 0,
		ChildCount:      childCount,
		RRsetCount:      b.rrsetCount,
		OwnRRsetCount:   b.ownCount,
		GroupRRsetCount: b.groupCount,
		Records:         recs,
		Children:        children,
		NextCursor:      nextCursor,
	}
}

func sortTreeRecords(recs []TreeRRsetSummary) {
	slices.SortStableFunc(recs, func(a, b TreeRRsetSummary) int {
		return cmp.Or(
			cmp.Compare(a.Type, b.Type),
			boolDesc(a.Active, b.Active),
			boolAsc(a.Disabled, b.Disabled),
			cmp.Compare(a.Origin, b.Origin),
			cmp.Compare(a.SourceGroup, b.SourceGroup),
		)
	})
}
