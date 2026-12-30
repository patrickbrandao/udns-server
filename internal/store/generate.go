package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

// MaxGenerateRulesPerZone is the hard ceiling on $GENERATE rules per (zone, view) (specs/023 §1).
const MaxGenerateRulesPerZone = dns.MaxGenerateRulesPerZone

const maxGenerateCommentLen = 500

// Operational status values for GenerateRuleView.
const (
	GenerateStatusActive    = "active"
	GenerateStatusDisabled  = "disabled"
	GenerateStatusSuspended = "suspended"
)

// Operational warning codes for dynamic $GENERATE / Auto-PTR synthesis (specs/023, D-0072).
const (
	GenerateWarnDNSSECRSA      = "generate_dnssec_rsa"
	GenerateWarnDNSSECNSEC3    = "generate_dnssec_nsec3_white_lies"
	GenerateWarnXFRNotExpanded = "generate_xfr_not_expanded"
	GenerateWarnXFRLimit       = "generate_xfr_expand_limit"
	GenerateWarnPairedTarget   = "generate_paired_target_unavailable"
	GenerateWarnRuleInvalid    = "generate_rule_invalid"
)

// BoolPtr returns a pointer to v (helper for optional boolean fields such as SuppressPairedOverride).
func BoolPtr(v bool) *bool { return &v }

// GenerateRule is the synchronized JSON payload stored in Value.Data of a KindGenerateRule
// item (~200-500 bytes regardless of the synthesized range/CIDR size; specs/023, D-0072).
type GenerateRule struct {
	ID       string `json:"id,omitempty"`
	Zone     string `json:"zone,omitempty"`
	View     string `json:"view,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	Comment  string `json:"comment,omitempty"`

	// Mode is "range" (BIND $GENERATE syntax) or "cidr" (IPv4/IPv6 CIDR block).
	Mode string `json:"mode"`

	// Mode "range" fields:
	Start       uint64 `json:"start,omitempty"`
	Stop        uint64 `json:"stop,omitempty"`
	Step        uint64 `json:"step,omitempty"`
	LHS         string `json:"lhs,omitempty"`
	TTL         uint32 `json:"ttl,omitempty"`
	ExplicitTTL bool   `json:"explicit_ttl,omitempty"`
	Type        string `json:"type"`
	RHS         string `json:"rhs,omitempty"`

	// Mode "cidr" fields:
	CIDR      string `json:"cidr,omitempty"`
	Template  string `json:"template,omitempty"`
	Separator string `json:"separator,omitempty"`

	// Bidirectional forward <-> reverse pairing:
	LinkedPair             bool   `json:"linked_pair,omitempty"`
	LinkedZone             string `json:"linked_zone,omitempty"`
	LinkedView             string `json:"linked_view,omitempty"`
	SuppressPairedOverride *bool  `json:"suppress_paired_override,omitempty"` // defaults to true (D-0072)

	// Override precedence and AXFR/IXFR expansion:
	OverrideMode string `json:"override_mode,omitempty"` // "rrtype" (default) | "owner"
	ExpandInXFR  bool   `json:"expand_in_xfr,omitempty"`
}

// EffectiveSuppressPairedOverride returns the effective suppress_paired_override setting
// (true when omitted/nil per D-0072).
func (r GenerateRule) EffectiveSuppressPairedOverride() bool {
	if r.SuppressPairedOverride == nil {
		return true
	}
	return *r.SuppressPairedOverride
}

// EffectiveOverrideMode returns the effective override_mode ("rrtype" when omitted).
func (r GenerateRule) EffectiveOverrideMode() string {
	if r.OverrideMode == "" {
		return dns.GenerateOverrideRRType
	}
	return r.OverrideMode
}

// Spec converts r into a dns.GenerateRuleSpec ready for dns.CompileGenerateRule.
func (r GenerateRule) Spec() (dns.GenerateRuleSpec, error) {
	mode := strings.TrimSpace(r.Mode)
	if mode == "" {
		mode = dns.GenerateModeRange
	}
	if mode != dns.GenerateModeRange && mode != dns.GenerateModeCIDR {
		return dns.GenerateRuleSpec{}, fmt.Errorf("invalid generate mode %q: %w", r.Mode, dns.ErrGenerateSyntax)
	}
	typ, err := dns.ParseType(strings.TrimSpace(r.Type))
	if err != nil {
		return dns.GenerateRuleSpec{}, fmt.Errorf("invalid generate type %q: %w", r.Type, dns.ErrGenerateType)
	}
	var linkedZone dns.Name
	if lz := strings.TrimSpace(r.LinkedZone); lz != "" {
		n, err := dns.ParseName(lz)
		if err != nil || n.IsRoot() {
			return dns.GenerateRuleSpec{}, fmt.Errorf("invalid linked_zone %q: %w", r.LinkedZone, dns.ErrGenerateLinkedZone)
		}
		linkedZone = n.Lower()
	}
	overrideMode := strings.TrimSpace(r.OverrideMode)
	if overrideMode == "" {
		overrideMode = dns.GenerateOverrideRRType
	}
	if overrideMode != dns.GenerateOverrideRRType && overrideMode != dns.GenerateOverrideOwner {
		return dns.GenerateRuleSpec{}, fmt.Errorf("invalid override_mode %q: %w", r.OverrideMode, dns.ErrGenerateSyntax)
	}
	return dns.GenerateRuleSpec{
		Mode:                   mode,
		Start:                  r.Start,
		Stop:                   r.Stop,
		Step:                   r.Step,
		LHS:                    r.LHS,
		TTL:                    r.TTL,
		ExplicitTTL:            r.ExplicitTTL,
		Type:                   typ,
		RHS:                    r.RHS,
		CIDR:                   r.CIDR,
		Template:               r.Template,
		Separator:              r.Separator,
		LinkedPair:             r.LinkedPair,
		LinkedZone:             linkedZone,
		SuppressPairedOverride: r.EffectiveSuppressPairedOverride(),
		OverrideMode:           overrideMode,
	}, nil
}

// ParseGenerateRule decodes a GenerateRule JSON object. Unknown fields are ignored
// for forward compatibility (D-0034).
func ParseGenerateRule(data json.RawMessage) (GenerateRule, error) {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(data) {
		return GenerateRule{}, ErrData
	}
	var r GenerateRule
	if err := json.Unmarshal(data, &r); err != nil {
		return GenerateRule{}, fmt.Errorf("%w: %w", ErrData, err)
	}
	return r, nil
}

// EncodeGenerateRule encodes r as compact UTF-8 JSON without HTML escaping.
func EncodeGenerateRule(r GenerateRule) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrData, err)
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// mergeGenerateRuleJSON normalizes r while preserving any unknown top-level JSON fields
// from raw for forward compatibility across neighboring minor versions (D-0034).
func mergeGenerateRuleJSON(raw []byte, r GenerateRule) (json.RawMessage, error) {
	enc, err := EncodeGenerateRule(r)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return enc, nil
	}
	var orig map[string]json.RawMessage
	if err := json.Unmarshal(raw, &orig); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrData, err)
	}
	var known map[string]json.RawMessage
	if err := json.Unmarshal(enc, &known); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrData, err)
	}
	hasUnknown := false
	for k := range orig {
		if !isKnownGenerateRuleField(k) {
			hasUnknown = true
			break
		}
	}
	if !hasUnknown {
		return enc, nil
	}
	for _, field := range knownGenerateRuleFields {
		if val, ok := known[field]; ok {
			orig[field] = val
		} else {
			delete(orig, field)
		}
	}
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(orig); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrData, err)
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

var knownGenerateRuleFields = []string{
	"id", "zone", "view", "priority", "disabled", "comment",
	"mode", "start", "stop", "step", "lhs", "ttl", "explicit_ttl", "type", "rhs",
	"cidr", "template", "separator",
	"linked_pair", "linked_zone", "linked_view", "suppress_paired_override",
	"override_mode", "expand_in_xfr",
}

func isKnownGenerateRuleField(k string) bool {
	return slices.Contains(knownGenerateRuleFields, k)
}

func validateGenerateComment(comment string) error {
	if len(comment) > maxGenerateCommentLen {
		return fmt.Errorf("comment exceeds %d bytes: %w", maxGenerateCommentLen, ErrInvalidInput)
	}
	if !utf8.ValidString(comment) || strings.IndexFunc(comment, unicode.IsControl) >= 0 {
		return fmt.Errorf("comment contains invalid characters: %w", ErrInvalidInput)
	}
	return nil
}

func normalizeAndCompileGenerateRule(zone dns.Name, view, id string, raw GenerateRule) (GenerateRule, *dns.CompiledGenerateRule, error) {
	if err := validateGenerateComment(raw.Comment); err != nil {
		return GenerateRule{}, nil, err
	}
	if raw.LinkedView != "" && !ValidViewName(raw.LinkedView) {
		return GenerateRule{}, nil, fmt.Errorf("invalid linked_view %q: %w", raw.LinkedView, ErrViewData)
	}
	if !raw.LinkedPair && (raw.LinkedZone != "" || raw.LinkedView != "") {
		// Clear orphan pairing fields when linked_pair is disabled.
		raw.LinkedZone = ""
		raw.LinkedView = ""
	}
	spec, err := raw.Spec()
	if err != nil {
		return GenerateRule{}, nil, err
	}
	compiled, err := dns.CompileGenerateRule(zone.Lower(), spec)
	if err != nil {
		return GenerateRule{}, nil, err
	}
	cSpec := compiled.Spec()
	norm := GenerateRule{
		ID:                     id,
		Zone:                   zone.Lower().String(),
		View:                   view,
		Priority:               raw.Priority,
		Disabled:               raw.Disabled,
		Comment:                raw.Comment,
		Mode:                   cSpec.Mode,
		TTL:                    cSpec.TTL,
		ExplicitTTL:            cSpec.ExplicitTTL,
		Type:                   cSpec.Type.String(),
		LinkedPair:             raw.LinkedPair,
		LinkedView:             raw.LinkedView,
		SuppressPairedOverride: BoolPtr(raw.EffectiveSuppressPairedOverride()),
		OverrideMode:           cSpec.OverrideMode,
		ExpandInXFR:            raw.ExpandInXFR,
	}
	if cSpec.Mode == dns.GenerateModeRange {
		norm.Start = cSpec.Start
		norm.Stop = cSpec.Stop
		norm.Step = cSpec.Step
		norm.LHS = cSpec.LHS
		norm.RHS = cSpec.RHS
	} else {
		norm.CIDR = cSpec.CIDR
		norm.Template = cSpec.Template
		norm.Separator = cSpec.Separator
	}
	if norm.LinkedPair && !cSpec.LinkedZone.IsRoot() {
		norm.LinkedZone = cSpec.LinkedZone.Lower().String()
	}
	return norm, compiled, nil
}

// GenerateRuleView is a stored or inherited-paired $GENERATE rule enriched with its HLC version,
// inheritance metadata, range size, and operational status/warning (specs/023).
type GenerateRuleView struct {
	Rule          GenerateRule `json:"rule"`
	Version       Version      `json:"version"`
	InheritedPair bool         `json:"inherited_pair,omitempty"`
	SourceZone    string       `json:"source_zone,omitempty"`
	SourceView    string       `json:"source_view,omitempty"`
	Status        string       `json:"status"`
	Warning       string       `json:"warning,omitempty"`
	RangeCount    uint64       `json:"range_count"`
	RangeExact    bool         `json:"range_exact"`
}

// GenerateWarning describes an operational warning for dynamic $GENERATE / Auto-PTR synthesis
// on a zone or named view (specs/023, D-0072).
type GenerateWarning struct {
	Code    string `json:"code"`
	RuleID  string `json:"rule_id,omitempty"`
	Message string `json:"message"`
}

// GenerateWriteMeta carries authorship, source, optimistic version, and authorization callbacks
// for $GENERATE rule writes (specs/023, D-0067, D-0070).
type GenerateWriteMeta struct {
	Author string
	Source Source
	// IfMatch is optional for DeleteGenerateRule; when non-zero, deletion verifies the rule version.
	IfMatch Version
	// Allowed checks caller authorization on the owning (zone, view) inside the write turn.
	Allowed func(context.Context) error
	// CheckLinkedZone, when non-nil, checks caller authorization on the complementary
	// (linkedZone, linkedView) when linked_pair is true (specs/023 §2, D-0067).
	// Returning ErrNotFound hides unauthorized zones without creating an existence oracle.
	CheckLinkedZone func(ctx context.Context, linkedZone dns.Name, linkedView string) error
}

// zoneViewID uniquely identifies a (zone, view) pair with lowercased zone name.
type zoneViewID struct {
	zone dns.Name
	view string
}

// storedGenerateRule holds one persisted KindGenerateRule loaded into memory for a (zone, view).
type storedGenerateRule struct {
	key        Key
	version    Version
	rule       GenerateRule
	compiled   *dns.CompiledGenerateRule // nil only if rule failed compilation (e.g. from newer version)
	compileErr error
}

// CompiledGenerateEntry is one active, pre-compiled $GENERATE rule ready for O(1) lock-free
// synthesis in internal/server (specs/023, D-0072).
type CompiledGenerateEntry struct {
	ID                     string
	Priority               int
	Rule                   *dns.CompiledGenerateRule
	InheritedPair          bool
	SourceZone             dns.Name
	SourceView             string
	LinkedZone             dns.Name
	LinkedView             string
	OverrideMode           string // "rrtype" | "owner"
	SuppressPairedOverride bool
	ExpandInXFR            bool
}

// CompiledGenerateSet holds all active pre-compiled $GENERATE rules for one (zone, view):
// own rules sorted by (Priority ASC, ID ASC), followed by active paired rules inherited from
// other enabled primary zones. Immutable once published; safe for concurrent lock-free reads.
type CompiledGenerateSet struct {
	Rules []CompiledGenerateEntry
}

// Len returns the number of active rules in s (0 when s is nil).
func (s *CompiledGenerateSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Rules)
}

// Empty reports whether s has no active rules.
func (s *CompiledGenerateSet) Empty() bool {
	return s == nil || len(s.Rules) == 0
}

// OwnCount returns the number of non-inherited rules in s.
func (s *CompiledGenerateSet) OwnCount() int {
	if s == nil {
		return 0
	}
	n := 0
	for i := range s.Rules {
		if !s.Rules[i].InheritedPair {
			n++
		}
	}
	return n
}

// PairedCount returns the number of inherited paired rules in s.
func (s *CompiledGenerateSet) PairedCount() int {
	if s == nil {
		return 0
	}
	n := 0
	for i := range s.Rules {
		if s.Rules[i].InheritedPair {
			n++
		}
	}
	return n
}

// generateCompilation holds the immutable compiled $GENERATE index and per-rule pairing warnings
// derived from a complete map of zones.
type generateCompilation struct {
	sets         map[zoneViewID]*CompiledGenerateSet
	pairWarnings map[Key]string
	pairedTarget map[Key]bool // target zone/view Key -> has >= 1 active inherited paired rule
}

func loadGenerateRules(t *txn, zoneKey Key) ([]storedGenerateRule, error) {
	var out []storedGenerateRule
	err := t.each(
		`SELECT id, version, value FROM item
		 WHERE kind = 'generate-rule' AND zone = ? AND view = ? AND account = '' AND value IS NOT NULL
		 ORDER BY id`,
		[]any{nameKey(zoneKey.Zone), zoneKey.View},
		func(scan func(...any) error) error {
			var id string
			var ver Version
			var raw []byte
			if err := scan(&id, &ver, &raw); err != nil {
				return dbError("load generate rules", err)
			}
			k := GenerateRuleKey(zoneKey.Zone, zoneKey.View, id)
			gr, perr := ParseGenerateRule(raw)
			if perr != nil {
				out = append(out, storedGenerateRule{
					key:        k,
					version:    ver,
					rule:       GenerateRule{ID: id, Zone: zoneKey.Zone.Lower().String(), View: zoneKey.View},
					compileErr: perr,
				})
				return nil //nolint:nilerr // keep unparseable rule suspended with warning (D-0034)
			}
			norm, compiled, cerr := normalizeAndCompileGenerateRule(zoneKey.Zone, zoneKey.View, id, gr)
			if cerr != nil {
				gr.ID = id
				gr.Zone = zoneKey.Zone.Lower().String()
				gr.View = zoneKey.View
				out = append(out, storedGenerateRule{
					key:        k,
					version:    ver,
					rule:       gr,
					compileErr: cerr,
				})
				return nil //nolint:nilerr // keep uncompilable rule suspended with warning (D-0034)
			}
			out = append(out, storedGenerateRule{
				key:      k,
				version:  ver,
				rule:     norm,
				compiled: compiled,
			})
			return nil
		},
	)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, compareStoredGenerateRules)
	return out, nil
}

func compareStoredGenerateRules(a, b storedGenerateRule) int {
	return cmp.Or(cmp.Compare(a.rule.Priority, b.rule.Priority), cmp.Compare(a.rule.ID, b.rule.ID))
}

func storedGenerateRulesEqual(a, b []storedGenerateRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].key != b[i].key || a[i].version != b[i].version {
			return false
		}
		if (a[i].compileErr == nil) != (b[i].compileErr == nil) {
			return false
		}
	}
	return true
}

func compiledGenerateEntriesEqual(a, b []CompiledGenerateEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ea, eb := a[i], b[i]
		if ea.ID != eb.ID ||
			ea.Priority != eb.Priority ||
			ea.InheritedPair != eb.InheritedPair ||
			ea.SourceZone != eb.SourceZone ||
			ea.SourceView != eb.SourceView ||
			ea.LinkedZone != eb.LinkedZone ||
			ea.LinkedView != eb.LinkedView ||
			ea.OverrideMode != eb.OverrideMode ||
			ea.SuppressPairedOverride != eb.SuppressPairedOverride ||
			ea.ExpandInXFR != eb.ExpandInXFR {
			return false
		}
		if (ea.Rule == nil) != (eb.Rule == nil) {
			return false
		}
		if ea.Rule != nil && ea.Rule.Spec() != eb.Rule.Spec() {
			return false
		}
	}
	return true
}

// compileAllGenerateSets compiles all own and bidirectional paired $GENERATE rules across
// active primary zones/views into an immutable map ready for ServedSnapshot (specs/023 §2).
func compileAllGenerateSets(zones map[Key]*zoneCopy) generateCompilation {
	var ownByZV map[zoneViewID][]CompiledGenerateEntry
	var pairedByZV map[zoneViewID][]CompiledGenerateEntry
	var pairWarnings map[Key]string
	var pairedTarget map[Key]bool

	setWarn := func(k Key, msg string) {
		if pairWarnings == nil {
			pairWarnings = make(map[Key]string)
		}
		pairWarnings[k] = msg
	}

	// Iterate in deterministic key order so compilation is completely order-independent.
	keys := make([]Key, 0, len(zones))
	for k, c := range zones {
		if len(c.ownGenerate) > 0 {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, compareZones)

	for _, srcKey := range keys {
		srcCopy := zones[srcKey]
		def := srcCopy
		if srcKey.View != "" {
			def = zones[ZoneKey(srcKey.Zone)]
			if !srcCopy.viewValid {
				continue
			}
		}
		if def == nil || NormalizeZoneKind(def.head.kind) != ZoneKindPrimary || def.head.disabled {
			continue
		}
		srcZV := zoneViewID{zone: srcKey.Zone.Lower(), view: srcKey.View}

		for i := range srcCopy.ownGenerate {
			sg := &srcCopy.ownGenerate[i]
			if sg.rule.Disabled || sg.compiled == nil {
				continue
			}
			var linkedZone dns.Name
			if sg.rule.LinkedPair && sg.rule.LinkedZone != "" {
				if parsed, err := dns.ParseName(sg.rule.LinkedZone); err == nil && !parsed.IsRoot() {
					linkedZone = parsed.Lower()
				}
			}
			ownEntry := CompiledGenerateEntry{
				ID:                     sg.rule.ID,
				Priority:               sg.rule.Priority,
				Rule:                   sg.compiled,
				InheritedPair:          false,
				SourceZone:             srcZV.zone,
				SourceView:             srcZV.view,
				LinkedZone:             linkedZone,
				LinkedView:             sg.rule.LinkedView,
				OverrideMode:           sg.rule.EffectiveOverrideMode(),
				SuppressPairedOverride: sg.rule.EffectiveSuppressPairedOverride(),
				ExpandInXFR:            sg.rule.ExpandInXFR,
			}
			if ownByZV == nil {
				ownByZV = make(map[zoneViewID][]CompiledGenerateEntry)
			}
			ownByZV[srcZV] = append(ownByZV[srcZV], ownEntry)

			if !sg.rule.LinkedPair {
				continue
			}
			if linkedZone.IsRoot() {
				setWarn(sg.key, "paired target zone is not configured; paired synthesis is suspended")
				continue
			}
			targetDef := zones[ZoneKey(linkedZone)]
			if targetDef == nil {
				setWarn(sg.key, fmt.Sprintf("paired target zone %s does not exist; paired synthesis is suspended", linkedZone))
				continue
			}
			if kind := NormalizeZoneKind(targetDef.head.kind); kind != ZoneKindPrimary {
				setWarn(sg.key, fmt.Sprintf("paired target zone %s has kind %s (must be primary); paired synthesis is suspended", linkedZone, kind))
				continue
			}
			if targetDef.head.disabled {
				setWarn(sg.key, fmt.Sprintf("paired target zone %s is disabled; paired synthesis is suspended", linkedZone))
				continue
			}
			targetKey := ZoneViewKey(linkedZone, sg.rule.LinkedView)
			if sg.rule.LinkedView != "" {
				targetVC := zones[targetKey]
				if targetVC == nil || !targetVC.viewValid {
					setWarn(sg.key, fmt.Sprintf("paired target view %q on zone %s does not exist; paired synthesis is suspended", sg.rule.LinkedView, linkedZone))
					continue
				}
			}
			pairedCompiled, perr := sg.compiled.CompilePairedRule(linkedZone)
			if perr != nil {
				setWarn(sg.key, fmt.Sprintf("paired synthesis for %s is suspended: %v", linkedZone, perr))
				continue
			}
			targetZV := zoneViewID{zone: linkedZone, view: sg.rule.LinkedView}
			if pairedByZV == nil {
				pairedByZV = make(map[zoneViewID][]CompiledGenerateEntry)
			}
			pairedByZV[targetZV] = append(pairedByZV[targetZV], CompiledGenerateEntry{
				ID:                     sg.rule.ID,
				Priority:               sg.rule.Priority,
				Rule:                   pairedCompiled,
				InheritedPair:          true,
				SourceZone:             srcZV.zone,
				SourceView:             srcZV.view,
				LinkedZone:             srcZV.zone,
				LinkedView:             srcZV.view,
				OverrideMode:           sg.rule.EffectiveOverrideMode(),
				SuppressPairedOverride: sg.rule.EffectiveSuppressPairedOverride(),
				ExpandInXFR:            sg.rule.ExpandInXFR,
			})
			if pairedTarget == nil {
				pairedTarget = make(map[Key]bool)
			}
			pairedTarget[targetKey] = true
		}
	}

	if len(ownByZV) == 0 && len(pairedByZV) == 0 && len(pairWarnings) == 0 {
		return generateCompilation{}
	}

	sets := make(map[zoneViewID]*CompiledGenerateSet, len(ownByZV)+len(pairedByZV))
	allZVs := make(map[zoneViewID]struct{}, len(ownByZV)+len(pairedByZV))
	for zv := range ownByZV {
		allZVs[zv] = struct{}{}
	}
	for zv := range pairedByZV {
		allZVs[zv] = struct{}{}
	}
	for zv := range allZVs {
		own := ownByZV[zv]
		paired := pairedByZV[zv]
		if len(paired) > 1 {
			slices.SortFunc(paired, func(a, b CompiledGenerateEntry) int {
				return cmp.Or(
					cmp.Compare(a.Priority, b.Priority),
					a.SourceZone.Compare(b.SourceZone),
					cmp.Compare(a.SourceView, b.SourceView),
					cmp.Compare(a.ID, b.ID),
				)
			})
		}
		combined := make([]CompiledGenerateEntry, 0, len(own)+len(paired))
		combined = append(combined, own...)
		combined = append(combined, paired...)
		if len(combined) > 0 {
			sets[zv] = &CompiledGenerateSet{Rules: combined}
		}
	}

	return generateCompilation{
		sets:         sets,
		pairWarnings: pairWarnings,
		pairedTarget: pairedTarget,
	}
}

// zoneGenerateWarnings computes operational warnings for (zoneKey, c) against copies (specs/023, D-0072).
func zoneGenerateWarnings(copies *zoneCopies, zoneKey Key, c *zoneCopy, maxXFRExpand int) []GenerateWarning {
	if c == nil {
		return nil
	}
	if maxXFRExpand < 0 {
		maxXFRExpand = dns.DefaultGenerateMaxExpand
	}
	zv := zoneViewID{zone: zoneKey.Zone.Lower(), view: zoneKey.View}
	var set *CompiledGenerateSet
	if copies != nil && copies.generate != nil {
		set = copies.generate[zv]
	}

	def := c
	if zoneKey.View != "" && copies != nil {
		def = copies.zones[ZoneKey(zoneKey.Zone)]
	}
	hasAutoPTR := c.autoPTR != nil || (def != nil && def.autoPTR != nil)
	hasDyn := hasAutoPTR || (set != nil && len(set.Rules) > 0)

	var out []GenerateWarning

	// (a) and (b): DNSSEC operational advisories when dynamic synthesis is active.
	if hasDyn && len(c.dnssec.Keys) > 0 {
		hasRSA := false
		for i := range c.dnssec.Keys {
			if dnssec.IsRSA(c.dnssec.Keys[i].Algorithm) {
				hasRSA = true
				break
			}
		}
		if hasRSA {
			out = append(out, GenerateWarning{
				Code:    GenerateWarnDNSSECRSA,
				Message: "Zone combines dynamic synthesis ($GENERATE / Auto-PTR) with an RSA DNSSEC key; ECDSAP256SHA256 (13) or ED25519 (15) is recommended for on-the-fly signing performance.",
			})
		}
		if c.dnssec.Denial == DenialNSEC3 {
			out = append(out, GenerateWarning{
				Code:    GenerateWarnDNSSECNSEC3,
				Message: "Zone is configured with NSEC3 and active dynamic synthesis ($GENERATE / Auto-PTR); on-the-fly RFC 4470 minimally covering NSEC is active while dynamic rules are present.",
			})
		}
	}

	// (c): AXFR/IXFR transfer advisories when allow_transfer is configured on the zone.
	if def != nil && set != nil && len(set.Rules) > 0 {
		zd := ParseZoneData([]byte(def.head.rawValue))
		if zd.Transfer != nil && len(zd.Transfer.AllowTransfer) > 0 {
			for i := range set.Rules {
				ent := &set.Rules[i]
				if ent.Rule == nil {
					continue
				}
				count, exact := ent.Rule.RangeCount()
				switch {
				case ent.ExpandInXFR && (!exact || count > uint64(maxXFRExpand)):
					out = append(out, GenerateWarning{
						Code:    GenerateWarnXFRLimit,
						RuleID:  ent.ID,
						Message: fmt.Sprintf("$GENERATE rule %s has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit (%d records).", ent.ID, maxXFRExpand),
					})
				case !ent.ExpandInXFR:
					out = append(out, GenerateWarning{
						Code:    GenerateWarnXFRNotExpanded,
						RuleID:  ent.ID,
						Message: fmt.Sprintf("Zone has allow_transfer enabled, but $GENERATE rule %s is not expanded in AXFR/IXFR transfers (expand_in_xfr is false).", ent.ID),
					})
				}
			}
		}
	}

	// (d): Own rule compile errors and suspended linked_pair warnings.
	for i := range c.ownGenerate {
		sg := &c.ownGenerate[i]
		if sg.compileErr != nil {
			out = append(out, GenerateWarning{
				Code:    GenerateWarnRuleInvalid,
				RuleID:  sg.rule.ID,
				Message: fmt.Sprintf("$GENERATE rule %s could not be compiled: %v", sg.rule.ID, sg.compileErr),
			})
			continue
		}
		if !sg.rule.Disabled && sg.rule.LinkedPair && copies != nil {
			if msg, ok := copies.generatePairWarnings[sg.key]; ok {
				out = append(out, GenerateWarning{
					Code:    GenerateWarnPairedTarget,
					RuleID:  sg.rule.ID,
					Message: msg,
				})
			}
		}
	}
	return out
}

// GenerateWarnings returns operational warnings for dynamic $GENERATE / Auto-PTR synthesis on
// (zone, view) using maxXFRExpand (0 disables AXFR/IXFR expansion; < 0 uses dns.DefaultGenerateMaxExpand). Lock-free.
func (s *Store) GenerateWarnings(zone dns.Name, view string, maxXFRExpand int) []GenerateWarning {
	copies := s.copies.Load()
	if copies == nil {
		return nil
	}
	zk := ZoneViewKey(zone, view)
	c := copies.zones[zk]
	if c == nil {
		return nil
	}
	return zoneGenerateWarnings(copies, zk, c, maxXFRExpand)
}

func newGenerateRuleUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate rule uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // UUID v4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateRuleEditItem validates, normalizes, and compiles rule for (zone, view) into an EditItem
// suitable for atomic batch commits (e.g. combining RRsets and $GENERATE rules in BIND import).
// If rule.ID is empty, a UUID v4 identifier is generated.
func GenerateRuleEditItem(zone dns.Name, view string, rule GenerateRule, base Version) (EditItem, GenerateRule, error) {
	zoneLow := zone.Lower()
	if zoneLow.IsRoot() {
		return EditItem{}, GenerateRule{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if view != "" && !ValidViewName(view) {
		return EditItem{}, GenerateRule{}, fmt.Errorf("invalid view %q: %w", view, ErrViewData)
	}
	id := strings.TrimSpace(rule.ID)
	if id == "" {
		var err error
		if id, err = newGenerateRuleUUID(); err != nil {
			return EditItem{}, GenerateRule{}, err
		}
	}
	key := GenerateRuleKey(zoneLow, view, id)
	if _, err := key.check(); err != nil {
		return EditItem{}, GenerateRule{}, err
	}
	norm, _, err := normalizeAndCompileGenerateRule(zoneLow, view, id, rule)
	if err != nil {
		return EditItem{}, GenerateRule{}, err
	}
	data, err := EncodeGenerateRule(norm)
	if err != nil {
		return EditItem{}, GenerateRule{}, err
	}
	return EditItem{
		Key:   key,
		Base:  base,
		Value: Value{Data: data},
	}, norm, nil
}

// resolveAndValidateGenerateRule validates rule against the owning (zone, view) and, when
// linked_pair is true, infers or validates the complementary primary zone/view and O(1) pairing.
func (s *Store) resolveAndValidateGenerateRule(
	ctx context.Context,
	ed *editor,
	zone dns.Name,
	view, id string,
	raw GenerateRule,
	meta GenerateWriteMeta,
) (GenerateRule, error) {
	norm, compiled, err := normalizeAndCompileGenerateRule(zone, view, id, raw)
	if err != nil {
		return GenerateRule{}, err
	}
	if !norm.LinkedPair {
		return norm, nil
	}

	var linkedZone dns.Name
	if norm.LinkedZone == "" {
		// Infer the most specific active primary complementary zone.
		copies := s.copies.Load()
		var candidates []dns.Name
		if copies != nil {
			for k, zc := range copies.zones {
				if k.View != "" || k.Zone.Equal(zone) {
					continue
				}
				if NormalizeZoneKind(zc.head.kind) != ZoneKindPrimary || zc.head.disabled {
					continue
				}
				candidates = append(candidates, k.Zone)
			}
			slices.SortFunc(candidates, func(a, b dns.Name) int { return a.Compare(b) })
		}
		if meta.CheckLinkedZone != nil && len(candidates) > 0 {
			allowed := candidates[:0]
			for _, cand := range candidates {
				if err := ctx.Err(); err != nil {
					return GenerateRule{}, err
				}
				cerr := s.permitted(ctx, func(pctx context.Context) error {
					return meta.CheckLinkedZone(pctx, cand, norm.LinkedView)
				})
				if cerr == nil {
					allowed = append(allowed, cand)
					continue
				}
				if errors.Is(cerr, ErrNotFound) {
					continue
				}
				return GenerateRule{}, cerr
			}
			candidates = allowed
		}
		inferred, ok := compiled.InferLinkedZone(candidates)
		if !ok {
			return GenerateRule{}, fmt.Errorf("could not infer complementary primary zone for linked_pair: %w", dns.ErrGenerateLinkedZone)
		}
		linkedZone = inferred.Lower()
		norm.LinkedZone = linkedZone.String()
	} else {
		parsed, perr := dns.ParseName(norm.LinkedZone)
		if perr != nil || parsed.IsRoot() {
			return GenerateRule{}, fmt.Errorf("invalid linked_zone %q: %w", norm.LinkedZone, dns.ErrGenerateLinkedZone)
		}
		linkedZone = parsed.Lower()
		norm.LinkedZone = linkedZone.String()
		if meta.CheckLinkedZone != nil {
			if cerr := s.permitted(ctx, func(pctx context.Context) error {
				return meta.CheckLinkedZone(pctx, linkedZone, norm.LinkedView)
			}); cerr != nil {
				return GenerateRule{}, cerr
			}
		}
	}

	if linkedZone.Equal(zone) {
		return GenerateRule{}, fmt.Errorf("linked_zone cannot be the same as source zone %s: %w", zone, dns.ErrGenerateLinkedZone)
	}

	// Verify complementary zone exists, is primary, and is active (not disabled) in this txn.
	lzKey := ZoneKey(linkedZone)
	lzRow, err := ed.load(lzKey)
	if err != nil {
		return GenerateRule{}, err
	}
	if !lzRow.exists(lzKey) {
		return GenerateRule{}, fmt.Errorf("linked_zone %s: %w: %w", linkedZone, ErrNotFound, dns.ErrGenerateLinkedZone)
	}
	lzData := ParseZoneData(lzRow.value)
	if kind := NormalizeZoneKind(lzData.Kind); kind != ZoneKindPrimary {
		return GenerateRule{}, fmt.Errorf("linked_zone %s (%s): %w", linkedZone, kind, dns.ErrGenerateLinkedZone)
	}
	if lzData.Disabled {
		return GenerateRule{}, fmt.Errorf("linked_zone %s is disabled: %w", linkedZone, dns.ErrGenerateLinkedZone)
	}
	if norm.LinkedView != "" {
		active, err := ed.viewActive(ZoneViewKey(linkedZone, norm.LinkedView))
		if err != nil {
			return GenerateRule{}, err
		}
		if !active {
			return GenerateRule{}, fmt.Errorf("linked_view %q on %s: %w: %w", norm.LinkedView, linkedZone, ErrNotFound, dns.ErrGenerateLinkedZone)
		}
	}

	// Verify O(1) bidirectional pairing compilation succeeds (rejects non-invertible templates).
	if _, err := compiled.CompilePairedRule(linkedZone); err != nil {
		return GenerateRule{}, err
	}
	return norm, nil
}

func checkPrimaryZoneAndView(ed *editor, zone dns.Name, view string) error {
	zKey := ZoneKey(zone)
	zRow, err := ed.load(zKey)
	if err != nil {
		return err
	}
	if !zRow.exists(zKey) {
		return fmt.Errorf("%s: %w", zKey, ErrNotFound)
	}
	if kind := NormalizeZoneKind(ParseZoneData(zRow.value).Kind); kind != ZoneKindPrimary {
		return fmt.Errorf("%s (%s): %w", zKey, kind, ErrZoneReadOnly)
	}
	if view != "" {
		active, err := ed.viewActive(ZoneViewKey(zone, view))
		if err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%s: %w", ZoneViewKey(zone, view), ErrNotFound)
		}
	}
	return nil
}

// CreateGenerateRule validates, compiles, and persists a new $GENERATE rule on a primary
// (zone, view), enforcing the 128-rule ceiling and bidirectional pairing checks (specs/023).
// If rule.ID is empty, a UUID v4 is generated automatically.
func (s *Store) CreateGenerateRule(
	ctx context.Context,
	zone dns.Name,
	view string,
	rule GenerateRule,
	meta GenerateWriteMeta,
) (GenerateRuleView, Result, error) {
	zoneLow := zone.Lower()
	if zoneLow.IsRoot() {
		return GenerateRuleView{}, Result{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if view != "" && !ValidViewName(view) {
		return GenerateRuleView{}, Result{}, fmt.Errorf("invalid view %q: %w", view, ErrViewData)
	}
	id := strings.TrimSpace(rule.ID)
	if id == "" {
		var err error
		if id, err = newGenerateRuleUUID(); err != nil {
			return GenerateRuleView{}, Result{}, err
		}
	}
	key := GenerateRuleKey(zoneLow, view, id)
	if _, err := key.check(); err != nil {
		return GenerateRuleView{}, Result{}, err
	}

	var saved GenerateRule
	res, err := s.edit(ctx, meta.Author, meta.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, meta.Allowed); err != nil {
			return nil, err
		}
		if err := checkPrimaryZoneAndView(ed, zoneLow, view); err != nil {
			return nil, err
		}
		var count int
		if _, err := ed.t.get(
			"SELECT count(*) FROM item WHERE kind = 'generate-rule' AND zone = ? AND view = ? AND value IS NOT NULL",
			[]any{nameKey(zoneLow), view}, &count,
		); err != nil {
			return nil, err
		}
		if count >= MaxGenerateRulesPerZone {
			return nil, ErrGenerateLimit
		}
		norm, err := s.resolveAndValidateGenerateRule(ctx, ed, zoneLow, view, id, rule, meta)
		if err != nil {
			return nil, err
		}
		data, err := EncodeGenerateRule(norm)
		if err != nil {
			return nil, err
		}
		saved = norm
		return []EditItem{{
			Key:   key,
			Base:  Version{},
			Value: Value{Data: data},
		}}, nil
	})
	if err != nil {
		return GenerateRuleView{}, Result{}, err
	}
	v, err := s.GetGenerateRule(ctx, zoneLow, view, saved.ID)
	if err != nil {
		return GenerateRuleView{}, Result{}, err
	}
	return v, res, nil
}

// UpdateGenerateRule updates an existing $GENERATE rule on (zone, view) respecting optimistic
// concurrency (ifMatch -> *ConflictError), recompiling both owning and paired snapshots.
func (s *Store) UpdateGenerateRule(
	ctx context.Context,
	zone dns.Name,
	view, id string,
	rule GenerateRule,
	ifMatch Version,
	meta GenerateWriteMeta,
) (GenerateRuleView, Result, error) {
	zoneLow := zone.Lower()
	if zoneLow.IsRoot() {
		return GenerateRuleView{}, Result{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if view != "" && !ValidViewName(view) {
		return GenerateRuleView{}, Result{}, fmt.Errorf("invalid view %q: %w", view, ErrViewData)
	}
	key := GenerateRuleKey(zoneLow, view, id)
	if _, err := key.check(); err != nil {
		return GenerateRuleView{}, Result{}, err
	}

	var saved GenerateRule
	res, err := s.edit(ctx, meta.Author, meta.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, meta.Allowed); err != nil {
			return nil, err
		}
		if err := checkPrimaryZoneAndView(ed, zoneLow, view); err != nil {
			return nil, err
		}
		cur, err := ed.load(key)
		if err != nil {
			return nil, err
		}
		if !cur.exists(key) {
			return nil, fmt.Errorf("%s: %w", key, ErrNotFound)
		}
		norm, err := s.resolveAndValidateGenerateRule(ctx, ed, zoneLow, view, id, rule, meta)
		if err != nil {
			return nil, err
		}
		data, err := EncodeGenerateRule(norm)
		if err != nil {
			return nil, err
		}
		saved = norm
		return []EditItem{{
			Key:   key,
			Base:  ifMatch,
			Value: Value{Data: data},
		}}, nil
	})
	if err != nil {
		return GenerateRuleView{}, Result{}, err
	}
	v, err := s.GetGenerateRule(ctx, zoneLow, view, saved.ID)
	if err != nil {
		return GenerateRuleView{}, Result{}, err
	}
	return v, res, nil
}

// DeleteGenerateRule deletes an existing $GENERATE rule on (zone, view) and recompiles both
// the owning zone and any previously paired zone/view (including DNSSEC updates).
// If meta.IfMatch is non-zero, optimistic concurrency is enforced.
func (s *Store) DeleteGenerateRule(
	ctx context.Context,
	zone dns.Name,
	view, id string,
	meta GenerateWriteMeta,
) (Result, error) {
	zoneLow := zone.Lower()
	if zoneLow.IsRoot() {
		return Result{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if view != "" && !ValidViewName(view) {
		return Result{}, fmt.Errorf("invalid view %q: %w", view, ErrViewData)
	}
	key := GenerateRuleKey(zoneLow, view, id)
	if _, err := key.check(); err != nil {
		return Result{}, err
	}

	return s.edit(ctx, meta.Author, meta.Source, false, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, meta.Allowed); err != nil {
			return nil, err
		}
		if err := checkPrimaryZoneAndView(ed, zoneLow, view); err != nil {
			return nil, err
		}
		cur, err := ed.load(key)
		if err != nil {
			return nil, err
		}
		if !cur.exists(key) {
			return nil, fmt.Errorf("%s: %w", key, ErrNotFound)
		}
		base := meta.IfMatch
		if base.IsZero() {
			base = cur.version
		}
		return []EditItem{{
			Key:  key,
			Base: base,
		}}, nil
	})
}

// GetGenerateRule returns one own $GENERATE rule on (zone, view) with its current HLC version
// and operational status/warning. Returns ErrNotFound if the zone, view, or rule does not exist.
func (s *Store) GetGenerateRule(ctx context.Context, zone dns.Name, view, id string) (GenerateRuleView, error) {
	if err := ctx.Err(); err != nil {
		return GenerateRuleView{}, err
	}
	done, err := s.operation()
	if err != nil {
		return GenerateRuleView{}, err
	}
	defer done()

	zoneLow := zone.Lower()
	key := GenerateRuleKey(zoneLow, view, id)
	if _, err := key.check(); err != nil {
		return GenerateRuleView{}, err
	}
	copies := s.copies.Load()
	if copies == nil {
		return GenerateRuleView{}, fmt.Errorf("%s: %w", key, ErrNotFound)
	}
	zk := ZoneViewKey(zoneLow, view)
	zc := copies.zones[zk]
	if zc == nil {
		return GenerateRuleView{}, fmt.Errorf("%s: %w", zk, ErrNotFound)
	}
	for i := range zc.ownGenerate {
		sg := &zc.ownGenerate[i]
		if sg.rule.ID == id {
			return storedToGenerateRuleView(sg, copies.generatePairWarnings[sg.key]), nil
		}
	}
	return GenerateRuleView{}, fmt.Errorf("%s: %w", key, ErrNotFound)
}

// ListGenerateRules returns all own $GENERATE rules for (zone, view) sorted by (Priority, ID),
// followed by active paired rules inherited from other primary zones (marked InheritedPair: true).
// Returns ErrNotFound if the zone (or named view) does not exist.
func (s *Store) ListGenerateRules(ctx context.Context, zone dns.Name, view string) ([]GenerateRuleView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done, err := s.operation()
	if err != nil {
		return nil, err
	}
	defer done()

	zoneLow := zone.Lower()
	if zoneLow.IsRoot() {
		return nil, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if view != "" && !ValidViewName(view) {
		return nil, fmt.Errorf("invalid view %q: %w", view, ErrViewData)
	}
	copies := s.copies.Load()
	if copies == nil {
		return nil, fmt.Errorf("%s: %w", ZoneViewKey(zoneLow, view), ErrNotFound)
	}
	def := copies.zones[ZoneKey(zoneLow)]
	if def == nil {
		return nil, fmt.Errorf("%s: %w", ZoneKey(zoneLow), ErrNotFound)
	}
	if NormalizeZoneKind(def.head.kind) != ZoneKindPrimary {
		return nil, nil
	}
	zk := ZoneViewKey(zoneLow, view)
	zc := copies.zones[zk]
	if zc == nil {
		return nil, fmt.Errorf("%s: %w", zk, ErrNotFound)
	}

	out := make([]GenerateRuleView, 0, len(zc.ownGenerate))
	for i := range zc.ownGenerate {
		sg := &zc.ownGenerate[i]
		out = append(out, storedToGenerateRuleView(sg, copies.generatePairWarnings[sg.key]))
	}

	// Append active inherited paired rules from other enabled primary zones.
	zv := zoneViewID{zone: zoneLow, view: view}
	if set := copies.generate[zv]; set != nil {
		for i := range set.Rules {
			ent := &set.Rules[i]
			if !ent.InheritedPair {
				continue
			}
			out = append(out, pairedEntryToGenerateRuleView(copies, zoneLow, view, ent))
		}
	}
	return out, nil
}

func storedToGenerateRuleView(sg *storedGenerateRule, pairWarn string) GenerateRuleView {
	v := GenerateRuleView{
		Rule:    cloneGenerateRule(sg.rule),
		Version: sg.version,
		Status:  GenerateStatusActive,
	}
	switch {
	case sg.rule.Disabled:
		v.Status = GenerateStatusDisabled
	case sg.compileErr != nil:
		v.Status = GenerateStatusSuspended
		v.Warning = sg.compileErr.Error()
	case pairWarn != "":
		v.Warning = pairWarn
	}
	if sg.compiled != nil {
		v.RangeCount, v.RangeExact = sg.compiled.RangeCount()
	}
	return v
}

func pairedEntryToGenerateRuleView(copies *zoneCopies, targetZone dns.Name, targetView string, ent *CompiledGenerateEntry) GenerateRuleView {
	var srcVer Version
	var comment string
	if srcCopy := copies.zones[ZoneViewKey(ent.SourceZone, ent.SourceView)]; srcCopy != nil {
		for i := range srcCopy.ownGenerate {
			if srcCopy.ownGenerate[i].rule.ID == ent.ID {
				srcVer = srcCopy.ownGenerate[i].version
				comment = srcCopy.ownGenerate[i].rule.Comment
				break
			}
		}
	}
	spec := ent.Rule.Spec()
	rule := GenerateRule{
		ID:                     ent.ID,
		Zone:                   targetZone.String(),
		View:                   targetView,
		Priority:               ent.Priority,
		Comment:                comment,
		Mode:                   spec.Mode,
		TTL:                    spec.TTL,
		ExplicitTTL:            spec.ExplicitTTL,
		Type:                   spec.Type.String(),
		LinkedPair:             true,
		LinkedZone:             ent.SourceZone.String(),
		LinkedView:             ent.SourceView,
		SuppressPairedOverride: BoolPtr(ent.SuppressPairedOverride),
		OverrideMode:           ent.OverrideMode,
		ExpandInXFR:            ent.ExpandInXFR,
	}
	if spec.Mode == dns.GenerateModeRange {
		rule.Start = spec.Start
		rule.Stop = spec.Stop
		rule.Step = spec.Step
		rule.LHS = spec.LHS
		rule.RHS = spec.RHS
	} else {
		rule.CIDR = spec.CIDR
		rule.Template = spec.Template
		rule.Separator = spec.Separator
	}
	count, exact := ent.Rule.RangeCount()
	return GenerateRuleView{
		Rule:          rule,
		Version:       srcVer,
		InheritedPair: true,
		SourceZone:    ent.SourceZone.String(),
		SourceView:    ent.SourceView,
		Status:        GenerateStatusActive,
		RangeCount:    count,
		RangeExact:    exact,
	}
}

func cloneGenerateRule(r GenerateRule) GenerateRule {
	if r.SuppressPairedOverride != nil {
		v := *r.SuppressPairedOverride
		r.SuppressPairedOverride = &v
	}
	return r
}

// ImportGenerateRules creates (or replaces when replace is true) a batch of $GENERATE rules on
// (zone, view) in a single atomic transaction, enforcing the 128-rule ceiling and linked_pair checks.
func (s *Store) ImportGenerateRules(
	ctx context.Context,
	zone dns.Name,
	view string,
	rules []GenerateRule,
	replace bool,
	meta GenerateWriteMeta,
) (Result, error) {
	return s.CommitZoneImportWithGenerate(ctx, ZoneImportWithGenerateRequest{
		Author:          meta.Author,
		Source:          meta.Source,
		Zone:            zone,
		View:            view,
		GenerateRules:   rules,
		ReplaceGenerate: replace,
		Allowed:         meta.Allowed,
		CheckLinkedZone: meta.CheckLinkedZone,
	})
}

// ZoneImportWithGenerateRequest atomically commits (or previews when DryRun is true) RRset edits
// together with $GENERATE rule creations/replacements on a primary (zone, view) (specs/023 §4.B).
type ZoneImportWithGenerateRequest struct {
	Author          string
	Source          Source
	Zone            dns.Name
	View            string
	DryRun          bool
	RRsetEdits      []EditItem
	GenerateRules   []GenerateRule
	ReplaceGenerate bool
	Allowed         func(context.Context) error
	CheckLinkedZone func(ctx context.Context, linkedZone dns.Name, linkedView string) error
}

// CommitZoneImportWithGenerate atomically commits (or previews) RRsets and $GENERATE rules
// in a single HLC batch transaction (used by BIND import when $GENERATE directives are present).
func (s *Store) CommitZoneImportWithGenerate(ctx context.Context, req ZoneImportWithGenerateRequest) (Result, error) {
	zoneLow := req.Zone.Lower()
	if zoneLow.IsRoot() {
		return Result{}, fmt.Errorf("zone is required: %w", ErrKind)
	}
	if req.View != "" && !ValidViewName(req.View) {
		return Result{}, fmt.Errorf("invalid view %q: %w", req.View, ErrViewData)
	}
	meta := GenerateWriteMeta{
		Author:          req.Author,
		Source:          req.Source,
		Allowed:         req.Allowed,
		CheckLinkedZone: req.CheckLinkedZone,
	}

	return s.edit(ctx, req.Author, req.Source, req.DryRun, func(ed *editor) ([]EditItem, error) {
		if err := s.permitted(ctx, req.Allowed); err != nil {
			return nil, err
		}
		if err := checkPrimaryZoneAndView(ed, zoneLow, req.View); err != nil {
			return nil, err
		}

		// Load existing $GENERATE rules on (zone, view) to enforce ceiling and support replace.
		existing := make(map[string]Version)
		if err := ed.t.each(
			"SELECT id, version FROM item WHERE kind = 'generate-rule' AND zone = ? AND view = ? AND account = '' AND value IS NOT NULL ORDER BY id",
			[]any{nameKey(zoneLow), req.View},
			func(scan func(...any) error) error {
				var id string
				var ver Version
				if err := scan(&id, &ver); err != nil {
					return err
				}
				existing[id] = ver
				return nil
			},
		); err != nil {
			return nil, err
		}

		items := make([]EditItem, 0, len(req.RRsetEdits)+len(req.GenerateRules)+len(existing))
		items = append(items, req.RRsetEdits...)

		keepIDs := make(map[string]bool, len(req.GenerateRules))
		seenNewIDs := make(map[string]bool, len(req.GenerateRules))
		for _, r := range req.GenerateRules {
			id := strings.TrimSpace(r.ID)
			if id == "" {
				var err error
				if id, err = newGenerateRuleUUID(); err != nil {
					return nil, err
				}
			}
			key := GenerateRuleKey(zoneLow, req.View, id)
			if _, err := key.check(); err != nil {
				return nil, err
			}
			if seenNewIDs[id] {
				return nil, invalidBatch(ErrRepeated)
			}
			seenNewIDs[id] = true
			norm, err := s.resolveAndValidateGenerateRule(ctx, ed, zoneLow, req.View, id, r, meta)
			if err != nil {
				return nil, err
			}
			data, err := EncodeGenerateRule(norm)
			if err != nil {
				return nil, err
			}
			var base Version
			if prevVer, exists := existing[id]; exists && req.ReplaceGenerate {
				base = prevVer
			}
			keepIDs[id] = true
			items = append(items, EditItem{
				Key:   key,
				Base:  base,
				Value: Value{Data: data},
			})
		}

		if req.ReplaceGenerate {
			for _, id := range slices.Sorted(maps.Keys(existing)) {
				if keepIDs[id] {
					continue
				}
				items = append(items, EditItem{
					Key:  GenerateRuleKey(zoneLow, req.View, id),
					Base: existing[id],
				})
			}
		}

		// Compute resulting rule count and check MaxGenerateRulesPerZone before settle.
		finalCount := len(seenNewIDs)
		if !req.ReplaceGenerate {
			for id := range existing {
				if !seenNewIDs[id] {
					finalCount++
				}
			}
		}
		if finalCount > MaxGenerateRulesPerZone {
			return nil, ErrGenerateLimit
		}
		if len(items) == 0 {
			return nil, invalidBatch(ErrNoItems)
		}
		if len(items) > MaxBatchItems {
			return nil, invalidBatch(ErrTooManyItems)
		}
		return items, nil
	})
}

// pairedRulesForTarget returns the active inherited paired entries targeting targetKey from comp.
func pairedRulesForTarget(comp generateCompilation, targetKey Key) []CompiledGenerateEntry {
	set := comp.sets[zoneViewID{zone: targetKey.Zone.Lower(), view: targetKey.View}]
	if set == nil {
		return nil
	}
	var out []CompiledGenerateEntry
	for i := range set.Rules {
		if set.Rules[i].InheritedPair {
			out = append(out, set.Rules[i])
		}
	}
	return out
}

// suppressOverrideLinkedTargets returns complementary zone/view Keys paired with editedKey
// (in either direction) under an active linked_pair rule with suppress_paired_override: true
// that have DNSSEC enabled, so RRset override edits on either side invalidate the paired
// zone's on-the-fly DNSSEC cache atomically.
func suppressOverrideLinkedTargets(zones map[Key]*zoneCopy, comp generateCompilation, editedKey Key) []Key {
	var targets []Key
	seen := map[Key]bool{}
	editedZone := editedKey.Zone.Lower()
	addIfSigned := func(tk Key) {
		if tk == editedKey || seen[tk] {
			return
		}
		if tc := zones[tk]; tc != nil && len(tc.dnssec.Keys) > 0 {
			seen[tk] = true
			targets = append(targets, tk)
		}
	}
	for zv, set := range comp.sets {
		for i := range set.Rules {
			ent := &set.Rules[i]
			if !ent.InheritedPair || !ent.SuppressPairedOverride {
				continue
			}
			targetKey := ZoneViewKey(zv.zone, zv.view)
			sourceKey := ZoneViewKey(ent.SourceZone, ent.SourceView)
			if ent.SourceZone.Equal(editedZone) && ent.SourceView == editedKey.View {
				addIfSigned(targetKey)
			} else if zv.zone.Equal(editedZone) && zv.view == editedKey.View {
				addIfSigned(sourceKey)
			}
		}
	}
	slices.SortFunc(targets, compareZones)
	return targets
}
