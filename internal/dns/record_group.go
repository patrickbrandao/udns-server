package dns

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// MaxRecordGroupsPerTarget is the maximum number of Record Groups that may be
// attached to a single primary zone or named view (specs/021 §2, D-0069).
const MaxRecordGroupsPerTarget = 32

// Composition warning codes emitted by ComposeZoneLayers (specs/021 §3).
const (
	WarningShadowedByCNAME         = "shadowed_by_cname"
	WarningCNAMEConflictSuppressed = "cname_conflict_suppressed"
	WarningGroupRecordInvalid      = "group_record_invalid"
	WarningGroupWeightsConflict    = "group_weights_conflict"
)

// Sentinel errors returned when validating Record Group names, owners, and RRsets.
var (
	ErrGroupName            = errors.New("record group name must be 1 to 63 lowercase ASCII letters, digits, hyphens or underscores, starting with a letter or digit")
	ErrGroupOwner           = errors.New("record group owner must be a relative name such as @, www, _dmarc or * without a trailing dot")
	ErrGroupTypeForbidden   = errors.New("this record type is not allowed in a record group")
	ErrGroupApexNSForbidden = errors.New("apex NS records in a record group require allow_apex_ns to be enabled")
	ErrGroupMergeSingleton  = errors.New("merge cannot be enabled on singleton record types (CNAME, DNAME, SOA)")
)

const (
	placeholderZone     = "{{zone}}"
	placeholderZoneFQDN = "{{zone_fqdn}}"
)

// groupValidationOrigin is the RFC 2606 synthetic origin ("example.invalid.")
// used by ValidateGroupRRset to verify record syntax and size limits before a
// Record Group is attached to real zones.
var groupValidationOrigin = Name{wire: "\x07example\x07invalid"}

// ValidRecordGroupName reports whether name matches ^[a-z0-9][a-z0-9_-]{0,62}$
// (specs/021 §1).
func ValidRecordGroupName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	if !isLowerASCIIAlnum(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isLowerASCIIAlnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isLowerASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// ParseGroupOwner validates a relative Record Group owner ("@", "www", "_dmarc",
// "*", "*.sub", etc.) and converts it into a Name representation compatible with
// store keys: "@" becomes the root Name{} and "www" becomes "www.".
//
// Empty strings, "." and names ending in an unescaped trailing dot are rejected
// with an error matching ErrGroupOwner.
func ParseGroupOwner(rel string) (Name, error) {
	if rel == "" {
		return Name{}, ErrGroupOwner
	}
	if rel == "@" {
		return Name{}, nil
	}
	if trimmed, dot := strings.CutSuffix(rel, "."); dot {
		if (len(trimmed)-len(strings.TrimRight(trimmed, `\`)))%2 == 0 {
			return Name{}, ErrGroupOwner
		}
	}
	n, err := ParseName(rel)
	if err != nil {
		return Name{}, fmt.Errorf("%w: %w", ErrGroupOwner, err)
	}
	return n, nil
}

// FormatGroupOwner converts a relative owner Name produced by ParseGroupOwner
// back to its text form: Name{} becomes "@" and "www." becomes "www".
func FormatGroupOwner(n Name) string {
	if n.IsRoot() {
		return "@"
	}
	s := n.String()
	return s[:len(s)-1]
}

// ResolveGroupOwner resolves a relative group owner (from ParseGroupOwner)
// against origin, enforcing MaxNameLen (255 wire bytes).
func ResolveGroupOwner(rel, origin Name) (Name, error) {
	if rel.IsRoot() {
		return origin, nil
	}
	if len(rel.wire)+len(origin.wire) > maxWire {
		return Name{}, ErrNameTooLong
	}
	return Name{wire: rel.wire + origin.wire}, nil
}

// ExpandGroupPlaceholders replaces {{zone}} (lowercased zone without trailing
// dot, e.g. "cliente1.com") and {{zone_fqdn}} (lowercased zone with trailing
// dot, e.g. "cliente1.com.") in raw using a single linear pass (immune to
// recursive or exponential expansion).
//
// Backslash escaping composes with DNS presentation-format strings:
//   - An odd run of backslashes immediately before a placeholder consumes the
//     final backslash to suppress expansion and emits the literal placeholder
//     (e.g. `\{{zone}}` -> `{{zone}}`, `\\\{{zone}}` -> `\\{{zone}}`).
//   - An even run of backslashes preserves all backslashes for subsequent DNS
//     string decoding and expands the placeholder (e.g. `\\{{zone}}` ->
//     `\\cliente1.com`, which ParseData decodes as `\cliente1.com`).
//   - Backslashes not directly preceding a recognized placeholder are untouched.
func ExpandGroupPlaceholders(raw string, zone Name) string {
	if !strings.Contains(raw, "{{") {
		return raw
	}
	fqdn := zone.Lower().String()
	bare := strings.TrimSuffix(fqdn, ".")
	var b strings.Builder
	b.Grow(len(raw))
	i := 0
	for i < len(raw) {
		idx := strings.Index(raw[i:], "{{")
		if idx < 0 {
			b.WriteString(raw[i:])
			break
		}
		pos := i + idx
		var token, repl string
		switch {
		case strings.HasPrefix(raw[pos:], placeholderZone):
			token, repl = placeholderZone, bare
		case strings.HasPrefix(raw[pos:], placeholderZoneFQDN):
			token, repl = placeholderZoneFQDN, fqdn
		default:
			// Advance past one '{' so overlapping sequences like "{{{zone}}}" match at pos+1.
			b.WriteString(raw[i : pos+1])
			i = pos + 1
			continue
		}
		bs := 0
		for pos-1-bs >= i && raw[pos-1-bs] == '\\' {
			bs++
		}
		if bs%2 == 1 {
			b.WriteString(raw[i : pos-1])
			b.WriteString(token)
		} else {
			b.WriteString(raw[i:pos])
			b.WriteString(repl)
		}
		i = pos + len(token)
	}
	return b.String()
}

// supportsGroupPlaceholders reports whether record texts of type t undergo
// {{zone}} / {{zone_fqdn}} placeholder expansion before DNS parsing (specs/021 §1).
func supportsGroupPlaceholders(t Type) bool {
	switch t {
	case TypeTXT, TypeCAA, TypeURI, TypeRESINFO, TypeSVCB, TypeHTTPS:
		return true
	default:
		return false
	}
}

func isGroupSingletonType(t Type) bool {
	return t == TypeCNAME || t == TypeDNAME || t == TypeSOA
}

// GroupRRsetInput describes one RRset inside a Record Group before compilation
// against a specific zone origin (specs/021, D-0069).
type GroupRRsetInput struct {
	Owner       string   // relative owner: "@", "www", "_dmarc", "*", etc.
	Type        Type     // editable RRtype other than SOA
	TTL         uint32   // 0..MaxTTL
	Records     []string // presentation-format record data strings
	Merge       bool     // combine and deduplicate with higher-precedence sets of the same (owner, type)
	Disabled    bool     // skip during zone composition when true
	AutoHints   bool     // enable automatic ipv4hint/ipv6hint synchronization for SVCB/HTTPS
	Weights     []uint32 // optional positive WRR weights aligned with Records (A/AAAA only)
	AllowApexNS bool     // must be true to allow NS records at "@"
}

// ValidateGroupRRset validates a Record Group RRset definition at write time by
// checking owner, type restrictions, merge rules, weights, and compiling all
// records against the synthetic origin example.invalid. (specs/021 §1, §3).
func ValidateGroupRRset(in GroupRRsetInput) error {
	if _, err := CompileGroupRRset(in, groupValidationOrigin); err != nil {
		return err
	}
	return validateGroupWeights(in.Type, len(in.Records), in.Weights)
}

func validateGroupWeights(t Type, recordCount int, weights []uint32) error {
	if len(weights) == 0 {
		return nil
	}
	if t != TypeA && t != TypeAAAA {
		return ErrWeightedType
	}
	if len(weights) != recordCount {
		return ErrWeightedWeight
	}
	for _, w := range weights {
		if w == 0 {
			return ErrWeightedWeight
		}
	}
	return nil
}

// CompileGroupRRset resolves in against origin: validates owner and type rules,
// expands {{zone}} / {{zone_fqdn}} placeholders for text-bearing types, resolves
// relative DNS names against origin, and parses the resulting RRset.
func CompileGroupRRset(in GroupRRsetInput, origin Name) (RRset, error) {
	relOwner, err := ParseGroupOwner(in.Owner)
	if err != nil {
		return RRset{}, err
	}
	if in.Type == TypeSOA || !in.Type.Editable() {
		return RRset{}, ErrGroupTypeForbidden
	}
	if relOwner.IsRoot() && in.Type == TypeNS && !in.AllowApexNS {
		return RRset{}, ErrGroupApexNSForbidden
	}
	if in.Merge && isGroupSingletonType(in.Type) {
		return RRset{}, ErrGroupMergeSingleton
	}
	originLower := origin.Lower()
	fullOwner, err := ResolveGroupOwner(relOwner, originLower)
	if err != nil {
		return RRset{}, err
	}
	if err := CheckPlace(originLower, fullOwner, in.Type); err != nil {
		return RRset{}, err
	}
	texts := in.Records
	if supportsGroupPlaceholders(in.Type) && len(in.Records) > 0 {
		expanded := make([]string, len(in.Records))
		for i, rec := range in.Records {
			expanded[i] = ExpandGroupPlaceholders(rec, originLower)
		}
		texts = expanded
	}
	return ParseRRset(fullOwner, in.Type, in.TTL, texts, originLower)
}

// LayerKind identifies the precedence tier of a CompositionLayer.
type LayerKind uint8

const (
	LayerViewOwn   LayerKind = iota // explicit RRsets of a named view
	LayerViewGroup                  // a Record Group attached to a named view
	LayerZoneOwn                    // explicit RRsets of the zone (default view)
	LayerZoneGroup                  // a Record Group attached to the zone (default view)
	LayerTemplate                   // legacy F11 template zone defaults
)

// String returns the canonical label for k.
func (k LayerKind) String() string {
	switch k {
	case LayerViewOwn:
		return "view_own"
	case LayerViewGroup:
		return "view_group"
	case LayerZoneOwn:
		return "zone_own"
	case LayerZoneGroup:
		return "zone_group"
	case LayerTemplate:
		return "template"
	default:
		return "unknown"
	}
}

func (k LayerKind) origin() ComposedOrigin {
	switch k {
	case LayerViewGroup, LayerZoneGroup:
		return OriginGroup
	case LayerTemplate:
		return OriginTemplate
	default:
		return OriginDirect
	}
}

func (k LayerKind) isDirect() bool {
	return k == LayerViewOwn || k == LayerZoneOwn
}

// ComposedOrigin identifies the provenance category of a ComposedEntry.
type ComposedOrigin string

const (
	OriginDirect   ComposedOrigin = "direct"
	OriginGroup    ComposedOrigin = "group"
	OriginTemplate ComposedOrigin = "template"
)

// ComposedSetKey uniquely identifies an (owner, type) pair with Owner normalized
// to lowercase via Name.Lower().
type ComposedSetKey struct {
	Owner Name
	Type  Type
}

// CompositionSet represents one RRset input inside a CompositionLayer.
// For direct and template layers, populate RRset and metadata flags.
// For group layers, populate Group (or RRset if already compiled).
type CompositionSet struct {
	RRset          RRset
	Group          *GroupRRsetInput
	OverrideGroups bool
	Disabled       bool
	AutoHints      bool
	Weights        []uint32
}

// CompositionLayer is one ordered precedence tier passed to ComposeZoneLayers.
// Layers are evaluated strictly from index 0 (highest precedence) onward.
type CompositionLayer struct {
	Kind           LayerKind
	GroupName      string
	TemplateOrigin Name
	Disabled       bool
	Sets           []CompositionSet
}

// CompositionWarning reports a non-fatal conflict or skipped inherited set
// produced while composing a zone (specs/021 §3, D-0067).
type CompositionWarning struct {
	Code        string
	Owner       Name
	RelOwner    string
	Type        Type
	SourceGroup string
	Message     string
}

// ComposedEntry describes one effective, shadowed, or disabled RRset resulting
// from zone composition, supporting API/UI include_inherited views and atomic
// detach materialization (specs/021).
type ComposedEntry struct {
	Owner          Name
	Type           Type
	TTL            uint32
	RRset          RRset
	Origin         ComposedOrigin
	SourceGroup    string
	MergedFrom     []string
	Overridden     bool
	Merge          bool
	OverrideGroups bool
	AutoHints      bool
	Weights        []uint32
	Disabled       bool
}

// ComposedZone is the deterministic output of ComposeZoneLayers.
type ComposedZone struct {
	Sets               []RRset
	EffectiveWeights   map[ComposedSetKey][]uint32
	EffectiveAutoHints map[ComposedSetKey]bool
	Entries            []ComposedEntry
	Warnings           []CompositionWarning
}

type weightedRecord struct {
	data      []byte
	canonical string
	weight    uint32
}

type composedSlot struct {
	key            ComposedSetKey
	owner          Name
	typ            Type
	ttl            uint32
	rrset          RRset
	origin         ComposedOrigin
	sourceGroup    string
	mergedFrom     []string
	merge          bool
	overrideGroups bool
	autoHints      bool
	hasWeights     bool
	recs           []weightedRecord
	seen           map[string]struct{}
	wireLen        int
}

type preparedCandidate struct {
	rr             RRset
	relOwner       string
	merge          bool
	overrideGroups bool
	autoHints      bool
	weights        []uint32
	ok             bool
}

// ComposeZoneLayers deterministically combines zone, view, Record Group, and
// legacy template layers in strict precedence order (layers[0] highest)
// according to specs/021 §3 and D-0069:
//
//   - Disabled layers and disabled group/template sets are skipped.
//   - A disabled direct set (LayerViewOwn/LayerZoneOwn) is excluded from Sets
//     (and recorded in Entries with Disabled: true); if OverrideGroups is also
//     true, it blocks lower inherited layers from providing that (owner, type).
//   - By default (Merge: false), the highest-precedence layer defining
//     (owner, type) wins and lower definitions are marked Overridden: true.
//   - An active direct set with OverrideGroups: true blocks merging even from
//     lower group sets with Merge: true.
//   - A lower group set with Merge: true (multi-value types only) appends and
//     deduplicates records by canonical RDATA, preserves the higher-precedence
//     TTL (RFC 2181 §5.2), enforces the 32 KB MaxRRsetLen cap (omitting excess
//     records with WarningGroupRecordInvalid), and keeps merged weights only
//     when all contributing records declare valid positive weights.
//   - Bidirectional CNAME exclusivity (RFC 1034 §3.6.2) suppresses incompatible
//     lower records with WarningShadowedByCNAME or WarningCNAMEConflictSuppressed
//     while preserving intra-layer direct conflicts for NewZone validation.
//   - Group or template compilation errors on a dependent zone omit only that
//     set with WarningGroupRecordInvalid, never failing the zone.
func ComposeZoneLayers(origin Name, layers []CompositionLayer) ComposedZone {
	originLower := origin.Lower()
	slots := make(map[ComposedSetKey]*composedSlot)
	var slotOrder []ComposedSetKey
	blocked := make(map[ComposedSetKey]bool)
	hasCNAME := make(map[Name]bool)
	hasNonCNAME := make(map[Name]bool)
	var extraEntries []ComposedEntry
	var warnings []CompositionWarning

	for _, layer := range layers {
		if layer.Disabled {
			continue
		}
		layerOrigin := layer.Kind.origin()
		isDirect := layer.Kind.isDirect()
		var layerCNAME, layerNonCNAME map[Name]bool
		if isDirect {
			layerCNAME = make(map[Name]bool)
			layerNonCNAME = make(map[Name]bool)
		}

		for _, cs := range layer.Sets {
			if isDirect && cs.Disabled {
				if cs.RRset.Len() == 0 {
					continue
				}
				ownerLower := cs.RRset.Name.Lower()
				key := ComposedSetKey{Owner: ownerLower, Type: cs.RRset.Type}
				extraEntries = append(extraEntries, ComposedEntry{
					Owner:          cs.RRset.Name,
					Type:           cs.RRset.Type,
					TTL:            cs.RRset.TTL,
					RRset:          cs.RRset,
					Origin:         OriginDirect,
					OverrideGroups: cs.OverrideGroups,
					AutoHints:      cs.AutoHints && isService(cs.RRset.Type),
					Weights:        validWeightsSlice(cs.RRset.Type, cs.RRset.Len(), cs.Weights),
					Disabled:       true,
				})
				if cs.OverrideGroups {
					if _, exists := slots[key]; !exists {
						blocked[key] = true
					}
				}
				continue
			}

			cand := prepareCandidate(layer, cs, originLower, &warnings)
			if !cand.ok {
				continue
			}

			ownerLower := cand.rr.Name.Lower()
			key := ComposedSetKey{Owner: ownerLower, Type: cand.rr.Type}

			if !isDirect && blocked[key] {
				extraEntries = append(extraEntries, ComposedEntry{
					Owner:       cand.rr.Name,
					Type:        cand.rr.Type,
					TTL:         cand.rr.TTL,
					RRset:       cand.rr,
					Origin:      layerOrigin,
					SourceGroup: layer.GroupName,
					Overridden:  true,
					Merge:       cand.merge,
					AutoHints:   cand.autoHints,
					Weights:     slices.Clone(cand.weights),
				})
				continue
			}

			if slot, exists := slots[key]; exists {
				if layerOrigin == OriginGroup && cand.merge && !slot.overrideGroups && !isGroupSingletonType(cand.rr.Type) {
					mergeIntoSlot(slot, cand, layer.GroupName, &warnings)
					continue
				}
				extraEntries = append(extraEntries, ComposedEntry{
					Owner:          cand.rr.Name,
					Type:           cand.rr.Type,
					TTL:            cand.rr.TTL,
					RRset:          cand.rr,
					Origin:         layerOrigin,
					SourceGroup:    layer.GroupName,
					Overridden:     true,
					Merge:          cand.merge,
					OverrideGroups: cand.overrideGroups,
					AutoHints:      cand.autoHints,
					Weights:        slices.Clone(cand.weights),
				})
				continue
			}

			// Enforce CNAME exclusivity against all higher-precedence layers
			// (and against earlier sets within the same non-direct layer).
			if cand.rr.Type != TypeCNAME && !besideCNAME(cand.rr.Type) && hasCNAME[ownerLower] {
				warnings = append(warnings, CompositionWarning{
					Code:        WarningShadowedByCNAME,
					Owner:       cand.rr.Name,
					RelOwner:    cand.relOwner,
					Type:        cand.rr.Type,
					SourceGroup: layer.GroupName,
					Message:     "record shadowed by higher-precedence CNAME at this owner",
				})
				extraEntries = append(extraEntries, ComposedEntry{
					Owner:          cand.rr.Name,
					Type:           cand.rr.Type,
					TTL:            cand.rr.TTL,
					RRset:          cand.rr,
					Origin:         layerOrigin,
					SourceGroup:    layer.GroupName,
					Overridden:     true,
					Merge:          cand.merge,
					OverrideGroups: cand.overrideGroups,
					AutoHints:      cand.autoHints,
					Weights:        slices.Clone(cand.weights),
				})
				continue
			}
			if cand.rr.Type == TypeCNAME && hasNonCNAME[ownerLower] {
				warnings = append(warnings, CompositionWarning{
					Code:        WarningCNAMEConflictSuppressed,
					Owner:       cand.rr.Name,
					RelOwner:    cand.relOwner,
					Type:        TypeCNAME,
					SourceGroup: layer.GroupName,
					Message:     "CNAME suppressed due to existing non-CNAME records at this owner",
				})
				extraEntries = append(extraEntries, ComposedEntry{
					Owner:          cand.rr.Name,
					Type:           cand.rr.Type,
					TTL:            cand.rr.TTL,
					RRset:          cand.rr,
					Origin:         layerOrigin,
					SourceGroup:    layer.GroupName,
					Overridden:     true,
					Merge:          cand.merge,
					OverrideGroups: cand.overrideGroups,
					AutoHints:      cand.autoHints,
					Weights:        slices.Clone(cand.weights),
				})
				continue
			}

			slot := newComposedSlot(key, cand, layerOrigin, layer.GroupName)
			slots[key] = slot
			slotOrder = append(slotOrder, key)

			if isDirect {
				if cand.rr.Type == TypeCNAME {
					layerCNAME[ownerLower] = true
				} else if !besideCNAME(cand.rr.Type) {
					layerNonCNAME[ownerLower] = true
				}
			} else {
				if cand.rr.Type == TypeCNAME {
					hasCNAME[ownerLower] = true
				} else if !besideCNAME(cand.rr.Type) {
					hasNonCNAME[ownerLower] = true
				}
			}
		}

		if isDirect {
			for o := range layerCNAME {
				hasCNAME[o] = true
			}
			for o := range layerNonCNAME {
				hasNonCNAME[o] = true
			}
		}
	}

	return finalizeComposedZone(slots, slotOrder, extraEntries, warnings)
}

func prepareCandidate(layer CompositionLayer, cs CompositionSet, originLower Name, warnings *[]CompositionWarning) preparedCandidate {
	switch layer.Kind {
	case LayerViewGroup, LayerZoneGroup:
		return prepareGroupCandidate(layer, cs, originLower, warnings)
	case LayerTemplate:
		return prepareTemplateCandidate(layer, cs, originLower, warnings)
	default:
		if cs.RRset.Len() == 0 {
			return preparedCandidate{}
		}
		weights := validateOrWarnWeights(cs.RRset.Type, cs.RRset.Name, "", cs.RRset.Len(), cs.Weights, "", warnings)
		return preparedCandidate{
			rr:             cs.RRset,
			overrideGroups: cs.OverrideGroups,
			autoHints:      cs.AutoHints && isService(cs.RRset.Type),
			weights:        weights,
			ok:             true,
		}
	}
}

func prepareGroupCandidate(layer CompositionLayer, cs CompositionSet, originLower Name, warnings *[]CompositionWarning) preparedCandidate {
	if cs.Group != nil {
		g := cs.Group
		if g.Disabled || cs.Disabled {
			return preparedCandidate{}
		}
		rr, err := CompileGroupRRset(*g, originLower)
		if err != nil {
			var warnOwner Name
			if rel, perr := ParseGroupOwner(g.Owner); perr == nil {
				if resolved, rerr := ResolveGroupOwner(rel, originLower); rerr == nil {
					warnOwner = resolved
				}
			}
			*warnings = append(*warnings, CompositionWarning{
				Code:        WarningGroupRecordInvalid,
				Owner:       warnOwner,
				RelOwner:    g.Owner,
				Type:        g.Type,
				SourceGroup: layer.GroupName,
				Message:     err.Error(),
			})
			return preparedCandidate{}
		}
		rawWeights := g.Weights
		if len(rawWeights) == 0 {
			rawWeights = cs.Weights
		}
		var weights []uint32
		if len(rawWeights) > 0 {
			if err := validateGroupWeights(g.Type, len(g.Records), rawWeights); err != nil {
				*warnings = append(*warnings, CompositionWarning{
					Code:        WarningGroupWeightsConflict,
					Owner:       rr.Name,
					RelOwner:    g.Owner,
					Type:        g.Type,
					SourceGroup: layer.GroupName,
					Message:     err.Error(),
				})
			} else if aligned, aerr := AlignWeights(g.Type, g.Records, originLower, rawWeights); aerr == nil {
				weights = aligned
			}
		}
		return preparedCandidate{
			rr:        rr,
			relOwner:  g.Owner,
			merge:     g.Merge,
			autoHints: (g.AutoHints || cs.AutoHints) && isService(rr.Type),
			weights:   weights,
			ok:        true,
		}
	}

	if cs.Disabled || cs.RRset.Len() == 0 {
		return preparedCandidate{}
	}
	if cs.RRset.Type == TypeSOA || !cs.RRset.Type.Editable() {
		*warnings = append(*warnings, CompositionWarning{
			Code:        WarningGroupRecordInvalid,
			Owner:       cs.RRset.Name,
			Type:        cs.RRset.Type,
			SourceGroup: layer.GroupName,
			Message:     ErrGroupTypeForbidden.Error(),
		})
		return preparedCandidate{}
	}
	if err := CheckPlace(originLower, cs.RRset.Name, cs.RRset.Type); err != nil {
		*warnings = append(*warnings, CompositionWarning{
			Code:        WarningGroupRecordInvalid,
			Owner:       cs.RRset.Name,
			Type:        cs.RRset.Type,
			SourceGroup: layer.GroupName,
			Message:     err.Error(),
		})
		return preparedCandidate{}
	}
	weights := validateOrWarnWeights(cs.RRset.Type, cs.RRset.Name, "", cs.RRset.Len(), cs.Weights, layer.GroupName, warnings)
	return preparedCandidate{
		rr:        cs.RRset,
		autoHints: cs.AutoHints && isService(cs.RRset.Type),
		weights:   weights,
		ok:        true,
	}
}

func prepareTemplateCandidate(layer CompositionLayer, cs CompositionSet, originLower Name, warnings *[]CompositionWarning) preparedCandidate {
	if cs.Disabled || cs.RRset.Len() == 0 || cs.RRset.Type == TypeSOA {
		return preparedCandidate{}
	}
	rr := cs.RRset
	if !layer.TemplateOrigin.IsRoot() {
		newOwner, err := rewriteTemplateOwner(rr.Name, layer.TemplateOrigin, originLower)
		if err != nil {
			*warnings = append(*warnings, CompositionWarning{
				Code:    WarningGroupRecordInvalid,
				Owner:   rr.Name,
				Type:    rr.Type,
				Message: err.Error(),
			})
			return preparedCandidate{}
		}
		rebuilt, err := rebuildRRsetWithOwner(rr, newOwner)
		if err != nil {
			*warnings = append(*warnings, CompositionWarning{
				Code:    WarningGroupRecordInvalid,
				Owner:   newOwner,
				Type:    rr.Type,
				Message: err.Error(),
			})
			return preparedCandidate{}
		}
		rr = rebuilt
	} else if !rr.Name.IsSubdomainOf(originLower) {
		*warnings = append(*warnings, CompositionWarning{
			Code:    WarningGroupRecordInvalid,
			Owner:   rr.Name,
			Type:    rr.Type,
			Message: ErrOutOfZone.Error(),
		})
		return preparedCandidate{}
	}
	if err := CheckPlace(originLower, rr.Name, rr.Type); err != nil {
		*warnings = append(*warnings, CompositionWarning{
			Code:    WarningGroupRecordInvalid,
			Owner:   rr.Name,
			Type:    rr.Type,
			Message: err.Error(),
		})
		return preparedCandidate{}
	}
	return preparedCandidate{
		rr:        rr,
		autoHints: cs.AutoHints && isService(rr.Type),
		weights:   validateOrWarnWeights(rr.Type, rr.Name, "", rr.Len(), cs.Weights, "", warnings),
		ok:        true,
	}
}

func rewriteTemplateOwner(owner, fromOrigin, toOrigin Name) (Name, error) {
	if !owner.IsSubdomainOf(fromOrigin) {
		return Name{}, ErrOutOfZone
	}
	prefixLen := len(owner.wire) - len(fromOrigin.wire)
	if prefixLen+len(toOrigin.wire) > maxWire {
		return Name{}, ErrNameTooLong
	}
	return Name{wire: owner.wire[:prefixLen] + toOrigin.wire}, nil
}

func rebuildRRsetWithOwner(src RRset, newOwner Name) (RRset, error) {
	raw := make([][]byte, 0, src.Len())
	for rec := range src.Records() {
		raw = append(raw, rec.Data)
	}
	return NewRRset(newOwner, src.Type, src.TTL, raw)
}

func validWeightsSlice(t Type, recordCount int, weights []uint32) []uint32 {
	if len(weights) == 0 || validateGroupWeights(t, recordCount, weights) != nil {
		return nil
	}
	return slices.Clone(weights)
}

func validateOrWarnWeights(t Type, owner Name, relOwner string, recordCount int, weights []uint32, groupName string, warnings *[]CompositionWarning) []uint32 {
	if len(weights) == 0 {
		return nil
	}
	if err := validateGroupWeights(t, recordCount, weights); err != nil {
		*warnings = append(*warnings, CompositionWarning{
			Code:        WarningGroupWeightsConflict,
			Owner:       owner,
			RelOwner:    relOwner,
			Type:        t,
			SourceGroup: groupName,
			Message:     err.Error(),
		})
		return nil
	}
	return slices.Clone(weights)
}

func newComposedSlot(key ComposedSetKey, cand preparedCandidate, origin ComposedOrigin, sourceGroup string) *composedSlot {
	n := cand.rr.Len()
	hasWeights := len(cand.weights) == n && n > 0
	recs := make([]weightedRecord, 0, n)
	seen := make(map[string]struct{}, n)
	wireLen := 0
	idx := 0
	for rec := range cand.rr.Records() {
		var w uint32
		if hasWeights {
			w = cand.weights[idx]
		}
		idx++
		ck := string(AppendCanonicalData(nil, cand.rr.Type, rec.Data))
		seen[ck] = struct{}{}
		wireLen += recordLen(cand.rr.Name, rec.Data)
		recs = append(recs, weightedRecord{data: rec.Data, canonical: ck, weight: w})
	}
	return &composedSlot{
		key:            key,
		owner:          cand.rr.Name,
		typ:            cand.rr.Type,
		ttl:            cand.rr.TTL,
		rrset:          cand.rr,
		origin:         origin,
		sourceGroup:    sourceGroup,
		merge:          cand.merge,
		overrideGroups: cand.overrideGroups,
		autoHints:      cand.autoHints,
		hasWeights:     hasWeights,
		recs:           recs,
		seen:           seen,
		wireLen:        wireLen,
	}
}

func mergeIntoSlot(slot *composedSlot, cand preparedCandidate, groupName string, warnings *[]CompositionWarning) {
	incHasWeights := len(cand.weights) == cand.rr.Len() && cand.rr.Len() > 0
	added, dups := 0, 0
	overflow := false
	var newRecs []weightedRecord
	idx := 0
	for rec := range cand.rr.Records() {
		var w uint32
		if incHasWeights {
			w = cand.weights[idx]
		}
		idx++
		ck := string(AppendCanonicalData(nil, slot.typ, rec.Data))
		if _, dup := slot.seen[ck]; dup {
			dups++
			continue
		}
		addLen := recordLen(slot.owner, rec.Data)
		if slot.wireLen+addLen > MaxRRsetLen {
			overflow = true
			continue
		}
		slot.seen[ck] = struct{}{}
		slot.wireLen += addLen
		newRecs = append(newRecs, weightedRecord{data: rec.Data, canonical: ck, weight: w})
		added++
	}
	if overflow {
		*warnings = append(*warnings, CompositionWarning{
			Code:        WarningGroupRecordInvalid,
			Owner:       slot.owner,
			RelOwner:    cand.relOwner,
			Type:        slot.typ,
			SourceGroup: groupName,
			Message:     "merged RRset exceeded 32 KB limit; excess records from group were omitted",
		})
	}

	if slot.typ == TypeA || slot.typ == TypeAAAA {
		switch {
		case slot.hasWeights && !incHasWeights && added > 0:
			slot.hasWeights = false
			*warnings = append(*warnings, CompositionWarning{
				Code:        WarningGroupWeightsConflict,
				Owner:       slot.owner,
				RelOwner:    cand.relOwner,
				Type:        slot.typ,
				SourceGroup: groupName,
				Message:     "merged group set has no weights; weighted round robin disabled for merged RRset",
			})
		case !slot.hasWeights && incHasWeights:
			*warnings = append(*warnings, CompositionWarning{
				Code:        WarningGroupWeightsConflict,
				Owner:       slot.owner,
				RelOwner:    cand.relOwner,
				Type:        slot.typ,
				SourceGroup: groupName,
				Message:     "higher-precedence RRset has no weights; weights from merged group were ignored",
			})
		}
	}

	if added > 0 {
		slot.recs = append(slot.recs, newRecs...)
		slices.SortStableFunc(slot.recs, func(a, b weightedRecord) int {
			return strings.Compare(a.canonical, b.canonical)
		})
		rawData := make([][]byte, len(slot.recs))
		for i, r := range slot.recs {
			rawData[i] = r.data
		}
		if rebuilt, err := NewRRset(slot.owner, slot.typ, slot.ttl, rawData); err == nil {
			slot.rrset = rebuilt
		}
	}

	if added > 0 || dups > 0 {
		slot.merge = true
		if cand.autoHints && isService(slot.typ) {
			slot.autoHints = true
		}
		if slot.origin == OriginGroup && slot.sourceGroup != "" && !slices.Contains(slot.mergedFrom, slot.sourceGroup) {
			slot.mergedFrom = append(slot.mergedFrom, slot.sourceGroup)
		}
		if groupName != "" && !slices.Contains(slot.mergedFrom, groupName) {
			slot.mergedFrom = append(slot.mergedFrom, groupName)
		}
	}
}

func finalizeComposedZone(
	slots map[ComposedSetKey]*composedSlot,
	slotOrder []ComposedSetKey,
	extraEntries []ComposedEntry,
	warnings []CompositionWarning,
) ComposedZone {
	slices.SortFunc(slotOrder, func(a, b ComposedSetKey) int {
		if c := a.Owner.Compare(b.Owner); c != 0 {
			return c
		}
		return cmp.Compare(a.Type, b.Type)
	})

	sets := make([]RRset, 0, len(slotOrder))
	entries := make([]ComposedEntry, 0, len(slotOrder)+len(extraEntries))
	var effWeights map[ComposedSetKey][]uint32
	var effAutoHints map[ComposedSetKey]bool

	for _, key := range slotOrder {
		slot := slots[key]
		sets = append(sets, slot.rrset)

		var w []uint32
		if slot.hasWeights && len(slot.recs) == slot.rrset.Len() {
			w = make([]uint32, len(slot.recs))
			for i, r := range slot.recs {
				w[i] = r.weight
			}
			if effWeights == nil {
				effWeights = make(map[ComposedSetKey][]uint32)
			}
			effWeights[key] = slices.Clone(w)
		}
		if slot.autoHints {
			if effAutoHints == nil {
				effAutoHints = make(map[ComposedSetKey]bool)
			}
			effAutoHints[key] = true
		}

		entries = append(entries, ComposedEntry{
			Owner:          slot.owner,
			Type:           slot.typ,
			TTL:            slot.ttl,
			RRset:          slot.rrset,
			Origin:         slot.origin,
			SourceGroup:    slot.sourceGroup,
			MergedFrom:     slices.Clone(slot.mergedFrom),
			Overridden:     false,
			Merge:          slot.merge,
			OverrideGroups: slot.overrideGroups,
			AutoHints:      slot.autoHints,
			Weights:        w,
			Disabled:       false,
		})
	}

	entries = append(entries, extraEntries...)
	slices.SortStableFunc(entries, func(a, b ComposedEntry) int {
		if c := a.Owner.Compare(b.Owner); c != 0 {
			return c
		}
		return cmp.Compare(a.Type, b.Type)
	})

	return ComposedZone{
		Sets:               sets,
		EffectiveWeights:   effWeights,
		EffectiveAutoHints: effAutoHints,
		Entries:            entries,
		Warnings:           warnings,
	}
}
