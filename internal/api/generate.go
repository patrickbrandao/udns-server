package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxGenerateSafeInt  uint64 = 9007199254740991 // Number.MAX_SAFE_INTEGER (2^53 - 1)
	maxGeneratePriority int    = 1000000
	minGeneratePriority int    = -1000000
	maxGenerateDirLen   int    = 4096
	maxGenerateRHSLen   int    = 2048
	generateSampleEdge  int    = 5

	sanitizedPairedUnavailableMsg = "Paired synthesis is suspended because the target zone or view is unavailable."
)

// GenerateWarningView is the API/MCP/CLI view of an operational $GENERATE / Auto-PTR warning.
type GenerateWarningView struct {
	Code    string  `json:"code"`
	RuleID  *string `json:"rule_id,omitempty"`
	Message string  `json:"message"`
}

// GenerateSampleView is one synthesized sample record from the beginning or end of a $GENERATE rule.
type GenerateSampleView struct {
	Position string   `json:"position"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      uint32   `json:"ttl"`
	Records  []string `json:"records"`
}

// GenerateRuleResponse is the schema GenerateRule of the OpenAPI contract.
type GenerateRuleResponse struct {
	ID                     string  `json:"id"`
	Zone                   string  `json:"zone"`
	View                   *string `json:"view"`
	Priority               int     `json:"priority"`
	Disabled               bool    `json:"disabled"`
	Comment                *string `json:"comment"`
	Mode                   string  `json:"mode"`
	Start                  *uint64 `json:"start,omitempty"`
	Stop                   *uint64 `json:"stop,omitempty"`
	Step                   *uint64 `json:"step,omitempty"`
	LHS                    string  `json:"lhs,omitempty"`
	TTL                    uint32  `json:"ttl"`
	Type                   string  `json:"type"`
	RHS                    string  `json:"rhs,omitempty"`
	CIDR                   string  `json:"cidr,omitempty"`
	Template               string  `json:"template,omitempty"`
	Separator              string  `json:"separator,omitempty"`
	Directive              string  `json:"directive,omitempty"`
	LinkedPair             bool    `json:"linked_pair"`
	LinkedZone             *string `json:"linked_zone"`
	LinkedView             *string `json:"linked_view"`
	SuppressPairedOverride bool    `json:"suppress_paired_override"`
	OverrideMode           string  `json:"override_mode"`
	ExpandInXFR            bool    `json:"expand_in_xfr"`
	InheritedPair          bool    `json:"inherited_pair"`
	SourceZone             *string `json:"source_zone"`
	SourceView             *string `json:"source_view"`
	Status                 string  `json:"status"`
	Warning                *string `json:"warning"`
	RangeCount             uint64  `json:"range_count"`
	RangeExact             bool    `json:"range_exact"`
	Version                *string `json:"version"`
}

// GenerateRuleListResponse is the schema GenerateRuleList of the OpenAPI contract.
type GenerateRuleListResponse struct {
	Items    []GenerateRuleResponse `json:"items"`
	Warnings []GenerateWarningView  `json:"warnings"`
}

// GenerateRuleCreateResponse is the schema GenerateRuleCreateResult of the OpenAPI contract.
type GenerateRuleCreateResponse struct {
	DryRun        bool                  `json:"dry_run"`
	Rule          GenerateRuleResponse  `json:"rule"`
	Samples       []GenerateSampleView  `json:"samples"`
	PairedSamples []GenerateSampleView  `json:"paired_samples"`
	Warnings      []GenerateWarningView `json:"warnings"`
}

// GeneratePreviewRRsetView is one explicit or synthesized RRset returned by generate preview.
type GeneratePreviewRRsetView struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     uint32   `json:"ttl"`
	Records []string `json:"records"`
}

// GeneratePairedPreviewView is the simulated response on the paired complementary zone/view.
type GeneratePairedPreviewView struct {
	Zone           string                     `json:"zone"`
	View           *string                    `json:"view"`
	QName          string                     `json:"qname"`
	Type           *string                    `json:"type"`
	Source         string                     `json:"source"`
	NoData         bool                       `json:"nodata"`
	RRsets         []GeneratePreviewRRsetView `json:"rrsets"`
	OverrideActive bool                       `json:"override_active"`
}

// GeneratePreviewResponse is the schema GeneratePreviewResult of the OpenAPI contract.
type GeneratePreviewResponse struct {
	QName                    *string                    `json:"qname"`
	Type                     *string                    `json:"type"`
	Source                   string                     `json:"source"`
	NoData                   bool                       `json:"nodata"`
	RRsets                   []GeneratePreviewRRsetView `json:"rrsets"`
	MatchedRuleID            *string                    `json:"matched_rule_id"`
	InheritedPair            bool                       `json:"inherited_pair"`
	OverrideActive           bool                       `json:"override_active"`
	PairedOverrideSuppressed bool                       `json:"paired_override_suppressed"`
	PairedPreview            *GeneratePairedPreviewView `json:"paired_preview"`
	CandidateRangeCount      *uint64                    `json:"candidate_range_count,omitempty"`
	CandidateRangeExact      *bool                      `json:"candidate_range_exact,omitempty"`
	CandidateSamples         []GenerateSampleView       `json:"candidate_samples,omitempty"`
	CandidatePairedSamples   []GenerateSampleView       `json:"candidate_paired_samples,omitempty"`
	CandidateWarnings        []GenerateWarningView      `json:"candidate_warnings,omitempty"`
}

// clampSafeRangeCount caps count to JS safe integer (2^53 - 1) and adjusts exact accordingly.
func clampSafeRangeCount(count uint64, exact bool) (uint64, bool) {
	if !exact || count > maxGenerateSafeInt {
		return maxGenerateSafeInt, false
	}
	return count, true
}

func normalizeDomainOutput(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if n, err := dns.ParseName(s); err == nil && !n.IsRoot() {
		t := nameText(n)
		return &t
	}
	t := strings.TrimSuffix(strings.ToLower(s), ".")
	if t == "" {
		return nil
	}
	return &t
}

// opaqueInheritedGenerateRuleID returns a deterministic, non-reversible local identifier
// ("paired-<12 hex chars>") so cross-tenant callers viewing an inherited paired rule never
// learn the owning rule's real UUID (D-0067).
func opaqueInheritedGenerateRuleID(zone, view, sourceZone, sourceView, realID string) string {
	sum := sha256.Sum256([]byte("udns-paired-rule\x00" + strings.ToLower(zone) + "\x00" + view + "\x00" + strings.ToLower(sourceZone) + "\x00" + sourceView + "\x00" + realID))
	return "paired-" + hex.EncodeToString(sum[:6])
}

func previewMatchedRuleID(ent *store.CompiledGenerateEntry, canRead func(zone dns.Name, view string) bool) *string {
	if ent == nil || ent.ID == "" {
		return nil
	}
	if ent.InheritedPair && (canRead == nil || !canRead(ent.SourceZone, ent.SourceView)) {
		return nil
	}
	id := ent.ID
	return &id
}

// FormatGenerateRuleView converts a store.GenerateRuleView into the contract schema GenerateRule,
// applying D-0067 cross-tenant sanitization for inherited source zones and unavailable paired targets.
func FormatGenerateRuleView(gv store.GenerateRuleView, canReadSource, canReadTarget bool) GenerateRuleResponse {
	r := gv.Rule
	zoneStr := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Zone)), ".")
	if parsed, err := dns.ParseName(r.Zone); err == nil && !parsed.IsRoot() {
		zoneStr = nameText(parsed)
	}
	count, exact := clampSafeRangeCount(gv.RangeCount, gv.RangeExact)

	out := GenerateRuleResponse{
		ID:                     r.ID,
		Zone:                   zoneStr,
		View:                   nonEmptyStrPtr(r.View),
		Priority:               r.Priority,
		Disabled:               r.Disabled,
		Comment:                nonEmptyStrPtr(r.Comment),
		Mode:                   r.Mode,
		TTL:                    r.TTL,
		Type:                   r.Type,
		LinkedPair:             r.LinkedPair,
		LinkedZone:             normalizeDomainOutput(r.LinkedZone),
		LinkedView:             nonEmptyStrPtr(r.LinkedView),
		SuppressPairedOverride: r.EffectiveSuppressPairedOverride(),
		OverrideMode:           r.EffectiveOverrideMode(),
		ExpandInXFR:            r.ExpandInXFR,
		InheritedPair:          gv.InheritedPair,
		SourceZone:             normalizeDomainOutput(gv.SourceZone),
		SourceView:             nonEmptyStrPtr(gv.SourceView),
		Status:                 gv.Status,
		Warning:                nonEmptyStrPtr(cut(gv.Warning)),
		RangeCount:             count,
		RangeExact:             exact,
	}
	if !gv.Version.IsZero() {
		v := gv.Version.String()
		out.Version = &v
	}
	if r.Mode == dns.GenerateModeCIDR {
		out.CIDR = r.CIDR
		out.Template = r.Template
		out.Separator = r.Separator
		if out.Separator == "" {
			out.Separator = "-"
		}
	} else {
		start := r.Start
		stop := r.Stop
		step := r.Step
		if step == 0 {
			step = 1
		}
		out.Start = &start
		out.Stop = &stop
		out.Step = &step
		out.LHS = r.LHS
		out.RHS = r.RHS
	}
	if spec, err := r.Spec(); err == nil {
		// When source zone is hidden on an inherited paired rule, omit linked_zone from directive too.
		if gv.InheritedPair && !canReadSource {
			spec.LinkedZone = dns.Name{}
		}
		out.Directive = dns.FormatGenerateDirective(spec)
	}

	// D-0067 cross-tenant isolation:
	// 1. For inherited paired rules, replace the foreign UUID with an opaque local identifier and
	//    hide comment, source_zone, source_view, linked_zone, linked_view, and source rule version
	//    whenever the caller lacks read access to the owning source zone/view.
	if gv.InheritedPair && !canReadSource {
		out.ID = opaqueInheritedGenerateRuleID(zoneStr, r.View, gv.SourceZone, gv.SourceView, r.ID)
		out.Comment = nil
		out.SourceZone = nil
		out.SourceView = nil
		out.LinkedZone = nil
		out.LinkedView = nil
		out.Version = nil
	}
	// 2. For own rules whose paired target is suspended, avoid leaking existence/kind/disabled
	//    state of an out-of-scope target zone.
	if !gv.InheritedPair && r.LinkedPair && !canReadTarget && out.Warning != nil {
		msg := sanitizedPairedUnavailableMsg
		out.Warning = &msg
	}
	return out
}

// SanitizeGenerateWarnings converts store operational warnings into contract GenerateWarningView
// entries while stripping any out-of-scope zone names or foreign rule IDs (D-0067).
// It operates fail-closed: when rules is nil, when an inherited rule's source zone cannot be
// parsed, or when canReadZoneView is nil, cross-tenant metadata is always redacted.
func SanitizeGenerateWarnings(
	warns []store.GenerateWarning,
	rules []store.GenerateRuleView,
	canReadZoneView func(zone dns.Name, view string) bool,
) []GenerateWarningView {
	if len(warns) == 0 {
		return nil
	}
	ownLinked := make(map[string]struct {
		zone dns.Name
		view string
		ok   bool
	})
	inheritedSrc := make(map[string]struct {
		zone dns.Name
		view string
		ok   bool
	})
	for i := range rules {
		rv := &rules[i]
		if rv.InheritedPair {
			entry := struct {
				zone dns.Name
				view string
				ok   bool
			}{view: rv.SourceView, ok: false}
			if n, err := dns.ParseName(rv.SourceZone); err == nil && !n.IsRoot() {
				entry.zone = n.Lower()
				entry.ok = true
			}
			inheritedSrc[rv.Rule.ID] = entry
		} else if rv.Rule.LinkedPair && rv.Rule.LinkedZone != "" {
			if n, err := dns.ParseName(rv.Rule.LinkedZone); err == nil && !n.IsRoot() {
				ownLinked[rv.Rule.ID] = struct {
					zone dns.Name
					view string
					ok   bool
				}{zone: n.Lower(), view: rv.Rule.LinkedView, ok: true}
			}
		}
	}

	limit := min(len(warns), maxFindings)
	out := make([]GenerateWarningView, 0, limit)
	for _, w := range warns[:limit] {
		item := GenerateWarningView{
			Code:    w.Code,
			RuleID:  nonEmptyStrPtr(w.RuleID),
			Message: cut(w.Message),
		}
		switch w.Code {
		case store.GenerateWarnPairedTarget:
			if target, ok := ownLinked[w.RuleID]; ok && target.ok {
				if canReadZoneView == nil || !canReadZoneView(target.zone, target.view) {
					item.Message = sanitizedPairedUnavailableMsg
				}
			} else {
				// Fail-closed whenever rule info or target zone cannot be verified.
				item.Message = sanitizedPairedUnavailableMsg
			}
		case store.GenerateWarnXFRNotExpanded, store.GenerateWarnXFRLimit:
			redactXFR := false
			if rules == nil {
				// Fail-closed when rule list is unavailable: cannot prove warning is not for an inherited rule.
				redactXFR = true
			} else if src, isInherited := inheritedSrc[w.RuleID]; isInherited {
				if !src.ok || canReadZoneView == nil || !canReadZoneView(src.zone, src.view) {
					redactXFR = true
				}
			}
			if redactXFR {
				item.RuleID = nil
				if w.Code == store.GenerateWarnXFRLimit {
					item.Message = "A $GENERATE rule has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit."
				} else {
					item.Message = "Zone has allow_transfer enabled, but a $GENERATE rule is not expanded in AXFR/IXFR transfers (expand_in_xfr is false)."
				}
			}
		}
		out = append(out, item)
	}
	return out
}

// BuildGenerateSamples computes up to the first 5 and last 5 synthesized RRsets for compiled
// and, when linkedZone is non-root and linked_pair is enabled, for its compiled paired rule.
func BuildGenerateSamples(compiled *dns.CompiledGenerateRule, linkedZone dns.Name) (samples []GenerateSampleView, pairedSamples []GenerateSampleView) {
	samples = []GenerateSampleView{}
	pairedSamples = []GenerateSampleView{}
	if compiled == nil {
		return samples, pairedSamples
	}
	samples = collectRuleSamples(compiled)
	if compiled.Spec().LinkedPair && !linkedZone.IsRoot() {
		if paired, err := compiled.CompilePairedRule(linkedZone); err == nil {
			pairedSamples = collectRuleSamples(paired)
		}
	}
	return samples, pairedSamples
}

func collectRuleSamples(compiled *dns.CompiledGenerateRule) []GenerateSampleView {
	head, tail, err := compiled.Sample(generateSampleEdge, generateSampleEdge)
	if err != nil {
		return []GenerateSampleView{}
	}
	out := make([]GenerateSampleView, 0, len(head)+len(tail))
	for _, rr := range head {
		out = append(out, rrsetToSample("first", rr))
	}
	for _, rr := range tail {
		out = append(out, rrsetToSample("last", rr))
	}
	return out
}

func rrsetToSample(pos string, rr dns.RRset) GenerateSampleView {
	recs := make([]string, 0, rr.Len())
	for rec := range rr.Records() {
		recs = append(recs, recordText(rec.Type, rec.Data))
	}
	return GenerateSampleView{
		Position: pos,
		Name:     rr.Name.String(),
		Type:     rr.Type.String(),
		TTL:      rr.TTL,
		Records:  recs,
	}
}

func rrsetToPreviewView(rr dns.RRset) GeneratePreviewRRsetView {
	recs := make([]string, 0, rr.Len())
	for rec := range rr.Records() {
		recs = append(recs, recordText(rec.Type, rec.Data))
	}
	return GeneratePreviewRRsetView{
		Name:    rr.Name.String(),
		Type:    rr.Type.String(),
		TTL:     rr.TTL,
		Records: recs,
	}
}

// --- Request form parsing for GenerateRuleInput ---

type parsedGenerateInput struct {
	rule       store.GenerateRule
	view       string
	hasView    bool
	dryRun     bool
	hasDryRun  bool
	usedDir    bool
	linkedSpec bool // true when linked_zone was explicitly supplied
}

func parseGenerateRuleForm(f *form, zone dns.Name, allowViewDryRun bool) parsedGenerateInput {
	var out parsedGenerateInput
	if f.has("view") {
		if !allowViewDryRun {
			f.fail("view", "Is not accepted here.")
		} else {
			f.orNull("view", func() {
				before := len(f.findings)
				v := f.text("view", 63)
				if len(f.findings) == before {
					if !store.ValidViewName(v) {
						f.fail("view", "Must be a valid named view identifier.")
					} else {
						out.view = v
						out.hasView = true
					}
				}
			})
		}
	}
	if f.has("dry_run") {
		if !allowViewDryRun {
			f.fail("dry_run", "Only applies when creating a rule.")
		} else {
			out.dryRun = f.boolean("dry_run")
			out.hasDryRun = true
		}
	}

	var priority int
	if f.has("priority") {
		v := f.fields["priority"]
		var n int
		if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < minGeneratePriority || n > maxGeneratePriority {
			f.fail("priority", "Must be a whole number from %d to %d.", minGeneratePriority, maxGeneratePriority)
		} else {
			priority = n
		}
	}
	var disabled bool
	if f.has("disabled") {
		disabled = f.boolean("disabled")
	}
	var comment string
	if f.has("comment") {
		f.orNull("comment", func() {
			before := len(f.findings)
			c := f.text("comment", maxCommentLen)
			if len(f.findings) == before {
				if len(c) > maxCommentLen {
					f.fail("comment", "Exceeds %d bytes.", maxCommentLen)
				} else {
					comment = c
				}
			}
		})
	}

	var linkedPair bool
	if f.has("linked_pair") {
		linkedPair = f.boolean("linked_pair")
	}
	var linkedZone string
	if f.has("linked_zone") {
		f.orNull("linked_zone", func() {
			before := len(f.findings)
			rawLZ := f.text("linked_zone", maxNameText)
			if len(f.findings) == before {
				trimmed := strings.TrimSpace(rawLZ)
				if trimmed != "" {
					if n, ok := readName(trimmed); !ok {
						f.fail("linked_zone", "Must be a valid DNS zone name.")
					} else {
						linkedZone = n.Lower().String()
						out.linkedSpec = true
					}
				}
			}
		})
	}
	var linkedView string
	if f.has("linked_view") {
		f.orNull("linked_view", func() {
			before := len(f.findings)
			lv := f.text("linked_view", 63)
			if len(f.findings) == before {
				if !store.ValidViewName(lv) {
					f.fail("linked_view", "Must be a valid named view identifier.")
				} else {
					linkedView = lv
				}
			}
		})
	}
	suppressPaired := true
	if f.has("suppress_paired_override") {
		suppressPaired = f.boolean("suppress_paired_override")
	}
	overrideMode := dns.GenerateOverrideRRType
	if f.has("override_mode") {
		overrideMode = f.word("override_mode", dns.GenerateOverrideRRType, dns.GenerateOverrideOwner)
	}
	var expandInXFR bool
	if f.has("expand_in_xfr") {
		expandInXFR = f.boolean("expand_in_xfr")
	}

	hasDir := f.has("directive")
	hasMode := f.has("mode")
	hasStart := f.has("start")
	hasStop := f.has("stop")
	hasStep := f.has("step")
	hasLHS := f.has("lhs")
	hasRHS := f.has("rhs")
	hasTTL := f.has("ttl")
	hasType := f.has("type")
	hasCIDR := f.has("cidr")
	hasTemplate := f.has("template")
	hasSep := f.has("separator")

	if hasDir {
		out.usedDir = true
		beforeDir := len(f.findings)
		dirText := f.text("directive", maxGenerateDirLen)
		if len(f.findings) == beforeDir && strings.TrimSpace(dirText) == "" {
			f.fail("directive", "Must not be empty.")
		}
		// Reject conflicting structured fields when raw BIND directive is supplied.
		if hasMode {
			m := f.word("mode", dns.GenerateModeRange, dns.GenerateModeCIDR)
			if m == dns.GenerateModeCIDR {
				f.fail("mode", "Cannot be \"cidr\" when directive is provided.")
			}
		}
		for _, conflictField := range []struct {
			present bool
			name    string
		}{
			{hasStart, "start"}, {hasStop, "stop"}, {hasStep, "step"},
			{hasLHS, "lhs"}, {hasRHS, "rhs"}, {hasTTL, "ttl"}, {hasType, "type"},
			{hasCIDR, "cidr"}, {hasTemplate, "template"}, {hasSep, "separator"},
		} {
			if conflictField.present {
				f.fail(conflictField.name, "Cannot be combined with directive.")
			}
		}
		if len(f.findings) > 0 {
			return out
		}
		spec, err := dns.ParseGenerateDirective(dirText, zone, dns.DefaultGenerateTTL)
		if err != nil {
			f.fail("directive", "%s", cut(sentence(err)))
			return out
		}
		out.rule = store.GenerateRule{
			Priority:               priority,
			Disabled:               disabled,
			Comment:                comment,
			Mode:                   spec.Mode,
			Start:                  spec.Start,
			Stop:                   spec.Stop,
			Step:                   spec.Step,
			LHS:                    spec.LHS,
			TTL:                    spec.TTL,
			ExplicitTTL:            spec.ExplicitTTL,
			Type:                   spec.Type.String(),
			RHS:                    spec.RHS,
			LinkedPair:             linkedPair,
			LinkedZone:             linkedZone,
			LinkedView:             linkedView,
			SuppressPairedOverride: store.BoolPtr(suppressPaired),
			OverrideMode:           overrideMode,
			ExpandInXFR:            expandInXFR,
		}
		return out
	}

	// Structured mode ("range" or "cidr").
	var mode string
	switch {
	case hasMode:
		mode = f.word("mode", dns.GenerateModeRange, dns.GenerateModeCIDR)
	case hasCIDR || hasTemplate || hasSep:
		mode = dns.GenerateModeCIDR
	case hasStart || hasStop || hasLHS || hasRHS || hasType:
		mode = dns.GenerateModeRange
	default:
		f.fail("directive", "Either directive or structured rule fields (mode, type, lhs/rhs or cidr/template) are required.")
		return out
	}

	ttl := dns.DefaultGenerateTTL
	explicitTTL := false
	if hasTTL {
		ttl = f.integer("ttl", dns.MaxTTL, dns.DefaultGenerateTTL)
		explicitTTL = true
	}

	typText := ""
	if hasType {
		beforeT := len(f.findings)
		typText = f.text("type", 16)
		if len(f.findings) == beforeT {
			if _, err := dns.ParseType(strings.TrimSpace(typText)); err != nil {
				f.fail("type", "Must be a valid DNS record type.")
			}
		}
	} else {
		f.fail("type", "Is missing.")
	}

	switch mode {
	case dns.GenerateModeRange:
		for _, bad := range []struct {
			present bool
			name    string
		}{{hasCIDR, "cidr"}, {hasTemplate, "template"}, {hasSep, "separator"}} {
			if bad.present {
				f.fail(bad.name, "Only applies when mode is \"cidr\".")
			}
		}
		start := readSafeUint64(f, "start", 0, true)
		stop := readSafeUint64(f, "stop", 0, true)
		step := uint64(1)
		if hasStep {
			step = readSafeUint64(f, "step", 1, false)
			if step == 0 {
				f.fail("step", "Must be at least 1.")
			}
		}
		lhs := f.text("lhs", maxNameText)
		if hasLHS && strings.TrimSpace(lhs) == "" {
			f.fail("lhs", "Must not be empty.")
		}
		rhs := f.text("rhs", maxGenerateRHSLen)
		if hasRHS && strings.TrimSpace(rhs) == "" {
			f.fail("rhs", "Must not be empty.")
		}
		out.rule = store.GenerateRule{
			Priority:               priority,
			Disabled:               disabled,
			Comment:                comment,
			Mode:                   dns.GenerateModeRange,
			Start:                  start,
			Stop:                   stop,
			Step:                   step,
			LHS:                    lhs,
			TTL:                    ttl,
			ExplicitTTL:            explicitTTL,
			Type:                   strings.ToUpper(strings.TrimSpace(typText)),
			RHS:                    rhs,
			LinkedPair:             linkedPair,
			LinkedZone:             linkedZone,
			LinkedView:             linkedView,
			SuppressPairedOverride: store.BoolPtr(suppressPaired),
			OverrideMode:           overrideMode,
			ExpandInXFR:            expandInXFR,
		}
	case dns.GenerateModeCIDR:
		for _, bad := range []struct {
			present bool
			name    string
		}{{hasStart, "start"}, {hasStop, "stop"}, {hasStep, "step"}, {hasLHS, "lhs"}, {hasRHS, "rhs"}} {
			if bad.present {
				f.fail(bad.name, "Only applies when mode is \"range\".")
			}
		}
		beforeCIDR := len(f.findings)
		cidrText := f.text("cidr", 49)
		if len(f.findings) == beforeCIDR {
			p, err := netip.ParsePrefix(strings.TrimSpace(cidrText))
			if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
				f.fail("cidr", "Must be a valid IPv4 or IPv6 CIDR prefix.")
			}
		}
		tpl := f.text("template", maxNameText)
		if hasTemplate && strings.TrimSpace(tpl) == "" {
			f.fail("template", "Must not be empty.")
		}
		sep := "-"
		if hasSep {
			beforeSep := len(f.findings)
			s := f.text("separator", 8)
			if len(f.findings) == beforeSep {
				if s == "" {
					f.fail("separator", "Must not be empty.")
				} else {
					sep = s
				}
			}
		}
		out.rule = store.GenerateRule{
			Priority:               priority,
			Disabled:               disabled,
			Comment:                comment,
			Mode:                   dns.GenerateModeCIDR,
			CIDR:                   strings.TrimSpace(cidrText),
			Template:               tpl,
			Separator:              sep,
			TTL:                    ttl,
			ExplicitTTL:            explicitTTL,
			Type:                   strings.ToUpper(strings.TrimSpace(typText)),
			LinkedPair:             linkedPair,
			LinkedZone:             linkedZone,
			LinkedView:             linkedView,
			SuppressPairedOverride: store.BoolPtr(suppressPaired),
			OverrideMode:           overrideMode,
			ExpandInXFR:            expandInXFR,
		}
	}
	return out
}

func readSafeUint64(f *form, name string, fallback uint64, required bool) uint64 {
	if !f.has(name) {
		if required {
			f.fail(name, "Is missing.")
		}
		return fallback
	}
	v := f.fields[name]
	var n uint64
	if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n > maxGenerateSafeInt {
		f.fail(name, "Must be a whole number from 0 to %d.", maxGenerateSafeInt)
		return fallback
	}
	return n
}

// resolveRequestView combines optional ?view= query parameter with an optional body view field.
func (r *request) resolveGenerateView(bodyView string, hasBodyView bool) (string, error) {
	qView, err := r.viewParam()
	if err != nil {
		return "", err
	}
	if !hasBodyView {
		return qView, nil
	}
	if r.identity.ACMEOnly {
		return "", newProblem("credential_not_accepted", "A token restricted to ACME challenges can only access the default view.")
	}
	if r.identity.HasRules && !r.identity.HasViews {
		return "", newProblem("forbidden", "A token restricted by granular rules can only access the default view.")
	}
	if qView != "" && bodyView != qView {
		return "", invalid("invalid_request", fieldFinding("view", "Must match the view query parameter."))
	}
	r.view = bodyView
	return bodyView, nil
}

// canCallerReadZoneView reports whether caller has read permission on (zone, view).
func canCallerReadZoneView(ctx context.Context, caller *auth.Caller, zone dns.Name, view string) bool {
	if caller == nil || zone.IsRoot() {
		return false
	}
	return caller.Check(ctx, auth.Request{Action: auth.ReadRecords, Zone: zone.Lower(), View: view}) == nil
}

// makeCheckLinkedZone builds the D-0067 anti-oracle callback requiring Editor + ManageGenerate
// on the paired (linkedZone, linkedView). When explicit is false (auto-inference), any
// authorization error returns store.ErrNotFound so unrelated zones are silently filtered out.
func makeCheckLinkedZone(caller *auth.Caller, explicit bool) func(ctx context.Context, linkedZone dns.Name, linkedView string) error {
	return func(ctx context.Context, linkedZone dns.Name, linkedView string) error {
		err := caller.Check(ctx,
			auth.Request{Action: auth.EditRecords, Zone: linkedZone, View: linkedView},
			auth.Request{Action: auth.ManageGenerate, Zone: linkedZone},
		)
		if err == nil {
			return nil
		}
		if errors.Is(err, auth.ErrNotFound) {
			return store.ErrNotFound
		}
		if !explicit && (errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied)) {
			return store.ErrNotFound
		}
		return err
	}
}

// GenerateProblem maps $GENERATE domain/store errors to RFC 9457 problems with field specificity.
func generateWriteProblem(err error, usedDirective bool) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return notFound()
	}
	if errors.Is(err, store.ErrGenerateLimit) {
		return invalid("limit_reached", finding{Detail: sentence(store.ErrGenerateLimit)})
	}
	if errors.Is(err, store.ErrZoneReadOnly) {
		return newProblem("zone_read_only", "This zone is read-only and cannot be edited directly.")
	}
	_, isDataErr := errors.AsType[*dns.DataError](err)
	_, isRecordErr := errors.AsType[*dns.RecordError](err)
	_, isDupErr := errors.AsType[*dns.DuplicateError](err)
	field := "directive"
	switch {
	case errors.Is(err, dns.ErrGenerateRange):
		if !usedDirective {
			field = "start"
		}
	case isDataErr, isRecordErr, isDupErr,
		errors.Is(err, dns.ErrData),
		errors.Is(err, dns.ErrUnknownData),
		errors.Is(err, dns.ErrRRsetEmpty),
		errors.Is(err, dns.ErrRRsetLen),
		errors.Is(err, dns.ErrRRsetSingle),
		errors.Is(err, dns.ErrGenerateExpandLimit),
		errors.Is(err, dns.ErrGenerateSyntax),
		errors.Is(err, dns.ErrTTL),
		errors.Is(err, dns.ErrClass):
		if !usedDirective {
			field = "rhs"
		}
	case errors.Is(err, dns.ErrGenerateModifier),
		errors.Is(err, dns.ErrGenerateOutsideZone),
		errors.Is(err, dns.ErrOutOfZone),
		errors.Is(err, dns.ErrNameEmpty),
		errors.Is(err, dns.ErrNameTooLong),
		errors.Is(err, dns.ErrLabelTooLong),
		errors.Is(err, dns.ErrLabelEmpty),
		errors.Is(err, dns.ErrNameChar),
		errors.Is(err, dns.ErrNameEscape):
		if !usedDirective {
			field = "lhs"
		}
	case errors.Is(err, dns.ErrGenerateType),
		errors.Is(err, dns.ErrType),
		errors.Is(err, dns.ErrRRsetType):
		if !usedDirective {
			field = "type"
		}
	case errors.Is(err, dns.ErrGenerateCIDR):
		field = "cidr"
	case errors.Is(err, dns.ErrGenerateTemplate):
		field = "template"
	case errors.Is(err, dns.ErrGenerateNotInvertible):
		field = "linked_pair"
	case errors.Is(err, dns.ErrGenerateLinkedZone):
		field = "linked_zone"
	case errors.Is(err, store.ErrInvalidInput):
		field = "comment"
	case errors.Is(err, store.ErrViewData):
		field = "linked_view"
	default:
		if e, ok := errors.AsType[*store.InvalidError](err); ok && len(e.Items) > 0 {
			return invalid("invalid_request", fieldFinding(field, cut(sentence(e.Items[0].Err))))
		}
		return err
	}
	return invalid("invalid_request", fieldFinding(field, cut(sentence(err))))
}

// --- HTTP Handlers (5 F21 routes) ---

func (a *API) listGenerateRules(r *request) (reply, error) {
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
		return reply{}, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: r.zone, View: view}); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	rules, err := a.Store.ListGenerateRules(r, r.zone, view)
	if err != nil {
		return reply{}, err
	}
	canRead := func(z dns.Name, v string) bool {
		return canCallerReadZoneView(r, r.caller, z, v)
	}
	items := make([]GenerateRuleResponse, 0, len(rules))
	for _, gv := range rules {
		canSrc := true
		canTarget := true
		if gv.InheritedPair {
			if n, perr := dns.ParseName(gv.SourceZone); perr == nil && !n.IsRoot() {
				canSrc = canRead(n.Lower(), gv.SourceView)
			} else {
				canSrc = false
			}
		} else if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
			if n, perr := dns.ParseName(gv.Rule.LinkedZone); perr == nil && !n.IsRoot() {
				canTarget = canRead(n.Lower(), gv.Rule.LinkedView)
			} else {
				canTarget = false
			}
		}
		items = append(items, FormatGenerateRuleView(gv, canSrc, canTarget))
	}
	rawWarns := a.Store.GenerateWarnings(r.zone, view, a.effectiveMaxXFRExpand())
	warns := SanitizeGenerateWarnings(rawWarns, rules, canRead)
	if warns == nil {
		warns = []GenerateWarningView{}
	}
	return reply{body: GenerateRuleListResponse{Items: items, Warnings: warns}}, nil
}

func (a *API) createGenerateRule(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	parsed := parseGenerateRuleForm(f, r.zone, true)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	view, err := r.resolveGenerateView(parsed.view, parsed.hasView)
	if err != nil {
		return reply{}, err
	}
	dryRun := r.dryRun || (parsed.hasDryRun && parsed.dryRun)

	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: r.zone, View: view},
		{Action: auth.ManageGenerate, Zone: r.zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return reply{}, zoneReadOnlyProblem(zi.Kind)
	}

	checkLinked := makeCheckLinkedZone(r.caller, parsed.linkedSpec)

	if dryRun {
		return a.dryRunCreateGenerateRule(r, zi, view, parsed, allowed, checkLinked)
	}

	by := r.caller.Edit()
	gv, _, err := a.Store.CreateGenerateRule(r, r.zone, view, parsed.rule, store.GenerateWriteMeta{
		Author:          by.Author,
		Source:          by.Source,
		Allowed:         allowed,
		CheckLinkedZone: checkLinked,
	})
	if err != nil {
		return reply{}, generateWriteProblem(err, parsed.usedDir)
	}

	var samples, pairedSamples []GenerateSampleView
	if spec, serr := gv.Rule.Spec(); serr == nil {
		if compiled, cerr := dns.CompileGenerateRule(r.zone, spec); cerr == nil {
			var lz dns.Name
			if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
				if n, nerr := dns.ParseName(gv.Rule.LinkedZone); nerr == nil && !n.IsRoot() {
					lz = n.Lower()
				}
			}
			samples, pairedSamples = BuildGenerateSamples(compiled, lz)
		}
	}
	if samples == nil {
		samples = []GenerateSampleView{}
	}
	if pairedSamples == nil {
		pairedSamples = []GenerateSampleView{}
	}
	canRead := func(z dns.Name, v string) bool {
		return canCallerReadZoneView(r, r.caller, z, v)
	}
	rawWarns := a.Store.GenerateWarnings(r.zone, view, a.effectiveMaxXFRExpand())
	var warns []GenerateWarningView
	if len(rawWarns) > 0 {
		rules, lerr := a.Store.ListGenerateRules(r, r.zone, view)
		if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
			return reply{}, lerr
		}
		warns = SanitizeGenerateWarnings(rawWarns, rules, canRead)
	}
	if warns == nil {
		warns = []GenerateWarningView{}
	}
	ruleResp := FormatGenerateRuleView(gv, true, true)
	target := nameText(r.zone)
	if view != "" {
		target += "/" + view
	}
	a.security(r, ulog.LevelInfo, "$GENERATE rule created",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", view),
		ulog.String("rule_id", gv.Rule.ID),
		ulog.String("mode", gv.Rule.Mode),
		ulog.String("type", gv.Rule.Type),
	)
	a.audit(r, "generate.create", target, fmt.Sprintf("id=%s mode=%s type=%s linked_pair=%t", gv.Rule.ID, gv.Rule.Mode, gv.Rule.Type, gv.Rule.LinkedPair))
	return reply{body: GenerateRuleCreateResponse{
		DryRun:        false,
		Rule:          ruleResp,
		Samples:       samples,
		PairedSamples: pairedSamples,
		Warnings:      warns,
	}}, nil
}

func (a *API) dryRunCreateGenerateRule(
	r *request,
	zi store.ZoneInfo,
	view string,
	parsed parsedGenerateInput,
	allowed func(context.Context) error,
	checkLinked func(ctx context.Context, linkedZone dns.Name, linkedView string) error,
) (reply, error) {
	// Re-check permissions, 128-rule ceiling, and linked_pair authorization inside the store write turn (dry-run).
	by := r.caller.Edit()
	impRes, err := a.Store.CommitZoneImportWithGenerate(r, store.ZoneImportWithGenerateRequest{
		Author:          by.Author,
		Source:          by.Source,
		Zone:            r.zone,
		View:            view,
		DryRun:          true,
		GenerateRules:   []store.GenerateRule{parsed.rule},
		Allowed:         allowed,
		CheckLinkedZone: checkLinked,
	})
	if err != nil {
		return reply{}, generateWriteProblem(err, parsed.usedDir)
	}
	if len(impRes.Problems) > 0 {
		return reply{}, importInvalidProblem(r.zone, impRes.Problems)
	}

	norm, compiled, linkedZone, err := a.validateCandidateRule(r, r.zone, view, parsed.rule, checkLinked)
	if err != nil {
		return reply{}, generateWriteProblem(err, parsed.usedDir)
	}
	samples, pairedSamples := BuildGenerateSamples(compiled, linkedZone)
	count, exact := compiled.RangeCount()
	status := store.GenerateStatusActive
	if norm.Disabled {
		status = store.GenerateStatusDisabled
	}
	gv := store.GenerateRuleView{
		Rule:       norm,
		Status:     status,
		RangeCount: count,
		RangeExact: exact,
	}
	warns := a.dryRunCandidateWarnings(zi, compiled, norm)
	return reply{body: GenerateRuleCreateResponse{
		DryRun:        true,
		Rule:          FormatGenerateRuleView(gv, true, true),
		Samples:       samples,
		PairedSamples: pairedSamples,
		Warnings:      warns,
	}}, nil
}

func (a *API) validateCandidateRule(
	ctx context.Context,
	zone dns.Name,
	view string,
	raw store.GenerateRule,
	checkLinked func(ctx context.Context, linkedZone dns.Name, linkedView string) error,
) (store.GenerateRule, *dns.CompiledGenerateRule, dns.Name, error) {
	if len(raw.Comment) > maxCommentLen {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("comment exceeds %d bytes: %w", maxCommentLen, store.ErrInvalidInput)
	}
	if raw.LinkedView != "" && !store.ValidViewName(raw.LinkedView) {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("invalid linked_view %q: %w", raw.LinkedView, store.ErrViewData)
	}
	if !raw.LinkedPair {
		raw.LinkedZone = ""
		raw.LinkedView = ""
	}
	spec, err := raw.Spec()
	if err != nil {
		return store.GenerateRule{}, nil, dns.Name{}, err
	}
	compiled, err := dns.CompileGenerateRule(zone.Lower(), spec)
	if err != nil {
		return store.GenerateRule{}, nil, dns.Name{}, err
	}
	cSpec := compiled.Spec()
	norm := store.GenerateRule{
		ID:                     "preview",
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
		SuppressPairedOverride: store.BoolPtr(raw.EffectiveSuppressPairedOverride()),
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
	if !norm.LinkedPair {
		return norm, compiled, dns.Name{}, nil
	}

	var linkedZone dns.Name
	if raw.LinkedZone == "" {
		var candidates []dns.Name
		for _, zi := range a.Store.ZoneInfos() {
			if zi.Zone.Equal(zone) || store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary || zi.Disabled {
				continue
			}
			if checkLinked != nil {
				if cerr := checkLinked(ctx, zi.Zone, norm.LinkedView); cerr != nil {
					if errors.Is(cerr, store.ErrNotFound) {
						continue
					}
					return store.GenerateRule{}, nil, dns.Name{}, cerr
				}
			}
			if norm.LinkedView != "" {
				if _, ok := a.Store.ViewInfo(zi.Zone, norm.LinkedView); !ok {
					continue
				}
			}
			candidates = append(candidates, zi.Zone)
		}
		inferred, ok := compiled.InferLinkedZone(candidates)
		if !ok {
			return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("could not infer complementary primary zone for linked_pair: %w", dns.ErrGenerateLinkedZone)
		}
		linkedZone = inferred.Lower()
	} else {
		parsed, perr := dns.ParseName(raw.LinkedZone)
		if perr != nil || parsed.IsRoot() {
			return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("invalid linked_zone %q: %w", raw.LinkedZone, dns.ErrGenerateLinkedZone)
		}
		linkedZone = parsed.Lower()
		if checkLinked != nil {
			if cerr := checkLinked(ctx, linkedZone, norm.LinkedView); cerr != nil {
				return store.GenerateRule{}, nil, dns.Name{}, cerr
			}
		}
	}
	if linkedZone.Equal(zone) {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_zone cannot be the same as source zone %s: %w", zone, dns.ErrGenerateLinkedZone)
	}
	lzi, exists := a.Store.ZoneInfo(store.ZoneKey(linkedZone))
	if !exists {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_zone %s: %w: %w", linkedZone, store.ErrNotFound, dns.ErrGenerateLinkedZone)
	}
	if kind := store.NormalizeZoneKind(lzi.Kind); kind != store.ZoneKindPrimary {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_zone %s (%s): %w", linkedZone, kind, dns.ErrGenerateLinkedZone)
	}
	if lzi.Disabled {
		return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_zone %s is disabled: %w", linkedZone, dns.ErrGenerateLinkedZone)
	}
	if norm.LinkedView != "" {
		if _, ok := a.Store.ViewInfo(linkedZone, norm.LinkedView); !ok {
			return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_view %q on %s: %w: %w", norm.LinkedView, linkedZone, store.ErrNotFound, dns.ErrGenerateLinkedZone)
		}
	}
	if _, err := compiled.CompilePairedRule(linkedZone); err != nil {
		return store.GenerateRule{}, nil, dns.Name{}, err
	}
	norm.LinkedZone = linkedZone.String()
	return norm, compiled, linkedZone, nil
}

func (a *API) dryRunCandidateWarnings(zi store.ZoneInfo, compiled *dns.CompiledGenerateRule, rule store.GenerateRule) []GenerateWarningView {
	warns := []GenerateWarningView{}
	if rule.Disabled || compiled == nil {
		return warns
	}
	if zi.DNSSEC != store.DNSSECUnsigned && a.Signer != nil {
		if st, err := a.Signer.Status(store.ZoneKey(zi.Zone)); err == nil {
			for _, k := range st.Keys {
				if pub, perr := dnssec.ParsePublicKey(k.DNSKEY); perr == nil && dnssec.IsRSA(pub.Algorithm()) {
					warns = append(warns, GenerateWarningView{
						Code:    store.GenerateWarnDNSSECRSA,
						Message: "Zone combines dynamic synthesis ($GENERATE / Auto-PTR) with an RSA DNSSEC key; ECDSAP256SHA256 (13) or ED25519 (15) is recommended for on-the-fly signing performance.",
					})
					break
				}
			}
			if st.Denial == store.DenialNSEC3 {
				warns = append(warns, GenerateWarningView{
					Code:    store.GenerateWarnDNSSECNSEC3,
					Message: "Zone is configured with NSEC3 and active dynamic synthesis ($GENERATE / Auto-PTR); on-the-fly RFC 4470 minimally covering NSEC is active while dynamic rules are present.",
				})
			}
		}
	}
	if zi.Transfer != nil && len(zi.Transfer.AllowTransfer) > 0 {
		maxXFR := a.effectiveMaxXFRExpand()
		if maxXFR < 0 {
			maxXFR = 0
		}
		count, exact := compiled.RangeCount()
		switch {
		case rule.ExpandInXFR && (!exact || count > uint64(maxXFR)):
			warns = append(warns, GenerateWarningView{
				Code:    store.GenerateWarnXFRLimit,
				Message: fmt.Sprintf("$GENERATE rule has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit (%d records).", maxXFR),
			})
		case !rule.ExpandInXFR:
			warns = append(warns, GenerateWarningView{
				Code:    store.GenerateWarnXFRNotExpanded,
				Message: "Zone has allow_transfer enabled, but this $GENERATE rule is not expanded in AXFR/IXFR transfers (expand_in_xfr is false).",
			})
		}
	}
	return warns
}

func (a *API) updateGenerateRule(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	parsed := parseGenerateRuleForm(f, r.zone, true)
	if parsed.hasDryRun {
		f.fail("dry_run", "Only applies when creating a rule.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	view, err := r.resolveGenerateView(parsed.view, parsed.hasView)
	if err != nil {
		return reply{}, err
	}

	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: r.zone, View: view},
		{Action: auth.ManageGenerate, Zone: r.zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return reply{}, zoneReadOnlyProblem(zi.Kind)
	}

	by := r.caller.Edit()
	gv, _, err := a.Store.UpdateGenerateRule(r, r.zone, view, id, parsed.rule, r.base, store.GenerateWriteMeta{
		Author:          by.Author,
		Source:          by.Source,
		Allowed:         allowed,
		CheckLinkedZone: makeCheckLinkedZone(r.caller, parsed.linkedSpec),
	})
	if err != nil {
		if _, isConflict := errors.AsType[*store.ConflictError](err); isConflict {
			return reply{}, a.generateRuleConflict(r, view, id)
		}
		return reply{}, generateWriteProblem(err, parsed.usedDir)
	}
	target := nameText(r.zone)
	if view != "" {
		target += "/" + view
	}
	a.security(r, ulog.LevelInfo, "$GENERATE rule updated",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", view),
		ulog.String("rule_id", gv.Rule.ID),
	)
	a.audit(r, "generate.update", target, fmt.Sprintf("id=%s mode=%s type=%s linked_pair=%t", gv.Rule.ID, gv.Rule.Mode, gv.Rule.Type, gv.Rule.LinkedPair))
	return reply{body: FormatGenerateRuleView(gv, true, true), version: gv.Version}, nil
}

func (a *API) deleteGenerateRule(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	id := r.params[1]
	if !isVersion(id) {
		return reply{}, notFound()
	}
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	// If-Match is optional on DELETE /zones/{zone}/generate/{id} (specs/023).
	var ifMatch store.Version
	if match := r.http.Header["If-Match"]; len(match) > 0 {
		text, ok := unquote(match[0])
		if len(match) > 1 || !ok {
			return reply{}, malformed("If-Match must be one version, in quotes.")
		}
		ifMatch = versionOf(text)
	}

	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: r.zone, View: view},
		{Action: auth.ManageGenerate, Zone: r.zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return reply{}, zoneReadOnlyProblem(zi.Kind)
	}

	by := r.caller.Edit()
	_, err = a.Store.DeleteGenerateRule(r, r.zone, view, id, store.GenerateWriteMeta{
		Author:  by.Author,
		Source:  by.Source,
		IfMatch: ifMatch,
		Allowed: allowed,
	})
	if err != nil {
		if _, isConflict := errors.AsType[*store.ConflictError](err); isConflict {
			return reply{}, a.generateRuleConflict(r, view, id)
		}
		return reply{}, generateWriteProblem(err, false)
	}
	target := nameText(r.zone)
	if view != "" {
		target += "/" + view
	}
	a.security(r, ulog.LevelInfo, "$GENERATE rule deleted",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", view),
		ulog.String("rule_id", id),
	)
	a.audit(r, "generate.delete", target, "id="+id)
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) generateRuleConflict(r *request, view, id string) error {
	gv, err := a.Store.GetGenerateRule(r, r.zone, view, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return conflict("generate rule", nil)
		}
		return err
	}
	canTarget := true
	if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
		if n, perr := dns.ParseName(gv.Rule.LinkedZone); perr == nil && !n.IsRoot() {
			canTarget = canCallerReadZoneView(r, r.caller, n.Lower(), gv.Rule.LinkedView)
		} else {
			canTarget = false
		}
	}
	return conflict("generate rule", FormatGenerateRuleView(gv, true, canTarget))
}

func (a *API) previewGenerateRule(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var bodyView string
	hasBodyView := false
	if f.has("view") {
		f.orNull("view", func() {
			before := len(f.findings)
			v := f.text("view", 63)
			if len(f.findings) == before {
				if !store.ValidViewName(v) {
					f.fail("view", "Must be a valid named view identifier.")
				} else {
					bodyView = v
					hasBodyView = true
				}
			}
		})
	}
	var qnameText string
	if f.has("qname") {
		f.orNull("qname", func() {
			before := len(f.findings)
			q := f.text("qname", maxNameText)
			if len(f.findings) == before && strings.TrimSpace(q) == "" {
				f.fail("qname", "Must not be empty.")
			} else if len(f.findings) == before {
				qnameText = strings.TrimSpace(q)
			}
		})
	}
	var ipText string
	if f.has("ip") {
		f.orNull("ip", func() {
			before := len(f.findings)
			s := f.text("ip", 64)
			if len(f.findings) == before {
				addr, perr := netip.ParseAddr(strings.TrimSpace(s))
				if perr != nil || !addr.IsValid() || addr.Zone() != "" {
					f.fail("ip", "Must be a valid IPv4 or IPv6 address.")
				} else {
					ipText = addr.Unmap().String()
				}
			}
		})
	}
	var typeText string
	if f.has("type") {
		f.orNull("type", func() {
			before := len(f.findings)
			t := f.text("type", 16)
			if len(f.findings) == before {
				if _, perr := dns.ParseType(strings.TrimSpace(t)); perr != nil {
					f.fail("type", "Must be a valid DNS record type.")
				} else {
					typeText = strings.ToUpper(strings.TrimSpace(t))
				}
			}
		})
	}
	var hasCand bool
	var parsedCand parsedGenerateInput
	if f.has("candidate") {
		rawCand := f.fields["candidate"]
		if rawCand.Kind() != '{' {
			f.fail("candidate", "Must be a JSON object.")
		} else if fields, oerr := readJSONObject(rawCand, maxObjectFields, false); oerr != nil {
			f.fail("candidate", "Must be a valid JSON object.")
		} else {
			hasCand = true
			sub := &form{what: "candidate", fields: fields, known: map[string]bool{}}
			parsedCand = parseGenerateRuleForm(sub, r.zone, false)
			for _, sf := range sub.all() {
				if sf.Field != nil {
					f.fail("candidate", "%s: %s", *sf.Field, sf.Detail)
				} else {
					f.fail("candidate", "%s", sf.Detail)
				}
			}
		}
	}
	if len(f.findings) == 0 && qnameText == "" && ipText == "" && !hasCand {
		f.fail("qname", "At least one of qname, ip, or candidate is required.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	view, err := r.resolveGenerateView(bodyView, hasBodyView)
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
		return reply{}, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: r.zone, View: view}); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}

	canRead := func(z dns.Name, v string) bool {
		return canCallerReadZoneView(r, r.caller, z, v)
	}

	var candEntry *store.CompiledGenerateEntry
	var candSamples, candPairedSamples []GenerateSampleView
	var candWarnings []GenerateWarningView
	var candCount *uint64
	var candExact *bool
	if hasCand {
		// For read-only live preview, validate candidate without requiring Editor on paired zone,
		// but still respect read visibility (D-0067) when resolving/pairing the candidate!
		checkReadLinked := func(ctx context.Context, lz dns.Name, lv string) error {
			if !canCallerReadZoneView(ctx, r.caller, lz, lv) {
				return store.ErrNotFound
			}
			return nil
		}
		norm, compiled, lz, cerr := a.validateCandidateRule(r, r.zone, view, parsedCand.rule, checkReadLinked)
		if cerr != nil {
			return reply{}, generateWriteProblem(cerr, parsedCand.usedDir)
		}
		candSamples, candPairedSamples = BuildGenerateSamples(compiled, lz)
		candWarnings = a.dryRunCandidateWarnings(zi, compiled, norm)
		rc, re := clampSafeRangeCount(compiled.RangeCount())
		candCount, candExact = &rc, &re
		if !norm.Disabled {
			candEntry = &store.CompiledGenerateEntry{
				ID:                     "preview",
				Priority:               norm.Priority,
				Rule:                   compiled,
				InheritedPair:          false,
				SourceZone:             r.zone,
				SourceView:             view,
				LinkedZone:             lz,
				LinkedView:             norm.LinkedView,
				OverrideMode:           norm.EffectiveOverrideMode(),
				SuppressPairedOverride: norm.EffectiveSuppressPairedOverride(),
				ExpandInXFR:            norm.ExpandInXFR,
			}
		}
	}

	snap := a.Store.ServedSnapshot()
	res, perr := EvaluateGeneratePreview(snap, GeneratePreviewParams{
		Zone:          r.zone,
		View:          view,
		QName:         qnameText,
		IP:            ipText,
		Type:          typeText,
		Candidate:     candEntry,
		CanReadPaired: canRead,
	})
	if perr != nil {
		return reply{}, perr
	}
	if hasCand {
		res.CandidateRangeCount = candCount
		res.CandidateRangeExact = candExact
		res.CandidateSamples = candSamples
		res.CandidatePairedSamples = candPairedSamples
		res.CandidateWarnings = candWarnings
	}
	return reply{body: res}, nil
}

// --- Lookup Precedence Preview Engine (shared by HTTP API, MCP, and CLI) ---

// GeneratePreviewParams configures a lookup precedence simulation against a ServedSnapshot.
type GeneratePreviewParams struct {
	Zone          dns.Name
	View          string
	QName         string
	IP            string
	Type          string
	Candidate     *store.CompiledGenerateEntry
	CanReadPaired func(zone dns.Name, view string) bool
}

var (
	previewInAddrArpa = func() dns.Name { n, _ := dns.ParseName("in-addr.arpa."); return n.Lower() }()
	previewIP6Arpa    = func() dns.Name { n, _ := dns.ParseName("ip6.arpa."); return n.Lower() }()
)

func reverseNameFromAddr(addr netip.Addr) (dns.Name, error) {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return dns.ParseName(fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]))
	}
	b := addr.As16()
	var sb strings.Builder
	sb.Grow(64 + len("ip6.arpa."))
	const hexChars = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hexChars[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexChars[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return dns.ParseName(sb.String())
}

// EvaluateGeneratePreview simulates specs/023 §3 lookup precedence against snap for (Zone, View).
func EvaluateGeneratePreview(snap store.ServedSnapshot, p GeneratePreviewParams) (GeneratePreviewResponse, error) {
	zoneLow := p.Zone.Lower()
	servedZone := snap.ZoneForView(zoneLow, p.View)
	baseSet := snap.LookupGenerate(zoneLow, p.View)
	evalSet := mergeCandidateGenerateSet(baseSet, p.Candidate)
	// Legacy Auto-PTR applies to the default zone (named views inherit from the zone).
	autoPTR := snap.AutoPTR(zoneLow)

	// Candidate-only live preview without qname or ip: return empty preview with candidate samples.
	if p.QName == "" && p.IP == "" {
		return GeneratePreviewResponse{
			Source: "nxdomain",
			NoData: false,
			RRsets: []GeneratePreviewRRsetView{},
		}, nil
	}

	isReverse := zoneLow.IsSubdomainOf(previewInAddrArpa) || zoneLow.IsSubdomainOf(previewIP6Arpa)

	var qtype dns.Type
	if p.Type != "" {
		t, err := dns.ParseType(strings.TrimSpace(p.Type))
		if err != nil {
			return GeneratePreviewResponse{}, invalid("invalid_request", fieldFinding("type", "Must be a valid DNS record type."))
		}
		qtype = t
	}

	var qname dns.Name
	if p.IP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(p.IP))
		if err != nil || !addr.IsValid() || addr.Zone() != "" {
			return GeneratePreviewResponse{}, invalid("invalid_request", fieldFinding("ip", "Must be a valid IPv4 or IPv6 address."))
		}
		addr = addr.Unmap()
		revName, err := reverseNameFromAddr(addr)
		if err != nil {
			return GeneratePreviewResponse{}, invalid("invalid_request", fieldFinding("ip", "Could not build reverse name for IP."))
		}
		if isReverse {
			if !revName.IsSubdomainOf(zoneLow) {
				return GeneratePreviewResponse{}, invalid("invalid_request", fieldFinding("ip", "IP address does not fall within this reverse zone."))
			}
			if p.QName != "" {
				parsedQ, qerr := parsePreviewQName(p.QName, zoneLow)
				if qerr != nil {
					return GeneratePreviewResponse{}, qerr
				}
				if !parsedQ.Equal(revName) {
					return GeneratePreviewResponse{}, invalid("invalid_request", fieldFinding("ip", "IP address does not match qname."))
				}
			}
			qname = revName.Lower()
			if qtype == 0 {
				qtype = dns.TypePTR
			}
		} else {
			if qtype == 0 {
				if addr.Is4() {
					qtype = dns.TypeA
				} else {
					qtype = dns.TypeAAAA
				}
			}
			if p.QName != "" {
				parsedQ, qerr := parsePreviewQName(p.QName, zoneLow)
				if qerr != nil {
					return GeneratePreviewResponse{}, qerr
				}
				qname = parsedQ.Lower()
			} else {
				// Infer forward qname from explicit records or $GENERATE rules matching this IP.
				foundName, ok := findForwardOwnerForIP(servedZone, evalSet, addr, revName, qtype)
				if !ok {
					ts := qtype.String()
					return GeneratePreviewResponse{
						QName:  nil,
						Type:   &ts,
						Source: "nxdomain",
						NoData: false,
						RRsets: []GeneratePreviewRRsetView{},
					}, nil
				}
				qname = foundName.Lower()
			}
		}
	} else {
		parsedQ, qerr := parsePreviewQName(p.QName, zoneLow)
		if qerr != nil {
			return GeneratePreviewResponse{}, qerr
		}
		qname = parsedQ.Lower()
		if qtype == 0 {
			if isReverse {
				qtype = dns.TypePTR
			} else {
				qtype = dns.TypeANY
			}
		}
	}

	out := evalSingleZonePreview(snap, servedZone, evalSet, autoPTR, qname, qtype, p.Candidate, p.CanReadPaired, true)
	return out, nil
}

func parsePreviewQName(raw string, zone dns.Name) (dns.Name, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return dns.Name{}, invalid("invalid_request", fieldFinding("qname", "Must not be empty."))
	}
	// Accept relative names, @, or FQDNs with or without trailing dot when matching the zone suffix.
	if s != "@" && !strings.HasSuffix(s, ".") {
		zoneNoDot := nameText(zone)
		low := strings.ToLower(s)
		if low == zoneNoDot || strings.HasSuffix(low, "."+zoneNoDot) {
			s += "."
		}
	}
	n, err := dns.ParseRelativeName(s, zone)
	if err != nil {
		return dns.Name{}, invalid("invalid_request", fieldFinding("qname", cut(sentence(err))))
	}
	if !n.IsSubdomainOf(zone) {
		return dns.Name{}, invalid("invalid_request", fieldFinding("qname", "Must be inside this zone."))
	}
	return n.Lower(), nil
}

func mergeCandidateGenerateSet(base *store.CompiledGenerateSet, cand *store.CompiledGenerateEntry) *store.CompiledGenerateSet {
	if cand == nil {
		return base
	}
	var own, paired []store.CompiledGenerateEntry
	own = append(own, *cand)
	if base != nil {
		for _, e := range base.Rules {
			if e.InheritedPair {
				paired = append(paired, e)
			} else {
				own = append(own, e)
			}
		}
	}
	slices.SortFunc(own, func(a, b store.CompiledGenerateEntry) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.ID, b.ID))
	})
	combined := make([]store.CompiledGenerateEntry, 0, len(own)+len(paired))
	combined = append(combined, own...)
	combined = append(combined, paired...)
	return &store.CompiledGenerateSet{Rules: combined}
}

func findForwardOwnerForIP(z *dns.Zone, genSet *store.CompiledGenerateSet, addr netip.Addr, revName dns.Name, wantType dns.Type) (dns.Name, bool) {
	rawIP := addr.AsSlice()
	// 1. Check explicit A/AAAA records first so explicit overrides for this IP are discovered immediately.
	if z != nil {
		for i := range z.NumNames() {
			zn := z.NameAt(i)
			for j := range zn.NumSets() {
				s := zn.Set(j)
				if s.Type != wantType {
					continue
				}
				for rec := range s.Records() {
					if bytes.Equal(rec.Data, rawIP) {
						return zn.Name, true
					}
				}
			}
		}
	}
	// 2. Check active $GENERATE rules (O(1) via paired reverse compilation).
	if genSet != nil {
		revRoot := previewInAddrArpa
		if addr.Is6() {
			revRoot = previewIP6Arpa
		}
		for i := range genSet.Rules {
			ent := &genSet.Rules[i]
			if ent.Rule == nil || ent.Rule.Type() != wantType {
				continue
			}
			paired, err := ent.Rule.CompilePairedRule(revRoot)
			if err != nil {
				continue
			}
			rr, matched, isENT, err := paired.Synthesize(revName, dns.TypePTR)
			if err != nil || !matched || isENT || rr.Type != dns.TypePTR {
				continue
			}
			for rec := range rr.Records() {
				if target, ok := dns.DataTarget(dns.TypePTR, rec.Data); ok {
					return target, true
				}
			}
		}
	}
	return dns.Name{}, false
}

func evalSingleZonePreview(
	snap store.ServedSnapshot,
	z *dns.Zone,
	genSet *store.CompiledGenerateSet,
	autoPTR *dns.AutoPTR,
	qname dns.Name,
	qtype dns.Type,
	cand *store.CompiledGenerateEntry,
	canReadPaired func(zone dns.Name, view string) bool,
	includePaired bool,
) GeneratePreviewResponse {
	qnText := nameText(qname)
	var typPtr *string
	if qtype != 0 && qtype != dns.TypeANY {
		s := qtype.String()
		typPtr = &s
	}
	res := GeneratePreviewResponse{
		QName:  &qnText,
		Type:   typPtr,
		Source: "nxdomain",
		RRsets: []GeneratePreviewRRsetView{},
	}

	// Inspect what dynamic $GENERATE / Auto-PTR would produce at qname (ignoring explicit overrides)
	// so we can accurately report override_active, paired_override_suppressed, and paired_preview.
	var wouldDynEntry *store.CompiledGenerateEntry
	var wouldDynType dns.Type
	var wouldAutoPTR bool
	var suppressedEntry *store.CompiledGenerateEntry
	var dynMatchedENT bool

	if genSet != nil {
		for i := range genSet.Rules {
			ent := &genSet.Rules[i]
			if ent.Rule == nil {
				continue
			}
			rr, matched, isENT, err := ent.Rule.Synthesize(qname, ent.Rule.Type())
			if err != nil || !matched {
				continue
			}
			if isENT {
				dynMatchedENT = true
				continue
			}
			if ent.SuppressPairedOverride && !ent.LinkedZone.IsRoot() && previewSuppressedByPairedOverride(snap, ent, qname) {
				if suppressedEntry == nil {
					suppressedEntry = ent
				}
				continue
			}
			if wouldDynEntry == nil && (qtype == dns.TypeANY || ent.Rule.Type() == qtype || ent.Rule.Type() == dns.TypeCNAME || rr.Type != 0) {
				wouldDynEntry = ent
				wouldDynType = ent.Rule.Type()
			}
		}
	}
	if autoPTR != nil {
		if _, exists, err := autoPTR.Synthesize(qname, dns.TypePTR); err == nil && exists {
			wouldAutoPTR = true
		}
	}

	// Layer 1: Explicit zone/view tree (specs/023 §3.1).
	var hasExplicitNode bool
	var explicitTypes []dns.Type
	var explicitSets []dns.RRset
	var hasExplicitCNAME bool
	if z != nil {
		if zn, found := findZoneNode(z, qname); found && zn.Place != dns.Delegated {
			hasExplicitNode = true
			for j := range zn.NumSets() {
				s := zn.Set(j)
				explicitTypes = append(explicitTypes, s.Type)
				explicitSets = append(explicitSets, s)
				if s.Type == dns.TypeCNAME {
					hasExplicitCNAME = true
				}
			}
		} else {
			// Check explicit referral or DNAME above qname.
			chk := z.Lookup(qname, dns.TypeNS)
			if chk.Kind == dns.Referral || chk.Kind == dns.Redirect {
				res.Source = "explicit"
				res.RRsets = []GeneratePreviewRRsetView{rrsetToPreviewView(chk.Set)}
				if wouldDynEntry != nil || wouldAutoPTR {
					res.OverrideActive = true
				}
				if includePaired {
					res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
				}
				return res
			}
		}
	}

	if hasExplicitNode && len(explicitSets) > 0 {
		// Determine whether explicit records win for (qname, qtype).
		if hasExplicitCNAME {
			res.Source = "explicit"
			for _, s := range explicitSets {
				if s.Type == dns.TypeCNAME {
					res.RRsets = append(res.RRsets, rrsetToPreviewView(s))
				}
			}
			if wouldDynEntry != nil || wouldAutoPTR {
				res.OverrideActive = true
			}
			if includePaired {
				res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
			}
			return res
		}
		if qtype == dns.TypeANY {
			res.Source = "explicit"
			for _, s := range explicitSets {
				res.RRsets = append(res.RRsets, rrsetToPreviewView(s))
			}
			// Check if explicit records override a dynamic rule at qname.
			if wouldDynEntry != nil {
				if wouldDynEntry.OverrideMode == dns.GenerateOverrideOwner || slices.Contains(explicitTypes, wouldDynType) {
					res.OverrideActive = true
				} else {
					// override_mode == "rrtype" with a non-conflicting explicit type (e.g. TXT + synthetic A):
					// include the coexisting synthetic RRset as well.
					if rr, matched, isENT, err := wouldDynEntry.Rule.Synthesize(qname, wouldDynType); err == nil && matched && !isENT && rr.Type != 0 {
						res.RRsets = append(res.RRsets, rrsetToPreviewView(rr.WithName(qname)))
						res.MatchedRuleID = previewMatchedRuleID(wouldDynEntry, canReadPaired)
						res.InheritedPair = wouldDynEntry.InheritedPair
					}
				}
			} else if wouldAutoPTR && slices.Contains(explicitTypes, dns.TypePTR) {
				res.OverrideActive = true
			}
			if suppressedEntry != nil && wouldDynEntry == nil {
				res.PairedOverrideSuppressed = true
			}
			if includePaired {
				res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
			}
			return res
		}
		// Specific qtype queried and explicit node exists.
		if exactSet, ok := z.FindSet(qname, qtype); ok {
			res.Source = "explicit"
			res.RRsets = []GeneratePreviewRRsetView{rrsetToPreviewView(exactSet)}
			if (wouldDynEntry != nil && (wouldDynEntry.OverrideMode == dns.GenerateOverrideOwner || wouldDynType == qtype)) ||
				(wouldAutoPTR && qtype == dns.TypePTR) {
				res.OverrideActive = true
			}
			if includePaired {
				res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
			}
			return res
		}
		// Explicit node has other RR types, but not qtype: check whether owner-mode suppresses $GENERATE.
		if wouldDynEntry != nil && wouldDynEntry.OverrideMode == dns.GenerateOverrideOwner {
			res.Source = "explicit"
			res.NoData = true
			res.OverrideActive = true
			if includePaired {
				res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
			}
			return res
		}
	}

	// Layer 2: Active $GENERATE rules (own by priority, then inherited paired rules).
	var matchedLeafEntry *store.CompiledGenerateEntry
	if genSet != nil {
		for i := range genSet.Rules {
			ent := &genSet.Rules[i]
			if ent.Rule == nil {
				continue
			}
			rt := ent.Rule.Type()
			if len(explicitSets) > 0 && (ent.OverrideMode == dns.GenerateOverrideOwner || rt == dns.TypeCNAME) {
				continue
			}
			synthType := qtype
			if qtype == dns.TypeANY || rt == dns.TypeCNAME {
				synthType = rt
			}
			rr, matched, isENT, err := ent.Rule.Synthesize(qname, synthType)
			if err != nil || !matched || isENT {
				continue
			}
			if ent.SuppressPairedOverride && !ent.LinkedZone.IsRoot() && previewSuppressedByPairedOverride(snap, ent, qname) {
				res.PairedOverrideSuppressed = true
				continue
			}
			if matchedLeafEntry == nil {
				matchedLeafEntry = ent
			}
			if rr.Type != 0 {
				res.Source = "generate"
				res.MatchedRuleID = previewMatchedRuleID(ent, canReadPaired)
				res.InheritedPair = ent.InheritedPair
				res.RRsets = []GeneratePreviewRRsetView{rrsetToPreviewView(rr.WithName(qname))}
				if includePaired {
					res.PairedPreview = buildPairedPreview(snap, ent, suppressedEntry, qname, cand, canReadPaired)
				}
				return res
			}
		}
	}

	// Layer 3: Legacy Auto-PTR.
	if autoPTR != nil && !slices.Contains(explicitTypes, dns.TypePTR) {
		synthType := qtype
		if qtype == dns.TypeANY {
			synthType = dns.TypePTR
		}
		if rr, exists, err := autoPTR.Synthesize(qname, synthType); err == nil && exists {
			res.Source = "auto_ptr"
			if rr.Type != 0 {
				res.RRsets = []GeneratePreviewRRsetView{rrsetToPreviewView(rr.WithName(qname))}
			} else {
				res.NoData = true
			}
			return res
		}
	}

	// If explicit node existed (with different RRtype) or $GENERATE matched name with different RRtype -> NODATA.
	if len(explicitSets) > 0 {
		res.Source = "explicit"
		res.NoData = true
		if includePaired {
			res.PairedPreview = buildPairedPreview(snap, wouldDynEntry, suppressedEntry, qname, cand, canReadPaired)
		}
		return res
	}
	if matchedLeafEntry != nil {
		res.Source = "generate"
		res.NoData = true
		res.MatchedRuleID = previewMatchedRuleID(matchedLeafEntry, canReadPaired)
		res.InheritedPair = matchedLeafEntry.InheritedPair
		if includePaired {
			res.PairedPreview = buildPairedPreview(snap, matchedLeafEntry, suppressedEntry, qname, cand, canReadPaired)
		}
		return res
	}

	// Layer 4: Empty Non-Terminal (RFC 8020) from explicit tree or $GENERATE.
	if dynMatchedENT {
		res.Source = "ent"
		res.NoData = true
		return res
	}
	if z != nil {
		lookupType := qtype
		if lookupType == dns.TypeANY {
			lookupType = dns.TypeA
		}
		lr := z.Lookup(qname, lookupType)
		switch lr.Kind {
		case dns.Found:
			if lr.Wildcard {
				res.Source = "wildcard"
				res.RRsets = []GeneratePreviewRRsetView{rrsetToPreviewView(lr.Set.WithName(qname))}
				return res
			}
		case dns.NoData:
			if lr.Wildcard {
				res.Source = "wildcard"
				res.NoData = true
				return res
			}
			res.Source = "ent"
			res.NoData = true
			return res
		}
	}

	// Layer 5: NXDOMAIN (possibly because of cross-zone paired override suppression).
	if suppressedEntry != nil {
		res.PairedOverrideSuppressed = true
		if includePaired {
			res.PairedPreview = buildPairedPreview(snap, nil, suppressedEntry, qname, cand, canReadPaired)
		}
	}
	return res
}

func buildPairedPreview(
	snap store.ServedSnapshot,
	entry *store.CompiledGenerateEntry,
	suppressed *store.CompiledGenerateEntry,
	qname dns.Name,
	cand *store.CompiledGenerateEntry,
	canReadPaired func(zone dns.Name, view string) bool,
) *GeneratePairedPreviewView {
	target := entry
	if target == nil {
		target = suppressed
	}
	if target == nil || target.LinkedZone.IsRoot() || target.Rule == nil {
		return nil
	}
	if canReadPaired == nil || !canReadPaired(target.LinkedZone, target.LinkedView) {
		return nil
	}
	_, pairedOwner, ok := target.Rule.PairedOwner(qname)
	if !ok {
		return nil
	}
	pairedZone := snap.ZoneForView(target.LinkedZone, target.LinkedView)
	if pairedZone == nil {
		return nil
	}
	pairedSet := snap.LookupGenerate(target.LinkedZone, target.LinkedView)
	// If evaluating an unsaved candidate with linked_pair: true, inject its compiled paired rule transiently.
	if cand != nil && target == cand && !cand.LinkedZone.IsRoot() && cand.Rule != nil {
		if pairedCompiled, err := cand.Rule.CompilePairedRule(cand.LinkedZone); err == nil {
			pairedCand := &store.CompiledGenerateEntry{
				ID:                     cand.ID,
				Priority:               cand.Priority,
				Rule:                   pairedCompiled,
				InheritedPair:          true,
				SourceZone:             cand.SourceZone,
				SourceView:             cand.SourceView,
				LinkedZone:             cand.SourceZone,
				LinkedView:             cand.SourceView,
				OverrideMode:           cand.OverrideMode,
				SuppressPairedOverride: cand.SuppressPairedOverride,
				ExpandInXFR:            cand.ExpandInXFR,
			}
			pairedSet = mergeCandidateGenerateSet(pairedSet, pairedCand)
		}
	}
	pairedType := dns.TypePTR
	if target.Rule.Type() == dns.TypePTR {
		if pairedOwner.IsSubdomainOf(previewIP6Arpa) || target.Rule.Zone().IsSubdomainOf(previewIP6Arpa) {
			pairedType = dns.TypeAAAA
		} else {
			pairedType = dns.TypeA
		}
	}
	sub := evalSingleZonePreview(snap, pairedZone, pairedSet, snap.AutoPTR(target.LinkedZone), pairedOwner, pairedType, nil, nil, false)
	return &GeneratePairedPreviewView{
		Zone:           nameText(target.LinkedZone),
		View:           nonEmptyStrPtr(target.LinkedView),
		QName:          nameText(pairedOwner),
		Type:           sub.Type,
		Source:         sub.Source,
		NoData:         sub.NoData,
		RRsets:         sub.RRsets,
		OverrideActive: sub.OverrideActive,
	}
}

func findZoneNode(z *dns.Zone, name dns.Name) (dns.ZoneName, bool) {
	if z == nil {
		return dns.ZoneName{}, false
	}
	n := z.NumNames()
	lo, hi := 0, n
	target := name.Lower()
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

// previewSuppressedByPairedOverride mirrors internal/server.isSuppressedByPairedOverride (specs/023 §3.2).
func previewSuppressedByPairedOverride(snap store.ServedSnapshot, entry *store.CompiledGenerateEntry, qname dns.Name) bool {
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
		wantIP, compType, ok := parsePreviewReverseHostIP(qname)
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

const (
	previewInAddrSuffix = "\x07in-addr\x04arpa\x00"
	previewIP6Suffix    = "\x03ip6\x04arpa\x00"
)

func parsePreviewReverseHostIP(name dns.Name) (ip []byte, rrtype dns.Type, ok bool) {
	var buf [dns.MaxNameLen]byte
	w := name.Lower().AppendWire(buf[:0])
	if len(w) > len(previewInAddrSuffix) && string(w[len(w)-len(previewInAddrSuffix):]) == previewInAddrSuffix {
		body := w[:len(w)-len(previewInAddrSuffix)]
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
	if len(w) > len(previewIP6Suffix) && string(w[len(w)-len(previewIP6Suffix):]) == previewIP6Suffix {
		body := w[:len(w)-len(previewIP6Suffix)]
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

// AppendGenerateDirectivesBIND appends active own $GENERATE directives for (zone, view) to
// BIND zone file bytes (specs/023 §4.B). Used by HTTP export, MCP export, and CLI zone export.
func AppendGenerateDirectivesBIND(base []byte, rules []store.GenerateRuleView) []byte {
	var directives []string
	for _, gv := range rules {
		if gv.InheritedPair || gv.Rule.Disabled {
			continue
		}
		spec, err := gv.Rule.Spec()
		if err != nil {
			continue
		}
		line := dns.FormatGenerateDirective(spec)
		if gv.Rule.Mode == dns.GenerateModeRange && gv.Rule.Comment != "" {
			line += " ; comment: " + gv.Rule.Comment
		}
		directives = append(directives, line)
	}
	if len(directives) == 0 {
		return base
	}
	var out bytes.Buffer
	out.Write(base)
	if len(base) > 0 && base[len(base)-1] != '\n' {
		out.WriteByte('\n')
	}
	for _, d := range directives {
		out.WriteString(d)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// ImportedGenerateRulesToStore converts parsed BIND $GENERATE directives into store.GenerateRule items.
func ImportedGenerateRulesToStore(imported []dns.ImportedGenerateRule) ([]store.GenerateRule, error) {
	if len(imported) == 0 {
		return nil, nil
	}
	out := make([]store.GenerateRule, 0, len(imported))
	for _, ir := range imported {
		if len(ir.Comment) > maxCommentLen {
			return nil, fmt.Errorf("line %d: $GENERATE comment exceeds maximum length of %d bytes", ir.Line, maxCommentLen)
		}
		sp := ir.Spec
		out = append(out, store.GenerateRule{
			Disabled:               ir.Disabled,
			Comment:                ir.Comment,
			Mode:                   sp.Mode,
			Start:                  sp.Start,
			Stop:                   sp.Stop,
			Step:                   sp.Step,
			LHS:                    sp.LHS,
			TTL:                    sp.TTL,
			ExplicitTTL:            sp.ExplicitTTL,
			Type:                   sp.Type.String(),
			RHS:                    sp.RHS,
			CIDR:                   sp.CIDR,
			Template:               sp.Template,
			Separator:              sp.Separator,
			SuppressPairedOverride: store.BoolPtr(true),
			OverrideMode:           dns.GenerateOverrideRRType,
		})
	}
	return out, nil
}
