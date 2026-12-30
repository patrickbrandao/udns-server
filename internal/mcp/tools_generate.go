package mcp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxMCPGenerateSafeInt  uint64 = 9007199254740991
	maxMCPGeneratePriority int    = 1000000
	minMCPGeneratePriority int    = -1000000
	maxMCPGenerateDirLen   int    = 4096
	maxMCPGenerateRHSLen   int    = 2048
)

func generateRuleToolProperties(includeDryRun, includeIDVersion bool) map[string]any {
	props := map[string]any{
		"directive":                map[string]any{"type": "string", "minLength": 1, "maxLength": maxMCPGenerateDirLen, "description": "Raw BIND $GENERATE directive line (e.g. \"$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.\")."},
		"mode":                     map[string]any{"type": "string", "enum": []string{"range", "cidr"}, "description": "Structured rule mode: range (BIND syntax) or cidr (IPv4/IPv6 prefix)."},
		"priority":                 map[string]any{"type": "integer", "minimum": minMCPGeneratePriority, "maximum": maxMCPGeneratePriority, "description": "Evaluation priority (ascending; default 0)."},
		"disabled":                 map[string]any{"type": "boolean", "description": "Disable synthesis without deleting the rule (default false)."},
		"comment":                  map[string]any{"type": []string{"string", "null"}, "maxLength": maxCommentLen, "description": "Optional operator comment (up to 500 bytes)."},
		"start":                    map[string]any{"type": "integer", "minimum": 0, "maximum": maxMCPGenerateSafeInt, "description": "Range mode: starting iterator value."},
		"stop":                     map[string]any{"type": "integer", "minimum": 0, "maximum": maxMCPGenerateSafeInt, "description": "Range mode: ending iterator value (inclusive)."},
		"step":                     map[string]any{"type": "integer", "minimum": 1, "maximum": maxMCPGenerateSafeInt, "description": "Range mode: iterator step (default 1)."},
		"lhs":                      map[string]any{"type": "string", "minLength": 1, "maxLength": maxNameText, "description": "Range mode: owner name template."},
		"ttl":                      map[string]any{"type": "integer", "minimum": 0, "maximum": dns.MaxTTL, "description": "Record TTL in seconds (default 3600)."},
		"type":                     map[string]any{"type": "string", "description": "DNS record type (e.g. PTR, A, AAAA, CNAME, TXT)."},
		"rhs":                      map[string]any{"type": "string", "minLength": 1, "maxLength": maxMCPGenerateRHSLen, "description": "Range mode: RDATA template."},
		"cidr":                     map[string]any{"type": "string", "description": "CIDR mode: IPv4 or IPv6 CIDR prefix (e.g. 198.51.100.0/22 or 2001:db8:1::/64)."},
		"template":                 map[string]any{"type": "string", "minLength": 1, "maxLength": maxNameText, "description": "CIDR mode: hostname template (e.g. host-{ip-dash}.clients.example.com.)."},
		"separator":                map[string]any{"type": "string", "minLength": 1, "maxLength": 8, "description": "CIDR mode: separator for {ip}/{ip-dash} (default \"-\")."},
		"linked_pair":              map[string]any{"type": "boolean", "description": "Enable bidirectional forward <-> reverse synthesis (requires Editor + manage_generate on both zones)."},
		"linked_zone":              map[string]any{"type": []string{"string", "null"}, "description": "Optional explicit complementary zone name when linked_pair is true (auto-inferred when omitted)."},
		"linked_view":              map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional complementary named view when linked_pair is true."},
		"suppress_paired_override": map[string]any{"type": "boolean", "description": "Suppress synthesized paired record when an explicit override diverges on the other side (default true)."},
		"override_mode":            map[string]any{"type": "string", "enum": []string{"rrtype", "owner"}, "description": "How explicit records suppress $GENERATE on the same owner: rrtype (default) or owner."},
		"expand_in_xfr":            map[string]any{"type": "boolean", "description": "Expand synthetic records in outbound AXFR up to transfer.max_xfr_expand (default false)."},
	}
	if includeDryRun || includeIDVersion {
		props["zone"] = map[string]any{"type": "string", "description": "Complete DNS zone name."}
		props["view"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9][a-z0-9_-]*$", "description": "Optional named view identifier (omit for the default view)."}
	}
	if includeDryRun {
		props["dry_run"] = map[string]any{"type": "boolean", "description": "When true, validate and return first 5 and last 5 synthesized samples on both sides without writing."}
	}
	if includeIDVersion {
		props["id"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[0-9A-Za-z_-]+$", "description": "Identifier of the own $GENERATE rule to update."}
		props["version"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "Version read from list_generate_rules for optimistic concurrency."}
	}
	return props
}

func canMCPReadZoneView(ctx context.Context, caller *auth.Caller, zone dns.Name, view string) bool {
	if caller == nil || zone.IsRoot() {
		return false
	}
	return caller.Check(ctx, auth.Request{Action: auth.ReadRecords, Zone: zone.Lower(), View: view}) == nil
}

func makeMCPCheckLinkedZone(caller *auth.Caller, explicit bool) func(ctx context.Context, linkedZone dns.Name, linkedView string) error {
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

type parsedMCPGenerateRule struct {
	rule       store.GenerateRule
	usedDir    bool
	linkedSpec bool
}

func parseMCPGenerateRuleFields(f *form, zone dns.Name) parsedMCPGenerateRule {
	var out parsedMCPGenerateRule

	var priority int
	if f.has("priority") {
		v := f.fields["priority"]
		var n int
		if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < minMCPGeneratePriority || n > maxMCPGeneratePriority {
			f.fail("priority", "Must be a whole number from %d to %d.", minMCPGeneratePriority, maxMCPGeneratePriority)
		} else {
			priority = n
		}
	}
	disabledPtr := f.optionalBool("disabled")
	disabled := disabledPtr != nil && *disabledPtr

	comment, hasComment := f.optionalText("comment", maxCommentLen)
	if hasComment && len(comment) > maxCommentLen {
		f.fail("comment", "Exceeds %d bytes.", maxCommentLen)
	}

	linkedPairPtr := f.optionalBool("linked_pair")
	linkedPair := linkedPairPtr != nil && *linkedPairPtr

	var linkedZone string
	beforeLZ := len(f.findings)
	if rawLZ, hasLZ := f.optionalText("linked_zone", maxNameText); hasLZ && len(f.findings) == beforeLZ {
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
	var linkedView string
	beforeLV := len(f.findings)
	if rawLV, hasLV := f.optionalText("linked_view", 63); hasLV && len(f.findings) == beforeLV {
		if !store.ValidViewName(rawLV) {
			f.fail("linked_view", "Must be a valid named view identifier.")
		} else {
			linkedView = rawLV
		}
	}
	suppressPaired := true
	if sp := f.optionalBool("suppress_paired_override"); sp != nil {
		suppressPaired = *sp
	}
	overrideMode := dns.GenerateOverrideRRType
	if f.has("override_mode") {
		overrideMode = f.word("override_mode", dns.GenerateOverrideRRType, dns.GenerateOverrideOwner)
	}
	expandPtr := f.optionalBool("expand_in_xfr")
	expandInXFR := expandPtr != nil && *expandPtr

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
		dirText := f.text("directive", maxMCPGenerateDirLen)
		if len(f.findings) == beforeDir && strings.TrimSpace(dirText) == "" {
			f.fail("directive", "Must not be empty.")
		}
		if hasMode {
			if m := f.word("mode", dns.GenerateModeRange, dns.GenerateModeCIDR); m == dns.GenerateModeCIDR {
				f.fail("mode", "Cannot be \"cidr\" when directive is provided.")
			}
		}
		for _, cf := range []struct {
			present bool
			name    string
		}{
			{hasStart, "start"}, {hasStop, "stop"}, {hasStep, "step"},
			{hasLHS, "lhs"}, {hasRHS, "rhs"}, {hasTTL, "ttl"}, {hasType, "type"},
			{hasCIDR, "cidr"}, {hasTemplate, "template"}, {hasSep, "separator"},
		} {
			if cf.present {
				f.fail(cf.name, "Cannot be combined with directive.")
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
		start := readMCPSafeUint64(f, "start", 0, true)
		stop := readMCPSafeUint64(f, "stop", 0, true)
		step := uint64(1)
		if hasStep {
			step = readMCPSafeUint64(f, "step", 1, false)
			if step == 0 {
				f.fail("step", "Must be at least 1.")
			}
		}
		lhs := f.text("lhs", maxNameText)
		if hasLHS && strings.TrimSpace(lhs) == "" {
			f.fail("lhs", "Must not be empty.")
		}
		rhs := f.text("rhs", maxMCPGenerateRHSLen)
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

func readMCPSafeUint64(f *form, name string, fallback uint64, required bool) uint64 {
	if !f.has(name) {
		if required {
			f.fail(name, "Is missing.")
		}
		return fallback
	}
	v := f.fields[name]
	var n uint64
	if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n > maxMCPGenerateSafeInt {
		f.fail(name, "Must be a whole number from 0 to %d.", maxMCPGenerateSafeInt)
		return fallback
	}
	return n
}

func mcpGenerateWriteProblem(err error, usedDirective bool) error {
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

func (s *Server) validateMCPCandidateRule(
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
		for _, zi := range s.Store.ZoneInfos() {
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
				if _, ok := s.Store.ViewInfo(zi.Zone, norm.LinkedView); !ok {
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
	lzi, exists := s.Store.ZoneInfo(store.ZoneKey(linkedZone))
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
		if _, ok := s.Store.ViewInfo(linkedZone, norm.LinkedView); !ok {
			return store.GenerateRule{}, nil, dns.Name{}, fmt.Errorf("linked_view %q on %s: %w: %w", norm.LinkedView, linkedZone, store.ErrNotFound, dns.ErrGenerateLinkedZone)
		}
	}
	if _, err := compiled.CompilePairedRule(linkedZone); err != nil {
		return store.GenerateRule{}, nil, dns.Name{}, err
	}
	norm.LinkedZone = linkedZone.String()
	return norm, compiled, linkedZone, nil
}

func (s *Server) mcpCandidateWarnings(zi store.ZoneInfo, compiled *dns.CompiledGenerateRule, rule store.GenerateRule) []api.GenerateWarningView {
	warns := []api.GenerateWarningView{}
	if rule.Disabled || compiled == nil {
		return warns
	}
	if zi.DNSSEC != store.DNSSECUnsigned && s.Signer != nil {
		if st, err := s.Signer.Status(store.ZoneKey(zi.Zone)); err == nil {
			for _, k := range st.Keys {
				if pub, perr := dnssec.ParsePublicKey(k.DNSKEY); perr == nil && dnssec.IsRSA(pub.Algorithm()) {
					warns = append(warns, api.GenerateWarningView{
						Code:    store.GenerateWarnDNSSECRSA,
						Message: "Zone combines dynamic synthesis ($GENERATE / Auto-PTR) with an RSA DNSSEC key; ECDSAP256SHA256 (13) or ED25519 (15) is recommended for on-the-fly signing performance.",
					})
					break
				}
			}
			if st.Denial == store.DenialNSEC3 {
				warns = append(warns, api.GenerateWarningView{
					Code:    store.GenerateWarnDNSSECNSEC3,
					Message: "Zone is configured with NSEC3 and active dynamic synthesis ($GENERATE / Auto-PTR); on-the-fly RFC 4470 minimally covering NSEC is active while dynamic rules are present.",
				})
			}
		}
	}
	if zi.Transfer != nil && len(zi.Transfer.AllowTransfer) > 0 {
		maxXFR := s.effectiveMaxXFRExpand()
		if maxXFR < 0 {
			maxXFR = 0
		}
		count, exact := compiled.RangeCount()
		switch {
		case rule.ExpandInXFR && (!exact || count > uint64(maxXFR)):
			warns = append(warns, api.GenerateWarningView{
				Code:    store.GenerateWarnXFRLimit,
				Message: fmt.Sprintf("$GENERATE rule has expand_in_xfr enabled, but its range exceeds the AXFR expansion limit (%d records).", maxXFR),
			})
		case !rule.ExpandInXFR:
			warns = append(warns, api.GenerateWarningView{
				Code:    store.GenerateWarnXFRNotExpanded,
				Message: "Zone has allow_transfer enabled, but this $GENERATE rule is not expanded in AXFR/IXFR transfers (expand_in_xfr is false).",
			})
		}
	}
	return warns
}

// --- 5 F21 MCP Tools ---

func (s *Server) toolListGenerateRules(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, _, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, View: rawView}); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	rules, err := s.Store.ListGenerateRules(r, zone, rawView)
	if err != nil {
		return nil, err
	}
	canRead := func(z dns.Name, v string) bool {
		return canMCPReadZoneView(r, r.caller, z, v)
	}
	items := make([]api.GenerateRuleResponse, 0, len(rules))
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
		items = append(items, api.FormatGenerateRuleView(gv, canSrc, canTarget))
	}
	rawWarns := s.Store.GenerateWarnings(zone, rawView, s.effectiveMaxXFRExpand())
	warns := api.SanitizeGenerateWarnings(rawWarns, rules, canRead)
	if warns == nil {
		warns = []api.GenerateWarningView{}
	}
	return api.GenerateRuleListResponse{Items: items, Warnings: warns}, nil
}

func (s *Server) toolCreateGenerateRule(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr

	zone, _, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	parsed := parseMCPGenerateRuleFields(f, zone)
	if err := f.done(); err != nil {
		return nil, err
	}

	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: zone, View: rawView},
		{Action: auth.ManageGenerate, Zone: zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if !dryRun {
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}

	checkLinked := makeMCPCheckLinkedZone(r.caller, parsed.linkedSpec)

	if dryRun {
		by := r.caller.Edit()
		impRes, err := s.Store.CommitZoneImportWithGenerate(r, store.ZoneImportWithGenerateRequest{
			Author:          by.Author,
			Source:          by.Source,
			Zone:            zone,
			View:            rawView,
			DryRun:          true,
			GenerateRules:   []store.GenerateRule{parsed.rule},
			Allowed:         allowed,
			CheckLinkedZone: checkLinked,
		})
		if err != nil {
			return nil, mcpGenerateWriteProblem(err, parsed.usedDir)
		}
		if len(impRes.Problems) > 0 {
			return nil, r.refusal(zone, rawView, impRes.Problems, false, 1)
		}
		norm, compiled, lz, err := s.validateMCPCandidateRule(r, zone, rawView, parsed.rule, checkLinked)
		if err != nil {
			return nil, mcpGenerateWriteProblem(err, parsed.usedDir)
		}
		samples, pairedSamples := api.BuildGenerateSamples(compiled, lz)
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
		return api.GenerateRuleCreateResponse{
			DryRun:        true,
			Rule:          api.FormatGenerateRuleView(gv, true, true),
			Samples:       samples,
			PairedSamples: pairedSamples,
			Warnings:      s.mcpCandidateWarnings(zi, compiled, norm),
		}, nil
	}

	by := r.caller.Edit()
	gv, _, err := s.Store.CreateGenerateRule(r, zone, rawView, parsed.rule, store.GenerateWriteMeta{
		Author:          by.Author,
		Source:          by.Source,
		Allowed:         allowed,
		CheckLinkedZone: checkLinked,
	})
	if err != nil {
		return nil, mcpGenerateWriteProblem(err, parsed.usedDir)
	}

	var samples, pairedSamples []api.GenerateSampleView
	if spec, serr := gv.Rule.Spec(); serr == nil {
		if compiled, cerr := dns.CompileGenerateRule(zone, spec); cerr == nil {
			var lz dns.Name
			if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
				if n, nerr := dns.ParseName(gv.Rule.LinkedZone); nerr == nil && !n.IsRoot() {
					lz = n.Lower()
				}
			}
			samples, pairedSamples = api.BuildGenerateSamples(compiled, lz)
		}
	}
	if samples == nil {
		samples = []api.GenerateSampleView{}
	}
	if pairedSamples == nil {
		pairedSamples = []api.GenerateSampleView{}
	}
	canRead := func(z dns.Name, v string) bool {
		return canMCPReadZoneView(r, r.caller, z, v)
	}
	rawWarns := s.Store.GenerateWarnings(zone, rawView, s.effectiveMaxXFRExpand())
	var warns []api.GenerateWarningView
	if len(rawWarns) > 0 {
		rules, lerr := s.Store.ListGenerateRules(r, zone, rawView)
		if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
			return nil, lerr
		}
		warns = api.SanitizeGenerateWarnings(rawWarns, rules, canRead)
	}
	if warns == nil {
		warns = []api.GenerateWarningView{}
	}
	target := nameText(zone)
	if rawView != "" {
		target += "/" + rawView
	}
	s.security(r, ulog.LevelInfo, "$GENERATE rule created via MCP",
		ulog.String("zone", nameText(zone)),
		ulog.String("view", rawView),
		ulog.String("rule_id", gv.Rule.ID),
		ulog.String("mode", gv.Rule.Mode),
		ulog.String("type", gv.Rule.Type),
	)
	s.audit(r, "generate.create", target, fmt.Sprintf("id=%s mode=%s type=%s linked_pair=%t", gv.Rule.ID, gv.Rule.Mode, gv.Rule.Type, gv.Rule.LinkedPair))
	return api.GenerateRuleCreateResponse{
		DryRun:        false,
		Rule:          api.FormatGenerateRuleView(gv, true, true),
		Samples:       samples,
		PairedSamples: pairedSamples,
		Warnings:      warns,
	}, nil
}

func isMCPGenerateRuleID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) toolUpdateGenerateRule(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	id := f.text("id", 64)
	rawVersion, hasVersion := f.optionalText("version", 64)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}

	zone, _, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	parsed := parseMCPGenerateRuleFields(f, zone)
	if err := f.done(); err != nil {
		return nil, err
	}
	if !hasVersion || rawVersion == "" {
		return nil, newProblem("version_required", "Send the version that you read from list_generate_rules.")
	}
	if !isVersion(rawVersion) {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
	}
	if !isMCPGenerateRuleID(id) {
		return nil, notFound()
	}

	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: zone, View: rawView},
		{Action: auth.ManageGenerate, Zone: zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	by := r.caller.Edit()
	gv, _, err := s.Store.UpdateGenerateRule(r, zone, rawView, id, parsed.rule, versionOf(rawVersion), store.GenerateWriteMeta{
		Author:          by.Author,
		Source:          by.Source,
		Allowed:         allowed,
		CheckLinkedZone: makeMCPCheckLinkedZone(r.caller, parsed.linkedSpec),
	})
	if err != nil {
		if _, isConflict := errors.AsType[*store.ConflictError](err); isConflict {
			return nil, s.mcpGenerateRuleConflict(r, zone, rawView, id)
		}
		return nil, mcpGenerateWriteProblem(err, parsed.usedDir)
	}
	target := nameText(zone)
	if rawView != "" {
		target += "/" + rawView
	}
	s.security(r, ulog.LevelInfo, "$GENERATE rule updated via MCP",
		ulog.String("zone", nameText(zone)),
		ulog.String("view", rawView),
		ulog.String("rule_id", gv.Rule.ID),
	)
	s.audit(r, "generate.update", target, fmt.Sprintf("id=%s mode=%s type=%s linked_pair=%t", gv.Rule.ID, gv.Rule.Mode, gv.Rule.Type, gv.Rule.LinkedPair))
	return api.FormatGenerateRuleView(gv, true, true), nil
}

func (s *Server) toolDeleteGenerateRule(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	id := f.text("id", 64)
	confirmZone, hasConfirm := f.optionalText("confirm_zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}
	beforeVer := len(f.findings)
	rawVer, hasVer := f.optionalText("version", 64)
	if hasVer && len(f.findings) == beforeVer && !isVersion(rawVer) {
		f.fail("version", "Must be a version, as it was read.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	zone, _, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	reqs := []auth.Request{
		{Action: auth.EditRecords, Zone: zone, View: rawView},
		{Action: auth.ManageGenerate, Zone: zone},
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, reqs...)
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	confirm, cerr := dns.ParseName(confirmZone)
	if !hasConfirm || confirmZone == "" || cerr != nil || confirm.IsRoot() || !confirm.Equal(zone) {
		return nil, invalid("invalid_request", fieldFinding("confirm_zone", "Must match the exact zone name to confirm deletion."))
	}
	if !isMCPGenerateRuleID(id) {
		return nil, notFound()
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	var ifMatch store.Version
	if hasVer {
		ifMatch = versionOf(rawVer)
	}
	by := r.caller.Edit()
	_, err = s.Store.DeleteGenerateRule(r, zone, rawView, id, store.GenerateWriteMeta{
		Author:  by.Author,
		Source:  by.Source,
		IfMatch: ifMatch,
		Allowed: allowed,
	})
	if err != nil {
		if _, isConflict := errors.AsType[*store.ConflictError](err); isConflict {
			return nil, s.mcpGenerateRuleConflict(r, zone, rawView, id)
		}
		return nil, mcpGenerateWriteProblem(err, false)
	}
	target := nameText(zone)
	if rawView != "" {
		target += "/" + rawView
	}
	s.security(r, ulog.LevelInfo, "$GENERATE rule deleted via MCP",
		ulog.String("zone", nameText(zone)),
		ulog.String("view", rawView),
		ulog.String("rule_id", id),
	)
	s.audit(r, "generate.delete", target, "id="+id)
	return map[string]any{"deleted": true, "zone": nameText(zone), "id": id}, nil
}

func (s *Server) mcpGenerateRuleConflict(r *request, zone dns.Name, view, id string) error {
	gv, err := s.Store.GetGenerateRule(r, zone, view, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return conflict("generate rule", nil)
		}
		return err
	}
	canTarget := true
	if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
		if n, perr := dns.ParseName(gv.Rule.LinkedZone); perr == nil && !n.IsRoot() {
			canTarget = canMCPReadZoneView(r, r.caller, n.Lower(), gv.Rule.LinkedView)
		} else {
			canTarget = false
		}
	}
	return conflict("generate rule", api.FormatGenerateRuleView(gv, true, canTarget))
}

func (s *Server) toolPreviewGenerateRule(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}
	qnameText, hasQName := f.optionalText("qname", maxNameText)
	if hasQName {
		qnameText = strings.TrimSpace(qnameText)
		if qnameText == "" {
			f.fail("qname", "Must not be empty.")
		}
	}
	beforeIP := len(f.findings)
	ipText, hasIP := f.optionalText("ip", 64)
	if hasIP && len(f.findings) == beforeIP {
		addr, perr := netip.ParseAddr(strings.TrimSpace(ipText))
		if perr != nil || !addr.IsValid() || addr.Zone() != "" {
			f.fail("ip", "Must be a valid IPv4 or IPv6 address.")
		} else {
			ipText = addr.Unmap().String()
		}
	}
	beforeTyp := len(f.findings)
	typeText, hasTyp := f.optionalText("type", 16)
	if hasTyp && len(f.findings) == beforeTyp {
		if _, perr := dns.ParseType(strings.TrimSpace(typeText)); perr != nil {
			f.fail("type", "Must be a valid DNS record type.")
		} else {
			typeText = strings.ToUpper(strings.TrimSpace(typeText))
		}
	}

	zone, _, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	var hasCand bool
	var parsedCand parsedMCPGenerateRule
	if f.has("candidate") {
		rawCand := f.fields["candidate"]
		if rawCand.Kind() != '{' {
			f.fail("candidate", "Must be a JSON object.")
		} else if fields, oerr := readJSONObject(rawCand, maxObjectFields, false); oerr != nil {
			f.fail("candidate", "Must be a valid JSON object.")
		} else {
			hasCand = true
			sub := &form{what: "candidate", fields: fields, known: map[string]bool{}}
			parsedCand = parseMCPGenerateRuleFields(sub, zone)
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
		return nil, err
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, View: rawView}); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}

	canRead := func(z dns.Name, v string) bool {
		return canMCPReadZoneView(r, r.caller, z, v)
	}

	var candEntry *store.CompiledGenerateEntry
	var candSamples, candPairedSamples []api.GenerateSampleView
	var candWarnings []api.GenerateWarningView
	var candCount *uint64
	var candExact *bool
	if hasCand {
		checkReadLinked := func(ctx context.Context, lz dns.Name, lv string) error {
			if !canMCPReadZoneView(ctx, r.caller, lz, lv) {
				return store.ErrNotFound
			}
			return nil
		}
		norm, compiled, lz, cerr := s.validateMCPCandidateRule(r, zone, rawView, parsedCand.rule, checkReadLinked)
		if cerr != nil {
			return nil, mcpGenerateWriteProblem(cerr, parsedCand.usedDir)
		}
		candSamples, candPairedSamples = api.BuildGenerateSamples(compiled, lz)
		candWarnings = s.mcpCandidateWarnings(zi, compiled, norm)
		rawCount, rawExact := compiled.RangeCount()
		if !rawExact || rawCount > maxMCPGenerateSafeInt {
			rawCount = maxMCPGenerateSafeInt
			rawExact = false
		}
		candCount, candExact = &rawCount, &rawExact
		if !norm.Disabled {
			candEntry = &store.CompiledGenerateEntry{
				ID:                     "preview",
				Priority:               norm.Priority,
				Rule:                   compiled,
				InheritedPair:          false,
				SourceZone:             zone,
				SourceView:             rawView,
				LinkedZone:             lz,
				LinkedView:             norm.LinkedView,
				OverrideMode:           norm.EffectiveOverrideMode(),
				SuppressPairedOverride: norm.EffectiveSuppressPairedOverride(),
				ExpandInXFR:            norm.ExpandInXFR,
			}
		}
	}

	res, perr := api.EvaluateGeneratePreview(s.Store.ServedSnapshot(), api.GeneratePreviewParams{
		Zone:          zone,
		View:          rawView,
		QName:         qnameText,
		IP:            ipText,
		Type:          typeText,
		Candidate:     candEntry,
		CanReadPaired: canRead,
	})
	if perr != nil {
		return nil, invalid("invalid_request", finding{Detail: cut(perr.Error())})
	}
	if hasCand {
		res.CandidateRangeCount = candCount
		res.CandidateRangeExact = candExact
		res.CandidateSamples = candSamples
		res.CandidatePairedSamples = candPairedSamples
		res.CandidateWarnings = candWarnings
	}
	return res, nil
}
