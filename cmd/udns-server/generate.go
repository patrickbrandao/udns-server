package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Local IPC and JSON output structures for udns-server zone generate list|add|delete|preview.

type zoneGenerateListRequest struct {
	Zone string `json:"zone"`
	View string `json:"view,omitempty"`
}

type zoneGenerateListResult struct {
	Zone     string                     `json:"zone,omitempty"`
	View     string                     `json:"view,omitempty"`
	Items    []api.GenerateRuleResponse `json:"items"`
	Warnings []api.GenerateWarningView  `json:"warnings,omitempty"`
	Error    string                     `json:"error,omitempty"`
}

type zoneGenerateRuleSpec struct {
	Directive              string `json:"directive,omitempty"`
	Mode                   string `json:"mode,omitempty"`
	Start                  uint64 `json:"start,omitempty"`
	HasStart               bool   `json:"has_start,omitempty"`
	Stop                   uint64 `json:"stop,omitempty"`
	HasStop                bool   `json:"has_stop,omitempty"`
	Step                   uint64 `json:"step,omitempty"`
	HasStep                bool   `json:"has_step,omitempty"`
	LHS                    string `json:"lhs,omitempty"`
	TTL                    uint32 `json:"ttl,omitempty"`
	HasTTL                 bool   `json:"has_ttl,omitempty"`
	Type                   string `json:"type,omitempty"`
	RHS                    string `json:"rhs,omitempty"`
	CIDR                   string `json:"cidr,omitempty"`
	Template               string `json:"template,omitempty"`
	Separator              string `json:"separator,omitempty"`
	Priority               int    `json:"priority,omitempty"`
	Disabled               bool   `json:"disabled,omitempty"`
	Comment                string `json:"comment,omitempty"`
	LinkedPair             bool   `json:"linked_pair,omitempty"`
	LinkedZone             string `json:"linked_zone,omitempty"`
	LinkedView             string `json:"linked_view,omitempty"`
	SuppressPairedOverride bool   `json:"suppress_paired_override"`
	OverrideMode           string `json:"override_mode,omitempty"`
	ExpandInXFR            bool   `json:"expand_in_xfr,omitempty"`
}

type zoneGenerateAddRequest struct {
	Zone   string               `json:"zone"`
	View   string               `json:"view,omitempty"`
	DryRun bool                 `json:"dry_run,omitempty"`
	Rule   zoneGenerateRuleSpec `json:"rule"`
}

type zoneGenerateAddResult struct {
	DryRun        bool                      `json:"dry_run"`
	Rule          *api.GenerateRuleResponse `json:"rule,omitempty"`
	Samples       []api.GenerateSampleView  `json:"samples,omitempty"`
	PairedSamples []api.GenerateSampleView  `json:"paired_samples,omitempty"`
	Warnings      []api.GenerateWarningView `json:"warnings,omitempty"`
	Error         string                    `json:"error,omitempty"`
}

type zoneGenerateDeleteRequest struct {
	Zone string `json:"zone"`
	View string `json:"view,omitempty"`
	ID   string `json:"id"`
}

type zoneGenerateDeleteResult struct {
	Zone    string `json:"zone,omitempty"`
	View    string `json:"view,omitempty"`
	ID      string `json:"id,omitempty"`
	Deleted bool   `json:"deleted"`
	Error   string `json:"error,omitempty"`
}

type zoneGeneratePreviewRequest struct {
	Zone      string                `json:"zone"`
	View      string                `json:"view,omitempty"`
	QName     string                `json:"qname,omitempty"`
	IP        string                `json:"ip,omitempty"`
	Type      string                `json:"type,omitempty"`
	Candidate *zoneGenerateRuleSpec `json:"candidate,omitempty"`
}

type zoneGeneratePreviewResult struct {
	Zone    string                       `json:"zone,omitempty"`
	View    string                       `json:"view,omitempty"`
	Preview *api.GeneratePreviewResponse `json:"preview,omitempty"`
	Error   string                       `json:"error,omitempty"`
}

var zoneGenerateSubcommands = []command{
	{name: "list", summary: "list own and inherited $GENERATE rules of a zone or view", run: runZoneGenerateList},
	{name: "add", summary: "add or dry-run a dynamic $GENERATE rule (structured or BIND directive)", run: runZoneGenerateAdd},
	{name: "delete", summary: "delete an own $GENERATE rule by ID", run: runZoneGenerateDelete},
	{name: "preview", summary: "simulate DNS lookup precedence and pairing for a qname or IP", run: runZoneGeneratePreview},
}

func runZoneGenerate(sys *system, args []string) int {
	if len(args) == 0 {
		printf(sys.stderr, "%s zone generate: missing subcommand\n", programName)
		writeZoneGenerateUsage(sys.stderr)
		return exitUsage
	}
	if isHelp(args[0]) {
		writeZoneGenerateUsage(sys.stdout)
		return exitOK
	}
	sc, ok := findCommand(zoneGenerateSubcommands, args[0])
	if !ok {
		printf(sys.stderr, "%s zone generate: unknown subcommand %q\n", programName, args[0])
		writeZoneGenerateUsage(sys.stderr)
		return exitUsage
	}
	return sc.run(sys, args[1:])
}

func writeZoneGenerateUsage(w io.Writer) {
	printf(w, "Usage: %s zone generate <subcommand> [options]\n\nSubcommands:\n", programName)
	for _, sc := range zoneGenerateSubcommands {
		printf(w, "  %-10s %s\n", sc.name, sc.summary)
	}
	printf(w, "\nRun '%s zone generate <subcommand> -h' for subcommand options.\n", programName)
}

func parseCLIPrimaryZoneView(db database, rawZone, rawView string) (dns.Name, string, store.ZoneInfo, string) {
	zn, err := dns.ParseName(strings.TrimSpace(rawZone))
	if err != nil || zn.IsRoot() {
		return dns.Name{}, "", store.ZoneInfo{}, fmt.Sprintf("invalid zone name %q", rawZone)
	}
	zn = zn.Lower()
	zoneText := strings.TrimSuffix(zn.String(), ".")
	zi, ok := db.ZoneInfo(store.ZoneKey(zn))
	if !ok {
		return dns.Name{}, "", store.ZoneInfo{}, fmt.Sprintf("zone %q not found", zoneText)
	}
	if kind := store.NormalizeZoneKind(zi.Kind); kind != store.ZoneKindPrimary {
		return dns.Name{}, "", store.ZoneInfo{}, fmt.Sprintf("zone %q is a %s zone and does not support $GENERATE rules", zoneText, kind)
	}
	view := strings.TrimSpace(rawView)
	if view != "" {
		if !store.ValidViewName(view) {
			return dns.Name{}, "", store.ZoneInfo{}, fmt.Sprintf("invalid view name %q", view)
		}
		if _, vok := db.ViewInfo(zn, view); !vok {
			return dns.Name{}, "", store.ZoneInfo{}, fmt.Sprintf("view %q not found in zone %q", view, zoneText)
		}
	}
	return zn, view, zi, ""
}

func buildCLIStoreGenerateRule(zone dns.Name, spec zoneGenerateRuleSpec) (store.GenerateRule, error) {
	overrideMode := strings.ToLower(strings.TrimSpace(spec.OverrideMode))
	if overrideMode == "" {
		overrideMode = dns.GenerateOverrideRRType
	}
	if overrideMode != dns.GenerateOverrideRRType && overrideMode != dns.GenerateOverrideOwner {
		return store.GenerateRule{}, fmt.Errorf("invalid override mode %q (use rrtype or owner)", spec.OverrideMode)
	}

	var linkedZone string
	if strings.TrimSpace(spec.LinkedZone) != "" {
		lz, err := dns.ParseName(strings.TrimSpace(spec.LinkedZone))
		if err != nil || lz.IsRoot() {
			return store.GenerateRule{}, fmt.Errorf("invalid --linked-zone %q", spec.LinkedZone)
		}
		linkedZone = lz.Lower().String()
	}
	linkedView := strings.TrimSpace(spec.LinkedView)
	if linkedView != "" && !store.ValidViewName(linkedView) {
		return store.GenerateRule{}, fmt.Errorf("invalid --linked-view %q", spec.LinkedView)
	}

	if strings.TrimSpace(spec.Directive) != "" {
		if spec.HasStart || spec.HasStop || spec.HasStep || spec.HasTTL ||
			spec.LHS != "" || spec.RHS != "" || spec.Type != "" ||
			spec.CIDR != "" || spec.Template != "" || spec.Separator != "" {
			return store.GenerateRule{}, errors.New("--directive cannot be combined with structured rule flags (--start, --stop, --step, --lhs, --rhs, --ttl, --type, --cidr, --template, --separator)")
		}
		if spec.Mode != "" && strings.ToLower(strings.TrimSpace(spec.Mode)) != dns.GenerateModeRange {
			return store.GenerateRule{}, errors.New("--mode cannot be \"cidr\" when --directive is specified")
		}
		parsed, err := dns.ParseGenerateDirective(spec.Directive, zone, dns.DefaultGenerateTTL)
		if err != nil {
			return store.GenerateRule{}, err
		}
		return store.GenerateRule{
			Priority:               spec.Priority,
			Disabled:               spec.Disabled,
			Comment:                spec.Comment,
			Mode:                   parsed.Mode,
			Start:                  parsed.Start,
			Stop:                   parsed.Stop,
			Step:                   parsed.Step,
			LHS:                    parsed.LHS,
			TTL:                    parsed.TTL,
			ExplicitTTL:            parsed.ExplicitTTL,
			Type:                   parsed.Type.String(),
			RHS:                    parsed.RHS,
			LinkedPair:             spec.LinkedPair,
			LinkedZone:             linkedZone,
			LinkedView:             linkedView,
			SuppressPairedOverride: store.BoolPtr(spec.SuppressPairedOverride),
			OverrideMode:           overrideMode,
			ExpandInXFR:            spec.ExpandInXFR,
		}, nil
	}

	mode := strings.ToLower(strings.TrimSpace(spec.Mode))
	if mode == "" {
		if spec.CIDR != "" || spec.Template != "" || spec.Separator != "" {
			mode = dns.GenerateModeCIDR
		} else {
			mode = dns.GenerateModeRange
		}
	}
	if mode != dns.GenerateModeRange && mode != dns.GenerateModeCIDR {
		return store.GenerateRule{}, fmt.Errorf("invalid --mode %q (use range or cidr)", spec.Mode)
	}

	ttl := dns.DefaultGenerateTTL
	if spec.HasTTL {
		ttl = spec.TTL
	}

	typText := strings.ToUpper(strings.TrimSpace(spec.Type))
	if typText == "" {
		if mode == dns.GenerateModeCIDR {
			return store.GenerateRule{}, errors.New("--type is required (A, AAAA, or PTR)")
		}
		return store.GenerateRule{}, errors.New("either --directive or structured flags (--mode, --type, --start/--stop/--lhs/--rhs or --cidr/--template) are required")
	}
	if _, err := dns.ParseType(typText); err != nil {
		return store.GenerateRule{}, fmt.Errorf("invalid record type %q", spec.Type)
	}

	r := store.GenerateRule{
		Priority:               spec.Priority,
		Disabled:               spec.Disabled,
		Comment:                spec.Comment,
		Mode:                   mode,
		TTL:                    ttl,
		ExplicitTTL:            spec.HasTTL,
		Type:                   typText,
		LinkedPair:             spec.LinkedPair,
		LinkedZone:             linkedZone,
		LinkedView:             linkedView,
		SuppressPairedOverride: store.BoolPtr(spec.SuppressPairedOverride),
		OverrideMode:           overrideMode,
		ExpandInXFR:            spec.ExpandInXFR,
	}
	if mode == dns.GenerateModeRange {
		if spec.CIDR != "" || spec.Template != "" || spec.Separator != "" {
			return store.GenerateRule{}, errors.New("--cidr, --template and --separator only apply when --mode is cidr")
		}
		if !spec.HasStart || !spec.HasStop {
			return store.GenerateRule{}, errors.New("range mode requires --start and --stop")
		}
		if strings.TrimSpace(spec.LHS) == "" || strings.TrimSpace(spec.RHS) == "" {
			return store.GenerateRule{}, errors.New("range mode requires --lhs and --rhs")
		}
		step := uint64(1)
		if spec.HasStep {
			if spec.Step == 0 {
				return store.GenerateRule{}, errors.New("--step must be at least 1")
			}
			step = spec.Step
		}
		r.Start = spec.Start
		r.Stop = spec.Stop
		r.Step = step
		r.LHS = spec.LHS
		r.RHS = spec.RHS
		return r, nil
	}

	if spec.HasStart || spec.HasStop || spec.HasStep || spec.LHS != "" || spec.RHS != "" {
		return store.GenerateRule{}, errors.New("--start, --stop, --step, --lhs and --rhs only apply when --mode is range")
	}
	if strings.TrimSpace(spec.CIDR) == "" || strings.TrimSpace(spec.Template) == "" {
		return store.GenerateRule{}, errors.New("cidr mode requires --cidr and --template")
	}
	sep := spec.Separator
	if sep == "" {
		sep = "-"
	}
	r.CIDR = strings.TrimSpace(spec.CIDR)
	r.Template = strings.TrimSpace(spec.Template)
	r.Separator = sep
	return r, nil
}

func inferCLILinkedZone(db database, zone dns.Name, compiled *dns.CompiledGenerateRule, linkedZoneText, linkedView string) (dns.Name, error) {
	if linkedZoneText != "" {
		lz, err := dns.ParseName(linkedZoneText)
		if err != nil || lz.IsRoot() {
			return dns.Name{}, fmt.Errorf("invalid linked zone %q", linkedZoneText)
		}
		return lz.Lower(), nil
	}
	var candidates []dns.Name
	for _, zi := range db.ZoneInfos() {
		if zi.Zone.Equal(zone) || store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary || zi.Disabled {
			continue
		}
		if linkedView != "" {
			if _, ok := db.ViewInfo(zi.Zone, linkedView); !ok {
				continue
			}
		}
		candidates = append(candidates, zi.Zone)
	}
	inferred, ok := compiled.InferLinkedZone(candidates)
	if !ok {
		return dns.Name{}, fmt.Errorf("could not infer complementary primary zone for --linked-pair: %w", dns.ErrGenerateLinkedZone)
	}
	return inferred.Lower(), nil
}

func listZoneGenerateLocal(ctx context.Context, db database, maxXFRExpand int, req zoneGenerateListRequest) zoneGenerateListResult {
	zn, view, _, errMsg := parseCLIPrimaryZoneView(db, req.Zone, req.View)
	if errMsg != "" {
		return zoneGenerateListResult{Zone: req.Zone, View: req.View, Items: []api.GenerateRuleResponse{}, Error: errMsg}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")
	rules, err := db.ListGenerateRules(ctx, zn, view)
	if err != nil {
		return zoneGenerateListResult{Zone: zoneText, View: view, Items: []api.GenerateRuleResponse{}, Error: err.Error()}
	}
	items := make([]api.GenerateRuleResponse, 0, len(rules))
	for _, rv := range rules {
		items = append(items, api.FormatGenerateRuleView(rv, true, true))
	}
	warns := api.SanitizeGenerateWarnings(db.GenerateWarnings(zn, view, maxXFRExpand), rules, func(dns.Name, string) bool { return true })
	return zoneGenerateListResult{
		Zone:     zoneText,
		View:     view,
		Items:    items,
		Warnings: warns,
	}
}

func addZoneGenerateLocal(ctx context.Context, db database, logger *ulog.Logger, maxXFRExpand int, req zoneGenerateAddRequest) zoneGenerateAddResult {
	zn, view, _, errMsg := parseCLIPrimaryZoneView(db, req.Zone, req.View)
	if errMsg != "" {
		return zoneGenerateAddResult{DryRun: req.DryRun, Error: errMsg}
	}
	rule, err := buildCLIStoreGenerateRule(zn, req.Rule)
	if err != nil {
		return zoneGenerateAddResult{DryRun: req.DryRun, Error: err.Error()}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")

	if req.DryRun {
		if _, err := db.CommitZoneImportWithGenerate(ctx, store.ZoneImportWithGenerateRequest{
			Author:        localOperator,
			Source:        store.SourceCLI,
			Zone:          zn,
			View:          view,
			DryRun:        true,
			GenerateRules: []store.GenerateRule{rule},
		}); err != nil {
			return zoneGenerateAddResult{DryRun: true, Error: err.Error()}
		}
		spec, serr := rule.Spec()
		if serr != nil {
			return zoneGenerateAddResult{DryRun: true, Error: serr.Error()}
		}
		compiled, cerr := dns.CompileGenerateRule(zn, spec)
		if cerr != nil {
			return zoneGenerateAddResult{DryRun: true, Error: cerr.Error()}
		}
		var linkedZone dns.Name
		if rule.LinkedPair {
			lz, lerr := inferCLILinkedZone(db, zn, compiled, rule.LinkedZone, rule.LinkedView)
			if lerr != nil {
				return zoneGenerateAddResult{DryRun: true, Error: lerr.Error()}
			}
			linkedZone = lz
			rule.LinkedZone = lz.String()
		}
		rule.ID = "preview"
		rule.Zone = zn.String()
		rule.View = view
		count, exact := compiled.RangeCount()
		status := store.GenerateStatusActive
		if rule.Disabled {
			status = store.GenerateStatusDisabled
		}
		gv := store.GenerateRuleView{
			Rule:       rule,
			Status:     status,
			RangeCount: count,
			RangeExact: exact,
		}
		samples, pairedSamples := api.BuildGenerateSamples(compiled, linkedZone)
		formatted := api.FormatGenerateRuleView(gv, true, true)
		return zoneGenerateAddResult{
			DryRun:        true,
			Rule:          &formatted,
			Samples:       samples,
			PairedSamples: pairedSamples,
		}
	}

	gv, _, err := db.CreateGenerateRule(ctx, zn, view, rule, store.GenerateWriteMeta{
		Author: localOperator,
		Source: store.SourceCLI,
	})
	if err != nil {
		return zoneGenerateAddResult{DryRun: false, Error: err.Error()}
	}
	var samples, pairedSamples []api.GenerateSampleView
	if spec, serr := gv.Rule.Spec(); serr == nil {
		if compiled, cerr := dns.CompileGenerateRule(zn, spec); cerr == nil {
			var linkedZone dns.Name
			if gv.Rule.LinkedPair && gv.Rule.LinkedZone != "" {
				if lz, lerr := dns.ParseName(gv.Rule.LinkedZone); lerr == nil && !lz.IsRoot() {
					linkedZone = lz.Lower()
				}
			}
			samples, pairedSamples = api.BuildGenerateSamples(compiled, linkedZone)
		}
	}
	rawWarns := db.GenerateWarnings(zn, view, maxXFRExpand)
	var warns []api.GenerateWarningView
	if len(rawWarns) > 0 {
		rules, lerr := db.ListGenerateRules(ctx, zn, view)
		if lerr != nil {
			rules = nil
		}
		warns = api.SanitizeGenerateWarnings(rawWarns, rules, func(dns.Name, string) bool { return true })
	}
	formatted := api.FormatGenerateRuleView(gv, true, true)

	target := zoneText
	if view != "" {
		target += "/" + view
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "generate.create",
		Target: target,
		Detail: fmt.Sprintf("id=%s mode=%s type=%s linked_pair=%t", gv.Rule.ID, gv.Rule.Mode, gv.Rule.Type, gv.Rule.LinkedPair),
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "$GENERATE rule created by local operator",
			ulog.String("zone", zoneText), ulog.String("view", view), ulog.String("rule_id", gv.Rule.ID))
	}
	return zoneGenerateAddResult{
		DryRun:        false,
		Rule:          &formatted,
		Samples:       samples,
		PairedSamples: pairedSamples,
		Warnings:      warns,
	}
}

func deleteZoneGenerateLocal(ctx context.Context, db database, logger *ulog.Logger, req zoneGenerateDeleteRequest) zoneGenerateDeleteResult {
	zn, view, _, errMsg := parseCLIPrimaryZoneView(db, req.Zone, req.View)
	if errMsg != "" {
		return zoneGenerateDeleteResult{Zone: req.Zone, View: req.View, ID: req.ID, Error: errMsg}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")
	id := strings.TrimSpace(req.ID)
	if id == "" {
		return zoneGenerateDeleteResult{Zone: zoneText, View: view, Error: "rule ID is required"}
	}
	if _, err := db.DeleteGenerateRule(ctx, zn, view, id, store.GenerateWriteMeta{
		Author: localOperator,
		Source: store.SourceCLI,
	}); err != nil {
		return zoneGenerateDeleteResult{Zone: zoneText, View: view, ID: id, Error: err.Error()}
	}
	target := zoneText
	if view != "" {
		target += "/" + view
	}
	_, _ = db.RecordAudit(ctx, store.AuditEntry{
		Origin: string(store.SourceCLI),
		Action: "generate.delete",
		Target: target,
		Detail: "id=" + id,
	})
	if logger != nil {
		logger.Security(ulog.LevelInfo, "$GENERATE rule deleted by local operator",
			ulog.String("zone", zoneText), ulog.String("view", view), ulog.String("rule_id", id))
	}
	return zoneGenerateDeleteResult{Zone: zoneText, View: view, ID: id, Deleted: true}
}

func previewZoneGenerateLocal(db database, req zoneGeneratePreviewRequest) zoneGeneratePreviewResult {
	zn, view, _, errMsg := parseCLIPrimaryZoneView(db, req.Zone, req.View)
	if errMsg != "" {
		return zoneGeneratePreviewResult{Zone: req.Zone, View: req.View, Error: errMsg}
	}
	zoneText := strings.TrimSuffix(zn.String(), ".")

	var candEntry *store.CompiledGenerateEntry
	var candSamples, candPairedSamples []api.GenerateSampleView
	var candRangeCount *uint64
	var candRangeExact *bool
	if req.Candidate != nil {
		rule, err := buildCLIStoreGenerateRule(zn, *req.Candidate)
		if err != nil {
			return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: err.Error()}
		}
		spec, serr := rule.Spec()
		if serr != nil {
			return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: serr.Error()}
		}
		compiled, cerr := dns.CompileGenerateRule(zn, spec)
		if cerr != nil {
			return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: cerr.Error()}
		}
		var linkedZone dns.Name
		if rule.LinkedPair {
			lz, lerr := inferCLILinkedZone(db, zn, compiled, rule.LinkedZone, rule.LinkedView)
			if lerr != nil {
				return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: lerr.Error()}
			}
			linkedZone = lz
		}
		candEntry = &store.CompiledGenerateEntry{
			ID:                     "preview",
			Priority:               rule.Priority,
			Rule:                   compiled,
			LinkedZone:             linkedZone,
			LinkedView:             rule.LinkedView,
			SuppressPairedOverride: rule.EffectiveSuppressPairedOverride(),
			OverrideMode:           rule.EffectiveOverrideMode(),
		}
		candSamples, candPairedSamples = api.BuildGenerateSamples(compiled, linkedZone)
		rc, re := compiled.RangeCount()
		if !re || rc > 9007199254740991 {
			rc, re = 9007199254740991, false
		}
		candRangeCount = &rc
		candRangeExact = &re
	}
	if strings.TrimSpace(req.QName) == "" && strings.TrimSpace(req.IP) == "" && candEntry == nil {
		return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: "at least one of --qname, --ip, or candidate rule flags (--directive/--cidr/--lhs) is required"}
	}

	preview, err := api.EvaluateGeneratePreview(db.ServedSnapshot(), api.GeneratePreviewParams{
		Zone:          zn,
		View:          view,
		QName:         strings.TrimSpace(req.QName),
		IP:            strings.TrimSpace(req.IP),
		Type:          strings.TrimSpace(req.Type),
		Candidate:     candEntry,
		CanReadPaired: func(dns.Name, string) bool { return true },
	})
	if err != nil {
		return zoneGeneratePreviewResult{Zone: zoneText, View: view, Error: err.Error()}
	}
	if candEntry != nil {
		preview.CandidateRangeCount = candRangeCount
		preview.CandidateRangeExact = candRangeExact
		preview.CandidateSamples = candSamples
		preview.CandidatePairedSamples = candPairedSamples
	}
	return zoneGeneratePreviewResult{Zone: zoneText, View: view, Preview: &preview}
}

func runZoneGenerateList(sys *system, args []string) int {
	fs := newFlagSet("zone generate list", "[--config <file>] [--view <name>] [--json] <zone>",
		"List own and inherited paired $GENERATE rules for a primary zone or view.")
	fs.argument = "<zone>"
	path := fs.configFlag()
	viewFlag := fs.String("view", "", "named view identifier (default: @default)")
	fs.option("--view <name>", "named view identifier (default: @default)")
	asJSON := fs.jsonFlag()
	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone generate list", zoneGenerateListResult{Zone: fs.value, View: *viewFlag, Items: []api.GenerateRuleResponse{}, Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone generate list: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "zone generate list", cfg.DataDir, localZoneGenerateList,
		zoneGenerateListRequest{Zone: fs.value, View: *viewFlag},
		func(ctx context.Context, db database, req zoneGenerateListRequest) zoneGenerateListResult {
			return listZoneGenerateLocal(ctx, db, cfg.Transfer.MaxXFRExpand, req)
		},
		func(msg string) zoneGenerateListResult {
			return zoneGenerateListResult{Zone: fs.value, View: *viewFlag, Items: []api.GenerateRuleResponse{}, Error: msg}
		},
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "zone generate list", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s zone generate list: %s\n", programName, res.Error)
		return exitFailure
	}
	if len(res.Items) == 0 {
		printf(sys.stdout, "No $GENERATE rules found.\n")
	} else {
		printf(sys.stdout, "%-16s %-6s %-6s %-10s %-10s %-10s %s\n", "ID", "MODE", "TYPE", "STATUS", "INHERITED", "LINKED", "DIRECTIVE")
		for _, item := range res.Items {
			inherited := "no"
			if item.InheritedPair {
				inherited = "yes"
			}
			linked := "-"
			if item.LinkedZone != nil {
				linked = *item.LinkedZone
			} else if item.SourceZone != nil {
				linked = *item.SourceZone
			}
			printf(sys.stdout, "%-16s %-6s %-6s %-10s %-10s %-10s %s\n",
				item.ID, item.Mode, item.Type, item.Status, inherited, linked, item.Directive)
		}
	}
	for _, w := range res.Warnings {
		printf(sys.stdout, "warning [%s]: %s\n", w.Code, w.Message)
	}
	return exitOK
}

func runZoneGenerateAdd(sys *system, args []string) int {
	fs := newFlagSet("zone generate add", "[--config <file>] [--view <name>] [--directive <bind> | --mode <range|cidr> ...] [--linked-pair] [--dry-run] [--json] <zone>",
		"Add a dynamic $GENERATE rule (or preview with --dry-run) to a primary zone or view.")
	fs.argument = "<zone>"
	path := fs.configFlag()
	viewFlag := fs.String("view", "", "named view identifier (default: @default)")
	fs.option("--view <name>", "named view identifier (default: @default)")
	dirFlag := fs.String("directive", "", "raw BIND $GENERATE directive (e.g. \"$GENERATE 1-254 host-$ A 192.0.2.$\")")
	fs.option("--directive <text>", "raw BIND $GENERATE directive")
	modeFlag := fs.String("mode", "", "rule mode: range or cidr")
	fs.option("--mode <range|cidr>", "rule mode: range or cidr")
	startFlag := fs.Uint64("start", 0, "range start value")
	fs.option("--start <n>", "range start value (mode=range)")
	stopFlag := fs.Uint64("stop", 0, "range stop value")
	fs.option("--stop <n>", "range stop value (mode=range)")
	stepFlag := fs.Uint64("step", 1, "range step value (default: 1)")
	fs.option("--step <n>", "range step value (mode=range, default: 1)")
	lhsFlag := fs.String("lhs", "", "owner template (mode=range)")
	fs.option("--lhs <template>", "owner template (mode=range)")
	ttlFlag := fs.Uint64("ttl", uint64(dns.DefaultGenerateTTL), "TTL in seconds")
	fs.option("--ttl <seconds>", "TTL in seconds")
	typeFlag := fs.String("type", "", "DNS record type (A, AAAA, PTR, CNAME, NS, TXT, DNAME)")
	fs.option("--type <rrtype>", "DNS record type")
	rhsFlag := fs.String("rhs", "", "rdata template (mode=range)")
	fs.option("--rhs <template>", "rdata template (mode=range)")
	cidrFlag := fs.String("cidr", "", "IPv4 or IPv6 CIDR prefix (mode=cidr)")
	fs.option("--cidr <prefix>", "IPv4 or IPv6 CIDR prefix (mode=cidr)")
	tmplFlag := fs.String("template", "", "hostname template (mode=cidr, e.g. \"ip-{ip}\" or \"ip-{hex}\")")
	fs.option("--template <tmpl>", "hostname template (mode=cidr)")
	sepFlag := fs.String("separator", "", "IP octet/group separator for {ip} (mode=cidr, default: -)")
	fs.option("--separator <sep>", "IP separator for {ip} (mode=cidr, default: -)")
	prioFlag := fs.Int("priority", 0, "rule priority (lower runs first)")
	fs.option("--priority <n>", "rule priority (lower runs first)")
	disabledFlag := fs.Bool("disabled", false, "create rule in disabled state")
	fs.option("--disabled", "create rule in disabled state")
	commentFlag := fs.String("comment", "", "optional operator comment")
	fs.option("--comment <text>", "optional operator comment")
	linkedPairFlag := fs.Bool("linked-pair", false, "automatically synthesize complementary reverse/forward records")
	fs.option("--linked-pair", "automatically synthesize complementary reverse/forward records")
	linkedZoneFlag := fs.String("linked-zone", "", "explicit complementary primary zone for --linked-pair")
	fs.option("--linked-zone <zone>", "explicit complementary primary zone for --linked-pair")
	linkedViewFlag := fs.String("linked-view", "", "named view in complementary zone for --linked-pair")
	fs.option("--linked-view <view>", "named view in complementary zone for --linked-pair")
	suppressFlag := fs.Bool("suppress-paired-override", true, "suppress paired synthesis when the complementary owner has an explicit override")
	fs.option("--suppress-paired-override", "suppress paired synthesis on complementary explicit override (default: true)")
	overrideModeFlag := fs.String("override-mode", dns.GenerateOverrideRRType, "explicit override granularity: rrtype or owner")
	fs.option("--override-mode <mode>", "explicit override granularity: rrtype (default) or owner")
	expandXFRFlag := fs.Bool("expand-in-xfr", false, "expand rule during AXFR/IXFR within transfer.max_xfr_expand")
	fs.option("--expand-in-xfr", "expand rule during AXFR/IXFR within transfer.max_xfr_expand")
	dryRunFlag := fs.Bool("dry-run", false, "validate and print first/last samples without writing")
	fs.option("--dry-run", "validate and print first/last samples without writing")
	asJSON := fs.jsonFlag()

	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	seen := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if seen["ttl"] && *ttlFlag > uint64(dns.MaxTTL) {
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate add: --ttl must be <= %d\n", programName, dns.MaxTTL))
		return code
	}
	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone generate add", zoneGenerateAddResult{DryRun: *dryRunFlag, Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone generate add: %v\n", programName, err)
		return exitFailure
	}
	req := zoneGenerateAddRequest{
		Zone:   fs.value,
		View:   *viewFlag,
		DryRun: *dryRunFlag,
		Rule: zoneGenerateRuleSpec{
			Directive:              *dirFlag,
			Mode:                   *modeFlag,
			Start:                  *startFlag,
			HasStart:               seen["start"],
			Stop:                   *stopFlag,
			HasStop:                seen["stop"],
			Step:                   *stepFlag,
			HasStep:                seen["step"],
			LHS:                    *lhsFlag,
			TTL:                    uint32(*ttlFlag), //nolint:gosec // G115: validated <= dns.MaxTTL (2147483647)
			HasTTL:                 seen["ttl"],
			Type:                   *typeFlag,
			RHS:                    *rhsFlag,
			CIDR:                   *cidrFlag,
			Template:               *tmplFlag,
			Separator:              *sepFlag,
			Priority:               *prioFlag,
			Disabled:               *disabledFlag,
			Comment:                *commentFlag,
			LinkedPair:             *linkedPairFlag,
			LinkedZone:             *linkedZoneFlag,
			LinkedView:             *linkedViewFlag,
			SuppressPairedOverride: *suppressFlag,
			OverrideMode:           *overrideModeFlag,
			ExpandInXFR:            *expandXFRFlag,
		},
	}
	res := groupDoLocalOrOffline(sys, "zone generate add", cfg.DataDir, localZoneGenerateAdd, req,
		func(ctx context.Context, db database, r zoneGenerateAddRequest) zoneGenerateAddResult {
			return addZoneGenerateLocal(ctx, db, nil, cfg.Transfer.MaxXFRExpand, r)
		},
		func(msg string) zoneGenerateAddResult {
			return zoneGenerateAddResult{DryRun: *dryRunFlag, Error: msg}
		},
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "zone generate add", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s zone generate add: %s\n", programName, res.Error)
		return exitFailure
	}
	if res.Rule != nil {
		action := "created"
		if res.DryRun {
			action = "validated (dry-run)"
		}
		rangeStr := fmt.Sprintf("%d", res.Rule.RangeCount)
		if !res.Rule.RangeExact {
			rangeStr = ">" + rangeStr
		}
		printf(sys.stdout, "%s: %s rule %s (mode=%s, type=%s, range=%s)\n",
			res.Rule.Zone, action, res.Rule.ID, res.Rule.Mode, res.Rule.Type, rangeStr)
		if res.Rule.Directive != "" {
			printf(sys.stdout, "directive: %s\n", res.Rule.Directive)
		}
		if res.Rule.LinkedPair && res.Rule.LinkedZone != nil {
			printf(sys.stdout, "linked_pair: %s\n", *res.Rule.LinkedZone)
		}
	}
	if len(res.Samples) > 0 {
		printf(sys.stdout, "samples:\n")
		for _, s := range res.Samples {
			printf(sys.stdout, "  [%s] %s %d IN %s %s\n", s.Position, s.Name, s.TTL, s.Type, strings.Join(s.Records, ", "))
		}
	}
	if len(res.PairedSamples) > 0 {
		printf(sys.stdout, "paired_samples:\n")
		for _, s := range res.PairedSamples {
			printf(sys.stdout, "  [%s] %s %d IN %s %s\n", s.Position, s.Name, s.TTL, s.Type, strings.Join(s.Records, ", "))
		}
	}
	for _, w := range res.Warnings {
		printf(sys.stdout, "warning [%s]: %s\n", w.Code, w.Message)
	}
	return exitOK
}

// parseZoneGenerateDeleteArgs accepts flags interspersed with <zone> [<id>].
func parseZoneGenerateDeleteArgs(fs *flagSet, sys *system, args []string) (pos []string, code int, done bool) {
	rest := args
	for {
		err := fs.Parse(rest)
		if errors.Is(err, flag.ErrHelp) {
			fs.usage(sys.stdout)
			return nil, exitOK, true
		}
		if err != nil {
			code, done = fs.fail(sys, fmt.Sprintf("%s %s: %v\n", programName, fs.name, err))
			return nil, code, done
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	return pos, exitOK, false
}

func runZoneGenerateDelete(sys *system, args []string) int {
	fs := newFlagSet("zone generate delete", "[--config <file>] [--view <name>] [--id <rule-id>] [--json] <zone> [<rule-id>]",
		"Delete an own $GENERATE rule from a primary zone or view.")
	path := fs.configFlag()
	viewFlag := fs.String("view", "", "named view identifier (default: @default)")
	fs.option("--view <name>", "named view identifier (default: @default)")
	idFlag := fs.String("id", "", "rule identifier (alternative to passing <rule-id> positionally)")
	fs.option("--id <rule-id>", "rule identifier (alternative to positional <rule-id>)")
	asJSON := fs.jsonFlag()

	pos, code, done := parseZoneGenerateDeleteArgs(fs, sys, args)
	if done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	var zoneArg, idArg string
	switch len(pos) {
	case 0:
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate delete: <zone> is missing\n", programName))
		return code
	case 1:
		zoneArg = pos[0]
		idArg = strings.TrimSpace(*idFlag)
		if idArg == "" {
			code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate delete: <rule-id> (or --id) is missing\n", programName))
			return code
		}
	case 2:
		if strings.TrimSpace(*idFlag) != "" {
			code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate delete: specify rule ID either via --id or positionally, not both\n", programName))
			return code
		}
		zoneArg = pos[0]
		idArg = pos[1]
	default:
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate delete: unexpected argument %q\n", programName, pos[2]))
		return code
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone generate delete", zoneGenerateDeleteResult{Zone: zoneArg, View: *viewFlag, ID: idArg, Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone generate delete: %v\n", programName, err)
		return exitFailure
	}
	res := groupDoLocalOrOffline(sys, "zone generate delete", cfg.DataDir, localZoneGenerateDelete,
		zoneGenerateDeleteRequest{Zone: zoneArg, View: *viewFlag, ID: idArg},
		func(ctx context.Context, db database, req zoneGenerateDeleteRequest) zoneGenerateDeleteResult {
			return deleteZoneGenerateLocal(ctx, db, nil, req)
		},
		func(msg string) zoneGenerateDeleteResult {
			return zoneGenerateDeleteResult{Zone: zoneArg, View: *viewFlag, ID: idArg, Error: msg}
		},
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "zone generate delete", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s zone generate delete: %s\n", programName, res.Error)
		return exitFailure
	}
	printf(sys.stdout, "%s: deleted $GENERATE rule %s\n", res.Zone, res.ID)
	return exitOK
}

func runZoneGeneratePreview(sys *system, args []string) int {
	fs := newFlagSet("zone generate preview", "[--config <file>] [--view <name>] [--qname <name>] [--ip <addr>] [--type <rrtype>] [--directive <bind> | --mode ...] [--json] <zone>",
		"Simulate DNS lookup precedence (explicit, $GENERATE, Auto-PTR, wildcard, ENT, NXDOMAIN) and paired responses.")
	fs.argument = "<zone>"
	path := fs.configFlag()
	viewFlag := fs.String("view", "", "named view identifier (default: @default)")
	fs.option("--view <name>", "named view identifier (default: @default)")
	qnameFlag := fs.String("qname", "", "owner name to test (relative to zone or FQDN)")
	fs.option("--qname <name>", "owner name to test (relative to zone or FQDN)")
	ipFlag := fs.String("ip", "", "IPv4 or IPv6 address to test in reverse or forward zone")
	fs.option("--ip <addr>", "IPv4 or IPv6 address to test")
	typeFlag := fs.String("type", "", "query DNS record type (optional)")
	fs.option("--type <rrtype>", "query DNS record type (optional)")
	dirFlag := fs.String("directive", "", "optional unsaved BIND $GENERATE candidate directive")
	fs.option("--directive <text>", "optional unsaved BIND $GENERATE candidate directive")
	modeFlag := fs.String("mode", "", "candidate rule mode: range or cidr")
	fs.option("--mode <range|cidr>", "candidate rule mode: range or cidr")
	startFlag := fs.Uint64("start", 0, "candidate range start")
	fs.option("--start <n>", "candidate range start")
	stopFlag := fs.Uint64("stop", 0, "candidate range stop")
	fs.option("--stop <n>", "candidate range stop")
	stepFlag := fs.Uint64("step", 1, "candidate range step")
	fs.option("--step <n>", "candidate range step")
	lhsFlag := fs.String("lhs", "", "candidate owner template")
	fs.option("--lhs <template>", "candidate owner template")
	ttlFlag := fs.Uint64("ttl", uint64(dns.DefaultGenerateTTL), "candidate TTL in seconds")
	fs.option("--ttl <seconds>", "candidate TTL in seconds")
	ruleTypeFlag := fs.String("rule-type", "", "candidate rule RR type (defaults to --type when omitted)")
	fs.option("--rule-type <rrtype>", "candidate rule RR type (defaults to --type when omitted)")
	rhsFlag := fs.String("rhs", "", "candidate rdata template")
	fs.option("--rhs <template>", "candidate rdata template")
	cidrFlag := fs.String("cidr", "", "candidate CIDR prefix")
	fs.option("--cidr <prefix>", "candidate CIDR prefix")
	tmplFlag := fs.String("template", "", "candidate hostname template")
	fs.option("--template <tmpl>", "candidate hostname template")
	sepFlag := fs.String("separator", "", "candidate IP separator")
	fs.option("--separator <sep>", "candidate IP separator")
	linkedPairFlag := fs.Bool("linked-pair", false, "enable --linked-pair on candidate rule")
	fs.option("--linked-pair", "enable linked_pair on candidate rule")
	linkedZoneFlag := fs.String("linked-zone", "", "complementary zone for candidate rule")
	fs.option("--linked-zone <zone>", "complementary zone for candidate rule")
	linkedViewFlag := fs.String("linked-view", "", "complementary view for candidate rule")
	fs.option("--linked-view <view>", "complementary view for candidate rule")
	suppressFlag := fs.Bool("suppress-paired-override", true, "suppress paired synthesis on complementary explicit override")
	fs.option("--suppress-paired-override", "suppress paired synthesis on complementary override (default: true)")
	overrideModeFlag := fs.String("override-mode", dns.GenerateOverrideRRType, "candidate override granularity: rrtype or owner")
	fs.option("--override-mode <mode>", "candidate override granularity: rrtype or owner")
	asJSON := fs.jsonFlag()

	if code, done := fs.parse(sys, args); done {
		return code
	}
	if code, done := fs.checkConfig(sys, *path); done {
		return code
	}
	seen := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if seen["ttl"] && *ttlFlag > uint64(dns.MaxTTL) {
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate preview: --ttl must be <= %d\n", programName, dns.MaxTTL))
		return code
	}

	var cand *zoneGenerateRuleSpec
	if seen["directive"] || seen["mode"] || seen["cidr"] || seen["template"] || seen["lhs"] || seen["rhs"] || seen["start"] || seen["stop"] || seen["rule-type"] {
		candType := *ruleTypeFlag
		if candType == "" && !seen["directive"] {
			candType = *typeFlag
		}
		cand = &zoneGenerateRuleSpec{
			Directive:              *dirFlag,
			Mode:                   *modeFlag,
			Start:                  *startFlag,
			HasStart:               seen["start"],
			Stop:                   *stopFlag,
			HasStop:                seen["stop"],
			Step:                   *stepFlag,
			HasStep:                seen["step"],
			LHS:                    *lhsFlag,
			TTL:                    uint32(*ttlFlag), //nolint:gosec // G115: validated <= dns.MaxTTL
			HasTTL:                 seen["ttl"],
			Type:                   candType,
			RHS:                    *rhsFlag,
			CIDR:                   *cidrFlag,
			Template:               *tmplFlag,
			Separator:              *sepFlag,
			LinkedPair:             *linkedPairFlag,
			LinkedZone:             *linkedZoneFlag,
			LinkedView:             *linkedViewFlag,
			SuppressPairedOverride: *suppressFlag,
			OverrideMode:           *overrideModeFlag,
		}
	}
	if strings.TrimSpace(*qnameFlag) == "" && strings.TrimSpace(*ipFlag) == "" && cand == nil {
		code, _ := fs.fail(sys, fmt.Sprintf("%s zone generate preview: specify --qname, --ip, or candidate rule flags\n", programName))
		return code
	}

	cfg, _, err := sys.loadConfig(*path)
	if err != nil {
		if *asJSON {
			return writeJSON(sys, "zone generate preview", zoneGeneratePreviewResult{Zone: fs.value, View: *viewFlag, Error: err.Error()}, exitFailure)
		}
		printf(sys.stderr, "%s zone generate preview: %v\n", programName, err)
		return exitFailure
	}
	req := zoneGeneratePreviewRequest{
		Zone:      fs.value,
		View:      *viewFlag,
		QName:     *qnameFlag,
		IP:        *ipFlag,
		Type:      *typeFlag,
		Candidate: cand,
	}
	res := groupDoLocalOrOffline(sys, "zone generate preview", cfg.DataDir, localZoneGeneratePreview, req,
		func(_ context.Context, db database, r zoneGeneratePreviewRequest) zoneGeneratePreviewResult {
			return previewZoneGenerateLocal(db, r)
		},
		func(msg string) zoneGeneratePreviewResult {
			return zoneGeneratePreviewResult{Zone: fs.value, View: *viewFlag, Error: msg}
		},
	)
	if *asJSON {
		code := exitOK
		if res.Error != "" {
			code = exitFailure
		}
		return writeJSON(sys, "zone generate preview", res, code)
	}
	if res.Error != "" {
		printf(sys.stderr, "%s zone generate preview: %s\n", programName, res.Error)
		return exitFailure
	}
	p := res.Preview
	if p == nil {
		return exitOK
	}
	if p.QName != nil {
		printf(sys.stdout, "qname:  %s\n", *p.QName)
	}
	if p.Type != nil {
		printf(sys.stdout, "type:   %s\n", *p.Type)
	}
	printf(sys.stdout, "source: %s", p.Source)
	if p.NoData {
		printf(sys.stdout, " (NODATA)")
	}
	printf(sys.stdout, "\n")
	if p.MatchedRuleID != nil {
		printf(sys.stdout, "rule:   %s (inherited_pair=%t)\n", *p.MatchedRuleID, p.InheritedPair)
	}
	if p.OverrideActive {
		printf(sys.stdout, "override_active: true\n")
	}
	if p.PairedOverrideSuppressed {
		printf(sys.stdout, "paired_override_suppressed: true\n")
	}
	for _, rr := range p.RRsets {
		printf(sys.stdout, "  %s %d IN %s %s\n", rr.Name, rr.TTL, rr.Type, strings.Join(rr.Records, ", "))
	}
	if p.PairedPreview != nil {
		pp := p.PairedPreview
		printf(sys.stdout, "paired_preview: zone=%s qname=%s source=%s nodata=%t override_active=%t\n",
			pp.Zone, pp.QName, pp.Source, pp.NoData, pp.OverrideActive)
		for _, rr := range pp.RRsets {
			printf(sys.stdout, "  %s %d IN %s %s\n", rr.Name, rr.TTL, rr.Type, strings.Join(rr.Records, ", "))
		}
	}
	if len(p.CandidateSamples) > 0 {
		printf(sys.stdout, "candidate_samples:\n")
		for _, s := range p.CandidateSamples {
			printf(sys.stdout, "  [%s] %s %d IN %s %s\n", s.Position, s.Name, s.TTL, s.Type, strings.Join(s.Records, ", "))
		}
	}
	if len(p.CandidatePairedSamples) > 0 {
		printf(sys.stdout, "candidate_paired_samples:\n")
		for _, s := range p.CandidatePairedSamples {
			printf(sys.stdout, "  [%s] %s %d IN %s %s\n", s.Position, s.Name, s.TTL, s.Type, strings.Join(s.Records, ", "))
		}
	}
	return exitOK
}
