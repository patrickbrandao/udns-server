package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type importZoneResponse struct {
	Format        string              `json:"format"`
	Imported      int                 `json:"imported"`
	GenerateRules int                 `json:"generate_rules"`
	Skipped       int                 `json:"skipped"`
	DryRun        bool                `json:"dry_run"`
	Warnings      []dns.ImportWarning `json:"warnings"`
}

// importZone imports records into r.zone (or an optional named view) from BIND RFC 1035 or cloud JSON formats (D-0055, specs/022).
func (a *API) importZone(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Editor); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	req := auth.Request{Action: auth.EditRecords, Zone: r.zone, View: view}
	if err := r.caller.Check(r, req); err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return reply{}, zoneReadOnlyProblem(zi.Kind)
	}
	content := f.text("content", maxBody)
	if strings.TrimSpace(content) == "" && f.fields["content"].Kind() == '"' {
		f.fail("content", "Must not be empty.")
	}
	format := dns.FormatAuto
	if f.has("format") {
		format = dns.ImportFormat(f.word("format", "auto", "bind", "route53", "cloudflare", "gcp", "azure", "technitium"))
	}
	overwrite := false
	if f.has("overwrite") {
		overwrite = f.boolean("overwrite")
	}
	genMode := dns.ImportGenerateDynamic
	if f.has("generate_mode") {
		genMode = f.word("generate_mode", dns.ImportGenerateDynamic, dns.ImportGenerateExpand)
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	res, err := dns.ImportZoneWithOptions(r.zone, []byte(content), dns.ImportOptions{
		Format:       format,
		GenerateMode: genMode,
		MaxExpand:    dns.DefaultGenerateMaxExpand,
	})
	if err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("content", cut(err.Error())))
	}
	warnings := res.Warnings
	if warnings == nil {
		warnings = []dns.ImportWarning{}
	}

	var genRules []store.GenerateRule
	if len(res.GenerateRules) > 0 {
		// Importing dynamic $GENERATE directives requires manage_generate capability (specs/022, specs/023).
		if err := r.caller.Check(r, auth.Request{Action: auth.ManageGenerate, Zone: r.zone}); err != nil {
			return reply{}, err
		}
		var gerr error
		genRules, gerr = ImportedGenerateRulesToStore(res.GenerateRules)
		if gerr != nil {
			return reply{}, invalid("invalid_request", fieldFinding("content", cut(gerr.Error())))
		}
	}

	existing := map[store.Key]store.Version{}
	items, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone, View: view})
	if err != nil {
		return reply{}, err
	}
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == view {
			existing[it.Key] = it.Version
		}
	}

	imported := 0
	skipped := res.Skipped
	importedKeys := make(map[store.Key]bool, len(res.RRsets))
	for _, item := range res.RRsets {
		if view != "" && isViewForbiddenType(item.RRset.Type) {
			continue
		}
		importedKeys[store.RRsetViewKey(r.zone, view, item.RRset.Name, item.RRset.Type)] = true
	}

	var edits []store.RRsetEdit
	netAdded := 0
	if overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if view == "" && k.Name.Equal(r.zone) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.RRsetEdit{EditItem: store.EditItem{Key: k, Base: ver}})
			netAdded--
		}
	}
	for _, item := range res.RRsets {
		rr := item.RRset
		if view != "" && isViewForbiddenType(rr.Type) {
			skipped++
			warnings = append(warnings, dns.ImportWarning{
				Name:    rr.Name.String(),
				Type:    rr.Type.String(),
				Message: "skipped record type not permitted in named views",
			})
			continue
		}
		if len(item.Comment) > maxCommentLen {
			return reply{}, invalid("invalid_request", fieldFinding("content",
				fmt.Sprintf("Comment for %s %s exceeds the maximum length of %d bytes.", item.RRset.Name, item.RRset.Type, maxCommentLen)))
		}
		k := store.RRsetViewKey(r.zone, view, rr.Name, rr.Type)
		base := existing[k]
		if base.IsZero() {
			netAdded++
		}
		imported++
		var meta *store.RRsetMetaPatch
		if view == "" {
			disabled := item.Disabled
			if disabled && rr.Name.Equal(r.zone) && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
				disabled = false
				warnings = append(warnings, dns.ImportWarning{
					Name:    rr.Name.String(),
					Type:    rr.Type.String(),
					Message: "apex SOA and NS records cannot be disabled; imported as enabled",
				})
			}
			meta = &store.RRsetMetaPatch{
				SetDisabled: true,
				Disabled:    disabled,
				SetComment:  true,
				Comment:     item.Comment,
			}
		}
		edits = append(edits, store.RRsetEdit{
			EditItem: store.EditItem{
				Key:   k,
				Base:  base,
				Value: store.Value{RRset: &rr},
			},
			Meta: meta,
		})
	}

	if len(edits)+len(genRules) > store.MaxBatchItems {
		return reply{}, invalid("invalid_request", fieldFinding("content",
			fmt.Sprintf("The import produces %d changes, exceeding the atomic limit of %d per operation.", len(edits)+len(genRules), store.MaxBatchItems)))
	}

	switch {
	case len(edits) == 0 && len(genRules) == 0:
		// Ensure permission is still valid even on an empty import (e.g. all skipped).
		if err := r.caller.Check(r, req); err != nil {
			return reply{}, err
		}
	case len(genRules) > 0:
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			if err := r.caller.Check(ctx, req, auth.Request{Action: auth.ManageGenerate, Zone: r.zone}); err != nil {
				return err
			}
			if netAdded > 0 && zi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
					return err
				}
			}
			return nil
		}
		rrItems := make([]store.EditItem, 0, len(edits))
		for _, ed := range edits {
			ei := ed.EditItem
			if ed.Meta != nil && ei.Value.RRset != nil {
				m := store.RRsetMeta{
					Disabled: ed.Meta.Disabled,
					Comment:  ed.Meta.Comment,
				}
				if !m.IsZero() {
					ei.Value.Meta = &m
				}
			}
			rrItems = append(rrItems, ei)
		}
		impRes, ierr := a.Store.CommitZoneImportWithGenerate(r, store.ZoneImportWithGenerateRequest{
			Author:          by.Author,
			Source:          by.Source,
			Zone:            r.zone,
			View:            view,
			DryRun:          r.dryRun,
			RRsetEdits:      rrItems,
			GenerateRules:   genRules,
			ReplaceGenerate: overwrite,
			Allowed:         allowed,
			CheckLinkedZone: makeCheckLinkedZone(r.caller, false),
		})
		if ierr != nil {
			return reply{}, a.importCommitProblem(r, ierr)
		}
		if r.dryRun && len(impRes.Problems) > 0 {
			return reply{}, importInvalidProblem(r.zone, impRes.Problems)
		}
	default:
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			if err := r.caller.Check(ctx, req); err != nil {
				return err
			}
			if netAdded > 0 && zi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
					return err
				}
			}
			return nil
		}
		if r.dryRun {
			previewRes, perr := a.Store.CommitRRsets(r, by.Author, by.Source, true, edits, allowed, nil)
			if perr != nil {
				return reply{}, a.importCommitProblem(r, perr)
			}
			if len(previewRes.Problems) > 0 {
				return reply{}, importInvalidProblem(r.zone, previewRes.Problems)
			}
		} else if _, err := a.Store.CommitRRsets(r, by.Author, by.Source, false, edits, allowed, nil); err != nil {
			return reply{}, a.importCommitProblem(r, err)
		}
	}
	if !r.dryRun {
		target := nameText(r.zone)
		if view != "" {
			target += "/" + view
		}
		a.audit(r, "zone.import", target, string(res.Format))
	}
	return reply{body: importZoneResponse{
		Format:        string(res.Format),
		Imported:      imported,
		GenerateRules: len(genRules),
		Skipped:       skipped,
		DryRun:        r.dryRun,
		Warnings:      warnings,
	}}, nil
}

func importInvalidProblem(zone dns.Name, items []*store.ItemError) error {
	findings := make([]finding, 0, len(items))
	for _, item := range items {
		if errors.Is(item.Err, store.ErrNoOwner) {
			return notFound()
		}
		if otherZone(item.Key, zone) {
			findings = append(findings, fieldFinding("content", "The change would affect another zone."))
			continue
		}
		findings = append(findings, fieldFinding("content", detailOf(item)))
	}
	return invalid("invalid_request", findings...)
}

func (a *API) importCommitProblem(r *request, err error) error {
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return importInvalidProblem(r.zone, e.Items)
	}
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return a.zoneConflict(r)
	}
	return err
}

// exportZone exports active records of r.zone (or an optional named view) as an RFC 1035 BIND Zone File (D-0055, specs/022).
func (a *API) exportZone(r *request) (reply, error) {
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
		return reply{}, err
	}
	if view != "" {
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()

	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	hasRules, err := r.caller.HasRecordRules(r, r.zone)
	if err != nil {
		return reply{}, err
	}
	viewAllowed := true
	if !hasRules {
		vr, err := r.caller.ViewRole(r, r.zone, view)
		if err != nil {
			return reply{}, err
		}
		viewAllowed = vr.AtLeast(auth.Viewer)
	}
	var data []byte
	if zi.Kind.IsSecondary() && view == "" {
		var exported []dns.ImportedRRset
		if viewAllowed {
			sets, err := a.Store.SecondaryRRsets(r, r.zone)
			if err != nil {
				return reply{}, err
			}
			exported = make([]dns.ImportedRRset, 0, len(sets))
			for _, rr := range sets {
				if hasRules {
					if ok, err := r.sees("", store.SetID{Name: rr.Name.Lower(), Type: rr.Type}); err != nil {
						return reply{}, err
					} else if !ok {
						continue
					}
				}
				exported = append(exported, dns.ImportedRRset{RRset: rr})
			}
		}
		data = dns.ExportBINDWithMeta(r.zone, exported)
	} else {
		var exported []dns.ImportedRRset
		if viewAllowed {
			items, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone, View: view})
			if err != nil {
				return reply{}, err
			}
			exported = make([]dns.ImportedRRset, 0, len(items))
			for _, it := range items {
				if it.Key.Kind == store.KindRRset && it.Key.View == view && it.Active && it.Value.RRset != nil {
					if hasRules {
						if ok, err := r.sees(view, store.SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type}); err != nil {
							return reply{}, err
						} else if !ok {
							continue
						}
					}
					var m store.RRsetMeta
					if it.Value.Meta != nil {
						m = *it.Value.Meta
					}
					exported = append(exported, dns.ImportedRRset{
						RRset:    *it.Value.RRset,
						Disabled: m.Disabled,
						Comment:  m.Comment,
					})
				}
			}
		}
		data = dns.ExportBINDWithMeta(r.zone, exported)
		if viewAllowed && !hasRules && store.NormalizeZoneKind(zi.Kind) == store.ZoneKindPrimary {
			genRules, gerr := a.Store.ListGenerateRules(r, r.zone, view)
			if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
				return reply{}, gerr
			}
			data = AppendGenerateDirectivesBIND(data, genRules)
		}
	}
	filename := nameText(r.zone)
	if view != "" {
		filename += "-" + view
	}
	return reply{
		body:        data,
		contentType: "text/plain; charset=utf-8",
		disposition: `attachment; filename="` + filename + `.zone"`,
	}, nil
}

// cloneZone creates a new primary zone copying all active editable RRsets from r.zone without DNSSEC keys (D-0057, specs/022).
func (a *API) cloneZone(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	targetText := f.text("target", maxNameText)
	target, ok := readName(targetText)
	if f.fields["target"].Kind() == '"' {
		switch {
		case !ok:
			f.fail("target", "Must be the complete name of a zone.")
		case target.Equal(r.zone):
			f.fail("target", "Target zone must be different from the source zone.")
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()

	zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	tenantID := zi.TenantID
	srcReqs := []auth.Request{
		{Action: auth.ManageZone, Zone: r.zone},
		{Action: auth.ReadRecords, Zone: r.zone},
	}
	if err := r.caller.Check(r, srcReqs...); err != nil {
		return reply{}, err
	}
	if err := r.caller.CheckTenantZoneCreate(r, tenantID, []dns.Name{target}, 0); err != nil {
		return reply{}, err
	}

	type clonedSet struct {
		rr   dns.RRset
		meta *store.RRsetMeta
	}
	var srcSets []clonedSet
	if zi.Kind.IsSecondary() {
		secSets, err := a.Store.SecondaryRRsets(r, r.zone)
		if err != nil {
			return reply{}, err
		}
		if len(secSets) == 0 {
			if _, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); !ok {
				return reply{}, notFound()
			}
			return reply{}, invalid("invalid_request", fieldFinding("target",
				"The source secondary zone has not been transferred yet and has no records to clone."))
		}
		for _, s := range secSets {
			if s.Type.Editable() {
				srcSets = append(srcSets, clonedSet{rr: s})
			}
		}
	} else {
		srcItems, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone})
		if err != nil {
			return reply{}, err
		}
		if len(srcItems) == 0 {
			return reply{}, notFound()
		}
		for _, it := range srcItems {
			if it.Key.Kind != store.KindRRset || it.Key.View != "" || !it.Active || it.Value.RRset == nil {
				continue
			}
			if !it.Key.Type.Editable() {
				continue
			}
			srcSets = append(srcSets, clonedSet{rr: *it.Value.RRset, meta: it.Value.Meta})
		}
	}

	if len(srcSets)+1 > store.MaxBatchItems {
		return reply{}, invalid("invalid_request", fieldFinding("target",
			fmt.Sprintf("The source zone has %d items to clone, exceeding the atomic limit of %d per operation.", len(srcSets)+1, store.MaxBatchItems)))
	}

	edits := make([]store.EditItem, 0, len(srcSets)+1)
	edits = append(edits, store.EditItem{
		Key:   store.ZoneKey(target),
		Value: store.Value{Data: store.EncodeZoneData(store.ZoneData{TenantID: tenantID})},
	})
	for _, entry := range srcSets {
		s := entry.rr
		rel := relativeText(s.Name, r.zone)
		newOwner, err := dns.ParseRelativeName(rel, target)
		if err != nil {
			return reply{}, invalid("invalid_request", fieldFinding("target",
				cut(fmt.Sprintf("Cannot clone %s %s to %s: %v.", nameText(s.Name), s.Type, nameText(target), err))))
		}
		var recs []string
		for rec := range s.Records() {
			recs = append(recs, recordText(rec.Type, rec.Data))
		}
		rr, err := dns.ParseRRset(newOwner, s.Type, s.TTL, recs, target)
		if err != nil {
			return reply{}, invalid("invalid_request", fieldFinding("target",
				cut(fmt.Sprintf("Cannot clone %s %s: %v.", nameText(s.Name), s.Type, err))))
		}
		var metaCopy *store.RRsetMeta
		if entry.meta != nil && !entry.meta.IsZero() {
			cp := *entry.meta
			metaCopy = &cp
		}
		edits = append(edits, store.EditItem{
			Key:   store.RRsetKey(target, newOwner, s.Type),
			Value: store.Value{RRset: &rr, Meta: metaCopy},
		})
	}
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, srcReqs...); err != nil {
			return err
		}
		return r.caller.CheckTenantZoneCreate(ctx, tenantID, []dns.Name{target}, len(srcSets))
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.Commit(r, store.Edit{
		Author:  by.Author,
		Source:  by.Source,
		Allowed: allowed,
		Items:   edits,
	})
	if err != nil {
		return reply{}, cloneProblem(err, target)
	}
	z, ok := a.Store.ZoneInfo(store.ZoneKey(target))
	role, rerr := r.caller.Role(r, target)
	if rerr != nil || role == "" {
		role = auth.Administrator
		if tenantID != "" && !r.identity.Account.Administrator {
			role = auth.ZoneAdmin
		}
	}
	var view zoneView
	if !ok {
		z = store.ZoneInfo{Zone: target, TenantID: tenantID, Version: result.Version, Newest: result.Version, Sets: len(edits) - 1, DNSSEC: store.DNSSECUnsigned}
		view = viewZone(z, role, nil)
	} else if v, verr := a.zoneOf(r, z, role); verr == nil {
		view = v
	} else {
		view = viewZone(z, role, nil)
	}
	a.security(r, ulog.LevelInfo, "zone cloned", ulog.String("source", nameText(r.zone)), ulog.String("target", view.Name))
	a.audit(r, "zone.clone", view.Name, nameText(r.zone))
	return reply{status: http.StatusCreated, body: view}, nil
}

func cloneProblem(err error, target dns.Name) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		p := invalid("zone_exists", fieldFinding("target", "The zone "+nameText(target)+" already exists."))
		p.detail = "The target zone already exists."
		return p
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		findings := make([]finding, 0, len(e.Items))
		for _, item := range e.Items {
			if otherZone(item.Key, target) {
				findings = append(findings, fieldFinding("target", "The change would affect another zone."))
				continue
			}
			findings = append(findings, fieldFinding("target", detailOf(item)))
		}
		return invalid("invalid_request", findings...)
	}
	return err
}

type tlsaFromPEMResponse struct {
	Record string `json:"record"`
}

// tlsaFromPEM generates a TLSA record value from an X.509 PEM certificate (D-0057).
func (a *API) tlsaFromPEM(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	pemText := f.text("pem", 65536)
	if strings.TrimSpace(pemText) == "" && f.fields["pem"].Kind() == '"' {
		f.fail("pem", "Must contain a PEM-encoded X.509 certificate.")
	}
	if !f.has("usage") {
		f.fail("usage", "Is missing.")
	}
	usage := f.integer("usage", 3, 0)
	if !f.has("selector") {
		f.fail("selector", "Is missing.")
	}
	selector := f.integer("selector", 1, 0)
	if !f.has("matching") {
		f.fail("matching", "Is missing.")
	}
	matching := f.integer("matching", 2, 0)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	rec, err := dns.TLSAFromPEM([]byte(pemText), uint8(usage&0xff), uint8(selector&0xff), uint8(matching&0xff))
	if err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("pem", err.Error()))
	}
	return reply{body: tlsaFromPEMResponse{Record: rec}}, nil
}
