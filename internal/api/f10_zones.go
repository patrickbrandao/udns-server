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
	Format   string              `json:"format"`
	Imported int                 `json:"imported"`
	Skipped  int                 `json:"skipped"`
	DryRun   bool                `json:"dry_run"`
	Warnings []dns.ImportWarning `json:"warnings"`
}

// importZone imports records into r.zone from BIND RFC 1035 or cloud JSON formats (D-0055).
func (a *API) importZone(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	req := auth.Request{Action: auth.EditRecords, Zone: r.zone}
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
	if err := f.done(); err != nil {
		return reply{}, err
	}

	res, err := dns.ImportZone(r.zone, []byte(content), format)
	if err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("content", cut(err.Error())))
	}
	warnings := res.Warnings
	if warnings == nil {
		warnings = []dns.ImportWarning{}
	}

	existing := map[store.Key]store.Version{}
	items, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone})
	if err != nil {
		return reply{}, err
	}
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == "" {
			existing[it.Key] = it.Version
		}
	}

	importedKeys := make(map[store.Key]bool, len(res.RRsets))
	for _, item := range res.RRsets {
		importedKeys[store.RRsetKey(r.zone, item.RRset.Name, item.RRset.Type)] = true
	}

	var edits []store.RRsetEdit
	if overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if k.Name.Equal(r.zone) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.RRsetEdit{EditItem: store.EditItem{Key: k, Base: ver}})
		}
	}
	for _, item := range res.RRsets {
		if len(item.Comment) > maxCommentLen {
			return reply{}, invalid("invalid_request", fieldFinding("content",
				fmt.Sprintf("Comment for %s %s exceeds the maximum length of %d bytes.", item.RRset.Name, item.RRset.Type, maxCommentLen)))
		}
		rr := item.RRset
		k := store.RRsetKey(r.zone, rr.Name, rr.Type)
		disabled := item.Disabled
		if disabled && rr.Name.Equal(r.zone) && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
			disabled = false
			warnings = append(warnings, dns.ImportWarning{
				Name:    rr.Name.String(),
				Type:    rr.Type.String(),
				Message: "apex SOA and NS records cannot be disabled; imported as enabled",
			})
		}
		edits = append(edits, store.RRsetEdit{
			EditItem: store.EditItem{
				Key:   k,
				Base:  existing[k],
				Value: store.Value{RRset: &rr},
			},
			Meta: &store.RRsetMetaPatch{
				SetDisabled: true,
				Disabled:    disabled,
				SetComment:  true,
				Comment:     item.Comment,
			},
		})
	}

	if len(edits) > store.MaxBatchItems {
		return reply{}, invalid("invalid_request", fieldFinding("content",
			fmt.Sprintf("The import produces %d changes, exceeding the atomic limit of %d per operation.", len(edits), store.MaxBatchItems)))
	}

	if len(edits) == 0 {
		// Ensure permission is still valid even on an empty import (e.g. all skipped).
		if err := r.caller.Check(r, req); err != nil {
			return reply{}, err
		}
	} else {
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			return r.caller.Check(ctx, req)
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
		a.audit(r, "zone.import", nameText(r.zone), string(res.Format))
	}
	return reply{body: importZoneResponse{
		Format:   string(res.Format),
		Imported: len(res.RRsets),
		Skipped:  res.Skipped,
		DryRun:   r.dryRun,
		Warnings: warnings,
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

// exportZone exports active records of r.zone as an RFC 1035 BIND Zone File (D-0055).
func (a *API) exportZone(r *request) (reply, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: r.zone}); err != nil {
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
	var data []byte
	if zi.Kind.IsSecondary() {
		sets, err := a.Store.SecondaryRRsets(r, r.zone)
		if err != nil {
			return reply{}, err
		}
		exported := make([]dns.ImportedRRset, 0, len(sets))
		for _, rr := range sets {
			exported = append(exported, dns.ImportedRRset{RRset: rr})
		}
		data = dns.ExportBINDWithMeta(r.zone, exported)
	} else {
		items, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone})
		if err != nil {
			return reply{}, err
		}
		exported := make([]dns.ImportedRRset, 0, len(items))
		for _, it := range items {
			if it.Key.Kind == store.KindRRset && it.Key.View == "" && it.Active && it.Value.RRset != nil {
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
		data = dns.ExportBINDWithMeta(r.zone, exported)
	}
	return reply{
		body:        data,
		contentType: "text/plain; charset=utf-8",
		disposition: `attachment; filename="` + nameText(r.zone) + `.zone"`,
	}, nil
}

// cloneZone creates a new primary zone copying all active editable RRsets from r.zone without DNSSEC keys (D-0057).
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

	reqs := []auth.Request{
		{Action: auth.ManageZone, Zone: r.zone},
		{Action: auth.ManageServer},
		{Action: auth.CreateZone, Zone: target},
	}
	if err := r.caller.Check(r, reqs...); err != nil {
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
		Value: store.Value{Data: []byte(`{}`)},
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
	edit := r.caller.Edit(edits...)
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		return baseAllowed(ctx)
	}
	result, err := a.Store.Commit(r, edit)
	if err != nil {
		return reply{}, cloneProblem(err, target)
	}
	z, ok := a.Store.ZoneInfo(store.ZoneKey(target))
	if !ok {
		z = store.ZoneInfo{Zone: target, Version: result.Version, Newest: result.Version, Sets: len(edits) - 1, DNSSEC: store.DNSSECUnsigned}
	}
	view := viewZone(z, auth.Administrator, nil)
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
