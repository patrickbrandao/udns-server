package api

import (
	"context"
	"errors"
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
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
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

	req := auth.Request{Action: auth.EditRecords, Zone: r.zone}
	if err := r.caller.Check(r, req); err != nil {
		return reply{}, err
	}
	res, err := dns.ImportZone(r.zone, []byte(content), format)
	if err != nil {
		return reply{}, invalid("invalid_request", fieldFinding("content", err.Error()))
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

	importedKeys := map[store.Key]bool{}
	var edits []store.EditItem
	for _, item := range res.RRsets {
		rr := item.RRset
		k := store.RRsetKey(r.zone, rr.Name, rr.Type)
		importedKeys[k] = true
		edits = append(edits, store.EditItem{
			Key:   k,
			Base:  existing[k],
			Value: store.Value{RRset: &rr},
		})
	}
	if overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if k.Name.Equal(r.zone) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.EditItem{Key: k, Base: ver})
		}
	}

	const maxChunk = 900
	if len(edits) == 0 {
		// Ensure permission is still valid even on an empty import (e.g. all skipped).
		if err := r.caller.Check(r, req); err != nil {
			return reply{}, err
		}
	} else {
		for start := 0; start < len(edits); start += maxChunk {
			end := min(start+maxChunk, len(edits))
			edit := r.caller.Edit(edits[start:end]...)
			baseAllowed := edit.Allowed
			edit.Allowed = func(ctx context.Context) error {
				if err := r.caller.Check(ctx, req); err != nil {
					return err
				}
				return baseAllowed(ctx)
			}
			var commitErr error
			if r.dryRun {
				_, commitErr = a.Store.Preview(r, edit)
			} else {
				_, commitErr = a.Store.Commit(r, edit)
			}
			if commitErr != nil {
				if e, ok := errors.AsType[*store.InvalidError](commitErr); ok {
					var findings []finding
					for _, item := range e.Items {
						findings = append(findings, fieldFinding("content", detailOf(item)))
					}
					return reply{}, invalid("invalid_request", findings...)
				}
				return reply{}, commitErr
			}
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

// exportZone exports r.zone as an RFC 1035 BIND Zone File (D-0055).
func (a *API) exportZone(r *request) (reply, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	if _, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); !ok {
		return reply{}, notFound()
	}
	items, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone})
	if err != nil {
		return reply{}, err
	}
	var sets []dns.RRset
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == "" && it.Value.RRset != nil {
			sets = append(sets, *it.Value.RRset)
		}
	}
	z, _ := dns.NewZone(r.zone, sets)
	data := dns.ExportBIND(z)
	return reply{
		body:        data,
		contentType: "text/plain; charset=utf-8",
		disposition: `attachment; filename="` + nameText(r.zone) + `.zone"`,
	}, nil
}

// cloneZone creates a new zone copying all active RRsets from r.zone without DNSSEC keys (D-0057).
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
	if _, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); !ok {
		return reply{}, notFound()
	}
	srcItems, err := a.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &r.zone})
	if err != nil {
		return reply{}, err
	}
	if len(srcItems) == 0 {
		return reply{}, notFound()
	}
	edits := []store.EditItem{
		{Key: store.ZoneKey(target), Value: store.Value{Data: []byte(`{}`)}},
	}
	for _, it := range srcItems {
		if it.Key.Kind != store.KindRRset || it.Key.View != "" || it.Value.RRset == nil {
			continue
		}
		if !it.Key.Type.Editable() {
			continue
		}
		rel := relativeText(it.Key.Name, r.zone)
		newOwner, err := dns.ParseRelativeName(rel, target)
		if err != nil {
			continue
		}
		var recs []string
		for rec := range it.Value.RRset.Records() {
			recs = append(recs, recordText(rec.Type, rec.Data))
		}
		rr, err := dns.ParseRRset(newOwner, it.Key.Type, it.Value.RRset.TTL, recs, target)
		if err != nil {
			continue
		}
		edits = append(edits, store.EditItem{
			Key:   store.RRsetKey(target, newOwner, it.Key.Type),
			Value: store.Value{RRset: &rr},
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
		return reply{}, creationProblem(err, []dns.Name{target})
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
