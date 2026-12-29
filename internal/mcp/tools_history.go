package mcp

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	historyPageSize    = 128 << 10
	historyPageChanges = 500
	historyChunkSize   = 64 << 10
)

// contentKinds excludes TSIG keys and permissions from zone history, matching internal/api.
var contentKinds = []store.Kind{store.KindRRset, store.KindZone, store.KindDNSSEC, store.KindDNSSECKey}

type changeView struct {
	Item    string     `json:"item"`
	Action  string     `json:"action"`
	Name    *string    `json:"name"`
	Type    *string    `json:"type"`
	Before  *valueView `json:"before"`
	After   *valueView `json:"after"`
	Applied bool       `json:"applied"`
}

type batchView struct {
	ID      string        `json:"id"`
	Time    time.Time     `json:"time"`
	Author  string        `json:"author"`
	Origin  string        `json:"origin"`
	Server  string        `json:"server"`
	Changes []*changeView `json:"changes"`
}

func viewChange(c store.HistoryChange) *changeView {
	v := &changeView{Item: "rrset", Action: "changed", Applied: !c.Overridden}
	switch c.Key.Kind {
	case store.KindRRset:
		name, typ := relativeText(c.Key.Name, c.Key.Zone), c.Key.Type.String()
		v.Name, v.Type = &name, &typ
		v.Before, v.After = viewValue(c.Key.Type, c.Previous), viewValue(c.Key.Type, c.Value)
		if v.Before == nil {
			v.Action = "created"
		}
	case store.KindZone:
		if v.Item = "zone"; c.Op == store.OpCreate || c.Op == store.OpRecreate {
			v.Action = "created"
		}
	default:
		v.Item = "dnssec"
		return v
	}
	if c.Op == store.OpDelete {
		v.Action = "deleted"
	}
	return v
}

func (s *Server) viewBatch(b store.HistoryBatch) *batchView {
	if len(b.Changes) == 0 {
		return nil
	}
	v := &batchView{
		ID:     b.Version.String(),
		Time:   b.Time.UTC(),
		Author: b.Author,
		Origin: "server",
		Server: b.Origin.String(),
	}
	switch b.Source {
	case store.SourceWeb, store.SourceAPI, store.SourceMCP, store.SourceCLI:
		v.Origin = string(b.Source)
	case store.SourceDNSUpdate:
		v.Origin = "dns_update"
	}
	if b.Origin == s.Store.ServerID() && s.Server != "" {
		v.Server = s.Server
	}
	var dnssec *changeView
	for _, c := range b.Changes {
		change := viewChange(c)
		if change.Item == "dnssec" {
			if dnssec != nil {
				dnssec.Applied = dnssec.Applied || change.Applied
				continue
			}
			dnssec = change
		}
		v.Changes = append(v.Changes, change)
	}
	return v
}

func (s *Server) floor(zone dns.Name, role auth.Role) (store.Version, error) {
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return store.Version{}, notFound()
	}
	if role == auth.Administrator {
		return store.Version{}, nil
	}
	return z.Floor, nil
}

func above(b store.HistoryBatch, floor store.Version) store.HistoryBatch {
	b.Changes = slices.DeleteFunc(b.Changes, func(c store.HistoryChange) bool {
		return b.Version.Less(floor) || c.Created.Zone.Less(floor)
	})
	return b
}

func filterBatchRules(r *request, zone dns.Name, b store.HistoryBatch, hasRules bool) store.HistoryBatch {
	if !hasRules {
		return b
	}
	b.Changes = slices.DeleteFunc(b.Changes, func(c store.HistoryChange) bool {
		if c.Key.Kind != store.KindRRset {
			return true
		}
		ok, err := r.sees(zone, c.Key.View, store.SetID{Name: c.Key.Name.Lower(), Type: c.Key.Type})
		return err != nil || !ok
	})
	return b
}

func (s *Server) toolGetHistory(r *request, args jsontext.Value) (any, error) {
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
	rawName, hasName := f.optionalText("name", maxNameText)
	rawType, hasType := f.optionalText("type", 16)
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}

	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if hasView {
		if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
			return nil, err
		}
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	allowedView, err := r.caller.AllowedViewFunc(r, zone)
	if err != nil {
		return nil, err
	}
	hasRules, err := r.caller.HasRecordRules(r, zone)
	if err != nil {
		return nil, err
	}

	kinds := contentKinds
	var historyAllowedView func(string) bool
	if hasView {
		// Explicit named view: filter strictly in SQL by View and hide default-view zone/DNSSEC changes.
		kinds = []store.Kind{store.KindRRset}
	} else if !allowedView("") {
		// Caller has @default: none — scan only permitted named views and hide default-view zone/DNSSEC changes.
		kinds = []store.Kind{store.KindRRset}
		historyAllowedView = allowedView
	}
	// When !hasView and allowedView("") is true, leave View="" and AllowedView=nil so store.History
	// scopes strictly to the default view (matching restore without view).
	q := store.HistoryQuery{Kinds: kinds, Zone: zone, View: rawView, AllowedView: historyAllowedView, Limit: limit + 1, Size: historyChunkSize}
	if hasName {
		n, wrong := relativeName(rawName, zone)
		if wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("name", wrong))
		}
		q.Name = &n
	}
	if hasType {
		t, wrong := readType(rawType)
		if wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("type", wrong))
		}
		q.Type = t
	}
	if q.Name != nil || q.Type != 0 {
		q.Kinds = []store.Kind{store.KindRRset}
	}

	mark := listMark("get_history", nameText(zone), rawView, rawName, rawType)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}
	if last != "" {
		if q.Before, err = store.ParseVersion(last); err != nil || q.Before.IsZero() {
			return nil, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}

	var free func()
	zone, role, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	floor, err := s.floor(zone, role)
	if err != nil {
		return nil, err
	}

	out, size, changes := page{Items: []json.RawMessage{}}, 0, 0
	full := func() bool {
		return len(out.Items) == limit || size >= historyPageSize || changes >= historyPageChanges
	}
	for {
		if full() && floor.IsZero() && !hasRules {
			q.Limit = 1
		} else if !full() {
			q.Limit = limit - len(out.Items) + 1
		}
		batches, err := s.Store.History(r, q)
		if err != nil {
			return nil, err
		}
		if len(batches) == 0 {
			return out, nil
		}
		for _, b := range batches {
			if b.Version.Less(floor) {
				return out, nil
			}
			filtered := filterBatchRules(r, zone, above(b, floor), hasRules)
			if full() {
				if len(filtered.Changes) == 0 {
					q.Before = b.Version
					continue
				}
				next := encodeCursor(mark, q.Before.String())
				out.NextCursor = &next
				return out, nil
			}
			view := s.viewBatch(filtered)
			if view == nil {
				q.Before = b.Version
				continue
			}
			data, err := json.Marshal(view)
			if err != nil {
				return nil, err
			}
			size += len(data)
			changes += len(view.Changes)
			out.Items = append(out.Items, data)
			q.Before = b.Version
		}
	}
}

func (s *Server) visible(r *request, zone dns.Name, view string, role auth.Role, batch store.Version) error {
	floor, err := s.floor(zone, role)
	if err != nil {
		return err
	}
	next := batch
	if next.Server++; next.Server == 0 {
		next.Time++
	}
	kinds := contentKinds
	if view != "" {
		kinds = []store.Kind{store.KindRRset, store.KindZone}
	}
	found, err := s.Store.History(r, store.HistoryQuery{
		Kinds:       kinds,
		Zone:        zone,
		AllowedView: func(v string) bool { return v == view },
		Before:      next,
		Limit:       1,
	})
	if err != nil {
		return err
	}
	if len(found) == 0 || found[0].Version != batch || len(above(found[0], floor).Changes) == 0 {
		return notFound()
	}
	return nil
}

func (s *Server) toolRestore(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if rawZone == "" && len(f.findings) > 0 {
		for _, k := range []string{"view", "scope", "batch", "name", "type", "value", "version", "dry_run"} {
			f.known[k] = true
		}
		return nil, f.done()
	}
	beforeView := len(f.findings)
	rawView, hasView := f.optionalText("view", 63)
	if hasView && len(f.findings) == beforeView && !store.ValidViewName(rawView) {
		f.fail("view", "Must be a valid named view identifier.")
	}
	zone, role, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if len(f.findings) > 0 {
		for _, k := range []string{"scope", "batch", "name", "type", "value", "version", "dry_run"} {
			f.known[k] = true
		}
		return nil, f.done()
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Editor); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}

	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr
	rawVersion, hasVersion := f.optionalText("version", 64)

	by := r.caller.Edit()
	mayRestore := func(ctx context.Context) error {
		if err := r.caller.CheckView(ctx, zone, rawView, auth.Editor); err != nil {
			return err
		}
		if err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: zone, View: rawView}); err != nil {
			return err
		}
		cur, err := r.caller.Role(ctx, zone)
		if err == nil && !cur.AtLeast(role) {
			return auth.ErrForbidden
		}
		return err
	}

	target := store.Restore{
		Author:  by.Author,
		Source:  by.Source,
		Zone:    store.ZoneViewKey(zone, rawView),
		Allowed: mayRestore,
	}
	target.Scope = store.RestoreScope(f.word("scope", string(store.RestoreSet), string(store.RestoreBatch), string(store.RestoreInstant)))
	target.Batch = f.version("batch")
	if target.Scope == store.RestoreSet {
		id := readSetID(f, zone)
		target.Name, target.Type = id.Name, id.Type
		if rawView != "" && target.Type != 0 && isViewForbiddenType(target.Type) {
			f.fail("type", "%s", sentence(store.ErrViewForbiddenType))
		}
	}
	if target.Scope != store.RestoreInstant && f.has("value") {
		target.After = f.word("value", "before", "after") == "after"
	}
	if target.Scope == "" {
		f.known["name"], f.known["type"], f.known["value"] = true, true, true
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	if !dryRun {
		if !hasVersion || rawVersion == "" {
			return nil, newProblem("version_required", "Send the zone content_version in version, or set dry_run to true.")
		}
		if !isVersion(rawVersion) {
			return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
		}
		target.Newest = versionOf(rawVersion)
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}

	var free func()
	zone, role, free, err = s.hold(r, rawZone, auth.Editor, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	if err := s.visible(r, zone, rawView, role, target.Batch); err != nil {
		return nil, err
	}
	if err := mayRestore(r); err != nil {
		return nil, err
	}
	if !dryRun {
		if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && zi.TenantID != "" {
			if preview, perr := s.Store.PreviewRestore(r, target); perr == nil {
				netAdded := 0
				for _, c := range preview.Changes {
					if c.Key.Kind == store.KindRRset {
						if c.Previous.IsZero() && !c.Value.IsZero() {
							netAdded++
						} else if !c.Previous.IsZero() && c.Value.IsZero() {
							netAdded--
						}
					}
				}
				if netAdded > 0 {
					target.Allowed = func(ctx context.Context) error {
						if err := mayRestore(ctx); err != nil {
							return err
						}
						return r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded)
					}
				}
			}
		}
	}

	run := s.Store.Restore
	if dryRun {
		run = s.Store.PreviewRestore
	}
	done, err := run(r, target)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return nil, s.zoneConflict(r, zone, role)
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return nil, r.refusal(zone, rawView, e.Items, false, -1)
	}
	if err != nil {
		return nil, err
	}
	if dryRun {
		if err := s.visible(r, zone, rawView, role, target.Batch); err != nil {
			return nil, err
		}
	}
	body, err := s.viewResult(r, zone, rawView, done.Result, restoreWarnings(zone, role, done), -1)
	if err != nil {
		return nil, err
	}
	body.ContentVersion = done.Newest.String()
	return body, nil
}

func restoreWarnings(zone dns.Name, role auth.Role, done store.Restoration) []finding {
	places := map[store.Key]int{}
	for i, c := range done.Changes {
		places[c.Key] = i
	}
	place := func(k store.Key, detail string) finding {
		f := finding{Detail: detail}.about(store.SetID{Name: k.Name, Type: k.Type}, zone)
		if i, ok := places[k]; ok {
			f.Index = &i
		}
		return f
	}
	var out []finding
	for _, later := range done.Later {
		out = append(out, place(later.Key, "This set changed again after the batch, at "+
			instantOf(later.Version).Format("2006-01-02 15:04:05")+" UTC. The restoration takes that change away."))
	}
	said := map[store.Kind]bool{}
	for _, not := range done.NotRestored {
		k := not.Key.Kind
		if k == store.KindDNSSECKey {
			k = store.KindDNSSEC
		}
		switch {
		case k == store.KindRRset:
			out = append(out, place(not.Key, "This set does not come back. "+sentence(not.Err)))
			continue
		case said[k], k == store.KindPermission && role != auth.Administrator:
			continue
		}
		said[k] = true
		switch k {
		case store.KindDNSSEC:
			out = append(out, finding{Detail: "DNSSEC stays as it is now: its state and its keys do not come back."})
		case store.KindTSIGKey:
			out = append(out, finding{Detail: "The TSIG keys stay as they are now: the ones that were deleted do not come back."})
		case store.KindPermission:
			out = append(out, finding{Detail: "The permissions in the zone stay as they are now."})
		}
	}
	return out
}
