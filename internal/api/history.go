package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// changeView is the schema HistoryChange of the contract.
type changeView struct {
	Item    string     `json:"item"`
	Action  string     `json:"action"`
	Name    *string    `json:"name"`
	Type    *string    `json:"type"`
	Before  *valueView `json:"before"`
	After   *valueView `json:"after"`
	Applied bool       `json:"applied"`
}

// batchView is the schema Batch of the contract.
type batchView struct {
	ID      string        `json:"id"`
	Time    time.Time     `json:"time"`
	Author  string        `json:"author"`
	Origin  string        `json:"origin"`
	Server  string        `json:"server"`
	Changes []*changeView `json:"changes"`
}

// contentKinds are the kinds of items that the history of a zone shows. TSIG keys and permissions have the audit, which
// is for administrators.
var contentKinds = []store.Kind{store.KindRRset, store.KindZone, store.KindDNSSEC, store.KindDNSSECKey}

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
		// The state of DNSSEC and each key are items of their own; for who reads, they are one thing that changed.
		v.Item = "dnssec"
		return v
	}
	if c.Op == store.OpDelete {
		v.Action = "deleted"
	}
	return v
}

// viewBatch writes a batch with what the caller may see of it, or returns nil when that is nothing.
func (a *API) viewBatch(b store.HistoryBatch) *batchView {
	if len(b.Changes) == 0 {
		return nil
	}
	v := &batchView{ID: b.Version.String(), Time: b.Time.UTC(), Author: b.Author, Origin: "server", Server: b.Origin.String()}
	switch b.Source {
	case store.SourceWeb, store.SourceAPI, store.SourceMCP, store.SourceCLI:
		v.Origin = string(b.Source)
	case store.SourceDNSUpdate:
		v.Origin = "dns_update"
	}
	if b.Origin == a.Store.ServerID() {
		v.Server = a.Server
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

// floor returns the version that the history begins at, for the caller: who is not an administrator does not see what
// another zone of the same name had, before this one was created.
func (a *API) floor(r *request) (store.Version, error) {
	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return store.Version{}, notFound()
	}
	if r.role == auth.Administrator {
		return store.Version{}, nil
	}
	return z.Floor, nil
}

// above takes out of a batch what is from before the floor. A server that did not know that the zone had been created
// again may have changed the old one later.
func above(b store.HistoryBatch, floor store.Version) store.HistoryBatch {
	b.Changes = slices.DeleteFunc(b.Changes, func(c store.HistoryChange) bool {
		return b.Version.Less(floor) || c.Created.Zone.Less(floor)
	})
	return b
}

const (
	// historyPageSize ends a page of history earlier than pageSize, so reading batches with many changes does not
	// hold the database for long and delay other requests.
	historyPageSize = 128 << 10
	// historyPageChanges ends a page of history once it already has so many changes, even when each change is small.
	historyPageChanges = 500
	// historyChunkSize bounds how many bytes store.History reads in one transaction.
	historyChunkSize = 64 << 10
)

// filterBatchRules removes RRset changes outside the caller's record_rules scope.
func filterBatchRules(r *request, b store.HistoryBatch, hasRules bool) store.HistoryBatch {
	if !hasRules {
		return b
	}
	b.Changes = slices.DeleteFunc(b.Changes, func(c store.HistoryChange) bool {
		if c.Key.Kind != store.KindRRset {
			return true
		}
		ok, err := r.sees(c.Key.View, store.SetID{Name: c.Key.Name.Lower(), Type: c.Key.Type})
		return err != nil || !ok
	})
	return b
}

func (a *API) listHistory(r *request) (reply, error) {
	view, err := r.viewParam()
	if err != nil {
		return reply{}, err
	}
	if view != "" {
		if err := r.caller.CheckView(r, r.zone, view, auth.Viewer); err != nil {
			return reply{}, err
		}
		if _, ok := a.Store.ViewInfo(r.zone, view); !ok {
			return reply{}, notFound()
		}
	}
	allowedView, err := r.caller.AllowedViewFunc(r, r.zone)
	if err != nil {
		return reply{}, err
	}
	hasRules, err := r.caller.HasRecordRules(r, r.zone)
	if err != nil {
		return reply{}, err
	}
	limit, last, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	kinds := contentKinds
	var historyAllowedView func(string) bool
	if view != "" {
		// Explicit named view: filter strictly in SQL by View and hide default-view zone/DNSSEC changes.
		kinds = []store.Kind{store.KindRRset}
	} else if !allowedView("") {
		// Caller has @default: none — scan only permitted named views and hide default-view zone/DNSSEC changes.
		kinds = []store.Kind{store.KindRRset}
		historyAllowedView = allowedView
	}
	// When view == "" and allowedView("") is true, leave View="" and AllowedView=nil so store.History
	// scopes strictly to the default view (matching ViewQuery in openapi.yaml and POST /restore).
	q := store.HistoryQuery{Kinds: kinds, Zone: r.zone, View: view, AllowedView: historyAllowedView, Limit: limit + 1, Size: historyChunkSize}
	if last != "" {
		if q.Before, err = store.ParseVersion(last); err != nil || q.Before.IsZero() {
			return reply{}, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}
	filter, err := r.setFilter()
	if err != nil {
		return reply{}, err
	}
	if q.Name, q.Type = filter.name, filter.typ; q.Name != nil || q.Type != 0 {
		q.Kinds = []store.Kind{store.KindRRset}
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	floor, err := a.floor(r)
	if err != nil {
		return reply{}, err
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
		batches, err := a.Store.History(r, q)
		if err != nil {
			return reply{}, err
		}
		if len(batches) == 0 {
			return reply{body: out}, nil
		}
		for _, b := range batches {
			if b.Version.Less(floor) {
				return reply{body: out}, nil // so is everything after it, which may be a long past
			}
			filtered := filterBatchRules(r, above(b, floor), hasRules)
			if full() {
				if len(filtered.Changes) == 0 {
					q.Before = b.Version
					continue
				}
				next := r.cursor(q.Before.String())
				out.NextCursor = &next
				return reply{body: out}, nil
			}
			viewBatch := a.viewBatch(filtered)
			if viewBatch == nil {
				q.Before = b.Version
				continue
			}
			data, err := json.Marshal(viewBatch)
			if err != nil {
				return reply{}, err
			}
			size += len(data)
			changes += len(viewBatch.Changes)
			out.Items = append(out.Items, data)
			q.Before = b.Version
		}
	}
}

// visible checks that a batch is in the history that the caller sees for view. For the others, it does not exist.
func (a *API) visible(r *request, view string, batch store.Version) error {
	floor, err := a.floor(r)
	if err != nil {
		return err
	}
	next := batch // the version just after it
	if next.Server++; next.Server == 0 {
		next.Time++
	}
	kinds := contentKinds
	if view != "" {
		kinds = []store.Kind{store.KindRRset, store.KindZone}
	}
	found, err := a.Store.History(r, store.HistoryQuery{
		Kinds:       kinds,
		Zone:        r.zone,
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

func (a *API) restoreZone(r *request) (reply, error) {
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
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	mayRestore := func(ctx context.Context) error {
		return r.mayRestoreView(ctx, view)
	}
	target := store.Restore{Author: by.Author, Source: by.Source, Zone: store.ZoneViewKey(r.zone, view), Newest: r.base, Allowed: mayRestore}
	target.Scope = store.RestoreScope(f.word("scope", string(store.RestoreSet), string(store.RestoreBatch), string(store.RestoreInstant)))
	target.Batch = f.version("batch")
	if target.Scope == store.RestoreSet {
		id := r.readSetID(f)
		target.Name, target.Type = id.Name, id.Type
		if view != "" && target.Type != 0 && isViewForbiddenType(target.Type) {
			f.fail("type", "%s", sentence(store.ErrViewForbiddenType))
		}
	}
	if target.Scope != store.RestoreInstant && f.has("value") {
		target.After = f.word("value", "before", "after") == "after"
	}
	if target.Scope == "" { // it is what is wrong
		f.known["name"], f.known["type"], f.known["value"] = true, true, true
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	if err := a.visible(r, view, target.Batch); err != nil {
		return reply{}, err
	}
	if err := mayRestore(r); err != nil {
		return reply{}, err
	}
	if !r.dryRun {
		if zi, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone)); ok && zi.TenantID != "" {
			if preview, perr := a.Store.PreviewRestore(r, target); perr == nil {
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
	run := a.Store.Restore
	if r.dryRun {
		run = a.Store.PreviewRestore
	}
	done, err := run(r, target)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return reply{}, a.zoneConflict(r)
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		return reply{}, r.refusal(e.Items, false, -1)
	}
	if err != nil {
		return reply{}, err
	}
	if r.dryRun {
		// If the zone was created again meanwhile, the answer may have what the old one had.
		if err := a.visible(r, view, target.Batch); err != nil {
			return reply{}, err
		}
	}
	body, err := a.viewResult(r, done.Result, r.restoreWarnings(done), -1)
	if err != nil {
		return reply{}, err
	}
	body.ContentVersion = done.Newest.String()
	return reply{body: body, version: done.Newest}, nil
}

// mayRestoreView checks the permission to restore view, also in the turn of the restoration to be written.
// The role has to be at least the one that the request began with: what visible let through depends on it.
func (r *request) mayRestoreView(ctx context.Context, view string) error {
	if err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: r.zone, View: view}); err != nil {
		return err
	}
	role, err := r.caller.Role(ctx, r.zone)
	if err == nil && !role.AtLeast(r.role) {
		err = auth.ErrForbidden
	}
	return err
}

// restoreWarnings says what a restoration takes away, and what it does not bring back.
func (r *request) restoreWarnings(done store.Restoration) []finding {
	places := map[store.Key]int{}
	for i, c := range done.Changes {
		places[c.Key] = i
	}
	place := func(k store.Key, detail string) finding {
		f := finding{Detail: detail}.about(store.SetID{Name: k.Name, Type: k.Type}, r.zone)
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
		case said[k], k == store.KindPermission && r.role != auth.Administrator:
			continue // who sees the permissions is told so, and nobody is told of which ones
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
