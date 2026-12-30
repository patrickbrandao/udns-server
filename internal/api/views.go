package api

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// viewResponse is the schema View of the contract.
type viewResponse struct {
	Name              string                `json:"name"`
	Priority          int                   `json:"priority"`
	Networks          []string              `json:"networks"`
	Countries         []string              `json:"countries"`
	Private           bool                  `json:"private"`
	Sets              int                   `json:"sets"`
	Inactive          int                   `json:"inactive"`
	RecordGroups      []string              `json:"record_groups"`
	GroupWarnings     []groupWarningView    `json:"group_warnings,omitempty"`
	GenerateRuleCount int                   `json:"generate_rule_count"`
	GenerateWarnings  []GenerateWarningView `json:"generate_warnings,omitempty"`
	Role              string                `json:"role,omitempty"`
	Version           string                `json:"version"`
}

func formatView(v store.ViewInfo) viewResponse {
	nets := slices.Clone(v.Networks)
	if nets == nil {
		nets = []string{}
	}
	countries := slices.Clone(v.Countries)
	if countries == nil {
		countries = []string{}
	}
	groups := slices.Clone(v.RecordGroups)
	if groups == nil {
		groups = []string{}
	}
	return viewResponse{
		Name:              v.View,
		Priority:          v.Priority,
		Networks:          nets,
		Countries:         countries,
		Private:           v.Private,
		Sets:              v.Sets,
		Inactive:          v.Inactive,
		RecordGroups:      groups,
		GroupWarnings:     toGroupWarnings(v.Zone, v.GroupWarnings),
		GenerateRuleCount: v.GenerateRulesCount + v.PairedGenerateRulesCount,
		GenerateWarnings:  SanitizeGenerateWarnings(v.GenerateWarnings, nil, nil),
		Version:           v.Version.String(),
	}
}

func (a *API) formatViewFor(r *request, v store.ViewInfo) (viewResponse, error) {
	res := formatView(v)
	if r != nil && r.caller != nil {
		if role, err := r.caller.ViewRole(r, v.Zone, v.View); err == nil {
			if p := defaultViewRolePtr(role); p != nil {
				res.Role = *p
			}
		}
		if len(res.RecordGroups) > 0 {
			vis := make([]string, 0, len(res.RecordGroups))
			for _, g := range res.RecordGroups {
				if r.caller.CanSeeGroup(r, g) {
					vis = append(vis, g)
				}
			}
			res.RecordGroups = vis
		}
		if len(res.GroupWarnings) > 0 {
			vis := make([]groupWarningView, 0, len(res.GroupWarnings))
			for _, w := range res.GroupWarnings {
				if w.SourceGroup == "" || r.caller.CanSeeGroup(r, w.SourceGroup) {
					vis = append(vis, w)
				}
			}
			res.GroupWarnings = vis
		}
		rawGenWarns := a.Store.GenerateWarnings(v.Zone, v.View, a.effectiveMaxXFRExpand())
		if len(rawGenWarns) > 0 {
			rules, lerr := a.Store.ListGenerateRules(r, v.Zone, v.View)
			if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
				return viewResponse{}, lerr
			}
			res.GenerateWarnings = SanitizeGenerateWarnings(rawGenWarns, rules, func(targetZone dns.Name, targetView string) bool {
				return canCallerReadZoneView(r, r.caller, targetZone, targetView)
			})
		} else {
			res.GenerateWarnings = nil
		}
	}
	return res, nil
}

// isViewForbiddenType reports whether a record type cannot be overridden in a named view (specs/017, D-0053).
func isViewForbiddenType(t dns.Type) bool {
	switch t {
	case dns.TypeSOA, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
		return true
	}
	return false
}

// viewParam reads the optional query parameter ?view=<name> on RRset, batch, history, restore, import and export routes.
// An omitted parameter selects the default view (""). ACME-only tokens and tokens restricted by granular rules
// without explicit view grants cannot access named views (specs/022 §3).
func (r *request) viewParam() (string, error) {
	if !r.query.Has("view") {
		return "", nil
	}
	if r.identity.ACMEOnly {
		return "", newProblem("credential_not_accepted", "A token restricted to ACME challenges can only access the default view.")
	}
	if r.identity.HasRules && !r.identity.HasViews {
		return "", newProblem("forbidden", "A token restricted by granular rules can only access the default view.")
	}
	view := r.query.Get("view")
	if !store.ValidViewName(view) {
		return "", malformed("The parameter view must be a valid named view identifier.")
	}
	r.view = view
	return view, nil
}

// viewEdit builds a store.Edit for deleting a named view item, re-checking ManageViews capability
// and writable ZoneKind in the write turn (specs/010, specs/019, specs/022).
func (a *API) viewEdit(r *request, item store.EditItem) store.Edit {
	edit := r.caller.Edit(item)
	zone := r.zone
	viewName := item.Key.View
	edit.Allowed = func(ctx context.Context) error {
		if err := a.requireWritableZone(r); err != nil {
			return err
		}
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageViews, Zone: zone, View: viewName}); err != nil {
			return err
		}
		return r.caller.CheckView(ctx, zone, viewName, auth.Viewer)
	}
	return edit
}

func readViewInput(f *form, needName bool) (string, store.ViewData, bool, *problem) {
	var name string
	if needName {
		before := len(f.findings)
		name = f.text("name", 63)
		if len(f.findings) == before {
			switch {
			case name == "default":
				f.fail("name", "The name default is reserved for the default view.")
			case !store.ValidViewName(name):
				f.fail("name", "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.")
			}
		}
	}

	var priority int
	if v := f.value("priority"); v != nil {
		var n int
		if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < store.MinViewPriority || n > store.MaxViewPriority {
			f.fail("priority", "Must be a whole number from %d to %d.", store.MinViewPriority, store.MaxViewPriority)
		} else {
			priority = n
		}
	}

	beforeConds := len(f.findings)
	var networks []string
	if f.has("networks") {
		raw := f.optionalTexts("networks", store.MaxViewNetworks)
		for i, item := range raw {
			if !item.ok {
				continue
			}
			p, err := netip.ParsePrefix(item.value)
			if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
				f.item("networks", i, "Must be a valid IPv4 or IPv6 CIDR prefix.")
				continue
			}
			networks = append(networks, store.NormalizeViewPrefix(p).String())
		}
	}

	var countries []string
	if f.has("countries") {
		raw := f.optionalTexts("countries", store.MaxViewCountries)
		for i, item := range raw {
			if !item.ok {
				continue
			}
			if !isASCIIAlpha2(item.value) {
				f.item("countries", i, "Must be an ISO 3166-1 alpha-2 country code.")
				continue
			}
			countries = append(countries, item.value)
		}
	}

	if len(f.findings) == beforeConds && len(networks) == 0 && len(countries) == 0 {
		f.fail("networks", "At least one network or country is required.")
	}

	var private bool
	if f.has("private") {
		private = f.boolean("private")
	}

	var recordGroups []string
	var hasRecordGroups bool
	var groupErr *problem
	if f.has("record_groups") {
		hasRecordGroups = true
		recordGroups, groupErr = readRecordGroupList(f, "record_groups")
	}

	return name, store.ViewData{
		Priority:     priority,
		Networks:     networks,
		Countries:    countries,
		Private:      private,
		RecordGroups: recordGroups,
	}, hasRecordGroups, groupErr
}

type optionalText struct {
	value string
	ok    bool
}

// optionalTexts reads a JSON array of 0 to most strings from a field that has already been checked with f.has.
// Non-string elements record a finding and are returned with ok=false; empty strings return ok=true so domain
// validators reject them with their array index.
func (f *form) optionalTexts(name string, most int) []optionalText {
	v := f.fields[name]
	if v.Kind() != '[' {
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(v))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '[' {
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	before := len(f.findings)
	var out []optionalText
	for dec.PeekKind() != ']' {
		if len(out) >= most {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of at most %d items.", most)
			return nil
		}
		raw, err := dec.ReadValue()
		if err != nil {
			f.findings = f.findings[:before]
			f.fail(name, "Must be a list of at most %d items.", most)
			return nil
		}
		var s string
		if raw.Kind() != '"' || json.Unmarshal(raw, &s) != nil {
			f.item(name, len(out), "Must be a text.")
			out = append(out, optionalText{})
			continue
		}
		out = append(out, optionalText{value: s, ok: true})
	}
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != ']' {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		f.findings = f.findings[:before]
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	return out
}

func isASCIIAlpha2(s string) bool {
	if len(s) != 2 {
		return false
	}
	isLetter := func(c byte) bool { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }
	return isLetter(s[0]) && isLetter(s[1])
}

func (a *API) listViews(r *request) (reply, error) {
	views, err := a.Store.ListViews(r, r.zone)
	if err != nil {
		return reply{}, err
	}
	items := make([]viewResponse, 0, len(views))
	for _, v := range views {
		vr, err := r.caller.ViewRole(r, r.zone, v.View)
		if err != nil {
			return reply{}, err
		}
		if !vr.AtLeast(auth.Viewer) {
			continue
		}
		item, ferr := a.formatViewFor(r, v)
		if ferr != nil {
			return reply{}, ferr
		}
		items = append(items, item)
	}
	return reply{body: map[string]any{"items": items}}, nil
}

func (a *API) getView(r *request) (reply, error) {
	name := r.params[1]
	if !store.ValidViewName(name) {
		return reply{}, notFound()
	}
	if err := r.caller.CheckView(r, r.zone, name, auth.Viewer); err != nil {
		return reply{}, err
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		return reply{}, notFound()
	}
	body, ferr := a.formatViewFor(r, v)
	if ferr != nil {
		return reply{}, ferr
	}
	return reply{body: body, version: v.Version}, nil
}

func (a *API) createView(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	name, data, _, groupErr := readViewInput(f, true)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if groupErr != nil {
		return reply{}, groupErr
	}
	encoded, err := store.EncodeViewData(data)
	if err != nil {
		if errors.Is(err, store.ErrTooManyRecordGroups) || errors.Is(err, store.ErrDuplicateRecordGroup) {
			return reply{}, err
		}
		return reply{}, invalid("invalid_request", finding{Detail: sentence(err)})
	}
	checkCreate := func(ctx context.Context) error {
		if err := a.requireWritableZone(r); err != nil {
			return err
		}
		reqs := []auth.Request{{Action: auth.ManageViews, Zone: r.zone, View: name}}
		if len(data.RecordGroups) > 0 {
			reqs = append(reqs, auth.Request{Action: auth.ManageGroupsBinding, Zone: r.zone, View: name})
		}
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		existing, err := a.Store.ListViews(ctx, r.zone)
		if err != nil {
			return err
		}
		return r.caller.CheckTenantViewCreate(ctx, r.zone, len(existing))
	}
	if err := checkCreate(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.SetViewOptions(r, store.ViewOptionsChange{
		Author:  by.Author,
		Source:  by.Source,
		Zone:    r.zone,
		View:    name,
		Data:    data,
		Allowed: checkCreate,
		CheckGroup: func(ctx context.Context, group string) error {
			return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
		},
	})
	if err != nil {
		return reply{}, viewCreateProblem(r.zone, err)
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		parsed, _ := store.ParseViewData(encoded)
		v = store.ViewInfo{
			Zone:         r.zone,
			View:         name,
			Version:      result.Version,
			Priority:     parsed.Priority,
			Networks:     parsed.Networks,
			Countries:    parsed.Countries,
			Private:      parsed.Private,
			RecordGroups: parsed.RecordGroups,
		}
	}
	a.security(r, ulog.LevelInfo, "view created",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", name),
		ulog.Int("priority", v.Priority),
	)
	a.audit(r, "view.create", nameText(r.zone)+"/"+name,
		fmt.Sprintf("priority=%d networks=%d countries=%d groups=%d", v.Priority, len(v.Networks), len(v.Countries), len(v.RecordGroups)))
	body, ferr := a.formatViewFor(r, v)
	if ferr != nil {
		return reply{}, ferr
	}
	return reply{status: http.StatusCreated, body: body, version: v.Version}, nil
}

func viewCreateProblem(zone dns.Name, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return invalid("name_in_use", fieldFinding("name", "This zone already has a view with this name."))
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		for _, item := range e.Items {
			switch {
			case errors.Is(item.Err, store.ErrTooManyViews):
				return invalid("limit_reached", finding{Detail: fmt.Sprintf("A zone can have at most %d named views.", store.MaxViewsPerZone)})
			case errors.Is(item.Err, store.ErrNoOwner):
				return notFound()
			}
		}
		findings := make([]finding, len(e.Items))
		for i, item := range e.Items {
			if otherZone(item.Key, zone) {
				findings[i] = finding{Detail: "The change would affect another zone."}
				continue
			}
			findings[i] = finding{Detail: detailOf(item)}
		}
		return invalid("invalid_request", findings...)
	}
	return err
}

func (a *API) putView(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	name := r.params[1]
	if !store.ValidViewName(name) {
		return reply{}, notFound()
	}
	if err := r.caller.CheckView(r, r.zone, name, auth.Viewer); err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	_, data, hasRecordGroups, groupErr := readViewInput(f, false)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if groupErr != nil {
		return reply{}, groupErr
	}
	if !hasRecordGroups {
		if cur, ok := a.Store.ViewInfo(r.zone, name); ok {
			data.RecordGroups = slices.Clone(cur.RecordGroups)
		}
	}
	encoded, err := store.EncodeViewData(data)
	if err != nil {
		if errors.Is(err, store.ErrTooManyRecordGroups) || errors.Is(err, store.ErrDuplicateRecordGroup) {
			return reply{}, err
		}
		return reply{}, invalid("invalid_request", finding{Detail: sentence(err)})
	}
	checkPut := func(ctx context.Context) error {
		if err := a.requireWritableZone(r); err != nil {
			return err
		}
		reqs := []auth.Request{{Action: auth.ManageViews, Zone: r.zone, View: name}}
		if hasRecordGroups {
			reqs = append(reqs, auth.Request{Action: auth.ManageGroupsBinding, Zone: r.zone, View: name})
		}
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		return r.caller.CheckView(ctx, r.zone, name, auth.Viewer)
	}
	if err := checkPut(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.SetViewOptions(r, store.ViewOptionsChange{
		Author:  by.Author,
		Source:  by.Source,
		Zone:    r.zone,
		View:    name,
		Base:    r.base,
		Data:    data,
		Allowed: checkPut,
		CheckGroup: func(ctx context.Context, group string) error {
			return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
		},
	})
	if err != nil {
		return reply{}, a.viewWriteProblem(r, name, err)
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		parsed, _ := store.ParseViewData(encoded)
		v = store.ViewInfo{
			Zone:         r.zone,
			View:         name,
			Version:      result.Version,
			Priority:     parsed.Priority,
			Networks:     parsed.Networks,
			Countries:    parsed.Countries,
			Private:      parsed.Private,
			RecordGroups: parsed.RecordGroups,
		}
	}
	a.security(r, ulog.LevelInfo, "view updated",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", name),
		ulog.Int("priority", v.Priority),
	)
	a.audit(r, "view.update", nameText(r.zone)+"/"+name,
		fmt.Sprintf("priority=%d networks=%d countries=%d groups=%d", v.Priority, len(v.Networks), len(v.Countries), len(v.RecordGroups)))
	body, ferr := a.formatViewFor(r, v)
	if ferr != nil {
		return reply{}, ferr
	}
	return reply{body: body, version: v.Version}, nil
}

func (a *API) deleteView(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	name := r.params[1]
	if !store.ValidViewName(name) {
		return reply{}, notFound()
	}
	if err := r.caller.CheckView(r, r.zone, name, auth.Viewer); err != nil {
		return reply{}, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageViews, Zone: r.zone, View: name}); err != nil {
		return reply{}, err
	}
	_, err := a.Store.Commit(r, a.viewEdit(r, store.EditItem{
		Key:  store.ZoneViewKey(r.zone, name),
		Base: r.base,
	}))
	if err != nil {
		return reply{}, a.viewWriteProblem(r, name, err)
	}
	a.security(r, ulog.LevelInfo, "view deleted",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", name),
	)
	a.audit(r, "view.delete", nameText(r.zone)+"/"+name, "")
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) viewWriteProblem(r *request, name string, err error) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		cur, exists := a.Store.ViewInfo(r.zone, name)
		if !exists {
			return notFound()
		}
		body, ferr := a.formatViewFor(r, cur)
		if ferr != nil {
			return ferr
		}
		return conflict("view", body)
	}
	if errors.Is(err, store.ErrNotExist) {
		return notFound()
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		for _, item := range e.Items {
			if errors.Is(item.Err, store.ErrNoOwner) || errors.Is(item.Err, store.ErrNotExist) {
				return notFound()
			}
		}
		findings := make([]finding, len(e.Items))
		for i, item := range e.Items {
			if otherZone(item.Key, r.zone) {
				findings[i] = finding{Detail: "The change would affect another zone."}
				continue
			}
			findings[i] = finding{Detail: detailOf(item)}
		}
		return invalid("invalid_request", findings...)
	}
	return err
}
