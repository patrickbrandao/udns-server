package api

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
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
	Name      string   `json:"name"`
	Priority  int      `json:"priority"`
	Networks  []string `json:"networks"`
	Countries []string `json:"countries"`
	Private   bool     `json:"private"`
	Sets      int      `json:"sets"`
	Inactive  int      `json:"inactive"`
	Version   string   `json:"version"`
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
	return viewResponse{
		Name:      v.View,
		Priority:  v.Priority,
		Networks:  nets,
		Countries: countries,
		Private:   v.Private,
		Sets:      v.Sets,
		Inactive:  v.Inactive,
		Version:   v.Version.String(),
	}
}

// isViewForbiddenType reports whether a record type cannot be overridden in a named view (specs/017, D-0053).
func isViewForbiddenType(t dns.Type) bool {
	switch t {
	case dns.TypeSOA, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
		return true
	}
	return false
}

// viewParam reads the optional query parameter ?view=<name> on RRset and batch routes.
// An omitted parameter selects the default view (""). ACME-only tokens cannot access named views.
func (r *request) viewParam() (string, error) {
	if !r.query.Has("view") {
		return "", nil
	}
	if r.identity.ACMEOnly {
		return "", newProblem("credential_not_accepted", "A token restricted to ACME challenges can only access the default view.")
	}
	view := r.query.Get("view")
	if !store.ValidViewName(view) {
		return "", malformed("The parameter view must be a valid named view identifier.")
	}
	return view, nil
}

// viewEdit builds a store.Edit for creating, updating or deleting a named view item,
// re-checking Editor (or Administrator) permission on the zone in the write turn (specs/010).
func viewEdit(r *request, item store.EditItem) store.Edit {
	edit := r.caller.Edit(item)
	zone := r.zone
	edit.Allowed = func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecords, Zone: zone})
	}
	return edit
}

func readViewInput(f *form, needName bool) (string, store.ViewData) {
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
			networks = append(networks, p.Masked().String())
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

	return name, store.ViewData{
		Priority:  priority,
		Networks:  networks,
		Countries: countries,
		Private:   private,
	}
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
	var items []jsontext.Value
	if v.Kind() != '[' || json.Unmarshal(v, &items) != nil || len(items) > most {
		f.fail(name, "Must be a list of at most %d items.", most)
		return nil
	}
	out := make([]optionalText, len(items))
	for i, item := range items {
		var s string
		if item.Kind() != '"' || json.Unmarshal(item, &s) != nil {
			f.item(name, i, "Must be a text.")
			continue
		}
		out[i] = optionalText{value: s, ok: true}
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
	items := make([]viewResponse, len(views))
	for i, v := range views {
		items[i] = formatView(v)
	}
	return reply{body: map[string]any{"items": items}}, nil
}

func (a *API) getView(r *request) (reply, error) {
	name := r.params[1]
	if !store.ValidViewName(name) {
		return reply{}, notFound()
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		return reply{}, notFound()
	}
	return reply{body: formatView(v), version: v.Version}, nil
}

func (a *API) createView(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	name, data := readViewInput(f, true)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	encoded, err := store.EncodeViewData(data)
	if err != nil {
		return reply{}, invalid("invalid_request", finding{Detail: sentence(err)})
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	result, err := a.Store.Commit(r, viewEdit(r, store.EditItem{
		Key:   store.ZoneViewKey(r.zone, name),
		Value: store.Value{Data: encoded},
	}))
	if err != nil {
		return reply{}, viewCreateProblem(err)
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		parsed, _ := store.ParseViewData(encoded)
		v = store.ViewInfo{
			Zone:      r.zone,
			View:      name,
			Version:   result.Version,
			Priority:  parsed.Priority,
			Networks:  parsed.Networks,
			Countries: parsed.Countries,
		}
	}
	a.security(r, ulog.LevelInfo, "view created",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", name),
		ulog.Int("priority", v.Priority),
	)
	a.audit(r, "view.create", nameText(r.zone)+"/"+name,
		fmt.Sprintf("priority=%d networks=%d countries=%d", v.Priority, len(v.Networks), len(v.Countries)))
	return reply{status: http.StatusCreated, body: formatView(v), version: v.Version}, nil
}

func viewCreateProblem(err error) error {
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
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	_, data := readViewInput(f, false)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	encoded, err := store.EncodeViewData(data)
	if err != nil {
		return reply{}, invalid("invalid_request", finding{Detail: sentence(err)})
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	result, err := a.Store.Commit(r, viewEdit(r, store.EditItem{
		Key:   store.ZoneViewKey(r.zone, name),
		Base:  r.base,
		Value: store.Value{Data: encoded},
	}))
	if err != nil {
		return reply{}, a.viewWriteProblem(r, name, err)
	}
	v, ok := a.Store.ViewInfo(r.zone, name)
	if !ok {
		parsed, _ := store.ParseViewData(encoded)
		v = store.ViewInfo{
			Zone:      r.zone,
			View:      name,
			Version:   result.Version,
			Priority:  parsed.Priority,
			Networks:  parsed.Networks,
			Countries: parsed.Countries,
		}
	}
	a.security(r, ulog.LevelInfo, "view updated",
		ulog.String("zone", nameText(r.zone)),
		ulog.String("view", name),
		ulog.Int("priority", v.Priority),
	)
	a.audit(r, "view.update", nameText(r.zone)+"/"+name,
		fmt.Sprintf("priority=%d networks=%d countries=%d", v.Priority, len(v.Networks), len(v.Countries)))
	return reply{body: formatView(v), version: v.Version}, nil
}

func (a *API) deleteView(r *request) (reply, error) {
	if err := a.requireWritableZone(r); err != nil {
		return reply{}, err
	}
	name := r.params[1]
	if !store.ValidViewName(name) {
		return reply{}, notFound()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.EditRecords, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	_, err := a.Store.Commit(r, viewEdit(r, store.EditItem{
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
		return conflict("view", formatView(cur))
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
			findings[i] = finding{Detail: detailOf(item)}
		}
		return invalid("invalid_request", findings...)
	}
	return err
}
