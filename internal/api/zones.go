package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// zoneView is the schema Zone of the contract.
type zoneView struct {
	Name            string              `json:"name"`
	Kind            string              `json:"kind"`
	Role            string              `json:"role"`
	Sets            int                 `json:"rrset_count"`
	Inactive        int                 `json:"inactive_rrset_count"`
	Serial          uint32              `json:"serial"`
	UpdatedAt       time.Time           `json:"updated_at"`
	DNSSEC          string              `json:"dnssec"`
	QueryLog        toggle              `json:"query_log"`
	ECSEnabled      bool                `json:"ecs_enabled"`
	ConfineToZone   *bool               `json:"confine_to_zone"`
	ReportChannel   *string             `json:"report_channel"`
	StaleChallenges []string            `json:"stale_challenges"`
	ContentVersion  string              `json:"content_version"`
	Version         string              `json:"version"`
	Transfer        *transferConfigView `json:"transfer,omitempty"`
}

const (
	// staleAfter and maxStale are of the challenges that a zone warns about (specs/013).
	staleAfter = 24 * time.Hour
	maxStale   = 100
)

// instantOf returns when a change with a version was made.
func instantOf(v store.Version) time.Time {
	return time.UnixMilli(int64(v.Time)).UTC() //nolint:gosec // G115: it has 48 bits
}

// viewZone returns a zone as a caller with a role sees it.
func viewZone(z store.ZoneInfo, role auth.Role, stale []string) zoneView {
	return zoneView{
		Name: nameText(z.Zone), Kind: string(store.NormalizeZoneKind(z.Kind)), Role: string(role), Sets: z.Sets, Inactive: z.Inactive, Serial: z.Serial,
		UpdatedAt: instantOf(z.Newest), DNSSEC: string(z.DNSSEC),
		QueryLog:        toggle{Enabled: z.QueryLogEnabled, Until: z.QueryLogUntil},
		ECSEnabled:      z.ECSEnabled,
		ConfineToZone:   z.ConfineToZone,
		ReportChannel:   z.ReportChannel,
		StaleChallenges: append([]string{}, stale...),
		ContentVersion:  z.Newest.String(), Version: z.Version.String(),
		Transfer: toTransferConfigView(z.Transfer),
	}
}

// zoneOf returns a zone as the caller sees it.
func (a *API) zoneOf(r *request, z store.ZoneInfo, role auth.Role) (zoneView, error) {
	var stale []string
	for name, version := range z.Challenges() {
		if a.now().Sub(instantOf(version)) <= staleAfter {
			continue
		}
		// A token for the challenges of one name does not see the others.
		err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: z.Zone, Name: name, Type: dns.TypeTXT})
		if errors.Is(err, auth.ErrForbidden) {
			continue
		} else if err != nil {
			return zoneView{}, err
		}
		if stale = append(stale, relativeText(name, z.Zone)); len(stale) == maxStale {
			break
		}
	}
	return viewZone(z, role, stale), nil
}

// seenZone is a zone of a list, with the role of who sees it.
type seenZone struct {
	store.ZoneInfo
	role auth.Role
}

func (a *API) listZones(r *request) (reply, error) {
	search, err := r.search()
	if err != nil {
		return reply{}, err
	}
	logged, err := r.flag("query_log")
	if err != nil {
		return reply{}, err
	}
	var zones []seenZone
	for _, z := range a.Store.ZoneInfos() {
		// First of all the role: what the caller does not see takes no part in the filters.
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return reply{}, err
		}
		if role != "" && strings.Contains(nameText(z.Zone), search) && (logged == nil || z.QueryLogEnabled == *logged) {
			zones = append(zones, seenZone{z, role})
		}
	}
	var failed error
	page, err := listPage(r, zones, func(z seenZone) string { return nameKey(z.Zone) }, func(z seenZone) any {
		view, err := a.zoneOf(r, z.ZoneInfo, z.role)
		failed = errors.Join(failed, err)
		return view
	})
	return page, errors.Join(failed, err)
}

// search returns the parameter search, as the names are in the answers, or "".
func (r *request) search() (string, error) {
	text := r.query.Get("search")
	if r.query.Has("search") && (text == "" || len([]rune(text)) > 255) {
		return "", malformed("search must have from 1 to 255 characters.")
	}
	return strings.ToLower(text), nil
}

func (a *API) getZone(r *request) (reply, error) {
	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	view, err := a.zoneOf(r, z, r.role)
	return reply{body: view, version: z.Version}, err
}

const (
	maxNewZones    = 256
	maxNameservers = 20
	newTTL         = 3600
	// newSOA has what the SOA record of a new zone has after the names: the serial, which the server sets, and
	// the times to refresh, to retry, to expire and of the negative answers.
	newSOA = "0 7200 3600 1209600 300"
	// setsOfZone is how many items the creation of a zone has: the zone, its SOA and its NS records.
	setsOfZone = 3
)

// recordName reads a name that needs the final dot, as in the data of a record.
func recordName(text string) (dns.Name, string) {
	n, err := dns.ParseName(text)
	switch {
	case strings.Contains(text, "@") && !strings.Contains(text, `\@`):
		return n, `Must be a name, and not an address: first.last@example.net is first\.last.example.net.`
	case err != nil:
		return n, sentence(err)
	case n.IsRoot() || len(text) > maxNameText:
		return n, "Must be the name of a server or of a mailbox."
	case !isAbsolute(text, n):
		return n, "Must end in a dot: without it, the name would be relative to the zone."
	}
	return n, ""
}

// isAbsolute reports whether the text of a name ends in a dot that is not escaped.
func isAbsolute(text string, n dns.Name) bool {
	elsewhere, err := dns.ParseName("x.")
	if err != nil {
		return false
	}
	relative, err := dns.ParseRelativeName(text, elsewhere)
	return err == nil && relative.Equal(n)
}

func (a *API) createZones(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var names []dns.Name
	for i, text := range f.texts("names", maxNewZones) {
		n, ok := readName(text)
		switch {
		case !ok:
			f.item("names", i, "Must be the complete name of a zone.")
		case slices.ContainsFunc(names, n.Equal):
			f.item("names", i, "This name is already in the list.")
		}
		names = append(names, n)
	}
	kind := store.ZoneKindPrimary
	if f.has("kind") {
		kind = store.ZoneKind(f.word("kind", "primary", "secondary", "catalog", "secondary_catalog"))
	}
	var transferCfg *store.ZoneTransferConfig
	if f.has("transfer") {
		raw := f.fields["transfer"]
		if raw.Kind() != 'n' {
			cfg, perr := parseTransferConfigJSON(raw)
			if perr != nil {
				f.fail("transfer", "%s", perr.Error())
			} else {
				transferCfg = cfg
			}
		}
	}
	var servers []string
	var contact dns.Name
	if kind == store.ZoneKindPrimary || f.has("nameservers") {
		for i, text := range f.texts("nameservers", maxNameservers) {
			n, wrong := recordName(text)
			if text = n.String(); wrong != "" {
				f.item("nameservers", i, wrong)
			} else if slices.ContainsFunc(servers, func(other string) bool { return strings.EqualFold(text, other) }) {
				f.item("nameservers", i, "This name is already in the list.")
			}
			servers = append(servers, text)
		}
	}
	if kind == store.ZoneKindPrimary || f.has("contact") {
		var wrong string
		contact, wrong = recordName(f.text("contact", maxNameText))
		if wrong != "" && f.fields["contact"].Kind() == '"' {
			f.fail("contact", "%s", wrong)
		}
	}
	if kind != "" {
		if verr := store.ValidateTransferConfig(kind, transferCfg); verr != nil {
			f.fail("transfer", "%s", verr.Error())
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	var items []store.EditItem
	zd := store.ZoneData{Kind: kind, Transfer: transferCfg}
	if zd.Kind == store.ZoneKindPrimary {
		zd.Kind = ""
	}
	encodedZD := store.EncodeZoneData(zd)
	for _, zone := range names {
		items = append(items, store.EditItem{Key: store.ZoneKey(zone), Value: store.Value{Data: encodedZD}})
		switch kind {
		case store.ZoneKindSecondary, store.ZoneKindSecondaryCatalog:
			// Secondary zones start pending without SOA/NS RRsets in HLC store (specs/019).
		case store.ZoneKindCatalog:
			mname, rname := "", ""
			if len(servers) > 0 {
				mname = servers[0]
			}
			if !contact.IsRoot() {
				rname = contact.String()
			}
			catSets, cerr := store.BuildCatalogRRsets(zone, nil, "", mname, rname)
			if cerr != nil {
				return reply{}, cerr
			}
			for _, cs := range catSets {
				cp := cs
				items = append(items, store.EditItem{Key: store.RRsetKey(zone, cs.Name, cs.Type), Value: store.Value{RRset: &cp}})
			}
		default:
			soa, err1 := dns.ParseRRset(zone, dns.TypeSOA, newTTL, []string{servers[0] + " " + contact.String() + " " + newSOA}, zone)
			ns, err2 := dns.ParseRRset(zone, dns.TypeNS, newTTL, servers, zone)
			if err := errors.Join(err1, err2); err != nil {
				return reply{}, err
			}
			items = append(items,
				store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
				store.EditItem{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: &ns}})
		}
	}
	reqs := make([]auth.Request, 0, 1+len(names))
	reqs = append(reqs, auth.Request{Action: auth.ManageServer})
	for _, zone := range names {
		reqs = append(reqs, auth.Request{Action: auth.CreateZone, Zone: zone})
	}
	if err := r.caller.Check(r, reqs...); err != nil {
		return reply{}, err
	}
	edit := r.caller.Edit(items...)
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		return baseAllowed(ctx)
	}
	result, err := a.Store.Commit(r, edit)
	if err != nil {
		return reply{}, creationProblem(err, names)
	}
	views := make([]zoneView, len(names))
	for i, zone := range names {
		z, ok := a.Store.ZoneInfo(store.ZoneKey(zone))
		if !ok { // somebody deleted it already
			z = store.ZoneInfo{Zone: zone, Version: result.Version, Newest: result.Version, Sets: setsOfZone - 1, DNSSEC: store.DNSSECUnsigned}
		}
		views[i] = viewZone(z, auth.Administrator, nil)
		a.security(r, ulog.LevelInfo, "zone created", ulog.String("zone", views[i].Name))
		a.audit(r, "zone.create", views[i].Name, "")
	}
	return reply{status: http.StatusCreated, body: map[string]any{"items": views}}, nil
}

// creationProblem returns what the client gets for zones that could not be created.
func creationProblem(err error, names []dns.Name) error {
	list := func(index int, detail string) finding {
		f := fieldFinding("names", detail)
		if index >= 0 {
			index /= setsOfZone
			f.Index = &index
		}
		return f
	}
	if e, ok := errors.AsType[*store.ConflictError](err); ok {
		var findings []finding
		for _, c := range e.Items {
			if c.Key.Kind == store.KindZone {
				zoneName := c.Key.Zone
				if c.Index >= 0 && c.Index/setsOfZone < len(names) {
					zoneName = names[c.Index/setsOfZone]
				}
				findings = append(findings, list(c.Index, "The zone "+nameText(zoneName)+" already exists."))
			}
		}
		p := invalid("zone_exists", findings...)
		if p.detail = "One of the zones already exists."; len(findings) > 1 {
			p.detail = fmt.Sprintf("%d of the zones already exist.", len(findings))
		}
		return p
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		var findings []finding
		for _, item := range e.Items {
			findings = append(findings, list(item.Index, detailOf(item)))
		}
		return invalid("invalid_request", findings...)
	}
	return err
}

func (a *API) deleteZone(r *request) (reply, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageZone, Zone: r.zone}); err != nil {
		return reply{}, err
	}
	_, err := a.Store.Commit(r, r.caller.Edit(store.EditItem{Key: store.ZoneKey(r.zone), Base: r.base}))
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return reply{}, a.zoneConflict(r)
	}
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "zone deleted", ulog.String("zone", nameText(r.zone)))
	a.audit(r, "zone.delete", nameText(r.zone), "")
	return reply{status: http.StatusNoContent}, nil
}

// zoneConflict returns the problem of a zone that changed after it was read, with the zone as it is now.
func (a *API) zoneConflict(r *request) error {
	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return notFound()
	}
	view, err := a.zoneOf(r, z, r.role)
	if err != nil {
		return err
	}
	return conflict("zone", view)
}

func (a *API) setZoneECS(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	enabled := f.boolean("enabled")
	if err := f.done(); err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageZone, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.SetZoneECS(r, store.ZoneECSChange{
		Author:  by.Author,
		Source:  by.Source,
		Zone:    store.ZoneKey(r.zone),
		Base:    r.base,
		Enabled: enabled,
		Allowed: allowed,
	})
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		return reply{}, err
	}
	zoneName := nameText(r.zone)
	a.security(r, ulog.LevelInfo, "zone ECS setting changed", ulog.String("zone", zoneName), ulog.Bool("enabled", enabled))
	a.audit(r, "zone.ecs", zoneName, fmt.Sprintf("enabled=%t", enabled))

	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		z = store.ZoneInfo{
			Zone:       r.zone,
			Version:    result.Version,
			Newest:     result.Version,
			DNSSEC:     store.DNSSECUnsigned,
			ECSEnabled: enabled,
		}
		return reply{body: viewZone(z, r.role, nil), version: z.Version}, nil
	}
	view, err := a.zoneOf(r, z, r.role)
	return reply{body: view, version: z.Version}, err
}

func (a *API) setZoneOptions(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var change store.ZoneOptionsChange
	if f.has("confine_to_zone") {
		change.SetConfine = true
		v := f.fields["confine_to_zone"]
		switch v.Kind() {
		case 'n':
			change.ConfineToZone = nil
		case 't':
			b := true
			change.ConfineToZone = &b
		case 'f':
			b := false
			change.ConfineToZone = &b
		default:
			f.fail("confine_to_zone", "Must be true, false, or null.")
		}
	}
	if f.has("report_channel") {
		change.SetReportChannel = true
		v := f.fields["report_channel"]
		if v.Kind() == 'n' {
			change.ReportChannel = nil
		} else {
			text := f.text("report_channel", maxNameText)
			if v.Kind() == '"' {
				trimmed := strings.TrimSpace(text)
				if trimmed == "" {
					empty := ""
					change.ReportChannel = &empty
				} else if n, ok := readName(trimmed); !ok {
					f.fail("report_channel", "Must be a valid DNS domain name, an empty string to disable, or null to inherit.")
				} else {
					clean := nameText(n)
					change.ReportChannel = &clean
				}
			}
		}
	}
	if !change.SetConfine && !change.SetReportChannel {
		f.fail("confine_to_zone", "At least one of confine_to_zone or report_channel must be provided.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageZone, Zone: r.zone})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	change.Author = by.Author
	change.Source = by.Source
	change.Zone = store.ZoneKey(r.zone)
	change.Base = r.base
	change.Allowed = allowed

	result, err := a.Store.SetZoneOptions(r, change)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		return reply{}, err
	}
	zoneName := nameText(r.zone)
	a.security(r, ulog.LevelInfo, "zone options changed", ulog.String("zone", zoneName))
	var details []string
	if change.SetConfine {
		if change.ConfineToZone == nil {
			details = append(details, "confine_to_zone=inherit")
		} else {
			details = append(details, fmt.Sprintf("confine_to_zone=%t", *change.ConfineToZone))
		}
	}
	if change.SetReportChannel {
		if change.ReportChannel == nil {
			details = append(details, "report_channel=inherit")
		} else {
			details = append(details, fmt.Sprintf("report_channel=%q", *change.ReportChannel))
		}
	}
	a.audit(r, "zone.options", zoneName, strings.Join(details, " "))

	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		z = store.ZoneInfo{
			Zone:          r.zone,
			Version:       result.Version,
			Newest:        result.Version,
			DNSSEC:        store.DNSSECUnsigned,
			ConfineToZone: change.ConfineToZone,
			ReportChannel: change.ReportChannel,
		}
		return reply{body: viewZone(z, r.role, nil), version: z.Version}, nil
	}
	view, err := a.zoneOf(r, z, r.role)
	return reply{body: view, version: z.Version}, err
}
