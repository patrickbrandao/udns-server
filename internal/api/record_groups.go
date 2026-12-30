package api

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

type groupWarningView struct {
	Code        string `json:"code"`
	Owner       string `json:"owner"`
	Type        string `json:"type"`
	SourceGroup string `json:"source_group"`
	Message     string `json:"message"`
}

func toGroupWarnings(zone dns.Name, warns []dns.CompositionWarning) []groupWarningView {
	if len(warns) == 0 {
		return nil
	}
	limit := min(len(warns), maxFindings)
	out := make([]groupWarningView, 0, limit)
	for _, w := range warns[:limit] {
		owner := w.RelOwner
		if owner == "" {
			if !w.Owner.IsRoot() && !zone.IsRoot() {
				owner = relativeText(w.Owner, zone)
			} else {
				owner = "@"
			}
		}
		typ := "TYPE0"
		if w.Type != 0 {
			typ = w.Type.String()
		}
		out = append(out, groupWarningView{
			Code:        w.Code,
			Owner:       owner,
			Type:        typ,
			SourceGroup: w.SourceGroup,
			Message:     cut(w.Message),
		})
	}
	return out
}

type groupZoneRefView struct {
	Zone string  `json:"zone"`
	View *string `json:"view"`
}

type recordGroupView struct {
	Name               string    `json:"name"`
	Description        string    `json:"description"`
	Disabled           bool      `json:"disabled"`
	AllowApexNS        bool      `json:"allow_apex_ns"`
	RRsetCount         int       `json:"rrset_count"`
	InactiveRRsetCount int       `json:"inactive_rrset_count"`
	ZoneCount          int       `json:"zone_count"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	ContentVersion     string    `json:"content_version"`
	Version            string    `json:"version"`
	TenantID           *string   `json:"tenant_id"`
	Role               string    `json:"role,omitempty"`
}

func viewRecordGroup(g store.RecordGroupInfo) recordGroupView {
	createdAt := g.CreatedAt
	if createdAt.IsZero() {
		createdAt = instantOf(g.Version)
	}
	updatedAt := g.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = instantOf(g.Version)
	}
	contentVer := g.Version
	if contentVer.Less(g.Newest) {
		contentVer = g.Newest
	}
	return recordGroupView{
		Name:               g.Name,
		Description:        g.Description,
		Disabled:           g.Disabled,
		AllowApexNS:        g.AllowApexNS,
		RRsetCount:         g.RRsetsCount,
		InactiveRRsetCount: g.Inactive,
		ZoneCount:          g.ZonesCount,
		CreatedAt:          createdAt.UTC(),
		UpdatedAt:          updatedAt.UTC(),
		ContentVersion:     contentVer.String(),
		Version:            g.Version.String(),
		TenantID:           nonEmptyStrPtr(g.TenantID),
	}
}

func groupRoleString(role auth.GroupRole) string {
	switch role {
	case auth.GroupViewer, auth.GroupEditor, auth.GroupAdmin:
		return string(role)
	default:
		return ""
	}
}

func (a *API) viewRecordGroupFor(r *request, g store.RecordGroupInfo) recordGroupView {
	v := viewRecordGroup(g)
	if r != nil && r.caller != nil {
		if role, err := r.caller.GroupRole(r, g.Name); err == nil {
			v.Role = groupRoleString(role)
		}
		if !r.isGlobalAdminCaller() {
			count := 0
			for _, ref := range a.Store.GroupZones(g.Name) {
				if r.canSeeZoneView(ref.Zone, ref.View) {
					count++
				}
			}
			v.ZoneCount = count
		}
	}
	return v
}

type groupRRsetView struct {
	Name           string     `json:"name"`
	Type           string     `json:"type"`
	TTL            uint32     `json:"ttl"`
	Records        []string   `json:"records"`
	Merge          bool       `json:"merge"`
	Disabled       bool       `json:"disabled"`
	Comment        *string    `json:"comment,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	AutoHints      bool       `json:"auto_hints,omitempty"`
	Weights        []uint32   `json:"weights,omitempty"`
	Active         bool       `json:"active"`
	Editable       bool       `json:"editable"`
	InactiveReason *string    `json:"inactive_reason"`
	SupersededBy   []string   `json:"superseded_by"`
	Supersedes     []string   `json:"supersedes"`
	UpdatedAt      time.Time  `json:"updated_at"`
	UpdatedBy      *string    `json:"updated_by"`
	Version        string     `json:"version"`
}

func viewGroupRRset(it store.GroupRRsetItem) groupRRsetView {
	recs := slices.Clone(it.Records)
	if recs == nil {
		recs = []string{}
	}
	v := groupRRsetView{
		Name:         it.Owner,
		Type:         it.Type.String(),
		TTL:          it.TTL,
		Records:      recs,
		Merge:        it.Meta.Merge,
		Disabled:     it.Meta.Disabled,
		AutoHints:    it.Meta.AutoHints,
		Active:       it.Active,
		Editable:     it.Type != dns.TypeSOA && it.Type.Editable(),
		SupersededBy: typeTexts(it.SupersededBy),
		Supersedes:   typeTexts(it.Supersedes),
		UpdatedAt:    instantOf(it.Version),
		Version:      it.Version.String(),
	}
	if it.Meta.Comment != "" {
		c := it.Meta.Comment
		v.Comment = &c
	}
	if it.Meta.ExpiresAt != nil {
		t := it.Meta.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if len(it.Meta.Weights) > 0 {
		v.Weights = slices.Clone(it.Meta.Weights)
	}
	if !it.Active {
		reason := "not_accepted"
		if it.Superseded {
			reason = "superseded"
		}
		v.InactiveReason = &reason
	}
	if it.Author != "" {
		a := it.Author
		v.UpdatedBy = &a
	}
	return v
}

type groupZoneImpactView struct {
	Zone     string             `json:"zone"`
	View     *string            `json:"view"`
	Warnings []groupWarningView `json:"warnings"`
	Problems []finding          `json:"problems"`
}

type groupHistoryChangeView struct {
	Item    string     `json:"item"`
	Action  string     `json:"action"`
	Name    *string    `json:"name"`
	Type    *string    `json:"type"`
	Before  *valueView `json:"before"`
	After   *valueView `json:"after"`
	Applied bool       `json:"applied"`
}

type groupHistoryBatchView struct {
	ID      string                    `json:"id"`
	Time    time.Time                 `json:"time"`
	Author  string                    `json:"author"`
	Origin  string                    `json:"origin"`
	Server  string                    `json:"server"`
	Changes []*groupHistoryChangeView `json:"changes"`
}

type groupEditResultView struct {
	Batch              *string                   `json:"batch"`
	Changes            []*groupHistoryChangeView `json:"changes"`
	Problems           []finding                 `json:"problems"`
	Warnings           []finding                 `json:"warnings"`
	ImpactedZonesCount int                       `json:"impacted_zones_count"`
	ImpactedZones      []groupZoneImpactView     `json:"impacted_zones"`
	ContentVersion     string                    `json:"content_version"`
}

type groupZoneLinkView struct {
	Zone     string  `json:"zone"`
	View     *string `json:"view"`
	Position int     `json:"position"`
}

type groupTargetOutcomeView struct {
	Zone         string   `json:"zone"`
	View         *string  `json:"view"`
	RecordGroups []string `json:"record_groups"`
}

type groupLinkResultView struct {
	Group        string                   `json:"group"`
	Batch        string                   `json:"batch"`
	Materialized *bool                    `json:"materialized,omitempty"`
	Targets      []groupTargetOutcomeView `json:"targets"`
}

// readRecordGroupList parses an optional record_groups array (or null) from a form field.
// It returns a dedicated problem for >32 items (too_many_record_groups) or duplicate names
// (duplicate_record_group) while recording element-level type/syntax findings on f.
func readRecordGroupList(f *form, field string) ([]string, *problem) {
	v := f.fields[field]
	if v.Kind() == 'n' {
		return nil, nil
	}
	if v.Kind() != '[' {
		f.fail(field, "Must be a list of record group names or null.")
		return nil, nil
	}
	raw := f.optionalTexts(field, maxBatch)
	if len(raw) > dns.MaxRecordGroupsPerTarget {
		return nil, invalid("too_many_record_groups", fieldFinding(field, sentence(store.ErrTooManyRecordGroups)))
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	var dupProb *problem
	for i, item := range raw {
		if !item.ok {
			continue
		}
		if !dns.ValidRecordGroupName(item.value) {
			f.item(field, i, sentence(dns.ErrGroupName))
			continue
		}
		if _, dup := seen[item.value]; dup {
			if dupProb == nil {
				idx := i
				fd := fieldFinding(field, sentence(store.ErrDuplicateRecordGroup))
				fd.Index = &idx
				dupProb = invalid("duplicate_record_group", fd)
			}
			continue
		}
		seen[item.value] = struct{}{}
		out = append(out, item.value)
	}
	return out, dupProb
}

func validateGroupDescription(f *form, desc string) {
	if len(desc) > store.MaxRecordGroupDescriptionLen || !utf8.ValidString(desc) || strings.IndexFunc(desc, unicode.IsControl) >= 0 {
		f.fail("description", "Must be valid UTF-8 up to %d bytes without control characters.", store.MaxRecordGroupDescriptionLen)
	}
}

func (r *request) canSeeZoneFn() func(dns.Name) bool {
	return func(z dns.Name) bool {
		return r.caller.CanSeeZone(r, z)
	}
}

func (r *request) canSeeZoneView(zone dns.Name, view string) bool {
	role, err := r.caller.ViewRole(r, zone, view)
	return err == nil && role.AtLeast(auth.Viewer)
}

func (r *request) isGlobalAdminCaller() bool {
	return r != nil && r.caller != nil && r.caller.Check(r, auth.Request{Action: auth.ManageServer}) == nil
}

func (a *API) groupConflict(r *request, group string) error {
	g, ok := a.Store.RecordGroup(group)
	if !ok {
		return notFound()
	}
	return conflict("record group", a.viewRecordGroupFor(r, g))
}

func (a *API) groupRRsetConflict(r *request, group, owner string, typ dns.Type) error {
	it, err := a.Store.GroupRRset(r, group, owner, typ)
	if errors.Is(err, store.ErrNotFound) {
		return conflict("set", nil)
	}
	if err != nil {
		return err
	}
	return conflict("set", viewGroupRRset(it))
}

func (a *API) listRecordGroups(r *request) (reply, error) {
	search, err := r.search()
	if err != nil {
		return reply{}, err
	}
	all := a.Store.RecordGroups(search)
	groups := make([]store.RecordGroupInfo, 0, len(all))
	for _, g := range all {
		if r.caller.CanSeeGroup(r, g.Name) {
			groups = append(groups, g)
		}
	}
	return listPaginated(a, r, groups,
		func(g store.RecordGroupInfo) string { return g.Name },
		func(g store.RecordGroupInfo) any { return a.viewRecordGroupFor(r, g) },
	)
}

func (a *API) createRecordGroup(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	beforeName := len(f.findings)
	name := f.text("name", 63)
	if len(f.findings) == beforeName && !dns.ValidRecordGroupName(name) {
		f.fail("name", "%s", sentence(dns.ErrGroupName))
	}
	var desc string
	if f.has("description") {
		beforeDesc := len(f.findings)
		desc = f.text("description", store.MaxRecordGroupDescriptionLen)
		if len(f.findings) == beforeDesc {
			validateGroupDescription(f, desc)
		}
	}
	var disabled, allowApexNS bool
	if f.has("disabled") {
		disabled = f.boolean("disabled")
	}
	if f.has("allow_apex_ns") {
		allowApexNS = f.boolean("allow_apex_ns")
	}
	var tenantID string
	if f.has("tenant_id") {
		f.orNull("tenant_id", func() {
			before := len(f.findings)
			slug := f.text("tenant_id", 63)
			if len(f.findings) == before && !store.ValidTenantSlug(slug) {
				f.fail("tenant_id", "%s", sentence(auth.ErrTenantSlug))
			} else if len(f.findings) == before {
				tenantID = slug
			}
		})
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	allowed := func(ctx context.Context) error {
		return r.caller.CheckTenantGroupCreate(ctx, tenantID, name)
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.CreateRecordGroup(r, store.CreateRecordGroupRequest{
		Author:      by.Author,
		Source:      by.Source,
		Name:        name,
		Description: desc,
		Disabled:    disabled,
		AllowApexNS: allowApexNS,
		TenantID:    tenantID,
		Allowed:     allowed,
	})
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, invalid("name_in_use", fieldFinding("name", "A record group with this name already exists."))
		}
		if errors.Is(err, store.ErrInvalidInput) || errors.Is(err, dns.ErrGroupName) {
			return reply{}, invalid("invalid_request", finding{Detail: cut(sentence(err))})
		}
		return reply{}, err
	}
	g, ok := a.Store.RecordGroup(name)
	if !ok {
		now := instantOf(result.Version)
		g = store.RecordGroupInfo{
			Name:        name,
			Description: desc,
			Disabled:    disabled,
			AllowApexNS: allowApexNS,
			TenantID:    tenantID,
			Version:     result.Version,
			Newest:      result.Version,
			Created:     result.Version,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
	}
	a.security(r, ulog.LevelInfo, "record group created", ulog.String("group", name))
	detail := fmt.Sprintf("disabled=%t allow_apex_ns=%t", disabled, allowApexNS)
	if tenantID != "" {
		detail += " tenant=" + tenantID
	}
	a.audit(r, "record_group.create", name, detail)
	return reply{status: http.StatusCreated, body: a.viewRecordGroupFor(r, g), version: g.Version}, nil
}

func (a *API) getRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	g, ok := a.Store.RecordGroup(group)
	if !ok {
		return reply{}, notFound()
	}
	return reply{body: a.viewRecordGroupFor(r, g), version: g.Version}, nil
}

func (a *API) updateRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	req := store.UpdateRecordGroupRequest{
		Author:     by.Author,
		Source:     by.Source,
		Name:       group,
		Base:       r.base,
		CanSeeZone: r.canSeeZoneFn(),
	}
	if f.has("description") {
		req.SetDescription = true
		beforeDesc := len(f.findings)
		req.Description = f.text("description", store.MaxRecordGroupDescriptionLen)
		if len(f.findings) == beforeDesc {
			validateGroupDescription(f, req.Description)
		}
	}
	if f.has("disabled") {
		req.SetDisabled = true
		req.Disabled = f.boolean("disabled")
	}
	if f.has("allow_apex_ns") {
		req.SetAllowApexNS = true
		req.AllowApexNS = f.boolean("allow_apex_ns")
	}
	if f.has("tenant_id") {
		req.SetTenantID = true
		v := f.fields["tenant_id"]
		if v.Kind() == 'n' {
			req.TenantID = ""
		} else {
			text := f.text("tenant_id", 63)
			if v.Kind() == '"' {
				trimmed := strings.TrimSpace(text)
				switch {
				case trimmed == "":
					req.TenantID = ""
				case !store.ValidTenantSlug(trimmed):
					f.fail("tenant_id", "%s", sentence(auth.ErrTenantSlug))
				default:
					req.TenantID = trimmed
				}
			}
		}
	}
	if !req.SetDescription && !req.SetDisabled && !req.SetAllowApexNS && !req.SetTenantID {
		f.fail("description", "At least one field (description, disabled, allow_apex_ns, or tenant_id) must be provided.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	req.Allowed = func(ctx context.Context) error {
		reqs := []auth.Request{{Action: auth.ManageRecordGroup, Group: group}}
		if req.SetTenantID {
			reqs = append(reqs, auth.Request{Action: auth.ManageServer})
		}
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		if req.SetTenantID && req.TenantID != "" {
			exists, err := a.Auth.TenantExists(ctx, req.TenantID)
			if err != nil {
				return err
			}
			if !exists {
				return invalid("invalid_request", fieldFinding("tenant_id", sentence(auth.ErrNoTenant)))
			}
		}
		return nil
	}
	if err := req.Allowed(r); err != nil {
		return reply{}, err
	}
	result, err := a.Store.UpdateRecordGroup(r, req)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.groupConflict(r, group)
		}
		if errors.Is(err, store.ErrInvalidInput) {
			return reply{}, invalid("invalid_request", fieldFinding("description", cut(sentence(err))))
		}
		return reply{}, err
	}
	g, ok := a.Store.RecordGroup(group)
	if !ok {
		now := instantOf(result.Version)
		g = store.RecordGroupInfo{
			Name:        group,
			Description: req.Description,
			Disabled:    req.Disabled,
			AllowApexNS: req.AllowApexNS,
			TenantID:    req.TenantID,
			Version:     result.Version,
			Newest:      result.Version,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
	}
	var parts []string
	if req.SetDescription {
		parts = append(parts, "description")
	}
	if req.SetDisabled {
		parts = append(parts, fmt.Sprintf("disabled=%t", req.Disabled))
	}
	if req.SetAllowApexNS {
		parts = append(parts, fmt.Sprintf("allow_apex_ns=%t", req.AllowApexNS))
	}
	if req.SetTenantID {
		if req.TenantID == "" {
			parts = append(parts, "tenant_id=none")
		} else {
			parts = append(parts, "tenant_id="+req.TenantID)
		}
	}
	a.security(r, ulog.LevelInfo, "record group updated", ulog.String("group", group))
	a.audit(r, "record_group.update", group, strings.Join(parts, " "))
	return reply{body: a.viewRecordGroupFor(r, g), version: g.Version}, nil
}

func (a *API) deleteRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	forcePtr, err := r.flag("force")
	if err != nil {
		return reply{}, err
	}
	force := forcePtr != nil && *forcePtr
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageRecordGroup, Group: group})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	_, err = a.Store.DeleteRecordGroup(r, store.DeleteRecordGroupRequest{
		Author:     by.Author,
		Source:     by.Source,
		Name:       group,
		Base:       r.base,
		Force:      force,
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
		CanEditZone: func(k store.Key) error {
			return r.caller.Check(r, auth.Request{Action: auth.ManageGroupsBinding, Zone: k.Zone, View: k.View})
		},
	})
	if err != nil {
		if inUse, ok := errors.AsType[*store.GroupInUseError](err); ok && !r.isGlobalAdminCaller() {
			vis := make([]store.Key, 0, len(inUse.Zones))
			for _, k := range inUse.Zones {
				if r.canSeeZoneView(k.Zone, k.View) {
					vis = append(vis, k)
				}
			}
			err = &store.GroupInUseError{Group: inUse.Group, TotalZones: len(vis), Zones: vis}
		}
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.groupConflict(r, group)
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "record group deleted", ulog.String("group", group), ulog.Bool("force", force))
	a.audit(r, "record_group.delete", group, fmt.Sprintf("force=%t", force))
	return reply{status: http.StatusNoContent}, nil
}

func groupRRsetKey(it store.GroupRRsetItem) string {
	return nameKey(it.RelName) + "\x00" + string(binary.BigEndian.AppendUint16(nil, uint16(it.Type)))
}

func (a *API) listGroupRRsets(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	search, err := r.search()
	if err != nil {
		return reply{}, err
	}
	var typ dns.Type
	if r.query.Has("type") {
		var wrong string
		if typ, wrong = readType(r.query.Get("type")); wrong != "" {
			return reply{}, malformed("The parameter type is not a type of record, in capital letters.")
		}
	}
	items, err := a.Store.GroupRRsets(r, group, search, typ)
	if err != nil {
		return reply{}, err
	}
	slices.SortFunc(items, func(a, b store.GroupRRsetItem) int {
		return strings.Compare(groupRRsetKey(a), groupRRsetKey(b))
	})
	return listPaginated(a, r, items, groupRRsetKey, func(it store.GroupRRsetItem) any { return viewGroupRRset(it) })
}

func readGroupRRsetFields(f *form, typ dns.Type) (uint32, []string, *store.GroupRRsetMetaPatch, []string) {
	ttl := f.integer("ttl", dns.MaxTTL, newTTL)
	texts := f.texts("records", maxRecords)
	var patch store.GroupRRsetMetaPatch
	hasMeta := false
	if f.has("merge") {
		hasMeta = true
		patch.SetMerge = true
		patch.Merge = f.boolean("merge")
	}
	if f.has("disabled") {
		hasMeta = true
		patch.SetDisabled = true
		patch.Disabled = f.boolean("disabled")
	}
	if f.has("comment") {
		hasMeta = true
		patch.SetComment = true
		if f.fields["comment"].Kind() == 'n' {
			patch.Comment = ""
		} else {
			patch.Comment = f.text("comment", maxCommentLen)
		}
	}
	if f.has("expires_at") {
		hasMeta = true
		patch.SetExpiresAt = true
		if f.fields["expires_at"].Kind() == 'n' {
			patch.ExpiresAt = nil
		} else {
			before := len(f.findings)
			t := f.instant("expires_at")
			if len(f.findings) == before && t.IsZero() {
				f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.")
			} else if !t.IsZero() {
				u := t.UTC()
				patch.ExpiresAt = &u
			}
		}
	}
	if f.has("auto_hints") {
		hasMeta = true
		patch.SetAutoHints = true
		patch.AutoHints = f.boolean("auto_hints")
		if patch.AutoHints && typ != 0 && typ != dns.TypeSVCB && typ != dns.TypeHTTPS {
			f.fail("auto_hints", "Only applies to SVCB and HTTPS records.")
		}
	}
	if f.has("weights") {
		hasMeta = true
		patch.SetWeights = true
		v := f.fields["weights"]
		switch v.Kind() {
		case 'n':
			patch.Weights = nil
		case '[':
			weights, bad, ok := readPositiveUint32s(v, maxRecords)
			if !ok {
				f.fail("weights", "Must be a list of positive whole numbers.")
			} else if len(weights) > 0 {
				if typ != 0 && typ != dns.TypeA && typ != dns.TypeAAAA {
					f.fail("weights", "%s", sentence(dns.ErrWeightedType))
				} else {
					for _, i := range bad {
						f.item("weights", i, "Must be a whole number of at least 1.")
					}
					if len(bad) == 0 {
						if len(texts) > 0 && len(weights) != len(texts) {
							f.fail("weights", "Must have one weight for each record in records.")
						} else {
							patch.Weights = weights
						}
					}
				}
			}
		default:
			f.fail("weights", "Must be a list of positive whole numbers or null.")
		}
	}
	var notes []string
	if len(f.findings) == 0 && typ == dns.TypeTXT {
		for _, text := range texts {
			if !strings.ContainsAny(text, `"`) && !strings.HasPrefix(text, `\#`) && strings.ContainsAny(text, " \t") {
				notes = append(notes, "Without quotes, the value becomes several strings, which are read together without spaces.")
				break
			}
		}
	}
	var metaPtr *store.GroupRRsetMetaPatch
	if hasMeta {
		metaPtr = &patch
	}
	return ttl, texts, metaPtr, notes
}

func groupRefusal(items []*store.ItemError, list bool) error {
	code := "invalid_request"
	findings := make([]finding, 0, len(items))
	for _, e := range items {
		if errors.Is(e.Err, store.ErrNoOwner) || errors.Is(e.Err, store.ErrNotFound) {
			return notFound()
		}
		if errors.Is(e.Err, dns.ErrGroupApexNSForbidden) && code == "invalid_request" {
			code = "group_apex_ns_forbidden"
		} else if errors.Is(e.Err, dns.ErrGroupMergeSingleton) && code == "invalid_request" {
			code = "group_merge_singleton"
		}
		f := finding{Detail: detailOf(e)}
		if field := strings.Replace(e.Field, "value", "records", 1); slices.Contains([]string{"records", "name", "type", "merge", "disabled", "comment", "expires_at", "auto_hints", "weights"}, field) {
			f.Field = &field
		} else if errors.Is(e.Err, dns.ErrGroupApexNSForbidden) {
			tf := "type"
			f.Field = &tf
		} else if errors.Is(e.Err, dns.ErrGroupMergeSingleton) {
			mf := "merge"
			f.Field = &mf
		}
		if list && e.Index >= 0 {
			idx := e.Index
			f.Index = &idx
		}
		if e.Key.Kind == store.KindGroupRRset && e.Key.Type != 0 {
			name := dns.FormatGroupOwner(e.Key.Name)
			typ := e.Key.Type.String()
			f.Name, f.Type = &name, &typ
		}
		findings = append(findings, f)
	}
	return invalid(code, findings...)
}

func viewGroupValue(raw json.RawMessage) *valueView {
	if len(raw) == 0 {
		return nil
	}
	d, err := store.ParseGroupRRsetData(raw)
	if err != nil || len(d.Records) == 0 {
		return nil
	}
	return &valueView{TTL: d.TTL, Records: slices.Clone(d.Records)}
}

func viewGroupHistoryChange(c store.HistoryChange) *groupHistoryChangeView {
	v := &groupHistoryChangeView{Item: "group_rrset", Action: "changed", Applied: !c.Overridden}
	switch c.Key.Kind {
	case store.KindGroupRRset:
		name := dns.FormatGroupOwner(c.Key.Name)
		typ := c.Key.Type.String()
		v.Name, v.Type = &name, &typ
		v.Before, v.After = viewGroupValue(c.Previous.Data), viewGroupValue(c.Value.Data)
		if v.Before == nil {
			v.Action = "created"
		}
	default:
		v.Item = "record_group"
		if c.Op == store.OpCreate || c.Op == store.OpRecreate {
			v.Action = "created"
		}
	}
	if c.Op == store.OpDelete {
		v.Action = "deleted"
	}
	return v
}

func (a *API) viewGroupBatchResult(r *request, group string, br store.GroupBatchResult, notes []finding) (*groupEditResultView, error) {
	if len(br.Problems) > 0 {
		return nil, groupRefusal(br.Problems, true)
	}
	contentVer := br.Version.String()
	var batchPtr *string
	if !br.Version.IsZero() {
		b := br.Version.String()
		batchPtr = &b
	} else if g, ok := a.Store.RecordGroup(group); ok {
		cv := g.Version
		if cv.Less(g.Newest) {
			cv = g.Newest
		}
		contentVer = cv.String()
	} else {
		return nil, notFound()
	}
	changes := make([]*groupHistoryChangeView, 0, len(br.Changes))
	for _, c := range br.Changes {
		if c.Key.ID != group || (c.Key.Kind != store.KindGroupRRset && c.Key.Kind != store.KindRecordGroup) {
			continue
		}
		changes = append(changes, viewGroupHistoryChange(store.HistoryChange{Change: c}))
	}
	filterByView := r != nil && r.caller != nil && !r.isGlobalAdminCaller()
	rawImpacts := br.ImpactedZones
	impactedCount := br.ImpactedZonesCount
	if filterByView {
		vis := make([]store.GroupZoneImpact, 0, len(br.ImpactedZones))
		for _, imp := range br.ImpactedZones {
			if r.canSeeZoneView(imp.Zone, imp.View) {
				vis = append(vis, imp)
			}
		}
		rawImpacts = vis
		impactedCount = len(vis)
	}
	impactLimit := min(len(rawImpacts), maxFindings)
	impacts := make([]groupZoneImpactView, 0, impactLimit)
	for _, imp := range rawImpacts[:impactLimit] {
		rawWarns := imp.Warnings
		if r != nil && r.caller != nil && len(rawWarns) > 0 {
			visWarns := make([]dns.CompositionWarning, 0, len(rawWarns))
			for _, w := range rawWarns {
				if w.SourceGroup == "" || r.caller.CanSeeGroup(r, w.SourceGroup) {
					visWarns = append(visWarns, w)
				}
			}
			rawWarns = visWarns
		}
		warns := toGroupWarnings(imp.Zone, rawWarns)
		if warns == nil {
			warns = []groupWarningView{}
		}
		probLimit := min(len(imp.Problems), maxFindings)
		probs := make([]finding, 0, probLimit)
		for i := range probLimit {
			p := &imp.Problems[i]
			probs = append(probs, finding{Detail: problemText(&p.Problem)}.about(store.SetID{Name: p.Name.Lower(), Type: p.Type}, imp.Zone))
		}
		impacts = append(impacts, groupZoneImpactView{
			Zone:     nameText(imp.Zone),
			View:     nonEmptyStrPtr(imp.View),
			Warnings: warns,
			Problems: probs,
		})
	}
	warnings := append([]finding{}, notes...)
	for i := range br.Warnings {
		w := &br.Warnings[i]
		if filterByView && !r.canSeeZoneView(w.Zone.Zone, w.Zone.View) {
			continue
		}
		warnings = append(warnings, finding{Detail: cut(nameText(w.Zone.Zone) + ": " + problemText(&w.Problem))})
	}
	for i := range br.NotSigned {
		ns := &br.NotSigned[i]
		if filterByView && !r.canSeeZoneView(ns.Zone.Zone, ns.Zone.View) {
			continue
		}
		warnings = append(warnings, finding{Detail: "The change is recorded. " + notSignedText(ns.Err)})
		break
	}
	if br.Ahead > aheadLimit {
		warnings = append(warnings, finding{Detail: "The clock of this server is, or was, more than 24 hours ahead: the other servers only take this change when their clocks get there."})
	}
	if warnings == nil {
		warnings = []finding{}
	}
	if len(warnings) > maxFindings {
		warnings = warnings[:maxFindings]
	}
	return &groupEditResultView{
		Batch:              batchPtr,
		Changes:            changes,
		Problems:           []finding{},
		Warnings:           warnings,
		ImpactedZonesCount: impactedCount,
		ImpactedZones:      impacts,
		ContentVersion:     contentVer,
	}, nil
}

func (a *API) putGroupRRset(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	if _, ok := a.Store.RecordGroup(group); !ok {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	relName, nameErr := dns.ParseGroupOwner(r.params[1])
	if nameErr != nil {
		f.fail("name", "%s", sentence(nameErr))
	}
	typ, badType := readType(r.params[2])
	if badType != "" {
		f.fail("type", "%s", badType)
	} else if typ == dns.TypeSOA || !typ.Editable() {
		f.fail("type", "%s", sentence(dns.ErrGroupTypeForbidden))
	}
	ttl, records, meta, notes := readGroupRRsetFields(f, typ)
	if err := f.done(); err != nil {
		return reply{}, err
	}
	owner := dns.FormatGroupOwner(relName.Lower())
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group}); err != nil {
			return err
		}
		if r.base.IsZero() {
			if gi, ok := a.Store.RecordGroup(group); ok && gi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, gi.TenantID, 1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	br, err := a.Store.CommitGroupRRsets(r, store.GroupBatchRequest{
		Author: by.Author,
		Source: by.Source,
		Group:  group,
		Edits: []store.GroupRRsetEdit{{
			Owner:   owner,
			Type:    typ,
			Base:    r.base,
			TTL:     ttl,
			Records: records,
			Meta:    meta,
		}},
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	})
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.groupRRsetConflict(r, group, owner, typ)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return reply{}, groupRefusal(e.Items, false)
		}
		return reply{}, err
	}
	var warnFindings []finding
	for _, note := range notes {
		tf := typ.String()
		wf := fieldFinding("records", note)
		wf.Name, wf.Type = &owner, &tf
		warnFindings = append(warnFindings, wf)
	}
	body, err := a.viewGroupBatchResult(r, group, br, warnFindings)
	if err != nil {
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "record group rrset updated", ulog.String("group", group), ulog.String("owner", owner), ulog.String("type", typ.String()))
	a.audit(r, "record_group.rrset.put", group+"/"+owner+"/"+typ.String(), "")
	return reply{body: body, version: br.Version}, nil
}

func (a *API) deleteGroupRRset(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	relName, nameErr := dns.ParseGroupOwner(r.params[1])
	typ, badType := readType(r.params[2])
	if nameErr != nil || badType != "" {
		return reply{}, notFound()
	}
	owner := dns.FormatGroupOwner(relName.Lower())
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group})
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	_, err := a.Store.CommitGroupRRsets(r, store.GroupBatchRequest{
		Author: by.Author,
		Source: by.Source,
		Group:  group,
		Edits: []store.GroupRRsetEdit{{
			Owner:  owner,
			Type:   typ,
			Base:   r.base,
			Delete: true,
		}},
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	})
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			p := a.groupRRsetConflict(r, group, owner, typ)
			if prob, ok := errors.AsType[*problem](p); ok && prob.code == "version_conflict" && prob.extra["current"] == nil {
				return reply{}, notFound()
			}
			return reply{}, p
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return reply{}, groupRefusal(e.Items, false)
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "record group rrset deleted", ulog.String("group", group), ulog.String("owner", owner), ulog.String("type", typ.String()))
	a.audit(r, "record_group.rrset.delete", group+"/"+owner+"/"+typ.String(), "")
	return reply{status: http.StatusNoContent}, nil
}

func (a *API) groupBatchConflict(r *request, group string, e *store.ConflictError) error {
	type view struct {
		Index   int             `json:"index"`
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Current json.RawMessage `json:"current"`
	}
	conflicts := make([]view, 0, len(e.Items))
	size := 0
	for _, c := range e.Items {
		if size >= pageSize {
			break
		}
		owner := dns.FormatGroupOwner(c.Key.Name)
		it, err := a.Store.GroupRRset(r, group, owner, c.Key.Type)
		current := json.RawMessage("null")
		if err == nil {
			if current, err = json.Marshal(viewGroupRRset(it)); err != nil {
				return err
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		size += len(current)
		conflicts = append(conflicts, view{Index: c.Index, Name: owner, Type: c.Key.Type.String(), Current: current})
	}
	p := newProblem("version_conflict", "Some sets changed after they were read. Nothing was written.")
	p.extra = map[string]any{"conflicts": conflicts}
	return p
}

func (a *API) createGroupBatch(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	if _, ok := a.Store.RecordGroup(group); !ok {
		return reply{}, notFound()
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
	var edits []store.GroupRRsetEdit
	var warnings []finding
	for i, ch := range f.objects("changes", maxBatch) {
		op := ch.word("op", "put", "delete")
		var owner string
		var typ dns.Type
		beforeName := len(ch.findings)
		if rawName := ch.text("name", maxNameText); len(ch.findings) == beforeName {
			if rn, nerr := dns.ParseGroupOwner(rawName); nerr != nil {
				ch.fail("name", "%s", sentence(nerr))
			} else {
				owner = dns.FormatGroupOwner(rn.Lower())
			}
		}
		beforeType := len(ch.findings)
		if rawType := ch.text("type", 16); len(ch.findings) == beforeType {
			var wrong string
			if typ, wrong = readType(rawType); wrong != "" {
				ch.fail("type", "%s", wrong)
			} else if op == "put" && (typ == dns.TypeSOA || !typ.Editable()) {
				ch.fail("type", "%s", sentence(dns.ErrGroupTypeForbidden))
			}
		}
		var ed store.GroupRRsetEdit
		ed.Owner = owner
		ed.Type = typ
		var notes []string
		ch.known["version"] = true
		switch op {
		case "put":
			if ch.orNull("version", func() { ed.Base = ch.version("version") }) {
				ed.Base = store.Version{}
			}
			ed.TTL, ed.Records, ed.Meta, notes = readGroupRRsetFields(ch, typ)
		case "delete":
			ed.Delete = true
			ed.Base = ch.version("version")
		default:
			for _, extra := range []string{"ttl", "records", "merge", "disabled", "comment", "expires_at", "auto_hints", "weights"} {
				ch.known[extra] = true
			}
		}
		idx := i
		place := func(fd finding) finding {
			fd.Index = &idx
			if owner != "" && typ != 0 {
				ts := typ.String()
				fd.Name, fd.Type = &owner, &ts
			}
			return fd
		}
		for _, fd := range ch.all() {
			f.findings = append(f.findings, place(fd))
		}
		for _, note := range notes {
			warnings = append(warnings, place(fieldFinding("records", note)))
		}
		edits = append(edits, ed)
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	netAdded := 0
	for _, ed := range edits {
		if ed.Delete {
			netAdded--
		} else if ed.Base.IsZero() {
			netAdded++
		}
	}
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group}); err != nil {
			return err
		}
		if netAdded > 0 {
			if gi, ok := a.Store.RecordGroup(group); ok && gi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, gi.TenantID, netAdded); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	br, err := a.Store.CommitGroupRRsets(r, store.GroupBatchRequest{
		Author:     by.Author,
		Source:     by.Source,
		Group:      group,
		DryRun:     r.dryRun,
		Edits:      edits,
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	})
	if err != nil {
		if e, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.groupBatchConflict(r, group, e)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return reply{}, groupRefusal(e.Items, true)
		}
		return reply{}, err
	}
	body, err := a.viewGroupBatchResult(r, group, br, warnings)
	if err != nil {
		return reply{}, err
	}
	if !r.dryRun {
		a.security(r, ulog.LevelInfo, "record group batch applied", ulog.String("group", group), ulog.Int("changes", len(edits)))
		a.audit(r, "record_group.batch", group, fmt.Sprintf("changes=%d", len(edits)))
	}
	return reply{body: body}, nil
}

func (a *API) listGroupZones(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	if _, ok := a.Store.RecordGroup(group); !ok {
		return reply{}, notFound()
	}
	all := a.Store.GroupZones(group)
	visible := make([]store.GroupZoneRef, 0, len(all))
	for _, ref := range all {
		if r.canSeeZoneView(ref.Zone, ref.View) {
			visible = append(visible, ref)
		}
	}
	slices.SortFunc(visible, func(a, b store.GroupZoneRef) int {
		return strings.Compare(nameKey(a.Zone)+"\x00"+a.View, nameKey(b.Zone)+"\x00"+b.View)
	})
	return listPage(r, visible,
		func(ref store.GroupZoneRef) string { return nameKey(ref.Zone) + "\x00" + ref.View },
		func(ref store.GroupZoneRef) any {
			return groupZoneLinkView{
				Zone:     nameText(ref.Zone),
				View:     nonEmptyStrPtr(ref.View),
				Position: ref.Position,
			}
		},
	)
}

func readGroupTargetsForm(f *form) []store.GroupTarget {
	objs := f.objects("targets", maxBatch)
	targets := make([]store.GroupTarget, 0, len(objs))
	seen := make(map[string]struct{}, len(objs))
	for i, obj := range objs {
		var tgt store.GroupTarget
		beforeZ := len(obj.findings)
		if rawZ := obj.text("zone", maxNameText); len(obj.findings) == beforeZ {
			if zn, ok := readName(rawZ); !ok {
				obj.fail("zone", "Must be the complete name of a zone.")
			} else {
				tgt.Zone = zn.Lower()
			}
		}
		if obj.has("view") && obj.fields["view"].Kind() != 'n' {
			beforeV := len(obj.findings)
			vName := obj.text("view", 63)
			if len(obj.findings) == beforeV && !store.ValidViewName(vName) {
				obj.fail("view", "Must be a valid named view identifier.")
			} else if len(obj.findings) == beforeV {
				tgt.View = vName
			}
		}
		idx := i
		for _, fd := range obj.all() {
			fd.Index = &idx
			f.findings = append(f.findings, fd)
		}
		if !tgt.Zone.IsRoot() {
			key := nameText(tgt.Zone) + "\x00" + tgt.View
			if _, dup := seen[key]; dup {
				fd := fieldFinding("targets", "Duplicate target zone/view in targets list.")
				fd.Index = &idx
				f.findings = append(f.findings, fd)
				continue
			}
			seen[key] = struct{}{}
			targets = append(targets, tgt)
		}
	}
	return targets
}

func (a *API) buildTargetOutcomes(r *request, targets []store.GroupTarget) []groupTargetOutcomeView {
	out := make([]groupTargetOutcomeView, 0, len(targets))
	for _, t := range targets {
		var rawGroups []string
		if t.View == "" {
			if zi, ok := a.Store.ZoneInfo(store.ZoneKey(t.Zone)); ok {
				rawGroups = zi.RecordGroups
			}
		} else {
			if vi, ok := a.Store.ViewInfo(t.Zone, t.View); ok {
				rawGroups = vi.RecordGroups
			}
		}
		groups := make([]string, 0, len(rawGroups))
		for _, g := range rawGroups {
			if r == nil || r.caller == nil || r.caller.CanSeeGroup(r, g) {
				groups = append(groups, g)
			}
		}
		out = append(out, groupTargetOutcomeView{
			Zone:         nameText(t.Zone),
			View:         nonEmptyStrPtr(t.View),
			RecordGroups: groups,
		})
	}
	return out
}

func (a *API) attachRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	targets := readGroupTargetsForm(f)
	var pos *int
	if f.has("position") && f.fields["position"].Kind() != 'n' {
		v := f.fields["position"]
		var n int
		if v.Kind() != '0' || json.Unmarshal(v, &n) != nil || n < 0 || n >= dns.MaxRecordGroupsPerTarget {
			f.fail("position", "Must be a whole number from 0 to %d.", dns.MaxRecordGroupsPerTarget-1)
		} else {
			pos = &n
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
	}
	canEditTarget := func(k store.Key) error {
		return r.caller.Check(r, auth.Request{Action: auth.ManageGroupsBinding, Zone: k.Zone, View: k.View})
	}
	by := r.caller.Edit()
	result, err := a.Store.AttachRecordGroup(r, store.AttachGroupRequest{
		Author:        by.Author,
		Source:        by.Source,
		Group:         group,
		Targets:       targets,
		Position:      pos,
		Allowed:       allowed,
		CanEditTarget: canEditTarget,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			return reply{}, invalid("invalid_request", fieldFinding("targets", cut(sentence(err))))
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "record group attached", ulog.String("group", group), ulog.Int("targets", len(targets)))
	a.audit(r, "record_group.attach", group, fmt.Sprintf("targets=%d", len(targets)))
	return reply{body: groupLinkResultView{
		Group:   group,
		Batch:   result.Version.String(),
		Targets: a.buildTargetOutcomes(r, targets),
	}}, nil
}

func (a *API) detachRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	targets := readGroupTargetsForm(f)
	materialize := false
	if f.has("materialize") {
		materialize = f.boolean("materialize")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
	}
	canEditTarget := func(k store.Key) error {
		return r.caller.Check(r, auth.Request{Action: auth.ManageGroupsBinding, Zone: k.Zone, View: k.View})
	}
	for i := range targets {
		if targets[i].View != "" {
			defReadable := r.caller.CheckView(r, targets[i].Zone, "", auth.Viewer) == nil
			targets[i].DefaultViewReadable = &defReadable
		}
	}
	var canSeeGroup func(string) bool
	if r.caller.Check(r, auth.Request{Action: auth.ReadSystemKeys}) != nil {
		canSeeGroup = func(g string) bool { return r.caller.CanSeeGroup(r, g) }
	}
	by := r.caller.Edit()
	result, err := a.Store.DetachRecordGroup(r, store.DetachGroupRequest{
		Author:        by.Author,
		Source:        by.Source,
		Group:         group,
		Targets:       targets,
		Materialize:   materialize,
		Allowed:       allowed,
		CanEditTarget: canEditTarget,
		CanSeeGroup:   canSeeGroup,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			return reply{}, invalid("invalid_request", fieldFinding("targets", cut(sentence(err))))
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return reply{}, groupRefusal(e.Items, false)
		}
		return reply{}, err
	}
	a.security(r, ulog.LevelInfo, "record group detached", ulog.String("group", group), ulog.Int("targets", len(targets)), ulog.Bool("materialize", materialize))
	a.audit(r, "record_group.detach", group, fmt.Sprintf("targets=%d materialize=%t", len(targets), materialize))
	return reply{body: groupLinkResultView{
		Group:        group,
		Batch:        result.Version.String(),
		Materialized: &materialize,
		Targets:      a.buildTargetOutcomes(r, targets),
	}}, nil
}

func (a *API) viewGroupHistoryBatch(b store.HistoryBatch) *groupHistoryBatchView {
	if len(b.Changes) == 0 {
		return nil
	}
	v := &groupHistoryBatchView{
		ID:      b.Version.String(),
		Time:    b.Time.UTC(),
		Author:  b.Author,
		Origin:  "server",
		Server:  b.Origin.String(),
		Changes: make([]*groupHistoryChangeView, 0, len(b.Changes)),
	}
	switch b.Source {
	case store.SourceWeb, store.SourceAPI, store.SourceMCP, store.SourceCLI:
		v.Origin = string(b.Source)
	case store.SourceDNSUpdate:
		v.Origin = "dns_update"
	}
	if b.Origin == a.Store.ServerID() {
		v.Server = a.Server
	}
	for _, c := range b.Changes {
		v.Changes = append(v.Changes, viewGroupHistoryChange(c))
	}
	return v
}

func groupAboveFloor(b store.HistoryBatch, floor store.Version) store.HistoryBatch {
	if floor.IsZero() {
		return b
	}
	b.Changes = slices.DeleteFunc(b.Changes, func(c store.HistoryChange) bool {
		return b.Version.Less(floor) || c.Created.Group.Less(floor)
	})
	return b
}

func groupHasVisible(b store.HistoryBatch, floor store.Version) bool {
	if floor.IsZero() {
		return len(b.Changes) > 0
	}
	return slices.ContainsFunc(b.Changes, func(c store.HistoryChange) bool {
		return !c.Created.Group.Less(floor)
	})
}

func (a *API) groupFloor(r *request, group string) (store.Version, error) {
	g, ok := a.Store.RecordGroup(group)
	if !ok {
		return store.Version{}, notFound()
	}
	if r.caller.Check(r, auth.Request{Action: auth.ManageRecordGroup, Group: group}) == nil {
		return store.Version{}, nil
	}
	return g.Floor, nil
}

func (a *API) listGroupHistory(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	limit, last, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}
	q := store.GroupHistoryQuery{Group: group, Limit: limit + 1, Size: historyChunkSize}
	if last != "" {
		if q.Before, err = store.ParseVersion(last); err != nil || q.Before.IsZero() {
			return reply{}, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}
	if r.query.Has("name") {
		rawName := r.query.Get("name")
		rn, nerr := dns.ParseGroupOwner(rawName)
		if nerr != nil {
			return reply{}, malformed("The parameter name is not a valid relative record group owner.")
		}
		clean := dns.FormatGroupOwner(rn.Lower())
		q.Owner = &clean
	}
	if r.query.Has("type") {
		var wrong string
		if q.Type, wrong = readType(r.query.Get("type")); wrong != "" {
			return reply{}, malformed("The parameter type is not a type of record, in capital letters.")
		}
	}
	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()
	floor, err := a.groupFloor(r, group)
	if err != nil {
		return reply{}, err
	}
	out, size, changes := page{Items: []json.RawMessage{}}, 0, 0
	full := func() bool {
		return len(out.Items) == limit || size >= historyPageSize || changes >= historyPageChanges
	}
	for {
		if full() && floor.IsZero() {
			q.Limit = 1
		} else if !full() {
			q.Limit = limit - len(out.Items) + 1
		}
		batches, err := a.Store.GroupHistory(r, q)
		if err != nil {
			return reply{}, err
		}
		if len(batches) == 0 {
			return reply{body: out}, nil
		}
		for _, b := range batches {
			if b.Version.Less(floor) {
				return reply{body: out}, nil
			}
			if full() {
				if !groupHasVisible(b, floor) {
					q.Before = b.Version
					continue
				}
				next := r.cursor(q.Before.String())
				out.NextCursor = &next
				return reply{body: out}, nil
			}
			view := a.viewGroupHistoryBatch(groupAboveFloor(b, floor))
			if view == nil {
				q.Before = b.Version
				continue
			}
			data, err := json.Marshal(view)
			if err != nil {
				return reply{}, err
			}
			size += len(data)
			changes += len(view.Changes)
			out.Items = append(out.Items, data)
			q.Before = b.Version
		}
	}
}

func (a *API) groupBatchVisible(r *request, group string, batch store.Version) error {
	floor, err := a.groupFloor(r, group)
	if err != nil {
		return err
	}
	next := batch
	if next.Server++; next.Server == 0 {
		next.Time++
	}
	found, err := a.Store.GroupHistory(r, store.GroupHistoryQuery{Group: group, Before: next, Limit: 1})
	if err != nil {
		return err
	}
	if len(found) == 0 || found[0].Version != batch || len(groupAboveFloor(found[0], floor).Changes) == 0 {
		return notFound()
	}
	return nil
}

func (a *API) restoreRecordGroup(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	if _, ok := a.Store.RecordGroup(group); !ok {
		return reply{}, notFound()
	}
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group})
	}
	by := r.caller.Edit()
	target := store.GroupRestore{
		Author:     by.Author,
		Source:     by.Source,
		Group:      group,
		Newest:     r.base,
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	}
	target.Scope = store.RestoreScope(f.word("scope", string(store.RestoreSet), string(store.RestoreBatch), string(store.RestoreInstant)))
	target.Batch = f.version("batch")
	if target.Scope == store.RestoreSet {
		beforeName := len(f.findings)
		if rawName := f.text("name", maxNameText); len(f.findings) == beforeName {
			if rn, nerr := dns.ParseGroupOwner(rawName); nerr != nil {
				f.fail("name", "%s", sentence(nerr))
			} else {
				target.Owner = dns.FormatGroupOwner(rn.Lower())
			}
		}
		beforeType := len(f.findings)
		if rawType := f.text("type", 16); len(f.findings) == beforeType {
			var wrong string
			if target.Type, wrong = readType(rawType); wrong != "" {
				f.fail("type", "%s", wrong)
			}
		}
	}
	if target.Scope != store.RestoreInstant && f.has("value") {
		target.After = f.word("value", "before", "after") == "after"
	}
	if target.Scope == "" {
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
	if err := a.groupBatchVisible(r, group, target.Batch); err != nil {
		return reply{}, err
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	if !r.dryRun {
		if gi, ok := a.Store.RecordGroup(group); ok && gi.TenantID != "" {
			if preview, perr := a.Store.PreviewRestoreGroup(r, target); perr == nil {
				netAdded := 0
				for _, c := range preview.Changes {
					if c.Key.Kind == store.KindGroupRRset {
						if c.Previous.IsZero() && !c.Value.IsZero() {
							netAdded++
						} else if !c.Previous.IsZero() && c.Value.IsZero() {
							netAdded--
						}
					}
				}
				if netAdded > 0 {
					target.Allowed = func(ctx context.Context) error {
						if err := allowed(ctx); err != nil {
							return err
						}
						return r.caller.CheckTenantRRsetQuota(ctx, gi.TenantID, netAdded)
					}
				}
			}
		}
	}
	run := a.Store.RestoreGroup
	if r.dryRun {
		run = a.Store.PreviewRestoreGroup
	}
	done, err := run(r, target)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.groupConflict(r, group)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return reply{}, groupRefusal(e.Items, false)
		}
		return reply{}, err
	}
	if r.dryRun {
		if err := a.groupBatchVisible(r, group, target.Batch); err != nil {
			return reply{}, err
		}
	}
	linked := a.Store.GroupZones(group)
	impacts := make([]store.GroupZoneImpact, 0, len(linked))
	isGlobalAdmin := r.isGlobalAdminCaller()
	for _, ref := range linked {
		if isGlobalAdmin && len(impacts) >= maxFindings {
			break
		}
		if isGlobalAdmin || r.canSeeZoneView(ref.Zone, ref.View) {
			impacts = append(impacts, store.GroupZoneImpact{Zone: ref.Zone, View: ref.View})
		}
	}
	body, err := a.viewGroupBatchResult(r, group, store.GroupBatchResult{
		Result:             done.Result,
		ImpactedZonesCount: len(linked),
		ImpactedZones:      impacts,
	}, groupRestoreWarnings(done))
	if err != nil {
		return reply{}, err
	}
	body.ContentVersion = done.Newest.String()
	if !r.dryRun {
		a.security(r, ulog.LevelInfo, "record group restored", ulog.String("group", group), ulog.String("scope", string(target.Scope)))
		a.audit(r, "record_group.restore", group, fmt.Sprintf("scope=%s batch=%s", target.Scope, target.Batch))
	}
	return reply{body: body, version: done.Newest}, nil
}

func groupRestoreWarnings(done store.Restoration) []finding {
	places := map[store.Key]int{}
	for i, c := range done.Changes {
		places[c.Key] = i
	}
	place := func(k store.Key, detail string) finding {
		name := dns.FormatGroupOwner(k.Name)
		typ := k.Type.String()
		f := finding{Name: &name, Type: &typ, Detail: detail}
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
	saidGroup := false
	for _, not := range done.NotRestored {
		if not.Key.Kind == store.KindGroupRRset {
			out = append(out, place(not.Key, "This set does not come back. "+sentence(not.Err)))
			continue
		}
		if !saidGroup {
			saidGroup = true
			out = append(out, finding{Detail: "Record group metadata stays as it is now and is not reverted by restore."})
		}
	}
	return out
}
