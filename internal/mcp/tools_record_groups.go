package mcp

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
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

type groupZoneLinkView struct {
	Zone     string  `json:"zone"`
	View     *string `json:"view"`
	Position int     `json:"position"`
}

type recordGroupView struct {
	Name               string              `json:"name"`
	Description        string              `json:"description"`
	Disabled           bool                `json:"disabled"`
	AllowApexNS        bool                `json:"allow_apex_ns"`
	RRsetCount         int                 `json:"rrset_count"`
	InactiveRRsetCount int                 `json:"inactive_rrset_count"`
	ZoneCount          int                 `json:"zone_count"`
	Zones              []groupZoneLinkView `json:"zones,omitempty"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
	ContentVersion     string              `json:"content_version"`
	Version            string              `json:"version"`
	TenantID           *string             `json:"tenant_id"`
}

func viewRecordGroup(g store.RecordGroupInfo, visibleZones []groupZoneLinkView) recordGroupView {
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
		Zones:              visibleZones,
		CreatedAt:          createdAt.UTC(),
		UpdatedAt:          updatedAt.UTC(),
		ContentVersion:     contentVer.String(),
		Version:            g.Version.String(),
		TenantID:           nonEmptyStrPtr(g.TenantID),
	}
}

func (s *Server) viewRecordGroupFor(r *request, g store.RecordGroupInfo, visibleZones []groupZoneLinkView) recordGroupView {
	v := viewRecordGroup(g, visibleZones)
	if r != nil && r.caller != nil && !r.isGlobalAdminCaller() {
		if visibleZones != nil {
			v.ZoneCount = len(visibleZones)
		} else {
			count := 0
			for _, ref := range s.Store.GroupZones(g.Name) {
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

func validateGroupDescription(f *form, desc string) {
	if len(desc) > store.MaxRecordGroupDescriptionLen || !utf8.ValidString(desc) || strings.IndexFunc(desc, unicode.IsControl) >= 0 {
		f.fail("description", "Must be valid UTF-8 up to %d bytes without control characters.", store.MaxRecordGroupDescriptionLen)
	}
}

func (s *Server) holdGroup(r *request) (func(), error) {
	select {
	case s.large <- struct{}{}:
		return func() { <-s.large }, nil
	case <-r.Done():
		return nil, r.Err()
	}
}

func (s *Server) groupConflict(r *request, group string) error {
	g, ok := s.Store.RecordGroup(group)
	if !ok {
		return notFound()
	}
	return conflict("record group", s.viewRecordGroupFor(r, g, nil))
}

func (s *Server) visibleGroupZones(r *request, group string) []groupZoneLinkView {
	all := s.Store.GroupZones(group)
	visible := make([]store.GroupZoneRef, 0, len(all))
	for _, ref := range all {
		if r.canSeeZoneView(ref.Zone, ref.View) {
			visible = append(visible, ref)
		}
	}
	slices.SortFunc(visible, func(a, b store.GroupZoneRef) int {
		return strings.Compare(nameKey(a.Zone)+"\x00"+a.View, nameKey(b.Zone)+"\x00"+b.View)
	})
	out := make([]groupZoneLinkView, 0, len(visible))
	for _, ref := range visible {
		out = append(out, groupZoneLinkView{
			Zone:     nameText(ref.Zone),
			View:     nonEmptyStrPtr(ref.View),
			Position: ref.Position,
		})
	}
	return out
}

func (s *Server) toolListRecordGroups(r *request, args jsontext.Value) (any, error) {
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup}); err != nil {
		return nil, err
	}
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	searchText, hasSearch := f.optionalText("search", 255)
	if hasSearch && searchText == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}
	search := strings.ToLower(searchText)
	mark := listMark("list_record_groups", search)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}
	allGroups := s.Store.RecordGroups(search)
	groups := make([]store.RecordGroupInfo, 0, len(allGroups))
	for _, g := range allGroups {
		if r.caller.CanSeeGroup(r, g.Name) {
			groups = append(groups, g)
		}
	}
	return listPage(groups, limit, mark, last,
		func(g store.RecordGroupInfo) string { return g.Name },
		func(g store.RecordGroupInfo) any { return s.viewRecordGroupFor(r, g, nil) },
	)
}

func (s *Server) toolGetRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	name := f.text("name", 63)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: name}); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(name) {
		return nil, notFound()
	}
	g, ok := s.Store.RecordGroup(name)
	if !ok {
		return nil, notFound()
	}
	return s.viewRecordGroupFor(r, g, s.visibleGroupZones(r, name)), nil
}

func (s *Server) toolCreateRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeName := len(f.findings)
	name := f.text("name", 63)
	if len(f.findings) == beforeName && !dns.ValidRecordGroupName(name) {
		f.fail("name", "%s", sentence(dns.ErrGroupName))
	}
	desc, hasDesc := f.optionalText("description", store.MaxRecordGroupDescriptionLen)
	if hasDesc {
		validateGroupDescription(f, desc)
	}
	disabledPtr := f.optionalBool("disabled")
	disabled := disabledPtr != nil && *disabledPtr
	allowApexPtr := f.optionalBool("allow_apex_ns")
	allowApexNS := allowApexPtr != nil && *allowApexPtr
	beforeTenant := len(f.findings)
	tenantID, hasTenant := f.optionalText("tenant_id", 63)
	if hasTenant && len(f.findings) == beforeTenant && !store.ValidTenantSlug(tenantID) {
		f.fail("tenant_id", "Must be a valid tenant slug.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	allowed := func(ctx context.Context) error {
		return r.caller.CheckTenantGroupCreate(ctx, tenantID, name)
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	by := r.caller.Edit()
	result, err := s.Store.CreateRecordGroup(r, store.CreateRecordGroupRequest{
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
			return nil, invalid("name_in_use", fieldFinding("name", "A record group with this name already exists."))
		}
		if errors.Is(err, store.ErrInvalidInput) || errors.Is(err, dns.ErrGroupName) {
			return nil, invalid("invalid_request", finding{Detail: cut(sentence(err))})
		}
		return nil, err
	}
	g, ok := s.Store.RecordGroup(name)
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
	s.security(r, ulog.LevelInfo, "record group created", ulog.String("group", name))
	detail := fmt.Sprintf("disabled=%t allow_apex_ns=%t", disabled, allowApexNS)
	if tenantID != "" {
		detail += " tenant=" + tenantID
	}
	s.audit(r, "record_group.create", name, detail)
	return s.viewRecordGroupFor(r, g, nil), nil
}

func (s *Server) toolUpdateRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	name := f.text("name", 63)
	rawVersion, hasVersion := f.optionalText("version", 64)
	by := r.caller.Edit()
	req := store.UpdateRecordGroupRequest{
		Author:     by.Author,
		Source:     by.Source,
		Name:       name,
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
	if b := f.optionalBool("disabled"); b != nil {
		req.SetDisabled = true
		req.Disabled = *b
	}
	if b := f.optionalBool("allow_apex_ns"); b != nil {
		req.SetAllowApexNS = true
		req.AllowApexNS = *b
	}
	if !req.SetDescription && !req.SetDisabled && !req.SetAllowApexNS {
		f.fail("description", "At least one field (description, disabled, or allow_apex_ns) must be provided.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if !hasVersion || rawVersion == "" {
		return nil, newProblem("version_required", "Send the version that you read from get_record_group.")
	}
	if !isVersion(rawVersion) {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
	}
	if !dns.ValidRecordGroupName(name) {
		return nil, notFound()
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	req.Base = versionOf(rawVersion)
	req.Allowed = func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageRecordGroup, Group: name})
	}
	if err := req.Allowed(r); err != nil {
		return nil, err
	}
	result, err := s.Store.UpdateRecordGroup(r, req)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return nil, s.groupConflict(r, name)
		}
		if errors.Is(err, store.ErrInvalidInput) {
			return nil, invalid("invalid_request", fieldFinding("description", cut(sentence(err))))
		}
		return nil, err
	}
	g, ok := s.Store.RecordGroup(name)
	if !ok {
		now := instantOf(result.Version)
		g = store.RecordGroupInfo{
			Name:        name,
			Description: req.Description,
			Disabled:    req.Disabled,
			AllowApexNS: req.AllowApexNS,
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
	s.security(r, ulog.LevelInfo, "record group updated", ulog.String("group", name))
	s.audit(r, "record_group.update", name, strings.Join(parts, " "))
	return s.viewRecordGroupFor(r, g, nil), nil
}

func (s *Server) toolDeleteRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	name := f.text("name", 63)
	confirm, hasConfirm := f.optionalText("confirm", 63)
	rawVersion, hasVersion := f.optionalText("version", 64)
	forcePtr := f.optionalBool("force")
	force := forcePtr != nil && *forcePtr
	if err := f.done(); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(name) {
		return nil, notFound()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: name}); err != nil {
		return nil, err
	}
	if _, ok := s.Store.RecordGroup(name); !ok {
		return nil, notFound()
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageRecordGroup, Group: name})
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if !hasVersion || rawVersion == "" {
		return nil, newProblem("version_required", "Send the version that you read from get_record_group.")
	}
	if !isVersion(rawVersion) {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
	}
	if !hasConfirm || confirm == "" || confirm != name {
		return nil, invalid("invalid_request", fieldFinding("confirm", "Must match the exact record group name to confirm deletion."))
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	by := r.caller.Edit()
	_, err = s.Store.DeleteRecordGroup(r, store.DeleteRecordGroupRequest{
		Author:     by.Author,
		Source:     by.Source,
		Name:       name,
		Base:       versionOf(rawVersion),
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
			return nil, s.groupConflict(r, name)
		}
		return nil, err
	}
	s.security(r, ulog.LevelInfo, "record group deleted", ulog.String("group", name), ulog.Bool("force", force))
	s.audit(r, "record_group.delete", name, fmt.Sprintf("force=%t", force))
	return map[string]any{"deleted": true, "name": name, "force": force}, nil
}

func groupRRsetKey(it store.GroupRRsetItem) string {
	return nameKey(it.RelName) + "\x00" + string(binary.BigEndian.AppendUint16(nil, uint16(it.Type)))
}

func (s *Server) toolListGroupRecords(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	name := f.text("name", 63)
	searchText, hasSearch := f.optionalText("search", 255)
	if hasSearch && searchText == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	rawType, hasType := f.optionalText("type", 16)
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: name}); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(name) {
		return nil, notFound()
	}
	var typ dns.Type
	if hasType {
		var wrong string
		if typ, wrong = readType(rawType); wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("type", wrong))
		}
	}
	search := strings.ToLower(searchText)
	mark := listMark("list_group_records", name, search, rawType)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}
	items, err := s.Store.GroupRRsets(r, name, search, typ)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b store.GroupRRsetItem) int {
		return strings.Compare(groupRRsetKey(a), groupRRsetKey(b))
	})
	return listPage(items, limit, mark, last, groupRRsetKey, func(it store.GroupRRsetItem) any { return viewGroupRRset(it) })
}

func readGroupRRsetFields(f *form, typ dns.Type) (uint32, []string, *store.GroupRRsetMetaPatch, []string) {
	ttl := f.integer("ttl", dns.MaxTTL, newTTL)
	texts := f.texts("records", maxRecords)
	var patch store.GroupRRsetMetaPatch
	hasMeta := false
	if b := f.optionalBool("merge"); b != nil {
		hasMeta = true
		patch.SetMerge = true
		patch.Merge = *b
	}
	if b := f.optionalBool("disabled"); b != nil {
		hasMeta = true
		patch.SetDisabled = true
		patch.Disabled = *b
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
			raw := f.text("expires_at", 40)
			if len(f.findings) == before {
				if raw == "" {
					f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.")
				} else if t, err := time.Parse(time.RFC3339, raw); err != nil || !strings.HasSuffix(raw, "Z") || t.IsZero() {
					f.fail("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z.")
				} else {
					u := t.UTC()
					patch.ExpiresAt = &u
				}
			}
		}
	}
	if b := f.optionalBool("auto_hints"); b != nil {
		hasMeta = true
		patch.SetAutoHints = true
		patch.AutoHints = *b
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
		fd := finding{Detail: detailOf(e)}
		if field := strings.Replace(e.Field, "value", "records", 1); slices.Contains([]string{"records", "name", "type", "merge", "disabled", "comment", "expires_at", "auto_hints", "weights"}, field) {
			fd.Field = &field
		} else if errors.Is(e.Err, dns.ErrGroupApexNSForbidden) {
			tf := "type"
			fd.Field = &tf
		} else if errors.Is(e.Err, dns.ErrGroupMergeSingleton) {
			mf := "merge"
			fd.Field = &mf
		}
		if list && e.Index >= 0 {
			idx := e.Index
			fd.Index = &idx
		}
		if e.Key.Kind == store.KindGroupRRset && e.Key.Type != 0 {
			owner := dns.FormatGroupOwner(e.Key.Name)
			typ := e.Key.Type.String()
			fd.Name, fd.Type = &owner, &typ
		}
		findings = append(findings, fd)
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

func (s *Server) viewGroupBatchResult(r *request, group string, br store.GroupBatchResult, notes []finding) (*groupEditResultView, error) {
	if len(br.Problems) > 0 {
		return nil, groupRefusal(br.Problems, true)
	}
	contentVer := br.Version.String()
	var batchPtr *string
	if !br.Version.IsZero() {
		b := br.Version.String()
		batchPtr = &b
	} else if g, ok := s.Store.RecordGroup(group); ok {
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

func (s *Server) groupBatchConflict(r *request, group string, e *store.ConflictError) error {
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
		it, err := s.Store.GroupRRset(r, group, owner, c.Key.Type)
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

func (s *Server) toolApplyGroupChanges(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	group := f.text("name", 63)
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr
	if group == "" && len(f.findings) > 0 {
		f.known["changes"] = true
		return nil, f.done()
	}
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.EditRecordGroup, Group: group}); err != nil {
		return nil, err
	}
	if _, ok := s.Store.RecordGroup(group); !ok {
		return nil, notFound()
	}
	free, err := s.holdGroup(r)
	if err != nil {
		return nil, err
	}
	defer free()
	var edits []store.GroupRRsetEdit
	var warnings []finding
	netAdded := 0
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
				netAdded++
			}
			ed.TTL, ed.Records, ed.Meta, notes = readGroupRRsetFields(ch, typ)
		case "delete":
			ed.Delete = true
			ed.Base = ch.version("version")
			netAdded--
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
		return nil, err
	}
	if !dryRun {
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group}); err != nil {
			return err
		}
		if netAdded > 0 {
			if gi, ok := s.Store.RecordGroup(group); ok && gi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, gi.TenantID, netAdded); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	by := r.caller.Edit()
	br, err := s.Store.CommitGroupRRsets(r, store.GroupBatchRequest{
		Author:     by.Author,
		Source:     by.Source,
		Group:      group,
		DryRun:     dryRun,
		Edits:      edits,
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	})
	if err != nil {
		if e, ok := errors.AsType[*store.ConflictError](err); ok {
			return nil, s.groupBatchConflict(r, group, e)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return nil, groupRefusal(e.Items, true)
		}
		return nil, err
	}
	body, err := s.viewGroupBatchResult(r, group, br, warnings)
	if err != nil {
		return nil, err
	}
	if !dryRun {
		s.security(r, ulog.LevelInfo, "record group batch applied", ulog.String("group", group), ulog.Int("changes", len(edits)))
		s.audit(r, "record_group.batch", group, fmt.Sprintf("changes=%d", len(edits)))
	}
	return body, nil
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

func (s *Server) buildTargetOutcomes(r *request, targets []store.GroupTarget) []groupTargetOutcomeView {
	out := make([]groupTargetOutcomeView, 0, len(targets))
	for _, t := range targets {
		var rawGroups []string
		if t.View == "" {
			if zi, ok := s.Store.ZoneInfo(store.ZoneKey(t.Zone)); ok {
				rawGroups = zi.RecordGroups
			}
		} else {
			if vi, ok := s.Store.ViewInfo(t.Zone, t.View); ok {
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

func (s *Server) toolAttachRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	group := f.text("name", 63)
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
		return nil, err
	}
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	canEditTarget := func(k store.Key) error {
		return r.caller.Check(r, auth.Request{Action: auth.ManageGroupsBinding, Zone: k.Zone, View: k.View})
	}
	by := r.caller.Edit()
	result, err := s.Store.AttachRecordGroup(r, store.AttachGroupRequest{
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
			return nil, invalid("invalid_request", fieldFinding("targets", cut(sentence(err))))
		}
		return nil, err
	}
	s.security(r, ulog.LevelInfo, "record group attached", ulog.String("group", group), ulog.Int("targets", len(targets)))
	s.audit(r, "record_group.attach", group, fmt.Sprintf("targets=%d", len(targets)))
	return groupLinkResultView{
		Group:   group,
		Batch:   result.Version.String(),
		Targets: s.buildTargetOutcomes(r, targets),
	}, nil
}

func (s *Server) toolDetachRecordGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	group := f.text("name", 63)
	targets := readGroupTargetsForm(f)
	matPtr := f.optionalBool("materialize")
	materialize := matPtr != nil && *matPtr
	if err := f.done(); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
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
	result, err := s.Store.DetachRecordGroup(r, store.DetachGroupRequest{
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
			return nil, invalid("invalid_request", fieldFinding("targets", cut(sentence(err))))
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return nil, groupRefusal(e.Items, false)
		}
		return nil, err
	}
	s.security(r, ulog.LevelInfo, "record group detached", ulog.String("group", group), ulog.Int("targets", len(targets)), ulog.Bool("materialize", materialize))
	s.audit(r, "record_group.detach", group, fmt.Sprintf("targets=%d materialize=%t", len(targets), materialize))
	return groupLinkResultView{
		Group:        group,
		Batch:        result.Version.String(),
		Materialized: &materialize,
		Targets:      s.buildTargetOutcomes(r, targets),
	}, nil
}

func (s *Server) viewGroupHistoryBatch(b store.HistoryBatch) *groupHistoryBatchView {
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
	if b.Origin == s.Store.ServerID() && s.Server != "" {
		v.Server = s.Server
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

func (s *Server) groupFloor(r *request, group string) (store.Version, error) {
	g, ok := s.Store.RecordGroup(group)
	if !ok {
		return store.Version{}, notFound()
	}
	if r.caller.Check(r, auth.Request{Action: auth.ManageRecordGroup, Group: group}) == nil {
		return store.Version{}, nil
	}
	return g.Floor, nil
}

func (s *Server) toolGetGroupHistory(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	group := f.text("name", 63)
	rawName, hasName := f.optionalText("record_name", maxNameText)
	rawType, hasType := f.optionalText("type", 16)
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: group}); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	q := store.GroupHistoryQuery{Group: group, Limit: limit + 1, Size: historyChunkSize}
	if hasName {
		rn, nerr := dns.ParseGroupOwner(rawName)
		if nerr != nil {
			return nil, invalid("invalid_request", fieldFinding("record_name", sentence(nerr)))
		}
		clean := dns.FormatGroupOwner(rn.Lower())
		q.Owner = &clean
	}
	if hasType {
		t, wrong := readType(rawType)
		if wrong != "" {
			return nil, invalid("invalid_request", fieldFinding("type", wrong))
		}
		q.Type = t
	}
	mark := listMark("get_group_history", group, rawName, rawType)
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}
	if last != "" {
		if q.Before, err = store.ParseVersion(last); err != nil || q.Before.IsZero() {
			return nil, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
	}
	free, err := s.holdGroup(r)
	if err != nil {
		return nil, err
	}
	defer free()
	floor, err := s.groupFloor(r, group)
	if err != nil {
		return nil, err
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
		batches, err := s.Store.GroupHistory(r, q)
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
			if full() {
				if !groupHasVisible(b, floor) {
					q.Before = b.Version
					continue
				}
				next := encodeCursor(mark, q.Before.String())
				out.NextCursor = &next
				return out, nil
			}
			view := s.viewGroupHistoryBatch(groupAboveFloor(b, floor))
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

func (s *Server) groupBatchVisible(r *request, group string, batch store.Version) error {
	floor, err := s.groupFloor(r, group)
	if err != nil {
		return err
	}
	next := batch
	if next.Server++; next.Server == 0 {
		next.Time++
	}
	found, err := s.Store.GroupHistory(r, store.GroupHistoryQuery{Group: group, Before: next, Limit: 1})
	if err != nil {
		return err
	}
	if len(found) == 0 || found[0].Version != batch || len(groupAboveFloor(found[0], floor).Changes) == 0 {
		return notFound()
	}
	return nil
}

func (s *Server) toolRestoreGroup(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	group := f.text("name", 63)
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr
	rawVersion, hasVersion := f.optionalText("version", 64)
	by := r.caller.Edit()
	allowed := func(ctx context.Context) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.EditRecordGroup, Group: group})
	}
	target := store.GroupRestore{
		Author:     by.Author,
		Source:     by.Source,
		Group:      group,
		Allowed:    allowed,
		CanSeeZone: r.canSeeZoneFn(),
	}
	target.Scope = store.RestoreScope(f.word("scope", string(store.RestoreSet), string(store.RestoreBatch), string(store.RestoreInstant)))
	target.Batch = f.version("batch")
	if target.Scope == store.RestoreSet {
		beforeName := len(f.findings)
		if rawName := f.text("record_name", maxNameText); len(f.findings) == beforeName {
			if rn, nerr := dns.ParseGroupOwner(rawName); nerr != nil {
				f.fail("record_name", "%s", sentence(nerr))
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
		f.known["record_name"], f.known["type"], f.known["value"] = true, true, true
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	gi, ok := s.Store.RecordGroup(group)
	if !ok {
		return nil, notFound()
	}
	if !dryRun {
		if !hasVersion || rawVersion == "" {
			return nil, newProblem("version_required", "Send the group content_version in version, or set dry_run to true.")
		}
		if !isVersion(rawVersion) {
			return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
		}
		target.Newest = versionOf(rawVersion)
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}
	free, err := s.holdGroup(r)
	if err != nil {
		return nil, err
	}
	defer free()
	if err := s.groupBatchVisible(r, group, target.Batch); err != nil {
		return nil, err
	}
	if err := allowed(r); err != nil {
		return nil, err
	}
	if !dryRun && gi.TenantID != "" {
		if preview, perr := s.Store.PreviewRestoreGroup(r, target); perr == nil {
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
	run := s.Store.RestoreGroup
	if dryRun {
		run = s.Store.PreviewRestoreGroup
	}
	done, err := run(r, target)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return nil, s.groupConflict(r, group)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			return nil, groupRefusal(e.Items, false)
		}
		return nil, err
	}
	if dryRun {
		if err := s.groupBatchVisible(r, group, target.Batch); err != nil {
			return nil, err
		}
	}
	linked := s.Store.GroupZones(group)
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
	body, err := s.viewGroupBatchResult(r, group, store.GroupBatchResult{
		Result:             done.Result,
		ImpactedZonesCount: len(linked),
		ImpactedZones:      impacts,
	}, groupRestoreWarnings(done))
	if err != nil {
		return nil, err
	}
	body.ContentVersion = done.Newest.String()
	if !dryRun {
		s.security(r, ulog.LevelInfo, "record group restored", ulog.String("group", group), ulog.String("scope", string(target.Scope)))
		s.audit(r, "record_group.restore", group, fmt.Sprintf("scope=%s batch=%s", target.Scope, target.Batch))
	}
	return body, nil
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
