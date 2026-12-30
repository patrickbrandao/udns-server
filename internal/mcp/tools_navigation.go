package mcp

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxPageNumber     = 1000000
	searchTimeout     = 2 * time.Second
	defaultSearchPage = 50
	maxSearchPage     = 500
	maxTreeZoneDepth  = 5
)

// paginatedPage extends page with numbered pagination and list-all metadata (specs/024 §1).
type paginatedPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	TotalCount int               `json:"total_count"`
	Page       *int              `json:"page,omitempty"`
	PerPage    *int              `json:"per_page,omitempty"`
	TotalPages *int              `json:"total_pages,omitempty"`
	Truncated  bool              `json:"truncated"`
}

type pageArgs struct {
	limit     int
	all       bool
	numbered  bool
	hasCursor bool
	page      int
	cursor    string
}

func calcTotalPages(totalCount, perPage int) int {
	if totalCount <= 0 || perPage <= 0 {
		return 0
	}
	return (totalCount + perPage - 1) / perPage
}

// readPageArgs parses page, per_page, cursor, and limit arguments from an MCP tool form
// with mutual-exclusion and conflict validation matching the HTTP API (specs/024 §1).
func readPageArgs(f *form, defaultLimit, maxLimit int, allowAll bool) pageArgs {
	cursorStr, hasCursor := f.optionalText("cursor", 2048)
	if hasCursor && cursorStr == "" {
		hasCursor = false
	}

	hasPage := false
	pageNum := 1
	if f.has("page") {
		if v := f.fields["page"]; v.Kind() != 'n' {
			hasPage = true
			pageNum = f.optionalIntRange("page", 1, maxPageNumber, 1)
		}
	}

	limitVal, limitAll, hasLimit := f.optionalPageSize("limit", maxLimit, allowAll)
	perPageVal, perPageAll, hasPerPage := f.optionalPageSize("per_page", maxLimit, allowAll)

	if hasPage && hasCursor {
		f.fail("page", "Cannot be used together with cursor.")
	}
	if hasLimit && hasPerPage && (limitAll != perPageAll || limitVal != perPageVal) {
		f.fail("per_page", "Cannot disagree with limit.")
	}

	isAll := false
	limit := defaultLimit
	switch {
	case hasPerPage:
		isAll, limit = perPageAll, perPageVal
	case hasLimit:
		isAll, limit = limitAll, limitVal
	}

	if isAll && hasCursor {
		f.fail("cursor", "Cannot be used when limit or per_page is \"all\".")
	}
	if isAll && hasPage && pageNum > 1 {
		f.fail("page", "Must be 1 when limit or per_page is \"all\".")
	}

	return pageArgs{
		limit:     limit,
		all:       isAll,
		numbered:  hasPage || (hasPerPage && !hasCursor),
		hasCursor: hasCursor,
		page:      pageNum,
		cursor:    cursorStr,
	}
}

func listPaginated[T any](
	s *Server,
	items []T,
	args pageArgs,
	mark, last string,
	key func(T) string,
	view func(T) any,
) (paginatedPage, error) {
	totalCount := len(items)
	out := paginatedPage{Items: []json.RawMessage{}, TotalCount: totalCount}

	switch {
	case args.all:
		capLimit := s.maxAllItems()
		take := min(totalCount, capLimit)
		out.Truncated = totalCount > capLimit
		out.Items = make([]json.RawMessage, 0, take)
		for _, item := range items[:take] {
			data, err := json.Marshal(view(item))
			if err != nil {
				return paginatedPage{}, err
			}
			out.Items = append(out.Items, data)
		}
		p1 := 1
		pp := len(out.Items)
		tp := 0
		if totalCount > 0 {
			tp = 1
		}
		out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		return out, nil

	case args.numbered:
		p := args.page
		pp := args.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		if args.page-1 <= totalCount/args.limit {
			offset := (args.page - 1) * args.limit
			if offset < totalCount {
				end := min(offset+args.limit, totalCount)
				out.Items = make([]json.RawMessage, 0, end-offset)
				for _, item := range items[offset:end] {
					data, err := json.Marshal(view(item))
					if err != nil {
						return paginatedPage{}, err
					}
					out.Items = append(out.Items, data)
				}
				if end < totalCount && len(out.Items) > 0 {
					next := encodeCursor(mark, key(items[end-1]))
					out.NextCursor = &next
				}
			}
		}
		return out, nil

	default:
		start := 0
		if args.hasCursor {
			var found bool
			start, found = slices.BinarySearchFunc(items, last, func(item T, target string) int {
				return strings.Compare(key(item), target)
			})
			if found {
				start++
			}
		}
		size := 0
		cutBySize := false
		for i, item := range items[start:] {
			if i == args.limit || size >= pageSize {
				if i < args.limit && size >= pageSize {
					cutBySize = true
				}
				next := encodeCursor(mark, key(items[start+i-1]))
				out.NextCursor = &next
				break
			}
			data, err := json.Marshal(view(item))
			if err != nil {
				return paginatedPage{}, err
			}
			size += len(data)
			out.Items = append(out.Items, data)
		}
		if !args.hasCursor && !cutBySize {
			p1 := 1
			pp := args.limit
			tp := calcTotalPages(totalCount, pp)
			out.Page, out.PerPage, out.TotalPages = &p1, &pp, &tp
		}
		return out, nil
	}
}

// --- Tree & Global Search Response Types (parity with internal/api) ---

type domainTreeZoneView struct {
	Name              string               `json:"name"`
	Kind              string               `json:"kind"`
	Role              string               `json:"role"`
	DNSSEC            string               `json:"dnssec"`
	Disabled          bool                 `json:"disabled"`
	RRsetCount        int                  `json:"rrset_count"`
	GenerateRuleCount int                  `json:"generate_rule_count"`
	RecordGroups      []string             `json:"record_groups"`
	DefaultViewRole   *string              `json:"default_view_role"`
	AccessibleViews   []string             `json:"accessible_views"`
	TenantID          *string              `json:"tenant_id"`
	Subzones          []domainTreeZoneView `json:"subzones,omitempty"`
}

type domainTreeTLDView struct {
	TLD       string               `json:"tld"`
	ZoneCount int                  `json:"zone_count"`
	Zones     []domainTreeZoneView `json:"zones"`
}

type domainTreeGroupView struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Disabled    bool    `json:"disabled"`
	RRsetCount  int     `json:"rrset_count"`
	ZoneCount   int     `json:"zone_count"`
	Role        string  `json:"role,omitempty"`
	TenantID    *string `json:"tenant_id"`
}

type domainTreeResponse struct {
	TLDs         []domainTreeTLDView   `json:"tlds"`
	RecordGroups []domainTreeGroupView `json:"record_groups"`
	TotalZones   int                   `json:"total_zones"`
	TotalGroups  int                   `json:"total_groups"`
}

type treeViewSummaryView struct {
	Name              string   `json:"name"`
	IsDefault         bool     `json:"is_default"`
	Role              string   `json:"role"`
	Priority          *int     `json:"priority,omitempty"`
	RRsetCount        int      `json:"rrset_count"`
	GenerateRuleCount int      `json:"generate_rule_count"`
	RecordGroups      []string `json:"record_groups"`
}

type treeRRsetSummaryView struct {
	Type        string   `json:"type"`
	TTL         uint32   `json:"ttl"`
	RecordCount int      `json:"record_count"`
	Preview     []string `json:"preview"`
	Active      bool     `json:"active"`
	Disabled    bool     `json:"disabled"`
	Origin      string   `json:"origin"`
	SourceGroup *string  `json:"source_group"`
	MergedFrom  []string `json:"merged_from,omitempty"`
	Overridden  bool     `json:"overridden"`
}

type zoneTreeNodeView struct {
	Label           string                 `json:"label"`
	RelativeName    string                 `json:"relative_name"`
	FQDN            string                 `json:"fqdn"`
	HasChildren     bool                   `json:"has_children"`
	ChildCount      int                    `json:"child_count"`
	RRsetCount      int                    `json:"rrset_count"`
	OwnRRsetCount   int                    `json:"own_rrset_count"`
	GroupRRsetCount int                    `json:"group_rrset_count"`
	Records         []treeRRsetSummaryView `json:"records"`
	Children        []zoneTreeNodeView     `json:"children,omitempty"`
	NextCursor      *string                `json:"next_cursor"`
}

type zoneTreeBranchView struct {
	View              *string                `json:"view"`
	Prefix            string                 `json:"prefix"`
	Disabled          bool                   `json:"disabled"`
	TotalChildren     int                    `json:"total_children"`
	NextCursor        *string                `json:"next_cursor"`
	Children          []zoneTreeNodeView     `json:"children"`
	Records           []treeRRsetSummaryView `json:"records"`
	GenerateRuleCount int                    `json:"generate_rule_count"`
	LinkedGroups      []string               `json:"linked_groups"`
}

type zoneTreeResponse struct {
	Zone              string                `json:"zone"`
	Kind              string                `json:"kind"`
	Role              string                `json:"role"`
	DNSSEC            string                `json:"dnssec"`
	Disabled          bool                  `json:"disabled"`
	DefaultViewRole   *string               `json:"default_view_role"`
	Views             []treeViewSummaryView `json:"views"`
	LinkedGroups      []string              `json:"linked_groups"`
	GenerateRuleCount int                   `json:"generate_rule_count"`
	Branch            *zoneTreeBranchView   `json:"branch"`
}

type groupTreeRecordView struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      uint32   `json:"ttl"`
	Records  []string `json:"records"`
	Merge    bool     `json:"merge"`
	Disabled bool     `json:"disabled"`
	Active   bool     `json:"active"`
}

type groupTreeResponse struct {
	Group        recordGroupView       `json:"group"`
	Records      []groupTreeRecordView `json:"records"`
	TotalRecords int                   `json:"total_records"`
	NextCursor   *string               `json:"next_cursor"`
	LinkedZones  []groupZoneLinkView   `json:"linked_zones"`
}

type searchRecordItemView struct {
	Kind           string   `json:"kind"`
	FQDN           *string  `json:"fqdn"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	TTL            uint32   `json:"ttl"`
	Records        []string `json:"records"`
	Zone           *string  `json:"zone"`
	View           *string  `json:"view"`
	Origin         string   `json:"origin"`
	SourceGroup    *string  `json:"source_group"`
	MergedFrom     []string `json:"merged_from,omitempty"`
	Overridden     bool     `json:"overridden"`
	GenerateRuleID *string  `json:"generate_rule_id"`
	InheritedPair  bool     `json:"inherited_pair,omitempty"`
	Active         bool     `json:"active"`
	Disabled       bool     `json:"disabled"`
	ExactMatch     bool     `json:"exact_match,omitempty"`
	MatchedOn      string   `json:"matched_on,omitempty"`
}

type searchRecordsResponse struct {
	Items              []searchRecordItemView `json:"items"`
	TotalCount         int                    `json:"total_count"`
	Page               *int                   `json:"page,omitempty"`
	PerPage            *int                   `json:"per_page,omitempty"`
	TotalPages         *int                   `json:"total_pages,omitempty"`
	NextCursor         *string                `json:"next_cursor"`
	Truncated          bool                   `json:"truncated"`
	EffectiveMatchMode string                 `json:"effective_match_mode"`
}

type treeZoneEntry struct {
	wireKey string
	sortKey string
	tld     string
	view    domainTreeZoneView
}

func buildDomainTreeTLDs(entries []treeZoneEntry) []domainTreeTLDView {
	if len(entries) == 0 {
		return []domainTreeTLDView{}
	}
	slices.SortFunc(entries, func(a, b treeZoneEntry) int {
		return strings.Compare(a.sortKey, b.sortKey)
	})
	byWire := make(map[string]int, len(entries))
	for i := range entries {
		byWire[entries[i].wireKey] = i
	}
	parentIdx := make([]int, len(entries))
	for i := range entries {
		parentIdx[i] = -1
		w := entries[i].wireKey
		for len(w) > 1 {
			step := 1 + int(w[0])
			if step >= len(w) {
				break
			}
			w = w[step:]
			if len(w) <= 1 {
				break
			}
			if p, ok := byWire[w]; ok && entries[p].tld == entries[i].tld {
				parentIdx[i] = p
				break
			}
		}
	}

	children := make([][]int, len(entries))
	rootsByTLD := make(map[string][]int)
	countByTLD := make(map[string]int)
	for i := range entries {
		countByTLD[entries[i].tld]++
		if p := parentIdx[i]; p >= 0 {
			children[p] = append(children[p], i)
		} else {
			rootsByTLD[entries[i].tld] = append(rootsByTLD[entries[i].tld], i)
		}
	}

	var materialize func(idx, depth int) (domainTreeZoneView, []domainTreeZoneView)
	materialize = func(idx, depth int) (domainTreeZoneView, []domainTreeZoneView) {
		node := entries[idx].view
		kids := children[idx]
		if depth >= maxTreeZoneDepth {
			node.Subzones = nil
			var extra []domainTreeZoneView
			for _, c := range kids {
				sub, more := materialize(c, depth)
				extra = append(extra, sub)
				extra = append(extra, more...)
			}
			return node, extra
		}
		if len(kids) == 0 {
			node.Subzones = []domainTreeZoneView{}
			return node, nil
		}
		subzones := make([]domainTreeZoneView, 0, len(kids))
		for _, c := range kids {
			sub, extra := materialize(c, depth+1)
			subzones = append(subzones, sub)
			subzones = append(subzones, extra...)
		}
		node.Subzones = subzones
		return node, nil
	}

	tldNames := make([]string, 0, len(rootsByTLD))
	for tld := range rootsByTLD {
		tldNames = append(tldNames, tld)
	}
	slices.Sort(tldNames)

	out := make([]domainTreeTLDView, 0, len(tldNames))
	for _, tld := range tldNames {
		roots := rootsByTLD[tld]
		zones := make([]domainTreeZoneView, 0, len(roots))
		for _, idx := range roots {
			node, _ := materialize(idx, 1)
			zones = append(zones, node)
		}
		out = append(out, domainTreeTLDView{
			TLD:       tld,
			ZoneCount: countByTLD[tld],
			Zones:     zones,
		})
	}
	return out
}

func parseTreeViewSelector(raw string) (isDefault bool, viewName string, ok bool) {
	if raw == "@default" {
		return true, "", true
	}
	if store.ValidViewName(raw) {
		return false, raw, true
	}
	return false, "", false
}

func normalizeTreePrefix(raw string, zone dns.Name) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || utf8.RuneCountInString(raw) > maxNameText {
		return "", invalid("invalid_request", fieldFinding("prefix", "Must be a valid relative subdomain name."))
	}
	if s == "@" {
		return "@", nil
	}
	if trimmed, dot := strings.CutSuffix(s, "."); dot {
		if (len(trimmed)-len(strings.TrimRight(trimmed, `\`)))%2 == 0 {
			s = trimmed
		}
	}
	rel, err := dns.ParseGroupOwner(s)
	if err != nil {
		return "", invalid("invalid_request", fieldFinding("prefix", "Must be a valid relative subdomain name."))
	}
	relLow := rel.Lower()
	if relLow.IsRoot() {
		return "@", nil
	}
	if _, err := dns.ResolveGroupOwner(relLow, zone.Lower()); err != nil {
		return "", invalid("invalid_request", fieldFinding("prefix", "Must be a valid relative subdomain name."))
	}
	return dns.FormatGroupOwner(relLow), nil
}

// --- MCP tool: get_domain_tree ---

func (s *Server) toolGetDomainTree(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone, hasZone := f.optionalText("zone", maxNameText)
	rawGroup, hasGroup := f.optionalText("group", 63)
	rawView, hasView := f.optionalText("view", 63)
	rawPrefix, hasPrefix := f.optionalText("prefix", maxNameText)
	hasDepth := f.has("depth") && f.fields["depth"].Kind() != 'n'
	depth := f.optionalIntRange("depth", 1, store.MaxZoneTreeDepth, store.DefaultZoneTreeDepth)
	incInhPtr := f.optionalBool("include_inherited")
	incDisPtr := f.optionalBool("include_disabled")
	hasLimit := f.has("limit") && f.fields["limit"].Kind() != 'n'
	limit := f.optionalIntRange("limit", 1, store.MaxZoneTreeLimit, store.DefaultZoneTreeLimit)
	cursorStr, hasCursor := f.optionalText("cursor", 2048)
	if hasCursor && cursorStr == "" {
		hasCursor = false
	}

	if hasZone && rawZone == "" {
		f.fail("zone", "Must be a non-empty DNS zone name.")
	}
	if hasGroup && rawGroup == "" {
		f.fail("group", "Must be a non-empty Record Group name.")
	}
	if hasZone && hasGroup {
		f.fail("group", "Cannot specify both zone and group at the same time.")
	}
	if hasView {
		if !hasZone {
			f.fail("view", "Only applies when zone is specified.")
		} else if _, _, ok := parseTreeViewSelector(rawView); !ok {
			f.fail("view", "Must be @default or a valid named view identifier.")
		}
	}
	if hasPrefix && !hasZone {
		f.fail("prefix", "Only applies when zone is specified.")
	}
	if hasDepth && !hasZone {
		f.fail("depth", "Only applies when zone is specified.")
	}
	if incInhPtr != nil && !hasZone {
		f.fail("include_inherited", "Only applies when zone is specified.")
	}
	if !hasZone && !hasGroup && (hasLimit || hasCursor) {
		f.fail("limit", "limit and cursor only apply when zone or group is specified.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}

	includeInherited := incInhPtr == nil || *incInhPtr
	includeDisabled := incDisPtr == nil || *incDisPtr

	switch {
	case hasZone:
		return s.toolGetZoneTree(r, rawZone, rawView, hasView, rawPrefix, hasPrefix, depth, includeInherited, includeDisabled, limit, cursorStr, hasCursor)
	case hasGroup:
		return s.toolGetGroupTree(r, rawGroup, includeDisabled, limit, cursorStr)
	default:
		return s.toolGetRootDomainTree(r, includeDisabled)
	}
}

func (s *Server) toolGetRootDomainTree(r *request, includeDisabled bool) (any, error) {
	var zoneEntries []treeZoneEntry
	for _, z := range s.Store.ZoneInfos() {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return nil, err
		}
		if role == "" {
			continue
		}
		views, err := s.Store.ListViews(r, z.Zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		vNames := make([]string, len(views))
		for i, v := range views {
			vNames[i] = v.View
		}
		visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, vNames)
		if err != nil {
			return nil, err
		}
		if !visible {
			continue
		}
		if !includeDisabled && z.Disabled {
			continue
		}
		if accessibleViews == nil {
			accessibleViews = []string{}
		}
		rrCount := z.Sets
		genCount := z.GenerateRulesCount + z.PairedGenerateRulesCount
		groups := []string{}
		if defRole == "" {
			rrCount, genCount = 0, 0
			for _, vn := range accessibleViews {
				rrCount += s.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
			}
		} else if len(z.RecordGroups) > 0 {
			for _, g := range z.RecordGroups {
				if !r.caller.CanSeeGroup(r, g) {
					continue
				}
				if !includeDisabled {
					if gi, ok := s.Store.RecordGroup(g); ok && gi.Disabled {
						continue
					}
				}
				groups = append(groups, g)
			}
		}
		zl := z.Zone.Lower()
		zoneEntries = append(zoneEntries, treeZoneEntry{
			wireKey: string(zl.AppendWire(nil)),
			sortKey: nameKey(zl),
			tld:     api.TreeTLDRoot(zl),
			view: domainTreeZoneView{
				Name:              nameText(zl),
				Kind:              string(store.NormalizeZoneKind(z.Kind)),
				Role:              string(role),
				DNSSEC:            string(z.DNSSEC),
				Disabled:          z.Disabled,
				RRsetCount:        rrCount,
				GenerateRuleCount: genCount,
				RecordGroups:      groups,
				DefaultViewRole:   defaultViewRolePtr(defRole),
				AccessibleViews:   accessibleViews,
				TenantID:          nonEmptyStrPtr(z.TenantID),
			},
		})
	}

	tlds := buildDomainTreeTLDs(zoneEntries)

	allGroups := s.Store.RecordGroups("")
	visGroups := make([]domainTreeGroupView, 0, len(allGroups))
	for _, g := range allGroups {
		gRole, err := r.caller.GroupRole(r, g.Name)
		if err != nil {
			return nil, err
		}
		if !gRole.AtLeast(auth.GroupViewer) {
			continue
		}
		if !includeDisabled && g.Disabled {
			continue
		}
		zoneCount := 0
		for _, ref := range s.Store.GroupZones(g.Name) {
			if !r.canSeeZoneView(ref.Zone, ref.View) {
				continue
			}
			if !includeDisabled {
				if zi, ok := s.Store.ZoneInfo(store.ZoneKey(ref.Zone)); !ok || zi.Disabled {
					continue
				}
			}
			zoneCount++
		}
		visGroups = append(visGroups, domainTreeGroupView{
			Name:        g.Name,
			Description: g.Description,
			Disabled:    g.Disabled,
			RRsetCount:  g.RRsetsCount,
			ZoneCount:   zoneCount,
			Role:        string(gRole),
			TenantID:    nonEmptyStrPtr(g.TenantID),
		})
	}

	return domainTreeResponse{
		TLDs:         tlds,
		RecordGroups: visGroups,
		TotalZones:   len(zoneEntries),
		TotalGroups:  len(visGroups),
	}, nil
}

func (s *Server) toolGetZoneTree(
	r *request,
	rawZone, rawView string, hasView bool,
	rawPrefix string, hasPrefix bool,
	depth int,
	includeInherited, includeDisabled bool,
	limit int,
	cursorStr string, hasCursor bool,
) (any, error) {
	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	normPrefix := ""
	if hasPrefix {
		normPrefix, err = normalizeTreePrefix(rawPrefix, zone)
		if err != nil {
			return nil, err
		}
	}

	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	views, err := s.Store.ListViews(r, zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	vNames := make([]string, len(views))
	for i, v := range views {
		vNames[i] = v.View
	}
	visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, zone, vNames)
	if err != nil {
		return nil, err
	}
	if !visible {
		return nil, notFound()
	}

	filterVisibleGroups := func(names []string) []string {
		out := []string{}
		for _, g := range names {
			if !r.caller.CanSeeGroup(r, g) {
				continue
			}
			if !includeDisabled {
				if gi, ok := s.Store.RecordGroup(g); ok && gi.Disabled {
					continue
				}
			}
			out = append(out, g)
		}
		return out
	}

	hasRecordRules, err := r.caller.HasRecordRules(r, zone)
	if err != nil {
		return nil, err
	}
	var canSeeRecord func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error)
	if hasRecordRules {
		canSeeRecord = func(z dns.Name, v string, owner dns.Name, typ dns.Type) (bool, error) {
			err := r.caller.Check(r, auth.Request{
				Action: auth.ReadRecords,
				Zone:   z,
				View:   v,
				Name:   owner,
				Type:   typ,
			})
			if err == nil {
				return true, nil
			}
			if errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied) {
				return false, nil
			}
			return false, err
		}
	}

	viewSummaries := make([]treeViewSummaryView, 0, len(accessibleViews)+1)
	genCountByView := make(map[string]int, len(accessibleViews)+1)
	if defRole != "" {
		if dr := defaultViewRolePtr(defRole); dr != nil {
			genCount := z.GenerateRulesCount + z.PairedGenerateRulesCount
			genCountByView[""] = genCount
			viewSummaries = append(viewSummaries, treeViewSummaryView{
				Name:              "@default",
				IsDefault:         true,
				Role:              *dr,
				RRsetCount:        z.Sets,
				GenerateRuleCount: genCount,
				RecordGroups:      filterVisibleGroups(z.RecordGroups),
			})
		}
	}
	for _, v := range views {
		vr, err := r.caller.ViewRole(r, zone, v.View)
		if err != nil {
			return nil, err
		}
		if !vr.AtLeast(auth.Viewer) {
			continue
		}
		dr := defaultViewRolePtr(vr)
		if dr == nil {
			continue
		}
		prio := v.Priority
		genCount := v.GenerateRulesCount + v.PairedGenerateRulesCount
		genCountByView[v.View] = genCount
		viewSummaries = append(viewSummaries, treeViewSummaryView{
			Name:              v.View,
			IsDefault:         false,
			Role:              *dr,
			Priority:          &prio,
			RRsetCount:        s.Store.ZoneViewRRsetCount(store.ZoneViewKey(zone, v.View)),
			GenerateRuleCount: genCount,
			RecordGroups:      filterVisibleGroups(v.RecordGroups),
		})
	}

	wantDefaultView, reqViewName := false, ""
	if hasView {
		wantDefaultView, reqViewName, _ = parseTreeViewSelector(rawView)
	}

	expandBranch := false
	selectedView := ""
	switch {
	case hasView && wantDefaultView:
		if defRole == "" {
			return nil, auth.ErrViewAccessDenied
		}
		expandBranch = true
		selectedView = ""
	case hasView:
		if err := r.caller.CheckView(r, zone, reqViewName, auth.Viewer); err != nil {
			return nil, err
		}
		if _, ok := s.Store.ViewInfo(zone, reqViewName); !ok {
			return nil, notFound()
		}
		expandBranch = true
		selectedView = reqViewName
	case defRole != "":
		expandBranch = true
		selectedView = ""
	case len(accessibleViews) == 1:
		expandBranch = true
		selectedView = accessibleViews[0]
	default:
		if hasPrefix || hasCursor {
			return nil, auth.ErrViewAccessDenied
		}
	}

	resp := zoneTreeResponse{
		Zone:            nameText(zone),
		Kind:            string(store.NormalizeZoneKind(z.Kind)),
		Role:            string(role),
		DNSSEC:          string(z.DNSSEC),
		Disabled:        z.Disabled,
		DefaultViewRole: defaultViewRolePtr(defRole),
		Views:           viewSummaries,
		LinkedGroups:    []string{},
	}
	if !expandBranch && !hasRecordRules {
		return resp, nil
	}

	cursorKey := ""
	if expandBranch && hasCursor {
		mark := listMark("get_domain_tree", "zone", nameText(zone), selectedView, normPrefix, strconv.FormatBool(includeInherited), strconv.FormatBool(includeDisabled))
		cursorKey, err = decodeCursor(mark, cursorStr)
		if err != nil {
			return nil, err
		}
	}

	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	canSeeGroup := func(g string) bool { return r.caller.CanSeeGroup(r, g) }
	var branchRes store.ZoneTreeResult
	if expandBranch {
		branchRes, err = s.Store.ZoneTreeBranch(r, store.ZoneTreeRequest{
			Zone:                zone,
			View:                selectedView,
			DefaultViewReadable: defRole != "",
			Prefix:              rawPrefix,
			Depth:               depth,
			IncludeInherited:    includeInherited,
			IncludeDisabled:     includeDisabled,
			Limit:               limit,
			Cursor:              cursorKey,
			CanSeeGroup:         canSeeGroup,
			CanSeeRecord:        canSeeRecord,
		})
		if err != nil {
			if errors.Is(err, store.ErrInvalidInput) {
				return nil, invalid("invalid_request", fieldFinding("prefix", "Must be a valid relative subdomain name."))
			}
			return nil, err
		}

		branchView := formatZoneTreeBranch(branchRes, zone, selectedView, includeInherited, includeDisabled)
		genCount := genCountByView[selectedView]
		branchView.GenerateRuleCount = genCount
		resp.Branch = &branchView
		resp.LinkedGroups = branchView.LinkedGroups
		resp.GenerateRuleCount = genCount
	}

	if hasRecordRules {
		for i := range viewSummaries {
			vn := ""
			if !viewSummaries[i].IsDefault {
				vn = viewSummaries[i].Name
			}
			if expandBranch && rawPrefix == "" && vn == selectedView {
				viewSummaries[i].RRsetCount = branchRes.TotalRRsetCount
				continue
			}
			cntRes, err := s.Store.ZoneTreeBranch(r, store.ZoneTreeRequest{
				Zone:                zone,
				View:                vn,
				DefaultViewReadable: defRole != "",
				Prefix:              "",
				Depth:               1,
				IncludeInherited:    includeInherited,
				IncludeDisabled:     includeDisabled,
				Limit:               1,
				CanSeeGroup:         canSeeGroup,
				CanSeeRecord:        canSeeRecord,
			})
			if err != nil {
				return nil, err
			}
			viewSummaries[i].RRsetCount = cntRes.TotalRRsetCount
		}
		resp.Views = viewSummaries
	}

	return resp, nil
}

func formatTreeRRsets(in []store.TreeRRsetSummary) []treeRRsetSummaryView {
	if len(in) == 0 {
		return []treeRRsetSummaryView{}
	}
	out := make([]treeRRsetSummaryView, 0, len(in))
	for _, s := range in {
		preview := slices.Clone(s.Preview)
		if preview == nil {
			preview = []string{}
		}
		var merged []string
		if len(s.MergedFrom) > 0 {
			merged = slices.Clone(s.MergedFrom)
		}
		out = append(out, treeRRsetSummaryView{
			Type:        s.Type.String(),
			TTL:         s.TTL,
			RecordCount: s.RecordCount,
			Preview:     preview,
			Active:      s.Active,
			Disabled:    s.Disabled,
			Origin:      string(s.Origin),
			SourceGroup: nonEmptyStrPtr(s.SourceGroup),
			MergedFrom:  merged,
			Overridden:  s.Overridden,
		})
	}
	return out
}

func formatZoneTreeNode(
	n store.ZoneTreeNode,
	zone dns.Name,
	view string,
	includeInherited, includeDisabled bool,
) zoneTreeNodeView {
	recs := formatTreeRRsets(n.Records)
	var nextCursor *string
	if n.NextCursor != "" {
		mark := listMark("get_domain_tree", "zone", nameText(zone), view, n.RelativeName, strconv.FormatBool(includeInherited), strconv.FormatBool(includeDisabled))
		cur := encodeCursor(mark, n.NextCursor)
		nextCursor = &cur
	}
	var children []zoneTreeNodeView
	if len(n.Children) > 0 {
		children = make([]zoneTreeNodeView, 0, len(n.Children))
		for _, c := range n.Children {
			children = append(children, formatZoneTreeNode(c, zone, view, includeInherited, includeDisabled))
		}
	}
	return zoneTreeNodeView{
		Label:           n.Label,
		RelativeName:    n.RelativeName,
		FQDN:            nameText(n.FQDN),
		HasChildren:     n.HasChildren,
		ChildCount:      n.ChildCount,
		RRsetCount:      n.RRsetCount,
		OwnRRsetCount:   n.OwnRRsetCount,
		GroupRRsetCount: n.GroupRRsetCount,
		Records:         recs,
		Children:        children,
		NextCursor:      nextCursor,
	}
}

func formatZoneTreeBranch(
	res store.ZoneTreeResult,
	zone dns.Name,
	view string,
	includeInherited, includeDisabled bool,
) zoneTreeBranchView {
	var nextCursor *string
	if res.NextCursor != "" {
		mark := listMark("get_domain_tree", "zone", nameText(zone), view, res.Prefix, strconv.FormatBool(includeInherited), strconv.FormatBool(includeDisabled))
		cur := encodeCursor(mark, res.NextCursor)
		nextCursor = &cur
	}
	children := make([]zoneTreeNodeView, 0, len(res.Children))
	for _, c := range res.Children {
		children = append(children, formatZoneTreeNode(c, zone, view, includeInherited, includeDisabled))
	}
	recs := formatTreeRRsets(res.Records)
	linked := []string{}
	if len(res.LinkedGroups) > 0 {
		linked = slices.Clone(res.LinkedGroups)
	}
	return zoneTreeBranchView{
		View:              nonEmptyStrPtr(res.View),
		Prefix:            res.Prefix,
		Disabled:          res.Disabled,
		TotalChildren:     res.TotalChildren,
		NextCursor:        nextCursor,
		Children:          children,
		Records:           recs,
		GenerateRuleCount: res.GenerateRuleCount,
		LinkedGroups:      linked,
	}
}

func (s *Server) toolGetGroupTree(r *request, group string, includeDisabled bool, limit int, cursorStr string) (any, error) {
	if !dns.ValidRecordGroupName(group) {
		return nil, notFound()
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecordGroup, Group: group}); err != nil {
		return nil, err
	}
	g, ok := s.Store.RecordGroup(group)
	if !ok {
		return nil, notFound()
	}

	mark := listMark("get_domain_tree", "group", group, strconv.FormatBool(includeDisabled))
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}

	var allItems []store.GroupRRsetItem
	if includeDisabled || !g.Disabled {
		rawItems, err := s.Store.GroupRRsets(r, group, "", 0)
		if err != nil {
			return nil, err
		}
		if includeDisabled {
			allItems = rawItems
		} else {
			allItems = make([]store.GroupRRsetItem, 0, len(rawItems))
			for _, it := range rawItems {
				if !it.Meta.Disabled {
					allItems = append(allItems, it)
				}
			}
		}
	}
	slices.SortFunc(allItems, func(a, b store.GroupRRsetItem) int {
		return strings.Compare(groupRRsetKey(a), groupRRsetKey(b))
	})

	start := 0
	if last != "" {
		var found bool
		start, found = slices.BinarySearchFunc(allItems, last, func(it store.GroupRRsetItem, target string) int {
			return strings.Compare(groupRRsetKey(it), target)
		})
		if found {
			start++
		}
	}
	end := min(start+limit, len(allItems))
	records := make([]groupTreeRecordView, 0, end-start)
	for _, it := range allItems[start:end] {
		recs := slices.Clone(it.Records)
		if recs == nil {
			recs = []string{}
		}
		records = append(records, groupTreeRecordView{
			Name:     it.Owner,
			Type:     it.Type.String(),
			TTL:      it.TTL,
			Records:  recs,
			Merge:    it.Meta.Merge,
			Disabled: it.Meta.Disabled || g.Disabled,
			Active:   it.Active,
		})
	}
	var nextCursor *string
	if end < len(allItems) && end > start {
		cur := encodeCursor(mark, groupRRsetKey(allItems[end-1]))
		nextCursor = &cur
	}

	rawLinked := s.visibleGroupZones(r, group)
	linkedZones := make([]groupZoneLinkView, 0, len(rawLinked))
	for _, lz := range rawLinked {
		if !includeDisabled {
			if zn, ok := readName(lz.Zone); ok {
				if zi, exists := s.Store.ZoneInfo(store.ZoneKey(zn)); !exists || zi.Disabled {
					continue
				}
			}
		}
		linkedZones = append(linkedZones, lz)
	}
	gv := s.viewRecordGroupFor(r, g, linkedZones)
	gv.ZoneCount = len(linkedZones)
	return groupTreeResponse{
		Group:        gv,
		Records:      records,
		TotalRecords: len(allItems),
		NextCursor:   nextCursor,
		LinkedZones:  linkedZones,
	}, nil
}

// --- MCP tool: search_records ---

func (s *Server) toolSearchRecords(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	beforeQ := len(f.findings)
	q := f.text("q", store.MaxSearchQueryLen*4)
	if len(f.findings) == beforeQ && (q == "" || utf8.RuneCountInString(q) > store.MaxSearchQueryLen || len(q) > store.MaxSearchQueryLen*4) {
		f.fail("q", "Must have from 1 to 255 characters.")
	}

	matchMode := store.SearchMatchAuto
	if rawMatch, ok := f.optionalText("match", 16); ok {
		switch store.SearchMatchMode(rawMatch) {
		case store.SearchMatchAuto, store.SearchMatchExact, store.SearchMatchSubstring, store.SearchMatchWildcard, store.SearchMatchRegex:
			matchMode = store.SearchMatchMode(rawMatch)
		default:
			f.fail("match", "Must be one of: auto, exact, substring, wildcard, regex.")
		}
	}

	scope := store.SearchScopeName
	if rawScope, ok := f.optionalText("scope", 16); ok {
		switch store.SearchScope(rawScope) {
		case store.SearchScopeName, store.SearchScopeValue, store.SearchScopeBoth:
			scope = store.SearchScope(rawScope)
		default:
			f.fail("scope", "Must be one of: name, value, both.")
		}
	}

	var filterType dns.Type
	if rawType, ok := f.optionalText("type", 16); ok {
		t, wrong := readType(rawType)
		if wrong != "" {
			f.fail("type", "%s", wrong)
		} else {
			filterType = t
		}
	}

	var zoneFilter *dns.Name
	rawZone := ""
	if zText, ok := f.optionalText("zone", maxNameText); ok {
		zn, valid := readName(zText)
		if !valid {
			f.fail("zone", "Must be a valid DNS zone name.")
		} else {
			zl := zn.Lower()
			zoneFilter = &zl
			rawZone = nameText(zl)
		}
	}

	hasViewFilter := false
	wantDefaultView := false
	wantNamedView := ""
	rawView := ""
	if vText, ok := f.optionalText("view", 63); ok {
		hasViewFilter = true
		rawView = vText
		var valid bool
		wantDefaultView, wantNamedView, valid = parseTreeViewSelector(vText)
		if !valid {
			f.fail("view", "Must be @default or a valid named view identifier.")
		}
	}

	source := store.SearchSourceAll
	if rawSrc, ok := f.optionalText("source", 16); ok {
		switch store.SearchSource(rawSrc) {
		case store.SearchSourceAll, store.SearchSourceDirect, store.SearchSourceGroup, store.SearchSourceGenerate:
			source = store.SearchSource(rawSrc)
		default:
			f.fail("source", "Must be one of: all, direct, group, generate.")
		}
	}

	incDisPtr := f.optionalBool("include_disabled")
	includeDisabled := incDisPtr == nil || *incDisPtr

	pArgs := readPageArgs(f, defaultSearchPage, maxSearchPage, false)
	if err := f.done(); err != nil {
		return nil, err
	}

	mark := listMark(
		"search_records",
		q,
		string(matchMode),
		string(scope),
		filterType.String(),
		rawZone,
		rawView,
		string(source),
		strconv.FormatBool(includeDisabled),
	)
	cursorIdx := -1
	if pArgs.hasCursor {
		last, err := decodeCursor(mark, pArgs.cursor)
		if err != nil {
			return nil, err
		}
		idx, perr := strconv.Atoi(last)
		if perr != nil || idx < 0 || last != fmt.Sprintf("%08d", idx) {
			return nil, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
		cursorIdx = idx
	}

	// Pre-filter strictly authorized (zone, view, DefaultViewReadable) scopes.
	var candidateZones []store.ZoneInfo
	if zoneFilter != nil {
		if zi, ok := s.Store.ZoneInfo(store.ZoneKey(*zoneFilter)); ok {
			candidateZones = []store.ZoneInfo{zi}
		}
	} else {
		candidateZones = s.Store.ZoneInfos()
	}

	zoneScopes := make([]store.SearchZoneScope, 0, len(candidateZones))
	var zoneHasRules map[dns.Name]bool
	for _, z := range candidateZones {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return nil, err
		}
		if role == "" {
			continue
		}
		views, err := s.Store.ListViews(r, z.Zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		vNames := make([]string, len(views))
		for i, v := range views {
			vNames[i] = v.View
		}
		visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, vNames)
		if err != nil {
			return nil, err
		}
		if !visible {
			continue
		}
		defReadable := defRole != ""
		before := len(zoneScopes)
		switch {
		case !hasViewFilter:
			if defReadable {
				zoneScopes = append(zoneScopes, store.SearchZoneScope{
					Zone:                z.Zone,
					View:                "",
					DefaultViewReadable: true,
				})
			}
			for _, vn := range accessibleViews {
				zoneScopes = append(zoneScopes, store.SearchZoneScope{
					Zone:                z.Zone,
					View:                vn,
					DefaultViewReadable: defReadable,
				})
			}
		case wantDefaultView:
			if defReadable {
				zoneScopes = append(zoneScopes, store.SearchZoneScope{
					Zone:                z.Zone,
					View:                "",
					DefaultViewReadable: true,
				})
			}
		default:
			if slices.Contains(accessibleViews, wantNamedView) {
				zoneScopes = append(zoneScopes, store.SearchZoneScope{
					Zone:                z.Zone,
					View:                wantNamedView,
					DefaultViewReadable: defReadable,
				})
			}
		}
		if len(zoneScopes) > before {
			hasRules, err := r.caller.HasRecordRules(r, z.Zone)
			if err != nil {
				return nil, err
			}
			if hasRules {
				if zoneHasRules == nil {
					zoneHasRules = make(map[dns.Name]bool)
				}
				zoneHasRules[z.Zone.Lower()] = true
			}
		}
	}

	includeGroupDefs := zoneFilter == nil && !hasViewFilter
	var groupScopes []string
	if includeGroupDefs && (source == store.SearchSourceAll || source == store.SearchSourceGroup) {
		for _, g := range s.Store.RecordGroups("") {
			if r.caller.CanSeeGroup(r, g.Name) {
				groupScopes = append(groupScopes, g.Name)
			}
		}
	}

	searchCtx, cancel := context.WithTimeout(r.Context, searchTimeout)
	defer cancel()

	var canSeeRecord func(zone dns.Name, view string, owner dns.Name, typ dns.Type) (bool, error)
	if len(zoneHasRules) > 0 {
		canSeeRecord = func(z dns.Name, v string, owner dns.Name, typ dns.Type) (bool, error) {
			if !zoneHasRules[z.Lower()] {
				return true, nil
			}
			err := r.caller.Check(searchCtx, auth.Request{
				Action: auth.ReadRecords,
				Zone:   z,
				View:   v,
				Name:   owner,
				Type:   typ,
			})
			if err == nil {
				return true, nil
			}
			if errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied) {
				return false, nil
			}
			return false, err
		}
	}

	res, err := s.Store.SearchRecords(searchCtx, store.SearchRecordsRequest{
		Query:                   q,
		MatchMode:               matchMode,
		Scope:                   scope,
		Type:                    filterType,
		Source:                  source,
		IncludeDisabled:         includeDisabled,
		IncludeGroupDefinitions: includeGroupDefs,
		MaxResults:              store.DefaultMaxSearchResults,
		Zones:                   zoneScopes,
		Groups:                  groupScopes,
		CanSeeGroup:             func(g string) bool { return r.caller.CanSeeGroup(r, g) },
		CanSeeZoneView:          func(zone dns.Name, view string) bool { return r.canSeeZoneView(zone, view) },
		CanSeeRecord:            canSeeRecord,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			return nil, invalid("invalid_request", finding{Detail: "Invalid search query parameters."})
		}
		return nil, err
	}

	matches := res.Items
	totalCount := len(matches)
	out := searchRecordsResponse{
		Items:              []searchRecordItemView{},
		TotalCount:         totalCount,
		Truncated:          res.Truncated,
		EffectiveMatchMode: string(res.EffectiveMatchMode),
	}

	var start, end int
	if pArgs.hasCursor {
		start = cursorIdx + 1
		if start < totalCount {
			end = min(start+pArgs.limit, totalCount)
		} else {
			start, end = totalCount, totalCount
		}
	} else {
		p := pArgs.page
		pp := pArgs.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		if pArgs.page-1 <= totalCount/pArgs.limit {
			start = (pArgs.page - 1) * pArgs.limit
			if start < totalCount {
				end = min(start+pArgs.limit, totalCount)
			} else {
				start, end = totalCount, totalCount
			}
		} else {
			start, end = totalCount, totalCount
		}
	}

	if end > start {
		out.Items = make([]searchRecordItemView, 0, end-start)
		for _, m := range matches[start:end] {
			out.Items = append(out.Items, formatSearchRecordMatch(m))
		}
		if end < totalCount {
			cur := encodeCursor(mark, fmt.Sprintf("%08d", end-1))
			out.NextCursor = &cur
		}
	}

	return out, nil
}

func formatSearchRecordMatch(m store.SearchRecordMatch) searchRecordItemView {
	recs := slices.Clone(m.Records)
	if recs == nil {
		recs = []string{}
	}
	var fqdnPtr *string
	var zonePtr *string
	if m.Kind == store.SearchKindZoneRecord {
		f := nameText(m.FQDN)
		fqdnPtr = &f
		z := nameText(m.Zone)
		zonePtr = &z
	}
	var merged []string
	if len(m.MergedFrom) > 0 {
		merged = slices.Clone(m.MergedFrom)
	}
	return searchRecordItemView{
		Kind:           string(m.Kind),
		FQDN:           fqdnPtr,
		Name:           m.RelativeName,
		Type:           m.Type.String(),
		TTL:            m.TTL,
		Records:        recs,
		Zone:           zonePtr,
		View:           nonEmptyStrPtr(m.View),
		Origin:         string(m.Origin),
		SourceGroup:    nonEmptyStrPtr(m.SourceGroup),
		MergedFrom:     merged,
		Overridden:     m.Overridden,
		GenerateRuleID: nonEmptyStrPtr(m.GenerateRuleID),
		InheritedPair:  m.InheritedPair,
		Active:         m.Active,
		Disabled:       m.Disabled,
		ExactMatch:     m.ExactMatch,
		MatchedOn:      m.MatchedOn,
	}
}
