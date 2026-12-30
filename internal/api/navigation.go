package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	searchTimeout     = 2 * time.Second
	defaultSearchPage = 50
	maxSearchPage     = 500
	maxTreeZoneDepth  = 5 // matches TreeZoneNode -> L2 -> L3 -> L4 -> TreeZoneLeaf in openapi.yaml
)

// --- Response types for /tree, /tree/zone/{zone}, /tree/group/{group}, and /search/records ---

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

// --- TLD extraction & hosted subzone nesting (deterministic, right-to-left) ---

// TreeTLDRoot returns the deterministic virtual TLD folder name for zone:
// "in-addr.arpa" and "ip6.arpa" form their own reverse roots; all other zones group
// by their rightmost TLD label (specs/024 §2).
func TreeTLDRoot(zone dns.Name) string {
	wire := zone.Lower().AppendWire(nil)
	var rawLabels [][]byte
	for i := 0; i < len(wire)-1; {
		l := int(wire[i])
		if l == 0 || i+1+l > len(wire) {
			break
		}
		rawLabels = append(rawLabels, wire[i+1:i+1+l])
		i += 1 + l
	}
	if len(rawLabels) == 0 {
		return "."
	}
	last := string(rawLabels[len(rawLabels)-1])
	if len(rawLabels) >= 2 && last == "arpa" {
		prev := string(rawLabels[len(rawLabels)-2])
		if prev == "in-addr" || prev == "ip6" {
			return prev + ".arpa"
		}
	}
	return escapeWireLabel(rawLabels[len(rawLabels)-1])
}

func escapeWireLabel(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch {
		case c <= ' ' || c > '~':
			_, _ = fmt.Fprintf(&b, "\\%03d", c)
		case c == '.' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

type treeZoneEntry struct {
	zone    dns.Name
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
		// Walk strict parent suffixes from nearest to farthest.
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

	// Materialize recursively up to maxTreeZoneDepth (5), flattening any deeper hosted subzone
	// onto its depth-4 ancestor so zero zones are lost and OpenAPI schema stays acyclic.
	var materialize func(idx, depth int) (node domainTreeZoneView, overflow []domainTreeZoneView)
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

// --- GET /api/v1/tree ---

func (a *API) getDomainTree(r *request) (reply, error) {
	incDisPtr, err := r.flag("include_disabled")
	if err != nil {
		return reply{}, err
	}
	includeDisabled := incDisPtr == nil || *incDisPtr

	var zoneEntries []treeZoneEntry
	for _, z := range a.Store.ZoneInfos() {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return reply{}, err
		}
		if role == "" {
			continue
		}
		views, err := a.Store.ListViews(r, z.Zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return reply{}, err
		}
		visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
		if err != nil {
			return reply{}, err
		}
		if !visible {
			continue
		}
		if !includeDisabled && z.Disabled {
			continue
		}
		if len(accessibleViews) == 0 {
			accessibleViews = emptyViewNames
		}
		rrCount := z.Sets
		genCount := z.GenerateRulesCount + z.PairedGenerateRulesCount
		groups := emptyViewNames
		if defRole == "" {
			rrCount, genCount = 0, 0
			for _, vn := range accessibleViews {
				rrCount += a.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
			}
		} else if len(z.RecordGroups) > 0 {
			visGroups := make([]string, 0, len(z.RecordGroups))
			for _, g := range z.RecordGroups {
				if !r.caller.CanSeeGroup(r, g) {
					continue
				}
				if !includeDisabled {
					if gi, ok := a.Store.RecordGroup(g); ok && gi.Disabled {
						continue
					}
				}
				visGroups = append(visGroups, g)
			}
			if len(visGroups) > 0 {
				groups = visGroups
			}
		}

		zl := z.Zone.Lower()
		zoneEntries = append(zoneEntries, treeZoneEntry{
			zone:    zl,
			wireKey: string(zl.AppendWire(nil)),
			sortKey: nameKey(zl),
			tld:     TreeTLDRoot(zl),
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

	allGroups := a.Store.RecordGroups("")
	visGroups := make([]domainTreeGroupView, 0, len(allGroups))
	for _, g := range allGroups {
		gRole, err := r.caller.GroupRole(r, g.Name)
		if err != nil {
			return reply{}, err
		}
		if !gRole.AtLeast(auth.GroupViewer) {
			continue
		}
		if !includeDisabled && g.Disabled {
			continue
		}
		zoneCount := 0
		for _, ref := range a.Store.GroupZones(g.Name) {
			if !r.canSeeZoneView(ref.Zone, ref.View) {
				continue
			}
			if !includeDisabled {
				if zi, ok := a.Store.ZoneInfo(store.ZoneKey(ref.Zone)); !ok || zi.Disabled {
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
			Role:        groupRoleString(gRole),
			TenantID:    nonEmptyStrPtr(g.TenantID),
		})
	}

	return reply{body: domainTreeResponse{
		TLDs:         tlds,
		RecordGroups: visGroups,
		TotalZones:   len(zoneEntries),
		TotalGroups:  len(visGroups),
	}}, nil
}

// --- GET /api/v1/tree/zone/{zone} ---

func parseTreeViewSelector(raw string) (isDefault bool, viewName string, ok bool) {
	if raw == "@default" {
		return true, "", true
	}
	if store.ValidViewName(raw) {
		return false, raw, true
	}
	return false, "", false
}

func normalizeTreePrefixParam(raw string, zone dns.Name) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || utf8.RuneCountInString(raw) > maxNameText {
		return "", malformed("The parameter prefix must be a valid relative subdomain name.")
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
		return "", malformed("The parameter prefix must be a valid relative subdomain name.")
	}
	relLow := rel.Lower()
	if relLow.IsRoot() {
		return "@", nil
	}
	if _, err := dns.ResolveGroupOwner(relLow, zone.Lower()); err != nil {
		return "", malformed("The parameter prefix must be a valid relative subdomain name.")
	}
	return dns.FormatGroupOwner(relLow), nil
}

func treeZoneCursorMark(zone dns.Name, view, prefix string, includeInherited, includeDisabled bool) string {
	h := sha256.New()
	parts := []string{
		"tree_zone",
		nameText(zone),
		view,
		prefix,
		strconv.FormatBool(includeInherited),
		strconv.FormatBool(includeDisabled),
	}
	for _, text := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(text)) + ":" + text))
	}
	return string(h.Sum(nil)[:markSize])
}

func encodeScopedCursor(mark, key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(mark + key))
}

func decodeScopedCursor(mark, cursor string) (string, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(data) <= markSize || string(data[:markSize]) != mark {
		return "", newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
	}
	return string(data[markSize:]), nil
}

func (a *API) getZoneTree(r *request) (reply, error) {
	hasView := r.query.Has("view")
	wantDefaultView := false
	reqViewName := ""
	if hasView {
		var ok bool
		wantDefaultView, reqViewName, ok = parseTreeViewSelector(r.query.Get("view"))
		if !ok {
			return reply{}, malformed("The parameter view must be @default or a valid named view identifier.")
		}
	}

	rawPrefix := ""
	normPrefix := ""
	if r.query.Has("prefix") {
		rawPrefix = r.query.Get("prefix")
		var err error
		normPrefix, err = normalizeTreePrefixParam(rawPrefix, r.zone)
		if err != nil {
			return reply{}, err
		}
	}

	depth := store.DefaultZoneTreeDepth
	if r.query.Has("depth") {
		text := r.query.Get("depth")
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > store.MaxZoneTreeDepth || text != strconv.Itoa(n) {
			return reply{}, malformed(fmt.Sprintf("depth must be from 1 to %d.", store.MaxZoneTreeDepth))
		}
		depth = n
	}

	incInhPtr, err := r.flag("include_inherited")
	if err != nil {
		return reply{}, err
	}
	includeInherited := incInhPtr == nil || *incInhPtr

	incDisPtr, err := r.flag("include_disabled")
	if err != nil {
		return reply{}, err
	}
	includeDisabled := incDisPtr == nil || *incDisPtr

	limit := store.DefaultZoneTreeLimit
	if r.query.Has("limit") {
		text := r.query.Get("limit")
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > store.MaxZoneTreeLimit || text != strconv.Itoa(n) {
			return reply{}, malformed(fmt.Sprintf("limit must be from 1 to %d.", store.MaxZoneTreeLimit))
		}
		limit = n
	}

	z, ok := a.Store.ZoneInfo(store.ZoneKey(r.zone))
	if !ok {
		return reply{}, notFound()
	}
	views, err := a.Store.ListViews(r, r.zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return reply{}, err
	}
	visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, r.zone, viewNamesOf(views))
	if err != nil {
		return reply{}, err
	}
	if !visible {
		return reply{}, notFound()
	}

	filterVisibleGroups := func(names []string) []string {
		if len(names) == 0 {
			return emptyViewNames
		}
		out := make([]string, 0, len(names))
		for _, g := range names {
			if !r.caller.CanSeeGroup(r, g) {
				continue
			}
			if !includeDisabled {
				if gi, ok := a.Store.RecordGroup(g); ok && gi.Disabled {
					continue
				}
			}
			out = append(out, g)
		}
		if len(out) == 0 {
			return emptyViewNames
		}
		return out
	}

	hasRecordRules, err := r.caller.HasRecordRules(r, r.zone)
	if err != nil {
		return reply{}, err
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
		vr, err := r.caller.ViewRole(r, r.zone, v.View)
		if err != nil {
			return reply{}, err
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
			RRsetCount:        a.Store.ZoneViewRRsetCount(store.ZoneViewKey(r.zone, v.View)),
			GenerateRuleCount: genCount,
			RecordGroups:      filterVisibleGroups(v.RecordGroups),
		})
	}

	expandBranch := false
	selectedView := ""
	switch {
	case hasView && wantDefaultView:
		if defRole == "" {
			return reply{}, auth.ErrViewAccessDenied
		}
		expandBranch = true
		selectedView = ""
	case hasView:
		if err := r.caller.CheckView(r, r.zone, reqViewName, auth.Viewer); err != nil {
			return reply{}, err
		}
		if _, ok := a.Store.ViewInfo(r.zone, reqViewName); !ok {
			return reply{}, notFound()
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
		// @default == none with >= 2 accessible named views: require explicit ?view= for subtree expansion.
		if r.query.Has("prefix") || r.query.Has("cursor") {
			return reply{}, auth.ErrViewAccessDenied
		}
	}

	resp := zoneTreeResponse{
		Zone:            nameText(r.zone),
		Kind:            string(store.NormalizeZoneKind(z.Kind)),
		Role:            string(r.role),
		DNSSEC:          string(z.DNSSEC),
		Disabled:        z.Disabled,
		DefaultViewRole: defaultViewRolePtr(defRole),
		Views:           viewSummaries,
		LinkedGroups:    emptyViewNames,
	}

	if !expandBranch && !hasRecordRules {
		return reply{body: resp}, nil
	}

	cursorKey := ""
	if expandBranch && r.query.Has("cursor") {
		mark := treeZoneCursorMark(r.zone, selectedView, normPrefix, includeInherited, includeDisabled)
		cursorKey, err = decodeScopedCursor(mark, r.query.Get("cursor"))
		if err != nil {
			return reply{}, err
		}
	}

	free, err := a.hold(r)
	if err != nil {
		return reply{}, err
	}
	defer free()

	canSeeGroup := func(g string) bool { return r.caller.CanSeeGroup(r, g) }
	var branchRes store.ZoneTreeResult
	if expandBranch {
		branchRes, err = a.Store.ZoneTreeBranch(r, store.ZoneTreeRequest{
			Zone:                r.zone,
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
				return reply{}, malformed("The parameter prefix must be a valid relative subdomain name.")
			}
			return reply{}, err
		}

		branchView := formatZoneTreeBranch(branchRes, r.zone, selectedView, includeInherited, includeDisabled)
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
			cntRes, err := a.Store.ZoneTreeBranch(r, store.ZoneTreeRequest{
				Zone:                r.zone,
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
				return reply{}, err
			}
			viewSummaries[i].RRsetCount = cntRes.TotalRRsetCount
		}
		resp.Views = viewSummaries
	}

	return reply{body: resp}, nil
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
		mark := treeZoneCursorMark(zone, view, n.RelativeName, includeInherited, includeDisabled)
		cur := encodeScopedCursor(mark, n.NextCursor)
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
		mark := treeZoneCursorMark(zone, view, res.Prefix, includeInherited, includeDisabled)
		cur := encodeScopedCursor(mark, res.NextCursor)
		nextCursor = &cur
	}
	children := make([]zoneTreeNodeView, 0, len(res.Children))
	for _, c := range res.Children {
		children = append(children, formatZoneTreeNode(c, zone, view, includeInherited, includeDisabled))
	}
	recs := formatTreeRRsets(res.Records)
	linked := emptyViewNames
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

// --- GET /api/v1/tree/group/{group} ---

func (a *API) getGroupTree(r *request) (reply, error) {
	group := r.params[0]
	if !dns.ValidRecordGroupName(group) {
		return reply{}, notFound()
	}
	incDisPtr, err := r.flag("include_disabled")
	if err != nil {
		return reply{}, err
	}
	includeDisabled := incDisPtr == nil || *incDisPtr

	limit, last, err := r.pageOf()
	if err != nil {
		return reply{}, err
	}

	g, ok := a.Store.RecordGroup(group)
	if !ok {
		return reply{}, notFound()
	}

	var allItems []store.GroupRRsetItem
	if includeDisabled || !g.Disabled {
		rawItems, err := a.Store.GroupRRsets(r, group, "", 0)
		if err != nil {
			return reply{}, err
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
		cur := r.cursor(groupRRsetKey(allItems[end-1]))
		nextCursor = &cur
	}

	rawRefs := a.Store.GroupZones(group)
	linkedZones := make([]groupZoneLinkView, 0, len(rawRefs))
	for _, ref := range rawRefs {
		if !r.canSeeZoneView(ref.Zone, ref.View) {
			continue
		}
		if !includeDisabled {
			if zi, ok := a.Store.ZoneInfo(store.ZoneKey(ref.Zone)); !ok || zi.Disabled {
				continue
			}
		}
		linkedZones = append(linkedZones, groupZoneLinkView{
			Zone:     nameText(ref.Zone),
			View:     nonEmptyStrPtr(ref.View),
			Position: ref.Position,
		})
	}

	gv := a.viewRecordGroupFor(r, g)
	gv.ZoneCount = len(linkedZones)
	return reply{body: groupTreeResponse{
		Group:        gv,
		Records:      records,
		TotalRecords: len(allItems),
		NextCursor:   nextCursor,
		LinkedZones:  linkedZones,
	}}, nil
}

// --- GET /api/v1/search/records ---

func (a *API) searchRecords(r *request) (reply, error) {
	if !r.query.Has("q") {
		return reply{}, malformed("The parameter q is required.")
	}
	q := r.query.Get("q")
	if q == "" || utf8.RuneCountInString(q) > store.MaxSearchQueryLen || len(q) > store.MaxSearchQueryLen*4 {
		return reply{}, malformed("q must have from 1 to 255 characters.")
	}

	matchMode := store.SearchMatchAuto
	if r.query.Has("match") {
		switch store.SearchMatchMode(r.query.Get("match")) {
		case store.SearchMatchAuto, store.SearchMatchExact, store.SearchMatchSubstring, store.SearchMatchWildcard, store.SearchMatchRegex:
			matchMode = store.SearchMatchMode(r.query.Get("match"))
		default:
			return reply{}, malformed("match must be one of: auto, exact, substring, wildcard, regex.")
		}
	}

	scope := store.SearchScopeName
	if r.query.Has("scope") {
		switch store.SearchScope(r.query.Get("scope")) {
		case store.SearchScopeName, store.SearchScopeValue, store.SearchScopeBoth:
			scope = store.SearchScope(r.query.Get("scope"))
		default:
			return reply{}, malformed("scope must be one of: name, value, both.")
		}
	}

	var filterType dns.Type
	if r.query.Has("type") {
		var wrong string
		if filterType, wrong = readType(r.query.Get("type")); wrong != "" {
			return reply{}, malformed("The parameter type is not a type of record, in capital letters.")
		}
	}

	var zoneFilter *dns.Name
	if r.query.Has("zone") {
		zn, ok := readName(r.query.Get("zone"))
		if !ok {
			return reply{}, malformed("The parameter zone is not a valid DNS zone name.")
		}
		zl := zn.Lower()
		zoneFilter = &zl
	}

	hasViewFilter := r.query.Has("view")
	wantDefaultView := false
	wantNamedView := ""
	if hasViewFilter {
		var ok bool
		wantDefaultView, wantNamedView, ok = parseTreeViewSelector(r.query.Get("view"))
		if !ok {
			return reply{}, malformed("The parameter view must be @default or a valid named view identifier.")
		}
	}

	source := store.SearchSourceAll
	if r.query.Has("source") {
		switch store.SearchSource(r.query.Get("source")) {
		case store.SearchSourceAll, store.SearchSourceDirect, store.SearchSourceGroup, store.SearchSourceGenerate:
			source = store.SearchSource(r.query.Get("source"))
		default:
			return reply{}, malformed("source must be one of: all, direct, group, generate.")
		}
	}

	incDisPtr, err := r.flag("include_disabled")
	if err != nil {
		return reply{}, err
	}
	includeDisabled := incDisPtr == nil || *incDisPtr

	spec, err := r.paginatedPageOf(defaultSearchPage, maxSearchPage, false)
	if err != nil {
		return reply{}, err
	}

	cursorIdx := -1
	if spec.hasCursor {
		idx, perr := strconv.Atoi(spec.last)
		if perr != nil || idx < 0 || spec.last != fmt.Sprintf("%08d", idx) {
			return reply{}, newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
		}
		cursorIdx = idx
	}

	// Pre-filter authorized (zone, view, DefaultViewReadable) scopes BEFORE calling Store.SearchRecords.
	// Any out-of-scope zone/view filter yields an empty scope list -> 200 OK with empty items (zero oracle!).
	var candidateZones []store.ZoneInfo
	if zoneFilter != nil {
		if zi, ok := a.Store.ZoneInfo(store.ZoneKey(*zoneFilter)); ok {
			candidateZones = []store.ZoneInfo{zi}
		}
	} else {
		candidateZones = a.Store.ZoneInfos()
	}

	zoneScopes := make([]store.SearchZoneScope, 0, len(candidateZones))
	var zoneHasRules map[dns.Name]bool
	for _, z := range candidateZones {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return reply{}, err
		}
		if role == "" {
			continue
		}
		views, err := a.Store.ListViews(r, z.Zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return reply{}, err
		}
		visible, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
		if err != nil {
			return reply{}, err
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
				return reply{}, err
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
		for _, g := range a.Store.RecordGroups("") {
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

	res, err := a.Store.SearchRecords(searchCtx, store.SearchRecordsRequest{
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
			return reply{}, malformed("Invalid search query parameters.")
		}
		return reply{}, err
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
	if spec.hasCursor {
		start = cursorIdx + 1
		if start < totalCount {
			end = min(start+spec.limit, totalCount)
		} else {
			start, end = totalCount, totalCount
		}
	} else {
		p := spec.page
		pp := spec.limit
		tp := calcTotalPages(totalCount, pp)
		out.Page, out.PerPage, out.TotalPages = &p, &pp, &tp
		if spec.page-1 <= totalCount/spec.limit {
			start = (spec.page - 1) * spec.limit
			if start < totalCount {
				end = min(start+spec.limit, totalCount)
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
			cur := r.cursor(fmt.Sprintf("%08d", end-1))
			out.NextCursor = &cur
		}
	}

	return reply{body: out}, nil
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
