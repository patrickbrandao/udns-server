package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/api"
	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	defaultPage    = 100
	maxPage        = 1000
	pageSize       = 1 << 20
	markSize       = 8
	maxNameText    = 1010
	maxNameservers = 20
	newTTL         = 3600
	newSOA         = "0 7200 3600 1209600 300"
	setsOfZone     = 3
	staleAfter     = 24 * time.Hour
	maxStale       = 100
)

type page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

type toggle struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until"`
}

type autoPTRView struct {
	Enabled   bool   `json:"enabled"`
	Prefix    string `json:"prefix,omitempty"`
	Suffix    string `json:"suffix,omitempty"`
	Separator string `json:"separator,omitempty"`
	TTL       uint32 `json:"ttl,omitempty"`
}

type groupProfileView struct {
	Group            string                        `json:"group"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
}

type transferConfigView struct {
	AllowTransfer    []store.TransferACLRule       `json:"allow_transfer,omitempty"`
	AlsoNotify       []store.NotifyTarget          `json:"also_notify,omitempty"`
	NotifyZoneNS     bool                          `json:"notify_zone_ns,omitempty"`
	Primaries        []store.PrimaryEndpoint       `json:"primaries,omitempty"`
	AllowNotify      []store.NotifyACLRule         `json:"allow_notify,omitempty"`
	ZoneMDValidation string                        `json:"zonemd_validation,omitempty"`
	UpdateForwarding *store.UpdateForwardingPolicy `json:"update_forwarding,omitempty"`
	MinimumRefresh   int                           `json:"minimum_refresh,omitempty"`
	MinRefresh       int                           `json:"min_refresh,omitempty"`
	MaxRefresh       int                           `json:"max_refresh,omitempty"`
	MinRetry         int                           `json:"min_retry,omitempty"`
	MaxRetry         int                           `json:"max_retry,omitempty"`
	MinExpire        int                           `json:"min_expire,omitempty"`
	MaxExpire        int                           `json:"max_expire,omitempty"`
	GroupProfiles    []groupProfileView            `json:"group_profiles,omitempty"`
	OwnerCatalog     string                        `json:"owner_catalog,omitempty"`
	CatalogUID       string                        `json:"catalog_uid,omitempty"`
}

func toTransferConfigView(cfg *store.ZoneTransferConfig) *transferConfigView {
	if cfg == nil {
		return nil
	}
	v := &transferConfigView{
		AllowTransfer:    cfg.AllowTransfer,
		AlsoNotify:       cfg.AlsoNotify,
		NotifyZoneNS:     cfg.NotifyZoneNS,
		Primaries:        cfg.Primaries,
		AllowNotify:      cfg.AllowNotify,
		ZoneMDValidation: cfg.ZoneMDValidation,
		UpdateForwarding: cfg.UpdateForwarding,
		MinimumRefresh:   cfg.MinimumRefresh,
		MinRefresh:       cfg.MinRefresh,
		MaxRefresh:       cfg.MaxRefresh,
		MinRetry:         cfg.MinRetry,
		MaxRetry:         cfg.MaxRetry,
		MinExpire:        cfg.MinExpire,
		MaxExpire:        cfg.MaxExpire,
		OwnerCatalog:     cfg.OwnerCatalog,
		CatalogUID:       cfg.CatalogUID,
	}
	if len(cfg.GroupProfiles) > 0 {
		v.GroupProfiles = make([]groupProfileView, 0, len(cfg.GroupProfiles))
		for g, p := range cfg.GroupProfiles {
			v.GroupProfiles = append(v.GroupProfiles, groupProfileView{
				Group:            g,
				Primaries:        p.Primaries,
				AllowNotify:      p.AllowNotify,
				AllowTransfer:    p.AllowTransfer,
				ZoneMDValidation: p.ZoneMDValidation,
				UpdateForwarding: p.UpdateForwarding,
				MinimumRefresh:   p.MinimumRefresh,
				MinRefresh:       p.MinRefresh,
				MaxRefresh:       p.MaxRefresh,
				MinRetry:         p.MinRetry,
				MaxRetry:         p.MaxRetry,
				MinExpire:        p.MinExpire,
				MaxExpire:        p.MaxExpire,
			})
		}
		slices.SortFunc(v.GroupProfiles, func(a, b groupProfileView) int { return strings.Compare(a.Group, b.Group) })
	}
	return v
}

type zoneCapabilitiesView struct {
	ManageDNSSEC        bool `json:"manage_dnssec"`
	ManageViews         bool `json:"manage_views"`
	ManageTransfers     bool `json:"manage_transfers"`
	ManageTSIG          bool `json:"manage_tsig"`
	ManageGroupsBinding bool `json:"manage_groups_binding"`
	ManageGenerate      bool `json:"manage_generate"`
	ManageOptions       bool `json:"manage_options"`
}

func viewCapabilities(c auth.ZoneCapabilities) zoneCapabilitiesView {
	return zoneCapabilitiesView{
		ManageDNSSEC:        c.ManageDNSSEC,
		ManageViews:         c.ManageViews,
		ManageTransfers:     c.ManageTransfers,
		ManageTSIG:          c.ManageTSIG,
		ManageGroupsBinding: c.ManageGroupsBinding,
		ManageGenerate:      c.ManageGenerate,
		ManageOptions:       c.ManageOptions,
	}
}

func defaultViewRolePtr(role auth.Role) *string {
	switch role {
	case auth.Administrator, auth.ZoneAdmin:
		s := string(auth.ZoneAdmin)
		return &s
	case auth.Editor, auth.Viewer:
		s := string(role)
		return &s
	default:
		return nil
	}
}

type zoneView struct {
	Name              string                    `json:"name"`
	Kind              string                    `json:"kind"`
	Role              string                    `json:"role"`
	Sets              int                       `json:"rrset_count"`
	Inactive          int                       `json:"inactive_rrset_count"`
	Serial            uint32                    `json:"serial"`
	UpdatedAt         time.Time                 `json:"updated_at"`
	DNSSEC            string                    `json:"dnssec"`
	QueryLog          toggle                    `json:"query_log"`
	ECSEnabled        bool                      `json:"ecs_enabled"`
	Disabled          bool                      `json:"disabled"`
	AliasOf           *string                   `json:"alias_of"`
	Template          *string                   `json:"template"`
	AutoPTR           *autoPTRView              `json:"auto_ptr"`
	ConfineToZone     *bool                     `json:"confine_to_zone"`
	ReportChannel     *string                   `json:"report_channel"`
	RecordGroups      []string                  `json:"record_groups,omitempty"`
	GroupWarnings     []groupWarningView        `json:"group_warnings,omitempty"`
	GenerateRuleCount int                       `json:"generate_rule_count"`
	GenerateWarnings  []api.GenerateWarningView `json:"generate_warnings,omitempty"`
	StaleChallenges   []string                  `json:"stale_challenges"`
	ContentVersion    string                    `json:"content_version"`
	Version           string                    `json:"version"`
	Transfer          *transferConfigView       `json:"transfer,omitempty"`
	TenantID          *string                   `json:"tenant_id"`
	DefaultViewRole   *string                   `json:"default_view_role"`
	AccessibleViews   []string                  `json:"accessible_views"`
	Capabilities      zoneCapabilitiesView      `json:"capabilities"`
}

type mcpViewItem struct {
	Name              string                    `json:"name"`
	Priority          int                       `json:"priority"`
	Networks          []string                  `json:"networks"`
	Countries         []string                  `json:"countries"`
	Private           bool                      `json:"private"`
	RecordGroups      []string                  `json:"record_groups"`
	GenerateRuleCount int                       `json:"generate_rule_count"`
	GenerateWarnings  []api.GenerateWarningView `json:"generate_warnings,omitempty"`
	Role              string                    `json:"role"`
}

type seenZone struct {
	store.ZoneInfo
	role auth.Role
}

func instantOf(v store.Version) time.Time {
	return time.UnixMilli(int64(v.Time)).UTC() //nolint:gosec // G115: HLC time uses 48 bits
}

func instantOrNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	v := t.UTC().Truncate(time.Millisecond)
	return &v
}

func nameText(n dns.Name) string {
	if n.IsRoot() {
		return "."
	}
	return strings.TrimSuffix(n.Lower().String(), ".")
}

func nameKey(n dns.Name) string {
	var labels []string
	for wire := string(n.Lower().AppendWire(nil)); len(wire) > 1; wire = wire[1+int(wire[0]):] {
		labels = append(labels, wire[1:][:wire[0]])
	}
	var key strings.Builder
	for _, label := range slices.Backward(labels) {
		for i := range len(label) {
			if c := label[i]; c <= 1 {
				key.WriteByte(1)
				key.WriteByte(c + 1)
			} else {
				key.WriteByte(c)
			}
		}
		key.WriteByte(0)
	}
	return key.String()
}

func readName(text string) (dns.Name, bool) {
	n, err := dns.ParseName(text)
	return n, err == nil && !n.IsRoot() && len(text) <= maxNameText
}

func listMark(parts ...string) string {
	h := sha256.New()
	for _, text := range parts {
		_, _ = h.Write([]byte(strconv.Itoa(len(text)) + ":" + text))
	}
	return string(h.Sum(nil)[:markSize])
}

func encodeCursor(mark, key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(mark + key))
}

func decodeCursor(mark, cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(data) <= markSize || string(data[:markSize]) != mark {
		return "", newProblem("invalid_cursor", "The cursor is not of this list. Read it from the start.")
	}
	return string(data[markSize:]), nil
}

func listPage[T any](items []T, limit int, mark, last string, key func(T) string, view func(T) any) (page, error) {
	start, found := slices.BinarySearchFunc(items, last, func(item T, last string) int {
		return strings.Compare(key(item), last)
	})
	if found {
		start++
	}
	out, size := page{Items: []json.RawMessage{}}, 0
	for i, item := range items[start:] {
		if i == limit || size >= pageSize {
			next := encodeCursor(mark, key(items[start+i-1]))
			out.NextCursor = &next
			break
		}
		data, err := json.Marshal(view(item))
		if err != nil {
			return page{}, err
		}
		size += len(data)
		out.Items = append(out.Items, data)
	}
	return out, nil
}

func nonEmptyStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func toAutoPTRView(cfg *store.AutoPTRConfig) *autoPTRView {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	return &autoPTRView{
		Enabled:   cfg.Enabled,
		Prefix:    cfg.Prefix,
		Suffix:    cfg.Suffix,
		Separator: cfg.Separator,
		TTL:       cfg.TTL,
	}
}

func viewZone(z store.ZoneInfo, role auth.Role, stale []string) zoneView {
	var recordGroups []string
	if len(z.RecordGroups) > 0 {
		recordGroups = slices.Clone(z.RecordGroups)
	}
	return zoneView{
		Name:              nameText(z.Zone),
		Kind:              string(store.NormalizeZoneKind(z.Kind)),
		Role:              string(role),
		Sets:              z.Sets,
		Inactive:          z.Inactive,
		Serial:            z.Serial,
		UpdatedAt:         instantOf(z.Newest),
		DNSSEC:            string(z.DNSSEC),
		QueryLog:          toggle{Enabled: z.QueryLogEnabled, Until: z.QueryLogUntil},
		ECSEnabled:        z.ECSEnabled,
		Disabled:          z.Disabled,
		AliasOf:           nonEmptyStrPtr(z.AliasOf),
		Template:          nonEmptyStrPtr(z.Template),
		AutoPTR:           toAutoPTRView(z.AutoPTR),
		ConfineToZone:     z.ConfineToZone,
		ReportChannel:     z.ReportChannel,
		RecordGroups:      recordGroups,
		GenerateRuleCount: z.GenerateRulesCount + z.PairedGenerateRulesCount,
		StaleChallenges:   append([]string{}, stale...),
		ContentVersion:    z.Newest.String(),
		Version:           z.Version.String(),
		Transfer:          toTransferConfigView(z.Transfer),
		TenantID:          nonEmptyStrPtr(z.TenantID),
		DefaultViewRole:   defaultViewRolePtr(role),
		AccessibleViews:   []string{},
		Capabilities:      viewCapabilities(auth.DefaultZoneCapabilities(role)),
	}
}

func (s *Server) zoneOf(r *request, z store.ZoneInfo, role auth.Role) (zoneView, error) {
	views, err := s.Store.ListViews(r, z.Zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zoneView{}, err
	}
	viewNames := make([]string, len(views))
	viewInactive := make(map[string]int, len(views))
	for i, v := range views {
		viewNames[i] = v.View
		viewInactive[v.View] = v.Inactive
	}
	_, defRole, accessibleViews, caps, err := r.caller.ZoneSummary(r, z.Zone, viewNames)
	if err != nil {
		return zoneView{}, err
	}
	if accessibleViews == nil {
		accessibleViews = []string{}
	}
	var stale []string
	var warns []dns.CompositionWarning
	var genWarns []api.GenerateWarningView
	if defRole == "" {
		sets, inactive := 0, 0
		for _, vn := range accessibleViews {
			sets += s.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
			inactive += viewInactive[vn]
		}
		z.Sets = sets
		z.Inactive = inactive
		z.RecordGroups = nil
		z.GenerateRulesCount = 0
		z.PairedGenerateRulesCount = 0
		z.GenerateWarnings = nil
		z.Transfer = nil
		z.AliasOf = ""
		z.Template = ""
		z.ReportChannel = nil
	} else {
		for name, version := range z.Challenges() {
			if s.now().Sub(instantOf(version)) <= staleAfter {
				continue
			}
			err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: z.Zone, Name: name, Type: dns.TypeTXT})
			if errors.Is(err, auth.ErrForbidden) || errors.Is(err, auth.ErrViewAccessDenied) {
				continue
			} else if err != nil {
				return zoneView{}, err
			}
			if stale = append(stale, relativeText(name, z.Zone)); len(stale) == maxStale {
				break
			}
		}
		if len(z.RecordGroups) > 0 {
			visGroups := make([]string, 0, len(z.RecordGroups))
			for _, g := range z.RecordGroups {
				if r.caller.CanSeeGroup(r, g) {
					visGroups = append(visGroups, g)
				}
			}
			z.RecordGroups = visGroups
		}
		for _, w := range s.Store.ZoneGroupWarnings(store.ZoneKey(z.Zone)) {
			if w.SourceGroup == "" || r.caller.CanSeeGroup(r, w.SourceGroup) {
				warns = append(warns, w)
			}
		}
		rawGenWarns := s.Store.GenerateWarnings(z.Zone, "", s.effectiveMaxXFRExpand())
		if len(rawGenWarns) > 0 {
			rules, lerr := s.Store.ListGenerateRules(r, z.Zone, "")
			if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
				return zoneView{}, lerr
			}
			genWarns = api.SanitizeGenerateWarnings(rawGenWarns, rules, func(targetZone dns.Name, targetView string) bool {
				return canMCPReadZoneView(r, r.caller, targetZone, targetView)
			})
		}
	}
	v := viewZone(z, role, stale)
	v.DefaultViewRole = defaultViewRolePtr(defRole)
	v.AccessibleViews = accessibleViews
	v.Capabilities = viewCapabilities(caps)
	if len(warns) > 0 {
		v.GroupWarnings = toGroupWarnings(z.Zone, warns)
	}
	if len(genWarns) > 0 {
		v.GenerateWarnings = genWarns
	}
	return v, nil
}

// findZone validates zone access and role. Missing or inaccessible zones always return not_found.
func (s *Server) findZone(r *request, rawZone string, minRole auth.Role) (dns.Name, auth.Role, error) {
	zone, err := dns.ParseName(rawZone)
	if err != nil || zone.IsRoot() {
		return dns.Name{}, "", notFound()
	}
	role, err := r.caller.Role(r, zone)
	if err != nil {
		return dns.Name{}, "", err
	}
	if role == "" {
		return dns.Name{}, "", notFound()
	}
	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return dns.Name{}, "", err
	}
	if role != auth.Administrator {
		views, err := s.Store.ListViews(r, zone)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return dns.Name{}, "", err
		}
		names := make([]string, len(views))
		for i, v := range views {
			names[i] = v.View
		}
		visible, _, _, _, err := r.caller.ZoneSummary(r, zone, names)
		if err != nil {
			return dns.Name{}, "", err
		}
		if !visible {
			return dns.Name{}, "", notFound()
		}
	}
	if !role.AtLeast(minRole) {
		return dns.Name{}, "", newProblem("forbidden", "Your role in this zone does not allow this.")
	}
	return zone.Lower(), role, nil
}

func (s *Server) zoneConflict(r *request, zone dns.Name, role auth.Role) error {
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return notFound()
	}
	view, err := s.zoneOf(r, z, role)
	if err != nil {
		return err
	}
	return conflict("zone", view)
}

func (s *Server) checkWritesStopped() error {
	if err := s.Store.WritesStopped(); err != nil {
		if errors.Is(err, store.ErrWritesStopped) {
			return err
		}
		return store.ErrWritesStopped
	}
	return nil
}

type zoneCompactView struct {
	Name              string    `json:"name"`
	Kind              string    `json:"kind"`
	Role              string    `json:"role"`
	Sets              int       `json:"rrset_count"`
	Inactive          int       `json:"inactive_rrset_count"`
	DNSSEC            string    `json:"dnssec"`
	Disabled          bool      `json:"disabled"`
	GenerateRuleCount int       `json:"generate_rule_count"`
	RecordGroups      []string  `json:"record_groups"`
	TenantID          *string   `json:"tenant_id"`
	DefaultViewRole   *string   `json:"default_view_role"`
	AccessibleViews   []string  `json:"accessible_views"`
	Version           string    `json:"version"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (s *Server) zoneCompactOf(r *request, z store.ZoneInfo, role auth.Role) (zoneCompactView, error) {
	views, err := s.Store.ListViews(r, z.Zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zoneCompactView{}, err
	}
	viewNames := make([]string, len(views))
	viewInactive := make(map[string]int, len(views))
	for i, v := range views {
		viewNames[i] = v.View
		viewInactive[v.View] = v.Inactive
	}
	_, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, viewNames)
	if err != nil {
		return zoneCompactView{}, err
	}
	if accessibleViews == nil {
		accessibleViews = []string{}
	}
	sets := z.Sets
	inactive := z.Inactive
	genCount := z.GenerateRulesCount + z.PairedGenerateRulesCount
	groups := []string{}
	if defRole == "" {
		sets, inactive, genCount = 0, 0, 0
		for _, vn := range accessibleViews {
			sets += s.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
			inactive += viewInactive[vn]
		}
	} else if len(z.RecordGroups) > 0 {
		for _, g := range z.RecordGroups {
			if r.caller.CanSeeGroup(r, g) {
				groups = append(groups, g)
			}
		}
	}
	return zoneCompactView{
		Name:              nameText(z.Zone),
		Kind:              string(store.NormalizeZoneKind(z.Kind)),
		Role:              string(role),
		Sets:              sets,
		Inactive:          inactive,
		DNSSEC:            string(z.DNSSEC),
		Disabled:          z.Disabled,
		GenerateRuleCount: genCount,
		RecordGroups:      groups,
		TenantID:          nonEmptyStrPtr(z.TenantID),
		DefaultViewRole:   defaultViewRolePtr(defRole),
		AccessibleViews:   accessibleViews,
		Version:           z.Version.String(),
		UpdatedAt:         instantOf(z.Newest),
	}, nil
}

func (s *Server) toolListZones(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	searchText, hasSearch := f.optionalText("search", 255)
	if hasSearch && searchText == "" {
		f.fail("search", "Must have from 1 to 255 characters.")
	}
	logged := f.optionalBool("query_log")
	compact := false
	if fieldsText, hasFields := f.optionalText("fields", 16); hasFields {
		switch fieldsText {
		case "full":
		case "compact":
			compact = true
		default:
			f.fail("fields", "Must be one of: full, compact.")
		}
	}
	pArgs := readPageArgs(f, defaultPage, maxPage, true)
	if err := f.done(); err != nil {
		return nil, err
	}

	search := strings.ToLower(searchText)
	loggedMark := ""
	if logged != nil {
		loggedMark = strconv.FormatBool(*logged)
	}
	var mark string
	if compact {
		mark = listMark("list_zones", search, loggedMark, "compact")
	} else {
		mark = listMark("list_zones", search, loggedMark)
	}
	last, err := decodeCursor(mark, pArgs.cursor)
	if err != nil {
		return nil, err
	}

	var zones []seenZone
	for _, z := range s.Store.ZoneInfos() {
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return nil, err
		}
		if role == "" {
			continue
		}
		if role != auth.Administrator {
			views, err := s.Store.ListViews(r, z.Zone)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			names := make([]string, len(views))
			for i, v := range views {
				names[i] = v.View
			}
			visible, _, _, _, err := r.caller.ZoneSummary(r, z.Zone, names)
			if err != nil {
				return nil, err
			}
			if !visible {
				continue
			}
		}
		if strings.Contains(nameText(z.Zone), search) && (logged == nil || z.QueryLogEnabled == *logged) {
			zones = append(zones, seenZone{z, role})
		}
	}
	slices.SortFunc(zones, func(a, b seenZone) int {
		return strings.Compare(nameKey(a.Zone), nameKey(b.Zone))
	})

	var failed error
	out, err := listPaginated(s, zones, pArgs, mark, last, func(z seenZone) string { return nameKey(z.Zone) }, func(z seenZone) any {
		if compact {
			view, err := s.zoneCompactOf(r, z.ZoneInfo, z.role)
			failed = errors.Join(failed, err)
			return view
		}
		view, err := s.zoneOf(r, z.ZoneInfo, z.role)
		failed = errors.Join(failed, err)
		return view
	})
	return out, errors.Join(failed, err)
}

func (s *Server) toolGetZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	z, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	return s.zoneOf(r, z, role)
}

func (s *Server) toolListViews(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, _, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	views, err := s.Store.ListViews(r, zone)
	if err != nil {
		return nil, err
	}
	items := make([]mcpViewItem, 0, len(views))
	for _, v := range views {
		vrole, err := r.caller.ViewRole(r, zone, v.View)
		if err != nil {
			return nil, err
		}
		if !vrole.AtLeast(auth.Viewer) {
			continue
		}
		nets := slices.Clone(v.Networks)
		if nets == nil {
			nets = []string{}
		}
		countries := slices.Clone(v.Countries)
		if countries == nil {
			countries = []string{}
		}
		groups := make([]string, 0, len(v.RecordGroups))
		for _, g := range v.RecordGroups {
			if r.caller.CanSeeGroup(r, g) {
				groups = append(groups, g)
			}
		}
		var viewGenWarns []api.GenerateWarningView
		rawViewWarns := s.Store.GenerateWarnings(zone, v.View, s.effectiveMaxXFRExpand())
		if len(rawViewWarns) > 0 {
			rules, lerr := s.Store.ListGenerateRules(r, zone, v.View)
			if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
				return nil, lerr
			}
			viewGenWarns = api.SanitizeGenerateWarnings(rawViewWarns, rules, func(targetZone dns.Name, targetView string) bool {
				return canMCPReadZoneView(r, r.caller, targetZone, targetView)
			})
		}
		items = append(items, mcpViewItem{
			Name:              v.View,
			Priority:          v.Priority,
			Networks:          nets,
			Countries:         countries,
			Private:           v.Private,
			RecordGroups:      groups,
			GenerateRuleCount: v.GenerateRulesCount + v.PairedGenerateRulesCount,
			GenerateWarnings:  viewGenWarns,
			Role:              string(vrole),
		})
	}
	return map[string]any{
		"zone":  nameText(zone),
		"items": items,
	}, nil
}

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

func isAbsolute(text string, n dns.Name) bool {
	elsewhere, err := dns.ParseName("x.")
	if err != nil {
		return false
	}
	relative, err := dns.ParseRelativeName(text, elsewhere)
	return err == nil && relative.Equal(n)
}

func (s *Server) toolCreateZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawName := f.text("name", maxNameText)
	zone, ok := readName(rawName)
	if len(f.findings) == 0 && !ok {
		f.fail("name", "Must be the complete name of a zone.")
	}
	var servers []string
	for i, text := range f.texts("nameservers", maxNameservers) {
		n, wrong := recordName(text)
		if text = n.String(); wrong != "" {
			f.item("nameservers", i, wrong)
		} else if slices.ContainsFunc(servers, func(other string) bool { return strings.EqualFold(text, other) }) {
			f.item("nameservers", i, "This name is already in the list.")
		}
		servers = append(servers, text)
	}
	contact, wrong := recordName(f.text("contact", maxNameText))
	if wrong != "" && f.fields["contact"].Kind() == '"' {
		f.fail("contact", "%s", wrong)
	}
	beforeTenant := len(f.findings)
	tenantID, hasTenant := f.optionalText("tenant_id", 63)
	if hasTenant && len(f.findings) == beforeTenant && !store.ValidTenantSlug(tenantID) {
		f.fail("tenant_id", "Must be a valid tenant slug.")
	}
	autoCertPtr := f.optionalBool("auto_certificate")
	if err := f.done(); err != nil {
		return nil, err
	}

	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}
	if err := r.caller.CheckTenantZoneCreate(r, tenantID, []dns.Name{zone}, setsOfZone-1); err != nil {
		return nil, err
	}

	soa, err1 := dns.ParseRRset(zone, dns.TypeSOA, newTTL, []string{servers[0] + " " + contact.String() + " " + newSOA}, zone)
	ns, err2 := dns.ParseRRset(zone, dns.TypeNS, newTTL, servers, zone)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}

	zonePayload := []byte(`{}`)
	if tenantID != "" {
		var merr error
		zonePayload, merr = json.Marshal(store.ZoneData{TenantID: tenantID})
		if merr != nil {
			return nil, merr
		}
	}
	items := []store.EditItem{
		{Key: store.ZoneKey(zone), Value: store.Value{Data: zonePayload}},
		{Key: store.RRsetKey(zone, zone, dns.TypeSOA), Value: store.Value{RRset: &soa}},
		{Key: store.RRsetKey(zone, zone, dns.TypeNS), Value: store.Value{RRset: &ns}},
	}
	by := r.caller.Edit()
	edit := store.Edit{
		Author: by.Author,
		Source: by.Source,
		Allowed: func(ctx context.Context) error {
			return r.caller.CheckTenantZoneCreate(ctx, tenantID, []dns.Name{zone}, setsOfZone-1)
		},
		Items: items,
	}

	result, err := s.Store.Commit(r, edit)
	if err != nil {
		return nil, creationProblem(err, zone)
	}
	s.maybeAutoEnableZoneCert(r, zone, autoCertPtr)
	role, err := r.caller.Role(r, zone)
	if err != nil || role == "" {
		role = auth.ZoneAdmin
		if r.identity.Account.Administrator {
			role = auth.Administrator
		}
	}
	var view zoneView
	if z, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok {
		view, err = s.zoneOf(r, z, role)
		if err != nil {
			return nil, err
		}
	} else {
		view = viewZone(store.ZoneInfo{Zone: zone, TenantID: tenantID, Version: result.Version, Newest: result.Version, Sets: setsOfZone - 1, DNSSEC: store.DNSSECUnsigned}, role, nil)
	}
	s.security(r, ulog.LevelInfo, "zone created", ulog.String("zone", view.Name))
	detail := ""
	if tenantID != "" {
		detail = "tenant=" + tenantID
	}
	s.audit(r, "zone.create", view.Name, detail)
	return view, nil
}

func creationProblem(err error, zone dns.Name) error {
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return invalid("zone_exists", fieldFinding("name", "The zone "+nameText(zone)+" already exists."))
	}
	if e, ok := errors.AsType[*store.InvalidError](err); ok {
		findings := make([]finding, 0, len(e.Items))
		for _, item := range e.Items {
			if otherZone(item.Key, zone) {
				findings = append(findings, fieldFinding("name", "The change would affect another zone."))
				continue
			}
			findings = append(findings, fieldFinding("name", detailOf(item)))
		}
		return invalid("invalid_request", findings...)
	}
	return err
}

func (s *Server) toolDeleteZone(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	confirmZone, hasConfirm := f.optionalText("confirm_zone", maxNameText)
	rawVersion, hasVersion := f.optionalText("version", 64)
	if err := f.done(); err != nil {
		return nil, err
	}

	checkDeleteRole := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageServer}); errors.Is(err, auth.ErrForbidden) {
			isTA, taErr := r.caller.IsAnyTenantAdmin(ctx)
			if taErr != nil {
				return taErr
			}
			if !isTA {
				return auth.ErrForbidden
			}
			return nil
		} else if err != nil {
			return err
		}
		return nil
	}
	// Non-admin callers without any tenant_admin role are always forbidden before inspecting zone existence.
	if err := checkDeleteRole(r); err != nil {
		return nil, err
	}

	zone, err := dns.ParseName(rawZone)
	if err != nil || zone.IsRoot() {
		return nil, notFound()
	}
	zone = zone.Lower()
	if err := r.caller.Check(r, auth.Request{Action: auth.ManageZone, Zone: zone}); err != nil {
		return nil, err
	}
	if _, err := s.Store.Item(r, store.ZoneKey(zone)); err != nil {
		return nil, err
	}
	if !hasVersion || rawVersion == "" {
		return nil, newProblem("version_required", "Send the version that you read from get_zone.")
	}
	if !isVersion(rawVersion) {
		return nil, invalid("invalid_request", fieldFinding("version", "Must be a version, as it was read."))
	}
	confirm, err := dns.ParseName(confirmZone)
	if !hasConfirm || confirmZone == "" || err != nil || confirm.IsRoot() || !confirm.Equal(zone) {
		return nil, invalid("invalid_request", fieldFinding("confirm_zone", "Must match the exact zone name to confirm deletion."))
	}
	if err := s.checkWritesStopped(); err != nil {
		return nil, err
	}

	role, err := r.caller.Role(r, zone)
	if err != nil || role == "" {
		role = auth.Administrator
	}
	edit := r.caller.Edit(store.EditItem{Key: store.ZoneKey(zone), Base: versionOf(rawVersion)})
	baseAllowed := edit.Allowed
	edit.Allowed = func(ctx context.Context) error {
		if err := checkDeleteRole(ctx); err != nil {
			return err
		}
		if err := r.caller.Check(ctx, auth.Request{Action: auth.ManageZone, Zone: zone}); err != nil {
			return err
		}
		return baseAllowed(ctx)
	}

	_, err = s.Store.Commit(r, edit)
	if _, ok := errors.AsType[*store.ConflictError](err); ok {
		return nil, s.zoneConflict(r, zone, role)
	}
	if err != nil {
		return nil, err
	}
	s.security(r, ulog.LevelInfo, "zone deleted", ulog.String("zone", nameText(zone)))
	s.audit(r, "zone.delete", nameText(zone), "")
	return map[string]any{"deleted": true, "zone": nameText(zone)}, nil
}

type importZoneResult struct {
	Zone          string              `json:"zone"`
	Format        string              `json:"format"`
	Imported      int                 `json:"imported"`
	GenerateRules int                 `json:"generate_rules"`
	Skipped       int                 `json:"skipped"`
	DryRun        bool                `json:"dry_run"`
	Warnings      []dns.ImportWarning `json:"warnings"`
}

func (s *Server) toolImportZone(r *request, args jsontext.Value) (any, error) {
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
	format := dns.FormatAuto
	if f.has("format") {
		format = dns.ImportFormat(f.word("format", "auto", "bind", "route53", "cloudflare", "gcp", "azure", "technitium"))
	}
	overwritePtr := f.optionalBool("overwrite")
	overwrite := overwritePtr != nil && *overwritePtr
	dryRunPtr := f.optionalBool("dry_run")
	dryRun := dryRunPtr != nil && *dryRunPtr
	genMode := dns.ImportGenerateDynamic
	if f.has("generate_mode") {
		genMode = f.word("generate_mode", dns.ImportGenerateDynamic, dns.ImportGenerateExpand)
	}

	// Check zone access, editor role, and hold slot before decoding content.
	if rawZone == "" && len(f.findings) > 0 {
		f.known["content"] = true
		return nil, f.done()
	}
	zone, role, err := s.findZone(r, rawZone, auth.Editor)
	if err != nil {
		return nil, err
	}
	if zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone)); ok && store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Editor); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	req := auth.Request{Action: auth.EditRecords, Zone: zone, View: rawView}
	if err := r.caller.Check(r, req); err != nil {
		return nil, err
	}
	var free func()
	zone, role, free, err = s.hold(r, rawZone, auth.Editor, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()
	req.Zone = zone

	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if store.NormalizeZoneKind(zi.Kind) != store.ZoneKindPrimary {
		return nil, zoneReadOnlyProblem(zi.Kind)
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	content := f.text("content", maxBody)
	if strings.TrimSpace(content) == "" && f.fields["content"].Kind() == '"' {
		f.fail("content", "Must not be empty.")
	}
	if err := f.done(); err != nil {
		return nil, err
	}
	if !dryRun {
		if err := s.checkWritesStopped(); err != nil {
			return nil, err
		}
	}
	res, err := dns.ImportZoneWithOptions(zone, []byte(content), dns.ImportOptions{
		Format:       format,
		GenerateMode: genMode,
		MaxExpand:    dns.DefaultGenerateMaxExpand,
	})
	if err != nil {
		return nil, invalid("invalid_request", fieldFinding("content", cut(err.Error())))
	}
	warnings := res.Warnings
	if warnings == nil {
		warnings = []dns.ImportWarning{}
	}
	var genRules []store.GenerateRule
	if len(res.GenerateRules) > 0 {
		if err := r.caller.Check(r, auth.Request{Action: auth.ManageGenerate, Zone: zone}); err != nil {
			return nil, err
		}
		var gerr error
		genRules, gerr = api.ImportedGenerateRulesToStore(res.GenerateRules)
		if gerr != nil {
			return nil, invalid("invalid_request", fieldFinding("content", cut(gerr.Error())))
		}
	}

	existing := map[store.Key]store.Version{}
	items, err := s.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &zone, View: rawView})
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if it.Key.Kind == store.KindRRset && it.Key.View == rawView {
			existing[it.Key] = it.Version
		}
	}
	imported := 0
	skipped := res.Skipped
	importedKeys := make(map[store.Key]bool, len(res.RRsets))
	for _, item := range res.RRsets {
		if rawView != "" && isViewForbiddenType(item.RRset.Type) {
			continue
		}
		importedKeys[store.RRsetViewKey(zone, rawView, item.RRset.Name, item.RRset.Type)] = true
	}
	var edits []store.RRsetEdit
	netAdded := 0
	if overwrite {
		for k, ver := range existing {
			if importedKeys[k] {
				continue
			}
			if rawView == "" && k.Name.Equal(zone) && (k.Type == dns.TypeSOA || k.Type == dns.TypeNS) {
				continue
			}
			edits = append(edits, store.RRsetEdit{EditItem: store.EditItem{Key: k, Base: ver}})
			netAdded--
		}
	}
	for _, item := range res.RRsets {
		rr := item.RRset
		if rawView != "" && isViewForbiddenType(rr.Type) {
			skipped++
			warnings = append(warnings, dns.ImportWarning{
				Name:    rr.Name.String(),
				Type:    rr.Type.String(),
				Message: "skipped record type not permitted in named views",
			})
			continue
		}
		if len(item.Comment) > maxCommentLen {
			return nil, invalid("invalid_request", fieldFinding("content",
				fmt.Sprintf("Comment for %s %s exceeds the maximum length of %d bytes.", item.RRset.Name, item.RRset.Type, maxCommentLen)))
		}
		k := store.RRsetViewKey(zone, rawView, rr.Name, rr.Type)
		base := existing[k]
		if base.IsZero() {
			netAdded++
		}
		imported++
		var meta *store.RRsetMetaPatch
		if rawView == "" {
			disabled := item.Disabled
			if disabled && rr.Name.Equal(zone) && (rr.Type == dns.TypeSOA || rr.Type == dns.TypeNS) {
				disabled = false
				warnings = append(warnings, dns.ImportWarning{
					Name:    rr.Name.String(),
					Type:    rr.Type.String(),
					Message: "apex SOA and NS records cannot be disabled; imported as enabled",
				})
			}
			meta = &store.RRsetMetaPatch{
				SetDisabled: true,
				Disabled:    disabled,
				SetComment:  true,
				Comment:     item.Comment,
			}
		}
		edits = append(edits, store.RRsetEdit{
			EditItem: store.EditItem{Key: k, Base: base, Value: store.Value{RRset: &rr}},
			Meta:     meta,
		})
	}
	if len(edits)+len(genRules) > store.MaxBatchItems {
		return nil, invalid("invalid_request", fieldFinding("content",
			fmt.Sprintf("The import produces %d changes, exceeding the atomic limit of %d per operation.", len(edits)+len(genRules), store.MaxBatchItems)))
	}
	if len(genRules) > 0 {
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			if err := r.caller.Check(ctx, req, auth.Request{Action: auth.ManageGenerate, Zone: zone}); err != nil {
				return err
			}
			if netAdded > 0 && zi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
					return err
				}
			}
			return nil
		}
		rrItems := make([]store.EditItem, 0, len(edits))
		for _, ed := range edits {
			ei := ed.EditItem
			if ed.Meta != nil && ei.Value.RRset != nil {
				m := store.RRsetMeta{
					Disabled: ed.Meta.Disabled,
					Comment:  ed.Meta.Comment,
				}
				if !m.IsZero() {
					ei.Value.Meta = &m
				}
			}
			rrItems = append(rrItems, ei)
		}
		impRes, ierr := s.Store.CommitZoneImportWithGenerate(r, store.ZoneImportWithGenerateRequest{
			Author:          by.Author,
			Source:          by.Source,
			Zone:            zone,
			View:            rawView,
			DryRun:          dryRun,
			RRsetEdits:      rrItems,
			GenerateRules:   genRules,
			ReplaceGenerate: overwrite,
			Allowed:         allowed,
			CheckLinkedZone: makeMCPCheckLinkedZone(r.caller, false),
		})
		if ierr != nil {
			if _, ok := errors.AsType[*store.ConflictError](ierr); ok {
				return nil, s.zoneConflict(r, zone, role)
			}
			if e, ok := errors.AsType[*store.InvalidError](ierr); ok {
				return nil, r.refusal(zone, rawView, e.Items, false, len(edits))
			}
			return nil, ierr
		}
		if dryRun && len(impRes.Problems) > 0 {
			return nil, r.refusal(zone, rawView, impRes.Problems, false, len(edits))
		}
		if !dryRun {
			target := nameText(zone)
			if rawView != "" {
				target += "/" + rawView
			}
			s.audit(r, "zone.import", target, string(res.Format))
		}
	} else if len(edits) > 0 {
		by := r.caller.Edit()
		allowed := func(ctx context.Context) error {
			if err := r.caller.Check(ctx, req); err != nil {
				return err
			}
			if netAdded > 0 && zi.TenantID != "" {
				if err := r.caller.CheckTenantRRsetQuota(ctx, zi.TenantID, netAdded); err != nil {
					return err
				}
			}
			return nil
		}
		if dryRun {
			previewRes, perr := s.Store.CommitRRsets(r, by.Author, by.Source, true, edits, allowed, nil)
			if perr != nil {
				if _, ok := errors.AsType[*store.ConflictError](perr); ok {
					return nil, s.zoneConflict(r, zone, role)
				}
				if e, ok := errors.AsType[*store.InvalidError](perr); ok {
					return nil, r.refusal(zone, rawView, e.Items, false, len(edits))
				}
				return nil, perr
			}
			if len(previewRes.Problems) > 0 {
				return nil, r.refusal(zone, rawView, previewRes.Problems, false, len(edits))
			}
		} else if _, err := s.Store.CommitRRsets(r, by.Author, by.Source, false, edits, allowed, nil); err != nil {
			if _, ok := errors.AsType[*store.ConflictError](err); ok {
				return nil, s.zoneConflict(r, zone, role)
			}
			if e, ok := errors.AsType[*store.InvalidError](err); ok {
				return nil, r.refusal(zone, rawView, e.Items, false, len(edits))
			}
			return nil, err
		}
		if !dryRun {
			target := nameText(zone)
			if rawView != "" {
				target += "/" + rawView
			}
			s.audit(r, "zone.import", target, string(res.Format))
		}
	}
	return importZoneResult{
		Zone:          nameText(zone),
		Format:        string(res.Format),
		Imported:      imported,
		GenerateRules: len(genRules),
		Skipped:       skipped,
		DryRun:        dryRun,
		Warnings:      warnings,
	}, nil
}

func (s *Server) toolExportZone(r *request, args jsontext.Value) (any, error) {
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
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, role, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if err := r.caller.CheckView(r, zone, rawView, auth.Viewer); err != nil {
		return nil, err
	}
	if rawView != "" {
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	if err := r.caller.Check(r, auth.Request{Action: auth.ReadRecords, Zone: zone, View: rawView}); err != nil {
		return nil, err
	}
	var free func()
	zone, _, free, err = s.hold(r, rawZone, auth.Viewer, zone, role)
	if err != nil {
		return nil, err
	}
	defer free()

	zi, ok := s.Store.ZoneInfo(store.ZoneKey(zone))
	if !ok {
		return nil, notFound()
	}
	if rawView != "" {
		if zi.Kind.IsSecondary() {
			return nil, notFound()
		}
		if _, ok := s.Store.ViewInfo(zone, rawView); !ok {
			return nil, notFound()
		}
	}
	var data []byte
	hasRules, err := r.caller.HasRecordRules(r, zone)
	if err != nil {
		return nil, err
	}
	if zi.Kind.IsSecondary() {
		sets, err := s.Store.SecondaryRRsets(r, zone)
		if err != nil {
			return nil, err
		}
		exported := make([]dns.ImportedRRset, 0, len(sets))
		for _, rr := range sets {
			ok, err := r.sees(zone, rawView, store.SetID{Name: rr.Name.Lower(), Type: rr.Type})
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			exported = append(exported, dns.ImportedRRset{RRset: rr})
		}
		data = dns.ExportBINDWithMeta(zone, exported)
	} else {
		items, err := s.Store.Items(r, store.Query{Kind: store.KindRRset, Zone: &zone, View: rawView})
		if err != nil {
			return nil, err
		}
		exported := make([]dns.ImportedRRset, 0, len(items))
		for _, it := range items {
			if it.Key.Kind == store.KindRRset && it.Key.View == rawView && it.Active && it.Value.RRset != nil {
				ok, err := r.sees(zone, rawView, store.SetID{Name: it.Key.Name.Lower(), Type: it.Key.Type})
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
				var m store.RRsetMeta
				if it.Value.Meta != nil {
					m = *it.Value.Meta
				}
				exported = append(exported, dns.ImportedRRset{
					RRset:    *it.Value.RRset,
					Disabled: m.Disabled,
					Comment:  m.Comment,
				})
			}
		}
		data = dns.ExportBINDWithMeta(zone, exported)
		if !hasRules && store.NormalizeZoneKind(zi.Kind) == store.ZoneKindPrimary {
			genRules, gerr := s.Store.ListGenerateRules(r, zone, rawView)
			if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
				return nil, gerr
			}
			data = api.AppendGenerateDirectivesBIND(data, genRules)
		}
	}
	return map[string]any{
		"zone":    nameText(zone),
		"format":  "bind",
		"content": string(data),
	}, nil
}
