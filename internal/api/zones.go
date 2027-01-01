package api

import (
	"context"
	"encoding/json/jsontext"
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

type autoPTRView struct {
	Enabled   bool   `json:"enabled"`
	Prefix    string `json:"prefix,omitempty"`
	Suffix    string `json:"suffix,omitempty"`
	Separator string `json:"separator,omitempty"`
	TTL       uint32 `json:"ttl,omitempty"`
}

// zoneCapabilitiesView is the schema ZoneCapabilities of the contract (F19, F23).
type zoneCapabilitiesView struct {
	ManageDNSSEC         bool `json:"manage_dnssec"`
	ManageViews          bool `json:"manage_views"`
	ManageTransfers      bool `json:"manage_transfers"`
	ManageTSIG           bool `json:"manage_tsig"`
	ManageGroupsBinding  bool `json:"manage_groups_binding"`
	ManageGenerate       bool `json:"manage_generate"`
	ManageOptions        bool `json:"manage_options"`
	ManageCertificates   bool `json:"manage_certificates"`
	DownloadCertificates bool `json:"download_certificates"`
}

func viewCapabilities(c auth.ZoneCapabilities) *zoneCapabilitiesView {
	return &zoneCapabilitiesView{
		ManageDNSSEC:         c.ManageDNSSEC,
		ManageViews:          c.ManageViews,
		ManageTransfers:      c.ManageTransfers,
		ManageTSIG:           c.ManageTSIG,
		ManageGroupsBinding:  c.ManageGroupsBinding,
		ManageGenerate:       c.ManageGenerate,
		ManageOptions:        c.ManageOptions,
		ManageCertificates:   c.ManageCertificates,
		DownloadCertificates: c.DownloadCertificates,
	}
}

var (
	// emptyViewNames is a shared non-nil empty slice passed to ZoneSummary when a zone has no named views
	// (and reused for empty zoneView slices), avoiding per-zone allocations while preserving ZoneSummary's
	// non-nil views contract and JSON [] encoding. Never mutate it.
	emptyViewNames = []string{}
	roleZoneAdmin  = string(auth.ZoneAdmin)
	roleEditor     = string(auth.Editor)
	roleViewer     = string(auth.Viewer)
)

func defaultViewRolePtr(role auth.Role) *string {
	switch role {
	case auth.Administrator, auth.ZoneAdmin:
		return &roleZoneAdmin
	case auth.Editor:
		return &roleEditor
	case auth.Viewer:
		return &roleViewer
	default:
		return nil
	}
}

func viewNamesOf(views []store.ViewInfo) []string {
	if len(views) == 0 {
		return emptyViewNames
	}
	names := make([]string, len(views))
	for i, v := range views {
		names[i] = v.View
	}
	return names
}

func cloneOrEmpty(s []string) []string {
	if len(s) == 0 {
		return emptyViewNames
	}
	return slices.Clone(s)
}

// zoneView is the schema Zone of the contract.
type zoneView struct {
	Name              string                `json:"name"`
	Kind              string                `json:"kind"`
	Role              string                `json:"role"`
	Sets              int                   `json:"rrset_count"`
	Inactive          int                   `json:"inactive_rrset_count"`
	Serial            uint32                `json:"serial"`
	UpdatedAt         time.Time             `json:"updated_at"`
	DNSSEC            string                `json:"dnssec"`
	QueryLog          toggle                `json:"query_log"`
	ECSEnabled        bool                  `json:"ecs_enabled"`
	Disabled          bool                  `json:"disabled"`
	AliasOf           *string               `json:"alias_of"`
	Template          *string               `json:"template"`
	AutoPTR           *autoPTRView          `json:"auto_ptr"`
	ConfineToZone     *bool                 `json:"confine_to_zone"`
	ReportChannel     *string               `json:"report_channel"`
	StaleChallenges   []string              `json:"stale_challenges"`
	ContentVersion    string                `json:"content_version"`
	Version           string                `json:"version"`
	Transfer          *transferConfigView   `json:"transfer,omitempty"`
	RecordGroups      []string              `json:"record_groups"`
	GroupWarnings     []groupWarningView    `json:"group_warnings,omitempty"`
	GenerateRuleCount int                   `json:"generate_rule_count"`
	GenerateWarnings  []GenerateWarningView `json:"generate_warnings,omitempty"`
	TenantID          *string               `json:"tenant_id"`
	DefaultViewRole   *string               `json:"default_view_role"`
	AccessibleViews   []string              `json:"accessible_views"`
	Capabilities      *zoneCapabilitiesView `json:"capabilities,omitempty"`
	DNS01Enabled      bool                  `json:"dns01_enabled,omitempty"`
	CertificateStatus *string               `json:"certificate_status,omitempty"`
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

func nonEmptyStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func buildZoneView(z store.ZoneInfo, role, defRole auth.Role, accessibleViews []string, caps auth.ZoneCapabilities, stale []string, genWarnings []GenerateWarningView) zoneView {
	if len(accessibleViews) == 0 {
		accessibleViews = emptyViewNames
	}
	return zoneView{
		Name: nameText(z.Zone), Kind: string(store.NormalizeZoneKind(z.Kind)), Role: string(role), Sets: z.Sets, Inactive: z.Inactive, Serial: z.Serial,
		UpdatedAt: instantOf(z.Newest), DNSSEC: string(z.DNSSEC),
		QueryLog:        toggle{Enabled: z.QueryLogEnabled, Until: z.QueryLogUntil},
		ECSEnabled:      z.ECSEnabled,
		Disabled:        z.Disabled,
		AliasOf:         nonEmptyStrPtr(z.AliasOf),
		Template:        nonEmptyStrPtr(z.Template),
		AutoPTR:         toAutoPTRView(z.AutoPTR),
		ConfineToZone:   z.ConfineToZone,
		ReportChannel:   z.ReportChannel,
		StaleChallenges: cloneOrEmpty(stale),
		ContentVersion:  z.Newest.String(), Version: z.Version.String(),
		Transfer:          toTransferConfigView(z.Transfer),
		RecordGroups:      cloneOrEmpty(z.RecordGroups),
		GroupWarnings:     toGroupWarnings(z.Zone, z.GroupWarnings),
		GenerateRuleCount: z.GenerateRulesCount + z.PairedGenerateRulesCount,
		GenerateWarnings:  genWarnings,
		TenantID:          nonEmptyStrPtr(z.TenantID),
		DefaultViewRole:   defaultViewRolePtr(defRole),
		AccessibleViews:   accessibleViews,
		Capabilities:      viewCapabilities(caps),
	}
}

// viewZone returns a zone as a caller with a role sees it.
func viewZone(z store.ZoneInfo, role auth.Role, stale []string) zoneView {
	return buildZoneView(z, role, role, emptyViewNames, auth.DefaultZoneCapabilities(role), stale, SanitizeGenerateWarnings(z.GenerateWarnings, nil, nil))
}

// zoneOf returns a zone as the caller sees it, enforcing F19 default-view isolation.
func (a *API) zoneOf(r *request, z store.ZoneInfo, role auth.Role) (zoneView, error) {
	views, err := a.Store.ListViews(r, z.Zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zoneView{}, err
	}
	_, defRole, accessibleViews, caps, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
	if err != nil {
		return zoneView{}, err
	}
	if len(accessibleViews) == 0 {
		accessibleViews = emptyViewNames
	}
	var stale []string
	var genWarnings []GenerateWarningView
	if defRole == "" {
		// Caller cannot see @default: count only accessible named views and never leak default-view data.
		sets, inactive := 0, 0
		if len(views) > 0 && len(accessibleViews) > 0 {
			viewInactive := make(map[string]int, len(views))
			for _, v := range views {
				viewInactive[v.View] = v.Inactive
			}
			for _, vn := range accessibleViews {
				sets += a.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
				inactive += viewInactive[vn]
			}
		}
		z.Sets = sets
		z.Inactive = inactive
		z.RecordGroups = nil
		z.GroupWarnings = nil
		z.GenerateRulesCount = 0
		z.PairedGenerateRulesCount = 0
		z.GenerateWarnings = nil
		z.Transfer = nil
		z.AliasOf = ""
		z.Template = ""
		z.ReportChannel = nil
	} else {
		for name, version := range z.Challenges() {
			if a.now().Sub(instantOf(version)) <= staleAfter {
				continue
			}
			// A token for the challenges of one name does not see the others.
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
		if len(z.GroupWarnings) > 0 {
			visWarns := make([]dns.CompositionWarning, 0, len(z.GroupWarnings))
			for _, w := range z.GroupWarnings {
				if w.SourceGroup == "" || r.caller.CanSeeGroup(r, w.SourceGroup) {
					visWarns = append(visWarns, w)
				}
			}
			z.GroupWarnings = visWarns
		}
		rawGenWarns := a.Store.GenerateWarnings(z.Zone, "", a.effectiveMaxXFRExpand())
		if len(rawGenWarns) > 0 {
			rules, lerr := a.Store.ListGenerateRules(r, z.Zone, "")
			if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
				return zoneView{}, lerr
			}
			genWarnings = SanitizeGenerateWarnings(rawGenWarns, rules, func(targetZone dns.Name, targetView string) bool {
				return canCallerReadZoneView(r, r.caller, targetZone, targetView)
			})
		}
	}
	v := buildZoneView(z, role, defRole, accessibleViews, caps, stale, genWarnings)
	if defRole != "" {
		if certRec, cerr := a.Store.GetZoneCertificate(r, z.Zone, store.DefaultZoneCertID); cerr == nil {
			v.DNS01Enabled = certRec.Data.DNS01Enabled || (certRec.Data.Enabled && certRec.Data.Mode == store.ZoneCertModeACME)
			st := string(certRec.Data.Status)
			if st != "" {
				v.CertificateStatus = &st
			}
		}
	}
	return v, nil
}

// zoneCompactView is the schema ZoneCompact of the contract (GET /zones?fields=compact, F22).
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

func (a *API) zoneCompactOf(r *request, z store.ZoneInfo, role auth.Role) (zoneCompactView, error) {
	views, err := a.Store.ListViews(r, z.Zone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zoneCompactView{}, err
	}
	_, defRole, accessibleViews, _, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
	if err != nil {
		return zoneCompactView{}, err
	}
	if len(accessibleViews) == 0 {
		accessibleViews = emptyViewNames
	}
	sets := z.Sets
	inactive := z.Inactive
	genCount := z.GenerateRulesCount + z.PairedGenerateRulesCount
	groups := emptyViewNames
	if defRole == "" {
		sets, inactive, genCount = 0, 0, 0
		if len(views) > 0 && len(accessibleViews) > 0 {
			viewInactive := make(map[string]int, len(views))
			for _, v := range views {
				viewInactive[v.View] = v.Inactive
			}
			for _, vn := range accessibleViews {
				sets += a.Store.ZoneViewRRsetCount(store.ZoneViewKey(z.Zone, vn))
				inactive += viewInactive[vn]
			}
		}
	} else if len(z.RecordGroups) > 0 {
		visGroups := make([]string, 0, len(z.RecordGroups))
		for _, g := range z.RecordGroups {
			if r.caller.CanSeeGroup(r, g) {
				visGroups = append(visGroups, g)
			}
		}
		if len(visGroups) > 0 {
			groups = visGroups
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
	compact := false
	if r.query.Has("fields") {
		switch r.query.Get("fields") {
		case "full":
		case "compact":
			compact = true
		default:
			return reply{}, malformed("The parameter fields must be full or compact.")
		}
	}
	var zones []seenZone
	for _, z := range a.Store.ZoneInfos() {
		// First of all the role: what the caller does not see takes no part in the filters.
		role, err := r.caller.Role(r, z.Zone)
		if err != nil {
			return reply{}, err
		}
		if role == "" {
			continue
		}
		if role != auth.Administrator {
			views, err := a.Store.ListViews(r, z.Zone)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return reply{}, err
			}
			visible, _, _, _, err := r.caller.ZoneSummary(r, z.Zone, viewNamesOf(views))
			if err != nil {
				return reply{}, err
			}
			if !visible {
				continue
			}
		}
		if strings.Contains(nameText(z.Zone), search) && (logged == nil || z.QueryLogEnabled == *logged) {
			zones = append(zones, seenZone{z, role})
		}
	}
	var failed error
	page, err := listPaginated(a, r, zones, func(z seenZone) string { return nameKey(z.Zone) }, func(z seenZone) any {
		if compact {
			view, err := a.zoneCompactOf(r, z.ZoneInfo, z.role)
			failed = errors.Join(failed, err)
			return view
		}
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
)

// itemsPerZone returns the exact number of store.EditItem entries created per zone for kind:
//   - secondary / secondary_catalog: 1 (KindZone only; RRsets arrive via AXFR/IXFR)
//   - primary: 3 (KindZone + apex SOA + apex NS)
//   - catalog: 4 (KindZone + apex SOA + apex NS + version.<cat> TXT)
func itemsPerZone(kind store.ZoneKind) int {
	switch kind {
	case store.ZoneKindSecondary, store.ZoneKindSecondaryCatalog:
		return 1
	case store.ZoneKindCatalog:
		return 4
	default:
		return 3
	}
}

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
				f.fail("transfer", "%s", cut(perr.Error()))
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
	var autoCert *bool
	if f.has("auto_certificate") {
		b := f.boolean("auto_certificate")
		autoCert = &b
	}
	if kind != "" {
		if verr := store.ValidateTransferConfig(kind, transferCfg); verr != nil {
			f.fail("transfer", "%s", cut(verr.Error()))
		} else if len(collectTransferTSIGKeyNames(transferCfg)) > 0 {
			f.fail("transfer", errTransferTSIGKeyInvalid)
		}
		if perZone := itemsPerZone(kind); len(names) > 0 && len(names)*perZone > store.MaxBatchItems {
			f.fail("names", "At most %d %s zones can be created in one request.", store.MaxBatchItems/perZone, kind)
		}
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}

	perZone := itemsPerZone(kind)
	var items []store.EditItem
	zd := store.ZoneData{Kind: kind, Transfer: transferCfg, TenantID: tenantID}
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
				if errors.Is(cerr, store.ErrInvalidInput) {
					return reply{}, invalid("invalid_request", finding{Detail: cerr.Error()})
				}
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
	if len(items) > store.MaxBatchItems {
		return reply{}, invalid("invalid_request", fieldFinding("names",
			fmt.Sprintf("At most %d %s zones can be created in one request.", store.MaxBatchItems/perZone, kind)))
	}
	addRRsets := len(names) * (perZone - 1)
	allowed := func(ctx context.Context) error {
		return r.caller.CheckTenantZoneCreate(ctx, tenantID, names, addRRsets)
	}
	if err := allowed(r); err != nil {
		return reply{}, err
	}
	by := r.caller.Edit()
	result, err := a.Store.Commit(r, store.Edit{
		Author:  by.Author,
		Source:  by.Source,
		Allowed: allowed,
		Items:   items,
	})
	if err != nil {
		return reply{}, creationProblem(err, names, perZone)
	}
	// Auto-enable default zone certificate on eligible newly created primary zones when
	// requested explicitly or inherited from zone_certificates.default_enabled (specs/025 §3.A).
	if kind == store.ZoneKindPrimary {
		zcCfg := a.zoneCertConfig()
		enableDefault := zcCfg.Enabled && zcCfg.DefaultEnabled
		if autoCert != nil {
			enableDefault = zcCfg.Enabled && *autoCert
		}
		if enableDefault {
			a.autoEnableDefaultZoneCerts(r, names)
		}
	}
	views := make([]zoneView, len(names))
	for i, zone := range names {
		z, ok := a.Store.ZoneInfo(store.ZoneKey(zone))
		role, rerr := r.caller.Role(r, zone)
		if rerr != nil || role == "" {
			role = auth.Administrator
			if tenantID != "" && !r.identity.Account.Administrator {
				role = auth.ZoneAdmin
			}
		}
		var view zoneView
		if !ok { // somebody deleted it already
			z = store.ZoneInfo{Zone: zone, Kind: kind, TenantID: tenantID, Version: result.Version, Newest: result.Version, Sets: perZone - 1, DNSSEC: store.DNSSECUnsigned}
			view = viewZone(z, role, nil)
		} else if v, verr := a.zoneOf(r, z, role); verr == nil {
			view = v
		} else {
			view = viewZone(z, role, nil)
		}
		views[i] = view
		a.security(r, ulog.LevelInfo, "zone created", ulog.String("zone", views[i].Name))
		detail := ""
		if tenantID != "" {
			detail = "tenant=" + tenantID
		}
		a.audit(r, "zone.create", views[i].Name, detail)
	}
	return reply{status: http.StatusCreated, body: map[string]any{"items": views}}, nil
}

// creationProblem returns what the client gets for zones that could not be created.
func creationProblem(err error, names []dns.Name, perZone int) error {
	if perZone < 1 {
		perZone = 1
	}
	list := func(index int, detail string) finding {
		f := fieldFinding("names", detail)
		if index >= 0 {
			index /= perZone
			f.Index = &index
		}
		return f
	}
	if e, ok := errors.AsType[*store.ConflictError](err); ok {
		var findings []finding
		for _, c := range e.Items {
			if c.Key.Kind == store.KindZone {
				zoneName := c.Key.Zone
				if c.Index >= 0 && c.Index/perZone < len(names) {
					zoneName = names[c.Index/perZone]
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
		return r.caller.Check(ctx, auth.Request{Action: auth.ManageOptions, Zone: r.zone})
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

func parseAutoPTRForm(raw jsontext.Value, f *form) *store.AutoPTRConfig {
	if raw.Kind() == 'n' {
		return nil
	}
	if raw.Kind() != '{' {
		f.fail("auto_ptr", "Must be an object or null.")
		return nil
	}
	fields, err := readJSONObject(raw, maxObjectFields, false)
	if err != nil {
		f.fail("auto_ptr", "Must be a valid JSON object.")
		return nil
	}
	sub := &form{what: "auto_ptr", fields: fields, known: map[string]bool{}}
	enabled := sub.boolean("enabled")
	cfg := &store.AutoPTRConfig{Enabled: enabled}
	if sub.has("prefix") {
		cfg.Prefix = sub.text("prefix", 63)
	}
	if sub.has("suffix") {
		cfg.Suffix = sub.text("suffix", maxNameText)
	}
	if sub.has("separator") {
		cfg.Separator = sub.text("separator", 8)
	}
	if sub.has("ttl") {
		cfg.TTL = sub.integer("ttl", dns.MaxTTL, 3600)
	}
	if subFindings := sub.all(); len(subFindings) > 0 {
		for _, fd := range subFindings {
			f.fail("auto_ptr", "%s", fd.Detail)
		}
		return nil
	}
	if !enabled {
		return nil
	}
	return cfg
}

func (a *API) setZoneOptions(r *request) (reply, error) {
	f, err := readForm(r.body)
	if err != nil {
		return reply{}, err
	}
	var change store.ZoneOptionsChange
	var aliasTarget, templateTarget dns.Name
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
	if f.has("disabled") {
		change.SetDisabled = true
		change.Disabled = f.boolean("disabled")
	}
	if f.has("alias_of") {
		change.SetAliasOf = true
		v := f.fields["alias_of"]
		if v.Kind() == 'n' {
			change.AliasOf = nil
		} else {
			text := f.text("alias_of", maxNameText)
			if v.Kind() == '"' {
				trimmed := strings.TrimSpace(text)
				if trimmed == "" {
					empty := ""
					change.AliasOf = &empty
				} else if n, ok := readName(trimmed); !ok {
					f.fail("alias_of", "Must be a valid DNS zone name, empty string, or null.")
				} else {
					clean := nameText(n)
					change.AliasOf = &clean
					aliasTarget = n.Lower()
				}
			}
		}
	}
	if f.has("template") {
		change.SetTemplate = true
		v := f.fields["template"]
		if v.Kind() == 'n' {
			change.Template = nil
		} else {
			text := f.text("template", maxNameText)
			if v.Kind() == '"' {
				trimmed := strings.TrimSpace(text)
				if trimmed == "" {
					empty := ""
					change.Template = &empty
				} else if n, ok := readName(trimmed); !ok {
					f.fail("template", "Must be a valid DNS zone name, empty string, or null.")
				} else {
					clean := nameText(n)
					change.Template = &clean
					templateTarget = n.Lower()
				}
			}
		}
	}
	if f.has("auto_ptr") {
		change.SetAutoPTR = true
		change.AutoPTR = parseAutoPTRForm(f.fields["auto_ptr"], f)
	}
	var groupErr *problem
	if f.has("record_groups") {
		change.SetRecordGroups = true
		change.RecordGroups, groupErr = readRecordGroupList(f, "record_groups")
	}
	if f.has("tenant_id") {
		change.SetTenantID = true
		v := f.fields["tenant_id"]
		if v.Kind() == 'n' {
			change.TenantID = ""
		} else {
			text := f.text("tenant_id", 63)
			if v.Kind() == '"' {
				trimmed := strings.TrimSpace(text)
				switch {
				case trimmed == "":
					change.TenantID = ""
				case !store.ValidTenantSlug(trimmed):
					f.fail("tenant_id", "%s", sentence(auth.ErrTenantSlug))
				default:
					change.TenantID = trimmed
				}
			}
		}
	}
	if change.SetAliasOf && change.SetTemplate &&
		change.AliasOf != nil && *change.AliasOf != "" &&
		change.Template != nil && *change.Template != "" {
		f.fail("alias_of", "Cannot set both alias_of and template at the same time.")
	}
	if !change.SetConfine && !change.SetReportChannel && !change.SetDisabled && !change.SetAliasOf && !change.SetTemplate && !change.SetAutoPTR && !change.SetRecordGroups && !change.SetTenantID {
		f.fail("confine_to_zone", "At least one zone option must be provided.")
	}
	if err := f.done(); err != nil {
		return reply{}, err
	}
	if groupErr != nil {
		return reply{}, groupErr
	}
	reqs := []auth.Request{{Action: auth.ManageOptions, Zone: r.zone}}
	if change.SetRecordGroups {
		reqs = append(reqs, auth.Request{Action: auth.ManageGroupsBinding, Zone: r.zone})
	}
	if change.SetTenantID {
		// Only Global Administrators can assign or move a zone across tenants (D-0070).
		reqs = append(reqs, auth.Request{Action: auth.ManageServer})
	}
	if !aliasTarget.IsRoot() {
		reqs = append(reqs, auth.Request{Action: auth.ReadRecords, Zone: aliasTarget})
	}
	if !templateTarget.IsRoot() {
		reqs = append(reqs, auth.Request{Action: auth.ReadRecords, Zone: templateTarget})
	}
	allowed := func(ctx context.Context) error {
		if err := r.caller.Check(ctx, reqs...); err != nil {
			return err
		}
		if change.SetTenantID && change.TenantID != "" {
			exists, err := a.Auth.TenantExists(ctx, change.TenantID)
			if err != nil {
				return err
			}
			if !exists {
				return invalid("invalid_request", fieldFinding("tenant_id", sentence(auth.ErrNoTenant)))
			}
		}
		return nil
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
	change.CheckTarget = func(ctx context.Context, target dns.Name) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecords, Zone: target})
	}
	change.CheckGroup = func(ctx context.Context, group string) error {
		return r.caller.Check(ctx, auth.Request{Action: auth.ReadRecordGroup, Group: group})
	}

	result, err := a.Store.SetZoneOptions(r, change)
	if err != nil {
		if _, ok := errors.AsType[*store.ConflictError](err); ok {
			return reply{}, a.zoneConflict(r)
		}
		if e, ok := errors.AsType[*store.InvalidError](err); ok {
			findings := make([]finding, 0, len(e.Items))
			for _, item := range e.Items {
				if errors.Is(item.Err, store.ErrNoOwner) {
					return reply{}, notFound()
				}
				findings = append(findings, r.findingOf(item, false, -1))
			}
			return reply{}, invalid("invalid_request", findings...)
		}
		if errors.Is(err, store.ErrZoneAliasCycle) {
			field := "alias_of"
			if change.SetTemplate && !templateTarget.IsRoot() && aliasTarget.IsRoot() {
				field = "template"
			}
			return reply{}, invalid("invalid_request", fieldFinding(field, sentence(err)))
		}
		if errors.Is(err, dns.ErrGroupName) {
			return reply{}, invalid("invalid_request", fieldFinding("record_groups", cut(sentence(err))))
		}
		if errors.Is(err, store.ErrInvalidInput) {
			msg := err.Error()
			field := "confine_to_zone"
			switch {
			case strings.Contains(msg, "auto_ptr"):
				field = "auto_ptr"
			case strings.Contains(msg, "alias_of"):
				field = "alias_of"
			case strings.Contains(msg, "template"):
				field = "template"
			case strings.Contains(msg, "report_channel"):
				field = "report_channel"
			case change.SetAutoPTR:
				field = "auto_ptr"
			case change.SetAliasOf:
				field = "alias_of"
			case change.SetTemplate:
				field = "template"
			}
			return reply{}, invalid("invalid_request", fieldFinding(field, cut(sentence(err))))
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
	if change.SetDisabled {
		details = append(details, fmt.Sprintf("disabled=%t", change.Disabled))
	}
	if change.SetAliasOf {
		if change.AliasOf == nil || *change.AliasOf == "" {
			details = append(details, "alias_of=none")
		} else {
			details = append(details, "alias_of="+*change.AliasOf)
		}
	}
	if change.SetTemplate {
		if change.Template == nil || *change.Template == "" {
			details = append(details, "template=none")
		} else {
			details = append(details, "template="+*change.Template)
		}
	}
	if change.SetAutoPTR {
		if change.AutoPTR == nil || !change.AutoPTR.Enabled {
			details = append(details, "auto_ptr=off")
		} else {
			details = append(details, "auto_ptr=on")
		}
	}
	if change.SetRecordGroups {
		if len(change.RecordGroups) == 0 {
			details = append(details, "record_groups=none")
		} else {
			details = append(details, "record_groups="+strings.Join(change.RecordGroups, ","))
		}
	}
	if change.SetTenantID {
		if change.TenantID == "" {
			details = append(details, "tenant_id=none")
		} else {
			details = append(details, "tenant_id="+change.TenantID)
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
			Disabled:      change.Disabled,
			ConfineToZone: change.ConfineToZone,
			ReportChannel: change.ReportChannel,
			AutoPTR:       change.AutoPTR,
			RecordGroups:  change.RecordGroups,
			TenantID:      change.TenantID,
		}
		return reply{body: viewZone(z, r.role, nil), version: z.Version}, nil
	}
	view, err := a.zoneOf(r, z, r.role)
	return reply{body: view, version: z.Version}, err
}
