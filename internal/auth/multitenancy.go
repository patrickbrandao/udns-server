package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// MaxTenantNameLen is the maximum rune length of a Tenant display name.
	MaxTenantNameLen = 128
	// MaxTenantDescriptionLen is the maximum byte length of a Tenant description.
	MaxTenantDescriptionLen = 500
	// MaxTenantAllowedSuffixes is the maximum number of allowed zone suffixes on a Tenant.
	MaxTenantAllowedSuffixes = 64
	// MaxTenantQuotaValue is the upper bound for any numeric Tenant quota field.
	MaxTenantQuotaValue = 1_000_000
)

// DefaultZoneCapabilities returns the default per-zone capabilities for role (specs/022 §1.A, specs/025 §8.B, D-0070, D-0074).
func DefaultZoneCapabilities(role Role) ZoneCapabilities {
	switch role {
	case Administrator, ZoneAdmin:
		return ZoneCapabilities{
			ManageDNSSEC:         true,
			ManageViews:          true,
			ManageTransfers:      true,
			ManageTSIG:           true,
			ManageGroupsBinding:  true,
			ManageGenerate:       true,
			ManageOptions:        true,
			ManageCertificates:   true,
			DownloadCertificates: true,
		}
	case Editor:
		return ZoneCapabilities{
			ManageTSIG:          true,
			ManageGroupsBinding: true,
		}
	default:
		return ZoneCapabilities{}
	}
}

// ValidCapabilityName reports whether name is a recognized zone capability (F19/F23).
func ValidCapabilityName(name string) bool {
	switch name {
	case "manage_dnssec", "manage_views", "manage_transfers", "manage_tsig",
		"manage_groups_binding", "manage_generate", "manage_options",
		"manage_certificates", "download_certificates", "download_zone_certificates":
		return true
	}
	return false
}

// Any reports whether at least one capability flag is enabled.
func (c ZoneCapabilities) Any() bool {
	return c.ManageDNSSEC || c.ManageViews || c.ManageTransfers || c.ManageTSIG ||
		c.ManageGroupsBinding || c.ManageGenerate || c.ManageOptions ||
		c.ManageCertificates || c.DownloadCertificates
}

// hasNonViewerCap reports whether any capability disallowed on the Viewer role is enabled.
func (c ZoneCapabilities) hasNonViewerCap() bool {
	return c.ManageDNSSEC || c.ManageViews || c.ManageTransfers || c.ManageTSIG ||
		c.ManageGroupsBinding || c.ManageGenerate || c.ManageOptions || c.ManageCertificates
}

// Union returns the boolean OR of c and other.
func (c ZoneCapabilities) Union(other ZoneCapabilities) ZoneCapabilities {
	out := ZoneCapabilities{
		ManageDNSSEC:         c.ManageDNSSEC || other.ManageDNSSEC,
		ManageViews:          c.ManageViews || other.ManageViews,
		ManageTransfers:      c.ManageTransfers || other.ManageTransfers,
		ManageTSIG:           c.ManageTSIG || other.ManageTSIG,
		ManageGroupsBinding:  c.ManageGroupsBinding || other.ManageGroupsBinding,
		ManageGenerate:       c.ManageGenerate || other.ManageGenerate,
		ManageOptions:        c.ManageOptions || other.ManageOptions,
		ManageCertificates:   c.ManageCertificates || other.ManageCertificates,
		DownloadCertificates: c.DownloadCertificates || other.DownloadCertificates,
	}
	if out.ManageCertificates {
		out.DownloadCertificates = true
	}
	return out
}

// Intersect returns the boolean AND of c and other.
func (c ZoneCapabilities) Intersect(other ZoneCapabilities) ZoneCapabilities {
	cDL := c.DownloadCertificates || c.ManageCertificates
	oDL := other.DownloadCertificates || other.ManageCertificates
	out := ZoneCapabilities{
		ManageDNSSEC:         c.ManageDNSSEC && other.ManageDNSSEC,
		ManageViews:          c.ManageViews && other.ManageViews,
		ManageTransfers:      c.ManageTransfers && other.ManageTransfers,
		ManageTSIG:           c.ManageTSIG && other.ManageTSIG,
		ManageGroupsBinding:  c.ManageGroupsBinding && other.ManageGroupsBinding,
		ManageGenerate:       c.ManageGenerate && other.ManageGenerate,
		ManageOptions:        c.ManageOptions && other.ManageOptions,
		ManageCertificates:   c.ManageCertificates && other.ManageCertificates,
		DownloadCertificates: cDL && oDL,
	}
	if out.ManageCertificates {
		out.DownloadCertificates = true
	}
	return out
}

// Has reports whether c enables the named capability.
func (c ZoneCapabilities) Has(name string) bool {
	switch name {
	case "manage_dnssec":
		return c.ManageDNSSEC
	case "manage_views":
		return c.ManageViews
	case "manage_transfers":
		return c.ManageTransfers
	case "manage_tsig":
		return c.ManageTSIG
	case "manage_groups_binding":
		return c.ManageGroupsBinding
	case "manage_generate":
		return c.ManageGenerate
	case "manage_options":
		return c.ManageOptions
	case "manage_certificates":
		return c.ManageCertificates
	case "download_certificates", "download_zone_certificates":
		return c.DownloadCertificates || c.ManageCertificates
	}
	return false
}

// CapabilitiesFromNames converts a list of capability names into a ZoneCapabilities struct.
// Unknown names are ignored (fail-closed).
func CapabilitiesFromNames(names []string) ZoneCapabilities {
	var c ZoneCapabilities
	for _, name := range names {
		switch name {
		case "manage_dnssec":
			c.ManageDNSSEC = true
		case "manage_views":
			c.ManageViews = true
		case "manage_transfers":
			c.ManageTransfers = true
		case "manage_tsig":
			c.ManageTSIG = true
		case "manage_groups_binding":
			c.ManageGroupsBinding = true
		case "manage_generate":
			c.ManageGenerate = true
		case "manage_options":
			c.ManageOptions = true
		case "manage_certificates":
			c.ManageCertificates = true
			c.DownloadCertificates = true
		case "download_certificates", "download_zone_certificates":
			c.DownloadCertificates = true
		}
	}
	return c
}

func (r GroupRole) rank() int {
	switch r {
	case GroupAdmin:
		return 3
	case GroupEditor:
		return 2
	case GroupViewer:
		return 1
	}
	return 0
}

// AtLeast reports whether r grants at least all permissions of other.
func (r GroupRole) AtLeast(other GroupRole) bool { return r.rank() > 0 && r.rank() >= other.rank() }

func lowerGroup(a, b GroupRole) GroupRole {
	if a.rank() < b.rank() {
		return a
	}
	return b
}

func higherGroup(a, b GroupRole) GroupRole {
	if a.rank() >= b.rank() {
		return a
	}
	return b
}

func roleToGroupRole(r Role) GroupRole {
	switch r {
	case Administrator, ZoneAdmin:
		return GroupAdmin
	case Editor:
		return GroupEditor
	case Viewer:
		return GroupViewer
	default:
		return GroupNone
	}
}

func (r TenantRole) rank() int {
	switch r {
	case TenantAdmin:
		return 3
	case TenantEditor:
		return 2
	case TenantViewer:
		return 1
	}
	return 0
}

// AtLeast reports whether r is at least other within a Tenant.
func (r TenantRole) AtLeast(other TenantRole) bool { return r.rank() > 0 && r.rank() >= other.rank() }

// ZoneRole returns the base zone role inherited by a TenantRole on zones belonging to the tenant.
func (r TenantRole) ZoneRole() Role {
	switch r {
	case TenantAdmin:
		return ZoneAdmin
	case TenantEditor:
		return Editor
	case TenantViewer:
		return Viewer
	default:
		return ""
	}
}

// GroupRole returns the record-group role inherited by a TenantRole on groups belonging to the tenant.
func (r TenantRole) GroupRole() GroupRole {
	switch r {
	case TenantAdmin:
		return GroupAdmin
	case TenantEditor:
		return GroupEditor
	case TenantViewer:
		return GroupViewer
	default:
		return GroupNone
	}
}

// PermissionInput specifies a zone permission assignment to persist via SetZonePermission.
type PermissionInput struct {
	Role         Role
	ViewsMode    string
	Views        map[string]Role
	Capabilities *ZoneCapabilities
	RecordRules  []Rule
}

func validatePermissionInput(zone dns.Name, in PermissionInput) (Permission, error) {
	z := zone.Lower()
	if in.Role != None && in.Role != Viewer && in.Role != Editor && in.Role != ZoneAdmin {
		return Permission{}, field("role", ErrRole)
	}
	mode := in.ViewsMode
	if mode == "" {
		mode = ViewsModeAll
	}
	if mode != ViewsModeAll && mode != ViewsModeExplicit {
		return Permission{}, field("views_mode", ErrViewsMode)
	}
	if in.Role == None && mode != ViewsModeExplicit {
		return Permission{}, field("views_mode", ErrViewsMode)
	}
	var views map[string]Role
	if mode == ViewsModeAll {
		if len(in.Views) > 0 {
			return Permission{}, field("views", ErrViewsNotAllowed)
		}
	} else {
		if len(in.Views) == 0 || len(in.Views) > store.MaxViewsPerZone+1 {
			return Permission{}, field("views", ErrViewsRequired)
		}
		views = make(map[string]Role, len(in.Views))
		anyVisible := false
		for k, v := range in.Views {
			if k != DefaultViewKey && !store.ValidViewName(k) {
				return Permission{}, field("views", ErrViewName)
			}
			if v != None && v != Viewer && v != Editor {
				return Permission{}, field("views", ErrRole)
			}
			if v.AtLeast(Viewer) {
				anyVisible = true
			}
			views[k] = v
		}
		if in.Role == None && !anyVisible {
			return Permission{}, field("views", ErrViewsRequired)
		}
	}
	caps := DefaultZoneCapabilities(in.Role)
	if in.Capabilities != nil {
		switch in.Role {
		case None:
			if in.Capabilities.Any() {
				return Permission{}, field("capabilities", ErrCapabilitiesRole)
			}
			caps = ZoneCapabilities{}
		case Viewer:
			if in.Capabilities.hasNonViewerCap() {
				return Permission{}, field("capabilities", ErrCapabilitiesRole)
			}
			caps = ZoneCapabilities{DownloadCertificates: in.Capabilities.DownloadCertificates}
		default:
			caps = *in.Capabilities
			if caps.ManageCertificates {
				caps.DownloadCertificates = true
			}
		}
	}
	var cleanRules []Rule
	if len(in.RecordRules) > 0 {
		if len(in.RecordRules) > MaxRules {
			return Permission{}, field("record_rules", ErrTooManyRules)
		}
		cleanRules = make([]Rule, 0, len(in.RecordRules))
		for i, r := range in.RecordRules {
			canon, base, _, err := ParseRulePattern(r.Pattern)
			if err != nil {
				return Permission{}, &FieldError{Field: "record_rules", Err: ErrRulePattern, Index: i}
			}
			if !base.IsSubdomainOf(z) {
				return Permission{}, &FieldError{Field: "record_rules", Err: ErrRuleZone, Index: i}
			}
			if len(r.Types) == 0 || len(r.Types) > MaxRuleTypes {
				return Permission{}, &FieldError{Field: "record_rules", Err: ErrRuleTypes, Index: i}
			}
			types := make([]dns.Type, 0, len(r.Types))
			for _, t := range r.Types {
				if !ValidRuleType(t) {
					return Permission{}, &FieldError{Field: "record_rules", Err: ErrRuleTypes, Index: i}
				}
				if !slices.Contains(types, t) {
					types = append(types, t)
				}
			}
			cleanRules = append(cleanRules, Rule{Pattern: canon, Types: types})
		}
		if in.Capabilities == nil {
			caps.ManageTSIG = false
			caps.ManageGroupsBinding = false
		}
	}
	return Permission{
		Zone:         z,
		Role:         in.Role,
		ViewsMode:    mode,
		Views:        views,
		Capabilities: caps,
		RecordRules:  cleanRules,
	}, nil
}

func isSimpleLegacyPermission(p Permission) bool {
	return p.ViewsMode == ViewsModeAll &&
		(p.Role == Viewer || p.Role == Editor) &&
		p.Capabilities == DefaultZoneCapabilities(p.Role) &&
		len(p.RecordRules) == 0
}

func encodeRules(in []Rule) []tokenRuleData {
	if len(in) == 0 {
		return nil
	}
	out := make([]tokenRuleData, 0, len(in))
	for _, r := range in {
		types := make([]string, 0, len(r.Types))
		for _, t := range r.Types {
			ts := t.String()
			if !slices.Contains(types, ts) {
				types = append(types, ts)
			}
		}
		out = append(out, tokenRuleData{Pattern: r.Pattern, Types: types})
	}
	return out
}

func clonePermission(p Permission) Permission {
	out := p
	if p.Views != nil {
		out.Views = maps.Clone(p.Views)
	}
	if p.RecordRules != nil {
		out.RecordRules = make([]Rule, len(p.RecordRules))
		for i, r := range p.RecordRules {
			out.RecordRules[i] = Rule{Pattern: r.Pattern, Types: slices.Clone(r.Types)}
		}
	}
	return out
}

// checkUserPermAccess checks whether caller g may read or write permissions of targetName
// on a resource belonging to resourceTenantID (Global Admin or tenant_admin of resourceTenantID).
// Any restricted token (non-AllZones, explicit RecordGroups, Views, Capabilities, Rules, or ACMEOnly)
// is refused with ErrForbidden, consistent with AccountTenants (specs/022 RF-05/§2).
// When collection is false, a non-global-admin caller MUST be tenant_admin of a non-empty resourceTenantID
// (so tenant_admin can NEVER read or write permissions on global resources with empty tenant_id).
// When write is true, a session (or operator) is strictly required (D-0053).
func (m *Manager) checkUserPermAccess(g *grant, d *directory, targetName, resourceTenantID string, write, collection bool) (*account, error) {
	if g.session && g.account.MustChangePassword {
		return nil, ErrPasswordChange
	}
	if g.isRestrictedToken() {
		return nil, ErrForbidden
	}
	person := g.session || g.operator
	if g.isGlobalAdmin() {
		if write && !person {
			return nil, ErrForbidden
		}
		a := d.accounts[rules.Fold(targetName)]
		if a == nil {
			return nil, ErrNotFound
		}
		return a, nil
	}
	if !g.isAnyTenantAdmin() {
		return nil, ErrForbidden
	}
	if write && !person {
		return nil, ErrForbidden
	}
	a := d.accounts[rules.Fold(targetName)]
	if a == nil {
		return nil, ErrNotFound
	}
	if !collection {
		if resourceTenantID == "" || !g.isTenantAdmin(resourceTenantID) {
			return nil, ErrNotFound
		}
		if _, ok := a.tenants[resourceTenantID]; !ok {
			return nil, ErrNotFound
		}
		if write && a.Administrator {
			return nil, ErrNotFound
		}
		return a, nil
	}
	// Collection read (e.g. list permissions of a user): target must share at least one tenant administered by caller.
	for slug := range a.tenants {
		if g.isTenantAdmin(slug) {
			return a, nil
		}
	}
	return nil, ErrNotFound
}

// Permissions returns the zone permissions of an account in canonical zone order.
// Accessible to Global Admin, or to a tenant_admin scoped to zones of tenants they administer.
func (m *Manager) Permissions(ctx context.Context, c *Caller, name string) ([]Permission, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	a, err := m.checkUserPermAccess(g, d, name, "", false, true)
	if err != nil {
		return nil, err
	}
	global := g.isGlobalAdmin()
	out := make([]Permission, 0, len(a.permissions))
	for _, p := range a.permissions {
		if !global {
			zi, ok := m.store.ZoneInfo(store.ZoneKey(p.Zone))
			if !ok || zi.TenantID == "" || !g.isTenantAdmin(zi.TenantID) {
				continue
			}
			if _, member := a.tenants[zi.TenantID]; !member {
				continue
			}
		}
		out = append(out, clonePermission(p))
	}
	slices.SortFunc(out, func(a, b Permission) int { return a.Zone.Compare(b.Zone) })
	return out, nil
}

// Permission returns a single zone permission of an account, or ErrNotFound.
func (m *Manager) Permission(ctx context.Context, c *Caller, name string, zone dns.Name) (Permission, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return Permission{}, err
	}
	z := zone.Lower()
	var tenantID string
	if zi, ok := m.store.ZoneInfo(store.ZoneKey(z)); ok {
		tenantID = zi.TenantID
	} else if !g.isGlobalAdmin() {
		if _, err := m.checkUserPermAccess(g, d, name, "", false, false); err != nil {
			return Permission{}, err
		}
		return Permission{}, ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, tenantID, false, false)
	if err != nil {
		return Permission{}, err
	}
	p, ok := a.permissions[z]
	if !ok {
		return Permission{}, ErrNotFound
	}
	return clonePermission(p), nil
}

func permissionKey(name string, zone dns.Name) store.Key {
	return store.Key{Kind: store.KindPermission, Zone: zone.Lower(), Account: name}
}

// SetPermission gives an account the simple legacy role of editor or viewer in a zone.
func (m *Manager) SetPermission(ctx context.Context, c *Caller, name string, zone dns.Name, role Role, base store.Version) (Permission, error) {
	if role != Editor && role != Viewer {
		return Permission{}, field("role", ErrRole)
	}
	return m.SetZonePermission(ctx, c, name, zone, PermissionInput{Role: role, ViewsMode: ViewsModeAll}, base)
}

// SetZonePermission sets a legacy or granular F19 zone permission with fail-closed storage segregation (D-0034, D-0070).
// Simple all-views viewer/editor permissions with default capabilities and no record_rules are stored in KindPermission;
// any explicit views, zone_admin/none role, custom capabilities, or record_rules first revokes any existing KindPermission
// in a separate v2 batch so older nodes fail closed, and then persists KindScopedPermission.
func (m *Manager) SetZonePermission(ctx context.Context, c *Caller, name string, zone dns.Name, input PermissionInput, base store.Version) (Permission, error) {
	z := zone.Lower()
	parsed, err := validatePermissionInput(z, input)
	if err != nil {
		return Permission{}, err
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return Permission{}, err
	}
	zi, zoneExists := m.store.ZoneInfo(store.ZoneKey(z))
	if !zoneExists {
		if g.isGlobalAdmin() {
			if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
				return Permission{}, err
			}
			return Permission{}, field("zone", ErrNoZone)
		}
		if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
			return Permission{}, err
		}
		return Permission{}, ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, zi.TenantID, true, false)
	if err != nil {
		return Permission{}, err
	}

	// Optimistic concurrency check against whichever permission item currently represents (a.Name, z).
	legacyVer := a.legacyPermVer[z]
	scopedVer := a.scopedPermVer[z]
	currentVer := legacyVer
	currentKey := permissionKey(a.Name, z)
	if !scopedVer.IsZero() {
		currentVer = scopedVer
		currentKey = store.ScopedPermissionKey(z, a.Name)
	}
	if err := conflict(currentKey, base, currentVer); err != nil {
		return Permission{}, err
	}

	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		curZI, ok := m.store.ZoneInfo(store.ZoneKey(z))
		if !ok {
			if cg.isGlobalAdmin() {
				return store.ErrNoOwner
			}
			return ErrNotFound
		}
		_, err = m.checkUserPermAccess(cg, cd, a.Name, curZI.TenantID, true, false)
		return err
	}

	if isSimpleLegacyPermission(parsed) {
		data, err := json.Marshal(permissionData{Role: parsed.Role})
		if err != nil {
			return Permission{}, err
		}
		// If migrating from KindScopedPermission back to simple legacy KindPermission,
		// remove KindScopedPermission first (fail-closed gap) then write pure-v2 KindPermission.
		if !scopedVer.IsZero() {
			if _, err := m.store.Commit(ctx, store.Edit{
				Author:  c.author,
				Source:  c.source,
				Allowed: allowed,
				Items:   []store.EditItem{{Key: store.ScopedPermissionKey(z, a.Name), Base: scopedVer}},
			}); err != nil {
				return Permission{}, err
			}
		}
		result, err := m.store.Commit(ctx, store.Edit{
			Author:  c.author,
			Source:  c.source,
			Allowed: allowed,
			Items:   []store.EditItem{{Key: permissionKey(a.Name, z), Base: legacyVer, Value: store.Value{Data: data}}},
		})
		if errors.Is(err, store.ErrNoOwner) {
			return Permission{}, field("zone", ErrNoZone)
		}
		if err != nil {
			return Permission{}, err
		}
		parsed.Version = result.Version
		parsed.scoped = false
		return clonePermission(parsed), nil
	}

	// Granular / scoped permission:
	// Step 1 (fail-closed rolling upgrade D-0034, D-0070): if legacy KindPermission exists,
	// delete it FIRST in a pure-v2 batch so v0.15.0 peers immediately fail closed!
	if !legacyVer.IsZero() {
		if _, err := m.store.Commit(ctx, store.Edit{
			Author:  c.author,
			Source:  c.source,
			Allowed: allowed,
			Items:   []store.EditItem{{Key: permissionKey(a.Name, z), Base: legacyVer}},
		}); err != nil && !errors.Is(err, store.ErrNotExist) {
			return Permission{}, err
		}
	}

	// Step 2: persist KindScopedPermission in its own v3 batch.
	payload := scopedPermissionData{
		Role:         parsed.Role,
		ViewsMode:    parsed.ViewsMode,
		Views:        parsed.Views,
		Capabilities: encodeScopedCapabilities(parsed.Role, parsed.Capabilities),
		RecordRules:  encodeRules(parsed.RecordRules),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return Permission{}, err
	}
	result, err := m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items:   []store.EditItem{{Key: store.ScopedPermissionKey(z, a.Name), Base: scopedVer, Value: store.Value{Data: encoded}}},
	})
	if errors.Is(err, store.ErrNoOwner) {
		return Permission{}, field("zone", ErrNoZone)
	}
	if err != nil {
		return Permission{}, err
	}
	parsed.Version = result.Version
	parsed.scoped = true
	return clonePermission(parsed), nil
}

// DeletePermission removes an account's permission (legacy and/or scoped) in zone.
func (m *Manager) DeletePermission(ctx context.Context, c *Caller, name string, zone dns.Name, base store.Version) error {
	z := zone.Lower()
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	var tenantID string
	if zi, ok := m.store.ZoneInfo(store.ZoneKey(z)); ok {
		tenantID = zi.TenantID
	} else if !g.isGlobalAdmin() {
		if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
			return err
		}
		return ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, tenantID, true, false)
	if err != nil {
		return err
	}
	legacyVer := a.legacyPermVer[z]
	scopedVer := a.scopedPermVer[z]
	if legacyVer.IsZero() && scopedVer.IsZero() {
		return ErrNotFound
	}
	currentVer := legacyVer
	currentKey := permissionKey(a.Name, z)
	if !scopedVer.IsZero() {
		currentVer = scopedVer
		currentKey = store.ScopedPermissionKey(z, a.Name)
	}
	if err := conflict(currentKey, base, currentVer); err != nil {
		return err
	}

	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		var curTID string
		if curZI, ok := m.store.ZoneInfo(store.ZoneKey(z)); ok {
			curTID = curZI.TenantID
		} else if !cg.isGlobalAdmin() {
			return ErrNotFound
		}
		_, err = m.checkUserPermAccess(cg, cd, a.Name, curTID, true, false)
		return err
	}

	if !legacyVer.IsZero() {
		if _, err := m.store.Commit(ctx, store.Edit{
			Author:  c.author,
			Source:  c.source,
			Allowed: allowed,
			Items:   []store.EditItem{{Key: permissionKey(a.Name, z), Base: legacyVer}},
		}); err != nil && !errors.Is(err, store.ErrNotExist) {
			return err
		}
	}
	if !scopedVer.IsZero() {
		_, err = m.store.Commit(ctx, store.Edit{
			Author:  c.author,
			Source:  c.source,
			Allowed: allowed,
			Items:   []store.EditItem{{Key: store.ScopedPermissionKey(z, a.Name), Base: scopedVer}},
		})
		var changed *store.ConflictError
		if errors.Is(err, store.ErrNotExist) || (errors.As(err, &changed) && changed.Items[0].Current == nil) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// GroupPermissions returns the direct Record Group permissions of an account in group-name order.
func (m *Manager) GroupPermissions(ctx context.Context, c *Caller, name string) ([]GroupPermission, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	a, err := m.checkUserPermAccess(g, d, name, "", false, true)
	if err != nil {
		return nil, err
	}
	global := g.isGlobalAdmin()
	out := make([]GroupPermission, 0, len(a.groupPerms))
	for _, gp := range a.groupPerms {
		if !global {
			gi, ok := m.store.RecordGroup(gp.Group)
			if !ok || gi.TenantID == "" || !g.isTenantAdmin(gi.TenantID) {
				continue
			}
			if _, member := a.tenants[gi.TenantID]; !member {
				continue
			}
		}
		out = append(out, gp)
	}
	slices.SortFunc(out, func(a, b GroupPermission) int { return cmp.Compare(a.Group, b.Group) })
	return out, nil
}

// GroupPermission returns a single Record Group permission of an account, or ErrNotFound.
func (m *Manager) GroupPermission(ctx context.Context, c *Caller, name, group string) (GroupPermission, error) {
	if !dns.ValidRecordGroupName(group) {
		return GroupPermission{}, ErrNotFound
	}
	g, d, err := c.resolve(ctx)
	if err != nil {
		return GroupPermission{}, err
	}
	var tenantID string
	if gi, ok := m.store.RecordGroup(group); ok {
		tenantID = gi.TenantID
	} else if !g.isGlobalAdmin() {
		if _, err := m.checkUserPermAccess(g, d, name, "", false, false); err != nil {
			return GroupPermission{}, err
		}
		return GroupPermission{}, ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, tenantID, false, false)
	if err != nil {
		return GroupPermission{}, err
	}
	gp, ok := a.groupPerms[group]
	if !ok {
		return GroupPermission{}, ErrNotFound
	}
	return gp, nil
}

// SetGroupPermission grants an account viewer, editor, or group_admin on a Record Group.
func (m *Manager) SetGroupPermission(ctx context.Context, c *Caller, name, group string, role GroupRole, base store.Version) (GroupPermission, error) {
	if role != GroupViewer && role != GroupEditor && role != GroupAdmin {
		return GroupPermission{}, field("role", ErrRole)
	}
	if !dns.ValidRecordGroupName(group) {
		return GroupPermission{}, field("group", ErrGroupName)
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return GroupPermission{}, err
	}
	gi, groupExists := m.store.RecordGroup(group)
	if !groupExists {
		if g.isGlobalAdmin() {
			if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
				return GroupPermission{}, err
			}
			return GroupPermission{}, field("group", ErrNoGroup)
		}
		if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
			return GroupPermission{}, err
		}
		return GroupPermission{}, ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, gi.TenantID, true, false)
	if err != nil {
		return GroupPermission{}, err
	}
	data, err := json.Marshal(groupPermissionData{Role: role})
	if err != nil {
		return GroupPermission{}, err
	}
	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		curGI, ok := m.store.RecordGroup(group)
		if !ok {
			if cg.isGlobalAdmin() {
				return store.ErrNoOwner
			}
			return ErrNotFound
		}
		_, err = m.checkUserPermAccess(cg, cd, a.Name, curGI.TenantID, true, false)
		return err
	}
	result, err := m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items: []store.EditItem{{
			Key:   store.GroupPermissionKey(a.Name, group),
			Base:  base,
			Value: store.Value{Data: data},
		}},
	})
	if errors.Is(err, store.ErrNoOwner) {
		return GroupPermission{}, field("group", ErrNoGroup)
	}
	if err != nil {
		return GroupPermission{}, err
	}
	return GroupPermission{Group: group, Role: role, Version: result.Version}, nil
}

// DeleteGroupPermission removes an account's direct Record Group permission.
func (m *Manager) DeleteGroupPermission(ctx context.Context, c *Caller, name, group string, base store.Version) error {
	if !dns.ValidRecordGroupName(group) {
		return ErrNotFound
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	var tenantID string
	if gi, ok := m.store.RecordGroup(group); ok {
		tenantID = gi.TenantID
	} else if !g.isGlobalAdmin() {
		if _, err := m.checkUserPermAccess(g, d, name, "", true, false); err != nil {
			return err
		}
		return ErrNotFound
	}
	a, err := m.checkUserPermAccess(g, d, name, tenantID, true, false)
	if err != nil {
		return err
	}
	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		var curTID string
		if curGI, ok := m.store.RecordGroup(group); ok {
			curTID = curGI.TenantID
		} else if !cg.isGlobalAdmin() {
			return ErrNotFound
		}
		_, err = m.checkUserPermAccess(cg, cd, a.Name, curTID, true, false)
		return err
	}
	_, err = m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items:   []store.EditItem{{Key: store.GroupPermissionKey(a.Name, group), Base: base}},
	})
	var changed *store.ConflictError
	if errors.Is(err, store.ErrNotExist) || (errors.As(err, &changed) && changed.Items[0].Current == nil) {
		return ErrNotFound
	}
	return err
}

// TenantInput holds the fields for CreateTenant or UpdateTenant.
type TenantInput struct {
	Slug                string
	Name                string
	Description         string
	Quotas              TenantQuotas
	AllowedZoneSuffixes []string
}

func validateTenantInput(in TenantInput, requireSlug bool) (TenantInput, error) {
	out := in
	if requireSlug && !store.ValidTenantSlug(in.Slug) {
		return TenantInput{}, field("slug", ErrTenantSlug)
	}
	if err := checkVisibleText(in.Name, 1, MaxTenantNameLen, ErrTenantName); err != nil {
		return TenantInput{}, field("name", err)
	}
	if len(in.Description) > MaxTenantDescriptionLen || !utf8.ValidString(in.Description) ||
		strings.IndexFunc(in.Description, unicode.IsControl) >= 0 {
		return TenantInput{}, field("description", ErrTenantDescription)
	}
	if in.Quotas.MaxZones < 0 || in.Quotas.MaxZones > MaxTenantQuotaValue {
		return TenantInput{}, field("quotas", ErrQuota)
	}
	if in.Quotas.MaxRRsets < 0 || in.Quotas.MaxRRsets > MaxTenantQuotaValue {
		return TenantInput{}, field("quotas", ErrQuota)
	}
	if in.Quotas.MaxRecordGroups < 0 || in.Quotas.MaxRecordGroups > MaxTenantQuotaValue {
		return TenantInput{}, field("quotas", ErrQuota)
	}
	if in.Quotas.MaxViewsPerZone < 0 || in.Quotas.MaxViewsPerZone > store.MaxViewsPerZone {
		return TenantInput{}, field("quotas", ErrQuota)
	}
	if in.Quotas.MaxZoneCertificates < 0 || in.Quotas.MaxZoneCertificates > MaxTenantQuotaValue {
		return TenantInput{}, field("quotas", ErrQuota)
	}
	if len(in.AllowedZoneSuffixes) > MaxTenantAllowedSuffixes {
		return TenantInput{}, field("allowed_zone_suffixes", ErrTooManySuffixes)
	}
	suffixes := make([]string, 0, len(in.AllowedZoneSuffixes))
	for i, raw := range in.AllowedZoneSuffixes {
		n, err := dns.ParseName(raw)
		if err != nil || n.IsRoot() || len(raw) > maxRulePatternLen {
			return TenantInput{}, &FieldError{Field: "allowed_zone_suffixes", Err: ErrZoneSuffix, Index: i}
		}
		clean := strings.TrimSuffix(n.Lower().String(), ".")
		if !slices.Contains(suffixes, clean) {
			suffixes = append(suffixes, clean)
		}
	}
	out.AllowedZoneSuffixes = suffixes
	return out, nil
}

func checkVisibleText(text string, minRunes, maxRunes int, reason error) error {
	if strings.TrimSpace(text) == "" || !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return reason
	}
	n := 0
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return reason
		}
		n++
	}
	if n < minRunes || n > maxRunes {
		return reason
	}
	return nil
}

func cloneTenant(t *tenant) Tenant {
	out := t.Tenant
	out.AllowedZoneSuffixes = slices.Clone(t.AllowedZoneSuffixes)
	if out.AllowedZoneSuffixes == nil {
		out.AllowedZoneSuffixes = []string{}
	}
	return out
}

// Tenants returns all tenants visible to the caller (all tenants for Global Admin; only own memberships for others).
func (m *Manager) Tenants(ctx context.Context, c *Caller) ([]Tenant, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	if g.session && g.account.MustChangePassword {
		return nil, ErrPasswordChange
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return nil, ErrForbidden
	}
	global := g.isGlobalAdmin()
	out := make([]Tenant, 0, len(d.tenants))
	for _, t := range d.tenants {
		if !global {
			if _, member := g.account.tenants[t.Slug]; !member {
				continue
			}
		}
		out = append(out, cloneTenant(t))
	}
	slices.SortFunc(out, func(a, b Tenant) int { return cmp.Compare(a.Slug, b.Slug) })
	return out, nil
}

// Tenant returns one tenant if the caller is Global Admin or a member of that tenant, else ErrNotFound.
func (m *Manager) Tenant(ctx context.Context, c *Caller, slug string) (Tenant, int, error) {
	if !store.ValidTenantSlug(slug) {
		return Tenant{}, 0, ErrNotFound
	}
	g, d, err := c.resolve(ctx)
	if err != nil {
		return Tenant{}, 0, err
	}
	if g.session && g.account.MustChangePassword {
		return Tenant{}, 0, ErrPasswordChange
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return Tenant{}, 0, ErrForbidden
	}
	t := d.tenants[slug]
	if t == nil {
		return Tenant{}, 0, ErrNotFound
	}
	if !g.isGlobalAdmin() {
		if _, member := g.account.tenants[slug]; !member {
			return Tenant{}, 0, ErrNotFound
		}
	}
	return cloneTenant(t), len(t.members), nil
}

// TenantMemberCount returns the member count of slug in the current directory (0 if unknown).
func (m *Manager) TenantMemberCount(ctx context.Context, slug string) (int, error) {
	d, err := m.reader.get(ctx)
	if err != nil {
		return 0, err
	}
	t := d.tenants[slug]
	if t == nil {
		return 0, nil
	}
	return len(t.members), nil
}

// CreateTenant creates a new Tenant (Global Admin + session only).
func (m *Manager) CreateTenant(ctx context.Context, c *Caller, in TenantInput) (Tenant, error) {
	clean, err := validateTenantInput(in, true)
	if err != nil {
		return Tenant{}, err
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	d, err := m.administer(ctx, c, ManageTenants)
	if err != nil {
		return Tenant{}, err
	}
	if d.tenants[clean.Slug] != nil {
		return Tenant{}, field("slug", ErrExists)
	}
	now := m.now().UTC().Truncate(time.Millisecond)
	data, err := json.Marshal(tenantData{
		Name:                clean.Name,
		Description:         clean.Description,
		Quotas:              clean.Quotas,
		AllowedZoneSuffixes: clean.AllowedZoneSuffixes,
		CreatedAt:           now,
	})
	if err != nil {
		return Tenant{}, err
	}
	result, err := m.store.Commit(ctx, c.Edit(store.EditItem{
		Key:   store.TenantKey(clean.Slug),
		Value: store.Value{Data: data},
	}))
	if err != nil {
		return Tenant{}, err
	}
	return Tenant{
		Slug:                clean.Slug,
		Name:                clean.Name,
		Description:         clean.Description,
		Quotas:              clean.Quotas,
		AllowedZoneSuffixes: clean.AllowedZoneSuffixes,
		Created:             now,
		Version:             result.Version,
	}, nil
}

// UpdateTenant updates an existing Tenant's metadata, quotas, and allowed_zone_suffixes (Global Admin + session only).
func (m *Manager) UpdateTenant(ctx context.Context, c *Caller, slug string, base store.Version, in TenantInput) (Tenant, error) {
	if !store.ValidTenantSlug(slug) {
		return Tenant{}, ErrNotFound
	}
	clean, err := validateTenantInput(in, false)
	if err != nil {
		return Tenant{}, err
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	d, err := m.administer(ctx, c, ManageTenants)
	if err != nil {
		return Tenant{}, err
	}
	cur := d.tenants[slug]
	if cur == nil {
		return Tenant{}, ErrNotFound
	}
	if err := conflict(store.TenantKey(slug), base, cur.Version); err != nil {
		return Tenant{}, err
	}
	encoded, err := encode(cur.data, tenantData{
		Name:                clean.Name,
		Description:         clean.Description,
		Quotas:              clean.Quotas,
		AllowedZoneSuffixes: clean.AllowedZoneSuffixes,
		CreatedAt:           cur.Created,
	})
	if err != nil {
		return Tenant{}, err
	}
	result, err := m.store.Commit(ctx, c.Edit(store.EditItem{
		Key:   store.TenantKey(slug),
		Base:  base,
		Value: store.Value{Data: encoded},
	}))
	if err != nil {
		return Tenant{}, err
	}
	return Tenant{
		Slug:                slug,
		Name:                clean.Name,
		Description:         clean.Description,
		Quotas:              clean.Quotas,
		AllowedZoneSuffixes: clean.AllowedZoneSuffixes,
		Created:             cur.Created,
		Version:             result.Version,
	}, nil
}

// DeleteTenant deletes a Tenant (Global Admin + session only).
// Always refuses with ErrTenantInUse if any zone or record group is still assigned to the tenant.
// If members remain, refuses with ErrTenantInUse unless force is true (in which case members are detached).
func (m *Manager) DeleteTenant(ctx context.Context, c *Caller, slug string, base store.Version, force bool) error {
	if !store.ValidTenantSlug(slug) {
		return ErrNotFound
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	d, err := m.administer(ctx, c, ManageTenants)
	if err != nil {
		return err
	}
	cur := d.tenants[slug]
	if cur == nil {
		return ErrNotFound
	}
	if err := conflict(store.TenantKey(slug), base, cur.Version); err != nil {
		return err
	}
	zones, _, groups := m.store.TenantResourceCounts(slug)
	if zones > 0 || groups > 0 {
		return ErrTenantInUse
	}
	if len(cur.members) > 0 && !force {
		return ErrTenantInUse
	}

	// Build member deletions sorted for determinism.
	memberList := slices.SortedFunc(maps.Values(cur.members), func(a, b TenantMember) int {
		return cmp.Compare(a.Account, b.Account)
	})
	allowed := func(ctx context.Context) error {
		if err := c.Check(ctx, Request{Action: ManageTenants}); err != nil {
			return err
		}
		zs, _, gs := m.store.TenantResourceCounts(slug)
		if zs > 0 || gs > 0 {
			return ErrTenantInUse
		}
		return nil
	}
	if len(memberList)+1 <= store.MaxBatchItems {
		items := make([]store.EditItem, 0, len(memberList)+1)
		for _, mem := range memberList {
			items = append(items, store.EditItem{Key: store.TenantMemberKey(mem.Account, slug), Base: mem.Version})
		}
		items = append(items, store.EditItem{Key: store.TenantKey(slug), Base: base})
		_, err = m.store.Commit(ctx, store.Edit{Author: c.author, Source: c.source, Allowed: allowed, Items: items})
		return err
	}
	for len(memberList) > 0 {
		n := min(len(memberList), store.MaxBatchItems)
		chunk := make([]store.EditItem, n)
		for i := range n {
			chunk[i] = store.EditItem{Key: store.TenantMemberKey(memberList[i].Account, slug), Base: memberList[i].Version}
		}
		if _, err := m.store.Commit(ctx, store.Edit{Author: c.author, Source: c.source, Allowed: allowed, Items: chunk}); err != nil {
			return err
		}
		memberList = memberList[n:]
	}
	_, err = m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items:   []store.EditItem{{Key: store.TenantKey(slug), Base: base}},
	})
	return err
}

func (m *Manager) checkTenantMemberAccess(g *grant, d *directory, slug string, write bool) (*tenant, error) {
	if g.session && g.account.MustChangePassword {
		return nil, ErrPasswordChange
	}
	if g.isRestrictedToken() {
		return nil, ErrForbidden
	}
	person := g.session || g.operator
	if g.isGlobalAdmin() {
		if write && !person {
			return nil, ErrForbidden
		}
		t := d.tenants[slug]
		if t == nil {
			return nil, ErrNotFound
		}
		return t, nil
	}
	if !g.isAnyTenantAdmin() {
		return nil, ErrForbidden
	}
	if write && !person {
		return nil, ErrForbidden
	}
	t := d.tenants[slug]
	if t == nil || !g.isTenantAdmin(slug) {
		return nil, ErrNotFound
	}
	return t, nil
}

// TenantMembers lists members of a tenant in account-name order (Global Admin or tenant_admin of slug).
func (m *Manager) TenantMembers(ctx context.Context, c *Caller, slug string) ([]TenantMember, error) {
	if !store.ValidTenantSlug(slug) {
		return nil, ErrNotFound
	}
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	t, err := m.checkTenantMemberAccess(g, d, slug, false)
	if err != nil {
		return nil, err
	}
	global := g.isGlobalAdmin()
	out := make([]TenantMember, 0, len(t.members))
	for _, mem := range t.members {
		if !global {
			if a := d.accounts[mem.Account]; a == nil || a.Administrator {
				continue
			}
		}
		out = append(out, mem)
	}
	slices.SortFunc(out, func(a, b TenantMember) int { return cmp.Compare(a.Account, b.Account) })
	return out, nil
}

// TenantMember returns one member of a tenant, or ErrNotFound.
func (m *Manager) TenantMember(ctx context.Context, c *Caller, slug, accountName string) (TenantMember, error) {
	if !store.ValidTenantSlug(slug) {
		return TenantMember{}, ErrNotFound
	}
	g, d, err := c.resolve(ctx)
	if err != nil {
		return TenantMember{}, err
	}
	t, err := m.checkTenantMemberAccess(g, d, slug, false)
	if err != nil {
		return TenantMember{}, err
	}
	folded := rules.Fold(accountName)
	mem, ok := t.members[folded]
	if !ok {
		return TenantMember{}, ErrNotFound
	}
	if !g.isGlobalAdmin() {
		if a := d.accounts[folded]; a == nil || a.Administrator {
			return TenantMember{}, ErrNotFound
		}
	}
	return mem, nil
}

// SetTenantMember adds or updates an account's membership in a tenant.
// Only Global Admin (session) can add new accounts to a tenant; a tenant_admin (session) may only
// update the role of non-administrator accounts that are already members of the tenant (specs/022 §2, D-0070),
// returning ErrNotFound indistinguishably for unknown accounts, non-members, and Global Administrators.
func (m *Manager) SetTenantMember(ctx context.Context, c *Caller, slug, accountName string, role TenantRole, base store.Version) (TenantMember, error) {
	if !store.ValidTenantSlug(slug) {
		return TenantMember{}, ErrNotFound
	}
	if role != TenantViewer && role != TenantEditor && role != TenantAdmin {
		return TenantMember{}, field("role", ErrRole)
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return TenantMember{}, err
	}
	t, err := m.checkTenantMemberAccess(g, d, slug, true)
	if err != nil {
		return TenantMember{}, err
	}
	folded := rules.Fold(accountName)
	target := d.accounts[folded]
	if target == nil {
		return TenantMember{}, ErrNotFound
	}
	if !g.isGlobalAdmin() {
		if _, isMember := t.members[folded]; !isMember || target.Administrator {
			return TenantMember{}, ErrNotFound
		}
	}
	data, err := json.Marshal(tenantMemberData{Role: role})
	if err != nil {
		return TenantMember{}, err
	}
	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		ct, err := m.checkTenantMemberAccess(cg, cd, slug, true)
		if err != nil {
			return err
		}
		curTarget := cd.accounts[target.Name]
		if curTarget == nil {
			return ErrNotFound
		}
		if !cg.isGlobalAdmin() {
			if _, isMember := ct.members[target.Name]; !isMember || curTarget.Administrator {
				return ErrNotFound
			}
		}
		return nil
	}
	result, err := m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items: []store.EditItem{{
			Key:   store.TenantMemberKey(target.Name, slug),
			Base:  base,
			Value: store.Value{Data: data},
		}},
	})
	if errors.Is(err, store.ErrNoOwner) {
		return TenantMember{}, ErrNotFound
	}
	if err != nil {
		return TenantMember{}, err
	}
	return TenantMember{Tenant: slug, Account: target.Name, Role: role, Version: result.Version}, nil
}

// DeleteTenantMember removes an account from a tenant (Global Admin or tenant_admin of slug, session only).
func (m *Manager) DeleteTenantMember(ctx context.Context, c *Caller, slug, accountName string, base store.Version) error {
	if !store.ValidTenantSlug(slug) {
		return ErrNotFound
	}
	m.writes.Lock()
	defer m.writes.Unlock()

	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	t, err := m.checkTenantMemberAccess(g, d, slug, true)
	if err != nil {
		return err
	}
	folded := rules.Fold(accountName)
	if _, ok := t.members[folded]; !ok {
		return ErrNotFound
	}
	if !g.isGlobalAdmin() {
		if target := d.accounts[folded]; target == nil || target.Administrator {
			return ErrNotFound
		}
	}
	allowed := func(ctx context.Context) error {
		cg, cd, err := c.resolve(ctx)
		if err != nil {
			return err
		}
		ct, err := m.checkTenantMemberAccess(cg, cd, slug, true)
		if err != nil {
			return err
		}
		if _, ok := ct.members[folded]; !ok {
			return ErrNotFound
		}
		if !cg.isGlobalAdmin() {
			if curTarget := cd.accounts[folded]; curTarget == nil || curTarget.Administrator {
				return ErrNotFound
			}
		}
		return nil
	}
	_, err = m.store.Commit(ctx, store.Edit{
		Author:  c.author,
		Source:  c.source,
		Allowed: allowed,
		Items:   []store.EditItem{{Key: store.TenantMemberKey(folded, slug), Base: base}},
	})
	var changed *store.ConflictError
	if errors.Is(err, store.ErrNotExist) || (errors.As(err, &changed) && changed.Items[0].Current == nil) {
		return ErrNotFound
	}
	return err
}

// TenantExists reports whether a tenant with slug exists in the current directory.
func (m *Manager) TenantExists(ctx context.Context, slug string) (bool, error) {
	if !store.ValidTenantSlug(slug) {
		return false, nil
	}
	d, err := m.reader.get(ctx)
	if err != nil {
		return false, err
	}
	return d.tenants[slug] != nil, nil
}

// isRestrictedToken reports whether g is a token carrying any scope restriction
// (ACMEOnly, granular Rules, Views, Capabilities, non-AllZones, or explicit RecordGroups).
func (g *grant) isRestrictedToken() bool {
	if g.session || g.operator {
		return false
	}
	return g.scope.ACMEOnly ||
		len(g.scope.Rules) > 0 ||
		len(g.scope.Views) > 0 ||
		len(g.scope.Capabilities) > 0 ||
		len(g.scope.Certificates) > 0 ||
		!g.scope.AllZones ||
		g.scope.RecordGroups != nil
}

// AccountTenants returns the tenant memberships of account name visible to caller c, sorted by slug.
// Global Administrators (ManageServer) receive all existing tenants of the target account.
// A tenant_admin (without ManageServer) receives exclusively the tenants they administer in which the
// non-administrator target account is a member, returning ErrNotFound indistinguishably for unknown
// accounts, Global Administrators, or accounts outside their administered tenants (zero oracle).
// Any restricted token (ACMEOnly, granular Rules, Views, Capabilities, non-AllZones, explicit
// RecordGroups, or without ManageServer / tenant_admin privilege) receives ErrForbidden.
func (m *Manager) AccountTenants(ctx context.Context, c *Caller, name string) ([]MeTenant, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	if g.session && g.account.MustChangePassword {
		return nil, ErrPasswordChange
	}
	if g.isRestrictedToken() {
		return nil, ErrForbidden
	}
	if g.isGlobalAdmin() {
		a := d.accounts[rules.Fold(name)]
		if a == nil {
			return nil, ErrNotFound
		}
		out := make([]MeTenant, 0, len(a.tenants))
		for slug, tm := range a.tenants {
			if t := d.tenants[slug]; t != nil {
				out = append(out, MeTenant{Slug: t.Slug, Name: t.Name, Role: tm.Role})
			}
		}
		slices.SortFunc(out, func(a, b MeTenant) int { return cmp.Compare(a.Slug, b.Slug) })
		return out, nil
	}
	if !g.isAnyTenantAdmin() {
		return nil, ErrForbidden
	}
	a := d.accounts[rules.Fold(name)]
	if a == nil || a.Administrator {
		return nil, ErrNotFound
	}
	out := make([]MeTenant, 0, len(a.tenants))
	for slug, tm := range a.tenants {
		if !g.isTenantAdmin(slug) {
			continue
		}
		t := d.tenants[slug]
		out = append(out, MeTenant{Slug: t.Slug, Name: t.Name, Role: tm.Role})
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	slices.SortFunc(out, func(a, b MeTenant) int { return cmp.Compare(a.Slug, b.Slug) })
	return out, nil
}

// CheckTenantZoneCreate validates authorization, tenant existence, allowed_zone_suffixes,
// MaxZones, and MaxRRsets when creating zones in tenantSlug (specs/022 §2, D-0070).
func (c *Caller) CheckTenantZoneCreate(ctx context.Context, tenantSlug string, zones []dns.Name, addRRsets int) error {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 {
		return ErrForbidden
	}
	if g.isGlobalAdmin() {
		if tenantSlug != "" && d.tenants[tenantSlug] == nil {
			return field("tenant_id", ErrNoTenant)
		}
		return nil
	}
	if tenantSlug == "" || !g.isTenantAdmin(tenantSlug) {
		return ErrForbidden
	}
	t := d.tenants[tenantSlug]
	if t == nil {
		return ErrForbidden
	}
	if t.invalidSuffixes {
		return ErrZoneSuffixForbidden
	}
	for _, z := range zones {
		if !g.scope.hasZone(z) {
			return ErrForbidden
		}
		if !zoneMatchesSuffixes(z, t.AllowedZoneSuffixes) {
			return ErrZoneSuffixForbidden
		}
	}
	if g.store != nil {
		curZones, curRRsets, _ := g.store.TenantResourceCounts(tenantSlug)
		if t.Quotas.MaxZones > 0 && curZones+len(zones) > t.Quotas.MaxZones {
			return ErrQuotaExceeded
		}
		if t.Quotas.MaxRRsets > 0 && addRRsets > 0 && curRRsets+addRRsets > t.Quotas.MaxRRsets {
			return ErrQuotaExceeded
		}
	}
	return nil
}

// CheckTenantGroupCreate validates authorization, tenant existence, and MaxRecordGroups
// when creating a Record Group in tenantSlug (specs/022 §2, D-0070).
func (c *Caller) CheckTenantGroupCreate(ctx context.Context, tenantSlug, groupName string) error {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return ErrForbidden
	}
	if g.isGlobalAdmin() {
		if !g.session && !g.operator {
			if groupName != "" && !g.scope.hasGroup(groupName) {
				return ErrForbidden
			}
			if groupName == "" && !g.scope.AllRecordGroups && g.scope.RecordGroups != nil && len(g.scope.RecordGroups) == 0 {
				return ErrForbidden
			}
		}
		if tenantSlug != "" && d.tenants[tenantSlug] == nil {
			return field("tenant_id", ErrNoTenant)
		}
		return nil
	}
	if tenantSlug == "" || !g.isTenantAdmin(tenantSlug) || g.isRestrictedToken() {
		return ErrForbidden
	}
	t := d.tenants[tenantSlug]
	if t == nil {
		return ErrForbidden
	}
	if g.store != nil && t.Quotas.MaxRecordGroups > 0 {
		_, _, curGroups := g.store.TenantResourceCounts(tenantSlug)
		if curGroups+1 > t.Quotas.MaxRecordGroups {
			return ErrQuotaExceeded
		}
	}
	return nil
}

// CheckTenantViewCreate validates MaxViewsPerZone when creating a new named view in zone.
func (c *Caller) CheckTenantViewCreate(ctx context.Context, zone dns.Name, currentViews int) error {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if g.isGlobalAdmin() || g.store == nil {
		return nil
	}
	zi, ok := g.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	if !ok || zi.TenantID == "" {
		return nil
	}
	t := d.tenants[zi.TenantID]
	if t == nil || t.Quotas.MaxViewsPerZone <= 0 {
		return nil
	}
	if currentViews+1 > t.Quotas.MaxViewsPerZone {
		return ErrQuotaExceeded
	}
	return nil
}

// CheckTenantRRsetQuota validates MaxRRsets when adding netAdded (>0) new RRsets to a resource in tenantSlug.
func (c *Caller) CheckTenantRRsetQuota(ctx context.Context, tenantSlug string, netAdded int) error {
	if tenantSlug == "" || netAdded <= 0 {
		return nil
	}
	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if g.isGlobalAdmin() || g.store == nil {
		return nil
	}
	t := d.tenants[tenantSlug]
	if t == nil || t.Quotas.MaxRRsets <= 0 {
		return nil
	}
	_, curRRsets, _ := g.store.TenantResourceCounts(tenantSlug)
	if curRRsets+netAdded > t.Quotas.MaxRRsets {
		return ErrQuotaExceeded
	}
	return nil
}

// CheckTenantZoneCertificateQuota validates MaxZoneCertificates when creating or activating
// a certificate in zone, given the tenant's current active certificate count (specs/022 §2, specs/025 §8.B).
func (c *Caller) CheckTenantZoneCertificateQuota(ctx context.Context, zone dns.Name, currentTenantCerts int) error {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if currentTenantCerts < 0 {
		return field("quotas", ErrQuota)
	}
	if g.isGlobalAdmin() || g.store == nil {
		return nil
	}
	zi, ok := g.store.ZoneInfo(store.ZoneKey(zone.Lower()))
	if !ok || zi.TenantID == "" {
		return nil
	}
	t := d.tenants[zi.TenantID]
	if t == nil || t.Quotas.MaxZoneCertificates <= 0 {
		return nil
	}
	if currentTenantCerts >= t.Quotas.MaxZoneCertificates {
		return ErrQuotaExceeded
	}
	return nil
}

func zoneMatchesSuffixes(zone dns.Name, suffixes []string) bool {
	if len(suffixes) == 0 {
		return true
	}
	z := zone.Lower()
	for _, s := range suffixes {
		n, err := dns.ParseName(s)
		if err != nil || n.IsRoot() {
			continue
		}
		if z.IsSubdomainOf(n.Lower()) {
			return true
		}
	}
	return false
}
