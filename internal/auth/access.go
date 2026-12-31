package auth

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// MaxRules is the maximum number of granular access rules on a token, TSIG key, or account permission (F11/F19).
	MaxRules = 64
	// MaxRuleTypes is the maximum number of DNS record types allowed in a single granular rule.
	MaxRuleTypes = 64
	// MaxTokenCertificates is the maximum number of explicit certificate IDs/FQDNs in Scope.Certificates (F23).
	MaxTokenCertificates = 256
	// maxRulePatternLen matches maxNameText (RFC 1035 escaped form of a 255-byte DNS name).
	maxRulePatternLen = 1010

	// DefaultViewKey represents the default view ("") inside views_mode="explicit" permission maps and token scopes (specs/022).
	DefaultViewKey = "@default"
	// ViewsModeAll applies the zone role to @default and every named view (legacy compatible mode).
	ViewsModeAll = "all"
	// ViewsModeExplicit grants access only to views listed in Views (absent views are fail-closed none).
	ViewsModeExplicit = "explicit"
)

// Rule restricts a token, TSIG key, or account zone permission to records matching Pattern and Types (F11/F19).
// Pattern is an exact complete DNS name (e.g. "home.example.com") or a wildcard ("*.dyn.example.com").
// Types must be non-empty; evaluation is fail-closed.
type Rule struct {
	Pattern string
	Types   []dns.Type
}

// ParseRulePattern validates and canonicalizes a granular rule pattern into lowercase without a
// trailing dot, returning the canonical pattern, its base DNS domain name, and whether it is a wildcard.
func ParseRulePattern(raw string) (canonical string, base dns.Name, wildcard bool, err error) {
	if raw == "" || len(raw) > maxRulePatternLen || strings.TrimSpace(raw) != raw {
		return "", dns.Name{}, false, ErrRulePattern
	}
	target := raw
	if rest, isWild := strings.CutPrefix(raw, "*."); isWild {
		wildcard = true
		target = rest
	} else if strings.HasPrefix(raw, "*") {
		return "", dns.Name{}, false, ErrRulePattern
	}
	n, perr := dns.ParseName(target)
	if perr != nil || n.IsRoot() {
		return "", dns.Name{}, false, ErrRulePattern
	}
	low := n.Lower()
	if hasWildcardLabel(low) {
		return "", dns.Name{}, false, ErrRulePattern
	}
	clean := strings.TrimSuffix(low.String(), ".")
	if wildcard {
		return "*." + clean, low, true, nil
	}
	return clean, low, false, nil
}

func hasWildcardLabel(n dns.Name) bool {
	for wire := n.AppendWire(nil); len(wire) > 1; {
		l := int(wire[0])
		if l == 1 && wire[1] == '*' {
			return true
		}
		wire = wire[1+l:]
	}
	return false
}

// ValidRuleType reports whether t is a concrete DNS RRtype usable in a granular rule (excluding
// zero, OPT, and RFC 1035/2136 meta/query types 128..255 such as ANY, AXFR, IXFR, TSIG).
func ValidRuleType(t dns.Type) bool {
	return t != 0 && t != dns.TypeOPT && (t < 128 || t > 255)
}

func matchesAnyRule(rules []Rule, name dns.Name, typ dns.Type) bool {
	if !ValidRuleType(typ) || name.IsRoot() {
		return false
	}
	target := name.Lower()
	for _, rule := range rules {
		if len(rule.Types) == 0 || !slices.Contains(rule.Types, typ) {
			continue
		}
		_, base, wildcard, err := ParseRulePattern(rule.Pattern)
		if err != nil {
			continue
		}
		if wildcard {
			if target.IsSubdomainOf(base) && !target.Equal(base) {
				return true
			}
			continue
		}
		if target.Equal(base) {
			return true
		}
	}
	return false
}

// Role is what an account may do in a zone, or the most that a token may do.
type Role string

// Roles (D-0021, amended by D-0070). An administrator has that role globally in every zone.
const (
	Administrator Role = "administrator"
	ZoneAdmin     Role = "zone_admin"
	Editor        Role = "editor"
	Viewer        Role = "viewer"
	None          Role = "none"
)

// rank orders the roles. None and anything unknown have no access at all.
func (r Role) rank() int {
	switch r {
	case Administrator:
		return 4
	case ZoneAdmin:
		return 3
	case Editor:
		return 2
	case Viewer:
		return 1
	}
	return 0
}

// AtLeast reports whether the role does all that the other one does.
func (r Role) AtLeast(other Role) bool { return r.rank() > 0 && r.rank() >= other.rank() }

// lower returns the role that does less.
func lower(a, b Role) Role {
	if a.rank() < b.rank() {
		return a
	}
	return b
}

// higher returns the role that does more.
func higher(a, b Role) Role {
	if a.rank() >= b.rank() {
		return a
	}
	return b
}

// Scope limits a token or a TSIG key to less than what its account may do. The zero value gives
// access to nothing.
type Scope struct {
	Role Role
	// AllZones means every zone of the account, also the ones that it gets later. Otherwise, Zones has them.
	AllZones bool
	Zones    []dns.Name
	// Views optionally restricts token access to specific views per zone (including "@default", specs/022).
	Views map[dns.Name][]string
	// AllRecordGroups grants access to every record group accessible to the account.
	AllRecordGroups bool
	// RecordGroups restricts access to specific record groups. A nil slice with AllZones==true and
	// AllRecordGroups==false preserves legacy pre-F19 all-zones token compatibility; a non-nil empty
	// slice explicitly denies all record groups.
	RecordGroups []string
	// Capabilities optionally limits a token to an explicit opt-in subset of zone capabilities (specs/022).
	Capabilities []string
	// ACMEOnly leaves only the TXT records whose first label is _acme-challenge (specs/013), below
	// ACMEName. The root, which is the zero value, sets no limit.
	ACMEOnly bool
	ACMEName dns.Name
	// Rules optionally restricts record access to specific domain patterns and record types (F11, D-0057).
	// When non-empty, access is fail-closed and mutually exclusive with ACMEOnly.
	Rules []Rule
	// ManageKeys is an explicit opt-in token capability allowing key lifecycle operations
	// (DNSSEC, TSIG, TLS/ACME, system) within the account's role and scope (specs/020 §6, D-0071).
	// Defaults to false, preserving D-0053 for regular tokens.
	ManageKeys bool `json:"manage_keys,omitempty"`
	// ExportPrivateKeys is an explicit opt-in token capability allowing private key export
	// (DNSSEC, TSIG, TLS/ACME) within the account's role and scope (specs/020 §6, D-0071).
	// Defaults to false, preserving D-0053 for regular tokens.
	ExportPrivateKeys bool `json:"export_private_keys,omitempty"`
	// DownloadZoneCertificates is an explicit opt-in token capability allowing download of
	// private keys for zone/record certificates within the token's zones and optional
	// Certificates allowlist (specs/010, specs/025 §8.B, D-0074). Defaults to false.
	DownloadZoneCertificates bool `json:"download_zone_certificates,omitempty"`
	// Certificates optionally restricts token access to specific certificate IDs or FQDNs
	// (e.g. "default", "mail.example.com"). Empty means unrestricted within the token's scope.
	Certificates []string `json:"certificates,omitempty"`
}

func (s *Scope) hasZone(zone dns.Name) bool {
	return s.AllZones || slices.ContainsFunc(s.Zones, zone.Equal)
}

func (s *Scope) hasView(zone dns.Name, view string) bool {
	if !s.hasZone(zone) {
		return false
	}
	if len(s.Views) == 0 {
		if (s.ACMEOnly || len(s.Rules) > 0) && view != "" {
			return false
		}
		return true
	}
	allowed, ok := s.Views[zone.Lower()]
	if !ok || len(allowed) == 0 {
		return false
	}
	vk := view
	if vk == "" {
		vk = DefaultViewKey
	}
	return slices.Contains(allowed, vk)
}

func (s *Scope) hasGroup(group string) bool {
	if s.ACMEOnly || len(s.Rules) > 0 {
		return false
	}
	if s.AllRecordGroups {
		return true
	}
	if s.RecordGroups != nil {
		return slices.Contains(s.RecordGroups, group)
	}
	return s.AllZones
}

// hasRecords reports whether ACMEOnly or granular Rules let a set of records pass. Without a type (t == 0),
// the request targets the whole zone and is refused whenever ACMEOnly or Rules restricts the scope.
func (s *Scope) hasRecords(name dns.Name, t dns.Type) bool {
	if s.ACMEOnly {
		const label = "\x0f_acme-challenge" // with its length, as in a message
		return t == dns.TypeTXT && bytes.HasPrefix(name.Lower().AppendWire(nil), []byte(label)) &&
			name.IsSubdomainOf(s.ACMEName)
	}
	if len(s.Rules) > 0 {
		if t == 0 {
			return false
		}
		return matchesAnyRule(s.Rules, name, t)
	}
	return true
}

// Action is something that a Caller may or may not do.
type Action uint8

// Actions, from specs/010, specs/021, and specs/022.
const (
	_ Action = iota
	// SeeZone: the zone in lists, its state and its DS records. Viewer (on @default or any named view).
	SeeZone
	// ReadRecords: records and history in Request.View ("" = @default).
	ReadRecords
	// EditRecords: editing records and restoring in Request.View ("" = @default).
	EditRecords
	// ManageTSIGKeys: creating, importing, updating, rotating, and deleting TSIG keys of the zone.
	// Requires ManageTSIG capability; tokens additionally require opt-in ManageKeys without ACME/Rules/Views (specs/020, D-0071).
	ManageTSIGKeys
	// ReadTSIGKeys: listing TSIG keys of the zone. Requires ManageTSIG capability.
	ReadTSIGKeys
	// ManageZone: deleting a zone (Global Admin or Tenant Admin of the zone's tenant).
	ManageZone
	// CreateZone: creating a zone (Global Admin, or Tenant Admin with Request.TenantID).
	CreateZone
	// ManageServer: reading global server state, accounts, logs, servers. Global Administrator only.
	ManageServer
	// ManageAccounts: creating, changing and deleting global accounts and global permissions. Global Admin + session.
	ManageAccounts
	// OwnAccount: the password and the tokens of the account itself. Session only.
	OwnAccount
	// ReadRecordGroup: read a Record Group, its RRsets, history, and visible linked zones (specs/022 §1.C).
	ReadRecordGroup
	// EditRecordGroup: edit Record Group RRsets, batches, and restore (GroupEditor+).
	EditRecordGroup
	// ManageRecordGroup: create, update metadata, or delete a Record Group (GroupAdmin / TenantAdmin / GlobalAdmin).
	ManageRecordGroup
	// ManageDNSSEC: DNSSEC actions on a zone (specs/022 §1.A).
	ManageDNSSEC
	// ManageViews: create, edit definition, and delete named views of a zone (specs/022 §1.A/B).
	ManageViews
	// ManageTransfers: transfer config, resync, and notify on a zone (specs/022 §1.A).
	ManageTransfers
	// ManageGroupsBinding: bind/unbind record groups on a zone or named view (specs/022 §1.A/B).
	ManageGroupsBinding
	// ManageGenerate: manage $GENERATE rules on a zone (specs/022 §1.A, F21).
	ManageGenerate
	// ManageOptions: update zone options, query-log, and ecs settings (specs/022 §1.A).
	ManageOptions
	// ManageTenants: create, update, delete Tenants (Global Admin + session).
	ManageTenants
	// ManageTenantMembers: read/manage members of Request.TenantID (Global Admin or Tenant Admin of that tenant).
	ManageTenantMembers
	// ManageDNSSECKeys: manage DNSSEC key lifecycle/import on Request.Zone (ManageDNSSEC + opt-in ManageKeys for tokens, specs/020).
	ManageDNSSECKeys
	// ExportDNSSECKey: export private DNSSEC key material on Request.Zone (ManageDNSSEC + recent reauth on session or ExportPrivateKeys on token, specs/020).
	ExportDNSSECKey
	// ExportTSIGKey: export private TSIG key secret on Request.Zone (ManageTSIG + recent reauth on session or ExportPrivateKeys on token, specs/020).
	ExportTSIGKey
	// ReadServerTLS: inspect server TLS certificate, chain, fingerprint, and ACME account status (unrestricted Global Admin, specs/020).
	ReadServerTLS
	// ManageServerTLS: install/update TLS certificate, generate CSR, trigger ACME renewal or account key roll (unrestricted Global Admin + ManageKeys for tokens, specs/020).
	ManageServerTLS
	// ExportTLSKey: export server TLS or ACME account private key (unrestricted Global Admin + recent reauth on session or ExportPrivateKeys on token, specs/020).
	ExportTLSKey
	// ReadSystemKeys: inspect local system keys status and fingerprints (unrestricted Global Admin, specs/020).
	ReadSystemKeys
	// ManageSystemKeys: generate operational secrets or manage cluster secrets (unrestricted Global Admin + ManageKeys for tokens, specs/020).
	ManageSystemKeys
	// RotateMasterKey: re-encrypt local SQLite secrets under a new master.key (unrestricted Global Admin + recent reauth on session or ManageKeys on token, specs/020).
	RotateMasterKey
	// ManageZoneCertificates: configure, renew, revoke, upload, or delete zone certificates and zone managed keys (specs/025 §8.B).
	ManageZoneCertificates
	// DownloadZoneCertificates: download private keys of zone certificates (specs/025 §8.B).
	DownloadZoneCertificates
	// ManageZoneCertAccounts: inspect or roll shared ACME accounts for zone certificates (unrestricted Global Admin, specs/025 §5).
	ManageZoneCertAccounts
)

// Request is something that a Caller wants to do.
type Request struct {
	Action Action
	Zone   dns.Name // for actions on a zone
	// View selects the view within Zone: "" means the default view (@default); non-empty is a named view.
	View string
	// Group identifies the Record Group for ReadRecordGroup, EditRecordGroup, and ManageRecordGroup.
	Group string
	// TenantID identifies the Tenant for CreateZone, ManageRecordGroup (create), and ManageTenantMembers.
	TenantID string
	// Name and Type say which set of records, in ReadRecords and EditRecords. Without a type, the
	// request is for the whole zone/view.
	Name dns.Name
	Type dns.Type
	// Account says whose token it is, in OwnAccount. "" is the one of the caller.
	Account string
}

// grant is what a Caller has when it asks for something.
type grant struct {
	account       *account
	scope         Scope
	session       bool // signed in with the password
	reauthValid   bool // web session confirmed current password within ReauthWindow
	reauthExpires time.Time
	tsigKey       bool // authenticated by a TSIG key for DNS UPDATE / XFR
	// operator: the command line, which is of no account.
	operator       bool
	isMCP          bool
	dir            *directory
	store          Store
	policy         KeyPolicy
	policyExplicit bool
}

type zoneEval struct {
	baseRole    Role
	viewsMode   string
	views       map[string]Role
	caps        ZoneCapabilities
	recordRules []Rule
	tenantID    string
	isTenantAdm bool
}

// evalAccountZone computes the account's effective zone permission by combining direct permissions
// with inherited tenant permissions (specs/022 §2), before token scope intersection.
func (g *grant) evalAccountZone(zone dns.Name) zoneEval {
	z := zone.Lower()
	var tenantID string
	if g.store != nil && !z.IsRoot() {
		if zi, ok := g.store.ZoneInfo(store.ZoneKey(z)); ok {
			tenantID = zi.TenantID
		}
	}
	if g.operator || g.account.Administrator {
		return zoneEval{
			baseRole:  Administrator,
			viewsMode: ViewsModeAll,
			caps:      DefaultZoneCapabilities(Administrator),
			tenantID:  tenantID,
		}
	}
	dp, hasDirect := g.account.permissions[z]
	if !hasDirect && (!g.account.scopedPermVer[z].IsZero() || !g.account.legacyPermVer[z].IsZero()) {
		// Fail-closed: a direct permission item exists in storage for (account, zone)
		// but was rejected/corrupt or contains unknown future fields; never fall back to tenantRole (D-0034, D-0070).
		return zoneEval{tenantID: tenantID}
	}
	var tenantRole Role
	var isTenantAdm bool
	if tenantID != "" && g.dir != nil && g.dir.tenants[tenantID] != nil {
		if tm, ok := g.account.tenants[tenantID]; ok {
			tenantRole = tm.Role.ZoneRole()
			isTenantAdm = tm.Role == TenantAdmin
		}
	}
	switch {
	case !hasDirect && tenantRole == "":
		return zoneEval{tenantID: tenantID}
	case hasDirect && tenantRole == "":
		mode := dp.ViewsMode
		if mode == "" {
			mode = ViewsModeAll
		}
		return zoneEval{
			baseRole:    dp.Role,
			viewsMode:   mode,
			views:       dp.Views,
			caps:        dp.Capabilities,
			recordRules: dp.RecordRules,
			tenantID:    tenantID,
		}
	case !hasDirect && tenantRole != "":
		return zoneEval{
			baseRole:    tenantRole,
			viewsMode:   ViewsModeAll,
			caps:        DefaultZoneCapabilities(tenantRole),
			tenantID:    tenantID,
			isTenantAdm: isTenantAdm,
		}
	default:
		// Both direct permission and tenant membership exist.
		// Explicit view restriction on the direct permission strictly bounds view access and capabilities.
		if dp.ViewsMode == ViewsModeExplicit {
			return zoneEval{
				baseRole:    dp.Role,
				viewsMode:   ViewsModeExplicit,
				views:       dp.Views,
				caps:        dp.Capabilities,
				recordRules: dp.RecordRules,
				tenantID:    tenantID,
			}
		}
		return zoneEval{
			baseRole:    higher(dp.Role, tenantRole),
			viewsMode:   ViewsModeAll,
			caps:        dp.Capabilities.Union(DefaultZoneCapabilities(tenantRole)),
			recordRules: dp.RecordRules,
			tenantID:    tenantID,
			isTenantAdm: isTenantAdm,
		}
	}
}

// viewRole returns the effective role of g on (zone, view), where view=="" is @default.
func (g *grant) viewRole(zone dns.Name, view string) Role {
	if !g.scope.hasView(zone, view) {
		return ""
	}
	ev := g.evalAccountZone(zone)
	var acctRole Role
	if ev.viewsMode == ViewsModeExplicit {
		vk := view
		if vk == "" {
			vk = DefaultViewKey
		}
		acctRole = ev.views[vk]
	} else {
		acctRole = ev.baseRole
	}
	if acctRole.rank() == 0 {
		return ""
	}
	return lower(acctRole, g.scope.Role)
}

// role returns the highest effective role of g across @default and any permitted views in zone,
// or "" if g cannot see the zone at all.
func (g *grant) role(zone dns.Name) Role {
	if !g.scope.hasZone(zone) {
		return ""
	}
	ev := g.evalAccountZone(zone)
	if len(g.scope.Views) > 0 {
		allowed := g.scope.Views[zone.Lower()]
		var best Role
		for _, vk := range allowed {
			v := vk
			if v == DefaultViewKey {
				v = ""
			}
			if r := g.viewRole(zone, v); r.rank() > best.rank() {
				best = r
			}
		}
		return best
	}
	if ev.viewsMode == ViewsModeExplicit {
		var best Role
		for vk := range ev.views {
			v := vk
			if v == DefaultViewKey {
				v = ""
			}
			if r := g.viewRole(zone, v); r.rank() > best.rank() {
				best = r
			}
		}
		return best
	}
	if ev.baseRole.rank() == 0 {
		return ""
	}
	return lower(ev.baseRole, g.scope.Role)
}

// zoneCapabilities returns the effective per-zone capabilities after token intersection.
func (g *grant) zoneCapabilities(zone dns.Name) ZoneCapabilities {
	if !g.scope.hasZone(zone) || g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return ZoneCapabilities{}
	}
	ev := g.evalAccountZone(zone)
	if g.session || g.operator {
		caps := ev.caps
		if caps.ManageCertificates {
			caps.DownloadCertificates = true
		}
		return caps
	}
	if !g.scope.Role.AtLeast(Editor) {
		if g.scope.Role == Viewer && tokenHasDownloadZoneCerts(g.scope) && (ev.caps.DownloadCertificates || ev.caps.ManageCertificates) {
			return ZoneCapabilities{DownloadCertificates: true}
		}
		return ZoneCapabilities{}
	}
	var allowed ZoneCapabilities
	if len(g.scope.Capabilities) > 0 {
		allowed = ev.caps.Intersect(CapabilitiesFromNames(g.scope.Capabilities))
	} else {
		eff := lower(ev.baseRole, g.scope.Role)
		allowed = ev.caps.Intersect(DefaultZoneCapabilities(eff))
	}
	if tokenHasDownloadZoneCerts(g.scope) && (ev.caps.DownloadCertificates || ev.caps.ManageCertificates) {
		allowed.DownloadCertificates = true
	}
	if allowed.ManageCertificates {
		allowed.DownloadCertificates = true
	}
	if len(g.scope.Views) > 0 {
		return ZoneCapabilities{ManageGroupsBinding: allowed.ManageGroupsBinding}
	}
	return allowed
}

func (g *grant) isGlobalAdmin() bool {
	return g.operator || (g.account.Administrator && g.scope.Role == Administrator && g.scope.AllZones &&
		!g.scope.ACMEOnly && len(g.scope.Rules) == 0 && len(g.scope.Views) == 0 && len(g.scope.Certificates) == 0)
}

func (g *grant) isUnrestrictedGlobalAdmin() bool {
	return !g.tsigKey && g.isGlobalAdmin() && !g.isRestrictedToken()
}

func (g *grant) hasManageKeys() bool {
	if g.session || g.operator {
		return true
	}
	if g.tsigKey {
		return false
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 || len(g.scope.Certificates) > 0 {
		return false
	}
	if g.policy.RequireSpecialTokenCapability {
		return g.scope.ManageKeys
	}
	return g.scope.Role.AtLeast(Editor)
}

func (g *grant) hasExportPrivateKeys() bool {
	if g.session || g.operator {
		return true
	}
	if g.tsigKey {
		return false
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 || len(g.scope.Certificates) > 0 {
		return false
	}
	if g.policy.RequireSpecialTokenCapability {
		return g.scope.ExportPrivateKeys
	}
	return g.scope.Role.AtLeast(Editor)
}

func (g *grant) needsReauthFor020Export() bool {
	if !g.session {
		return false
	}
	if !g.policyExplicit {
		return !g.reauthValid
	}
	return g.policy.RequireReauthForDownload && !g.reauthValid
}

// canActAsTenantAdmin reports whether g's credential may exercise tenant_admin privileges.
// Web sessions and the local operator always qualify; API tokens must carry at least ZoneAdmin
// role across all zones without TSIG, ACMEOnly, granular Rules, Views, or Capabilities restrictions.
// Account-wide permission, tenant-member, and tenant-membership operations additionally require !isRestrictedToken().
func (g *grant) canActAsTenantAdmin() bool {
	if g.session || g.operator {
		return true
	}
	return !g.tsigKey && g.scope.Role.AtLeast(ZoneAdmin) && g.scope.AllZones &&
		!g.scope.ACMEOnly && len(g.scope.Rules) == 0 && len(g.scope.Views) == 0 &&
		len(g.scope.Capabilities) == 0 && len(g.scope.Certificates) == 0
}

func (g *grant) isTenantAdmin(slug string) bool {
	if slug == "" || g.dir == nil || g.dir.tenants[slug] == nil || !g.canActAsTenantAdmin() {
		return false
	}
	tm, ok := g.account.tenants[slug]
	return ok && tm.Role == TenantAdmin
}

func (g *grant) isAnyTenantAdmin() bool {
	if g.dir == nil || !g.canActAsTenantAdmin() {
		return false
	}
	for slug, tm := range g.account.tenants {
		if tm.Role == TenantAdmin && g.dir.tenants[slug] != nil {
			return true
		}
	}
	return false
}

// groupRole returns the effective GroupRole of g on group (specs/022 §1.C/§2).
func (g *grant) groupRole(group string) GroupRole {
	if g.operator {
		return GroupAdmin
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return GroupNone
	}
	if !g.session && !g.scope.hasGroup(group) {
		return GroupNone
	}
	var acctRole GroupRole
	if g.account.Administrator {
		acctRole = GroupAdmin
	} else {
		if gp, ok := g.account.groupPerms[group]; ok {
			acctRole = gp.Role
		}
		if g.store != nil && g.dir != nil {
			if gi, ok := g.store.RecordGroup(group); ok && gi.TenantID != "" && g.dir.tenants[gi.TenantID] != nil {
				if tm, ok := g.account.tenants[gi.TenantID]; ok {
					acctRole = higherGroup(acctRole, tm.Role.GroupRole())
				}
			}
		}
	}
	if acctRole.rank() == 0 {
		return GroupNone
	}
	if g.session {
		return acctRole
	}
	return lowerGroup(acctRole, roleToGroupRole(g.scope.Role))
}

// hasAnyZoneRole reports whether g grants at least minRole in at least one zone (or view)
// without ACMEOnly or granular Rules restrictions.
func (g *grant) hasAnyZoneRole(minRole Role) bool {
	if g.operator {
		return true
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || !g.scope.Role.AtLeast(minRole) {
		return false
	}
	if g.account.Administrator {
		if len(g.scope.Views) > 0 {
			for z, vs := range g.scope.Views {
				if g.scope.hasZone(z) && len(vs) > 0 {
					return true
				}
			}
			return false
		}
		return g.scope.AllZones || len(g.scope.Zones) > 0
	}
	if g.store != nil {
		for _, zi := range g.store.ZoneInfos() {
			if g.role(zi.Zone).AtLeast(minRole) {
				return true
			}
		}
	}
	for z := range g.account.permissions {
		if g.role(z).AtLeast(minRole) {
			return true
		}
	}
	return false
}

// hasAnyGroupRole reports whether g holds at least minRole on at least one existing Record Group.
func (g *grant) hasAnyGroupRole(minRole GroupRole) bool {
	if g.operator {
		return true
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return false
	}
	if !g.session && !roleToGroupRole(g.scope.Role).AtLeast(minRole) {
		return false
	}
	if g.store != nil {
		for _, grp := range g.store.RecordGroups("") {
			if g.groupRole(grp.Name).AtLeast(minRole) {
				return true
			}
		}
		return false
	}
	if g.account.Administrator {
		return g.session || g.scope.AllRecordGroups || len(g.scope.RecordGroups) > 0 || (g.scope.RecordGroups == nil && g.scope.AllZones)
	}
	for grp := range g.account.groupPerms {
		if g.groupRole(grp).AtLeast(minRole) {
			return true
		}
	}
	return false
}

func (g *grant) checkAccountRecordRules(ev zoneEval, name dns.Name, typ dns.Type) bool {
	if len(ev.recordRules) == 0 {
		return true
	}
	if typ == 0 {
		return false
	}
	return matchesAnyRule(ev.recordRules, name, typ)
}

func (g *grant) checkView(zone dns.Name, view string, minRole Role) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if view != "" && (g.scope.ACMEOnly || len(g.scope.Rules) > 0) && len(g.scope.Views) == 0 {
		return ErrForbidden
	}
	vr := g.viewRole(zone, view)
	if vr.rank() == 0 {
		if view == "" {
			return ErrViewAccessDenied
		}
		return ErrNotFound
	}
	if !vr.AtLeast(minRole) {
		return ErrForbidden
	}
	return nil
}

// check decides everything that anyone may do (specs/010, specs/021, specs/022).
func (g *grant) check(r Request) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	person := g.session || g.operator // and not a token or a key
	switch r.Action {
	case OwnAccount:
		if g.operator && r.Account != "" || g.session && (r.Account == "" || r.Account == g.account.Name) {
			return nil
		}
		return ErrForbidden
	case ManageServer, ManageAccounts, ManageTenants:
		if (r.Action == ManageAccounts || r.Action == ManageTenants) && !person {
			return ErrForbidden
		}
		if !g.isGlobalAdmin() {
			return ErrForbidden
		}
		return nil
	case ManageTenantMembers:
		if !person {
			return ErrForbidden
		}
		if g.isGlobalAdmin() {
			return nil
		}
		if r.TenantID != "" && g.isTenantAdmin(r.TenantID) {
			return nil
		}
		if r.TenantID == "" && g.isAnyTenantAdmin() {
			return nil
		}
		return ErrForbidden
	case ReadRecordGroup:
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		if r.Group == "" {
			return nil
		}
		if !g.groupRole(r.Group).AtLeast(GroupViewer) {
			return ErrNotFound
		}
		return nil
	case EditRecordGroup:
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		if r.Group == "" {
			if (g.isGlobalAdmin() && !g.noRecordGroups()) || g.hasAnyGroupRole(GroupEditor) {
				return nil
			}
			return ErrForbidden
		}
		gr := g.groupRole(r.Group)
		if gr == GroupNone {
			return ErrNotFound
		}
		if !gr.AtLeast(GroupEditor) {
			return ErrForbidden
		}
		return nil
	case ManageRecordGroup:
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		if g.isGlobalAdmin() {
			if !g.session && !g.operator {
				if r.Group != "" && !g.scope.hasGroup(r.Group) {
					if r.TenantID == "" && g.store != nil {
						if _, exists := g.store.RecordGroup(r.Group); exists {
							return ErrNotFound
						}
					}
					return ErrForbidden
				}
				if r.Group == "" && g.noRecordGroups() {
					return ErrForbidden
				}
			}
			return nil
		}
		// Creating a new group in a tenant:
		if r.TenantID != "" {
			if !g.isTenantAdmin(r.TenantID) || g.isRestrictedToken() {
				return ErrForbidden
			}
			return nil
		}
		if r.Group == "" {
			if g.isAnyTenantAdmin() && !g.isRestrictedToken() {
				return nil
			}
			return ErrForbidden
		}
		// Updating or deleting an existing group:
		gr := g.groupRole(r.Group)
		if gr == GroupNone {
			if g.store != nil {
				if _, exists := g.store.RecordGroup(r.Group); !exists {
					// Creating a group without tenant_id is Global Admin only.
					return ErrForbidden
				}
			}
			return ErrNotFound
		}
		if !gr.AtLeast(GroupAdmin) {
			return ErrForbidden
		}
		return nil
	case CreateZone:
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 {
			return ErrForbidden
		}
		if g.isGlobalAdmin() || (g.account.Administrator && g.role(r.Zone) == Administrator) {
			return nil
		}
		if r.TenantID != "" && g.isTenantAdmin(r.TenantID) && g.scope.hasZone(r.Zone) {
			return nil
		}
		return ErrForbidden
	case SeeZone:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		return nil
	case ReadRecords, EditRecords:
		need := Viewer
		if r.Action == EditRecords {
			need = Editor
		}
		if err := g.checkView(r.Zone, r.View, need); err != nil {
			return err
		}
		if !g.scope.hasRecords(r.Name, r.Type) {
			return ErrForbidden
		}
		ev := g.evalAccountZone(r.Zone)
		if !g.checkAccountRecordRules(ev, r.Name, r.Type) {
			return ErrForbidden
		}
		return nil
	case ReadTSIGKeys:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		if !g.viewRole(r.Zone, "").AtLeast(Editor) {
			return ErrForbidden
		}
		ev := g.evalAccountZone(r.Zone)
		if len(ev.recordRules) > 0 {
			return ErrForbidden
		}
		if !g.zoneCapabilities(r.Zone).ManageTSIG {
			return ErrForbidden
		}
		return nil
	case ManageTSIGKeys:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if !g.hasManageKeys() {
			return ErrForbidden
		}
		if !g.viewRole(r.Zone, "").AtLeast(Editor) {
			return ErrForbidden
		}
		ev := g.evalAccountZone(r.Zone)
		if len(ev.recordRules) > 0 {
			return ErrForbidden
		}
		if !g.zoneCapabilities(r.Zone).ManageTSIG {
			return ErrForbidden
		}
		return nil
	case ExportTSIGKey:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if !g.hasExportPrivateKeys() {
			return ErrForbidden
		}
		if !g.viewRole(r.Zone, "").AtLeast(Editor) {
			return ErrForbidden
		}
		ev := g.evalAccountZone(r.Zone)
		if len(ev.recordRules) > 0 {
			return ErrForbidden
		}
		if !g.zoneCapabilities(r.Zone).ManageTSIG {
			return ErrForbidden
		}
		if g.needsReauthFor020Export() {
			return ErrReauthRequired
		}
		return nil
	case ManageDNSSECKeys:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if !g.hasManageKeys() {
			return ErrForbidden
		}
		if !g.zoneCapabilities(r.Zone).ManageDNSSEC {
			return ErrForbidden
		}
		return nil
	case ExportDNSSECKey:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if !g.hasExportPrivateKeys() {
			return ErrForbidden
		}
		if !g.zoneCapabilities(r.Zone).ManageDNSSEC {
			return ErrForbidden
		}
		if g.needsReauthFor020Export() {
			return ErrReauthRequired
		}
		return nil
	case ReadServerTLS, ReadSystemKeys:
		if !g.isUnrestrictedGlobalAdmin() {
			return ErrForbidden
		}
		return nil
	case ManageServerTLS, ManageSystemKeys:
		if !g.isUnrestrictedGlobalAdmin() || !g.hasManageKeys() {
			return ErrForbidden
		}
		return nil
	case ExportTLSKey:
		if !g.isUnrestrictedGlobalAdmin() || !g.hasExportPrivateKeys() {
			return ErrForbidden
		}
		if g.needsReauthFor020Export() {
			return ErrReauthRequired
		}
		return nil
	case RotateMasterKey:
		if !g.isUnrestrictedGlobalAdmin() || !g.hasManageKeys() {
			return ErrForbidden
		}
		if g.session && !g.reauthValid {
			return ErrReauthRequired
		}
		return nil
	case ManageZoneCertificates:
		return g.canManageZoneCertificate(r.Zone)
	case DownloadZoneCertificates:
		return g.canDownloadZoneCertificate(r.Zone, "", false)
	case ManageZoneCertAccounts:
		if !g.isUnrestrictedGlobalAdmin() {
			return ErrForbidden
		}
		return nil
	case ManageDNSSEC:
		return g.checkZoneCap(r.Zone, func(c ZoneCapabilities) bool { return c.ManageDNSSEC })
	case ManageViews:
		return g.checkZoneCap(r.Zone, func(c ZoneCapabilities) bool { return c.ManageViews })
	case ManageTransfers:
		return g.checkZoneCap(r.Zone, func(c ZoneCapabilities) bool { return c.ManageTransfers })
	case ManageGenerate:
		return g.checkZoneCap(r.Zone, func(c ZoneCapabilities) bool { return c.ManageGenerate })
	case ManageOptions:
		return g.checkZoneCap(r.Zone, func(c ZoneCapabilities) bool { return c.ManageOptions })
	case ManageGroupsBinding:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		ev := g.evalAccountZone(r.Zone)
		if len(ev.recordRules) > 0 {
			return ErrForbidden
		}
		if err := g.checkView(r.Zone, r.View, Editor); err != nil {
			return err
		}
		if ev.baseRole.AtLeast(Editor) {
			if !g.zoneCapabilities(r.Zone).ManageGroupsBinding {
				return ErrForbidden
			}
		} else if !g.session && !g.operator && len(g.scope.Capabilities) > 0 && !CapabilitiesFromNames(g.scope.Capabilities).ManageGroupsBinding {
			return ErrForbidden
		}
		return nil
	case ManageZone:
		if g.role(r.Zone).rank() == 0 {
			return ErrNotFound
		}
		if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || len(g.scope.Views) > 0 {
			return ErrForbidden
		}
		if g.role(r.Zone) == Administrator {
			return nil
		}
		ev := g.evalAccountZone(r.Zone)
		if ev.isTenantAdm && g.isTenantAdmin(ev.tenantID) {
			return nil
		}
		return ErrForbidden
	default:
		return ErrForbidden
	}
}

func (g *grant) checkZoneCap(zone dns.Name, has func(ZoneCapabilities) bool) error {
	if g.role(zone).rank() == 0 {
		return ErrNotFound
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return ErrForbidden
	}
	if !has(g.zoneCapabilities(zone)) {
		return ErrForbidden
	}
	return nil
}

// Caller is who asks for something. Every method looks at the accounts as they are when it is
// called, so that a Caller may be kept for as long as a connection lasts.
type Caller struct {
	manager *Manager
	source  store.Source
	author  string
	// resolve returns what the caller has now, with the accounts that say it, or ErrUnauthenticated.
	resolve func(context.Context) (*grant, *directory, error)
	// markReauth records a recent password confirmation on a web session under sessions.mu.
	// Nil for non-session callers (tokens, TSIG keys, local operator).
	markReauth func(ctx context.Context, expectedEpoch string) (time.Time, error)
}

func (c *Caller) grant(ctx context.Context) (*grant, error) {
	g, _, err := c.resolve(ctx)
	return g, err
}

// Check returns nil if the caller may do everything that it asks for, which is at least one thing. The errors:
//
//   - ErrUnauthenticated: the session ended, the token expired or was deleted, the account is gone or is
//     not active;
//   - ErrPasswordChange: the password has to be changed first;
//   - ErrNotFound: the zone/view/group does not exist for this caller;
//   - ErrViewAccessDenied: the caller can see named views of the zone, but has no access to @default;
//   - ErrForbidden: the caller may know of the resource, and not do this;
//   - any other: the accounts could not be read.
func (c *Caller) Check(ctx context.Context, requests ...Request) error {
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	if len(requests) == 0 {
		return ErrForbidden
	}
	for _, r := range requests {
		if err := g.check(r); err != nil {
			return err
		}
	}
	return nil
}

// CheckView checks access to a specific view ("" = @default) in zone at minRole, returning
// ErrNotFound for hidden zones/named views, ErrViewAccessDenied when @default is denied on a
// visible zone, and ErrForbidden when role is below minRole.
func (c *Caller) CheckView(ctx context.Context, zone dns.Name, view string, minRole Role) error {
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.checkView(zone, view, minRole)
}

// Role returns the highest effective role of the caller in a zone, or "" if it may not know that the zone exists.
func (c *Caller) Role(ctx context.Context, zone dns.Name) (Role, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return "", err
	}
	switch err := g.check(Request{Action: SeeZone, Zone: zone}); {
	case errors.Is(err, ErrNotFound):
		return "", nil
	case err != nil:
		return "", err
	}
	return g.role(zone), nil
}

// ViewRole returns the effective role of the caller on (zone, view) ("" = @default), or "" if denied.
func (c *Caller) ViewRole(ctx context.Context, zone dns.Name, view string) (Role, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return "", err
	}
	if g.session && g.account.MustChangePassword {
		return "", ErrPasswordChange
	}
	return g.viewRole(zone, view), nil
}

// ZoneSummary returns the caller's visibility, default-view role ("" if @default == none),
// sorted subset of views accessible at >= Viewer, and effective ZoneCapabilities on zone.
// When views is non-nil and defaultRole == "" and no named view in views is accessible, visible is false.
func (c *Caller) ZoneSummary(ctx context.Context, zone dns.Name, views []string) (visible bool, defaultRole Role, accessibleViews []string, caps ZoneCapabilities, err error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, "", nil, ZoneCapabilities{}, err
	}
	if g.session && g.account.MustChangePassword {
		return false, "", nil, ZoneCapabilities{}, ErrPasswordChange
	}
	if g.role(zone).rank() == 0 {
		return false, "", nil, ZoneCapabilities{}, nil
	}
	defaultRole = g.viewRole(zone, "")
	accessibleViews = make([]string, 0, len(views))
	for _, v := range views {
		if g.viewRole(zone, v).AtLeast(Viewer) {
			accessibleViews = append(accessibleViews, v)
		}
	}
	slices.Sort(accessibleViews)
	if defaultRole == "" && len(accessibleViews) == 0 && views != nil {
		return false, "", nil, ZoneCapabilities{}, nil
	}
	return true, defaultRole, accessibleViews, g.zoneCapabilities(zone), nil
}

// HasAnyZoneRole reports whether the caller holds at least minRole in at least one zone
// without ACMEOnly or granular Rules restrictions.
func (c *Caller) HasAnyZoneRole(ctx context.Context, minRole Role) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.hasAnyZoneRole(minRole), nil
}

// CanSeeZone reports whether the caller has SeeZone access on zone.
func (c *Caller) CanSeeZone(ctx context.Context, zone dns.Name) bool {
	role, err := c.Role(ctx, zone)
	return err == nil && role != ""
}

// CanSeeGroup reports whether the caller has at least GroupViewer access on group.
func (c *Caller) CanSeeGroup(ctx context.Context, group string) bool {
	role, err := c.GroupRole(ctx, group)
	return err == nil && role.AtLeast(GroupViewer)
}

// GroupRole returns the caller's effective GroupRole on group (GroupNone when not visible).
func (c *Caller) GroupRole(ctx context.Context, group string) (GroupRole, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return GroupNone, err
	}
	if g.session && g.account.MustChangePassword {
		return GroupNone, ErrPasswordChange
	}
	return g.groupRole(group), nil
}

// HasAnyGroupRole reports whether the caller holds at least minRole on at least one Record Group.
func (c *Caller) HasAnyGroupRole(ctx context.Context, minRole GroupRole) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.hasAnyGroupRole(minRole), nil
}

// AllowedViewFunc returns a view predicate for store.HistoryQuery.AllowedView that evaluates
// whether the caller can read each view ("" = @default) of zone.
func (c *Caller) AllowedViewFunc(ctx context.Context, zone dns.Name) (func(string) bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return nil, err
	}
	if g.session && g.account.MustChangePassword {
		return nil, ErrPasswordChange
	}
	z := zone.Lower()
	return func(view string) bool {
		return g.viewRole(z, view).AtLeast(Viewer)
	}, nil
}

// HasRecordRules reports whether the account's direct permission or token scope applies
// record-level pattern/type rules on zone.
func (c *Caller) HasRecordRules(ctx context.Context, zone dns.Name) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
		return true, nil
	}
	ev := g.evalAccountZone(zone)
	return len(ev.recordRules) > 0, nil
}

// Tenants returns the caller's tenant memberships sorted by slug (safe for temporary-password GET /me).
func (c *Caller) Tenants(ctx context.Context) ([]MeTenant, error) {
	g, d, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]MeTenant, 0, len(g.account.tenants))
	for slug, tm := range g.account.tenants {
		t := d.tenants[slug]
		if t == nil {
			continue
		}
		out = append(out, MeTenant{Slug: t.Slug, Name: t.Name, Role: tm.Role})
	}
	slices.SortFunc(out, func(a, b MeTenant) int { return cmp.Compare(a.Slug, b.Slug) })
	return out, nil
}

// AccessibleGroupCount returns how many existing Record Groups are visible to the caller.
func (c *Caller) AccessibleGroupCount(ctx context.Context) (int, error) {
	g, _, err := c.resolve(ctx)
	if err != nil {
		return 0, err
	}
	if g.session && g.account.MustChangePassword {
		return 0, nil
	}
	if g.store == nil {
		return 0, nil
	}
	n := 0
	for _, grp := range g.store.RecordGroups("") {
		if g.groupRole(grp.Name).AtLeast(GroupViewer) {
			n++
		}
	}
	return n, nil
}

// IsAnyTenantAdmin reports whether the caller is a tenant_admin of at least one existing tenant.
func (c *Caller) IsAnyTenantAdmin(ctx context.Context) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.isAnyTenantAdmin(), nil
}

// IsTenantAdmin reports whether the caller is a tenant_admin of tenantSlug.
func (c *Caller) IsTenantAdmin(ctx context.Context, tenantSlug string) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.isTenantAdmin(tenantSlug), nil
}

// Account returns the account of the caller, also when its password has to be changed first.
func (c *Caller) Account(ctx context.Context) (Account, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return Account{}, err
	}
	return g.account.public(), nil
}

// Identity says who a caller is, and what kind of credential it has.
type Identity struct {
	Account Account
	// Session: signed in with the password. The others are tokens, keys and the operator.
	Session bool
	// ACMEOnly: limited to the records of ACME challenges (Scope.ACMEOnly).
	ACMEOnly bool
	// HasRules: limited to specific domain patterns and record types (Scope.Rules, F11).
	HasRules bool
	// HasViews: token restricts access to explicit views (Scope.Views, F19).
	HasViews bool
	// NoRecordGroups: token explicitly excludes all record groups (e.g. record_groups: [] or zone-scoped without all_record_groups).
	NoRecordGroups bool
	// ManageKeys: credential carries key lifecycle management capability (sessions/operator: true; tokens: opt-in Scope.ManageKeys, specs/020).
	ManageKeys bool
	// ExportPrivateKeys: credential carries private key export capability (sessions/operator: true; tokens: opt-in Scope.ExportPrivateKeys, specs/020).
	ExportPrivateKeys bool
	// DownloadZoneCertificates: credential carries opt-in zone certificate download capability (sessions/operator: true; tokens: Scope.DownloadZoneCertificates, specs/025).
	DownloadZoneCertificates bool
	// HasCertificates: token restricts certificate access to an explicit allowlist (Scope.Certificates, specs/025).
	HasCertificates bool
}

func (g *grant) noRecordGroups() bool {
	return !g.session && !g.operator && !g.scope.AllRecordGroups &&
		((g.scope.RecordGroups != nil && len(g.scope.RecordGroups) == 0) || (g.scope.RecordGroups == nil && !g.scope.AllZones))
}

// Identity returns who the caller is, also when its password has to be changed first.
func (c *Caller) Identity(ctx context.Context) (Identity, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		Account:                  g.account.public(),
		Session:                  g.session,
		ACMEOnly:                 g.scope.ACMEOnly,
		HasRules:                 len(g.scope.Rules) > 0,
		HasViews:                 len(g.scope.Views) > 0,
		NoRecordGroups:           g.noRecordGroups(),
		ManageKeys:               g.hasManageKeys(),
		ExportPrivateKeys:        g.hasExportPrivateKeys(),
		DownloadZoneCertificates: g.session || g.operator || tokenHasDownloadZoneCerts(g.scope),
		HasCertificates:          len(g.scope.Certificates) > 0,
	}, nil
}

// HasManageKeys reports whether the caller's credential allows key lifecycle management
// (true for web sessions and local operator; opt-in Scope.ManageKeys for API/MCP tokens, specs/020).
func (c *Caller) HasManageKeys(ctx context.Context) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.hasManageKeys(), nil
}

// HasExportPrivateKeys reports whether the caller's credential allows private key export
// (true for web sessions and local operator; opt-in Scope.ExportPrivateKeys for API/MCP tokens, specs/020).
// Web sessions still require recent password confirmation (ErrReauthRequired) on export checks.
func (c *Caller) HasExportPrivateKeys(ctx context.Context) (bool, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, err
	}
	if g.session && g.account.MustChangePassword {
		return false, ErrPasswordChange
	}
	return g.hasExportPrivateKeys(), nil
}

// RecentReauth reports whether the caller is an active web session with a password confirmation
// within ReauthWindow, returning its expiration timestamp when valid (specs/020 §2).
func (c *Caller) RecentReauth(ctx context.Context) (ok bool, expiresAt time.Time, err error) {
	g, err := c.grant(ctx)
	if err != nil {
		return false, time.Time{}, err
	}
	if g.session && g.account.MustChangePassword {
		return false, time.Time{}, ErrPasswordChange
	}
	if !g.session || !g.reauthValid {
		return false, time.Time{}, nil
	}
	return true, g.reauthExpires, nil
}

// Edit returns an edit of the store with the author and the source of the caller. The store asks in its turn to write,
// when nobody else changes anything, whether the caller may make each change (see requestOf): who lost the permission while
// it waited gets the error of Check, and nothing is written.
func (c *Caller) Edit(items ...store.EditItem) store.Edit {
	requests := make([]Request, len(items))
	for i, item := range items {
		requests[i] = requestOf(item)
	}
	return store.Edit{Author: c.author, Source: c.source, Items: items,
		Allowed: func(ctx context.Context) error { return c.Check(ctx, requests...) }}
}

// requestOf returns what who changes an item asks for. A kind that is not here is of no caller.
func requestOf(item store.EditItem) Request {
	k := item.Key
	switch k.Kind {
	case store.KindRRset:
		return Request{Action: EditRecords, Zone: k.Zone, View: k.View, Name: k.Name, Type: k.Type}
	case store.KindZone:
		if k.View != "" {
			return Request{Action: ManageViews, Zone: k.Zone, View: k.View}
		}
		if item.Base.IsZero() && !item.Value.IsZero() {
			return Request{Action: CreateZone, Zone: k.Zone, TenantID: store.ParseZoneData(item.Value.Data).TenantID}
		}
		if item.Value.IsZero() {
			return Request{Action: ManageZone, Zone: k.Zone}
		}
		return Request{Action: ManageOptions, Zone: k.Zone}
	case store.KindDNSSEC, store.KindDNSSECKey:
		return Request{Action: ManageDNSSEC, Zone: k.Zone}
	case store.KindTSIGKey:
		return Request{Action: ManageTSIGKeys, Zone: k.Zone}
	case store.KindAccount, store.KindPermission, store.KindScopedPermission, store.KindGroupPermission:
		return Request{Action: ManageAccounts}
	case store.KindTenant:
		return Request{Action: ManageTenants}
	case store.KindTenantMember:
		return Request{Action: ManageTenantMembers, TenantID: k.ID}
	case store.KindToken:
		return Request{Action: OwnAccount, Account: k.Account}
	case store.KindServer:
		return Request{Action: ManageServer}
	case store.KindRecordGroup:
		if item.Base.IsZero() && !item.Value.IsZero() {
			return Request{Action: ManageRecordGroup, Group: k.ID, TenantID: store.ParseRecordGroupData(item.Value.Data).TenantID}
		}
		return Request{Action: ManageRecordGroup, Group: k.ID}
	case store.KindGroupRRset:
		return Request{Action: EditRecordGroup, Group: k.ID}
	case store.KindZoneCertificate, store.KindZoneCertificateVersion:
		return Request{Action: ManageZoneCertificates, Zone: k.Zone}
	case store.KindManagedKey, store.KindManagedKeyVersion:
		if k.Zone.IsRoot() {
			return Request{Action: ManageZoneCertAccounts}
		}
		return Request{Action: ManageZoneCertificates, Zone: k.Zone}
	case store.KindZoneCertAccount:
		return Request{Action: ManageZoneCertAccounts}
	}
	return Request{}
}
