package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Account is an account, without its password.
type Account struct {
	Name               string
	Email              string // empty if there is none; personal data: not for the logs
	Administrator      bool
	Active             bool
	MustChangePassword bool
	Created            time.Time
	// LastSignIn is the last time in this server, since it started; zero if there was none.
	LastSignIn time.Time
	// Version is what UpdateAccount and DeleteAccount take.
	Version store.Version
}

// Permission is the permission of an account in a zone (legacy KindPermission or F19 KindScopedPermission).
type Permission struct {
	Zone         dns.Name
	Role         Role
	ViewsMode    string
	Views        map[string]Role
	Capabilities ZoneCapabilities
	RecordRules  []Rule
	Version      store.Version
	scoped       bool
}

// ZoneCapabilities holds granular per-zone administrative capabilities (specs/022 §1.A, specs/025 §8.B, D-0070, D-0074).
type ZoneCapabilities struct {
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

// GroupRole is the permission level of an account on a Record Group (specs/022 §1.C, D-0070).
type GroupRole string

const (
	GroupNone   GroupRole = "none"
	GroupViewer GroupRole = "viewer"
	GroupEditor GroupRole = "editor"
	GroupAdmin  GroupRole = "group_admin"
)

// GroupPermission is the direct permission of an account on a Record Group.
type GroupPermission struct {
	Group   string
	Role    GroupRole
	Version store.Version
}

// TenantRole is the role of an account within a Tenant (specs/022 §2, D-0070).
type TenantRole string

const (
	TenantViewer TenantRole = "tenant_viewer"
	TenantEditor TenantRole = "tenant_editor"
	TenantAdmin  TenantRole = "tenant_admin"
)

// TenantQuotas holds optional resource limits for a Tenant (0 means unlimited).
type TenantQuotas struct {
	MaxZones            int `json:"max_zones"`
	MaxRRsets           int `json:"max_rrsets"`
	MaxRecordGroups     int `json:"max_record_groups"`
	MaxViewsPerZone     int `json:"max_views_per_zone"`
	MaxZoneCertificates int `json:"max_zone_certificates,omitempty"`
}

// Tenant is an optional multi-tenant logical grouping of zones, record groups, and members (specs/022 §2).
type Tenant struct {
	Slug                string
	Name                string
	Description         string
	Quotas              TenantQuotas
	AllowedZoneSuffixes []string
	Created             time.Time
	Version             store.Version
}

// TenantMember associates an account with a Tenant and a TenantRole.
type TenantMember struct {
	Tenant  string
	Account string
	Role    TenantRole
	Version store.Version
}

// MeTenant summarizes one tenant membership for GET /me.
type MeTenant struct {
	Slug string
	Name string
	Role TenantRole
}

// Token is an API token, without its value, which nobody has any more.
type Token struct {
	ID      string
	Name    string
	Scope   Scope
	Created time.Time
	Expires time.Time // zero if it does not expire
	// LastUsed is the last time in this server, since it started; zero if there was none.
	LastUsed time.Time
	Version  store.Version
}

// accountData is the value of an account in the store. The history keeps and shows it: nothing
// here is secret.
type accountData struct {
	Administrator      bool      `json:"administrator"`
	Active             bool      `json:"active"`
	MustChangePassword bool      `json:"must_change_password"`
	CreatedAt          time.Time `json:"created_at"`
	// Epoch is drawn again when the password changes and when the account is deactivated. A session only
	// counts in the epoch where it began: also if the account is active again before anybody looks.
	Epoch string `json:"epoch"`
}

// accountPrivate is the private part of an account.
type accountPrivate struct {
	Password string `json:"password"` // see verifier.encode
	Email    string `json:"email"`
}

type permissionData struct {
	Role Role `json:"role"`
}

type scopedCapabilitiesData struct {
	ManageDNSSEC         bool  `json:"manage_dnssec"`
	ManageViews          bool  `json:"manage_views"`
	ManageTransfers      bool  `json:"manage_transfers"`
	ManageTSIG           bool  `json:"manage_tsig"`
	ManageGroupsBinding  bool  `json:"manage_groups_binding"`
	ManageGenerate       bool  `json:"manage_generate"`
	ManageOptions        bool  `json:"manage_options"`
	ManageCertificates   *bool `json:"manage_certificates,omitempty"`
	DownloadCertificates *bool `json:"download_certificates,omitempty"`
}

func encodeScopedCapabilities(role Role, c ZoneCapabilities) *scopedCapabilitiesData {
	def := DefaultZoneCapabilities(role)
	mcVal := c.ManageCertificates
	dcVal := c.DownloadCertificates || c.ManageCertificates
	var mc, dc *bool
	if mcVal != def.ManageCertificates {
		mc = &mcVal
	}
	if dcVal != def.DownloadCertificates {
		dc = &dcVal
	}
	return &scopedCapabilitiesData{
		ManageDNSSEC:         c.ManageDNSSEC,
		ManageViews:          c.ManageViews,
		ManageTransfers:      c.ManageTransfers,
		ManageTSIG:           c.ManageTSIG,
		ManageGroupsBinding:  c.ManageGroupsBinding,
		ManageGenerate:       c.ManageGenerate,
		ManageOptions:        c.ManageOptions,
		ManageCertificates:   mc,
		DownloadCertificates: dc,
	}
}

func (d *scopedCapabilitiesData) toZoneCapabilities(role Role) ZoneCapabilities {
	def := DefaultZoneCapabilities(role)
	mc := def.ManageCertificates
	if d.ManageCertificates != nil {
		mc = *d.ManageCertificates
	}
	dc := def.DownloadCertificates
	if d.DownloadCertificates != nil {
		dc = *d.DownloadCertificates
	}
	if mc {
		dc = true
	}
	return ZoneCapabilities{
		ManageDNSSEC:         d.ManageDNSSEC,
		ManageViews:          d.ManageViews,
		ManageTransfers:      d.ManageTransfers,
		ManageTSIG:           d.ManageTSIG,
		ManageGroupsBinding:  d.ManageGroupsBinding,
		ManageGenerate:       d.ManageGenerate,
		ManageOptions:        d.ManageOptions,
		ManageCertificates:   mc,
		DownloadCertificates: dc,
	}
}

type scopedPermissionData struct {
	Role         Role                    `json:"role"`
	ViewsMode    string                  `json:"views_mode"`
	Views        map[string]Role         `json:"views,omitempty"`
	Capabilities *scopedCapabilitiesData `json:"capabilities,omitempty"`
	RecordRules  []tokenRuleData         `json:"record_rules,omitempty"`
}

type groupPermissionData struct {
	Role GroupRole `json:"role"`
}

type tenantData struct {
	Name                string       `json:"name"`
	Description         string       `json:"description,omitempty"`
	Quotas              TenantQuotas `json:"quotas"`
	AllowedZoneSuffixes []string     `json:"allowed_zone_suffixes,omitempty"`
	CreatedAt           time.Time    `json:"created_at"`
}

type tenantMemberData struct {
	Role TenantRole `json:"role"`
}

// tokenRuleData is the persisted JSON form of one granular access rule on a token or account (F11/F19).
type tokenRuleData struct {
	Pattern string   `json:"pattern"`
	Types   []string `json:"types"`
}

// tokenData is the value of a token in the store. Its private part is the SHA-256 of its value, which
// has 256 random bits: a slow hash would add nothing.
type tokenData struct {
	Name                     string              `json:"name"`
	Role                     Role                `json:"role"`
	AllZones                 bool                `json:"all_zones"` // apart from Zones, so that a list that is missing is not all of them
	Zones                    []string            `json:"zones"`
	Views                    map[string][]string `json:"views,omitempty"`
	AllRecordGroups          *bool               `json:"all_record_groups,omitempty"`
	RecordGroups             []string            `json:"record_groups,omitempty"`
	Capabilities             []string            `json:"capabilities,omitempty"`
	ACMEOnly                 bool                `json:"acme_only"`
	ACMEName                 string              `json:"acme_name"`
	Rules                    []tokenRuleData     `json:"rules,omitempty"`
	ManageKeys               bool                `json:"manage_keys,omitempty"`
	ExportPrivateKeys        bool                `json:"export_private_keys,omitempty"`
	DownloadZoneCertificates bool                `json:"download_zone_certificates,omitempty"`
	Certificates             []string            `json:"certificates,omitempty"`
	CreatedAt                time.Time           `json:"created_at"`
	ExpiresAt                *time.Time          `json:"expires_at"`
}

// account is an account as the store has it. What is secret is in config.Secret here too: fmt goes
// through the fields of a structure, and even through its pointers with some verbs, without calling the
// methods of what it finds in fields that are not exported, such as store.Private.
type account struct {
	Account
	epoch         string
	password      config.Secret // see verifier.encode; a later version may have another form
	usable        bool          // this version can check the password
	permissions   map[dns.Name]Permission
	legacyPermVer map[dns.Name]store.Version
	scopedPermVer map[dns.Name]store.Version
	groupPerms    map[string]GroupPermission
	tenants       map[string]TenantMember
	tokens        int
	used          *lastUse // the last time that it signed in; nil in an account that is not written yet

	// What an edit has to keep, with the fields that only later versions of the program know.
	data    json.RawMessage
	private config.Secret
	missing bool // the private part has not arrived yet
}

type tenant struct {
	Tenant
	members         map[string]TenantMember
	data            json.RawMessage
	invalidSuffixes bool
}

type token struct {
	Token
	account string
	digest  config.Secret // not set when nobody can use it
	used    *lastUse
}

// lastUse is when an account signed in, or when a token was used. It is only in the memory of this server,
// and the same one goes from a directory to the next while the item exists.
type lastUse struct {
	created time.Time // of the item: another one of the same name has another lastUse
	at      atomic.Int64
}

func (u *lastUse) set(now time.Time) { u.at.Store(now.UnixMilli()) }

func (u *lastUse) time() time.Time {
	if u == nil || u.at.Load() == 0 {
		return time.Time{}
	}
	return time.UnixMilli(u.at.Load()).UTC()
}

// public returns what everybody who may see the account sees.
func (a *account) public() Account {
	out := a.Account
	out.LastSignIn = a.used.time()
	return out
}

func (t *token) public() Token {
	out := t.Token
	out.LastUsed = t.used.time()
	return out
}

// directory has the accounts, permissions, tenants, and tokens of one moment. It never changes.
type directory struct {
	accounts map[string]*account
	tokens   map[string]*token
	tenants  map[string]*tenant
}

// administrators returns how many accounts other than the one given, if there is one, can be used to
// administer the server: active, and with a password that this server can check.
func (d *directory) administrators(except *account) (n int) {
	for _, a := range d.accounts {
		if a != except && a.Administrator && a.Active && a.usable {
			n++
		}
	}
	return n
}

// canLose returns ErrLastAdministrator if no other account could administer the server without this one.
func (d *directory) canLose(a *account) error {
	if a.Administrator && a.Active && d.administrators(a) == 0 {
		return ErrLastAdministrator
	}
	return nil
}

// reader gives the directory as the store has it now. The store says what changed before
// Commit or Apply returns; only then are the items read again, all of them: they change little, and
// a zone or an account takes others along when it is deleted.
type reader struct {
	store Store

	mu       sync.Mutex // also held while the items are read: nobody gets an old directory
	changes  *store.Subscription
	last     *directory // nil when it has to be read again
	privates map[store.Key]privatePart
	uses     map[store.Key]*lastUse
}

type privatePart struct {
	version store.Version
	content config.Secret
}

func newReader(s Store) *reader { return &reader{store: s, changes: s.Subscribe()} }

// use returns the lastUse of an item, and keeps it for the next directory.
func (r *reader) use(k store.Key, created time.Time, uses map[store.Key]*lastUse) *lastUse {
	u := r.uses[k]
	if u == nil || !u.created.Equal(created) {
		u = &lastUse{created: created}
	}
	uses[k] = u
	return u
}

func (r *reader) get(ctx context.Context) (*directory, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		changes := r.changes.Take()
		if changes.Missed || slices.ContainsFunc(changes.Keys, concerns) {
			r.last = nil
		}
		if r.last != nil {
			return r.last, nil
		}
		// What changes while the items are read, each kind in its own transaction, makes them be
		// read again.
		d, err := r.read(ctx)
		if err != nil {
			return nil, fmt.Errorf("read the accounts: %w", err)
		}
		r.last = d
	}
}

func concerns(k store.Key) bool {
	switch k.Kind {
	case store.KindAccount, store.KindPermission, store.KindScopedPermission,
		store.KindGroupPermission, store.KindTenant, store.KindTenantMember,
		store.KindToken, store.KindZone, store.KindRecordGroup:
		return true
	}
	return false
}

// read reads all the items. One that this version of the program cannot read, made by another
// server, gives access to nobody, and the others go on.
func (r *reader) read(ctx context.Context) (*directory, error) {
	privates, uses := map[store.Key]privatePart{}, map[store.Key]*lastUse{}
	d := &directory{
		accounts: map[string]*account{},
		tokens:   map[string]*token{},
		tenants:  map[string]*tenant{},
	}
	accounts, err := r.store.Items(ctx, store.Query{Kind: store.KindAccount})
	if err != nil {
		return nil, err
	}
	for _, item := range accounts {
		private, err := r.private(ctx, item, privates)
		if err != nil {
			return nil, err
		}
		a := readAccount(item, private)
		a.used = r.use(item.Key, a.Created, uses)
		d.accounts[item.Key.Account] = a
	}
	permissions, err := r.store.Items(ctx, store.Query{Kind: store.KindPermission})
	if err != nil {
		return nil, err
	}
	for _, item := range permissions {
		var data permissionData
		a := d.accounts[item.Key.Account]
		if a == nil || item.Key.View != "" {
			continue
		}
		a.legacyPermVer[item.Key.Zone] = item.Version
		if !decodeStrict(item.Value.Data, &data) || data.Role != Editor && data.Role != Viewer {
			continue
		}
		a.permissions[item.Key.Zone] = Permission{
			Zone:         item.Key.Zone,
			Role:         data.Role,
			ViewsMode:    ViewsModeAll,
			Capabilities: DefaultZoneCapabilities(data.Role),
			Version:      item.Version,
			scoped:       false,
		}
	}
	scopedPerms, err := r.store.Items(ctx, store.Query{Kind: store.KindScopedPermission})
	if err != nil {
		return nil, err
	}
	for _, item := range scopedPerms {
		a := d.accounts[item.Key.Account]
		if a == nil || item.Key.View != "" {
			continue
		}
		a.scopedPermVer[item.Key.Zone] = item.Version
		// Fail-closed: whenever a KindScopedPermission item exists for (account, zone),
		// any legacy KindPermission entry is superseded immediately even if this payload
		// contains fields only understood by a newer server version (D-0034, D-0070).
		delete(a.permissions, item.Key.Zone)
		p, ok := readScopedPermission(item)
		if !ok {
			continue
		}
		a.permissions[item.Key.Zone] = p
	}
	groupPerms, err := r.store.Items(ctx, store.Query{Kind: store.KindGroupPermission})
	if err != nil {
		return nil, err
	}
	for _, item := range groupPerms {
		var data groupPermissionData
		a := d.accounts[item.Key.Account]
		if a == nil || !dns.ValidRecordGroupName(item.Key.ID) || !decodeStrict(item.Value.Data, &data) {
			continue
		}
		if data.Role != GroupViewer && data.Role != GroupEditor && data.Role != GroupAdmin {
			continue
		}
		a.groupPerms[item.Key.ID] = GroupPermission{
			Group:   item.Key.ID,
			Role:    data.Role,
			Version: item.Version,
		}
	}
	tenants, err := r.store.Items(ctx, store.Query{Kind: store.KindTenant})
	if err != nil {
		return nil, err
	}
	for _, item := range tenants {
		if !store.ValidTenantSlug(item.Key.ID) {
			continue
		}
		t, ok := readTenant(item)
		if !ok {
			continue
		}
		d.tenants[item.Key.ID] = t
	}
	members, err := r.store.Items(ctx, store.Query{Kind: store.KindTenantMember})
	if err != nil {
		return nil, err
	}
	for _, item := range members {
		var data tenantMemberData
		a := d.accounts[item.Key.Account]
		if a == nil || !store.ValidTenantSlug(item.Key.ID) || !decodeStrict(item.Value.Data, &data) {
			continue
		}
		if data.Role != TenantViewer && data.Role != TenantEditor && data.Role != TenantAdmin {
			continue
		}
		tm := TenantMember{
			Tenant:  item.Key.ID,
			Account: item.Key.Account,
			Role:    data.Role,
			Version: item.Version,
		}
		a.tenants[item.Key.ID] = tm
		if t := d.tenants[item.Key.ID]; t != nil {
			t.members[item.Key.Account] = tm
		}
	}
	tokens, err := r.store.Items(ctx, store.Query{Kind: store.KindToken})
	if err != nil {
		return nil, err
	}
	for _, item := range tokens {
		a := d.accounts[item.Key.Account]
		if a == nil {
			continue
		}
		digest, err := r.private(ctx, item, privates)
		if err != nil {
			return nil, err
		}
		a.tokens++
		// The identifiers are random. If two accounts had the same one, the second would count.
		t := readToken(item, digest)
		t.used = r.use(item.Key, t.Created, uses)
		d.tokens[item.Key.ID] = t
	}
	r.privates, r.uses = privates, uses
	return d, nil
}

// private returns the private part of an item, not set if it cannot be used. It is only read again
// when the item has another version.
func (r *reader) private(ctx context.Context, item store.Item, read map[store.Key]privatePart) (config.Secret, error) {
	if item.PrivateMissing {
		return config.Secret{}, nil
	}
	part, ok := r.privates[item.Key]
	if !ok || part.version != item.Version {
		content, err := r.store.Private(ctx, item.Key)
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrPrivateMissing), errors.Is(err, store.ErrSecretDamaged):
			return config.Secret{}, nil
		case err != nil:
			return config.Secret{}, err
		}
		part = privatePart{version: item.Version, content: config.NewSecret(string(content.Reveal()))}
	}
	read[item.Key] = part
	return part.content, nil
}

func readAccount(item store.Item, private config.Secret) *account {
	a := &account{
		permissions:   map[dns.Name]Permission{},
		legacyPermVer: map[dns.Name]store.Version{},
		scopedPermVer: map[dns.Name]store.Version{},
		groupPerms:    map[string]GroupPermission{},
		tenants:       map[string]TenantMember{},
		data:          item.Value.Data,
		private:       private,
		missing:       item.PrivateMissing,
	}
	a.Name, a.Version = item.Key.Account, item.Version
	var data accountData
	if json.Unmarshal(item.Value.Data, &data) != nil || data.Epoch == "" {
		return a // not active
	}
	a.Administrator, a.Active, a.MustChangePassword = data.Administrator, data.Active, data.MustChangePassword
	a.Created, a.epoch = data.CreatedAt, data.Epoch
	var secret accountPrivate
	if json.Unmarshal([]byte(private.Reveal()), &secret) == nil {
		a.Email, a.password, a.usable = secret.Email, config.NewSecret(secret.Password), parseVerifier(secret.Password) != nil
	}
	return a
}

func readScopedPermission(item store.Item) (Permission, bool) {
	var data scopedPermissionData
	if !decodeStrict(item.Value.Data, &data) {
		return Permission{}, false
	}
	if data.Role != None && data.Role != Viewer && data.Role != Editor && data.Role != ZoneAdmin {
		return Permission{}, false
	}
	mode := data.ViewsMode
	if mode == "" {
		mode = ViewsModeAll
	}
	if mode != ViewsModeAll && mode != ViewsModeExplicit {
		return Permission{}, false
	}
	if data.Role == None && mode != ViewsModeExplicit {
		return Permission{}, false
	}
	var views map[string]Role
	if mode == ViewsModeExplicit {
		if len(data.Views) == 0 || len(data.Views) > store.MaxViewsPerZone+1 {
			return Permission{}, false
		}
		views = make(map[string]Role, len(data.Views))
		for k, v := range data.Views {
			if k != DefaultViewKey && !store.ValidViewName(k) {
				return Permission{}, false
			}
			if v != None && v != Viewer && v != Editor {
				return Permission{}, false
			}
			views[k] = v
		}
	} else if len(data.Views) > 0 {
		return Permission{}, false
	}
	caps := DefaultZoneCapabilities(data.Role)
	if data.Capabilities != nil {
		decoded := data.Capabilities.toZoneCapabilities(data.Role)
		switch data.Role {
		case None:
			if decoded.Any() {
				return Permission{}, false
			}
			caps = ZoneCapabilities{}
		case Viewer:
			if decoded.hasNonViewerCap() {
				return Permission{}, false
			}
			caps = ZoneCapabilities{DownloadCertificates: decoded.DownloadCertificates}
		default:
			caps = decoded
		}
	}
	var parsedRules []Rule
	if len(data.RecordRules) > 0 {
		var ok bool
		parsedRules, ok = parseTokenRules(data.RecordRules)
		if !ok {
			return Permission{}, false
		}
		for _, r := range parsedRules {
			_, base, _, err := ParseRulePattern(r.Pattern)
			if err != nil || !base.IsSubdomainOf(item.Key.Zone) {
				return Permission{}, false
			}
		}
		if data.Capabilities == nil {
			caps.ManageTSIG = false
			caps.ManageGroupsBinding = false
		}
	}
	return Permission{
		Zone:         item.Key.Zone,
		Role:         data.Role,
		ViewsMode:    mode,
		Views:        views,
		Capabilities: caps,
		RecordRules:  parsedRules,
		Version:      item.Version,
		scoped:       true,
	}, true
}

func readTenant(item store.Item) (*tenant, bool) {
	var data tenantData
	if json.Unmarshal(item.Value.Data, &data) != nil {
		return nil, false
	}
	invalidSuffixes := len(data.AllowedZoneSuffixes) > MaxTenantAllowedSuffixes
	suffixes := make([]string, 0, len(data.AllowedZoneSuffixes))
	for _, s := range data.AllowedZoneSuffixes {
		n, err := dns.ParseName(s)
		if err != nil || n.IsRoot() {
			invalidSuffixes = true
			continue
		}
		clean := strings.TrimSuffix(n.Lower().String(), ".")
		if !slices.Contains(suffixes, clean) {
			suffixes = append(suffixes, clean)
		}
	}
	created := data.CreatedAt
	if created.IsZero() {
		created = time.UnixMilli(int64(item.Version.Time)).UTC() //nolint:gosec // G115: 48-bit timestamp
	}
	return &tenant{
		Tenant: Tenant{
			Slug:                item.Key.ID,
			Name:                data.Name,
			Description:         data.Description,
			Quotas:              data.Quotas,
			AllowedZoneSuffixes: suffixes,
			Created:             created.UTC(),
			Version:             item.Version,
		},
		members:         map[string]TenantMember{},
		data:            item.Value.Data,
		invalidSuffixes: invalidSuffixes,
	}, true
}

func parseTokenRules(raw []tokenRuleData) ([]Rule, bool) {
	if len(raw) > MaxRules {
		return nil, false
	}
	out := make([]Rule, 0, len(raw))
	for _, r := range raw {
		canon, _, _, err := ParseRulePattern(r.Pattern)
		if err != nil || len(r.Types) == 0 || len(r.Types) > MaxRuleTypes {
			return nil, false
		}
		types := make([]dns.Type, 0, len(r.Types))
		for _, ts := range r.Types {
			t, err := dns.ParseType(ts)
			if err != nil || !ValidRuleType(t) {
				return nil, false
			}
			if !slices.Contains(types, t) {
				types = append(types, t)
			}
		}
		if len(types) == 0 {
			return nil, false
		}
		out = append(out, Rule{Pattern: canon, Types: types})
	}
	return out, true
}

func readToken(item store.Item, digest config.Secret) *token {
	t := &token{Token: Token{ID: item.Key.ID, Version: item.Version}, account: item.Key.Account}
	var data tokenData
	if !decodeStrict(item.Value.Data, &data) {
		return t
	}
	t.Name, t.Created = data.Name, data.CreatedAt
	if data.ExpiresAt != nil {
		t.Expires = *data.ExpiresAt
	}
	scope, ok := data.scope()
	if !ok {
		return t
	}
	t.Scope, t.digest = scope, digest
	return t
}

func (data *tokenData) scope() (Scope, bool) {
	s := Scope{Role: data.Role, AllZones: data.AllZones, ACMEOnly: data.ACMEOnly}
	for _, text := range data.Zones {
		zone, err := dns.ParseName(text)
		if err != nil || zone.IsRoot() {
			return Scope{}, false
		}
		s.Zones = append(s.Zones, zone.Lower())
	}
	if len(data.Views) > 0 {
		if data.ACMEOnly {
			return Scope{}, false
		}
		s.Views = make(map[dns.Name][]string, len(data.Views))
		for zText, vs := range data.Views {
			z, err := dns.ParseName(zText)
			if err != nil || z.IsRoot() || len(vs) == 0 || len(vs) > store.MaxViewsPerZone+1 {
				return Scope{}, false
			}
			cleanViews := make([]string, 0, len(vs))
			for _, v := range vs {
				if v != DefaultViewKey && !store.ValidViewName(v) {
					return Scope{}, false
				}
				if !slices.Contains(cleanViews, v) {
					cleanViews = append(cleanViews, v)
				}
			}
			s.Views[z.Lower()] = cleanViews
		}
	}
	if data.AllRecordGroups != nil {
		if data.ACMEOnly && *data.AllRecordGroups {
			return Scope{}, false
		}
		if *data.AllRecordGroups && len(data.RecordGroups) > 0 {
			return Scope{}, false
		}
		s.AllRecordGroups = *data.AllRecordGroups
		if !*data.AllRecordGroups && len(data.RecordGroups) == 0 {
			s.RecordGroups = []string{} // explicitly zero record groups
		}
	}
	if len(data.RecordGroups) > 0 {
		if data.ACMEOnly {
			return Scope{}, false
		}
		groups := make([]string, 0, len(data.RecordGroups))
		for _, g := range data.RecordGroups {
			if !dns.ValidRecordGroupName(g) {
				return Scope{}, false
			}
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
		s.RecordGroups = groups
	}
	if len(data.Capabilities) > 0 {
		if data.ACMEOnly {
			return Scope{}, false
		}
		// Preserve capability names (including future opt-in flags such as F20 manage_keys)
		// without failing closed on unknown names inside capabilities; unknown names simply
		// grant no F19 capability.
		caps := make([]string, 0, len(data.Capabilities))
		for _, c := range data.Capabilities {
			if c == "" {
				return Scope{}, false
			}
			if !slices.Contains(caps, c) {
				caps = append(caps, c)
			}
		}
		s.Capabilities = caps
	}
	if data.ACMEName != "" {
		name, err := dns.ParseName(data.ACMEName)
		if err != nil {
			return Scope{}, false
		}
		s.ACMEName = name.Lower()
	}
	if len(data.Rules) > 0 {
		if data.ACMEOnly {
			return Scope{}, false
		}
		rules, ok := parseTokenRules(data.Rules)
		if !ok {
			return Scope{}, false
		}
		s.Rules = rules
	}
	if data.ManageKeys || data.ExportPrivateKeys {
		if data.ACMEOnly || len(data.Rules) > 0 || len(data.Views) > 0 || len(data.Certificates) > 0 {
			return Scope{}, false
		}
		s.ManageKeys = data.ManageKeys
		s.ExportPrivateKeys = data.ExportPrivateKeys
	}
	if data.DownloadZoneCertificates || slices.Contains(s.Capabilities, "download_zone_certificates") || slices.Contains(s.Capabilities, "download_certificates") {
		if data.ACMEOnly {
			return Scope{}, false
		}
		s.DownloadZoneCertificates = true
	}
	if len(data.Certificates) > 0 {
		if data.ACMEOnly || len(data.Certificates) > MaxTokenCertificates {
			return Scope{}, false
		}
		certs := make([]string, 0, len(data.Certificates))
		for _, raw := range data.Certificates {
			norm, ok := parseCertID(raw)
			if !ok {
				return Scope{}, false
			}
			if !slices.Contains(certs, norm) {
				certs = append(certs, norm)
			}
		}
		s.Certificates = certs
	}
	return s, true
}

// decodeStrict refuses a field that it does not know: it may be a restriction that only a later
// version of the program, in another server, knows how to apply (D-0034).
func decodeStrict(b []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil
}

// encode returns v in JSON, with the fields that old has and v does not know: an edit made here must
// not delete what a later version of the program keeps in the account.
func encode(old json.RawMessage, v any) ([]byte, error) {
	fields := map[string]json.RawMessage{}
	if len(old) > 0 && json.Unmarshal(old, &fields) != nil {
		fields = map[string]json.RawMessage{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}
