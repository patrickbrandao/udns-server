package auth

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	// MaxRules is the maximum number of granular access rules on a token or TSIG key (F11, D-0057).
	MaxRules = 64
	// MaxRuleTypes is the maximum number of DNS record types allowed in a single granular rule.
	MaxRuleTypes = 64
	// maxRulePatternLen matches maxNameText (RFC 1035 escaped form of a 255-byte DNS name).
	maxRulePatternLen = 1010
)

// Rule restricts a token or TSIG key to records matching Pattern and Types (F11, specs/013, D-0057).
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

// Roles (D-0021). An administrator has that role in every zone.
const (
	Administrator Role = "administrator"
	Editor        Role = "editor"
	Viewer        Role = "viewer"
)

// rank orders the roles. Anything else has no access at all.
func (r Role) rank() int {
	switch r {
	case Administrator:
		return 3
	case Editor:
		return 2
	case Viewer:
		return 1
	}
	return 0
}

// AtLeast reports whether the role does all that the other one does. A role that is not one of the three does
// nothing.
func (r Role) AtLeast(other Role) bool { return r.rank() > 0 && r.rank() >= other.rank() }

// lower returns the role that does less.
func lower(a, b Role) Role {
	if a.rank() < b.rank() {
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
	// ACMEOnly leaves only the TXT records whose first label is _acme-challenge (specs/013), below
	// ACMEName. The root, which is the zero value, sets no limit.
	ACMEOnly bool
	ACMEName dns.Name
	// Rules optionally restricts record access to specific domain patterns and record types (F11, D-0057).
	// When non-empty, access is fail-closed and mutually exclusive with ACMEOnly.
	Rules []Rule
}

func (s *Scope) hasZone(zone dns.Name) bool {
	return s.AllZones || slices.ContainsFunc(s.Zones, zone.Equal)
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

// Actions, from the table of specs/010.
const (
	_ Action = iota
	// SeeZone: the zone in lists, its state and its DS records. Viewer.
	SeeZone
	// ReadRecords: records and history. Viewer.
	ReadRecords
	// EditRecords: also restoring. Editor.
	EditRecords
	// ManageTSIGKeys: creating and deleting TSIG keys of the zone. Editor, and only with a session: see ManageAccounts.
	ManageTSIGKeys
	// ManageZone: deleting it, DNSSEC and query log. Administrator.
	ManageZone
	// CreateZone is apart because who may not is told so, and not that the zone does not exist.
	CreateZone
	// ManageServer: reading the accounts and their permissions, and all that is of no zone. Administrator.
	ManageServer
	// ManageAccounts: creating, changing and deleting accounts and permissions. Administrator, and only with a session:
	// a token that leaks must not be good for anything that outlives it (D-0053). The command line may too.
	ManageAccounts
	// OwnAccount: the password and the tokens of the account itself. Only with a session, for the same reason.
	OwnAccount
	// ReadRecordGroup: read Record Groups, their RRsets, history, and visible linked zones (specs/021, F18; prepared for F19).
	ReadRecordGroup
	// EditRecordGroup: edit Record Group metadata, RRsets, batches, and restore (specs/021, F18; prepared for F19).
	EditRecordGroup
	// ManageRecordGroup: create and delete Record Groups (specs/021, F18; prepared for F19).
	ManageRecordGroup
)

// Request is something that a Caller wants to do.
type Request struct {
	Action Action
	Zone   dns.Name // for the actions on a zone
	// Group identifies the Record Group for ReadRecordGroup, EditRecordGroup, and ManageRecordGroup (F18/F19).
	Group string
	// Name and Type say which set of records, in ReadRecords and EditRecords. Without a type, the
	// request is for the whole zone. An edit of several sets takes a request for each.
	Name dns.Name
	Type dns.Type
	// Account says whose token it is, in OwnAccount. "" is the one of the caller.
	Account string
}

// grant is what a Caller has when it asks for something.
type grant struct {
	account *account
	scope   Scope
	session bool // signed in with the password
	// operator: the command line, which is of no account.
	operator bool
}

// role returns what the grant gives in a zone.
func (g *grant) role(zone dns.Name) Role {
	if !g.scope.hasZone(zone) {
		return ""
	}
	if g.account.Administrator {
		return lower(Administrator, g.scope.Role)
	}
	return lower(g.account.permissions[zone.Lower()].Role, g.scope.Role)
}

// hasAnyZoneRole reports whether g grants at least minRole in at least one zone
// without ACMEOnly or granular Rules restrictions.
func (g *grant) hasAnyZoneRole(minRole Role) bool {
	if g.operator {
		return true
	}
	if g.scope.ACMEOnly || len(g.scope.Rules) > 0 || !g.scope.Role.AtLeast(minRole) {
		return false
	}
	if g.account.Administrator {
		return g.scope.AllZones || len(g.scope.Zones) > 0
	}
	if g.scope.AllZones {
		for _, p := range g.account.permissions {
			if p.Role.AtLeast(minRole) {
				return true
			}
		}
		return false
	}
	for _, z := range g.scope.Zones {
		if p, ok := g.account.permissions[z.Lower()]; ok && p.Role.AtLeast(minRole) {
			return true
		}
	}
	return false
}

// check decides everything that anyone may do (specs/010). Nothing else in the server does.
func (g *grant) check(r Request) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	role := g.role(r.Zone)
	need := Administrator
	person := g.session || g.operator // and not a token or a key
	switch r.Action {
	case OwnAccount:
		if g.operator && r.Account != "" || g.session && (r.Account == "" || r.Account == g.account.Name) {
			return nil
		}
		return ErrForbidden
	case ManageServer, ManageAccounts:
		if r.Action == ManageAccounts && !person {
			return ErrForbidden
		}
		if !g.account.Administrator || g.scope.Role != Administrator || !g.scope.AllZones || g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		return nil
	case ReadRecordGroup:
		if !g.hasAnyZoneRole(Viewer) {
			return ErrForbidden
		}
		return nil
	case EditRecordGroup, ManageRecordGroup:
		if !g.account.Administrator || g.scope.Role != Administrator || !g.scope.AllZones || g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		return nil
	case CreateZone:
		if role != Administrator || g.scope.ACMEOnly || len(g.scope.Rules) > 0 {
			return ErrForbidden
		}
		return nil
	case SeeZone, ReadRecords:
		need = Viewer
	case EditRecords, ManageTSIGKeys:
		need = Editor
	case ManageZone:
	default:
		return ErrForbidden
	}
	switch records := r.Action == ReadRecords || r.Action == EditRecords; {
	case role.rank() == 0:
		return ErrNotFound
	case role.rank() < need.rank(), records && !g.scope.hasRecords(r.Name, r.Type),
		!records && r.Action != SeeZone && (g.scope.ACMEOnly || len(g.scope.Rules) > 0), r.Action == ManageTSIGKeys && !person:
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
//   - ErrNotFound: the zone does not exist for this caller. For an administrator, it returns nil also
//     for a zone that does not exist;
//   - ErrForbidden: the caller may know of the zone, and not do this;
//   - any other: the accounts could not be read.
//
// It has to be called right before what it allows is done, and with each set of records of a change. A change is checked
// again in its turn to be written: see Edit.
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

// Role returns the role of the caller in a zone, or "" if it may not know that the zone exists.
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
}

// Identity returns who the caller is, also when its password has to be changed first.
func (c *Caller) Identity(ctx context.Context) (Identity, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return Identity{}, err
	}
	return Identity{Account: g.account.public(), Session: g.session, ACMEOnly: g.scope.ACMEOnly, HasRules: len(g.scope.Rules) > 0}, nil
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
		return Request{Action: EditRecords, Zone: k.Zone, Name: k.Name, Type: k.Type}
	case store.KindZone:
		if item.Base.IsZero() && !item.Value.IsZero() {
			return Request{Action: CreateZone, Zone: k.Zone}
		}
		return Request{Action: ManageZone, Zone: k.Zone}
	case store.KindDNSSEC, store.KindDNSSECKey:
		return Request{Action: ManageZone, Zone: k.Zone}
	case store.KindTSIGKey:
		return Request{Action: ManageTSIGKeys, Zone: k.Zone}
	case store.KindAccount, store.KindPermission:
		return Request{Action: ManageAccounts}
	case store.KindToken:
		return Request{Action: OwnAccount, Account: k.Account}
	case store.KindServer:
		return Request{Action: ManageServer}
	case store.KindRecordGroup:
		if item.Base.IsZero() || item.Value.IsZero() {
			return Request{Action: ManageRecordGroup, Group: k.ID}
		}
		return Request{Action: EditRecordGroup, Group: k.ID}
	case store.KindGroupRRset:
		return Request{Action: EditRecordGroup, Group: k.ID}
	}
	return Request{}
}
