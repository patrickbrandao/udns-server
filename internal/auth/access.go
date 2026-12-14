package auth

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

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
}

func (s *Scope) hasZone(zone dns.Name) bool {
	return s.AllZones || slices.ContainsFunc(s.Zones, zone.Equal)
}

// hasRecords reports whether the limit of ACME lets a set of records pass. Without a type, it is
// every set of the zone.
func (s *Scope) hasRecords(name dns.Name, t dns.Type) bool {
	const label = "\x0f_acme-challenge" // with its length, as in a message
	return !s.ACMEOnly || t == dns.TypeTXT && bytes.HasPrefix(name.Lower().AppendWire(nil), []byte(label)) &&
		name.IsSubdomainOf(s.ACMEName)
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
	// ManageTSIGKeys: the TSIG keys of the zone. Editor.
	ManageTSIGKeys
	// ManageZone: deleting it, DNSSEC and query log. Administrator.
	ManageZone
	// CreateZone is apart because who may not is told so, and not that the zone does not exist.
	CreateZone
	// ManageServer: accounts, permissions, servers, audit and all that is of no zone. Administrator.
	ManageServer
	// OwnAccount: the password and the tokens of the account itself. Only with a session: a token
	// that leaks must not be good to make others, which would outlive it.
	OwnAccount
)

// Request is something that a Caller wants to do.
type Request struct {
	Action Action
	Zone   dns.Name // for the actions on a zone
	// Name and Type say which set of records, in ReadRecords and EditRecords. Without a type, the
	// request is for the whole zone. An edit of several sets takes a request for each.
	Name dns.Name
	Type dns.Type
}

// grant is what a Caller has when it asks for something.
type grant struct {
	account *account
	scope   Scope
	session bool // signed in with the password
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

// check decides everything that anyone may do (specs/010). Nothing else in the server does.
func (g *grant) check(r Request) error {
	if g.session && g.account.MustChangePassword {
		return ErrPasswordChange
	}
	role := g.role(r.Zone)
	need := Administrator
	switch r.Action {
	case OwnAccount:
		if !g.session {
			return ErrForbidden
		}
		return nil
	case ManageServer:
		if !g.account.Administrator || g.scope.Role != Administrator || !g.scope.AllZones || g.scope.ACMEOnly {
			return ErrForbidden
		}
		return nil
	case CreateZone:
		if role != Administrator || g.scope.ACMEOnly {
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
		!records && r.Action != SeeZone && g.scope.ACMEOnly:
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
	// resolve returns what the caller has now, or ErrUnauthenticated.
	resolve func(*directory) (*grant, error)
}

func (c *Caller) grant(ctx context.Context) (*grant, error) {
	d, err := c.manager.reader.get(ctx)
	if err != nil {
		return nil, err
	}
	return c.resolve(d)
}

// Check returns nil if the caller may do what it asks for. The errors:
//
//   - ErrUnauthenticated: the session ended, the token expired or was deleted, the account is gone or is
//     not active;
//   - ErrPasswordChange: the password has to be changed first;
//   - ErrNotFound: the zone does not exist for this caller. For an administrator, it returns nil also
//     for a zone that does not exist;
//   - ErrForbidden: the caller may know of the zone, and not do this;
//   - any other: the accounts could not be read.
//
// It has to be called right before what it allows is done, and for each set of records of a change.
func (c *Caller) Check(ctx context.Context, r Request) error {
	g, err := c.grant(ctx)
	if err != nil {
		return err
	}
	return g.check(r)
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
}

// Identity returns who the caller is, also when its password has to be changed first.
func (c *Caller) Identity(ctx context.Context) (Identity, error) {
	g, err := c.grant(ctx)
	if err != nil {
		return Identity{}, err
	}
	return Identity{Account: g.account.public(), Session: g.session, ACMEOnly: g.scope.ACMEOnly}, nil
}

// Edit returns an edit of the store with the author and the source of the caller. It does not check
// what the caller may do.
func (c *Caller) Edit(items ...store.EditItem) store.Edit {
	return store.Edit{Author: c.author, Source: c.source, Items: items}
}
