package auth

import (
	"cmp"
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxTokens    = 100 // of an account
	maxTokenName = 64
)

// administer returns the accounts as they are now, if the caller may read them, with ManageServer, or change them, with
// ManageAccounts.
func (m *Manager) administer(ctx context.Context, c *Caller, action Action) (*directory, error) {
	g, d, err := c.resolve(ctx)
	if err == nil {
		err = g.check(Request{Action: action})
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// Accounts returns all the accounts, by name.
func (m *Manager) Accounts(ctx context.Context, c *Caller) ([]Account, error) {
	d, err := m.administer(ctx, c, ManageServer)
	if err != nil {
		return nil, err
	}
	out := make([]Account, 0, len(d.accounts))
	for _, a := range d.accounts {
		out = append(out, a.public())
	}
	slices.SortFunc(out, func(a, b Account) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// Account returns an account, or ErrNotFound.
func (m *Manager) Account(ctx context.Context, c *Caller, name string) (Account, error) {
	a, err := m.account(ctx, c, ManageServer, name)
	if err != nil {
		return Account{}, err
	}
	return a.public(), nil
}

func (m *Manager) account(ctx context.Context, c *Caller, action Action, name string) (*account, error) {
	d, err := m.administer(ctx, c, action)
	if err != nil {
		return nil, err
	}
	a := d.accounts[rules.Fold(name)]
	if a == nil {
		return nil, ErrNotFound
	}
	return a, nil
}

// Administrators returns how many accounts can administer the server. Zero, in a server that already
// had accounts, is what is left when servers that were apart each took one administrator away:
// see docs/accounts.md.
func (m *Manager) Administrators(ctx context.Context) (int, error) {
	d, err := m.reader.get(ctx)
	if err != nil {
		return 0, err
	}
	return d.administrators(nil), nil
}

// NewAccount is an account to create. Its password has to be changed on the first access.
type NewAccount struct {
	Name          string
	Email         string
	Administrator bool
	Password      config.Secret
}

// CreateAccount creates an account, active and without permissions.
func (m *Manager) CreateAccount(ctx context.Context, c *Caller, n NewAccount) (Account, error) {
	n.Name = rules.Fold(n.Name)
	if _, err := m.administer(ctx, c, ManageAccounts); err != nil {
		return Account{}, err
	}
	v, err := m.newAccount(ctx, n)
	if err != nil {
		return Account{}, err
	}
	m.writes.Lock()
	defer m.writes.Unlock()
	d, err := m.administer(ctx, c, ManageAccounts)
	if err != nil {
		return Account{}, err
	}
	return m.create(ctx, c, d, n, v)
}

// newAccount checks the fields of a new account and makes the verifier of its password.
func (m *Manager) newAccount(ctx context.Context, n NewAccount) (*verifier, error) {
	if err := field("username", rules.AccountName(n.Name)); err != nil {
		return nil, err
	}
	if n.Email != "" {
		if err := field("email", checkEmail(n.Email)); err != nil {
			return nil, err
		}
	}
	return m.newVerifier(ctx, "password", n.Name, n.Password)
}

// newVerifier checks a new password, which is in the given field, and makes its verifier.
func (m *Manager) newVerifier(ctx context.Context, name, username string, password config.Secret) (v *verifier, err error) {
	if err := field(name, checkPassword(username, password)); err != nil {
		return nil, err
	}
	err = m.gate.run(ctx, func() { v = newVerifier(m.derive, password) })
	return v, err
}

// create writes a new account. Who calls it holds writes.
func (m *Manager) create(ctx context.Context, c *Caller, d *directory, n NewAccount, v *verifier) (Account, error) {
	if d.accounts[n.Name] != nil {
		return Account{}, field("username", ErrExists)
	}
	a := &account{Account: Account{Name: n.Name, Email: n.Email, Administrator: n.Administrator, Active: true,
		MustChangePassword: true, Created: m.now().UTC().Truncate(time.Millisecond)}, epoch: newEpoch(), password: config.NewSecret(v.encode())}
	return m.write(ctx, c.Edit, a, true)
}

func newEpoch() string { return hex.EncodeToString(random(16)) }

// write writes an account that was changed, or is new, over the version that it has. edit is Caller.Edit, or says in another
// way who may do it. Who calls it holds writes.
func (m *Manager) write(ctx context.Context, edit func(...store.EditItem) store.Edit, a *account, private bool) (Account, error) {
	item := store.EditItem{Key: accountKey(a.Name), Base: a.Version}
	data, err := encode(a.data, accountData{Administrator: a.Administrator, Active: a.Active, MustChangePassword: a.MustChangePassword,
		CreatedAt: a.Created, Epoch: a.epoch})
	if err != nil {
		return Account{}, err
	}
	item.Value.Data = data
	if private {
		if item.Private, err = encode([]byte(a.private.Reveal()), accountPrivate{Password: a.password.Reveal(), Email: a.Email}); err != nil {
			return Account{}, err
		}
	}
	result, err := m.store.Commit(ctx, edit(item))
	if err != nil {
		return Account{}, err
	}
	a.Version = result.Version
	return a.public(), nil
}

func accountKey(name string) store.Key { return store.Key{Kind: store.KindAccount, Account: name} }

// conflict returns the error of the store for an item that is not in the version base any more.
func conflict(k store.Key, base, current store.Version) error {
	if base == current {
		return nil
	}
	return &store.ConflictError{Items: []store.Conflict{{Key: k, Current: &store.Item{Key: k, Version: current}}}}
}

// AccountChange is what to change in an account. What is nil stays.
type AccountChange struct {
	Email         *string // "" removes it
	Administrator *bool
	Active        *bool
	// Password has to be changed on the next access, and ends all the sessions of the account, and so
	// does a false Active. The tokens of the account stay, and do not count while it is not active. Nobody gives one to
	// the own account: that takes the current password, with ChangePassword.
	Password *config.Secret
}

// UpdateAccount changes an account that was read in the version base. Otherwise, the error is
// *store.ConflictError, with the current version and not the value.
func (m *Manager) UpdateAccount(ctx context.Context, c *Caller, name string, base store.Version, change AccountChange) (Account, error) {
	a, err := m.account(ctx, c, ManageAccounts, name)
	if err != nil {
		return Account{}, err
	}
	if change.Email != nil && *change.Email != "" {
		if err := field("email", checkEmail(*change.Email)); err != nil {
			return Account{}, err
		}
	}
	var v *verifier
	if change.Password != nil {
		if a.Name == c.author {
			return Account{}, field("password", ErrPasswordOwn)
		}
		if v, err = m.newVerifier(ctx, "password", a.Name, *change.Password); err != nil {
			return Account{}, err
		}
	}

	m.writes.Lock()
	defer m.writes.Unlock()
	d, err := m.administer(ctx, c, ManageAccounts)
	if err != nil {
		return Account{}, err
	}
	before := d.accounts[a.Name]
	if before == nil {
		return Account{}, ErrNotFound
	}
	if err := conflict(accountKey(a.Name), base, before.Version); err != nil {
		return Account{}, err
	}
	after := *before
	if change.Email != nil {
		after.Email = *change.Email
	}
	if change.Administrator != nil {
		after.Administrator = *change.Administrator
	}
	if change.Active != nil {
		after.Active = *change.Active
	}
	if v != nil {
		after.password, after.MustChangePassword = config.NewSecret(v.encode()), true
	}
	if v != nil || !after.Active || after.epoch == "" {
		after.epoch = newEpoch()
	}
	if !after.Administrator || !after.Active {
		if err := d.canLose(before); err != nil {
			return Account{}, err
		}
	}
	// Without a new password, a private part that has not arrived is not replaced: the store refuses
	// the edit (store.ErrPrivateMissing).
	return m.write(ctx, c.Edit, &after, v != nil || change.Email != nil && !before.missing)
}

// DeleteAccount deletes an account that was read in the version base, with its permissions, its tokens
// and the TSIG keys that it made.
func (m *Manager) DeleteAccount(ctx context.Context, c *Caller, name string, base store.Version) error {
	m.writes.Lock()
	defer m.writes.Unlock()
	d, err := m.administer(ctx, c, ManageAccounts)
	if err != nil {
		return err
	}
	a := d.accounts[rules.Fold(name)]
	if a == nil {
		return ErrNotFound
	}
	if err := conflict(accountKey(a.Name), base, a.Version); err != nil {
		return err
	}
	if err := d.canLose(a); err != nil {
		return err
	}
	_, err = m.store.Commit(ctx, c.Edit(store.EditItem{Key: accountKey(a.Name), Base: base}))
	return err
}

// ChangePassword changes the password of the account of a session, and ends its other sessions.
// A wrong current password counts as a failed login, and is a *FieldError with a *LoginError.
// The value is the one of the session.
func (m *Manager) ChangePassword(ctx context.Context, value config.Secret, address netip.Addr, current, password config.Secret) (Account, error) {
	c, err := m.Session(ctx, value)
	if err != nil {
		return Account{}, err
	}
	if err := field("password", checkPassword(c.author, password)); err != nil {
		return Account{}, err
	}
	// The place in the queue is of the account until the second hash is made too.
	attempt, err := m.limiter.begin(c.author, address)
	if err != nil {
		return Account{}, err
	}
	failed := false
	defer func() { attempt.end(failed) }()
	checked, err := m.match(ctx, c.author, current)
	failed = isWrong(err)
	switch {
	case failed:
		return Account{}, field("current", err)
	case err != nil:
		return Account{}, err
	case samePassword(password, current):
		return Account{}, field("password", ErrPasswordSame)
	}
	v, err := m.newVerifier(ctx, "password", c.author, password)
	if err != nil {
		return Account{}, err
	}

	m.writes.Lock()
	defer m.writes.Unlock()
	// own returns the account while the password checked is the current one. A temporary one is no reason to refuse.
	own := func(ctx context.Context) (*account, error) {
		g, err := c.grant(ctx)
		if err != nil {
			return nil, err
		}
		if g.account.epoch != checked.epoch {
			return nil, ErrUnauthenticated
		}
		return g.account, nil
	}
	before, err := own(ctx)
	if err != nil {
		return Account{}, err
	}
	after := *before
	after.password, after.MustChangePassword, after.epoch = config.NewSecret(v.encode()), false, newEpoch()
	// The session goes on in the new epoch, whatever comes with it before Commit returns.
	m.moveSession(value, func(s *session) { s.next = after.epoch })
	changed, err := m.write(ctx, func(items ...store.EditItem) store.Edit {
		return store.Edit{Author: c.author, Source: c.source, Items: items, Allowed: func(ctx context.Context) error {
			_, err := own(ctx)
			return err
		}}
	}, &after, true)
	m.moveSession(value, func(s *session) {
		if err == nil {
			s.epoch = s.next
		}
		s.next = ""
	})
	return changed, err
}

func (m *Manager) moveSession(value config.Secret, move func(*session)) {
	m.sessions.mu.Lock()
	defer m.sessions.mu.Unlock()
	if s := m.sessions.live[digestOf(value)]; s != nil {
		move(s)
	}
}

// ResetPassword gives an account a temporary password, which has to be changed on the next access, and
// ends its sessions. It is for who lost the access (specs/010). It does not make the account active, nor an
// administrator: the account returned says what it is.
func (m *Manager) ResetPassword(ctx context.Context, c *Caller, name string) (config.Secret, Account, error) {
	a, err := m.account(ctx, c, ManageAccounts, name)
	if err != nil {
		return config.Secret{}, Account{}, err
	}
	password := temporaryPassword()
	for checkPassword(a.Name, password) != nil { // the name may be one letter
		password = temporaryPassword()
	}
	changed, err := m.UpdateAccount(ctx, c, a.Name, a.Version, AccountChange{Password: &password})
	if err != nil {
		return config.Secret{}, Account{}, err
	}
	return password, changed, nil
}

// temporaryPassword draws 100 bits, in groups that can be read aloud.
func temporaryPassword() config.Secret {
	text := strings.ToLower(base32.StdEncoding.EncodeToString(random(15)))[:20]
	return config.NewSecret(text[:5] + "-" + text[5:10] + "-" + text[10:15] + "-" + text[15:])
}

// CreateFirstAdministrator creates the account of admin.username and admin.password, unless there is an
// active administrator (specs/010). It returns whether it did. Only a server with sync.new_group calls
// it. The password has to be changed on the first access.
//
// An account that already has this name is not changed: the error says that it exists.
func (m *Manager) CreateFirstAdministrator(ctx context.Context, username string, password config.Secret) (bool, error) {
	n := NewAccount{Name: rules.Fold(username), Administrator: true, Password: password}
	m.writes.Lock()
	defer m.writes.Unlock()
	d, err := m.reader.get(ctx)
	if err != nil || d.administrators(nil) > 0 {
		return false, err
	}
	v, err := m.newAccount(ctx, n)
	if err != nil {
		return false, err
	}
	_, err = m.create(ctx, m.local(store.SourceCLI, "server configuration"), d, n, v)
	return err == nil, err
}

// Permissions returns the permissions of an account, in the canonical order of the names of the zones.
func (m *Manager) Permissions(ctx context.Context, c *Caller, name string) ([]Permission, error) {
	a, err := m.account(ctx, c, ManageServer, name)
	if err != nil {
		return nil, err
	}
	return slices.SortedFunc(maps.Values(a.permissions), func(a, b Permission) int {
		return a.Zone.Compare(b.Zone)
	}), nil
}

func permissionKey(name string, zone dns.Name) store.Key {
	return store.Key{Kind: store.KindPermission, Zone: zone.Lower(), Account: name}
}

// SetPermission gives an account the role of editor or viewer in a zone. The version base is the one
// of the permission that it had there, or zero.
func (m *Manager) SetPermission(ctx context.Context, c *Caller, name string, zone dns.Name, role Role, base store.Version) (Permission, error) {
	if role != Editor && role != Viewer {
		return Permission{}, field("role", ErrRole)
	}
	data, err := json.Marshal(permissionData{Role: role})
	if err != nil {
		return Permission{}, err
	}
	a, err := m.account(ctx, c, ManageAccounts, name)
	if err != nil {
		return Permission{}, err
	}
	result, err := m.store.Commit(ctx, c.Edit(store.EditItem{Key: permissionKey(a.Name, zone), Base: base, Value: store.Value{Data: data}}))
	if errors.Is(err, store.ErrNoOwner) {
		return Permission{}, field("zone", ErrNoZone)
	}
	if err != nil {
		return Permission{}, err
	}
	return Permission{Zone: zone.Lower(), Role: role, Version: result.Version}, nil
}

// DeletePermission takes from an account the permission that it has in a zone, read in the version base.
func (m *Manager) DeletePermission(ctx context.Context, c *Caller, name string, zone dns.Name, base store.Version) error {
	a, err := m.account(ctx, c, ManageAccounts, name)
	if err != nil {
		return err
	}
	return m.remove(ctx, c, permissionKey(a.Name, zone), base)
}

// remove deletes an item. One that does not exist is ErrNotFound, whatever the version.
func (m *Manager) remove(ctx context.Context, c *Caller, k store.Key, base store.Version) error {
	_, err := m.store.Commit(ctx, c.Edit(store.EditItem{Key: k, Base: base}))
	var changed *store.ConflictError
	if errors.Is(err, store.ErrNotExist) || errors.As(err, &changed) && changed.Items[0].Current == nil {
		return ErrNotFound
	}
	return err
}

// own returns the account of a session and the accounts as they are now.
func (m *Manager) own(ctx context.Context, c *Caller) (*account, *directory, error) {
	g, d, err := c.resolve(ctx)
	if err == nil {
		err = g.check(Request{Action: OwnAccount})
	}
	if err != nil {
		return nil, nil, err
	}
	return g.account, d, nil
}

// Tokens returns the tokens of the account of the caller, by name.
func (m *Manager) Tokens(ctx context.Context, c *Caller) ([]Token, error) {
	a, d, err := m.own(ctx, c)
	if err != nil {
		return nil, err
	}
	out := make([]Token, 0, a.tokens)
	for _, t := range d.tokens {
		if t.account == a.Name {
			out = append(out, t.public())
		}
	}
	slices.SortFunc(out, func(a, b Token) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

// NewToken is a token to create.
type NewToken struct {
	Name    string // of no other token of the account
	Scope   Scope
	Expires time.Time // zero if it does not expire
}

// CreateToken creates a token of the account of the caller, which has to be a session. The value is
// only there now: the server keeps its hash alone.
//
// The scope cannot be more than what the account has today. Whatever the account loses later, the token
// loses too, at once: see Caller.Check.
func (m *Manager) CreateToken(ctx context.Context, c *Caller, n NewToken) (Token, config.Secret, error) {
	m.writes.Lock()
	defer m.writes.Unlock()
	t, value, err := m.createToken(ctx, c, n)
	if err != nil {
		return Token{}, config.Secret{}, err
	}
	return t, value, nil
}

func (m *Manager) createToken(ctx context.Context, c *Caller, n NewToken) (t Token, value config.Secret, err error) {
	a, d, err := m.own(ctx, c)
	if err != nil {
		return t, value, err
	}
	if a.tokens >= maxTokens {
		return t, value, ErrTokenLimit
	}
	if err := field("name", checkTokenName(n.Name)); err != nil {
		return t, value, err
	}
	for _, other := range d.tokens {
		if other.account == a.Name && other.Name == n.Name {
			return t, value, field("name", ErrExists)
		}
	}
	if err := m.checkScope(ctx, a, n.Scope); err != nil {
		return t, value, err
	}
	now := m.now().UTC().Truncate(time.Millisecond)
	data := tokenData{Name: n.Name, Role: n.Scope.Role, AllZones: n.Scope.AllZones, Zones: []string{}, ACMEOnly: n.Scope.ACMEOnly, CreatedAt: now}
	if !n.Scope.AllZones {
		for _, zone := range n.Scope.Zones {
			data.Zones = append(data.Zones, zone.Lower().String())
		}
	}
	if n.Scope.ACMEOnly && !n.Scope.ACMEName.IsRoot() {
		data.ACMEName = n.Scope.ACMEName.Lower().String()
	}
	if len(n.Scope.Rules) > 0 {
		data.Rules = make([]tokenRuleData, 0, len(n.Scope.Rules))
		for _, r := range n.Scope.Rules {
			canon, _, _, _ := ParseRulePattern(r.Pattern)
			types := make([]string, 0, len(r.Types))
			for _, t := range r.Types {
				ts := t.String()
				if !slices.Contains(types, ts) {
					types = append(types, ts)
				}
			}
			data.Rules = append(data.Rules, tokenRuleData{Pattern: canon, Types: types})
		}
	}
	if !n.Expires.IsZero() {
		expires := n.Expires.UTC().Truncate(time.Millisecond)
		if !now.Before(expires) {
			return t, value, field("expires_at", ErrExpired)
		}
		data.ExpiresAt = &expires
		t.Expires = expires
	}
	text, err := json.Marshal(data)
	if err != nil {
		return t, value, err
	}
	t.ID, value = newTokenValue()
	digest := digestOf(value)
	result, err := m.store.Commit(ctx, c.Edit(store.EditItem{Key: tokenKey(a.Name, t.ID), Value: store.Value{Data: text}, Private: digest[:]}))
	if err != nil {
		return t, value, err
	}
	t.Name, t.Created, t.Version = n.Name, now, result.Version
	t.Scope, _ = data.scope()
	return t, value, nil
}

func tokenKey(name, id string) store.Key {
	return store.Key{Kind: store.KindToken, Account: name, ID: id}
}

// checkScope refuses a token that could do more than its account, or nothing at all.
func (m *Manager) checkScope(ctx context.Context, a *account, s Scope) error {
	all := grant{account: a, scope: Scope{Role: Administrator, AllZones: true}}
	switch {
	case s.Role.rank() == 0:
		return field("role", ErrRole)
	case s.AllZones:
		best := Role("")
		if a.Administrator {
			best = Administrator
		}
		for _, p := range a.permissions {
			if p.Role.rank() > best.rank() {
				best = p.Role
			}
		}
		if best.rank() < s.Role.rank() {
			return field("role", ErrRoleAbove)
		}
		return checkScopeRules(s)
	case len(s.Zones) == 0:
		return field("zones", ErrZones)
	}
	named := !s.ACMEOnly || s.ACMEName.IsRoot()
	for i, zone := range s.Zones {
		role := all.role(zone)
		if role == "" {
			return &FieldError{Field: "zones", Err: ErrNoZone, Index: i}
		}
		// An administrator has a role also in the zones that do not exist.
		if _, err := m.store.Item(ctx, store.ZoneKey(zone)); errors.Is(err, store.ErrNotFound) {
			return &FieldError{Field: "zones", Err: ErrNoZone, Index: i}
		} else if err != nil {
			return err
		}
		if role.rank() < s.Role.rank() {
			return field("role", ErrRoleAbove)
		}
		named = named || s.ACMEName.IsSubdomainOf(zone)
	}
	if !named {
		return field("acme_name", ErrACMEName)
	}
	return checkScopeRules(s)
}

func checkScopeRules(s Scope) error {
	if len(s.Rules) == 0 {
		return nil
	}
	if s.ACMEOnly {
		return field("rules", ErrRulesWithACME)
	}
	if len(s.Rules) > MaxRules {
		return field("rules", ErrTooManyRules)
	}
	for i, rule := range s.Rules {
		_, base, _, err := ParseRulePattern(rule.Pattern)
		if err != nil {
			return &FieldError{Field: "rules", Err: ErrRulePattern, Index: i}
		}
		if len(rule.Types) == 0 || len(rule.Types) > MaxRuleTypes {
			return &FieldError{Field: "rules", Err: ErrRuleTypes, Index: i}
		}
		for _, t := range rule.Types {
			if !ValidRuleType(t) {
				return &FieldError{Field: "rules", Err: ErrRuleTypes, Index: i}
			}
		}
		if !s.AllZones && !slices.ContainsFunc(s.Zones, base.IsSubdomainOf) {
			return &FieldError{Field: "rules", Err: ErrRuleZone, Index: i}
		}
	}
	return nil
}

// DeleteToken deletes a token of the account of the caller, which has to be a session, read in the
// version base.
func (m *Manager) DeleteToken(ctx context.Context, c *Caller, id string, base store.Version) error {
	a, d, err := m.own(ctx, c)
	if err != nil {
		return err
	}
	t := d.tokens[id]
	if t == nil || t.account != a.Name {
		return ErrNotFound
	}
	return m.remove(ctx, c, tokenKey(a.Name, id), base)
}
