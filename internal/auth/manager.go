package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Options of a Manager. The zero value has the defaults.
type Options struct {
	SessionIdle time.Duration // auth.session_idle; 30 minutes
	SessionMax  time.Duration // auth.session_max; 24 hours
	// Hash replaces Argon2id, which is nil. Only for the tests of other packages, which check hundreds of passwords.
	Hash func(password, salt []byte) []byte
	// KeyPolicy optionally configures F23 private-key download/export controls. When nil,
	// Manager.KeyPolicy() returns DefaultKeyPolicy() while legacy F20 Check() actions retain
	// pre-F23 reauth enforcement until SetKeyPolicy is called.
	KeyPolicy *KeyPolicy
}

// Store is what this package uses of store.Store.
type Store interface {
	Item(ctx context.Context, k store.Key) (store.Item, error)
	Items(ctx context.Context, q store.Query) ([]store.Item, error)
	Private(ctx context.Context, k store.Key) (store.Private, error)
	Commit(ctx context.Context, e store.Edit) (store.Result, error)
	Subscribe() *store.Subscription
	ZoneInfo(zone store.Key) (store.ZoneInfo, bool)
	ZoneInfos() []store.ZoneInfo
	RecordGroup(name string) (store.RecordGroupInfo, bool)
	RecordGroups(search string) []store.RecordGroupInfo
	TenantResourceCounts(tenantSlug string) (zones, rrsets, groups int)
}

// Manager has the accounts of a store and the sessions of this server. Its methods may be called
// concurrently.
type Manager struct {
	store    Store
	reader   *reader
	options  Options
	limiter  *limiter
	gate     *gate
	sessions sessions
	decoy    config.Secret // the verifier of no password

	// What tests replace.
	now    func() time.Time
	derive kdf

	// writes is held from before the accounts are read until a change of them is in the database, so that
	// two changes cannot each count on the administrator that the other one takes away.
	writes sync.Mutex

	policyMu          sync.RWMutex
	keyPolicy         KeyPolicy
	keyPolicyExplicit bool
}

// New returns a Manager. The caller must call its Close, before the one of the store.
func New(s Store, o Options) *Manager {
	derive := argon2id
	if o.Hash != nil {
		derive = func(password, salt []byte, _ params) []byte { return o.Hash(password, salt) }
	}
	return newManager(s, o, time.Now, derive)
}

func newManager(s Store, o Options, now func() time.Time, derive kdf) *Manager {
	if o.SessionIdle <= 0 {
		o.SessionIdle = 30 * time.Minute
	}
	if o.SessionMax <= 0 {
		o.SessionMax = 24 * time.Hour
	}
	policy := DefaultKeyPolicy()
	policyExplicit := false
	if o.KeyPolicy != nil {
		policy = *o.KeyPolicy
		policyExplicit = true
	}
	return &Manager{store: s, reader: newReader(s), options: o, limiter: newLimiter(now), gate: newGate(), decoy: config.NewSecret(decoy().encode()),
		sessions: sessions{live: map[[sha256.Size]byte]*session{}}, now: now, derive: derive,
		keyPolicy: policy, keyPolicyExplicit: policyExplicit}
}

// Close stops following the store.
func (m *Manager) Close() { m.reader.changes.Close() }

// sessionsOfAccount is how many sessions an account may have in this server. Another login ends the one
// that has been without use for the longest time.
const sessionsOfAccount = 100

// ReauthWindow is the maximum time a recent password confirmation remains valid on a web
// session before exporting private keys or rotating master.key (specs/020 §2, D-0071).
const ReauthWindow = 5 * time.Minute

// sessions are the web sessions of this server, by the SHA-256 of their values.
type sessions struct {
	mu   sync.Mutex
	live map[[sha256.Size]byte]*session
}

type session struct {
	account       string
	created, used time.Time
	// reauthAt records when the user explicitly confirmed the current password in this session.
	// It is zero on initial Login so an unattended browser session cannot export private keys
	// or rotate master.key without confirming the password first (specs/020 §2).
	reauthAt time.Time
	// epoch is the one of the account when the session began. While the session changes the password,
	// next is the one that the account will have.
	epoch, next string
}

// over reports whether the session no longer counts. Who calls it holds sessions.mu.
func (m *Manager) over(s *session, a *account) bool {
	now := m.now()
	return now.Sub(s.used) >= m.options.SessionIdle || now.Sub(s.created) >= m.options.SessionMax ||
		a == nil || !a.Active || a.epoch != s.epoch && (s.next == "" || a.epoch != s.next)
}

// Session is a session that has just begun.
type Session struct {
	// Value goes in the cookie, and nowhere else. This server does not keep it.
	Value   config.Secret
	Account Account
	Expires time.Time // used or not
}

// Login checks a password and begins a session. The address is the one of the client, as specs/003
// tells it apart from the proxies. The errors:
//
//   - *LoginError: wrong name or password, or an account that is not active. Nothing tells which: not
//     the text, nor the time, since a password is always checked, against a decoy if need be;
//   - *WaitError and ErrBusy: nothing was checked, and the account was not looked up either;
//   - the one of ctx, or of the store.
func (m *Manager) Login(ctx context.Context, username string, password config.Secret, address netip.Addr) (Session, error) {
	name := rules.Fold(username)
	a, err := m.checkPassword(ctx, name, password, address)
	if err != nil {
		return Session{}, err
	}
	value := config.NewSecret(hex.EncodeToString(random(32)))
	now := m.now()
	s := &session{account: name, created: now, used: now, epoch: a.epoch}

	m.sessions.mu.Lock()
	defer m.sessions.mu.Unlock()
	count, oldest := 0, [sha256.Size]byte{}
	for key, other := range m.sessions.live {
		switch {
		case now.Sub(other.used) >= m.options.SessionIdle, now.Sub(other.created) >= m.options.SessionMax:
			delete(m.sessions.live, key)
		case other.account == name:
			if count == 0 || other.used.Before(m.sessions.live[oldest].used) {
				oldest = key
			}
			count++
		}
	}
	if count >= sessionsOfAccount {
		delete(m.sessions.live, oldest)
	}
	m.sessions.live[digestOf(value)] = s
	a.used.set(now)
	return Session{Value: value, Account: a.public(), Expires: now.Add(m.options.SessionMax)}, nil
}

// checkPassword returns the account if the password is the right one. Every failure counts.
func (m *Manager) checkPassword(ctx context.Context, name string, password config.Secret, address netip.Addr) (*account, error) {
	attempt, err := m.limiter.begin(name, address)
	if err != nil {
		return nil, err
	}
	a, err := m.match(ctx, name, password)
	attempt.end(isWrong(err))
	return a, err
}

// isWrong reports whether an error is of a wrong name or password, and not of something that kept it from being checked.
func isWrong(err error) bool {
	var wrong *LoginError
	return errors.As(err, &wrong)
}

// match does the same without counting. Who calls it has an attempt in progress.
func (m *Manager) match(ctx context.Context, name string, password config.Secret) (*account, error) {
	var before *account
	var matches bool
	var unread error
	err := m.gate.run(ctx, func() {
		var d *directory
		if d, unread = m.reader.get(ctx); unread != nil {
			return
		}
		expected := m.decoy
		if before = d.accounts[name]; before != nil && before.usable {
			expected = before.password
		}
		matches = parseVerifier(expected.Reveal()).matches(m.derive, password) && expected != m.decoy
	})
	if err == nil {
		err = unread
	}
	if err != nil {
		return nil, err
	}
	// The account may have changed while the password was being checked.
	d, err := m.reader.get(ctx)
	if err != nil {
		return nil, err
	}
	a := d.accounts[name]
	if !matches || a == nil || !a.Active || a.epoch != before.epoch {
		e := &LoginError{}
		if before != nil {
			e.Account = name
		}
		return nil, e
	}
	return a, nil
}

// Session returns the caller of a session, given the value of its cookie, and counts as use of it.
// The error is ErrUnauthenticated if it does not count any more.
func (m *Manager) Session(ctx context.Context, value config.Secret) (*Caller, error) {
	return m.session(ctx, value, true)
}

// PeekSession is the same, for the requests that the page makes by itself: they do not keep alive
// the session of somebody who left.
func (m *Manager) PeekSession(ctx context.Context, value config.Secret) (*Caller, error) {
	return m.session(ctx, value, false)
}

func (m *Manager) session(ctx context.Context, value config.Secret, use bool) (*Caller, error) {
	key := digestOf(value)
	resolve := func(ctx context.Context) (*grant, *directory, error) {
		m.sessions.mu.Lock()
		defer m.sessions.mu.Unlock()
		s := m.sessions.live[key]
		if s == nil {
			return nil, nil, ErrUnauthenticated
		}
		// With the sessions held: accounts read before a change of the password, and compared with the session after it,
		// would end the session that made the change.
		d, err := m.reader.get(ctx)
		if err != nil {
			return nil, nil, err
		}
		a := d.accounts[s.account]
		if m.over(s, a) {
			delete(m.sessions.live, key)
			return nil, nil, ErrUnauthenticated
		}
		now := m.now()
		if use { // only now: a caller that is kept does not keep the session alive
			s.used, use = now, false
		}
		var reauthValid bool
		var reauthExpires time.Time
		if !s.reauthAt.IsZero() {
			if elapsed := now.Sub(s.reauthAt); elapsed >= 0 && elapsed <= ReauthWindow {
				reauthValid = true
				reauthExpires = s.reauthAt.Add(ReauthWindow)
			}
		}
		policy, policyExplicit := m.keyPolicySnapshot()
		return &grant{
			account:        a,
			scope:          Scope{Role: Administrator, AllZones: true, AllRecordGroups: true},
			session:        true,
			reauthValid:    reauthValid,
			reauthExpires:  reauthExpires,
			dir:            d,
			store:          m.store,
			policy:         policy,
			policyExplicit: policyExplicit,
		}, d, nil
	}
	markReauth := func(ctx context.Context, expectedEpoch string) (time.Time, error) {
		m.sessions.mu.Lock()
		defer m.sessions.mu.Unlock()
		s := m.sessions.live[key]
		if s == nil {
			return time.Time{}, ErrUnauthenticated
		}
		d, err := m.reader.get(ctx)
		if err != nil {
			return time.Time{}, err
		}
		a := d.accounts[s.account]
		if m.over(s, a) {
			delete(m.sessions.live, key)
			return time.Time{}, ErrUnauthenticated
		}
		if a.epoch != expectedEpoch {
			return time.Time{}, ErrUnauthenticated
		}
		if a.MustChangePassword {
			return time.Time{}, ErrPasswordChange
		}
		now := m.now()
		s.used = now
		s.reauthAt = now
		return now.Add(ReauthWindow), nil
	}
	g, _, err := resolve(ctx)
	if err != nil {
		return nil, err
	}
	return &Caller{manager: m, source: store.SourceWeb, author: g.account.Name, resolve: resolve, markReauth: markReauth}, nil
}

// Reauthenticate confirms the current password of an active web session and enables recent
// password confirmation for ReauthWindow, returning its expiration timestamp (specs/020 §2).
//
// The errors:
//   - ErrUnauthenticated: caller is nil, or the session/token is no longer active;
//   - ErrForbidden: caller is not a web session (token, TSIG key, or local operator);
//   - ErrPasswordChange: the account must change its temporary password first;
//   - *LoginError: wrong password, or account deactivated/epoch changed during verification;
//   - *WaitError, ErrBusy: rate limit or password queue full;
//   - the error of ctx or of the store.
func (m *Manager) Reauthenticate(ctx context.Context, caller *Caller, password config.Secret, address netip.Addr) (time.Time, error) {
	if caller == nil || caller.manager != m {
		return time.Time{}, ErrUnauthenticated
	}
	g, err := caller.grant(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !g.session || caller.markReauth == nil {
		return time.Time{}, ErrForbidden
	}
	if g.account.MustChangePassword {
		return time.Time{}, ErrPasswordChange
	}
	checked, err := m.checkPassword(ctx, g.account.Name, password, address)
	if err != nil {
		return time.Time{}, err
	}
	return caller.markReauth(ctx, checked.epoch)
}

// EndSession ends a session, if it exists.
func (m *Manager) EndSession(value config.Secret) {
	m.sessions.mu.Lock()
	defer m.sessions.mu.Unlock()
	delete(m.sessions.live, digestOf(value))
}

// digestOf returns what is kept of a token or of the value of a session. They are random, and long
// enough for nobody to find them from it.
func digestOf(value config.Secret) [sha256.Size]byte { return sha256.Sum256([]byte(value.Reveal())) }

// The value of a token is tokenPrefix, its identifier, "_" and 64 random hexadecimal digits. The
// prefix lets a program that looks for leaked secrets find it, and the identifier says which one to delete.
const (
	tokenPrefix = "udns_"
	tokenIDSize = 16
	tokenSize   = len(tokenPrefix) + tokenIDSize + 1 + 64
)

// newTokenValue draws a token.
func newTokenValue() (id string, value config.Secret) {
	id = hex.EncodeToString(random(tokenIDSize / 2))
	return id, config.NewSecret(tokenPrefix + id + "_" + hex.EncodeToString(random(32)))
}

// tokenID returns the identifier in the value of a token, or "" if it is not one.
func tokenID(value config.Secret) string {
	text := value.Reveal()
	if len(text) != tokenSize || !strings.HasPrefix(text, tokenPrefix) {
		return ""
	}
	return text[len(tokenPrefix):][:tokenIDSize]
}

// Token returns the caller of an API token. The source says where it came: store.SourceAPI or
// store.SourceMCP. The error is ErrUnauthenticated if the token is not good, for whatever reason.
func (m *Manager) Token(ctx context.Context, value config.Secret, source store.Source) (*Caller, error) {
	id := tokenID(value)
	if id == "" {
		return nil, ErrUnauthenticated
	}
	digest := digestOf(value)
	resolve := func(ctx context.Context) (*grant, *directory, error) {
		d, err := m.reader.get(ctx)
		if err != nil {
			return nil, nil, err
		}
		t := d.tokens[id]
		if t == nil || !t.digest.Equal(config.NewSecret(string(digest[:]))) || !t.Expires.IsZero() && !m.now().Before(t.Expires) {
			return nil, nil, ErrUnauthenticated
		}
		g, d, err := grantOf(d, m.store, t.account, t.Scope)
		if err != nil {
			return nil, nil, err
		}
		g.isMCP = source == store.SourceMCP
		g.policy, g.policyExplicit = m.keyPolicySnapshot()
		return g, d, nil
	}
	g, d, err := resolve(ctx)
	if err != nil {
		return nil, err
	}
	d.tokens[id].used.set(m.now())
	return &Caller{manager: m, source: source, author: g.account.Name, resolve: resolve}, nil
}

// grantOf returns what an account has within a scope.
func grantOf(d *directory, s Store, name string, scope Scope) (*grant, *directory, error) {
	a := d.accounts[name]
	if a == nil || !a.Active {
		return nil, nil, ErrUnauthenticated
	}
	return &grant{account: a, scope: scope, dir: d, store: s}, d, nil
}

// Key returns the caller of a TSIG key: whoever checked the signature says which account made
// the key, and its scope, with the zone of the key alone (specs/013).
func (m *Manager) Key(account string, scope Scope) *Caller {
	scope.ManageKeys = false
	scope.ExportPrivateKeys = false
	scope.DownloadZoneCertificates = false
	scope.Certificates = nil
	return &Caller{manager: m, source: store.SourceDNSUpdate, author: account, resolve: func(ctx context.Context) (*grant, *directory, error) {
		d, err := m.reader.get(ctx)
		if err != nil {
			return nil, nil, err
		}
		g, d, err := grantOf(d, m.store, account, scope)
		if err != nil {
			return nil, nil, err
		}
		g.tsigKey = true
		g.policy, g.policyExplicit = m.keyPolicySnapshot()
		return g, d, nil
	}}
}

// Operator returns the caller of the command line: who has the data folder of the server may do
// everything that an administrator does.
func (m *Manager) Operator() *Caller { return m.local(store.SourceCLI, "local operator") }

// local returns a caller that is of this server and has no account. The names of accounts have no
// spaces: the history cannot take one for the other.
func (m *Manager) local(source store.Source, author string) *Caller {
	return &Caller{manager: m, source: source, author: author, resolve: func(ctx context.Context) (*grant, *directory, error) {
		d, err := m.reader.get(ctx)
		if err != nil {
			return nil, nil, err
		}
		policy, policyExplicit := m.keyPolicySnapshot()
		g := &grant{
			account:        &account{Account: Account{Administrator: true, Active: true}},
			scope:          Scope{Role: Administrator, AllZones: true, AllRecordGroups: true},
			operator:       true,
			dir:            d,
			store:          m.store,
			policy:         policy,
			policyExplicit: policyExplicit,
		}
		return g, d, nil
	}}
}
