package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// Permission is the role of an account in a zone.
type Permission struct {
	Zone    dns.Name
	Role    Role
	Version store.Version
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

// tokenRuleData is the persisted JSON form of one granular access rule on a token (F11, D-0057).
type tokenRuleData struct {
	Pattern string   `json:"pattern"`
	Types   []string `json:"types"`
}

// tokenData is the value of a token in the store. Its private part is the SHA-256 of its value, which
// has 256 random bits: a slow hash would add nothing.
type tokenData struct {
	Name      string          `json:"name"`
	Role      Role            `json:"role"`
	AllZones  bool            `json:"all_zones"` // apart from Zones, so that a list that is missing is not all of them
	Zones     []string        `json:"zones"`
	ACMEOnly  bool            `json:"acme_only"`
	ACMEName  string          `json:"acme_name"`
	Rules     []tokenRuleData `json:"rules,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt *time.Time      `json:"expires_at"`
}

// account is an account as the store has it. What is secret is in config.Secret here too: fmt goes
// through the fields of a structure, and even through its pointers with some verbs, without calling the
// methods of what it finds in fields that are not exported, such as store.Private.
type account struct {
	Account
	epoch       string
	password    config.Secret // see verifier.encode; a later version may have another form
	usable      bool          // this version can check the password
	permissions map[dns.Name]Permission
	tokens      int
	used        *lastUse // the last time that it signed in; nil in an account that is not written yet

	// What an edit has to keep, with the fields that only later versions of the program know.
	data    json.RawMessage
	private config.Secret
	missing bool // the private part has not arrived yet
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

// directory has the accounts, the permissions and the tokens of one moment. It never changes.
type directory struct {
	accounts map[string]*account
	tokens   map[string]*token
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
	case store.KindAccount, store.KindPermission, store.KindToken, store.KindZone:
		return true
	}
	return false
}

// read reads all the items. One that this version of the program cannot read, made by another
// server, gives access to nobody, and the others go on.
func (r *reader) read(ctx context.Context) (*directory, error) {
	privates, uses := map[store.Key]privatePart{}, map[store.Key]*lastUse{}
	d := &directory{accounts: map[string]*account{}, tokens: map[string]*token{}}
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
		if a == nil || item.Key.View != "" || !decodeStrict(item.Value.Data, &data) || data.Role != Editor && data.Role != Viewer {
			continue
		}
		a.permissions[item.Key.Zone] = Permission{Zone: item.Key.Zone, Role: data.Role, Version: item.Version}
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
	a := &account{permissions: map[dns.Name]Permission{}, data: item.Value.Data, private: private, missing: item.PrivateMissing}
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
		if err != nil {
			return Scope{}, false
		}
		s.Zones = append(s.Zones, zone.Lower())
	}
	if data.ACMEName != "" {
		name, err := dns.ParseName(data.ACMEName)
		if err != nil {
			return Scope{}, false
		}
		s.ACMEName = name.Lower()
	}
	if len(data.Rules) > 0 {
		if data.ACMEOnly || len(data.Rules) > MaxRules {
			return Scope{}, false
		}
		rules := make([]Rule, 0, len(data.Rules))
		for _, r := range data.Rules {
			canon, _, _, err := ParseRulePattern(r.Pattern)
			if err != nil || len(r.Types) == 0 || len(r.Types) > MaxRuleTypes {
				return Scope{}, false
			}
			types := make([]dns.Type, 0, len(r.Types))
			for _, ts := range r.Types {
				t, err := dns.ParseType(ts)
				if err != nil || !ValidRuleType(t) {
					return Scope{}, false
				}
				if !slices.Contains(types, t) {
					types = append(types, t)
				}
			}
			if len(types) == 0 {
				return Scope{}, false
			}
			rules = append(rules, Rule{Pattern: canon, Types: types})
		}
		s.Rules = rules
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
