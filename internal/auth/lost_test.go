package auth

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// Who loses the permission while a change waits for its turn to be written does not make it. The store waits, and what takes
// the permission away comes first: nothing here depends on time.
func TestLostWhileWaiting(t *testing.T) {
	ctx := t.Context()
	yes := true
	// The versions are the ones of before: the permission comes before the conflict.
	changes := map[string]func(x *tester, c *Caller, value config.Secret) error{
		"create an account": func(x *tester, c *Caller, _ config.Secret) error {
			return second(x.CreateAccount(ctx, c, NewAccount{Name: "new", Administrator: true, Password: secret(testPassword)}))
		},
		"update an account": func(x *tester, c *Caller, _ config.Secret) error {
			a := must[Account](t)(x.Account(ctx, c, "other"))
			return second(x.UpdateAccount(ctx, c, "other", a.Version, AccountChange{Administrator: &yes}))
		},
		"reset a password": func(x *tester, c *Caller, _ config.Secret) error { return third(x.ResetPassword(ctx, c, "other")) },
		"delete an account": func(x *tester, c *Caller, _ config.Secret) error {
			return x.DeleteAccount(ctx, c, "other", must[Account](t)(x.Account(ctx, c, "other")).Version)
		},
		"give a permission": func(x *tester, c *Caller, _ config.Secret) error {
			return second(x.SetPermission(ctx, c, "other", zoneB, Editor, store.Version{}))
		},
		"take a permission away": func(x *tester, c *Caller, _ config.Secret) error {
			return x.DeletePermission(ctx, c, "other", zoneA, must[[]Permission](t)(x.Permissions(ctx, c, "other"))[0].Version)
		},
		"create a token": func(x *tester, c *Caller, _ config.Secret) error {
			return third(x.CreateToken(ctx, c, NewToken{Name: "new", Scope: Scope{Role: Viewer, AllZones: true}}))
		},
		"delete a token": func(x *tester, c *Caller, _ config.Secret) error {
			token := must[[]Token](t)(x.Tokens(ctx, c))[0]
			return x.DeleteToken(ctx, c, token.ID, token.Version)
		},
		"change the own password": func(x *tester, _ *Caller, value config.Secret) error {
			return second(x.ChangePassword(ctx, value, someone, secret(testPassword), secret(testPassword+"!")))
		},
	}
	own := []string{"create a token", "delete a token", "change the own password"}
	losses := map[string]struct {
		lose func(x *tester, value config.Secret)
		want error
	}{
		"the account is deactivated": {func(x *tester, _ config.Secret) {
			x.alter("ana", func(a *accountData) { a.Active = false })
		}, ErrUnauthenticated},
		"the account is no administrator any more": {func(x *tester, _ config.Secret) {
			x.alter("ana", func(a *accountData) { a.Administrator = false })
		}, ErrForbidden},
		"the password is changed elsewhere": {func(x *tester, _ config.Secret) {
			x.alter("ana", func(a *accountData) { a.Epoch = newEpoch() })
		}, ErrUnauthenticated},
		"the session ends": {func(x *tester, value config.Secret) { x.EndSession(value) }, ErrUnauthenticated},
	}
	for what, change := range changes {
		for how, loss := range losses {
			if loss.want == ErrForbidden && slices.Contains(own, what) { //nolint:errorlint // it is the one of the table
				continue // it takes no role
			}
			t.Run(what+"/"+how, func(t *testing.T) {
				x := newTester(t)
				x.addZone(zoneA, zoneB)
				x.addAccount("root", true)
				x.addAccount("ana", true)
				x.addAccount("other", false)
				x.permit("other", zoneA, Viewer)
				_, _, _ = x.token("ana", NewToken{Name: "old", Scope: Scope{Role: Viewer, AllZones: true}})
				value := x.login("ana")
				var before map[store.ServerID]uint64
				x.waiting.whileWaiting = func() {
					loss.lose(x, value)
					before = must[map[store.ServerID]uint64](t)(x.store.Received(t.Context()))
				}
				wantError(t, change(x, x.caller(value), value), loss.want)
				if before == nil {
					t.Fatal("the change did not wait for its turn")
				}
				if after := must[map[store.ServerID]uint64](t)(x.store.Received(t.Context())); !reflect.DeepEqual(after, before) {
					t.Errorf("something was written: %v, then %v", before, after)
				}
			})
		}
	}
}

// Each kind of item asks for what its change needs, also of a token and of a key.
func TestRequestsOfAnEdit(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	ctx := t.Context()
	editor := x.caller(x.login("ana"))
	admin, _, _ := x.token("admin", NewToken{Name: "t", Scope: Scope{Role: Administrator, AllZones: true}})
	session := x.caller(x.login("admin"))
	value := store.Value{Data: []byte(`{}`)}
	zone := func(kind store.Kind) store.Key { return store.Key{Kind: kind, Zone: zoneA, ID: "x", Account: "ana"} }
	set := store.EditItem{Key: store.RRsetKey(zoneA, zoneA, dns.TypeTXT)}
	for what, c := range map[string]struct {
		items                  []store.EditItem
		editor, admin, session error
	}{
		"a set":                  {[]store.EditItem{set}, nil, nil, nil},
		"a set of another zone":  {[]store.EditItem{set, {Key: store.RRsetKey(zoneB, zoneB, dns.TypeTXT)}}, ErrNotFound, nil, nil},
		"a new zone":             {[]store.EditItem{{Key: store.ZoneKey(zoneA), Value: value}}, ErrForbidden, nil, nil},
		"a zone":                 {[]store.EditItem{{Key: store.ZoneKey(zoneA), Base: store.Version{Time: 1}, Value: value}}, ErrForbidden, nil, nil},
		"the end of a zone":      {[]store.EditItem{{Key: store.ZoneKey(zoneB)}}, ErrNotFound, nil, nil},
		"DNSSEC":                 {[]store.EditItem{{Key: zone(store.KindDNSSEC)}}, ErrForbidden, nil, nil},
		"a key of DNSSEC":        {[]store.EditItem{{Key: zone(store.KindDNSSECKey)}}, ErrForbidden, nil, nil},
		"a TSIG key":             {[]store.EditItem{{Key: zone(store.KindTSIGKey)}}, nil, ErrForbidden, nil},
		"an account":             {[]store.EditItem{{Key: accountKey("ana")}}, ErrForbidden, ErrForbidden, nil},
		"a permission":           {[]store.EditItem{{Key: permissionKey("ana", zoneA)}}, ErrForbidden, ErrForbidden, nil},
		"a token":                {[]store.EditItem{{Key: tokenKey("ana", "x")}}, nil, ErrForbidden, ErrForbidden},
		"a server":               {[]store.EditItem{{Key: store.Key{Kind: store.KindServer, ID: "x"}}}, ErrForbidden, nil, nil},
		"a kind that is not one": {[]store.EditItem{{Key: store.Key{Kind: "other"}}}, ErrForbidden, ErrForbidden, ErrForbidden},
		"nothing":                {nil, ErrForbidden, ErrForbidden, ErrForbidden},
	} {
		for who, want := range map[*Caller]error{editor: c.editor, admin: c.admin, session: c.session} {
			edit := who.Edit(c.items...)
			if err := edit.Allowed(ctx); err != want { //nolint:errorlint // nil is one of them
				t.Errorf("%s by %s, from %s: got %v, want %v", what, edit.Author, edit.Source, err, want)
			}
		}
	}
}

// The turn to write does not read the accounts again when nothing of them changed.
func TestTurnReadsNothing(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	c := x.caller(x.login("ana"))
	before := x.waiting.reads.Load()
	for i := range 3 {
		set := must[dns.RRset](t)(dns.ParseRRset(mustName(fmt.Sprintf("n%d.a.example.", i)), dns.TypeTXT, 300, []string{"x"}, zoneA))
		must[store.Result](t)(x.waiting.Commit(t.Context(), c.Edit(store.EditItem{Key: store.RRsetKey(zoneA, set.Name, set.Type), Value: store.Value{RRset: &set}})))
	}
	if n := x.waiting.reads.Load() - before; n != 0 {
		t.Errorf("%d lists of items read", n)
	}
}

// Every token and key is refused, whatever the role, before anything is written (D-0053).
func TestTokensDoNotManageAccess(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Viewer)
	a := must[Account](t)(x.Account(ctx, x.Operator(), "ana"))
	p := must[[]Permission](t)(x.Permissions(ctx, x.Operator(), "ana"))[0]
	token, info, _ := x.token("admin", NewToken{Name: "t", Scope: Scope{Role: Administrator, AllZones: true}})
	before := must[map[store.ServerID]uint64](t)(x.store.Received(ctx))
	no, password := false, secret(testPassword+"!")
	for who, c := range map[string]*Caller{"token": token, "key": x.Key("admin", Scope{Role: Administrator, AllZones: true})} {
		must[[]Account](t)(x.Accounts(ctx, c))
		must[[]Permission](t)(x.Permissions(ctx, c, "ana"))
		for what, err := range map[string]error{
			"create":             second(x.CreateAccount(ctx, c, NewAccount{Name: "x", Password: password})),
			"deactivate":         second(x.UpdateAccount(ctx, c, "ana", a.Version, AccountChange{Active: &no})),
			"give a password":    second(x.UpdateAccount(ctx, c, "ana", a.Version, AccountChange{Password: &password})),
			"reset the own one":  third(x.ResetPassword(ctx, c, "admin")),
			"delete":             x.DeleteAccount(ctx, c, "ana", a.Version),
			"give a permission":  second(x.SetPermission(ctx, c, "ana", zoneA, Editor, p.Version)),
			"take one away":      x.DeletePermission(ctx, c, "ana", zoneA, p.Version),
			"create a token":     third(x.CreateToken(ctx, c, NewToken{Name: "n", Scope: Scope{Role: Viewer, AllZones: true}})),
			"delete its own one": x.DeleteToken(ctx, c, info.ID, info.Version),
		} {
			if err != ErrForbidden { //nolint:errorlint // it comes as it is
				t.Errorf("%s by a %s: %v", what, who, err)
			}
		}
	}
	if after := must[map[store.ServerID]uint64](t)(x.store.Received(ctx)); !reflect.DeepEqual(before, after) {
		t.Errorf("something was written: %v, then %v", before, after)
	}
}

// Who holds an open session of an administrator does not take the account with it.
func TestOwnPasswordNeedsTheCurrentOne(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.addAccount("other", true)
	c := x.caller(x.login("admin"))
	password := secret(testPassword + "!")
	a := must[Account](t)(x.Account(ctx, c, "admin"))
	wantField(t, second(x.UpdateAccount(ctx, c, "ADMIN", a.Version, AccountChange{Password: &password})), "password", ErrPasswordOwn)
	wantField(t, third(x.ResetPassword(ctx, c, "admin")), "password", ErrPasswordOwn)
	email := "admin@example.net"
	must[Account](t)(x.UpdateAccount(ctx, c, "admin", a.Version, AccountChange{Email: &email}))
	other := must[Account](t)(x.Account(ctx, c, "other"))
	must[Account](t)(x.UpdateAccount(ctx, c, "other", other.Version, AccountChange{Password: &password}))
	x.login("admin")
}

// A password that another server changed while the old one was being checked here begins no session: it would be one of the new
// password.
func TestPasswordChangedDuringTheHash(t *testing.T) {
	x, y := newTester(t), newTester(t)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.send(y)
	if _, _, err := y.ResetPassword(ctx, y.Operator(), "admin"); err != nil {
		t.Fatal(err)
	}
	fast := x.derive
	x.derive = func(password, salt []byte, p params) []byte {
		x.derive = fast
		y.send(x)
		return fast(password, salt, p)
	}
	wantError(t, second(x.Login(ctx, "admin", secret(testPassword), someone)), ErrCredentials)
	if n := len(x.sessions.live); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// Two changes of the password from the same session: the second one was asked with a password that is not the current one any more
// when its turn comes, although the session goes on.
func TestPasswordChangedTwice(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	value := x.login("ana")
	fast, hashes := x.derive, 0
	x.derive = func(password, salt []byte, p params) []byte {
		if hashes++; hashes == 2 { // the current one was found right: the other change comes now, and this session with it
			epoch := newEpoch()
			x.moveSession(value, func(s *session) { s.next = epoch })
			x.alter("ana", func(a *accountData) { a.Epoch = epoch })
			x.moveSession(value, func(s *session) { s.epoch = epoch })
		}
		return fast(password, salt, p)
	}
	wantError(t, second(x.ChangePassword(t.Context(), value, someone, secret(testPassword), secret(testPassword+"!"))), ErrUnauthenticated)
	if hashes != 2 || !x.alive(value) {
		t.Errorf("%d hashes; the session is alive: %t", hashes, x.alive(value))
	}
}

// A caller that is kept, as by a connection that lasts, does not keep the session of somebody who left.
func TestKeptCallerIsNoUse(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	value := x.login("ana")
	c := x.caller(value)
	for range 2 {
		x.clock.advance(14 * time.Minute)
		if err := c.Check(t.Context(), Request{Action: OwnAccount}); err != nil {
			t.Fatal(err)
		}
	}
	x.clock.advance(2 * time.Minute)
	if x.alive(value) {
		t.Error("alive 30 minutes after its last use")
	}
}

// The accounts are read with the sessions held: otherwise, a request that read them just before the password changed, and
// looked at its session just after, would end the session that changed it.
func TestSessionsAreHeldWhileRead(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	value := x.login("ana")
	c := x.caller(value)
	held := &heldStore{waitingStore: x.waiting, x: x}
	x.reader.store = held
	for what, use := range map[string]func() error{
		"a request": func() error { return second(x.Session(t.Context(), value)) },
		"a check":   func() error { return c.Check(t.Context(), Request{Action: OwnAccount}) },
	} {
		before := held.reads.Load()
		x.reader.last = nil // as if something had changed
		if err := use(); err != nil {
			t.Fatal(err)
		}
		if held.reads.Load() == before {
			t.Errorf("%s did not read the accounts", what)
		}
	}
	if held.free.Load() {
		t.Error("the sessions could change while the accounts were read")
	}
}

type heldStore struct {
	*waitingStore
	x    *tester
	free atomic.Bool
}

func (s *heldStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	if s.x.sessions.mu.TryLock() {
		s.x.sessions.mu.Unlock()
		s.free.Store(true)
	}
	return s.waitingStore.Items(ctx, q)
}

// Between the check of the names, or of the number, of the tokens and the new one, there is no other.
func TestSimultaneousTokens(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	ctx := t.Context()
	c := x.caller(x.login("ana"))
	create := func(name string) error {
		return third(x.CreateToken(ctx, c, NewToken{Name: name, Scope: Scope{Role: Viewer, AllZones: true}}))
	}
	// both creates two tokens: the second one while the first one waits for its turn, if it can, and otherwise after it.
	both := func(first, second string) (error, error) {
		var err2 error
		done := false
		x.waiting.whileWaiting = func() {
			if x.writes.TryLock() {
				x.writes.Unlock()
				err2, done = create(second), true
			}
		}
		err1 := create(first)
		if !done {
			err2 = create(second)
		}
		return err1, err2
	}
	err1, err2 := both("same", "same")
	if err1 != nil {
		t.Error(err1)
	}
	wantField(t, err2, "name", ErrExists)
	for i := range maxTokens - 2 {
		if err := create(fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	err1, err2 = both("the last one", "one more")
	if err1 != nil {
		t.Error(err1)
	}
	wantError(t, err2, ErrTokenLimit)
	if n := len(must[[]Token](t)(x.Tokens(ctx, c))); n != maxTokens {
		t.Errorf("%d tokens", n)
	}
}

// Who has an account, and uses its right password from as many networks as it takes, does not keep the others out.
func TestQueueHasPlaceForOthers(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	x.addAccount("viewer", false)
	ctx := t.Context()
	fast, hold := x.derive, make(chan struct{})
	x.derive = func(password, salt []byte, p params) []byte {
		<-hold
		return fast(password, salt, p)
	}
	const networks, each = 10, accountFailures
	var refused atomic.Int64
	done := make(chan error, networks*each)
	for i := range networks * each {
		go func() {
			_, err := x.Login(ctx, "viewer", secret(testPassword), client(i%networks))
			if err != nil {
				refused.Add(1)
			}
			done <- err
		}()
	}
	for refused.Load()+int64(x.gate.used.Load()) < networks*each { // each one is in the queue, or was refused
		time.Sleep(time.Millisecond)
	}
	entered := make(chan error, 1)
	go func() {
		entered <- second(x.Login(ctx, "admin", secret(testPassword), netip.MustParseAddr("192.0.2.77")))
	}()
	waiting := x.gate.used.Load()
	for x.gate.used.Load() == waiting && len(entered) == 0 {
		time.Sleep(time.Millisecond)
	}
	close(hold)
	if err := <-entered; err != nil {
		t.Errorf("the administrator, with %d logins of one account before: %v", waiting, err)
	}
	signed := 0
	for range networks * each {
		switch err := <-done; err {
		case nil:
			signed++
		default:
			wantError(t, err, ErrBusy)
		}
	}
	if signed != accountRunning {
		t.Errorf("%d logins of the account at the same time, want %d", signed, accountRunning)
	}
	if len(x.limiter.accounts) != 0 {
		t.Errorf("%d accounts left with nothing in progress", len(x.limiter.accounts))
	}
}

// Changing the password takes two hashes, and one place of the account until the second one ends.
func TestPasswordChangeKeepsItsPlace(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	value := x.login("ana")
	fast, hashes := x.derive, 0
	x.derive = func(password, salt []byte, p params) []byte {
		hashes++
		var others []attempt
		for i := range accountRunning {
			a, err := x.limiter.begin("ana", client(i))
			if (err != nil) != (i == accountRunning-1) {
				t.Errorf("hash %d, attempt %d: %v", hashes, i, err)
			}
			if err == nil {
				others = append(others, a)
			}
		}
		for _, a := range others {
			a.end(false)
		}
		return fast(password, salt, p)
	}
	must[Account](t)(x.ChangePassword(t.Context(), value, someone, secret(testPassword), secret(testPassword+"!")))
	if hashes != 2 {
		t.Errorf("%d hashes", hashes)
	}
}

// The same letters are the same password and the same name, however the keyboard writes them.
func TestNormalForm(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	const (
		composed, apart   = "jo\u00e3o", "joa\u0303o"
		typed, typedApart = "a\u00e7\u00e3o e rea\u00e7\u00e3o, vi\u1ec7t", "ac\u0327a\u0303o e reac\u0327a\u0303o, vie\u0323\u0302t"
	)
	a := must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: apart, Password: secret(typedApart)}))
	if a.Name != composed {
		t.Errorf("the name is %+q", a.Name)
	}
	wantField(t, second(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: composed, Password: secret(typed)})), "username", ErrExists)
	var value config.Secret
	for _, name := range []string{composed, apart, "JOA\u0303O"} {
		for _, word := range []string{typed, typedApart} {
			value = must[Session](t)(x.Login(ctx, name, secret(word), someone)).Value
		}
	}
	wantField(t, second(x.ChangePassword(ctx, value, someone, secret(typedApart), secret(typed))), "password", ErrPasswordSame)
	wantField(t, second(x.ChangePassword(ctx, value, someone, secret(typedApart), secret("sou o "+apart+" de novo"))), "password", ErrPasswordName)
	must[Account](t)(x.ChangePassword(ctx, value, someone, secret(typedApart), secret(typedApart+"!")))
	must[Session](t)(x.Login(ctx, composed, secret(typed+"!"), someone))

	// The longest one, written with the most bytes, is still the same.
	long, longApart := "", ""
	for range 128 {
		long += "\uac01"
		longApart += "\u1100\u1161\u11a8"
	}
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "bia", Password: secret(long)}))
	must[Session](t)(x.Login(ctx, "bia", secret(longApart), someone))
}

// A name that shows nothing is no name.
func TestBlankTokenName(t *testing.T) {
	for _, name := range []string{"\u2800", "\u2800\u2800", "a\u2800", "\U0001d159"} {
		wantError(t, checkTokenName(name), ErrTokenName)
	}
	for _, name := range []string{"\u2801", "a b", "\u00e7", "\U0001d15e"} {
		if err := checkTokenName(name); err != nil {
			t.Errorf("%+q: %v", name, err)
		}
	}
}
