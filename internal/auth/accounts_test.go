package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// second and third return the error of a call that returns other things too.
func second[T any](_ T, err error) error { return err }

func third[A, B any](_ A, _ B, err error) error { return err }

func TestAccounts(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	ctx, op := t.Context(), x.Operator()
	created := must[Account](t)(x.CreateAccount(ctx, op, NewAccount{Name: " João ", Email: "joao@example.net", Password: secret(testPassword)}))
	want := Account{Name: "joão", Email: "joao@example.net", Active: true, MustChangePassword: true,
		Created: x.clock.now(), Version: created.Version}
	if created != want || created.Version.IsZero() {
		t.Errorf("created %+v, want %+v", created, want)
	}
	if got := must[Account](t)(x.Account(ctx, op, "JOÃO")); got != created {
		t.Errorf("read %+v, want %+v", got, created)
	}
	x.addAccount("ana", true)
	var names []string
	for _, a := range must[[]Account](t)(x.Accounts(ctx, op)) {
		names = append(names, a.Name)
	}
	if !reflect.DeepEqual(names, []string{"ana", "joão"}) {
		t.Errorf("accounts %q", names)
	}

	none := ""
	changed := must[Account](t)(x.UpdateAccount(ctx, op, "joão", created.Version, AccountChange{Email: &none}))
	if changed.Email != "" || must[Account](t)(x.Account(ctx, op, "joão")) != changed {
		t.Errorf("changed %+v", changed)
	}
	must[Session](t)(x.Login(ctx, "joão", secret(testPassword), someone)) // the password stayed
	var conflict *store.ConflictError
	if _, err := x.UpdateAccount(ctx, op, "joão", created.Version, AccountChange{}); !errors.As(err, &conflict) || conflict.Items[0].Current.Version != changed.Version {
		t.Errorf("a change over an old version: %v", err)
	}
	if err := x.DeleteAccount(ctx, op, "joão", created.Version); !errors.As(err, &conflict) {
		t.Errorf("a deletion over an old version: %v", err)
	}

	x.permit("joão", zoneA, Viewer)
	if got := must[[]Permission](t)(x.Permissions(ctx, op, "joão")); len(got) != 1 || got[0].Zone != zoneA || got[0].Role != Viewer {
		t.Errorf("permissions %+v", got)
	}
	_, err := x.SetPermission(ctx, op, "joão", zoneA, Editor, store.Version{})
	if !errors.As(err, &conflict) {
		t.Errorf("a permission over an old version: %v", err)
	}
	_, err = x.SetPermission(ctx, op, "joão", zoneB, Editor, store.Version{})
	wantField(t, err, "zone", ErrNoZone)
	for _, role := range []Role{Administrator, "owner", ""} {
		_, err = x.SetPermission(ctx, op, "joão", zoneA, role, store.Version{})
		wantField(t, err, "role", ErrRole)
	}
	wantError(t, x.DeletePermission(ctx, op, "joão", zoneB, store.Version{}), ErrNotFound)
	wantError(t, x.DeletePermission(ctx, op, "joão", zoneB, changed.Version), ErrNotFound)

	if err := x.DeleteAccount(ctx, op, "JOÃO", changed.Version); err != nil {
		t.Fatal(err)
	}
	_, err = x.Account(ctx, op, "joão")
	wantError(t, err, ErrNotFound)
	_, err = x.Permissions(ctx, op, "joão")
	wantError(t, err, ErrNotFound)
	_, err = x.SetPermission(ctx, op, "joão", zoneA, Editor, store.Version{})
	wantError(t, err, ErrNotFound)
	_, err = x.UpdateAccount(ctx, op, "joão", changed.Version, AccountChange{})
	wantError(t, err, ErrNotFound)
	wantError(t, x.DeleteAccount(ctx, op, "joão", changed.Version), ErrNotFound)
	wantError(t, x.DeletePermission(ctx, op, "joão", zoneA, changed.Version), ErrNotFound)
	_, _, err = x.ResetPassword(ctx, op, "joão")
	wantError(t, err, ErrNotFound)
}

// Only an administrator administers, and what is refused writes nothing.
func TestOnlyAdministrators(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	a := must[Account](t)(x.Account(ctx, x.Operator(), "ana"))
	limited, _, _ := x.token("admin", NewToken{Name: "t", Scope: Scope{Role: Administrator, Zones: []dns.Name{zoneA}}})
	before := must[map[store.ServerID]uint64](t)(x.store.Received(ctx))
	yes := true
	for who, c := range map[string]*Caller{"editor": x.caller(x.login("ana")), "limited token": limited} {
		for what, err := range map[string]error{
			"list":              second(x.Accounts(ctx, c)),
			"read":              second(x.Account(ctx, c, "ana")),
			"create":            second(x.CreateAccount(ctx, c, NewAccount{Name: "x", Password: secret(testPassword)})),
			"update":            second(x.UpdateAccount(ctx, c, "ana", a.Version, AccountChange{Administrator: &yes})),
			"delete":            x.DeleteAccount(ctx, c, "ana", a.Version),
			"reset":             third(x.ResetPassword(ctx, c, "ana")),
			"permissions":       second(x.Permissions(ctx, c, "ana")),
			"set permission":    second(x.SetPermission(ctx, c, "ana", zoneA, Editor, store.Version{})),
			"delete permission": x.DeletePermission(ctx, c, "ana", zoneA, store.Version{}),
		} {
			if !errors.Is(err, ErrForbidden) {
				t.Errorf("%s by the %s: %v", what, who, err)
			}
		}
	}
	wantError(t, third(x.CreateToken(ctx, limited, NewToken{Name: "n", Scope: Scope{Role: Viewer, AllZones: true}})), ErrForbidden)
	wantError(t, second(x.Tokens(ctx, limited)), ErrForbidden)
	wantError(t, x.DeleteToken(ctx, limited, "x", store.Version{}), ErrForbidden)
	if after := must[map[store.ServerID]uint64](t)(x.store.Received(ctx)); !reflect.DeepEqual(before, after) {
		t.Errorf("something was written: %v, then %v", before, after)
	}
}

func TestLastAdministrator(t *testing.T) {
	x := newTester(t)
	ctx, op := t.Context(), x.Operator()
	x.addAccount("ana", true)
	x.addAccount("bia", false)
	yes, no := true, false
	for _, change := range []AccountChange{{Administrator: &no}, {Active: &no}, {Active: &no, Administrator: &no}} {
		_, err := x.update("ana", change)
		wantError(t, err, ErrLastAdministrator)
	}
	a := must[Account](t)(x.Account(ctx, op, "ana"))
	wantError(t, x.DeleteAccount(ctx, op, "ana", a.Version), ErrLastAdministrator)

	must[Account](t)(x.update("bia", AccountChange{Administrator: &yes, Active: &no}))
	_, err := x.update("ana", AccountChange{Administrator: &no})
	wantError(t, err, ErrLastAdministrator) // the other one is not active
	must[Account](t)(x.update("bia", AccountChange{Active: &yes}))
	if n := must[int](t)(x.Administrators(ctx)); n != 2 {
		t.Errorf("%d administrators", n)
	}
	if err := x.DeleteAccount(ctx, op, "ana", a.Version); err != nil {
		t.Fatal(err)
	}
	_, err = x.update("bia", AccountChange{Active: &no})
	wantError(t, err, ErrLastAdministrator)
}

// Of two administrators that take each other away at the same time, one stays.
func TestSimultaneousAdministrators(t *testing.T) {
	ctx := t.Context()
	no := false
	for round := range 15 {
		x := newTester(t)
		x.addAccount("ana", true)
		x.addAccount("bia", true)
		// Both are ready before either begins: one that was taken away can no longer sign in.
		targets := []Account{must[Account](t)(x.Account(ctx, x.Operator(), "ana")), must[Account](t)(x.Account(ctx, x.Operator(), "bia"))}
		callers := []*Caller{x.caller(x.login("bia")), x.caller(x.login("ana"))}
		var wait sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for i, c := range callers {
			target := targets[i]
			wait.Go(func() {
				<-start
				switch round % 3 {
				case 0:
					errs[i] = x.DeleteAccount(ctx, c, target.Name, target.Version)
				case 1:
					_, errs[i] = x.UpdateAccount(ctx, c, target.Name, target.Version, AccountChange{Active: &no})
				case 2:
					_, errs[i] = x.UpdateAccount(ctx, c, target.Name, target.Version, AccountChange{Administrator: &no})
				}
			})
		}
		close(start)
		wait.Wait()
		if n := must[int](t)(x.Administrators(ctx)); n != 1 || (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("round %d: %d administrators left; %v", round, n, errs)
		}
	}
}

// Two servers that are apart may each take a different administrator away. When they meet, nobody
// refuses anything, and the account of the configuration is the way out (docs/accounts.md).
func TestServersWithoutAdministrator(t *testing.T) {
	x, y := newTester(t), newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	for _, name := range []string{"ana", "bia"} {
		x.addAccount(name, true)
	}
	x.addAccount("editor", false)
	x.permit("editor", zoneA, Editor)
	x.send(y)
	no := false
	must[Account](t)(x.update("ana", AccountChange{Administrator: &no}))
	must[Account](t)(y.update("bia", AccountChange{Administrator: &no}))
	x.send(y)
	y.send(x)
	for _, s := range []*tester{x, y} {
		if n := must[int](t)(s.Administrators(ctx)); n != 0 {
			t.Fatalf("%d administrators after the servers met", n)
		}
		if err := s.caller(s.login("editor")).Check(ctx, Request{Action: EditRecords, Zone: zoneA}); err != nil {
			t.Errorf("the editor: %v", err)
		}
	}
	_, err := x.CreateFirstAdministrator(ctx, "ana", secret(testPassword))
	wantField(t, err, "username", ErrExists)
	if !must[bool](t)(x.CreateFirstAdministrator(ctx, "rescue", secret(testPassword))) {
		t.Fatal("no administrator was created")
	}
	x.send(y)
	if s := must[Session](t)(y.Login(ctx, "rescue", secret(testPassword), someone)); !s.Account.Administrator || !s.Account.MustChangePassword {
		t.Errorf("account %+v", s.Account)
	}
}

func TestFirstAdministrator(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	_, err := x.CreateFirstAdministrator(ctx, "bad name", secret(testPassword))
	wantField(t, err, "username", ErrAccountName)
	_, err = x.CreateFirstAdministrator(ctx, "Root", secret("qwerty123456"))
	wantField(t, err, "password", ErrPasswordCommon)
	if !must[bool](t)(x.CreateFirstAdministrator(ctx, "Root", secret(testPassword))) {
		t.Fatal("not created")
	}
	for _, name := range []string{"root", "other"} {
		if must[bool](t)(x.CreateFirstAdministrator(ctx, name, secret(testPassword+"!"))) {
			t.Errorf("%s created when there is an administrator", name)
		}
	}
	if s := must[Session](t)(x.Login(ctx, "root", secret(testPassword), someone)); !s.Account.Administrator || !s.Account.MustChangePassword {
		t.Errorf("account %+v", s.Account)
	}
	if n := len(must[[]Account](t)(x.Accounts(ctx, x.Operator()))); n != 1 {
		t.Errorf("%d accounts", n)
	}
}

func TestAccountFields(t *testing.T) {
	x := newTester(t)
	ctx, op := t.Context(), x.Operator()
	x.addAccount("ana", true)
	for _, name := range []string{"", "a b", ".a", "@a", "a/b", "a\x00", "a\u200bb", "a\u202eb", "a\u3164", "\u0301a", "a\ufe0f", "a\xff", strings.Repeat("a", 65)} {
		_, err := x.CreateAccount(ctx, op, NewAccount{Name: name, Password: secret(testPassword)})
		wantField(t, err, "username", ErrAccountName)
	}
	for _, name := range []string{"a1", "maría.del-mar_2", "ops+dns@example.net", "مستخدم", "管理者", strings.Repeat("é", 64)} {
		must[Account](t)(x.CreateAccount(ctx, op, NewAccount{Name: name, Password: secret(testPassword)}))
	}
	_, err := x.CreateAccount(ctx, op, NewAccount{Name: "ANA", Password: secret(testPassword)})
	wantField(t, err, "username", ErrExists)
	for _, email := range []string{"ana", "@example.net", "ana@", "a na@example.net", "ana@exam\u200bple.net", strings.Repeat("a", 250) + "@x.net"} {
		_, err := x.CreateAccount(ctx, op, NewAccount{Name: "new", Email: email, Password: secret(testPassword)})
		wantField(t, err, "email", ErrEmail)
		_, err = x.update("ana", AccountChange{Email: &email})
		wantField(t, err, "email", ErrEmail)
	}
	bad := secret("short")
	_, err = x.update("ana", AccountChange{Password: &bad})
	wantField(t, err, "password", ErrPasswordLength)
}

func TestPasswordRules(t *testing.T) {
	for _, c := range []struct {
		want      error
		passwords []string
	}{
		{ErrPasswordLength, []string{"", "12345678901", strings.Repeat("é", 11), strings.Repeat("é", 129)}},
		{ErrPasswordName, []string{"the bob of the house", "The BOB of the house"}},
		{ErrPasswordCommon, []string{"qwerty123456", "QWERTY123456", "1q2w3e4r5t6y"}},
		{nil, []string{strings.Repeat("é", 12), strings.Repeat("\U0001f511", 128), "qwerty1234567890 and more"}},
	} {
		for _, password := range c.passwords {
			if err := checkPassword("bob", secret(password)); !errors.Is(err, c.want) {
				t.Errorf("%q: got %v, want %v", password, err, c.want)
			}
		}
	}
	lines := strings.Split(strings.TrimSuffix(commonPasswords, "\n"), "\n")
	for _, password := range []string{lines[0], lines[len(lines)-1]} {
		wantError(t, checkPassword("bob", secret(password)), ErrPasswordCommon)
	}
	for _, line := range lines {
		if len([]rune(line)) < minPassword || line != strings.ToLower(line) {
			t.Fatalf("the list has %q, that would never be found", line)
		}
	}
}

func TestVerifier(t *testing.T) {
	v := newVerifier(argon2id, secret(testPassword))
	text := v.encode()
	if !strings.HasPrefix(text, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("verifier %s", text)
	}
	again := parseVerifier(text)
	if again == nil || !again.matches(argon2id, secret(testPassword)) || again.matches(argon2id, secret(testPassword+" ")) {
		t.Error("the verifier does not tell the password from another one")
	}
	if newVerifier(argon2id, secret(testPassword)).encode() == text {
		t.Error("two hashes of one password are equal")
	}
	// Another version of the program may use other costs.
	other := &verifier{params: params{memory: 8 << 10, time: 1, threads: 2}, salt: random(saltSize)}
	other.hash = argon2id([]byte(testPassword), other.salt, other.params)
	if again := parseVerifier(other.encode()); again == nil || !again.matches(argon2id, secret(testPassword)) {
		t.Error("a hash with other costs does not work")
	}
	for _, change := range [][2]string{
		{"argon2id", "argon2i"}, {"v=19", "v=18"}, {"m=19456", "m=4194304"}, {"t=2", "t=0"}, {"t=2", "t=9"}, {"p=1", "p=0"},
		{"p=1", "p=5"}, {"p=1", "p="}, {"p=1$", "p=1$!"}, {"p=1$", "p=1$$"}, {text[len(text)-4:], ""}, {text[len(text)-4:], "!!!!"}, {text, ""},
	} {
		if bad := strings.Replace(text, change[0], change[1], 1); parseVerifier(bad) != nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTokens(t *testing.T) {
	x := newTester(t)
	x.addZone(zoneA, zoneB)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	x.permit("ana", zoneB, Viewer)
	c := x.caller(x.login("ana"))
	www := mustName("WWW.a.example.")
	n := NewToken{Name: "certificates", Scope: Scope{Role: Editor, Zones: []dns.Name{zoneA}, ACMEOnly: true, ACMEName: www}, Expires: x.clock.now().Add(20 * time.Minute)}
	token, value, err := x.CreateToken(ctx, c, n)
	if err != nil {
		t.Fatal(err)
	}
	text := value.Reveal()
	if !strings.HasPrefix(text, "udns_"+token.ID+"_") || len(text) != 86 {
		t.Errorf("a token of %d characters", len(text))
	}
	want := Token{ID: token.ID, Name: n.Name, Scope: n.Scope, Created: x.clock.now(), Expires: n.Expires, Version: token.Version}
	want.Scope.ACMEName = www.Lower()
	if !reflect.DeepEqual(token, want) {
		t.Errorf("created %+v, want %+v", token, want)
	}
	if got := must[[]Token](t)(x.Tokens(ctx, c)); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("read %+v, want %+v", got, want)
	}

	caller := must[*Caller](t)(x.Token(ctx, value, store.SourceAPI))
	flipped := []byte(text)
	flipped[len(flipped)-1] ^= 1
	for _, bad := range []string{"", "udns_", string(flipped), text + "0", text[:len(text)-1], strings.ToUpper(text), "sdnu_" + text[5:],
		"udns_" + strings.Repeat("0", 16) + text[21:]} {
		wantError(t, second(x.Token(ctx, secret(bad), store.SourceAPI)), ErrUnauthenticated)
	}
	x.clock.advance(20*time.Minute - time.Second)
	challenge := Request{Action: EditRecords, Zone: zoneA, Name: mustName("_acme-challenge.www.a.example."), Type: dns.TypeTXT}
	if err := caller.Check(ctx, challenge); err != nil {
		t.Errorf("before it expires: %v", err)
	}
	x.clock.advance(time.Second)
	wantError(t, caller.Check(ctx, challenge), ErrUnauthenticated)
	wantError(t, second(x.Token(ctx, value, store.SourceAPI)), ErrUnauthenticated)

	zones := func(z ...dns.Name) []dns.Name { return z }
	nowhere := mustName("c.example.")
	for i, bad := range []struct {
		name  string
		scope Scope
		field string
		err   error
	}{
		{"certificates", Scope{Role: Viewer, AllZones: true}, "name", ErrExists},
		{" a", Scope{Role: Viewer, AllZones: true}, "name", ErrTokenName},
		{"a\nb", Scope{Role: Viewer, AllZones: true}, "name", ErrTokenName},
		{"a\u200bb", Scope{Role: Viewer, AllZones: true}, "name", ErrTokenName},
		{strings.Repeat("a", 65), Scope{Role: Viewer, AllZones: true}, "name", ErrTokenName},
		{"", Scope{Role: Viewer, AllZones: true}, "name", ErrTokenName},
		{"a", Scope{AllZones: true}, "role", ErrRole},
		{"a", Scope{Role: "owner", AllZones: true}, "role", ErrRole},
		{"a", Scope{Role: Administrator, AllZones: true}, "role", ErrRoleAbove},
		{"a", Scope{Role: Administrator, Zones: zones(zoneA)}, "role", ErrRoleAbove},
		{"a", Scope{Role: Editor, Zones: zones(zoneA, zoneB)}, "role", ErrRoleAbove},
		{"a", Scope{Role: Viewer}, "zones", ErrZones},
		{"a", Scope{Role: Viewer, Zones: zones(zoneA, nowhere)}, "zones", ErrNoZone},
		{"a", Scope{Role: Viewer, Zones: zones(zoneA), ACMEOnly: true, ACMEName: zoneB}, "acme_name", ErrACMEName},
	} {
		err := third(x.CreateToken(ctx, c, NewToken{Name: bad.name, Scope: bad.scope}))
		var e *FieldError
		if !errors.As(err, &e) || e.Field != bad.field || !errors.Is(err, bad.err) {
			t.Errorf("token %d: got %v, want %s: %v", i, err, bad.field, bad.err)
		}
	}
	err = third(x.CreateToken(ctx, c, NewToken{Name: "a", Scope: Scope{Role: Viewer, AllZones: true}, Expires: x.clock.now()}))
	wantField(t, err, "expires_at", ErrExpired)
	admin := x.caller(x.login("admin"))
	err = third(x.CreateToken(ctx, admin, NewToken{Name: "a", Scope: Scope{Role: Viewer, Zones: zones(nowhere)}}))
	wantField(t, err, "zones", ErrNoZone)

	// Each account sees and deletes its own tokens, and nobody else's.
	if got := must[[]Token](t)(x.Tokens(ctx, admin)); len(got) != 0 {
		t.Errorf("the administrator has %+v", got)
	}
	wantError(t, x.DeleteToken(ctx, admin, token.ID, token.Version), ErrNotFound)
	wantError(t, x.DeleteToken(ctx, c, "x", token.Version), ErrNotFound)
	var conflict *store.ConflictError
	if err := x.DeleteToken(ctx, c, token.ID, store.Version{}); !errors.As(err, &conflict) {
		t.Errorf("a deletion over an old version: %v", err)
	}
	if err := x.DeleteToken(ctx, c, token.ID, token.Version); err != nil {
		t.Fatal(err)
	}
	for i := range maxTokens {
		if err := third(x.CreateToken(ctx, c, NewToken{Name: fmt.Sprintf("%03d", maxTokens-i), Scope: Scope{Role: Editor, AllZones: true}})); err != nil {
			t.Fatal(err)
		}
	}
	wantError(t, third(x.CreateToken(ctx, c, NewToken{Name: "more", Scope: Scope{Role: Viewer, AllZones: true}})), ErrTokenLimit)
	got := must[[]Token](t)(x.Tokens(ctx, c))
	if len(got) != maxTokens || got[0].Name != "001" || !got[0].Scope.AllZones {
		t.Errorf("%d tokens, the first one %+v", len(got), got[0])
	}
}

// An edit keeps what a later version of the program, in another server, has in the account.
func TestLaterVersions(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	ctx := t.Context()
	k := accountKey("ana")
	must[store.Result](t)(x.store.Commit(ctx, x.Operator().Edit(store.EditItem{Key: k,
		Value:   store.Value{Data: json.RawMessage(`{"active":true,"epoch":"1","language":"pt"}`)},
		Private: store.Private(`{"password":"$scrypt$1","phone":"555"}`)})))
	email := "ana@example.net"
	must[Account](t)(x.update("ana", AccountChange{Email: &email}))
	var data, private map[string]any
	if err := json.Unmarshal(must[store.Item](t)(x.store.Item(ctx, k)).Value.Data, &data); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(must[store.Private](t)(x.store.Private(ctx, k)).Reveal(), &private); err != nil {
		t.Fatal(err)
	}
	if data["language"] != "pt" || data["epoch"] != "1" || !reflect.DeepEqual(private, map[string]any{"password": "$scrypt$1", "phone": "555", "email": email}) {
		t.Errorf("after the edit: %v", data)
	}
}

// The errors of the store and of the context come as they are, and open no door.
func TestStoreErrors(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	value := x.login("ana")
	c := x.caller(value)
	token, _, tokenValue := x.token("ana", NewToken{Name: "t", Scope: Scope{Role: Viewer, AllZones: true}})
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	wantError(t, second(x.Login(ended, "ana", secret(testPassword), someone)), context.Canceled)
	if err := x.store.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, op := t.Context(), x.Operator()
	wantError(t, second(x.CreateAccount(ctx, op, NewAccount{Name: "new", Password: secret(testPassword)})), store.ErrClosed)
	wantError(t, second(x.ChangePassword(ctx, value, someone, secret(testPassword), secret(testPassword+"!"))), store.ErrClosed)
	if !x.alive(value) {
		t.Error("the session ended because its password could not be changed")
	}
	n := NewToken{Name: "n", Scope: Scope{Role: Viewer, AllZones: true}}
	wantError(t, third(x.CreateToken(ctx, c, n)), store.ErrClosed)

	x.reader.last = nil // as if something had changed
	for what, err := range map[string]error{
		"login":               second(x.Login(ctx, "ana", secret(testPassword), someone)),
		"session":             second(x.Session(ctx, value)),
		"token":               second(x.Token(ctx, tokenValue, store.SourceAPI)),
		"check":               token.Check(ctx, Request{Action: SeeZone, Zone: zoneA}),
		"role":                second(c.Role(ctx, zoneA)),
		"account":             second(c.Account(ctx)),
		"accounts":            second(x.Accounts(ctx, op)),
		"tokens":              second(x.Tokens(ctx, c)),
		"administrators":      second(x.Administrators(ctx)),
		"first administrator": second(x.CreateFirstAdministrator(ctx, "new", secret(testPassword))),
	} {
		if !errors.Is(err, store.ErrClosed) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
