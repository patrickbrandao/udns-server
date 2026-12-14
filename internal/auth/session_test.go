package auth

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func (x *tester) alive(value config.Secret) bool {
	x.t.Helper()
	_, err := x.PeekSession(x.t.Context(), value)
	if err != nil && !errors.Is(err, ErrUnauthenticated) {
		x.t.Fatal(err)
	}
	return err == nil
}

func TestSessionPeriods(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	idle := x.login("ana")
	x.clock.advance(30*time.Minute - time.Second)
	if !x.alive(idle) { // which is no use of it
		t.Error("ended before 30 minutes")
	}
	x.clock.advance(time.Second)
	if x.alive(idle) {
		t.Error("alive after 30 minutes without use")
	}

	// Used every 29 minutes, it ends 24 hours after the login. A caller that is kept ends with it.
	used := x.login("ana")
	c := x.caller(used)
	for range 49 {
		x.clock.advance(29 * time.Minute)
		x.caller(used)
	}
	x.clock.advance(19*time.Minute - time.Second)
	if err := c.Check(t.Context(), Request{Action: OwnAccount}); err != nil {
		t.Errorf("a second before 24 hours: %v", err)
	}
	x.clock.advance(time.Second)
	wantError(t, c.Check(t.Context(), Request{Action: OwnAccount}), ErrUnauthenticated)
	if x.alive(used) {
		t.Error("alive after 24 hours")
	}

	x.login("ana")
	x.clock.advance(time.Hour)
	x.login("ana")
	if n := len(x.sessions.live); n != 1 {
		t.Errorf("%d sessions kept, want only the last one", n)
	}
}

func TestSessionsOfAccount(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	var values []config.Secret
	for range sessionsOfAccount {
		values = append(values, x.login("ana"))
		x.clock.advance(time.Second)
	}
	x.caller(values[0]) // now the second one has been unused for the longest time
	x.login("ana")
	if !x.alive(values[0]) || x.alive(values[1]) || !x.alive(values[2]) || len(x.sessions.live) != sessionsOfAccount {
		t.Error("the session that ended is not the one without use for the longest time")
	}
}

func TestPasswordChange(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "ana", Administrator: true, Password: secret("temporary password")}))
	s := must[Session](t)(x.Login(ctx, "ana", secret("temporary password"), someone))
	c := x.caller(s.Value)
	if !s.Account.MustChangePassword {
		t.Error("a new account does not have to change its password")
	}
	for _, action := range everyAction {
		wantError(t, c.Check(ctx, Request{Action: action, Zone: zoneA}), ErrPasswordChange)
	}
	_, err := c.Role(ctx, zoneA)
	wantError(t, err, ErrPasswordChange)
	_, _, err = x.CreateToken(ctx, c, NewToken{Name: "t", Scope: Scope{Role: Viewer, AllZones: true}})
	wantError(t, err, ErrPasswordChange)
	must[Account](t)(c.Account(ctx))

	other := must[Session](t)(x.Login(ctx, "ana", secret("temporary password"), someone)).Value
	change := func(current, password string) error {
		_, err := x.ChangePassword(ctx, s.Value, someone, secret(current), secret(password))
		return err
	}
	wantField(t, change("temporary password", "temporary password"), "password", ErrPasswordSame)
	wantField(t, change("temporary password", "short"), "password", ErrPasswordLength)
	wantField(t, change("wrong", testPassword), "current", ErrCredentials)
	if err := change("temporary password", testPassword); err != nil {
		t.Fatal(err)
	}
	if err := c.Check(ctx, Request{Action: ManageServer}); err != nil {
		t.Errorf("the session that changed the password: %v", err)
	}
	if x.alive(other) {
		t.Error("another session is alive after the password changed")
	}
	_, err = x.ChangePassword(ctx, other, someone, secret(testPassword), secret(testPassword+"!"))
	wantError(t, err, ErrUnauthenticated)

	// A session that somebody left open is not good to guess the password.
	for range accountFailures - 1 { // with the one above
		wantField(t, change("wrong", testPassword+"!"), "current", ErrCredentials)
	}
	var wait *WaitError
	if err := change(testPassword, testPassword+"!"); !errors.As(err, &wait) {
		t.Errorf("after 5 wrong passwords: %v", err)
	}

	// An administrator that resets a password ends the sessions, and the tokens stay.
	x.clock.advance(20 * time.Minute)
	token, _, _ := x.token("ana", NewToken{Name: "t", Scope: Scope{Role: Viewer, AllZones: true}})
	value := x.login("ana")
	password, a, err := x.ResetPassword(ctx, x.Operator(), "ana")
	if err != nil || !a.MustChangePassword || len(password.Reveal()) != 23 {
		t.Fatalf("reset: %+v, %v", a, err)
	}
	if x.alive(value) || x.alive(s.Value) {
		t.Error("a session is alive after the password was reset")
	}
	if err := token.Check(ctx, Request{Action: SeeZone, Zone: zoneA}); err != nil {
		t.Errorf("the token after the password was reset: %v", err)
	}
	must[Session](t)(x.Login(ctx, "ana", password, someone))
}

// What changes while a password is being checked counts.
func TestChangesDuringTheHash(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	ctx := t.Context()
	fast := x.derive
	no := false
	during := func(change func()) {
		x.derive = func(password, salt []byte, p params) []byte {
			x.derive = fast
			go func() { // the gate is taken: what needs it has to wait for this one
				change()
				close(x.changed)
			}()
			<-x.changed
			return fast(password, salt, p)
		}
		x.changed = make(chan struct{})
	}
	during(func() { _, _ = x.update("ana", AccountChange{Active: &no}) })
	_, err := x.Login(ctx, "ana", secret(testPassword), someone)
	wantError(t, err, ErrCredentials)

	value := x.login("admin")
	yes := true
	must[Account](t)(x.update("ana", AccountChange{Active: &yes, Administrator: &yes}))
	during(func() { _, _ = x.update("admin", AccountChange{Active: &no}) })
	_, err = x.ChangePassword(ctx, value, someone, secret(testPassword), secret(testPassword+"!"))
	wantError(t, err, ErrCredentials)
	if x.alive(value) {
		t.Error("the session of an account that is not active is alive")
	}
}

// What ends a session counts at once, also when it is undone before anybody looks.
func TestDeactivation(t *testing.T) {
	x := newTester(t)
	x.addAccount("admin", true)
	x.addAccount("other", true)
	x.addAccount("ana", false)
	yes, no := true, false
	value := x.login("ana")
	token, _, _ := x.token("admin", NewToken{Name: "t", Scope: Scope{Role: Viewer, AllZones: true}})
	must[Account](t)(x.update("ana", AccountChange{Active: &no}))
	must[Account](t)(x.update("ana", AccountChange{Active: &yes}))
	if x.alive(value) {
		t.Error("a session outlived the deactivation of its account")
	}
	email := "ana@example.net"
	value = x.login("ana")
	must[Account](t)(x.update("ana", AccountChange{Email: &email, Administrator: &yes}))
	if !x.alive(value) {
		t.Error("another change of the account ended the session")
	}
	must[Account](t)(x.update("admin", AccountChange{Active: &no}))
	wantError(t, token.Check(t.Context(), Request{Action: SeeZone, Zone: zoneA}), ErrUnauthenticated)
	must[Account](t)(x.update("admin", AccountChange{Active: &yes}))
	if err := token.Check(t.Context(), Request{Action: SeeZone, Zone: zoneA}); err != nil {
		t.Errorf("the token of an account that is active again: %v", err)
	}
}

// What another server does arrives in batches, and counts as soon as each one is in the database.
func TestChangesOfOtherServers(t *testing.T) {
	x, y := newTester(t), newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	x.addAccount("admin", true)
	x.addAccount("ana", false)
	x.permit("ana", zoneA, Editor)
	x.send(y)
	edit := Request{Action: EditRecords, Zone: zoneA}
	c := y.caller(y.login("ana"))
	if err := c.Check(ctx, edit); err != nil {
		t.Fatal(err)
	}
	_, info, value := x.token("ana", NewToken{Name: "t", Scope: Scope{Role: Editor, AllZones: true}})
	x.send(y)
	token := must[*Caller](t)(y.Token(ctx, value, store.SourceMCP))
	if err := token.Check(ctx, edit); err != nil || token.Edit().Source != store.SourceMCP {
		t.Errorf("a token made in the other server: %v", err)
	}
	x.permit("ana", zoneA, Viewer)
	x.send(y)
	wantError(t, c.Check(ctx, edit), ErrForbidden)
	wantError(t, token.Check(ctx, edit), ErrForbidden)

	if err := x.DeleteToken(ctx, x.caller(x.login("ana")), info.ID, info.Version); err != nil {
		t.Fatal(err)
	}
	x.send(y)
	wantError(t, token.Check(ctx, edit), ErrUnauthenticated)

	// The password changes in x, and the session in y ends.
	s := x.login("ana")
	must[Account](t)(x.ChangePassword(ctx, s, someone, secret(testPassword), secret(testPassword+"!")))
	if err := c.Check(ctx, Request{Action: SeeZone, Zone: zoneA}); err != nil {
		t.Errorf("before the change arrives: %v", err)
	}
	x.send(y)
	wantError(t, c.Check(ctx, edit), ErrUnauthenticated)
	must[Session](t)(y.Login(ctx, "ana", secret(testPassword+"!"), someone))

	// The account is deactivated, and active again, in batches that arrive together.
	value = y.login("admin")
	yes, no := true, false
	x.addAccount("other", true)
	must[Account](t)(x.update("admin", AccountChange{Active: &no}))
	must[Account](t)(x.update("admin", AccountChange{Active: &yes}))
	x.send(y)
	if y.alive(value) {
		t.Error("a session outlived the deactivation in the other server")
	}
}

// An account whose private part has not arrived signs nobody in, and does when it arrives.
func TestMissingPrivate(t *testing.T) {
	x, y, z := newTester(t), newTester(t), newTester(t)
	ctx := t.Context()
	x.addAccount("admin", true)
	x.addAccount("ana", true)
	batches := must[[]store.Batch](t)(x.store.Batches(ctx, x.store.ServerID(), 0, 0))
	last := batches[len(batches)-1]
	without := last
	without.Changes = slices.Clone(last.Changes)
	without.Changes[0].Private, without.Changes[0].PrivateOmitted = nil, true
	for _, s := range []*tester{y, z} {
		for _, b := range append(slices.Clone(batches[:len(batches)-1]), without) {
			must[store.Result](t)(s.store.Apply(ctx, b))
		}
	}
	_, err := y.Login(ctx, "ana", secret(testPassword), someone)
	wantError(t, err, ErrCredentials)

	// It does not count as an administrator, for who protects the last one.
	no := false
	_, err = y.update("admin", AccountChange{Active: &no})
	wantError(t, err, ErrLastAdministrator)
	email := "ana@example.net"
	_, err = y.update("ana", AccountChange{Email: &email})
	wantError(t, err, store.ErrPrivateMissing)

	must[store.Result](t)(y.store.Apply(ctx, last))
	y.login("ana")
	must[Account](t)(y.update("admin", AccountChange{Active: &no}))

	// A new password does not wait for the one that does not come.
	password, _, err := z.ResetPassword(ctx, z.Operator(), "ana")
	if err != nil {
		t.Fatal(err)
	}
	must[Session](t)(z.Login(ctx, "ana", password, someone))
}
