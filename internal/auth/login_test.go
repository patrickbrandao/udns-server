package auth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth/rules"
	"github.com/patrickbrandao/udns-server/internal/store"
)

func TestLogin(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	ctx := t.Context()
	s := must[Session](t)(x.Login(ctx, " ANA ", secret(testPassword), someone))
	if s.Account.Name != "ana" || !s.Account.Administrator || s.Account.MustChangePassword || !s.Expires.Equal(x.clock.now().Add(24*time.Hour)) {
		t.Errorf("session %+v", s)
	}
	if a := must[Account](t)(x.caller(s.Value).Account(ctx)); a != s.Account {
		t.Errorf("account %+v, want %+v", a, s.Account)
	}
	x.EndSession(s.Value)
	for _, value := range []string{s.Value.Reveal(), "", "x"} {
		_, err := x.Session(ctx, secret(value))
		wantError(t, err, ErrUnauthenticated)
	}
}

// A login that fails gives the same error and costs the same hash, whatever the reason.
func TestLoginTellsNothing(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	x.addAccount("off", false)
	x.addAccount("bia", false)
	no := false
	must[Account](t)(x.update("off", AccountChange{Active: &no}))
	ctx := t.Context()
	for i, c := range []struct{ name, password, account string }{
		{"ana", "wrong password 1", "ana"},
		{"off", testPassword, "off"},
		{"off", "wrong password 1", "off"},
		{"nobody", testPassword, ""},
		{"", "", ""},
		{strings.Repeat("x", 100_000), testPassword, ""},
		{"ana", strings.Repeat("x", 100_000), "ana"},
		{"nobody", strings.Repeat("x", 100_000), ""},
		{"ana", "", "ana"},
	} {
		before := x.derived.Load()
		_, err := x.Login(ctx, c.name, secret(c.password), client(i))
		var wrong *LoginError
		if !errors.As(err, &wrong) || !errors.Is(err, ErrCredentials) || err.Error() != ErrCredentials.Error() || wrong.Account != c.account {
			t.Errorf("case %d: %#v", i, err)
		}
		if n := x.derived.Load() - before; n != 1 || *x.lastParams.Load() != currentParams || x.lastSize.Load() > 4*rules.MaxPassword {
			t.Errorf("case %d: %d hashes, the last one with %+v of %d bytes", i, n, *x.lastParams.Load(), x.lastSize.Load())
		}
	}

	// Over the limits, and with the queue full, the account is not even looked up.
	fail := func(name string, address netip.Addr) error {
		_, err := x.Login(ctx, name, secret("wrong password 1"), address)
		return err
	}
	answers := map[string]string{}
	for i, name := range []string{"ana", "off", "nobody"} {
		address := client(1000 + i)
		for range accountFailures {
			wantError(t, fail(name, address), ErrCredentials)
		}
		before := x.derived.Load()
		_, err := x.Login(ctx, name, secret(testPassword), address)
		answers[name] = fmt.Sprintf("%#v", err)
		if x.derived.Load() != before {
			t.Errorf("%s: a login over the limit was checked", name)
		}
	}
	if want := fmt.Sprintf("%#v", &WaitError{RetryAfter: accountWindow}); answers["ana"] != want || answers["off"] != want || answers["nobody"] != want {
		t.Errorf("answers over the limit: %v", answers)
	}
	x.gate.used.Store(queueSize)
	before := x.derived.Load()
	for _, name := range []string{"ana", "off", "nobody"} {
		_, err := x.Login(ctx, name, secret(testPassword), someone)
		wantError(t, err, ErrBusy)
	}
	if x.derived.Load() != before {
		t.Error("a login was checked with the queue full")
	}
	x.gate.used.Store(0)
	x.login("ana") // nothing of it counted as a failure
}

func TestLoginLimits(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	x.addAccount("bia", false)
	ctx := t.Context()
	other := netip.MustParseAddr("192.0.2.2")
	try := func(name, password string, address netip.Addr, want error) {
		t.Helper()
		_, err := x.Login(ctx, name, secret(password), address)
		if !errors.Is(err, want) {
			t.Fatalf("%s from %s: got %v, want %v", name, address, err, want)
		}
	}
	wait := func(name string, address netip.Addr, want time.Duration) {
		t.Helper()
		_, err := x.Login(ctx, name, secret(testPassword), address)
		var e *WaitError
		if !errors.As(err, &e) || e.RetryAfter != want {
			t.Fatalf("%s from %s: got %v, want a wait of %s", name, address, err, want)
		}
	}
	x.clock.advance(24 * time.Hour)

	// 5 failures in 15 minutes, of the same account and address.
	for range 4 {
		try("ana", "wrong", someone, ErrCredentials)
		x.clock.advance(time.Minute)
	}
	try("ana", testPassword, someone, nil)
	try("ANA", "wrong", someone, ErrCredentials) // a success does not forget the failures
	x.clock.advance(time.Minute)
	wait("ana", someone, 14*time.Minute)
	try("ana", testPassword, other, nil)
	try("bia", testPassword, someone, nil)
	x.clock.advance(14*time.Minute - time.Second) // the first failures are old; the wait is from the last one
	wait("ana", someone, time.Second)
	x.clock.advance(time.Second)
	try("ana", testPassword, someone, nil)
	for range 4 {
		try("ana", "wrong", someone, ErrCredentials)
	}
	try("ana", testPassword, someone, nil)
	x.clock.advance(15 * time.Minute) // without reaching the limit, each one expires by itself
	for range 4 {
		try("ana", "wrong", someone, ErrCredentials)
	}
	try("ana", testPassword, someone, nil)

	// 50 failures in an hour, of the same address, whatever the accounts.
	x.clock.advance(24 * time.Hour)
	for i := range 50 {
		try(fmt.Sprintf("account %d", i), "wrong", someone, ErrCredentials)
		x.clock.advance(time.Minute)
	}
	wait("ana", someone, 59*time.Minute)
	try("ana", testPassword, other, nil)
	x.clock.advance(59 * time.Minute)
	try("ana", testPassword, someone, nil)
}

// What keeps a password from being checked is not a wrong password: a server in trouble does not block who has the right one.
func TestUncheckedPasswordDoesNotCount(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	session := x.login("ana")
	errBroken := errors.New("broken by the test")
	signIn := func(ctx context.Context) error {
		_, err := x.Login(ctx, "ana", secret(testPassword), someone)
		return err
	}
	change := func(ctx context.Context) error {
		_, err := x.ChangePassword(ctx, session, someone, secret(testPassword), secret("staple battery horse"))
		return err
	}
	// Each attempt stops when it waits for its turn to make the hash, which the test has.
	interrupted := func(do func(context.Context) error, then func(cancel func())) error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		x.gate.slot <- struct{}{}
		done := make(chan error, 1)
		go func() { done <- do(ctx) }()
		for x.gate.used.Load() == 0 {
			select {
			case err := <-done:
				t.Fatalf("it did not get to the queue: %v", err)
			case <-time.After(time.Millisecond):
			}
		}
		then(cancel)
		err := <-done
		x.waiting.broken = nil
		return err
	}
	for name, do := range map[string]func(context.Context) error{"login": signIn, "change of the password": change} {
		for range 6 { // one more than the failures that block
			err := interrupted(do, func(cancel func()) { cancel() })
			<-x.gate.slot
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s, canceled: %v", name, err)
			}
		}
		x.login("ana")
		for range 6 {
			err := interrupted(do, func(func()) {
				x.alter("ana", func(*accountData) {}) // so that the accounts are read again
				x.waiting.broken = errBroken
				<-x.gate.slot
			})
			if !errors.Is(err, errBroken) {
				t.Fatalf("%s, without the database: %v", name, err)
			}
		}
		x.login("ana")
	}
}

// An IPv6 client has a whole network, and an IPv4 one may come written as IPv6.
func TestLoginNetworks(t *testing.T) {
	x := newTester(t)
	x.addAccount("ana", true)
	for i, address := range []string{"2001:db8:0:1::1", "2001:db8:0:2::1", "2001:db8:0:ff::1%eth0", "2001:db8::", "2001:db8::2"} {
		if _, err := x.Login(t.Context(), "ana", secret("wrong"), netip.MustParseAddr(address)); !errors.Is(err, ErrCredentials) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	for address, blocked := range map[string]bool{"2001:db8:0:aa::9": true, "2001:db8:0:100::1": false} {
		_, err := x.Login(t.Context(), "ana", secret(testPassword), netip.MustParseAddr(address))
		if blocked != (err != nil) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if a, b := sourceNetwork(netip.MustParseAddr("::ffff:192.0.2.1")), sourceNetwork(someone); a != b || a == sourceNetwork(netip.MustParseAddr("192.0.2.3")) {
		t.Errorf("networks %s and %s", a, b)
	}
	if sourceNetwork(netip.Addr{}) == sourceNetwork(someone) {
		t.Error("no address is the same as some address")
	}
}

// Attempts at the same time do not go over the limits, and a source does not take the whole queue.
func TestSimultaneousAttempts(t *testing.T) {
	c := &clock{time: time.Now()}
	l := newLimiter(c.now)
	var running []attempt
	for range accountFailures {
		running = append(running, must[attempt](t)(l.begin("ana", someone)))
	}
	_, err := l.begin("ana", someone)
	wantError(t, err, ErrBusy)
	for i := len(running); i < sourceRunning; i++ {
		running = append(running, must[attempt](t)(l.begin(fmt.Sprint(i), someone)))
	}
	_, err = l.begin("other", someone)
	wantError(t, err, ErrBusy)
	must[attempt](t)(l.begin("ana", netip.MustParseAddr("192.0.2.2"))).end(false)
	for _, a := range running {
		a.end(true)
	}
	var wait *WaitError
	if _, err := l.begin("ana", someone); !errors.As(err, &wait) {
		t.Errorf("after %d failures: %v", accountFailures, err)
	}
	c.advance(2 * time.Hour)
	must[attempt](t)(l.begin("ana", someone)).end(false)
	if n := len(l.pairs.entries) + len(l.sources.entries) + l.pairs.order.Len() + l.sources.order.Len(); n != 0 {
		t.Errorf("%d entries left with nothing to remember", n)
	}

	// With 46 failures, only 4 more may be tried at the same time.
	for i := range sourceFailures - 4 {
		must[attempt](t)(l.begin(fmt.Sprint(i), someone)).end(true)
	}
	for i := range 4 {
		must[attempt](t)(l.begin(fmt.Sprint("more ", i), someone))
	}
	_, err = l.begin("one more", someone)
	wantError(t, err, ErrBusy)
}

// The tables do not grow past their limit, and the last ones to fail stay.
func TestLimiterMemory(t *testing.T) {
	c := &clock{time: time.Now()}
	l := newLimiter(c.now)
	for range accountFailures {
		must[attempt](t)(l.begin("old", someone)).end(true)
	}
	for i := range maxPairs - 1 {
		must[attempt](t)(l.begin(fmt.Sprint(i), client(i))).end(true)
	}
	if _, err := l.begin("old", someone); err == nil {
		t.Error("a limit was forgotten before the table was full")
	}
	for i := range 1000 {
		must[attempt](t)(l.begin("new", client(maxPairs+i))).end(true)
	}
	if len(l.pairs.entries) != maxPairs || len(l.sources.entries) != maxSources || l.pairs.order.Len() != maxPairs {
		t.Errorf("%d and %d entries", len(l.pairs.entries), len(l.sources.entries))
	}
	// An entry may leave with its attempt in progress.
	a := must[attempt](t)(l.begin("slow", someone))
	for i := range maxPairs {
		must[attempt](t)(l.begin("x", client(1<<20+i))).end(true)
	}
	a.end(true)
	if n := len(l.pairs.entries[a.pair].Value.(*counted).failures); n != 1 { //nolint:errcheck // a test: it panics
		t.Errorf("%d failures", n)
	}
	c.advance(2 * time.Hour)
	must[attempt](t)(l.begin("y", someone)).end(true)
	if len(l.pairs.entries) != 1 || len(l.sources.entries) != 1 {
		t.Errorf("%d and %d entries after all expired", len(l.pairs.entries), len(l.sources.entries))
	}
}

// The gate runs one at a time, in the order of arrival, and refuses what does not fit.
func TestGate(t *testing.T) {
	g := newGate()
	hold, started := make(chan struct{}), make(chan struct{})
	done := make(chan error, queueSize)
	go func() { done <- g.run(t.Context(), func() { close(started); <-hold }) }()
	<-started
	running, most := 0, 0
	for range queueSize - 2 {
		go func() {
			done <- g.run(context.Background(), func() { // no other work runs now
				running++
				most = max(most, running)
				running--
			})
		}()
	}
	ctx, cancel := context.WithCancel(t.Context())
	left := make(chan error)
	go func() { left <- g.run(ctx, func() { t.Error("ran after its context ended") }) }()
	for g.used.Load() < queueSize {
		time.Sleep(time.Millisecond)
	}
	wantError(t, g.run(t.Context(), func() { t.Error("ran with the queue full") }), ErrBusy)
	cancel()
	wantError(t, <-left, context.Canceled)
	close(hold)
	for range queueSize - 1 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if most != 1 || g.used.Load() != 0 {
		t.Errorf("%d at a time, %d in the queue after all ended", most, g.used.Load())
	}
	wantError(t, g.run(ctx, func() { t.Error("ran with a context that had ended") }), context.Canceled)
}

// After each work, the gate stays closed for as long as the work took.
func TestGateRests(t *testing.T) {
	g := newGate()
	const work = 50 * time.Millisecond
	var end time.Time
	if err := g.run(t.Context(), func() { time.Sleep(work); end = time.Now() }); err != nil {
		t.Fatal(err)
	}
	if err := g.run(t.Context(), func() {
		if rest := time.Since(end); rest < work {
			t.Errorf("rested for %s after a work of %s", rest, work)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// What the API shows of the use of accounts and tokens is only of this server, since it started, and goes away with
// the item.
func TestLastUse(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addAccount("ana", true)
	account := func() Account { return must[Account](t)(x.Account(ctx, x.Operator(), "ana")) }
	before := account().LastSignIn
	x.clock.advance(time.Minute)
	value := x.login("ana")
	if got := account().LastSignIn; !got.Equal(x.clock.now()) || got.Equal(before) {
		t.Errorf("last sign in %v, want %v", got, x.clock.now())
	}
	made, secretValue, err := x.CreateToken(ctx, x.caller(value), NewToken{Name: "one", Scope: Scope{Role: Viewer, AllZones: true}})
	if err != nil || !made.LastUsed.IsZero() {
		t.Fatalf("new token %+v, %v", made, err)
	}
	tokens := func() []Token {
		return must[[]Token](t)(x.Tokens(t.Context(), x.caller(value)))
	}
	if got := tokens()[0].LastUsed; !got.IsZero() {
		t.Errorf("a token never used has %v", got)
	}
	signedIn := account().LastSignIn
	x.clock.advance(time.Minute)
	must[*Caller](t)(x.Token(ctx, secretValue, store.SourceAPI))
	if got := tokens()[0].LastUsed; !got.Equal(x.clock.now()) {
		t.Errorf("last use %v, want %v", got, x.clock.now())
	}
	// A change of the account reads everything again.
	email := "ana@example.com"
	must[Account](t)(x.update("ana", AccountChange{Email: &email}))
	if a := account(); !a.LastSignIn.Equal(signedIn) || a.Email != email || tokens()[0].LastUsed.IsZero() {
		t.Errorf("after a change: %+v, %+v", a, tokens()[0])
	}
	// Another account of the same name does not have the past of the one that was deleted.
	x.addAccount("bia", true)
	if err := x.DeleteAccount(ctx, x.Operator(), "ana", account().Version); err != nil {
		t.Fatal(err)
	}
	x.clock.advance(time.Minute)
	again := must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "ana", Password: secret(testPassword + "!")}))
	if got := account(); !got.LastSignIn.IsZero() || got != again {
		t.Errorf("the new account has %+v", got)
	}
}

func TestIdentity(t *testing.T) {
	x := newTester(t)
	ctx := t.Context()
	x.addZone(zoneA)
	must[Account](t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: "ana", Administrator: true, Password: secret(testPassword)}))
	value := x.login("ana")
	if got := must[Identity](t)(x.caller(value).Identity(ctx)); !got.Session || got.ACMEOnly || got.Account.Name != "ana" || !got.Account.MustChangePassword {
		t.Errorf("session: %+v", got)
	}
	x.addAccount("bia", true)
	for _, acme := range []bool{false, true} {
		c, _, _ := x.token("bia", NewToken{Name: fmt.Sprint(acme), Scope: Scope{Role: Editor, AllZones: true, ACMEOnly: acme}})
		if got := must[Identity](t)(c.Identity(ctx)); got.Session || got.ACMEOnly != acme || got.Account.Name != "bia" {
			t.Errorf("token: %+v", got)
		}
	}
	c := x.caller(value)
	x.EndSession(value)
	_, err := c.Identity(ctx)
	wantError(t, err, ErrUnauthenticated)
}

func TestAtLeast(t *testing.T) {
	roles := []Role{Viewer, Editor, Administrator}
	for i, a := range roles {
		for j, b := range roles {
			if a.AtLeast(b) != (i >= j) {
				t.Errorf("%s at least %s: %t", a, b, a.AtLeast(b))
			}
		}
		if Role("").AtLeast(a) || Role("owner").AtLeast("owner") {
			t.Error("an unknown role does something")
		}
	}
}

// Only the tests may take another hash in place of Argon2id.
func TestNobodyReplacesTheHash(t *testing.T) {
	if m := New(newTester(t).store, Options{}); len(m.derive([]byte("a"), []byte("12345678"), params{memory: 64, time: 1, threads: 1})) != hashSize {
		t.Error("the default is not Argon2id")
	} else {
		m.Close()
	}
	m := New(newTester(t).store, Options{Hash: func(password, _ []byte) []byte { return password }})
	defer m.Close()
	if string(m.derive([]byte("a"), nil, params{})) != "a" {
		t.Error("the hash of the options is not used")
	}
	root := os.DirFS("../..")
	err := fs.WalkDir(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() && (entry.Name() == "node_modules" || len(entry.Name()) > 1 && entry.Name()[0] == '.') {
			if err == nil {
				err = fs.SkipDir
			}
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		text, err := fs.ReadFile(root, path)
		if err == nil && strings.Contains(string(text), "auth.Options{") && strings.Contains(string(text), "Hash:") {
			t.Errorf("%s gives a hash to package auth", path)
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
}
