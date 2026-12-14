package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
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
		if n := x.derived.Load() - before; n != 1 || *x.lastParams.Load() != currentParams || x.lastSize.Load() > 4*maxPassword {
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
