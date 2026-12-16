package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// testSigner signs a zone with one more set, a TXT at _signed, which says what the zone had.
type testSigner struct {
	mu    sync.Mutex
	calls []ZoneToSign
	fails func(ctx context.Context, z ZoneToSign) error
}

const signedName = "_signed." + testZone

// signature is what the mark of a zone has to say.
func signature(serial, www string, keys []string) string {
	return fmt.Sprintf("%s %s %s", serial, www, strings.Join(keys, ","))
}

func serialOf(zone *dns.Zone) string {
	set := zone.Lookup(zone.Name(), dns.TypeSOA).Set
	for r := range set.Records() {
		soa, err := dns.ReadSOA(r.Data)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprint(soa.Serial)
	}
	return "no SOA"
}

func (s *testSigner) sign(ctx context.Context, z ZoneToSign) (*dns.Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, z)
	if s.fails != nil {
		if err := s.fails(ctx, z); err != nil {
			return nil, err
		}
	}
	var keys []string
	for _, k := range z.DNSSEC.Keys {
		private, err := z.Private(k.ID)
		if err != nil {
			return nil, err
		}
		keys = append(keys, strings.TrimPrefix(string(private.Reveal()), "private "))
	}
	var sets []dns.RRset
	www := ""
	for _, at := range []struct {
		name string
		t    dns.Type
	}{{"@", dns.TypeSOA}, {"@", dns.TypeNS}, {"ns", dns.TypeA}, {"www", dns.TypeA}} {
		n, err := dns.ParseRelativeName(at.name, z.Key.Zone)
		if err != nil {
			return nil, err
		}
		if r := z.Zone.Lookup(n, at.t); r.Kind == dns.Found {
			sets = append(sets, r.Set)
		}
		if at.name == "www" {
			www = answer(dns.NewZones([]*dns.Zone{z.Zone}), n.String(), at.t)
		}
	}
	n, err := dns.ParseRelativeName("_signed", z.Key.Zone)
	if err != nil {
		return nil, err
	}
	mark, err := dns.ParseRRset(n, dns.TypeTXT, 300, []string{`"` + signature(serialOf(z.Zone), www, keys) + `"`}, z.Key.Zone)
	if err != nil {
		return nil, err
	}
	signed, _ := dns.NewZone(z.Key.Zone, append(sets, mark))
	return signed, nil
}

func (s *testSigner) take() []ZoneToSign {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	return calls
}

func (s *testSigner) setFailure(fails func(ctx context.Context, z ZoneToSign) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails = fails
}

// whole fails if the answers of the test zone are not the ones that were signed. It returns the mark.
func whole(zones *dns.Zones, keys []string) error {
	zone := zones.Find(name(testZone), dns.TypeSOA)
	got := answer(zones, signedName, dns.TypeTXT)
	if want := `"` + signature(serialOf(zone), answer(zones, "www."+testZone, dns.TypeA), keys) + `"`; got != want {
		return fmt.Errorf("the zone has %s, and was signed with %s", want, got)
	}
	return nil
}

// callText writes what a Signer was called with.
func callText(calls []ZoneToSign) string {
	var out []string
	for _, z := range calls {
		text := z.Key.Zone.String()
		if z.Whole {
			text += " whole"
		}
		if z.Signed != nil {
			text += " over " + answer(dns.NewZones([]*dns.Zone{z.Signed}), signedName, dns.TypeTXT)
			if len(z.Before.Keys) == 0 {
				text += " without its state"
			}
		}
		changed := []string{}
		for _, k := range z.Changed {
			changed = append(changed, fmt.Sprintf("%s %s", k.Name, k.Type))
		}
		slices.Sort(changed)
		out = append(out, text+" ["+strings.Join(changed, ", ")+"]")
	}
	return strings.Join(out, "; ")
}

// Criterion of the task: the zones in memory are signed before they take the place of the ones that were
// there, and the Signer is told what changed.
func TestSigner(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	s.commit(t, newZone("plain.test.")...)
	s.step(t, EnableDNSSEC)
	keyOf := func() string { return strings.TrimPrefix(string(s.dnssec(t).Keys[0].PublicKey), "public ") }
	keys := []string{keyOf()}
	serial := func() string { return serialOf(s.copies.Load().zones[testZoneKey].zone) }
	if got := answer(s.Zones(), signedName, dns.TypeTXT); got != "NoName" {
		t.Errorf("before the signer: %s", got)
	}
	signer := &testSigner{}
	check := func(what, calls string) {
		t.Helper()
		expect(t, what+": calls", callText(signer.take()), calls)
		if err := whole(s.Zones(), keys); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if len(s.NotSigned()) > 0 {
			t.Errorf("%s: not signed: %v", what, s.NotSigned())
		}
		s.checkZones(t)
	}
	if failed, err := s.SetSigner(t.Context(), signer.sign); err != nil || len(failed) > 0 {
		t.Fatal(failed, err)
	}
	check("when the signer comes", "example.com. whole []") // and not the zone without keys
	mark := func() string { return " over " + answer(s.Zones(), signedName, dns.TypeTXT) }

	before := mark()
	s.after(time.Minute).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	check("an edit", "example.com."+before+" [example.com. SOA, www.example.com. A]")

	before = mark()
	s.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.3"), rr(testZone, "@", dns.TypeSOA, "ns hostmaster 1 7200 3600 1209600 300"))
	check("an edit of the SOA in the same second", "example.com."+before+" [example.com. SOA, www.example.com. A]")

	// What is not of the content of the zone does not sign it.
	s.commit(t, data(Key{Kind: KindAccount, Account: "bob"}, `{}`, ""))
	s.commit(t, rr("plain.test.", "www", dns.TypeA, "192.0.2.1"))
	if _, err := s.Preview(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{rr(testZone, "new", dns.TypeA, "192.0.2.1")}}); err != nil {
		t.Fatal(err)
	}
	check("other edits, and a preview", "")

	// A step without a new second has no other serial, and is told by the state.
	before = mark()
	s.step(t, SetDenial)
	check("a step of DNSSEC", "example.com."+before+" []")

	// A batch of another server that does not change the records, with the key.
	other := newServer(t)
	other.receive(t, allBatchesOf(t, s)...)
	other.after(time.Hour).step(t, ConfirmDS)
	before = mark()
	s.pull(t, other)
	check("a batch of another server", "example.com."+before+" [example.com. SOA]")

	before = mark()
	s.after(2*time.Hour).step(t, RollDNSSECKey)
	keys = []string{keyOf(), keys[0]}
	check("a new key", "example.com."+before+" [example.com. SOA]")

	before = mark()
	if failed, err := s.Resign(t.Context(), testZoneKey, testZoneKey, ZoneKey(name("plain.test.")), ZoneKey(name("other.test."))); err != nil || len(failed) > 0 {
		t.Errorf("sign again: %v, %v", failed, err)
	}
	check("sign again", "example.com."+before+" []")

	// The zone created again does not go over the signatures of the old one.
	before = mark()
	s.commit(t, data(testZoneKey, "", ""))
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC)
	keys = []string{keyOf()}
	check("the zone created again", "example.com. whole []")
	if serial() == "" || before == mark() {
		t.Error("the zone is the same")
	}

	// Without keys, the zone has no signatures.
	s.step(t, ConfirmDS, DisableDNSSEC, ConfirmDSRemoved, FinishDNSSEC)
	if got := answer(s.Zones(), signedName, dns.TypeTXT); got != "NoName" {
		t.Errorf("after the end of DNSSEC: %s", got)
	}
	signer.take()
	s.step(t, EnableDNSSEC)
	keys = []string{keyOf()}
	check("enabled again", "example.com. whole []")
}

// Criterion of the task: no query sees a zone half signed, nor an edit before its signatures.
func TestNeverHalfSigned(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.0"))...)
	s.step(t, EnableDNSSEC)
	keys := []string{strings.TrimPrefix(string(s.dnssec(t).Keys[0].PublicKey), "public ")}
	signer := &testSigner{}
	var during []string
	signer.fails = func(context.Context, ZoneToSign) error {
		during = append(during, answer(s.Zones(), "www."+testZone, dns.TypeA))
		return nil
	}
	if _, err := s.SetSigner(t.Context(), signer.sign); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan error)
	go func() {
		var err error
		for running := true; running; {
			select {
			case <-stop:
				running = false
			default:
			}
			if found := whole(s.Zones(), keys); found != nil && err == nil {
				err = found
			}
		}
		stopped <- err
	}()
	want := []string{"192.0.2.0"}
	for i := range 50 {
		s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i+1)))
		if got := answer(s.Zones(), "www."+testZone, dns.TypeA); got != fmt.Sprintf("192.0.2.%d", i+1) {
			t.Errorf("after edit %d: %s", i+1, got)
		}
		want = append(want, fmt.Sprintf("192.0.2.%d", i))
	}
	close(stop)
	if err := <-stopped; err != nil {
		t.Error(err)
	}
	if !slices.Equal(during, want) {
		t.Errorf("answers while each zone was being signed: %v", during)
	}
}

// When the Signer fails, the edit is refused and neither the database nor the memory changes. What is
// recorded anyway is told, and the zone stays in the answers as it was.
func TestSignerFails(t *testing.T) {
	broken := errors.New("broken")
	end := make(chan struct{})
	defer close(end)
	for _, test := range []struct {
		name  string
		fails func(ctx context.Context, z ZoneToSign) error
		want  string
		is    error
	}{
		{"an error", func(context.Context, ZoneToSign) error { return broken }, "broken", broken},
		{"a panic", func(context.Context, ZoneToSign) error { panic("a defect") }, "the signer failed: a defect", nil},
		{"too long, whatever the limit", func(context.Context, ZoneToSign) error { <-end; return nil }, errSignLimit.Error(), errSignLimit},
		{"too long", func(ctx context.Context, _ ZoneToSign) error { <-ctx.Done(); return nil }, errSignLimit.Error(), errSignLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newServer(t)
			s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
			s.step(t, EnableDNSSEC)
			keys := []string{strings.TrimPrefix(string(s.dnssec(t).Keys[0].PublicKey), "public ")}
			other := newServer(t)
			other.pull(t, s)
			signer := &testSigner{}
			if _, err := s.SetSigner(t.Context(), signer.sign); err != nil {
				t.Fatal(err)
			}
			right := func(err error) bool {
				return errors.Is(err, ErrNotSigned) && strings.Contains(err.Error(), testZone) && strings.Contains(err.Error(), test.want) &&
					(test.is == nil || errors.Is(err, test.is))
			}
			www := func(last int) EditItem { return rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", last)) }
			old := s.Zones()
			signer.setFailure(test.fails)
			if test.is == errSignLimit { //nolint:errorlint // it is the one of the table
				s.signLimit = 20 * time.Millisecond
			}
			s.unchanged(t, "an edit that is not signed", func() {
				if _, err := s.after(time.Second).tryCommit(t.Context(), www(2)); !right(err) {
					t.Errorf("edit: %v", err)
				}
				r := Restore{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Scope: RestoreSet, Batch: s.item(t, www(0).Key).Version,
					Name: www(0).Key.Name, Type: dns.TypeA, Newest: s.item(t, testZoneKey).Newest}
				if _, err := s.Restore(t.Context(), r); !right(err) {
					t.Errorf("restoration: %v", err)
				}
				if _, err := s.tryStep(t, SetDenial, nil); !right(err) {
					t.Errorf("step of DNSSEC: %v", err)
				}
			})
			if s.Zones() != old || len(s.NotSigned()) > 0 {
				t.Errorf("the memory changed, or has %v", s.NotSigned())
			}
			// The zone without keys does not wait for it.
			if r, err := s.tryCommit(t.Context(), newZone("plain.test.")...); err != nil || len(r.NotSigned) > 0 {
				t.Errorf("another zone: %v, %v", r.NotSigned, err)
			}

			// What another server did is recorded, and the answers stay signed.
			r := s.receive(t, other.after(time.Minute).commit(t, www(3)))
			if len(r.NotSigned) != 1 || r.NotSigned[0].Zone != testZoneKey || !right(r.NotSigned[0].Err) {
				t.Errorf("batch of another server: %v", r.NotSigned)
			}
			expect(t, "the database", s.show(t, testZone), "www.example.com. 300 A 192.0.2.3")
			if failed := s.NotSigned(); len(failed) != 1 || failed[0].Zone != testZoneKey || !right(failed[0].Err) {
				t.Errorf("not signed: %v", failed)
			}
			expect(t, "the answers", answer(s.Zones(), "www."+testZone, dns.TypeA), "192.0.2.1")
			if err := whole(s.Zones(), keys); err != nil {
				t.Error(err)
			}
			s.checkZones(t)

			// From then on the edits go in, and say so.
			tried, err := s.after(time.Hour).tryCommit(t.Context(), www(4))
			if err != nil || len(tried.NotSigned) != 1 || !right(tried.NotSigned[0].Err) {
				t.Errorf("an edit of a zone that was like that: %v, %v", tried.NotSigned, err)
			}
			// Resign has no limit but the one of who asks, which is no failure of the zone.
			if test.is != errSignLimit { //nolint:errorlint // it is the one of the table
				if failed, err := s.Resign(t.Context(), testZoneKey); err != nil || len(failed) != 1 || !right(failed[0].Err) {
					t.Errorf("sign again, still broken: %v, %v", failed, err)
				}
				return
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if _, err := s.Resign(ctx, testZoneKey); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("sign again, for longer than asked: %v", err)
			}
		})
	}
}

// After a failure the zone is signed whole, in the next edit or when it is asked for.
func TestSignedAfterFailure(t *testing.T) {
	s, other := newServer(t), newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	s.step(t, EnableDNSSEC)
	keys := []string{strings.TrimPrefix(string(s.dnssec(t).Keys[0].PublicKey), "public ")}
	signer := &testSigner{}
	broken := func(context.Context, ZoneToSign) error { return errors.New("broken") }

	// Nothing was ever signed: the answers are the ones of the zone as it is.
	signer.setFailure(broken)
	failed, err := s.SetSigner(t.Context(), signer.sign)
	if err != nil || len(failed) != 1 || failed[0].Zone != testZoneKey {
		t.Fatalf("a signer that fails at the start: %v, %v", failed, err)
	}
	s.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	expect(t, "never signed", answer(s.Zones(), "www."+testZone, dns.TypeA)+" "+answer(s.Zones(), signedName, dns.TypeTXT), "192.0.2.2 NoName")
	signer.setFailure(nil)
	if failed, err := s.Resign(t.Context(), testZoneKey); err != nil || len(failed) > 0 || len(s.NotSigned()) > 0 {
		t.Fatalf("signed at last: %v, %v", failed, err)
	}
	if err := whole(s.Zones(), keys); err != nil {
		t.Error(err)
	}

	signer.setFailure(broken)
	other.pull(t, s)
	s.receive(t, other.after(time.Minute).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.3")))
	signer.setFailure(nil)
	signer.take()
	before := answer(s.Zones(), signedName, dns.TypeTXT)
	if r, err := s.after(time.Hour).tryCommit(t.Context(), rr(testZone, "ns", dns.TypeA, "192.0.2.53")); err != nil || len(r.NotSigned) > 0 {
		t.Errorf("the next edit: %v, %v", r.NotSigned, err)
	}
	expect(t, "the next edit", callText(signer.take()), "example.com. whole over "+before+" []")
	if err := whole(s.Zones(), keys); err != nil || len(s.NotSigned()) > 0 {
		t.Errorf("the next edit: %v, %v", s.NotSigned(), err)
	}

	// Who asked may give up. Nothing changes, and it is not a failure of the zone.
	giveUp := func(what string, do func(ctx context.Context) error) {
		ctx, cancel := context.WithCancel(t.Context())
		signer.setFailure(func(context.Context, ZoneToSign) error { cancel(); <-ctx.Done(); return nil })
		for range 2 { // the second time, before it begins
			if err := do(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotSigned) {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	s.unchanged(t, "who gave up", func() {
		giveUp("an edit", func(ctx context.Context) error {
			_, err := s.tryCommit(ctx, rr(testZone, "ns", dns.TypeA, "192.0.2.54"))
			return err
		})
		giveUp("sign again", func(ctx context.Context) error {
			_, err := s.Resign(ctx, testZoneKey)
			return err
		})
	})
	if len(s.NotSigned()) > 0 {
		t.Errorf("not signed: %v", s.NotSigned())
	}

	// A signer that returns nothing has failed.
	if failed, err := s.SetSigner(t.Context(), func(context.Context, ZoneToSign) (*dns.Zone, error) { return nil, nil }); err != nil || len(failed) != 1 || !errors.Is(failed[0].Err, errNoZone) {
		t.Errorf("a signer that returns nothing: %v, %v", failed, err)
	}
	// And it can be taken out.
	if failed, err := s.SetSigner(t.Context(), nil); err != nil || len(failed) > 0 || len(s.NotSigned()) > 0 || answer(s.Zones(), signedName, dns.TypeTXT) != "NoName" {
		t.Errorf("without a signer: %v, %v", failed, err)
	}
	closeTest(t, s.Store)
	if _, err := s.Resign(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

// A key may come before its private part: the zone is signed when it arrives.
func TestSignedWithLatePrivate(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	a.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	a.step(t, EnableDNSSEC)
	b.pull(t, a)
	b.after(time.Second).step(t, ConfirmDS) // the batch that passes the key on has no longer its private part
	signer := &testSigner{}
	if _, err := c.SetSigner(t.Context(), signer.sign); err != nil {
		t.Fatal(err)
	}
	all := b.passed(t, a, b)
	c.receive(t, all[0])
	if r := c.receive(t, all[1]); len(r.NotSigned) != 1 || !errors.Is(r.NotSigned[0].Err, ErrPrivateMissing) {
		t.Errorf("without the private part: %v", r.NotSigned)
	}
	z := signer.calls[0]
	if _, err := z.Private("other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("private part of a key that is not there: %v", err)
	}
	if r := c.receive(t, all[2]); len(r.NotSigned) > 0 || len(c.NotSigned()) > 0 {
		t.Errorf("with it: %v", r.NotSigned)
	}
	d := c.dnssec(t)
	if err := whole(c.Zones(), []string{strings.TrimPrefix(string(d.Keys[0].PublicKey), "public ")}); err != nil {
		t.Error(err)
	}
	// The same, when the batch itself comes again from who has it whole.
	e := newServer(t)
	if _, err := e.SetSigner(t.Context(), signer.sign); err != nil {
		t.Fatal(err)
	}
	e.receive(t, all[:2]...)
	if r := e.receive(t, allBatchesOf(t, a)[1]); !r.Known || len(r.NotSigned) > 0 || len(e.NotSigned()) > 0 || len(e.dnssec(t).Keys) != 1 {
		t.Errorf("the batch again: %+v", r)
	}
	if err := whole(e.Zones(), []string{strings.TrimPrefix(string(d.Keys[0].PublicKey), "public ")}); err != nil {
		t.Error(err)
	}
}

// A zone that is signed apart does not stop the edits, and the Signer says what is in the answers meanwhile.
func TestSignedApart(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	s.step(t, EnableDNSSEC)
	keys := []string{strings.TrimPrefix(string(s.dnssec(t).Keys[0].PublicKey), "public ")}
	signer := &testSigner{}
	var meanwhile *dns.Zone
	apart := func(ctx context.Context, z ZoneToSign) (*dns.Zone, error) {
		signed, err := signer.sign(ctx, z)
		if errors.Is(err, ErrSigningApart) {
			signed = meanwhile
		}
		return signed, err
	}
	signer.setFailure(func(context.Context, ZoneToSign) error { return ErrSigningApart })
	meanwhile, _ = dns.NewZone(name(testZone), nil)
	if failed, err := s.SetSigner(t.Context(), apart); err != nil || len(failed) != 1 {
		t.Fatal(failed, err)
	}
	if s.Zones().Find(name(testZone), dns.TypeSOA) != meanwhile || !errors.Is(s.NotSigned()[0].Err, ErrSigningApart) {
		t.Errorf("a zone that was never signed: %v", s.NotSigned())
	}
	signer.setFailure(nil)
	if failed, err := s.Resign(t.Context(), testZoneKey); err != nil || len(failed) > 0 {
		t.Fatal(failed, err)
	}
	if err := whole(s.Zones(), keys); err != nil {
		t.Error(err)
	}
	signed := s.Zones().Find(name(testZone), dns.TypeSOA)
	signer.take()

	// The edit that begins it is not refused, and the zone is the one of before.
	signer.setFailure(func(context.Context, ZoneToSign) error { return ErrSigningApart })
	meanwhile = nil
	www := func(last int) EditItem { return rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", last)) }
	if r, err := s.after(time.Second).tryCommit(t.Context(), www(2)); err != nil || len(r.NotSigned) != 1 || s.Zones().Find(name(testZone), dns.TypeSOA) != signed {
		t.Errorf("an edit: %v, %v", r.NotSigned, err)
	}
	// Or the one that the Signer gives, which is what it begins from the next time.
	meanwhile, _ = dns.NewZone(name(testZone), nil)
	if r, err := s.after(time.Second).tryCommit(t.Context(), www(3)); err != nil || len(r.NotSigned) != 1 || s.Zones().Find(name(testZone), dns.TypeSOA) != meanwhile {
		t.Errorf("another edit: %v, %v", r.NotSigned, err)
	}
	signer.setFailure(nil)
	if failed, err := s.Resign(t.Context(), testZoneKey); err != nil || len(failed) > 0 || len(s.NotSigned()) > 0 {
		t.Error(failed, err)
	}
	calls := signer.take()
	if len(calls) != 3 || calls[1].Signed != signed || calls[2].Signed != meanwhile || len(calls[2].Before.Keys) != 1 || !calls[2].Whole {
		t.Errorf("calls: %s", callText(calls))
	}
	if err := whole(s.Zones(), keys); err != nil {
		t.Error(err)
	}
}

// At the start the small zones are signed first.
func TestSmallZonesFirst(t *testing.T) {
	s := newServer(t)
	var all []EditItem
	for i, zone := range []string{"a.test.", "b.test.", "c.test.", "d.test."} {
		var more []EditItem
		for j := range []int{5, 1, 3, 1}[i] {
			more = append(more, rr(zone, fmt.Sprintf("n%d", j), dns.TypeA, "192.0.2.1"))
		}
		all = append(all, newZone(zone, more...)...)
	}
	s.commit(t, all...)
	for _, zone := range []string{"a.test.", "b.test.", "c.test.", "d.test."} {
		d, err := s.DNSSEC(ZoneKey(name(zone)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{Author: "ana", Source: SourceWeb, Zone: ZoneKey(name(zone)), Base: d.Version, Action: EnableDNSSEC,
			NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("public " + zone), Private: Private("private " + zone)}}); err != nil {
			t.Fatal(err)
		}
	}
	signer := &testSigner{}
	if _, err := s.SetSigner(t.Context(), signer.sign); err != nil {
		t.Fatal(err)
	}
	expect(t, "the order", callText(signer.take()), "b.test. whole []; d.test. whole []; c.test. whole []; a.test. whole []")
}

// TestTurnWhileSigning: the readings do not wait for the Signer, also where there is only one turn.
func TestTurnWhileSigning(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC)
	s.turns = make(chan struct{}, 1)
	reads := 0
	if _, err := s.SetSigner(t.Context(), func(ctx context.Context, z ZoneToSign) (*dns.Zone, error) {
		reads++
		return z.Zone, s.view(ctx, func(*txn) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	s.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"))
	s.turns <- struct{}{} // the last one gave it back
	if reads != 2 {
		t.Errorf("%d readings while the zone was signed, want 2", reads)
	}
}

// Rule of D-0053 (task 123; specs/007): signing the zones of a batch has a 10-second deadline.
func TestSignLimit(t *testing.T) {
	const wantLimit = 10 * time.Second // D-0053 (task 123)
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	s.step(t, EnableDNSSEC)
	other := newServer(t)
	other.pull(t, s)

	var (
		mu        sync.Mutex
		deadlines []struct {
			deadline time.Time
			ok       bool
			seenAt   time.Time
		}
	)
	record := func(ctx context.Context, z ZoneToSign) (*dns.Zone, error) {
		dl, ok := ctx.Deadline()
		now := time.Now()
		mu.Lock()
		deadlines = append(deadlines, struct {
			deadline time.Time
			ok       bool
			seenAt   time.Time
		}{dl, ok, now})
		mu.Unlock()
		return z.Zone, nil
	}
	if _, err := s.SetSigner(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	deadlines = nil
	mu.Unlock()

	checkDeadline := func(what string, run func()) {
		t.Helper()
		before := time.Now()
		run()
		mu.Lock()
		got := deadlines
		deadlines = nil
		mu.Unlock()
		if len(got) != 1 {
			t.Fatalf("%s: %d signer calls, want 1", what, len(got))
		}
		if !got[0].ok {
			t.Fatalf("%s: signer context has no deadline, want %v", what, wantLimit)
		}
		if got[0].deadline.Before(before.Add(wantLimit)) || got[0].deadline.After(got[0].seenAt.Add(wantLimit)) {
			t.Errorf("%s: signer deadline offset %v..%v, want %v (D-0053, task 123)",
				what, got[0].deadline.Sub(got[0].seenAt), got[0].deadline.Sub(before), wantLimit)
		}
	}

	checkDeadline("Commit", func() {
		s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	})
	checkDeadline("Restore", func() {
		s.after(time.Second).restoreLast(t)
	})
	checkDeadline("ChangeDNSSEC", func() {
		s.after(time.Second).step(t, SetDenial)
	})
	checkDeadline("Apply", func() {
		s.receive(t, other.after(time.Minute).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.3")))
	})
}
