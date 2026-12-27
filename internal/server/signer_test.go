package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// signing is a store with a Signer, whose clock only goes on when told. What is signed apart waits for
// go on.
type signing struct {
	t testing.TB
	*store.Store
	*Signer
	dir   string
	log   *logs
	clock sharedClock
	ran   atomic.Int64 // nanoseconds that the server ran: see pass
	// slices is how many more slices may be signed with a pause after them, which is what is signed apart
	// and the edits.
	slices atomic.Int64
	keys   int
	// limit is the one of the memory, if it is not zero, and used what is in use of it.
	limit int64
	used  atomic.Int64
}

const unlimited = 1 << 40

func newSigning(t testing.TB) *signing {
	t.Helper()
	s := &signing{t: t, dir: t.TempDir(), log: &logs{}, clock: sharedClock{t: time.Now()}}
	s.slices.Store(unlimited)
	s.open()
	return s
}

func (s *signing) open() {
	s.t.Helper()
	db, err := store.Open(s.t.Context(), s.dir)
	must(s.t, err)
	db.SetClocks(s.clock.now, func() time.Duration { return time.Duration(s.ran.Load()) })
	s.t.Cleanup(func() { _ = db.Close() })
	s.Store = db
}

// restart stops the server, and starts it again with the same database.
func (s *signing) restart(tun signerTuning) {
	s.t.Helper()
	must(s.t, s.Shutdown(s.t.Context()))
	must(s.t, s.Close())
	s.open()
	s.start(tun)
}

func (s *signing) tuning() signerTuning {
	tun := defaultSignerTuning()
	tun.now = s.clock.now
	tun.running = func() time.Duration { return time.Duration(s.ran.Load()) }
	tun.tick = time.Hour // the tests call tend and renew
	tun.sleep = func(_ time.Duration, stop <-chan struct{}) bool {
		for s.slices.Add(-1) < 0 {
			s.slices.Add(1)
			if !sleep(time.Millisecond, stop) {
				return false
			}
		}
		return true
	}
	return tun
}

// pass lets time pass, and does what the server does meanwhile.
func (s *signing) pass(d time.Duration) {
	s.clock.add(d)
	s.ran.Add(int64(d))
	s.tend(s.t.Context())
}

func (s *signing) start(tun signerTuning) {
	s.t.Helper()
	signer := newSigner(SignerOptions{Store: s.Store, Logger: s.log, Memory: s.limit}, tun)
	if s.limit != 0 {
		signer.memory.inUse = func(bool) int64 { return s.used.Load() }
	}
	s.Signer = signer
	must(s.t, s.Start(s.t.Context()))
	s.t.Cleanup(func() {
		s.slices.Store(unlimited)
		must(s.t, signer.Shutdown(context.Background()))
	})
}

// set changes a set of records. Without data, it goes away.
func (s *signing) set(zone, owner string, typ dns.Type, data ...string) {
	s.t.Helper()
	s.sets(zone, map[string][]string{owner: data}, typ)
}

func (s *signing) sets(zone string, all map[string][]string, typ dns.Type) {
	s.t.Helper()
	s.commit(s.items(zone, all, typ)...)
}

func (s *signing) commit(items ...store.EditItem) {
	s.t.Helper()
	must(s.t, s.try(items...))
}

func (s *signing) try(items ...store.EditItem) error {
	_, err := s.Commit(s.t.Context(), store.Edit{Author: "ana", Source: store.SourceWeb, Items: items})
	return err
}

func (s *signing) items(zone string, all map[string][]string, typ dns.Type) (items []store.EditItem) {
	s.t.Helper()
	origin := name(s.t, zone)
	for owner, data := range all {
		n, err := dns.ParseRelativeName(owner, origin)
		must(s.t, err)
		item := store.EditItem{Key: store.RRsetKey(origin, n, typ)}
		if len(data) > 0 {
			set, err := dns.ParseRRset(n, typ, 300, data, origin)
			must(s.t, err)
			item.Value.RRset = &set
		}
		if found, err := s.Item(s.t.Context(), item.Key); err == nil {
			item.Base = found.Version
		}
		items = append(items, item)
	}
	return items
}

// zone makes a zone with so many addresses, and n0 is the first one.
func (s *signing) zone(zone string, addresses int) {
	s.t.Helper()
	all := map[string][]string{}
	for i := range addresses {
		all[fmt.Sprintf("n%d", i)] = []string{"192.0.2.1"}
	}
	s.commit(slices.Concat([]store.EditItem{{Key: store.ZoneKey(name(s.t, zone)), Value: store.Value{Data: []byte("{}")}}},
		s.items(zone, map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA),
		s.items(zone, map[string][]string{"@": {"ns1.example.net."}}, dns.TypeNS), s.items(zone, all, dns.TypeA))...)
}

func (s *signing) step(zone string, action store.DNSSECAction) {
	s.t.Helper()
	must(s.t, s.change(zone, action))
}

func (s *signing) change(zone string, action store.DNSSECAction) error {
	s.t.Helper()
	k := store.ZoneKey(name(s.t, zone))
	d, err := s.DNSSEC(k)
	must(s.t, err)
	c := store.DNSSECChange{Author: "ana", Source: store.SourceWeb, Zone: k, Base: d.Version, Action: action}
	switch action {
	case store.EnableDNSSEC, store.RollDNSSECKey:
		s.keys++
		key := testKey(s.t, s.keys)
		c.NewKey = store.NewDNSSECKey{Algorithm: dnssec.Algorithm, PublicKey: key.Public().AppendData(nil), Private: store.Private(key.Secret())}
	case store.SetDenial:
		c.Denial = store.DenialNSEC
	}
	_, err = s.ChangeDNSSEC(s.t.Context(), c)
	return err
}

// ask asks for an address with DO, and checks the answer with each of some keys, by their numbers. It
// returns the kind of the answer, or the response code.
func (s *signing) ask(owner string, keys ...int) string {
	s.t.Helper()
	r, l := newResponder(s)
	reply := respond(s.t, r, askDO(owner, dns.TypeA, 0).pack(s.t), TCP)
	if len(l.lines) > 0 {
		s.t.Fatal(l.lines)
	}
	if reply.RCode == dns.RCodeServFail {
		return "SERVFAIL"
	}
	var m dns.Message
	must(s.t, m.Unpack(reply.Message))
	if len(keys) == 0 {
		if signedZone(reply.Zone) != nil {
			s.t.Errorf("%s: the zone is signed", owner)
		}
		return fmt.Sprintf("%s unsigned", m.Header.RCode)
	}
	var kind validate.Kind
	var err error
	for _, k := range keys {
		v := validate.Validator{Zone: reply.Zone.Name(), Now: s.clock.now(), Keys: [][]byte{testKey(s.t, k).Public().AppendData(nil)}}
		if kind, err = v.Message(&m); err != nil {
			return err.Error()
		}
	}
	return string(kind)
}

func (s *signing) want(what string, got, want string) {
	s.t.Helper()
	if got != want {
		s.t.Errorf("%s: %s, want %s", what, got, want)
	}
}

// signedSoon lets the zones be signed, and waits for it.
func (s *signing) signedSoon() {
	s.t.Helper()
	s.slices.Store(unlimited)
	eventually(s.t, "the zones signed", func() bool { return len(s.NotSigned()) == 0 && s.Stats().Pending == 0 })
}

func (s *signing) logged(parts ...string) bool {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	for _, line := range s.log.lines {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

// TestSigner follows a zone from the records of the store to the answers that a resolver checks.
func TestSigner(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 3)
	s.zone("plain.test", 1)
	s.start(s.tuning())
	s.want("before", s.ask("n0.example"), "NOERROR unsigned")

	s.step("example", store.EnableDNSSEC)
	s.want("enabled", s.ask("n0.example", 1), "positive")
	s.want("enabled, no name", s.ask("new.example", 1), "no name")
	s.want("another zone", s.ask("n0.plain.test"), "NOERROR unsigned")
	zone := s.Zones().Find(name(t, "example"), dns.TypeSOA)
	if r := zone.Lookup(zone.Name(), dns.TypeDNSKEY); r.Kind != dns.Found || r.Set.TTL != 300 {
		t.Errorf("DNSKEY: %+v", r.Set)
	}

	s.set("example", "new", dns.TypeA, "192.0.2.9")
	s.want("a new name", s.ask("new.example", 1), "positive")
	s.set("example", "new", dns.TypeA)
	s.want("a name that went away", s.ask("new.example", 1), "no name")

	s.step("example", store.ConfirmDS)
	s.step("example", store.SetDenial)
	s.want("with NSEC", s.ask("new.example", 1), "no name")
	s.step("example", store.RollDNSSECKey)
	s.want("with two keys", s.ask("n0.example", 1, 2), "positive")
	s.step("example", store.ConfirmDS)
	s.want("with the new key at the registrar", s.ask("n0.example", 1, 2), "positive")
	if z := signedZone(s.Zones().Find(name(t, "example"), dns.TypeSOA)); z.Denial() != dnssec.NSEC {
		t.Errorf("denial %s", z.Denial())
	}
	stats := s.Stats()
	if stats.Zones[StateSigned] != 1 || stats.Zones[StateOutdated]+stats.Zones[StateUnsigned]+stats.Zones[StateWithheld]+stats.Expired+stats.Pending != 0 ||
		stats.Left != dnssec.Validity {
		t.Errorf("%+v", stats)
	}
	if len(s.log.lines) > 0 {
		t.Errorf("log: %s", s.log.lines)
	}

	// The clock goes on without anybody renewing the signatures: the answers go on, and it is told.
	s.clock.add(dnssec.Validity - time.Minute)
	s.report()
	if s.logged("out of their time") || s.Stats().Left != time.Minute {
		t.Errorf("a minute before: %+v", s.Stats())
	}
	for i, step := range []struct {
		after time.Duration
		lines int
	}{{time.Minute, 1}, {time.Minute, 1}, {time.Hour - time.Minute - 1, 1}, {1, 2}} {
		s.clock.add(step.after)
		s.report()
		if stats := s.Stats(); stats.Expired != 1 || stats.Left != 0 || len(s.log.lines) != step.lines {
			t.Errorf("step %d after the time: %+v, log %s", i, stats, s.log.lines)
		}
	}
	if !s.logged("error answers have signatures that are out of their time", "zones=", "zone=") {
		t.Errorf("log: %s", s.log.lines)
	}
	s.clock.add(-time.Hour - 2*time.Minute)
	if stats := s.Stats(); stats.Expired != 0 {
		t.Errorf("the clock went back: %+v", stats)
	}
}

// TestSignedApart has zones that take long to sign: the edits go in, and the answers are right, or
// SERVFAIL, until they are ready.
func TestSignedApart(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 100)
	tun := s.tuning()
	tun.inline, tun.slice, tun.check = 20, 5, 10*time.Millisecond
	s.start(tun)
	s.slices.Store(2)
	s.step("example", store.EnableDNSSEC)
	s.want("enabled", s.ask("n0.example"), "NOERROR unsigned") // no DS can be there
	eventually(t, "two slices", func() bool { p := s.Stats().Pending; return s.slices.Load() <= 0 && p > 0 })
	s.want("while it is signed", s.ask("n0.example"), "NOERROR unsigned")
	if stats := s.Stats(); stats.Zones[StateUnsigned] != 1 || stats.Zones[StateSigned] != 0 {
		t.Errorf("%+v", stats)
	}
	// The edit is in the answers at once, and then in what is signed.
	s.set("example", "new", dns.TypeA, "192.0.2.9")
	s.want("an edit", s.ask("new.example"), "NOERROR unsigned")
	eventually(t, "logged signing apart", func() bool {
		if s.logged("info there are zones that take long") {
			return true
		}
		if s.slices.Load() <= 0 && s.Stats().Pending > tun.slice*2 {
			s.slices.Store(1)
		}
		return false
	})
	s.signedSoon()
	s.want("signed", s.ask("new.example", 1), "positive")
	s.want("signed, no name", s.ask("no.example", 1), "no name")

	// With another key, the edits are signed as before until the zone is ready.
	s.step("example", store.ConfirmDS)
	s.slices.Store(1)
	s.step("example", store.RollDNSSECKey)
	s.want("a new key", s.ask("n0.example", 1), "positive")
	if got := s.ask("n0.example", 2); got == "positive" {
		t.Error("signed with the new key")
	}
	s.slices.Store(8)
	s.set("example", "new2", dns.TypeA, "192.0.2.9")
	s.want("an edit with a new key", s.ask("new2.example", 1), "positive")
	if stats := s.Stats(); stats.Zones[StateOutdated] != 1 || stats.Zones[StateSigned] != 0 || stats.Pending == 0 {
		t.Errorf("%+v", stats)
	}
	s.signedSoon()
	s.want("signed with both keys", s.ask("new2.example", 1, 2), "positive")

	// An edit that changes a lot waits too, and what was signed stays.
	s.slices.Store(0)
	many := map[string][]string{}
	for i := range 50 {
		many[fmt.Sprintf("m%d", i)] = []string{"192.0.2.2"}
	}
	s.sets("example", many, dns.TypeA)
	s.want("a large edit", s.ask("m1.example", 1, 2), "no name")
	s.set("example", "m1", dns.TypeA, "192.0.2.3")
	s.signedSoon()
	s.want("a large edit, signed", s.ask("m1.example", 1, 2), "positive")

	// A zone that goes away meanwhile.
	s.slices.Store(0)
	for owner := range many {
		many[owner] = []string{"192.0.2.4"}
	}
	s.sets("example", many, dns.TypeA)
	k := store.ZoneKey(name(t, "example"))
	item, err := s.Item(t.Context(), k)
	must(t, err)
	s.commit(store.EditItem{Key: k, Base: item.Version})
	s.signedSoon()
	eventually(t, "logged ready", func() bool { return s.logged("info the zones that took long to sign are ready") })
	if s.logged("error") || !s.logged("info there are zones that take long") || !s.logged("info the zones that took long to sign are ready") {
		s.log.mu.Lock()
		lines := slices.Clone(s.log.lines)
		s.log.mu.Unlock()
		t.Errorf("log: %s", lines)
	}
}

// TestSignerStart has the zones that are not signed when the server begins to answer.
func TestSignerStart(t *testing.T) {
	s := newSigning(t)
	for _, zone := range []string{"a.test", "b.test", "c.test", "d.test"} {
		s.zone(zone, 30)
		s.step(zone, store.EnableDNSSEC)
		if zone != "a.test" {
			s.step(zone, store.ConfirmDS)
		}
	}
	s.step("c.test", store.DisableDNSSEC)
	s.step("c.test", store.ConfirmDSRemoved)
	s.step("d.test", store.RollDNSSECKey)

	tun := s.tuning()
	tun.start = 0
	s.slices.Store(0)
	s.start(tun)
	s.want("no DS", s.ask("n0.a.test"), "NOERROR unsigned")
	s.want("with a DS", s.ask("n0.b.test"), "SERVFAIL")
	s.want("with a DS that the resolvers may have", s.ask("n0.c.test"), "SERVFAIL")
	s.want("with the DS of the key before", s.ask("n0.d.test"), "SERVFAIL")
	if stats := s.Stats(); stats.Zones[StateUnsigned] != 1 || stats.Zones[StateWithheld] != 3 || stats.Left != dnssec.Validity || stats.Pending == 0 {
		t.Errorf("%+v", stats)
	}
	if !s.logged("info there are zones that take long", fmt.Sprint("zones=", log.Int("zones", 4)), fmt.Sprint("withheld=", log.Int("withheld", 3))) || len(s.log.lines) != 1 {
		t.Errorf("log: %s", s.log.lines)
	}
	s.signedSoon()
	for i, zone := range []string{"a.test", "b.test", "c.test"} {
		s.want(zone, s.ask("n0."+zone, i+1), "positive")
	}
	s.want("d.test", s.ask("n0.d.test", 4, 5), "positive")
	must(t, s.Shutdown(t.Context()))

	// With time, all of them are ready in the start, whatever their size.
	s.slices.Store(0)
	tun = s.tuning()
	tun.inline = 1
	s.log = &logs{}
	s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log}, tun)
	must(t, s.Start(t.Context()))
	s.want("a.test in the start", s.ask("n0.a.test", 1), "positive")
	if len(s.NotSigned()) > 0 || len(s.log.lines) > 0 {
		t.Errorf("%v, log %s", s.NotSigned(), s.log.lines)
	}

	// A DS that went away long ago is in no resolver.
	zones := s.SecureZones()
	c := zones[slices.IndexFunc(zones, func(z store.SecureZone) bool { return z.Key.Zone.Equal(name(t, "c.test")) })]
	z := &store.ZoneToSign{Key: c.Key, Zone: c.Zone, DNSSEC: c.DNSSEC}
	s.group = apartGroup{}                                     // or the zone would lose its key
	s.pass(store.DefaultDSTTL*time.Second + 5*time.Minute - 1) // and the TTL of the DNSKEY records
	if s.meanwhile(z) == nil {
		t.Error("a DS that was removed a day ago counts for nothing")
	}
	s.pass(1)
	if s.meanwhile(z) != nil {
		t.Error("a DS that nobody has counts")
	}
}

// TestSignerTime has an edit on a machine so slow that the zone takes too long, although it is small.
func TestSignerTime(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 100)
	tun := s.tuning()
	slow := tun.sleep
	tun.sleep = func(d time.Duration, stop <-chan struct{}) bool {
		s.clock.add(time.Second)
		return slow(d, stop)
	}
	s.start(tun)
	s.slices.Store(5)
	s.step("example", store.EnableDNSSEC)
	if failed := s.NotSigned(); len(failed) != 1 || !errors.Is(failed[0].Err, store.ErrSigningApart) {
		t.Errorf("not signed: %v", failed)
	}
	s.signedSoon()
	s.want("signed", s.ask("n0.example", 1), "positive")
}

// TestSignerFails has zones that cannot be signed.
func TestSignerFails(t *testing.T) {
	a, b := newSigning(t), newSigning(t)
	a.zone("example", 3)
	a.step("example", store.EnableDNSSEC)
	// pass sends all the batches, with the private parts of the last ones.
	pass := func(whole int) {
		t.Helper()
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for i, batch := range batches {
			if i < len(batches)-whole {
				for i := range batch.Changes {
					c := &batch.Changes[i]
					c.PrivateOmitted = c.PrivateOmitted || c.Private != nil
					c.Private = nil
				}
			}
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
	}
	b.start(b.tuning())
	pass(0)
	// No DS: the zone is answered as it is, and it is told.
	b.want("no private part", b.ask("n0.example"), "NOERROR unsigned")
	b.check(t.Context())
	b.check(t.Context())
	if !b.logged("error a zone is not signed", "example.", "unsigned") || len(b.log.lines) != 1 {
		t.Errorf("log: %s", b.log.lines)
	}
	// With one, whoever checks would refuse it.
	a.step("example", store.ConfirmDS)
	pass(0)
	b.want("no private part, and a DS", b.ask("n0.example"), "SERVFAIL")
	if stats := b.Stats(); stats.Zones[StateWithheld] != 1 {
		t.Errorf("%+v", stats)
	}
	// A key more, without DS, does not help the resolvers.
	a.step("example", store.RollDNSSECKey)
	pass(1)
	b.want("only the private part of the new key", b.ask("n0.example"), "SERVFAIL")
	pass(100)
	b.want("the private part came", b.ask("n0.example", 1, 2), "positive")
	b.check(t.Context())
	if !b.logged("info a zone is signed as it should be", "example.") {
		t.Errorf("log: %s", b.log.lines)
	}
}

// A key whose change was canceled signs until no resolver can have its DS, and is published until it is deleted.
func TestSpareKey(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 3)
	s.start(s.tuning())
	for _, action := range []store.DNSSECAction{store.EnableDNSSEC, store.ConfirmDS, store.RollDNSSECKey, store.CancelDNSSEC} {
		s.step("example", action)
	}
	s.want("canceled", s.ask("n0.example", 1, 2), "positive")
	s.pass(0)
	s.clock.add(100 * 24 * time.Hour) // a clock that jumps counts for nothing
	s.clock.add(-100 * 24 * time.Hour)
	s.pass(spareSigns - 1)
	s.want("a moment before a day", s.ask("n0.example", 1, 2), "positive")
	s.pass(1)
	s.want("the key of the zone, a day later", s.ask("n0.example", 1), "positive")
	if got := s.ask("n0.example", 2); got == "positive" {
		t.Error("the other key still signs")
	}
	zone := s.Zones().Find(name(t, "example"), dns.TypeSOA)
	r := zone.Lookup(zone.Name(), dns.TypeDNSKEY)
	published := 0
	for range r.Set.Records() {
		published++
	}
	if published != 2 {
		t.Errorf("%d keys published, want 2", published)
	}
}

// fakeStore is a ZoneStore that does what a test says.
type fakeStore struct {
	zones     *dns.Zones
	setSigner func(store.Signer) error
	resign    func() error
	notSigned []store.NotSigned
	secure    []store.SecureZone
	last      store.Version
	err       error // of the others
}

// apartGroup is a group that this server cannot reach.
type apartGroup struct{}

func (apartGroup) Received(time.Duration) bool                                { return false }
func (apartGroup) Served(store.Key, string) time.Duration                     { return 0 }
func (apartGroup) Published(store.Key, string) time.Duration                  { return 0 }
func (apartGroup) Unpublished(store.Key, string, store.Version) time.Duration { return 0 }

func (f *fakeStore) Zones() *dns.Zones            { return f.zones }
func (f *fakeStore) NotSigned() []store.NotSigned { return f.notSigned }
func (f *fakeStore) SecureZones() []store.SecureZone {
	return f.secure
}
func (f *fakeStore) SecureZone(zone store.Key) (store.SecureZone, error) {
	if i := slices.IndexFunc(f.secure, func(z store.SecureZone) bool { return z.Key.Zone.Equal(zone.Zone) && z.Key.View == zone.View }); i >= 0 {
		return f.secure[i], nil
	}
	return store.SecureZone{}, f.err
}
func (f *fakeStore) Waits(context.Context) ([]store.Wait, error)            { return nil, f.err }
func (f *fakeStore) AddWait(context.Context, store.Wait) error              { return f.err }
func (f *fakeStore) SaveWaits(context.Context, []store.Wait) error          { return f.err }
func (f *fakeStore) RememberedTTL(store.Key) (time.Duration, time.Duration) { return 0, 0 }
func (f *fakeStore) HasRememberedTTLs() bool                                { return false }
func (f *fakeStore) LastVersion(context.Context) (store.Version, error)     { return f.last, f.err }
func (f *fakeStore) ChangeDNSSEC(context.Context, store.DNSSECChange) (store.Result, error) {
	return store.Result{}, f.err
}
func (f *fakeStore) SetSigner(_ context.Context, s store.Signer) ([]store.NotSigned, error) {
	return nil, f.setSigner(s)
}
func (f *fakeStore) Resign(context.Context, ...store.Key) ([]store.NotSigned, error) {
	return nil, f.resign()
}

func TestSignerDefects(t *testing.T) {
	broken := errors.New("broken")
	zone := zoneOf(t, "example", apex+"www A 192.0.2.1\n")
	key := store.ZoneKey(zone.Name())
	var sign store.Signer
	f := &fakeStore{zones: dns.NewZones([]*dns.Zone{zone}), setSigner: func(store.Signer) error { return broken }}
	l := &logs{}
	s := newSigner(SignerOptions{Store: f, Logger: l}, defaultSignerTuning())
	if err := s.Start(t.Context()); !errors.Is(err, broken) {
		t.Errorf("start: %v", err)
	}
	f.setSigner = func(s store.Signer) error { sign = s; return nil }
	tun := defaultSignerTuning()
	tun.check = time.Millisecond
	var asked atomic.Int64
	f.notSigned = []store.NotSigned{{Zone: key, Err: broken}, {Zone: store.ZoneKey(name(t, "gone")), Err: broken}}
	f.resign = func() error {
		if asked.Add(1) == 1 {
			panic("a defect")
		}
		return broken
	}
	s = newSigner(SignerOptions{Store: f, Logger: l}, tun)
	must(t, s.Start(t.Context()))
	eventually(t, "tried again", func() bool { return asked.Load() > 2 })
	must(t, s.Shutdown(t.Context()))
	x := &signing{log: l}
	for _, parts := range [][]string{{"error panic while signing zones", "a defect"}, {"error cannot sign the zones again", "broken"},
		{"a zone is not signed as it should be", "example.", "unsigned"}, {"a zone is not signed as it should be", "gone."}} {
		if !x.logged(parts...) {
			t.Errorf("%q is not in the log", parts)
		}
	}

	// What the store gives may be wrong in many ways.
	key1 := testKey(t, 1)
	public := key1.Public().AppendData(nil)
	published := store.DSFact{State: store.DSPublished}
	for what, keys := range map[string][]store.DNSSECKey{
		"no key":                           {},
		"a key without its private part":   {{ID: "1", PublicKey: public}},
		"a key that cannot be read":        {{ID: "1", PublicKey: []byte("x")}},
		"and one of them with a DS":        {{ID: "1", PublicKey: public, DS: published}},
		"one that cannot be read, with DS": {{ID: "1", PublicKey: []byte("x"), DS: published}},
		"the same key twice":               {{ID: "1", PublicKey: public}, {ID: "2", PublicKey: public}},
		"a spare key after it was of use":  {{ID: "1", PublicKey: public, Role: store.KeySpare}},
		"a state of DS that is not known":  {{ID: "1", PublicKey: public, DS: store.DSFact{State: "other"}}},
	} {
		served, err := sign(t.Context(), store.ZoneToSign{Key: key, Zone: zone, DNSSEC: store.DNSSEC{Keys: keys}})
		if err == nil {
			t.Errorf("%s: signed", what)
		}
		if withDS := len(keys) > 0 && keys[0].DS.State != ""; withDS != (served != nil && isWithheld(served)) {
			t.Errorf("%s: served %v, %v", what, served, err)
		}
	}
	if served, err := sign(t.Context(), store.ZoneToSign{Key: key, DNSSEC: store.DNSSEC{Keys: []store.DNSSECKey{{ID: "1", PublicKey: public}}}}); err == nil || served != nil {
		t.Errorf("without a zone: %v, %v", served, err)
	}
}

// TestSignerShutdown ends while a zone is being signed apart.
func TestSignerShutdown(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 100)
	tun := s.tuning()
	tun.inline = 20
	s.start(tun)
	s.slices.Store(1)
	s.step("example", store.EnableDNSSEC)
	eventually(t, "one slice", func() bool { return s.slices.Load() <= 0 })
	must(t, s.Shutdown(t.Context()))
	if len(s.NotSigned()) != 1 || s.logged("error") {
		t.Errorf("%+v, %v, log %s", s.Stats(), s.NotSigned(), s.log.lines)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	s.Signer = newSigner(SignerOptions{Store: s.Store, Logger: s.log}, tun)
	s.cancel = func() {}
	if err := s.Shutdown(ended); !errors.Is(err, context.Canceled) {
		t.Errorf("a shutdown without time: %v", err)
	}
	s.cancel = nil
	s.start(tun)
}

// TestSignerConcurrentReportCheck verifies that concurrent report/check calls are race-free.
func TestSignerConcurrentReportCheck(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 2)
	s.start(s.tuning())
	must(t, s.take("example", store.EnableDNSSEC, nil))
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				s.report()
				s.checkClock(t.Context())
			}
		}()
	}
	wg.Wait()
}

// TestSignerShutdownBeforeStart verifies Shutdown is a safe no-op on nil or unstarted Signers.
func TestSignerShutdownBeforeStart(t *testing.T) {
	var nilSigner *Signer
	if err := nilSigner.Shutdown(t.Context()); err != nil {
		t.Fatalf("nil Signer.Shutdown = %v, want nil", err)
	}

	s := newSigning(t)
	unstarted := NewSigner(SignerOptions{Store: s.Store, Logger: s.log})
	if err := unstarted.Shutdown(t.Context()); err != nil {
		t.Fatalf("unstarted Signer.Shutdown = %v, want nil", err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := unstarted.Shutdown(canceled); err != nil {
		t.Fatalf("unstarted Signer.Shutdown(canceled) = %v, want nil", err)
	}
}

// TestSignerProtect verifies that protect recovers panics both with and without a logger.
func TestSignerProtect(t *testing.T) {
	t.Run("nil logger", func(t *testing.T) {
		s := newSigner(SignerOptions{}, defaultSignerTuning())
		a := &apart{key: store.ZoneKey(name(t, "example"))}
		s.apart[a.key] = a

		s.protect(func() { panic("nil log panic") }, a)

		if _, ok := s.apart[a.key]; ok {
			t.Fatalf("apart entry %v was not dropped after panic", a.key)
		}
	})

	t.Run("with logger", func(t *testing.T) {
		l := &logs{}
		s := newSigner(SignerOptions{Logger: l}, defaultSignerTuning())
		a := &apart{key: store.ZoneKey(name(t, "example"))}
		s.apart[a.key] = a

		s.protect(func() { panic("logged panic") }, a)

		if _, ok := s.apart[a.key]; ok {
			t.Fatalf("apart entry %v was not dropped after panic", a.key)
		}
		x := &signing{log: l}
		if !x.logged("error panic while signing zones", "logged panic") {
			t.Fatalf("expected panic error in log, got %v", l.lines)
		}
	})
}

// BenchmarkSignedEdit changes a record of a signed zone of 10 thousand, from the request to the store until
// it is in the answers.
func BenchmarkSignedEdit(b *testing.B) {
	for _, d := range []store.Denial{store.DenialNSEC3, store.DenialNSEC} {
		b.Run(string(d), func(b *testing.B) {
			s := newSigning(b)
			s.zone("example", 990)
			for part := range 9 {
				all := map[string][]string{}
				for i := range 1000 {
					all[fmt.Sprintf("m%d-%d", part, i)] = []string{"192.0.2.1"}
				}
				s.sets("example", all, dns.TypeA)
			}
			s.step("example", store.EnableDNSSEC)
			if d == store.DenialNSEC {
				s.step("example", store.ConfirmDS)
				s.step("example", store.SetDenial)
			}
			s.start(defaultSignerTuning())
			s.signedSoon()
			for i := 0; b.Loop(); i++ {
				s.set("example", "new", dns.TypeA, fmt.Sprintf("10.0.%d.%d", i>>8&255, i&255))
			}
		})
	}
}
