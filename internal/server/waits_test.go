package server

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// key returns the key of a zone in the store.
func (s *signing) key(zone string) store.Key { return store.ZoneKey(name(s.t, zone)) }

func (s *signing) status(zone string) DNSSECStatus {
	s.t.Helper()
	st, err := s.Status(s.key(zone))
	must(s.t, err)
	return st
}

// ask asks for a step as the API does.
func (s *signing) take(zone string, action store.DNSSECAction, with func(*store.DNSSECChange)) error {
	s.t.Helper()
	c := store.DNSSECChange{Author: "ana", Source: store.SourceWeb, Zone: s.key(zone), Base: s.status(zone).DNSSEC.Version, Action: action}
	if with != nil {
		with(&c)
	}
	_, err := s.Change(s.t.Context(), c)
	return err
}

// caches are all the resolvers that check a zone, whatever each one has in its cache: they keep everything for
// as long as its TTL says, and any part of it may meet any other. Servers behind a forwarder see that.
type caches struct {
	s    *signing
	zone string
	// ds is what the registrar has, which changes when the test says.
	ds [][]byte
	// dsTTL is the TTL of the DS set.
	dsTTL     time.Duration
	questions []dns.Question
	known     map[string]map[string]*cached // by question, and by content
	// trusted are the DNSKEY sets that were checked with a DS. A resolver trusts one until its own TTL passes, also
	// when the DS is not there any more.
	trusted map[string]*chain
	valid   map[string]bool // what was already checked
	checks  int
	// realNow, when non-nil, is the resolvers' true clock (unaffected by server clock jumps).
	realNow func() time.Time
}

type chain struct {
	ds    [][]byte
	keys  *dns.Message
	until time.Time
}

type cached struct {
	message *dns.Message
	ds      [][]byte
	until   time.Time
}

func newCaches(s *signing, zone string, dsTTL time.Duration, names ...string) *caches {
	c := &caches{s: s, zone: zone, dsTTL: dsTTL, known: map[string]map[string]*cached{}, valid: map[string]bool{}, trusted: map[string]*chain{}}
	for _, n := range names {
		c.questions = append(c.questions, dns.Question{Name: name(s.t, n), Type: dns.TypeA})
	}
	return c
}

func (c *caches) keep(question, content string, found *cached) {
	if c.known[question] == nil {
		c.known[question] = map[string]*cached{}
	}
	if old := c.known[question][content]; old != nil && old.until.After(found.until) {
		return
	}
	c.known[question][content] = found
}

func (c *caches) now() time.Time {
	if c.realNow != nil {
		return c.realNow()
	}
	return c.s.clock.now()
}

// look has the resolvers ask for everything now, and check all that they may have together.
func (c *caches) look() {
	t := c.s.t
	t.Helper()
	now := c.now()
	c.keep("ds", fmt.Sprint(c.ds), &cached{ds: c.ds, until: now.Add(c.dsTTL)})
	r, _ := newResponder(c.s)
	for _, q := range append([]dns.Question{{Name: name(t, c.zone), Type: dns.TypeDNSKEY}}, c.questions...) {
		reply := respond(t, r, askDO(q.Name.String(), q.Type, 0).pack(t), TCP)
		if reply.RCode == dns.RCodeServFail {
			continue // nobody keeps it
		}
		m := new(dns.Message)
		must(t, m.Unpack(reply.Message))
		hasRRSIG := false
		ttl := uint32(0)
		for _, section := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority, dns.SectionAdditional} {
			for r := range m.Records(section) {
				if r.Type == dns.TypeRRSIG {
					hasRRSIG = true
				}
				ttl = max(ttl, r.TTL)
			}
		}
		if len(c.ds) > 0 && !hasRRSIG {
			t.Fatalf("%s %s: unsigned answer while DS is published: %s", q.Name, q.Type, show(t, reply.Message))
		}
		id := q.Name.String()
		if q.Type == dns.TypeDNSKEY {
			id = "dnskey"
		}
		c.keep(id, string(reply.Message), &cached{message: m, until: now.Add(duration(ttl))})
	}
	for _, found := range c.known {
		for content, f := range found {
			if !f.until.After(now) {
				delete(found, content)
			}
		}
	}
	for dsContent, ds := range c.known["ds"] {
		if len(ds.ds) == 0 {
			continue // the zone is not signed, for who has this
		}
		for keyContent, keys := range c.known["dnskey"] {
			c.trusted[dsContent+keyContent] = &chain{ds.ds, keys.message, keys.until}
		}
	}
	for chainContent, trusted := range c.trusted {
		if !trusted.until.After(now) {
			delete(c.trusted, chainContent)
			continue
		}
		for _, q := range c.questions {
			for content, answer := range c.known[q.Name.String()] {
				if id := chainContent + content; !c.valid[id] {
					c.valid[id] = true
					c.checks++
					if err := c.check(trusted.ds, trusted.keys, answer.message); err != nil {
						t.Errorf("%s, %s from the start: %v\nstate %+v", q.Name, time.Duration(c.s.ran.Load()), err, c.s.status(c.zone))
					}
				}
			}
		}
	}
}

// check is what a resolver does with a DS set, a DNSKEY one and an answer (RFC 4035, section 5).
func (c *caches) check(ds [][]byte, keys, answer *dns.Message) error {
	zone := name(c.s.t, c.zone)
	v := validate.Validator{Zone: zone, Now: c.now()}
	var all [][]byte
	for r := range keys.Records(dns.SectionAnswer) {
		if r.Type != dns.TypeDNSKEY {
			continue
		}
		all = append(all, r.Data)
		public, err := dnssec.ParsePublicKey(r.Data)
		must(c.s.t, err)
		if slices.ContainsFunc(ds, func(d []byte) bool {
			return string(d) == string(public.DS(zone)) || string(d) == string(public.DS384(zone))
		}) {
			v.Keys = append(v.Keys, r.Data)
		}
	}
	if len(v.Keys) == 0 {
		return errors.New("no key has the DS")
	}
	if _, err := v.Message(keys); err != nil {
		return fmt.Errorf("DNSKEY: %w", err)
	}
	v.Keys = all
	_, err := v.Message(answer)
	return err
}

// lookAgain is how often the resolvers ask. Every TTL of the test is a multiple of it, so what they have is as old as it
// can be.
const lookAgain = 10 * time.Minute

// pass lets time pass, with the resolvers looking all the time.
func (c *caches) pass(d time.Duration) {
	c.s.t.Helper()
	for ; d > 0; d -= lookAgain {
		c.s.pass(min(d, lookAgain))
		c.look()
	}
}

// follow lets time pass until the zone waits for no more time, and returns how much did.
func (c *caches) follow(step Step) (passed time.Duration) {
	c.s.t.Helper()
	for c.s.status(c.zone).Step == step {
		if passed += lookAgain; passed > 60*24*time.Hour {
			c.s.t.Fatalf("the wait never ends: %+v", c.s.status(c.zone))
		}
		c.pass(lookAgain)
	}
	return passed
}

// registrar puts at the registrar what the server says.
func (c *caches) registrar() {
	c.ds = nil
	all := c.s.status(c.zone).DS
	hasNew := slices.ContainsFunc(all, func(d DSStatus) bool { return d.New })
	for _, ds := range all {
		if ds.New || !hasNew {
			c.ds = append(c.ds, ds.Data)
		}
	}
	c.look()
}

// TestDNSSECLife follows a zone from the first signature to the end of DNSSEC, with everybody who may have any
// part of it in a cache. The administrator does everything as soon as the server lets it, and the zone takes hours to be
// signed. With restart, the server stops in the middle of each wait, and at each step.
func TestDNSSECLife(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		for _, apart := range []bool{false, true} {
			t.Run(fmt.Sprintf("restarts %v, apart %v", restarts, apart), func(t *testing.T) { testLife(t, restarts, apart) })
		}
	}
}

func testLife(t *testing.T, restarts, apart bool) {
	const zoneTTL, dsTTL = 2 * time.Hour, 3 * time.Hour
	s := newSigning(t)
	s.zone("example", 60)
	long := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
	// The DNSKEY records have the TTL of the SOA.
	long = append(long, s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)...)
	for i := range long {
		long[i].Value.RRset.TTL = uint32(zoneTTL / time.Second)
	}
	s.commit(long...)
	tun := s.tuning()
	if apart {
		tun.inline = 50
	}
	s.start(tun)
	c := newCaches(s, "example", dsTTL, "n0.example", "long.example", "none.example")
	c.look()

	restart := func() {
		if restarts {
			s.slices.Store(unlimited)
			s.restart(tun)
			c.look()
		}
	}
	// signed lets the zone be signed, after a time when it is not.
	signed := func(request func() error) {
		t.Helper()
		if apart {
			s.slices.Store(1)
		}
		must(t, request())
		c.pass(90 * time.Minute)
		if apart {
			if len(s.NotSigned()) == 0 {
				t.Error("the zone was signed at once")
			}
			s.signedSoon()
		}
		c.look()
		restart()
	}
	// wait waits for a step to end by itself.
	wait := func(step Step, least time.Duration) {
		t.Helper()
		if got := s.status("example").Step; got != step {
			t.Errorf("step %q, want %q", got, step)
		}
		passed := time.Duration(0)
		if restarts {
			c.pass(least / 2)
			restart()
			passed = least / 2
		}
		if passed += c.follow(step); passed < least || passed > least+2*lookAgain {
			t.Errorf("%s took %s, want %s", step, passed, least)
		}
		restart()
	}
	ttl := func(c *store.DNSSECChange) { c.DSTTL = uint32(dsTTL / time.Second) }
	// What comes after a request that the zone took 90 minutes to be signed for.
	least := zoneTTL
	if !apart {
		least -= 90 * time.Minute
	}

	signed(func() error { return s.take("example", store.EnableDNSSEC, nil) })
	if st := s.status("example"); len(st.DS) != 0 || slices.Contains(st.Actions, store.ConfirmDS) {
		t.Errorf("a DS too early: %+v", st)
	}
	wait(StepWaitZone, least)
	c.registrar()
	if len(c.ds) != 2 {
		t.Fatalf("no DS: %+v", s.status("example"))
	}
	must(t, s.take("example", store.ConfirmDS, nil))
	restart()
	c.pass(4 * time.Hour)

	// The other denial, and back.
	for _, d := range []store.Denial{store.DenialNSEC, store.DenialNSEC3} {
		signed(func() error {
			return s.take("example", store.SetDenial, func(c *store.DNSSECChange) { c.Denial = d })
		})
		if st := s.status("example"); st.Denial != d || st.NextDenial != "" || st.Answers != StateSigned {
			t.Errorf("denial: %+v", st)
		}
	}

	// A change of key that is given up, and one that is not.
	signed(func() error { return s.take("example", store.RollDNSSECKey, nil) })
	must(t, s.take("example", store.CancelDNSSEC, nil))
	restart()
	c.pass(spareSigns + time.Hour)
	first := c.ds
	signed(func() error { return s.take("example", store.RollDNSSECKey, nil) })
	wait(StepWaitZone, least+dnssec.PropagationDelay)
	c.registrar()
	if len(c.ds) != 2 || slices.EqualFunc(c.ds, first, func(a, b []byte) bool { return string(a) == string(b) }) {
		t.Errorf("the DS is the same: %x", c.ds)
	}
	must(t, s.take("example", store.ConfirmDS, ttl))
	restart()
	wait(StepWaitDS, dsTTL+dnssec.PropagationDelay)
	if st := s.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 {
		t.Errorf("after the change: %+v", st)
	}
	c.pass(zoneTTL + time.Hour)

	// The end, which is given up once.
	must(t, s.take("example", store.DisableDNSSEC, nil))
	c.pass(time.Hour)
	must(t, s.take("example", store.CancelDNSSEC, nil))
	restart()
	c.pass(time.Hour)
	must(t, s.take("example", store.DisableDNSSEC, nil))
	c.ds = nil
	c.look()
	must(t, s.take("example", store.ConfirmDSRemoved, ttl))
	restart()
	wait(StepWaitDS, dsTTL+zoneTTL) // and what was checked with the DS
	if st := s.status("example"); st.DNSSEC.State != store.DNSSECUnsigned || st.Answers != StateUnsigned {
		t.Errorf("after the end: %+v", st)
	}
	c.pass(zoneTTL + time.Hour)
	if s.logged("error") || s.logged("warn") {
		t.Errorf("log: %s", s.log.lines)
	}
	if c.checks < 30 {
		t.Errorf("only %d checks", c.checks)
	}
}

// group is a group that says what a test wants.
type group struct{ received, served atomic.Int64 }

func (g *group) Received(ago time.Duration) bool { return time.Duration(g.received.Load()) <= ago }
func (g *group) Served(store.Key, string) time.Duration {
	return time.Duration(g.served.Load())
}
func (g *group) Published(store.Key, string) time.Duration {
	return time.Duration(g.served.Load())
}
func (g *group) Unpublished(store.Key, string, store.Version) time.Duration {
	return time.Duration(math.MaxInt64)
}

// TestWaits has what makes a wait longer.
func TestWaits(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 3) // with TTLs of 5 minutes
	tun := s.tuning()
	s.start(tun)
	g := &group{}
	s.group = g

	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	confirm := func(want time.Duration) {
		t.Helper()
		err := s.take("example", store.ConfirmDS, nil)
		var wait *WaitError
		if !errors.As(err, &wait) || !errors.Is(err, ErrDNSSECWaiting) || wait.Left != want || !wait.Until.Equal(s.clock.now().Add(want)) {
			t.Errorf("confirmed: %v (%+v), want %s", err, wait, want)
		}
		if st := s.status("example"); st.Step != StepWaitZone || st.Left != want || len(st.DS) != 0 {
			t.Errorf("status: %+v", st)
		}
	}
	confirm(5 * time.Minute)
	s.clock.add(time.Hour) // a clock that jumps
	confirm(5 * time.Minute)
	s.clock.add(-48 * time.Hour)
	confirm(5 * time.Minute)
	s.clock.add(47 * time.Hour)
	g.served.Store(int64(time.Hour))
	s.pass(5*time.Minute - 1)
	confirm(1)
	s.pass(1)
	// Another server took longer to have the key.
	g.served.Store(int64(time.Minute))
	confirm(4 * time.Minute)
	g.served.Store(int64(5 * time.Minute))
	if st := s.status("example"); st.Step != StepPublishDS || st.Left != 0 || !st.Until.IsZero() || len(st.DS) != 2 {
		t.Errorf("status: %+v", st)
	}
	must(t, s.take("example", store.ConfirmDS, nil))

	// A stop keeps what was not kept yet. Rollover includes D_prop (60s): 5m + 60s - 30s = 330s.
	must(t, s.take("example", store.RollDNSSECKey, nil))
	s.pass(0)
	s.ran.Add(int64(30 * time.Second))
	s.group = nil // of the one that stops; the next one has none
	s.restart(tun)
	if st := s.status("example"); st.Left != 330*time.Second {
		t.Errorf("after a stop: %+v", st)
	}
	must(t, s.take("example", store.CancelDNSSEC, nil))
	s.group = g

	// The step that deletes keys is not for who asks, and needs all that the others did.
	if err := s.take("example", store.FinishDNSSEC, nil); !errors.Is(err, store.ErrDNSSECAction) {
		t.Errorf("finish: %v", err)
	}
	must(t, s.take("example", store.RollDNSSECKey, nil))
	s.pass(0)
	g.served.Store(int64(6 * time.Minute))
	s.pass(6 * time.Minute)
	must(t, s.take("example", store.ConfirmDS, func(c *store.DNSSECChange) { c.DSTTL = 60 }))
	s.pass(0)
	g.received.Store(int64(time.Second))
	s.pass(2*time.Minute - 1)
	s.pass(1)
	s.pass(time.Second - 1)
	if st := s.status("example"); st.Step != StepWaitDS || st.Left != 0 || len(st.Keys) != 3 || len(st.DS) != 2 {
		t.Errorf("the others are not heard yet: %+v", st)
	}
	s.pass(1)
	if st := s.status("example"); st.DNSSEC.State != store.DNSSECActive || len(st.Keys) != 1 {
		t.Errorf("the others were heard: %+v", st)
	}
	last, err := s.History(t.Context(), store.HistoryQuery{Kinds: []store.Kind{store.KindDNSSECKey}, Zone: name(t, "example"), Limit: 1})
	must(t, err)
	if b := last[0]; b.Source != store.SourceServer || b.Author != "" {
		t.Errorf("the batch of the server: %+v", b)
	}
	if !s.logged("info the change of a DNSSEC key ended", "example.") {
		t.Errorf("log: %s", s.log.lines)
	}

	// Without the signatures of the new key, nothing is deleted.
	z := store.SecureZone{Key: s.key("example"), Served: s.Zones().Find(name(t, "example"), dns.TypeSOA)}
	z.DNSSEC = store.DNSSEC{State: store.DNSSECRolling, Step: store.StepWaitDS, Keys: []store.DNSSECKey{
		{PublicKey: testKey(t, 1).Public().AppendData(nil)}, {ID: "x", DS: store.DSFact{State: store.DSRemoved}}}}
	g.received.Store(0)
	s.waits[waitKey{z.Key, dsWait(&z.DNSSEC.Keys[1])}] = wait{elapsed: time.Hour}
	if s.ended(&z) {
		t.Error("a key would be deleted that signs all that there is")
	}
	z.DNSSEC.State = store.DNSSECDisabling
	if !s.ended(&z) {
		t.Error("the end of DNSSEC needs no signature")
	}
}

// TestSpareKeys has the keys that no one needs any more: they go away after 30 days, and a published one never does.
func TestSpareKeys(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 1)
	tun := s.tuning()
	s.start(tun)
	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	s.pass(time.Hour)
	must(t, s.take("example", store.ConfirmDS, nil))
	published := s.status("example").DNSSEC.Keys[0].ID
	for range 2 {
		must(t, s.take("example", store.RollDNSSECKey, nil))
		must(t, s.take("example", store.CancelDNSSEC, nil))
	}
	s.pass(0)
	days := func(n int) {
		t.Helper()
		for range n {
			s.pass(24 * time.Hour)
			s.renewAll()
		}
		keys := s.status("example").DNSSEC.Keys
		if !slices.ContainsFunc(keys, func(k store.DNSSECKey) bool { return k.ID == published && k.Role == store.KeyActive }) {
			t.Fatalf("the key of the zone went away: %+v", keys)
		}
	}
	days(29)
	s.restart(tun)
	s.clock.add(1000 * 24 * time.Hour)
	s.pass(0)
	s.clock.add(-1000 * 24 * time.Hour)
	if n := len(s.status("example").Keys); n != 3 {
		t.Errorf("%d keys after 29 days", n)
	}
	days(1)
	if n := len(s.status("example").Keys); n != 1 {
		t.Errorf("%d keys after 30 days", n)
	}
	days(100)
	if s.logged("error") || !s.logged("info the DNSSEC keys that were of no use were deleted") {
		t.Errorf("log: %s", s.log.lines)
	}
}

// TestTwoFirstKeys has two servers that enable DNSSEC at the same time: the DS of any of the keys may be the one that goes
// to the registrar, so both sign until one is confirmed.
func TestTwoFirstKeys(t *testing.T) {
	a, b := newSigning(t), newSigning(t)
	send := func(from, to *signing) {
		t.Helper()
		batches, err := from.Batches(t.Context(), from.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			_, err := to.Apply(t.Context(), batch)
			must(t, err)
		}
	}
	a.zone("example", 1)
	send(a, b)
	b.keys = 1 // another one than the first
	a.step("example", store.EnableDNSSEC)
	b.step("example", store.EnableDNSSEC)
	a.start(a.tuning())
	send(b, a)
	a.pass(0)
	for range 40 {
		a.pass(24 * time.Hour)
		a.renewAll()
	}
	if st := a.status("example"); len(st.Keys) != 2 || st.Keys[1].Role != store.KeySpare || st.Step != StepPublishDS {
		t.Errorf("%+v", st)
	}
	a.want("both", a.ask("n0.example", 1, 2), "positive")
	must(t, a.take("example", store.ConfirmDS, nil))
	a.pass(0)
	a.pass(24*time.Hour + dnssec.PropagationDelay)
	if st := a.status("example"); len(st.Keys) != 1 || st.DNSSEC.State != store.DNSSECActive {
		t.Errorf("one confirmed: %+v", st)
	}
}

// TestWaitsFail has a database that takes nothing: it is told once, and the waits go on in memory.
func TestWaitsFail(t *testing.T) {
	broken := errors.New("broken")
	zone := zoneOf(t, "example", apex)
	f := &fakeStore{zones: dns.NewZones([]*dns.Zone{zone}), err: broken}
	l := &logs{}
	tun := defaultSignerTuning()
	ran := time.Duration(0)
	tun.running = func() time.Duration { return ran }
	s := newSigner(SignerOptions{Store: f, Logger: l}, tun)
	if err := s.Start(t.Context()); !errors.Is(err, broken) {
		t.Errorf("start: %v", err)
	}
	f.secure = []store.SecureZone{{Key: store.ZoneKey(zone.Name()), Zone: zone, Served: zone, DNSSEC: store.DNSSEC{
		State: store.DNSSECDisabling, Step: store.StepWaitDS, Keys: []store.DNSSECKey{{ID: "1", DS: store.DSFact{State: store.DSRemoved, TTL: 60}}}}}}
	for range 5 {
		s.tend(t.Context())
		ran += 12 * time.Hour
	}
	x := &signing{log: l}
	if len(l.lines) != 2 || !x.logged("error cannot keep in the database", "broken") || !x.logged("error cannot end a step of DNSSEC", "example.", "broken") {
		t.Errorf("log: %s", l.lines)
	}
	f.err = nil
	s.tend(t.Context())
	if !x.logged("info DNSSEC of a zone ended", "example.") {
		t.Errorf("log: %s", l.lines)
	}
	f.err = &store.ConflictError{Items: []store.Conflict{{}}}
	told := len(l.lines)
	s.tend(t.Context())
	if len(l.lines) != told {
		t.Errorf("a conflict: %s", l.lines)
	}
	if _, err := s.Status(store.ZoneKey(name(t, "other"))); !errors.Is(err, f.err) {
		t.Errorf("status: %v", err)
	}
}

// TestRememberedServedTTL reproduces item 2: remembered TTL counts from when this server's answers
// actually changed, counting only running time (apart signing, clock jump, late batch from peer).
func TestRememberedServedTTL(t *testing.T) {
	t.Run("signing apart delays TTL lowering", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 60)
		long := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		long[0].Value.RRset.TTL = 7200
		s.commit(long...)
		tun := s.tuning()
		tun.inline = 50
		s.start(tun)
		must(t, s.take("example", store.EnableDNSSEC, nil))
		s.signedSoon()
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(0)

		// Lower TTL from 2h to 60s, but delay signing apart for 90 minutes.
		s.pass(time.Second)
		s.Signer.tuning.inline = 0
		s.Signer.tuning.slice = 1
		s.slices.Store(0)
		short := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		short[0].Value.RRset.TTL = 60
		s.commit(short...)
		if len(s.NotSigned()) == 0 {
			t.Fatal("the edit was signed inline instead of apart")
		}
		s.pass(90 * time.Minute)
		// The answers still served TTL 7200 for all 90 minutes.
		s.signedSoon()
		s.pass(0)
		must(t, s.take("example", store.RollDNSSECKey, nil))
		s.signedSoon()
		s.pass(0)
		if st := s.status("example"); st.Left < 2*time.Hour-time.Minute {
			t.Errorf("wait shortened by apart signing: left %v, want ~2h", st.Left)
		}
	})

	t.Run("clean restart while signing apart preserves remembered TTL", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 60)
		long := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		long[0].Value.RRset.TTL = 7200
		soa := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soa[0].Value.RRset.TTL = 3600
		s.commit(long[0], soa[0])
		tun := s.tuning()
		tun.inline = 50
		s.start(tun)
		must(t, s.take("example", store.EnableDNSSEC, nil))
		s.signedSoon()
		s.pass(0)
		s.pass(2 * time.Hour)
		must(t, s.take("example", store.ConfirmDS, nil))
		s.pass(0)

		// Restart with inline=0 so the next edit is signed apart (after.served stays at 7200/3600).
		apartTun := s.tuning()
		apartTun.inline = 0
		apartTun.slice = 1
		s.restart(apartTun)
		s.slices.Store(0)
		shortA := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		shortA[0].Value.RRset.TTL = 60
		shortSOA := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 2 7200 600 3600000 60"}}, dns.TypeSOA)
		shortSOA[0].Value.RRset.TTL = 60
		s.commit(shortA[0], shortSOA[0])
		if len(s.NotSigned()) == 0 {
			t.Fatal("the edit was signed inline instead of apart")
		}
		// Trigger a 60s save tick while still signing apart, then perform a clean Shutdown + restart.
		s.pass(2 * time.Minute)
		s.slices.Store(unlimited)
		s.restart(s.tuning())
		s.pass(0)

		// The 2h zone TTL and 1h SOA TTL must both have survived the clean restart.
		must(t, s.take("example", store.RollDNSSECKey, nil))
		s.pass(0)
		if st := s.status("example"); st.Left < 2*time.Hour-time.Minute {
			t.Errorf("zone wait shortened by clean restart during apart signing: left %v, want ~2h", st.Left)
		}
		must(t, s.take("example", store.CancelDNSSEC, nil))
		must(t, s.take("example", store.DisableDNSSEC, nil))
		must(t, s.take("example", store.ConfirmDSRemoved, func(c *store.DNSSECChange) { c.DSTTL = 3600 }))
		s.pass(0)
		if st := s.status("example"); st.Left < 2*time.Hour-time.Minute {
			t.Errorf("disable wait shortened by clean restart during apart signing: left %v, want ~2h (1h DS + 1h SOA)", st.Left)
		}
	})

	t.Run("system clock jumps forward", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 2)
		long := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		long[0].Value.RRset.TTL = 86400
		s.commit(long...)
		s.start(s.tuning())
		short := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		short[0].Value.RRset.TTL = 60
		s.commit(short...)
		// Only 10 seconds of running time pass while the system clock jumps 2 days ahead.
		s.ran.Add(int64(10 * time.Second))
		s.clock.add(48 * time.Hour)
		must(t, s.take("example", store.EnableDNSSEC, nil))
		s.pass(0)
		if st := s.status("example"); st.Left < 86300*time.Second || st.Left > 86400*time.Second {
			t.Errorf("wait shortened by clock jump: left %v, want ~86390s", st.Left)
		}
	})

	t.Run("late batch from another server", func(t *testing.T) {
		a, b := newSigning(t), newSigning(t)
		a.zone("example", 2)
		long := a.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		long[0].Value.RRset.TTL = 7200
		a.commit(long...)
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			_, err := b.Apply(t.Context(), batch)
			must(t, err)
		}
		a.start(a.tuning())
		// Peer B lowers TTL and records a batch whose timestamp is 3 days in the past.
		short := b.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
		short[0].Value.RRset.TTL = 60
		b.commit(short...)
		peerBatches, err := b.Batches(t.Context(), b.ServerID(), 0, 100)
		must(t, err)
		for i := range peerBatches {
			peerBatches[i].Time = time.Now().Add(-72 * time.Hour).UTC().Truncate(time.Millisecond)
			_, err := a.Apply(t.Context(), peerBatches[i])
			must(t, err)
		}
		must(t, a.take("example", store.EnableDNSSEC, nil))
		a.pass(0)
		if st := a.status("example"); st.Left < 2*time.Hour-time.Minute {
			t.Errorf("wait shortened by old peer batch: left %v, want ~2h", st.Left)
		}
	})
}

// TestSpareLongDSTTL reproduces item 5: when the known DS TTL exceeds 24h and a key roll is canceled,
// the spare key keeps signing for at least the known DS TTL so caches holding the new DS do not fail.
func TestSpareLongDSTTL(t *testing.T) {
	const dsTTL = 48 * time.Hour
	s := newSigning(t)
	s.zone("example", 5)
	s.start(s.tuning())
	c := newCaches(s, "example", dsTTL, "n0.example", "none.example")
	c.look()

	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	c.follow(StepWaitZone)
	c.registrar()
	must(t, s.take("example", store.ConfirmDS, func(ch *store.DNSSECChange) { ch.DSTTL = uint32(dsTTL / time.Second) }))
	s.pass(0)
	oldDS := slices.Clone(c.ds)

	// Start a key roll, wait for the new DS to be shown, publish it briefly, then roll back and cancel.
	must(t, s.take("example", store.RollDNSSECKey, nil))
	s.pass(0)
	c.follow(StepWaitZone)
	c.registrar() // publishes the new DS; caches store it for 48h
	c.ds = oldDS  // administrator puts the old DS back and cancels
	must(t, s.take("example", store.CancelDNSSEC, nil))
	s.pass(0)

	// Between 24h and 48h, the spare key must still sign so caches with the 48h DS validate.
	c.pass(30 * time.Hour)
	if !signsWith(s.Zones().Find(name(t, "example"), dns.TypeSOA), &s.status("example").DNSSEC.Keys[1]) {
		t.Errorf("spare key stopped signing at 30h with known DS TTL 48h")
	}
	c.pass(20 * time.Hour)
	if signsWith(s.Zones().Find(name(t, "example"), dns.TypeSOA), &s.status("example").DNSSEC.Keys[1]) {
		t.Errorf("spare key still signing past 48h")
	}
}

// TestRandomDNSSECLife drives a zone through random edits, DNSSEC lifecycle steps, simulated clock
// jumps (in both the database and the signer), restarts with published unconfirmed DS, apart
// signing, and out-of-memory episodes. Resolvers holding caches of all ages must never fail
// validation and must never receive an unsigned answer while a DS is published.
func TestRandomDNSSECLife(t *testing.T) {
	for seed := uint64(1); seed <= 4; seed++ {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			testRandomLife(t, seed)
		})
	}
}

func testRandomLife(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed*31+7)) //nolint:gosec // G404: deterministic test seed
	s := newSigning(t)
	s.zone("example", 40)
	const memLimit = 1 << 30
	s.limit = memLimit
	tun := s.tuning()
	tun.inline = 30
	s.start(tun)

	realTime := s.clock.now()
	var skew time.Duration // server clock minus realTime
	var oom bool
	setSkew := func(delta time.Duration) {
		s.clock.add(delta)
		skew += delta
	}
	var finishApartOrOOM func()
	renewIfReady := func() {
		if skew > 0 || oom {
			return
		}
		if s.slices.Load() <= 0 {
			for _, z := range s.SecureZones() {
				if signed := signedZone(z.Served); signed != nil && signed.TimeLeft(realTime) < 5*24*time.Hour {
					finishApartOrOOM()
					break
				}
			}
			if s.slices.Load() <= 0 {
				return
			}
		}
		s.renewAll()
	}
	advance := func(d time.Duration) {
		for ; d > 0; d -= lookAgain {
			step := min(d, lookAgain)
			realTime = realTime.Add(step)
			s.clock.add(step)
			s.ran.Add(int64(step))
			s.tend(t.Context())
			renewIfReady()
		}
	}

	dsTTLSec := uint32(4 * 3600)
	if seed == 4 {
		dsTTLSec = 30 * 3600 // above 24h to also exercise item 5
	}
	dsTTL := time.Duration(dsTTLSec) * time.Second
	c := newCaches(s, "example", dsTTL, "n0.example", "dyn.example", "none.example")
	c.realNow = func() time.Time { return realTime }
	c.look()

	var (
		publishedUnconfirmed bool
		oldDSBeforeRoll      [][]byte
		restartsUnconfirmed  int
		clockJumps           int
		oomEvents            int
		apartEvents          int
	)
	ttls := []uint32{60, 600, 1800, 3600, 7200}
	stepTTL := func(ch *store.DNSSECChange) { ch.DSTTL = dsTTLSec }

	finishApartOrOOM = func() {
		if oom {
			oom = false
			s.used.Store(0)
			s.memory.mu.Lock()
			s.memory.used = 0
			s.memory.at = time.Time{}
			s.memory.mu.Unlock()
			s.check(t.Context())
		}
		s.slices.Store(unlimited)
		if len(s.NotSigned()) > 0 {
			s.signedSoon()
		}
		s.pass(0)
	}

	for range 90 {
		st := s.status("example")
		// Keep signatures fresh when the server clock is not ahead of real time.
		renewIfReady()
		// Force at least one restart (apart or OOM) while a published DS is still unconfirmed.
		action := rng.IntN(10)
		if publishedUnconfirmed && restartsUnconfirmed == 0 {
			action = 5
		}
		switch action {
		case 0, 1: // Random record/SOA TTL edit.
			if oom {
				break
			}
			ttl := ttls[rng.IntN(len(ttls))]
			if rng.IntN(2) == 0 {
				items := s.items("example", map[string][]string{"dyn": {fmt.Sprintf("192.0.2.%d", 10+rng.IntN(200))}}, dns.TypeA)
				items[0].Value.RRset.TTL = ttl
				_ = s.try(items...)
			} else {
				soa := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 300"}}, dns.TypeSOA)
				soa[0].Value.RRset.TTL = ttl
				_ = s.try(soa...)
			}
		case 2, 3, 4: // Advance DNSSEC lifecycle.
			if oom || len(s.NotSigned()) > 0 {
				finishApartOrOOM()
				break
			}
			switch st.DNSSEC.State {
			case store.DNSSECUnsigned:
				d := store.DenialNSEC3
				if rng.IntN(2) == 0 {
					d = store.DenialNSEC
				}
				must(t, s.take("example", store.EnableDNSSEC, func(ch *store.DNSSECChange) { ch.Denial = d }))
				if rng.IntN(2) == 0 {
					s.slices.Store(0)
					apartEvents++
				} else {
					s.signedSoon()
				}
			case store.DNSSECAwaitingDS:
				switch {
				case st.Step == StepPublishDS && len(c.ds) == 0:
					// Administrator sees DS and publishes it, possibly waiting/restarting before confirming.
					c.registrar()
					publishedUnconfirmed = true
					if rng.IntN(3) == 0 {
						must(t, s.take("example", store.ConfirmDS, stepTTL))
						publishedUnconfirmed = false
					}
				case st.Step == StepPublishDS && len(c.ds) > 0:
					if rng.IntN(4) == 0 {
						// Disable while DS is published and never confirmed.
						must(t, s.take("example", store.DisableDNSSEC, nil))
					} else {
						must(t, s.take("example", store.ConfirmDS, stepTTL))
						publishedUnconfirmed = false
					}
				case rng.IntN(4) == 0:
					d := store.DenialNSEC
					if st.Denial == store.DenialNSEC {
						d = store.DenialNSEC3
					}
					_ = s.take("example", store.SetDenial, func(ch *store.DNSSECChange) { ch.Denial = d })
				}
			case store.DNSSECActive:
				switch rng.IntN(4) {
				case 0, 1:
					if slices.Contains(st.Actions, store.RollDNSSECKey) {
						oldDSBeforeRoll = slices.Clone(c.ds)
						must(t, s.take("example", store.RollDNSSECKey, nil))
					}
				case 2:
					must(t, s.take("example", store.DisableDNSSEC, nil))
				case 3:
					d := store.DenialNSEC
					if st.Denial == store.DenialNSEC {
						d = store.DenialNSEC3
					}
					must(t, s.take("example", store.SetDenial, func(ch *store.DNSSECChange) { ch.Denial = d }))
				}
			case store.DNSSECRolling:
				if st.Step == StepReplaceDS {
					if !publishedUnconfirmed && rng.IntN(2) == 0 {
						c.registrar() // publish new DS
						publishedUnconfirmed = true
						if rng.IntN(3) == 0 {
							// Put old DS back and cancel after briefly publishing the new DS.
							c.ds = slices.Clone(oldDSBeforeRoll)
							publishedUnconfirmed = false
							must(t, s.take("example", store.CancelDNSSEC, nil))
						}
					} else {
						if !publishedUnconfirmed {
							c.registrar()
						}
						must(t, s.take("example", store.ConfirmDS, stepTTL))
						publishedUnconfirmed = false
					}
				} else if st.Step == StepWaitZone && rng.IntN(4) == 0 {
					must(t, s.take("example", store.CancelDNSSEC, nil))
				}
			case store.DNSSECDisabling:
				if st.Step == StepRemoveDS {
					if rng.IntN(4) == 0 {
						must(t, s.take("example", store.CancelDNSSEC, nil))
					} else {
						c.ds = nil
						publishedUnconfirmed = false
						c.look()
						must(t, s.take("example", store.ConfirmDSRemoved, stepTTL))
					}
				}
			}
		case 5: // Restart (normal, signing apart, or out of memory), including with published unconfirmed DS.
			if publishedUnconfirmed {
				restartsUnconfirmed++
			}
			rtun := tun
			switch rng.IntN(3) {
			case 0:
				oom = false
				s.used.Store(0)
				s.slices.Store(unlimited)
			case 1:
				oom = false
				s.used.Store(0)
				rtun.start = 0
				s.slices.Store(0)
				apartEvents++
			case 2:
				oom = true
				s.used.Store(2 * memLimit)
				oomEvents++
			}
			s.restart(rtun)
		case 6: // Clock jump in both DB and Signer, then restore before signing expires.
			clockJumps++
			switch {
			case skew != 0:
				setSkew(-skew) // clock corrected back to real time
			case rng.IntN(2) == 0:
				setSkew(-time.Duration(1+rng.IntN(48)) * time.Hour)
			default:
				// Forward jump within Backdate (or brief large jump before restoring).
				setSkew(30 * time.Minute)
			}
		default: // Let time pass and check all caches.
			d := time.Duration(1+rng.IntN(18)) * lookAgain
			if st.Step == StepWaitZone || st.Step == StepWaitDS {
				if st.Left > 0 && st.Left < 8*time.Hour {
					d = min(d, st.Left+lookAgain)
				}
			}
			advance(d)
			if len(s.NotSigned()) > 0 || oom {
				if rng.IntN(2) == 0 {
					finishApartOrOOM()
				}
			}
		}
		c.look()
	}
	if skew != 0 {
		setSkew(-skew)
	}
	finishApartOrOOM()
	c.look()
	if c.checks < 20 || restartsUnconfirmed == 0 || clockJumps == 0 || oomEvents+apartEvents == 0 {
		t.Errorf("seed %d insufficient coverage: checks=%d restartsUnconfirmed=%d clockJumps=%d oom=%d apart=%d",
			seed, c.checks, restartsUnconfirmed, clockJumps, oomEvents, apartEvents)
	}
}

type viewGroup struct {
	mu                sync.Mutex
	served            map[store.Key]time.Duration
	published         map[store.Key]time.Duration
	unpublished       map[store.Key]time.Duration
	legacyNoPublished bool
}

func (g *viewGroup) Received(time.Duration) bool { return true }

func (g *viewGroup) Served(zone store.Key, _ string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.served[zone]
}

func (g *viewGroup) Published(zone store.Key, _ string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.legacyNoPublished {
		return 0
	}
	if g.published != nil {
		return g.published[zone]
	}
	return g.served[zone]
}

func (g *viewGroup) Unpublished(zone store.Key, _ string, _ store.Version) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.legacyNoPublished {
		return 0
	}
	if g.unpublished != nil {
		return g.unpublished[zone]
	}
	return g.served[zone]
}

func (g *viewGroup) HasLegacyPeerWithoutPublished() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.legacyNoPublished
}

func (g *viewGroup) setServed(zone store.Key, d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.served[zone] = d
}

func (g *viewGroup) setPublished(zone store.Key, d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.published == nil {
		g.published = map[store.Key]time.Duration{}
	}
	g.published[zone] = d
}

func (g *viewGroup) setUnpublished(zone store.Key, d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.unpublished == nil {
		g.unpublished = map[store.Key]time.Duration{}
	}
	g.unpublished[zone] = d
}

func (g *viewGroup) setLegacyNoPublished(v bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.legacyNoPublished = v
}

// TestWaitsLeftAtNamedViewsInGroup verifies that Signer.leftAt considers Group.Served for
// both the default zone and every named view of that zone (and ignores views of other zones).
func TestWaitsLeftAtNamedViewsInGroup(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 3) // TTLs of 5 minutes (300s)
	s.addView("example", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
	s.setView("example", "eu", "n0", dns.TypeA, "198.51.100.1")
	s.addView("example", "us", store.ViewData{Priority: 20, Networks: []string{"203.0.113.0/24"}})
	s.setView("example", "us", "n0", dns.TypeA, "203.0.113.1")
	// Separate zone with a named view whose peer Served stays 0; it must never block "example".
	s.zone("other", 1)
	s.addView("other", "eu", store.ViewData{Priority: 10, Networks: []string{"198.51.100.0/24"}})
	s.setView("other", "eu", "n0", dns.TypeA, "198.51.100.2")

	s.start(s.tuning())
	g := &viewGroup{served: map[store.Key]time.Duration{}}
	s.group = g

	origin := name(t, "example")
	defKey := store.ZoneKey(origin)
	euKey := store.ZoneViewKey(origin, "eu")
	usKey := store.ZoneViewKey(origin, "us")
	otherEUKey := store.ZoneViewKey(name(t, "other"), "eu")

	must(t, s.take("example", store.EnableDNSSEC, nil))
	must(t, s.take("other", store.EnableDNSSEC, nil))
	s.pass(0)
	s.pass(10 * time.Minute) // local elapsed = 10m > ZoneTTL (5m)

	// Default view and "us" served for 10m on peers, but "eu" only 1m: must keep StepWaitZone with 4m left.
	g.setServed(defKey, 10*time.Minute)
	g.setServed(euKey, 1*time.Minute)
	g.setServed(usKey, 10*time.Minute)
	g.setServed(otherEUKey, 0)

	st := s.status("example")
	if st.Step != StepWaitZone || st.Left != 4*time.Minute || len(st.DS) != 0 {
		t.Fatalf("eu=1m: status = (step=%q left=%v ds=%d), want (wait_zone_ttl, 4m, 0)", st.Step, st.Left, len(st.DS))
	}
	var waitErr *WaitError
	if err := s.take("example", store.ConfirmDS, nil); !errors.As(err, &waitErr) || !errors.Is(err, ErrDNSSECWaiting) || waitErr.Left != 4*time.Minute {
		t.Fatalf("ConfirmDS with eu=1m: err=%v (%+v), want WaitError(4m)", err, waitErr)
	}

	// "eu" reaches 5m, but "us" is at 0 on peers: must keep StepWaitZone with full 5m left.
	g.setServed(euKey, 5*time.Minute)
	g.setServed(usKey, 0)
	st = s.status("example")
	if st.Step != StepWaitZone || st.Left != 5*time.Minute || len(st.DS) != 0 {
		t.Fatalf("us=0: status = (step=%q left=%v ds=%d), want (wait_zone_ttl, 5m, 0)", st.Step, st.Left, len(st.DS))
	}

	// Named views reach 10m, but default view is only 2m on peers: must keep StepWaitZone with 3m left.
	g.setServed(defKey, 2*time.Minute)
	g.setServed(euKey, 10*time.Minute)
	g.setServed(usKey, 10*time.Minute)
	st = s.status("example")
	if st.Step != StepWaitZone || st.Left != 3*time.Minute || len(st.DS) != 0 {
		t.Fatalf("def=2m: status = (step=%q left=%v ds=%d), want (wait_zone_ttl, 3m, 0)", st.Step, st.Left, len(st.DS))
	}

	// Once default + all named views of "example" reach ZoneTTL (5m), advances to publish_ds
	// even while other.eu remains at 0.
	g.setServed(defKey, 5*time.Minute)
	g.setServed(euKey, 5*time.Minute)
	g.setServed(usKey, 5*time.Minute)
	st = s.status("example")
	if st.Step != StepPublishDS || st.Left != 0 || !st.Until.IsZero() || len(st.DS) != 2 {
		t.Fatalf("all views=5m: status = (step=%q left=%v until=%v ds=%d), want (publish_ds, 0, zero, 2)", st.Step, st.Left, st.Until, len(st.DS))
	}
	must(t, s.take("example", store.ConfirmDS, nil))

	// Key roll (StepReplaceDS) also waits for every named view on peers (ZoneTTL 5m + D_prop 1m = 6m).
	must(t, s.take("example", store.RollDNSSECKey, nil))
	s.pass(0)
	s.pass(10 * time.Minute)
	g.setServed(defKey, 10*time.Minute)
	g.setServed(euKey, 10*time.Minute)
	g.setServed(usKey, 2*time.Minute)
	st = s.status("example")
	if st.Step != StepWaitZone || st.Left != 4*time.Minute {
		t.Fatalf("roll us=2m: status = (step=%q left=%v), want (wait_zone_ttl, 4m)", st.Step, st.Left)
	}
	for _, ds := range st.DS {
		if ds.New {
			t.Fatalf("roll exposed new DS while view us had only 2m on peers: %+v", st.DS)
		}
	}
	g.setServed(usKey, 6*time.Minute)
	st = s.status("example")
	if st.Step != StepReplaceDS || st.Left != 0 {
		t.Fatalf("roll all views=6m: status = (step=%q left=%v), want (replace_ds, 0)", st.Step, st.Left)
	}
}
