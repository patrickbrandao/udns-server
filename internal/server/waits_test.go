package server

import (
	"errors"
	"fmt"
	"slices"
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

// look has the resolvers ask for everything now, and check all that they may have together.
func (c *caches) look() {
	t := c.s.t
	t.Helper()
	now := c.s.clock.now()
	c.keep("ds", fmt.Sprint(c.ds), &cached{ds: c.ds, until: now.Add(c.dsTTL)})
	r, _ := newResponder(c.s)
	for _, q := range append([]dns.Question{{Name: name(t, c.zone), Type: dns.TypeDNSKEY}}, c.questions...) {
		reply := respond(t, r, askDO(q.Name.String(), q.Type, 0).pack(t), TCP)
		if reply.RCode == dns.RCodeServFail {
			continue // nobody keeps it
		}
		m := new(dns.Message)
		must(t, m.Unpack(reply.Message))
		ttl := uint32(0)
		for _, section := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority, dns.SectionAdditional} {
			for r := range m.Records(section) {
				ttl = max(ttl, r.TTL)
			}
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
	v := validate.Validator{Zone: zone, Now: c.s.clock.now()}
	var all [][]byte
	for r := range keys.Records(dns.SectionAnswer) {
		if r.Type != dns.TypeDNSKEY {
			continue
		}
		all = append(all, r.Data)
		public, err := dnssec.ParsePublicKey(r.Data)
		must(c.s.t, err)
		if slices.ContainsFunc(ds, func(d []byte) bool { return string(d) == string(public.DS(zone)) }) {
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
	for _, ds := range c.s.status(c.zone).DS {
		if ds.New || len(c.s.status(c.zone).DS) == 1 {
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
	if len(c.ds) != 1 {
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
	wait(StepWaitZone, least)
	c.registrar()
	if len(c.ds) != 1 || slices.EqualFunc(c.ds, first, func(a, b []byte) bool { return string(a) == string(b) }) {
		t.Errorf("the DS is the same: %x", c.ds)
	}
	must(t, s.take("example", store.ConfirmDS, ttl))
	restart()
	wait(StepWaitDS, dsTTL)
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
	if st := s.status("example"); st.Step != StepPublishDS || st.Left != 0 || !st.Until.IsZero() || len(st.DS) != 1 {
		t.Errorf("status: %+v", st)
	}
	must(t, s.take("example", store.ConfirmDS, nil))

	// A stop keeps what was not kept yet.
	must(t, s.take("example", store.RollDNSSECKey, nil))
	s.pass(0)
	s.ran.Add(int64(30 * time.Second))
	s.group = nil // of the one that stops; the next one has none
	s.restart(tun)
	if st := s.status("example"); st.Left != 270*time.Second {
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
	s.pass(5 * time.Minute)
	must(t, s.take("example", store.ConfirmDS, func(c *store.DNSSECChange) { c.DSTTL = 60 }))
	s.pass(0)
	g.received.Store(int64(time.Second))
	s.pass(time.Minute - 1)
	s.pass(1)
	s.pass(time.Second - 1)
	if st := s.status("example"); st.Step != StepWaitDS || st.Left != 0 || len(st.Keys) != 3 || len(st.DS) != 1 {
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
	a.pass(24 * time.Hour)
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
