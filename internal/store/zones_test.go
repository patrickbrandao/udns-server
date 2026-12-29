package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// What internal/server asks for, in its interface Source: this package may not import it (specs/001).
var _ interface{ Zones() *dns.Zones } = (*Store)(nil)

// same compares all that two things have. The errors in the problems of a zone are always the ones of internal/dns, and
// not others with the same text.
func same(a, b any) bool { return reflect.DeepEqual(a, b) }

// staleZones returns an error unless the zones in memory, with their problems, are the ones that
// a server that starts now makes from the database.
func (s *Store) staleZones(ctx context.Context) error {
	fresh := &Store{reader: s.reader, keys: s.keys, accept: s.accept, turns: s.turns, hasRRsetMeta: s.hasRRsetMeta, hasRecordGroups: s.hasRecordGroups}
	if err := fresh.loadZones(ctx); err != nil {
		return err
	}
	got, want := s.copies.Load(), fresh.copies.Load()
	if !same(got.served, newZoneCopies(got.zones).served) {
		return errors.New("the zones in the answers are not the ones in memory")
	}
	unsigned := map[Key]*zoneCopy{} // without what the Signer returned
	for k, c := range got.zones {
		if !c.signed && c.served != c.zone {
			return fmt.Errorf("%s is in the answers with the signatures of nobody", k)
		}
		unsigned[k] = &zoneCopy{served: c.zone}
	}
	if !same(newZoneCopies(unsigned).served, want.served) {
		return errors.New("the zones in memory are not the ones of the database")
	}
	if len(got.zones) != len(want.zones) {
		return fmt.Errorf("%d zones in memory, %d in the database", len(got.zones), len(want.zones))
	}
	for k, w := range want.zones {
		g := got.zones[k]
		if g == nil || !same(g.zone, w.zone) || g.serial != w.serial || !same(g.dnssec, w.dnssec) ||
			g.head != w.head || !slices.Equal(g.marked, w.marked) || !slices.Equal(g.disabled, w.disabled) {
			return fmt.Errorf("%s in memory is not as in the database", k)
		}
		if g.edited > g.zone.NumSets() {
			return fmt.Errorf("%s keeps what %d edits took the place of, with %d sets", k, g.edited, g.zone.NumSets())
		}
	}
	return nil
}

func (s *server) checkZones(t *testing.T) {
	t.Helper()
	if err := s.staleZones(t.Context()); err != nil {
		t.Error(err)
	}
}

// answer returns what a name has in the zones, as text: the kind of result and the records.
func answer(zones *dns.Zones, owner string, typ dns.Type) string {
	n := name(owner)
	zone := zones.Find(n, typ)
	if zone == nil {
		return "no zone"
	}
	r := zone.Lookup(n, typ)
	kind := [...]string{"NotInZone", "", "alias", "redirect", "referral", "NoData", "NoName", "NoSOA"}[r.Kind]
	if r.Kind != dns.Found {
		return kind
	}
	var out []string
	for rec := range r.Set.Records() {
		out = append(out, string(dns.AppendData(nil, rec.Type, rec.Data)))
	}
	return strings.Join(out, " ")
}

// problems writes one line for each, with "warning: " before the ones that are only that.
func problemText(problems []ZoneProblem) string {
	var out []string
	for i := range problems {
		text := problems[i].Error()
		if problems[i].Warning {
			text = "warning: " + text
		}
		out = append(out, text)
	}
	return strings.Join(out, "; ")
}

// Criterion of the task: whoever reads while batches are written, here or received, sees each
// one whole, also when it changes many zones, and never goes back to an older one. What Commit
// and Apply returned is already there.
func TestReadersSeeWholeBatches(t *testing.T) {
	zones := []string{"a.test.", "b.test.", "sub.a.test."}
	batch := func(n int) (items []EditItem) {
		for _, zone := range zones {
			items = append(items, rr(zone, "www", dns.TypeTXT, strconv.Itoa(n)), rr(zone, "x.y", dns.TypeTXT, strconv.Itoa(n)))
		}
		return items
	}
	number := func(z *dns.Zones, owner string) int {
		n, err := strconv.Atoi(strings.Trim(answer(z, owner, dns.TypeTXT), `"`))
		if err != nil {
			t.Errorf("%s: %v", owner, err)
		}
		return n
	}
	// whole returns the number of the batch that the zones have.
	whole := func(z *dns.Zones) int {
		first := number(z, "www."+zones[0])
		for _, zone := range zones {
			if a, b := number(z, "www."+zone), number(z, "x.y."+zone); a != first || b != first {
				t.Errorf("part of batch %d with part of batch %d", first, max(a, b))
			}
		}
		return first
	}

	from, to := newServer(t), newServer(t)
	var items []EditItem
	for _, zone := range zones {
		items = append(items, newZone(zone)...)
	}
	to.receive(t, from.commit(t, append(items, batch(0)...)...))

	stop := make(chan struct{})
	var wait sync.WaitGroup
	reads := make([]int, 2)
	for i := range reads {
		s := []*server{from, to}[i%2]
		wait.Go(func() {
			for last := 0; ; reads[i]++ {
				select {
				case <-stop:
					return
				default:
				}
				n := whole(s.Zones())
				if n < last {
					t.Errorf("batch %d after batch %d", n, last)
				}
				last = n
				if reads[i]%10 == 9 { // leave the processor to the others
					time.Sleep(2 * time.Millisecond)
				}
			}
		})
	}
	for n := 1; n <= 25; n++ {
		b := from.after(time.Second).commit(t, batch(n)...)
		if got := whole(from.Zones()); got != n {
			t.Errorf("after Commit of batch %d: %d", n, got)
		}
		to.receive(t, b)
		if got := whole(to.Zones()); got != n {
			t.Errorf("after Apply of batch %d: %d", n, got)
		}
	}
	close(stop)
	wait.Wait()
	for i, n := range reads {
		if n == 0 {
			t.Errorf("reader %d read nothing", i)
		}
	}
	from.checkZones(t)
	to.checkZones(t)
}

// Batches written at the same time, to the same zone and others, leave in memory what they leave
// in the database, and each one is there when its own call returns.
func TestWritersAtOnce(t *testing.T) {
	s, other := newServer(t), newServer(t)
	s.commit(t, append(newZone("a.test."), newZone("b.test.")...)...)
	other.pull(t, s)
	var received []Batch
	for i := range 10 {
		received = append(received, other.after(time.Second).commit(t, rr("a.test.", fmt.Sprintf("r%d", i), dns.TypeA, "192.0.2.1")))
	}
	var wait sync.WaitGroup
	write := func(zone, owner string, f func() error) {
		if err := f(); err != nil {
			t.Error(err)
		}
		if got := answer(s.Zones(), owner+"."+zone, dns.TypeA); got != "192.0.2.1" {
			t.Errorf("%s in %s after it was written: %s", owner, zone, got)
		}
	}
	for w := range 4 {
		wait.Go(func() {
			for i := range 10 {
				zone, owner := []string{"a.test.", "b.test."}[i%2], fmt.Sprintf("w%d-%d", w, i)
				write(zone, owner, func() error {
					_, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceAPI, Items: []EditItem{rr(zone, owner, dns.TypeA, "192.0.2.1")}})
					return err
				})
			}
		})
	}
	wait.Go(func() {
		for i, b := range received {
			write("a.test.", fmt.Sprintf("r%d", i), func() error {
				_, err := s.Apply(t.Context(), b)
				return err
			})
		}
	})
	wait.Wait()
	s.checkZones(t)
}

// Only the default view is in Zones(); named views are merged over the default view and exposed via ZoneViews.
func TestZonesOfViews(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.2"))...)
	items := []EditItem{
		{Key: ZoneViewKey(name(testZone), "lan"), Value: mustEncodeView(t, ViewData{Priority: 10, Networks: []string{"10.0.0.0/8"}})},
		viewRR(testZone, "lan", "www", dns.TypeA, "192.0.2.1"),
	}
	s.commit(t, items...)
	if got := answer(s.Zones(), "www."+testZone, dns.TypeA); got != "192.0.2.2" {
		t.Errorf("the default view: %s", got)
	}
	bad := rr(testZone, "@", dns.TypeMX, "10 alias")
	bad.Key.View = "lan"
	alias := rr(testZone, "alias", dns.TypeCNAME, "www")
	alias.Key.View = "lan"
	if _, err := s.tryCommit(t.Context(), bad, alias); !errors.Is(err, dns.ErrTargetAlias) {
		t.Errorf("a problem in another view: %v", err)
	}
	_, rules := s.ZoneViews(name(testZone))
	if len(rules) != 1 || answer(dns.NewZones([]*dns.Zone{rules[0].Zone}), "www."+testZone, dns.TypeA) != "192.0.2.1" {
		t.Errorf("the named view: %+v", rules)
	}
	s.checkZones(t)
}

// What servers did apart left an MX that leads to an alias. Every edit that does not make
// another problem goes in, and tells of the one that is there.
func TestEditOfZoneWithProblems(t *testing.T) {
	a, b := newServer(t), newServer(t)
	a.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "alias", dns.TypeCNAME, "www"))...)
	b.pull(t, a)
	a.after(time.Second).commit(t, rr(testZone, "@", dns.TypeMX, "10 mail"), rr(testZone, "mail", dns.TypeA, "192.0.2.1"))
	b.after(2*time.Second).commit(t, rr(testZone, "mail", dns.TypeCNAME, "www"))
	merge, err := b.Batches(t.Context(), b.ServerID(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	const old = "zone example.com.: example.com. MX exchange mail.example.com.: "
	leads := dns.ErrTargetAlias.Error()
	expect(t, "what the batch of the other server left", problemText(a.receive(t, merge...).Warnings), old+leads)
	expect(t, "the next batch of it", problemText(a.receive(t, b.after(time.Second).commit(t, rr(testZone, "x", dns.TypeA, "192.0.2.1"))).Warnings), "")

	edit := func(what, refused, warnings string, items ...EditItem) {
		t.Helper()
		before := a.Zones()
		r, err := a.after(time.Minute).tryCommit(t.Context(), items...)
		text := ""
		if err != nil {
			text = err.Error()
			if a.Zones() != before {
				t.Errorf("%s: refused, and the zones changed", what)
			}
		}
		expect(t, what, text, refused)
		// The letters of the name are the ones of the record.
		expect(t, what+": warnings", strings.ReplaceAll(problemText(r.Warnings), "MAIL", "mail"), warnings)
	}
	// As in the renewal of a certificate.
	challenge := rr(testZone, "_acme-challenge", dns.TypeTXT, "token")
	edit("another name", "", old+leads, challenge)
	if got := answer(a.Zones(), "_acme-challenge."+testZone, dns.TypeTXT); got != `"token"` {
		t.Errorf("the challenge: %s", got)
	}
	edit("a name deleted", "", old+leads, rr(testZone, "_acme-challenge", dns.TypeTXT))
	edit("the set that has the problem", "", old+leads, rr(testZone, "@", dns.TypeMX, "20 MAIL", "30 www"))
	edit("another problem of the same set", "invalid batch: item 1: value: example.com. MX exchange alias.example.com.: "+leads, "",
		rr(testZone, "@", dns.TypeMX, "20 mail", "30 alias"))
	edit("the same problem in another set", "invalid batch: item 1: value: x.example.com. MX exchange mail.example.com.: "+leads, "",
		rr(testZone, "x", dns.TypeMX, "20 mail"))
	edit("a new warning", "", old+leads+"; warning: zone example.com.: y.example.com. MX exchange nothing.example.com.: "+dns.ErrNoAddress.Error(),
		rr(testZone, "y", dns.TypeMX, "20 nothing"))
	edit("the same warning again", "", old+leads, rr(testZone, "y", dns.TypeMX, "30 nothing"))
	if got := a.Problems(ZoneKey(name(testZone))); len(got) != 3 || !errors.Is(&got[0], dns.ErrNoAddress) ||
		!errors.Is(&got[1], dns.ErrTargetAlias) || !errors.Is(&got[2], dns.ErrNoAddress) {
		t.Errorf("all the problems: %v", got)
	}
	// Deleting the A of mail that lost, and then the alias.
	edit("the repair", "", "warning: zone example.com.: example.com. MX exchange mail.example.com.: "+dns.ErrNoAddress.Error(),
		rr(testZone, "mail", dns.TypeA), rr(testZone, "mail", dns.TypeCNAME))
	if a.Problems(ZoneKey(name("other.com."))) != nil {
		t.Error("problems of a zone that does not exist")
	}
	a.checkZones(t)
}

// A problem may come from items that are not of the sets that have it.
func TestProblemMadeElsewhere(t *testing.T) {
	a, b := newServer(t), newServer(t)
	leads := func(owner string) string {
		return "example.com. MX exchange " + owner + ".example.com.: " + dns.ErrTargetAlias.Error()
	}
	fails := func(want string, items ...EditItem) {
		t.Helper()
		a.unchanged(t, want, func() {
			if _, err := a.tryCommit(t.Context(), items...); err == nil || err.Error() != "invalid batch: "+want {
				t.Errorf("%v, want %s", err, want)
			}
		})
	}
	a.commit(t, newZone(testZone, rr(testZone, "@", dns.TypeMX, "10 m", "20 x.sub", "30 x.w", "40 x.v"),
		rr(testZone, "m", dns.TypeA, "192.0.2.1"), rr(testZone, "x.w", dns.TypeA, "192.0.2.1"),
		rr(testZone, "sub", dns.TypeNS, "ns.other.com."), rr(testZone, "x.sub", dns.TypeCNAME, "m"))...)
	b.pull(t, a)
	fails(leads("x.sub"), rr(testZone, "sub", dns.TypeNS))
	a.commit(t, rr(testZone, "*.w", dns.TypeCNAME, "m"))
	fails(leads("x.v"), rr(testZone, "*.v", dns.TypeCNAME, "m"))
	fails("item 1: name: "+leads("x.w"), rr(testZone, "x.w", dns.TypeA))
	// The alias that had lost to the A comes back when the A is deleted.
	b.after(-time.Second).commit(t, rr(testZone, "z", dns.TypeCNAME, "m"))
	a.after(time.Minute).commit(t, rr(testZone, "z", dns.TypeA, "192.0.2.1"))
	a.pull(t, b)
	a.commit(t, rr(testZone, "z", dns.TypeMX, "1 m"), rr(testZone, "@", dns.TypeMX, "10 z"))
	a.commit(t, rr(testZone, "z", dns.TypeMX))
	back := func(typ string) string {
		return "name: the deletion would bring back the inactive " + typ + " records of this name; delete them in the same edit, or solve this first: "
	}
	fails("item 1: "+back("CNAME")+leads("z"), rr(testZone, "z", dns.TypeA))
	if _, err := a.tryCommit(t.Context(), rr(testZone, "z", dns.TypeA)); !errors.Is(err, dns.ErrTargetAlias) {
		t.Errorf("the reason is not in the error: %v", err)
	}
	a.commit(t, rr(testZone, "z", dns.TypeA), rr(testZone, "z", dns.TypeCNAME)) // the way out that the error says

	// The other way around: an MX that had lost to an alias comes back when the alias is deleted.
	b.pull(t, a)
	a.commit(t, rr(testZone, "y", dns.TypeMX, "1 t"), rr(testZone, "y", dns.TypeA, "192.0.2.1"))
	b.after(time.Hour).commit(t, rr(testZone, "y", dns.TypeCNAME, "m"), rr(testZone, "t", dns.TypeCNAME, "m"))
	a.pull(t, b)
	toAlias := "y.example.com. MX exchange t.example.com.: " + dns.ErrTargetAlias.Error()
	fails("item 1: "+back("MX")+toAlias, rr(testZone, "y", dns.TypeCNAME))
	fails("item 2: "+back("MX")+toAlias, rr(testZone, "y", dns.TypeA), rr(testZone, "y", dns.TypeCNAME))
	fails("item 2: value: "+toAlias, rr(testZone, "y", dns.TypeCNAME), rr(testZone, "y", dns.TypeMX, "2 t"))
	fails("item 1: "+back("MX")+toAlias+" (and 1 more)", rr(testZone, "y", dns.TypeCNAME), rr(testZone, "t", dns.TypeCNAME, "x.w"))
	a.commit(t, rr(testZone, "y", dns.TypeMX), rr(testZone, "y", dns.TypeCNAME))

	// Sets that arrived before their zone, with a problem: who creates the zone did not make it,
	// and cannot even see it.
	c := newServer(t)
	early := b.after(time.Hour).commit(t, rr(testZone, "early", dns.TypeA, "192.0.2.1"))
	early.Seq = 1
	mx, alias := rr(testZone, "early", dns.TypeMX, "10 alias"), rr(testZone, "alias", dns.TypeCNAME, "early")
	early.Changes = []Change{{Key: mx.Key, Op: OpPut, Value: mx.Value, Created: early.Changes[0].Created},
		{Key: alias.Key, Op: OpPut, Value: alias.Value, Created: early.Changes[0].Created}}
	c.receive(t, early)
	if got := answer(c.Zones(), "early."+testZone, dns.TypeMX); got != "no zone" {
		t.Errorf("a set without its zone: %s", got)
	}
	r, err := c.tryCommit(t.Context(), newZone(testZone)...)
	if err != nil {
		t.Fatal(err)
	}
	if text := problemText(r.Warnings); !strings.Contains(text, "early.example.com. MX exchange alias.example.com.: "+dns.ErrTargetAlias.Error()) {
		t.Errorf("warnings: %s", text)
	}
	c.checkZones(t)
}

// Sets that this version of the program does not accept are not in the answers. The server tells
// of them once when they come and once when it starts. A zone that has its SOA or its NS like that
// goes on with the rest, and takes edits.
func TestZoneWithRejectedSets(t *testing.T) {
	from := newServer(t)
	zone := from.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	dir := t.TempDir()
	start := func() *server {
		t.Helper()
		s, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeTest(t, s) })
		return &server{Store: s, clock: testStart.Add(time.Minute)}
	}
	s := start()
	s.receive(t, zone)
	top := name(testZone)
	strange := Batch{BatchInfo: BatchInfo{Origin: 7, Seq: 1, Version: Version{Time: milliseconds(testStart.Add(time.Second)), Server: 7},
		Author: "x", Source: "web", Time: testStart}}
	for _, k := range []Key{RRsetKey(top, top, dns.TypeSOA), RRsetKey(top, top, dns.TypeNS), RRsetKey(top, name("www."+testZone), dns.TypeTXT)} {
		strange.Changes = append(strange.Changes, Change{Key: k, Op: OpPut, Value: Value{Raw: &RawRRset{Data: [][]byte{{200, 1}}}}, Created: s.created(t, k)})
	}
	r := s.receive(t, strange)
	expect(t, "sets not used", fmt.Sprint(len(r.Rejected)), "3")
	const without = "zone example.com.: example.com. SOA: the zone has no SOA record; " +
		"zone example.com.: example.com. NS: the zone has no NS record at its own name"
	expect(t, "warnings", problemText(r.Warnings), without)

	check := func(s *server) {
		t.Helper()
		for owner, want := range map[string]string{"www.example.com. A": "192.0.2.1", "www.example.com. TXT": "NoSOA",
			"nothing.example.com. A": "NoSOA", "example.com. SOA": "NoSOA", "example.com. NS": "NoSOA"} {
			n, typ, _ := strings.Cut(owner, " ")
			typed, err := dns.ParseType(typ)
			if err != nil {
				t.Fatal(err)
			}
			expect(t, owner, answer(s.Zones(), n, typed), want)
		}
		s.checkZones(t)
	}
	check(s)
	if w := s.Warnings(); len(w) != 0 {
		t.Errorf("warnings of a start without data: %q", w)
	}
	closeTest(t, s.Store)
	if got := answer(s.Zones(), "www."+testZone, dns.TypeA); got != "192.0.2.1" {
		t.Errorf("after Close: %s", got)
	}

	s = start()
	check(s)
	for range 3 { // reading does not repeat them
		s.show(t, testZone)
	}
	w := s.Warnings()
	if len(w) != 1 || !strings.HasPrefix(w[0], "zone example.com.: ") || !strings.Contains(w[0], ": 3 sets of records") ||
		!strings.Contains(w[0], "The first one is example.com. NS: record 1: ") || !strings.Contains(w[0], "; the zone has no SOA record; the zone has no NS") {
		t.Errorf("warnings of the start: %q", w)
	}
	s.now = func() time.Time { return s.clock }
	r, err := s.tryCommit(t.Context(), rr(testZone, "x", dns.TypeA, "192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "an edit of the zone", problemText(r.Warnings), without)
	if r, err = s.tryCommit(t.Context(), newZone(testZone)[1:]...); err != nil {
		t.Fatal(err)
	}
	if text := problemText(r.Warnings); strings.Contains(text, "no SOA") {
		t.Errorf("after writing them over: %s", text)
	}
	expect(t, "a name that does not exist", answer(s.Zones(), "nothing."+testZone, dns.TypeA), "NoName")
	// The TXT has no place in the answers, but it is at the name: an alias would take it away from
	// the servers that use it.
	if _, err := s.tryCommit(t.Context(), rr(testZone, "www", dns.TypeA), rr(testZone, "www", dns.TypeCNAME, "x")); !errors.Is(err, dns.ErrCNAMEAlone) {
		t.Errorf("an alias over a set that is not accepted: %v", err)
	}
}

// Criterion of the task: what fails leaves the zones as they were.
func TestZonesAfterFailure(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	sub := s.Subscribe()
	defer sub.Close()
	before := s.Zones()
	same := func(what string) {
		t.Helper()
		if s.Zones() != before {
			t.Errorf("%s changed the zones", what)
		}
		select {
		case <-sub.Ready():
			t.Errorf("%s was told", what)
		default:
		}
		s.checkZones(t)
	}
	var items []EditItem
	for i := range 100 {
		items = append(items, rr(testZone, fmt.Sprintf("h%d", i), dns.TypeTXT, strings.Repeat("a", 250)))
	}
	pages := pool{s.writer}.run(t, "PRAGMA page_count")
	pool{s.writer}.run(t, "PRAGMA max_page_count = "+pages)
	if _, err := s.tryCommit(t.Context(), items...); !errors.Is(err, ErrFull) {
		t.Errorf("full disk: %v", err)
	}
	pool{s.writer}.run(t, "PRAGMA max_page_count = 1000000")
	same("a full disk")

	// The commit itself fails, after everything else was right.
	mustExec(t, s.Store, "CREATE TABLE a (id INTEGER PRIMARY KEY) STRICT")
	mustExec(t, s.Store, "CREATE TABLE b (a INTEGER REFERENCES a (id) DEFERRABLE INITIALLY DEFERRED) STRICT")
	mustExec(t, s.Store, "CREATE TRIGGER c AFTER INSERT ON batch BEGIN INSERT INTO b VALUES (1); END")
	select {
	case <-sub.Ready():
	default:
	}
	if _, err := s.tryCommit(t.Context(), items...); err == nil || !strings.HasPrefix(err.Error(), "commit: ") {
		t.Errorf("refused at the commit: %v", err)
	}
	same("a commit that failed")
	mustExec(t, s.Store, "DROP TRIGGER c")
	s.commit(t, items[0])
	if s.Zones() == before {
		t.Error("the edit that went in is not in the zones")
	}
	s.checkZones(t)
}

// unknownChild makes edits until the system refuses to write one, whose result is then unknown.
func unknownChild() error {
	ctx := context.Background()
	s, err := Open(ctx, ".")
	if err != nil {
		return err
	}
	if _, err := s.Commit(ctx, Edit{Author: "ana", Source: SourceCLI, Items: newZone(testZone)}); err != nil {
		return err
	}
	const limit = 1 << 20
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		return err
	}
	long := strings.Repeat("a", 200)
	for n := 0; ; n++ {
		item := rr(testZone, fmt.Sprintf("h%d", n), dns.TypeTXT, long, strconv.Itoa(n))
		before := s.Zones()
		_, err := s.Commit(ctx, Edit{Author: "ana", Source: SourceCLI, Items: []EditItem{item}})
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrCommitUnknown) || n == 0 {
			return fmt.Errorf("edit %d: %w", n, err)
		}
		_, again := s.Commit(ctx, Edit{Author: "ana", Source: SourceCLI, Items: []EditItem{item}})
		if !errors.Is(again, ErrWritesStopped) {
			return fmt.Errorf("an edit after it: %w", again)
		}
		if s.Zones() != before {
			return errors.New("the zones have an edit whose result is unknown")
		}
		if err := s.staleZones(ctx); err != nil {
			return err
		}
		fmt.Println("confirmed", n)
		return nil // without closing, as a process that dies
	}
}

func TestZonesAfterUnknownResult(t *testing.T) {
	dir := t.TempDir()
	out, err := childCommand(t, "unknown", dir, 0).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var confirmed int
	if _, err := fmt.Sscanf(string(out), "confirmed %d", &confirmed); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s)
	for i := range confirmed {
		if got := answer(s.Zones(), fmt.Sprintf("h%d.%s", i, testZone), dns.TypeTXT); !strings.HasSuffix(got, fmt.Sprintf(`"%d"`, i)) && !strings.Contains(got, fmt.Sprintf(`"%d" `, i)) {
			t.Errorf("edit %d of %d after the restart: %s", i, confirmed, got)
		}
	}
	if err := s.staleZones(t.Context()); err != nil {
		t.Error(err)
	}
}

// A database whose zones cannot be read does not start, and lets the folder go.
func TestStartWithDamagedZone(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	mustExec(t, s.Store, "UPDATE rrset SET name = x'616263' WHERE type = 2")
	closeTest(t, s.Store)
	for range 2 {
		if _, err := Open(t.Context(), s.dir.path); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), s.dir.path) {
			t.Errorf("start: %v", err)
		}
	}
}

func TestSubscription(t *testing.T) {
	s, other := newServer(t), newServer(t)
	first := s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	other.receive(t, first)
	slow, gone, sub := s.Subscribe(), s.Subscribe(), s.Subscribe()
	gone.Close()
	ready := func() bool {
		select {
		case <-sub.Ready():
			return true
		default:
			return false
		}
	}
	if ready() || len(sub.Take().Keys) != 0 {
		t.Error("told of what was there before")
	}
	www := rr(testZone, "www", dns.TypeA, "192.0.2.2")
	old := other.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.3"))
	s.after(time.Minute).commit(t, www)
	s.commit(t, rr(testZone, "x", dns.TypeA, "192.0.2.2"))
	s.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.4"))
	x := RRsetKey(name(testZone), name("x."+testZone), dns.TypeA)
	if got := sub.Take(); !ready() || ready() || got.Missed || !slices.Equal(got.Keys, []Key{www.Key, x}) {
		t.Errorf("three edits: %v", got)
	}
	// A batch that changes nothing here still has to go on to the other servers.
	if r := s.receive(t, old); len(r.Changed) != 0 || r.Known {
		t.Errorf("an old batch: %+v", r)
	}
	if got := sub.Take(); !ready() || got.Missed || len(got.Keys) != 0 {
		t.Errorf("an old batch: %v", got)
	}
	s.receive(t, old)
	if ready() {
		t.Error("told of a batch that was known")
	}

	// Who takes nothing neither delays the edits nor keeps more than the limit.
	for i := range maxPending {
		s.publish(s.copies.Load(), []Key{{Kind: KindServer, ID: strconv.Itoa(i)}})
	}
	if got := sub.Take(); got.Missed || len(got.Keys) != maxPending {
		t.Errorf("%d keys, missed: %v", len(got.Keys), got.Missed)
	}
	if n := len(slow.seen) + len(slow.pending.Keys); n != 0 {
		t.Errorf("%d keys kept for who takes nothing", n)
	}
	if got := slow.Take(); !got.Missed || len(got.Keys) != 0 {
		t.Errorf("too many changes: %v", got)
	}
	// The limit itself, and one more.
	keys := make([]Key, 4097)
	for i := range keys {
		keys[i] = Key{Kind: KindServer, ID: strconv.Itoa(i)}
	}
	sub.add(keys[:4096])
	sub.add(keys[:4096])
	if got := sub.Take(); got.Missed || len(got.Keys) != 4096 {
		t.Errorf("4096 keys: %d, missed: %v", len(got.Keys), got.Missed)
	}
	sub.add(keys[:4096])
	sub.add(keys[4096:])
	if got := sub.Take(); !got.Missed || len(got.Keys) != 0 {
		t.Errorf("4097 keys: %d, missed: %v", len(got.Keys), got.Missed)
	}
	s.commit(t, www)
	if got := slow.Take(); got.Missed || !slices.Equal(got.Keys, []Key{www.Key}) {
		t.Errorf("after it: %v", got)
	}
	if len(gone.Take().Keys) != 0 {
		t.Error("told after Close")
	}
}

// TestProblemsOfZoneMadeAgain: a zone is deleted in a server and created again in another, with the same problem and one
// more, and a third server has the new one first. It takes the place of the old one whole, and only the problem that
// was not there is new.
func TestProblemsOfZoneMadeAgain(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	mx := rr(testZone, "@", dns.TypeMX, "10 nothing")
	a.commit(t, newZone(testZone, mx)...)
	b.pull(t, a)
	b.after(time.Second).commit(t, EditItem{Key: ZoneKey(name(testZone)), Base: b.item(t, ZoneKey(name(testZone))).Version})
	c.pull(t, a, b)
	c.after(2*time.Second).commit(t, newZone(testZone, mx, rr(testZone, "www", dns.TypeMX, "10 nothing"))...)
	batches, err := c.Batches(t.Context(), c.ServerID(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	r, err := a.after(2*time.Second).Apply(t.Context(), batches[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != 1 || !r.Warnings[0].Name.Equal(name("www."+testZone)) {
		t.Errorf("new: %v; all: %v", r.Warnings, a.Problems(ZoneKey(name(testZone))))
	}
	a.checkZones(t)
}
