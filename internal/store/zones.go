package store

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// The zones in memory are a copy of the ones in the database that nobody changes: each batch
// makes other ones for the zones that it concerns, and puts all of them in place at once, right
// after the database confirms it. This happens while the batch still holds the writing
// connection, so the order is the one of the database, and the next batch starts from them.

// zoneCopies has every zone that exists, of every view.
type zoneCopies struct {
	zones  map[Key]*zoneCopy
	served *dns.Zones // the ones of the default view
}

type zoneCopy struct {
	// zone is the one of the database, and served the one that the answers are made from: the same one, or
	// what the Signer made of it. With notSigned, served may be older than zone.
	zone, served *dns.Zone
	signed       bool  // served came from the Signer
	notSigned    error // why the Signer did not sign zone
	// dnssec is the one of the database, and signedAs the one that served was signed with.
	dnssec, signedAs DNSSEC
	serial           uint32
	// edited is how many sets of zone were changed since all of it was made: see patchZone.
	edited int
	// marked and head are for ZoneInfo. They may be all that a batch changes of a zone.
	marked []markedSet
	head   zoneHead
}

// ZoneProblem is something wrong with a zone, or a warning about it.
type ZoneProblem struct {
	Zone Key
	dns.Problem
}

func (p *ZoneProblem) Error() string { return p.Zone.String() + ": " + p.Problem.Error() }

// Zones returns the zones of the default view, to answer queries from, as the Signer left them: see
// Store.SetSigner. They never change, and the next call may return others: an answer must come from
// what a single call returned, and so has each batch whole or not at all. It never waits, nor reads
// the database. Once Commit or Apply returned, the batch is in the zones of every later call, except
// in a zone of Result.NotSigned. The zones are there until the end of the process, also after Close
// and when the database fails.
//
// The zones have what the database has. While a server makes its first copy of the ones of its
// group (specs/008), that is only a part, which is not to be answered from: whoever makes the
// copy has to see to that.
func (s *Store) Zones() *dns.Zones { return s.copies.Load().served }

// Problems returns all that is wrong with a zone, with the warnings, or nil if the zone does not
// exist. A zone may have problems that Commit refuses: see there.
func (s *Store) Problems(zone Key) []dns.Problem {
	if c := s.copies.Load().zones[zone.normalized()]; c != nil {
		return slices.Clone(c.zone.Problems())
	}
	return nil
}

func newZoneCopies(zones map[Key]*zoneCopy) *zoneCopies {
	var served []*dns.Zone
	for k, c := range zones {
		if k.View == "" {
			served = append(served, c.served)
		}
	}
	return &zoneCopies{zones: zones, served: dns.NewZones(served)}
}

func newZoneCopy(name dns.Name, sets []dns.RRset, serial uint32) *zoneCopy {
	zone, _ := dns.NewZone(name, sets)
	return &zoneCopy{zone: zone, served: zone, serial: serial}
}

// loadZones makes the zones from the database, when the server starts, and warns of the sets that
// this version of the program does not accept.
func (s *Store) loadZones(ctx context.Context) error {
	zones := map[Key]*zoneCopy{}
	err := s.view(ctx, func(t *txn) error {
		items, err := s.listItems(t, Query{Kind: KindZone})
		for _, item := range items {
			zone, rejected, err := s.loadZone(t, item)
			if err != nil {
				return err
			}
			zones[item.Key] = zone
			s.warnRejected(item.Key, zone, rejected)
		}
		if err != nil {
			return err
		}
		return s.loadServedTTLs(t)
	})
	if err == nil {
		s.copies.Store(newZoneCopies(zones))
	}
	return err
}

// loadZone makes a zone from the sets that it has in the database. The other ones that it
// returns are the ones that this version of the program does not accept.
func (s *Store) loadZone(t *txn, zone Item) (c *zoneCopy, rejected []Item, err error) {
	var sets []dns.RRset
	var marked []markedSet
	err = s.eachRRset(t, zone.Key.setsQuery(), func(item Item) {
		marked = mark(marked, item)
		switch {
		case item.Value.Rejected != nil:
			rejected = append(rejected, item)
		case item.Active:
			sets = append(sets, *item.Value.RRset)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	c = newZoneCopy(zone.Key.Zone, sets, zone.Newest.Serial())
	c.marked = marked
	if c.head, err = loadHead(t, zone.Key); err != nil {
		return nil, nil, err
	}
	c.dnssec, err = loadDNSSEC(t, zone.Key)
	return c, rejected, err
}

func (s *Store) warnRejected(k Key, zone *zoneCopy, rejected []Item) {
	if len(rejected) == 0 {
		return
	}
	first := rejected[0]
	text := fmt.Sprintf("%s: not used, because this version of the program does not accept them: %d sets of records "+
		"made by a server of another version. The first one is %s %s: %v", k, len(rejected), first.Key.Name, first.Key.Type,
		first.Value.Rejected)
	for _, p := range zone.zone.Problems() {
		if p.Err == dns.ErrNoSOA || p.Err == dns.ErrNoNS { //nolint:errorlint // it is the reason itself, never wrapped
			text += "; " + p.Err.Error()
		}
	}
	s.warn("%s", text)
}

// foundProblem is something wrong with a zone after a batch.
type foundProblem struct {
	ZoneProblem
	isNew   bool // it was not there before the batch
	created bool // nor was the zone
}

// renewal has the zones as they are after a batch, before they take the place of the ones in memory.
type renewal struct {
	current *zoneCopies
	zones   map[Key]*zoneCopy
	renewed []renewedZone // the ones that are not the same as before, less the ones deleted
	changed bool
}

type renewedZone struct {
	key           Key
	before, after *zoneCopy // before is nil when the zone did not exist
	sets          []Key     // that changed
	whole         bool      // any set may have changed
}

// copies returns what takes the place of the zones in memory.
func (r *renewal) copies() *zoneCopies {
	if !r.changed {
		return r.current
	}
	if len(r.zones) == len(r.current.zones) && !slices.ContainsFunc(r.renewed, func(z renewedZone) bool { return z.before == nil }) {
		var served []*dns.Zone // the ones that are not the same
		for _, z := range r.renewed {
			if z.key.View == "" && z.before.served != z.after.served {
				served = append(served, z.after.served)
			}
		}
		out := &zoneCopies{zones: r.zones, served: r.current.served}
		if len(served) > 0 {
			out.served = r.current.served.Replace(served...)
		}
		return out
	}
	return newZoneCopies(r.zones)
}

// renew returns the zones as they are after the batch that a has settled, and what is wrong with
// the ones that it changed.
func (s *Store) renew(a *applier, changes []preparedChange) (*renewal, []foundProblem, error) {
	current := s.copies.Load()
	next := &renewal{current: current, zones: maps.Clone(current.zones)}
	changedSets := map[Key][]Key{} // of each zone
	for _, k := range a.changed {
		if k.Kind == KindRRset {
			changedSets[k.zoneKey()] = append(changedSets[k.zoneKey()], k)
		}
	}
	onlySets := map[Key]bool{} // the zones that the batch concerns
	var order []Key
	for _, c := range changes {
		if !kinds[c.Key.Kind].content {
			continue
		}
		k := c.Key.zoneKey()
		only, again := onlySets[k]
		if !again {
			order = append(order, k)
		}
		onlySets[k] = (only || !again) && c.Key.Kind == KindRRset
	}
	var problems []foundProblem
	for _, k := range order {
		before := next.zones[k]
		r, err := a.load(k)
		if err != nil {
			return nil, nil, err
		}
		if !r.exists(k) {
			if before != nil {
				delete(next.zones, k)
				next.changed = true
			}
			continue
		}
		_, voided := a.voided[k]
		z := renewedZone{key: k, before: before, sets: changedSets[k], whole: before == nil || voided}
		var found []dns.Finding
		switch {
		case z.whole:
			if z.after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest}); err == nil {
				var zone *dns.Zone
				if before != nil {
					zone = before.zone
				}
				found = dns.NewProblems(zone, z.after.zone)
			}
		case len(z.sets) == 0 && before.serial == r.newest.Serial():
			z.after, found = before, dns.NewProblems(before.zone, before.zone)
		default:
			z.after, found, err = s.patchZone(a.t, k, before, z.sets, r.newest.Serial())
		}
		if err == nil && !z.whole {
			err = z.renewDNSSEC(a.t, onlySets[k])
		}
		if err != nil {
			return nil, nil, err
		}
		if z.after != before {
			next.renewed = append(next.renewed, z)
		}
		if z.renewHead(r); z.after != before {
			next.zones[k] = z.after
			next.changed = true
		}
		for _, f := range found {
			problems = append(problems, foundProblem{ZoneProblem: ZoneProblem{Zone: k, Problem: f.Problem}, isNew: f.New, created: before == nil})
		}
	}
	if err := s.recordDroppedTTLs(a.t, next); err != nil {
		return nil, nil, err
	}
	return next, problems, nil
}

// renewDNSSEC gives to a zone that was there its state of DNSSEC, which a batch that only has sets of it
// does not change.
func (z *renewedZone) renewDNSSEC(t *txn, onlySets bool) error {
	state := z.before.dnssec
	if !onlySets {
		var err error
		if state, err = loadDNSSEC(t, z.key); err != nil {
			return err
		}
	}
	switch {
	case z.after != z.before:
		z.after.dnssec = state
	case !reflect.DeepEqual(state, z.before.dnssec):
		after := *z.before
		after.dnssec = state
		z.after = &after
	}
	return nil
}

// patchZone makes a zone from the one before, reading only the sets that changed, and the SOA,
// for its serial. It returns also what dns.Zone.Patch says of its problems.
func (s *Store) patchZone(t *txn, zone Key, before *zoneCopy, changed []Key, serial uint32) (*zoneCopy, []dns.Finding, error) {
	soa := RRsetKey(zone.Zone, zone.Zone, dns.TypeSOA)
	soa.View = zone.View
	if !slices.Contains(changed, soa) {
		changed = append(changed[:len(changed):len(changed)], soa)
	}
	sets := make([]dns.RRset, 0, len(changed))
	marked := before.marked
	for _, k := range changed {
		id := SetID{k.Name, k.Type}
		set := dns.RRset{Name: k.Name, Type: k.Type} // it goes away, unless it is there
		var now []markedSet
		err := s.eachRRset(t, k.query(), func(item Item) {
			now = mark(now, item)
			if item.Active {
				set = *item.Value.RRset
			}
		})
		if err != nil {
			return nil, nil, err
		}
		sets = append(sets, set)
		i, found := slices.BinarySearchFunc(marked, id, func(m markedSet, id SetID) int { return m.compare(id) })
		if found || len(now) > 0 {
			rest := marked[i:]
			if found {
				rest = rest[1:]
			}
			marked = slices.Concat(marked[:i], now, rest)
		}
	}
	after := &zoneCopy{serial: serial, marked: marked, edited: before.edited + len(sets)}
	var found []dns.Finding
	after.zone, found = before.zone.Patch(sets)
	// What is changed keeps in memory what it took the place of, until most of the zone is new.
	if size := after.zone.NumSets(); after.edited > size {
		all := make([]dns.RRset, 0, size)
		for name := range after.zone.NumNames() {
			n := after.zone.NameAt(name)
			for i := range n.NumSets() {
				all = append(all, n.Set(i))
			}
		}
		after.zone, _ = dns.NewZone(zone.Zone, all)
		after.edited = 0
	}
	after.served = after.zone
	return after, found, nil
}

// publish puts in place the zones that a confirmed batch left, and then tells who subscribed.
func (s *Store) publish(zones *zoneCopies, changed []Key) {
	old := s.copies.Load()
	s.copies.Store(zones)
	s.observeServed(old, zones)
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	for sub := range s.subscriptions {
		sub.add(changed)
	}
}

// publishAll puts in place the zones after a full snapshot import and marks every subscription as Missed.
func (s *Store) publishAll(zones *zoneCopies) {
	old := s.copies.Load()
	s.copies.Store(zones)
	s.observeServed(old, zones)
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	for sub := range s.subscriptions {
		sub.miss()
	}
}
