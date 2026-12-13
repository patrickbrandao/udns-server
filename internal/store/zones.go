package store

import (
	"context"
	"fmt"
	"maps"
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
	zone *dns.Zone
	// sets are the ones that the zone was made from, in any order, to make the next one.
	sets     []dns.RRset
	problems []dns.Problem
	serial   uint32
}

// ZoneProblem is something wrong with a zone, or a warning about it.
type ZoneProblem struct {
	Zone Key
	dns.Problem
}

func (p *ZoneProblem) Error() string { return p.Zone.String() + ": " + p.Problem.Error() }

// Zones returns the zones of the default view, to answer queries from. They never change, and
// the next call may return others: an answer must come from what a single call returned, and so
// has each batch whole or not at all. It never waits, nor reads the database. Once Commit or
// Apply returned, the batch is in the zones of every later call. The zones are there until the
// end of the process, also after Close and when the database fails.
//
// The zones have what the database has. While a server makes its first copy of the ones of its
// group (specs/008), that is only a part, which is not to be answered from: whoever makes the
// copy has to see to that.
func (s *Store) Zones() *dns.Zones { return s.copies.Load().served }

// Problems returns all that is wrong with a zone, with the warnings, or nil if the zone does not
// exist. A zone may have problems that Commit refuses: see there.
func (s *Store) Problems(zone Key) []dns.Problem {
	if c := s.copies.Load().zones[zone.normalized()]; c != nil {
		return slices.Clone(c.problems)
	}
	return nil
}

func newZoneCopies(zones map[Key]*zoneCopy) *zoneCopies {
	var served []*dns.Zone
	for k, c := range zones {
		if k.View == "" {
			served = append(served, c.zone)
		}
	}
	return &zoneCopies{zones: zones, served: dns.NewZones(served)}
}

func newZoneCopy(name dns.Name, sets []dns.RRset, serial uint32) *zoneCopy {
	c := &zoneCopy{sets: sets, serial: serial}
	c.zone, c.problems = dns.NewZone(name, sets)
	return c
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
		return err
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
	err = s.eachRRset(t, zone.Key.setsQuery(), func(item Item) {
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
	return newZoneCopy(zone.Key.Zone, sets, zone.Newest.Serial()), rejected, nil
}

func (s *Store) warnRejected(k Key, zone *zoneCopy, rejected []Item) {
	if len(rejected) == 0 {
		return
	}
	first := rejected[0]
	text := fmt.Sprintf("%s: not used, because this version of the program does not accept them: %d sets of records "+
		"made by a server of another version. The first one is %s %s: %v", k, len(rejected), first.Key.Name, first.Key.Type,
		first.Value.Rejected)
	for _, p := range zone.problems {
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

// renew returns the zones as they are after the batch that a has settled, and what is wrong with
// the ones that it changed.
func (s *Store) renew(a *applier, changes []preparedChange) (*zoneCopies, []foundProblem, error) {
	current := s.copies.Load()
	next := maps.Clone(current.zones)
	changedSets := map[Key][]Key{} // of each zone
	for _, k := range a.changed {
		if k.Kind == KindRRset {
			changedSets[k.zoneKey()] = append(changedSets[k.zoneKey()], k)
		}
	}
	var problems []foundProblem
	done := map[Key]struct{}{}
	changed := false
	for _, c := range changes {
		k := c.Key.zoneKey()
		if _, again := done[k]; again || !kinds[c.Key.Kind].content {
			continue
		}
		done[k] = struct{}{}
		before, r := next[k], a.owners[k]
		var after *zoneCopy
		var err error
		switch _, voided := a.voided[k]; {
		case !r.exists(k):
			if before != nil {
				delete(next, k)
				changed = true
			}
			continue
		case before == nil || voided:
			after, _, err = s.loadZone(a.t, Item{Key: k, Newest: r.newest})
		case len(changedSets[k]) == 0 && before.serial == r.newest.Serial():
			after = before
		default:
			after, err = s.patchZone(a.t, k, before, changedSets[k], r.newest.Serial())
		}
		if err != nil {
			return nil, nil, err
		}
		next[k] = after
		changed = changed || after != before
		problems = append(problems, compare(k, before, after)...)
	}
	if !changed {
		return current, problems, nil
	}
	return newZoneCopies(next), problems, nil
}

// patchZone makes a zone from the one before, reading only the sets that changed, and the SOA,
// for its serial.
func (s *Store) patchZone(t *txn, zone Key, before *zoneCopy, changed []Key, serial uint32) (*zoneCopy, error) {
	type set struct {
		name dns.Name
		t    dns.Type
	}
	soa := RRsetKey(zone.Zone, zone.Zone, dns.TypeSOA)
	soa.View = zone.View
	read := map[set]Key{{soa.Name, soa.Type}: soa}
	for _, k := range changed {
		read[set{k.Name, k.Type}] = k
	}
	sets := make([]dns.RRset, 0, len(before.sets)+len(read))
	for i := range before.sets {
		if _, ok := read[set{before.sets[i].Name, before.sets[i].Type}]; !ok {
			sets = append(sets, before.sets[i])
		}
	}
	for _, k := range read {
		err := s.eachRRset(t, k.query(), func(item Item) {
			if item.Active {
				sets = append(sets, *item.Value.RRset)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return newZoneCopy(zone.Zone, sets, serial), nil
}

// compare returns the problems of a zone, and which ones it did not have before.
func compare(zone Key, before, after *zoneCopy) []foundProblem {
	if len(after.problems) == 0 {
		return nil
	}
	type problem struct {
		name, target dns.Name
		t            dns.Type
		field        string
		err          error
	}
	id := func(p *dns.Problem) problem {
		return problem{p.Name.Lower(), p.Target.Lower(), p.Type, p.Field, p.Err}
	}
	known := map[problem]struct{}{}
	if before != nil {
		for i := range before.problems {
			known[id(&before.problems[i])] = struct{}{}
		}
	}
	out := make([]foundProblem, len(after.problems))
	for i, p := range after.problems {
		_, old := known[id(&p)]
		out[i] = foundProblem{ZoneProblem: ZoneProblem{Zone: zone, Problem: p}, isNew: !old, created: before == nil}
	}
	return out
}

// publish puts in place the zones that a confirmed batch left, and then tells who subscribed.
func (s *Store) publish(zones *zoneCopies, changed []Key) {
	s.copies.Store(zones)
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	for sub := range s.subscriptions {
		sub.add(changed)
	}
}
