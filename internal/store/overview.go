package store

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"iter"
	"slices"
	"sort"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// What the lists of zones and of records show. Which zones and sets there are comes from the zones in memory, so
// that a list of a large zone does not read all of it from the database for each page.

// SetID tells a set of records from the others of its zone.
type SetID struct {
	Name dns.Name // in lower case
	Type dns.Type
}

// compare orders the sets of a zone as Query does.
func (a SetID) compare(b SetID) int {
	return cmp.Or(a.Name.Compare(b.Name), cmp.Compare(a.Type, b.Type))
}

// markedSet is a set of which the copy of its zone has to know more than its records: one that is not in the answers,
// or that is for an ACME challenge.
type markedSet struct {
	SetID
	active  bool
	version Version
}

// mark adds a set to the list, if it is one to have there. Nothing of its value is kept.
func mark(marked []markedSet, item Item) []markedSet {
	id := SetID{item.Key.Name, item.Key.Type}
	if item.Active && !id.IsChallenge() {
		return marked
	}
	return append(marked, markedSet{id, item.Active, item.Version})
}

// IsChallenge reports whether the set is of the TXT records of an ACME challenge (specs/013).
func (a SetID) IsChallenge() bool {
	const label = "\x0f_acme-challenge" // with its length, as in a message
	return a.Type == dns.TypeTXT && bytes.HasPrefix(a.Name.Lower().AppendWire(nil), []byte(label))
}

// zoneHead is what the item of a zone has besides its value.
type zoneHead struct{ version, newest, floor Version }

func loadHead(t *txn, zone Key) (h zoneHead, err error) {
	_, err = t.get("SELECT version, newest, floor FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ?",
		zone.itemArgs(), &h.version, &h.newest, &h.floor)
	return h, err
}

// renewHead gives to a zone the versions that the batch left in its item.
func (z *renewedZone) renewHead(r *row) {
	head := zoneHead{r.version, r.newest, r.floor}
	if z.after == z.before {
		if z.before.head == head {
			return
		}
		after := *z.before
		z.after = &after
	}
	z.after.head = head
}

// ZoneInfo is a zone as the answers have it. It never changes.
type ZoneInfo struct {
	Zone dns.Name
	// Version and Newest are the ones of Item.
	Version, Newest Version
	// Floor is the version of the last deletion of the zone, or of the creation after it; zero if it was never
	// deleted. What was made before it, or later on a creation before it, was of another zone with the same name: see
	// Change.Created.
	Floor Version
	// Sets is how many sets of records the zone has, and Inactive how many of them are not in the answers.
	Sets, Inactive int
	DNSSEC         DNSSECState

	copy *zoneCopy
}

func (c *zoneCopy) info(zone dns.Name) ZoneInfo {
	i := ZoneInfo{Zone: zone, Version: c.head.version, Newest: c.head.newest, Floor: c.head.floor, DNSSEC: c.dnssec.State, copy: c}
	for j := range c.marked {
		if !c.marked[j].active {
			i.Inactive++
		}
	}
	i.Sets = c.zone.NumSets() + i.Inactive
	return i
}

// ZoneInfo returns a zone, and whether it exists. It does not read the database.
func (s *Store) ZoneInfo(zone Key) (ZoneInfo, bool) {
	c := s.copies.Load().zones[zone.normalized()]
	if c == nil {
		return ZoneInfo{}, false
	}
	return c.info(zone.Zone.Lower()), true
}

// ZoneInfos returns the zones of the default view, in the canonical order of their names. It does not read the
// database.
func (s *Store) ZoneInfos() []ZoneInfo {
	var out []ZoneInfo
	for k, c := range s.copies.Load().zones {
		if k.View == "" {
			out = append(out, c.info(k.Zone))
		}
	}
	slices.SortFunc(out, func(a, b ZoneInfo) int { return a.Zone.Compare(b.Zone) })
	return out
}

// Challenges goes through the names that have TXT records of an ACME challenge, in order, with the version of each
// set.
func (i *ZoneInfo) Challenges() iter.Seq2[dns.Name, Version] {
	return func(yield func(dns.Name, Version) bool) {
		for _, m := range i.copy.marked {
			if m.IsChallenge() && !yield(m.Name, m.version) {
				return
			}
		}
	}
}

// SetsAfter goes through the sets of the zone that come after one, which does not have to exist, and says whether each
// one is in the answers. The zero value comes before all of them.
func (i *ZoneInfo) SetsAfter(after SetID) iter.Seq2[SetID, bool] {
	zone, marked := i.copy.zone, i.copy.marked
	return func(yield func(SetID, bool) bool) {
		m, found := slices.BinarySearchFunc(marked, after, func(m markedSet, id SetID) int { return m.compare(id) })
		if found {
			m++
		}
		// inactive goes through the ones that are not in the zone, up to a set of it.
		inactive := func(until *SetID) bool {
			for ; m < len(marked) && (until == nil || marked[m].compare(*until) < 0); m++ {
				if !marked[m].active && !yield(marked[m].SetID, false) {
					return false
				}
			}
			return true
		}
		names := zone.NumNames()
		for n := sort.Search(names, func(n int) bool { return zone.NameAt(n).Name.Compare(after.Name) >= 0 }); n < names; n++ {
			name := zone.NameAt(n)
			for j := range name.NumSets() {
				set := name.Set(j)
				id := SetID{set.Name.Lower(), set.Type}
				if id.compare(after) <= 0 {
					continue
				}
				if !inactive(&id) || !yield(id, true) {
					return
				}
			}
		}
		inactive(nil)
	}
}

// SetDetails is a set of records with what is around it.
type SetDetails struct {
	Item
	// Author made the last change of the set. It is empty when that batch is no longer in the history.
	Author string
	// Superseded: the set lost to others of its name (D-0017), which are SupersededBy. One that is not active without
	// this has Value.Rejected.
	Superseded   bool
	SupersededBy []dns.Type
	// Supersedes are the types of the sets of the name that would be active again without this one.
	Supersedes []dns.Type
}

// maxOthers is how many sets that nobody asked for are read before looking for the next one by its key, which takes as
// long as reading some of them.
const maxOthers = 8

// errEnough ends the reading of rows before their end.
var errEnough = errors.New("no more rows are needed")

// SetDetails reads sets of a zone, given in order, all from the same state of the database. The ones that do not exist
// are left out. It ends with the one that takes the values past size bytes, and read says how many of the sets it
// looked for.
func (s *Store) SetDetails(ctx context.Context, zone Key, sets []SetID, size int) (out []SetDetails, read int, err error) {
	zone = zone.normalized()
	disputed := map[dns.Name]struct{}{} // the names with sets that lost to others
	if c := s.copies.Load().zones[zone]; c != nil {
		for _, m := range c.marked {
			if !m.active {
				disputed[m.Name] = struct{}{}
			}
		}
	}
	err = s.view(ctx, func(t *txn) error {
		var newest Version
		exists, err := t.get("SELECT newest FROM item WHERE kind = ? AND zone = ? AND view = ? AND account = ? AND id = ? AND created <> zeroblob(16)",
			zone.itemArgs(), &newest)
		if err != nil || !exists {
			read = len(sets)
			return err
		}
		others := 0 // since the last one asked for
		row := func(scan func(...any) error) error {
			d := SetDetails{Item: Item{Key: Key{Kind: KindRRset, Zone: zone.Zone, View: zone.View}}}
			var value, author []byte
			if err := scan(nameColumn{&d.Key.Name}, &d.Key.Type, &d.Version, &value, &d.Active, &author); err != nil {
				return t.fail(err)
			}
			id := SetID{d.Key.Name, d.Key.Type}
			for read < len(sets) && sets[read].compare(id) < 0 {
				read++ // it does not exist
			}
			switch {
			case read == len(sets) || size < 0:
				return errEnough
			case sets[read].compare(id) > 0:
				if others++; others > maxOthers {
					return errEnough
				}
				return nil
			}
			read, others, size = read+1, 0, size-len(value)
			var err error
			if d.Value, err = s.decode(d.Key, value); err != nil {
				return err
			}
			if d.Key.Type == dns.TypeSOA {
				d.Value = s.withSerial(d.Key, d.Value, newest.Serial())
			}
			d.Author = string(author)
			out = append(out, d)
			return nil
		}
		for read < len(sets) && size >= 0 {
			others = 0
			from := Key{Zone: zone.Zone, View: zone.View, Name: sets[read].Name.Lower(), Type: sets[read].Type}
			err := t.each("SELECT r.name, r.type, r.version, r.value, r.active, b.author FROM rrset AS r LEFT JOIN batch AS b ON b.version = r.version "+
				"WHERE r.zone = ? AND r.view = ? AND (r.name, r.type) >= (?, ?) AND r.value IS NOT NULL ORDER BY r.name, r.type", from.rrsetArgs(), row)
			if err == nil {
				read = len(sets) // there are no more
			} else if !errors.Is(err, errEnough) {
				return err
			}
		}
		a := s.newApplier(t, Version{})
		for i := range out {
			d := &out[i]
			if _, ok := disputed[d.Key.Name]; ok || !d.Active { // nearly no name of a zone is
				states, err := a.setsOf(d.Key)
				if err != nil {
					return err
				}
				d.SupersededBy, d.Supersedes = around(d.Key, d.Active, states)
			}
			d.Superseded = !d.Active
			d.Active = d.Active && d.Value.Rejected == nil
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, read, nil
}

// around returns the sets of a name that took the place of one, and the ones that it keeps out.
func around(k Key, active bool, states []setState) (by, over []dns.Type) {
	others := slices.DeleteFunc(slices.Clone(states), func(set setState) bool { return set.key == k })
	cname, rest := newestOf(others)
	for _, set := range others {
		switch {
		case !active && set.active:
			by = append(by, set.key.Type)
		case active && !set.active && wins(set.key, cname, rest):
			over = append(over, set.key.Type)
		}
	}
	return by, over
}

// size returns how many bytes the value has, with some more for each record.
func (v Value) size() (n int) {
	if v.Raw == nil {
		return len(v.Data)
	}
	for _, d := range v.Raw.Data {
		n += 16 + len(d)
	}
	return n
}
