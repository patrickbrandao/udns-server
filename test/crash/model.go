package main

import (
	"bytes"
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// fact is a change of an item that no deletion voids.
type fact struct {
	*change
	version store.Version
	missing bool // it has a private part that has not arrived
}

// model is what the database has to have after some steps of the script, worked out without the
// product, from specs/007 and specs/008. It keeps every change of each item that is not void, and
// finds in them, each time that it is asked to, which one counts and which ones are in reserve. The
// product never has all of them at hand: it decides as each batch arrives.
type model struct {
	facts map[key][]fact // oldest first; of a zone or an account, without its deletions
	// Of the zones, accounts, and record groups: the version of the last deletion, or creation after one,
	// and the one of the creation in effect, for the ones that exist.
	floor, created map[key]store.Version
	newest         map[string]store.Version // of the content of each zone
	newestGroup    map[string]store.Version // of the content of each record group
	dropped        map[rowID][]string       // the rows of dropped_rrset and dropped_group_rrset
	last           store.Version            // the newest of all that arrived
	lastOf         map[store.ServerID]store.Version
	made           map[store.ServerID]uint64 // how many batches each server made, with the ones in later
	received       map[store.ServerID]map[uint64]bool
	done           []applied
	later          []*step // batches of other servers that were made and did not arrive yet
	steps          int     // of the script, also the ones that record nothing
	changes        int     // in done
	lastStep       string  // what the last step that ended was
	lastAgain      bool    // it was a batch received again
	// crowded has the items that had more changes for the reserve than its limit.
	crowded map[key]bool
	paths   [pathCount]int // how many times each one was taken
}

// maxReserve is how many changes of an item may be in reserve (specs/007, "Lote").
const maxReserve = 256

// applied is a batch that is in the database, as another server would get it from this one: also of
// an edit, it has the origin, the number, the version and what each change turned out to be.
type applied struct{ *step }

func newModel() *model {
	return &model{facts: map[key][]fact{}, floor: map[key]store.Version{}, created: map[key]store.Version{},
		newest: map[string]store.Version{}, newestGroup: map[string]store.Version{}, dropped: map[rowID][]string{},
		lastOf: map[store.ServerID]store.Version{}, made: map[store.ServerID]uint64{},
		received: map[store.ServerID]map[uint64]bool{}, crowded: map[key]bool{}}
}

func newer(a, b store.Version) store.Version {
	if a.Less(b) {
		return b
	}
	return a
}

// void reports whether what was made under the creations c has no effect any more.
func (m *model) void(k key, c store.Creations) bool {
	return c.Zone.Less(m.floor[k.zone()]) || c.Account.Less(m.floor[k.account()]) || (k.hasGroup() && c.Group.Less(m.floor[k.group()]))
}

// current returns the change that counts for an item: the newest one. It is nil when there is none, and
// it may be a deletion.
func (m *model) current(k key) *fact {
	if facts := m.facts[k]; len(facts) > 0 {
		return &facts[len(facts)-1]
	}
	return nil
}

// reserve returns the changes of an item that lost, and that a deletion that did not arrive yet could
// bring back, because it would void every newer one and not them: the newest ones, when they are more than
// the limit.
func (m *model) reserve(k key) []fact {
	all := m.candidates(k)
	return all[max(0, len(all)-maxReserve):]
}

// displaced returns the ones that the limit leaves out.
func (m *model) displaced(k key) []fact {
	all := m.candidates(k)
	return all[:max(0, len(all)-maxReserve)]
}

func (m *model) candidates(k key) []fact {
	var out []fact
	facts := m.facts[k]
	for i, f := range facts {
		if i < len(facts)-1 && !slices.ContainsFunc(facts[i+1:], func(n fact) bool {
			return !n.Created.Zone.Less(f.Created.Zone) && !n.Created.Account.Less(f.Created.Account) && !n.Created.Group.Less(f.Created.Group)
		}) {
			out = append(out, f)
		}
	}
	return out
}

// reserved returns the zones, accounts, and record groups with changes in reserve, of their own or of what belongs to them. The
// zone of crowd is apart.
func (m *model) reserved() []key {
	found := map[key]bool{}
	for k := range m.facts {
		if k.Zone == crowdSet.Zone || len(m.reserve(k)) == 0 {
			continue
		}
		for _, owner := range []key{k.zone(), k.account(), k.group()} {
			if owner.Zone != "" || owner.Account != "" || owner.ID != "" {
				found[owner] = true
			}
		}
	}
	return slices.SortedFunc(maps.Keys(found), compareKeys)
}

// active reports whether a set is in use (specs/008, "Quem vence"): a CNAME only when it is newer than every other
// set of its name, and the others only when it is not. At the top of a zone (or "@" of a record group) no CNAME is
// valid, so it never is. A deletion counts as in use.
func (m *model) active(k key) bool {
	switch {
	case m.current(k).Op == store.OpDelete:
		return true
	case k.Kind == store.KindGroupRRset && k.Name == "":
		return k.Type != dns.TypeCNAME
	case k.Kind == store.KindRRset && k.Name == k.Zone:
		return k.Type != dns.TypeCNAME
	}
	var cname, others store.Version
	for _, t := range clashTypes {
		other := k
		other.Type = t
		f := m.current(other)
		switch {
		case f == nil || f.Op == store.OpDelete:
		case t == dns.TypeCNAME:
			cname = f.version
		default:
			others = newer(others, f.version)
		}
	}
	return cname.IsZero() || others.IsZero() || (k.Type == dns.TypeCNAME) == others.Less(cname)
}

// leavesLost reports whether the deletion of a zone leaves a set that is not in use now, since it was made under
// a newer creation.
func (m *model) leavesLost(deletion *step) bool {
	for k := range m.facts {
		if k.Kind == store.KindRRset && k.zone() == deletion.Changes[0].Key && k.Name != k.Zone && m.exists(k) && !m.active(k) &&
			!m.current(k).Created.Zone.Less(deletion.Version) {
			return true
		}
	}
	return false
}

// allActive reports whether every set of the name of k is in use.
func (m *model) allActive(k key) bool {
	return !slices.ContainsFunc(clashTypes, func(t dns.Type) bool {
		k.Type = t
		return m.current(k) != nil && !m.active(k)
	})
}

// knew returns what a server that knows all that is here says of an item in a change of it: its value, and
// the last version that says something of it, also when that one deleted it or what it belonged to.
func (m *model) knew(k key) (previous value, version store.Version) {
	version = newer(m.floor[k.zone()], m.floor[k.account()])
	if k.hasGroup() {
		version = newer(version, m.floor[k.group()])
	}
	if k.owner() {
		version = newer(version, m.created[k])
	}
	if f := m.current(k); f != nil {
		version = newer(version, f.version)
		previous = value{TTL: f.Value.TTL, Data: f.Value.Data, Object: f.Value.Object}
	}
	return previous, version
}

// exists reports whether an item exists, and so also what it belongs to.
func (m *model) exists(k key) bool {
	if k.owner() {
		return !m.created[k].IsZero()
	}
	f := m.current(k)
	return f != nil && f.Op != store.OpDelete &&
		(k.Zone == "" || m.exists(k.zone())) && (k.Account == "" || m.exists(k.account())) &&
		(!k.hasGroup() || m.exists(k.group()))
}

// base is the version that an edit of an item says that it read.
func (m *model) base(k key) store.Version {
	if !m.exists(k) {
		return store.Version{}
	}
	return m.current(k).version
}

// restored returns the changes that bring back, in a zone, what the sets that a batch changed had before it or,
// with after, what it wrote: only the ones that make a difference now, in the order of the keys. It is nil also
// for the batches that author.restore leaves out.
func (m *model) restored(zone key, b *step, after bool) (out []change) {
	for i := range b.Changes {
		c := &b.Changes[i]
		if c.Key.Zone != zone.Zone || c.Key.Kind != store.KindRRset && (c.Key.Kind != store.KindZone || c.Op != store.OpDelete) {
			continue
		}
		if !strings.HasPrefix(c.Key.Name, "n") {
			return nil
		}
		want, op := c.Previous, store.OpPut
		if after {
			want = value{TTL: c.Value.TTL, Data: c.Value.Data}
		}
		if want.isZero() {
			op = store.OpDelete
		}
		switch exists := m.exists(c.Key); {
		case !exists && want.isZero():
		case exists && want.TTL == m.current(c.Key).Value.TTL && slices.EqualFunc(want.Data, m.current(c.Key).Value.Data, bytes.Equal):
		default:
			out = append(out, change{Key: c.Key, Op: op, Value: want})
		}
	}
	slices.SortFunc(out, func(a, b change) int { return compareKeys(a.Key, b.Key) })
	return out
}

// keys returns the items that exist and that keep accepts, in an order that does not change between runs.
func (m *model) keys(keep func(key) bool) []key {
	var out []key
	for k := range m.facts {
		if keep(k) && m.exists(k) {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, compareKeys)
	return out
}

func compareKeys(a, b key) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Type, b.Type), cmp.Compare(a.Account, b.Account), cmp.Compare(a.ID, b.ID))
}

// waiting returns the batches with a private part that has not arrived and that is still of use, the
// oldest first.
func (m *model) waiting() []store.Version {
	found := map[store.Version]bool{}
	for k := range m.facts {
		for _, f := range append(m.reserve(k), *m.current(k)) {
			if f.missing {
				found[f.version] = true
			}
		}
	}
	return slices.SortedFunc(maps.Keys(found), compareVersions)
}

func compareVersions(a, b store.Version) int { return cmp.Compare(a.String(), b.String()) }

// brings returns the first change of a batch received again that has a private part that is being
// waited for, or nil: then the batch changes nothing.
func (m *model) brings(s *step) *change {
	for i := range s.Changes {
		c := &s.Changes[i]
		if c.Value.Private == nil || c.Omitted || len(m.facts[c.Key]) == 0 {
			continue
		}
		for _, f := range append(m.reserve(c.Key), *m.current(c.Key)) {
			if f.version == s.Version && f.missing {
				return c
			}
		}
	}
	return nil
}

// summary returns up to which batch of a server all of them arrived, and the last one that did.
func (m *model) summary(origin store.ServerID) (have, highest uint64) {
	for m.received[origin][have+1] {
		have++
	}
	for seq := range m.received[origin] {
		highest = max(highest, seq)
	}
	return have, highest
}

// apply counts a step as done. version is the one that it got, and local the identity of the server
// under test.
func (m *model) apply(s *step, version store.Version, local store.ServerID) {
	if !s.extra {
		m.steps++
	}
	m.lastStep, m.lastAgain = s.what(), s.Again
	switch {
	case s.Refused != "":
		m.paths[refusals[s.Refused]]++
		return
	case s.Again:
		m.paths[receivedAgain]++
		if m.brings(s) != nil {
			m.paths[broughtPrivate]++
		}
		for _, c := range s.Changes {
			for i, f := range m.facts[c.Key] {
				if f.version == s.Version && c.Value.Private != nil && !c.Omitted {
					m.facts[c.Key][i].missing = false
				}
			}
		}
		return
	case s.Origin == 0:
		if s.Restore != nil {
			m.paths[restored]++
		}
		s = m.resolve(s, version, local)
	}
	if _, highest := m.summary(s.Origin); s.Seq < highest && s.Origin != crowdServer {
		m.paths[outOfOrder]++
	}
	// What the zones and the accounts become says which of the other changes are void.
	for _, owners := range []bool{true, false} {
		for i := range s.Changes {
			c := &s.Changes[i]
			if c.Key.owner() != owners {
				continue
			}
			if owners && (c.Op == store.OpDelete || c.Op == store.OpRecreate) && m.floor[c.Key].Less(version) {
				m.raise(c.Key, version)
			}
			if (!owners || c.Op != store.OpDelete) && !m.void(c.Key, c.Created) {
				if c.Op == store.OpCreate || c.Op == store.OpRecreate {
					m.created[c.Key] = newer(m.created[c.Key], version)
				}
				facts := m.facts[c.Key]
				facts = append(facts, fact{change: c, version: version, missing: c.Omitted})
				slices.SortFunc(facts, func(a, b fact) int { return compareVersions(a.version, b.version) })
				m.facts[c.Key] = facts
				if len(m.displaced(c.Key)) > 0 {
					m.crowded[c.Key] = true
					m.paths[crowding]++
				}
			}
			switch c.Key.Kind {
			case store.KindZone, store.KindRRset, store.KindDNSSECKey: // the serial counts also what lost
				m.newest[c.Key.Zone] = newer(m.newest[c.Key.Zone], version)
			case store.KindRecordGroup, store.KindGroupRRset:
				m.newestGroup[c.Key.ID] = newer(m.newestGroup[c.Key.ID], version)
			}
		}
	}
	m.last = newer(m.last, version)
	for _, b := range append([]*step{s}, s.later...) {
		m.made[b.Origin] = max(m.made[b.Origin], b.Seq)
		m.lastOf[b.Origin] = newer(m.lastOf[b.Origin], b.Version)
	}
	m.later = append(slices.DeleteFunc(m.later, func(b *step) bool { return b == s }), s.later...)
	if m.received[s.Origin] == nil {
		m.received[s.Origin] = map[uint64]bool{}
	}
	m.received[s.Origin][s.Seq] = true
	m.changes += len(s.Changes)
	m.done = append(m.done, applied{s})
}

// resolve returns the batch that an edit has to become.
func (m *model) resolve(s *step, version store.Version, local store.ServerID) *step {
	b := *s
	b.Origin, b.Seq, b.Version = local, m.made[local]+1, version
	if m.last.Time < version.Time { // the version has the clock of the server, and not the last one seen
		b.Time = version.Time
	}
	b.Changes = slices.Clone(s.Changes)
	creation := func(has bool, owner key) store.Version {
		switch {
		case !has:
			return store.Version{}
		case m.exists(owner):
			return m.created[owner]
		}
		return version // the batch creates it
	}
	for i := range b.Changes {
		c := &b.Changes[i]
		c.Created = store.Creations{
			Zone:    creation(c.Key.Zone != "", c.Key.zone()),
			Account: creation(c.Key.Account != "", c.Key.account()),
			Group:   creation(c.Key.hasGroup(), c.Key.group()),
		}
		switch {
		case c.Op == store.OpDelete:
		case !c.Key.owner(), m.exists(c.Key):
			c.Op = store.OpPut
		case m.floor[c.Key].IsZero():
			c.Op = store.OpCreate
		default:
			c.Op = store.OpRecreate
		}
		if c.Previous, c.PreviousVersion = m.knew(c.Key); c.Op == store.OpDelete {
			switch c.Key.Kind {
			case store.KindZone:
				c.Seen = m.newest[c.Key.Zone]
			case store.KindRecordGroup:
				c.Seen = m.newestGroup[c.Key.ID]
			}
		}
		if c.Op == store.OpPut && c.Value.Private == nil && m.exists(c.Key) {
			c.Value.Private = m.current(c.Key).Value.Private // it stays
		}
	}
	return &b
}

// raise voids what was made under a creation of a zone, an account, or a record group older than
// the version, which is the one of its deletion or of its new creation.
func (m *model) raise(owner key, version store.Version) {
	links, reserved, room := false, false, false // what goes away
	for k := range m.facts {
		if k.zone() != owner && k.account() != owner && (!k.hasGroup() || k.group() != owner) {
			continue
		}
		links = links || (k.Kind == store.KindTSIGKey || k.Kind == store.KindPermission) && m.exists(k)
		gone := func(f fact) bool {
			return k.zone() == owner && f.Created.Zone.Less(version) ||
				k.account() == owner && f.Created.Account.Less(version) ||
				k.hasGroup() && k.group() == owner && f.Created.Group.Less(version)
		}
		if slices.ContainsFunc(m.reserve(k), gone) {
			reserved, room = true, room || len(m.displaced(k)) > 0
		}
	}
	for _, p := range []struct {
		taken         bool
		zone, account path
	}{{links, zoneWithLinks, accountWithLinks}, {reserved && owner.Zone != crowdSet.Zone, zoneReserve, accountReserve}, {room, refilling, refilling}} {
		switch {
		case !p.taken:
		case owner.Kind == store.KindZone:
			m.paths[p.zone]++
		case owner.Kind == store.KindAccount:
			m.paths[p.account]++
		case p.zone == refilling:
			m.paths[refilling]++
		}
	}

	lost := m.keys(func(k key) bool { return k.Kind == store.KindRRset && k.zone() == owner && !m.active(k) })
	m.floor[owner] = version
	if m.created[owner].Less(version) {
		delete(m.created, owner)
	}
	for k, facts := range m.facts {
		if k.zone() != owner && k.account() != owner && (!k.hasGroup() || k.group() != owner) {
			continue
		}
		// The history keeps the sets that the deletion took away. One newer than the deletion was
		// never in the zone or group.
		switch k.Kind {
		case store.KindRRset:
			for _, f := range append(m.reserve(k), *m.current(k)) {
				if m.void(k, f.Created) && f.version.Less(version) && f.Op != store.OpDelete {
					m.dropped[rowID{"dropped_rrset", k, f.version.String()}] = []string{f.Value.stored(), f.Created.Zone.String(), version.String()}
				}
			}
		case store.KindGroupRRset:
			for _, f := range append(m.reserve(k), *m.current(k)) {
				if m.void(k, f.Created) && f.version.Less(version) && f.Op != store.OpDelete {
					m.dropped[rowID{"dropped_group_rrset", k, f.version.String()}] = []string{f.Value.stored(), f.Created.Group.String(), version.String()}
				}
			}
		}
		if facts = slices.DeleteFunc(facts, func(f fact) bool { return m.void(k, f.Created) }); len(facts) > 0 {
			m.facts[k] = facts
		} else {
			delete(m.facts, k)
		}
	}
	if slices.ContainsFunc(lost, func(k key) bool { return m.current(k) != nil && m.active(k) }) {
		m.paths[zoneRevived]++
	}
}

// passed returns once the clock is past every version that was made, if it is about to be. Otherwise
// it would depend on the machine whether an edit is newer than a batch that did not arrive yet.
func (m *model) passed() {
	newest := m.last
	for _, v := range m.lastOf {
		newest = newer(newest, v)
	}
	if left := time.Until(time.UnixMilli(int64(newest.Time) + 1)); left < time.Second { //nolint:gosec // G115: milliseconds of this century
		time.Sleep(left)
	}
}
