package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The names that the script uses. Nothing else is ever in the database, so memoryMatches can ask
// for all of them.
const (
	zoneCount    = 5
	namesPerZone = 160
	accountCount = 3
	bigSet       = 1400 // bytes of data of a set in a big step
)

var setTypes = []dns.Type{dns.TypeA, dns.TypeTXT, dns.TypeAAAA}

// The other servers whose batches arrive. What ahead sends is newer than all that was seen, and moves
// the last version seen; what behind sends is only newer than the creation of the zones, and so loses
// to every later change. The other two take part in author.twins.
const (
	ahead  store.ServerID = 0xa0a0a0a0a0a0a0a0
	behind store.ServerID = 0xb0b0b0b0b0b0b0b0
	apart  store.ServerID = 0xc0c0c0c0c0c0c0c0
	gone   store.ServerID = 0xd0d0d0d0d0d0d0d0
)

// key is a store.Key that JSON can carry.
type key struct {
	Kind       store.Kind
	Zone, Name string `json:",omitempty"`
	Type       dns.Type
	Account    string `json:",omitempty"`
	ID         string `json:",omitempty"`
}

func zoneKey(i int) key { return key{Kind: store.KindZone, Zone: fmt.Sprintf("z%d.test.", i)} }

func accountKey(i int) key { return key{Kind: store.KindAccount, Account: fmt.Sprintf("user%d", i)} }

func (k key) set(name string, t dns.Type) key {
	return key{Kind: store.KindRRset, Zone: k.Zone, Name: name + k.Zone, Type: t}
}

// owner reports whether other items belong to this one.
func (k key) owner() bool { return k.Kind == store.KindZone || k.Kind == store.KindAccount }

// zone and account return the keys of what the item belongs to, or is; see the fields for which of
// the two it has.
func (k key) zone() key { return key{Kind: store.KindZone, Zone: k.Zone} }

func (k key) account() key { return key{Kind: store.KindAccount, Account: k.Account} }

func (k key) String() string {
	if k.Kind == store.KindRRset {
		return fmt.Sprintf("%s %s of zone %s", k.Name, k.Type, k.Zone)
	}
	return strings.Join(strings.Fields(strings.Join([]string{string(k.Kind), k.Zone, k.Account, k.ID}, " ")), " ")
}

func (k key) store() store.Key {
	return store.Key{Kind: k.Kind, Zone: mustName(k.Zone), Name: mustName(k.Name), Type: k.Type, Account: k.Account, ID: k.ID}
}

// mustName reads a name of the script; the empty text is the root, as in store.Key.
func mustName(text string) dns.Name {
	if text == "" {
		return dns.Name{}
	}
	name, err := dns.ParseName(text)
	if err != nil {
		panic(err)
	}
	return name
}

func keyOf(k store.Key) key {
	out := key{Kind: k.Kind, Type: k.Type, Account: k.Account, ID: k.ID}
	if !k.Zone.IsRoot() {
		out.Zone = k.Zone.String()
	}
	if !k.Name.IsRoot() {
		out.Name = k.Name.String()
	}
	return out
}

// value is the content of an item: TTL and Data for a set, Object (JSON) for the other kinds.
type value struct {
	TTL     uint32   `json:",omitempty"`
	Data    [][]byte `json:",omitempty"`
	Object  string   `json:",omitempty"`
	Private []byte   `json:",omitempty"`
}

// change is what a step does to an item.
type change struct {
	Key   key
	Op    store.Op // of an edit, only whether it is OpDelete counts: see model.resolve
	Value value
	// Omitted: the server that sends the batch does not have the private part, and says so.
	Omitted bool `json:",omitempty"`
	// Base is for the edits, and Created for the batches of the other servers.
	Base    store.Version
	Created store.Creations
}

func (c *change) value() store.Value {
	switch {
	case c.Op == store.OpDelete:
		return store.Value{}
	case c.Key.Kind == store.KindRRset:
		return store.Value{Raw: &store.RawRRset{TTL: c.Value.TTL, Data: c.Value.Data}}
	default:
		return store.Value{Data: []byte(c.Value.Object)}
	}
}

// step is what the script asks for: an edit made in this server, or, when Origin is not zero, a batch
// received from another one.
type step struct {
	Author  string // no other batch of the script has it
	Origin  store.ServerID
	Seq     uint64
	Version store.Version
	Changes []change
	// Again: the batch is in the database already. It may only bring private parts that are missing.
	Again bool `json:",omitempty"`
	// Refused, when not empty, is in the error of the edit, which has to be refused.
	Refused string `json:",omitempty"`

	// later has the batches that other servers made together with this one, and that arrive after it.
	later []*step
	// extra: it is not of the script, and the next step is the same as without it.
	extra bool
}

// what says, for the messages, which step it is.
func (s *step) what() string {
	switch {
	case s.Again:
		return fmt.Sprintf("batch %d of server %s (%s), received again", s.Seq, s.Origin, s.Author)
	case s.Refused != "":
		return s.Author + ", an edit to refuse"
	}
	return s.Author
}

// again returns a batch as another server sends it after it was recorded.
func (s *step) again() *step {
	b := *s
	b.Again, b.later, b.Changes = true, nil, slices.Clone(s.Changes)
	return &b
}

func (s *step) edit() store.Edit {
	e := store.Edit{Author: s.Author, Source: store.SourceAPI}
	for i := range s.Changes {
		c := &s.Changes[i]
		e.Items = append(e.Items, store.EditItem{Key: c.Key.store(), Base: c.Base, Value: c.value(), Private: c.Value.Private})
	}
	return e
}

func (s *step) batch() store.Batch {
	b := store.Batch{BatchInfo: store.BatchInfo{Origin: s.Origin, Seq: s.Seq, Version: s.Version, Author: s.Author,
		Source: store.SourceWeb, Time: time.UnixMilli(int64(s.Version.Time)).UTC()}} //nolint:gosec // G115: milliseconds of this century
	for i := range s.Changes {
		c := &s.Changes[i]
		change := store.Change{Key: c.Key.store(), Op: c.Op, Value: c.value(), Created: c.Created, Private: c.Value.Private}
		if c.Omitted {
			change.Private, change.PrivateOmitted = nil, true
		}
		b.Changes = append(b.Changes, change)
	}
	return b
}

// author makes the next step of the script. What it draws depends only on the seed, on the number
// of the life and on the steps before, never on where the process was killed: after an
// interruption that lost a step, the same one is made again, with the same content.
type author struct {
	*rand.Rand
	m    *model
	life int
	made []*step // now, by other servers
	// Of the step in progress.
	s  *step
	in map[key]bool
}

func nextStep(seed uint64, life int, m *model) *step {
	source := rand.NewPCG(seed, uint64(life)<<32|uint64(m.steps)) //nolint:gosec // G115: small and positive
	a := &author{Rand: rand.New(source), m: m, life: life}        //nolint:gosec // G404: the test needs numbers that repeat
	return a.next()
}

func (a *author) next() *step {
	if len(a.m.later) > 0 && a.IntN(2) == 0 {
		// The deletion of author.twins takes longer: until it comes, there are changes in reserve.
		if s := pick(a, a.m.later); s.Origin != gone || a.IntN(3) == 0 {
			return s
		}
	}
	zones := a.m.keys(func(k key) bool { return k.Kind == store.KindZone })
	kind := a.IntN(28)
	switch {
	case len(zones) == 0:
		return a.batch(0, nil, a.createZone)
	case kind < 3 && len(zones) < zoneCount:
		return a.batch(a.origin(kind == 2), nil, a.createZone)
	case kind < 5 && len(zones) > 2:
		return a.batch(a.origin(kind == 4), nil, func() { a.put(pick(a, zones), store.OpDelete, value{}) })
	case kind < 8:
		return a.batch(a.origin(a.IntN(2) == 0), nil, a.accounts)
	case kind < 10:
		return a.batch(behind, nil, func() { a.old(zones) })
	case kind < 15: // enough for the write-ahead log to fill up and go to the database now and then
		zone := pick(a, zones)
		return a.batch(a.origin(kind == 14), nil, func() { a.big(zone) })
	case kind < 19:
		return a.batch(a.origin(kind == 18), nil, func() { a.small(zones) })
	case kind < 22:
		return a.twins()
	case kind < 23:
		return a.swapped(zones)
	case kind < 26 && len(a.m.done) > 0:
		return a.again()
	default:
		return a.refused(zones)
	}
}

// origin returns the server that makes a batch: this one, or ahead.
func (a *author) origin(remote bool) store.ServerID {
	if remote {
		return ahead
	}
	return 0
}

// batch makes a batch of a server, with the changes that write puts in it. known has the creations that
// the server knows instead of the ones that count here.
func (a *author) batch(origin store.ServerID, known map[key]store.Version, write func()) *step {
	s := &step{Author: fmt.Sprintf("life %d step %d", a.life, a.m.steps), Origin: origin}
	if len(a.made) > 0 {
		s.Author += fmt.Sprintf(" batch %d", len(a.made)+1)
	}
	if origin != 0 {
		s.Seq, s.Version = a.m.made[origin]+1, a.version(origin)
		for _, b := range a.made {
			if b.Origin == origin {
				s.Seq++
			}
		}
	}
	a.s, a.in = s, map[key]bool{}
	write()
	if origin == 0 {
		return s
	}
	for i := range s.Changes {
		c := &s.Changes[i]
		c.Created = a.creations(c.Key, known)
		c.Omitted = c.Value.Private != nil && a.IntN(3) == 0
	}
	a.made = append(a.made, s)
	return s
}

// version returns the one of a new batch of another server.
func (a *author) version(origin store.ServerID) store.Version {
	if origin == behind {
		v := a.m.lastOf[behind]
		for _, created := range a.m.created {
			v = newer(v, created)
		}
		v.Server = behind
		v.Counter++
		return v
	}
	v := a.m.last // newer than everything, also than what did not arrive yet
	for _, last := range a.m.lastOf {
		v = newer(v, last)
	}
	for _, b := range a.made {
		v = newer(v, b.Version)
	}
	v = store.Version{Time: v.Time + 1, Server: origin}
	if a.life%2 == 0 { // in the other lives, the clock of this server stays ahead of the versions
		// So far that no life lasts as long: which one of two versions is the newer depends only on the seed.
		v.Time += 60_000 + a.Uint64N(5000)
	}
	return v
}

func pick[T any](a *author, from []T) T { return from[a.IntN(len(from))] }

// creations returns the ones under which a change of a batch of another server is made.
func (a *author) creations(k key, known map[key]store.Version) (c store.Creations) {
	created := func(owner key) store.Version {
		for _, other := range a.s.Changes {
			if other.Key == owner && (other.Op == store.OpCreate || other.Op == store.OpRecreate) {
				return a.s.Version
			}
		}
		if v, ok := known[owner]; ok {
			return v
		}
		return a.m.created[owner]
	}
	if k.Zone != "" {
		c.Zone = created(k.zone())
	}
	if k.Account != "" {
		c.Account = created(k.account())
	}
	return c
}

// creation returns the operation that creates a zone or an account, by a server that knows what this
// one does.
func (a *author) creation(owner key) store.Op {
	if a.m.floor[owner].IsZero() {
		return store.OpCreate
	}
	return store.OpRecreate
}

// put adds a change, unless the step has the item already.
func (a *author) put(k key, op store.Op, v value) {
	if a.in[k] {
		return
	}
	a.in[k] = true
	a.s.Changes = append(a.s.Changes, change{Key: k, Op: op, Value: v, Base: a.m.base(k)})
}

// set puts a set of records, or now and then deletes it if it is there.
func (a *author) set(zone key, name int, t dns.Type, size int) {
	k := zone.set(fmt.Sprintf("n%d.", name), t)
	if a.m.exists(k) && a.IntN(4) == 0 {
		a.put(k, store.OpDelete, value{})
		return
	}
	a.put(k, store.OpPut, value{TTL: uint32(60 + a.IntN(3600)), Data: a.records(t, size)}) //nolint:gosec // G115: small and positive
}

func (a *author) records(t dns.Type, size int) [][]byte {
	switch t {
	case dns.TypeA:
		return [][]byte{a.bytes(4)}
	case dns.TypeAAAA:
		return [][]byte{a.bytes(16)}
	}
	var text []byte // TXT: strings of up to 255 bytes, each after its length
	for left := size; left > 0; left -= 255 {
		n := min(left, 255)
		text = append(append(text, byte(n)), a.bytes(n)...)
	}
	return [][]byte{text}
}

func (a *author) bytes(n int) []byte {
	b := make([]byte, 0, n+7)
	for len(b) < n {
		b = binary.LittleEndian.AppendUint64(b, a.Uint64())
	}
	return b[:n:n]
}

// big puts many sets with much data in a zone.
func (a *author) big(zone key) {
	for range 100 + a.IntN(60) {
		a.set(zone, a.IntN(namesPerZone), dns.TypeTXT, bigSet)
	}
}

// small puts a few sets in any zone: a batch is whole also when it is of several.
func (a *author) small(zones []key) {
	for range 1 + a.IntN(12) {
		a.set(pick(a, zones), a.IntN(namesPerZone), pick(a, setTypes), 20)
	}
}

// createZone creates a zone that does not exist.
func (a *author) createZone() {
	var free []key
	for i := range zoneCount {
		if !a.m.exists(zoneKey(i)) {
			free = append(free, zoneKey(i))
		}
	}
	zone := pick(a, free)
	a.zone(zone, a.creation(zone))
}

// zone creates a zone with what it needs, a key and some sets.
func (a *author) zone(zone key, op store.Op) {
	a.put(zone, op, value{Object: a.object()})
	a.put(zone.set("", dns.TypeSOA), store.OpPut, value{TTL: 3600, Data: wireOf(zone, dns.TypeSOA,
		"ns1.example. admin.example. 0 7200 900 1209600 300")})
	a.put(zone.set("", dns.TypeNS), store.OpPut, value{TTL: 3600, Data: wireOf(zone, dns.TypeNS, "ns1.example.", "ns2.example.")})
	a.put(key{Kind: store.KindDNSSECKey, Zone: zone.Zone, ID: "key"}, store.OpPut, a.secret())
	for range a.IntN(40) {
		a.set(zone, a.IntN(namesPerZone), pick(a, setTypes), 100)
	}
}

// secret returns a value with a private part.
func (a *author) secret() value { return value{Object: a.object(), Private: a.bytes(32)} }

func wireOf(zone key, t dns.Type, texts ...string) [][]byte {
	set, err := dns.ParseRRset(mustName(zone.Zone), t, 3600, texts, mustName(zone.Zone))
	if err != nil {
		panic(err)
	}
	var out [][]byte
	for r := range set.Records() {
		out = append(out, r.Data)
	}
	return out
}

func (a *author) object() string { return fmt.Sprintf(`{"note":"%x"}`, a.bytes(8)) }

// accounts creates an account with its tokens, changes them or deletes it.
func (a *author) accounts() {
	account := accountKey(a.IntN(accountCount))
	switch exists := a.m.exists(account); {
	case exists && a.IntN(3) == 0:
		a.put(account, store.OpDelete, value{})
		return
	case !exists:
		a.put(account, a.creation(account), a.secret())
	case a.s.Origin == 0 && !a.m.current(account).missing && a.IntN(2) == 0:
		a.put(account, store.OpPut, value{Object: a.object()}) // the private part stays
	}
	a.tokens(account, 1+a.IntN(4))
}

func (a *author) tokens(account key, n int) {
	for i := range n {
		a.put(key{Kind: store.KindToken, Account: account.Account, ID: fmt.Sprintf("token%d", i)}, store.OpPut, a.secret())
	}
}

// old is what a server made long ago, on sets that exist: some of its changes lose.
func (a *author) old(zones []key) {
	sets := a.m.keys(func(k key) bool { return k.Kind == store.KindRRset && strings.HasPrefix(k.Name, "n") })
	for range 1 + a.IntN(10) {
		if len(sets) > 0 {
			k := pick(a, sets)
			a.put(k, store.OpPut, value{TTL: 30, Data: a.records(k.Type, 40)})
		}
	}
	a.put(pick(a, zones), store.OpPut, value{Object: a.object()})
}

// twins is what three servers that were apart did to a zone, or an account, that exists: ahead
// created it too, or created it again after a deletion that nobody else knew of; then apart, which only
// knows the creation that was here, changed the same items; and gone deleted that one, before the
// new creation. The batches arrive in any order. As long as the deletion does not, the changes of apart
// win, and the ones of ahead are in reserve: they were made under a newer creation.
func (a *author) twins() *step {
	owner := pick(a, a.m.keys(key.owner))
	known := map[key]store.Version{owner: a.m.created[owner]}
	deletion := a.batch(gone, known, func() { a.put(owner, store.OpDelete, value{}) })
	creation := a.batch(ahead, nil, func() {
		op := store.OpCreate
		if a.IntN(5) == 0 {
			op = store.OpRecreate
		}
		if owner.Kind == store.KindZone {
			a.zone(owner, op)
		} else {
			a.put(owner, op, a.secret())
			a.tokens(owner, 4)
		}
	})
	changes := a.batch(apart, known, func() {
		for _, c := range creation.Changes {
			switch {
			case c.Key.Type == dns.TypeSOA || c.Key.Type == dns.TypeNS || a.IntN(4) == 0:
			case !c.Key.owner() && a.IntN(4) == 0:
				a.put(c.Key, store.OpDelete, value{})
			case c.Key.Kind == store.KindRRset:
				a.put(c.Key, store.OpPut, value{TTL: 60, Data: a.records(c.Key.Type, 60)})
			case c.Key.Kind == store.KindZone:
				a.put(c.Key, store.OpPut, value{Object: a.object()})
			default:
				a.put(c.Key, store.OpPut, a.secret())
			}
		}
		if owner.Kind == store.KindZone {
			a.set(owner, a.IntN(namesPerZone), dns.TypeA, 0)
		} else {
			a.put(owner, store.OpPut, a.secret())
		}
	})
	return a.arrive(creation, changes, deletion)
}

// swapped is two batches of the same server, where the second one arrives first. When there is room
// for a zone, the first one creates it.
func (a *author) swapped(zones []key) *step {
	var first *step
	zone := pick(a, zones)
	if len(zones) < zoneCount {
		first = a.batch(ahead, nil, a.createZone)
		zone = first.Changes[0].Key
	} else {
		first = a.batch(ahead, nil, func() { a.small(zones) })
	}
	known := map[key]store.Version{}
	if first.Changes[0].Key == zone {
		known[zone] = first.Version
	}
	second := a.batch(ahead, known, func() {
		for _, c := range first.Changes {
			if c.Key.Kind == store.KindRRset && c.Key.zone() == zone && c.Key.Type != dns.TypeSOA && c.Key.Type != dns.TypeNS {
				a.put(c.Key, store.OpPut, value{TTL: 90, Data: a.records(c.Key.Type, 60)})
			}
		}
		a.put(zone, store.OpPut, value{Object: a.object()})
	})
	second.later = []*step{first}
	return second
}

// arrive returns the batch that arrives first, with the others for later.
func (a *author) arrive(batches ...*step) *step {
	a.Shuffle(len(batches), func(i, j int) { batches[i], batches[j] = batches[j], batches[i] })
	batches[0].later = batches[1:]
	return batches[0]
}

// again is a batch that this server has already, from another one that does not know it. More often than
// not it is one that has what is missing here, or a part of it.
func (a *author) again() *step {
	waiting := a.m.waiting()
	if len(waiting) == 0 || a.IntN(4) == 0 {
		b := pick(a, a.m.done).again()
		for i := range b.Changes {
			c := &b.Changes[i] // the server that sends it may not have the private part any more
			c.Omitted = c.Value.Private != nil && (c.Omitted || a.IntN(2) == 0)
		}
		return b
	}
	version := pick(a, waiting)
	b := a.m.done[slices.IndexFunc(a.m.done, func(b applied) bool { return b.Version == version })].again()
	for i := range b.Changes {
		if c := &b.Changes[i]; c.Omitted {
			c.Omitted = a.IntN(4) == 0
		}
	}
	return b
}

// refused is an edit with right changes, and a wrong one at the end: the store has written the others
// when it finds out that the zone of that one does not exist.
func (a *author) refused(zones []key) *step {
	reason := a.IntN(4)
	return a.batch(0, nil, func() {
		if a.IntN(3) == 0 {
			a.big(pick(a, zones))
		} else {
			a.small(zones)
		}
		waiting := a.m.keys(func(k key) bool { return a.m.current(k).missing })
		switch {
		case reason == 0:
			a.put(pick(a, zones), store.OpPut, value{Object: a.object()})
			a.s.Changes[len(a.s.Changes)-1].Base = store.Version{Time: 1} // an old one
			a.s.Refused = "changed after it was read"
		case reason == 1 && len(waiting) > 0:
			a.put(pick(a, waiting), store.OpPut, value{Object: a.object()})
			a.s.Refused = "has not arrived"
		default:
			a.set(zoneKey(zoneCount), 0, dns.TypeA, 0) // there is never such a zone
			a.s.Refused = "does not exist"
		}
	})
}
