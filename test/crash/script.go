package main

import (
	"cmp"
	"fmt"
	"maps"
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

// The two other servers whose batches arrive. What ahead sends is newer than all that was seen,
// and moves the last version seen; what behind sends is only newer than the creation of the zones,
// and so loses to every later change.
const (
	ahead  store.ServerID = 0xa0a0a0a0a0a0a0a0
	behind store.ServerID = 0xb0b0b0b0b0b0b0b0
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
	Op    store.Op // of a step of this server, only whether it is OpDelete counts
	Value value
	// Base is for the steps of this server, and Created for the ones of the others.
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

// step is a batch that the script asks for: an edit made in this server, or, when Origin is not
// zero, a batch received from another one.
type step struct {
	Author  string // no other step of the script has it
	Origin  store.ServerID
	Seq     uint64
	Version store.Version
	Changes []change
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
		b.Changes = append(b.Changes, store.Change{Key: c.Key.store(), Op: c.Op, Value: c.value(), Created: c.Created, Private: c.Value.Private})
	}
	return b
}

// entry is an item in the model.
type entry struct {
	value
	version store.Version
}

// model is what the database has to have after some steps of the script, worked out without the
// product: every step was made after the ones before it arrived, so the rules of specs/007 that
// matter here are few. The newest version of an item stays, and a zone or an account takes with
// it all that it had.
type model struct {
	items   map[key]entry
	created map[key]store.Version // of the zones and accounts that exist
	deleted map[key]bool          // the ones that were deleted once
	newest  map[string]store.Version
	last    store.Version // the newest of all
	lastOf  map[store.ServerID]store.Version
	seq     map[store.ServerID]uint64
	done    []applied
	changes int
}

// applied is a step that is in the database, with the version that it got.
type applied struct {
	*step
	origin  store.ServerID // also of the steps of this server
	seq     uint64
	version store.Version
}

func newModel() *model {
	return &model{items: map[key]entry{}, created: map[key]store.Version{}, deleted: map[key]bool{},
		newest: map[string]store.Version{}, lastOf: map[store.ServerID]store.Version{}, seq: map[store.ServerID]uint64{}}
}

func newer(a, b store.Version) store.Version {
	if a.Less(b) {
		return b
	}
	return a
}

// apply counts a step as done. local is the identity of the server under test.
func (m *model) apply(s *step, version store.Version, local store.ServerID) {
	origin := s.Origin
	if origin == 0 {
		origin = local
	}
	for _, owners := range []bool{true, false} {
		for i := range s.Changes {
			c := &s.Changes[i]
			if owner := c.Key.Kind == store.KindZone || c.Key.Kind == store.KindAccount; owner == owners {
				m.change(c, version, owner)
			}
			if c.Key.Kind == store.KindZone || c.Key.Kind == store.KindRRset || c.Key.Kind == store.KindDNSSECKey {
				m.newest[c.Key.Zone] = newer(m.newest[c.Key.Zone], version)
			}
		}
	}
	m.last = newer(m.last, version)
	m.lastOf[origin] = version
	m.seq[origin]++
	m.changes += len(s.Changes)
	m.done = append(m.done, applied{step: s, origin: origin, seq: m.seq[origin], version: version})
}

func (m *model) change(c *change, version store.Version, owner bool) {
	_, exists := m.items[c.Key]
	switch {
	case m.items[c.Key].version != (store.Version{}) && version.Less(m.items[c.Key].version):
	case c.Op != store.OpDelete:
		if owner && !exists {
			m.created[c.Key] = version
		}
		m.items[c.Key] = entry{value: c.Value, version: version}
	case owner:
		maps.DeleteFunc(m.items, func(k key, _ entry) bool {
			return c.Key.Zone != "" && k.Zone == c.Key.Zone || c.Key.Account != "" && k.Account == c.Key.Account
		})
		delete(m.created, c.Key)
		m.deleted[c.Key] = true
	default:
		delete(m.items, c.Key)
	}
}

// keys returns the items that keep accepts, in an order that does not change between runs.
func (m *model) keys(keep func(key) bool) []key {
	var out []key
	for k := range m.items {
		if keep(k) {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b key) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Type, b.Type), cmp.Compare(a.Account, b.Account), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// author makes the next step of the script. What it draws depends only on the seed, on the number
// of the life and on the steps before, never on where the process was killed: after an
// interruption that lost a step, the same one is made again, with the same content.
type author struct {
	*rand.Rand
	m      *model
	remote bool
	s      *step
	in     map[key]bool // in the step already
}

func nextStep(seed uint64, life int, m *model) *step {
	number := len(m.done)
	source := rand.NewPCG(seed, uint64(life)<<32|uint64(number)) //nolint:gosec // G115: small and positive
	a := &author{Rand: rand.New(source), m: m,                   //nolint:gosec // G404: the test needs numbers that repeat
		s: &step{Author: fmt.Sprintf("life %d step %d", life, number)}, in: map[key]bool{}}
	a.write(life)
	return a.s
}

func (a *author) write(life int) {
	zones := a.m.keys(func(k key) bool { return k.Kind == store.KindZone })
	kind := a.IntN(20)
	switch {
	case len(zones) == 0:
		a.createZone()
	case kind < 3 && len(zones) < zoneCount:
		a.remote = kind == 2
		a.createZone()
	case kind < 6 && len(zones) > 2:
		a.remote = kind == 5
		a.put(pick(a, zones), store.OpDelete, value{})
	case kind < 9:
		a.accounts()
	case kind < 12:
		a.behind(zones)
	case kind < 16: // enough for the write-ahead log to fill up and go to the database now and then
		a.remote = kind == 15
		zone := pick(a, zones)
		for range 100 + a.IntN(60) {
			a.set(zone, a.IntN(namesPerZone), dns.TypeTXT, bigSet)
		}
	default:
		a.remote = kind == 19
		for range 1 + a.IntN(12) { // of any zone: a batch is whole also when it is of several
			a.set(pick(a, zones), a.IntN(namesPerZone), pick(a, setTypes), 20)
		}
	}
	if a.remote && a.s.Origin == 0 {
		a.s.Origin, a.s.Version = ahead, a.m.last
		a.s.Version.Server = ahead
		a.s.Version.Counter = 0
		if life%2 == 0 { // in the other lives, the clock of this server stays ahead of the versions
			a.s.Version.Time += a.Uint64N(5000)
		}
		a.s.Version.Time++
	}
	if a.s.Origin != 0 {
		a.s.Seq = a.m.seq[a.s.Origin] + 1
		for i := range a.s.Changes {
			c := &a.s.Changes[i]
			c.Created = a.creations(c.Key)
		}
	}
}

func pick[T any](a *author, from []T) T { return from[a.IntN(len(from))] }

// creations returns the ones under which a change of the step is made.
func (a *author) creations(k key) (c store.Creations) {
	created := func(owner key) store.Version {
		if v, ok := a.m.created[owner]; ok {
			return v
		}
		return a.s.Version
	}
	if k.Zone != "" {
		c.Zone = created(key{Kind: store.KindZone, Zone: k.Zone})
	}
	if k.Account != "" {
		c.Account = created(key{Kind: store.KindAccount, Account: k.Account})
	}
	return c
}

// put adds a change, unless the step has the item already.
func (a *author) put(k key, op store.Op, v value) {
	if a.in[k] {
		return
	}
	a.in[k] = true
	if _, exists := a.m.items[k]; !exists && op == store.OpCreate && a.m.deleted[k] {
		op = store.OpRecreate
	}
	a.s.Changes = append(a.s.Changes, change{Key: k, Op: op, Value: v, Base: a.m.items[k].version})
}

// set puts a set of records, or now and then deletes it if it is there.
func (a *author) set(zone key, name int, t dns.Type, size int) {
	k := zone.set(fmt.Sprintf("n%d.", name), t)
	if _, exists := a.m.items[k]; exists && a.IntN(4) == 0 {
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
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(a.IntN(256)) //nolint:gosec // G115: at most 255
	}
	return b
}

func (a *author) createZone() {
	var free []key
	for i := range zoneCount {
		if _, exists := a.m.items[zoneKey(i)]; !exists {
			free = append(free, zoneKey(i))
		}
	}
	zone := pick(a, free)
	a.put(zone, store.OpCreate, value{Object: a.object()})
	a.put(zone.set("", dns.TypeSOA), store.OpPut, value{TTL: 3600, Data: wireOf(zone, dns.TypeSOA,
		"ns1.example. admin.example. 0 7200 900 1209600 300")})
	a.put(zone.set("", dns.TypeNS), store.OpPut, value{TTL: 3600, Data: wireOf(zone, dns.TypeNS, "ns1.example.", "ns2.example.")})
	a.put(key{Kind: store.KindDNSSECKey, Zone: zone.Zone, ID: "key"}, store.OpPut, value{Object: a.object(), Private: a.bytes(32)})
	for range a.IntN(40) {
		a.set(zone, a.IntN(namesPerZone), pick(a, setTypes), 100)
	}
}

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
	a.remote = a.IntN(2) == 0
	if _, exists := a.m.items[account]; exists && a.IntN(3) == 0 {
		a.put(account, store.OpDelete, value{})
		return
	} else if !exists {
		a.put(account, store.OpCreate, value{Object: a.object(), Private: a.bytes(60)})
	}
	for i := range 1 + a.IntN(4) {
		a.put(key{Kind: store.KindToken, Account: account.Account, ID: fmt.Sprintf("token%d", i)}, store.OpPut,
			value{Object: a.object(), Private: a.bytes(32)})
	}
}

// behind is a batch that another server made long ago, on sets that exist: some of its changes lose.
func (a *author) behind(zones []key) {
	a.s.Origin, a.s.Version = behind, a.m.lastOf[behind]
	sets := a.m.keys(func(k key) bool { return k.Kind == store.KindRRset && strings.HasPrefix(k.Name, "n") })
	for range 1 + a.IntN(10) {
		if len(sets) > 0 {
			k := pick(a, sets)
			a.put(k, store.OpPut, value{TTL: 30, Data: a.records(k.Type, 40)})
		}
	}
	a.put(pick(a, zones), store.OpPut, value{Object: a.object()})
	for _, c := range a.s.Changes {
		a.s.Version = newer(a.s.Version, a.creations(c.Key).Zone)
	}
	a.s.Version.Server = behind
	a.s.Version.Counter++
}
