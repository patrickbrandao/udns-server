package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// server is a store with a clock that the test moves.
type server struct {
	*Store
	clock time.Time
}

var testStart = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func newServer(t *testing.T) *server {
	t.Helper()
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTest(t, s) })
	srv := &server{Store: s, clock: testStart}
	s.now = func() time.Time { return srv.clock }
	return srv
}

// after moves the clock.
func (s *server) after(d time.Duration) *server {
	s.clock = s.clock.Add(d)
	return s
}

func name(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// rr returns a set of records of a zone, with the name and the data relative to it.
func rr(zone, owner string, typ dns.Type, texts ...string) EditItem {
	origin := name(zone)
	n, err := dns.ParseRelativeName(owner, origin)
	if err != nil {
		panic(err)
	}
	item := EditItem{Key: RRsetKey(origin, n, typ)}
	if len(texts) > 0 {
		set, err := dns.ParseRRset(n, typ, 300, texts, origin)
		if err != nil {
			panic(err)
		}
		item.Value.RRset = &set
	}
	return item
}

// data returns a new value for an item that is not a set, or its deletion if there is none.
func data(k Key, json string, private string) EditItem {
	item := EditItem{Key: k}
	if json != "" {
		item.Value.Data = []byte(json)
	}
	if private != "" {
		item.Private = Private(private)
	}
	return item
}

// newZone returns the items that create a zone.
func newZone(zone string, more ...EditItem) []EditItem {
	return append([]EditItem{data(ZoneKey(name(zone)), `{}`, ""),
		rr(zone, "@", dns.TypeSOA, "ns1 admin 77 3600 600 604800 300"), rr(zone, "@", dns.TypeNS, "ns1")}, more...)
}

// tryCommit sends an edit, with the versions that the items have now.
func (s *server) tryCommit(ctx context.Context, items ...EditItem) (Result, error) {
	items = slices.Clone(items)
	for i := range items {
		found, err := s.Item(ctx, items[i].Key)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return Result{}, err
		}
		items[i].Base = found.Version
	}
	return s.Commit(ctx, Edit{Author: "ana", Source: SourceWeb, Items: items})
}

func (s *server) commit(t *testing.T, items ...EditItem) Batch {
	t.Helper()
	r, err := s.tryCommit(t.Context(), items...)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	return s.batch(t, r)
}

// batch returns a batch of this server as it goes to the others.
func (s *server) batch(t *testing.T, r Result) Batch {
	t.Helper()
	b, err := s.Batches(t.Context(), s.ServerID(), r.Seq-1, 1)
	if err != nil || len(b) != 1 || b[0].Seq != r.Seq {
		t.Fatalf("batch %d: %v %v", r.Seq, b, err)
	}
	return b[0]
}

// created returns the creations of the zone and of the account of an item that this server knows:
// the ones of a change made here now.
func (s *server) created(t *testing.T, k Key) (c Creations) {
	t.Helper()
	err := s.view(t.Context(), func(tx *txn) error {
		a := s.newApplier(tx, Version{})
		for _, owner := range []Key{k.zoneKey(), k.accountKey()} {
			r, err := a.load(owner)
			if err != nil {
				return err
			}
			if owner.Kind == KindZone && kinds[k.Kind].zone {
				c.Zone = r.created
			} else if owner.Kind == KindAccount && kinds[k.Kind].account {
				c.Account = r.created
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *server) receive(t *testing.T, batches ...Batch) Result {
	t.Helper()
	var r Result
	for _, b := range batches {
		var err error
		if r, err = s.Apply(t.Context(), b); err != nil {
			t.Fatalf("batch %d of %s: %v", b.Seq, b.Origin, err)
		}
	}
	return r
}

// pull takes from the other servers what this one does not have, as the synchronization will.
func (s *server) pull(t *testing.T, others ...*server) {
	t.Helper()
	for _, from := range others {
		if from != s {
			s.take(t, from, from.origins(t)...)
			s.request(t, from)
		}
	}
}

// missing returns the whole list of batches without a private part that is needed, read in pages.
func (s *server) missing(t *testing.T) (all []Version) {
	t.Helper()
	const page = 2
	for after := (Version{}); ; after = all[len(all)-1] {
		versions, err := s.MissingPrivate(t.Context(), after, page)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, versions...)
		if len(versions) < page {
			return all
		}
	}
}

// request asks another server for the private parts that are missing, once, and returns how many of
// the batches brought some that was needed.
func (s *server) request(t *testing.T, from *server) (useful int) {
	t.Helper()
	for _, version := range s.missing(t) {
		b, err := from.BatchWithPrivate(t.Context(), version)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		r := s.receive(t, b)
		if !r.Known {
			t.Fatalf("batch %v was asked for again, and was not here", version)
		}
		if len(r.Changed) > 0 {
			useful++
		}
	}
	return useful
}

// marks returns how many private parts are missing, in the items and in the reserve.
func (s *server) marks(t *testing.T) [2]int {
	t.Helper()
	items, reserved, err := s.CountMissingPrivate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return [2]int{items, reserved}
}

// take takes from another server only the batches of some origins.
func (s *server) take(t *testing.T, from *server, origins ...ServerID) {
	t.Helper()
	mine, err := s.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range origins {
		b, err := from.Batches(t.Context(), origin, mine[origin], 1000)
		if err != nil {
			t.Fatal(err)
		}
		s.receive(t, b...)
	}
}

// origins returns the servers from which a server has batches, always in the same order.
func (s *server) origins(t *testing.T) []ServerID {
	t.Helper()
	have, err := s.Received(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return slices.Sorted(maps.Keys(have))
}

// show lists the sets of a zone as text, with a mark on the ones that are not active.
func (s *server) show(t *testing.T, zone string) string {
	t.Helper()
	z := name(zone)
	items, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &z})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, item := range items {
		if item.Key.Type == dns.TypeSOA || item.Key.Type == dns.TypeNS {
			continue
		}
		out = append(out, itemText(item))
	}
	return strings.Join(out, "; ")
}

func itemText(item Item) string {
	if item.Value.Rejected != nil {
		return fmt.Sprintf("%s %s %d records (rejected: %v)", item.Key.Name, item.Key.Type, len(item.Value.Raw.Data), item.Value.Rejected)
	}
	return setText(item.Value.RRset) + map[bool]string{false: " (inactive)"}[item.Active]
}

func setText(set *dns.RRset) string {
	text := fmt.Sprintf("%s %d %s", set.Name, set.TTL, set.Type)
	for r := range set.Records() {
		text += " " + string(dns.AppendData(nil, set.Type, r.Data))
	}
	return text
}

func expect(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\n got %s\nwant %s", what, got, want)
	}
}

// dump returns everything that has to be the same in every server that has the same batches,
// one line for each row, with the private parts decrypted. The table dropped_rrset is not here:
// see samePast.
func (s *Store) dump(t *txn) (map[string]string, error) {
	out := map[string]string{}
	for table, query := range map[string]string{
		"rrset":  "SELECT hex(zone) || ' ' || view || ' ' || hex(name) || ' ' || type, hex(version) || ' ' || iif(value IS NULL, '-', hex(value)) || ' ' || meta || ' ' || hex(zone_created) || ' ' || active FROM rrset",
		"origin": "SELECT hex(server), have || ' ' || highest FROM origin",
		"clock":  "SELECT '', hex(last) FROM clock",
		"batch":  "SELECT hex(version), hex(origin) || ' ' || seq || ' ' || author || ' ' || source || ' ' || time FROM batch",
		"change": "SELECT hex(version) || ' ' || position, op || ' ' || kind || ' ' || hex(zone) || ' ' || view || ' ' || hex(name) || ' ' || " +
			"type || ' ' || account || ' ' || id || ' ' || iif(value IS NULL, '-', hex(value)) || ' ' || meta || ' ' || iif(previous IS NULL, '-', hex(previous)) || ' ' || previous_meta || ' ' || hex(previous_version) " +
			"|| ' ' || hex(zone_created) || ' ' || hex(account_created) || ' ' || private || ' ' || hex(seen) FROM change",
	} {
		err := t.each(query, nil, func(scan func(...any) error) error {
			var key, value string
			err := scan(&key, &value)
			out[table+" "+key] = value
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	line := func(k Key, r row) (string, error) {
		private := []byte("-")
		if r.private != nil {
			var err error
			if private, err = s.keys.open(k.privateRef(), r.private); err != nil {
				return "", err
			}
		}
		return itemLine(r, private), nil
	}
	err := t.each("SELECT kind, zone, view, account, id, floor, created, newest, "+contentColumns+" FROM item", nil,
		func(scan func(...any) error) (err error) {
			var k Key
			var r row
			if err := scan(&k.Kind, nameColumn{&k.Zone}, &k.View, &k.Account, &k.ID, &r.floor, &r.created, &r.newest,
				&r.version, &r.value, &r.private, &r.missing, &r.on.Zone, &r.on.Account); err != nil {
				return err
			}
			out["item "+k.String()], err = line(k, r)
			return err
		})
	if err != nil {
		return nil, err
	}
	err = t.each("SELECT kind, zone, view, name, type, account, id, "+reserveContentColumns+" FROM reserve", nil,
		func(scan func(...any) error) (err error) {
			var k Key
			var r row
			if err := scan(&k.Kind, nameColumn{&k.Zone}, &k.View, nameColumn{&k.Name}, &k.Type, &k.Account, &k.ID,
				&r.version, &r.value, &r.meta, &r.private, &r.missing, &r.on.Zone, &r.on.Account); err != nil {
				return err
			}
			out["reserve "+k.String()+" "+r.version.String()], err = line(k, r)
			return err
		})
	return out, err
}

func itemLine(r row, private []byte) string {
	return fmt.Sprintf("%v %x meta %s private %s missing %v on %v floor %v created %v newest %v", r.version, r.value, r.meta, private, r.missing, r.on,
		r.floor, r.created, r.newest)
}

func (s *server) dumped(t *testing.T) map[string]string {
	t.Helper()
	var out map[string]string
	err := s.view(t.Context(), func(tx *txn) (err error) {
		out, err = s.dump(tx)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	s.checkZones(t)
	return out
}

// difference describes how two dumps differ, or returns an empty text.
func difference(got, want map[string]string) string {
	if maps.Equal(got, want) {
		return ""
	}
	keys := slices.Collect(maps.Keys(want))
	for k := range got {
		if _, ok := want[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		if got[k] != want[k] {
			fmt.Fprintf(&b, "\n%s\n  got  %q\n  want %q", k, got[k], want[k])
		}
	}
	return b.String()
}

// expected computes what a group of batches must leave in the tables rrset, item and reserve,
// straight from the rules of specs/007 and specs/008, with all the batches at hand. reserve is the
// limit maxReserve.
func expected(t *testing.T, batches []Batch, reserve int) map[string]string {
	t.Helper()
	owners := map[Key]*row{} // of the zones and accounts
	owner := func(k Key) *row {
		if owners[k] == nil {
			owners[k] = &row{}
		}
		return owners[k]
	}
	// The newest deletion or recreation, and the newest creation, of each zone and account; and
	// the newest change of the content of each zone.
	for _, b := range batches {
		for _, c := range b.Changes {
			if kinds[c.Key.Kind].content {
				r := owner(c.Key.zoneKey())
				r.newest = newer(r.newest, b.Version)
			}
			if kinds[c.Key.Kind].owner {
				r := owner(c.Key)
				if c.Op == OpDelete || c.Op == OpRecreate {
					r.floor = newer(r.floor, b.Version)
				}
				if c.Op == OpCreate || c.Op == OpRecreate {
					r.created = newer(r.created, b.Version)
				}
			}
		}
	}
	// The changes of each item that are not void.
	type change struct {
		version Version
		Change
	}
	all := map[Key][]change{}
	for _, b := range batches {
		for _, c := range b.Changes {
			zone, account := owners[c.Key.zoneKey()], owners[c.Key.accountKey()]
			void := zone != nil && kinds[c.Key.Kind].zone && c.Created.Zone.Less(zone.floor) ||
				account != nil && kinds[c.Key.Kind].account && c.Created.Account.Less(account.floor)
			if !void && (c.Op != OpDelete || !kinds[c.Key.Kind].owner) {
				all[c.Key] = append(all[c.Key], change{b.Version, c})
			}
		}
	}

	out := map[string]string{}
	for k, r := range owners {
		if r.created.Less(r.floor) {
			r.created = Version{}
		}
		out["item "+k.String()] = itemLine(*r, []byte("-"))
	}
	rowOf := func(c change) (row, []byte) {
		private := []byte("-")
		if len(c.Private) > 0 {
			private = c.Private
		}
		meta, err := c.Value.encodeMeta(c.Key)
		if err != nil {
			t.Fatal(err)
		}
		return row{content: content{version: c.version, on: c.Created, value: encoded(t, c.Key, c.Value), meta: meta, missing: c.PrivateOmitted}}, private
	}
	// The newest one of each item has its place. Of the others, the reserve has the ones that some
	// later deletion could leave as the newest: no newer one is under creations as new as theirs.
	last := map[Key]change{}
	for k, changes := range all {
		for _, c := range changes {
			if last[k].version.Less(c.version) {
				last[k] = c
			}
		}
		slices.SortFunc(changes, func(a, b change) int { return bytes.Compare(b.version.bytes(), a.version.bytes()) })
		kept := 0
		for _, c := range changes {
			if kept < reserve && c.version != last[k].version && !slices.ContainsFunc(changes, func(o change) bool {
				return c.version.Less(o.version) && !o.Created.Zone.Less(c.Created.Zone) && !o.Created.Account.Less(c.Created.Account)
			}) {
				kept++
				r, private := rowOf(c)
				out["reserve "+k.String()+" "+c.version.String()] = itemLine(r, private)
			}
		}
	}
	cnames, others := map[Key]Version{}, map[Key]Version{} // the newest of each name
	for k, c := range last {
		if k.Kind != KindRRset || c.Op == OpDelete {
			continue
		}
		group := others
		if k.Type == dns.TypeCNAME {
			group = cnames
		}
		k.Type = 0
		group[k] = newer(group[k], c.version)
	}
	for k, c := range last {
		r, private := rowOf(c)
		if kinds[k.Kind].owner {
			r.floor, r.created, r.newest = owners[k].floor, owners[k].created, owners[k].newest
		}
		if k.Kind != KindRRset {
			out["item "+k.String()] = itemLine(r, private)
			continue
		}
		value, active := "-", 1
		if c.Op != OpDelete {
			value = strings.ToUpper(hex.EncodeToString(r.value))
			name := k
			name.Type = 0
			cname, other := cnames[name], others[name]
			isCNAME := k.Type == dns.TypeCNAME
			if k.Name == k.Zone { // a CNAME is never there
				if isCNAME {
					active = 0
				}
			} else if !cname.IsZero() && !other.IsZero() && other.Less(cname) != isCNAME { // specs/008, "Quem vence"
				active = 0
			}
		}
		out[fmt.Sprintf("rrset %X %s %X %d", nameKey(k.Zone), k.View, nameKey(k.Name), k.Type)] =
			fmt.Sprintf("%X %s %s %X %d", c.version.bytes(), value, r.meta, c.Created.Zone.bytes(), active)
	}
	return out
}

func encoded(t *testing.T, k Key, v Value) []byte {
	t.Helper()
	b, err := v.encode(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// state leaves in a dump only the tables that expected computes.
func state(dump map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range dump {
		if strings.HasPrefix(k, "rrset ") || strings.HasPrefix(k, "item ") || strings.HasPrefix(k, "reserve ") {
			out[k] = v
		}
	}
	return out
}

func TestVersionOrder(t *testing.T) {
	for _, pair := range [][2]Version{
		{{}, {Server: 1}},
		{{Time: 1, Counter: 9, Server: 9}, {Time: 2}},
		{{Time: 1, Counter: 1, Server: 9}, {Time: 1, Counter: 2}},
		{{Time: 1, Counter: 1, Server: 1}, {Time: 1, Counter: 1, Server: 1 << 63}},
		{{Time: 1<<32 - 1, Counter: 65535}, {Time: 1 << 32}},
	} {
		a, b := pair[0], pair[1]
		if !a.Less(b) || b.Less(a) || a.Less(a) || newer(a, b) != b || newer(b, a) != b {
			t.Errorf("%v and %v are out of order", a, b)
		}
		if bytes.Compare(a.bytes(), b.bytes()) != -1 || a.String() >= b.String() {
			t.Errorf("%v and %v are out of order as bytes", a, b)
		}
		if got, err := ParseVersion(b.String()); err != nil || got != b {
			t.Errorf("%v read back: %v %v", b, got, err)
		}
	}
	for _, text := range []string{"", "00", strings.Repeat("0", 31) + "g", strings.Repeat("0", 34)} {
		if _, err := ParseVersion(text); err == nil {
			t.Errorf("version %q accepted", text)
		}
	}
	if got := (Version{Time: maxVersionTime}).Serial(); got != 1<<32-1 {
		t.Errorf("last serial: %d", got)
	}
	if got := (Version{Time: 1_700_000_000_999}).Serial(); got != 1_700_000_000 {
		t.Errorf("serial: %d", got)
	}
	var v Version
	var id ServerID
	if err := errors.Join(v.Scan("x"), id.Scan([]byte("x"))); !errors.Is(err, ErrCorrupt) {
		t.Errorf("version of another size: %v", err)
	}
}

func TestNextVersion(t *testing.T) {
	at := time.UnixMilli
	for _, test := range []struct {
		last Version
		now  int64
		want Version
	}{
		{Version{}, 5000, Version{5000, 0, 7}},
		{Version{4999, 8, 9}, 5000, Version{5000, 0, 7}},
		{Version{5000, 8, 9}, 5000, Version{5000, 9, 7}},           // same time
		{Version{9000, 8, 9}, 5000, Version{9000, 9, 7}},           // the clock is behind
		{Version{9000, 65535, 9}, 5000, Version{9001, 0, 7}},       // the counter is at its end
		{Version{9000, 65535, 9}, 9001, Version{9001, 0, 7}},       // idem, with the clock just after
		{Version{9000, 0, 9}, -5, Version{9000, 1, 7}},             // before 1970
		{Version{}, maxVersionTime, Version{maxVersionTime, 0, 7}}, // the last one
	} {
		got, err := nextVersion(test.last, at(test.now), 7)
		if err != nil || got != test.want || !test.last.Less(got) {
			t.Errorf("after %v at %d: %v %v, want %v", test.last, test.now, got, err, test.want)
		}
	}
	for _, last := range []Version{{maxVersionTime, 65535, 1}, {1 << 47, 0, 1}} {
		if got, err := nextVersion(last, at(5000), 7); !errors.Is(err, ErrClock) {
			t.Errorf("after %v: %v %v", last, got, err)
		}
	}
	if _, err := nextVersion(Version{}, at(maxVersionTime+1), 7); !errors.Is(err, ErrClock) {
		t.Errorf("clock after 2106: %v", err)
	}
}

// The bytes that the database orders are in the canonical order of names, and none is lost.
func TestNameKey(t *testing.T) {
	random := sequence{seed: newSeed(t)}
	bytesOf := []byte{0, 1, 2, 'a', 'B', 'b', '.', 'z', 255}
	names := []dns.Name{{}, name("example.com"), name("Example.COM"), name(strings.Repeat("a", 63) + "." + strings.Repeat(`\000`, 63) + "." +
		strings.Repeat(`\001`, 63) + "." + strings.Repeat("b", 61))}
	for range 300 {
		n := ""
		for range random.below(4) {
			for range 1 + random.below(3) {
				n += fmt.Sprintf(`\%03d`, bytesOf[random.below(len(bytesOf))])
			}
			n += "."
		}
		if n != "" {
			names = append(names, name(n))
		}
	}
	for _, a := range names {
		key := nameKey(a)
		if got, err := nameOf(key); err != nil || got != a.Lower() {
			t.Fatalf("%v read back: %v %v", a, got, err)
		}
		for _, b := range names {
			if got, want := bytes.Compare(key, nameKey(b)), a.Compare(b); got != want {
				t.Fatalf("%v and %v: %d, want %d", a, b, got, want)
			}
		}
	}
	for _, key := range []string{"a", "\x00", "a\x00\x00", strings.Repeat("a", 64) + "\x00", strings.Repeat("a", 600) + "\x00",
		strings.Repeat("abc\x00", 70), "a\x00\x01"} {
		if got, err := nameOf([]byte(key)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%q read as %v: %v", key, got, err)
		}
	}
}
