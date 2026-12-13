package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

var errUndo = errors.New("undo")

// replay applies batches in the order given to a server without any, calls check, and undoes
// everything, so that trying many orders does not wait for the disk.
func (s *server) replay(t *testing.T, batches []Batch, check func(*txn)) {
	t.Helper()
	err := s.update(t.Context(), func(tx *txn) error {
		for _, b := range batches {
			changes, err := s.prepare(b, false)
			if err != nil {
				return err
			}
			if _, _, err := s.applyBatch(tx, b.BatchInfo, changes); err != nil {
				return fmt.Errorf("batch %d of %s: %w", b.Seq, b.Origin, err)
			}
		}
		check(tx)
		return errUndo
	})
	if !errors.Is(err, errUndo) {
		t.Fatal(err)
	}
}

// checkOrder fails unless the batches leave want, whatever was already checked of it.
func (s *server) checkOrder(t *testing.T, batches []Batch, want map[string]string) {
	t.Helper()
	s.replay(t, batches, func(tx *txn) {
		got, err := s.dump(tx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := difference(got, want); diff != "" {
			var order []string
			for _, b := range batches {
				order = append(order, fmt.Sprintf("%v/%d", b.Origin, b.Seq))
			}
			t.Fatalf("order %s:%s", strings.Join(order, " "), diff)
		}
	})
}

// permutations calls f with every order of the batches.
func permutations(batches []Batch, f func([]Batch)) {
	var next func(k int)
	next = func(k int) {
		if k == len(batches) {
			f(batches)
			return
		}
		for i := k; i < len(batches); i++ {
			batches[k], batches[i] = batches[i], batches[k]
			next(k + 1)
			batches[k], batches[i] = batches[i], batches[k]
		}
	}
	next(0)
}

// Each case is a group of batches of up to three servers that worked apart. Every order of them
// leaves the same, which is what the rules of the specification say and what the case expects.
func TestEveryOrder(t *testing.T) {
	const zone = "example.com."
	const second = time.Second
	zoneKey := ZoneKey(name(zone))
	account := Key{Kind: KindAccount, Account: "bob"}
	permission := Key{Kind: KindPermission, Zone: name(zone), Account: "bob"}
	token := Key{Kind: KindToken, Account: "bob", ID: "t1"}
	dnssecKey := Key{Kind: KindDNSSECKey, Zone: name(zone), ID: "k1"}

	for _, test := range []struct {
		name string
		run  func(t *testing.T, a, b, c *server)
		want string // the sets of the zone, less SOA and NS
		// items that exist, besides the zone and its sets
		items []Key
		gone  []Key
	}{
		{name: "the newest set wins", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone)...)
			b.pull(t, a)
			c.pull(t, a)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.1"), rr(zone, "a", dns.TypeA, "192.0.2.1"))
			b.after(2*second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.2"))
			c.after(3*second).commit(t, rr(zone, "www", dns.TypeTXT, "c"), rr(zone, "b", dns.TypeA, "192.0.2.3"))
			c.after(second).commit(t, rr(zone, "b", dns.TypeA))
		}, want: `a.example.com. 300 A 192.0.2.1; www.example.com. 300 A 192.0.2.2; www.example.com. 300 TXT "c"`},

		{name: "a CNAME newer than the others", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone)...)
			b.pull(t, a)
			c.pull(t, a)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.1"))
			c.after(2*second).commit(t, rr(zone, "www", dns.TypeTXT, "c"))
			b.after(3*second).commit(t, rr(zone, "www", dns.TypeCNAME, "web"))
		}, want: `www.example.com. 300 A 192.0.2.1 (inactive); www.example.com. 300 CNAME web.example.com.; www.example.com. 300 TXT "c" (inactive)`},

		// The CNAME is newer than the A and older than the TXT: it loses, and the A is active.
		{name: "a CNAME in the middle", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone)...)
			b.pull(t, a)
			c.pull(t, a)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.1"))
			b.after(2*second).commit(t, rr(zone, "www", dns.TypeCNAME, "web"))
			c.after(3*second).commit(t, rr(zone, "www", dns.TypeTXT, "c"))
		}, want: `www.example.com. 300 A 192.0.2.1; www.example.com. 300 CNAME web.example.com. (inactive); www.example.com. 300 TXT "c"`},

		{name: "deleting the winner brings the other back", run: func(t *testing.T, a, b, _ *server) {
			a.commit(t, newZone(zone)...)
			b.pull(t, a)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.1"))
			b.after(2*second).commit(t, rr(zone, "www", dns.TypeCNAME, "web"))
			b.pull(t, a)
			b.after(second).commit(t, rr(zone, "www", dns.TypeCNAME))
		}, want: `www.example.com. 300 A 192.0.2.1`},

		// C edits without knowing that A deleted the zone and created it again: the new zone has
		// nothing of the old one.
		{name: "a zone created again", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone, rr(zone, "old", dns.TypeA, "192.0.2.1"))...)
			b.pull(t, a)
			c.pull(t, a)
			c.after(2*second).commit(t, rr(zone, "late", dns.TypeA, "192.0.2.3"), data(dnssecKey, `{}`, "late"))
			b.after(second).commit(t, data(zoneKey, "", ""))
			a.pull(t, b)
			a.after(3*second).commit(t, newZone(zone, rr(zone, "new", dns.TypeA, "192.0.2.2"))...)
		}, want: `new.example.com. 300 A 192.0.2.2`, gone: []Key{dnssecKey}},

		// The edit is newer than the deletion, and does not bring back a zone without its SOA.
		{name: "a zone edited after it was deleted", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone, rr(zone, "old", dns.TypeA, "192.0.2.1"))...)
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(zoneKey, "", ""))
			c.after(2*second).commit(t, data(zoneKey, `{"x":1}`, ""), rr(zone, "late", dns.TypeA, "192.0.2.3"))
			c.after(second).commit(t, rr(zone, "late", dns.TypeTXT, "c"))
		}, gone: []Key{zoneKey}},

		// Two creations at the same time: the sets of both stay (D-0008).
		{name: "a zone created twice", run: func(t *testing.T, a, b, _ *server) {
			a.commit(t, newZone(zone, rr(zone, "a", dns.TypeA, "192.0.2.1"), rr(zone, "c", dns.TypeA, "192.0.2.1"))...)
			a.after(5*second).commit(t, rr(zone, "a", dns.TypeA, "192.0.2.9"))
			b.after(second).commit(t, newZone(zone, rr(zone, "b", dns.TypeA, "192.0.2.2"), rr(zone, "c", dns.TypeA, "192.0.2.2"))...)
			b.after(second).commit(t, rr(zone, "b", dns.TypeTXT, "b"))
		}, want: `a.example.com. 300 A 192.0.2.9; b.example.com. 300 A 192.0.2.2; b.example.com. 300 TXT "b"; c.example.com. 300 A 192.0.2.2`},

		{name: "an account deleted and created again", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone), data(account, `{"n":1}`, "hash 1"), data(permission, `{}`, ""))...)
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(account, "", ""))
			c.after(2*second).commit(t, data(token, `{}`, "hash of the token"), data(account, `{"n":2}`, ""))
			b.after(3*second).commit(t, data(account, `{"n":3}`, "hash 3"))
		}, items: []Key{account}, gone: []Key{permission, token}},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, b, c := newServer(t), newServer(t), newServer(t)
			test.run(t, a, b, c)
			var all []Batch
			for _, s := range []*server{a, b, c} {
				made, err := s.Batches(t.Context(), s.ServerID(), 0, 100)
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, made...)
			}
			last := newServer(t)
			last.receive(t, all...)
			want := last.dumped(t)
			if diff := difference(state(want), expected(t, all)); diff != "" {
				t.Fatalf("against the rules: %s", diff)
			}
			expect(t, "the zone", last.show(t, zone), test.want)
			for _, k := range test.items {
				if _, err := last.Item(t.Context(), k); err != nil {
					t.Errorf("%s: %v", k, err)
				}
			}
			for _, k := range test.gone {
				if item, err := last.Item(t.Context(), k); !errors.Is(err, ErrNotFound) {
					t.Errorf("%s: %v %v", k, item, err)
				}
			}

			fresh := newServer(t)
			orders, skipped := 0, 0
			permutations(all, func(order []Batch) {
				if raceEnabled && (orders+skipped)%23 != 22 {
					skipped++
					return
				}
				orders++
				fresh.checkOrder(t, append(slices.Clone(order), order[orders%len(order)]), want)
			})
			t.Logf("%d orders of %d batches, each with one repeated; %d orders left out", orders, len(all), skipped)

			// The servers themselves, each with what it had, arrive at the same.
			for range 2 {
				a.pull(t, b, c)
				b.pull(t, a, c)
				c.pull(t, a, b)
			}
			for _, s := range []*server{a, b, c} {
				if diff := difference(s.dumped(t), want); diff != "" {
					t.Errorf("server %v: %s", s.ServerID(), diff)
				}
			}
		})
	}
}

// world is a group of servers where random edits are made, and travel at random.
type world struct {
	t        *testing.T
	random   sequence
	servers  []*server
	batches  []Batch
	refused  map[string]int
	attempts int
	futures  uint64
	// deletions: zones are deleted too, which hides much of what else happens.
	deletions bool
}

func (w *world) pick(options ...string) string { return options[w.random.below(len(options))] }

// item returns a random change.
func (w *world) item() []EditItem {
	zone := w.pick("a.test.", "a.test.", "b.test.")
	z := name(zone)
	account := w.pick("ana", "bob")
	text := fmt.Sprintf(`{"n":%d}`, w.attempts)
	secret := fmt.Sprintf("private %d", w.attempts)
	remove := w.random.below(4) == 0
	one := func(k Key, private string) []EditItem {
		if remove {
			return []EditItem{{Key: k}}
		}
		return []EditItem{data(k, text, private)}
	}
	switch w.random.below(32) {
	case 0, 1:
		return newZone(zone, rr(zone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", w.attempts%256)))
	case 2:
		if !w.deletions {
			return []EditItem{data(ZoneKey(z), text, "")}
		}
		return []EditItem{{Key: ZoneKey(z)}}
	case 3:
		return []EditItem{data(ZoneKey(z), text, "")}
	case 4:
		return one(Key{Kind: KindAccount, Account: account}, w.pick("", secret))
	case 5:
		return one(Key{Kind: KindPermission, Account: account, Zone: z}, "")
	case 6:
		return one(Key{Kind: KindToken, Account: account, ID: w.pick("t1", "t2")}, secret)
	case 7:
		return one(Key{Kind: KindTSIGKey, Zone: z, Account: account, ID: "k1"}, secret)
	case 8:
		return one(Key{Kind: KindDNSSECKey, Zone: z, ID: w.pick("k1", "k2")}, secret)
	case 9:
		return one(Key{Kind: KindServer, ID: w.pick("s1", "s2")}, "")
	}
	owner := w.pick("www", "mail", "x.y")
	typ := []dns.Type{dns.TypeA, dns.TypeTXT, dns.TypeCNAME, dns.TypeCNAME, dns.TypeMX}[w.random.below(5)]
	if remove {
		return []EditItem{rr(zone, owner, typ)}
	}
	value := map[dns.Type]string{dns.TypeA: fmt.Sprintf("192.0.2.%d", w.attempts%256), dns.TypeTXT: fmt.Sprint(w.attempts),
		dns.TypeCNAME: fmt.Sprintf("t%d", w.attempts), dns.TypeMX: "10 " + w.pick("mail", "other")}[typ]
	return []EditItem{rr(zone, owner, typ, value)}
}

// futureServer is the origin of batches with sets that no server of the test accepts.
const futureServer ServerID = 0xf0f0

// future sends to a random server a batch that only a later version of the program would make.
func (w *world) future() {
	w.futures++
	s := w.servers[w.random.below(len(w.servers))]
	zone := name(w.pick("a.test.", "b.test."))
	b := Batch{BatchInfo: BatchInfo{Origin: futureServer, Seq: w.futures, Author: "x", Source: "x", Time: testStart, Version: Version{
		Time: milliseconds(testStart.Add(time.Hour)) + 10*w.futures, Server: futureServer}}} // increases with the number
	for _, typ := range []dns.Type{dns.TypeA, dns.TypeCNAME, dns.TypeDNSKEY}[w.random.below(3):] {
		owner := name(w.pick("www.", "mail.", "x.y.") + zone.String())
		if w.random.below(4) == 0 {
			owner = zone
		}
		b.Changes = append(b.Changes, Change{Key: RRsetKey(zone, owner, typ), Op: OpPut,
			Value: Value{Raw: &RawRRset{TTL: 1 << 31, Data: [][]byte{[]byte("b"), []byte("a")}}}})
	}
	s.receive(w.t, b)
	w.batches = append(w.batches, b)
}

// step makes a random edit in a random server, or takes what another one has.
func (w *world) step() {
	w.attempts++
	s := w.servers[w.random.below(len(w.servers))]
	defer s.checkZones(w.t)
	s.after(time.Duration(w.random.below(3)) * time.Millisecond) // often the same one
	if w.random.below(10) == 0 {
		s.pull(w.t, w.servers[w.random.below(len(w.servers))])
		return
	}
	if w.random.below(20) == 0 {
		w.future()
		return
	}
	var items []EditItem
	seen := map[Key]bool{}
	for range 1 + w.random.below(3) {
		for _, item := range w.item() {
			if !seen[item.Key] {
				seen[item.Key] = true
				items = append(items, item)
			}
		}
	}
	for len(items) > 0 {
		r, err := s.tryCommit(w.t.Context(), items...)
		var invalid *InvalidError
		if err == nil {
			w.batches = append(w.batches, s.batch(w.t, r))
			return
		}
		if !errors.As(err, &invalid) {
			w.t.Fatal(err)
		}
		// Without what is wrong, the rest may be right.
		for _, wrong := range slices.Backward(invalid.Items) {
			w.refused[wrong.Err.Error()]++
			if wrong.Index < 0 { // of the edit as a whole: no item to leave out
				return
			}
			if wrong.Index < len(items) {
				items = slices.Delete(items, wrong.Index, wrong.Index+1)
			}
		}
	}
}

// Criterion of the task: the same batches, in random orders and with repetitions, leave the
// same. They come from servers that worked apart, with clocks up to an hour from each other, and
// two of them are of other versions of the program.
func TestRandomOrder(t *testing.T) {
	worlds, steps, orders := 4, 160, 40
	if raceEnabled {
		worlds, steps, orders = 1, 50, 2
	}
	seed := newSeed(t)
	fresh := newServer(t)
	found := map[string]int{}
	total := 0
	for i := range uint64(worlds) {
		w := &world{t: t, random: sequence{seed: seed + i}, refused: map[string]int{}}
		for j := range 4 {
			w.servers = append(w.servers, newServer(t).after([]time.Duration{0, time.Second, time.Hour, -time.Minute}[j]))
		}
		// One of them is of a version that does not accept MX.
		w.servers[1].accept = func(k Key, raw RawRRset) (dns.RRset, error) {
			if k.Type == dns.TypeMX {
				return dns.RRset{}, errors.New("no MX in this version")
			}
			return acceptRRset(k, raw)
		}
		first := w.servers[0]
		w.batches = append(w.batches, first.commit(t, append(append(newZone("a.test."), newZone("b.test.")...),
			data(Key{Kind: KindAccount, Account: "ana"}, `{}`, "private"), data(Key{Kind: KindAccount, Account: "bob"}, `{}`, ""))...))
		for _, s := range w.servers[1:] {
			s.pull(t, first)
		}
		w.deletions = i%2 == 0
		for range steps {
			w.step()
		}
		total += len(w.batches)
		for range 2 {
			for _, s := range w.servers {
				s.pull(t, w.servers...)
			}
		}
		want := w.servers[0].dumped(t)
		if diff := difference(state(want), expected(t, w.batches)); diff != "" {
			t.Fatalf("world %d against the rules: %s", i, diff)
		}
		for _, s := range w.servers[1:] {
			if diff := difference(s.dumped(t), want); diff != "" {
				t.Fatalf("world %d: server %v is not like the first one: %s", i, s.ServerID(), diff)
			}
		}
		for range orders {
			order := slices.Clone(w.batches)
			for range len(order) / 4 { // repeated
				order = append(order, order[w.random.below(len(order))])
			}
			for k := range order {
				j := k + w.random.below(len(order)-k)
				order[k], order[j] = order[j], order[k]
			}
			fresh.checkOrder(t, order, want)
		}

		// What the servers kept, with private parts already left out of the changes that lost,
		// is enough for a new server.
		late := newServer(t)
		late.pull(t, w.servers[i%4])
		if diff := difference(late.dumped(t), want); diff != "" {
			t.Errorf("world %d: a new server is not like the others: %s", i, diff)
		}

		for what, query := range map[string]string{
			"sets inactive":                "SELECT count(*) FROM rrset WHERE active = 0",
			"sets of zones that are gone":  "SELECT count(*) FROM rrset JOIN item USING (zone, view) WHERE kind = 'zone' AND created = zeroblob(16)",
			"sets voided with their zone":  "SELECT count(*) FROM dropped_rrset",
			"sets not accepted":            "SELECT count(*) FROM rrset WHERE hex(substr(value, 1, 4)) = '80000000'",
			"zones recreated":              "SELECT count(*) FROM change WHERE kind = 'zone' AND op = 'recreate'",
			"marks of deletion":            "SELECT count(*) FROM rrset WHERE value IS NULL",
			"items with a private part":    "SELECT count(*) FROM item WHERE private IS NOT NULL",
			"versions past the same clock": "SELECT count(*) FROM batch WHERE hex(substr(version, 7, 2)) <> '0000'",
		} {
			found[what] += queryInt(t, w.servers[0].Store, query)
		}
		for what, n := range w.refused {
			found["refused: "+what] += n
		}
	}
	t.Logf("%d orders of %d batches in %d groups", worlds*orders, total, worlds)
	for _, what := range slices.Sorted(maps.Keys(found)) {
		t.Logf("%s: %d", what, found[what])
	}
	if !raceEnabled && (found["sets inactive"] == 0 || found["sets not accepted"] == 0 || found["sets voided with their zone"] == 0 || found["marks of deletion"] == 0 || found["items with a private part"] == 0) {
		t.Error("the random edits did not reach the cases that matter")
	}
}
