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
	s.replayed(t, batches, func(*txn, Result) {}, check)
}

// replayed also calls each with the result of each batch.
func (s *server) replayed(t *testing.T, batches []Batch, each func(*txn, Result), check func(*txn)) {
	t.Helper()
	err := s.update(t.Context(), func(tx *txn) error {
		for _, b := range batches {
			changes, err := s.prepare(b, false)
			if err != nil {
				return err
			}
			r, _, err := s.applyBatch(tx, b.BatchInfo, changes)
			if err != nil {
				return fmt.Errorf("batch %d of %s: %w", b.Seq, b.Origin, err)
			}
			each(tx, r)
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
	tsigKey := Key{Kind: KindTSIGKey, Zone: name(zone), Account: "bob", ID: "k1"}
	www := rr(zone, "www", dns.TypeA, "192.0.2.1").Key

	fresh := newServer(t) // each order is undone in it
	for _, test := range []struct {
		name string
		run  func(t *testing.T, a, b, c *server)
		want string // the sets of the zone, less SOA and NS
		// items that exist, besides the zone and its sets
		items []Key
		gone  []Key
		// private parts that items have
		private map[Key]string
		// batches that no server of this version makes, with the creation of the zone in a
		later func(zone Creations) []Batch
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
		}, items: []Key{account}, gone: []Key{permission, token}, private: map[Key]string{account: "hash 3"}},

		// What C does is newer than the new account, and was done on the old one: the token would
		// authenticate as the new account, and the old password would take the place of the new one.
		// The permission and the key are also of the zone, which nobody deleted.
		{name: "an account used after it was created again", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone), data(account, `{"n":1}`, "hash 1"))...)
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(account, "", ""))
			b.after(second).commit(t, data(account, `{"n":2}`, "hash 2"), data(token, `{"n":2}`, "token 2"))
			c.after(10*second).commit(t, data(account, `{"n":3}`, "hash 1, changed"), data(token, `{"n":3}`, "token 1"),
				data(permission, `{}`, ""), data(tsigKey, `{}`, "key"))
		}, items: []Key{account, token}, gone: []Key{permission, tsigKey}, private: map[Key]string{account: "hash 2", token: "token 2"}},

		// The same for what belongs to a zone.
		{name: "a zone used after it was created again", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1")), data(account, `{}`, ""))...)
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(zoneKey, "", ""))
			b.after(second).commit(t, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.2"))...)
			b.after(second).commit(t, rr(zone, "x", dns.TypeA, "192.0.2.2")) // the old CNAME takes its place until the zone arrives
			c.after(10*second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.3"), rr(zone, "x", dns.TypeCNAME, "old"), rr(zone, "@", dns.TypeNS, "old"),
				data(permission, `{}`, ""), data(tsigKey, `{}`, "key"), data(dnssecKey, `{}`, "key"), data(zoneKey, `{"old":1}`, ""))
		}, want: "www.example.com. 300 A 192.0.2.2; x.example.com. 300 A 192.0.2.2", gone: []Key{permission, tsigKey, dnssecKey}},

		// Deleted, created again and deleted again: B knows of the first deletion and C of none.
		{name: "a zone and an account deleted twice", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone), data(account, `{}`, "hash 1"))...)
			c.pull(t, a)
			a.after(second).commit(t, data(zoneKey, "", ""), data(account, "", ""))
			a.after(second).commit(t, append(newZone(zone), data(account, `{}`, "hash 2"))...)
			b.pull(t, a)
			a.after(second).commit(t, data(zoneKey, "", ""), data(account, "", ""))
			b.after(20*second).commit(t, rr(zone, "b", dns.TypeA, "192.0.2.1"), data(token, `{}`, "b"), data(permission, `{}`, ""))
			c.after(30*second).commit(t, rr(zone, "c", dns.TypeA, "192.0.2.1"), data(token, `{}`, "c"), data(account, `{}`, "hash 3"))
		}, gone: []Key{zoneKey, account, token, permission}},

		// Both know of the deletion: the newest of the two new zones starts from nothing, and takes
		// the place of the other one, also of what is done in it later.
		{name: "a zone created again in two servers", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone), data(account, `{}`, ""))...)
			a.after(second).commit(t, data(zoneKey, "", ""))
			b.pull(t, a)
			c.pull(t, a)
			b.after(2*second).commit(t, newZone(zone, rr(zone, "b", dns.TypeA, "192.0.2.1"))...)
			c.after(3*second).commit(t, newZone(zone, rr(zone, "c", dns.TypeA, "192.0.2.1"))...)
			b.after(10*second).commit(t, rr(zone, "b", dns.TypeA, "192.0.2.2"), data(permission, `{}`, ""))
		}, want: "c.example.com. 300 A 192.0.2.1", gone: []Key{permission}},

		// The deletion is of the zone and of the account of A, which are older: the ones of B, made
		// apart, stay whole, also where A has something newer.
		{name: "one of two creations deleted", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1")), data(account, `{"n":1}`, "hash 1"))...)
			c.pull(t, a)
			c.after(second).commit(t, data(zoneKey, "", ""), data(account, "", ""))
			b.after(2*second).commit(t, append(newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.2")), data(account, `{"n":2}`, "hash 2"),
				data(token, `{"n":1}`, "token 1"), data(permission, `{"n":2}`, ""))...)
			b.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.4"), data(token, `{"n":2}`, "token 2"))
			a.after(10*second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.3"), rr(zone, "@", dns.TypeNS, "old"), data(account, `{"n":3}`, "hash 3"),
				data(token, `{"n":3}`, "token 3"), data(permission, `{"n":3}`, ""), data(zoneKey, `{"n":3}`, ""))
		}, want: "www.example.com. 300 A 192.0.2.4", items: []Key{permission}, private: map[Key]string{account: "hash 2", token: "token 2"}},

		// C gets the batch of A only through B, which has a newer key already: the private part is
		// not there, and the edit of C must not go to the others without it.
		{name: "a private part left out on the way", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, append(newZone(zone), data(account, `{}`, "hash"), data(dnssecKey, `{}`, "key"), data(tsigKey, `{}`, "secret"))...)
			b.pull(t, a)
			b.after(second).commit(t, data(account, `{"n":1}`, ""), data(dnssecKey, `{"n":1}`, ""), data(tsigKey, `{"n":1}`, ""))
			passed, err := b.Batches(t.Context(), a.ServerID(), 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			c.receive(t, passed...)
			for _, k := range []Key{account, dnssecKey, tsigKey} {
				if _, err := c.after(10*second).tryCommit(t.Context(), data(k, `{"n":2}`, "")); !errors.Is(err, ErrPrivateMissing) {
					t.Errorf("edit of %s without its private part: %v", k, err)
				}
			}
			c.commit(t, data(zoneKey, `{"n":2}`, ""))
		}, private: map[Key]string{account: "hash", dnssecKey: "key", tsigKey: "secret"}},

		// B gives up the change of key without knowing that A confirmed the new DS, and is later: the plan is the
		// one of B, and the keys say what is at the registrar.
		{name: "a change of key confirmed and given up", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone)...)
			a.step(t, EnableDNSSEC, ConfirmDS, RollDNSSECKey)
			b.pull(t, a)
			c.pull(t, a)
			a.after(second).step(t, ConfirmDS)
			b.after(2*second).step(t, CancelDNSSEC)
		}, items: []Key{{Kind: KindDNSSEC, Zone: name(zone), ID: dnssecPlan}, {Kind: KindDNSSEC, Zone: name(zone), ID: dnssecDenial}}},

		// What C does is of the zone that B deleted, also the DNSSEC of it.
		{name: "DNSSEC of a zone created again", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone)...)
			a.step(t, EnableDNSSEC)
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(zoneKey, "", ""))
			b.commit(t, newZone(zone)...)
			c.after(10*second).step(t, ConfirmDS, SetDenial)
		}, gone: []Key{{Kind: KindDNSSEC, Zone: name(zone), ID: dnssecPlan}, {Kind: KindDNSSEC, Zone: name(zone), ID: dnssecDenial}}},

		// A restoration is an edit as any other: its version is the one of now, and not the one of the value.
		{name: "a restoration with other edits", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1"), rr(zone, "x", dns.TypeA, "192.0.2.1"))...)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA), rr(zone, "x", dns.TypeA, "192.0.2.2"), rr(zone, "y", dns.TypeA, "192.0.2.2"))
			b.pull(t, a)
			c.pull(t, a)
			a.after(10 * second).restoreLast(t)
			b.after(5*second).commit(t, rr(zone, "www", dns.TypeCNAME, "x"), rr(zone, "y", dns.TypeA, "192.0.2.3"))
			c.after(15*second).commit(t, rr(zone, "x", dns.TypeA, "192.0.2.4"))
		}, want: "www.example.com. 300 A 192.0.2.1; www.example.com. 300 CNAME x.example.com. (inactive); x.example.com. 300 A 192.0.2.4"},

		{name: "a restoration of a zone deleted meanwhile", run: func(t *testing.T, a, b, c *server) {
			a.commit(t, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1"))...)
			a.after(second).commit(t, rr(zone, "www", dns.TypeA, "192.0.2.2"))
			b.pull(t, a)
			c.pull(t, a)
			b.after(second).commit(t, data(zoneKey, "", ""))
			b.commit(t, newZone(zone, rr(zone, "b", dns.TypeA, "192.0.2.1"))...)
			c.after(10 * second).restoreLast(t)
		}, want: "b.example.com. 300 A 192.0.2.1", gone: []Key{www}},

		// The edits and the rules of this version never let a CNAME at the top of a zone.
		{name: "a CNAME at the top", run: func(t *testing.T, a, _, _ *server) {
			a.commit(t, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1"))...)
			a.after(second).commit(t, rr(zone, "@", dns.TypeMX, "10 www"))
		}, later: func(on Creations) []Batch {
			return []Batch{futureBatch(1, testStart.Add(2*second), Change{Key: RRsetKey(name(zone), name(zone), dns.TypeCNAME), Op: OpPut, Created: on,
				Value: rr(zone, "@", dns.TypeCNAME, "www").Value})}
		}, want: "example.com. CNAME 1 records (rejected: " + dns.ErrApexCNAME.Error() + "); example.com. 300 MX 10 www.example.com.; www.example.com. 300 A 192.0.2.1",
			items: []Key{RRsetKey(name(zone), name(zone), dns.TypeSOA), RRsetKey(name(zone), name(zone), dns.TypeNS), www}},

		// What another version may let through is taken too, and leaves the same everywhere.
		{name: "a zone without what it needs", run: func(t *testing.T, a, b, _ *server) {
			a.commit(t, newZone(zone, rr(zone, "www", dns.TypeA, "192.0.2.1"))...)
			b.after(5*second).commit(t, data(account, `{}`, ""))
		}, later: func(on Creations) []Batch {
			return []Batch{
				futureBatch(1, testStart.Add(second), Change{Key: RRsetKey(name(zone), name(zone), dns.TypeNS), Op: OpDelete, Created: on}),
				futureBatch(2, testStart.Add(2*second), Change{Key: ZoneKey(name(zone)), Op: OpDelete, Created: on},
					Change{Key: www, Op: OpPut, Created: on, Value: rr(zone, "www", dns.TypeA, "192.0.2.2").Value}),
				futureBatch(3, testStart.Add(3*second), Change{Key: ZoneKey(name(zone)), Op: OpCreate, Value: Value{Data: []byte(`{}`)},
					Created: Creations{Zone: futureVersion(testStart.Add(3 * second))}}),
			}
		}, items: []Key{zoneKey, account}, gone: []Key{www}},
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
			if test.later != nil {
				all = append(all, test.later(a.created(t, www))...)
			}
			var want map[string]string
			fresh.replay(t, all, func(tx *txn) {
				var err error
				if want, err = fresh.dump(tx); err != nil {
					t.Fatal(err)
				}
			})
			if diff := difference(state(want), expected(t, all, maxReserve)); diff != "" {
				t.Fatalf("against the rules: %s", diff)
			}
			orders, skipped, every := 0, 0, 1
			if raceEnabled {
				every = 23
				if len(all) > 5 {
					every = 131
				}
			}
			permutations(all, func(order []Batch) {
				if (orders+skipped)%every != every-1 {
					skipped++
					return
				}
				orders++
				fresh.checkOrder(t, append(slices.Clone(order), order[orders%len(order)]), want)
			})
			t.Logf("%d orders of %d batches, each with one repeated; %d orders left out", orders, len(all), skipped)

			// The servers themselves, each with what it had, arrive at the same.
			if test.later != nil {
				b.receive(t, all[len(all)-len(test.later(Creations{})):]...)
			}
			a.pull(t, b, c)
			b.pull(t, a) // the batches of C come through A, and the ones of A go to C through B
			c.pull(t, b)
			if !raceEnabled { // nothing is left to take
				a.pull(t, b, c)
				b.pull(t, a, c)
				c.pull(t, a, b)
			}
			for _, s := range []*server{a, b, c} {
				if diff := difference(s.dumped(t), want); diff != "" {
					t.Errorf("server %v: %s", s.ServerID(), diff)
				}
				if s != a {
					s.samePast(t, a)
				}
			}
			expect(t, "the zone", a.show(t, zone), test.want)
			for _, k := range test.items {
				if item, err := a.Item(t.Context(), k); err != nil || !item.Active {
					t.Errorf("%s: %v %v", k, item, err)
				}
			}
			for k, want := range test.private {
				if private, err := a.Private(t.Context(), k); err != nil || string(private.Reveal()) != want {
					t.Errorf("private part of %s: %v, %d bytes", k, err, len(private))
				}
			}
			for _, k := range test.gone {
				if item, err := a.Item(t.Context(), k); !errors.Is(err, ErrNotFound) {
					t.Errorf("%s: %v %v", k, item, err)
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
	// private has the private part that each version of each item has, whoever may read it.
	private map[Key]map[Version]string
	found   map[string]int // how many times each case that matters happened
}

// checkMissing fails if a server does not know which of its private parts did not arrive.
func (w *world) checkMissing(s *server) {
	for _, kind := range []Kind{KindAccount, KindToken, KindTSIGKey, KindDNSSECKey} {
		items, err := s.Items(w.t.Context(), Query{Kind: kind})
		if err != nil {
			w.t.Fatal(err)
		}
		for _, item := range items {
			private, err := s.Private(w.t.Context(), item.Key)
			got, want := string(private.Reveal()), w.private[item.Key][item.Version]
			if !item.PrivateMissing {
				if err != nil || got != want {
					w.t.Errorf("%s: private part of %d bytes, want %d: %v", item.Key, len(got), len(want), err)
				}
				continue
			}
			w.found["items without their private part"]++
			_, editErr := s.tryCommit(w.t.Context(), data(item.Key, `{}`, ""))
			if want == "" || !errors.Is(err, ErrPrivateMissing) || !errors.Is(editErr, ErrPrivateMissing) {
				w.t.Errorf("%s without its private part of %d bytes: %v; edited: %v", item.Key, len(want), err, editErr)
			}
		}
	}
}

// edited records what an edit left in the private parts, and fails if it lost one in silence.
func (w *world) edited(items []EditItem, bases map[Key]Version, b Batch) {
	for i, c := range b.Changes {
		want := ""
		if c.Op == OpPut && items[i].Private == nil {
			if want = w.private[c.Key][bases[c.Key]]; want != "" {
				w.found["edits that kept a private part"]++
			}
		} else if c.Op != OpDelete {
			want = string(items[i].Private)
		}
		if got := string(c.Private.Reveal()); got != want || c.PrivateOmitted {
			w.t.Errorf("edit of %s over %v: private part of %d bytes, want %d", c.Key, bases[c.Key], len(got), len(want))
		}
		if w.private[c.Key] == nil {
			w.private[c.Key] = map[Version]string{}
		}
		w.private[c.Key][b.Version] = want
	}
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
	case 4, 10:
		return one(Key{Kind: KindAccount, Account: account}, w.pick("", secret))
	case 5:
		return one(Key{Kind: KindPermission, Account: account, Zone: z}, "")
	case 6:
		return one(Key{Kind: KindToken, Account: account, ID: w.pick("t1", "t2")}, secret)
	case 7:
		return one(Key{Kind: KindTSIGKey, Zone: z, Account: account, ID: "k1"}, secret)
	case 8, 11, 12, 13:
		return one(Key{Kind: KindDNSSECKey, Zone: z, ID: w.pick("k1", "k2")}, w.pick("", "", secret))
	case 9:
		return one(Key{Kind: KindServer, ID: w.pick("s1", "s2")}, "")
	case 14:
		return one(Key{Kind: KindDNSSEC, Zone: z, ID: w.pick(dnssecPlan, dnssecDenial, "other")}, "")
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

// futureAhead is after the clock of every server of a world.
const futureAhead = 23*time.Hour + 30*time.Minute

func futureVersion(at time.Time) Version {
	return Version{Time: milliseconds(at), Server: futureServer}
}

func futureBatch(seq uint64, at time.Time, changes ...Change) Batch {
	return Batch{BatchInfo: BatchInfo{Origin: futureServer, Seq: seq, Author: "x", Source: "x", Time: testStart, Version: futureVersion(at)}, Changes: changes}
}

// future sends to a random server a batch that only a later version of the program would make.
func (w *world) future() {
	s := w.servers[w.random.below(len(w.servers))]
	zone := name(w.pick("a.test.", "b.test."))
	w.futureIn(s, zone, dns.Name{})
}

// futureIn does it for a zone, and for a name of it or, without one, for random ones.
func (w *world) futureIn(s *server, zone, at dns.Name) {
	w.futures++
	b := futureBatch(w.futures, testStart.Add(futureAhead+time.Duration(w.attempts)*time.Second))
	created := s.created(w.t, ZoneKey(zone))
	if created.Zone.IsZero() || !created.Zone.Less(b.Version) {
		w.futures--
		return
	}
	for _, typ := range []dns.Type{dns.TypeA, dns.TypeCNAME, dns.TypeDNSKEY}[w.random.below(3):] {
		owner := name(w.pick("www.", "mail.", "x.y.") + zone.String())
		if w.random.below(4) == 0 {
			owner = zone
		}
		if at != (dns.Name{}) {
			owner = at
		}
		b.Changes = append(b.Changes, Change{Key: RRsetKey(zone, owner, typ), Op: OpPut, Created: created,
			Value: Value{Raw: &RawRRset{TTL: 1 << 31, Data: [][]byte{[]byte("b"), []byte("a")}}}})
	}
	s.receive(w.t, b)
	w.batches = append(w.batches, b)
}

// commit makes an edit that cannot fail.
func (w *world) commit(s *server, items ...EditItem) {
	w.t.Helper()
	bases := map[Key]Version{}
	for _, item := range items {
		if found, err := s.Item(w.t.Context(), item.Key); err == nil {
			bases[item.Key] = found.Version
		}
	}
	b := s.commit(w.t, items...)
	w.edited(items, bases, b)
	w.batches = append(w.batches, b)
}

// open starts a world with two zones and two accounts, and with the cases that chance alone may not
// bring, whatever the seed: a private part that comes after its item, and a change in reserve.
func (w *world) open(apart, behind bool) {
	first, relay, other, holder := w.servers[0], w.servers[1], w.servers[2], w.servers[3]
	start := append(append(newZone("a.test."), newZone("b.test.")...),
		data(Key{Kind: KindAccount, Account: "ana"}, `{}`, "private"), data(Key{Kind: KindAccount, Account: "bob"}, `{}`, ""))
	key := Key{Kind: KindDNSSECKey, Zone: name("a.test."), ID: "k1"}
	if apart { // two servers create the same zones and accounts apart
		if behind { // and the one whose clock is ahead later made them before
			other.after(-24 * time.Hour)
		}
		w.commit(other, start...)
		if behind {
			other.after(24 * time.Hour)
		}
		w.commit(other, data(key, `{"other":1}`, "other"))
	}
	w.commit(first, start...)
	for _, s := range w.servers[1:] {
		if s != other || !apart {
			s.pull(w.t, first)
		}
	}
	// The connection of relay ends before the second version of the key, and the private part of the
	// first one is in holder only.
	w.commit(first, data(key, `{"first":1}`, "first"))
	holder.pull(w.t, first)
	w.commit(first, data(key, `{"first":2}`, "first, again"))
	w.cut(relay, first)
	w.checkMissing(relay)
	if apart && behind {
		relay.take(w.t, other, other.ServerID())
		w.found["changes in reserve"] += queryInt(w.t, relay.Store, "SELECT count(*) FROM reserve")
	}
	w.request(relay, holder)
}

// cut gives to a server the batches that another one made, less the last: the connection ended.
func (w *world) cut(s, from *server) {
	have, err := s.Received(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	made, err := from.Batches(w.t.Context(), from.ServerID(), have[from.ServerID()], 1000)
	if err != nil || len(made) == 0 {
		w.t.Fatal(made, err)
	}
	s.receive(w.t, made[:len(made)-1]...)
}

func (w *world) request(s, from *server) {
	w.found["private parts that came later"] += s.request(w.t, from)
}

// lose takes a server away for good, with what only it had: batches, and private parts.
func (w *world) lose(s *server) {
	account := Key{Kind: KindAccount, Account: "lost"}
	for i := range 2 {
		w.commit(s, data(account, `{}`, fmt.Sprint("lost ", i)))
	}
	w.servers = slices.DeleteFunc(w.servers, func(o *server) bool { return o == s })
	w.cut(w.servers[w.random.below(len(w.servers))], s)

	// From now on, there is only what the others have.
	kept := map[Version]bool{}
	held := func(k Key, v Version) (held bool) {
		for _, o := range w.servers {
			if err := o.view(w.t.Context(), func(tx *txn) error {
				private, err := o.newApplier(tx, Version{}).privateAt(k, v)
				held = held || private != nil
				return err
			}); err != nil {
				w.t.Fatal(err)
			}
		}
		return held
	}
	for _, o := range w.servers {
		for _, b := range o.allBatches(w.t) {
			kept[b.Version] = true
		}
	}
	before := len(w.batches)
	w.batches = slices.DeleteFunc(w.batches, func(b Batch) bool { return !kept[b.Version] })
	w.found["batches lost for good"] += before - len(w.batches)
	for i := range w.batches {
		b := &w.batches[i]
		b.Changes = slices.Clone(b.Changes)
		for j := range b.Changes {
			if c := &b.Changes[j]; c.Private != nil && !held(c.Key, b.Version) {
				c.Private, c.PrivateOmitted = nil, true
			}
		}
	}
}

// cases makes, in zones that nothing else touches, the cases that many random edits bring.
func (w *world) cases() {
	a, b := w.servers[0], w.servers[1]
	key := Key{Kind: KindDNSSECKey, Zone: name("c.test."), ID: "k1"}
	w.commit(a, append(newZone("c.test.", rr("c.test.", "gone", dns.TypeA, "192.0.2.1"), data(key, `{}`, "kept")), newZone("d.test.")...)...)
	b.take(w.t, a, a.ServerID())
	w.commit(a, rr("c.test.", "www", dns.TypeA, "192.0.2.1"), rr("c.test.", "gone", dns.TypeA), data(key, `{"c":1}`, ""))
	w.commit(b, rr("c.test.", "www", dns.TypeCNAME, "web"))
	w.commit(a, data(ZoneKey(name("d.test.")), "", ""))
	w.attempts++
	w.futureIn(a, name("c.test."), name("x.c.test."))
}

// step makes a random edit in a random server, or takes what another one has.
func (w *world) step() {
	w.attempts++
	s := w.servers[w.random.below(len(w.servers))]
	defer s.checkZones(w.t)
	s.after(time.Duration(w.random.below(3)) * time.Millisecond) // often the same one
	if w.random.below(6) == 0 {
		from := w.servers[w.random.below(len(w.servers))]
		if origins := from.origins(w.t); w.random.below(3) == 0 || len(origins) == 0 {
			s.take(w.t, from, origins...)
			if from != s {
				w.request(s, from)
			}
		} else { // the connection ended after the batches of one origin
			s.take(w.t, from, origins[w.random.below(len(origins))])
			w.checkMissing(s)
		}
		w.found["changes in reserve"] += queryInt(w.t, s.Store, "SELECT count(*) FROM reserve")
		return
	}
	if w.random.below(20) == 0 {
		w.future()
		return
	}
	switch zone := ZoneKey(name(w.pick("a.test.", "b.test."))); w.random.below(12) {
	case 0:
		w.restore(s, zone)
		return
	case 1:
		w.dnssec(s, zone)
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
		bases := map[Key]Version{}
		for i := range items {
			found, err := s.Item(w.t.Context(), items[i].Key)
			if err != nil && !errors.Is(err, ErrNotFound) {
				w.t.Fatal(err)
			}
			items[i].Base, bases[items[i].Key] = found.Version, found.Version
		}
		r, err := s.Commit(w.t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: items})
		var invalid *InvalidError
		if err == nil {
			b := s.batch(w.t, r)
			w.edited(items, bases, b)
			w.batches = append(w.batches, b)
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

// restore restores something of a zone, if it can be done.
func (w *world) restore(s *server, zone Key) {
	history, err := s.History(w.t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset, KindDNSSECKey}, Zone: zone.Zone})
	if err != nil {
		w.t.Fatal(err)
	}
	if len(history) == 0 {
		return
	}
	r := Restore{Author: "ana", Source: SourceWeb, Zone: zone, Batch: history[w.random.below(len(history))].Version,
		Scope: []RestoreScope{RestoreBatch, RestoreInstant}[w.random.below(2)], After: w.random.below(3) == 0}
	seen, err := s.PreviewRestore(w.t.Context(), r)
	if errors.Is(err, ErrNotFound) {
		return
	}
	if err != nil {
		w.t.Fatal(err)
	}
	r.Newest = seen.Newest
	done, err := s.Restore(w.t.Context(), r)
	var invalid *InvalidError
	switch {
	case err == nil && len(seen.Problems) == 0:
		w.found["restorations"]++
		w.batches = append(w.batches, s.batch(w.t, done.Result))
	case errors.As(err, &invalid) && len(seen.Problems) > 0:
		for _, p := range invalid.Items {
			w.refused[p.Err.Error()]++
		}
	default:
		w.t.Fatalf("restored with %v, after %v", err, seen.Problems)
	}
}

// dnssec takes any step of DNSSEC in a zone.
func (w *world) dnssec(s *server, zone Key) {
	d, err := s.DNSSEC(zone)
	if errors.Is(err, ErrNotFound) {
		return
	}
	if err != nil {
		w.t.Fatal(err)
	}
	actions := d.allowed()
	if len(actions) == 0 {
		return
	}
	secret := fmt.Sprintf("private %d", w.attempts)
	r, err := s.ChangeDNSSEC(w.t.Context(), DNSSECChange{Author: "ana", Source: SourceWeb, Zone: zone, Base: d.Version,
		Action: actions[w.random.below(len(actions))], Denial: DenialNSEC, NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte{1}, Private: Private(secret)}})
	if errors.Is(err, ErrPrivateMissing) {
		w.found["steps of DNSSEC that wait for a private part"]++
		return
	}
	if err != nil {
		w.t.Fatal(err)
	}
	w.found["steps of DNSSEC"]++
	b := s.batch(w.t, r)
	for _, c := range b.Changes {
		if c.Key.Kind != KindDNSSECKey || c.Op == OpDelete {
			continue
		}
		want := secret // of a new key
		if !c.Previous.IsZero() {
			want = w.private[c.Key][c.PreviousVersion]
		}
		if got := string(c.Private.Reveal()); got != want || c.PrivateOmitted {
			w.t.Errorf("step of DNSSEC over %v: private part of %d bytes, want %d", c.Key, len(got), len(want))
		}
		if w.private[c.Key] == nil {
			w.private[c.Key] = map[Version]string{}
		}
		w.private[c.Key][b.Version] = want
	}
	w.batches = append(w.batches, b)
}

// Criterion of the task: the same batches, in random orders and with repetitions, leave the
// same. They come from servers that worked apart, with clocks up to 23 hours from each other, and
// two of them are of other versions of the program. In half of the groups a server is lost for good,
// with what only it had. No edit loses a private part in silence.
func TestRandomOrder(t *testing.T) {
	// What each group has: see world.open, world.deletions and world.lose.
	type group struct{ apart, behind, deletions, loses bool }
	groups, steps, orders := []group{{true, true, true, false}, {false, true, false, false}, {true, false, true, true}, {true, true, false, true}}, 160, 40
	if raceEnabled {
		groups, steps, orders = []group{{true, true, true, true}}, 40, 2
	}
	seed := newSeed(t)
	fresh := newServer(t)
	found := map[string]int{}
	total := 0
	for i, g := range groups {
		w := &world{t: t, random: sequence{seed: seed + uint64(i)}, deletions: g.deletions, refused: map[string]int{}, private: map[Key]map[Version]string{}, found: found}
		for j := range 4 {
			w.servers = append(w.servers, newServer(t).after([]time.Duration{0, time.Second, 23 * time.Hour, -time.Minute}[j]))
			w.servers[j].id = ServerID(w.random.below(1<<30) + 1) //nolint:gosec // G115: positive; the same for the same seed
		}
		// One of them is of a version that does not accept MX.
		older := w.servers[1]
		older.accept = func(k Key, raw RawRRset) (dns.RRset, error) {
			if k.Type == dns.TypeMX {
				return dns.RRset{}, errors.New("no MX in this version")
			}
			return acceptRRset(k, raw)
		}
		w.open(g.apart, g.behind)
		for j := range steps {
			w.step()
			if g.loses && j == steps*3/4 {
				w.lose(w.servers[[]int{0, 2, 3}[w.random.below(3)]])
			}
		}
		if raceEnabled { // a few steps may not bring every case
			w.cases()
		}
		total += len(w.batches)
		for range 2 {
			for _, s := range w.servers {
				s.pull(t, w.servers...)
			}
		}
		want := w.servers[0].dumped(t)
		if diff := difference(state(want), expected(t, w.batches, maxReserve)); diff != "" {
			t.Fatalf("world %d against the rules: %s", i, diff)
		}
		for _, s := range w.servers[1:] {
			if diff := difference(s.dumped(t), want); diff != "" {
				t.Fatalf("world %d: server %v is not like the first one: %s", i, s.ServerID(), diff)
			}
		}
		// The same batches as each server sends them now, without the private parts that it lost.
		var passed []Batch
		for _, s := range w.servers[:2] {
			passed = append(passed, s.allBatches(t)...)
		}
		for range orders {
			order := slices.Clone(w.batches)
			for range len(order) / 4 { // repeated
				order = append(order, order[w.random.below(len(order))])
			}
			for range len(order) / 2 {
				order = append(order, passed[w.random.below(len(passed))])
			}
			w.random.shuffle(order)
			fresh.checkOrder(t, order, want)
		}

		// What the servers kept, with private parts already left out of the changes that lost,
		// is enough for a new server.
		late := newServer(t)
		late.pull(t, w.servers[w.random.below(len(w.servers))])
		if diff := difference(late.dumped(t), want); diff != "" {
			t.Errorf("world %d: a new server is not like the others: %s", i, diff)
		}
		alike := slices.DeleteFunc(slices.Clone(w.servers), func(s *server) bool { return s == older }) // which does not accept what the others do
		for _, s := range append(alike[1:], late) {
			s.samePast(t, alike[0])
		}
		for _, s := range append(w.servers, late) {
			lost := s.marks(t)
			if !g.loses && lost != [2]int{} || g.loses && lost[0] == 0 || lost != late.marks(t) {
				t.Errorf("world %d: server %v misses %v private parts", i, s.ServerID(), lost)
			}
			found["private parts lost for good"] += lost[0] + lost[1]
		}

		for what, query := range map[string]string{
			"sets inactive":                "SELECT count(*) FROM rrset WHERE active = 0",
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
	t.Logf("%d orders of %d batches in %d groups", len(groups)*orders, total, len(groups))
	for _, what := range slices.Sorted(maps.Keys(found)) {
		t.Logf("%s: %d", what, found[what])
	}
	if found["changes in reserve"] == 0 || found["private parts that came later"] == 0 || found["items without their private part"] == 0 {
		t.Error("no change was in reserve, or no private part came after its item")
	}
	if found["private parts lost for good"] == 0 || found["batches lost for good"] == 0 {
		t.Error("no private part, or no batch, was lost with its server")
	}
	if found["sets inactive"] == 0 || found["sets not accepted"] == 0 || found["sets voided with their zone"] == 0 || found["marks of deletion"] == 0 || found["items with a private part"] == 0 ||
		found["edits that kept a private part"] == 0 || !raceEnabled && (found["restorations"] == 0 || found["steps of DNSSEC"] == 0) {
		t.Error("the random edits did not reach the cases that matter")
	}
}

// allBatches returns all the batches of a server as it sends them.
func (s *server) allBatches(t *testing.T) (out []Batch) {
	t.Helper()
	for _, origin := range s.origins(t) {
		b, err := s.Batches(t.Context(), origin, 0, maxSequence)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return out
}

// past returns, as text, the history and the zones as they were at every version of it.
func (s *server) past(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	zones, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindAccount, KindToken, KindServer}})
	if err != nil {
		t.Fatal(err)
	}
	out.WriteString(historyText(zones))
	for _, zone := range []string{"example.com.", "a.test.", "b.test."} {
		batches, err := s.History(t.Context(), HistoryQuery{Kinds: slices.Collect(maps.Keys(kinds)), Zone: name(zone)})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "\n%s\n%s\n", zone, historyText(batches))
		for _, b := range batches {
			value, sets, err := s.ZoneAt(t.Context(), ZoneKey(name(zone)), b.Version)
			if err != nil && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%v: %s", b.Version, value.Data)
			for _, set := range sets {
				fmt.Fprintf(&out, "; %v %s", set.Version, itemText(set))
			}
			out.WriteByte('\n')
		}
		s.checkZoneAtNow(t, zone)
	}
	return out.String()
}

// checkZoneAtNow fails unless the zone at the last instant is the one that the server has.
func (s *server) checkZoneAtNow(t *testing.T, zone string) {
	t.Helper()
	text := func(value Value, sets []Item) string {
		out := string(value.Data)
		for _, set := range sets {
			if set.Key.Type != dns.TypeSOA { // the serial is only in one of them
				out += fmt.Sprintf("; %v %s", set.Version, itemText(set))
			}
		}
		return out
	}
	now, err := s.Item(t.Context(), ZoneKey(name(zone)))
	if err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	items, err := s.Items(t.Context(), now.Key.setsQuery())
	if err != nil {
		t.Fatal(err)
	}
	value, sets, err := s.ZoneAt(t.Context(), ZoneKey(name(zone)), Version{Time: maxVersionTime})
	if err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	expect(t, "the zone at the last instant", text(value, sets), text(now.Value, items))
}

// samePast fails unless both servers, which have the same batches, tell the same history. The
// order in which the batches came decides which sets are in dropped_rrset: all of them are also in
// the batches, so with or without them the past is the same.
func (s *server) samePast(t *testing.T, other *server) {
	t.Helper()
	if raceEnabled {
		return
	}
	want := other.past(t)
	expect(t, "the past", s.past(t), want)
	if queryInt(t, s.Store, "SELECT count(*) FROM dropped_rrset") > 0 {
		mustExec(t, s.Store, "DELETE FROM dropped_rrset")
		expect(t, "the past without the sets dropped", s.past(t), want)
	}
}
