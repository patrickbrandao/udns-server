package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// last returns the version of the last batch that changed records of the test zone.
func (s *server) last(t *testing.T) Version {
	t.Helper()
	batches, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindRRset}, Zone: name(testZone), Limit: 1})
	if err != nil || len(batches) != 1 {
		t.Fatal(batches, err)
	}
	return batches[0].Version
}

// tryRestore restores what a preview showed, after checking that the preview left nothing behind and that both
// say the same.
func (s *server) tryRestore(t *testing.T, r Restore) (Restoration, error) {
	t.Helper()
	r.Author, r.Source = "ana", SourceWeb
	if r.Zone.Kind == "" {
		r.Zone = testZoneKey
	}
	var seen Restoration
	var err error
	s.unchanged(t, "a preview", func() { seen, err = s.PreviewRestore(t.Context(), r) })
	if err != nil {
		return seen, err
	}
	if zone := s.item(t, r.Zone); seen.Newest != zone.Newest || seen.BatchInfo != (BatchInfo{}) {
		t.Errorf("preview of version %v, with batch %v; the zone has %v", seen.Newest, seen.BatchInfo, zone.Newest)
	}
	r.Newest = seen.Newest
	done, err := s.Restore(t.Context(), r)
	var invalid *InvalidError
	if errors.As(err, &invalid) {
		expect(t, "problems of the preview", fmt.Sprint(seen.Problems), fmt.Sprint(invalid.Items))
		return seen, err
	}
	if err != nil {
		t.Fatalf("after the preview: %v", err)
	}
	if len(seen.Problems) > 0 {
		t.Errorf("restored, with %v", seen.Problems)
	}
	if done.Newest != s.item(t, r.Zone).Newest || done.Newest != done.Version {
		t.Errorf("newest version %v, batch %v", done.Newest, done.Version)
	}
	expect(t, "the preview", restorationText(seen), restorationText(done))
	s.checkZones(t)
	return done, nil
}

func (s *server) restore(t *testing.T, r Restore) Restoration {
	t.Helper()
	done, err := s.tryRestore(t, r)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	return done
}

// restoreLast undoes the last batch of the test zone.
func (s *server) restoreLast(t *testing.T) Restoration {
	t.Helper()
	return s.restore(t, Restore{Scope: RestoreBatch, Batch: s.last(t)})
}

func restorationText(r Restoration) string {
	var out []string
	for _, c := range r.Changes {
		text := func(v Value) string {
			if v.RRset == nil {
				return "-"
			}
			return setText(v.RRset)
		}
		out = append(out, text(c.Previous)+" -> "+text(c.Value))
	}
	for _, l := range r.Later {
		out = append(out, fmt.Sprintf("later: %s", l.Key))
	}
	for _, n := range r.NotRestored {
		out = append(out, fmt.Sprintf("not restored: %s (%v)", n.Key, n.Err))
	}
	return strings.Join(out, "\n")
}

// answered returns, as text, the sets that the zone has in the answers.
func (s *server) answered(t *testing.T, zone Key) string {
	t.Helper()
	items, err := s.Items(t.Context(), zone.setsQuery())
	if err != nil {
		t.Fatal(err)
	}
	return answeredText(items)
}

func answeredText(items []Item) string {
	var out []string
	for _, item := range items {
		if item.Active && item.Key.Type != dns.TypeSOA { // which has the serial
			out = append(out, itemText(item))
		}
	}
	return strings.Join(out, "; ")
}

func TestRestore(t *testing.T) {
	const inactive = " (the records were not in use, because of others at the same name)"
	notRecords := " (" + ErrNotRestorable.Error() + ")"
	www := func(texts ...string) EditItem { return rr(testZone, "www", dns.TypeA, texts...) }
	cname := func(texts ...string) EditItem { return rr(testZone, "www", dns.TypeCNAME, texts...) }
	x := func(texts ...string) EditItem { return rr(testZone, "x", dns.TypeA, texts...) }
	for _, test := range []struct {
		name string
		// run leaves the versions of the batches that it makes.
		run  func(t *testing.T, s *server) Restore
		want string // restorationText
		zone string // after it
	}{
		{"one set", func(t *testing.T, s *server) Restore {
			s.commit(t, newZone(testZone, www("192.0.2.1"), x("192.0.2.1"))...)
			b := s.commit(t, www("192.0.2.2"), x("192.0.2.2"))
			return Restore{Scope: RestoreSet, Batch: b.Version, Name: name("WWW." + testZone), Type: dns.TypeA}
		}, "www.example.com. 300 A 192.0.2.2 -> www.example.com. 300 A 192.0.2.1", "www.example.com. 300 A 192.0.2.1; x.example.com. 300 A 192.0.2.2"},

		// What changed after the batch is told, also what went back by itself to the same value.
		{"a batch, with changes after it", func(t *testing.T, s *server) Restore {
			s.commit(t, newZone(testZone, www("192.0.2.1"), x("192.0.2.1"), rr(testZone, "y", dns.TypeA, "192.0.2.1"))...)
			b := s.commit(t, www("192.0.2.2"), x(), rr(testZone, "y", dns.TypeA, "192.0.2.2"), rr(testZone, "new", dns.TypeA, "192.0.2.2"))
			s.commit(t, www("192.0.2.3"))
			s.commit(t, x("192.0.2.1"))
			return Restore{Scope: RestoreBatch, Batch: b.Version}
		}, "new.example.com. 300 A 192.0.2.2 -> -\nwww.example.com. 300 A 192.0.2.3 -> www.example.com. 300 A 192.0.2.1\n" +
			"y.example.com. 300 A 192.0.2.2 -> y.example.com. 300 A 192.0.2.1\n" +
			"later: rrset www.example.com. A of zone example.com.\nlater: rrset x.example.com. A of zone example.com.",
			"www.example.com. 300 A 192.0.2.1; x.example.com. 300 A 192.0.2.1; y.example.com. 300 A 192.0.2.1"},

		// What another server wrote at the same time, and lost.
		{"what a batch wrote", func(t *testing.T, s *server) Restore {
			other := newServer(t)
			other.receive(t, s.commit(t, newZone(testZone)...))
			lost := other.commit(t, www("192.0.2.1"), x("192.0.2.1"))
			s.after(time.Second).commit(t, www("192.0.2.2"))
			s.receive(t, lost)
			return Restore{Scope: RestoreBatch, Batch: lost.Version, After: true}
		}, "www.example.com. 300 A 192.0.2.2 -> www.example.com. 300 A 192.0.2.1\nlater: rrset www.example.com. A of zone example.com.",
			"www.example.com. 300 A 192.0.2.1; x.example.com. 300 A 192.0.2.1"},

		{"the zone at an instant", func(t *testing.T, s *server) Restore {
			b := s.commit(t, newZone(testZone, www("192.0.2.1"), x("192.0.2.1"))...)
			s.commit(t, www("192.0.2.2"), x(), rr(testZone, "new", dns.TypeTXT, "a"), data(testZoneKey, `{"n":1}`, ""))
			s.step(t, EnableDNSSEC)
			return Restore{Scope: RestoreInstant, Batch: b.Version}
		}, "new.example.com. 300 TXT \"a\" -> -\nwww.example.com. 300 A 192.0.2.2 -> www.example.com. 300 A 192.0.2.1\n- -> x.example.com. 300 A 192.0.2.1\n" +
			"not restored: dnssec example.com. denial" + notRecords + "\nnot restored: dnssec example.com. plan" + notRecords +
			"\nnot restored: dnssec-key example.com. KEY" + notRecords + "\nnot restored: zone example.com." + notRecords,
			"www.example.com. 300 A 192.0.2.1; x.example.com. 300 A 192.0.2.1"},

		// The zone has to exist: only its records come back.
		{"a batch that deleted the zone", func(t *testing.T, s *server) Restore {
			s.commit(t, newZone(testZone, www("192.0.2.1"), rr(testZone, "@", dns.TypeMX, "10 www"))...)
			s.commit(t, data(Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}, `{}`, "secret"))
			b := s.commit(t, data(testZoneKey, "", ""))
			s.commit(t, newZone(testZone, rr(testZone, "late", dns.TypeA, "192.0.2.9"))...)
			return Restore{Scope: RestoreBatch, Batch: b.Version}
		}, "- -> example.com. 300 MX 10 www.example.com.\nlate.example.com. 300 A 192.0.2.9 -> -\n- -> www.example.com. 300 A 192.0.2.1\n" +
			"not restored: zone example.com." + notRecords, "example.com. 300 MX 10 www.example.com.; www.example.com. 300 A 192.0.2.1"},

		{"a batch with a key", func(t *testing.T, s *server) Restore {
			s.commit(t, newZone(testZone, www("192.0.2.1"), data(Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}, `{}`, "secret"))...)
			b := s.commit(t, www(), data(Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}, ``, ""))
			return Restore{Scope: RestoreBatch, Batch: b.Version}
		}, "- -> www.example.com. 300 A 192.0.2.1\nnot restored: dnssec-key example.com. k1" + notRecords, "www.example.com. 300 A 192.0.2.1"},

		// The batch deleted the A, and the CNAME that had lost to it came back: it goes away again.
		{"a set that kept another one inactive", func(t *testing.T, s *server) Restore {
			mergedAlias(t, s)
			b := s.commit(t, www())
			return Restore{Scope: RestoreBatch, Batch: b.Version}
		}, "- -> www.example.com. 300 A 192.0.2.1\nwww.example.com. 300 CNAME x.example.com. -> -\n" +
			"not restored: rrset www.example.com. CNAME of zone example.com." + inactive, "www.example.com. 300 A 192.0.2.1; x.example.com. 300 A 192.0.2.1"},

		// The CNAME was inactive then, and stays so while the A is there.
		{"a name with an inactive set that stays", func(t *testing.T, s *server) Restore {
			mergedAlias(t, s)
			b := s.commit(t, www("192.0.2.2"))
			return Restore{Scope: RestoreBatch, Batch: b.Version}
		}, "www.example.com. 300 A 192.0.2.2 -> www.example.com. 300 A 192.0.2.1", "www.example.com. 300 A 192.0.2.1; www.example.com. 300 CNAME x.example.com. (inactive); x.example.com. 300 A 192.0.2.1"},

		// At the instant there was nothing at the name. Deleting only the A would bring the CNAME back.
		{"an instant before two incompatible sets", func(t *testing.T, s *server) Restore {
			mergedAlias(t, s)
			batches, err := s.Batches(t.Context(), s.ServerID(), 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			return Restore{Scope: RestoreInstant, Batch: batches[0].Version}
		}, "www.example.com. 300 A 192.0.2.1 -> -\nwww.example.com. 300 CNAME x.example.com. -> -", "x.example.com. 300 A 192.0.2.1"},

		{"the value is there already, and inactive", func(t *testing.T, s *server) Restore {
			b := s.commit(t, newZone(testZone, x("192.0.2.1"), cname("x"))...)
			other := newServer(t)
			other.receive(t, b)
			s.receive(t, other.after(time.Second).commit(t, cname(), www("192.0.2.1")))
			s.after(time.Minute).commit(t, www())
			return Restore{Scope: RestoreSet, Batch: b.Version, Name: name("www." + testZone), Type: dns.TypeCNAME, After: true}
		}, "- -> www.example.com. 300 CNAME x.example.com.\nlater: rrset www.example.com. CNAME of zone example.com.",
			"www.example.com. 300 CNAME x.example.com.; x.example.com. 300 A 192.0.2.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newServer(t)
			r := test.run(t, s)
			before := s.answered(t, testZoneKey)
			done := s.after(time.Minute).restore(t, r)
			got := restorationText(done)
			if d := s.dnssec(t); len(d.Keys) > 0 {
				got = strings.ReplaceAll(got, d.Keys[0].ID, "KEY")
			}
			expect(t, "restored", got, test.want)
			expect(t, "the zone", s.show(t, testZone), test.zone)
			b := s.batch(t, done.Result)
			if b.Author != "ana" || b.Source != SourceWeb || len(b.Changes) != len(done.Changes) {
				t.Errorf("batch %+v", b)
			}
			s.restore(t, Restore{Scope: RestoreBatch, Batch: done.Version})
			expect(t, "undone", s.answered(t, testZoneKey), before)
		})
	}
}

// mergedAlias makes a zone where the A of www, of this server, has won over its CNAME, of another one.
func mergedAlias(t *testing.T, s *server) {
	t.Helper()
	other := newServer(t)
	other.receive(t, s.commit(t, newZone(testZone, rr(testZone, "x", dns.TypeA, "192.0.2.1"))...))
	alias := other.commit(t, rr(testZone, "www", dns.TypeCNAME, "x"))
	s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"))
	s.receive(t, alias)
}

func TestRestoreRefused(t *testing.T) {
	s := newServer(t)
	www := RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)
	first := s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeCNAME, "x"), rr(testZone, "x", dns.TypeA, "192.0.2.1"))...)
	second := s.commit(t, rr(testZone, "www", dns.TypeCNAME), rr(testZone, "www", dns.TypeA, "192.0.2.1"))
	s.commit(t, rr(testZone, "@", dns.TypeMX, "10 www"))
	account := s.commit(t, data(Key{Kind: KindAccount, Account: "bob"}, `{}`, ""))
	s.unchanged(t, "a restoration refused", func() {
		for _, test := range []struct {
			name  string
			r     Restore
			want  error
			index int // of the first problem; -2 when the error is not of the content
		}{
			{"another zone", Restore{Scope: RestoreBatch, Batch: first.Version, Zone: ZoneKey(name("other.test."))}, ErrNotFound, -2},
			{"not a zone", Restore{Scope: RestoreBatch, Batch: first.Version, Zone: www}, ErrKind, -2},
			{"another scope", Restore{Scope: "other", Batch: first.Version}, ErrScope, -2},
			{"a set without its type", Restore{Scope: RestoreSet, Batch: first.Version, Name: www.Name}, ErrScope, -2},
			{"a batch that is not there", Restore{Scope: RestoreBatch, Batch: Version{Time: 1}}, ErrNotFound, -2},
			{"a batch of something else", Restore{Scope: RestoreBatch, Batch: account.Version}, ErrNotFound, -2},
			{"a set that the batch does not have", Restore{Scope: RestoreSet, Batch: first.Version, Name: www.Name, Type: dns.TypeA}, ErrNotFound, -2},
			{"before the zone", Restore{Scope: RestoreInstant, Batch: first.Version.before()}, ErrNotFound, -2},
			{"nothing to change", Restore{Scope: RestoreBatch, Batch: second.Version, After: true}, ErrNothingToRestore, -1},
			// The rules are the ones of any edit.
			{"what the zone needs", Restore{Scope: RestoreBatch, Batch: first.Version}, ErrZoneNeeds, 0},
			{"an alias where an MX leads", Restore{Scope: RestoreBatch, Batch: second.Version}, dns.ErrTargetAlias, 0},
			{"an alias with other records", Restore{Scope: RestoreSet, Batch: first.Version, Name: www.Name, Type: dns.TypeCNAME, After: true}, dns.ErrCNAMEAlone, 0},
		} {
			_, err := s.tryRestore(t, test.r)
			var invalid *InvalidError
			if !errors.Is(err, test.want) || errors.As(err, &invalid) != (test.index > -2) || invalid != nil && invalid.Items[0].Index != test.index {
				t.Errorf("%s: %v", test.name, err)
			}
		}
		if _, err := s.Restore(t.Context(), Restore{Author: "ana", Source: "other", Zone: testZoneKey, Scope: RestoreBatch, Batch: second.Version,
			Newest: s.item(t, testZoneKey).Newest}); !errors.Is(err, ErrText) {
			t.Errorf("another source: %v", err)
		}
	})
	// The zone changed since the preview, also only in its settings.
	r := Restore{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Scope: RestoreSet, Batch: first.Version, Name: name("x." + testZone), Type: dns.TypeA}
	seen, err := s.PreviewRestore(t.Context(), r)
	if err != nil || len(seen.Problems) > 0 {
		t.Fatal(seen, err)
	}
	s.commit(t, data(testZoneKey, `{"n":1}`, ""))
	s.unchanged(t, "a restoration of an old preview", func() {
		for _, newest := range []Version{seen.Newest, {}} {
			r.Newest = newest
			_, err = s.Restore(t.Context(), r)
			var conflict *ConflictError
			if !errors.As(err, &conflict) || conflict.Items[0].Key != testZoneKey || conflict.Items[0].Current.Newest != s.item(t, testZoneKey).Newest {
				t.Errorf("an old preview: %v", err)
			}
		}
	})
	// What this version does not accept does not come back.
	on := s.created(t, www)
	s.receive(t, futureBatch(1, testStart.Add(time.Second), Change{Key: www, Op: OpPut, Created: on, Value: Value{Raw: &RawRRset{TTL: 1 << 31, Data: [][]byte{{1, 2, 3, 4}}}}}))
	deleted := s.after(time.Minute).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.7"))
	if _, err := s.tryRestore(t, Restore{Scope: RestoreBatch, Batch: deleted.Version}); !errors.Is(err, dns.ErrTTL) {
		t.Errorf("a set that is not accepted: %v", err)
	}
}

// Criterion of the task: a restoration that does not fit a batch says how many sets it has.
func TestRestoreTooLarge(t *testing.T) {
	for _, test := range []struct {
		name         string
		sets, size   int
		limit        error
		previewShows bool
	}{
		{"as many as fit", MaxBatchItems, 1, nil, true},
		{"one more", MaxBatchItems + 1, 1, ErrTooManyItems, false},
		{"too large", 300, 4000, ErrBatchSize, true},
	} {
		s := newServer(t)
		first := s.commit(t, newZone(testZone)...)
		text := strings.Repeat(" "+strings.Repeat("a", 200), test.size/200+1)
		for i := 0; i < test.sets; i += 100 {
			var items []EditItem
			for j := i; j < min(i+100, test.sets); j++ {
				items = append(items, rr(testZone, fmt.Sprintf("h%d", j), dns.TypeTXT, strings.TrimSpace(text)))
			}
			s.commit(t, items...)
		}
		seen, err := s.tryRestore(t, Restore{Scope: RestoreInstant, Batch: first.Version})
		if len(seen.Changes) > 0 != test.previewShows {
			t.Errorf("%s: the preview has %d changes", test.name, len(seen.Changes))
		}
		if test.limit == nil {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		var large *RestoreTooLargeError
		if !errors.As(err, &large) || large.Items != test.sets || !errors.Is(err, test.limit) ||
			!strings.Contains(err.Error(), fmt.Sprint(test.sets, " sets")) ||
			!strings.Contains(err.Error(), "one batch at a time") {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

// Criterion of task 138 (D-0053, task 119; specs/007): a deleted zone with more than 1000 sets comes back
// whole in parts, using scope rrset on the deletion batch even after 90 days of history retention purged
// the earlier batches while the sets remain in dropped_rrset.
func TestRestoreDeletedLargeZone(t *testing.T) {
	const totalSets = 1200
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	for i := 0; i < totalSets; i += 200 {
		var items []EditItem
		for j := i; j < min(i+200, totalSets); j++ {
			items = append(items, rr(testZone, fmt.Sprintf("h%04d", j), dns.TypeA, fmt.Sprintf("192.0.%d.%d", j/250, j%250+1)))
		}
		s.commit(t, items...)
	}
	beforeDelete := s.answered(t, testZoneKey)

	// Simulate 90 days passing before the zone is deleted, and history retention purging batches older than 90 days.
	s.after(91 * 24 * time.Hour)
	del := s.commit(t, data(testZoneKey, "", ""))
	mustExec(t, s.Store, "DELETE FROM change WHERE version < ?", del.Version.bytes())
	mustExec(t, s.Store, "DELETE FROM batch WHERE version < ?", del.Version.bytes())

	// Recreate the zone empty (only SOA and NS), as required before restoring a deleted zone.
	s.after(time.Minute).commit(t, newZone(testZone)...)

	// Whole-batch restoration of the deletion does not fit one batch, and its message points to a path that works.
	_, err := s.tryRestore(t, Restore{Scope: RestoreBatch, Batch: del.Version})
	var large *RestoreTooLargeError
	if !errors.As(err, &large) || large.Items != totalSets || !errors.Is(err, ErrTooManyItems) {
		t.Fatalf("whole deletion batch: %v", err)
	}
	if !strings.Contains(err.Error(), "one set at a time") {
		t.Errorf("error message does not suggest restoring by set: %v", err)
	}

	// The sets are still in dropped_rrset and visible via ZoneAt right before the deletion.
	_, past, err := s.ZoneAt(t.Context(), testZoneKey, del.Version.before())
	if err != nil {
		t.Fatalf("ZoneAt before deletion: %v", err)
	}
	var toRestore []Item
	for _, set := range past {
		if set.Active && set.Key.Type == dns.TypeA {
			toRestore = append(toRestore, set)
		}
	}
	if len(toRestore) != totalSets {
		t.Fatalf("ZoneAt returned %d A sets, want %d", len(toRestore), totalSets)
	}

	// Restore enough individual sets from the deletion batch so the rest fits in a single batch (<= 1000).
	part := totalSets - MaxBatchItems
	newest := s.item(t, testZoneKey).Newest
	for i, set := range toRestore[:part] {
		r := Restore{
			Author: "ana",
			Source: SourceWeb,
			Zone:   testZoneKey,
			Scope:  RestoreSet,
			Batch:  del.Version,
			Name:   set.Key.Name,
			Type:   set.Key.Type,
			Newest: newest,
		}
		if i < 3 {
			done := s.after(time.Millisecond).restore(t, r)
			if len(done.Later) != 0 || len(done.NotRestored) != 0 {
				t.Errorf("set %d: later=%v notRestored=%v", i, done.Later, done.NotRestored)
			}
			newest = done.Newest
			continue
		}
		done, err := s.after(time.Millisecond).Restore(t.Context(), r)
		if err != nil {
			t.Fatalf("restore set %d (%s): %v", i, set.Key, err)
		}
		newest = done.Newest
	}

	// Now the remaining 1000 sets fit in one RestoreBatch of the deletion batch, bringing the whole zone back.
	done := s.after(time.Second).restore(t, Restore{Scope: RestoreBatch, Batch: del.Version})
	if len(done.Changes) != MaxBatchItems {
		t.Errorf("final batch restored %d sets, want %d", len(done.Changes), MaxBatchItems)
	}
	expect(t, "whole zone restored in parts", s.answered(t, testZoneKey), beforeDelete)
}

// Edge cases of RestoreSet on a batch that deleted the zone.
func TestRestoreSetFromDeletedZone(t *testing.T) {
	s := newServer(t)
	mergedAlias(t, s) // www has active A 192.0.2.1 and inactive CNAME -> x
	del := s.after(time.Minute).commit(t, data(testZoneKey, "", ""))
	s.after(time.Minute).commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.99"))...)
	laterVer := s.item(t, RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)).Version

	// A set that did not exist before the deletion is ErrNotFound; After:true on a deletion is also ErrNotFound.
	for _, r := range []Restore{
		{Scope: RestoreSet, Batch: del.Version, Name: name("missing." + testZone), Type: dns.TypeA},
		{Scope: RestoreSet, Batch: del.Version, Name: name("www." + testZone), Type: dns.TypeA, After: true},
	} {
		if _, err := s.tryRestore(t, r); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v: %v, want ErrNotFound", r, err)
		}
	}

	// An inactive set from before the deletion does not come back.
	seen, err := s.tryRestore(t, Restore{Scope: RestoreSet, Batch: del.Version, Name: name("www." + testZone), Type: dns.TypeCNAME})
	if !errors.Is(err, ErrNothingToRestore) || len(seen.NotRestored) != 1 || !errors.Is(seen.NotRestored[0].Err, ErrWasInactive) {
		t.Errorf("inactive set from deleted zone: seen=%+v err=%v", seen, err)
	}

	// A set overwritten after the recreation is reported in Later, restored, and undoable.
	before := s.answered(t, testZoneKey)
	done := s.after(time.Minute).restore(t, Restore{Scope: RestoreSet, Batch: del.Version, Name: name("WWW." + testZone), Type: dns.TypeA})
	if len(done.Later) != 1 || done.Later[0].Version != laterVer {
		t.Errorf("later: %+v, want version %v", done.Later, laterVer)
	}
	expect(t, "restored set", s.show(t, testZone), "www.example.com. 300 A 192.0.2.1")
	s.after(time.Minute).restore(t, Restore{Scope: RestoreBatch, Batch: done.Version})
	expect(t, "undone set", s.answered(t, testZoneKey), before)
}

// Criterion of the task: in histories made at random in servers that worked apart, restoring anything and then
// undoing it gives the zone that there was. A zone that had a problem, left by simultaneous edits, or records
// that this version does not accept, does not come back to them.
func TestRestoreAndUndo(t *testing.T) {
	groups, steps, tries := 4, 60, 40
	if raceEnabled {
		groups, steps, tries = 1, 30, 10
	}
	seed := newSeed(t)
	done, refused := map[string]int{}, map[string]int{}
	for g := range groups {
		w := &world{t: t, random: sequence{seed: seed + uint64(g)}, refused: map[string]int{}, private: map[Key]map[Version]string{}, found: map[string]int{}, deletions: g%2 == 1}
		for j := range 4 {
			w.servers = append(w.servers, newServer(t).after(time.Duration(j)*time.Second))
			w.servers[j].id = ServerID(w.random.below(1<<30) + 1) //nolint:gosec // G115: positive
		}
		w.open(false, false)
		for range steps {
			w.step()
		}
		s := w.servers[0]
		for range 2 {
			for _, other := range w.servers {
				other.pull(t, w.servers...)
			}
		}
		for n := range tries {
			s.after(time.Second)
			zone := ZoneKey(name(w.pick("a.test.", "b.test.")))
			history, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset}, Zone: zone.Zone})
			if err != nil {
				t.Fatal(err)
			}
			b := history[w.random.below(len(history))]
			r := Restore{Zone: zone, Batch: b.Version, Scope: []RestoreScope{RestoreSet, RestoreBatch, RestoreInstant}[w.random.below(3)], After: w.random.below(3) == 0}
			if c := b.Changes[w.random.below(len(b.Changes))]; r.Scope == RestoreSet {
				if c.Key.Kind != KindRRset {
					continue
				}
				r.Name, r.Type = c.Key.Name, c.Key.Type
			}
			what := fmt.Sprintf("group %d, try %d, %s of %v", g, n, r.Scope, b.Version)
			if _, err := s.Item(t.Context(), zone); errors.Is(err, ErrNotFound) {
				s.commit(t, newZone(zone.Zone.String())...)
			}
			before, problems := s.answered(t, zone), s.Problems(zone)
			now, err := s.Items(t.Context(), zone.setsQuery())
			if err != nil {
				t.Fatal(err)
			}
			wrong := slices.ContainsFunc(problems, func(p dns.Problem) bool { return !p.Warning }) ||
				slices.ContainsFunc(now, func(item Item) bool { return item.Value.Rejected != nil || !item.Key.Type.Editable() })
			restored, err := s.tryRestore(t, r)
			if err != nil {
				refused[string(r.Scope)+" "+err.Error()]++
				expect(t, what+", refused", s.answered(t, zone), before)
				continue
			}
			done[string(r.Scope)]++
			switch r.Scope {
			case RestoreInstant:
				_, past, err := s.ZoneAt(t.Context(), zone, r.Batch)
				if err != nil {
					t.Fatal(err)
				}
				expect(t, what, s.answered(t, zone), answeredText(past))
			case RestoreSet:
				i := slices.IndexFunc(b.Changes, func(c HistoryChange) bool { return c.Key.Name == r.Name && c.Key.Type == r.Type })
				want := b.Changes[i].Previous
				if r.After {
					want = b.Changes[i].Value
				}
				item, err := s.Item(t.Context(), b.Changes[i].Key)
				if active := err == nil && item.Active; active == want.IsZero() && !slices.ContainsFunc(restored.NotRestored, func(n NotRestored) bool { return n.Key == item.Key || n.Key == b.Changes[i].Key }) {
					t.Errorf("%s: active: %v, want %v", what, active, !want.IsZero())
				}
			}
			undo := Restore{Zone: zone, Scope: RestoreBatch, Batch: restored.Version}
			if _, err := s.after(time.Second).tryRestore(t, undo); err != nil {
				refused["undo"]++
				if !wrong {
					t.Errorf("%s: not undone: %v", what, err)
				}
				continue
			}
			expect(t, what+", undone", s.answered(t, zone), before)
		}
	}
	t.Logf("done: %v; refused: %v", done, refused)
	if !raceEnabled && (done["rrset"] == 0 || done["batch"] == 0 || done["instant"] == 0) {
		t.Error("some scope was never restored")
	}
}

// Preview says what Commit would do, for a batch as for a restoration.
func TestPreview(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	www := s.item(t, RRsetKey(name(testZone), name("www."+testZone), dns.TypeA))
	edit := func(items ...EditItem) Edit { return Edit{Author: "ana", Source: SourceAPI, Items: items} }
	over := func(item EditItem) EditItem { item.Base = www.Version; return item }
	key := data(Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}, `{}`, "secret-of-the-key")
	s.unchanged(t, "a preview", func() {
		r, err := s.Preview(t.Context(), edit(over(rr(testZone, "www", dns.TypeA, "192.0.2.2")), rr(testZone, "x", dns.TypeA, "192.0.2.2"), key))
		if err != nil || len(r.Problems) != 0 || len(r.Changes) != 3 || r.BatchInfo != (BatchInfo{}) || len(r.Changed) != 3 {
			t.Fatalf("preview: %+v, %v", r, err)
		}
		expect(t, "the first change", restorationText(Restoration{Result: Result{Changes: r.Changes[:1]}}), "www.example.com. 300 A 192.0.2.1 -> www.example.com. 300 A 192.0.2.2")
		if c := r.Changes[2]; c.Private != nil || !c.PrivateOmitted || strings.Contains(fmt.Sprintf("%+v", r)+string(c.Private.Reveal()), "secret-of-the-key") {
			t.Error("the preview has a private part")
		}
		r, err = s.Preview(t.Context(), edit(over(rr(testZone, "www", dns.TypeA, "192.0.2.2")), rr(testZone, "www", dns.TypeCNAME, "x")))
		if err != nil || len(r.Problems) != 2 || r.Problems[1].Index != 1 || !errors.Is(r.Problems[1], dns.ErrCNAMEAlone) || len(r.Changes) != 2 {
			t.Errorf("preview of a wrong edit: %v, %d changes, %v", r.Problems, len(r.Changes), err)
		}
		if r, err = s.Preview(t.Context(), edit()); err != nil || len(r.Problems) != 1 || !errors.Is(r.Problems[0], ErrNoItems) {
			t.Errorf("preview of nothing: %+v, %v", r, err)
		}
		_, err = s.Preview(t.Context(), edit(rr(testZone, "www", dns.TypeA, "192.0.2.2")))
		var conflict *ConflictError
		if !errors.As(err, &conflict) {
			t.Errorf("preview over an old version: %v", err)
		}
	})
	r, err := s.Commit(t.Context(), edit(key))
	if err != nil || len(r.Changes) != 1 || r.Changes[0].Private != nil || !r.Changes[0].PrivateOmitted || r.Problems != nil {
		t.Errorf("commit: %v", err)
	}
	closeTest(t, s.Store)
	if _, err := s.Preview(t.Context(), edit(key)); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

// TestAudit035RestoreRRsetMeta verifies that Store.Restore (RestoreSet, RestoreBatch, RestoreInstant)
// atomically restores and clears per-RRset metadata (disabled, comment, expires_at, weights)
// together with the RRset without leaving phantom metadata or touching KindZone.
func TestAudit035RestoreRRsetMeta(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "app", dns.TypeA, "192.0.2.1", "192.0.2.2"))...)
	z := name(testZone)
	appName := name("app." + testZone)
	appKey := RRsetKey(z, appName, dns.TypeA)
	zVer0 := s.item(t, testZoneKey).Version

	beforeMetaAt := s.item(t, appKey).Version
	appRR := *s.item(t, appKey).Value.RRset
	future := testStart.Add(24 * time.Hour)

	// Batch 1: disable + comment + weights + expires_at with identical RDATA.
	s.after(time.Second)
	bMeta, err := s.CommitRRsets(ctx, "ana", SourceWeb, false, []RRsetEdit{{
		EditItem: EditItem{Key: appKey, Base: beforeMetaAt, Value: Value{RRset: &appRR}},
		Meta: &RRsetMetaPatch{
			SetDisabled:  true,
			Disabled:     true,
			SetComment:   true,
			Comment:      "maintenance",
			SetExpiresAt: true,
			ExpiresAt:    &future,
			SetWeights:   true,
			Weights:      []uint32{2, 8},
		},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("CommitRRsets meta: %v", err)
	}
	if s.item(t, testZoneKey).Version != zVer0 {
		t.Fatal("CommitRRsets unexpectedly mutated KindZone.Version")
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(appName, dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("disabled app still served: %v", r.Kind)
	}

	// RestoreBatch (Before) on bMeta must undo the metadata-only change (not ErrNothingToRestore)
	// and must not list KindZone in NotRestored.
	s.after(time.Second)
	resUndo := s.restore(t, Restore{Scope: RestoreBatch, Batch: bMeta.Version})
	if len(resUndo.NotRestored) != 0 {
		t.Fatalf("unexpected NotRestored on metadata batch restore: %+v", resUndo.NotRestored)
	}
	gotClean := s.item(t, appKey)
	if gotClean.Value.Meta != nil && !gotClean.Value.Meta.IsZero() {
		t.Fatalf("phantom metadata left after restoring before bMeta: %+v", gotClean.Value.Meta)
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(appName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("app not served after restoring before disable: %v", r.Kind)
	}

	// Delete app, then RestoreSet(After: true) from bMeta to bring back RRset AND its metadata.
	s.after(time.Second)
	if _, err := s.CommitRRsets(ctx, "ana", SourceWeb, false, []RRsetEdit{{
		EditItem: EditItem{Key: appKey, Base: gotClean.Version},
	}}, nil, nil); err != nil {
		t.Fatalf("delete app: %v", err)
	}
	s.after(time.Second)
	s.restore(t, Restore{Scope: RestoreSet, Batch: bMeta.Version, Name: appName, Type: dns.TypeA, After: true})
	gotMeta := s.item(t, appKey)
	if gotMeta.Value.Meta == nil || !gotMeta.Value.Meta.Disabled || gotMeta.Value.Meta.Comment != "maintenance" ||
		gotMeta.Value.Meta.ExpiresAt == nil || !gotMeta.Value.Meta.ExpiresAt.Equal(future) ||
		!slices.Equal(gotMeta.Value.Meta.Weights, []uint32{2, 8}) {
		t.Fatalf("RestoreSet(After) lost metadata: %+v", gotMeta.Value.Meta)
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(appName, dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("restored disabled app unexpectedly served: %v", r.Kind)
	}

	// RestoreInstant back to beforeMetaAt restores clean RRset with no phantom metadata.
	s.after(time.Second)
	s.restore(t, Restore{Scope: RestoreInstant, Batch: beforeMetaAt})
	gotInstant := s.item(t, appKey)
	if gotInstant.Value.Meta != nil && !gotInstant.Value.Meta.IsZero() {
		t.Fatalf("RestoreInstant left phantom metadata: %+v", gotInstant.Value.Meta)
	}
	if r := s.Zones().Find(z, dns.TypeA).Lookup(appName, dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("RestoreInstant did not re-enable app: %v", r.Kind)
	}

	// Canonical JSON key ordering in mergeRRsetMetaJSON: editing disabled+comment -> comment="beta"
	// -> comment="alpha" must produce the exact same canonical meta JSON so restoring to the first
	// "alpha" batch reports ErrNothingToRestore.
	s.after(time.Second)
	curApp := s.item(t, appKey)
	bAlpha, err := s.CommitRRsets(ctx, "ana", SourceWeb, false, []RRsetEdit{{
		EditItem: EditItem{Key: appKey, Base: curApp.Version, Value: Value{RRset: &appRR}},
		Meta:     &RRsetMetaPatch{SetDisabled: true, Disabled: true, SetComment: true, Comment: "alpha"},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("commit alpha: %v", err)
	}
	s.after(time.Second)
	bBeta, err := s.CommitRRsets(ctx, "ana", SourceWeb, false, []RRsetEdit{{
		EditItem: EditItem{Key: appKey, Base: bAlpha.Version, Value: Value{RRset: &appRR}},
		Meta:     &RRsetMetaPatch{SetComment: true, Comment: "beta"},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("commit beta: %v", err)
	}
	s.after(time.Second)
	bAlpha2, err := s.CommitRRsets(ctx, "ana", SourceWeb, false, []RRsetEdit{{
		EditItem: EditItem{Key: appKey, Base: bBeta.Version, Value: Value{RRset: &appRR}},
		Meta:     &RRsetMetaPatch{SetComment: true, Comment: "alpha"},
	}}, nil, nil)
	if err != nil {
		t.Fatalf("commit alpha2: %v", err)
	}
	s.after(time.Second)
	if _, err := s.tryRestore(t, Restore{Scope: RestoreSet, Batch: bAlpha.Version, Name: appName, Type: dns.TypeA, After: true}); !errors.Is(err, ErrNothingToRestore) {
		t.Fatalf("Restore to identical canonical meta returned %v, want ErrNothingToRestore", err)
	}

	// Explicit zero non-nil Value.Meta (&RRsetMeta{}) with populated Raw.Meta must clear known
	// fields via mergeRRsetMetaJSON rather than silently keeping stale Raw.Meta.
	s.after(time.Second)
	staleRaw := rawOf(&appRR)
	staleRaw.Meta = []byte(`{"disabled":true,"comment":"alpha","future_v15":7}`)
	if _, err := s.Commit(ctx, Edit{
		Author: "ana",
		Source: SourceWeb,
		Items: []EditItem{{
			Key:   appKey,
			Base:  bAlpha2.Version,
			Value: Value{RRset: &appRR, Raw: staleRaw, Meta: &RRsetMeta{}},
		}},
	}); err != nil {
		t.Fatalf("Commit with explicit zero Meta over Raw.Meta: %v", err)
	}
	afterZero := s.item(t, appKey)
	if afterZero.Value.Meta != nil && !afterZero.Value.Meta.IsZero() {
		t.Fatalf("explicit zero Meta failed to clear known fields: %+v", afterZero.Value.Meta)
	}
	if gotRaw := string(afterZero.Value.Raw.Meta); gotRaw != `{"future_v15":7}` {
		t.Fatalf("explicit zero Meta Raw.Meta = %q, want %q", gotRaw, `{"future_v15":7}`)
	}
}
