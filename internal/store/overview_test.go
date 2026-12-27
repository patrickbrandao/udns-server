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

// overviewServer has a zone with sets that lost to others, one that this version does not accept, and challenges.
func overviewServer(t *testing.T) *server {
	t.Helper()
	other, s := newServer(t), newServer(t)
	other.commit(t, newZone(testZone, rr(testZone, "odd", dns.TypeTXT, "refused"), rr(testZone, "b", dns.TypeA, "192.0.2.1"),
		rr(testZone, "x.b", dns.TypeA, "192.0.2.1"), rr(testZone, "x.b", dns.TypeTXT, "x"),
		rr(testZone, "_ACME-challenge", dns.TypeTXT, "one"), rr(testZone, "_acme-challenge.b", dns.TypeTXT, "two"),
		rr(testZone, "_acme-challenge.b", dns.TypeMX, "1 b"), rr(testZone, "c._acme-challenge", dns.TypeTXT, "no challenge"),
		rr(testZone, `_acme-challenge\.b`, dns.TypeTXT, "no challenge"))...)
	accept := s.accept
	s.accept = func(k Key, raw RawRRset) (dns.RRset, error) {
		if strings.HasPrefix(k.Name.String(), "odd.") {
			return dns.RRset{}, errors.New("refused")
		}
		return accept(k, raw)
	}
	s.pull(t, other)
	// Two servers apart: an alias, and later an address and a text.
	s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeCNAME, "b"))
	other.after(2*time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"), rr(testZone, "www", dns.TypeTXT, "t"))
	s.pull(t, other)
	return s
}

func setsText(sets []SetID) string {
	var out []string
	for _, id := range sets {
		out = append(out, strings.TrimSuffix(id.Name.String(), "."+testZone)+" "+id.Type.String())
	}
	return strings.Join(out, ", ")
}

func TestZoneInfo(t *testing.T) {
	s := overviewServer(t)
	zone := ZoneKey(name("EXAMPLE.com."))
	info, ok := s.ZoneInfo(zone)
	item := s.item(t, zone)
	if !ok || info.Zone != name(testZone) || info.Version != item.Version || info.Newest != item.Newest || !info.Floor.IsZero() ||
		info.Sets != 14 || info.Inactive != 2 || info.DNSSEC != DNSSECUnsigned {
		t.Errorf("zone: %+v, with the item %+v", info, item)
	}
	var challenges []string
	for n, v := range info.Challenges() {
		if got := s.item(t, RRsetKey(info.Zone, n, dns.TypeTXT)).Version; got != v {
			t.Errorf("%s: version %s, not %s", n, v, got)
		}
		challenges = append(challenges, n.String())
	}
	expect(t, "challenges", strings.Join(challenges, " "), "_acme-challenge.example.com. _acme-challenge.b.example.com.")

	// The sets are the ones of the database, in the same order, after any of them.
	items, err := s.Items(t.Context(), Query{Kind: KindRRset, Zone: &info.Zone})
	if err != nil || len(items) != info.Sets {
		t.Fatal(len(items), err)
	}
	all := []SetID{{}}
	for _, item := range items {
		all = append(all, SetID{item.Key.Name, item.Key.Type})
	}
	for i, after := range all {
		var got []SetID
		for id, active := range info.SetsAfter(after) {
			if item := items[i+len(got)]; item.Active != active {
				t.Errorf("%v: active is %v", id, active)
			}
			got = append(got, id)
		}
		expect(t, fmt.Sprintf("the sets after %v", after), setsText(got), setsText(all[i+1:]))
		for id := range info.SetsAfter(after) { // and it may stop at any of them
			if id != all[i+1] {
				t.Errorf("the first after %v is %v", after, id)
			}
			break
		}
		missing := SetID{after.Name, after.Type + 1}
		if i > 0 && !slices.Contains(all, missing) {
			got = nil
			for id := range info.SetsAfter(missing) {
				got = append(got, id)
			}
			expect(t, "after one that does not exist", setsText(got), setsText(all[i+1:]))
		}
	}

	// An edit with the same values, in the same second, changes the versions all the same.
	for _, owner := range []string{"_acme-challenge", "b"} {
		typ, text := dns.TypeTXT, "one"
		if owner == "b" {
			typ, text = dns.TypeA, "192.0.2.1"
		}
		s.commit(t, rr(testZone, owner, typ, text))
		s.commit(t, rr(testZone, owner, typ, text))
		now, _ := s.ZoneInfo(zone)
		if now.Newest != s.last(t) || now.Newest == info.Newest {
			t.Errorf("after the same value in %s: newest %s, last %s", owner, now.Newest, s.last(t))
		}
	}
	s.checkZones(t)

	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: newZone("b.test.")}); err != nil {
		t.Fatal(err)
	}
	infos := s.ZoneInfos()
	if len(infos) != 2 || infos[0].Zone != name(testZone) || infos[1].Zone != name("b.test.") {
		t.Errorf("zones: %+v", infos)
	}

	// The zone created again has a new floor, and what was made before is below it.
	old := s.last(t)
	s.after(time.Second).commit(t, data(zone, "", ""))
	if _, ok := s.ZoneInfo(zone); ok || len(s.ZoneInfos()) != 1 {
		t.Error("the zone is still there")
	}
	s.after(time.Second).commit(t, newZone(testZone)...)
	if again, ok := s.ZoneInfo(zone); !ok || !old.Less(again.Floor) || again.Sets != 2 || info.Sets != 14 {
		t.Errorf("the zone again: %+v after %s", again, old)
	}
	s.checkZones(t)
}

func TestSetDetails(t *testing.T) {
	s := overviewServer(t)
	zone := ZoneKey(name(testZone))
	id := func(owner string, typ dns.Type) SetID { return SetID{rr(testZone, owner, typ).Key.Name, typ} }
	sets := []SetID{id("@", dns.TypeSOA), id("B", dns.TypeA), id("nothing", dns.TypeA), id("odd", dns.TypeTXT), id("www", dns.TypeA),
		id("www", dns.TypeCNAME), id("www", dns.TypeTXT)}
	text := func(d SetDetails) string {
		return fmt.Sprintf("%s by %s active=%v rejected=%v superseded=%v%v over %v", setsText([]SetID{{d.Key.Name, d.Key.Type}}), d.Author,
			d.Active, d.Value.Rejected != nil, d.Superseded, d.SupersededBy, d.Supersedes)
	}
	got, read, err := s.SetDetails(t.Context(), zone, sets, 1<<20)
	if err != nil || read != len(sets) || len(got) != len(sets)-1 {
		t.Fatal(got, read, err)
	}
	var lines []string
	for _, d := range got {
		lines = append(lines, text(d))
		if item := s.item(t, d.Key); d.Version != item.Version || d.Active != item.Active {
			t.Errorf("%+v is not %+v", d, item)
		}
	}
	expect(t, "details", strings.Join(lines, "\n"), strings.Join([]string{
		"example.com. SOA by ana active=true rejected=false superseded=false[] over []",
		"b A by ana active=true rejected=false superseded=false[] over []",
		"odd TXT by ana active=false rejected=true superseded=false[] over []",
		"www A by ana active=true rejected=false superseded=false[] over []",
		"www CNAME by ana active=false rejected=false superseded=true[A TXT] over []",
		"www TXT by ana active=true rejected=false superseded=false[] over []",
	}, "\n"))
	if want := setText(s.item(t, got[0].Key).Value.RRset); setText(got[0].Value.RRset) != want {
		t.Errorf("SOA %s, not %s", setText(got[0].Value.RRset), want)
	}

	// Both keep the alias out: only the last one that is there has something to give back.
	s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeTXT))
	if got, _, err := s.SetDetails(t.Context(), zone, sets[4:6], 1<<20); err != nil || len(got) != 2 ||
		!slices.Equal(got[0].Supersedes, []dns.Type{dns.TypeCNAME}) || !slices.Equal(got[1].SupersededBy, []dns.Type{dns.TypeA}) {
		t.Errorf("without the text: %+v %v", got, err)
	}

	// No more than the size, but always one; the ones that do not exist count as read.
	if got, read, err := s.SetDetails(t.Context(), zone, sets[2:], 1); err != nil || read != 2 || len(got) != 1 || got[0].Key.Type != dns.TypeTXT {
		t.Errorf("a small size: %v %d %v", got, read, err)
	}
	if got, read, err := s.SetDetails(t.Context(), ZoneKey(name("other.test.")), sets, 1); err != nil || read != len(sets) || len(got) != 0 {
		t.Errorf("no such zone: %v %d %v", got, read, err)
	}
	// Any of the sets of a large zone, next to each other or far apart, with ones that do not exist.
	var items []EditItem
	var all []SetID
	for i := range 60 {
		item := rr(testZone, fmt.Sprintf("n%02d.many", i), dns.TypeA, "192.0.2.1")
		items, all = append(items, item), append(all, SetID{item.Key.Name, dns.TypeA}, SetID{item.Key.Name, dns.TypeTXT})
	}
	s.commit(t, items...)
	if _, read, err := s.SetDetails(t.Context(), zone, []SetID{all[0], all[len(all)/2], all[len(all)-1]}, 1<<20); read != 3 || err != nil {
		t.Errorf("%d of the sets far apart, %v", read, err)
	}
	for _, step := range []int{1, 2, 3, 2 * maxOthers, 2*maxOthers + 2, 2*maxOthers + 4, 119} {
		var asked []SetID
		want := ""
		for i := 0; i < len(all); i += step {
			if asked = append(asked, all[i]); all[i].Type == dns.TypeA {
				want += all[i].Name.String() + " "
			}
		}
		for _, size := range []int{1, 30, 1 << 20} {
			got := ""
			for rest := asked; len(rest) > 0; {
				found, read, err := s.SetDetails(t.Context(), zone, rest, size)
				if err != nil || read == 0 {
					t.Fatal(read, err)
				}
				for _, d := range found {
					got += d.Key.Name.String() + " "
				}
				rest = rest[read:]
			}
			expect(t, fmt.Sprintf("one of each %d, up to %d bytes", step, size), got, want)
		}
	}
	// Without the batch there is no author.
	if err := s.write(t.Context(), func(tx *txn) error {
		_, err := tx.exec("DELETE FROM batch")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, _, err := s.SetDetails(t.Context(), zone, sets[:1], 1); err != nil || len(got) != 1 || got[0].Author != "" {
		t.Errorf("without the history: %v %v", got, err)
	}
	closeTest(t, s.Store)
	if _, _, err := s.SetDetails(t.Context(), zone, sets, 1); err == nil {
		t.Error("read from a closed database")
	}
}

// A page of the history ends by its size, and the next one goes on from there.
func TestHistorySize(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	for i := range 5 {
		s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeTXT, strings.Repeat(string(rune('a'+i)), 200)))
	}
	q := HistoryQuery{Kinds: []Kind{KindZone, KindRRset}, Zone: name(testZone)}
	whole, err := s.History(t.Context(), q)
	if err != nil || len(whole) != 6 {
		t.Fatal(len(whole), err)
	}
	var sizes []int
	var all []HistoryBatch
	for q.Size = 500; ; q.Before = all[len(all)-1].Version {
		page, err := s.History(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		sizes = append(sizes, len(page))
		all = append(all, page...)
	}
	// Each change has the value before it too.
	if fmt.Sprint(sizes) != "[1 1 1 1 2]" || historyText(all) != historyText(whole) {
		t.Errorf("pages of %v batches:\n%s", sizes, historyText(all))
	}
}

func TestRRsetMetaEqualAndMergeUnknownFields(t *testing.T) {
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	if !EqualRRsetMeta(nil, &RRsetMeta{}) {
		t.Fatal("nil and empty RRsetMeta should be equal")
	}
	if EqualRRsetMeta(&RRsetMeta{Disabled: true}, &RRsetMeta{Disabled: false}) {
		t.Fatal("Disabled mismatch should not be equal")
	}
	if EqualRRsetMeta(&RRsetMeta{ExpiresAt: &t1}, &RRsetMeta{}) {
		t.Fatal("nil vs non-nil ExpiresAt should not be equal")
	}
	if EqualRRsetMeta(&RRsetMeta{ExpiresAt: &t1}, &RRsetMeta{ExpiresAt: &t2}) {
		t.Fatal("different ExpiresAt should not be equal")
	}
	if !EqualRRsetMeta(&RRsetMeta{ExpiresAt: &t1, Weights: []uint32{1, 2}}, &RRsetMeta{ExpiresAt: &t1, Weights: []uint32{1, 2}}) {
		t.Fatal("identical RRsetMeta should be equal")
	}
	if _, err := compactMetaJSON([]byte("not-json")); err == nil {
		t.Fatal("compactMetaJSON accepted invalid JSON")
	}
	if _, err := mergeRRsetMetaJSON("{bad", RRsetMeta{}); err == nil {
		t.Fatal("mergeRRsetMetaJSON accepted corrupt JSON")
	}
	// Preserve unknown D-0034 fields while setting and clearing every known field.
	merged, err := mergeRRsetMetaJSON(`{"future_flag":42,"disabled":true}`, RRsetMeta{
		Disabled:  true,
		Comment:   "hi",
		ExpiresAt: &t1,
		AutoHints: true,
		Weights:   []uint32{3, 7},
	})
	if err != nil {
		t.Fatalf("mergeRRsetMetaJSON set: %v", err)
	}
	if !strings.Contains(string(merged), `"future_flag":42`) || !strings.Contains(string(merged), `"auto_hints":true`) {
		t.Fatalf("mergeRRsetMetaJSON lost fields: %s", merged)
	}
	cleared, err := mergeRRsetMetaJSON(string(merged), RRsetMeta{})
	if err != nil {
		t.Fatalf("mergeRRsetMetaJSON clear: %v", err)
	}
	if string(cleared) != `{"future_flag":42}` {
		t.Fatalf("mergeRRsetMetaJSON cleared = %s, want {\"future_flag\":42}", cleared)
	}
}
