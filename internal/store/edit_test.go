package store

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

const testZone = "example.com."

func (s *server) item(t *testing.T, k Key) Item {
	t.Helper()
	item, err := s.Item(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

// unchanged fails if f changes anything in the server.
func (s *server) unchanged(t *testing.T, what string, f func()) {
	t.Helper()
	before := s.dumped(t)
	f()
	if diff := difference(s.dumped(t), before); diff != "" {
		t.Errorf("%s changed the server: %s", what, diff)
	}
}

// Criterion of the task: an edit made over an old version is refused whole, with the current
// value of each item that changed.
func TestConflict(t *testing.T) {
	s := newServer(t)
	www, txt, gone, missing := rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "txt", dns.TypeTXT, "1"),
		rr(testZone, "gone", dns.TypeA, "192.0.2.1"), rr(testZone, "new", dns.TypeA, "192.0.2.1")
	s.commit(t, newZone(testZone, www, txt, gone)...)
	read := []EditItem{www, txt, gone, missing}
	for i := range read[:3] {
		read[i].Base = s.item(t, read[i].Key).Version
	}
	newer := s.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"), rr(testZone, "gone", dns.TypeA),
		rr(testZone, "new", dns.TypeA, "192.0.2.9"))

	s.unchanged(t, "an edit over an old version", func() {
		_, err := s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: read})
		var conflict *ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("error: %v", err)
		}
		expect(t, "message", err.Error(), "rrset www.example.com. A of zone example.com. changed after it was read (and 2 more)")
		var got []string
		for _, c := range conflict.Items {
			text := fmt.Sprintf("%d %s: ", c.Index, c.Key.Name)
			if c.Current == nil {
				text += "does not exist"
			} else {
				text += setText(c.Current.Value.RRset)
				if c.Current.Version != newer.Version {
					t.Errorf("%s: version %v, want %v", text, c.Current.Version, newer.Version)
				}
			}
			got = append(got, text)
		}
		expect(t, "conflicts", strings.Join(got, "; "), "0 www.example.com.: www.example.com. 300 A 192.0.2.2; "+
			"2 gone.example.com.: does not exist; 3 new.example.com.: new.example.com. 300 A 192.0.2.9")
	})

	// With the version that came in the answer, the edit goes in.
	www.Base = newer.Version
	if _, err := s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: []EditItem{www}}); err != nil {
		t.Error(err)
	}

	// The same for a zone, also after it is deleted and created again.
	zone := data(ZoneKey(name(testZone)), `{"x":1}`, "")
	zone.Base = s.item(t, zone.Key).Version
	s.after(time.Second).commit(t, data(zone.Key, "", ""))
	for _, again := range []bool{false, true} {
		if again {
			s.after(time.Second).commit(t, newZone(testZone)...)
		}
		_, err := s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: []EditItem{zone, www}})
		var conflict *ConflictError
		if !errors.As(err, &conflict) || len(conflict.Items) != 2 || (conflict.Items[0].Current != nil) != again ||
			conflict.Items[1].Current != nil {
			t.Errorf("zone created again: %v: %v", again, err)
		}
	}
}

func TestSimultaneousEdits(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	base := s.item(t, RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)).Version
	errs := make([]error, 8)
	var wait sync.WaitGroup
	for i := range errs {
		wait.Go(func() {
			item := rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", 10+i))
			item.Base = base
			_, errs[i] = s.Commit(t.Context(), Edit{Author: "ana", Source: SourceAPI, Items: []EditItem{item}})
		})
	}
	wait.Wait()
	winners := 0
	for i, err := range errs {
		var conflict *ConflictError
		if err == nil {
			winners++
			expect(t, "the zone", s.show(t, testZone), fmt.Sprintf("www.example.com. 300 A 192.0.2.%d", 10+i))
		} else if !errors.As(err, &conflict) {
			t.Error(err)
		}
	}
	if winners != 1 {
		t.Errorf("%d edits went in", winners)
	}
}

// What an edit cannot do, with the item and the field that are wrong. Nothing of it stays.
func TestInvalidEdit(t *testing.T) {
	s := newServer(t)
	account := Key{Kind: KindAccount, Account: "ana"}
	s.commit(t, append(newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "alias", dns.TypeCNAME, "www"),
		rr(testZone, "@", dns.TypeMX, "10 mail"), rr(testZone, "mail", dns.TypeA, "192.0.2.1")), data(account, `{}`, ""))...)
	long := strings.Repeat("a", 200)
	with := func(item EditItem, change func(*EditItem)) EditItem {
		change(&item)
		return item
	}
	var many, large []EditItem
	for i := range MaxBatchItems + 1 {
		many = append(many, rr(testZone, fmt.Sprintf("h%d", i), dns.TypeA, "192.0.2.1"))
	}
	for i := range 40 {
		var texts []string
		for j := range 100 {
			texts = append(texts, fmt.Sprintf("%d%s", j, long))
		}
		large = append(large, rr(testZone, fmt.Sprintf("h%d", i), dns.TypeTXT, texts...), rr(testZone, fmt.Sprintf("i%d", i), dns.TypeTXT, texts...))
	}
	twoCNAMEs := &dns.RRset{Name: name("x." + testZone), Type: dns.TypeCNAME}

	alone, leads := ".example.com. CNAME: "+dns.ErrCNAMEAlone.Error(), ".example.com.: "+dns.ErrTargetAlias.Error()
	before := s.dumped(t)
	for what, test := range map[string]struct {
		items []EditItem
		want  string // "index field: reason", for each one
	}{
		"empty":        {nil, "-1 : " + ErrNoItems.Error()},
		"too many":     {many, "-1 : " + ErrTooManyItems.Error()},
		"too large":    {large, "-1 : " + ErrBatchSize.Error()},
		"repeated":     {[]EditItem{rr(testZone, "x", dns.TypeA, "192.0.2.1"), rr(testZone, "X", dns.TypeA, "192.0.2.2")}, "1 : " + ErrRepeated.Error()},
		"no zone":      {[]EditItem{rr("other.com.", "www", dns.TypeA, "192.0.2.1")}, "0 : " + ErrNoOwner.Error()},
		"outside":      {[]EditItem{with(rr("other.com.", "www", dns.TypeA, "192.0.2.1"), func(i *EditItem) { i.Key.Zone = name(testZone) })}, "0 name: " + dns.ErrOutOfZone.Error()},
		"without NS":   {newZone("other.com.")[:2], "0 : " + ErrZoneNeeds.Error()},
		"without SOA":  {[]EditItem{newZone("other.com.")[0], newZone("other.com.")[2]}, "0 : " + ErrZoneNeeds.Error()},
		"delete NS":    {[]EditItem{rr(testZone, "@", dns.TypeNS)}, "0 : " + ErrZoneNeeds.Error()},
		"delete SOA":   {[]EditItem{rr(testZone, "@", dns.TypeSOA)}, "0 : " + ErrZoneNeeds.Error()},
		"second SOA":   {[]EditItem{rr(testZone, "x", dns.TypeSOA, "ns1 admin 1 2 3 4 5")}, "0 type: " + dns.ErrSOAPlace.Error()},
		"CNAME at top": {[]EditItem{rr(testZone, "@", dns.TypeCNAME, "www")}, "0 type: " + dns.ErrApexCNAME.Error()},
		"CNAME with A": {[]EditItem{rr(testZone, "www", dns.TypeCNAME, "x")}, "0 type: www" + alone},
		"A with CNAME": {[]EditItem{rr(testZone, "alias", dns.TypeA, "192.0.2.1")}, "0 type: alias" + alone},
		"both at once": {[]EditItem{rr(testZone, "x", dns.TypeA, "192.0.2.1"), rr(testZone, "y", dns.TypeA, "192.0.2.1"), rr(testZone, "x", dns.TypeCNAME, "y")}, "0 type: x" + alone + "; 2 type: x" + alone},
		"both, and one goes": {[]EditItem{rr(testZone, "mail", dns.TypeA), rr(testZone, "mail", dns.TypeTXT, "x"), rr(testZone, "mail", dns.TypeCNAME, "www")},
			"1 type: mail" + alone + "; 2 type: mail" + alone},
		"MX to CNAME":   {[]EditItem{rr(testZone, "x", dns.TypeMX, "10 mail", "20 Alias")}, "0 value: x.example.com. MX exchange Alias" + leads},
		"NS to CNAME":   {[]EditItem{rr(testZone, "sub", dns.TypeNS, "alias")}, "0 value: sub.example.com. NS name server alias" + leads},
		"SRV to CNAME":  {[]EditItem{rr(testZone, "_x._tcp", dns.TypeSRV, "1 1 80 new"), rr(testZone, "new", dns.TypeCNAME, "www")}, "0 value: _x._tcp.example.com. SRV target new" + leads + "; 1 name: _x._tcp.example.com. SRV target new" + leads},
		"CNAME with MX": {[]EditItem{rr(testZone, "mail", dns.TypeA), rr(testZone, "Mail", dns.TypeCNAME, "www")}[1:], "0 type: mail" + alone},
		"CNAME of NS":   {[]EditItem{rr(testZone, "ns1", dns.TypeCNAME, "www")}, "0 name: example.com. NS name server ns1" + leads},
		"type":          {[]EditItem{rr(testZone, "x", dns.TypeSPF, `\# 1 00`)}, "0 type: " + ErrNotEditable.Error()},
		"signature": {[]EditItem{with(rr(testZone, "x", dns.TypeA, "192.0.2.1"), func(i *EditItem) { i.Key.Type = dns.TypeRRSIG })},
			"0 type: " + ErrNotEditable.Error()},
		"question type": {[]EditItem{{Key: RRsetKey(name(testZone), name(testZone), 0)}}, "0 type: " + dns.ErrRRsetType.Error()},
		"other name": {[]EditItem{with(rr(testZone, "x", dns.TypeA, "192.0.2.1"), func(i *EditItem) { i.Key.Name = name("y." + testZone) })},
			"0 value: " + ErrValueKey.Error()},
		"TTL":            {[]EditItem{with(rr(testZone, "x", dns.TypeA, "192.0.2.1"), func(i *EditItem) { i.Value.RRset.TTL = 1 << 31 })}, "0 value: " + dns.ErrTTL.Error()},
		"no records":     {[]EditItem{{Key: RRsetKey(name(testZone), twoCNAMEs.Name, dns.TypeCNAME), Value: Value{RRset: twoCNAMEs}}}, "0 value: " + dns.ErrRRsetEmpty.Error()},
		"JSON as set":    {[]EditItem{data(RRsetKey(name(testZone), name("x."+testZone), dns.TypeA), `{}`, "")}, "0 value: " + ErrValueKind.Error()},
		"set as JSON":    {[]EditItem{{Key: Key{Kind: KindServer, ID: "x"}, Value: rr(testZone, "x", dns.TypeA, "192.0.2.1").Value}}, "0 value: " + ErrValueKind.Error()},
		"not an object":  {[]EditItem{data(Key{Kind: KindServer, ID: "x"}, `[1]`, "")}, "0 value: " + ErrData.Error()},
		"not JSON":       {[]EditItem{data(Key{Kind: KindServer, ID: "x"}, `{"a":`, "")}, "0 value: " + ErrData.Error()},
		"nothing there":  {[]EditItem{rr(testZone, "x", dns.TypeA)}, "0 : " + ErrNotExist.Error()},
		"private of set": {[]EditItem{with(rr(testZone, "x", dns.TypeA, "192.0.2.1"), func(i *EditItem) { i.Private = Private("x") })}, "0 private: " + ErrPrivate.Error()},
		"in a deleted zone": {[]EditItem{data(ZoneKey(name(testZone)), "", ""), rr(testZone, "x", dns.TypeA, "192.0.2.1")},
			"1 : " + ErrOwnerDeleted.Error()},
		"of no account": {[]EditItem{data(Key{Kind: KindToken, Account: "bob", ID: "t"}, `{}`, "x")}, "0 : " + ErrNoOwner.Error()},
		"kind":          {[]EditItem{data(Key{Kind: "x"}, `{}`, "")}, "0 kind: " + ErrKind.Error()},
		"view":          {[]EditItem{data(Key{Kind: KindZone, View: "a b"}, `{}`, "")}, "0 view: " + ErrText.Error()},
		"account":       {[]EditItem{data(Key{Kind: KindAccount, Account: "a\nb"}, `{}`, "")}, "0 account: " + ErrText.Error()},
		"id":            {[]EditItem{data(Key{Kind: KindServer, ID: "a b"}, `{}`, "")}, "0 id: " + ErrText.Error()},
		"other fields":  {[]EditItem{data(Key{Kind: KindServer, ID: "a", Account: "b"}, `{}`, "")}, "0 : " + ErrKeyFields.Error()},
	} {
		_, err := s.tryCommitUnread(t.Context(), test.items...)
		var invalid *InvalidError
		if !errors.As(err, &invalid) {
			t.Errorf("%s: %v", what, err)
			continue
		}
		var got []string
		for _, item := range invalid.Items {
			got = append(got, fmt.Sprintf("%d %s: %v", item.Index, item.Field, item.Err))
		}
		expect(t, what, strings.Join(got, "; "), test.want)
	}
	if diff := difference(s.dumped(t), before); diff != "" {
		t.Errorf("the edits refused changed the server: %s", diff)
	}

	_, err := s.tryCommit(t.Context(), rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "x", dns.TypeA), rr(testZone, "y", dns.TypeA))
	expect(t, "message", err.Error(), "invalid batch: item 2: the item does not exist (and 1 more)")
	if !errors.Is(err, ErrNotExist) {
		t.Error("the reason is not in the error")
	}
	for _, e := range []Edit{{Author: "", Source: SourceWeb}, {Author: "ana\x00", Source: SourceWeb}, {Author: "ana", Source: "x"}} {
		e.Items = []EditItem{rr(testZone, "x", dns.TypeA, "192.0.2.1")}
		if _, err := s.Commit(t.Context(), e); !errors.Is(err, ErrText) {
			t.Errorf("%q %q: %v", e.Author, e.Source, err)
		}
	}
}

// tryCommitUnread is tryCommit for keys that may not be valid, and for long lists of new items.
func (s *server) tryCommitUnread(ctx context.Context, items ...EditItem) (Result, error) {
	for _, item := range items {
		if _, err := item.Key.normalized().check(); err != nil || len(items) > 10 {
			return s.Commit(ctx, Edit{Author: "ana", Source: SourceWeb, Items: items})
		}
	}
	return s.tryCommit(ctx, items...)
}

// What servers did apart may leave incompatible sets. The user repairs the name step by step.
func TestRepairAfterMerge(t *testing.T) {
	a, b := newServer(t), newServer(t)
	a.commit(t, newZone(testZone)...)
	b.pull(t, a)
	a.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"), rr(testZone, "@", dns.TypeMX, "10 www"))
	b.after(2*time.Second).commit(t, rr(testZone, "www", dns.TypeCNAME, "web"))
	a.pull(t, b)
	const merged = `example.com. 300 MX 10 www.example.com.; www.example.com. 300 A 192.0.2.1 (inactive); www.example.com. 300 CNAME web.example.com.`
	expect(t, "merged", a.show(t, testZone), merged)

	// The one that lost does not take the place of the other in silence.
	if _, err := a.after(2*time.Second).tryCommit(t.Context(), rr(testZone, "www", dns.TypeA, "192.0.2.2")); !errors.Is(err, dns.ErrCNAMEAlone) {
		t.Errorf("edit of the inactive set: %v", err)
	}
	// Other names are not stopped by what is wrong here.
	r, err := a.tryCommit(t.Context(), rr(testZone, "x", dns.TypeA, "192.0.2.3"))
	if err != nil || len(r.Changed) != 1 {
		t.Errorf("edit of another name: %v %v", r.Changed, err)
	}
	a.commit(t, rr(testZone, "x", dns.TypeA))
	r, err = a.tryCommit(t.Context(), rr(testZone, "www", dns.TypeCNAME))
	if err != nil || len(r.Changed) != 2 {
		t.Errorf("deletion of the winner: %v %v", r.Changed, err)
	}
	expect(t, "repaired", a.show(t, testZone), `example.com. 300 MX 10 www.example.com.; www.example.com. 300 A 192.0.2.1`)
	// The one that won may be changed while the other one waits.
	a.commit(t, rr(testZone, "y", dns.TypeA, "192.0.2.1"))
	b.after(time.Minute).commit(t, rr(testZone, "y", dns.TypeCNAME, "web"))
	a.pull(t, b)
	a.commit(t, rr(testZone, "y", dns.TypeCNAME, "other"))
	expect(t, "the winner changed", a.show(t, testZone), `example.com. 300 MX 10 www.example.com.; www.example.com. 300 A 192.0.2.1; `+
		`y.example.com. 300 A 192.0.2.1 (inactive); y.example.com. 300 CNAME other.example.com.`)
	a.commit(t, rr(testZone, "y", dns.TypeCNAME), rr(testZone, "y", dns.TypeA))
	// In one batch, one type takes the place of the other.
	a.commit(t, rr(testZone, "@", dns.TypeMX))
	a.commit(t, rr(testZone, "www", dns.TypeA), rr(testZone, "www", dns.TypeCNAME, "web"))
	expect(t, "exchanged", a.show(t, testZone), `www.example.com. 300 CNAME web.example.com.`)
}

// Criterion of the task: a server whose clock is one hour ahead does not make any later edit be
// ignored, in any server, also after a restart.
func TestClockAhead(t *testing.T) {
	a, ahead, c := newServer(t), newServer(t).after(time.Hour), newServer(t).after(-time.Minute)
	a.commit(t, newZone(testZone)...)
	ahead.pull(t, a)
	first := ahead.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.0"))
	if r := a.receive(t, first); r.Ahead != time.Hour || r.Known {
		t.Errorf("signal of the clock: %v", r)
	}
	if r := a.receive(t, first); !r.Known || len(r.Changed) != 0 {
		t.Errorf("the same batch again: %v", r)
	}
	a.after(time.Hour - 10*time.Second)
	if r := newServerAt(t, a.clock).receive(t, first); r.Ahead != 0 {
		t.Errorf("signal 10 s ahead: %v", r.Ahead)
	}
	a.after(10*time.Second - time.Hour)

	servers := []*server{a, ahead, c}
	for i := 1; i <= 8; i++ {
		s := servers[i%3].after(time.Millisecond)
		s.pull(t, servers...)
		if i%4 == 0 { // the last version seen survives a restart
			closeTest(t, s.Store)
			again, err := Open(t.Context(), s.dir.path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeTest(t, again) })
			again.now = s.now
			s.Store = again
		}
		s.commit(t, rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", i)))
		for _, other := range servers {
			other.pull(t, servers...)
			expect(t, fmt.Sprintf("edit %d in %v", i, other.ServerID()), other.show(t, testZone), fmt.Sprintf("www.example.com. 300 A 192.0.2.%d", i))
		}
	}
}

func newServerAt(t *testing.T, at time.Time) *server {
	s := newServer(t)
	s.clock = at
	return s
}

func (s *server) serial(t *testing.T) uint32 {
	t.Helper()
	zone := s.item(t, ZoneKey(name(testZone)))
	wantSerial := s.ZoneSerial(name(testZone))
	soa := s.item(t, RRsetKey(name(testZone), name(testZone), dns.TypeSOA))
	for r := range soa.Value.RRset.Records() {
		value, err := dns.ReadSOA(r.Data)
		if err != nil {
			t.Fatal(err)
		}
		if value.Serial != wantSerial || dns.SerialCompare(value.Serial, zone.Newest.Serial()) < 0 || value.Minimum != 300 || value.Refresh != 3600 {
			t.Errorf("SOA %+v, serial of the zone %d (newest %d)", value, wantSerial, zone.Newest.Serial())
		}
		return value.Serial
	}
	return 0
}

func TestSerialNeverGoesBack(t *testing.T) {
	a, b := newServer(t), newServer(t)
	last := uint32(0)
	check := func(what string, s *server, grows bool) {
		t.Helper()
		got := s.serial(t)
		if got < last || grows && got == last {
			t.Errorf("%s: serial %d after %d", what, got, last)
		}
		last = got
	}
	www := rr(testZone, "www", dns.TypeA, "192.0.2.1")
	created := a.commit(t, newZone(testZone, www)...)
	for _, d := range created.Changes[1].Value.Raw.Data {
		if soa, err := dns.ReadSOA(d); err != nil || soa.Serial != 0 {
			t.Errorf("the batch has the serial that the user typed: %+v %v", soa, err)
		}
	}
	check("created", a, true)
	if want := testStart.Unix(); int64(last) != want {
		t.Errorf("serial %d, want the time of the edit, %d", last, want)
	}
	a.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	check("in the same second", a, false)
	a.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA))
	check("a set deleted", a, true)
	a.after(-time.Hour).commit(t, www)
	check("restored, with the clock an hour behind", a, false)
	b.after(time.Hour).pull(t, a)
	b.commit(t, data(ZoneKey(name(testZone)), "", ""))
	b.after(-2*time.Hour).commit(t, newZone(testZone)...)
	check("the zone deleted and created again", b, true)
	a.pull(t, b)
	check("the same in the other server", a, false)
	a.commit(t, data(ZoneKey(name(testZone)), "", ""))
	a.commit(t, newZone(testZone, www)...)
	check("and once more there", a, false)
	b.pull(t, a)
	if got := b.serial(t); got != last {
		t.Errorf("serial %d, and %d in the other server", got, last)
	}
	// Permissions and TSIG keys do not change what the zone answers.
	before := a.item(t, ZoneKey(name(testZone))).Newest
	account := Key{Kind: KindAccount, Account: "ana"}
	a.commit(t, data(account, `{}`, ""), data(Key{Kind: KindPermission, Zone: name(testZone), Account: "ana"}, `{}`, ""))
	if got := a.item(t, ZoneKey(name(testZone))).Newest; got != before {
		t.Error("a permission changed the serial")
	}
	a.commit(t, data(Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k"}, `{}`, ""))
	if got := a.item(t, ZoneKey(name(testZone))).Newest; got == before {
		t.Error("a DNSSEC key did not change the serial")
	}
}

// When the batch cannot be written, the error tells that, and nothing of it is there.
func TestCommitFails(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	var items []EditItem
	for i := range 100 {
		items = append(items, rr(testZone, fmt.Sprintf("h%d", i), dns.TypeTXT, strings.Repeat("a", 250)))
	}
	s.unchanged(t, "a full disk", func() {
		pages := pool{s.writer}.run(t, "PRAGMA page_count")
		pool{s.writer}.run(t, "PRAGMA max_page_count = "+pages)
		if _, err := s.tryCommit(t.Context(), items...); !errors.Is(err, ErrFull) || errors.Is(err, ErrCommitUnknown) {
			t.Errorf("full disk: %v", err)
		}
		pool{s.writer}.run(t, "PRAGMA max_page_count = 1000000")
	})
	s.unchanged(t, "a canceled edit", func() {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.Commit(ctx, Edit{Author: "ana", Source: SourceWeb, Items: items}); !errors.Is(err, context.Canceled) {
			t.Errorf("canceled: %v", err)
		}
	})
	s.unchanged(t, "an edit with the clock in 2107", func() {
		clock := s.clock
		s.clock = time.Date(2107, 1, 1, 0, 0, 0, 0, time.UTC)
		if _, err := s.tryCommit(t.Context(), items...); !errors.Is(err, ErrClock) {
			t.Errorf("clock: %v", err)
		}
		s.clock = clock
	})
	s.commit(t, items...) // the same edit, once it can be written
	s.unchanged(t, "an edit after a commit of unknown result", func() {
		stopped := fmt.Errorf("%w; the cause was: test", ErrWritesStopped)
		s.stopped.Store(&stopped)
		_, err := s.tryCommit(t.Context(), rr(testZone, "x", dns.TypeA, "192.0.2.1"))
		if !errors.Is(err, ErrWritesStopped) {
			t.Errorf("writes stopped: %v", err)
		}
	})
	closeTest(t, s.Store)
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: items}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

// TestConflictMemory checks that a batch with many large conflicts does not load all their current values into memory
// (task 138; specs/007).
func TestConflictMemory(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	// 10 TXT sets of ~30 KB each (near the 32 KB RRset limit); 1000 conflicting items load tens of MB if every
	// conflict decodes its current value.
	chunk := `"` + strings.Repeat("a", 200) + `"`
	record := strings.TrimSpace(strings.Repeat(chunk+" ", 10)) // ~2 KB per TXT record
	const numSets = 10
	keys := make([]Key, numSets)
	for i := range numSets {
		texts := make([]string, 15)
		for j := range texts {
			texts[j] = fmt.Sprintf(`"r%d-%02d" %s`, i, j, record)
		}
		item := rr(testZone, fmt.Sprintf("big%d", i), dns.TypeTXT, texts...)
		s.commit(t, item)
		keys[i] = item.Key
	}
	// All MaxBatchItems items conflict (Base is zero while the sets exist).
	batch := make([]EditItem, MaxBatchItems)
	for i := range batch {
		batch[i] = EditItem{Key: keys[i%numSets]}
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	_, err := s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: batch})
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("error: %v", err)
	}
	if len(conflict.Items) != MaxBatchItems {
		t.Fatalf("conflicts: %d, want %d", len(conflict.Items), MaxBatchItems)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc) //nolint:gosec // G115: heap bytes in test
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("1000 large conflicts: retained=%.2f MiB, total_alloc=%.2f MiB",
		float64(retained)/(1<<20), float64(allocated)/(1<<20))

	// First conflict always has its full value; all conflicts have Current with Version; total retained stays bounded.
	if conflict.Items[0].Current == nil || conflict.Items[0].Current.Value.RRset == nil {
		t.Error("first conflict missing current value")
	}
	withValue := 0
	for i, c := range conflict.Items {
		if c.Index != i || c.Key != keys[i%numSets] || c.Current == nil || c.Current.Version.IsZero() {
			t.Fatalf("conflict %d: %+v", i, c)
		}
		if !c.Current.Value.IsZero() {
			withValue++
		}
	}
	runtime.KeepAlive(conflict)
	const maxRetained = 16 << 20
	if retained > maxRetained {
		t.Errorf("retained heap %.2f MiB exceeds %d MiB (loaded %d full values)",
			float64(retained)/(1<<20), maxRetained/(1<<20), withValue)
	}
	if withValue == MaxBatchItems {
		t.Errorf("loaded current values for all %d conflicts", withValue)
	}

	// A conflict on the very last item of a 1000-item batch also avoids loading the values of the 999 non-conflicting items.
	versions := make([]Version, numSets)
	for i, k := range keys {
		versions[i] = s.item(t, k).Version
	}
	lateBatch := make([]EditItem, MaxBatchItems)
	for i := range MaxBatchItems - 1 {
		lateBatch[i] = EditItem{Key: keys[i%numSets], Base: versions[i%numSets]}
	}
	lateBatch[MaxBatchItems-1] = EditItem{Key: keys[0]} // conflicts

	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: lateBatch})
	var lateConflict *ConflictError
	if !errors.As(err, &lateConflict) || len(lateConflict.Items) != 1 || lateConflict.Items[0].Index != MaxBatchItems-1 ||
		lateConflict.Items[0].Current == nil || lateConflict.Items[0].Current.Value.RRset == nil {
		t.Fatalf("late conflict: %v", err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	lateAlloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("1 late conflict after 999 matching large items: total_alloc=%.2f MiB", float64(lateAlloc)/(1<<20))
	if lateAlloc > 4<<20 {
		t.Errorf("late conflict allocated %.2f MiB, want <= 4 MiB", float64(lateAlloc)/(1<<20))
	}

	// An owner conflict (zone) past MaxBatchSize still reports its Current.Version and Current.Newest without loading Value.
	padKey := Key{Kind: KindServer, ID: "pad"}
	const padSize = MaxBatchSize / 4
	s.commit(t, data(padKey, `{"a":"`+strings.Repeat("x", padSize-len(`{"a":""}`))+`"}`, ""))
	zoneBatch := []EditItem{
		{Key: padKey},
		{Key: padKey},
		{Key: padKey},
		{Key: padKey},
		{Key: testZoneKey}, // conflicts with existing zone past MaxBatchSize
	}
	_, err = s.Commit(t.Context(), Edit{Author: "bob", Source: SourceAPI, Items: zoneBatch})
	var zoneConflict *ConflictError
	if !errors.As(err, &zoneConflict) || len(zoneConflict.Items) != len(zoneBatch) {
		t.Fatalf("zone conflict: %v", err)
	}
	last := zoneConflict.Items[len(zoneBatch)-1]
	wantZone := s.item(t, testZoneKey)
	if last.Current == nil || !last.Current.Value.IsZero() || last.Current.Version != wantZone.Version || last.Current.Newest != wantZone.Newest {
		t.Errorf("zone conflict past budget: %+v, want empty value, version=%v newest=%v", last.Current, wantZone.Version, wantZone.Newest)
	}
}
