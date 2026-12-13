package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// X creates the items and T edits them. Y gets the batch of X only from T, which no longer has the
// private parts of it. Y knows that they are missing, and no edit may spread the item without them.
func TestPrivateLeftOut(t *testing.T) {
	x, relay, y := newServer(t), newServer(t), newServer(t)
	zone := name(testZone)
	account := Key{Kind: KindAccount, Account: "ana"}
	plain := Key{Kind: KindServer, ID: "s1"} // without a private part
	keys := []Key{account, {Kind: KindDNSSECKey, Zone: zone, ID: "k1"}, {Kind: KindToken, Account: "ana", ID: "t1"}, {Kind: KindTSIGKey, Zone: zone, Account: "ana", ID: "k1"}}
	secrets := map[Key]string{}
	items := newZone(testZone, data(plain, `{}`, ""))
	for _, k := range keys {
		secrets[k] = fmt.Sprintf("%x", randomBytes(16))
		items = append(items, data(k, `{}`, secrets[k]))
	}
	whole := x.commit(t, items...)
	x.after(time.Second).commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"))
	relay.pull(t, x)
	for i := range 2 { // only the last batch has the private parts
		var edit []EditItem
		for _, k := range append(slices.Clone(keys), plain) {
			edit = append(edit, data(k, fmt.Sprintf(`{"n":%d}`, i), ""))
		}
		relay.after(time.Second).commit(t, edit...)
	}

	received := func(s *server) uint64 {
		t.Helper()
		have, err := s.Received(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return have[x.ServerID()]
	}
	// missing fails unless the items of the server that wait for their private part are these.
	missing := func(what string, s *server, want ...Key) {
		t.Helper()
		for _, k := range append(slices.Clone(keys), plain) {
			item := s.item(t, k)
			private, err := s.Private(t.Context(), k)
			waits := slices.Contains(want, k)
			if item.PrivateMissing != waits || errors.Is(err, ErrPrivateMissing) != waits || !waits && err != nil {
				t.Errorf("%s: %s: missing %v, want %v; %v", what, k, item.PrivateMissing, waits, err)
			}
			if got := string(private.Reveal()); !waits && got != secrets[k] || waits && private != nil {
				t.Errorf("%s: %s: private part of %d bytes", what, k, len(got))
			}
		}
	}
	// The server that never had them passes the batches on, and says the same.
	last := newServer(t)
	for _, way := range [][2]*server{{relay, y}, {y, last}} {
		from, to := way[0], way[1]
		to.take(t, from, x.ServerID())
		missing("from another server", to, keys...)
		// The summary goes on, and the list says what to ask for.
		if got := received(to); got != 2 {
			t.Errorf("received up to batch %d", got)
		}
		if got := to.missing(t); !slices.Equal(got, []Version{whole.Version}) || to.marks(t) != [2]int{4, 0} {
			t.Errorf("the request is of %v, for %v items", got, to.marks(t))
		}
		// Who does not have them has nothing to send.
		if _, err := from.BatchWithPrivate(t.Context(), whole.Version); !errors.Is(err, ErrNotFound) {
			t.Errorf("from who no longer has any: %v", err)
		}
	}
	// Nothing is missing in a zone that does not have them.
	if got := answer(y.Zones(), "www."+testZone, dns.TypeA); got != "192.0.2.1" {
		t.Errorf("the answers: %s", got)
	}

	y.after(time.Minute)
	for _, k := range keys {
		y.unchanged(t, "an edit of "+k.String(), func() {
			_, err := y.tryCommit(t.Context(), data(plain, `{"y":1}`, ""), data(k, `{"y":1}`, ""))
			var invalid *InvalidError
			if !errors.As(err, &invalid) || !errors.Is(err, ErrPrivateMissing) || invalid.Items[0].Index != 1 || invalid.Items[0].Field != "private" {
				t.Errorf("edit of %s: %v", k, err)
			}
		})
	}
	// An edit that says what the private part is goes in, and so does a deletion.
	secrets[keys[3]] = "new"
	y.commit(t, data(keys[3], `{"y":1}`, "new"), data(plain, `{"y":2}`, ""))
	missing("one written over", y, keys[:3]...)
	y.commit(t, data(keys[2], "", ""))
	if _, err := y.Private(t.Context(), keys[2]); !errors.Is(err, ErrNotFound) {
		t.Errorf("private part of a deleted token: %v", err)
	}
	y.commit(t, data(keys[2], `{"y":3}`, secrets[keys[2]]))

	// The batch comes again from who has it whole.
	zones, sub := y.Zones(), y.Subscribe()
	defer sub.Close()
	r := y.receive(t, whole)
	if want := keys[:2]; !r.Known || !slices.Equal(r.Changed, want) || !slices.Equal(sub.Take().Keys, want) {
		t.Errorf("the private parts that came later: %+v", r)
	}
	if y.Zones() != zones {
		t.Error("the zones changed")
	}
	missing("after they came", y)
	if got := received(y); got != 2 || len(y.missing(t)) != 0 || y.marks(t) != [2]int{} {
		t.Errorf("received up to batch %d, and still missing: %v", got, y.missing(t))
	}
	if r := y.receive(t, whole); !r.Known || len(r.Changed) != 0 {
		t.Errorf("once more: %+v", r)
	}
	// Or the newer versions come from the one that left them out, with the private parts.
	secrets[keys[3]] = secretOf(t, relay, keys[3])
	last.take(t, relay, relay.ServerID())
	missing("after the newer versions", last)

	for range 2 {
		for _, s := range []*server{x, relay, y, last} {
			s.pull(t, x, relay, y, last)
		}
	}
	want := y.dumped(t)
	for _, s := range []*server{x, relay, last} {
		if difference(s.dumped(t), want) != "" {
			t.Error("the servers are not the same") // without what differs: it is private
		}
	}
	secrets[keys[3]] = "new"
	missing("at the end", x)
}

func secretOf(t *testing.T, s *server, k Key) string {
	t.Helper()
	private, err := s.Private(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	return string(private.Reveal())
}

// The private part may be missing in a change that waits in the reserve, and come there.
func TestPrivateLeftOutOfReserve(t *testing.T) {
	a, b, c, relay := newServer(t), newServer(t), newServer(t), newServer(t)
	account := Key{Kind: KindAccount, Account: "ana"}
	a.commit(t, data(account, `{"a":1}`, "a"))
	c.pull(t, a)
	whole := b.after(2*time.Second).commit(t, data(account, `{"b":1}`, "b"))
	relay.pull(t, b)
	relay.after(time.Hour).commit(t, data(account, "", "")) // and so it no longer has the private part

	s := newServer(t)
	newest := a.after(time.Minute).commit(t, data(account, `{"a":2}`, "a"))
	s.pull(t, a)
	s.take(t, relay, b.ServerID())
	if got := secretOf(t, s, account); got != "a" {
		t.Errorf("private part of the newest: %q", got)
	}
	if have, err := s.Received(t.Context()); err != nil || have[b.ServerID()] != 1 || have[a.ServerID()] != newest.Seq {
		t.Errorf("received: %v %v", have, err)
	}
	if got := s.missing(t); !slices.Equal(got, []Version{whole.Version}) || s.marks(t) != [2]int{0, 1} {
		t.Errorf("the request is of %v, for %v", got, s.marks(t))
	}
	if n := s.request(t, b); n != 1 || len(s.missing(t)) != 0 || s.marks(t) != [2]int{} {
		t.Errorf("%d batches came again, and still missing: %v", n, s.missing(t))
	}
	// Both servers can send it, though it is not the value of the item. Then C deletes the account
	// of A, made before the one of B.
	passed := newServer(t)
	passed.pull(t, s)
	deletion := c.after(time.Second).commit(t, data(account, "", ""))
	for _, s := range []*server{s, passed} {
		s.receive(t, deletion)
		if item := s.item(t, account); string(item.Value.Data) != `{"b":1}` || secretOf(t, s, account) != "b" {
			t.Errorf("after the deletion: %+v", item)
		}
	}
}

// Criterion of the task: a batch more than 24 hours ahead waits, and holds back only its own
// server. Nothing changes until it can be applied.
func TestTooFarAhead(t *testing.T) {
	const day = 24 * time.Hour
	s := newServer(t)
	far, near := newServerAt(t, testStart.Add(day+time.Millisecond)), newServerAt(t, testStart.Add(day))
	account := Key{Kind: KindAccount, Account: "ana"}
	waiting := []Batch{far.commit(t, newZone(testZone)...), far.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.1"))}
	absurd := Batch{BatchInfo: BatchInfo{Origin: 9, Seq: 1, Version: Version{Time: maxVersionTime, Counter: 65535, Server: 9}, Author: "x", Source: "x",
		Time: testStart}, Changes: []Change{{Key: Key{Kind: KindServer, ID: "s"}, Op: OpPut, Value: Value{Data: []byte(`{}`)}}}}
	for _, b := range append(slices.Clone(waiting), absurd) {
		s.unchanged(t, "a batch that has to wait", func() {
			_, err := s.Apply(t.Context(), b)
			var invalid *InvalidError
			if !errors.Is(err, ErrTooFarAhead) || errors.As(err, &invalid) {
				t.Errorf("batch of %v: %v", b.Version, err)
			}
		})
	}
	if r := s.receive(t, near.commit(t, data(account, `{}`, ""))); r.Ahead != day {
		t.Errorf("24 hours ahead: %v", r.Ahead)
	}
	// From now on, this server makes versions ahead of its clock, and says so. Another one whose
	// clock is right takes them.
	edit, err := s.tryCommit(t.Context(), data(account, `{"n":1}`, ""))
	if err != nil || edit.Ahead != day {
		t.Errorf("an edit after it: %v %v", edit.Ahead, err)
	}
	newServer(t).pull(t, s)
	// One that is an hour behind waits for an hour.
	behind := newServerAt(t, testStart.Add(-time.Hour))
	made := s.batch(t, edit)
	if _, err := behind.Apply(t.Context(), made); !errors.Is(err, ErrTooFarAhead) {
		t.Errorf("an edit 25 hours ahead: %v", err)
	}
	behind.after(time.Hour).receive(t, made)

	s.after(time.Millisecond).receive(t, waiting...)
	near.after(time.Millisecond).pull(t, s)
	if diff := difference(near.dumped(t), s.dumped(t)); diff != "" {
		t.Error(diff)
	}
	// A batch that is here is known, also after the clock goes back.
	if r, err := s.after(-48*time.Hour).Apply(t.Context(), waiting[0]); err != nil || !r.Known {
		t.Errorf("a batch that is here: %v %v", r, err)
	}

	// A server whose clock is in 1970 takes nothing, still makes its own edits, and is like the
	// others once its clock is right: no clock breaks anything in it.
	slow := newServerAt(t, time.UnixMilli(0))
	slow.unchanged(t, "batches for a clock in 1970", func() {
		for _, b := range waiting {
			if _, err := slow.Apply(t.Context(), b); !errors.Is(err, ErrTooFarAhead) {
				t.Errorf("clock in 1970: %v", err)
			}
		}
	})
	s.receive(t, slow.commit(t, data(Key{Kind: KindServer, ID: "slow"}, `{}`, "")))
	slow.clock = testStart.Add(day)
	slow.pull(t, s)
	if diff := difference(slow.dumped(t), s.dumped(t)); diff != "" {
		t.Error(diff)
	}
}

// What Commit takes, Apply takes in another server, at the largest sizes too.
func TestLargestItem(t *testing.T) {
	s, other := newServer(t), newServer(t)
	key := Key{Kind: KindTSIGKey, Zone: name(strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61) + "."), View: strings.Repeat("v", 64),
		Account: strings.Repeat("a", 255), ID: strings.Repeat("i", 64)}
	zone := key.zoneKey()
	soa, ns := rr("a.", "@", dns.TypeSOA, "a. a. 1 1 1 1 1"), rr("a.", "@", dns.TypeNS, "a.")
	for _, item := range []*EditItem{&soa, &ns} {
		item.Key.Zone, item.Key.Name, item.Key.View = zone.Zone, zone.Zone, zone.View
		item.Value.Raw = rawOf(item.Value.RRset)
		item.Value.RRset = nil
	}
	s.commit(t, data(zone, `{}`, ""), soa, ns, data(key.accountKey(), `{}`, ""))
	value := func(size int, with string) string {
		return `{"x":"` + strings.Repeat(with, size-len(`{"x":""}`)) + `"}`
	}
	private := string(randomBytes(1000))
	if _, err := s.tryCommit(t.Context(), data(key, value(MaxItemSize-999, "a"), private)); !errors.Is(err, ErrItemSize) {
		t.Errorf("an item too large: %v", err)
	}
	for _, with := range []string{"a", "b"} {
		s.commit(t, data(key, value(MaxItemSize-1000, with), private))
	}
	other.pull(t, s)
	if got, want := other.item(t, key), s.item(t, key); got.Version != want.Version || string(got.Value.Data) != string(want.Value.Data) ||
		secretOf(t, other, key) != private {
		t.Error("the other server does not have the same")
	}
	other.receive(t, s.commit(t, data(key, "", "")))
	if _, err := s.tryCommit(t.Context(), data(key.zoneKey(), value(MaxBatchSize, "a"), "")); !errors.Is(err, ErrItemSize) || errors.Is(err, ErrBatchSize) {
		t.Errorf("an item larger than a batch: %v", err)
	}
}

// What another version of the program lets through leaves a zone that the user can repair.
func TestRepairZoneWithoutNS(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	zone := name(testZone)
	on := s.created(t, ZoneKey(zone))
	r := s.receive(t, futureBatch(1, testStart.Add(time.Second),
		Change{Key: RRsetKey(zone, zone, dns.TypeNS), Op: OpDelete, Created: on}, Change{Key: RRsetKey(zone, zone, dns.TypeSOA), Op: OpDelete, Created: on}))
	if text := problemText(r.Warnings); !strings.Contains(text, dns.ErrNoSOA.Error()) || !strings.Contains(text, dns.ErrNoNS.Error()) {
		t.Errorf("warnings: %s", text)
	}
	s.commit(t, newZone(testZone)[1:]...)
	if problems := s.Problems(ZoneKey(zone)); slices.ContainsFunc(problems, func(p dns.Problem) bool { return !p.Warning }) {
		t.Errorf("after the repair: %v", problems)
	}
}

// However a value with a private part is written, the private part is not in the text.
func TestPrivateIsNeverText(t *testing.T) {
	secret := fmt.Sprintf("%x", randomBytes(16))
	b := Batch{Changes: []Change{{Key: Key{Kind: KindToken, Account: "ana", ID: "t1"}, Op: OpPut, Value: Value{Data: []byte(`{}`)}, Private: Private(secret)}}}
	edit := Edit{Items: []EditItem{{Private: Private(secret)}}}
	var out bytes.Buffer
	for _, v := range []any{b, &b, edit, edit.Items[0].Private, &edit.Items[0].Private, map[string]Private{"a": Private(secret)}, []any{Private(secret)}} {
		text, err := json.Marshal(v)
		if err != nil || !bytes.Contains(text, []byte(`"`+hiddenPrivate+`"`)) {
			t.Errorf("JSON: %s %v", text, err)
		}
		out.Write(text)
		for _, handler := range []slog.Handler{slog.NewJSONHandler(&out, nil), slog.NewTextHandler(&out, nil)} {
			log := slog.New(handler)
			log.Info("a value", "v", v)
			log.Info("a group", slog.Group("g", "v", v))
		}
		fmt.Fprintf(&out, "%v %+v %#v %s %x %q %d\n", v, v, v, v, v, v, v)
	}
	numbers := strings.Trim(fmt.Sprintf("%d", []byte(secret)[:6]), "[]")
	for _, form := range []string{secret, fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret), numbers, strings.ReplaceAll(numbers, " ", ","),
		strings.Trim(fmt.Sprintf("%#v", []byte(secret)[:6]), "[]byte{}"), "eyJ", jsonBytes(t, secret)} {
		if strings.Contains(out.String(), form) {
			t.Errorf("a private part is in the text as %q", form[:4])
		}
	}
	// What was hidden is not read back as if it were the content.
	var back Batch
	text, err := json.Marshal(b.Changes[0].Private)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{string(text), `"` + secret + `"`} {
		if err := json.Unmarshal(fmt.Appendf(nil, `{"Changes":[{"Private":%s}]}`, in), &back); err == nil || strings.Contains(err.Error(), secret) {
			t.Error("a private part read from JSON, or shown in the error")
		}
	}
	if string(Private(secret).Reveal()) != secret {
		t.Error("the explicit way does not give the private part")
	}

	// Nor in what the store refuses.
	s := newServer(t)
	for what, item := range map[string]EditItem{
		"private of a set": {Key: rr(testZone, "x", dns.TypeA).Key, Value: rr(testZone, "x", dns.TypeA, "192.0.2.1").Value, Private: Private(secret)},
		"too large":        {Key: Key{Kind: KindServer, ID: "s"}, Value: Value{Data: []byte(`{}`)}, Private: Private(strings.Repeat(secret, 20000))},
		"deletion":         {Key: Key{Kind: KindServer, ID: "s"}, Private: Private(secret)},
		"no owner":         {Key: Key{Kind: KindToken, Account: "x", ID: "t"}, Value: Value{Data: []byte(`{}`)}, Private: Private(secret)},
	} {
		_, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{item}})
		if err == nil || strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), secret) {
			t.Errorf("%s: went in, or the error has the private part", what)
		}
	}
}

// jsonBytes returns the Base64 that encoding/json would write for the bytes.
func jsonBytes(t *testing.T, secret string) string {
	t.Helper()
	text, err := json.Marshal([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Trim(string(text), `"=`)
}

// The history marks what lost, also to the deletion or the new creation of a zone or an account.
func TestOverriddenByOwner(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	zone := ZoneKey(name(testZone))
	permission := Key{Kind: KindPermission, Zone: name(testZone), Account: "ana"}
	www := func(n int) EditItem { return rr(testZone, "www", dns.TypeA, fmt.Sprintf("192.0.2.%d", n)) }
	a.commit(t, append(newZone(testZone, www(1))[:4:4], data(permission.accountKey(), `{}`, ""))...)
	b.pull(t, a)
	c.pull(t, a)
	a.after(time.Second).commit(t, www(2)) // the deletion knows of it
	a.after(time.Second).commit(t, data(zone, "", ""))
	b.pull(t, a)
	a.after(time.Second).commit(t, newZone(testZone, www(3), rr(testZone, "a", dns.TypeA, "192.0.2.1"))...) // B creates it again without knowing
	b.after(20*time.Second).commit(t, newZone(testZone, www(4))...)
	a.after(20*time.Second).commit(t, www(5))                                                                                 // on its own zone
	c.after(50*time.Second).commit(t, www(6), data(permission, `{}`, ""), data(zone, `{"x":1}`, ""))                          // on the first one
	b.after(70*time.Second).commit(t, www(7))                                                                                 // of B, the last one
	c.commit(t, data(permission.accountKey(), `{"n":1}`, ""))                                                                 // nobody deleted it
	c.commit(t, rr(testZone, "late", dns.TypeA, "192.0.2.1"), data(Key{Kind: KindToken, Account: "ana", ID: "t"}, `{}`, "x")) // the zone, but not the account
	const want = `ana web [put rrset www.example.com. was 192.0.2.4 is 192.0.2.7]
ana web [put rrset late.example.com. is 192.0.2.1 overridden]
ana web [put rrset www.example.com. was 192.0.2.1 is 192.0.2.6 overridden] [put permission overridden] [put zone overridden]
ana web [put rrset www.example.com. was 192.0.2.3 is 192.0.2.5 overridden]
ana web [recreate zone] [put rrset www.example.com. is 192.0.2.4]
ana web [recreate zone overridden] [put rrset www.example.com. is 192.0.2.3 overridden] [put rrset a.example.com. is 192.0.2.1 overridden]
ana web [delete zone]
ana web [put rrset www.example.com. was 192.0.2.1 is 192.0.2.2]
ana web [create zone] [put rrset www.example.com. is 192.0.2.1]`
	last := newServer(t)
	for _, s := range []*server{c, b, a, last} {
		s.pull(t, c, b, a)
		s.pull(t, c, b, a)
		// Without the SOA and the NS.
		batches, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset, KindPermission}, Zone: zone.Zone})
		if err != nil {
			t.Fatal(err)
		}
		for i := range batches {
			batches[i].Changes = slices.DeleteFunc(batches[i].Changes, func(c HistoryChange) bool {
				return c.Key.Type == dns.TypeSOA || c.Key.Type == dns.TypeNS
			})
		}
		expect(t, "history of the zone", historyText(batches), want)
		accounts, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindAccount, KindToken}})
		if err != nil || strings.Contains(historyText(accounts), "overridden") || len(accounts) != 3 {
			t.Errorf("history of the account: %s %v", historyText(accounts), err)
		}
	}
	// Once the batch of the deletion is no longer kept, what it voided is still marked.
	mustExec(t, last.Store, "DELETE FROM batch WHERE version IN (SELECT version FROM change WHERE op IN ('delete', 'recreate'))")
	owner := name("late." + testZone)
	late, err := last.History(t.Context(), HistoryQuery{Kinds: []Kind{KindRRset}, Zone: zone.Zone, Name: &owner})
	expect(t, "without the deletions", historyText(late), `ana web [put rrset late.example.com. is 192.0.2.1 overridden]`)
	if err != nil {
		t.Error(err)
	}
}

// Criterion of the task: the only server that had a private part is gone for good. The others still
// become the same, count every batch as received, and say which items wait, until someone gives a new
// private part.
func TestLostServer(t *testing.T) {
	lost, a, b := newServer(t), newServer(t), newServer(t)
	ana, bob := Key{Kind: KindAccount, Account: "ana"}, Key{Kind: KindAccount, Account: "bob"}
	token := Key{Kind: KindToken, Account: "ana", ID: "t1"}
	b.after(time.Hour).commit(t, data(bob, `{"b":1}`, "bob of b")) // which nothing of the others brings down

	first := lost.commit(t, data(ana, `{}`, "gone 1"), data(token, `{}`, "gone 2"), data(Key{Kind: KindServer, ID: "s"}, `{}`, ""))
	lost.commit(t, data(bob, `{"lost":1}`, "gone 3"))
	lost.commit(t, rr(testZone, "x", dns.TypeA, "192.0.2.1"), data(ZoneKey(name(testZone)), `{}`, ""), newZone(testZone)[1], newZone(testZone)[2])
	last := lost.commit(t, data(ana, `{}`, "kept 1"), data(token, `{}`, "kept 2"), data(bob, `{}`, "kept 3"))
	// The connection ends before the last batch, which nobody else ever sees.
	sent, err := lost.Batches(t.Context(), lost.ServerID(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	a.receive(t, sent[:len(sent)-1]...)

	for range 2 {
		a.pull(t, b)
		b.pull(t, a)
	}
	c := newServer(t) // and a new one
	c.pull(t, b)
	group := []*server{a, b, c}
	for i, s := range group {
		have, err := s.Received(t.Context())
		if err != nil || have[lost.ServerID()] != last.Seq-1 || have[b.ServerID()] != 1 {
			t.Errorf("server %d received up to %v: %v", i, have, err)
		}
		if got := s.missing(t); !slices.Equal(got, []Version{first.Version}) || s.marks(t) != [2]int{2, 0} {
			t.Errorf("server %d misses %v, in %v items", i, got, s.marks(t))
		}
		if diff := difference(s.dumped(t), a.dumped(t)); diff != "" {
			t.Errorf("server %d: %s", i, diff)
		}
		for _, k := range []Key{ana, token} {
			if item := s.item(t, k); !item.PrivateMissing {
				t.Errorf("server %d: %s does not say what it misses", i, k)
			}
		}
	}
	// Newer edits go on, and arrive. A new private part ends the wait.
	a.after(2*time.Hour).commit(t, rr(testZone, "after", dns.TypeA, "192.0.2.1"), data(ana, `{}`, "new"))
	b.pull(t, a)
	if got := b.marks(t); got != [2]int{1, 0} || secretOf(t, b, ana) != "new" {
		t.Errorf("after one is replaced: %v", got)
	}
	b.after(2*time.Hour).commit(t, data(token, "", ""))
	for i, s := range group {
		s.pull(t, b)
		if got := s.missing(t); len(got) != 0 || s.marks(t) != [2]int{} {
			t.Errorf("server %d still misses %v", i, got)
		}
		if diff := difference(s.dumped(t), b.dumped(t)); diff != "" {
			t.Errorf("server %d in the end: %s", i, diff)
		}
	}

}

// The same in the reserve, where the item does not show it, until a deletion brings the change back.
func TestLostServerInReserve(t *testing.T) {
	lost, a, b := newServer(t), newServer(t), newServer(t)
	account := Key{Kind: KindAccount, Account: "ana"}
	a.commit(t, data(account, `{"a":1}`, "a"))
	b.pull(t, a)
	first := lost.after(10*time.Second).commit(t, data(account, `{"lost":1}`, "gone"))
	lost.after(time.Second).commit(t, data(account, `{"lost":2}`, "never seen"))
	sent, err := lost.Batches(t.Context(), lost.ServerID(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	a.after(time.Minute).commit(t, data(account, `{"a":2}`, ""))
	a.receive(t, sent...)
	if got := a.missing(t); !slices.Equal(got, []Version{first.Version}) || a.marks(t) != [2]int{0, 1} || a.item(t, account).PrivateMissing {
		t.Errorf("in reserve: %v, for %v", got, a.marks(t))
	}
	b.after(5*time.Second).commit(t, data(account, "", "")) // of the one of a, the only one that b knows
	for _, s := range []*server{a, b} {
		s.pull(t, a, b)
		if got := s.missing(t); !slices.Equal(got, []Version{first.Version}) || s.marks(t) != [2]int{1, 0} || !s.item(t, account).PrivateMissing {
			t.Errorf("after the deletion: %v, for %v", got, s.marks(t))
		}
	}
	if diff := difference(a.dumped(t), b.dumped(t)); diff != "" {
		t.Error(diff)
	}
}

// Criterion of the task: the summary reads one row for each server, and the list of what is missing
// only the items with a mark, however many batches and items are kept. It is the plan of every query
// that they run that says so.
func TestCostOfSummary(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	// A plan may depend on the statistics of the tables, if there are any.
	fill := func(batches int) {
		mustExec(t, s.Store, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
			INSERT OR IGNORE INTO batch SELECT unhex(printf('%012x00000000000000000007', i)), unhex('0000000000000007'), i, 'a', 'web', 0 FROM n`, batches)
		for table, columns := range map[string]string{"item": "kind, zone, view, account, id", "reserve": "kind, zone, view, name, type, account, id"} {
			values := "'server', x'', '', '', 'i' || seq"
			if table == "reserve" {
				values = "'server', x'', '', x'', 0, '', 'i' || seq"
			} else {
				columns += ", floor, created, newest"
				values += ", zeroblob(16), zeroblob(16), zeroblob(16)"
			}
			mustExec(t, s.Store, "INSERT OR IGNORE INTO "+table+" ("+columns+", version, private_missing, zone_created, account_created) "+
				"SELECT "+values+", version, seq % 500 = 0, zeroblob(16), zeroblob(16) FROM batch WHERE origin = unhex('0000000000000007')")
		}
		mustExec(t, s.Store, "INSERT OR REPLACE INTO origin VALUES (unhex('0000000000000007'), ?1, ?1)", batches)
		mustExec(t, s.Store, "ANALYZE")
	}
	const want = `SCAN origin
SCAN CONSTANT ROW
SCALAR SUBQUERY 1
SCAN item USING COVERING INDEX item_missing
SCALAR SUBQUERY 2
SCAN reserve USING COVERING INDEX reserve_missing
MERGE (UNION)
LEFT
SEARCH item USING COVERING INDEX item_missing (version>?)
RIGHT
SEARCH reserve USING COVERING INDEX reserve_missing (version>?)`
	for _, batches := range []int{1000, 10000} {
		fill(batches)
		var plan []string
		err := s.view(t.Context(), func(tx *txn) error {
			for _, read := range []func(*txn) error{
				func(tx *txn) error {
					have, err := received(tx)
					if len(have) != 2 || have[7] != uint64(batches) { //nolint:gosec // G115: positive
						t.Errorf("received: %v", have)
					}
					return err
				},
				func(tx *txn) error {
					items, reserved, err := countMissingPrivate(tx)
					if items != batches/500 || reserved != items {
						t.Errorf("%d batches: %d and %d marks", batches, items, reserved)
					}
					return err
				},
				func(tx *txn) error {
					all, err := missingPrivate(tx, Version{}, batches)
					if len(all) != batches/500 || !slices.IsSortedFunc(all, func(a, b Version) int { return strings.Compare(a.String(), b.String()) }) {
						t.Errorf("%d batches: missing %v", batches, all)
					}
					return err
				},
			} {
				one := &txn{ctx: tx.ctx, tx: tx.tx} // to have only the queries of this one
				if err := read(one); err != nil {
					return err
				}
				for query := range one.statements {
					args := make([]any, strings.Count(query, "?1")/2+strings.Count(query, "?2"))
					for i := range args {
						args[i] = 0
					}
					if err := tx.each("EXPLAIN QUERY PLAN "+query, args, func(scan func(...any) error) error {
						var id, parent, unused int
						var detail string
						err := scan(&id, &parent, &unused, &detail)
						plan = append(plan, detail)
						return err
					}); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		expect(t, fmt.Sprintf("the plan with %d batches", batches), strings.Join(plan, "\n"), want)
		if pages := s.missing(t); len(pages) != batches/500 {
			t.Errorf("%d batches, by pages: %v", batches, pages)
		}
	}
}

// madeBatch is a batch of a server with a defect, or of another version, which no server of the test makes.
func madeBatch(version Version, seq uint64, changes ...Change) Batch {
	return Batch{BatchInfo: BatchInfo{Origin: version.Server, Seq: seq, Author: "x", Source: "x", Time: testStart, Version: version}, Changes: changes}
}

// crossedChanges returns changes of one set, each newer than the one before and under an older
// creation of the zone, so that none takes the place of another: only a server with a defect makes them.
func crossedChanges(changes int) (out []Batch) {
	start := milliseconds(testStart)
	for i := range uint64(changes) { //nolint:gosec // G115: positive
		out = append(out, crossedChange(i+1, start-10-i))
	}
	return out
}

// crossedChange is the change number n, the time of its version being n-1 after the start.
func crossedChange(n, created uint64) Batch {
	key := RRsetKey(name(testZone), name("www."+testZone), dns.TypeA)
	return madeBatch(Version{Time: milliseconds(testStart) + n - 1, Server: 5}, n, Change{Key: key, Op: OpPut, Created: Creations{Zone: Version{Time: created, Server: 5}},
		Value: Value{Raw: &RawRRset{TTL: uint32(n), Data: [][]byte{{192, 0, 2, 1}}}}}) //nolint:gosec // G115: a few
}

// deletionKeeping is a deletion that voids all the crossed changes but the oldest ones, which are so many.
func deletionKeeping(seq, kept uint64) Batch {
	return madeBatch(Version{Time: milliseconds(testStart) - 9 - kept, Server: 6}, seq,
		Change{Key: ZoneKey(name(testZone)), Op: OpDelete, Created: Creations{Zone: Version{Time: 1, Server: 6}}})
}

// The reserve stops at its limit, and says so; nothing is refused, and every order leaves the same, also
// after deletions void the newest changes.
func TestReserveHasLimit(t *testing.T) {
	s := newServer(t)
	// With the limit of the program, once.
	const changes = maxReserve + 3
	crowded := 0
	s.replayed(t, crossedChanges(changes), func(_ *txn, r Result) {
		if len(r.Crowded) > 1 || len(r.Crowded) == 1 && r.Crowded[0] != RRsetKey(name(testZone), name("www."+testZone), dns.TypeA) {
			t.Errorf("batch %d: %v", r.Seq, r.Crowded)
		}
		crowded += len(r.Crowded)
	}, func(tx *txn) {
		var rows int
		if _, err := tx.get("SELECT count(*) FROM reserve", nil, &rows); err != nil || rows != maxReserve {
			t.Errorf("%d in reserve: %v", rows, err)
		}
	})
	if crowded != changes-maxReserve-1 {
		t.Errorf("%d warnings", crowded)
	}

	// The first deletion voids the three newest ones, and the second one all but the ten oldest, which
	// had no place in the reserve.
	s.maxReserve = 12
	const few = 30
	all := append(crossedChanges(few), deletionKeeping(1, few-3), deletionKeeping(2, 10))
	random := sequence{seed: newSeed(t)}
	for _, deletions := range []int{0, 1, 2} {
		group := all[:few+deletions]
		want := expected(t, group, s.maxReserve)
		reversed, shuffled := slices.Clone(group), slices.Clone(group)
		slices.Reverse(reversed)
		random.shuffle(shuffled)
		for what, order := range map[string][]Batch{"in order": group, "reversed": reversed, "shuffled": shuffled} {
			s.replayIs(t, fmt.Sprintf("%d deletions, %s", deletions, what), order, want)
		}
	}

	// What comes back no longer has its private part, and asks for it.
	s.maxReserve = 1
	start := milliseconds(testStart)
	secret := Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}
	made := crossedSecrets(secret)
	s.receive(t, made...)
	if r := s.receive(t, all[few+1], madeBatch(Version{Time: start - 10, Server: 4}, 1, Change{Key: ZoneKey(name(testZone)), Op: OpDelete, Created: Creations{Zone: Version{Time: 1}}})); len(r.Crowded) > 0 {
		t.Errorf("after the deletion: %v", r.Crowded)
	}
	if got := s.missing(t); !slices.Equal(got, []Version{made[0].Version}) || s.marks(t) != [2]int{1, 0} {
		t.Errorf("missing after it came back: %v, for %v", got, s.marks(t))
	}
	if r := s.receive(t, made[0]); !r.Known || !slices.Equal(r.Changed, []Key{secret}) || len(s.missing(t)) != 0 {
		t.Errorf("the batch again: %+v", r)
	}
}

// replayIs fails unless the batches, in this order, leave what the rules say.
func (s *server) replayIs(t *testing.T, what string, order []Batch, want map[string]string) {
	t.Helper()
	s.replay(t, order, func(tx *txn) {
		got, err := s.dump(tx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := difference(state(got), want); diff != "" {
			t.Errorf("%s: %s", what, diff[:min(len(diff), 2000)])
		}
	})
}

// crossedSecrets returns three changes as the ones of crossedChanges, of an item with a private part.
func crossedSecrets(k Key) (out []Batch) {
	start := milliseconds(testStart)
	for i := range uint64(3) {
		out = append(out, madeBatch(Version{Time: start + i, Server: 7}, i+1, Change{Key: k, Op: OpPut, Value: Value{Data: []byte(`{}`)},
			Created: Creations{Zone: Version{Time: start - 10 - i, Server: 7}}, Private: Private(fmt.Sprint("key ", i+1))}))
	}
	return out
}

// A change that takes the place of some in a full reserve leaves room in it, and what had not fit comes
// back, without reading the rest of the history of the item.
func TestReserveRefilledByChange(t *testing.T) {
	s := newServer(t)
	s.maxReserve = 2
	start := milliseconds(testStart)
	// The reserve has the fourth and the third; the second and the first do not fit. The one in late is
	// between these two, and under the same creation as the second, so that it never has an effect, but only
	// who reads the second one knows. The last one takes the place of the third, the fourth and the fifth.
	all := crossedChanges(5)
	late := madeBatch(Version{Time: start + 1, Server: 4}, 1, all[1].Changes[0])
	last := crossedChange(6, start-12)
	all = append(all, late, last)
	want := expected(t, all, s.maxReserve)
	for _, b := range all[:2] {
		if key := "reserve " + b.Changes[0].Key.String() + " " + b.Version.String(); want[key] == "" {
			t.Fatalf("the case is another one: %v is not in reserve", b.Version)
		}
	}
	reversed := slices.Clone(all)
	slices.Reverse(reversed)
	s.replayIs(t, "in order", all, want)
	s.replayIs(t, "reversed", reversed, want)

	displaced := func(want int) {
		t.Helper()
		if got := queryInt(t, s.Store, "SELECT count(*) FROM change WHERE displaced = 1"); got != want {
			t.Errorf("%d changes may have to come back, want %d", got, want)
		}
	}
	s.receive(t, all[:6]...)
	displaced(3)
	copied := newServer(t)
	copied.maxReserve = s.maxReserve
	copied.receive(t, all[:6]...)
	s.receive(t, last)
	displaced(0) // none of them is read again
	if got := queryInt(t, s.Store, "SELECT count(*) FROM reserve"); got != 2 {
		t.Errorf("%d in reserve", got)
	}
	// Only the ones with the mark are read, however long the history is.
	mustExec(t, copied.Store, "UPDATE change SET displaced = 0")
	copied.receive(t, last)
	if got := queryInt(t, copied.Store, "SELECT count(*) FROM reserve"); got != 0 {
		t.Errorf("%d came back from changes without the mark", got)
	}
}

// The content of a zone or of an account that its own deletion voids takes no place among what stays: all
// that the reserve has room for comes back.
func TestVoidContentLeavesRoom(t *testing.T) {
	s := newServer(t)
	s.maxReserve = 1
	start := milliseconds(testStart)
	for _, key := range []Key{ZoneKey(name(testZone)), {Kind: KindAccount, Account: "ana"}} {
		change := func(op Op, value Value, created Version) Change {
			c := Change{Key: key, Op: op, Value: value, Created: Creations{Zone: created}}
			if key.Kind == KindAccount {
				c.Created = Creations{Account: created}
			}
			return c
		}
		// As in crossedChanges: the first one does not fit in the reserve, and the last one is the content.
		var all []Batch
		for i := range uint64(3) {
			all = append(all, madeBatch(Version{Time: start + i, Server: 5}, i+1,
				change(OpPut, Value{Data: []byte(`{}`)}, Version{Time: start - 10 - i, Server: 5})))
		}
		all = append(all, madeBatch(Version{Time: start - 12, Server: 6}, 1, change(OpDelete, Value{}, Version{Time: 1, Server: 6})))
		want := expected(t, all, s.maxReserve)
		if want["reserve "+key.String()+" "+all[0].Version.String()] == "" {
			t.Fatalf("the case is another one: %v", want)
		}
		s.replayIs(t, key.String(), all, want)
	}
}

// A batch that comes again with its private parts gives them to what it put, and not to the older and
// the newer versions of the same item that wait for their own.
func TestPrivateGoesToItsVersion(t *testing.T) {
	s := newServer(t)
	key := Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: "k1"}
	whole := crossedSecrets(key) // the last one is the value of the item, and the others are in reserve
	for _, b := range whole {
		b.Changes = slices.Clone(b.Changes)
		b.Changes[0].Private, b.Changes[0].PrivateOmitted = nil, true
		s.receive(t, b)
	}
	waiting := []Version{whole[0].Version, whole[1].Version, whole[2].Version}
	for _, i := range []int{1, 0, 2} {
		if r := s.receive(t, whole[i]); !r.Known || !slices.Equal(r.Changed, []Key{key}) {
			t.Errorf("batch %d again: %+v", i, r)
		}
		waiting = slices.DeleteFunc(waiting, func(v Version) bool { return v == whole[i].Version })
		// Zero is no limit, as in the other lists.
		if got, err := s.MissingPrivate(t.Context(), Version{}, 0); err != nil || !slices.Equal(got, waiting) {
			t.Errorf("after batch %d, missing %v, want %v: %v", i, got, waiting, err)
		}
	}
	sent, err := s.Batches(t.Context(), whole[0].Origin, 0, 0)
	if err != nil || len(sent) != len(whole) {
		t.Fatalf("%d batches: %v", len(sent), err)
	}
	for i, b := range sent {
		if got, want := b.Changes[0].Private.Reveal(), whole[i].Changes[0].Private.Reveal(); string(got) != string(want) {
			t.Errorf("batch %d has the private part of another one", i)
		}
	}
}

// An edit may also leave more in reserve than fits, when the zone here is older than the one of the
// changes that came. What did not fit comes back as in a server that only received the same batches.
func TestEditSaysCrowded(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	s.maxReserve = 1
	at := milliseconds(testStart)
	www := rr(testZone, "www", dns.TypeA, "192.0.2.1")
	for i := range uint64(2) { // of a creation of the zone that did not come yet
		s.receive(t, madeBatch(Version{Time: at + 100 + i, Server: 5}, i+1, Change{Key: www.Key, Op: OpPut, Value: www.Value,
			Created: Creations{Zone: Version{Time: at + 50 - i, Server: 5}}}))
	}
	r, err := s.after(time.Second).tryCommit(t.Context(), www)
	if err != nil || !slices.Equal(r.Crowded, []Key{www.Key}) {
		t.Errorf("crowded: %v %v", r.Crowded, err)
	}
	if r, err = s.tryCommit(t.Context(), www); err != nil || len(r.Crowded) != 0 {
		t.Errorf("crowded again: %v %v", r.Crowded, err)
	}

	// The deletion voids the edits and the second change, and not the first one, which had left the reserve.
	s.receive(t, madeBatch(Version{Time: at + 49, Server: 6}, 1,
		Change{Key: ZoneKey(name(testZone)), Op: OpDelete, Created: Creations{Zone: Version{Time: 1, Server: 6}}}))
	all := s.allBatches(t)
	want := expected(t, all, s.maxReserve)
	if !strings.Contains(fmt.Sprint(want), fmt.Sprintf("%X", Version{Time: at + 100, Server: 5}.bytes())) {
		t.Fatalf("the case is another one: %v", want)
	}
	if diff := difference(state(s.dumped(t)), want); diff != "" {
		t.Errorf("the server that edited: %s", diff)
	}
	other := newServer(t)
	other.maxReserve = s.maxReserve
	other.replayIs(t, "a server that received", all, want)
}

// With reserves so small that they are often full, random batches that only servers with defects make
// leave in every order what the rules say: what did not fit comes back when there is room.
func TestSmallReserveInEveryOrder(t *testing.T) {
	groups, orders := 60, 8
	if raceEnabled {
		groups, orders = 6, 2
	}
	random := sequence{seed: newSeed(t)}
	s := newServer(t)
	zone := name(testZone)
	www := rr(testZone, "www", dns.TypeA, "192.0.2.1")
	object := Value{Data: []byte(`{}`)}
	at := func(n int) Version {
		return Version{Time: milliseconds(testStart) + uint64(n), Server: ServerID(1 + random.below(3))} //nolint:gosec // G115: positive
	}
	crowded := 0
	// More groups, if chance did not fill any reserve in these.
	for group := 0; group < groups || crowded == 0 && group < 10*groups; group++ {
		s.maxReserve = 1 + random.below(3)
		size := 12 + random.below(14)
		var all []Batch
		seqs := map[ServerID]uint64{}
		add := func(version Version, c Change) {
			seqs[version.Server]++
			all = append(all, madeBatch(version, seqs[version.Server], c))
		}
		for i := range size {
			zoneOrAccount := Change{Key: ZoneKey(zone), Op: OpPut, Value: object}
			if random.below(3) == 0 {
				zoneOrAccount.Key = Key{Kind: KindAccount, Account: "ana"}
			}
			created := func(v Version) (c Creations) {
				if zoneOrAccount.Key.Kind == KindZone {
					return Creations{Zone: v}
				}
				return Creations{Account: v}
			}
			if random.below(4) == 0 { // one server creates and deletes, in the time of the creations below
				version := at(i + 1)
				version.Server = 4
				c := zoneOrAccount
				c.Op = []Op{OpDelete, OpDelete, OpRecreate, OpCreate}[random.below(4)]
				if c.Created = created(version); c.Op == OpDelete {
					c.Value, c.Created = Value{}, created(at(0))
				}
				add(version, c)
				continue
			}
			// The others come later, most of them under an older creation than the one before.
			older := func() Version {
				if random.below(4) == 0 {
					return at(random.below(size))
				}
				return at(size - i + random.below(2))
			}
			c := Change{Op: OpPut, Value: object, Created: Creations{Zone: older(), Account: older()}}
			switch random.below(6) {
			case 0, 1:
				c.Key, c.Value, c.Created.Account = www.Key, www.Value, Version{}
				if random.below(5) == 0 {
					c.Op, c.Value = OpDelete, Value{}
				}
			case 2, 3:
				c.Key = Key{Kind: KindTSIGKey, Zone: zone, Account: "ana", ID: "k1"}
			default:
				c = zoneOrAccount
				c.Created = created(older())
			}
			add(at(100+i), c)
		}
		var want map[string]string
		s.replayed(t, all, func(_ *txn, r Result) { crowded += len(r.Crowded) }, func(tx *txn) {
			var err error
			if want, err = s.dump(tx); err != nil {
				t.Fatal(err)
			}
		})
		if diff := difference(state(want), expected(t, all, s.maxReserve)); diff != "" {
			t.Fatalf("group %d, reserve of %d, against the rules: %s", group, s.maxReserve, diff)
		}
		for range orders {
			order := append(slices.Clone(all), all[random.below(len(all))])
			random.shuffle(order)
			s.checkOrder(t, order, want)
		}
	}
	t.Logf("%d groups: %d changes beyond the limit", groups, crowded)
	if crowded == 0 {
		t.Error("no reserve was full")
	}
}

// The result says which zones and accounts the batch voided without its origin knowing of them, and only
// then.
func TestUndone(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	zone, account := ZoneKey(name(testZone)), Key{Kind: KindAccount, Account: "ana"}
	check := func(what string, r Result, by Op, lost ...Version) {
		t.Helper()
		var want []Undone
		for i, v := range lost {
			want = append(want, Undone{Key: []Key{zone, account}[i], Created: v, By: by})
		}
		if !slices.Equal(r.Undone, want) {
			t.Errorf("%s: %v, want %v", what, r.Undone, want)
		}
	}
	create := func(s *server) Batch { return s.commit(t, append(newZone(testZone), data(account, `{}`, "x"))...) }
	remove := func(s *server) Batch { return s.commit(t, data(zone, "", ""), data(account, "", "")) }

	first := create(a)
	check("the first creation", b.receive(t, first), "")
	c.receive(t, first)
	deleted := remove(a.after(time.Second))
	check("a deletion by who knew", c.receive(t, deleted), "")
	// Two recreations at the same time: the one of c is the newer one.
	older, newest := create(a.after(time.Second)), create(c.after(5*time.Second))
	check("the recreation that lost", c.receive(t, older), "")
	check("the one that won", a.receive(t, newest), OpRecreate, older.Version, older.Version)
	// Only the first creation was known to b, which then edits it: what it knew last is newer than the
	// creation that it never saw.
	b.after(time.Minute).commit(t, data(zone, `{"b":1}`, ""), data(account, `{"b":1}`, "x"))
	last := remove(b.after(time.Second))
	for _, s := range []*server{a, c} {
		s.take(t, b, b.ServerID())
	}
	fresh := newServer(t)
	fresh.receive(t, first, deleted, older)
	check("a deletion by who did not know", fresh.receive(t, last), OpDelete, older.Version, older.Version)
	check("what came too late", fresh.receive(t, newest), "")
	check("the same batch again", fresh.receive(t, last), "")
	if _, err := a.Item(t.Context(), zone); !errors.Is(err, ErrNotFound) {
		t.Errorf("the zone after it: %v", err)
	}
	// A creation that nobody deleted before, made apart, goes too.
	d, e := newServer(t), newServer(t)
	made := create(d.after(time.Second))
	create(e)
	check("the other of two creations", d.receive(t, remove(e.after(time.Minute))), OpDelete, made.Version, made.Version)
	r, err := d.tryCommit(t.Context(), append(newZone(testZone), data(account, `{}`, "x"))...)
	if err != nil {
		t.Fatal(err)
	}
	check("an edit", r, "")

	// A deletion does not void a creation newer than it, whoever knew of which.
	f, g := newServer(t), newServer(t)
	old := create(f)
	g.receive(t, old)
	newest = create(newServer(t).after(time.Minute))
	f.receive(t, newest)
	check("a deletion older than the creation", f.receive(t, remove(g.after(time.Second))), "")
	if got := f.created(t, Key{Kind: KindPermission, Zone: zone.Zone, Account: "ana"}); got != (Creations{newest.Version, newest.Version}) {
		t.Errorf("the creations after it: %v", got)
	}
}

// A set that the deletion of its zone took away is marked in the history if who deleted the zone did not
// know of it, and not if it did.
func TestOverriddenByUnawareDeletion(t *testing.T) {
	a, b := newServer(t), newServer(t)
	zone := ZoneKey(name(testZone))
	host := func(owner string, n int) EditItem {
		return rr(testZone, owner, dns.TypeA, fmt.Sprintf("192.0.2.%d", n))
	}
	a.commit(t, newZone(testZone)...)
	b.pull(t, a)
	b.after(time.Second).commit(t, host("known", 1))
	a.pull(t, b)
	a.after(2*time.Second).commit(t, host("own", 2))
	b.after(2*time.Second).commit(t, host("known", 3))
	b.after(time.Second).commit(t, host("new", 4), data(Key{Kind: KindDNSSECKey, Zone: zone.Zone, ID: "k1"}, `{}`, "x"))
	a.after(time.Minute).commit(t, data(zone, "", ""))
	const want = `ana web [delete zone]
ana web [put rrset new.example.com. is 192.0.2.4 overridden] [put dnssec-key overridden]
ana web [put rrset known.example.com. was 192.0.2.1 is 192.0.2.3 overridden]
ana web [put rrset own.example.com. is 192.0.2.2]
ana web [put rrset known.example.com. is 192.0.2.1]`
	query := HistoryQuery{Kinds: []Kind{KindZone, KindRRset, KindDNSSECKey}, Zone: zone.Zone, Limit: 5}
	b.pull(t, a)
	a.pull(t, b)
	passed := newServer(t) // the deletion comes first
	passed.pull(t, a)
	for _, s := range []*server{a, b, passed} {
		history, err := s.History(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		expect(t, "history", historyText(history), want)
	}
	// What it had seen counts only the content of the zone, and so nothing says whether it knew of the
	// TSIG keys and the permissions. No mark is better than one on what it knew.
	single := newServer(t)
	account := Key{Kind: KindAccount, Account: "ana"}
	tsig, permission := Key{Kind: KindTSIGKey, Zone: zone.Zone, Account: "ana", ID: "k1"}, Key{Kind: KindPermission, Zone: zone.Zone, Account: "ana"}
	single.commit(t, append(newZone(testZone), data(account, `{}`, ""))...)
	single.after(time.Second).commit(t, host("known", 1))
	single.after(time.Second).commit(t, data(tsig, `{}`, "x"), data(permission, `{}`, ""))
	single.after(time.Second).commit(t, data(zone, "", ""))
	known, err := single.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset, KindTSIGKey, KindPermission}, Zone: zone.Zone})
	if err != nil || len(known) != 4 || strings.Contains(historyText(known), "overridden") {
		t.Errorf("what the deletion knew: %s %v", historyText(known), err)
	}
	// A server of a version that does not say what it had seen: nothing is marked for it.
	mustExec(t, b.Store, "UPDATE change SET seen = zeroblob(16)")
	history, err := b.History(t.Context(), query)
	if err != nil || strings.Contains(historyText(history), "overridden") {
		t.Errorf("without what the origin had seen: %s %v", historyText(history), err)
	}
}
