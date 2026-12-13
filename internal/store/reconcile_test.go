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
		if got := received(to); got != 0 {
			t.Errorf("received up to batch %d, whose private parts are missing", got)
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
	if got := received(y); got != 2 {
		t.Errorf("received up to batch %d", got)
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
	if have, err := s.Received(t.Context()); err != nil || have[b.ServerID()] != 0 || have[a.ServerID()] != newest.Seq {
		t.Errorf("received: %v %v", have, err)
	}
	if r := s.receive(t, whole); !r.Known || len(r.Changed) != 1 {
		t.Errorf("the batch again: %+v", r)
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
