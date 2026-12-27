package store

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

func TestWaits(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	expectWaits := func(want []Wait) {
		t.Helper()
		got, err := s.Waits(t.Context())
		slices.SortFunc(got, func(a, b Wait) int { return compareZones(a.Zone, b.Zone) })
		if err != nil || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, %v\nwant %+v", got, err, want)
		}
	}
	expectWaits(nil)
	inView := testZoneKey
	inView.View = "office"
	waits := []Wait{
		{Zone: testZoneKey, ID: "key/1", Elapsed: 90 * time.Second, Total: 2 * time.Hour},
		{Zone: inView, ID: "key/1", Elapsed: 0, Total: 1500 * time.Millisecond},
	}
	if err := s.SaveWaits(t.Context(), waits); err != nil {
		t.Fatal(err)
	}
	expectWaits(waits)
	waits = waits[1:]
	if err := s.SaveWaits(t.Context(), waits); err != nil {
		t.Fatal(err)
	}
	closeTest(t, s)
	if s, err = Open(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	expectWaits(waits)
	// All of them, or none.
	if err := s.SaveWaits(t.Context(), []Wait{{Zone: testZoneKey, ID: "a"}, {Zone: testZoneKey, ID: "a"}}); err == nil {
		t.Error("the same one twice")
	}
	expectWaits(waits)
	if batches, err := s.Batches(t.Context(), s.ServerID(), 0, 10); err != nil || len(batches) > 0 {
		t.Errorf("batches: %v, %v", batches, err)
	}
	closeTest(t, s)
	if _, err := s.Waits(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
	if _, err := s.LastVersion(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

func TestSecureZones(t *testing.T) {
	s := newServer(t)
	if v, err := s.LastVersion(t.Context()); err != nil || !v.IsZero() {
		t.Errorf("last version: %v, %v", v, err)
	}
	s.commit(t, newZone(testZone)...)
	if got := s.SecureZones(); len(got) > 0 {
		t.Errorf("without keys: %+v", got)
	}
	s.step(t, EnableDNSSEC)
	got := s.SecureZones()
	if len(got) != 1 || got[0].Key != testZoneKey || got[0].Zone == nil || got[0].Served != got[0].Zone || got[0].NotSigned != nil ||
		len(got[0].DNSSEC.Keys) != 1 || got[0].DNSSEC.Keys[0].sealed != nil || got[0].DNSSEC.State != DNSSECAwaitingDS {
		t.Errorf("%+v", got)
	}
	if v, err := s.LastVersion(t.Context()); err != nil || v != got[0].DNSSEC.Version {
		t.Errorf("last version: %v, %v", v, err)
	}
	s.step(t, DisableDNSSEC, ConfirmDSRemoved)
	if _, err := s.tryStep(t, FinishDNSSEC, func(c *DNSSECChange) { c.Author, c.Source = "", SourceServer }); err != nil {
		t.Fatal(err)
	}
	history, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindDNSSECKey}, Zone: testZoneKey.Zone, Limit: 1})
	if err != nil || len(history) != 1 || history[0].Source != SourceServer || history[0].Author != "" {
		t.Errorf("history: %+v, %v", history, err)
	}
	// Another server takes it too. Nobody else goes without a name.
	batches, err := s.Batches(t.Context(), s.ServerID(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	other := newServer(t)
	for _, b := range batches {
		if _, err := other.Apply(t.Context(), b); err != nil {
			t.Errorf("batch %d: %v", b.Seq, err)
		}
	}
	if _, err := s.tryStep(t, EnableDNSSEC, func(c *DNSSECChange) { c.Author = "" }); err == nil {
		t.Error("a step of nobody")
	}
}

// TestRememberedTTL has what the resolvers may have of a zone from before its new key, also of what is not there any more,
// counted only by monotonic running time from when this server's answers changed.
func TestRememberedTTL(t *testing.T) {
	for _, test := range []struct {
		what   string
		change func(*testing.T, *server, func(time.Duration))
		pass   time.Duration // running time
		jump   time.Duration // extra wall-clock jump (does not advance running time)
		want   uint32
	}{
		{"nothing", func(*testing.T, *server, func(time.Duration)) {}, 0, 0, 300},
		{"a lower TTL", func(t *testing.T, s *server, pass func(time.Duration)) {
			s.setTTL(t, 86400)
			pass(time.Hour)
			s.setTTL(t, 60)
		}, time.Hour, 0, 86400 - 3600},
		{"long ago", func(t *testing.T, s *server, _ func(time.Duration)) { s.setTTL(t, 86400); s.setTTL(t, 60) }, 25 * time.Hour, 0, 300},
		{"a set that went away", func(t *testing.T, s *server, _ func(time.Duration)) { s.setTTL(t, 7200); s.setTTL(t, 0) }, 10 * time.Minute, 0, 6600},
		{"a higher TTL", func(t *testing.T, s *server, _ func(time.Duration)) { s.setTTL(t, 400); s.setTTL(t, 500) }, 10 * time.Second, 0, 500},
		{"a zone made again", func(t *testing.T, s *server, _ func(time.Duration)) {
			s.setTTL(t, 7200)
			s.commit(t, EditItem{Key: testZoneKey})
			s.commit(t, newZone(testZone)...)
		}, 10 * time.Minute, 0, 6600},
		{"a clock that went back", func(t *testing.T, s *server, _ func(time.Duration)) { s.setTTL(t, 7200); s.setTTL(t, 60) }, 0, -48 * time.Hour, 7200},
		{"a clock that jumped forward", func(t *testing.T, s *server, _ func(time.Duration)) { s.setTTL(t, 86400); s.setTTL(t, 60) }, 10 * time.Second, 48 * time.Hour, 86390},
	} {
		s := newServer(t)
		var ran time.Duration
		s.SetClocks(func() time.Time { return s.clock }, func() time.Duration { return ran })
		pass := func(d time.Duration) {
			s.after(d)
			ran += d
		}
		s.commit(t, newZone(testZone)...)
		test.change(t, s, pass)
		pass(test.pass)
		s.after(test.jump)
		s.step(t, EnableDNSSEC)
		if got := s.dnssec(t).Keys[0].ZoneTTL; got != test.want {
			t.Errorf("%s: %d seconds, want %d", test.what, got, test.want)
		}
	}
}

// setTTL gives a TTL to a set of the test zone, or deletes it.
func (s *server) setTTL(t *testing.T, ttl uint32) {
	t.Helper()
	k := RRsetKey(testZoneKey.Zone, name("remembered."+testZone), dns.TypeA)
	item := EditItem{Key: k}
	if ttl > 0 {
		set, err := dns.NewRRset(k.Name, dns.TypeA, ttl, [][]byte{{192, 0, 2, byte(ttl & 0xff)}})
		if err != nil {
			t.Fatal(err)
		}
		item.Value.RRset = &set
	}
	s.commit(t, item)
}

// TestRememberedKeys has the TTL of the SOA, which the DNSKEY records have, made lower right before the end of DNSSEC.
func TestRememberedKeys(t *testing.T) {
	s := newServer(t)
	var ran time.Duration
	s.SetClocks(func() time.Time { return s.clock }, func() time.Duration { return ran })
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC)
	s.setTTL(t, 86400) // of another set, which does not count
	s.setTTL(t, 60)
	soa := rr(testZone, "@", dns.TypeSOA, "ns1 admin 77 3600 600 604800 300")
	soa.Value.RRset.TTL = 7200
	s.commit(t, soa)
	soa.Value.RRset.TTL = 60
	s.commit(t, soa)
	s.after(10 * time.Minute)
	ran += 10 * time.Minute
	s.step(t, DisableDNSSEC, ConfirmDSRemoved)
	if fact := s.dnssec(t).Keys[0].DS; fact.KeyTTL != 6600 || fact.Lasts() != 24*time.Hour+6600*time.Second {
		t.Errorf("%+v", fact)
	}
}

// TestMigration0004PreservesWaits upgrades a schema-3 database to the current schema and checks
// that no wait in progress is shortened, finished or disabling/spare keys get shown/<id>, and
// remembered TTLs from previous edits survive the upgrade.
func TestMigration0004PreservesWaits(t *testing.T) {
	dir := t.TempDir()
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 4 {
		t.Fatalf("expected at least 4 migrations, got %d", len(all))
	}
	// Open a schema-3 database and populate zones in each relevant state.
	s3, err := open(t.Context(), dir, all[:3])
	if err != nil {
		t.Fatal(err)
	}
	if err := s3.loadZones(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var ran time.Duration
	s3.SetClocks(func() time.Time { return now }, func() time.Duration { return ran })
	commitZone := func(zname string) Key {
		t.Helper()
		if _, err := s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: newZone(zname)}); err != nil {
			t.Fatal(err)
		}
		return ZoneKey(name(zname))
	}
	stepZone := func(zk Key, action DNSSECAction, keyByte byte) {
		t.Helper()
		d, err := s3.DNSSEC(zk)
		if err != nil {
			t.Fatal(err)
		}
		c := DNSSECChange{Author: "ana", Source: SourceWeb, Zone: zk, Base: d.Version, Action: action}
		if action == EnableDNSSEC || action == RollDNSSECKey {
			pub := make([]byte, 68)
			pub[0], pub[1], pub[2], pub[3], pub[4] = 1, 1, 3, 13, keyByte
			c.NewKey = NewDNSSECKey{Algorithm: 13, PublicKey: pub, Private: Private(make([]byte, 32))}
		}
		if _, err := s3.ChangeDNSSEC(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}

	// Zone A: awaiting_ds with key wait still in progress (elapsed < total) -> must NOT mark shown.
	za := commitZone("waiting.example")
	stepZone(za, EnableDNSSEC, 1)
	ka := mustDNSSEC(t, s3, za).Keys[0].ID

	// Zone B: awaiting_ds with key wait already finished (elapsed >= total) -> MUST mark shown.
	zb := commitZone("ready.example")
	stepZone(zb, EnableDNSSEC, 2)
	kb := mustDNSSEC(t, s3, zb).Keys[0].ID

	// Zone C: disabling (remove_ds, DS never confirmed) -> MUST mark shown.
	zc := commitZone("disabling.example")
	stepZone(zc, EnableDNSSEC, 3)
	stepZone(zc, DisableDNSSEC, 0)
	kc := mustDNSSEC(t, s3, zc).Keys[0].ID

	// Zone D: active with a spare key -> MUST mark shown on the spare key.
	zd := commitZone("spare.example")
	stepZone(zd, EnableDNSSEC, 4)
	stepZone(zd, ConfirmDS, 0)
	stepZone(zd, RollDNSSECKey, 5)
	stepZone(zd, CancelDNSSEC, 0)
	kdSpare := mustDNSSEC(t, s3, zd).Keys[1].ID

	// Zone E: unsigned zone whose RRset TTL dropped from 7200 to 60 and SOA from 3600 to 60.
	ze := commitZone("ttl.example")
	setA := RRsetKey(ze.Zone, name("host.ttl.example"), dns.TypeA)
	a7200, _ := dns.NewRRset(setA.Name, dns.TypeA, 7200, [][]byte{{192, 0, 2, 1}})
	res, err := s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: setA, Value: Value{RRset: &a7200}}}})
	if err != nil {
		t.Fatal(err)
	}
	a60, _ := dns.NewRRset(setA.Name, dns.TypeA, 60, [][]byte{{192, 0, 2, 2}})
	if _, err := s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: setA, Base: res.Version, Value: Value{RRset: &a60}}}}); err != nil {
		t.Fatal(err)
	}
	soaKey := RRsetKey(ze.Zone, ze.Zone, dns.TypeSOA)
	curSOA, err := s3.Item(t.Context(), soaKey)
	if err != nil {
		t.Fatal(err)
	}
	soa3600 := *curSOA.Value.RRset
	soa3600.TTL = 3600
	res, err = s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: soaKey, Base: curSOA.Version, Value: Value{RRset: &soa3600}}}})
	if err != nil {
		t.Fatal(err)
	}
	soa60 := soa3600
	soa60.TTL = 60
	if _, err := s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: soaKey, Base: res.Version, Value: Value{RRset: &soa60}}}}); err != nil {
		t.Fatal(err)
	}

	// Peer batch with a +3h ahead clock must not decay local remembered TTLs during migration 0004,
	// and a peer batch with an old timestamp (-3h) lowering a TTL must not shorten its remembered TTL.
	peer := s3.ServerID() ^ 1
	if peer == 0 {
		peer = 1
	}
	zf := commitZone("peer-ttl.example")
	zfItem, err := s3.Item(t.Context(), zf)
	if err != nil {
		t.Fatal(err)
	}
	peerA := RRsetKey(zf.Zone, name("host.peer-ttl.example"), dns.TypeA)
	pa7200, _ := dns.NewRRset(peerA.Name, dns.TypeA, 7200, [][]byte{{192, 0, 2, 10}})
	resP, err := s3.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: peerA, Value: Value{RRset: &pa7200}}}})
	if err != nil {
		t.Fatal(err)
	}
	pa60, _ := dns.NewRRset(peerA.Name, dns.TypeA, 60, [][]byte{{192, 0, 2, 11}})
	verOld := Version{Time: resP.Version.Time + 1000, Server: peer}
	if _, err := s3.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: peer, Seq: 1, Version: verOld, Author: "peer", Source: SourceAPI, Time: now.Add(-3 * time.Hour)},
		Changes: []Change{{
			Key: peerA, Op: OpPut, Value: Value{RRset: &pa60}, Previous: Value{RRset: &pa7200}, PreviousVersion: resP.Version,
			Created: Creations{Zone: zfItem.Version},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	aheadKey := RRsetKey(zf.Zone, name("ahead.peer-ttl.example"), dns.TypeA)
	aheadSet, _ := dns.NewRRset(aheadKey.Name, dns.TypeA, 60, [][]byte{{192, 0, 2, 12}})
	verAhead := Version{Time: uint64(now.Add(3 * time.Hour).UnixMilli()), Server: peer}
	if _, err := s3.Apply(t.Context(), Batch{
		BatchInfo: BatchInfo{Origin: peer, Seq: 2, Version: verAhead, Author: "peer", Source: SourceAPI, Time: now.Add(3 * time.Hour)},
		Changes: []Change{{
			Key: aheadKey, Op: OpPut, Value: Value{RRset: &aheadSet}, Created: Creations{Zone: zfItem.Version},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate exact schema-3 dnssec_wait table (without ttl/* or shown/* rows).
	if err := s3.update(t.Context(), func(t *txn) error {
		if _, err := t.exec("DELETE FROM dnssec_wait"); err != nil {
			return err
		}
		for _, row := range []Wait{
			{Zone: za, ID: "key/" + ka, Elapsed: 60 * time.Second, Total: 300 * time.Second},
			{Zone: zb, ID: "key/" + kb, Elapsed: 300 * time.Second, Total: 300 * time.Second},
			{Zone: zd, ID: "spare/" + kdSpare, Elapsed: 2 * time.Hour, Total: 30 * 24 * time.Hour},
		} {
			if _, err := t.exec("INSERT INTO dnssec_wait (zone, view, id, elapsed, total) VALUES (?, ?, ?, ?, ?)",
				nameKey(row.Zone.Zone), row.Zone.View, row.ID, row.Elapsed.Milliseconds(), row.Total.Milliseconds()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	closeTest(t, s3)

	// Reopen with the current schema (runs migration 0004).
	s4, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s4)
	s4.SetClocks(func() time.Time { return now }, func() time.Duration { return ran })

	waits, err := s4.Waits(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Wait{}
	for _, w := range waits {
		got[w.Zone.Zone.String()+"|"+w.ID] = w
	}
	// Existing waits preserved without shortening.
	if w := got[za.Zone.String()+"|key/"+ka]; w.Elapsed != 60*time.Second || w.Total != 300*time.Second {
		t.Errorf("zone A key wait changed: %+v", w)
	}
	if _, ok := got[za.Zone.String()+"|shown/"+ka]; ok {
		t.Errorf("zone A in-progress wait was marked shown")
	}
	if _, ok := got[zb.Zone.String()+"|shown/"+kb]; !ok {
		t.Errorf("zone B finished wait was not marked shown")
	}
	if _, ok := got[zc.Zone.String()+"|shown/"+kc]; !ok {
		t.Errorf("zone C disabling key was not marked shown")
	}
	if _, ok := got[zd.Zone.String()+"|shown/"+kdSpare]; !ok {
		t.Errorf("zone D spare key was not marked shown")
	}
	if w := got[zd.Zone.String()+"|spare/"+kdSpare]; w.Elapsed != 2*time.Hour || w.Total != 30*24*time.Hour {
		t.Errorf("zone D spare wait changed: %+v", w)
	}
	// Remembered TTLs from schema 3 preserved even with +3h ahead and -3h behind peer batches.
	if remZone, remSOA := s4.RememberedTTL(ze); remZone != 7200*time.Second || remSOA != 3600*time.Second {
		t.Errorf("zone E remembered TTLs: zone=%v soa=%v, want 2h and 1h", remZone, remSOA)
	}
	if remZone, _ := s4.RememberedTTL(zf); remZone != 7200*time.Second {
		t.Errorf("zone F peer-lowered remembered TTL: %v, want 2h", remZone)
	}
}

// TestSaveWaitsPreservesPendingApartTTLs verifies that SaveWaits (called on periodic ticks or clean
// shutdown) preserves ttl/zone and ttl/soa while a TTL-lowering edit is still being signed apart.
func TestSaveWaitsPreservesPendingApartTTLs(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var ran time.Duration
	s.SetClocks(func() time.Time { return now }, func() time.Duration { return ran })
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: newZone(testZone)}); err != nil {
		t.Fatal(err)
	}
	// Enable DNSSEC and sign inline initially with high A (7200) and SOA (3600) TTLs.
	setA := RRsetKey(testZoneKey.Zone, name("long."+testZone), dns.TypeA)
	a7200, _ := dns.NewRRset(setA.Name, dns.TypeA, 7200, [][]byte{{192, 0, 2, 1}})
	soaItem, err := s.Item(t.Context(), RRsetKey(testZoneKey.Zone, testZoneKey.Zone, dns.TypeSOA))
	if err != nil {
		t.Fatal(err)
	}
	soa3600 := *soaItem.Value.RRset
	soa3600.TTL = 3600
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{
		{Key: setA, Value: Value{RRset: &a7200}},
		{Key: soaItem.Key, Base: soaItem.Version, Value: Value{RRset: &soa3600}},
	}}); err != nil {
		t.Fatal(err)
	}
	d, err := s.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 68)
	pub[0], pub[1], pub[2], pub[3], pub[4] = 1, 1, 3, 13, 9
	if _, err := s.ChangeDNSSEC(t.Context(), DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: d.Version, Action: EnableDNSSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: pub, Private: Private(make([]byte, 32))},
	}); err != nil {
		t.Fatal(err)
	}
	apart := false
	if _, err := s.SetSigner(t.Context(), func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		if apart {
			return nil, ErrSigningApart
		}
		return z.Zone.With("signed"), nil
	}); err != nil {
		t.Fatal(err)
	}
	// Lower both A and SOA TTLs to 60s while signing apart: served stays at 7200/3600.
	apart = true
	curA, err := s.Item(t.Context(), setA)
	if err != nil {
		t.Fatal(err)
	}
	curSOA, err := s.Item(t.Context(), soaItem.Key)
	if err != nil {
		t.Fatal(err)
	}
	a60, _ := dns.NewRRset(setA.Name, dns.TypeA, 60, [][]byte{{192, 0, 2, 2}})
	soa60 := *curSOA.Value.RRset
	soa60.TTL = 60
	res, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{
		{Key: setA, Base: curA.Version, Value: Value{RRset: &a60}},
		{Key: soaItem.Key, Base: curSOA.Version, Value: Value{RRset: &soa60}},
	}})
	if err != nil || len(res.NotSigned) != 1 {
		t.Fatalf("apart edit: %+v, %v", res, err)
	}
	if !s.HasRememberedTTLs() {
		t.Fatal("HasRememberedTTLs is false while higher TTL is still served apart")
	}
	// Periodic tick / clean shutdown SaveWaits must not erase ttl/zone or ttl/soa.
	ran += 5 * time.Minute
	if err := s.SaveWaits(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	closeTest(t, s)

	s2, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, s2)
	s2.SetClocks(func() time.Time { return now }, func() time.Duration { return ran })
	if remZone, remSOA := s2.RememberedTTL(testZoneKey); remZone != 7200*time.Second || remSOA != 3600*time.Second {
		t.Errorf("after SaveWaits + reopen: zone=%v soa=%v, want 2h and 1h", remZone, remSOA)
	}
}

func mustDNSSEC(t *testing.T, s *Store, zk Key) DNSSEC {
	t.Helper()
	d, err := s.DNSSEC(zk)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestWildcardNSEdits verifies item 10 (D-0053): local edits that create or modify an NS record at
// a wildcard are refused, while an already-stored/replicated wildcard NS stays active with a warning.
func TestWildcardNSEdits(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)

	// 1. Creating *.w NS via local edit is refused.
	wild := rr(testZone, "*.w", dns.TypeNS, "ns1."+testZone)
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{wild}}); !errors.Is(err, dns.ErrWildcardNS) {
		t.Fatalf("create wildcard NS: got %v, want ErrWildcardNS", err)
	}

	// 2. A replicated batch (or already-stored record) with *.w NS is accepted and kept active.
	other := s.ServerID() ^ 1
	if other == 0 {
		other = 1
	}
	zItem, err := s.Item(t.Context(), testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	ver := Version{Time: zItem.Version.Time + 1000, Server: other}
	batch := Batch{
		BatchInfo: BatchInfo{Origin: other, Seq: 1, Version: ver, Author: "peer", Source: SourceAPI, Time: s.clock.UTC()},
		Changes: []Change{{
			Key: wild.Key, Op: OpPut, Value: wild.Value, Created: Creations{Zone: zItem.Version},
		}},
	}
	if _, err := s.Apply(t.Context(), batch); err != nil {
		t.Fatalf("apply wildcard NS: %v", err)
	}

	// 3. Editing another record succeeds and returns ErrWildcardNS as a warning.
	res, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{rr(testZone, "www", dns.TypeA, "192.0.2.9")}})
	if err != nil {
		t.Fatalf("unrelated edit: %v", err)
	}
	if !slices.ContainsFunc(res.Warnings, func(w ZoneProblem) bool { return errors.Is(w.Err, dns.ErrWildcardNS) }) {
		t.Errorf("unrelated edit missing ErrWildcardNS warning: %+v", res.Warnings)
	}

	// 4. Modifying the existing *.w NS (new target or new TTL) is refused.
	cur, err := s.Item(t.Context(), wild.Key)
	if err != nil {
		t.Fatal(err)
	}
	mod := rr(testZone, "*.w", dns.TypeNS, "ns2."+testZone)
	mod.Base = cur.Version
	if _, err := s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{mod}}); !errors.Is(err, dns.ErrWildcardNS) {
		t.Fatalf("modify wildcard NS: got %v, want ErrWildcardNS", err)
	}

	// 5. Deleting the existing *.w NS succeeds cleanly without ErrWildcardNS warning.
	res, err = s.Commit(t.Context(), Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{{Key: wild.Key, Base: cur.Version}}})
	if err != nil {
		t.Fatalf("delete wildcard NS: %v", err)
	}
	if slices.ContainsFunc(res.Warnings, func(w ZoneProblem) bool { return errors.Is(w.Err, dns.ErrWildcardNS) }) {
		t.Errorf("after delete still warned: %+v", res.Warnings)
	}
}

func TestRememberedTTLsSnapshotAndDecay(t *testing.T) {
	s := newServer(t)
	var elapsed time.Duration
	s.running = func() time.Duration { return elapsed }
	highRR, err := dns.ParseRRset(name("hi."+testZone), dns.TypeA, 14400, []string{"192.0.2.1"}, name(testZone))
	if err != nil {
		t.Fatal(err)
	}
	hiKey := RRsetKey(name(testZone), name("hi."+testZone), dns.TypeA)
	b1 := s.commit(t, append(newZone(testZone), EditItem{Key: hiKey, Value: Value{RRset: &highRR}})...)
	if s.HasRememberedTTLs() {
		t.Fatal("fresh store should have no remembered TTLs")
	}

	// Deleting the 4h-TTL RRset records a remembered TTL above the zone's remaining TTLs.
	s.after(time.Second).commit(t, EditItem{Key: hiKey, Base: b1.Version})
	if !s.HasRememberedTTLs() {
		t.Fatal("HasRememberedTTLs() = false after dropping 4h-TTL RRset")
	}
	if snaps := s.ttlSnapshot(); len(snaps) == 0 {
		t.Fatal("ttlSnapshot returned empty after dropping 4h-TTL RRset")
	}
	// Advance monotonic clock past 4h -> ttlSnapshot deletes decayed entry and HasRememberedTTLs becomes false.
	elapsed += 5 * time.Hour
	if s.HasRememberedTTLs() {
		t.Fatal("HasRememberedTTLs() = true after TTL fully decayed")
	}
}
