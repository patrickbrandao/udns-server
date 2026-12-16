package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// text writes a status in one line: state, step, denial, actions, keys, and DS.
func (st DNSSECStatus) text() string {
	out := fmt.Sprintf("%s %q %s", st.DNSSEC.State, st.Step, st.Answers)
	if st.Denial != "" {
		out += " " + string(st.Denial)
	}
	if st.NextDenial != "" {
		out += ">" + string(st.NextDenial)
	}
	out += fmt.Sprintf(" %v", st.Actions)
	for i, k := range st.Keys {
		out += fmt.Sprintf(" %s", k.Role)
		for _, ds := range st.DS {
			if public, err := dnssec.ParsePublicKey(st.DNSSEC.Keys[i].PublicKey); err == nil && public.Tag() == ds.Tag && k.Tag == ds.Tag {
				out += " DS"
				if ds.New {
					out += " new"
				}
			}
		}
	}
	return out
}

// TestStatus has what is shown of a zone in each step.
func TestStatus(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 60)
	tun := s.tuning()
	tun.inline = 50
	s.start(tun)
	expect := func(what, want string) {
		t.Helper()
		if got := s.status("EXAMPLE").text(); got != want {
			t.Errorf("%s:\n got %s\nwant %s", what, got, want)
		}
	}
	take := func(action store.DNSSECAction, with func(*store.DNSSECChange)) {
		t.Helper()
		must(t, s.take("example", action, with))
		s.pass(0)
	}
	expect("nothing", `unsigned "" unsigned [enable]`)
	s.slices.Store(0)
	take(store.EnableDNSSEC, nil)
	expect("being signed", `awaiting_ds "wait_zone_ttl" unsigned nsec3 [disable set-denial] active`)
	s.pass(time.Hour) // counts for nothing
	if st := s.status("example"); st.Left != 5*time.Minute || !st.Until.IsZero() || !errors.Is(st.Err, store.ErrSigningApart) {
		t.Errorf("being signed: %+v", st)
	}
	if err := s.take("example", store.ConfirmDS, nil); !errors.Is(err, ErrDNSSECWaiting) || !strings.Contains(err.Error(), "not in the answers yet") {
		t.Errorf("confirmed: %v", err)
	}
	if st := s.Stats(); st.Steps[StepWaitZone] != 1 || st.Wait != 5*time.Minute {
		t.Errorf("%+v", st)
	}
	s.signedSoon()
	s.pass(0)
	s.pass(time.Minute)
	expect("signed", `awaiting_ds "wait_zone_ttl" signed nsec3 [disable set-denial] active`)
	if st := s.status("example"); st.Left != 4*time.Minute || !st.Until.Equal(s.clock.now().Add(4*time.Minute)) || st.Err != nil {
		t.Errorf("signed: %+v", st)
	}
	if err := s.take("example", store.ConfirmDS, nil); !errors.Is(err, ErrDNSSECWaiting) || !strings.Contains(err.Error(), "until 20") {
		t.Errorf("confirmed: %v", err)
	}
	s.pass(4 * time.Minute)
	expect("ready", `awaiting_ds "publish_ds" signed nsec3 [confirm-ds disable set-denial] active DS`)
	key := s.status("example").DNSSEC.Keys[0].PublicKey
	public, err := dnssec.ParsePublicKey(key)
	must(t, err)
	if st := s.status("example"); string(st.DS[0].Data) != string(public.DS(name(t, "example"))) || string(st.Keys[0].DNSKEY) != string(key) ||
		st.Keys[0].Created.IsZero() {
		t.Errorf("DS: %+v", st)
	}

	take(store.ConfirmDS, nil)
	expect("active", `active "" signed nsec3 [roll-key disable set-denial] active DS`)
	s.slices.Store(0)
	take(store.SetDenial, func(c *store.DNSSECChange) { c.Denial = store.DenialNSEC })
	expect("another denial", `active "" outdated nsec3>nsec [roll-key disable set-denial] active DS`)
	s.signedSoon()
	expect("with it", `active "" signed nsec [roll-key disable set-denial] active DS`)
	s.slices.Store(0)
	take(store.RollDNSSECKey, nil)
	expect("a new key", `rolling "wait_zone_ttl" outdated nsec [cancel] incoming outgoing DS`)
	s.signedSoon()
	s.pass(0)
	s.pass(5 * time.Minute)
	expect("the DS to replace", `rolling "replace_ds" signed nsec [confirm-ds cancel] incoming DS new outgoing DS`)
	take(store.CancelDNSSEC, nil)
	expect("canceled", `active "" signed nsec [roll-key disable set-denial] active DS spare`)
	s.slices.Store(unlimited)
	take(store.RollDNSSECKey, nil)
	s.signedSoon()
	s.pass(0)
	s.pass(5 * time.Minute)
	take(store.ConfirmDS, nil)
	expect("replaced", `rolling "wait_ds_ttl" signed nsec [] incoming DS outgoing outgoing`)
	if st := s.status("example"); st.Left != 24*time.Hour || !st.Until.Equal(s.clock.now().Add(24*time.Hour)) {
		t.Errorf("replaced: %+v", st)
	}
	s.pass(24 * time.Hour)
	expect("the end of the change", `active "" signed nsec [roll-key disable set-denial] active DS`)
	take(store.DisableDNSSEC, nil)
	expect("the DS to remove", `disabling "remove_ds" signed nsec [cancel confirm-ds-removed] active`)
	if st := s.Stats(); st.Steps[StepRemoveDS] != 1 || st.Wait != 0 || st.Made == 0 {
		t.Errorf("%+v", st)
	}
	take(store.ConfirmDSRemoved, nil)
	expect("removed", `disabling "wait_ds_ttl" signed nsec [] active`)
	if st := s.status("example"); st.Left != 24*time.Hour+5*time.Minute {
		t.Errorf("removed: %+v", st)
	}
	// The DNSKEY records have a longer TTL for a while.
	for _, ttl := range []uint32{3600, 60} {
		soa := s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 60"}}, dns.TypeSOA)
		soa[0].Value.RRset.TTL = ttl
		s.commit(soa...)
		s.pass(0)
	}
	s.pass(25*time.Hour - 1)
	expect("a moment before the end", `disabling "wait_ds_ttl" signed nsec [] active`)
	s.pass(1)
	expect("the end", `unsigned "" unsigned [enable]`)
	if len(s.waits) != 0 {
		s.pass(0)
	}
	if kept, err := s.Waits(t.Context()); err != nil || len(kept)+len(s.waits) > 0 {
		t.Errorf("waits that nobody needs: %v, %v, %v", kept, s.waits, err)
	}

	if _, err := s.Status(s.key("gone.test")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no zone: %v", err)
	}
	if _, err := s.Change(t.Context(), store.DNSSECChange{Zone: s.key("gone.test")}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no zone: %v", err)
	}
}

// TestStatusWithheld has a zone whose answers are SERVFAIL after a start in the middle of a wait. Nobody keeps these, so
// the wait goes on from where it was when the zone is signed.
func TestStatusWithheld(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 30)
	s.step("example", store.EnableDNSSEC)
	s.step("example", store.ConfirmDS)
	s.step("example", store.RollDNSSECKey)
	s.start(s.tuning())
	s.pass(0)
	s.pass(2 * time.Minute)
	tun := s.tuning()
	tun.start = 0
	s.slices.Store(0)
	s.restart(tun)
	if got, want := s.status("example").text(), `rolling "wait_zone_ttl" withheld nsec3 [cancel] incoming outgoing DS`; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
	s.pass(time.Hour)
	if st := s.status("example"); st.Left != 3*time.Minute || !st.Until.IsZero() {
		t.Errorf("withheld: %+v", st)
	}
	s.signedSoon()
	s.pass(time.Hour) // which it was not signed for all of
	s.pass(time.Minute)
	if st := s.status("example"); st.Left != 2*time.Minute || st.Until.IsZero() {
		t.Errorf("signed: %+v", st)
	}
	// Once the DS has been shown, a restart that withholds answers keeps the DS visible and does not
	// send the step back to wait_zone_ttl.
	s.pass(2 * time.Minute)
	if st := s.status("example"); st.Step != StepReplaceDS || len(st.DS) != 2 {
		t.Errorf("the end of the wait: %+v", st)
	}
	s.slices.Store(0)
	s.restart(tun)
	if st := s.status("example"); st.Step != StepReplaceDS || st.Left != 0 || !st.Until.IsZero() || len(st.DS) != 2 || st.Answers != StateWithheld {
		t.Errorf("withheld after DS shown: %+v", st)
	}
}

// TestUncovered has a wait that begins again, because the answers had no signatures for a while.
func TestUncovered(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 30)
	s.start(s.tuning())
	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	s.pass(4 * time.Minute)
	tun := s.tuning()
	tun.start = 0
	s.slices.Store(0)
	s.restart(tun)
	s.want("after the start", s.ask("n0.example"), "NOERROR unsigned")
	kept, err := s.Waits(t.Context())
	must(t, err)
	if len(kept) != 1 || kept[0].Elapsed != 0 || kept[0].Total != 5*time.Minute {
		t.Errorf("kept: %+v", kept)
	}
	// An edit meanwhile, with a longer TTL, is in the resolvers too.
	long := s.items("example", map[string][]string{"long": {"192.0.2.7"}}, dns.TypeA)
	long[0].Value.RRset.TTL = 7200
	s.commit(long...)
	s.signedSoon()
	s.commit(store.EditItem{Key: long[0].Key, Base: func() store.Version {
		item, err := s.Item(t.Context(), long[0].Key)
		must(t, err)
		return item.Version
	}()})
	s.pass(0)
	s.pass(0)
	s.pass(time.Hour)
	if st := s.status("example"); st.Left != time.Hour {
		t.Errorf("%+v", st)
	}
}

// TestDSShownPersisted reproduces item 1: once the DS has been shown, the key counts as "may have DS"
// across restarts, withholds unsigned answers (SERVFAIL), keeps the DS visible without restarting the
// wait, and still withholds after disable before confirm-ds-removed.
func TestDSShownPersisted(t *testing.T) {
	s := newSigning(t)
	s.zone("example", 30)
	s.start(s.tuning())
	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	s.pass(5 * time.Minute)
	st := s.status("example")
	if st.Step != StepPublishDS || len(st.DS) != 1 {
		t.Fatalf("before restart: %+v", st)
	}
	wantDS := st.DS[0].Data

	// Restart while signing apart: answers must be SERVFAIL, DS stays visible, and confirm-ds works.
	tun := s.tuning()
	tun.start = 0
	s.slices.Store(0)
	s.restart(tun)
	s.want("withheld after DS shown", s.ask("n0.example"), "SERVFAIL")
	if got := s.status("example"); got.Answers != StateWithheld || got.Step != StepPublishDS || len(got.DS) != 1 || string(got.DS[0].Data) != string(wantDS) {
		t.Errorf("after restart while apart: %+v", got)
	}

	// Disabling after DS was shown and never confirmed still requires DS removal and withholds across restart.
	must(t, s.take("example", store.DisableDNSSEC, nil))
	s.slices.Store(0)
	s.restart(tun)
	s.want("withheld while disabling after DS shown", s.ask("n0.example"), "SERVFAIL")
	if got := s.status("example"); got.Answers != StateWithheld || got.Step != StepRemoveDS {
		t.Errorf("disabling after restart: %+v", got)
	}
	must(t, s.take("example", store.CancelDNSSEC, nil))
	if got := s.status("example"); got.Step != StepPublishDS || len(got.DS) != 1 {
		t.Errorf("after cancel disable: %+v", got)
	}
	must(t, s.take("example", store.ConfirmDS, nil))
}

// TestLostPrivateConfirmDS reproduces item 3: when the old key's private part is lost, Signer.Change
// allows ConfirmDS with LostPrivate instead of blocking forever on a wait that cannot advance.
func TestLostPrivateConfirmDS(t *testing.T) {
	a, b := newSigning(t), newSigning(t)
	a.zone("example", 5)
	a.step("example", store.EnableDNSSEC)
	a.step("example", store.ConfirmDS)
	batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
	must(t, err)
	for _, batch := range batches {
		for i := range batch.Changes {
			if batch.Changes[i].Key.Kind == store.KindDNSSECKey && len(batch.Changes[i].Private) > 0 {
				batch.Changes[i].Private = nil
				batch.Changes[i].PrivateOmitted = true
			}
		}
		_, err := b.Apply(t.Context(), batch)
		must(t, err)
	}
	b.start(b.tuning())
	must(t, b.take("example", store.RollDNSSECKey, nil))
	b.pass(0)
	// Without LostPrivate, confirmation is still refused.
	if err := b.take("example", store.ConfirmDS, nil); !errors.Is(err, ErrDNSSECWaiting) {
		t.Errorf("without LostPrivate: %v", err)
	}
	// With LostPrivate, confirmation goes through and the zone is signed with the new key.
	if err := b.take("example", store.ConfirmDS, func(c *store.DNSSECChange) { c.LostPrivate = true }); err != nil {
		t.Fatalf("with LostPrivate: %v", err)
	}
	if st := b.status("example"); st.Answers != StateSigned || st.Step != StepWaitDS {
		t.Errorf("after recovery: %+v", st)
	}
}

// TestStatusSameSnapshot reproduces item 7: Status reads served zone and DNSSEC state from the same
// snapshot, so an enable racing with Status never returns the new DS with awaiting_ds and StepNone.
func TestStatusSameSnapshot(t *testing.T) {
	s := newSigning(t)
	s.start(s.tuning())
	const runs = 60
	for i := range runs {
		zname := fmt.Sprintf("z%d.example", i)
		s.zone(zname, 1)
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
					st, err := s.Status(s.key(zname))
					if err != nil {
						continue
					}
					if st.DNSSEC.State == store.DNSSECAwaitingDS && (st.Step == StepNone || len(st.DS) > 0) {
						t.Errorf("zone %s: premature DS or empty step: %+v", zname, st)
						return
					}
				}
			}
		}()
		must(t, s.take(zname, store.EnableDNSSEC, nil))
		close(stop)
		<-done
	}
}

// TestSignedHighTTLCapped verifies item 6 (D-0053): in a signed zone, TTLs above 4 days are served
// and signed as 4 days while stored values remain unchanged, and waits use 4 days rather than years.
func TestSignedHighTTLCapped(t *testing.T) {
	const tenDays = 10 * 24 * 60 * 60
	const thirtyDays = 30 * 24 * 60 * 60
	s := newSigning(t)
	s.zone("example", 2)
	s.start(s.tuning())
	must(t, s.take("example", store.EnableDNSSEC, nil))
	s.pass(0)
	s.pass(5 * time.Minute)
	must(t, s.take("example", store.ConfirmDS, nil))
	s.pass(0)

	// Store a huge TTL (30 days on A, 10 days on SOA with 10-day minimum) after DNSSEC is active.
	items := append(
		s.items("example", map[string][]string{"long": {"192.0.2.9"}}, dns.TypeA),
		s.items("example", map[string][]string{"@": {"ns1.example.net. admin.example.net. 1 7200 600 3600000 864000"}}, dns.TypeSOA)...,
	)
	items[0].Value.RRset.TTL = thirtyDays
	items[1].Value.RRset.TTL = tenDays
	s.commit(items...)
	s.pass(0)

	// Stored values stay unchanged.
	if item, err := s.Item(t.Context(), items[0].Key); err != nil || item.Value.RRset.TTL != thirtyDays {
		t.Fatalf("stored A TTL changed: %+v, %v", item, err)
	}
	// Status reports CappedTTL for warnings.
	if st := s.status("example"); st.CappedTTL != thirtyDays {
		t.Errorf("CappedTTL %d, want %d", st.CappedTTL, thirtyDays)
	}
	// Served answers (A, DNSKEY, SOA, negative proof) are capped at 4 days and validate cleanly.
	r, _ := newResponder(s)
	pub := s.status("example").DNSSEC.Keys[0].PublicKey
	v := validate.Validator{Zone: name(t, "example"), Now: s.clock.now(), Keys: [][]byte{pub}}
	for _, q := range []struct {
		name string
		typ  dns.Type
	}{
		{"long.example", dns.TypeA},
		{"example", dns.TypeSOA},
		{"example", dns.TypeDNSKEY},
		{"absent.example", dns.TypeA},
	} {
		reply := respond(t, r, askDO(q.name, q.typ, 0).pack(t), TCP)
		var m dns.Message
		must(t, m.Unpack(reply.Message))
		if _, err := v.Message(&m); err != nil {
			t.Errorf("%s %s did not validate: %v", q.name, q.typ, err)
		}
		for _, sec := range []dns.Section{dns.SectionAnswer, dns.SectionAuthority} {
			for rec := range m.Records(sec) {
				if rec.TTL > dnssec.MaxTTL {
					t.Errorf("%s %s: served %s %s TTL %d > %d", q.name, q.typ, rec.Name, rec.Type, rec.TTL, dnssec.MaxTTL)
				}
			}
		}
	}
	// Rolling a key waits at most 4 days (not 30 days).
	must(t, s.take("example", store.RollDNSSECKey, nil))
	if st := s.status("example"); st.Left != time.Duration(dnssec.MaxTTL)*time.Second {
		t.Errorf("roll wait %v, want 4 days", st.Left)
	}
	must(t, s.take("example", store.CancelDNSSEC, nil))
	// Disabling waits dsTTL + 4 days (not 10 days).
	must(t, s.take("example", store.DisableDNSSEC, nil))
	must(t, s.take("example", store.ConfirmDSRemoved, func(c *store.DNSSECChange) { c.DSTTL = 3600 }))
	if st := s.status("example"); st.Left != time.Hour+time.Duration(dnssec.MaxTTL)*time.Second {
		t.Errorf("disable wait %v, want 1h + 4d", st.Left)
	}
	s.pass(time.Hour + time.Duration(dnssec.MaxTTL)*time.Second)
	// Once unsigned again, the stored 30-day TTL is served as stored.
	reply := respond(t, r, ask("long.example", dns.TypeA).pack(t), TCP)
	var m dns.Message
	must(t, m.Unpack(reply.Message))
	for rec := range m.Records(dns.SectionAnswer) {
		if rec.TTL != thirtyDays {
			t.Errorf("unsigned TTL %d, want %d", rec.TTL, thirtyDays)
		}
	}
}

// TestTenKeysAndWaitsEdgeCases verifies item 8:
//   - at 10 keys, roll-key is not offered in Actions; unshown spares on a standalone server are deleted
//     early to make room, while shown spares (or keys in a group) stay until 30 days;
//   - wait_until stays constant across consecutive reads between tend ticks;
//   - wait_ds_ttl with elapsed >= total while the new key does not yet sign leaves Until zero.
func TestTenKeysAndWaitsEdgeCases(t *testing.T) {
	t.Run("ten shown keys hide roll-key, unshown spares cleaned early", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 2)
		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, nil))
		s.pass(5 * time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))

		// Create 8 shown spare keys + 1 unshown spare key = 10 keys total.
		for i := range store.MaxDNSSECKeys - 1 {
			must(t, s.take("example", store.RollDNSSECKey, nil))
			if i < store.MaxDNSSECKeys-2 {
				s.pass(5 * time.Minute)
				_ = s.status("example") // marks DS as shown
			}
			must(t, s.take("example", store.CancelDNSSEC, nil))
		}
		if st := s.status("example"); len(st.Keys) != store.MaxDNSSECKeys || strings.Contains(fmt.Sprint(st.Actions), "roll-key") {
			t.Fatalf("at 10 keys before cleanup: keys=%d actions=%v", len(st.Keys), st.Actions)
		}
		// Next tend cleans the 1 unshown spare key early, keeping the 8 shown spares.
		s.pass(time.Second)
		if st := s.status("example"); len(st.Keys) != store.MaxDNSSECKeys-1 || !strings.Contains(fmt.Sprint(st.Actions), "roll-key") {
			t.Fatalf("after cleanup of unshown spare: keys=%d actions=%v", len(st.Keys), st.Actions)
		}
		// Add one more shown spare key to reach 10 all-shown keys: roll-key stays hidden.
		must(t, s.take("example", store.RollDNSSECKey, nil))
		s.pass(5 * time.Minute)
		_ = s.status("example")
		must(t, s.take("example", store.CancelDNSSEC, nil))
		s.pass(time.Second)
		if st := s.status("example"); len(st.Keys) != store.MaxDNSSECKeys || strings.Contains(fmt.Sprint(st.Actions), "roll-key") {
			t.Errorf("at 10 shown keys: keys=%d actions=%v", len(st.Keys), st.Actions)
		}
		if err := s.take("example", store.RollDNSSECKey, nil); !errors.Is(err, store.ErrTooManyKeys) {
			t.Errorf("roll-key at 10 keys: %v, want ErrTooManyKeys", err)
		}
	})

	t.Run("wait_until stable across reads without tend", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 2)
		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, nil))
		first := s.status("example").Until
		if first.IsZero() {
			t.Fatal("Until is zero")
		}
		// Advance clocks in small steps without calling tend (between 5s ticks) and across tend.
		for _, step := range []time.Duration{time.Second, 1500 * time.Millisecond, 2 * time.Second, 3 * time.Second} {
			s.clock.add(step)
			s.ran.Add(int64(step))
			if got := s.status("example").Until; !got.Equal(first) {
				t.Errorf("wait_until drifted from %v to %v", first, got)
			}
		}
		s.tend(t.Context())
		if got := s.status("example").Until; !got.Equal(first) {
			t.Errorf("wait_until drifted after tend from %v to %v", first, got)
		}
	})

	t.Run("wait_ds_ttl fulfilled without new key signature has zero Until", func(t *testing.T) {
		s := newSigning(t)
		s.zone("example", 30)
		s.start(s.tuning())
		must(t, s.take("example", store.EnableDNSSEC, nil))
		s.pass(5 * time.Minute)
		must(t, s.take("example", store.ConfirmDS, nil))
		must(t, s.take("example", store.RollDNSSECKey, nil))
		s.pass(5 * time.Minute)
		must(t, s.take("example", store.ConfirmDS, func(c *store.DNSSECChange) { c.DSTTL = 60 }))

		// Restart while signing apart so the new key does not yet sign the answers.
		tun := s.tuning()
		tun.start = 0
		s.slices.Store(0)
		s.restart(tun)
		s.pass(2 * time.Minute) // exceeds dsTTL=60s, but new key does not sign yet
		st := s.status("example")
		if st.Step != StepWaitDS || st.Left != 0 || !st.Until.IsZero() {
			t.Errorf("fulfilled wait_ds_ttl without signature: step=%q left=%v until=%v", st.Step, st.Left, st.Until)
		}
	})
}
