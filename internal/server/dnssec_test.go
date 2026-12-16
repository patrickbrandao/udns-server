package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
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
	// Nor is the DS shown while this server does not sign, although there is nothing to wait for.
	s.pass(2 * time.Minute)
	if st := s.status("example"); st.Step != StepReplaceDS {
		t.Errorf("the end of the wait: %+v", st)
	}
	s.slices.Store(0)
	s.restart(tun)
	if st := s.status("example"); st.Step != StepWaitZone || st.Left != 0 || !st.Until.IsZero() || len(st.DS) != 1 {
		t.Errorf("withheld again: %+v", st)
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
