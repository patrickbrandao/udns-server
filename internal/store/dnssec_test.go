package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
)

var testZoneKey = ZoneKey(name(testZone))

// dnssec returns the state of the test zone, after checking that the database gives the same.
func (s *server) dnssec(t *testing.T) DNSSEC {
	t.Helper()
	d, err := s.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	s.checkZones(t)
	return d
}

// tryStep takes a step over the state as it is now, with a key made for it, and with what change does to it.
func (s *server) tryStep(t *testing.T, action DNSSECAction, change func(*DNSSECChange)) (Result, error) {
	t.Helper()
	d, err := s.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	c := DNSSECChange{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: d.Version, Action: action}
	switch action {
	case EnableDNSSEC, RollDNSSECKey:
		text := fmt.Sprintf("%v %d", s.ServerID(), queryInt(t, s.Store, "SELECT count(*) FROM batch"))
		c.NewKey = NewDNSSECKey{Algorithm: 13, PublicKey: []byte("public " + text), Private: Private("private " + text)}
	case SetDenial:
		c.Denial = DenialNSEC
	}
	if change != nil {
		change(&c)
	}
	return s.ChangeDNSSEC(t.Context(), c)
}

func (s *server) step(t *testing.T, actions ...DNSSECAction) {
	t.Helper()
	for _, action := range actions {
		if _, err := s.tryStep(t, action, nil); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
}

// stateText writes a state, with the keys numbered in the order in which they were made.
func stateText(d DNSSEC) string {
	made := slices.SortedFunc(slices.Values(d.Keys), func(a, b DNSSECKey) int { return strings.Compare(a.ID, b.ID) })
	out := string(d.State)
	if d.Step != StepNone {
		out += " " + string(d.Step)
	}
	if d.Denial != "" {
		out += " " + string(d.Denial)
	}
	for i, k := range made {
		out += fmt.Sprintf("; %d %s", i+1, k.Role)
		if k.DS.State != "" {
			out += " " + string(k.DS.State)
		}
	}
	return out
}

func (s *server) expectState(t *testing.T, what, want string) {
	t.Helper()
	expect(t, what, stateText(s.dnssec(t)), want)
}

var allActions = []DNSSECAction{EnableDNSSEC, ConfirmDS, RollDNSSECKey, CancelDNSSEC, DisableDNSSEC, ConfirmDSRemoved, SetDenial, FinishDNSSEC}

func (d *DNSSEC) allowed() (out []DNSSECAction) {
	for _, action := range allActions {
		if d.Allows(action) {
			out = append(out, action)
		}
	}
	return out
}

// The whole process of specs/006, with the instants that each step waits for.
func TestDNSSECProcess(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	at := testStart.Add
	const day, hour = 24 * time.Hour, time.Hour
	for i, test := range []struct {
		action    DNSSECAction
		change    func(*DNSSECChange)
		want      string
		notBefore time.Time
		allowed   string
	}{
		{EnableDNSSEC, func(c *DNSSECChange) { c.At = at(0) }, "awaiting_ds publish_ds nsec3; 1 active", at(300 * time.Second), "[confirm-ds disable set-denial]"},
		{SetDenial, nil, "awaiting_ds publish_ds nsec; 1 active", at(300 * time.Second), "[confirm-ds disable set-denial]"},
		{ConfirmDS, nil, "active nsec; 1 active published", time.Time{}, "[roll-key disable set-denial]"},
		{RollDNSSECKey, func(c *DNSSECChange) { c.At, c.ZoneTTL = at(hour), 7200 }, "rolling replace_ds nsec; 1 outgoing published; 2 incoming", at(3 * hour), "[confirm-ds cancel]"},
		{CancelDNSSEC, func(c *DNSSECChange) { c.At = at(2 * hour) }, "active nsec; 1 active published; 2 spare", time.Time{}, "[roll-key disable set-denial finish]"},
		{FinishDNSSEC, nil, "active nsec; 1 active published", time.Time{}, "[roll-key disable set-denial]"},
		{RollDNSSECKey, func(c *DNSSECChange) { c.At = at(0) }, "rolling replace_ds nsec; 1 outgoing published; 2 incoming", at(300 * time.Second), "[confirm-ds cancel]"},
		{ConfirmDS, func(c *DNSSECChange) { c.At, c.DSTTL = at(hour), 3600 }, "rolling wait_ds_ttl nsec; 1 outgoing removed; 2 incoming published", at(2 * hour), "[finish]"},
		{FinishDNSSEC, nil, "active nsec; 1 active published", time.Time{}, "[roll-key disable set-denial]"},
		{DisableDNSSEC, nil, "disabling remove_ds nsec; 1 active published", time.Time{}, "[cancel confirm-ds-removed]"},
		{CancelDNSSEC, nil, "active nsec; 1 active published", time.Time{}, "[roll-key disable set-denial]"},
		{DisableDNSSEC, nil, "disabling remove_ds nsec; 1 active published", time.Time{}, "[cancel confirm-ds-removed]"},
		{ConfirmDSRemoved, func(c *DNSSECChange) { c.At = at(hour) }, "disabling wait_ds_ttl nsec; 1 active removed", at(day + hour + 300*time.Second), "[finish]"},
		{FinishDNSSEC, nil, "unsigned", time.Time{}, "[enable]"},
		{EnableDNSSEC, func(c *DNSSECChange) { c.At, c.Denial = at(0), DenialNSEC }, "awaiting_ds publish_ds nsec; 1 active", at(300 * time.Second), "[confirm-ds disable set-denial]"},
		{DisableDNSSEC, nil, "disabling remove_ds nsec; 1 active", time.Time{}, "[cancel confirm-ds-removed]"},
	} {
		what := fmt.Sprintf("step %d, %s", i+1, test.action)
		before := s.dnssec(t)
		r, err := s.after(time.Second).tryStep(t, test.action, test.change)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		d := s.dnssec(t)
		s.expectState(t, what, test.want)
		if !d.NotBefore.Equal(test.notBefore) {
			t.Errorf("%s: not before %v, want %v", what, d.NotBefore, test.notBefore)
		}
		expect(t, what+": allowed", fmt.Sprint(d.allowed()), test.allowed)
		if d.Version != r.Version || !before.Version.Less(d.Version) {
			t.Errorf("%s: version %v after %v, in batch %v", what, d.Version, before.Version, r.Version)
		}
		// What does not apply is refused, whatever it is, and so is what was asked for over the state before.
		s.unchanged(t, what, func() {
			for _, action := range append(slices.Clone(allActions), "other") {
				if d.Allows(action) {
					continue
				}
				if _, err := s.tryStep(t, action, nil); !errors.Is(err, ErrDNSSECState) || !strings.Contains(err.Error(), string(d.State)) {
					t.Errorf("%s, then %s: %v", what, action, err)
				}
			}
			_, err := s.tryStep(t, d.allowed()[0], func(c *DNSSECChange) { c.Base = before.Version })
			var conflict *ConflictError
			if !errors.As(err, &conflict) || conflict.Items[0].Index != -1 || conflict.Items[0].Key != testZoneKey || conflict.Items[0].Current.Newest != r.Version {
				t.Errorf("%s: over the state before: %v", what, err)
			}
		})
		for _, k := range d.Keys {
			private, err := s.Private(t.Context(), k.Item(testZoneKey))
			if err != nil || "private"+strings.TrimPrefix(string(k.PublicKey), "public") != string(private.Reveal()) || k.Algorithm != 13 {
				t.Errorf("%s: key %s lost a part of it: %v", what, k.ID, err)
			}
		}
	}
	// The state is not only in memory.
	dir := s.dir.path
	want := s.dnssec(t)
	closeTest(t, s.Store)
	again, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, again)
	if got, err := again.DNSSEC(testZoneKey); err != nil || stateText(got) != stateText(want) || got.Version != want.Version || !got.Since.Equal(want.Since) {
		t.Errorf("after a restart: %s, %v", stateText(got), err)
	}
}

func TestDNSSECRefused(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	if _, err := s.DNSSEC(ZoneKey(name("other.test."))); !errors.Is(err, ErrNotFound) {
		t.Errorf("state of a zone that does not exist: %v", err)
	}
	key := func(change func(*NewDNSSECKey)) func(*DNSSECChange) {
		return func(c *DNSSECChange) { change(&c.NewKey) }
	}
	s.unchanged(t, "a wrong step", func() {
		for what, test := range map[string]struct {
			change func(*DNSSECChange)
			want   error
		}{
			"another zone":       {func(c *DNSSECChange) { c.Zone = ZoneKey(name("other.test.")) }, ErrNotFound},
			"not a zone":         {func(c *DNSSECChange) { c.Zone.Kind = KindServer }, ErrKind},
			"without a key":      {func(c *DNSSECChange) { c.NewKey = NewDNSSECKey{} }, ErrDNSSECAction},
			"without private":    {key(func(k *NewDNSSECKey) { k.Private = nil }), ErrDNSSECAction},
			"without public":     {key(func(k *NewDNSSECKey) { k.PublicKey = nil }), ErrDNSSECAction},
			"without algorithm":  {key(func(k *NewDNSSECKey) { k.Algorithm = 0 }), ErrDNSSECAction},
			"of another denial":  {func(c *DNSSECChange) { c.Denial = "other" }, ErrDNSSECAction},
			"of another source":  {func(c *DNSSECChange) { c.Source = "other" }, ErrText},
			"without an author":  {func(c *DNSSECChange) { c.Author = "" }, ErrText},
			"a key far too long": {key(func(k *NewDNSSECKey) { k.PublicKey = make([]byte, MaxItemSize) }), ErrItemSize},
		} {
			if _, err := s.tryStep(t, EnableDNSSEC, test.change); !errors.Is(err, test.want) || strings.Contains(err.Error(), "private ") {
				t.Errorf("%s: %v, want %v", what, err, test.want)
			}
		}
	})
	// Rule of D-0053 (task 123; specs/006): a zone has at most 10 DNSSEC keys.
	const wantMaxKeys = 10 // D-0053 (task 123)
	s.step(t, EnableDNSSEC, ConfirmDS)
	for range wantMaxKeys - 1 {
		s.step(t, RollDNSSECKey, CancelDNSSEC)
	}
	if got := len(s.dnssec(t).Keys); got != wantMaxKeys {
		t.Fatalf("keys after %d creations: %d, want %d", wantMaxKeys, got, wantMaxKeys)
	}
	if _, err := s.tryStep(t, RollDNSSECKey, nil); !errors.Is(err, ErrTooManyKeys) || !strings.Contains(err.Error(), "10") {
		t.Errorf("11th key (above limit %d): %v", wantMaxKeys, err)
	}
	if got := len(s.dnssec(t).Keys); got != wantMaxKeys {
		t.Errorf("keys after refusal: %d, want %d", got, wantMaxKeys)
	}
	s.step(t, FinishDNSSEC, RollDNSSECKey, ConfirmDS, FinishDNSSEC, DisableDNSSEC, ConfirmDSRemoved)
	closeTest(t, s.Store)
	if _, err := s.tryStep(t, FinishDNSSEC, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: %v", err)
	}
}

// allBatchesOf returns the batches that each server made.
func allBatchesOf(t *testing.T, servers ...*server) (all []Batch) {
	t.Helper()
	for _, s := range servers {
		made, err := s.Batches(t.Context(), s.ServerID(), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, made...)
	}
	return all
}

// passed returns the batches of other servers as this one passes them on.
func (s *server) passed(t *testing.T, origins ...*server) (all []Batch) {
	t.Helper()
	for _, from := range origins {
		batches, err := s.Batches(t.Context(), from.ServerID(), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, batches...)
	}
	return all
}

// checkPublished fails unless the keys whose DS is at the registrar, if what was confirmed last is right, are
// there, whole.
func (s *server) checkPublished(t *testing.T, what string, at map[string]bool) {
	t.Helper()
	d := s.dnssec(t)
	for id := range at {
		i := slices.IndexFunc(d.Keys, func(k DNSSECKey) bool { return k.ID == id })
		if i < 0 {
			t.Errorf("%s: the key %s was deleted, and its DS is at the registrar: %s", what, id, stateText(d))
			continue
		}
		if k := d.Keys[i]; k.Role == KeySpare || !k.published() || k.PrivateMissing {
			t.Errorf("%s: the key %s is %s, and its DS is at the registrar: %s", what, id, k.Role, stateText(d))
		}
	}
}

// registrar returns what is at the registrar after a step that says the truth, given what was there. Nil means
// that the step does not say.
func registrar(d DNSSEC, action DNSSECAction) map[string]bool {
	switch action {
	case ConfirmDS:
		return map[string]bool{d.Keys[0].ID: true}
	case ConfirmDSRemoved:
		return map[string]bool{}
	}
	return nil
}

// Criterion of the task: from every state, every two steps taken at the same time in two servers leave the
// same, in every order of arrival, and a state that goes on. The table says which one, and the test fails if
// a pair is not in it.
func TestSimultaneousDNSSEC(t *testing.T) {
	var (
		toAwaiting = []DNSSECAction{EnableDNSSEC}
		toActive   = []DNSSECAction{EnableDNSSEC, ConfirmDS}
		toSpare    = append(slices.Clone(toActive), RollDNSSECKey, CancelDNSSEC)
		toRolling  = append(slices.Clone(toActive), RollDNSSECKey)
		toRollWait = append(slices.Clone(toRolling), ConfirmDS)
		toDisable  = append(slices.Clone(toActive), DisableDNSSEC)
		toWait     = append(slices.Clone(toDisable), ConfirmDSRemoved)
	)
	fresh := newServer(t)
	orders := 0
	for _, from := range []struct {
		name  string
		steps []DNSSECAction
		// want has the state after two steps, the second one with the newer version. With one name only, both
		// orders leave the same.
		want map[string]string
	}{
		{"unsigned", nil, map[string]string{
			"enable + enable": "awaiting_ds publish_ds nsec3; 1 spare; 2 active",
		}},
		{"awaiting_ds", toAwaiting, map[string]string{
			"confirm-ds + confirm-ds": "active nsec3; 1 active published",
			"confirm-ds + disable":    "disabling remove_ds nsec3; 1 active published",
			"confirm-ds + set-denial": "active nsec; 1 active published",
			"disable + disable":       "disabling remove_ds nsec3; 1 active",
			"disable + set-denial":    "disabling remove_ds nsec; 1 active",
			"set-denial + set-denial": "awaiting_ds publish_ds nsec; 1 active",
		}},
		{"active", toActive, map[string]string{
			"roll-key + roll-key":     "rolling replace_ds nsec3; 1 outgoing published; 2 spare; 3 incoming",
			"roll-key > disable":      "disabling remove_ds nsec3; 1 active published; 2 spare",
			"disable > roll-key":      "rolling replace_ds nsec3; 1 outgoing published; 2 incoming",
			"roll-key + set-denial":   "rolling replace_ds nsec; 1 outgoing published; 2 incoming",
			"disable + disable":       "disabling remove_ds nsec3; 1 active published",
			"disable + set-denial":    "disabling remove_ds nsec; 1 active published",
			"set-denial + set-denial": "active nsec; 1 active published",
		}},
		{"active, with a spare key", toSpare, map[string]string{
			"roll-key + roll-key":     "rolling replace_ds nsec3; 1 outgoing published; 2 spare; 3 spare; 4 incoming",
			"roll-key > disable":      "disabling remove_ds nsec3; 1 active published; 2 spare; 3 spare",
			"disable > roll-key":      "rolling replace_ds nsec3; 1 outgoing published; 2 spare; 3 incoming",
			"roll-key + set-denial":   "rolling replace_ds nsec; 1 outgoing published; 2 spare; 3 incoming",
			"disable + disable":       "disabling remove_ds nsec3; 1 active published; 2 spare",
			"disable + set-denial":    "disabling remove_ds nsec; 1 active published; 2 spare",
			"set-denial + set-denial": "active nsec; 1 active published; 2 spare",
			"roll-key + finish":       "rolling replace_ds nsec3; 1 outgoing published; 2 incoming",
			"disable + finish":        "disabling remove_ds nsec3; 1 active published",
			"set-denial + finish":     "active nsec; 1 active published",
			"finish + finish":         "active nsec3; 1 active published",
		}},
		{"rolling", toRolling, map[string]string{
			"confirm-ds + confirm-ds": "rolling wait_ds_ttl nsec3; 1 outgoing removed; 2 incoming published",
			"confirm-ds + cancel":     "rolling wait_ds_ttl nsec3; 1 outgoing removed; 2 incoming published",
			"cancel + cancel":         "active nsec3; 1 active published; 2 spare",
		}},
		{"rolling, new DS confirmed", toRollWait, map[string]string{
			"finish + finish": "active nsec3; 1 active published",
		}},
		{"disabling", toDisable, map[string]string{
			"cancel + cancel":                         "active nsec3; 1 active published",
			"cancel + confirm-ds-removed":             "awaiting_ds publish_ds nsec3; 1 active removed",
			"confirm-ds-removed + confirm-ds-removed": "disabling wait_ds_ttl nsec3; 1 active removed",
		}},
		{"disabling, DS removed", toWait, map[string]string{
			"finish + finish": "unsigned",
		}},
	} {
		t.Run(from.name, func(t *testing.T) {
			a := newServer(t)
			a.commit(t, newZone(testZone)...)
			a.after(time.Second).step(t, from.steps...)
			start, d := allBatchesOf(t, a), a.dnssec(t)
			used := map[string]bool{}
			for _, first := range d.allowed() {
				for _, second := range d.allowed() {
					what := string(first) + " > " + string(second)
					want, found := from.want[what]
					for _, both := range []string{string(first) + " + " + string(second), string(second) + " + " + string(first)} {
						if !found {
							if want, found = from.want[both]; found {
								what = both
							}
						}
					}
					if !found {
						t.Errorf("%s at the same time as %s: not in the table", second, first)
						continue
					}
					used[what] = true
					b, c := newServer(t), newServer(t)
					b.receive(t, start...)
					c.receive(t, start...)
					b.after(time.Minute).step(t, first)
					c.after(2*time.Minute).step(t, second)
					at := registrar(d, first)
					if later := registrar(d, second); later != nil {
						at = later
					}
					all := slices.Concat(start, allBatchesOf(t, b, c))
					b.pull(t, c)
					c.pull(t, b)
					b.expectState(t, string(first)+", then "+string(second), want)
					c.checkPublished(t, what, at)
					dump := b.dumped(t)
					if diff := difference(state(dump), expected(t, all, maxReserve)); diff != "" {
						t.Errorf("%s against the rules: %s", what, diff)
					}
					if diff := difference(c.dumped(t), dump); diff != "" {
						t.Errorf("%s: the servers are not the same: %s", what, diff)
					}
					// The two batches among themselves and with the last ones before them, in every order.
					common := max(0, len(start)-2)
					permutations(slices.Clone(all[common:]), func(order []Batch) {
						orders++
						fresh.checkOrder(t, append(slices.Clone(all[:common]), order...), dump)
					})
				}
			}
			for what := range from.want {
				if !used[what] {
					t.Errorf("%s is in the table, and does not happen", what)
				}
			}
		})
	}
	t.Logf("%d orders", orders)
}

// Servers that worked apart, with more than one step each, never lose the key whose DS is at the registrar, as
// long as keys are only deleted by who has received everything: what FinishDNSSEC asks for.
func TestDNSSECApart(t *testing.T) {
	groups, steps := 12, 60
	if raceEnabled {
		groups, steps = 2, 30
	}
	seed := newSeed(t)
	taken := map[DNSSECAction]int{}
	reached := map[string]int{}
	for g := range groups {
		random := sequence{seed: seed + uint64(g)}
		servers := []*server{newServer(t), newServer(t), newServer(t)}
		servers[0].commit(t, newZone(testZone)...)
		at := map[string]bool{} // the registrar
		sync := func() {
			for range 2 {
				for _, s := range servers {
					s.pull(t, servers...)
				}
			}
		}
		sync()
		for n := range steps {
			for _, s := range servers { // the clocks are right
				s.after(time.Second)
			}
			s := servers[random.below(len(servers))]
			switch random.below(8) {
			case 0:
				s.pull(t, servers[random.below(len(servers))])
				continue
			case 1:
				sync()
				want := s.dumped(t)
				for _, other := range servers {
					if diff := difference(other.dumped(t), want); diff != "" {
						t.Fatalf("the servers are not the same: %s", diff)
					}
					other.checkPublished(t, fmt.Sprintf("group %d, step %d", g, n), at)
				}
				if d := s.dnssec(t); d.Allows(FinishDNSSEC) {
					s.step(t, FinishDNSSEC)
					taken[FinishDNSSEC]++
					s.checkPublished(t, fmt.Sprintf("group %d, step %d, after finish", g, n), at)
					sync()
				}
				continue
			}
			d := s.dnssec(t)
			reached[fmt.Sprint(d.State, " ", d.Step)]++
			actions := slices.DeleteFunc(d.allowed(), func(a DNSSECAction) bool { return a == FinishDNSSEC })
			if len(actions) == 0 {
				continue
			}
			action := actions[random.below(len(actions))]
			if _, err := s.tryStep(t, action, nil); errors.Is(err, ErrTooManyKeys) {
				continue
			} else if err != nil {
				t.Fatalf("%s: %v", action, err)
			}
			taken[action]++
			if now := registrar(d, action); now != nil {
				at = now
			}
		}
	}
	t.Logf("steps taken: %v; states: %v", taken, reached)
	for _, action := range allActions {
		if taken[action] == 0 && !raceEnabled {
			t.Errorf("%s was never taken", action)
		}
	}
}

// The newest confirmation counts whole: it says that the DS of one key is there, and the ones of all the others
// are not, also when that is what was known before.
func TestNewestConfirmationCounts(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	a.commit(t, newZone(testZone)...)
	a.step(t, EnableDNSSEC)
	b.pull(t, a)
	c.pull(t, a)
	// B changes the key and deletes the old one, and C, which knows of nothing, says later that the DS of that one
	// is there.
	b.after(time.Minute).step(t, ConfirmDS, RollDNSSECKey, ConfirmDS, FinishDNSSEC)
	second := b.dnssec(t).Keys[0].ID
	c.after(2*time.Minute).step(t, ConfirmDS)
	a.pull(t, b, c)
	a.expectState(t, "two confirmed keys", "rolling replace_ds nsec3; 1 outgoing published; 2 incoming published")
	// B says that the DS was removed, and later A, without knowing it, that the one of the second key is there.
	b.after(2*time.Minute).step(t, DisableDNSSEC, ConfirmDSRemoved)
	a.after(time.Hour).step(t, ConfirmDS)
	a.pull(t, b)
	b.pull(t, a, c)
	for _, s := range []*server{a, b} {
		s.expectState(t, "after both", "disabling remove_ds nsec3; 1 outgoing removed; 2 active published")
		s.checkPublished(t, "after both", map[string]bool{second: true})
	}

	// Also the spare keys: whoever made the change that lost may have published their DS.
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC, ConfirmDS, RollDNSSECKey, CancelDNSSEC, RollDNSSECKey, ConfirmDS)
	s.expectState(t, "with a spare key", "rolling wait_ds_ttl nsec3; 1 outgoing removed; 2 outgoing removed; 3 incoming published")
	s.step(t, FinishDNSSEC)
	s.expectState(t, "with a spare key, at the end", "active nsec3; 1 active published")
}

// Every combination of up to three keys and of a plan, also the ones that no server of this version makes,
// gives a state where nothing that is deleted may still be needed, and from which an administrator gets to the
// two ends.
func TestEveryDNSSECState(t *testing.T) {
	facts := []DSFact{{}, {State: DSPublished, At: testStart}, {State: DSPublished, At: testStart.Add(time.Hour)}, {State: DSRemoved, At: testStart, TTL: 60}, {State: "other"}}
	ids := []string{"a", "b", "c"}
	count := 0
	for n := range len(ids) + 1 {
		combinations := 1
		for range n {
			combinations *= len(facts)
		}
		for combination := range combinations {
			for _, wanted := range []string{"", "a", "b", "c", "gone"} {
				for _, disable := range []bool{false, true} {
					d := DNSSEC{Denial: DenialNSEC3, plan: Version{Time: 1}, denial: Version{Time: 1}}
					for i, rest := 0, combination; i < n; i, rest = i+1, rest/len(facts) {
						d.Keys = append(d.Keys, DNSSECKey{ID: ids[i], Algorithm: 13, PublicKey: []byte{1}, Version: Version{Time: 1},
							Created: testStart.Add(time.Duration(i%2) * time.Hour), DS: facts[rest%len(facts)]})
					}
					plan := planValue{Key: wanted, Disable: disable, At: testStart}
					d.resolve(plan)
					count++
					checkState(t, d, plan)
				}
			}
		}
	}
	t.Logf("%d states", count)
}

func checkState(t *testing.T, d DNSSEC, plan planValue) {
	t.Helper()
	what := fmt.Sprintf("%s, wanted %+v", stateText(d), plan)
	if (d.State == DNSSECUnsigned) != (len(d.Keys) == 0) {
		t.Errorf("%s: signed with %d keys", what, len(d.Keys))
	}
	if plan.Disable != (d.State == DNSSECDisabling) && len(d.Keys) > 0 {
		t.Errorf("%s: not what the plan says", what)
	}
	anyPublished := slices.ContainsFunc(d.Keys, func(k DNSSECKey) bool { return k.published() })
	for i, k := range d.Keys {
		if i == 0 != (k.Role == KeyActive || k.Role == KeyIncoming) {
			t.Errorf("%s: key %d is %s", what, i, k.Role)
		}
		if (k.Role == KeySpare) != (i > 0 && k.never()) {
			t.Errorf("%s: key %s is %s", what, k.ID, k.Role)
		}
		if i == 0 && k.removed() && anyPublished {
			t.Errorf("%s: the key of the zone has its DS out, and another one in", what)
		}
	}
	if d.Allows(FinishDNSSEC) {
		for _, item := range steps(t, d, FinishDNSSEC) {
			i := slices.IndexFunc(d.Keys, func(k DNSSECKey) bool { return k.ID == item.Key.ID })
			if !item.Value.IsZero() || i >= 0 && (d.Keys[i].published() || d.Keys[i].never() && d.State != DNSSECActive || i == 0 && !plan.Disable) {
				t.Errorf("%s: finish takes the key %s", what, item.Key.ID)
			}
		}
	}
	for _, action := range d.allowed() {
		if len(steps(t, d, action)) == 0 {
			t.Errorf("%s: %s changes nothing", what, action)
		}
	}
	// The way to each end, always with the step that is asked for.
	for _, end := range []DNSSECState{DNSSECActive, DNSSECUnsigned} {
		for now, n := d, 0; now.State != end || end == DNSSECActive && now.Allows(FinishDNSSEC); n++ {
			if n > 8 {
				t.Errorf("%s: no way to %s, now %s", what, end, stateText(now))
				break
			}
			var action DNSSECAction
			for _, a := range []DNSSECAction{FinishDNSSEC, map[bool]DNSSECAction{true: DisableDNSSEC, false: CancelDNSSEC}[end == DNSSECUnsigned], ConfirmDS, ConfirmDSRemoved, EnableDNSSEC} {
				if now.Allows(a) {
					action = a
					break
				}
			}
			now = taken(t, now, action)
		}
	}
}

func steps(t *testing.T, d DNSSEC, action DNSSECAction) []EditItem {
	t.Helper()
	d.Keys = slices.Clone(d.Keys)
	items, err := d.edit(testZoneKey, DNSSECChange{Action: action, At: testStart.Add(2 * time.Hour), Denial: DenialNSEC,
		NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte{2}, Private: Private("x")}}, "new")
	if err != nil {
		t.Fatalf("%s in %s: %v", action, stateText(d), err)
	}
	return items
}

// taken returns the state after a step, without a store.
func taken(t *testing.T, d DNSSEC, action DNSSECAction) DNSSEC {
	t.Helper()
	next := DNSSEC{Denial: d.Denial, plan: d.plan, denial: d.denial}
	plan := planValue{Disable: d.disable, At: d.Since}
	if len(d.Keys) > 0 {
		plan.Key = d.Keys[0].ID
	}
	keys := map[string]DNSSECKey{}
	for _, k := range d.Keys {
		keys[k.ID] = k
	}
	for _, item := range steps(t, d, action) {
		switch {
		case item.Key.Kind == KindDNSSECKey && item.Value.IsZero():
			delete(keys, item.Key.ID)
		case item.Key.Kind == KindDNSSECKey:
			var v keyValue
			if err := json.Unmarshal(item.Value.Data, &v); err != nil {
				t.Fatal(err)
			}
			keys[item.Key.ID] = DNSSECKey{ID: item.Key.ID, Algorithm: v.Algorithm, PublicKey: v.PublicKey, Created: v.Created, DS: v.DS}
		case item.Key.ID == dnssecPlan && !item.Value.IsZero():
			plan = planValue{}
			if err := json.Unmarshal(item.Value.Data, &plan); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		next.Keys = append(next.Keys, keys[id])
	}
	if next.Denial == "" {
		next.Denial = DenialNSEC3
	}
	next.resolve(plan)
	return next
}

// What a server of another version wrote, and this one cannot read, takes no key away.
func TestDNSSECOfOtherVersion(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone)...)
	s.step(t, EnableDNSSEC)
	id := s.dnssec(t).Keys[0].ID
	key := Key{Kind: KindDNSSECKey, Zone: name(testZone), ID: id}
	plan, denial := key, key
	plan.Kind, plan.ID = KindDNSSEC, dnssecPlan
	denial.Kind, denial.ID = KindDNSSEC, dnssecDenial
	s.commit(t, data(key, `{"ds":{"state":"moved"}}`, ""), data(plan, `{"key":1}`, ""), data(denial, `{"denial":"other"}`, ""),
		data(Key{Kind: KindDNSSEC, Zone: name(testZone), ID: "later"}, `{}`, ""))
	if d := s.dnssec(t); d.State != DNSSECActive || d.Denial != DenialNSEC3 || !d.Keys[0].published() {
		t.Errorf("a DS that this version does not know: %s", stateText(d))
	}
	s.commit(t, data(key, `{"algorithm":"13"}`, ""))
	if d := s.dnssec(t); d.State != DNSSECActive {
		t.Errorf("a key that this version does not read: %s", stateText(d))
	}
	// Nor does a zone deleted, which takes all of it.
	s.commit(t, data(testZoneKey, "", ""))
	if _, err := s.DNSSEC(testZoneKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted zone: %v", err)
	}
	s.commit(t, newZone(testZone)...)
	s.expectState(t, "the zone created again", "unsigned")
	if n := queryInt(t, s.Store, "SELECT count(*) FROM item WHERE kind LIKE 'dnssec%'"); n != 0 {
		t.Errorf("%d items of DNSSEC of the old zone", n)
	}
}

// A key whose private part is on the way stops the confirmations that would lose it, unless whoever asks says
// that it is lost.
func TestDNSSECLostPrivate(t *testing.T) {
	a, b, c := newServer(t), newServer(t), newServer(t)
	a.commit(t, newZone(testZone)...)
	a.step(t, EnableDNSSEC, ConfirmDS, RollDNSSECKey)
	b.pull(t, a)
	b.after(time.Second).step(t, ConfirmDS)
	b.step(t, FinishDNSSEC)
	c.receive(t, b.passed(t, a)[:3]...) // the old key comes without its private part
	c.receive(t, allBatchesOf(t, a)[3]) // and the new one with it
	d := c.dnssec(t)
	if d.Keys[0].PrivateMissing || !d.Keys[1].PrivateMissing {
		t.Fatalf("keys of the case: %+v", d.Keys)
	}
	if _, err := c.tryStep(t, ConfirmDS, nil); !errors.Is(err, ErrPrivateMissing) {
		t.Errorf("confirmed without the private part: %v", err)
	}
	if _, err := c.tryStep(t, ConfirmDS, func(c *DNSSECChange) { c.LostPrivate = true }); err != nil {
		t.Errorf("confirmed, saying that it is lost: %v", err)
	}
	c.expectState(t, "with a private part lost", "rolling wait_ds_ttl nsec3; 1 outgoing removed; 2 incoming published")
	if private, err := c.Private(t.Context(), d.Keys[0].Item(testZoneKey)); err != nil || len(private) == 0 {
		t.Errorf("the other key lost its private part too: %v", err)
	}
	after := c.dnssec(t)
	if after.Keys[0].PrivateMissing || after.Keys[0].PrivateLost || after.Keys[0].DS.Withdrawn {
		t.Errorf("incoming key unexpectedly marked missing/lost/withdrawn: %+v", after.Keys[0])
	}
	if after.Keys[1].PrivateMissing || !after.Keys[1].PrivateLost || !after.Keys[1].DS.Withdrawn {
		t.Errorf("discarded outgoing key flags = {PrivateMissing:%v PrivateLost:%v Withdrawn:%v}, want {false true true}",
			after.Keys[1].PrivateMissing, after.Keys[1].PrivateLost, after.Keys[1].DS.Withdrawn)
	}
	// Verify PrivateLost is preserved through SecureZone (public()) and across restart.
	if sz, err := c.SecureZone(testZoneKey); err != nil || !sz.DNSSEC.Keys[1].PrivateLost || sz.DNSSEC.Keys[0].PrivateLost {
		t.Errorf("SecureZone PrivateLost mismatch: err=%v keys=%+v", err, sz.DNSSEC.Keys)
	}
	dir := c.dir.path
	closeTest(t, c.Store)
	reopened, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTest(t, reopened)
	if got, err := reopened.DNSSEC(testZoneKey); err != nil || !got.Keys[1].PrivateLost || got.Keys[1].PrivateMissing || !got.Keys[1].DS.Withdrawn {
		t.Errorf("after restart: err=%v key=%+v", err, got.Keys)
	}
}

// TestDNSSECPrivateLostSelectiveWithdrawn verifies that LostPrivate marks DSFact.Withdrawn and
// clears the private part ONLY on keys whose private part is missing or already PrivateLost,
// never on intact keys (preserving task 009 invariant 15i for Phase-A spares), and that
// AlgorithmRollover excludes DSRemoved keys with PrivateLost even when DS.Withdrawn is false.
func TestDNSSECPrivateLostSelectiveWithdrawn(t *testing.T) {
	a, b := newServer(t), newServer(t)
	a.commit(t, newZone(testZone)...)
	// Active K1 (alg 13), then canceled spare K2 (alg 15) with intact private, then roll K3 (alg 13).
	a.step(t, EnableDNSSEC, ConfirmDS)
	if _, err := a.tryStep(t, RollDNSSECKey, func(c *DNSSECChange) { c.NewKey.Algorithm = 15 }); err != nil {
		t.Fatalf("roll alg 15: %v", err)
	}
	a.step(t, CancelDNSSEC)
	a.step(t, RollDNSSECKey)
	k1ID := ""
	k2ID := ""
	for _, k := range a.dnssec(t).Keys {
		switch k.Role {
		case KeyOutgoing:
			k1ID = k.ID
		case KeySpare:
			k2ID = k.ID
		}
	}
	if k1ID == "" || k2ID == "" {
		t.Fatalf("expected outgoing K1 and spare K2, got %+v", a.dnssec(t).Keys)
	}

	// Replicate batches to B, omitting ONLY K1's private part (leaving K2 spare and K3 incoming intact).
	for _, batch := range allBatchesOf(t, a) {
		batch.Changes = slices.Clone(batch.Changes)
		for i := range batch.Changes {
			ch := &batch.Changes[i]
			if ch.Key.Kind == KindDNSSECKey && ch.Key.ID == k1ID && len(ch.Private) > 0 {
				ch.Private = nil
				ch.PrivateOmitted = true
			}
		}
		b.receive(t, batch)
	}
	before := b.dnssec(t)
	for _, k := range before.Keys {
		if k.ID == k1ID && (!k.PrivateMissing || k.PrivateLost) {
			t.Fatalf("K1 before ConfirmDS: PrivateMissing=%v PrivateLost=%v, want true/false", k.PrivateMissing, k.PrivateLost)
		}
		if k.ID == k2ID && (k.PrivateMissing || k.PrivateLost) {
			t.Fatalf("K2 before ConfirmDS: PrivateMissing=%v PrivateLost=%v, want false/false", k.PrivateMissing, k.PrivateLost)
		}
	}

	if _, err := b.tryStep(t, ConfirmDS, func(c *DNSSECChange) { c.LostPrivate = true }); err != nil {
		t.Fatalf("ConfirmDS(LostPrivate): %v", err)
	}
	after := b.dnssec(t)
	for _, k := range after.Keys {
		switch k.ID {
		case k1ID:
			if !k.PrivateLost || k.PrivateMissing || !k.DS.Withdrawn {
				t.Errorf("lost K1 after ConfirmDS(LostPrivate) = {PrivateLost:%v PrivateMissing:%v Withdrawn:%v}, want {true false true}",
					k.PrivateLost, k.PrivateMissing, k.DS.Withdrawn)
			}
		case k2ID:
			if k.PrivateLost || k.PrivateMissing || k.DS.Withdrawn || k.DS.FromSpare {
				t.Errorf("intact spare K2 after ConfirmDS(LostPrivate) = {PrivateLost:%v PrivateMissing:%v Withdrawn:%v FromSpare:%v}, want all false",
					k.PrivateLost, k.PrivateMissing, k.DS.Withdrawn, k.DS.FromSpare)
			}
		default:
			if k.PrivateLost || k.PrivateMissing || k.DS.Withdrawn {
				t.Errorf("incoming K3 after ConfirmDS(LostPrivate) = %+v, want intact/not withdrawn", k)
			}
		}
	}

	// AlgorithmRollover must exclude DSRemoved keys with PrivateLost even when Withdrawn is false (legacy on-disk state).
	if (&DNSSEC{
		State: DNSSECRolling,
		Keys: []DNSSECKey{
			{Role: KeyIncoming, Algorithm: 15, DS: DSFact{State: DSPublished}},
			{Role: KeyOutgoing, Algorithm: 13, DS: DSFact{State: DSRemoved, Withdrawn: false}, PrivateLost: true},
		},
	}).AlgorithmRollover() {
		t.Fatal("DSRemoved outgoing key with PrivateLost=true must not report AlgorithmRollover")
	}
	if !(&DNSSEC{
		State: DNSSECRolling,
		Keys: []DNSSECKey{
			{Role: KeyIncoming, Algorithm: 15, DS: DSFact{State: DSPublished}},
			{Role: KeyOutgoing, Algorithm: 13, DS: DSFact{State: DSRemoved, Withdrawn: false}, PrivateMissing: true},
		},
	}).AlgorithmRollover() {
		t.Fatal("DSRemoved outgoing key with PrivateMissing=true (still awaiting sync) must still report AlgorithmRollover")
	}
}

// Criterion of the task: the private part of a key only leaves the database through Store.Private, and
// ZoneToSign.Private while the zone is signed. It is in no result, error, history, preview nor file.
func TestDNSSECPrivateHidden(t *testing.T) {
	const secret = "the-secret-of-the-key"
	s := newServer(t)
	first := s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	numbers := strings.Trim(fmt.Sprintf("%d", []byte(secret)), "[]")
	seen := 0
	hidden := func(what string, values ...any) {
		t.Helper()
		for _, v := range values {
			texts := []string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), fmt.Sprintf("%s", v), fmt.Sprintf("%x", v)}
			if written, err := json.Marshal(v); err == nil {
				texts = append(texts, string(written))
			}
			for _, text := range texts {
				seen++
				for _, form := range []string{secret, fmt.Sprintf("%x", secret), numbers, base64.StdEncoding.EncodeToString([]byte(secret))} {
					if strings.Contains(text, form) {
						t.Errorf("%s: the private part is in a %T: %s", what, v, text)
					}
				}
			}
		}
	}
	signer := func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		hidden("what the signer gets", z)
		private, err := z.Private(z.DNSSEC.Keys[0].ID)
		if err != nil || string(private.Reveal()) != secret {
			t.Errorf("private part for the signer: %v", err)
		}
		return z.Zone, nil
	}
	if _, err := s.SetSigner(t.Context(), signer); err != nil {
		t.Fatal(err)
	}
	with := func(c *DNSSECChange) { c.NewKey.Private = Private(secret); hidden("what is asked for", *c) }
	_, err := s.tryStep(t, EnableDNSSEC, func(c *DNSSECChange) { with(c); c.Base = Version{Time: 1} })
	hidden("a conflict", err)
	_, err = s.tryStep(t, EnableDNSSEC, func(c *DNSSECChange) { with(c); c.NewKey.PublicKey = make([]byte, MaxItemSize) })
	hidden("a refusal", err)
	enabled, err := s.tryStep(t, EnableDNSSEC, with)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(enabled.Changes, func(c Change) bool { return c.Key.Kind == KindDNSSECKey && c.PrivateOmitted }) {
		t.Error("the result does not say that there is a private part")
	}
	confirmed, err := s.tryStep(t, ConfirmDS, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.commit(t, rr(testZone, "www", dns.TypeA, "192.0.2.2"))
	d := s.dnssec(t)
	if d.Keys[0].sealed != nil {
		t.Error("the encrypted private part goes out with the state")
	}
	id := d.Keys[0].ID
	d.Keys[0].ID = "changed by who asked"
	if d = s.dnssec(t); d.Keys[0].ID != id {
		t.Error("who asks for the state can change it")
	}
	history, err := s.History(t.Context(), HistoryQuery{Kinds: []Kind{KindZone, KindRRset, KindDNSSEC, KindDNSSECKey}})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := s.PreviewRestore(t.Context(), Restore{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Scope: RestoreInstant, Batch: first.Version})
	if err != nil || len(preview.NotRestored) == 0 {
		t.Fatal(preview.NotRestored, err)
	}
	done := s.restore(t, Restore{Scope: RestoreInstant, Batch: first.Version})
	hidden("what is read", enabled, confirmed, d, history, preview, done, s.item(t, d.Keys[0].Item(testZoneKey)), s.NotSigned(), s.Warnings())
	if private, err := s.Private(t.Context(), d.Keys[0].Item(testZoneKey)); err != nil || string(private.Reveal()) != secret {
		t.Errorf("its own function: %v", err)
	}
	if files := findBytes(t, s.dir.path, []byte(secret)); len(files) > 0 {
		t.Errorf("the private part is in %v", files)
	}
	t.Logf("%d texts", seen)
}

func TestDNSSECAlgorithmRolloverAndAddWait(t *testing.T) {
	if (&DNSSEC{State: DNSSECActive}).AlgorithmRollover() {
		t.Fatal("active zone must not report AlgorithmRollover")
	}
	if (&DNSSEC{State: DNSSECRolling, Keys: []DNSSECKey{{Role: KeyIncoming, Algorithm: 15}}}).AlgorithmRollover() {
		t.Fatal("single key must not report AlgorithmRollover")
	}
	if (&DNSSEC{
		State: DNSSECRolling,
		Keys: []DNSSECKey{
			{Role: KeyIncoming, Algorithm: 13},
			{Role: KeyOutgoing, Algorithm: 13},
		},
	}).AlgorithmRollover() {
		t.Fatal("same-algorithm rollover must not report AlgorithmRollover")
	}
	if !(&DNSSEC{
		State: DNSSECRolling,
		Keys: []DNSSECKey{
			{Role: KeyIncoming, Algorithm: 15},
			{Role: KeyOutgoing, Algorithm: 13},
		},
	}).AlgorithmRollover() {
		t.Fatal("cross-algorithm rollover must report AlgorithmRollover")
	}

	s := newServer(t)
	w := Wait{Zone: testZoneKey, ID: "ds-shown", Elapsed: time.Second, Total: 5 * time.Second}
	if err := s.AddWait(t.Context(), w); err != nil {
		t.Fatalf("AddWait: %v", err)
	}
	// Second insert with same key must be ignored cleanly.
	if err := s.AddWait(t.Context(), w); err != nil {
		t.Fatalf("AddWait duplicate: %v", err)
	}
	waits, err := s.Waits(t.Context())
	if err != nil {
		t.Fatalf("Waits: %v", err)
	}
	found := false
	for _, got := range waits {
		if got.ID == w.ID && got.Zone == w.Zone && got.Elapsed == w.Elapsed && got.Total == w.Total {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected wait %+v in %+v", w, waits)
	}
}

func TestBatchOriginSeq(t *testing.T) {
	s := newServer(t)
	if orig, seq, ok, err := s.BatchOriginSeq(t.Context(), Version{}); err != nil || ok || orig != 0 || seq != 0 {
		t.Fatalf("zero version = (%v, %d, %v, %v), want (0, 0, false, nil)", orig, seq, ok, err)
	}
	res := s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	orig, seq, ok, err := s.BatchOriginSeq(t.Context(), res.Version)
	if err != nil || !ok || orig != s.ServerID() || seq != 1 {
		t.Fatalf("committed version = (%v, %d, %v, %v), want (%v, 1, true, nil)", orig, seq, ok, err, s.ServerID())
	}
	unknown := Version{Time: res.Version.Time + 1234, Server: s.ServerID()}
	if orig, seq, ok, err := s.BatchOriginSeq(t.Context(), unknown); err != nil || ok || orig != 0 || seq != 0 {
		t.Fatalf("unknown version = (%v, %d, %v, %v), want (0, 0, false, nil)", orig, seq, ok, err)
	}
}

func TestDNSSECPlanVersion(t *testing.T) {
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	if d := s.dnssec(t); !d.PlanVersion().IsZero() {
		t.Fatalf("unsigned PlanVersion = %v, want zero", d.PlanVersion())
	}

	s.step(t, EnableDNSSEC)
	en := s.dnssec(t)
	if en.PlanVersion().IsZero() {
		t.Fatal("after EnableDNSSEC PlanVersion is zero")
	}
	s.step(t, ConfirmDS)
	// ConfirmDS modifies the key item, not dnssec/plan.
	if afterConfirm := s.dnssec(t); afterConfirm.PlanVersion() != en.PlanVersion() {
		t.Fatalf("ConfirmDS changed PlanVersion: got %v, want %v", afterConfirm.PlanVersion(), en.PlanVersion())
	}

	if _, err := s.tryStep(t, RollDNSSECKey, func(c *DNSSECChange) { c.NewKey.Algorithm = 15 }); err != nil {
		t.Fatalf("RollDNSSECKey: %v", err)
	}
	rolled := s.dnssec(t)
	k2Ver := rolled.Keys[0].Version
	if rolled.PlanVersion() != k2Ver || rolled.PlanVersion() == en.PlanVersion() {
		t.Fatalf("after RollDNSSECKey PlanVersion = %v, k2.Version = %v, enable = %v", rolled.PlanVersion(), k2Ver, en.PlanVersion())
	}

	s.step(t, CancelDNSSEC)
	canceled := s.dnssec(t)
	if canceled.State != DNSSECActive || len(canceled.Keys) != 2 || canceled.Keys[1].Role != KeySpare {
		t.Fatalf("unexpected state after CancelDNSSEC: %+v", canceled)
	}
	if canceled.PlanVersion().IsZero() || canceled.PlanVersion() == k2Ver {
		t.Fatalf("after CancelDNSSEC PlanVersion = %v, want distinct non-zero version != k2.Version (%v)", canceled.PlanVersion(), k2Ver)
	}
	// PlanVersion is preserved through SecureZone snapshots as well.
	sz, err := s.SecureZone(testZoneKey)
	if err != nil {
		t.Fatalf("SecureZone: %v", err)
	}
	if sz.DNSSEC.PlanVersion() != canceled.PlanVersion() {
		t.Fatalf("SecureZone PlanVersion = %v, want %v", sz.DNSSEC.PlanVersion(), canceled.PlanVersion())
	}
}

func TestDNSSECImportAndRollImport(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	// Also create a second zone and a named view to verify AllDNSSEC filtering & ordering.
	z2 := ZoneKey(name("alpha.test."))
	s.commit(t, newZone("alpha.test.", rr("alpha.test.", "www", dns.TypeA, "192.0.2.2"))...)
	s.commit(t, EditItem{Key: ZoneViewKey(testZoneKey.Zone, "eu"), Value: Value{Data: []byte(`{"priority":10,"networks":["192.0.2.0/24"]}`)}})

	var signedZones []Key
	var sawKeyTags []uint16
	if _, err := s.SetSigner(ctx, func(_ context.Context, z ZoneToSign) (*dns.Zone, error) {
		signedZones = append(signedZones, z.Key)
		for _, k := range z.DNSSEC.Keys {
			priv, err := z.Private(k.ID)
			if err != nil {
				return nil, err
			}
			parsed, err := dnssec.ParsePrivateKeyWithAlgorithm(k.Algorithm, priv.Reveal())
			clear(priv)
			if err != nil {
				return nil, err
			}
			sawKeyTags = append(sawKeyTags, parsed.Public().Tag())
			parsed.Clear()
		}
		return z.Zone, nil
	}); err != nil {
		t.Fatalf("SetSigner: %v", err)
	}

	// 1. ImportDNSSEC with DSAlreadyPublished=false enters DNSSECAwaitingDS (StepPublishDS).
	k1, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP256SHA256, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer k1.Clear()

	d0, err := s.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	if !d0.Allows(ImportDNSSEC) || d0.Allows(RollImportDNSSEC) {
		t.Fatalf("unsigned Allows(import)=%v Allows(roll_import)=%v, want true/false", d0.Allows(ImportDNSSEC), d0.Allows(RollImportDNSSEC))
	}
	at1 := testStart.Add(time.Minute)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author:      "ana",
		Source:      SourceWeb,
		Zone:        testZoneKey,
		Base:        d0.Version,
		Action:      ImportDNSSEC,
		At:          at1,
		ImportedKey: k1,
	}); err != nil {
		t.Fatalf("ImportDNSSEC(DSAlreadyPublished=false): %v", err)
	}
	d1 := s.dnssec(t)
	if d1.State != DNSSECAwaitingDS || d1.Step != StepPublishDS || d1.Denial != DenialNSEC3 || len(d1.Keys) != 1 {
		t.Fatalf("unexpected state after ImportDNSSEC(false): %+v", d1)
	}
	if d1.Keys[0].Algorithm != dnssec.AlgECDSAP256SHA256 || d1.Keys[0].PrivateMissing || d1.Keys[0].PrivateLost {
		t.Fatalf("unexpected key metadata: %+v", d1.Keys[0])
	}
	if !slices.Contains(sawKeyTags, k1.Public().Tag()) {
		t.Fatalf("signer did not observe imported key tag %d (saw %v)", k1.Public().Tag(), sawKeyTags)
	}
	// Verify DNSSECKeyPrivate returns exact metadata + decrypted key matching k1.
	meta1, priv1, err := s.DNSSECKeyPrivate(ctx, testZoneKey, d1.Keys[0].ID)
	if err != nil {
		t.Fatalf("DNSSECKeyPrivate: %v", err)
	}
	defer clear(priv1)
	if meta1.ID != d1.Keys[0].ID || meta1.Role != KeyActive || meta1.sealed != nil || meta1.PrivateMissing {
		t.Fatalf("unexpected meta1: %+v", meta1)
	}
	parsed1, err := dnssec.ParsePrivateKeyWithAlgorithm(meta1.Algorithm, priv1.Reveal())
	if err != nil {
		t.Fatalf("ParsePrivateKeyWithAlgorithm: %v", err)
	}
	defer parsed1.Clear()
	if parsed1.Public() != k1.Public() {
		t.Fatalf("re-parsed public key mismatch: got %v, want %v", parsed1.Public(), k1.Public())
	}

	// 2. ImportDNSSEC with DSAlreadyPublished=true enters DNSSECActive directly with DenialNSEC.
	k2, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Clear()

	d2Init, err := s.DNSSEC(z2)
	if err != nil {
		t.Fatal(err)
	}
	at2 := testStart.Add(2 * time.Minute)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author:             "ana",
		Source:             SourceAPI,
		Zone:               z2,
		Base:               d2Init.Version,
		Action:             ImportDNSSEC,
		At:                 at2,
		Denial:             DenialNSEC,
		ImportedKey:        k2,
		DSAlreadyPublished: true,
	}); err != nil {
		t.Fatalf("ImportDNSSEC(DSAlreadyPublished=true): %v", err)
	}
	d2, err := s.DNSSEC(z2)
	if err != nil {
		t.Fatal(err)
	}
	if d2.State != DNSSECActive || d2.Step != StepNone || !d2.NotBefore.IsZero() || d2.Denial != DenialNSEC || len(d2.Keys) != 1 {
		t.Fatalf("unexpected state after ImportDNSSEC(true): %+v", d2)
	}
	if d2.Keys[0].DS.State != DSPublished || !d2.Keys[0].DS.At.Equal(at2) || d2.Keys[0].Role != KeyActive {
		t.Fatalf("unexpected DS fact after ImportDNSSEC(true): %+v", d2.Keys[0])
	}
	if !d2.Allows(RollImportDNSSEC) || d2.Allows(ImportDNSSEC) {
		t.Fatalf("active Allows(roll_import)=%v Allows(import)=%v, want true/false", d2.Allows(RollImportDNSSEC), d2.Allows(ImportDNSSEC))
	}

	// Verify AllDNSSEC returns both default-view zones sorted in canonical DNS order (.com before .test), excluding named views.
	all := s.AllDNSSEC()
	if len(all) != 2 || all[0].Zone != testZoneKey || all[1].Zone != z2 {
		t.Fatalf("AllDNSSEC = %+v, want [%s, %s]", all, testZoneKey, z2)
	}
	for _, entry := range all {
		for _, k := range entry.DNSSEC.Keys {
			if k.sealed != nil {
				t.Fatalf("AllDNSSEC leaked sealed bytes on %s key %s", entry.Zone, k.ID)
			}
		}
	}

	// Verify P2P sync (D-0034) and snapshot sync propagate DSAlreadyPublished=true cleanly.
	peer := newServer(t)
	peer.pull(t, s)
	pd2, err := peer.DNSSEC(z2)
	if err != nil {
		t.Fatal(err)
	}
	if pd2.State != DNSSECActive || pd2.Denial != DenialNSEC || len(pd2.Keys) != 1 || pd2.Keys[0].DS.State != DSPublished {
		t.Fatalf("peer state after P2P sync mismatch: %+v", pd2)
	}
	_, ppriv2, err := peer.DNSSECKeyPrivate(ctx, z2, pd2.Keys[0].ID)
	if err != nil {
		t.Fatalf("peer DNSSECKeyPrivate: %v", err)
	}
	defer clear(ppriv2)
	k2Sec := k2.Secret()
	defer clear(k2Sec)
	if string(ppriv2.Reveal()) != string(k2Sec) {
		t.Fatal("peer decrypted imported key mismatch")
	}

	// 3. RollImportDNSSEC: key_tag collision against active key returns ErrKeyTagCollision.
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author:      "ana",
		Source:      SourceAPI,
		Zone:        z2,
		Base:        d2.Version,
		Action:      RollImportDNSSEC,
		ImportedKey: k2, // exact same key -> guaranteed key_tag collision
	}); !errors.Is(err, ErrKeyTagCollision) {
		t.Fatalf("RollImportDNSSEC colliding active key = %v, want ErrKeyTagCollision", err)
	}

	// 4. RollImportDNSSEC with a fresh ECDSA P-384 key triggers algorithm rollover.
	k3, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgECDSAP384SHA384, 0, k2.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer k3.Clear()
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author:      "ana",
		Source:      SourceAPI,
		Zone:        z2,
		Base:        d2.Version,
		Action:      RollImportDNSSEC,
		ImportedKey: k3,
	}); err != nil {
		t.Fatalf("RollImportDNSSEC: %v", err)
	}
	d2Roll, err := s.DNSSEC(z2)
	if err != nil {
		t.Fatal(err)
	}
	if d2Roll.State != DNSSECRolling || d2Roll.Step != StepReplaceDS || len(d2Roll.Keys) != 2 || !d2Roll.AlgorithmRollover() {
		t.Fatalf("unexpected state after RollImportDNSSEC: %+v", d2Roll)
	}
	if d2Roll.Keys[0].Role != KeyIncoming || d2Roll.Keys[1].Role != KeyOutgoing {
		t.Fatalf("unexpected key roles after RollImportDNSSEC: %+v", d2Roll.Keys)
	}

	// Cancel rollover so k3 becomes KeySpare, then verify RollImportDNSSEC rejects key_tag collision with KeySpare too!
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana",
		Source: SourceAPI,
		Zone:   z2,
		Base:   d2Roll.Version,
		Action: CancelDNSSEC,
	}); err != nil {
		t.Fatalf("CancelDNSSEC: %v", err)
	}
	d2Spare, err := s.DNSSEC(z2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author:      "ana",
		Source:      SourceAPI,
		Zone:        z2,
		Base:        d2Spare.Version,
		Action:      RollImportDNSSEC,
		ImportedKey: k3, // collides with KeySpare k3
	}); !errors.Is(err, ErrKeyTagCollision) {
		t.Fatalf("RollImportDNSSEC colliding spare key = %v, want ErrKeyTagCollision", err)
	}

	// Also verify Ed448 and RSA-2048 active D-0059 algorithms work on ImportDNSSEC.
	for _, tc := range []struct {
		zone string
		alg  uint8
		bits int
	}{
		{"ed448.test.", dnssec.AlgED448, 0},
		{"rsa2048.test.", dnssec.AlgRSASHA256, 2048},
	} {
		zk := ZoneKey(name(tc.zone))
		s.commit(t, newZone(tc.zone, rr(tc.zone, "www", dns.TypeA, "192.0.2.9"))...)
		k, err := dnssec.GenerateKeyWithAlgorithm(tc.alg, tc.bits)
		if err != nil {
			t.Fatalf("GenerateKey(%d): %v", tc.alg, err)
		}
		dInit, _ := s.DNSSEC(zk)
		if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
			Author:             "ana",
			Source:             SourceWeb,
			Zone:               zk,
			Base:               dInit.Version,
			Action:             ImportDNSSEC,
			ImportedKey:        k,
			DSAlreadyPublished: true,
		}); err != nil {
			k.Clear()
			t.Fatalf("ImportDNSSEC(alg=%d): %v", tc.alg, err)
		}
		k.Clear()
		dGot, _ := s.DNSSEC(zk)
		if dGot.State != DNSSECActive || len(dGot.Keys) != 1 || dGot.Keys[0].Algorithm != tc.alg {
			t.Fatalf("alg=%d state=%+v", tc.alg, dGot)
		}
	}
}

func TestDNSSECImportValidationAndErrors(t *testing.T) {
	ctx := t.Context()
	s := newServer(t)
	s.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)

	kValid, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer kValid.Clear()

	// Cleared ECDSA and Ed25519 keys must be rejected without panicking.
	kClearedEC, err := dnssec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	kClearedEC.Clear()
	kClearedEd, err := dnssec.GenerateKeyWithAlgorithm(dnssec.AlgED25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	kClearedEd.Clear()

	d0, _ := s.DNSSEC(testZoneKey)
	for what, change := range map[string]struct {
		c    DNSSECChange
		want error
	}{
		"nil ImportedKey":      {DNSSECChange{Action: ImportDNSSEC}, ErrDNSSECAction},
		"zero PrivateKey":      {DNSSECChange{Action: ImportDNSSEC, ImportedKey: &dnssec.PrivateKey{}}, ErrDNSSECAction},
		"cleared ECDSA key":    {DNSSECChange{Action: ImportDNSSEC, ImportedKey: kClearedEC}, ErrDNSSECAction},
		"cleared Ed25519 key":  {DNSSECChange{Action: ImportDNSSEC, ImportedKey: kClearedEd}, ErrDNSSECAction},
		"invalid denial":       {DNSSECChange{Action: ImportDNSSEC, ImportedKey: kValid, Denial: "bogus"}, ErrDNSSECAction},
		"roll_import unsigned": {DNSSECChange{Action: RollImportDNSSEC, ImportedKey: kValid}, ErrDNSSECState},
	} {
		c := change.c
		c.Author, c.Source, c.Zone, c.Base = "ana", SourceWeb, testZoneKey, d0.Version
		if _, err := s.ChangeDNSSEC(ctx, c); !errors.Is(err, change.want) {
			t.Errorf("%s: got %v, want %v", what, err, change.want)
		}
	}

	// Secondary zone refuses ImportDNSSEC and RollImportDNSSEC.
	secKey := ZoneKey(name("sec.test."))
	s.commit(t, EditItem{Key: secKey, Value: Value{Data: []byte(`{"kind":"secondary","primaries":["192.0.2.53"]}`)}})
	dSec, _ := s.DNSSEC(secKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: secKey, Base: dSec.Version,
		Action: ImportDNSSEC, ImportedKey: kValid,
	}); !errors.Is(err, ErrDNSSECState) {
		t.Errorf("secondary ImportDNSSEC = %v, want ErrDNSSECState", err)
	}

	// Auto-PTR zone allows ImportDNSSEC under D-0072 (on-the-fly DNSSEC + RFC 4470 NSEC).
	ptrZone := "2.0.192.in-addr.arpa."
	ptrKey := ZoneKey(name(ptrZone))
	ptrItems := newZone(ptrZone)
	ptrItems[0].Value = Value{Data: []byte(`{"auto_ptr":{"enabled":true,"suffix":"example.test","prefix":"host-"}}`)}
	s.commit(t, ptrItems...)
	dPTR, _ := s.DNSSEC(ptrKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: ptrKey, Base: dPTR.Version,
		Action: ImportDNSSEC, ImportedKey: kValid,
	}); err != nil {
		t.Errorf("auto-PTR ImportDNSSEC = %v, want nil (D-0072)", err)
	}
	if s.ServedSnapshot().AutoPTR(name(ptrZone)) == nil {
		t.Errorf("AutoPTR should remain active after ImportDNSSEC (D-0072)")
	}

	// MaxDNSSECKeys limit enforced on RollImportDNSSEC.
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: d0.Version,
		Action: ImportDNSSEC, ImportedKey: kValid, DSAlreadyPublished: true,
	}); err != nil {
		t.Fatal(err)
	}
	// ImportDNSSEC on already active zone fails with ErrDNSSECState.
	dAct, _ := s.DNSSEC(testZoneKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: dAct.Version,
		Action: ImportDNSSEC, ImportedKey: kValid,
	}); !errors.Is(err, ErrDNSSECState) {
		t.Errorf("ImportDNSSEC on active zone = %v, want ErrDNSSECState", err)
	}
	// RollImportDNSSEC with DSAlreadyPublished=true must fail with ErrDNSSECAction (leaving zone untouched).
	kRollBad, err := dnssec.GenerateKey(kValid.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer kRollBad.Clear()
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: dAct.Version,
		Action: RollImportDNSSEC, ImportedKey: kRollBad, DSAlreadyPublished: true,
	}); !errors.Is(err, ErrDNSSECAction) {
		t.Errorf("RollImportDNSSEC(DSAlreadyPublished=true) = %v, want ErrDNSSECAction", err)
	}
	if gotAct, _ := s.DNSSEC(testZoneKey); gotAct.Version != dAct.Version || len(gotAct.Keys) != 1 {
		t.Errorf("zone mutated after RollImportDNSSEC(DSAlreadyPublished=true): %+v", gotAct)
	}
	others := []dnssec.PublicKey{kValid.Public()}
	for range MaxDNSSECKeys - 1 {
		kNext, err := dnssec.GenerateKey(others...)
		if err != nil {
			t.Fatal(err)
		}
		others = append(others, kNext.Public())
		cur, _ := s.DNSSEC(testZoneKey)
		if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
			Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: cur.Version,
			Action: RollImportDNSSEC, ImportedKey: kNext,
		}); err != nil {
			kNext.Clear()
			t.Fatalf("RollImportDNSSEC: %v", err)
		}
		kNext.Clear()
		s.step(t, CancelDNSSEC)
	}
	kExtra, err := dnssec.GenerateKey(others...)
	if err != nil {
		t.Fatal(err)
	}
	defer kExtra.Clear()
	cur, _ := s.DNSSEC(testZoneKey)
	if _, err := s.ChangeDNSSEC(ctx, DNSSECChange{
		Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: cur.Version,
		Action: RollImportDNSSEC, ImportedKey: kExtra,
	}); !errors.Is(err, ErrTooManyKeys) {
		t.Errorf("11th key RollImportDNSSEC = %v, want ErrTooManyKeys", err)
	}

	// Verify dnskeyTag fallback for unknown future algorithms (D-0034) and invalid bytes.
	if _, ok := dnskeyTag([]byte("public 1 2")); ok {
		t.Error("dnskeyTag unexpectedly accepted synthetic public string")
	}
	futureDNSKEY := []byte{0x01, 0x01, 0x03, 99, 0xaa, 0xbb, 0xcc, 0xdd}
	if tag, ok := dnskeyTag(futureDNSKEY); !ok || tag == 0 {
		t.Errorf("dnskeyTag(future alg 99) = (%d, %v), want valid tag", tag, ok)
	}
}

func TestDNSSECKeyPrivateMissingAndLost(t *testing.T) {
	ctx := t.Context()
	a, b, c := newServer(t), newServer(t), newServer(t)
	a.commit(t, newZone(testZone, rr(testZone, "www", dns.TypeA, "192.0.2.1"))...)
	a.step(t, EnableDNSSEC, ConfirmDS)
	// Roll and confirm on b so a's first key loses its private part when forwarded through b to c.
	b.pull(t, a)
	b.step(t, RollDNSSECKey)
	bBatches := b.passed(t, a)
	// Send zone creation from a, then enable batch WITHOUT private part (simulated via PrivateOmitted).
	aBatches := allBatchesOf(t, a)
	// Batch 0 creates zone; batch 1 enables DNSSEC (has KindDNSSECKey with private); batch 2 confirms DS.
	b1 := aBatches[1]
	b1.Changes = slices.Clone(b1.Changes)
	for i := range b1.Changes {
		if b1.Changes[i].Key.Kind == KindDNSSECKey {
			b1.Changes[i].Private = nil
			b1.Changes[i].PrivateOmitted = true
		}
	}
	_ = bBatches
	c.receive(t, aBatches[0], b1)

	dMissing, err := c.DNSSEC(testZoneKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(dMissing.Keys) != 1 || !dMissing.Keys[0].PrivateMissing {
		t.Fatalf("expected PrivateMissing=true on c, got %+v", dMissing.Keys)
	}
	// AllDNSSEC also reports PrivateMissing=true.
	allC := c.AllDNSSEC()
	if len(allC) != 1 || !allC[0].DNSSEC.Keys[0].PrivateMissing {
		t.Fatalf("AllDNSSEC on c did not report PrivateMissing: %+v", allC)
	}
	// DNSSECKeyPrivate returns ErrPrivateMissing with meta.PrivateMissing=true.
	metaMiss, privMiss, err := c.DNSSECKeyPrivate(ctx, testZoneKey, dMissing.Keys[0].ID)
	if !errors.Is(err, ErrPrivateMissing) || privMiss != nil || !metaMiss.PrivateMissing {
		t.Fatalf("DNSSECKeyPrivate(missing) = (%+v, %v, %v), want ErrPrivateMissing", metaMiss, privMiss, err)
	}

	// Recover via LostPrivate=true -> PrivateLost=true, PrivateMissing=false, DNSSECKeyPrivate still returns ErrPrivateMissing.
	if _, err := c.tryStep(t, ConfirmDS, func(ch *DNSSECChange) { ch.LostPrivate = true }); err != nil {
		t.Fatalf("ConfirmDS(LostPrivate): %v", err)
	}
	metaLost, privLost, err := c.DNSSECKeyPrivate(ctx, testZoneKey, dMissing.Keys[0].ID)
	if !errors.Is(err, ErrPrivateMissing) || privLost != nil || !metaLost.PrivateLost || metaLost.PrivateMissing {
		t.Fatalf("DNSSECKeyPrivate(lost) = (%+v, %v, %v), want ErrPrivateMissing + PrivateLost", metaLost, privLost, err)
	}

	// Validation & NotFound errors on DNSSECKeyPrivate.
	if _, _, err := c.DNSSECKeyPrivate(ctx, Key{Kind: KindServer, ID: "x"}, "k1"); !errors.Is(err, ErrKind) {
		t.Errorf("wrong kind = %v, want ErrKind", err)
	}
	if _, _, err := c.DNSSECKeyPrivate(ctx, ZoneViewKey(testZoneKey.Zone, "eu"), "k1"); !errors.Is(err, ErrViewForbiddenType) {
		t.Errorf("named view = %v, want ErrViewForbiddenType", err)
	}
	if _, _, err := c.DNSSECKeyPrivate(ctx, testZoneKey, "bad/id"); !errors.Is(err, ErrText) {
		t.Errorf("bad keyID = %v, want ErrText", err)
	}
	if _, _, err := c.DNSSECKeyPrivate(ctx, ZoneKey(name("missing.test.")), "k1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown zone = %v, want ErrNotFound", err)
	}
	if _, _, err := c.DNSSECKeyPrivate(ctx, testZoneKey, "no-such-key"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown keyID = %v, want ErrNotFound", err)
	}
	// Corrupted sealed key bytes in DB return ErrSecretDamaged.
	aKeyID := a.dnssec(t).Keys[0].ID
	mustExec(t, a.Store, "UPDATE item SET private = x'010203' WHERE kind = 'dnssec-key' AND id = ?", aKeyID)
	if _, _, err := a.DNSSECKeyPrivate(ctx, testZoneKey, aKeyID); !errors.Is(err, ErrSecretDamaged) {
		t.Errorf("damaged private bytes = %v, want ErrSecretDamaged", err)
	}
}
