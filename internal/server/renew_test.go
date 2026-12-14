package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// renewAll renews what cannot wait, and some of the rest.
func (s *Signer) renewAll() {
	for s.renew(context.Background()) { //nolint:revive // all the work is in renew
	}
}

// least returns for how long every signature in the answers is good.
func (s *signing) least() time.Duration {
	left := dnssec.Validity
	for _, z := range s.SecureZones() {
		left = min(left, signedZone(z.Served).TimeLeft(s.clock.now()))
	}
	return left
}

// TestSixtyDays has a server alone for 60 days: its answers are always good, and it never signs a lot at a time.
func TestSixtyDays(t *testing.T) {
	const tick, day = 15 * time.Minute, 24 * time.Hour
	s := newSigning(t)
	s.zone("large.test", 900)
	names := []string{"large.test"}
	for i := range 12 {
		names = append(names, fmt.Sprintf("small%d.test", i))
		s.zone(names[i+1], 1+i)
	}
	for _, zone := range names {
		s.step(zone, store.EnableDNSSEC)
		s.step(zone, store.ConfirmDS)
	}
	s.start(s.tuning())
	total := s.made.Load()
	var made []uint64 // until each tick
	for at := time.Duration(0); at < 60*day; at += tick {
		s.pass(tick)
		s.renewAll()
		if left := s.least(); left < 4*day {
			t.Fatalf("%s left after %s", left, at)
		}
		made = append(made, s.made.Load())
		if at%day == 0 {
			// With some edits, which make signatures of other times.
			s.set("large.test", fmt.Sprintf("e%d", at/day), dns.TypeA, "192.0.2.5")
			for i, zone := range names {
				if got := s.ask("n0."+zone, i+1); got != "positive" {
					t.Fatalf("%s after %s: %s", zone, at, got)
				}
				if got := s.ask("none."+zone, i+1); got != "no name" {
					t.Fatalf("%s after %s: %s", zone, at, got)
				}
			}
		}
	}
	// Everything was signed some 8 times, and never more than its part in a day.
	if n := made[len(made)-1] - total; n < 7*total || n > 10*total {
		t.Errorf("%d signatures made in 60 days, of %d", n, total)
	}
	for _, window := range []struct {
		d     time.Duration
		limit uint64
	}{{tick, 2*renewLeast + 20}, {day, total/2 + 2*renewLeast}} {
		ticks := int(window.d / tick)
		for i := ticks; i < len(made); i++ {
			if n := made[i] - made[i-ticks]; n > window.limit {
				t.Fatalf("%d signatures of %d in %s", n, total, window.d)
			}
		}
	}
	if len(s.log.lines) > 0 {
		t.Errorf("log: %s", s.log.lines)
	}
}

// TestClockJumps has the clock of the system put right, or wrong, while the server runs, and the server stopped or
// suspended for long.
func TestClockJumps(t *testing.T) {
	const day = 24 * time.Hour
	s := newSigning(t)
	s.zone("example", 50)
	s.zone("other.test", 50)
	s.start(s.tuning())
	s.step("example", store.EnableDNSSEC)
	s.step("other.test", store.EnableDNSSEC)
	s.pass(0)
	for _, jump := range []time.Duration{20 * day, -20 * day, -2 * time.Hour, 11 * day, 3650 * day, -3650 * day} {
		s.clock.add(jump)
		if left := s.least(); left >= renewNow {
			t.Fatalf("the jump of %s changes nothing: %s", jump, left)
		}
		before := s.made.Load()
		s.pass(0)
		s.renewAll()
		if left := s.least(); left < 13*day {
			t.Errorf("a clock that jumped %s: %s left, %d made", jump, left, s.made.Load()-before)
		}
		s.want(jump.String(), s.ask("n0.example", 1), "positive")
	}
	s.restart(s.tuning())
	if left := s.least(); left != dnssec.Validity {
		t.Errorf("after a start: %s", left)
	}

	// The renewal of many zones that end at once leaves the processor for the rest.
	tun := s.tuning()
	var paused atomic.Uint32
	tun.sleep = func(time.Duration, <-chan struct{}) bool { paused.Add(1); return true }
	tun.inline = 60 // 30 at a time
	s.restart(tun)
	s.clock.add(12 * day)
	made := s.made.Load()
	s.renewAll()
	if n := s.made.Load() - made; n < 200 || uint64(paused.Load()) < n/30 {
		t.Errorf("%d signatures made with %d pauses", n, paused.Load())
	}
}

// TestRenewUnfinished has zones that cannot be signed as they are in the store: what is in the answers is renewed.
func TestRenewUnfinished(t *testing.T) {
	const day = 24 * time.Hour
	s := newSigning(t)
	s.zone("example", 100)
	s.zone("edited.test", 100)
	s.zone("other.test", 3)
	s.step("example", store.EnableDNSSEC)
	s.step("edited.test", store.EnableDNSSEC)
	s.step("other.test", store.EnableDNSSEC)
	tun := s.tuning()
	tun.inline = 100
	// What is signed apart stops at its first pause, and never goes on.
	var apart, stopped atomic.Bool
	tun.sleep = func(_ time.Duration, stop <-chan struct{}) bool {
		if apart.Load() {
			stopped.Store(true)
			<-stop
			return false
		}
		return true
	}
	s.start(tun)
	apart.Store(true)
	// One needs the signatures of a new key, and the other one of many new records.
	s.step("example", store.ConfirmDS)
	s.step("example", store.RollDNSSECKey)
	s.sets("edited.test", addresses("m", 100, "192.0.2.1"), dns.TypeA)
	if n := len(s.NotSigned()); n != 2 {
		t.Fatalf("not signed: %v", s.NotSigned())
	}
	eventually(t, "the zones wait", stopped.Load)
	apart.Store(false)
	for i := range 20 {
		s.pass(day)
		s.renewAll()
		if left := s.least(); left < 4*day {
			t.Fatalf("%s left after %d days", left, i+1)
		}
	}
	s.want("with the key of before", s.ask("n0.example", 1), "positive")
	s.want("with the records of before", s.ask("n0.edited.test", 2), "positive")
	s.want("with the records of before", s.ask("m0.edited.test", 2), "no name")
	if n := len(s.NotSigned()); n != 2 {
		t.Fatalf("not signed: %v", s.NotSigned())
	}

	// One that cannot be renewed at all leaves the others their turn.
	z := s.SecureZones()
	f := &fakeStore{zones: s.Zones(), secure: z, resign: func() error { return errors.New("broken") }}
	l := &logs{}
	broken := newSigner(SignerOptions{Store: f, Logger: l}, tun)
	s.clock.add(12 * day)
	broken.renewAll()
	if len(broken.retry) != len(z) || len(l.lines) != len(z) {
		t.Errorf("%d zones tried, log %s", len(broken.retry), l.lines)
	}
	broken.renewAll()
	s.ran.Add(int64(time.Minute))
	broken.renewAll()
	if len(l.lines) != len(z) {
		t.Errorf("told again: %s", l.lines)
	}
}
