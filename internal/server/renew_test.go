package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/dnssec/validate"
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

// TestAudit016RenewalTimeoutDefersToApartWithoutSignOver proves that:
//  1. A pure DNSSEC renewal exceeding tuning.wait in signNow returns immediately keeping z.Signed
//     serving and deferring partial progress to s.apart without falling back to unbounded signOver
//     or duplicating signature work while holding the store writer lock.
//  2. Concurrent store commits are NOT blocked behind the deferred renewal, and advance() completes
//     the partial signing in background.
//  3. signOver itself enforces tuning.wait even when renewing an unfinished/apart zone.
func TestAudit016RenewalTimeoutDefersToApartWithoutSignOver(t *testing.T) {
	const day = 24 * time.Hour

	t.Run("PureRenewalDefersToApartWithoutDuplicateSignOver", func(t *testing.T) {
		s := newSigning(t)
		s.zone("slow.test", 120)
		s.step("slow.test", store.EnableDNSSEC)
		s.step("slow.test", store.ConfirmDS)
		slowKey := store.ZoneKey(name(t, "slow.test"))

		tun := s.tuning()
		tun.wait = 2 * time.Second
		tun.slice = 5
		tun.inline = 500

		// During the synchronous Resign call, simulate slow signing: each slice advances clock by 1s,
		// so signNow exceeds tun.wait (2s) after 2 slices (10 sigs) instead of signing all ~120 sigs.
		// Once s.apart holds slowKey, block background advance() deterministically on advanceGate
		// BEFORE checking slowSign so background slices never race the synchronous measurements.
		var slowSign atomic.Bool
		var blockAdvance atomic.Bool
		var advanceBlocked atomic.Bool
		advanceGate := make(chan struct{})
		tun.sleep = func(_ time.Duration, stop <-chan struct{}) bool {
			if blockAdvance.Load() && s.isRenewingApart(slowKey) {
				advanceBlocked.Store(true)
				select {
				case <-advanceGate:
				case <-stop:
					return false
				}
			}
			if slowSign.Load() {
				s.clock.add(time.Second)
				return true
			}
			select {
			case <-stop:
				return false
			default:
				return true
			}
		}
		s.start(tun)

		// Advance clock so all signatures need renewal (non-urgent first to check nextRenewal/retry).
		s.clock.add(8 * day)
		s.ran.Add(int64(8 * day))

		madeBefore := s.made.Load()
		blockAdvance.Store(true)
		slowSign.Store(true)
		startWall := s.clock.now()
		_ = s.renew(t.Context())
		elapsedSim := s.clock.now().Sub(startWall)
		slowSign.Store(false)

		// Must NOT exceed tun.wait by calling unbounded signOver!
		if elapsedSim > tun.wait+time.Second {
			t.Fatalf("renew() held store writer for %v (wait=%v): fell back into unbounded signOver!", elapsedSim, tun.wait)
		}
		madeSync := s.made.Load() - madeBefore
		// Only ~2 slices (10-15 sigs) should have been made synchronously — NOT all ~120+ duplicated!
		if madeSync > 40 {
			t.Fatalf("renew() made %d signatures synchronously (expected <=40, deferred to apart without signOver)", madeSync)
		}
		// Deferred renewal must NOT mark s.retry[slowKey] as a failure, and MUST advance s.nextRenewal!
		if _, hasRetry := s.retry[slowKey]; hasRetry {
			t.Fatalf("deferred pure renewal erroneously set s.retry[%s]", slowKey)
		}
		if s.nextRenewal <= time.Duration(s.ran.Load()) {
			t.Fatalf("deferred pure renewal did not advance s.nextRenewal (%v <= %v)", s.nextRenewal, time.Duration(s.ran.Load()))
		}
		// Zone must still serve valid signatures while deferred to s.apart.
		s.want("serving previous signed zone while apart", s.ask("n0.slow.test", 1), "positive")

		// Wait for background advance() to park on advanceGate before measuring the second renew()
		// call so a concurrent advance slice cannot race s.made.Load().
		eventually(t, "advance blocked", advanceBlocked.Load)
		// Another urgent renew() call while the pure renewal is still in s.apart must NOT re-enter signOver!
		s.clock.add(3 * day)
		s.ran.Add(int64(3 * day))
		madeWhileApart := s.made.Load()
		_ = s.renew(t.Context())
		if got := s.made.Load() - madeWhileApart; got != 0 {
			t.Fatalf("second renew() while pure renewal is in s.apart made %d signatures (want 0)", got)
		}

		// Concurrent store Commit must succeed without being blocked while renewal is paused in s.apart,
		// and releasing advance() completes the partial signing in background without duplicating work.
		s.set("slow.test", "added", dns.TypeA, "192.0.2.99")
		blockAdvance.Store(false)
		close(advanceGate)
		s.signedSoon()
		totalMade := s.made.Load() - madeBefore
		if totalMade > 450 {
			t.Fatalf("total signatures made across renew+advance+edit = %d, expected <= 450 (no duplication)", totalMade)
		}
		// Signatures created during the 8d renewal expire at 8d+14d=22d, so at t=11d they have ~11d left
		// (vs 3d if unrenewed).
		if left := s.least(); left < 10*day {
			t.Fatalf("after background advance() finished renewal, least signature lifetime = %v, want >= 10d", left)
		}
		s.want("renewed and edited", s.ask("added.slow.test", 1), "positive")
	})

	t.Run("SignOverRespectsTuningWaitBudget", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			roll bool // true: !sameTargetConfig (key rollover in apart, exercising both signOver calls in signAsBefore)
		}{
			{"LargeEditInApart", false},
			{"KeyRolloverInApart", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := newSigning(t)
				s.zone("unfinished.test", 80)
				s.step("unfinished.test", store.EnableDNSSEC)
				s.step("unfinished.test", store.ConfirmDS)

				tun := s.tuning()
				tun.wait = 2 * time.Second
				tun.slice = 5
				tun.inline = 80

				var blockApart, slowSignOver atomic.Bool
				var apartBlocked atomic.Bool
				tun.sleep = func(_ time.Duration, stop <-chan struct{}) bool {
					if blockApart.Load() {
						apartBlocked.Store(true)
						<-stop
						return false
					}
					if slowSignOver.Load() {
						s.clock.add(time.Second)
					}
					select {
					case <-stop:
						return false
					default:
						return true
					}
				}
				s.start(tun)

				// Put unfinished.test into s.apart so renewals go through signAsBefore -> signOver.
				blockApart.Store(true)
				if tc.roll {
					s.step("unfinished.test", store.RollDNSSECKey)
				} else {
					s.sets("unfinished.test", addresses("m", 80, "192.0.2.2"), dns.TypeA)
				}
				eventually(t, "apart blocked", apartBlocked.Load)
				blockApart.Store(false)

				// Age signatures so renewal triggers signOver (twice if !sameTargetConfig), slowing each slice by 1s (wait=2s):
				// total synchronous sign time MUST stay within a single tun.wait budget!
				s.clock.add(11 * day)
				s.ran.Add(int64(11 * day))
				slowSignOver.Store(true)
				startSim := s.clock.now()
				_ = s.renew(t.Context())
				elapsedSim := s.clock.now().Sub(startSim)
				slowSignOver.Store(false)

				if elapsedSim < tun.wait || elapsedSim > tun.wait+time.Second {
					t.Fatalf("%s: signOver ran for %v, want within [%v, %v]", tc.name, elapsedSim, tun.wait, tun.wait+time.Second)
				}
			})
		}
	})
}

// TestAudit037SignOverIncrementalRenewalNoStarvation proves that when DNSSEC renewals fall back to
// signOver (because want fails with ErrNoMemory / ErrPrivateMissing or a non-renewal operation is in
// s.apart) and a single renewal batch (r.limit = 400 normal or 2500 urgent) exceeds tuning.wait:
//  1. Every signOver call stays bounded by tuning.wait (+ at most one slice, preserving task 016).
//  2. Every cycle commits real partial progress (work > 0 via FinishAt, leaving s.retry clear and all
//     remaining signatures valid).
//  3. Over many simulated days (and during urgent catch-up after an 11-day clock jump), 100% of the
//     zone's signatures are renewed across cycles without ever starving or expiring (BOGUS).
func TestAudit037SignOverIncrementalRenewalNoStarvation(t *testing.T) {
	const (
		day       = 24 * time.Hour
		perSig    = 20 * time.Millisecond // ~RSA-4096 signing cost: 16 sigs = 320ms, 400 sigs*2 = 16s > 5s
		zoneHosts = 260                   // ~528 signatures (> renewLeast = 400)
	)

	type slowHarness struct {
		simSlow      *atomic.Bool
		blockApart   *atomic.Bool
		apartBlocked *atomic.Bool
		resetMade    func()
		lastSleepArg func() time.Duration
	}

	setupSlow := func(s *signing, apartKey store.Key) (signerTuning, slowHarness) {
		tun := s.tuning()
		// Keep default production tuning: wait=5s, slice=16, inline=5000 (r.limit=400 normal / 2500 urgent).
		var (
			simMu        sync.Mutex
			simSlow      atomic.Bool
			blockApart   atomic.Bool
			apartBlocked atomic.Bool
			lastMade     uint64
			lastSleep    atomic.Int64
		)
		syncMade := func() {
			if !simSlow.Load() || s.Signer == nil {
				return
			}
			simMu.Lock()
			defer simMu.Unlock()
			cur := s.made.Load()
			if cur > lastMade {
				delta := time.Duration(cur-lastMade) * perSig //nolint:gosec // G115: test makes only a few thousand signatures
				lastMade = cur
				s.clock.add(delta)
				s.ran.Add(int64(delta))
			}
		}
		tun.now = func() time.Time {
			syncMade()
			return s.clock.now()
		}
		tun.running = func() time.Duration {
			syncMade()
			return time.Duration(s.ran.Load())
		}
		tun.sleep = func(d time.Duration, stop <-chan struct{}) bool {
			if blockApart.Load() && s.Signer != nil && stop != s.t.Context().Done() {
				s.mu.Lock()
				hasApart := s.apart[apartKey] != nil
				s.mu.Unlock()
				if hasApart {
					apartBlocked.Store(true)
					<-stop
					return false
				}
			}
			if simSlow.Load() {
				syncMade()
				lastSleep.Store(int64(d))
				if d > 0 {
					s.clock.add(d)
					s.ran.Add(int64(d))
				}
			}
			select {
			case <-stop:
				return false
			default:
				return true
			}
		}
		return tun, slowHarness{
			simSlow:      &simSlow,
			blockApart:   &blockApart,
			apartBlocked: &apartBlocked,
			resetMade: func() {
				simMu.Lock()
				if s.Signer != nil {
					lastMade = s.made.Load()
				}
				simMu.Unlock()
			},
			lastSleepArg: func() time.Duration { return time.Duration(lastSleep.Load()) },
		}
	}

	// verifyProgress runs 20 simulated days of non-urgent renewals followed by an 11-day urgent
	// jump, asserting bounded signOver duration, partial progress on every active cycle, no
	// failure retry backoff, valid DNSSEC answers, and 100% renewal without expiration.
	verifyProgress := func(t *testing.T, s *signing, tun signerTuning, h slowHarness, zone string, keyNum int) {
		t.Helper()
		zoneKey := store.ZoneKey(name(t, zone))
		sliceCost := time.Duration(tun.slice) * perSig
		maxWait := tun.wait + sliceCost

		h.resetMade()
		h.simSlow.Store(true)
		defer h.simSlow.Store(false)

		// Phase 1: 20 days of normal renewals (r.limit = 400, full batch ~16s >> tun.wait = 5s).
		const step = 2 * time.Hour
		activeCycles := 0
		for elapsed := time.Duration(0); elapsed < 20*day; elapsed += step {
			s.clock.add(step)
			s.ran.Add(int64(step))

			madeBefore := s.made.Load()
			startRun := tun.running()
			urgentAgain := s.renew(t.Context())
			dur := tun.running() - startRun
			madeDelta := s.made.Load() - madeBefore

			if madeDelta > 0 {
				activeCycles++
				if urgentAgain {
					// Urgent renew() sleeps took once after releasing the writer; lastSleepArg is took.
					if took := h.lastSleepArg(); took > maxWait {
						t.Fatalf("at %v: urgent signOver took %v, want <= %v", elapsed, took, maxWait)
					}
				} else if dur > maxWait {
					t.Fatalf("at %v: non-urgent signOver took %v, want <= %v", elapsed, dur, maxWait)
				}
				if _, hasRetry := s.retry[zoneKey]; hasRetry {
					t.Fatalf("at %v: signOver renewal set failure retry despite partial progress (%d sigs)", elapsed, madeDelta)
				}
				if madeDelta >= renewLeast {
					t.Fatalf("at %v: expected partial batch < renewLeast (%d), got %d (slow clock not engaging)", elapsed, renewLeast, madeDelta)
				}
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("at %v: signOver failed with retry backoff (work == 0)", elapsed)
			}
			if left := s.least(); left < 4*day {
				t.Fatalf("at %v: signature lifetime dropped to %v (< 4d) after %d cycles", elapsed, left, activeCycles)
			}
		}
		if activeCycles < 6 {
			t.Fatalf("expected multiple incremental non-urgent renewal cycles over 20d, got %d", activeCycles)
		}
		s.want("valid positive n0 after 20d normal renewal", s.ask("n0."+zone, keyNum), "positive")
		s.want("valid positive mid after 20d normal renewal", s.ask(fmt.Sprintf("n%d.%s", zoneHosts/2, zone), keyNum), "positive")
		s.want("valid positive last after 20d normal renewal", s.ask(fmt.Sprintf("n%d.%s", zoneHosts-1, zone), keyNum), "positive")
		s.want("valid NXDOMAIN after 20d normal renewal", s.ask("none."+zone, keyNum), "no name")

		// Phase 2: jump 11 days so every signature has < 4d left (urgent mode, r.limit = 2500 >> 5s).
		// Must renew 100% of the zone across multiple bounded cycles until least() >= 13d.
		s.clock.add(11 * day)
		s.ran.Add(int64(11 * day))
		if left := s.least(); left >= renewNow {
			t.Fatalf("after 11d jump expected urgent state (< %v), got %v", renewNow, left)
		}
		urgentCycles := 0
		for urgentCycles < 40 {
			madeBefore := s.made.Load()
			again := s.renew(t.Context())
			madeDelta := s.made.Load() - madeBefore
			if madeDelta == 0 {
				if !again && s.least() >= renewBefore {
					break
				}
				t.Fatalf("urgent cycle %d made 0 signatures (starvation); again=%v least=%v", urgentCycles, again, s.least())
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("urgent cycle %d erroneously set s.retry", urgentCycles)
			}
			if took := h.lastSleepArg(); took > maxWait {
				t.Fatalf("urgent cycle %d signOver took %v, want <= %v", urgentCycles, took, maxWait)
			}
			urgentCycles++
			if !again {
				break
			}
		}
		if urgentCycles < 2 {
			t.Fatalf("expected urgent renewal to span multiple bounded cycles, finished in %d", urgentCycles)
		}
		if left := s.least(); left < 13*day {
			t.Fatalf("after %d urgent cycles, least signature lifetime = %v, want >= 13d", urgentCycles, left)
		}
		s.want("valid positive n0 after urgent catch-up", s.ask("n0."+zone, keyNum), "positive")
		s.want("valid positive last after urgent catch-up", s.ask(fmt.Sprintf("n%d.%s", zoneHosts-1, zone), keyNum), "positive")
		s.want("valid NXDOMAIN after urgent catch-up", s.ask("none."+zone, keyNum), "no name")
	}

	t.Run("ApartLargeEdit", func(t *testing.T) {
		s := newSigning(t)
		s.zone("editapart.test", zoneHosts)
		s.step("editapart.test", store.EnableDNSSEC)
		s.step("editapart.test", store.ConfirmDS)
		k := store.ZoneKey(name(t, "editapart.test"))

		tun, h := setupSlow(s, k)
		s.start(tun)

		// Put a large edit into s.apart (a.renewing == false) by exceeding tun.wait under slow signing.
		h.resetMade()
		h.simSlow.Store(true)
		h.blockApart.Store(true)
		s.sets("editapart.test", addresses("m", 200, "192.0.2.2"), dns.TypeA)
		h.simSlow.Store(false)
		eventually(t, "apart blocked", h.apartBlocked.Load)
		h.blockApart.Store(false)

		if len(s.NotSigned()) != 1 {
			t.Fatalf("expected zone in NotSigned while edit is apart, got %v", s.NotSigned())
		}
		verifyProgress(t, s, tun, h, "editapart.test", 1)
		s.want("edit still pending in apart", s.ask("m0.editapart.test", 1), "no name")
		if len(s.NotSigned()) != 1 || s.Stats().Pending == 0 {
			t.Fatalf("expected non-renewal apart entry to remain pending, notSigned=%v pending=%d", s.NotSigned(), s.Stats().Pending)
		}
	})

	t.Run("ApartKeyRollover", func(t *testing.T) {
		s := newSigning(t)
		s.zone("rollapart.test", zoneHosts)
		s.step("rollapart.test", store.EnableDNSSEC)
		s.step("rollapart.test", store.ConfirmDS)
		k := store.ZoneKey(name(t, "rollapart.test"))

		tun, h := setupSlow(s, k)
		s.start(tun)

		// Put a key rollover into s.apart (a.renewing == false, !sameTargetConfig).
		h.resetMade()
		h.simSlow.Store(true)
		h.blockApart.Store(true)
		s.step("rollapart.test", store.RollDNSSECKey)
		h.simSlow.Store(false)
		eventually(t, "apart blocked", h.apartBlocked.Load)
		h.blockApart.Store(false)

		if len(s.NotSigned()) != 1 {
			t.Fatalf("expected zone in NotSigned while rollover is apart, got %v", s.NotSigned())
		}
		verifyProgress(t, s, tun, h, "rollapart.test", 1)
	})

	t.Run("ApartKeyRolloverWithUnservedMediumEdit", func(t *testing.T) {
		s := newSigning(t)
		s.zone("rolledit.test", zoneHosts)
		s.step("rolledit.test", store.EnableDNSSEC)
		s.step("rolledit.test", store.ConfirmDS)
		k := store.ZoneKey(name(t, "rolledit.test"))

		tun, h := setupSlow(s, k)
		s.start(tun)

		// Put a key rollover into s.apart (!sameTargetConfig).
		h.resetMade()
		h.simSlow.Store(true)
		h.blockApart.Store(true)
		s.step("rolledit.test", store.RollDNSSECKey)
		eventually(t, "apart blocked", h.apartBlocked.Load)
		h.blockApart.Store(false)

		// Commit a medium edit (<= inline, > tun.wait under slow signing) so signAsBefore Branch 1
		// has an unfinishable structural delta and must cap it so Branch 2 still renews oldSigned.
		h.resetMade()
		s.sets("rolledit.test", addresses("m", 200, "192.0.2.2"), dns.TypeA)
		h.simSlow.Store(false)

		verifyProgress(t, s, tun, h, "rolledit.test", 1)
		s.want("unserved medium edit remains unserved", s.ask("m0.rolledit.test", 1), "no name")
	})

	t.Run("WantFailsErrPrivateMissing", func(t *testing.T) {
		a, b := newSigning(t), newSigning(t)
		a.zone("missing.test", zoneHosts)
		a.step("missing.test", store.EnableDNSSEC)
		a.step("missing.test", store.ConfirmDS)
		k := store.ZoneKey(name(t, "missing.test"))

		tun, h := setupSlow(b, k)
		b.start(tun)

		// Sync initial zone + key 1 (with private key) to peer B so B serves a valid signed zone.
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		b.want("peer B signed with key 1", b.ask("n0.missing.test", 1), "positive")
		if len(b.NotSigned()) != 0 {
			t.Fatalf("unexpected NotSigned before rollover: %v", b.NotSigned())
		}

		// Peer A rolls key and confirms DS; peer B receives the new batches WITHOUT key 2's private key
		// while keeping key 1's private key intact.
		dBefore, err := b.DNSSEC(k)
		must(t, err)
		key1ID := dBefore.Keys[0].ID
		afterSeq := batches[len(batches)-1].Seq
		a.step("missing.test", store.RollDNSSECKey)
		a.step("missing.test", store.ConfirmDS)
		rollBatches, err := a.Batches(t.Context(), a.ServerID(), afterSeq, 100)
		must(t, err)
		for _, batch := range rollBatches {
			for i := range batch.Changes {
				c := &batch.Changes[i]
				if c.Private != nil && c.Key.ID != key1ID {
					c.PrivateOmitted = true
					c.Private = nil
				}
			}
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		notSigned := b.NotSigned()
		if len(notSigned) != 1 || !errors.Is(notSigned[0].Err, store.ErrPrivateMissing) {
			t.Fatalf("expected ErrPrivateMissing in NotSigned, got %v", notSigned)
		}

		verifyProgress(t, b, tun, h, "missing.test", 1)
		if ns := b.NotSigned(); len(ns) != 1 || !errors.Is(ns[0].Err, store.ErrPrivateMissing) {
			t.Fatalf("expected ErrPrivateMissing to remain in NotSigned, got %v", ns)
		}
	})

	t.Run("WantFailsErrNoMemory", func(t *testing.T) {
		const used = 1 << 20
		a, b := newSigning(t), newSigning(t)
		a.zone("nomem.test", zoneHosts)
		a.step("nomem.test", store.EnableDNSSEC)
		a.step("nomem.test", store.ConfirmDS)
		k := store.ZoneKey(name(t, "nomem.test"))

		// Sync initial zone + key 1 to peer B, then size B's memory limit so 1 key fits but a
		// 2-key rollover fails with ErrNoMemory.
		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		more, edit := b.needs("nomem.test", dnssec.NSEC3, 1)
		b.used.Store(used)
		b.limit = used + more + edit + 1024

		tun, h := setupSlow(b, k)
		b.start(tun)
		// Reflect key 1's resident signatures in the simulated heap measure so ErrNoMemory persists
		// when memory.inUse re-samples after measureLater across simulated days.
		b.used.Store(used + more)
		b.want("peer B signed with key 1", b.ask("n0.nomem.test", 1), "positive")
		if len(b.NotSigned()) != 0 {
			t.Fatalf("unexpected NotSigned before rollover: %v", b.NotSigned())
		}

		// Peer A starts a rollover; peer B applies it via P2P Apply and fails want with ErrNoMemory.
		afterSeq := batches[len(batches)-1].Seq
		a.step("nomem.test", store.RollDNSSECKey)
		rollBatches, err := a.Batches(t.Context(), a.ServerID(), afterSeq, 100)
		must(t, err)
		for _, batch := range rollBatches {
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		notSigned := b.NotSigned()
		if len(notSigned) != 1 || !errors.Is(notSigned[0].Err, ErrNoMemory) {
			t.Fatalf("expected ErrNoMemory in NotSigned, got %v", notSigned)
		}

		verifyProgress(t, b, tun, h, "nomem.test", 1)
		if ns := b.NotSigned(); len(ns) != 1 || !errors.Is(ns[0].Err, ErrNoMemory) {
			t.Fatalf("expected ErrNoMemory to remain in NotSigned, got %v", ns)
		}
	})

	t.Run("DropsObsoleteKeySignaturesWhenNoRenewalNeeded", func(t *testing.T) {
		s := newSigning(t)
		s.zone("subset.test", 8)
		tun := s.tuning()
		s.start(tun)

		zOrigin := name(t, "subset.test")
		k1, k2 := testKey(t, 1), testKey(t, 2)
		pub := []dnssec.PublicKey{k1.Public(), k2.Public()}
		rawZone := s.Zones().Find(zOrigin, dns.TypeSOA)
		apexSets, err := dnssec.ApexSets(zOrigin, 300, dnssec.NSEC3, pub...)
		must(t, err)
		zWithApex := rawZone.CapTTL(dnssec.MaxTTL).WithApexSets(apexSets...)

		// Sign with K2 at t0, then add fresh K1 signatures at t0+10d so K2 has only 4d left
		// (< renewBefore) while K1 is fresh (14d left).
		t0 := s.clock.now()
		sigK2, err := dnssec.StartWithOptions(zWithApex, dnssec.Config{Keys: []*dnssec.PrivateKey{k2}}, dnssec.StartOptions{Published: pub}, nil)
		must(t, err)
		must(t, sigK2.Sign(t0, sigK2.Missing()))
		oldK2, err := sigK2.FinishAt(t0)
		must(t, err)

		s.clock.add(10 * day)
		s.ran.Add(int64(10 * day))
		t1 := s.clock.now()
		sigBoth, err := dnssec.StartWithOptions(zWithApex, dnssec.Config{Keys: []*dnssec.PrivateKey{k1, k2}}, dnssec.StartOptions{Published: pub}, oldK2)
		must(t, err)
		must(t, sigBoth.Sign(t1, sigBoth.Missing()))
		overSigned, err := sigBoth.FinishAt(t1)
		must(t, err)
		overZone := overSigned.Zone().With(overSigned)

		if left := overSigned.TimeLeft(t1); left > 4*day+time.Minute {
			t.Fatalf("expected K2 signatures to limit TimeLeft to ~4d, got %v", left)
		}

		// Now K2 stops signing (e.g., expired same-alg KeySpare): before.zone == old.Zone(),
		// before.config.Keys = [K1] (strict subset of [K1, K2]), structural == 0, renewed == 0.
		// signOver MUST still call FinishAt to drop K2's obsolete expiring signatures.
		before := target{
			zone:      overSigned.Zone(),
			config:    dnssec.Config{Keys: []*dnssec.PrivateKey{k1}},
			published: pub,
		}
		r := &renewal{zone: store.ZoneKey(zOrigin), limit: renewLeast}
		until := t1.Add(tun.wait)
		untilRun := tun.running() + tun.wait
		got := s.signOver(t.Context(), overZone, before, r, until, untilRun)
		if got == nil {
			t.Fatalf("signOver returned nil instead of finishing to drop obsolete K2 signatures")
		}
		gotSigned := signedZone(got)
		if keys := gotSigned.Keys(); len(keys) != 1 || keys[0] != k1.Public() {
			t.Fatalf("expected only K1 signing after dropping K2, got keys=%v", keys)
		}
		if left := gotSigned.TimeLeft(t1); left < 13*day {
			t.Fatalf("expected TimeLeft >= 13d after dropping expiring K2 signatures, got %v", left)
		}

		// Conversely, when zone, keys, denial, and weighted pools already match old and neither
		// structural nor renewal work is needed, signOver skips redundant FinishAt and returns nil.
		before.zone = gotSigned.Zone()
		if noop := s.signOver(t.Context(), got, before, r, until, untilRun); noop != nil {
			t.Fatalf("expected nil on true no-op signOver, got non-nil zone")
		}
	})
}

// TestAudit074SignAsBeforeOldSignedNoErrApex proves that Signer.signAsBefore aligns its fallback
// renewal target with oldSigned's actual apex DNSKEY RRset, denial mode, and available private
// keys instead of failing permanently with dnssec.ErrApex when rollover phases advance or a
// different-algorithm KeySpare retires while the zone remains in StateOutdated.
func TestAudit074SignAsBeforeOldSignedNoErrApex(t *testing.T) {
	const (
		day       = 24 * time.Hour
		perSig    = 20 * time.Millisecond
		zoneHosts = 140 // ~568 signatures with 2 keys (> renewLeast = 400)
	)

	dnskeyRData := func(t *testing.T, z *dns.Zone) [][]byte {
		t.Helper()
		if z == nil {
			t.Fatal("nil served zone")
		}
		res := z.Lookup(z.Name(), dns.TypeDNSKEY)
		if res.Kind != dns.Found {
			t.Fatalf("apex DNSKEY lookup = %v, want Found", res.Kind)
		}
		var out [][]byte
		for rec := range res.Set.Records() {
			out = append(out, bytes.Clone(rec.Data))
		}
		slices.SortFunc(out, bytes.Compare)
		return out
	}

	equalRData := func(a, b [][]byte) bool {
		return slices.EqualFunc(a, b, bytes.Equal)
	}

	soaSigTimes := func(t *testing.T, z *dns.Zone) map[uint8][2]uint32 {
		t.Helper()
		sz := signedZone(z)
		if sz == nil {
			t.Fatal("served zone is not signed")
		}
		res := sz.Zone().Lookup(sz.Zone().Name(), dns.TypeSOA)
		if res.Kind != dns.Found {
			t.Fatalf("apex SOA lookup = %v, want Found", res.Kind)
		}
		out := make(map[uint8][2]uint32)
		for i := range sz.NumSignatures(res.Position) {
			raw := sz.AppendSignature(nil, res.Position, i)
			if len(raw) < 18 {
				t.Fatalf("short RRSIG (%d bytes)", len(raw))
			}
			alg := raw[2]
			exp := binary.BigEndian.Uint32(raw[8:12])
			inc := binary.BigEndian.Uint32(raw[12:16])
			out[alg] = [2]uint32{inc, exp}
		}
		return out
	}

	validateWithKey := func(t *testing.T, s *signing, owner string, pubKey []byte, want string) {
		t.Helper()
		r, l := newResponder(s)
		reply := respond(t, r, askDO(owner, dns.TypeA, 0).pack(t), TCP)
		if len(l.lines) > 0 {
			t.Fatalf("responder logs: %v", l.lines)
		}
		if reply.RCode == dns.RCodeServFail {
			t.Fatalf("%s: got SERVFAIL, want %s", owner, want)
		}
		var m dns.Message
		must(t, m.Unpack(reply.Message))
		v := validate.Validator{Zone: reply.Zone.Name(), Now: s.clock.now(), Keys: [][]byte{pubKey}}
		kind, err := v.Message(&m)
		if err != nil {
			t.Fatalf("%s: validate failed: %v", owner, err)
		}
		if string(kind) != want {
			t.Fatalf("%s: validate kind = %q, want %q", owner, kind, want)
		}
	}

	type slowApartHarness struct {
		simSlow      *atomic.Bool
		blockApart   *atomic.Bool
		apartBlocked *atomic.Bool
		resetMade    func()
		lastSleepArg func() time.Duration
	}

	setupSlowApart := func(s *signing, apartKey store.Key) (signerTuning, slowApartHarness) {
		tun := s.tuning()
		var (
			simMu        sync.Mutex
			simSlow      atomic.Bool
			blockApart   atomic.Bool
			apartBlocked atomic.Bool
			lastMade     uint64
			lastSleep    atomic.Int64
		)
		syncMade := func() {
			if !simSlow.Load() || s.Signer == nil {
				return
			}
			simMu.Lock()
			defer simMu.Unlock()
			cur := s.made.Load()
			if cur > lastMade {
				delta := time.Duration(cur-lastMade) * perSig //nolint:gosec // G115: bounded test signature count
				lastMade = cur
				s.clock.add(delta)
				s.ran.Add(int64(delta))
			}
		}
		tun.now = func() time.Time {
			syncMade()
			return s.clock.now()
		}
		tun.running = func() time.Duration {
			syncMade()
			return time.Duration(s.ran.Load())
		}
		tun.sleep = func(d time.Duration, stop <-chan struct{}) bool {
			if blockApart.Load() && s.Signer != nil && stop != s.t.Context().Done() {
				s.mu.Lock()
				hasApart := s.apart[apartKey] != nil
				s.mu.Unlock()
				if hasApart {
					apartBlocked.Store(true)
					<-stop
					return false
				}
			}
			if simSlow.Load() {
				syncMade()
				lastSleep.Store(int64(d))
				if d > 0 {
					s.clock.add(d)
					s.ran.Add(int64(d))
				}
			}
			select {
			case <-stop:
				return false
			default:
				return true
			}
		}
		return tun, slowApartHarness{
			simSlow:      &simSlow,
			blockApart:   &blockApart,
			apartBlocked: &apartBlocked,
			resetMade: func() {
				simMu.Lock()
				if s.Signer != nil {
					lastMade = s.made.Load()
				}
				simMu.Unlock()
			},
			lastSleepArg: func() time.Duration { return time.Duration(lastSleep.Load()) },
		}
	}

	// Trigger 1: Algorithm Rollover Step 1 -> Step 2 while a pending edit holds the zone in s.apart
	// (StateOutdated) with oldSigned publishing only DNSKEY(K1) while signing with [K2, K1].
	// Once algSigDone(K2) becomes true and signatures enter the renewal window (< 7d), signAsBefore
	// must renew oldSigned incrementally in slices without failing with dnssec.ErrApex, preserving
	// oldSigned's apex DNSKEY(K1) and avoiding premature algPubWait latching.
	t.Run("AlgorithmRolloverStep1ToStep2", func(t *testing.T) {
		s := newSigning(t)
		const zoneName = "algstep1.test"
		s.zone(zoneName, zoneHosts)
		zoneKey := store.ZoneKey(name(t, zoneName))

		tun, h := setupSlowApart(s, zoneKey)
		s.start(tun)

		must(t, s.take(zoneName, store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(10 * time.Minute)
		must(t, s.take(zoneName, store.ConfirmDS, nil))
		must(t, s.take(zoneName, store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		// Register algsig/<K2> as counting in s.waits before blocking the zone in s.apart.
		s.tend(t.Context())

		d, err := s.DNSSEC(zoneKey)
		must(t, err)
		if len(d.Keys) != 2 {
			t.Fatalf("expected 2 keys during algorithm rollover, got %d", len(d.Keys))
		}
		k2, k1 := d.Keys[0], d.Keys[1] // incoming alg 15, outgoing alg 13

		servedBefore := s.Zones().Find(name(t, zoneName), dns.TypeSOA)
		wantDNSKEY := [][]byte{bytes.Clone(k1.PublicKey)}
		if got := dnskeyRData(t, servedBefore); !equalRData(got, wantDNSKEY) {
			t.Fatalf("step 1 DNSKEY = %x, want only K1 (%x)", got, wantDNSKEY)
		}
		if keys := signedZone(servedBefore).Keys(); len(keys) != 2 {
			t.Fatalf("step 1 signing keys = %d, want 2", len(keys))
		}
		initialSOA := soaSigTimes(t, servedBefore)
		if len(initialSOA) != 2 {
			t.Fatalf("expected initial SOA RRSIGs for 2 algorithms, got %v", initialSOA)
		}

		// Commit a large edit that enters s.apart and blocks background advance() so z.Signed
		// remains on oldSigned (StateOutdated) with DNSKEY(K1).
		h.resetMade()
		h.simSlow.Store(true)
		h.blockApart.Store(true)
		s.sets(zoneName, addresses("m", 200, "192.0.2.2"), dns.TypeA)
		h.simSlow.Store(false)
		eventually(t, "apart blocked", h.apartBlocked.Load)
		h.blockApart.Store(false)

		if ns := s.NotSigned(); len(ns) != 1 || !errors.Is(ns[0].Err, store.ErrSigningApart) {
			t.Fatalf("expected ErrSigningApart in NotSigned, got %v", ns)
		}

		// Advance clock 8 days: past I_sig (so algSigDone(K2) == true) and into the <7d renewal window,
		// without running tend() yet so algPubWait(K2) is still absent.
		s.clock.add(8 * day)
		s.ran.Add(int64(8 * day))
		if !s.algSigDone(zoneKey, &d, &k2) {
			t.Fatalf("expected algSigDone(K2) == true after 8 days")
		}
		if s.hasWait(zoneKey, algPubWait(&k2)) {
			t.Fatalf("expected algPubWait(K2) not latched before renewal")
		}
		if left := s.least(); left >= renewBefore {
			t.Fatalf("expected signatures in renewal window (< %v), got %v", renewBefore, left)
		}

		// Renew incrementally in bounded slices (preserving task 016 and 037).
		sliceCost := time.Duration(tun.slice) * perSig
		maxWait := tun.wait + sliceCost
		h.resetMade()
		h.simSlow.Store(true)
		defer h.simSlow.Store(false)

		madeBefore := s.made.Load()
		startRun := tun.running()
		_ = s.renew(t.Context())
		firstDur := tun.running() - startRun
		firstMade := s.made.Load() - madeBefore
		if firstMade == 0 {
			t.Fatalf("first renewal cycle after algSigDone(K2)==true made 0 signatures (dnssec.ErrApex regression)")
		}
		if firstMade >= renewLeast {
			t.Fatalf("expected sliced partial batch < %d, got %d", renewLeast, firstMade)
		}
		if firstDur > maxWait {
			t.Fatalf("first renewal cycle took %v, want <= %v", firstDur, maxWait)
		}
		if _, hasRetry := s.retry[zoneKey]; hasRetry {
			t.Fatalf("first renewal cycle set s.retry despite partial progress")
		}
		// Preserving task 054: renewing oldSigned in signAsBefore must NOT latch algPubWait(K2).
		if s.hasWait(zoneKey, algPubWait(&k2)) {
			t.Fatalf("signAsBefore prematurely latched algPubWait(K2) while renewing oldSigned")
		}

		// Also run tend() and continue renewing across 8 more days (past original 14d expiration)
		// plus urgent catch-up until every signature in oldSigned has been renewed.
		s.tend(t.Context())
		activeCycles := 1
		for elapsed := time.Duration(0); elapsed < 8*day; elapsed += 4 * time.Hour {
			s.clock.add(4 * time.Hour)
			s.ran.Add(int64(4 * time.Hour))
			before := s.made.Load()
			start := tun.running()
			urgentAgain := s.renew(t.Context())
			dur := tun.running() - start
			delta := s.made.Load() - before
			if delta > 0 {
				activeCycles++
				if urgentAgain {
					if took := h.lastSleepArg(); took > maxWait {
						t.Fatalf("at +%v: urgent signOver took %v, want <= %v", elapsed, took, maxWait)
					}
				} else if dur > maxWait {
					t.Fatalf("at +%v: non-urgent signOver took %v, want <= %v", elapsed, dur, maxWait)
				}
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("at +%v: renewal set s.retry (work == 0)", elapsed)
			}
			if left := s.least(); left < 4*day {
				t.Fatalf("at +%v: signature lifetime dropped to %v (< 4d)", elapsed, left)
			}
		}
		if activeCycles < 3 {
			t.Fatalf("expected multiple incremental renewal cycles, got %d", activeCycles)
		}

		// Force urgent full catch-up so all signatures (including apex SOA for both algorithms)
		// are renewed at the advanced clock.
		s.clock.add(11 * day)
		s.ran.Add(int64(11 * day))
		for cycle := 0; cycle < 40; cycle++ {
			before := s.made.Load()
			again := s.renew(t.Context())
			if s.made.Load() == before {
				if !again && s.least() >= renewBefore {
					break
				}
				t.Fatalf("urgent cycle %d made 0 signatures (least=%v)", cycle, s.least())
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("urgent cycle %d set s.retry", cycle)
			}
			if !again {
				break
			}
		}
		if left := s.least(); left < 13*day {
			t.Fatalf("after urgent catch-up, least signature lifetime = %v, want >= 13d", left)
		}

		servedAfter := s.Zones().Find(name(t, zoneName), dns.TypeSOA)
		// Apex DNSKEY of oldSigned (only K1) must remain preserved.
		if got := dnskeyRData(t, servedAfter); !equalRData(got, wantDNSKEY) {
			t.Fatalf("renewed oldSigned DNSKEY = %x, want preserved K1 (%x)", got, wantDNSKEY)
		}
		if keys := signedZone(servedAfter).Keys(); len(keys) != 2 {
			t.Fatalf("renewed oldSigned signing keys = %d, want 2", len(keys))
		}
		afterSOA := soaSigTimes(t, servedAfter)
		for _, alg := range []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519} {
			if afterSOA[alg][0] <= initialSOA[alg][0] || afterSOA[alg][1] <= initialSOA[alg][1] {
				t.Fatalf("alg %d SOA RRSIG did not advance: before=(inc=%d exp=%d) after=(inc=%d exp=%d)",
					alg, initialSOA[alg][0], initialSOA[alg][1], afterSOA[alg][0], afterSOA[alg][1])
			}
		}
		validateWithKey(t, s, "n0."+zoneName, k1.PublicKey, "positive")
		validateWithKey(t, s, "none."+zoneName, k1.PublicKey, "no name")
		validateWithKey(t, s, "m0."+zoneName, k1.PublicKey, "no name")
		if ns := s.NotSigned(); len(ns) != 1 || !errors.Is(ns[0].Err, store.ErrSigningApart) {
			t.Fatalf("expected zone to remain in StateOutdated (ErrSigningApart), got %v", ns)
		}
	})

	// Trigger 2 (available private key): different-algorithm KeySpare (canceled Algorithm Rollover
	// in Step 2) where oldSigned still publishes DNSKEY(K1, K2_spare) while Phase A + Phase B expire
	// in StateOutdated. signAsBefore must keep renewing oldSigned in slices without dnssec.ErrApex
	// as long as K2_spare's private key exists in z.Private.
	t.Run("DiffAlgKeySpareExpiredPhaseAB", func(t *testing.T) {
		s := newSigning(t)
		const zoneName = "sparealg.test"
		s.zone(zoneName, zoneHosts)
		zoneKey := store.ZoneKey(name(t, zoneName))

		tun, h := setupSlowApart(s, zoneKey)
		s.start(tun)

		must(t, s.take(zoneName, store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(10 * time.Minute)
		must(t, s.take(zoneName, store.ConfirmDS, nil))
		must(t, s.take(zoneName, store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		// Complete Step 1 -> enter Step 2 so both DNSKEY(K1, K2) are published.
		s.pass(0)
		s.pass(10 * time.Minute)
		dStep2, err := s.DNSSEC(zoneKey)
		must(t, err)
		k2Step2, k1Step2 := dStep2.Keys[0], dStep2.Keys[1]

		// Mark K2's DS shown so CancelDNSSEC enters Phase A keeping DNSKEY(K1, K2) published.
		must(t, s.markShown(zoneKey, &k2Step2))
		must(t, s.take(zoneName, store.CancelDNSSEC, nil))
		s.tend(t.Context())

		d, err := s.DNSSEC(zoneKey)
		must(t, err)
		if d.State != store.DNSSECActive || len(d.Keys) != 2 || d.Keys[1].Role != store.KeySpare {
			t.Fatalf("expected active K1 + spare K2 after CancelDNSSEC, got state=%s keys=%+v", d.State, d.Keys)
		}
		k1, k2 := d.Keys[0], d.Keys[1]
		if k1.ID != k1Step2.ID || k2.ID != k2Step2.ID {
			t.Fatalf("unexpected key order after cancel: %+v", d.Keys)
		}

		servedBefore := s.Zones().Find(name(t, zoneName), dns.TypeSOA)
		wantDNSKEY := [][]byte{bytes.Clone(k1.PublicKey), bytes.Clone(k2.PublicKey)}
		slices.SortFunc(wantDNSKEY, bytes.Compare)
		if got := dnskeyRData(t, servedBefore); !equalRData(got, wantDNSKEY) {
			t.Fatalf("Phase-A spare DNSKEY = %x, want [K1, K2] (%x)", got, wantDNSKEY)
		}
		initialSOA := soaSigTimes(t, servedBefore)
		if len(initialSOA) != 2 {
			t.Fatalf("expected initial SOA RRSIGs for both algorithms, got %v", initialSOA)
		}

		// Block a large edit in s.apart so z.Signed remains on oldSigned (DNSKEY(K1, K2)).
		h.resetMade()
		h.simSlow.Store(true)
		h.blockApart.Store(true)
		s.sets(zoneName, addresses("m", 200, "192.0.2.2"), dns.TypeA)
		h.simSlow.Store(false)
		eventually(t, "apart blocked", h.apartBlocked.Load)
		h.blockApart.Store(false)

		// Advance clock past Phase A (24h) and into renewal window (< 7d), and mark Phase B
		// (spareret/K2) completed so targetOf omits K2 (skipSign=true) even though oldSigned
		// still publishes DNSKEY(K1, K2).
		s.clock.add(8 * day)
		s.ran.Add(int64(8 * day))
		retTotal := s.zoneDNSKEYTTL(zoneKey, nil, servedBefore) + s.propDelay()
		s.mu.Lock()
		s.waits[waitKey{zoneKey, spareRetireWait(&k2)}] = wait{elapsed: retTotal + time.Minute, total: retTotal}
		s.mu.Unlock()

		if s.spareSignsFor(zoneKey, &d, &k2, true, nil, servedBefore) {
			t.Fatalf("expected spareSignsFor(K2) == false after Phase A+B expiration")
		}

		sliceCost := time.Duration(tun.slice) * perSig
		maxWait := tun.wait + sliceCost
		h.resetMade()
		h.simSlow.Store(true)
		defer h.simSlow.Store(false)

		// Incremental non-urgent renewal across 8 days (past original 14d expiration).
		activeCycles := 0
		for elapsed := time.Duration(0); elapsed < 8*day; elapsed += 4 * time.Hour {
			s.clock.add(4 * time.Hour)
			s.ran.Add(int64(4 * time.Hour))
			before := s.made.Load()
			start := tun.running()
			urgentAgain := s.renew(t.Context())
			dur := tun.running() - start
			delta := s.made.Load() - before
			if delta > 0 {
				activeCycles++
				if urgentAgain {
					if took := h.lastSleepArg(); took > maxWait {
						t.Fatalf("at +%v: urgent signOver took %v, want <= %v", elapsed, took, maxWait)
					}
				} else if dur > maxWait {
					t.Fatalf("at +%v: non-urgent signOver took %v, want <= %v", elapsed, dur, maxWait)
				}
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("at +%v: renewal set s.retry (dnssec.ErrApex regression on expired KeySpare)", elapsed)
			}
			if left := s.least(); left < 4*day {
				t.Fatalf("at +%v: signature lifetime dropped to %v (< 4d)", elapsed, left)
			}
		}
		if activeCycles < 3 {
			t.Fatalf("expected multiple incremental renewal cycles, got %d", activeCycles)
		}

		// Urgent full catch-up so all signatures (including apex SOA for both K1 and K2) renew.
		s.clock.add(11 * day)
		s.ran.Add(int64(11 * day))
		for cycle := 0; cycle < 40; cycle++ {
			before := s.made.Load()
			again := s.renew(t.Context())
			if s.made.Load() == before {
				if !again && s.least() >= renewBefore {
					break
				}
				t.Fatalf("urgent cycle %d made 0 signatures (least=%v)", cycle, s.least())
			}
			if _, hasRetry := s.retry[zoneKey]; hasRetry {
				t.Fatalf("urgent cycle %d set s.retry", cycle)
			}
			if !again {
				break
			}
		}
		if left := s.least(); left < 13*day {
			t.Fatalf("after urgent catch-up, least signature lifetime = %v, want >= 13d", left)
		}

		servedAfter := s.Zones().Find(name(t, zoneName), dns.TypeSOA)
		if got := dnskeyRData(t, servedAfter); !equalRData(got, wantDNSKEY) {
			t.Fatalf("renewed oldSigned DNSKEY = %x, want preserved [K1, K2] (%x)", got, wantDNSKEY)
		}
		afterSOA := soaSigTimes(t, servedAfter)
		for _, alg := range []uint8{dnssec.AlgECDSAP256SHA256, dnssec.AlgED25519} {
			if afterSOA[alg][0] <= initialSOA[alg][0] || afterSOA[alg][1] <= initialSOA[alg][1] {
				t.Fatalf("alg %d SOA RRSIG did not advance: before=(inc=%d exp=%d) after=(inc=%d exp=%d)",
					alg, initialSOA[alg][0], initialSOA[alg][1], afterSOA[alg][0], afterSOA[alg][1])
			}
		}
		validateWithKey(t, s, "n0."+zoneName, k1.PublicKey, "positive")
		validateWithKey(t, s, "n0."+zoneName, k2.PublicKey, "positive")
		validateWithKey(t, s, "none."+zoneName, k1.PublicKey, "no name")
		validateWithKey(t, s, "none."+zoneName, k2.PublicKey, "no name")
		if ns := s.NotSigned(); len(ns) != 1 || !errors.Is(ns[0].Err, store.ErrSigningApart) {
			t.Fatalf("expected zone to remain in StateOutdated (ErrSigningApart), got %v", ns)
		}
	})

	// Trigger 2 (missing private key): when K2_spare's private key genuinely no longer exists in
	// z.Private while oldSigned still publishes DNSKEY(K1, K2_spare), alignTargetToOldSigned must
	// return false and signAsBefore must return nil cleanly without panic or corrupting oldSigned.
	t.Run("DiffAlgKeySpareMissingPrivateReturnsNilCleanly", func(t *testing.T) {
		a, b := newSigning(t), newSigning(t)
		const zoneName = "lostspare.test"
		a.zone(zoneName, 40)
		zoneKey := store.ZoneKey(name(t, zoneName))

		a.start(a.tuning())
		must(t, a.take(zoneName, store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		a.pass(0)
		a.pass(10 * time.Minute)
		must(t, a.take(zoneName, store.ConfirmDS, nil))
		must(t, a.take(zoneName, store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgED25519
		}))
		// Complete Step 1 -> Step 2 so both DNSKEY(K1, K2) are published.
		a.pass(0)
		a.pass(10 * time.Minute)
		dA2, err := a.DNSSEC(zoneKey)
		must(t, err)
		k2 := dA2.Keys[0]
		must(t, a.markShown(zoneKey, &k2))
		must(t, a.take(zoneName, store.CancelDNSSEC, nil))
		a.pass(0)

		// Replicate zone + both private keys to peer B so B serves oldSigned with DNSKEY(K1, K2).
		tunB := b.tuning()
		tunB.inline = 40
		var blockApart, apartBlocked atomic.Bool
		tunB.sleep = func(_ time.Duration, stop <-chan struct{}) bool {
			if blockApart.Load() {
				apartBlocked.Store(true)
				<-stop
				return false
			}
			select {
			case <-stop:
				return false
			default:
				return true
			}
		}
		b.start(tunB)
		must(t, b.markShown(zoneKey, &k2))

		batches, err := a.Batches(t.Context(), a.ServerID(), 0, 100)
		must(t, err)
		for _, batch := range batches {
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		b.signedSoon()
		afterSeq := batches[len(batches)-1].Seq

		bServedBefore := b.Zones().Find(name(t, zoneName), dns.TypeSOA)
		wantDNSKEY := dnskeyRData(t, bServedBefore)
		if len(wantDNSKEY) != 2 {
			t.Fatalf("peer B expected 2 published DNSKEYs [K1, K2], got %d", len(wantDNSKEY))
		}

		// Hold peer B in StateOutdated (s.apart) so B continues serving oldSigned (DNSKEY(K1, K2)).
		blockApart.Store(true)
		b.sets(zoneName, addresses("m", 60, "192.0.2.3"), dns.TypeA)
		eventually(t, "peer B apart blocked", apartBlocked.Load)
		blockApart.Store(false)

		// Advance both peers' wall clocks by 8 days (entering the <7d renewal window without clock
		// skew between peers), and advance peer A's monotonic wait clock past Phase A + Phase B +
		// 30d spare retention so FinishDNSSEC deletes K2 (removing K2 and its private key).
		a.clock.add(8 * day)
		b.clock.add(8 * day)
		b.ran.Add(int64(8 * day))
		a.ran.Add(int64(25 * time.Hour))
		a.tend(t.Context())
		a.ran.Add(int64(10 * time.Minute))
		a.tend(t.Context())
		a.ran.Add(int64(31 * day))
		a.tend(t.Context())
		dAAfter, err := a.DNSSEC(zoneKey)
		must(t, err)
		if len(dAAfter.Keys) != 1 {
			t.Fatalf("peer A expected FinishDNSSEC to delete K2, still has %d keys", len(dAAfter.Keys))
		}

		// Replicate K2's deletion to peer B while B remains blocked in s.apart on oldSigned.
		delBatches, err := a.Batches(t.Context(), a.ServerID(), afterSeq, 100)
		must(t, err)
		for _, batch := range delBatches {
			_, err = b.Apply(t.Context(), batch)
			must(t, err)
		}
		dBAfter, err := b.DNSSEC(zoneKey)
		must(t, err)
		if len(dBAfter.Keys) != 1 {
			t.Fatalf("peer B expected K2 deleted from DNSSEC state, still has %d keys", len(dBAfter.Keys))
		}
		if got := dnskeyRData(t, b.Zones().Find(name(t, zoneName), dns.TypeSOA)); !equalRData(got, wantDNSKEY) {
			t.Fatalf("peer B oldSigned DNSKEY changed unexpectedly: got %x, want %x", got, wantDNSKEY)
		}

		// Peer B is now in the renewal window (< 7d left): because K2's private key is genuinely
		// absent from z.Private while oldSigned still publishes DNSKEY(K1, K2), signAsBefore must
		// return nil cleanly (0 signatures made, retry set, oldSigned intact).
		if left := b.least(); left >= renewBefore {
			t.Fatalf("peer B expected signatures in renewal window (< %v), got %v", renewBefore, left)
		}
		madeBefore := b.made.Load()
		_ = b.renew(t.Context())
		if got := b.made.Load() - madeBefore; got != 0 {
			t.Fatalf("expected 0 signatures made when alg-15 private key is absent, got %d", got)
		}
		if _, hasRetry := b.retry[zoneKey]; !hasRetry {
			t.Fatalf("expected s.retry[%s] to be set when oldSigned cannot be renewed", zoneKey)
		}
		if got := dnskeyRData(t, b.Zones().Find(name(t, zoneName), dns.TypeSOA)); !equalRData(got, wantDNSKEY) {
			t.Fatalf("peer B oldSigned DNSKEY corrupted after clean nil fallback: got %x, want %x", got, wantDNSKEY)
		}
	})

	// Direct alignment invariants: same-algorithm multi-key wire matching, Denial alignment
	// (NSEC vs NSEC3), and clearing all transition latches (latches, noPubs, algPubs).
	t.Run("AlignTargetToOldSignedSameAlgDenialAndClearsLatches", func(t *testing.T) {
		s := newSigning(t)
		const zoneName = "alignunit.test"
		s.zone(zoneName, 4)
		zoneKey := store.ZoneKey(name(t, zoneName))
		s.start(s.tuning())

		// Enable NSEC with two same-algorithm (alg 13) keys in active rollover.
		must(t, s.take(zoneName, store.EnableDNSSEC, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))
		s.pass(0)
		s.pass(10 * time.Minute)
		must(t, s.take(zoneName, store.ConfirmDS, nil))
		must(t, s.take(zoneName, store.SetDenial, func(ch *store.DNSSECChange) {
			ch.Denial = store.DenialNSEC
		}))
		must(t, s.take(zoneName, store.RollDNSSECKey, func(ch *store.DNSSECChange) {
			ch.Algorithm = dnssec.AlgECDSAP256SHA256
		}))

		// Capture a real store.ZoneToSign via a one-shot SetSigner / Resign hook.
		var captured store.ZoneToSign
		var gotCapture bool
		origSign := s.sign
		_, err := s.SetSigner(t.Context(), func(ctx context.Context, z store.ZoneToSign) (*dns.Zone, error) {
			if z.Key == zoneKey && !gotCapture {
				captured = z
				gotCapture = true
			}
			return origSign(ctx, z)
		})
		must(t, err)
		if !gotCapture || captured.Signed == nil {
			t.Fatalf("failed to capture ZoneToSign for %s", zoneName)
		}
		oldSigned := signedZone(captured.Signed)
		if oldSigned == nil || oldSigned.Denial() != dnssec.NSEC {
			t.Fatalf("expected NSEC oldSigned, got %v", oldSigned)
		}
		if len(oldSigned.Keys()) != 2 {
			t.Fatalf("expected 2 same-algorithm signing keys, got %d", len(oldSigned.Keys()))
		}

		// Build a deliberately mismatched base target (wrong Denial NSEC3, truncated published list,
		// non-empty latches/noPubs/algPubs) and verify alignTargetToOldSigned realigns everything.
		k0 := &captured.DNSSEC.Keys[0]
		pub0, err := dnssec.ParsePublicKey(k0.PublicKey)
		must(t, err)
		base := target{
			config:    dnssec.Config{Denial: dnssec.NSEC3},
			published: []dnssec.PublicKey{pub0},
			latches:   []spareRetireLatch{{key: k0, total: time.Hour}},
			noPubs:    []*store.DNSSECKey{k0},
			algPubs:   []algPubLatch{{key: k0, pub: pub0, total: time.Hour}},
		}
		aligned, ok := alignTargetToOldSigned(&captured, base, oldSigned)
		if !ok {
			t.Fatal("alignTargetToOldSigned returned false for valid same-algorithm NSEC oldSigned")
		}
		if aligned.config.Denial != dnssec.NSEC {
			t.Fatalf("aligned.config.Denial = %v, want NSEC", aligned.config.Denial)
		}
		if len(aligned.published) != 2 {
			t.Fatalf("aligned.published len = %d, want 2 distinct same-alg public keys", len(aligned.published))
		}
		if aligned.published[0] == aligned.published[1] {
			t.Fatalf("aligned.published contains duplicate key: %v", aligned.published)
		}
		if len(aligned.config.Keys) != 2 {
			t.Fatalf("aligned.config.Keys len = %d, want 2", len(aligned.config.Keys))
		}
		if len(aligned.latches) != 0 || len(aligned.noPubs) != 0 || len(aligned.algPubs) != 0 {
			t.Fatalf("expected transition latches cleared, got latches=%d noPubs=%d algPubs=%d",
				len(aligned.latches), len(aligned.noPubs), len(aligned.algPubs))
		}
		// StartWithOptions must succeed cleanly with zero structural delta.
		signing, err := dnssec.StartWithOptions(aligned.zone, aligned.config, dnssec.StartOptions{
			Published: aligned.published,
			Weighted:  aligned.weighted,
		}, oldSigned)
		if err != nil {
			t.Fatalf("StartWithOptions with aligned target failed: %v", err)
		}
		if signing.Missing() != 0 {
			t.Fatalf("expected 0 structural missing signatures for aligned oldSigned, got %d", signing.Missing())
		}

		// When z.Private has no private key covering an algorithm present in oldSigned's apex
		// DNSKEY RRset (e.g. after lost_private disposal), alignTargetToOldSigned must return false.
		noPriv := captured
		noPriv.DNSSEC.Keys = nil
		if _, ok := alignTargetToOldSigned(&noPriv, base, oldSigned); ok {
			t.Fatal("alignTargetToOldSigned returned true despite missing private keys for apex DNSKEY algorithm")
		}
	})
}
