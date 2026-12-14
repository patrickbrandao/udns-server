package server

import (
	"errors"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// TestCheckClock tells a clock that cannot be right.
func TestCheckClock(t *testing.T) {
	const day = 24 * time.Hour
	built := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		what        string
		built, last time.Time
		now         time.Time
		want        string
	}{
		{"right", built, built.Add(5 * day), built.Add(6 * day), ""},
		{"the last change of a server a day ahead", built, built.Add(5 * day), built.Add(4 * day), ""},
		{"1970", built, time.Time{}, time.Unix(0, 0), "error the clock of this server is behind"},
		{"before the program", built, time.Time{}, built.Add(-3 * day), "error the clock of this server is behind"},
		{"before the last change", built, built.Add(50 * day), built.Add(40 * day), "error the clock of this server is behind"},
		{"ten years later", built, built.Add(50 * day), built.Add(3650 * day), "warn the clock of this server is more than a year after"},
		{"no changes for months", built, built.Add(50 * day), built.Add(300 * day), ""},
		{"nothing to compare with", time.Time{}, time.Time{}, time.Unix(0, 0), ""},
	} {
		f := &fakeStore{zones: dns.NewZones(nil)}
		if !test.last.IsZero() {
			f.last = store.VersionAt(test.last)
		}
		l := &logs{}
		tun := defaultSignerTuning()
		clock, ran := sharedClock{t: test.now}, time.Duration(0)
		tun.now, tun.running = clock.now, func() time.Duration { return ran }
		s := newSigner(SignerOptions{Store: f, Logger: l, Built: test.built}, tun)
		s.checkClock(t.Context())
		x := &signing{log: l}
		if test.want == "" && len(l.lines) > 0 || test.want != "" && (len(l.lines) != 1 || !x.logged(test.want)) {
			t.Errorf("%s: %s", test.what, l.lines)
		}
		told := len(l.lines)
		for range 23 {
			clock.add(time.Hour)
			ran += time.Hour
			s.checkClock(t.Context())
		}
		if len(l.lines) != told {
			t.Errorf("%s: told again: %s", test.what, l.lines)
		}
		clock.add(time.Hour)
		ran += time.Hour
		s.checkClock(t.Context())
		if len(l.lines) != 2*told {
			t.Errorf("%s: after a day: %s", test.what, l.lines)
		}
		l.lines = nil
		clock.add(clockJump)
		s.checkClock(t.Context())
		if len(l.lines) > 0 {
			t.Errorf("%s: a clock that is a bit off: %s", test.what, l.lines)
		}
		clock.add(-clockJump - time.Second)
		f.err = errors.New("broken") // which other parts tell
		s.checkClock(t.Context())
		if len(l.lines) != 1 || !x.logged("warn the clock of the system jumped", "-1m1s") {
			t.Errorf("%s: a jump: %s", test.what, l.lines)
		}
	}
}

// With the real clock, what is kept is only the one of the system: time.Now has also another one, which does not jump.
func TestRealClock(t *testing.T) {
	s := newSigner(SignerOptions{Store: &fakeStore{zones: dns.NewZones(nil)}, Logger: &logs{}}, defaultSignerTuning())
	s.checkClock(t.Context())
	if wall := s.clock.wall; wall.IsZero() || wall != wall.Round(0) { //nolint:revive // Equal would not see the difference
		t.Errorf("%s", wall)
	}
}
