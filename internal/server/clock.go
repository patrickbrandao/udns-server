package server

import (
	"context"
	"time"

	"github.com/patrickbrandao/udns-server/internal/log"
)

// Limits of what the clock of the system may say. A signature has two instants in it, so with a clock that is
// wrong the resolvers refuse everything that this server signs, and nothing here shows it.
const (
	// clockBehind is how long before a change that is already in the database the clock may be. The group takes the
	// ones of servers that are up to a day ahead (specs/007).
	clockBehind = 25 * time.Hour
	// clockAhead is how long after the last change, or after the program was made, the clock is told to be odd.
	clockAhead = 366 * 24 * time.Hour
	// clockJump is how much the clock may move by itself, apart from the time that passes.
	clockJump = time.Minute
)

// clockState is what the Signer knows of the clock of the system.
type clockState struct {
	// wall and running are from the last look at it.
	wall    time.Time
	running time.Duration
	checked time.Duration // when checkClock last read the database
	told    time.Duration // when it last told something
	problem string
}

// checkClock tells when the clock of the system cannot be right. It stops nothing: if what is wrong is what it
// is compared to, the signatures are good.
func (s *Signer) checkClock(ctx context.Context) {
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	// Without what time.Now adds to the clock of the system, with which a jump would not be seen.
	now, running := s.tuning.now().Round(0), s.tuning.running()
	c := &s.clock
	first := c.wall.IsZero()
	moved := now.Sub(c.wall) - (running - c.running)
	c.wall, c.running = now, running
	if !first && moved.Abs() > clockJump {
		s.log.Log(log.TypeService, log.LevelWarn, "the clock of the system jumped; what was signed is signed again if it has to be",
			log.String("by", moved.Round(time.Second).String()), log.String("now", now.UTC().Format(time.RFC3339)))
	} else if !first && running-c.checked < s.tuning.repeat {
		return
	}
	last, err := s.store.LastVersion(ctx)
	if err != nil {
		return // other parts tell what is wrong with the database
	}
	c.checked = running
	newest := s.built
	if made := time.UnixMilli(int64(last.Time)); !last.IsZero() && made.After(newest) { //nolint:gosec // G115: up to the year 2106
		newest = made
	}
	level, problem := log.LevelError, ""
	switch {
	case newest.IsZero():
	case now.Before(newest.Add(-clockBehind)):
		problem = "the clock of this server is behind what it already knows, or was ahead before: if it is wrong now, the resolvers refuse " +
			"its signatures; check it"
	case now.After(newest.Add(clockAhead)):
		level, problem = log.LevelWarn, "the clock of this server is more than a year after its last change: if it is wrong, the resolvers refuse its "+
			"signatures; check it"
	}
	if problem != "" && (problem != c.problem || running-c.told >= 24*s.tuning.repeat) {
		c.told = running
		s.log.Log(log.TypeService, level, problem, log.String("now", now.UTC().Format(time.RFC3339)), log.String("last", newest.UTC().Format(time.RFC3339)))
	}
	c.problem = problem
}
