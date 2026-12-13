package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// point is where the process was when it died. It is measured, from the last mark that it wrote,
// from the write-ahead log and from the shared memory file that it left: where it was meant to be
// killed counts for nothing.
type point int

const (
	firstStart point = iota
	upgradeStart
	laterStart
	betweenWrites
	beforeCommit
	duringCommit
	afterRecord
	writeCheckpoint
	closeStart
	closeCheckpoint
	closeEnd // the last one: see runner.enough
	pointCount
)

var pointNames = [pointCount]string{
	firstStart:      "first start, with the creation of the database",
	upgradeStart:    "start that migrates a database of an older schema",
	laterStart:      "start after an interruption, with the recovery of the log, or after a stop",
	betweenWrites:   "between two writes, or right after a start",
	beforeCommit:    "write, before the commit began",
	duringCommit:    "commit, before its record was in the log",
	afterRecord:     "commit, with its record in the log, before the confirmation",
	writeCheckpoint: "checkpoint at the end of a commit",
	closeStart:      "close, before the checkpoint",
	closeCheckpoint: "close, during the checkpoint",
	closeEnd:        "close, after the checkpoint",
}

// target is what an interruption aims at; see runner.drive.
type target int

const (
	aimStart target = iota
	aimIdle
	aimWrite
	aimCommit
	aimCheckpoint
	aimClose
	targetCount
)

// maxCheckpointSteps is how many steps may go by until one of them makes SQLite take the log to
// the database; after that, the one of the close serves.
const maxCheckpointSteps = 25

// runner interrupts writers and checks what they leave.
type runner struct {
	out        io.Writer
	newCommand func(context.Context, string) *exec.Cmd // a writer over a folder
	dir        string                                  // has the data folder of each life
	copies     string                                  // has the copy that each check opens
	keep       string                                  // gets the data folder of a failure, when not empty
	seed       uint64
	wanted     int // interruptions
	perPoint   int // the least in each point of the list, or the run fails
	perLife    int // interruptions of the same data folder

	plan    *rand.Rand               // the targets and the delays
	typical map[string]time.Duration // how long each thing takes here
	points  [pointCount]int
	partial int // interruptions that left a part of a transaction in the log
	total   int
	stops   int // clean ones
	steps   int
}

// life is a data folder, from its creation on.
type life struct {
	number  int
	dir     string
	m       *model
	local   store.ServerID // zero until it is known
	old     bool           // it began with a database of an older schema
	started bool           // a start ended already
	pending *step
	checked int // the steps of the model whose batches were compared whole
}

func (r *runner) run(ctx context.Context) error {
	start := time.Now()
	r.plan = rand.New(rand.NewPCG(r.seed, 1)) //nolint:gosec // G404: the test needs numbers that repeat
	r.typical = map[string]time.Duration{}
	for number := 1; !r.enough(); number++ {
		if r.total >= 2*r.wanted {
			r.report(time.Since(start))
			return fmt.Errorf("after %d interruptions, some point has less than %d; see above", r.total, r.perPoint)
		}
		l := &life{number: number, dir: filepath.Join(r.dir, fmt.Sprintf("life-%d", number)), m: newModel(), old: number%4 == 0}
		if err := r.live(ctx, l); err != nil {
			return r.failure(l, err)
		}
		if err := os.RemoveAll(l.dir); err != nil {
			return err
		}
	}
	r.report(time.Since(start))
	return nil
}

// enough reports whether there were interruptions enough, in all and in each point. The last point
// lasts for the removal of two files: what it gets is shown, and not required.
func (r *runner) enough() bool {
	for _, n := range r.points[:closeEnd] {
		if n < r.perPoint {
			return false
		}
	}
	return r.total >= r.wanted
}

// live makes the interruptions of a life, each one over what the one before left.
func (r *runner) live(ctx context.Context, l *life) error {
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	if l.old {
		var err error
		if l.local, err = makeOldDatabase(ctx, l.dir); err != nil {
			return fmt.Errorf("make a database of the older schema: %w", err)
		}
	}
	for before := r.total; r.total < before+r.perLife; {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err := r.round(ctx, l); err != nil {
			return err
		}
	}
	l.checked = 0 // at the end, all the batches again
	return r.verify(ctx, l)
}

// round starts a writer, kills it somewhere and checks what it left.
func (r *runner) round(ctx context.Context, l *life) error {
	first := !l.started
	p, err := startWriter(ctx, r.newCommand, l.dir)
	if err != nil {
		return err
	}
	defer p.abandon()
	err = r.drive(p, l)
	killed := false
	if err == nil {
		killed, err = p.interrupted()
	}
	if err != nil {
		p.abandon()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		// What is in the database may say why.
		return errors.Join(err, r.verify(ctx, l))
	}
	if !killed {
		r.stops++
		return r.verify(ctx, l)
	}
	r.total++
	// Read now: the next start changes what is here.
	left, err := readLeft(l.dir)
	if err != nil {
		return err
	}
	if left.wal.loose > 0 {
		r.partial++
	}
	steps := len(l.m.done)
	if err := r.verify(ctx, l); err != nil {
		return err
	}
	switch {
	case p.opened:
		r.points[where(p.last.mark, len(l.m.done) > steps, left, p.openedWith)]++
	case !first:
		r.points[laterStart]++
	case l.old:
		r.points[upgradeStart]++
	default:
		r.points[firstStart]++
	}
	return nil
}

// where tells the point of a process whose start had ended, from its last mark, from whether the
// batch in progress was in the database, and from what the process left.
func where(mark string, recorded bool, left leftovers, opened checkpoint) point {
	running := left.checkpoint.running(opened)
	switch {
	case mark == markBegin:
		return beforeCommit
	case mark == markCommit && !recorded:
		return duringCommit
	case mark == markCommit && running:
		return writeCheckpoint
	case mark == markCommit:
		return afterRecord
	case mark == markClosing && running:
		return closeCheckpoint
	case mark == markClosed, mark == markClosing && (!left.hasLog || left.wal.frames > 0 && int(left.checkpoint.done) == left.wal.frames):
		return closeEnd
	case mark == markClosing:
		return closeStart
	}
	return betweenWrites
}

// drive takes a writer to the point that it draws, and kills it there. The delays are drawn too, up to a
// little more than what each thing has taken so far: so the signal may come at any moment of
// it, and also after it. One writer in a few is left to close the store.
func (r *runner) drive(p *process, l *life) error {
	each := func(e event) error { return r.heard(p, l, e) }
	aim := target(r.plan.IntN(int(targetCount)))
	if !l.started && r.plan.IntN(3) > 0 {
		aim = aimStart
	}
	if err := p.until(markStart, each); err != nil {
		return err
	}
	if aim == aimStart {
		r.wait(startName(l), r.plan.Float64())
		return p.kill(each)
	}
	if err := p.until(markOpened, each); err != nil {
		return err
	}
	for range r.plan.IntN(4) {
		if err := r.ask(p, l, markDone, each); err != nil {
			return err
		}
	}
	if r.plan.IntN(4) == 0 {
		if err := errors.Join(p.send(command{Check: true}), p.until(markChecked, each)); err != nil {
			return err
		}
	}

	switch aim {
	case aimIdle:
		pause(time.Duration(r.plan.IntN(int(time.Millisecond))))
		return p.kill(each)
	case aimWrite:
		if err := r.ask(p, l, markBegin, each); err != nil {
			return err
		}
		r.wait("prepare "+l.pending.size(), r.plan.Float64())
		return p.kill(each)
	case aimCommit:
		if err := r.ask(p, l, markCommit, each); err != nil {
			return err
		}
		// The log is written at the beginning, and most of the time goes to waiting for the disk.
		r.wait("commit "+l.pending.size(), math.Pow(r.plan.Float64(), 3))
		return p.kill(each)
	case aimCheckpoint:
		for range maxCheckpointSteps {
			if err := r.ask(p, l, markCommit, each); err != nil {
				return err
			}
			running, err := r.sawCheckpoint(p, l, each)
			if err != nil {
				return err
			}
			if running {
				p.checkpointAt = time.Now()
				r.wait("checkpoint", r.plan.Float64())
				return p.kill(each)
			}
		}
	}
	if err := errors.Join(p.stdin.Close(), p.until(markClosing, each)); err != nil {
		return err
	}
	if r.plan.IntN(6) == 0 {
		return p.drain(each)
	}
	r.wait("close", r.plan.Float64())
	return p.kill(each)
}

// ask sends the next step of the script, and waits for a mark of it.
func (r *runner) ask(p *process, l *life, mark string, each func(event) error) error {
	l.pending = nextStep(r.seed, l.number, l.m)
	if err := p.send(command{Step: l.pending}); err != nil {
		return err
	}
	return p.until(mark, each)
}

// sawCheckpoint waits until SQLite begins to take the log to the database, or the step ends.
func (r *runner) sawCheckpoint(p *process, l *life, each func(event) error) (bool, error) {
	for {
		select {
		case e, ok := <-p.events:
			if !ok {
				return false, p.unexpectedEnd(markDone)
			}
			p.last = e
			if err := each(e); err != nil || e.mark == markDone {
				return false, err
			}
		default:
			c, err := readCheckpoint(filepath.Join(l.dir, shmFile))
			if err != nil || c.running(p.openedWith) {
				return err == nil, err
			}
			time.Sleep(50 * time.Microsecond)
		}
	}
}

// heard does what a mark of the writer asks for.
func (r *runner) heard(p *process, l *life, e event) error {
	switch e.mark {
	case markOpened:
		id, err := strconv.ParseUint(e.text, 16, 64)
		if err != nil {
			return err
		}
		if l.local != 0 && l.local != store.ServerID(id) {
			return fmt.Errorf("the identity of the server changed from %s to %s", l.local, e.text)
		}
		r.learn(startName(l), e.at.Sub(p.since))
		l.local, l.started, p.opened = store.ServerID(id), true, true
		// The writer does nothing until it is asked to.
		if p.openedWith, err = readCheckpoint(filepath.Join(l.dir, shmFile)); err != nil {
			return err
		}
	case markCommit:
		if !p.opened {
			return nil // of a migration: the start goes on
		}
		r.learn("prepare "+l.pending.size(), e.at.Sub(p.since))
	case markDone:
		version, err := store.ParseVersion(e.text)
		if err != nil {
			return err
		}
		if l.pending.Origin == 0 && !l.m.last.Less(version) {
			return fmt.Errorf("the last version seen went back: %s got version %s, and %s was there already", l.pending.Author, e.text, l.m.last)
		}
		r.learn("commit "+l.pending.size(), e.at.Sub(p.since))
		if !p.checkpointAt.IsZero() {
			r.learn("checkpoint", e.at.Sub(p.checkpointAt))
		}
		l.m.apply(l.pending, version, l.local)
		l.pending = nil
		r.steps++
	case markClosed:
		r.learn("close", e.at.Sub(p.since))
	}
	p.since = e.at
	return nil
}

// startName is the name of the next start of a life, for learn: they take different times.
func startName(l *life) string {
	switch {
	case l.started:
		return "later start"
	case l.old:
		return "upgrade start"
	}
	return "first start"
}

// size is the name of the size of a step, for learn.
func (s *step) size() string {
	if len(s.Changes) > 50 {
		return "big"
	}
	return "small"
}

// learn follows the median of how long something takes. A mean would follow the few times, in a
// busy machine, that take a hundred times longer, and then most signals would come too late.
func (r *runner) learn(name string, took time.Duration) {
	before, known := r.typical[name]
	switch {
	case known && took > before:
		took = before * 11 / 10
	case known:
		took = before * 9 / 10
	}
	r.typical[name] = took
}

// wait waits a part, from 0 to 1, of a little more than the time that something takes.
func (r *runner) wait(name string, part float64) {
	typical, ok := r.typical[name]
	if !ok {
		typical = 10 * time.Millisecond
	}
	pause(time.Duration(part * 1.2 * float64(typical)))
}

// pause waits d, also when it is too short for a timer to tell.
func pause(d time.Duration) {
	start := time.Now()
	if d > 2*time.Millisecond {
		time.Sleep(d - time.Millisecond)
	}
	for time.Since(start) < d {
		runtime.Gosched()
	}
}

// verify checks a copy of the data folder, and leaves the folder as it is: the next writer starts
// over what the interruption left, and not over what the check repaired.
func (r *runner) verify(ctx context.Context, l *life) error {
	if err := os.RemoveAll(r.copies); err != nil {
		return err
	}
	if err := copyFolder(l.dir, r.copies); err != nil {
		return err
	}
	if _, err := check(ctx, r.copies, l.m, l.local, l.pending, l.checked); err != nil {
		return err
	}
	l.pending, l.checked = nil, len(l.m.done)
	if l.old {
		return checkSchemaCopy(ctx, r.copies)
	}
	return nil
}

func (r *runner) report(took time.Duration) {
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(r.out, "crash: "+format+"\n", args...) }
	say("%d interruptions, %d clean stops and %d confirmed steps in %v (seed %d)", r.total, r.stops, r.steps, took.Round(time.Second), r.seed)
	for i, n := range r.points {
		say("%5d  %s", n, pointNames[i])
	}
	say("%d of them left a part of a transaction in the write-ahead log", r.partial)
}

// failure adds to an error what is needed to look into it.
func (r *runner) failure(l *life, err error) error {
	err = fmt.Errorf("interruption %d, life %d after %d steps, seed %d: %w", r.total, l.number, len(l.m.done), r.seed, err)
	if r.keep != "" {
		kept := filepath.Join(r.keep, "data")
		err = errors.Join(err, copyFolder(l.dir, kept))
	}
	return err
}
