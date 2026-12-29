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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// point is where the process was when it died. It is measured, from the last mark that it wrote and from
// the files that it left: where it was meant to be killed counts for nothing.
type point int

const (
	firstStart point = iota
	firstSchema
	upgradeCopy
	upgradeMigration
	upgradeEnd
	recoveryBefore
	recoveryDuring
	recoveryAfter
	cleanStart
	betweenWrites
	beforeCommit
	duringCommit
	afterRecord
	writeCheckpoint
	closeStart
	closeCheckpoint
	closeEnd
	pointCount
)

var pointNames = [pointCount]string{
	firstStart:       "first start, before the database had tables",
	firstSchema:      "first start, with the tables made, or a part of them",
	upgradeCopy:      "start that migrates a database of an older schema, before its copy was whole",
	upgradeMigration: "the same, with the copy, before the migration",
	upgradeEnd:       "the same, after the migration",
	recoveryBefore:   "start after an interruption, before the recovery of the log",
	recoveryDuring:   "the same, during the recovery of the log",
	recoveryAfter:    "the same, after the recovery of the log",
	cleanStart:       "start after a stop, without a log",
	betweenWrites:    "between two writes, or right after a start",
	beforeCommit:     "write, before the commit began",
	duringCommit:     "commit, before its record was in the log",
	afterRecord:      "commit, with its record in the log, before the confirmation",
	writeCheckpoint:  "checkpoint at the end of a commit",
	closeStart:       "close, before the checkpoint",
	closeCheckpoint:  "close, during the checkpoint",
	closeEnd:         "close, after the checkpoint",
}

// brief has the points that are over so soon that no minimum is required: what they get is shown.
var brief = map[point]bool{upgradeEnd: true, recoveryDuring: true, closeEnd: true}

// path is something that the script makes happen, or that an interruption finds, and that has to be
// there as often as each point: without it, a part of the product is not tested. All but the last one depend on
// the script alone, and a run without enough of them fails.
type path int

const (
	receivedAgain path = iota
	broughtPrivate
	outOfOrder
	editOld
	editWaiting
	editLate
	restored
	zoneReserve
	accountReserve
	zoneWithLinks
	accountWithLinks
	zoneRevived
	crowding
	refilling
	withReserve
	withMissing
	withDropped
	withoutEffect
	withTopCNAME
	partOfTransaction
	pathCount
)

var pathNames = [pathCount]string{
	receivedAgain:     "batches received again",
	broughtPrivate:    "of them, with a private part that was missing",
	outOfOrder:        "batches that arrived after a later one of the same server",
	editOld:           "edits refused because an item changed after it was read",
	editWaiting:       "edits refused because a private part had not arrived",
	editLate:          "edits refused after a part of them was written",
	restored:          "restorations of a batch",
	zoneReserve:       "deletions or new creations of a zone that voided changes in reserve",
	accountReserve:    "the same, of an account",
	zoneWithLinks:     "deletions or new creations of a zone with TSIG keys or permissions",
	accountWithLinks:  "the same, of an account",
	zoneRevived:       "deletions or new creations of a zone that brought back a set that had lost to an incompatible one of its name",
	crowding:          "batches with a change of an item whose reserve had no more room",
	refilling:         "deletions that made room in a full reserve, with changes to come back to it",
	withReserve:       "interruptions with changes in reserve in the database",
	withMissing:       "interruptions with a private part still to arrive",
	withDropped:       "interruptions with sets of deleted zones in the history",
	withoutEffect:     "interruptions with a set that lost to an incompatible one of its name",
	withTopCNAME:      "interruptions with a CNAME at the top of a zone, which is never in use",
	partOfTransaction: "interruptions that left a part of a transaction in the write-ahead log",
}

// refusals has the path of each reason for refusing an edit.
var refusals = map[string]path{refusedOld: editOld, refusedWaiting: editWaiting, refusedLate: editLate}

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

// oldEvery is how often a data folder begins with a database of an older schema, and crowdEvery how often it begins
// with a full reserve, which is never one of those: see makeCrowd.
const (
	oldEvery   = 2
	crowdEvery = 5
)

func startsOld(number int) bool { return number%oldEvery == 0 && !startsCrowded(number) }

func startsCrowded(number int) bool { return number%crowdEvery == crowdEvery-1 }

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
	wanted     int           // interruptions
	perPoint   int           // the least in each path, or the run fails, and in each point: see lacking
	perLife    int           // interruptions of the same data folder
	patience   time.Duration // the one of the writers, when not zero

	plan    *rand.Rand               // the targets and the delays
	typical map[string]time.Duration // how long each thing takes here
	points  [pointCount]int
	paths   [pathCount]int
	total   int
	stops   int // clean ones
	steps   int
	crowdID store.ServerID // of the folder of makeCrowd, when it was made
}

// life is a data folder, from its creation on.
type life struct {
	number  int
	dir     string
	m       *model
	local   store.ServerID // zero until it is known
	old     bool           // it began with a database of an older schema
	started bool           // a start ended already
	stopped bool           // the last writer closed the store
	pending *step
	again   *step // to send next: see runner.ask
	// recorded: the last check found the step in progress in the database.
	recorded bool
	checked  int             // the steps of the model whose batches were compared whole
	seen     map[string]bool // see runner.inspect
}

func (r *runner) run(ctx context.Context) error {
	start := time.Now()
	r.plan = rand.New(rand.NewPCG(r.seed, 1)) //nolint:gosec // G404: the test needs numbers that repeat
	r.typical = map[string]time.Duration{}
	for number := 1; !r.enough(); number++ {
		if r.total >= 2*r.wanted {
			break
		}
		l := &life{number: number, dir: filepath.Join(r.dir, fmt.Sprintf("life-%d", number)), m: newModel(), seen: map[string]bool{}, old: startsOld(number)}
		err := r.live(ctx, l)
		if ctx.Err() != nil {
			// What was going on failed because of that, and the folder has nothing to look for.
			return fmt.Errorf("stopped before the end, after %d interruptions with nothing wrong: %w", r.total, context.Cause(ctx))
		}
		if err != nil {
			return r.failure(l, err)
		}
		for p, n := range l.m.paths {
			r.paths[p] += n
		}
		if err := os.RemoveAll(l.dir); err != nil {
			return err
		}
	}
	r.report(time.Since(start))
	if slices.Min(r.paths[:partOfTransaction]) < r.perPoint {
		return fmt.Errorf("after %d interruptions, some path has less than %d; see above", r.total, r.perPoint)
	}
	if r.perPoint > 0 && r.inWrites() == 0 {
		return fmt.Errorf("none of the %d interruptions fell in a write or in its commit, so the run proves nothing of them", r.total)
	}
	return nil
}

// inWrites returns how many interruptions found the process from the beginning of a write to the confirmation of
// its commit, which is what the whole run is for. A checkpoint comes after the commit, and does not count.
func (r *runner) inWrites() int {
	return r.points[beforeCommit] + r.points[duringCommit] + r.points[afterRecord]
}

// enough reports whether there were interruptions enough, in all, in each point and of each path.
func (r *runner) enough() bool {
	return r.total >= r.wanted && slices.Min(r.paths[:]) >= r.perPoint && len(r.lacking()) == 0
}

// lacking returns the points with too few interruptions, and partOfTransaction as the one where it happens. How many
// there are depends on how the machine shares its time, so in the second half of a run the interruptions
// look for them (seek), and when they are not found the report says it and the run passes: a point that
// was not reached is no defect of the product. Only with none of the points of a write (inWrites) it fails.
func (r *runner) lacking() (out []point) {
	for i, n := range r.points {
		if p := point(i); n < r.perPoint && !brief[p] || p == duringCommit && r.paths[partOfTransaction] < r.perPoint {
			out = append(out, p)
		}
	}
	return out
}

// aims says how to get to each point: the target and, for the ones of a start, the part of it.
var aims = [pointCount]struct {
	target     target
	from, upTo float64
}{
	firstStart:       {aimStart, 0, 0.5},
	firstSchema:      {aimStart, 0.3, 1},
	upgradeCopy:      {aimStart, 0, 0.5},
	upgradeMigration: {aimStart, 0.4, 1},
	upgradeEnd:       {aimStart, 0.7, 1},
	recoveryBefore:   {aimStart, 0, 0.2},
	recoveryDuring:   {aimStart, 0.2, 0.8},
	recoveryAfter:    {aimStart, 0.6, 1},
	cleanStart:       {aimStart, 0, 1},
	betweenWrites:    {target: aimIdle},
	beforeCommit:     {target: aimWrite},
	duringCommit:     {target: aimCommit},
	afterRecord:      {target: aimCommit},
	writeCheckpoint:  {target: aimCheckpoint},
	closeStart:       {target: aimClose},
	closeCheckpoint:  {target: aimClose},
	closeEnd:         {target: aimClose},
}

// reachable reports whether the next interruption of a life may be at a point.
func (l *life) reachable(p point) bool {
	switch p {
	case firstStart, firstSchema:
		return !l.started && !l.old
	case upgradeCopy, upgradeMigration, upgradeEnd:
		return !l.started && l.old
	case recoveryBefore, recoveryDuring, recoveryAfter:
		return l.started && !l.stopped
	case cleanStart:
		return l.stopped
	}
	return l.started
}

// seek returns a point to look for, if there is any that the life can get to.
func (r *runner) seek(l *life) (p point, ok bool) {
	if r.total < r.wanted/2 || r.total < r.wanted && r.plan.IntN(2) == 0 {
		return 0, false
	}
	points := slices.DeleteFunc(r.lacking(), func(p point) bool { return !l.reachable(p) })
	if len(points) == 0 {
		return 0, false
	}
	return points[r.plan.IntN(len(points))], true
}

// needsNewLife reports whether all that is missing is in the first start of a folder.
func (r *runner) needsNewLife() bool {
	lacking := r.lacking()
	return r.total >= r.wanted && len(lacking) > 0 && slices.Max(lacking) <= upgradeEnd && slices.Min(r.paths[:]) >= r.perPoint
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
	if startsCrowded(l.number) {
		var err error
		if l.local, err = r.makeCrowd(ctx, l.dir); err != nil {
			return fmt.Errorf("make a database with a full reserve: %w", err)
		}
		l.m, l.started, l.stopped = crowdModel(l.local), true, true
		l.checked = len(l.m.done)
	}
	for before := r.total; r.total < before+min(r.perLife, r.wanted) && (r.total == before || !r.needsNewLife()); {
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
	before, err := readLeft(l.dir)
	if err != nil {
		return err
	}
	p, err := startWriter(ctx, r.newCommand, l.dir)
	if err != nil {
		return err
	}
	if r.patience > 0 {
		p.patience = r.patience
	}
	defer p.abandon()
	err = r.drive(ctx, p, l)
	killed := false
	if err == nil {
		killed, err = p.interrupted()
	}
	if err != nil {
		p.abandon()
		// What is in the database may say why, if it is not what the error is of already.
		if found := r.verify(ctx, l); found != nil && found.Error() != err.Error() {
			err = errors.Join(err, found)
		}
		return err
	}
	if !killed {
		r.stops++
		l.stopped = true
		return r.verify(ctx, l)
	}
	r.total++
	// Read now: the next start changes what is here.
	left, err := readLeft(l.dir)
	if err != nil {
		return err
	}
	if left.wal.loose > 0 {
		r.paths[partOfTransaction]++
	}
	if err := r.verify(ctx, l); err != nil {
		return err
	}
	if p.opened {
		r.points[where(p.last.mark, l.recorded, left, p.openedWith)]++
	} else {
		r.points[startPoint(first, l.old, before, left)]++
	}
	r.look(l.m)
	return nil
}

// look counts what the database has after an interruption.
func (r *runner) look(m *model) {
	for _, p := range m.has() {
		r.paths[p]++
	}
}

// has returns the paths that can be seen in what the database has to have.
func (m *model) has() (out []path) {
	if len(m.reserved()) > 0 {
		out = append(out, withReserve)
	}
	if len(m.waiting()) > 0 {
		out = append(out, withMissing)
	}
	for id := range m.dropped {
		if id.table == "dropped_rrset" && id.key.Zone != crowdSet.Zone {
			out = append(out, withDropped)
			break
		}
	}
	lost, top := false, false
	for k := range m.facts {
		if k.Kind == store.KindRRset && k.Type == dns.TypeCNAME && !m.allActive(k) {
			lost, top = lost || k.Name != k.Zone, top || k.Name == k.Zone
		}
	}
	if lost {
		out = append(out, withoutEffect)
	}
	if top {
		out = append(out, withTopCNAME)
	}
	return out
}

// inspect checks what the writer has done, without an interruption, the first time in a life that
// the database has something of has, that a zone or an account is deleted, or that a batch is received
// again. A later step may hide what went wrong, or show only a consequence of it. The writer does
// nothing until the next command, so that a copy of the files is whole.
func (r *runner) inspect(ctx context.Context, l *life) error {
	var has []string
	for _, p := range l.m.has() {
		has = append(has, pathNames[p])
	}
	if l.m.lastAgain {
		has = append(has, pathNames[receivedAgain])
	}
	for owner := range l.m.floor {
		has = append(has, string(owner.Kind))
	}
	first := false
	for _, what := range has {
		first = first || !l.seen[what]
		l.seen[what] = true
	}
	if !first {
		return nil
	}
	return r.verify(ctx, l)
}

// startPoint tells the point of a process whose start had not ended, from what was there before it and
// from what it left. first says that no start of the folder had ended, and old that the folder began with a
// database of schema version 1.
func startPoint(first, old bool, before, left leftovers) point {
	switch {
	case first && old && !left.copied:
		return upgradeCopy
	case first && old && left.schema <= max(1, before.schema):
		return upgradeMigration
	case first && old:
		return upgradeEnd
	case first && left.schema == 0:
		return firstStart
	case first:
		return firstSchema
	case !before.hasLog:
		return cleanStart
	case before.indexTime.Equal(left.indexTime):
		return recoveryBefore
	case !left.indexed:
		return recoveryDuring
	}
	return recoveryAfter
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
func (r *runner) drive(ctx context.Context, p *process, l *life) error {
	each := func(e event) error { return r.heard(p, l, e) }
	aim := target(r.plan.IntN(int(targetCount)))
	if l.stopped || !l.started && r.plan.IntN(10) > 0 {
		aim = aimStart // there are few starts of these kinds
	}
	sought, seeking := r.seek(l)
	if seeking {
		aim = aims[sought].target
	}
	if _, known := r.typical[startName(l)]; !known && aim == aimStart {
		aim = aimIdle // to know how long it takes
	}
	l.stopped = false
	if err := p.until(markStart, each); err != nil {
		return err
	}
	if aim == aimStart {
		part := r.plan.Float64()
		switch r.plan.IntN(3) { // the beginning and the end are the parts that are over the soonest
		case 0:
			part = math.Pow(part, 6)
		case 1:
			part = (1 + part) / 2
		}
		if seeking {
			part = aims[sought].from + r.plan.Float64()*(aims[sought].upTo-aims[sought].from)
		}
		r.wait(startName(l), part)
		return p.kill(each)
	}
	if err := p.until(markOpened, each); err != nil {
		return err
	}
	for range r.plan.IntN(4) {
		if err := r.ask(p, l, markDone, each); err != nil {
			return err
		}
		if err := r.inspect(ctx, l); err != nil {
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
		r.wait("commit "+l.pending.size(), math.Pow(r.plan.Float64(), 5))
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
			if err := r.inspect(ctx, l); err != nil {
				return err
			}
		}
	}
	if err := errors.Join(p.stdin.Close(), p.until(markClosing, each)); err != nil {
		return err
	}
	if r.plan.IntN(3) == 0 {
		return p.drain(each)
	}
	part := r.plan.Float64()
	if r.plan.IntN(3) == 0 { // the checkpoint begins soon
		part = math.Pow(part, 5)
	}
	r.wait("close", part)
	return p.kill(each)
}

// ask sends the next step of the script, and waits for a mark of it. An edit to refuse is never
// confirmed: to wait for a commit, it goes on to the next step.
//
// After an interruption that left a batch of another server in the database, that server does not know
// of it, and sends the same batch again before any other step.
func (r *runner) ask(p *process, l *life, mark string, each func(event) error) error {
	for {
		if l.pending, l.again = l.again, nil; l.pending == nil {
			l.pending = nextStep(r.seed, l.number, l.m)
		}
		if l.pending.Origin == 0 {
			l.m.passed()
			l.pending.Asked = uint64(time.Now().UnixMilli())
		}
		if err := p.send(command{Step: l.pending}); err != nil {
			return err
		}
		if l.pending.Refused == "" || mark == markBegin {
			return p.until(mark, each)
		}
		if err := p.until(markRefused, each); err != nil || mark == markDone {
			return err
		}
	}
}

// sawCheckpoint waits until SQLite begins to take the log to the database, or the step ends.
func (r *runner) sawCheckpoint(p *process, l *life, each func(event) error) (bool, error) {
	for deadline := time.Now().Add(p.patience); ; {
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
			if time.Now().After(deadline) {
				return false, p.silence()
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
	case markBegin:
		p.asked = false
	case markCommit:
		if !p.opened {
			return nil // of a migration: the start goes on
		}
		if l.pending == nil {
			return fmt.Errorf("the store committed a transaction after %s, and nothing was asked for", l.m.lastStep)
		}
		p.asked = true
		r.learn("prepare "+l.pending.size(), e.at.Sub(p.since))
	case markRefused:
		l.m.apply(l.pending, store.Version{}, l.local)
		l.pending = nil
		r.steps++
	case markDone:
		if !p.asked {
			return fmt.Errorf("the store confirmed %s, and no transaction was committed for it", l.pending.what())
		}
		text, known, _ := strings.Cut(e.text, " ")
		version, err := store.ParseVersion(text)
		if err != nil {
			return err
		}
		switch {
		case l.pending.Origin == 0 && !l.m.last.Less(version):
			return fmt.Errorf("the last version seen went back: %s got version %s, and %s was there already", l.pending.what(), text, l.m.last)
		case l.pending.Origin != 0 && version != l.pending.Version:
			return fmt.Errorf("%s got version %s, not %s", l.pending.what(), text, l.pending.Version)
		case known != strconv.FormatBool(l.pending.Again):
			return fmt.Errorf("%s: for the store, the batch was there already: %s", l.pending.what(), known)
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
	var from int
	if l.old {
		before, err := readLeft(r.copies)
		if err != nil {
			return err
		}
		from = before.schema
	}
	recorded, err := check(ctx, r.copies, l.m, l.local, l.pending, l.checked)
	if err != nil {
		return err
	}
	if recorded && l.pending.Origin != 0 {
		l.again = l.pending.again()
		l.again.extra = true
	}
	l.pending, l.checked, l.recorded = nil, len(l.m.done), recorded
	if l.old {
		return checkSchemaCopy(ctx, r.copies, from)
	}
	return nil
}

func (r *runner) report(took time.Duration) {
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(r.out, "crash: "+format+"\n", args...) }
	say("%d interruptions, %d clean stops and %d confirmed steps in %v (seed %d)", r.total, r.stops, r.steps, took.Round(time.Second), r.seed)
	for i, n := range r.points {
		say("%5d  %s", n, pointNames[i])
	}
	for i, n := range r.paths {
		say("%5d  %s", n, pathNames[i])
	}
	for _, p := range r.lacking() {
		say("NOTE: %d interruptions were looked for, and did not come, here: %s", r.perPoint, pointNames[p])
	}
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
