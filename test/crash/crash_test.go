package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// The test binary is also the writer that the tests kill.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == writerCommand {
		if err := writerMain(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testWriter(ctx context.Context, dir string) *exec.Cmd {
	cmd := writerProcess(ctx, dir)
	// With -race, a process waits one second before it ends, unless told otherwise.
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
	return cmd
}

// A short run of what `make check-full` does for longer. Which points it reaches is up to the
// machine, so none is required here.
func TestInterruptions(t *testing.T) {
	var out bytes.Buffer
	r := &runner{out: &out, newCommand: testWriter, dir: t.TempDir(), copies: filepath.Join(t.TempDir(), "copy"),
		keep: t.TempDir(), seed: 80, wanted: 12, perLife: 3}
	if err := r.run(t.Context()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sum := 0
	for _, n := range r.points {
		sum += n
	}
	if r.total != 12 || sum != r.total || !strings.Contains(out.String(), "crash: 12 interruptions, ") {
		t.Errorf("%d interruptions, %d in the points:\n%s", r.total, sum, out.String())
	}
}

func TestArguments(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var out bytes.Buffer
	if err := crash(t.Context(), []string{"-n", "0", "-min", "0", "-seed", "7"}, &out, testWriter); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "crash: seed 7 ") {
		t.Errorf("the seed is not shown:\n%s", out.String())
	}
	for _, args := range [][]string{{"-nothing"}, {"more"}, {"-dir", "/nowhere/at/all"}} {
		if err := crash(t.Context(), args, io.Discard, testWriter); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

// A writer that does not do what it is asked to fails the run, with what it said and the folder.
func TestWriterFailure(t *testing.T) {
	// It answers each command as the writer does, and writes nothing to the database.
	const growing = "$(printf %032d $n)"
	answer := func(identity, version string) string {
		return "echo start; echo opened " + identity + "; n=100; while read command; do n=$((n + 1)); case $command in *Check*) echo checked ;; " +
			"*) echo begin; echo commit; echo done " + version + " ;; esac; done; echo closing; echo closed"
	}
	for _, c := range []struct{ name, script, want string }{
		{"it fails at the start", "echo start; echo no luck >&2; exit 3", "no luck"},
		{"it ends without a word", "exit 0", "ended before start"},
		{"another one killed it", "echo start; kill -9 $$", "signal: killed"},
		{"another identity", answer("00000000000000ff", growing), "the identity of the server changed"},
		{"no identity", "echo start; echo opened nothing; exec cat", "invalid syntax"},
		{"no version", answer("$identity", "nothing"), "a version has 32"},
		{"it confirms what it did not write", answer("$identity", growing), "(life 1 step 0) is not in the database"},
		{"a version that is not newer", answer("$identity", "00000000000000000000000000000000"), "the last version seen went back"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &runner{out: io.Discard, dir: t.TempDir(), copies: filepath.Join(t.TempDir(), "copy"), keep: t.TempDir(),
				seed: 1, wanted: 200, perLife: 200}
			r.newCommand = func(ctx context.Context, dir string) *exec.Cmd {
				s, err := store.Open(ctx, dir) // a good database, without any batch
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(ctx, "/bin/sh", "-c", c.script) //nolint:gosec // G204: a text of this test
				cmd.Env = append(os.Environ(), "identity="+s.ServerID().String())
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				return cmd
			}
			err := r.run(t.Context())
			if err == nil || !strings.Contains(err.Error(), "seed 1: ") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("the error is %v, without %q", err, c.want)
			}
			if _, err := os.Stat(filepath.Join(r.keep, "data", databaseFile)); err != nil {
				t.Errorf("the data folder was not kept: %v", err)
			}
		})
	}
}

// What is asked for depends on the seed, not on the number of times that a step is made again.
func TestScriptRepeats(t *testing.T) {
	encode := func(s *step) []byte {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	script := func(seed uint64) string {
		m := newModel()
		var out strings.Builder
		for number := range 30 {
			first := nextStep(seed, 2, m)
			if !bytes.Equal(encode(first), encode(nextStep(seed, 2, m))) {
				t.Fatalf("step %d changed", number)
			}
			out.Write(encode(first))
			version := first.Version
			if first.Origin == 0 {
				version = store.Version{Time: newer(m.last, store.Version{Time: 1 << 40}).Time + 1, Server: 1}
			}
			m.apply(first, version, 1)
		}
		return out.String()
	}
	five := script(5)
	if again := script(5); again != five {
		t.Error("the same seed gives other steps")
	}
	if script(6) == five {
		t.Error("another seed gives the same steps")
	}
}

// history is a data folder with the first steps of a script, made without interruption.
func history(t *testing.T, steps int) (dir string, m *model, local store.ServerID) {
	t.Helper()
	dir, m = t.TempDir(), newModel()
	s, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	for range steps {
		perform(t, s, m, nextStep(10, 2, m))
	}
	return dir, m, s.ServerID()
}

func perform(t *testing.T, s *store.Store, m *model, next *step) {
	t.Helper()
	var result store.Result
	var err error
	if next.Origin == 0 {
		result, err = s.Commit(t.Context(), next.edit())
	} else {
		result, err = s.Apply(t.Context(), next.batch())
	}
	if err != nil {
		t.Fatalf("%s: %v", next.Author, err)
	}
	m.apply(next, result.Version, s.ServerID())
}

func execute(t *testing.T, dir, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	result, err := db.ExecContext(t.Context(), query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if n, _ := result.RowsAffected(); n == 0 {
		t.Fatalf("%s changed nothing", query)
	}
}

// Each defect is planted in a good database, by hand, and the check has to name it.
func TestCheckFindsDefects(t *testing.T) {
	const steps = 25
	good, m, local := history(t, steps)
	if len(m.seq) != 3 || m.seq[local] == 0 || len(m.deleted) == 0 || len(m.items) < 50 {
		t.Fatalf("the script of this seed does not have everything: %v, %d deleted, %d items", m.seq, len(m.deleted), len(m.items))
	}
	last := m.done[steps-1]
	for _, c := range []struct {
		name, query, want string
		database          bool // the batches were compared before: what reads the file has to find it
	}{
		{"nothing", "", "", false},
		{"a confirmed batch is not there", "PRAGMA foreign_keys = OFF; DELETE FROM batch WHERE origin = x'" + last.origin.String() +
			"' AND seq = " + fmt.Sprint(last.seq), "the confirmed batch " + fmt.Sprint(last.seq) + " of server " + last.origin.String(), false},
		{"a confirmed batch has less changes", "DELETE FROM change WHERE version = x'" + last.version.String() + "' AND position = 0",
			"changes, not", false},
		{"a change of a confirmed batch has another value", "UPDATE change SET value = CAST(value || x'0003666f6f' AS BLOB) WHERE kind = 'rrset' AND value IS NOT NULL", "change ", false},
		{"a set is not there", "DELETE FROM rrset WHERE type = 16 AND name = (SELECT max(name) FROM rrset WHERE value IS NOT NULL AND type = 16)", "does not exist", false},
		{"a token that nobody made", "INSERT INTO item SELECT kind, zone, view, account, 'other', version, value, private, private_missing, " +
			"zone_created, account_created, floor, created, newest FROM item WHERE kind = 'dnssec-key' AND value IS NOT NULL LIMIT 1", "exists, with version", false},
		{"an item has the value of another one", "UPDATE item SET value = CAST('{}' AS BLOB) WHERE kind = 'zone' AND value IS NOT NULL", "has {}, not", false},
		{"an item has an older version", "UPDATE item SET version = created WHERE kind = 'zone'", "has version", false},
		{"the newest version of a zone went back", "UPDATE item SET newest = created WHERE kind = 'zone'", "newest version is", false},
		{"a set that should be in use is not", "UPDATE rrset SET active = 0 WHERE type = 16", "the set is not in use", false},
		{"the last version seen went back", "UPDATE clock SET last = x'" + m.done[0].version.String() + "'", "the last version seen went back", false},
		{"the last version seen is of no batch", "UPDATE clock SET last = x'0fffffffffffffffffffffffffffffff'", "and no batch is newer", false},
		{"a batch counts as not received", "UPDATE origin SET have = have - 1", "count as received", false},
		{"an old batch is not there", "PRAGMA foreign_keys = ON; DELETE FROM batch WHERE version = (SELECT min(version) FROM batch)", "the history has", true},
		{"a change without its batch", "PRAGMA foreign_keys = OFF; UPDATE change SET version = x'00000000000000000000000000000001' WHERE version = (SELECT min(version) FROM batch)",
			"foreign_key_check", true},
		{"the identity is another one", "UPDATE server SET identity = x'0000000000000001'", "the identity of the server changed", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			if err := copyFolder(good, dir); err != nil {
				t.Fatal(err)
			}
			if c.query != "" {
				execute(t, dir, c.query)
			}
			checked := 0
			if c.database {
				checked = steps
			}
			_, err := check(t.Context(), dir, m, local, nil, checked)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("the error is %v, without %q", err, c.want)
			}
		})
	}
	t.Run("a damaged page", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		if err := copyFolder(good, dir); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, databaseFile)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for at := len(b) / 2; at < len(b); at++ {
			b[at] = 0xff
		}
		if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: in a folder of this test
			t.Fatal(err)
		}
		if _, err := check(t.Context(), dir, m, local, nil, 0); err == nil {
			t.Error("no error")
		}
	})
}

// The step in progress may be there whole, or not at all.
func TestCheckPendingStep(t *testing.T) {
	dir, m, local := history(t, 20)
	pending := &step{Author: "the one in progress", Changes: nextStep(10, 2, m).Changes}
	before := filepath.Join(t.TempDir(), "before")
	if err := copyFolder(dir, before); err != nil {
		t.Fatal(err)
	}
	if recorded, err := check(t.Context(), before, m, local, pending, 0); recorded || err != nil {
		t.Errorf("without it: %t, %v", recorded, err)
	}

	s, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(t.Context(), pending.edit()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(t.TempDir(), "partial")
	if err := copyFolder(dir, partial); err != nil {
		t.Fatal(err)
	}
	execute(t, partial, "DELETE FROM batch WHERE version = (SELECT last FROM clock)")
	if _, err := check(t.Context(), partial, m, local, pending, 0); err == nil || !strings.Contains(err.Error(), "is not recorded, and yet a part of it is there") {
		t.Errorf("a part of it: %v", err)
	}
	if recorded, err := check(t.Context(), dir, m, local, pending, 0); !recorded || err != nil || len(m.done) != 21 {
		t.Errorf("with it: %t, %v", recorded, err)
	}
}

func TestOldDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	id, err := makeOldDatabase(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaCopy(t.Context(), dir); err == nil {
		t.Error("there is no copy yet, and no error")
	}
	if _, err := check(t.Context(), dir, newModel(), id, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaCopy(t.Context(), dir); err != nil {
		t.Error(err)
	}
	// The copy of the database of another schema is not the one wanted.
	b, err := os.ReadFile(filepath.Join(dir, databaseFile))
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, schemaCopy), b, 0o600) //nolint:gosec // G703: in a folder of this test
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaCopy(t.Context(), dir); err == nil {
		t.Error("the copy has the new schema, and no error")
	}
}

// The writer without a process of its own.
func TestWriter(t *testing.T) {
	m := newModel()
	var in, out bytes.Buffer
	commands := json.NewEncoder(&in)
	next := nextStep(3, 1, m)
	for _, c := range []command{{Step: next}, {Check: true}} {
		if err := commands.Encode(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(t.Context(), t.TempDir(), &in, &out); err != nil {
		t.Fatal(err)
	}
	var marks []string
	for line := range strings.Lines(out.String()) {
		marks = append(marks, strings.Fields(line)[0])
	}
	if got, want := strings.Join(marks, " "), "start opened begin done checked closing closed"; got != want {
		t.Errorf("the marks are %q, not %q", got, want)
	}

	wrong := &step{Author: "wrong", Changes: []change{{Key: next.Changes[0].Key, Op: store.OpDelete}}}
	if err := commands.Encode(command{Step: wrong}); err != nil {
		t.Fatal(err)
	}
	var invalid *store.InvalidError
	if err := write(t.Context(), t.TempDir(), &in, io.Discard); !errors.As(err, &invalid) {
		t.Errorf("a step that the store refuses: %v", err)
	}
	if err := write(t.Context(), t.TempDir(), strings.NewReader("{"), io.Discard); err == nil {
		t.Error("half a command: no error")
	}
	if err := write(t.Context(), "/dev/null/data", &in, io.Discard); err == nil {
		t.Error("a folder that cannot be: no error")
	}
}

// The state of the log and of the checkpoint is the one that SQLite itself gives.
func TestLeftovers(t *testing.T) {
	dir := t.TempDir()
	if left, err := readLeft(dir); err != nil || left != (leftovers{}) {
		t.Fatalf("an empty folder has %+v, %v", left, err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, databaseFile)+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	run := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	run("CREATE TABLE t (b BLOB)")
	whole, err := readLeft(dir)
	if err != nil {
		t.Fatal(err)
	}
	run("INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50) SELECT randomblob(2000) FROM n")
	left, err := readLeft(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !left.hasLog || left.checkpoint.running(checkpoint{}) || left.wal.loose != 0 || left.wal.frames <= whole.wal.frames {
		t.Errorf("before the checkpoint: %+v, after %+v", left, whole)
	}

	// Without its last frame, the transaction was never confirmed.
	cut := t.TempDir()
	if err := copyFolder(dir, cut); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cut, walFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-10); err != nil {
		t.Fatal(err)
	}
	if s, err := readWAL(path); err != nil || s.frames != whole.wal.frames || s.loose != left.wal.frames-whole.wal.frames-1 {
		t.Errorf("cut: %+v, %v", s, err)
	}

	var busy, frames int
	var moved uint32
	if err := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint").Scan(&busy, &frames, &moved); err != nil {
		t.Fatal(err)
	}
	after, err := readLeft(dir)
	if err != nil {
		t.Fatal(err)
	}
	if busy != 0 || after.wal.frames != frames || after.checkpoint != (checkpoint{attempted: moved, done: moved}) {
		t.Errorf("SQLite says %d frames and %d moved, and the files say %+v", frames, moved, after)
	}
}

func TestWhere(t *testing.T) {
	opened := checkpoint{attempted: 7}
	log := func(frames int, c checkpoint) leftovers {
		return leftovers{wal: walState{frames: frames}, checkpoint: c, hasLog: true}
	}
	for _, c := range []struct {
		mark     string
		recorded bool
		left     leftovers
		want     point
	}{
		{markOpened, false, log(7, opened), betweenWrites},
		{markDone, false, log(9, opened), betweenWrites},
		{markBegin, false, log(9, opened), beforeCommit},
		{markCommit, false, log(9, opened), duringCommit},
		{markCommit, true, log(9, opened), afterRecord},
		{markCommit, true, log(1003, checkpoint{1003, 0}), writeCheckpoint},
		{markCommit, true, log(1003, checkpoint{1003, 1003}), afterRecord},
		{markClosing, false, log(9, opened), closeStart},
		{markClosing, false, log(1010, checkpoint{1003, 1003}), closeStart},
		{markClosing, false, log(9, checkpoint{9, 0}), closeCheckpoint},
		{markClosing, false, log(9, checkpoint{9, 9}), closeEnd},
		{markClosing, false, leftovers{}, closeEnd},
		{markClosed, false, leftovers{}, closeEnd},
	} {
		if got := where(c.mark, c.recorded, c.left, opened); got != c.want {
			t.Errorf("%s, recorded %t, %+v: %s; want %s", c.mark, c.recorded, c.left, pointNames[got], pointNames[c.want])
		}
	}
}

func TestTooFewInterruptionsInAPoint(t *testing.T) {
	r := &runner{out: io.Discard, wanted: 5, perPoint: 1, total: 10}
	if err := r.run(t.Context()); err == nil || !strings.Contains(err.Error(), "some point has less than 1") {
		t.Errorf("the error is %v", err)
	}
	start := time.Now()
	if pause(3 * time.Millisecond); time.Since(start) < 3*time.Millisecond {
		t.Error("the pause was too short")
	}
}
