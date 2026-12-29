package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/dns"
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
		keep: t.TempDir(), seed: 80, wanted: 9, perLife: 3}
	if err := r.run(t.Context()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sum := 0
	for _, n := range r.points {
		sum += n
	}
	if r.total != 9 || sum != r.total || !strings.Contains(out.String(), "crash: 9 interruptions, ") {
		t.Errorf("%d interruptions, %d in the points:\n%s", r.total, sum, out.String())
	}
}

func TestArguments(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var out bytes.Buffer
	if err := crash(t.Context(), []string{"-n", "1", "-min", "0", "-seed", "7"}, &out, testWriter); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "crash: seed 7 ") {
		t.Errorf("the seed is not shown:\n%s", out.String())
	}
	for _, args := range [][]string{{"-nothing"}, {"more"}, {"-dir", "/nowhere/at/all"}, {"-n", "0"}, {"-n", "-1"}, {"-min", "-1"}} {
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
			"*) echo begin; echo commit; echo done " + version + " false ;; esac; done; echo closing; echo closed"
	}
	for _, c := range []struct{ name, script, want string }{
		{"it confirms without a commit", strings.ReplaceAll(answer("$identity", growing), "echo commit; ", ""), "no transaction was committed for it"},
		{"it stops in the middle of a commit", "echo start; echo opened $identity; while read command; do case $command in *Check*) echo checked ;; *) echo begin; echo commit; exec sleep 600 ;; esac; done; exec sleep 600", "no word from the writer for 2s"},
		{"it never starts", "exec sleep 600", "no word from the writer for 2s"},
		{"it has a new batch already", strings.ReplaceAll(answer("$identity", growing), " false ", " true "), "the batch was there already: true"},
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
			if strings.Contains(c.want, "no word") { // the others may take long, in a busy machine
				r.patience = 2 * time.Second
			}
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

// A run that is told to stop, or that has no time left, is no failure of the product.
func TestStopped(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	started := 0
	r := &runner{out: io.Discard, dir: t.TempDir(), copies: filepath.Join(t.TempDir(), "copy"), keep: t.TempDir(), seed: 2, wanted: 200, perLife: 200}
	r.newCommand = func(ctx context.Context, dir string) *exec.Cmd {
		if started++; started == 4 {
			time.AfterFunc(20*time.Millisecond, func() { stop(errors.New("no time left")) })
		}
		return testWriter(ctx, dir)
	}
	err := r.run(ctx)
	if err == nil || !strings.HasPrefix(err.Error(), "stopped before the end, after ") || !strings.HasSuffix(err.Error(), " interruptions with nothing wrong: no time left") {
		t.Errorf("the error is %v", err)
	}
	if kept, err := os.ReadDir(r.keep); err != nil || len(kept) > 0 {
		t.Errorf("the data folder was kept: %v, %v", kept, err)
	}
}

// simulate counts a step as done, with the version that it would get.
func simulate(m *model, s *step) {
	version := s.Version
	if s.Origin == 0 {
		version = store.Version{Time: newer(m.last, store.Version{Time: 1 << 40}).Time + 1, Server: 1}
	}
	m.apply(s, version, 1)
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
		for number := range 60 {
			first := nextStep(seed, 2, m)
			if !bytes.Equal(encode(first), encode(nextStep(seed, 2, m))) {
				t.Fatalf("step %d changed", number)
			}
			out.Write(encode(first))
			simulate(m, first)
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

// The script takes every path, whatever the seed.
func TestScriptPaths(t *testing.T) {
	for seed := range uint64(2) {
		r := &runner{}
		for life := range 10 {
			m := newModel()
			if startsCrowded(life) {
				m = crowdModel(1)
			}
			for range 100 {
				simulate(m, nextStep(seed, life, m))
				r.look(m)
			}
			for p, n := range m.paths {
				r.paths[p] += n
			}
		}
		for p, n := range r.paths[:partOfTransaction] {
			if n < 5 {
				t.Errorf("seed %d: %d %s", seed, n, pathNames[p])
			}
		}
	}
}

// The rules of specs/007 and specs/008, on the changes that decide them.
func TestModel(t *testing.T) {
	zone := zoneKey(0)
	set := zone.set("n1.", dns.TypeA)
	at := func(time uint64, server store.ServerID) store.Version {
		return store.Version{Time: time, Server: server}
	}
	first, second := at(10, 2), at(30, 3)
	put := func(version store.Version, created store.Version) *step {
		return &step{Author: version.String(), Origin: version.Server, Version: version, Changes: []change{{Key: set, Op: store.OpPut,
			Value: value{Data: [][]byte{{192, 0, 2, 1}}}, Created: store.Creations{Zone: created}}}}
	}
	owner := func(version, created store.Version, op store.Op) *step {
		return &step{Origin: version.Server, Version: version, Changes: []change{{Key: zone, Op: op, Value: value{Object: "{}"}, Created: store.Creations{Zone: created}}}}
	}
	batches := []*step{
		owner(first, first, store.OpCreate), put(at(11, 2), first), put(at(40, 4), first),
		owner(second, second, store.OpCreate), put(at(31, 3), second), put(at(32, 3), second),
		owner(at(20, 5), first, store.OpDelete),
	}
	run := func(order []int) *model {
		m := newModel()
		for _, i := range order {
			b := *batches[i]
			b.Seq = b.Version.Time // the numbers do not matter here
			m.apply(&b, b.Version, 1)
		}
		return m
	}
	before := run([]int{0, 1, 2, 3, 4, 5})
	if f := before.current(set); f.version != at(40, 4) {
		t.Errorf("before the deletion, the set has version %s", f.version)
	}
	if kept := before.reserve(set); len(kept) != 1 || kept[0].version != at(32, 3) {
		t.Errorf("before the deletion, the reserve has %v", kept)
	}
	after := run([]int{0, 1, 2, 3, 4, 5, 6})
	if f := after.current(set); f.version != at(32, 3) || len(after.reserve(set)) != 0 || after.floor[zone] != at(20, 5) || after.created[zone] != second {
		t.Errorf("after the deletion, the set has version %s, %d in reserve, floor %s, created %s",
			f.version, len(after.reserve(set)), after.floor[zone], after.created[zone])
	}
	// The set that the deletion found is in the history, and the one newer than it is not.
	if dropped := run([]int{0, 1, 6}).dropped; len(dropped) != 1 {
		t.Errorf("dropped: %v", dropped)
	}
	if len(after.dropped) != 0 {
		t.Errorf("dropped: %v", after.dropped)
	}
	want := after.rows()
	random := rand.New(rand.NewPCG(1, 1)) //nolint:gosec // G404: any order serves, and the same ones each time
	for range 20 {
		order := random.Perm(len(batches))
		got := run(order).rows()
		maps.DeleteFunc(got, func(id rowID, _ []string) bool { return id.table == "dropped_rrset" }) // it depends on the order
		if !maps.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("in the order %v: %v, not %v", order, got, want)
		}
	}
}

// history is a data folder with the first steps of a script, made without interruption, until the model
// has what enough asks for.
func history(t *testing.T, seed uint64, enough func(*model) bool) (dir string, m *model, local store.ServerID) {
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
	for !enough(m) {
		if m.steps > 300 {
			t.Fatal("the script of this seed does not get there")
		}
		perform(t, s, m, nextStep(seed, 2, m))
	}
	return dir, m, s.ServerID()
}

func perform(t *testing.T, s *store.Store, m *model, next *step) {
	t.Helper()
	result, err := next.run(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	m.apply(next, result.Version, s.ServerID())
}

// A restoration that comes back from another server is received, and not made again.
func TestRestorationAgain(t *testing.T) {
	dir, m, local := history(t, 1, func(m *model) bool { return m.paths[restored] > 0 && m.done[len(m.done)-1].Restore != nil })
	s, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	again := m.done[len(m.done)-1].again()
	result, err := again.run(t.Context(), s)
	if err != nil || !result.Known {
		t.Errorf("known %t, %v", result.Known, err)
	}
	m.apply(again, again.Version, local)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := check(t.Context(), dir, m, local, nil, 0); err != nil {
		t.Error(err)
	}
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

// defectsFit reports whether a database has something for each defect below.
func defectsFit(m *model) bool {
	missing, kept := map[string]bool{}, false // in which tables, and in reserve
	for k := range m.facts {
		for _, f := range m.reserve(k) {
			missing["reserve"] = missing["reserve"] || f.missing
			kept = kept || f.Value.Private != nil && !f.missing
		}
		missing["item"] = missing["item"] || m.current(k).missing
	}
	there := func(kind store.Kind) bool { return len(m.keys(func(k key) bool { return k.Kind == kind })) > 0 }
	lost := m.keys(func(k key) bool { return k.Kind == store.KindRRset && k.Name != k.Zone && !m.active(k) })
	changed := m.keys(func(k key) bool { return k.Kind == store.KindZone && m.current(k).version != m.created[k] })
	saw := slices.ContainsFunc(m.done, func(s applied) bool { // the deletion of a zone
		return slices.ContainsFunc(s.Changes, func(c change) bool { return !c.Seen.IsZero() })
	})
	return saw && len(changed) > 0 && len(lost) > 0 && there(store.KindDNSSECKey) && there(store.KindToken) &&
		there(store.KindPermission) && there(store.KindTSIGKey) && there(store.KindServer) &&
		len(m.received) == 5 && len(m.floor) > 0 && len(m.dropped) > 0 && missing["item"] && missing["reserve"] && kept &&
		len(m.keys(func(k key) bool { return k.Type == dns.TypeTXT })) > 50
}

// Each defect is planted in a good database, by hand, and the check has to name it.
func TestCheckFindsDefects(t *testing.T) {
	// A seed that gets there soon.
	good, m, local := history(t, 2006, defectsFit)
	last := m.done[len(m.done)-1]
	for _, c := range []struct {
		name, query, want string
		database          bool // only what reads the file, without the store
	}{
		{"nothing", "", "", false},
		{"a confirmed batch is not there", "PRAGMA foreign_keys = OFF; DELETE FROM batch WHERE origin = x'" + last.Origin.String() +
			"' AND seq = " + fmt.Sprint(last.Seq), "the confirmed batch " + fmt.Sprint(last.Seq) + " of server " + last.Origin.String(), false},
		{"a confirmed batch has less changes", "DELETE FROM change WHERE version = x'" + last.Version.String() + "' AND position = 0",
			"changes, not", false},
		{"a change of a confirmed batch has another value", "UPDATE change SET value = CAST(value || x'0003666f6f' AS BLOB) WHERE kind = 'rrset' AND value IS NOT NULL", "change ", false},
		{"a set is not there", "DELETE FROM rrset WHERE type = 16 AND name = (SELECT max(name) FROM rrset WHERE value IS NOT NULL AND type = 16)", "does not exist", false},
		{"a token that nobody made", "INSERT INTO item SELECT kind, zone, view, account, 'other', version, value, private, private_missing, " +
			"zone_created, account_created, floor, created, newest FROM item WHERE kind = 'dnssec-key' AND value IS NOT NULL LIMIT 1", "exists, with version", false},
		{"an item has the value of another one", "UPDATE item SET value = CAST('{}' AS BLOB) WHERE kind = 'zone' AND value IS NOT NULL", "has {}, not", false},
		{"an item has an older version", "UPDATE item SET version = x'00000000000000000000000000000001' WHERE kind = 'zone' AND value IS NOT NULL", "has version", false},
		{"the newest version of a zone went back", "UPDATE item SET newest = created WHERE kind = 'zone'", "newest version is", false},
		{"a set that should be in use is not", "UPDATE rrset SET active = 0 WHERE type = 16", "is in use: false, not true", false},
		{"the last version seen went back", "UPDATE clock SET last = x'" + m.done[0].Version.String() + "'", "the last version seen went back", false},
		{"the last version seen is of no batch", "UPDATE clock SET last = x'0fffffffffffffffffffffffffffffff'", "and no batch is newer", false},
		{"a batch counts as not received", "UPDATE origin SET have = have - 1 WHERE have > 0", "count as received", false},
		{"an old batch is not there", "PRAGMA foreign_keys = ON; DELETE FROM batch WHERE version = (SELECT min(version) FROM batch)", "the history has", true},
		{"a change without its batch", "PRAGMA foreign_keys = OFF; UPDATE change SET version = x'00000000000000000000000000000001' WHERE version = (SELECT min(version) FROM batch)",
			"foreign_key_check", true},
		{"a change of a confirmed batch has another operation", "UPDATE change SET op = 'put' WHERE op = 'create'", "is put of", false},
		{"a change of a confirmed batch is under another creation", "UPDATE change SET zone_created = version WHERE kind = 'rrset'", "is under the creations", false},
		{"a change of a confirmed batch has no private part", "UPDATE change SET private = 0 WHERE kind = 'token'", "it has a private part: false", false},
		{"the last batch of a server is another one", "UPDATE origin SET highest = highest + 1", "count as received and the last one is", true},
		{"the reserve is empty", "DELETE FROM reserve", "the table reserve does not have", false},
		{"the reserve has the change that counts", "INSERT INTO reserve (kind, zone, view, name, type, account, id, version, private_missing, " +
			"zone_created, account_created, value, private) SELECT kind, zone, view, x'', 0, account, id, version, private_missing, " +
			"zone_created, account_created, value, private FROM item WHERE kind = 'zone' AND value IS NOT NULL", "the table reserve has zone", true},
		{"a private part that did not arrive is not marked", "UPDATE item SET private_missing = 0", "its private part has still to arrive: false, not true", false},
		{"nor one in reserve", "UPDATE reserve SET private_missing = 0", "the table reserve has another private_missing for", true},
		{"the previous value of a change is not there", "UPDATE change SET previous = NULL WHERE previous IS NOT NULL", "has the previous value nothing, not", false},
		{"a change has another previous version", "UPDATE change SET previous_version = zeroblob(16) WHERE kind <> 'rrset'", "has the previous version 00000000000000000000000000000000, not", false},
		{"the deletion of a zone saw nothing", "UPDATE change SET seen = zeroblob(16) WHERE kind = 'zone' AND op = 'delete'", "newest version seen of the zone was 00000000000000000000000000000000, not", false},
		{"every change has the mark of a full reserve", "UPDATE change SET displaced = 1", "has the mark of the ones that did not fit the reserve", true},
		{"a batch has another source", "UPDATE batch SET source = 'other'", `its source is "other", not "`, false},
		{"a batch has another time", "UPDATE batch SET time = time + 1", "its time is ", false},
		{"a set that lost is in use", "UPDATE rrset SET active = 1", "is in use: true, not false", false},
		{"nor the row of it says so", "UPDATE rrset SET active = 1", "the table rrset has another active for ", true},
		{"a permission is not there", "DELETE FROM item WHERE kind = 'permission' AND value IS NOT NULL", "does not exist", false},
		{"a TSIG key is not there", "DELETE FROM item WHERE kind = 'tsig-key' AND value IS NOT NULL", "does not exist", false},
		{"a server of the group is another one", "UPDATE item SET value = CAST('{}' AS BLOB) WHERE kind = 'server' AND value IS NOT NULL", "has {}, not", false},
		{"a private part in reserve is another one", "UPDATE reserve SET private = randomblob(60) WHERE private IS NOT NULL", "a secret of the database is damaged", false},
		{"the sets of a deleted zone are not in the history", "DELETE FROM dropped_rrset", "the table dropped_rrset does not have", true},
		{"a zone does not know of its deletion", "UPDATE item SET floor = zeroblob(16) WHERE kind = 'zone'", "the table item has another floor for zone", true},
		{"the creation of a zone is another one", "UPDATE item SET created = version WHERE kind = 'zone' AND value IS NOT NULL", "the table item has another created for zone", true},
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
			var err error
			if c.database {
				err = checkDatabase(t.Context(), filepath.Join(dir, databaseFile), m)
			} else {
				_, err = check(t.Context(), dir, m, local, nil, 0)
			}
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
	copied := func(dir string) string {
		to := filepath.Join(t.TempDir(), "data")
		if err := copyFolder(dir, to); err != nil {
			t.Fatal(err)
		}
		return to
	}
	// do makes a step, which the model does not know of, and returns the folder as it was before.
	do := func(dir string, s *step) (before string) {
		before = copied(dir)
		db, err := store.Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.run(t.Context(), db); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return before
	}
	// want checks a copy, and needs a text in the error, or that there is none.
	want := func(name, dir string, m *model, local store.ServerID, pending *step, recorded bool, text string) {
		t.Helper()
		got, err := check(t.Context(), copied(dir), m, local, pending, 0)
		if text == "" && (err != nil || got != recorded) || text != "" && (err == nil || !strings.Contains(err.Error(), text)) {
			t.Errorf("%s: recorded %t, %v; want %t, %q", name, got, err, recorded, text)
		}
	}

	dir, m, local := history(t, 10, func(m *model) bool { return m.steps == 20 })
	zone := m.keys(func(k key) bool { return k.Kind == store.KindZone })[0]
	pending := &step{Author: "the one in progress", Source: store.SourceWeb, Changes: []change{
		{Key: zone, Op: store.OpPut, Value: value{Object: `{"a":1}`}, Base: m.base(zone)},
		{Key: zone.set("n1.", dns.TypeA), Op: store.OpPut, Value: value{TTL: 60, Data: [][]byte{{1, 2, 3, 4}}}, Base: m.base(zone.set("n1.", dns.TypeA))},
	}}
	before := do(dir, pending)
	want("without it", before, m, local, pending, false, "")
	partial := copied(dir)
	execute(t, partial, "DELETE FROM batch WHERE version = (SELECT last FROM clock)")
	want("a part of it", partial, m, local, pending, false, "is not recorded, and yet a part of it is there")
	toRefuse := *pending
	toRefuse.Refused = "something"
	want("an edit to refuse", dir, m, local, &toRefuse, false, "an edit to refuse")
	old := copied(dir)
	execute(t, old, "PRAGMA foreign_keys = OFF; UPDATE batch SET version = x'00000000000100000000000000000001' WHERE version = (SELECT last FROM clock)")
	want("an older version", old, m, local, pending, false, "the last version seen went back: the batch in progress")
	done := len(m.done)
	if want("with it", dir, m, local, pending, true, ""); len(m.done) != done+1 {
		t.Errorf("the model has %d batches, and had %d", len(m.done), done)
	}

	// A batch that brings two private parts that are missing.
	dir, m, local = history(t, 10, func(m *model) bool { return m.steps == 5 })
	account, token := key{Kind: store.KindAccount, Account: "other"}, key{Kind: store.KindToken, Account: "other", ID: "token"}
	version := store.Version{Time: newer(m.last, m.lastOf[ahead]).Time + 100_000, Server: ahead}
	batch := &step{Author: "without private parts", Origin: ahead, Seq: m.made[ahead] + 1, Version: version, Source: store.SourceMCP, Time: 1, Changes: []change{
		{Key: account, Op: store.OpCreate, Value: value{Object: "{}", Private: []byte("a")}, Omitted: true, Created: store.Creations{Account: version}},
		{Key: token, Op: store.OpPut, Value: value{Object: "{}", Private: []byte("b")}, Omitted: true, Created: store.Creations{Account: version}},
	}}
	do(dir, batch)
	m.apply(batch, version, local)
	again := batch.again()
	again.Changes[0].Omitted, again.Changes[1].Omitted = false, false
	before = do(dir, again)
	want("before the private parts", before, m, local, again, false, "")
	partial = copied(dir)
	execute(t, partial, "UPDATE item SET private = NULL, private_missing = 1 WHERE kind = 'token'")
	want("one of the private parts", partial, m, local, again, true, "received again) is recorded, but not whole")
}

func TestOldDatabase(t *testing.T) {
	ctx := t.Context()
	base := filepath.Join(t.TempDir(), "data")
	id, err := makeOldDatabase(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm makeOldDatabase dropped every table from migrations 2..6, leaving only server at schema v1.
	oldDB, err := openDatabase(filepath.Join(base, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	var oldTables string
	if err := oldDB.QueryRowContext(ctx, "SELECT group_concat(name, ',' ORDER BY name) FROM sqlite_schema WHERE type = 'table'").Scan(&oldTables); err != nil {
		_ = oldDB.Close()
		t.Fatal(err)
	}
	_ = oldDB.Close()
	if oldTables != "server" {
		t.Fatalf("makeOldDatabase left tables %q, want only %q", oldTables, "server")
	}
	if err := checkSchemaCopy(ctx, base, 1); err == nil || !strings.Contains(err.Error(), "without a copy") {
		t.Errorf("there is no copy yet: got %v", err)
	}
	if _, err := check(ctx, base, newModel(), id, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaCopy(ctx, base, 1); err != nil {
		t.Fatal(err)
	}
	if err := checkSchemaCopy(ctx, base, 0); err != nil {
		t.Fatal(err)
	}
	current, err := databaseSchemaVersion(ctx, filepath.Join(base, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if current < 6 {
		t.Fatalf("expected current schema version >= 6 (migration 0006), got %d", current)
	}
	migDB, err := openDatabase(filepath.Join(base, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"audit_log", "access_log", "local_switch"} {
		var exists int
		if err := migDB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", tbl).Scan(&exists); err != nil || exists != 1 {
			_ = migDB.Close()
			t.Fatalf("migrated database missing migration 0006 table %q: exists=%d err=%v", tbl, exists, err)
		}
	}
	_ = migDB.Close()
	v1Bytes, err := os.ReadFile(filepath.Join(base, schemaCopyFile(1)))
	if err != nil {
		t.Fatal(err)
	}
	currentBytes, err := os.ReadFile(filepath.Join(base, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	clone := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "data")
		if err := copyFolder(base, dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	writeCopy := func(t *testing.T, dir, name string, userVersion int, extraSQL string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, v1Bytes, 0o600); err != nil { //nolint:gosec // G703: in a folder of this test
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		}()
		db.SetMaxOpenConns(1)
		if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", userVersion)); err != nil {
			t.Fatal(err)
		}
		if extraSQL != "" {
			if _, err := db.ExecContext(ctx, extraSQL); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("rotated copies without schema-1", func(t *testing.T) {
		dir := clone(t)
		if err := os.Remove(filepath.Join(dir, schemaCopyFile(1))); err != nil {
			t.Fatal(err)
		}
		writeCopy(t, dir, schemaCopyFile(2), 2, "")
		writeCopy(t, dir, schemaCopyFile(3), 3, "")
		for _, from := range []int{0, 3, current} {
			if err := checkSchemaCopy(ctx, dir, from); err != nil {
				t.Errorf("migratedFrom=%d: %v", from, err)
			}
		}
	})

	for _, tc := range []struct {
		name         string
		migratedFrom int
		setup        func(t *testing.T, dir string)
		want         string
	}{
		{
			name:         "missing copy",
			migratedFrom: 1,
			setup: func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, schemaCopyFile(1))); err != nil {
					t.Fatal(err)
				}
			},
			want: "without a copy",
		},
		{
			name:         "missing copy for migratedFrom",
			migratedFrom: 2,
			setup:        func(*testing.T, string) {},
			want:         "without " + schemaCopyFile(2),
		},
		{
			name:         "corrupted copy",
			migratedFrom: 2,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(2), 2, "")
				path := filepath.Join(dir, schemaCopyFile(2))
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				for i := len(b) / 2; i < len(b); i++ {
					b[i] = 0xff
				}
				if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: in a folder of this test
					t.Fatal(err)
				}
			},
			want: schemaCopyFile(2) + ":",
		},
		{
			name:         "copy has current schema instead of 1",
			migratedFrom: 1,
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, schemaCopyFile(1)), currentBytes, 0o600); err != nil { //nolint:gosec // G703: in a folder of this test
					t.Fatal(err)
				}
			},
			want: "want version 1 with 1 server",
		},
		{
			name:         "copy has mismatched user_version",
			migratedFrom: 2,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(2), 1, "")
			},
			want: "want version 2 with 1 server",
		},
		{
			name:         "too many copies",
			migratedFrom: 3,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(2), 2, "")
				writeCopy(t, dir, schemaCopyFile(3), 3, "")
			},
			want: "more than 2",
		},
		{
			name:         "wrong server count zero",
			migratedFrom: 2,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(2), 2, "DELETE FROM server")
			},
			want: "0 servers",
		},
		{
			name:         "wrong server count two",
			migratedFrom: 2,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(2), 2, "DROP TABLE server; CREATE TABLE server (one INTEGER); INSERT INTO server VALUES (1), (2)")
			},
			want: "2 servers",
		},
		{
			name:         "version equal to current",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(current), current, "")
			},
			want: "not below the current schema version",
		},
		{
			name:         "version above current",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyFile(current+1), current+1, "")
			},
			want: "not below the current schema version",
		},
		{
			name:         "version zero",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyPrefix+"0", 0, "")
			},
			want: "invalid migration copy name",
		},
		{
			name:         "negative version",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyPrefix+"-1", 1, "")
			},
			want: "invalid migration copy name",
		},
		{
			name:         "leading zero version",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyPrefix+"01", 1, "")
			},
			want: "invalid migration copy name",
		},
		{
			name:         "non-numeric version",
			migratedFrom: 0,
			setup: func(t *testing.T, dir string) {
				writeCopy(t, dir, schemaCopyPrefix+"abc", 1, "")
			},
			want: "invalid migration copy name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clone(t)
			tc.setup(t, dir)
			err := checkSchemaCopy(ctx, dir, tc.migratedFrom)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want error containing %q", err, tc.want)
			}
		})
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

	wrong := step{Author: "wrong", Source: store.SourceWeb, Changes: []change{{Key: next.Changes[0].Key, Op: store.OpDelete}}}
	refused, other := wrong, wrong
	refused.Refused, other.Refused = "does not exist", "something else"
	for _, c := range []struct {
		name string
		step step
		want string
	}{
		{"the store refuses it", wrong, "the item does not exist"},
		{"it had to be refused", refused, ""},
		{"it had to be refused for another reason", other, `has no "something else"`},
		{"it had to be refused, and is right", step{Author: "right", Source: store.SourceWeb, Changes: next.Changes, Refused: "something"}, "the store accepted it"},
	} {
		if err := commands.Encode(command{Step: &c.step}); err != nil {
			t.Fatal(err)
		}
		err := write(t.Context(), t.TempDir(), &in, io.Discard)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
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
	if left, err := readLeft(dir); err != nil || left != (leftovers{wal: walState{schema: -1}}) {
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
	run("CREATE TABLE t (b BLOB); PRAGMA user_version = 7")
	whole, err := readLeft(dir)
	if err != nil {
		t.Fatal(err)
	}
	run("INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50) SELECT randomblob(2000) FROM n")
	left, err := readLeft(dir)
	if err != nil {
		t.Fatal(err)
	}
	if whole.schema != 7 || left.schema != 7 || !left.indexed || left.indexTime.IsZero() || left.copied {
		t.Errorf("the schema and the index are %+v, after %+v", left, whole)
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
	if after.schema != 7 {
		t.Errorf("the schema has version %d", after.schema)
	}
	if busy != 0 || after.wal.frames != frames || after.checkpoint != (checkpoint{attempted: moved, done: moved}) {
		t.Errorf("SQLite says %d frames and %d moved, and the files say %+v", frames, moved, after)
	}

	// An unfinished temporary copy does not count as copied; a rotated copy (schema-2 without schema-1) does.
	if err := os.WriteFile(filepath.Join(dir, schemaCopyFile(1)+".tmp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if withTmp, err := readLeft(dir); err != nil || withTmp.copied {
		t.Errorf("with .tmp only: %+v, %v", withTmp, err)
	}
	if err := os.WriteFile(filepath.Join(dir, schemaCopyFile(2)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if withRotated, err := readLeft(dir); err != nil || !withRotated.copied {
		t.Errorf("with %s: %+v, %v", schemaCopyFile(2), withRotated, err)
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

func TestStartPoint(t *testing.T) {
	log := leftovers{hasLog: true, indexTime: time.Unix(1, 0), indexed: true}
	recovered, emptied := log, log
	recovered.indexTime = time.Unix(2, 0)
	emptied.indexTime, emptied.indexed = time.Unix(2, 0), false
	for _, c := range []struct {
		first, old   bool
		before, left leftovers
		want         point
	}{
		{true, false, leftovers{}, leftovers{}, firstStart},
		{true, false, leftovers{}, leftovers{schema: 1}, firstSchema},
		{true, true, leftovers{schema: 1}, leftovers{schema: 1}, upgradeCopy},
		{true, true, leftovers{schema: 1}, leftovers{schema: 1, copied: true}, upgradeMigration},
		{true, true, leftovers{schema: 1}, leftovers{schema: 2, copied: true}, upgradeEnd},
		{true, true, leftovers{schema: 2, copied: true}, leftovers{schema: 2, copied: true}, upgradeMigration},
		{true, true, leftovers{schema: 3, copied: true}, leftovers{schema: 4, copied: true}, upgradeEnd},
		{false, false, log, log, recoveryBefore},
		{false, false, log, emptied, recoveryDuring},
		{false, true, log, recovered, recoveryAfter},
		{false, true, leftovers{}, recovered, cleanStart},
	} {
		if got := startPoint(c.first, c.old, c.before, c.left); got != c.want {
			t.Errorf("%+v: %s; want %s", c, pointNames[got], pointNames[c.want])
		}
	}
}

// In the second half of a run, the interruptions look for what is missing, where the life can get to it.
func TestSeek(t *testing.T) {
	r := &runner{wanted: 10, perPoint: 1, total: 10, plan: rand.New(rand.NewPCG(1, 1))} //nolint:gosec // G404: any numbers serve
	for p := range r.paths {
		r.paths[p] = 1
	}
	for _, c := range []struct {
		name string
		life life
		want []point
	}{
		{"a new folder", life{}, []point{firstStart, firstSchema}},
		{"an old one", life{old: true}, []point{upgradeCopy, upgradeMigration}},
		{"after a stop", life{started: true, stopped: true}, []point{cleanStart, betweenWrites, beforeCommit, duringCommit, afterRecord, writeCheckpoint, closeStart, closeCheckpoint}},
		{"after an interruption", life{started: true}, []point{recoveryBefore, recoveryAfter, betweenWrites, beforeCommit, duringCommit, afterRecord, writeCheckpoint, closeStart, closeCheckpoint}},
	} {
		found := map[point]bool{}
		for range 300 {
			if p, ok := r.seek(&c.life); ok {
				found[p] = true
			}
		}
		if got := slices.Sorted(maps.Keys(found)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, not %v", c.name, got, c.want)
		}
	}
	for p := range r.points {
		r.points[p] = 1
	}
	if _, ok := r.seek(&life{}); ok || r.needsNewLife() || !r.enough() {
		t.Error("something is missing, and nothing is")
	}
	r.points[firstSchema] = 0
	if !r.needsNewLife() || r.enough() {
		t.Error("only a new folder has a first start")
	}
	r.points[firstSchema], r.paths[partOfTransaction] = 1, 0
	if p, ok := r.seek(&life{started: true}); !ok || p != duringCommit {
		t.Errorf("a part of a transaction is looked for at %s: %t", pointNames[p], ok)
	}
	r.total = 4
	if _, ok := r.seek(&life{started: true}); ok {
		t.Error("the first half looks for points too")
	}
}

// The time of an edit is the one of its version, when the clock of the server gave it, and near to when it
// was asked for otherwise.
func TestCompareTime(t *testing.T) {
	const hour = 3_600_000
	for _, c := range []struct {
		got               int64
		time, asked, last uint64
		wrong             bool
	}{
		{5, 5, 0, 9, false}, {6, 5, 0, 9, true}, {4, 5, 0, 9, true},
		{9 * hour, 0, 9 * hour, 10 * hour, false}, {9*hour + 60_000, 0, 9 * hour, 10 * hour, false},
		{8 * hour, 0, 9 * hour, 10 * hour, true}, {11 * hour, 0, 11 * hour, 10 * hour, true}, {0, 0, 9 * hour, 10 * hour, true},
	} {
		err := compareTime(c.got, &step{Time: c.time, Asked: c.asked, Version: store.Version{Time: c.last}})
		if (err != nil) != c.wrong {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// A reserve over its limit, and the marks of the changes that did not fit it.
func TestCrowd(t *testing.T) {
	m := crowdModel(1)
	if n := len(m.done); n != crowdFirst || len(m.reserve(crowdSet)) != maxReserve || len(m.displaced(crowdSet)) != crowdFirst-1-maxReserve {
		t.Fatalf("%d changes, %d in reserve and %d out of it", n, len(m.reserve(crowdSet)), len(m.displaced(crowdSet)))
	}
	marked := map[rowID]bool{}
	mark := func(f fact) rowID { return rowID{"change", crowdSet, f.version.String()} }
	for _, f := range m.displaced(crowdSet) {
		marked[mark(f)] = true
	}
	if err := m.checkDisplaced(marked); err != nil {
		t.Error(err)
	}
	for name, id := range map[string]rowID{
		"in reserve": mark(m.reserve(crowdSet)[0]), "the one that counts": mark(*m.current(crowdSet)), "of another item": {"change", zoneKey(0), "00"},
	} {
		marked[id] = true
		if err := m.checkDisplaced(marked); err == nil || !strings.Contains(err.Error(), "and it did") {
			t.Errorf("%s: %v", name, err)
		}
		delete(marked, id)
	}
	delete(marked, mark(m.displaced(crowdSet)[0]))
	if err := m.checkDisplaced(marked); err == nil || !strings.Contains(err.Error(), "has no mark of it") {
		t.Errorf("without one of the marks: %v", err)
	}
	// All the changes and deletions, to the end.
	for life := 4; ; {
		s := (&author{Rand: rand.New(rand.NewPCG(1, uint64(m.steps))), m: m, life: life}).crowd() //nolint:gosec // G115, G404: small, and any numbers serve
		if s == nil {
			break
		}
		simulate(m, s)
	}
	if len(m.received[crowdServer]) != crowdCount || len(m.received[crowdVoider]) != crowdVoids || m.paths[crowding] < 5 || m.paths[refilling] < 5 {
		t.Errorf("%d changes and %d deletions: %d over the limit, %d with room again",
			len(m.received[crowdServer]), len(m.received[crowdVoider]), m.paths[crowding], m.paths[refilling])
	}
}

func TestTooFewInterruptionsInAPoint(t *testing.T) {
	var out strings.Builder
	r := &runner{out: &out, wanted: 5, perPoint: 1, total: 10}
	if err := r.run(t.Context()); err == nil || !strings.Contains(err.Error(), "after 10 interruptions, some path has less than 1") {
		t.Errorf("the error is %v", err)
	}
	// Of the points and of the parts of a transaction, which are up to the machine, it only tells.
	for p := range partOfTransaction {
		r.paths[p] = 1
	}
	if err := r.run(t.Context()); err == nil || !strings.Contains(err.Error(), "none of the 10 interruptions fell in a write") {
		t.Errorf("without an interruption in a write, the error is %v", err)
	}
	r.points[afterRecord] = 1
	out.Reset()
	if err := r.run(t.Context()); err != nil {
		t.Errorf("the error is %v", err)
	}
	if got, want := strings.Count(out.String(), "NOTE: 1 interruptions were looked for"), int(pointCount)-len(brief)-1; got != want {
		t.Errorf("%d points are told, and not %d:\n%s", got, want, out.String())
	}
	start := time.Now()
	if pause(3 * time.Millisecond); time.Since(start) < 3*time.Millisecond {
		t.Error("the pause was too short")
	}
}

// TestRecordGroupTablesAndDefects verifies schema 10 (group_rrset, dropped_group_rrset,
// reserve.group_created, and KindRecordGroup item columns) end-to-end against store.Store
// and proves that compareTables / check catch planted defects in every new table and column.
func TestRecordGroupTablesAndDefects(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	local := s.ServerID()
	m := newModel()

	at := func(ms uint64, srv store.ServerID) store.Version {
		return store.Version{Time: ms, Server: srv}
	}
	grp := groupKey(0)
	setA := grp.groupSet("www.", dns.TypeA)
	setApexCNAME := grp.groupSet("", dns.TypeCNAME)

	// 1. Create grp-0 with www A and an apex CNAME (active=0), then delete & recreate with
	// out-of-order batches so group_rrset, dropped_group_rrset, and reserve.group_created are all populated.
	vCreate1 := at(1000, ahead)
	vSet1 := at(1010, ahead)
	vApexCNAME := at(1015, ahead)
	vDelete1 := at(1020, gone)
	vCreate2 := at(1030, ahead)
	vSet2 := at(1040, ahead)
	vCreate3 := at(1050, ahead)
	vSet3 := at(1060, ahead)
	vSetOldCreation := at(1070, apart)

	steps := []*step{
		{
			Author: "grp create 1", Origin: ahead, Seq: 1, Version: vCreate1, Time: 999, Source: store.SourceAPI,
			Changes: []change{{Key: grp, Op: store.OpCreate, Value: value{Object: `{"description":"v1"}`}, Created: store.Creations{Group: vCreate1}}},
		},
		{
			Author: "grp set 1", Origin: ahead, Seq: 2, Version: vSet1, Time: 1009, Source: store.SourceAPI,
			Changes: []change{
				{Key: setA, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["198.51.100.1"]}`}, Created: store.Creations{Group: vCreate1}},
				{Key: setApexCNAME, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["bad.example."]}`}, Created: store.Creations{Group: vCreate1}},
			},
		},
		{
			Author: "grp delete 1", Origin: gone, Seq: 1, Version: vDelete1, Time: 1019, Source: store.SourceAPI,
			Changes: []change{{Key: grp, Op: store.OpDelete, Created: store.Creations{Group: vCreate1}, Previous: value{Object: `{"description":"v1"}`}, PreviousVersion: vCreate1, Seen: vApexCNAME}},
		},
		{
			Author: "grp recreate 2", Origin: ahead, Seq: 3, Version: vCreate2, Time: 1029, Source: store.SourceAPI,
			Changes: []change{{Key: grp, Op: store.OpRecreate, Value: value{Object: `{"description":"v2"}`}, Created: store.Creations{Group: vCreate2}, PreviousVersion: vDelete1}},
		},
		{
			Author: "grp set 2", Origin: ahead, Seq: 4, Version: vSet2, Time: 1039, Source: store.SourceAPI,
			Changes: []change{
				{Key: setA, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["198.51.100.2"]}`}, Created: store.Creations{Group: vCreate2}, PreviousVersion: vDelete1},
				{Key: setApexCNAME, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["apex.example."]}`}, Created: store.Creations{Group: vCreate2}, PreviousVersion: vDelete1},
			},
		},
		// Concurrent creation vCreate3 (no deletion of vCreate2 yet) + vSet3 under vCreate3, followed by
		// vSetOldCreation (newer timestamp, older creation vCreate2): vSetOldCreation wins and vSet3 stays
		// in reserve with group_created=vCreate3!
		{
			Author: "grp create 3", Origin: ahead, Seq: 5, Version: vCreate3, Time: 1049, Source: store.SourceAPI,
			Changes: []change{{Key: grp, Op: store.OpCreate, Value: value{Object: `{"description":"v3"}`}, Created: store.Creations{Group: vCreate3}, Previous: value{Object: `{"description":"v2"}`}, PreviousVersion: vCreate2}},
		},
		{
			Author: "grp set 3", Origin: ahead, Seq: 6, Version: vSet3, Time: 1059, Source: store.SourceAPI,
			Changes: []change{{Key: setA, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["198.51.100.3"]}`}, Created: store.Creations{Group: vCreate3}, Previous: value{Object: `{"ttl":300,"records":["198.51.100.2"]}`}, PreviousVersion: vSet2}},
		},
		{
			Author: "grp set older creation", Origin: apart, Seq: 1, Version: vSetOldCreation, Time: 1069, Source: store.SourceAPI,
			Changes: []change{{Key: setA, Op: store.OpPut, Value: value{Object: `{"ttl":300,"records":["198.51.100.4"]}`}, Created: store.Creations{Group: vCreate2}, Previous: value{Object: `{"ttl":300,"records":["198.51.100.2"]}`}, PreviousVersion: vSet2}},
		},
	}

	for _, st := range steps {
		if _, err := st.run(t.Context(), s); err != nil {
			_ = s.Close()
			t.Fatalf("%s: %v", st.Author, err)
		}
		m.apply(st, st.Version, local)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Clean DB must pass check() completely.
	if _, err := check(t.Context(), dir, m, local, nil, 0); err != nil {
		t.Fatalf("clean schema-10 DB failed check: %v", err)
	}

	for _, tc := range []struct {
		name     string
		query    string
		want     string
		database bool
	}{
		{"group_rrset missing row", "DELETE FROM group_rrset WHERE type = 1", "does not exist", false},
		{"group_rrset wrong group_created", "UPDATE group_rrset SET group_created = zeroblob(16) WHERE type = 1", "the table group_rrset has another group_created", true},
		{"group_rrset wrong active", "UPDATE group_rrset SET active = 0 WHERE type = 1", "is in use: false, not true", false},
		{"group_rrset wrong value", "UPDATE group_rrset SET value = CAST('{}' AS BLOB) WHERE type = 1", "has {}, not", false},
		{"dropped_group_rrset missing row", "DELETE FROM dropped_group_rrset", "the table dropped_group_rrset does not have", true},
		{"dropped_group_rrset wrong dropped", "UPDATE dropped_group_rrset SET dropped = zeroblob(16)", "the table dropped_group_rrset has another dropped", true},
		{"reserve wrong group_created", "UPDATE reserve SET group_created = zeroblob(16) WHERE kind = 'group-rrset'", "the table reserve has another group_created", true},
		{"record-group wrong newest", "UPDATE item SET newest = created WHERE kind = 'record-group'", "newest version is", false},
		{"record-group wrong zone_created", "UPDATE item SET zone_created = zeroblob(16) WHERE kind = 'record-group'", "the table item has another zone_created for record-group", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyDir := filepath.Join(t.TempDir(), "data")
			if err := copyFolder(dir, copyDir); err != nil {
				t.Fatal(err)
			}
			execute(t, copyDir, tc.query)
			var cerr error
			if tc.database {
				cerr = checkDatabase(t.Context(), filepath.Join(copyDir, databaseFile), m)
			} else {
				_, cerr = check(t.Context(), copyDir, m, local, nil, 0)
			}
			if cerr == nil || !strings.Contains(cerr.Error(), tc.want) {
				t.Errorf("got err=%v, want substring %q", cerr, tc.want)
			}
		})
	}
}
