package log

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// dirFiles returns the names and the total size of the files in dir.
func dirFiles(t *testing.T, dir string) ([]string, int64) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // renamed or deleted by a destination running meanwhile
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, e.Name())
		total += info.Size()
	}
	sort.Strings(names)
	return names, total
}

func newTestFileSink(t *testing.T, dir string, maxSize int64, maxAge time.Duration, clock *fakeClock) (*fileSink, *[]error) {
	t.Helper()
	s, err := newFileSink(FileOptions{Dir: dir, MaxSize: maxSize, MaxAge: maxAge}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	var errs []error
	s.setCounter(&counter{onError: func(err error) { errs = append(errs, err) }})
	t.Cleanup(func() { _ = s.close() })
	return s, &errs
}

func writeAt(t *testing.T, s *fileSink, clock *fakeClock, typ Type, msg string) {
	t.Helper()
	if err := s.write(newRecord(typ, LevelInfo, clock.Now(), msg)); err != nil {
		t.Fatal(err)
	}
	if err := s.flush(); err != nil {
		t.Fatal(err)
	}
}

func rotatedName(base string, at time.Time) string {
	return base + "-" + at.UTC().Format(rotatedLayout) + ".log"
}

func TestFileOneFilePerType(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	s, _ := newTestFileSink(t, dir, 0, 0, clock)
	if s.maxSize != DefaultFileMaxSize || s.maxAge != DefaultFileMaxAge || s.segAge != 24*time.Hour {
		t.Errorf("defaults: size %d age %v segment %v", s.maxSize, s.maxAge, s.segAge)
	}
	for _, typ := range []Type{TypeService, TypeQuery, TypeDebug, TypeSecurity} {
		writeAt(t, s, clock, typ, typ.String())
	}
	names, _ := dirFiles(t, dir)
	if strings.Join(names, ",") != "debug.log,query.log,service.log" {
		t.Fatalf("files = %v", names)
	}
	data, err := os.ReadFile(filepath.Join(dir, "service.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"type":"service"`) || !strings.Contains(string(data), `"type":"security"`) {
		t.Errorf("service.log = %s", data)
	}
	info, err := os.Stat(filepath.Join(dir, "service.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != fileMode {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
}

func TestFileRotationBySize(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	const maxSize = 10000 // segments of 1000 bytes
	s, errs := newTestFileSink(t, dir, maxSize, 0, clock)
	line := len(newRecord(TypeService, LevelInfo, clock.Now(), "m").buf) + 1
	perFile := 1000 / line

	start := clock.Now()
	for range perFile + 1 {
		writeAt(t, s, clock, TypeService, "m")
		clock.Advance(time.Second)
	}
	names, _ := dirFiles(t, dir)
	if want := []string{rotatedName("service", start), "service.log"}; strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v, want %v", names, want)
	}

	// Many more records: the total on disk never passes MaxSize, and the oldest files
	// go first. Query and debug records that find no query or debug file to delete
	// fail instead of deleting service files (D-0053); service records never fail.
	for i := range 40 * perFile {
		typ := Type(i % 3)
		err := s.write(newRecord(typ, LevelInfo, clock.Now(), "m"))
		if err != nil && (typ == TypeService || !errors.Is(err, errFilesFull)) {
			t.Fatalf("record %d (%s): %v", i, typ, err)
		}
		if err := s.flush(); err != nil {
			t.Fatal(err)
		}
		if _, total := dirFiles(t, dir); total > maxSize {
			t.Fatalf("total %d passes %d after %d records", total, maxSize, i)
		}
		clock.Advance(time.Second)
	}
	names, total := dirFiles(t, dir)
	if total < maxSize/2 || total != s.total {
		t.Errorf("total on disk %d, tracked %d", total, s.total)
	}
	for _, n := range names {
		if n == rotatedName("service", start) {
			t.Error("oldest file was not deleted")
		}
	}
	for _, err := range *errs {
		if !errors.Is(err, errFilesFull) {
			t.Errorf("error: %v", err)
		}
	}
}

func TestFileRotationByAge(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock) // segments of 1 hour
	t0 := clock.Now()

	writeAt(t, s, clock, TypeQuery, "a")
	clock.Advance(59 * time.Minute)
	writeAt(t, s, clock, TypeQuery, "b")
	if names, _ := dirFiles(t, dir); len(names) != 1 {
		t.Fatalf("rotated too early: %v", names)
	}
	clock.Advance(time.Minute)
	writeAt(t, s, clock, TypeQuery, "c")
	t1 := clock.Now()
	names, _ := dirFiles(t, dir)
	if want := rotatedName("query", t0) + ",query.log"; strings.Join(names, ",") != want {
		t.Fatalf("files = %v, want %s", names, want)
	}

	// Without records, maintain rotates the active file once it is a segment old.
	clock.Advance(30 * time.Minute)
	s.maintain()
	if names, _ := dirFiles(t, dir); len(names) != 2 {
		t.Fatalf("rotated too early: %v", names)
	}
	clock.Advance(30 * time.Minute)
	s.maintain()
	names, _ = dirFiles(t, dir)
	if want := rotatedName("query", t0) + "," + rotatedName("query", t1); strings.Join(names, ",") != want {
		t.Fatalf("files = %v, want %s", names, want)
	}

	// A rotated file is deleted when its oldest record is MaxAge old.
	clock.Set(t0.Add(7*time.Hour - time.Nanosecond))
	s.maintain()
	if names, _ := dirFiles(t, dir); len(names) != 2 {
		t.Fatalf("deleted too early: %v", names)
	}
	clock.Set(t0.Add(7 * time.Hour))
	s.maintain()
	if names, _ := dirFiles(t, dir); len(names) != 1 || names[0] != rotatedName("query", t1) {
		t.Fatalf("files = %v", names)
	}
	clock.Set(t1.Add(7 * time.Hour))
	s.maintain()
	if names, total := dirFiles(t, dir); len(names) != 0 || s.total != 0 || total != 0 {
		t.Fatalf("files = %v, tracked %d", names, s.total)
	}
	if len(*errs) != 0 {
		t.Errorf("errors: %v", *errs)
	}
}

func TestFileScanOnStart(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	t1 := clock.Now().Add(-2 * time.Hour)
	old := clock.Now().Add(-8 * 24 * time.Hour)
	recent := clock.Now().Add(-24 * time.Hour)
	files := map[string]string{
		"service.log":                          string(newRecord(TypeService, LevelInfo, t1, "left").buf) + "\n",
		"query.log":                            "",
		"debug.log":                            "not json\n",
		rotatedName("service", old):            "old\n",
		rotatedName("debug", recent):           "recent\n",
		"notes.txt":                            "keep\n",
		"service-garbage.log":                  "keep\n",
		"service-20261211T120000.000000000Z-x": "keep\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	debugMod := clock.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "debug.log"), debugMod, debugMod); err != nil {
		t.Fatal(err)
	}

	s, _ := newTestFileSink(t, dir, 0, 0, clock)
	names, total := dirFiles(t, dir)
	want := []string{
		rotatedName("debug", debugMod), rotatedName("debug", recent), "notes.txt", "query.log",
		rotatedName("service", t1), "service-20261211T120000.000000000Z-x", "service-garbage.log",
	}
	sort.Strings(want)
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v\nwant    %v", names, want)
	}
	known := total - int64(len("keep\n")*3)
	if s.total != known || len(s.rotated) != 3 {
		t.Errorf("tracked %d bytes in %d files, want %d", s.total, len(s.rotated), known)
	}
}

func TestFileNameCollision(t *testing.T) {
	dir := t.TempDir()
	// The clock is frozen, so every rotation has the same time, and segments of 100
	// bytes are smaller than one record.
	clock := newFakeClock()
	s, _ := newTestFileSink(t, dir, 1000, 0, clock)
	for range 4 {
		writeAt(t, s, clock, TypeService, strings.Repeat("x", 20))
	}
	names, _ := dirFiles(t, dir)
	base := strings.TrimSuffix(rotatedName("service", clock.Now()), ".log")
	want := []string{base + "-1.log", base + "-2.log", base + ".log", "service.log"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v, want %v", names, want)
	}
	for _, n := range names[:3] {
		if base, at, ok := parseRotatedName(n); !ok || base != "service" || !at.Equal(clock.Now()) {
			t.Errorf("parseRotatedName(%q) = %v, %v", n, at, ok)
		}
	}
}

func TestParseRotatedName(t *testing.T) {
	for name, ok := range map[string]bool{
		"query-20261211T120000.000000000Z.log":    true,
		"debug-20261211T120000.123456789Z-12.log": true,
		"service-20261211T120000.000000000Z.txt":  false,
		"service-20261211T120000.000000000Z-.log": false,
		"other-20261211T120000.000000000Z.log":    false,
		"service-2026.log":                        false,
		"service-20261311T120000.000000000Z.log":  false,
		"service.log":                             false,
	} {
		if _, _, got := parseRotatedName(name); got != ok {
			t.Errorf("parseRotatedName(%q) = %v, want %v", name, got, ok)
		}
	}
}

func TestFileWriteErrors(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	clock := newFakeClock()
	s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
	writeAt(t, s, clock, TypeService, "a")

	// The active file disappears: the rotation fails, is reported, and writing goes on
	// in a new file.
	if err := os.Remove(filepath.Join(dir, "service.log")); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	writeAt(t, s, clock, TypeService, "b")
	if len(*errs) != 1 || !errors.Is((*errs)[0], os.ErrNotExist) {
		t.Errorf("errors = %v", *errs)
	}
	if names, total := dirFiles(t, dir); len(names) != 1 || total != s.total {
		t.Errorf("files = %v, total %d, tracked %d", names, total, s.total)
	}

	// The folder disappears: the record is lost and the error returned.
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)
	if err := s.write(newRecord(TypeQuery, LevelInfo, clock.Now(), "lost")); err == nil {
		t.Error("write succeeded without the folder")
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		t.Fatal(err)
	}
	writeAt(t, s, clock, TypeQuery, "back")
}

func TestFirstRecordTime(t *testing.T) {
	dir := t.TempDir()
	fallback := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	at := time.Date(2026, 5, 6, 7, 8, 9, 123456000, time.UTC)
	for content, want := range map[string]time.Time{
		string(newRecord(TypeService, LevelInfo, at, "x").buf): at,
		`{"time":"2026-05-06T07:08:09`:                         fallback,
		`{"time":"2026-05-06T07:08:09.000000Zxxxxxx"}`:         fallback,
		`{"msg":"x"}`: fallback,
		"":            fallback,
	} {
		path := filepath.Join(dir, "f.log")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := firstRecordTime(path, fallback); !got.Equal(want) {
			t.Errorf("firstRecordTime(%q) = %v, want %v", content, got, want)
		}
	}
	if got := firstRecordTime(filepath.Join(dir, "missing"), fallback); !got.Equal(fallback) {
		t.Errorf("missing file: %v", got)
	}
}

// TestFileDestinationMaintains checks that the logger runs maintenance on its own,
// with the simulated clock.
func TestFileDestinationMaintains(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	l := mustNew(t, Options{
		Service:          []Destination{DestFile},
		File:             FileOptions{Dir: dir, MaxAge: 7 * time.Hour},
		Now:              clock.Now,
		maintainInterval: time.Millisecond,
	})
	l.Info("first")
	waitFor(t, func() bool { names, _ := dirFiles(t, dir); return len(names) == 1 })
	clock.Advance(8 * time.Hour)
	// Rotated first, then deleted by age: the folder ends empty.
	waitFor(t, func() bool { names, _ := dirFiles(t, dir); return len(names) == 0 })
}

// stateTimeout bounds waits for a state that only takes long on a loaded machine, such
// as the dispatcher encoding many large records under the race detector. It is only a
// safety net: the wait ends as soon as the state is reached.
const stateTimeout = 5 * time.Minute

// waitState polls cond until it holds, for up to stateTimeout.
func waitState(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(stateTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("state not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

// waitFor polls cond until it holds. It is used only where the test waits for the
// destination's own timer.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

// undeletable replaces the rotated file name in dir with a folder that has content, which
// the server cannot delete: it never deletes a folder with content.
func undeletable(t *testing.T, dir, name string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "inside"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPruneAgeSkipsUndeletableFile checks that a rotated file that cannot be deleted, a
// folder with content put in its place, does not keep the next rotated files from being
// deleted at MaxAge (specs/004): the failure is reported, the folder and its content stay,
// and the deletion is tried again only after rotateRetry.
func TestPruneAgeSkipsUndeletableFile(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	t0, t1 := clock.Now().Add(-6*time.Hour), clock.Now().Add(-5*time.Hour)
	for _, at := range []time.Time{t0, t1} {
		writeFile(t, filepath.Join(dir, rotatedName("query", at)), "record\n")
	}
	s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
	if len(s.rotated) != 2 {
		t.Fatalf("rotated %+v", s.rotated)
	}
	undeletable(t, dir, rotatedName("query", t0))
	clock.Set(t1.Add(7 * time.Hour)) // both are MaxAge old
	s.maintain()
	names, _ := dirFiles(t, dir)
	if want := rotatedName("query", t0); strings.Join(names, ",") != want {
		t.Fatalf("files = %v, want %s", names, want)
	}
	if data, err := os.ReadFile(filepath.Join(dir, rotatedName("query", t0), "inside")); err != nil || string(data) != "keep\n" { // #nosec G304 -- test file
		t.Errorf("content of the folder: %q, %v", data, err)
	}
	if len(*errs) != 1 || len(s.rotated) != 1 || s.total != int64(len("record\n")) {
		t.Fatalf("errors %v, rotated %+v, total %d", *errs, s.rotated, s.total)
	}
	// No attempt before rotateRetry, however many cleanups; one after.
	for range 10 {
		s.maintain()
	}
	if len(*errs) != 1 {
		t.Errorf("%d errors before rotateRetry: %v", len(*errs), *errs)
	}
	// rotateRetry is a second (docs/logging.md: "a second later at the earliest").
	clock.Advance(time.Second - time.Nanosecond)
	s.maintain()
	if len(*errs) != 1 {
		t.Errorf("%d errors just before a second: %v", len(*errs), *errs)
	}
	clock.Advance(time.Nanosecond)
	s.maintain()
	if len(*errs) != 2 {
		t.Errorf("%d errors after a second: %v", len(*errs), *errs)
	}
}

// TestMakeRoomSkipsUndeletableFile checks the same for MaxSize: a record that needs room
// deletes the next rotated file when the oldest cannot be deleted, instead of failing.
func TestMakeRoomSkipsUndeletableFile(t *testing.T) {
	dir := t.TempDir()
	clock := newFakeClock()
	const maxSize, size = 10000, 3300
	var times []time.Time
	for h := 3; h >= 1; h-- {
		at := clock.Now().Add(-time.Duration(h) * time.Hour)
		times = append(times, at)
		writeFile(t, filepath.Join(dir, rotatedName("query", at)), strings.Repeat("q", size-1)+"\n")
	}
	s, errs := newTestFileSink(t, dir, maxSize, 0, clock)
	undeletable(t, dir, rotatedName("query", times[0]))
	if err := s.write(newRecord(TypeQuery, LevelInfo, clock.Now(), strings.Repeat("m", 200))); err != nil {
		t.Fatalf("write: %v", err)
	}
	names, _ := dirFiles(t, dir)
	if want := rotatedName("query", times[0]) + "," + rotatedName("query", times[2]) + ",query.log"; strings.Join(names, ",") != want {
		t.Errorf("files = %v, want %s", names, want)
	}
	if len(*errs) != 1 || s.total > maxSize {
		t.Errorf("errors %v, total %d", *errs, s.total)
	}
}
