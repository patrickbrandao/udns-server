//go:build unix

package log

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fileState is what a test checks did not change: the content and the modification
// time of a file, or that it does not exist.
type fileState struct {
	exists  bool
	content string
	mod     time.Time
}

func stateOf(t *testing.T, path string) fileState {
	t.Helper()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileState{}
	}
	if err != nil {
		t.Fatal(err)
	}
	st := fileState{exists: true, mod: info.ModTime()}
	if info.Mode().IsRegular() {
		data, err := os.ReadFile(path) // #nosec G304 -- test file in a temporary folder
		if err != nil {
			t.Fatal(err)
		}
		st.content = string(data)
	}
	return st
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// checkLink checks that link is still a symbolic link to target.
func checkLink(t *testing.T, link, target string) {
	t.Helper()
	got, err := os.Readlink(link)
	if err != nil || got != target {
		t.Errorf("link %s: %q, %v; want a link to %s", filepath.Base(link), got, err, target)
	}
}

// TestNewRefusesSymlinkLogFile checks that a symbolic link in place of a log file in use
// stops the start, with the path and the reason, and that neither the link nor its
// target changes: the link is not followed, not renamed and not removed (D-0053).
func TestNewRefusesSymlinkLogFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(t *testing.T, outside string) string
		opts   Options
		file   string
	}{
		{
			name: "link to a file with records",
			target: func(t *testing.T, outside string) string {
				p := filepath.Join(outside, "victim")
				writeFile(t, p, string(newRecord(TypeService, LevelInfo, time.Unix(0, 0), "old").buf)+"\n")
				return p
			},
			opts: Options{Service: []Destination{DestFile}},
			file: "service.log",
		},
		{
			name: "link to an empty file",
			target: func(t *testing.T, outside string) string {
				p := filepath.Join(outside, "empty")
				writeFile(t, p, "")
				return p
			},
			opts: Options{Service: []Destination{DestStdout}, Query: []Destination{DestFile}},
			file: "query.log",
		},
		{
			name:   "link to a folder",
			target: func(_ *testing.T, outside string) string { return outside },
			opts:   Options{Service: []Destination{DestFile}},
			file:   "service.log",
		},
		{
			name:   "broken link",
			target: func(_ *testing.T, outside string) string { return filepath.Join(outside, "missing") },
			opts:   Options{Service: []Destination{DestFile}, Debug: []Destination{DestFile}},
			file:   "debug.log",
		},
		{
			name:   "relative link",
			target: func(_ *testing.T, _ string) string { return "other.log" },
			opts:   Options{Service: []Destination{DestFile}},
			file:   "service.log",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "logs")
			outside := filepath.Join(root, "outside")
			mkdir(t, dir)
			mkdir(t, outside)
			target := tc.target(t, outside)
			link := filepath.Join(dir, tc.file)
			symlink(t, target, link)
			resolved := target
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(dir, target)
			}
			before := stateOf(t, resolved)
			opts := tc.opts
			opts.File = FileOptions{Dir: dir}
			opts.Stdout = io.Discard
			goroutines := runtime.NumGoroutine()
			l, err := New(opts)
			if err == nil {
				shutdown(t, l, waitTimeout)
				t.Fatal("New succeeded with a symbolic link in place of a log file")
			}
			if !errors.Is(err, errSymlink) || strings.Count(err.Error(), link) != 1 ||
				!strings.Contains(err.Error(), "is a symbolic link") {
				t.Errorf("New = %v; want the path %s once and the reason", err, link)
			}
			t.Log(err)
			checkLink(t, link, target)
			if after := stateOf(t, resolved); after != before {
				t.Errorf("target changed: %+v, then %+v", before, after)
			}
			// Nothing was renamed or created in the log folder, besides the files of the
			// other types in use.
			names, _ := dirFiles(t, dir)
			for _, n := range names {
				if n != tc.file && !strings.HasSuffix(n, ".log") || strings.Contains(n, "-") {
					t.Errorf("unexpected file %s in %v", n, names)
				}
			}
			if n := runtime.NumGoroutine(); n > goroutines {
				t.Errorf("%d goroutines left by a failed New", n-goroutines)
			}
		})
	}
}

// TestSymlinkOfUnusedTypeIgnored checks that a link in place of the file of a type that
// is not sent to the file destination is left alone: the server never opens that file.
func TestSymlinkOfUnusedTypeIgnored(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	mkdir(t, dir)
	target := filepath.Join(root, "victim")
	writeFile(t, target, "keep\n")
	symlink(t, target, filepath.Join(dir, "debug.log"))
	l := mustNew(t, Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
	l.Info("x")
	shutdown(t, l, waitTimeout)
	checkLink(t, filepath.Join(dir, "debug.log"), target)
	if st := stateOf(t, target); st.content != "keep\n" {
		t.Errorf("target = %q", st.content)
	}
}

// TestLogFolderMayBeSymlink checks that the log folder itself may be a link, chosen by
// the operator: the files are created in its target.
func TestLogFolderMayBeSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real")
	mkdir(t, target)
	dir := filepath.Join(root, "logs")
	symlink(t, target, dir)
	l := mustNew(t, Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
	l.Info("through the folder link")
	shutdown(t, l, waitTimeout)
	info, err := os.Lstat(filepath.Join(target, "service.log"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("service.log: %v, %v", info, err)
	}
	if st := stateOf(t, filepath.Join(target, "service.log")); !strings.Contains(st.content, "through the folder link") {
		t.Errorf("service.log = %q", st.content)
	}
	checkBalance(t, l.Stats(), 1)
	if d := l.Stats().Destinations[0]; d.Written != 1 {
		t.Errorf("%+v", d)
	}
}

// TestReopenRefusesSymlink puts a link in place of the active file after the start, as
// another process could: when the file destination opens it again, after a failed write
// or after a rotation, the open fails and the record counts as failed; the target does
// not change.
func TestReopenRefusesSymlink(t *testing.T) {
	for _, after := range []string{"failed write", "rotation"} {
		t.Run(after, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "logs")
			target := filepath.Join(root, "victim")
			writeFile(t, target, "keep\n")
			clock := newFakeClock()
			s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
			writeAt(t, s, clock, TypeService, "first")
			path := filepath.Join(dir, "service.log")
			if after == "failed write" {
				// What a failed write leaves: the file closed, to be opened again.
				s.closeActive(&s.files[0])
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				symlink(t, target, path)
			} else {
				// The link appears right after the rotation renamed the file.
				s.rename = func(oldpath, newpath string) error {
					if err := os.Rename(oldpath, newpath); err != nil {
						return err
					}
					return os.Symlink(target, oldpath)
				}
				clock.Advance(time.Hour) // a segment
			}
			err := s.write(newRecord(TypeService, LevelInfo, clock.Now(), "second"))
			if !errors.Is(err, errSymlink) {
				t.Fatalf("write = %v, want the symbolic link refused", err)
			}
			if s.c.failed.Load() != 1 || len(*errs) == 0 || !errors.Is((*errs)[len(*errs)-1], errSymlink) {
				t.Errorf("failed %d, errors %v", s.c.failed.Load(), *errs)
			}
			if st := stateOf(t, target); st.content != "keep\n" {
				t.Errorf("target = %q", st.content)
			}
			checkLink(t, path, target)
		})
	}
}

// TestRotatedSymlinkRemoved checks that a link with the name of a rotated file, left in
// the folder, counts as an expired file: the cleanup at the start deletes the link
// itself and never its target, whatever the target is.
func TestRotatedSymlinkRemoved(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	mkdir(t, dir)
	clock := newFakeClock()
	recent := clock.Now().Add(-time.Hour) // young: a regular file of this age is kept
	target := filepath.Join(root, "victim")
	writeFile(t, target, strings.Repeat("v", 5000)+"\n")
	links := map[string]string{
		rotatedName("service", recent):                  target,
		rotatedName("query", recent.Add(time.Second)):   root,
		rotatedName("debug", recent.Add(2*time.Second)): filepath.Join(root, "missing"),
	}
	for name, to := range links {
		symlink(t, to, filepath.Join(dir, name))
	}
	kept := rotatedName("service", recent.Add(3*time.Second))
	writeFile(t, filepath.Join(dir, kept), "kept\n")
	before := stateOf(t, target)
	s, _ := newTestFileSink(t, dir, 0, 0, clock)
	names, total := dirFiles(t, dir)
	if strings.Join(names, ",") != kept {
		t.Errorf("files = %v, want only %s", names, kept)
	}
	if s.total != total || len(s.rotated) != 1 {
		t.Errorf("tracked %d bytes in %d files, on disk %d", s.total, len(s.rotated), total)
	}
	if after := stateOf(t, target); after != before {
		t.Errorf("target changed: %+v, then %+v", before, after)
	}
	if _, err := os.Stat(root); err != nil {
		t.Error(err)
	}
}

// TestRotatedSymlinkCountsItsOwnSize checks that a rotated link that cannot be deleted
// counts with the size of the link itself, not of its target, and stays counted as
// expired, to be deleted by a later cleanup.
func TestRotatedSymlinkCountsItsOwnSize(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	mkdir(t, dir)
	clock := newFakeClock()
	target := filepath.Join(root, "victim")
	writeFile(t, target, strings.Repeat("v", 5000)+"\n")
	name := rotatedName("service", clock.Now().Add(-time.Hour))
	symlink(t, target, filepath.Join(dir, name))
	chmod(t, dir, 0o500) // the link cannot be deleted
	s, _ := newTestFileSink(t, dir, 0, 0, clock)
	if len(s.rotated) != 1 || s.total != int64(len(target)) || !s.rotated[0].start.IsZero() {
		t.Fatalf("rotated %+v, tracked %d, want the link with %d bytes", s.rotated, s.total, len(target))
	}
	// The folder takes changes again: the next cleanup, once a failed deletion may be
	// tried again (rotateRetry), deletes the link.
	chmod(t, dir, 0o700)
	clock.Advance(rotateRetry)
	s.maintain()
	if names, _ := dirFiles(t, dir); len(names) != 0 || s.total != 0 {
		t.Errorf("files = %v, tracked %d", names, s.total)
	}
	if st := stateOf(t, target); st.content != strings.Repeat("v", 5000)+"\n" {
		t.Error("target changed")
	}
}

// TestActiveSymlinkNotRotated checks that the scan of the files left by an earlier run
// does not rename a link in place of an active file, even when its target has records:
// the start then refuses it.
func TestActiveSymlinkNotRotated(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	mkdir(t, dir)
	target := filepath.Join(root, "victim")
	writeFile(t, target, string(newRecord(TypeService, LevelInfo, time.Unix(0, 0), "old").buf)+"\n")
	link := filepath.Join(dir, "service.log")
	symlink(t, target, link)
	s, _ := newTestFileSink(t, dir, 0, 0, newFakeClock())
	if len(s.rotated) != 0 || s.total != 0 {
		t.Errorf("rotated %+v, tracked %d", s.rotated, s.total)
	}
	checkLink(t, link, target)
	if err := s.start([len(fileBases)]bool{true, false, false}); !errors.Is(err, errSymlink) {
		t.Errorf("start = %v", err)
	}
}

// TestNoFollowHelpers checks that the truncation of an expired file, the reading of the
// time of its first record and the write probe never follow a link.
func TestNoFollowHelpers(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "victim")
	at := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	content := string(newRecord(TypeService, LevelInfo, at, "x").buf) + "\n"
	writeFile(t, target, content)
	link := filepath.Join(root, "service.log")
	symlink(t, target, link)
	if err := truncateFile(link, 0); !errors.Is(err, errSymlink) {
		t.Errorf("truncateFile = %v", err)
	}
	fallback := time.Unix(0, 0)
	if got := firstRecordTime(link, fallback); !got.Equal(fallback) {
		t.Errorf("firstRecordTime followed the link: %v", got)
	}
	if err := probeAppend(link); !errors.Is(err, errSymlink) {
		t.Errorf("probeAppend = %v", err)
	}
	if isFIFO(link) {
		t.Error("isFIFO followed the link")
	}
	if st := stateOf(t, target); st.content != content {
		t.Errorf("target = %q", st.content)
	}
	// The expired active file, closed and replaced by a link, is not truncated: it
	// takes no record.
	dir := filepath.Join(root, "logs")
	clock := newFakeClock()
	s, _ := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
	writeAt(t, s, clock, TypeService, "first")
	s.closeActive(&s.files[0])
	s.rename = func(string, string) error { return errors.New("read-only file system") }
	path := filepath.Join(dir, "service.log")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	symlink(t, target, path)
	clock.Advance(7 * time.Hour)
	if err := s.write(newRecord(TypeService, LevelInfo, clock.Now(), "late")); !errors.Is(err, errSymlink) {
		t.Errorf("write = %v", err)
	}
	if st := stateOf(t, target); st.content != content {
		t.Errorf("target = %q", st.content)
	}
}

// TestLinkPutWhileRunning puts a link in place of the active file while it is open, as
// another program could. The records keep going to the original file, through the open
// descriptor; the next rotation renames the link itself, which counts with its own size
// and as expired, and the next record creates a new regular file; the cleanup deletes the
// link, never its target.
func TestLinkPutWhileRunning(t *testing.T) {
	for _, kind := range []string{"file", "folder", "missing"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "logs")
			target := filepath.Join(root, "victim")
			content := strings.Repeat("v", 5000) + "\n"
			switch kind {
			case "file":
				writeFile(t, target, content)
			case "folder":
				mkdir(t, target)
			}
			before := stateOf(t, target)
			clock := newFakeClock()
			s, errs := newTestFileSink(t, dir, 0, 7*time.Hour, clock)
			first := clock.Now()
			writeAt(t, s, clock, TypeService, "one")
			active := filepath.Join(dir, "service.log")
			moved := filepath.Join(dir, "moved-away")
			if err := os.Rename(active, moved); err != nil {
				t.Fatal(err)
			}
			symlink(t, target, active)
			writeAt(t, s, clock, TypeService, "two")
			if got := readLines(t, moved); len(got) != 2 || !strings.Contains(got[1], `"msg":"two"`) {
				t.Errorf("%s = %q, want both records", moved, got)
			}
			checkLink(t, active, target)

			// The rotation by age renames the link; the link cannot be deleted yet.
			s.remove = func(string) error { return errors.New("operation not permitted") }
			clock.Advance(time.Hour) // a segment
			writeAt(t, s, clock, TypeService, "three")
			rotated := filepath.Join(dir, rotatedName("service", first))
			checkLink(t, rotated, target)
			link, err := os.Lstat(rotated)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(active)
			if err != nil || !info.Mode().IsRegular() {
				t.Fatalf("%s is not a regular file: %v, %v", active, info, err)
			}
			if got := readLines(t, active); len(got) != 1 || !strings.Contains(got[0], `"msg":"three"`) {
				t.Errorf("%s = %q", active, got)
			}
			if len(s.rotated) != 1 || s.rotated[0].size != link.Size() || !s.rotated[0].start.IsZero() {
				t.Errorf("rotated %+v, want the link with its own %d bytes, expired", s.rotated, link.Size())
			}
			if s.total != link.Size()+info.Size() {
				t.Errorf("tracked %d bytes, want %d of the link and %d of %s", s.total, link.Size(), info.Size(), active)
			}
			if s.c.failed.Load() != 0 || len(*errs) == 0 {
				t.Errorf("failed %d, errors %v", s.c.failed.Load(), *errs)
			}

			// The next cleanup, once a failed deletion may be tried again (rotateRetry),
			// deletes the link.
			s.remove = os.Remove
			clock.Advance(rotateRetry)
			s.maintain()
			if _, err := os.Lstat(rotated); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s left: %v", rotated, err)
			}
			if s.total != info.Size() || len(s.rotated) != 0 {
				t.Errorf("tracked %d bytes in %d rotated files, want %d", s.total, len(s.rotated), info.Size())
			}
			if after := stateOf(t, target); after != before {
				t.Errorf("target changed: %+v, then %+v", before, after)
			}
		})
	}
}

// TestHardLinkedLogFileAccepted fixes what happens when a log file has another name, a
// hard link, outside the folder: it is not refused (D-0053, "Arquivos de log com mais de
// um nome"). An empty one is written, as the same file; one with records is rotated
// like any file left by an earlier run, within the folder, and its other name keeps its
// content.
func TestHardLinkedLogFileAccepted(t *testing.T) {
	old := string(newRecord(TypeService, LevelInfo, time.Unix(0, 0), "old").buf) + "\n"
	for _, content := range []string{"", old} {
		root := t.TempDir()
		dir := filepath.Join(root, "logs")
		mkdir(t, dir)
		other := filepath.Join(root, "other")
		writeFile(t, other, content)
		if err := os.Link(other, filepath.Join(dir, "service.log")); err != nil {
			t.Fatal(err)
		}
		l := mustNew(t, Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
		l.Info("through the hard link")
		shutdown(t, l, waitTimeout)
		got := readLines(t, other)
		if content == "" {
			if len(got) != 1 || !strings.Contains(got[0], `"msg":"through the hard link"`) {
				t.Errorf("empty file with another name: %q", got)
			}
			continue
		}
		if len(got) != 1 || got[0]+"\n" != old {
			t.Errorf("file with records and another name: %q", got)
		}
		if lines := readLines(t, filepath.Join(dir, "service.log")); len(lines) != 1 || !strings.Contains(lines[0], "through the hard link") {
			t.Errorf("service.log = %q", lines)
		}
	}
}

// readLines returns the lines of a file.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}
