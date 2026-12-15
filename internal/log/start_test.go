package log

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNewFailsWhenLogFileCannotBeOpened checks that New opens the files of the file
// destination at start and returns an error that names the path and the reason when
// it cannot (D-0053), leaving nothing open or running.
func TestNewFailsWhenLogFileCannotBeOpened(t *testing.T) {
	root := os.Getuid() == 0
	type setup func(t *testing.T, dir string)
	tests := []struct {
		name      string
		setup     setup
		opts      Options
		path      string // relative to dir; "" is dir itself
		reason    error
		needsUser bool // root ignores permissions
	}{
		{
			name:      "folder without write permission",
			setup:     func(t *testing.T, dir string) { chmod(t, dir, 0o555) },
			opts:      Options{Service: []Destination{DestStdout, DestFile}},
			reason:    fs.ErrPermission,
			needsUser: true,
		},
		{
			name: "read-only folder with the file already there",
			setup: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "service.log"), "")
				chmod(t, dir, 0o555)
			},
			opts:      Options{Service: []Destination{DestFile}},
			reason:    fs.ErrPermission,
			needsUser: true,
		},
		{
			name: "file without write permission",
			setup: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "query.log"), "")
				chmod(t, filepath.Join(dir, "query.log"), 0o400)
			},
			opts:      Options{Service: []Destination{DestStdout}, Query: []Destination{DestFile}},
			path:      "query.log",
			reason:    fs.ErrPermission,
			needsUser: true,
		},
		{
			name:   "file is a folder",
			setup:  func(t *testing.T, dir string) { mkdir(t, filepath.Join(dir, "service.log")) },
			opts:   Options{Service: []Destination{DestFile}},
			path:   "service.log",
			reason: syscall.EISDIR,
		},
		{
			name:   "file of debug records is a folder",
			setup:  func(t *testing.T, dir string) { mkdir(t, filepath.Join(dir, "debug.log")) },
			opts:   Options{Service: []Destination{DestFile}, Query: []Destination{DestFile}, Debug: []Destination{DestFile}},
			path:   "debug.log",
			reason: syscall.EISDIR,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needsUser && root {
				t.Skip("root ignores file and folder permissions")
			}
			dir := filepath.Join(t.TempDir(), "logs")
			mkdir(t, dir)
			tc.setup(t, dir)
			opts := tc.opts
			opts.File = FileOptions{Dir: dir}
			opts.Stdout = io.Discard
			before := runtime.NumGoroutine()
			l, err := New(opts)
			if err == nil {
				shutdown(t, l, waitTimeout)
				t.Fatal("New succeeded")
			}
			want := filepath.Join(dir, tc.path)
			if !strings.Contains(err.Error(), want) || !errors.Is(err, tc.reason) {
				t.Errorf("New = %v; want the path %s and %v", err, want, tc.reason)
			}
			if !strings.HasPrefix(err.Error(), "log.file.dir: ") {
				t.Errorf("New = %v; want the key first", err)
			}
			if strings.Count(err.Error(), want) != 1 {
				t.Errorf("path repeated in %q", err)
			}
			if n := runtime.NumGoroutine(); n > before {
				t.Errorf("%d goroutines left by a failed New", n-before)
			}
			t.Log(err)
		})
	}
}

// TestNewAcceptsFIFOWithoutReader checks that a FIFO whose reader is not there yet does
// not stop the start: the destination waits for the reader, as a stuck destination, and
// writes once it comes.
func TestNewAcceptsFIFOWithoutReader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	l, err := New(Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}})
	if err != nil {
		t.Fatalf("New with a FIFO without a reader: %v", err)
	}
	l.Info("waits for the reader")
	r, err := os.Open(path) // #nosec G304 -- test FIFO in a temporary folder
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	shutdown(t, l, waitTimeout)
	data, err := io.ReadAll(r)
	if err != nil || !strings.Contains(string(data), "waits for the reader") {
		t.Errorf("read %q, %v", data, err)
	}
	checkBalance(t, l.Stats(), 1)
}

// TestFileStartClosesOnError checks that the files opened before the one that fails
// are closed.
func TestFileStartClosesOnError(t *testing.T) {
	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, "query.log"))
	s, err := newFileSink(FileOptions{Dir: dir}, newFakeClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.start([len(fileBases)]bool{true, true, false}); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("start = %v", err)
	}
	for _, a := range s.files {
		if a.f != nil {
			t.Errorf("%s.log left open", a.base)
		}
	}
	// The folder itself was not renamed by the scan of the files left by an earlier run.
	if info, err := os.Stat(filepath.Join(dir, "query.log")); err != nil || !info.IsDir() {
		t.Errorf("query.log: %v", err)
	}
}

// TestNewOpensFilesAtStart checks that the files of the types sent to the file
// destination exist as soon as New returns, and only those.
func TestNewOpensFilesAtStart(t *testing.T) {
	dir := t.TempDir()
	l := mustNew(t, Options{Service: []Destination{DestStdout}, Query: []Destination{DestFile}, Stdout: io.Discard, File: FileOptions{Dir: dir}})
	if names, _ := dirFiles(t, dir); strings.Join(names, ",") != "query.log" {
		t.Errorf("files = %v", names)
	}
	l.Log(TypeQuery, LevelInfo, "q")
	waitFor(t, func() bool { return l.Stats().Destinations[0].Written == 1 })
}

// TestNewStartsWithNetworkDestinationsDown checks that an unreachable remote syslog and
// a local syslog that is down do not stop the start.
func TestNewStartsWithNetworkDestinationsDown(t *testing.T) {
	ln, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens there any more
	dir := t.TempDir()
	l, err := New(Options{
		Service: []Destination{DestFile, DestSyslog, DestSyslogRemote},
		File:    FileOptions{Dir: dir},
		Syslog:  SyslogOptions{Path: filepath.Join(dir, "missing.sock")},
		Remote:  RemoteOptions{Address: "tcp://" + addr},
	})
	if err != nil {
		t.Fatalf("New with the syslog destinations down: %v", err)
	}
	l.Info("x")
	shutdown(t, l, waitTimeout)
	s := l.Stats()
	for _, d := range s.Destinations {
		want := d.Destination != DestFile
		if (d.Failed == 1) != want {
			t.Errorf("%+v", d)
		}
	}
	checkBalance(t, s, 1)
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStartRemovesStaleProbes checks that the write probes left by a process that died
// between creating and deleting them are deleted at the start, once they are a minute old
// (staleProbeAge), so that they do not belong to another process checking the folder:
// only empty regular files with the name of a probe, never a file with content, a folder,
// a link, a FIFO or a socket, nor the target of a link. The ages are written as numbers,
// not from staleProbeAge, so that the test fixes the minute: 59 seconds is kept, 60 and 61
// are deleted.
func TestStartRemovesStaleProbes(t *testing.T) {
	root := shortTempDir(t) // short enough for a Unix socket
	dir := filepath.Join(root, "logs")
	mkdir(t, dir)
	clock := newFakeClock()
	ago := func(d time.Duration) time.Time { return clock.Now().Add(-d) }
	old := ago(time.Hour)
	target := filepath.Join(root, "victim")
	writeFile(t, target, "keep\n")
	setTime := func(path string, at time.Time) {
		t.Helper()
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	setTime(target, old)
	for name, at := range map[string]time.Time{
		probePrefix + "60s": ago(60 * time.Second), probePrefix + "61s": ago(61 * time.Second),
		probePrefix + "day": ago(24 * time.Hour), probePrefix + "59s": ago(59 * time.Second),
		"write-check-1234": old,
	} {
		writeFile(t, filepath.Join(dir, name), "")
		setTime(filepath.Join(dir, name), at)
	}
	// A probe is never written: a file with content and the name of a probe belongs to
	// someone else, whatever its age.
	notes := filepath.Join(dir, probePrefix+"notas.txt")
	writeFile(t, notes, "user notes\n")
	setTime(notes, old)
	writeFile(t, filepath.Join(dir, probePrefix+"x"), "x")
	setTime(filepath.Join(dir, probePrefix+"x"), old)
	mkdir(t, filepath.Join(dir, probePrefix+"folder"))
	setTime(filepath.Join(dir, probePrefix+"folder"), old)
	if err := os.Symlink(target, filepath.Join(dir, probePrefix+"link")); err != nil {
		t.Fatal(err)
	}
	// An empty FIFO and an empty socket: old and of size 0, but not regular files.
	fifo := filepath.Join(dir, probePrefix+"fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	setTime(fifo, old)
	sock, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, probePrefix+"sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	setTime(filepath.Join(dir, probePrefix+"sock"), old)
	l := mustNew(t, Options{Service: []Destination{DestFile}, File: FileOptions{Dir: dir}, Now: clock.Now})
	names, _ := dirFiles(t, dir)
	want := []string{"59s", "fifo", "folder", "link", "notas.txt", "sock", "x"}
	for i, w := range want {
		want[i] = probePrefix + w
	}
	want = append(want, "service.log", "write-check-1234")
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("files = %v\nwant    %v", names, want)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep\n" { // #nosec G304 -- test file
		t.Errorf("target = %q, %v", data, err)
	}
	if data, err := os.ReadFile(notes); err != nil || string(data) != "user notes\n" { // #nosec G304 -- test file
		t.Errorf("%s = %q, %v", notes, data, err)
	}
	l.Info("x")
}
