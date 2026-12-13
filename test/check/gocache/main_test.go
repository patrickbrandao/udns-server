package main

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// asProgram makes the test binary behave as the program, with its arguments.
const asProgram = "GOCACHE_TEST_AS_PROGRAM"

func TestMain(m *testing.M) {
	if os.Getenv(asProgram) != "" {
		main()
	}
	os.Exit(m.Run())
}

// put writes an entry of size bytes, used ago before now.
func put(t *testing.T, folder, name string, size int, ago time.Duration) {
	t.Helper()
	path := filepath.Join(folder, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), size), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-ago)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// list returns the names in the folder.
func list(t *testing.T, folder string) []string {
	t.Helper()
	found, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(found))
	for _, e := range found {
		names = append(names, e.Name())
	}
	return names
}

func open(t *testing.T, c *cache) (string, *os.File) {
	t.Helper()
	folder, lock, err := c.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	return folder, lock
}

func newCache(t *testing.T, limit int64) (*cache, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	return &cache{dir: filepath.Join(t.TempDir(), "cache"), limit: limit, log: &log}, &log
}

func TestUnderTheLimitKeepsTheFolder(t *testing.T) {
	c, log := newCache(t, mib)
	first, _ := open(t, c)
	if want := filepath.Join(c.dir, "go-1"); first != want {
		t.Fatalf("first folder %s, want %s", first, want)
	}
	put(t, first, "aa/one-d", 100<<10, time.Hour)
	if again, _ := open(t, c); again != first {
		t.Errorf("second command got %s, want %s", again, first)
	}
	if log.Len() != 0 {
		t.Errorf("unexpected message: %s", log)
	}
}

func TestAboveTheLimitKeepsWhatWasUsedLast(t *testing.T) {
	c, log := newCache(t, mib)
	first, lock := open(t, c)
	put(t, first, "README", 10, 0)
	put(t, first, "aa/new-d", 200<<10, time.Minute)
	put(t, first, "golangci-lint/bb/recent-d", 200<<10, time.Hour)
	put(t, first, "cc/older-d", 400<<10, 48*time.Hour)
	put(t, first, "dd/oldest-d", 400<<10, 72*time.Hour)
	_ = lock.Close()

	second, _ := open(t, c)
	if want := filepath.Join(c.dir, "go-2"); second != want {
		t.Fatalf("folder %s, want %s", second, want)
	}
	files, err := entries(second)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.path)
	}
	if want := []string{"aa/new-d", "golangci-lint/bb/recent-d"}; !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	if size, err := diskUsage(second); err != nil || size > c.limit/2 {
		t.Errorf("the next folder starts with %d bytes (%v), more than half of %d", size, err, c.limit)
	}
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there (%v), and nothing uses it", first, err)
	}
	if got, want := list(t, c.dir), []string{"go-2"}; !slices.Equal(got, want) {
		t.Errorf("the cache holds %v, want %v", got, want)
	}
	if !strings.Contains(log.String(), "above the limit of 1 MiB") {
		t.Errorf("message %q does not say why", log)
	}
}

func TestFolderInUseStays(t *testing.T) {
	c, _ := newCache(t, mib)
	first, inUse := open(t, c)
	put(t, first, "aa/big-d", 2<<20, time.Minute)
	second, other := open(t, c)
	if second == first {
		t.Fatal("the folder above the limit is still in use for new commands")
	}
	if _, err := os.Stat(filepath.Join(first, "aa/big-d")); err != nil {
		t.Errorf("an entry of a folder in use is gone: %v", err)
	}
	_ = other.Close()
	_ = inUse.Close()
	open(t, c)
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there (%v) after its last command ended", first, err)
	}
}

func TestLeftoversOfKilledCommands(t *testing.T) {
	c, _ := newCache(t, mib)
	// A copy that did not end.
	put(t, filepath.Join(c.dir, "next"), "aa/half-d", 10, 0)
	put(t, c.dir, "go-3/aa/big-d", 2<<20, 0)
	put(t, c.dir, "go-other/aa/x-d", 10, 0)
	folder, _ := open(t, c)
	if want := filepath.Join(c.dir, "go-4"); folder != want {
		t.Fatalf("folder %s, want %s", folder, want)
	}
	if names := list(t, folder); len(names) != 0 {
		t.Errorf("the folder has %v, from a copy that did not end", names)
	}
	want := []string{"go-4", "go-other"}
	if got := list(t, c.dir); !slices.Equal(got, want) {
		t.Errorf("the cache holds %v, want %v", got, want)
	}
}

// What is kept does not end at the first entry that does not fit.
func TestLargeEntryLeavesRoomForTheOthers(t *testing.T) {
	c, _ := newCache(t, mib)
	first, lock := open(t, c)
	put(t, first, "aa/large-d", 900<<10, time.Minute)
	put(t, first, "bb/small-d", 200<<10, time.Hour)
	put(t, first, "cc/older-d", 200<<10, 48*time.Hour)
	put(t, first, "dd/oldest-d", 200<<10, 72*time.Hour)
	_ = lock.Close()

	second, _ := open(t, c)
	if got, want := list(t, second), []string{"bb", "cc"}; !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	if size, err := diskUsage(second); err != nil || size > c.limit/2 {
		t.Errorf("the next folder starts with %d bytes (%v), more than half of %d", size, err, c.limit)
	}
}

// openOrHang fails when open does not end. The time only counts when it never does.
func openOrHang(t *testing.T, c *cache) (string, error) {
	t.Helper()
	type result struct {
		folder string
		lock   *os.File
		err    error
	}
	done := make(chan result, 1)
	go func() {
		folder, lock, err := c.open()
		done <- result{folder, lock, err}
	}()
	select {
	case r := <-done:
		if r.err == nil {
			_ = r.lock.Close()
		}
		return r.folder, r.err
	case <-time.After(2 * time.Minute):
		t.Fatal("open does not end")
		return "", nil
	}
}

// A number written in another way is not a folder of the cache: the folder that it would be, go-1,
// is another one, and open looked for it for ever.
func TestOtherNamesOfANumber(t *testing.T) {
	for _, name := range []string{"go-01", "go-+1", "go-0", "go--1", "go-1x", "go-", "1", "go-go-1", "go-99999999999999999999"} {
		t.Run(name, func(t *testing.T) {
			c, _ := newCache(t, mib)
			put(t, c.dir, name+"/aa/x-d", 2<<20, 0)
			folder, err := openOrHang(t, c)
			if want := filepath.Join(c.dir, "go-1"); err != nil || folder != want {
				t.Errorf("folder %s (%v), want %s", folder, err, want)
			}
			if _, err := os.Stat(filepath.Join(c.dir, name, "aa/x-d")); err != nil {
				t.Errorf("what is not of the cache was touched: %v", err)
			}
		})
	}
}

// On a disk where the case of a name does not matter (macOS), making go-1 finds Go-1, and the folder
// after go-1 finds Go-2, with something in it or empty. The error says what to remove.
func TestSameNameInAnotherCase(t *testing.T) {
	for _, tt := range []struct {
		name, taken string
		number      int
		files       []string
	}{
		{"first folder", "Go-1", 1, []string{"Go-1/aa/x-d"}},
		{"next folder", "Go-2", 2, []string{"go-1/aa/big-d", "Go-2/aa/x-d"}},
		{"next folder, empty", "GO-2", 2, []string{"go-1/aa/big-d"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newCache(t, mib)
			for _, name := range tt.files {
				put(t, c.dir, name, 2<<20, 0)
			}
			if err := os.MkdirAll(filepath.Join(c.dir, tt.taken), 0o750); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(c.folder(tt.number))
			same := err == nil
			folder, err := openOrHang(t, c)
			if want := filepath.Join(c.dir, tt.taken) + ": remove it"; same && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("folder %s (%v), want an error with %q", folder, err, want)
			}
			if !same && (err != nil || folder != c.folder(tt.number)) {
				t.Errorf("%s is another folder here, and it got in the way: folder %s (%v)", tt.taken, folder, err)
			}
		})
	}
}

func TestLastNumber(t *testing.T) {
	c, _ := newCache(t, mib)
	put(t, c.folder(math.MaxInt), "aa/big-d", 2<<20, 0)
	if folder, err := openOrHang(t, c); err == nil || !strings.Contains(err.Error(), "no number comes after it") {
		t.Errorf("folder %s (%v), want an error", folder, err)
	}
}

// What is behind a link would not be measured, so nothing that is not a folder or a regular file
// is accepted.
func TestLinksAreRefused(t *testing.T) {
	for _, tt := range []struct {
		name  string
		plant func(c *cache, outside string) error
		text  string
	}{
		{"last folder", func(c *cache, outside string) error {
			return os.Symlink(outside, c.folder(1))
		}, "go-1 is not a folder"},
		{"older folder", func(c *cache, outside string) error {
			return errors.Join(os.Symlink(outside, c.folder(1)), os.Mkdir(c.folder(2), 0o750))
		}, "go-1 is not a folder"},
		{"file with the name of a folder", func(c *cache, _ string) error {
			return os.WriteFile(c.folder(1), nil, 0o600)
		}, "go-1 is not a folder"},
		{"folder of entries", func(c *cache, outside string) error {
			return errors.Join(os.Mkdir(c.folder(1), 0o750), os.Symlink(outside, filepath.Join(c.folder(1), "aa")))
		}, "aa is neither a folder nor a regular file"},
		{"entry", func(c *cache, outside string) error {
			return errors.Join(os.MkdirAll(filepath.Join(c.folder(1), "aa"), 0o750),
				os.Symlink(filepath.Join(outside, "bb/x-d"), filepath.Join(c.folder(1), "aa/x-d")))
		}, "x-d is neither a folder nor a regular file"},
		{"pipe", func(c *cache, _ string) error {
			return errors.Join(os.Mkdir(c.folder(1), 0o750), syscall.Mkfifo(filepath.Join(c.folder(1), "x-d"), 0o600))
		}, "x-d is neither a folder nor a regular file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newCache(t, mib)
			outside := t.TempDir()
			put(t, outside, "bb/x-d", 2<<20, 0)
			if err := errors.Join(os.Mkdir(c.dir, 0o750), tt.plant(c, outside)); err != nil {
				t.Fatal(err)
			}
			if folder, err := openOrHang(t, c); err == nil || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("folder %s (%v), want an error with %q", folder, err, tt.text)
			}
			if _, err := os.Stat(filepath.Join(outside, "bb/x-d")); err != nil {
				t.Errorf("a file outside the cache is gone: %v", err)
			}
		})
	}
}

func TestEnvironment(t *testing.T) {
	env := []string{"PATH=/bin", "GOCACHE=/x", "GOFLAGS=-mod=mod", "GOLANGCI_LINT_CACHE=/y"}
	got := environment(env, "/c/go-1")
	want := []string{"PATH=/bin", "GOCACHE=/c/go-1", "GOLANGCI_LINT_CACHE=/c/go-1/golangci-lint", "GOFLAGS=-mod=mod -trimpath"}
	if !slices.Equal(got, want) {
		t.Errorf("environment %q, want %q", got, want)
	}
	if got := environment(nil, "/c"); !slices.Contains(got, "GOFLAGS=-trimpath") {
		t.Errorf("environment %q lacks GOFLAGS=-trimpath", got)
	}
}

func TestRunErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	put(t, filepath.Dir(file), "file", 1, 0)
	failing := func(string, []string, []string) error { return errors.New("exec refused") }
	for _, tt := range []struct {
		name string
		args []string
		code int
		text string
	}{
		{"no command", []string{"-dir", "/x", "-limit", "1"}, 2, "usage:"},
		{"relative folder", []string{"-dir", "x", "-limit", "1", "true"}, 2, "usage:"},
		{"no limit", []string{"-dir", "/x", "true"}, 2, "usage:"},
		{"unknown flag", []string{"-size", "1"}, 2, "not defined"},
		{"unknown command", []string{"-dir", "/x", "-limit", "1", "selftest-no-such-command"}, 127, "not found"},
		{"folder that is a file", []string{"-dir", file, "-limit", "1", "true"}, 1, "not a directory"},
		{"command that does not start", []string{"-dir", filepath.Join(t.TempDir(), "c"), "-limit", "1", "true"}, 126, "exec refused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var errOut bytes.Buffer
			if code := run(tt.args, nil, &errOut, failing); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if !strings.Contains(errOut.String(), tt.text) {
				t.Errorf("message %q lacks %q", errOut.String(), tt.text)
			}
		})
	}
}

// The command takes the place of the program, and the lock lasts as long as any process that it
// started: here a cat, which waits for its input, started by a sh that is killed. The descriptor 3
// is one that a script may take for itself.
func TestCommandKeepsTheLock(t *testing.T) {
	c, _ := newCache(t, mib)
	cmd := exec.CommandContext(t.Context(), "sh", "-c", `exec "$PROGRAM" -dir "$DIR" -limit 1 sh -c '
		exec 3<&0
		cat <&3 &
		echo "$GOCACHE"
		kill -9 $$'`)
	cmd.Env = append(os.Environ(), asProgram+"=1", "PROGRAM="+os.Args[0], "DIR="+c.dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 4096)
	n, err := out.Read(line)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(line[:n])), filepath.Join(c.dir, "go-1"); got != want {
		t.Errorf("GOCACHE=%s, want %s", got, want)
	}
	if state, err := cmd.Process.Wait(); err != nil || state.Success() {
		t.Fatalf("the sh ended with %v (%v), want killed", state, err)
	}
	if _, err := lockFolder(filepath.Join(c.dir, "go-1"), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("the lock of go-1 is free (%v) while a process of the command runs", err)
	}
	_ = in.Close()
	// The output ends when the last process of the command does.
	if _, err := io.Copy(io.Discard, out); err != nil {
		t.Fatal(err)
	}
	// The end of the output may come an instant before that of the lock.
	var lock *os.File
	for range 100 {
		if lock, err = lockFolder(filepath.Join(c.dir, "go-1"), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			_ = lock.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the lock of go-1 is still taken after the command: %v", err)
}

// Commands that start at the same time, each time above the limit, all get a folder that lasts.
func TestManyCommandsAtOnce(t *testing.T) {
	c, _ := newCache(t, 64<<10)
	const rounds = 20
	workers := strings.Split("abcdefgh", "")
	failed := make(chan error, len(workers))
	for _, w := range workers {
		go func() { failed <- useOften(c, "aa/worker-"+w+"-d", rounds) }()
	}
	for range workers {
		if err := <-failed; err != nil {
			t.Error(err)
		}
	}
	open(t, c)
	if names := list(t, c.dir); len(names) != 1 {
		t.Errorf("the cache holds %v, want only the last folder", names)
	}
}

// useOften opens the cache and writes and reads an entry in the folder that it gets, as a build.
func useOften(c *cache, name string, rounds int) error {
	mine := &cache{dir: c.dir, limit: c.limit, log: io.Discard}
	for range rounds {
		folder, lock, err := mine.open()
		if err != nil {
			return err
		}
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		for range 5 {
			if err := os.WriteFile(path, make([]byte, 32<<10), 0o600); err != nil {
				return err
			}
			if _, err := os.ReadFile(path); err != nil {
				return err
			}
		}
		if err := lock.Close(); err != nil {
			return err
		}
	}
	return nil
}
