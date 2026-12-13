// Command gocache runs a command with the Go cache of the verification, kept under a size
// limit (task 069):
//
//	gocache -dir <folder> -limit <MiB> <command> [arguments...]
//
// The folder is shared by every working tree, by the clean copies of the pre-push hook and by
// runs at the same time (scripts/check-cache.sh), and, in a Docker volume of its own, by the
// containers of the Linux tests (scripts/check-tests.sh). It holds numbered folders, go-<n>;
// the last one is in use. The command takes the place of this program, with:
//
//	GOCACHE=<folder>/go-<n>
//	GOLANGCI_LINT_CACHE=<folder>/go-<n>/golangci-lint
//	GOFLAGS with -trimpath, so that the keys of the Go cache do not hold the path of the
//	working tree: the same files in another folder then use the same entries
//
// The go command deletes only the entries that nothing used for five days, and has no limit of
// size. Deleting others while it runs breaks the builds that hold their paths. So, when the
// last folder is above the limit, this program starts the next one, with hard links to the
// entries used last, up to half of the limit; whatever runs goes on with the folder it has,
// and a folder that is not the last is removed when nothing uses it any more. Each command
// holds a shared lock (flock) on its go-<n> until it and the processes it started end, also when
// they are killed, so "nothing uses it" is never a guess.
//
// The size counts folders and regular files, which is all that the go command and golangci-lint
// write. Anything else in a go-<n>, or a go-<n> that is not a folder, is refused by name: what is
// behind a symbolic link would be used and never measured or removed.
//
// The size is checked when a command starts. So the folder is never above the limit by more
// than what the commands that run write, plus the older folders that they still use.
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const mib = 1 << 20

// lockDescriptor is the lowest descriptor of the lock in the command: a sh takes 0 to 9.
const lockDescriptor = 50

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stderr, syscall.Exec))
}

// run prepares the cache and replaces this process with the command, through exec. It returns
// an exit code only when the command could not start.
func run(args, env []string, errOut io.Writer, replace func(string, []string, []string) error) int {
	flags := flag.NewFlagSet("gocache", flag.ContinueOnError)
	flags.SetOutput(errOut)
	dir := flags.String("dir", "", "folder of the cache")
	limit := flags.Int64("limit", 0, "limit of its size, in MiB")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if !filepath.IsAbs(*dir) || *limit <= 0 || flags.NArg() == 0 {
		_, _ = fmt.Fprintln(errOut, "usage: gocache -dir <absolute folder> -limit <MiB> <command> [arguments...]")
		return 2
	}
	path, err := exec.LookPath(flags.Arg(0))
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "gocache: %v\n", err)
		return 127
	}
	c := &cache{dir: *dir, limit: *limit * mib, log: errOut}
	folder, lock, err := c.open()
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "gocache: %v\n", err)
		return 1
	}
	// A descriptor that the command inherits, and the lock goes with it. Not one of those that a
	// script may take for itself (exec 3<file), which would give the lock back.
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, lock.Fd(), syscall.F_DUPFD, lockDescriptor); errno != 0 {
		_, _ = fmt.Fprintf(errOut, "gocache: cannot keep the lock of %s: %v\n", folder, errno)
		return 1
	}
	err = replace(path, flags.Args(), environment(env, folder))
	_, _ = fmt.Fprintf(errOut, "gocache: cannot run %s: %v\n", path, err)
	return 126
}

// environment returns env with the variables of the cache.
func environment(env []string, folder string) []string {
	goflags := ""
	out := slices.DeleteFunc(slices.Clone(env), func(v string) bool {
		if value, ok := strings.CutPrefix(v, "GOFLAGS="); ok {
			goflags = value
			return true
		}
		return strings.HasPrefix(v, "GOCACHE=") || strings.HasPrefix(v, "GOLANGCI_LINT_CACHE=")
	})
	return append(out,
		"GOCACHE="+folder,
		"GOLANGCI_LINT_CACHE="+filepath.Join(folder, "golangci-lint"),
		"GOFLAGS="+strings.TrimSpace(goflags+" -trimpath"))
}

// cache is the folder that holds the folders go-<n>.
type cache struct {
	dir   string
	limit int64 // bytes
	log   io.Writer
}

func (c *cache) folder(n int) string { return filepath.Join(c.dir, "go-"+strconv.Itoa(n)) }

// open returns the last folder, at most at the limit, with the shared lock that keeps it.
func (c *cache) open() (string, *os.File, error) {
	if err := os.MkdirAll(c.dir, 0o750); err != nil {
		return "", nil, err
	}
	for {
		n, err := c.last()
		if err != nil {
			return "", nil, err
		}
		if n == 0 {
			n = 1
			if err := os.MkdirAll(c.folder(n), 0o750); err != nil {
				return "", nil, err
			}
			// Where Go-1 and go-1 are the same name, the folder may be there and not in the list.
			if now, err := c.last(); err != nil || now == 0 {
				return "", nil, cmp.Or(err, c.taken(n))
			}
		}
		lock, err := lockFolder(c.folder(n), syscall.LOCK_SH)
		if errors.Is(err, fs.ErrNotExist) {
			continue // Removed since c.last, by a command that started the next one.
		}
		if err != nil {
			return "", nil, err
		}
		ready, err := c.use(n)
		if err == nil && ready {
			return c.folder(n), lock, nil
		}
		_ = lock.Close()
		if err != nil {
			return "", nil, err
		}
	}
}

// use says whether the folder n, whose shared lock the caller holds, is the last one and within
// the limit. Above it, use starts the next folder.
func (c *cache) use(n int) (bool, error) {
	// Until the lock was there, another command could start the next folder and remove this one.
	if now, err := c.last(); err != nil || now != n {
		return false, err
	}
	size, err := diskUsage(c.folder(n))
	if err != nil {
		return false, err
	}
	if size > c.limit {
		return false, c.next(n, size)
	}
	return true, c.removeBefore(n)
}

// numbers returns the n of each folder go-<n>, from the lowest to the highest. Only the name that
// folder gives to n counts: go-01 is not the folder 1.
func (c *cache) numbers() ([]int, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		name := filepath.Join(c.dir, e.Name())
		n, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "go-"))
		if err != nil || n <= 0 || name != c.folder(n) {
			continue
		}
		if !e.IsDir() {
			return nil, fmt.Errorf("%s is not a folder: remove it", name)
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

// last returns the highest n of the folders go-<n>, or 0 when there is none.
func (c *cache) last() (int, error) {
	numbers, err := c.numbers()
	if err != nil || len(numbers) == 0 {
		return 0, err
	}
	return numbers[len(numbers)-1], nil
}

// taken returns the error for a folder n that is there and not in the list: where the case of a name
// does not matter, Go-2 and go-2 are the same name. It says what to remove.
func (c *cache) taken(n int) error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	want := filepath.Base(c.folder(n))
	for _, e := range entries {
		if strings.EqualFold(e.Name(), want) {
			return fmt.Errorf("%s is there under another name, %s: remove it", c.folder(n), filepath.Join(c.dir, e.Name()))
		}
	}
	return fmt.Errorf("%s is there under another name: remove it", c.folder(n))
}

// next starts the folder after n, with the entries of n used last, up to half of the limit.
func (c *cache) next(n int, size int64) error {
	// The lock of the folder of the cache itself: one command at a time starts the next.
	lock, err := lockFolder(c.dir, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if now, err := c.last(); err != nil || now != n {
		return err // Another command did it first.
	}
	if n == math.MaxInt {
		return fmt.Errorf("%s is above the limit and no number comes after it: remove it", c.folder(n))
	}
	// No other command makes it, and it is not in the list: the name is taken.
	if _, err := os.Lstat(c.folder(n + 1)); err == nil {
		return c.taken(n + 1)
	}
	// Made under another name, so that it is the last folder only when it is complete. One that
	// is already there comes from a command that was killed meanwhile.
	work := filepath.Join(c.dir, "next")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	if err := os.Mkdir(work, 0o750); err != nil {
		return err
	}
	kept, err := linkLastUsed(c.folder(n), work, c.limit/2)
	if err != nil {
		return err
	}
	if err := os.Rename(work, c.folder(n+1)); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.log, "gocache: %s had %d MiB, above the limit of %d MiB: %s starts with the %d MiB used last\n",
		c.folder(n), size/mib, c.limit/mib, c.folder(n+1), kept/mib)
	return nil
}

// removeBefore removes the folders before n that no command uses.
func (c *cache) removeBefore(n int) error {
	numbers, err := c.numbers()
	if err != nil {
		return err
	}
	for _, old := range numbers {
		if old >= n {
			break
		}
		lock, err := lockFolder(c.folder(old), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		err = os.RemoveAll(c.folder(old))
		_ = lock.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// lockFolder opens the folder and locks it: LOCK_SH or LOCK_EX, waiting unless LOCK_NB is there
// too. Closing every copy of the descriptor gives the lock back.
func lockFolder(name string, how int) (*os.File, error) {
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock of %s: %w", name, err)
		}
	}
}

// entry is a file of the cache.
type entry struct {
	path string // relative to the folder
	size int64  // on disk
	used time.Time
}

// entries returns the files under the folder, without those that a command removes meanwhile. It
// fails when there is something else, such as a symbolic link.
func entries(folder string) ([]entry, error) {
	var out []entry
	err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			return nil
		}
		var info fs.FileInfo
		if err == nil {
			info, err = d.Info()
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is neither a folder nor a regular file: remove it", path)
		}
		size := info.Size()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			size = stat.Blocks * 512
		}
		rel, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		out = append(out, entry{path: rel, size: size, used: info.ModTime()})
		return nil
	})
	return out, err
}

func diskUsage(folder string) (int64, error) {
	files, err := entries(folder)
	var total int64
	for _, e := range files {
		total += e.size
	}
	return total, err
}

// linkLastUsed makes, in the folder to, a hard link to each entry of the folder from, starting
// with the one used last and without those that would pass the limit, and returns their size. The
// go command and golangci-lint set the time of each entry that they use, at most once per hour.
// The files directly in from (README, trim.txt) are not entries: the go command writes them again.
func linkLastUsed(from, to string, limit int64) (int64, error) {
	files, err := entries(from)
	if err != nil {
		return 0, err
	}
	slices.SortFunc(files, func(a, b entry) int {
		return cmp.Or(b.used.Compare(a.used), strings.Compare(a.path, b.path))
	})
	var total int64
	for _, e := range files {
		if filepath.Dir(e.path) == "." {
			continue
		}
		if total+e.size > limit {
			continue // Those after it may still fit.
		}
		target := filepath.Join(to, e.path)
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return total, err
		}
		err := os.Link(filepath.Join(from, e.path), target)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return total, err
		}
		total += e.size
	}
	return total, nil
}
