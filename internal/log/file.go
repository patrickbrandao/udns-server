package log

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// File names. Security records go to the service file: specs/016 has no separate
// destination list for them.
var fileBases = [...]string{"service", "query", "debug"}

// rotatedLayout is the time in the name of a rotated file: the time of its oldest
// record, in UTC. It sorts in time order and has a fixed width.
const rotatedLayout = "20060102T150405.000000000Z"

// Rotation splits the limits into segments: the active file of each type is rotated
// when it reaches a tenth of MaxSize or a seventh of MaxAge (one day, by default).
const (
	segmentsBySize = 10
	segmentsByAge  = 7
)

// rotateRetry is how long the file destination waits before trying again a rotation
// that failed. Meanwhile it writes to the active file only within the limits.
const rotateRetry = time.Second

const (
	fileMode = 0o600 // logs hold IP addresses, which are personal data (specs/004)
	dirMode  = 0o750
)

// errFilesFull is returned when a record does not fit in MaxSize, even after deleting
// every rotated file that could be deleted.
var errFilesFull = errors.New("log: the log files reached log.file.max_size")

// errSymlink is the reason given when a log file is a symbolic link. The log folder may
// be a link, chosen by the operator, but a log file never is: the server never opens one
// through a link, so that it never writes outside the log folder, and a link in place of
// a log file in use stops the start (D-0053).
var errSymlink = errors.New("is a symbolic link")

// Write probes. checkWritable creates an empty file named probePrefix followed by random
// characters, and deletes it at once. A probe left by a process that died in between is
// deleted at the next start once it is staleProbeAge old: a younger one may belong to
// another process checking the folder at the same time. Only empty files are deleted.
const (
	probePrefix   = ".write-check-"
	staleProbeAge = time.Minute
)

func fileSlot(t Type) int {
	switch t {
	case TypeQuery:
		return 1
	case TypeDebug:
		return 2
	}
	return 0
}

// activeFile is the file being written for one log type.
type activeFile struct {
	base     string
	f        *os.File
	buf      []byte // records not yet written to f
	pending  int    // records in buf
	size     int64  // bytes in the file and in buf
	start    time.Time
	bufStart time.Time // time of the oldest record in buf

	rotateErr error     // error of the last rotation, or nil
	retryAt   time.Time // when a failed rotation is tried again
}

type rotatedFile struct {
	name  string
	base  string
	size  int64
	start time.Time
	// retryAt is when a deletion that failed is tried again, after rotateRetry; until
	// then the cleanups skip the file, which stays counted, and delete the next ones.
	retryAt time.Time
}

// fileSink writes one file per log type, in Dir, and keeps them within MaxSize bytes
// in total and MaxAge of age. The active file of a type is renamed to
// <type>-<time of its oldest record>.log when it reaches its segment size or age.
// Rotated files are deleted when their oldest record is MaxAge old, and when a new
// record would pass MaxSize: first the oldest query and debug files, then, for a
// service or security record only, the oldest service files. Query and debug records
// never cause the deletion of a service file: when they do not fit, they are not
// written and count as failed (D-0053).
//
// The limits hold even when rotation or deletion fails, such as in a read-only
// folder: a record that would pass MaxSize is not written and counts as failed, and an
// active file whose oldest record reaches MaxAge is truncated, since it cannot be
// rotated and deleted (D-0053).
type fileSink struct {
	dir     string
	maxSize int64
	maxAge  time.Duration
	segSize int64
	segAge  time.Duration
	now     func() time.Time
	c       *counter
	// rename, remove and truncate are os.Rename, os.Remove and truncateFile; tests make
	// them fail. os.Rename and os.Remove act on a link itself, never on its target.
	rename   func(oldpath, newpath string) error
	remove   func(name string) error
	truncate func(name string, size int64) error
	// openFile is openLogFile, which opens the active files; a test makes it open a
	// device that is always full.
	openFile func(path string, flag int) (*os.File, error)

	files   [len(fileBases)]activeFile
	rotated []rotatedFile // sorted by start
	total   int64         // bytes of active and rotated files, buffers included
}

func newFileSink(opts FileOptions, now func() time.Time) (*fileSink, error) {
	if opts.Dir == "" {
		return nil, errors.New("log: the file destination needs a folder")
	}
	if opts.MaxSize < 0 || opts.MaxAge < 0 {
		return nil, errors.New("log: file size and age limits must not be negative")
	}
	if opts.MaxSize == 0 {
		opts.MaxSize = DefaultFileMaxSize
	}
	if opts.MaxAge == 0 {
		opts.MaxAge = DefaultFileMaxAge
	}
	s := &fileSink{
		dir:      opts.Dir,
		maxSize:  opts.MaxSize,
		maxAge:   opts.MaxAge,
		segSize:  max(opts.MaxSize/segmentsBySize, 1),
		segAge:   max(opts.MaxAge/segmentsByAge, time.Nanosecond),
		now:      now,
		c:        &counter{},
		rename:   os.Rename,
		remove:   os.Remove,
		truncate: truncateFile,
		openFile: openLogFile,
	}
	for i, b := range fileBases {
		s.files[i].base = b
	}
	if err := os.MkdirAll(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("log.file.dir: %w", err)
	}
	if err := s.scan(); err != nil {
		return nil, fmt.Errorf("log.file.dir: %w", err)
	}
	s.prune(now())
	return s, nil
}

func (s *fileSink) setCounter(c *counter) { s.c = c }

// scan finds the rotated files of earlier runs and rotates the active files left by
// them, so that all old records count against the limits. It also deletes the write
// probes left by a process that died.
//
// A rotated file that is a symbolic link counts with the size of the link itself and as
// already expired, so that the next cleanup deletes the link, never its target: a log
// file is never a link (D-0053). Such a link appears only when someone else puts a link
// in place of an active file, which is then rotated.
func (s *fileSink) scan() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		// The entries are not followed: Type and Info describe a link itself.
		mode := e.Type()
		if strings.HasPrefix(e.Name(), probePrefix) {
			s.removeStaleProbe(e)
			continue
		}
		if !mode.IsRegular() && mode&os.ModeSymlink == 0 {
			continue
		}
		base, start, ok := parseRotatedName(e.Name())
		if !ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if mode&os.ModeSymlink != 0 {
			start = time.Time{}
		}
		s.addRotated(rotatedFile{name: e.Name(), base: base, size: info.Size(), start: start})
		s.total += info.Size()
	}
	for i := range s.files {
		a := &s.files[i]
		path := filepath.Join(s.dir, a.base+".log")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			// Not a regular file, such as a folder or a symbolic link: start reports
			// it when it opens the file, instead of renaming it.
			continue
		}
		a.size = info.Size()
		a.start = firstRecordTime(path, info.ModTime())
		s.total += a.size
		if err := s.rotate(a); err != nil {
			return err
		}
	}
	return nil
}

// removeStaleProbe deletes e, a write probe, when it is an empty regular file at least
// staleProbeAge old: a probe is never written, so a file with content and the name of a
// probe belongs to someone else and is kept. A failure leaves an empty file, which
// counts nowhere.
func (s *fileSink) removeStaleProbe(e fs.DirEntry) {
	if !e.Type().IsRegular() {
		return
	}
	info, err := e.Info()
	if err != nil || info.Size() != 0 || s.now().Sub(info.ModTime()) < staleProbeAge {
		return
	}
	_ = s.remove(filepath.Join(s.dir, e.Name()))
}

// parseRotatedName returns the type and the time in the name of a rotated file.
func parseRotatedName(name string) (string, time.Time, bool) {
	for _, b := range fileBases {
		rest, ok := strings.CutPrefix(name, b+"-")
		if !ok {
			continue
		}
		rest, ok = strings.CutSuffix(rest, ".log")
		if !ok || len(rest) < len(rotatedLayout) {
			return "", time.Time{}, false
		}
		if extra := rest[len(rotatedLayout):]; extra != "" {
			n, ok := strings.CutPrefix(extra, "-")
			if _, err := strconv.ParseUint(n, 10, 32); !ok || err != nil {
				return "", time.Time{}, false
			}
		}
		t, err := time.Parse(rotatedLayout, rest[:len(rotatedLayout)])
		return b, t, err == nil
	}
	return "", time.Time{}, false
}

// firstRecordTime reads the time of the first record of a log file, or returns
// fallback.
func firstRecordTime(path string, fallback time.Time) time.Time {
	// Without blocking: a FIFO put there meanwhile would wait for a writer.
	f, err := openLogFile(path, os.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return fallback
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 128)
	n, _ := io.ReadFull(f, buf)
	rest, ok := bytes.CutPrefix(buf[:n], []byte(`{"time":"`))
	if !ok || len(rest) < len(timeLayout) {
		return fallback
	}
	end := bytes.IndexByte(rest, '"')
	if end < 0 {
		return fallback
	}
	t, err := time.Parse(timeLayout, string(rest[:end]))
	if err != nil {
		return fallback
	}
	return t
}

func (s *fileSink) write(r *record) error {
	a := &s.files[fileSlot(r.typ)]
	n := int64(len(r.buf) + 1)
	if err := s.prepare(a, r.typ, n, s.now()); err != nil {
		s.c.fail(1, err)
		return err
	}
	if len(a.buf) > 0 && len(a.buf)+int(n) > writeBufferSize {
		_ = s.flushFile(a)
	}
	if a.f == nil {
		if err := s.open(a); err != nil {
			s.c.fail(1, err)
			return err
		}
	}
	if a.size == 0 {
		// Match timeLayout (microsecond precision written in JSON) so rotated filenames align with
		// firstRecordTime when ReadQueryLogContext paginates across a rotation boundary.
		a.start = r.time.UTC().Truncate(time.Microsecond)
	}
	if len(a.buf) == 0 {
		a.bufStart = r.time
	}
	a.buf = append(a.buf, r.buf...)
	a.buf = append(a.buf, '\n')
	a.pending++
	a.size += n
	s.total += n
	if len(a.buf) >= writeBufferSize {
		return s.flushFile(a)
	}
	return nil
}

// prepare rotates the active file when it reaches its segment, truncates it when it
// reached MaxAge and cannot be rotated, and makes room for n more bytes for a record of
// type typ. It returns an error when the record would pass the limits.
func (s *fileSink) prepare(a *activeFile, typ Type, n int64, now time.Time) error {
	if a.size > 0 && (a.size+n > s.segSize || now.Sub(a.start) >= s.segAge) && !now.Before(a.retryAt) {
		s.tryRotate(a, now)
		s.pruneAge(now)
	}
	if err := s.expire(a, now); err != nil {
		return err
	}
	s.makeRoom(n, typ == TypeService || typ == TypeSecurity, now)
	switch {
	case s.total+n > s.maxSize && a.rotateErr != nil:
		return fmt.Errorf("%w; rotation of %s.log failed: %w", errFilesFull, a.base, a.rotateErr)
	case s.total+n > s.maxSize:
		return errFilesFull
	}
	return nil
}

// expire truncates the active file a when its oldest record reached MaxAge: this
// happens only while its rotation fails, and the retention of specs/004 holds anyway
// (D-0053). The records still in the buffer are kept, since they are not in the file.
// It returns an error when the file cannot be truncated: then a takes no record.
func (s *fileSink) expire(a *activeFile, now time.Time) error {
	if a.size == 0 || now.Sub(a.start) < s.maxAge {
		return nil
	}
	inFile := a.size - int64(len(a.buf))
	if inFile > 0 {
		var err error
		if a.f != nil {
			err = a.f.Truncate(0)
		} else {
			err = s.truncate(filepath.Join(s.dir, a.base+".log"), 0)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("log: %s.log reached log.file.max_age, cannot be rotated (%w) and cannot be truncated: %w", a.base, a.rotateErr, err)
			s.c.report(err)
			return err
		}
		s.c.report(fmt.Errorf("log: %s.log reached log.file.max_age and cannot be rotated: truncated: %w", a.base, a.rotateErr))
	}
	s.total -= inFile
	a.size -= inFile
	a.start = time.Time{}
	if len(a.buf) > 0 {
		a.start = a.bufStart
	}
	return nil
}

// tryRotate rotates a and keeps the error of a failed rotation, so that it is tried
// again only after rotateRetry.
func (s *fileSink) tryRotate(a *activeFile, now time.Time) {
	if err := s.rotate(a); err != nil {
		a.rotateErr = err
		a.retryAt = now.Add(rotateRetry)
		s.c.report(err)
		return
	}
	a.rotateErr = nil
	a.retryAt = time.Time{}
}

func (s *fileSink) open(a *activeFile) error {
	path := filepath.Join(s.dir, a.base+".log")
	f, err := s.openFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	// The file may have changed since the last rotation, such as removed by someone
	// else: count what is there now.
	size := info.Size() + int64(len(a.buf))
	s.total += size - a.size
	a.size = size
	a.f = f
	if a.size == 0 {
		a.rotateErr = nil
		a.retryAt = time.Time{}
	}
	return nil
}

// flushFile writes the buffer of a and counts its records.
func (s *fileSink) flushFile(a *activeFile) error {
	if len(a.buf) == 0 {
		return nil
	}
	if a.f == nil {
		if err := s.open(a); err != nil {
			return s.lose(a, 0, err)
		}
	}
	n, err := a.f.Write(a.buf)
	if err != nil {
		return s.lose(a, n, err)
	}
	s.c.ok(a.pending)
	s.resetBuffer(a)
	return nil
}

// lose handles a failed write of the buffer of a, of which n bytes reached the file:
// the complete lines count as written, the others as failed, and a line cut by the
// error, such as by a full disk, is removed from the file. The file is closed; the
// next record opens it again.
func (s *fileSink) lose(a *activeFile, n int, err error) error {
	n = min(max(n, 0), len(a.buf))
	keep := bytes.LastIndexByte(a.buf[:n], '\n') + 1
	written := bytes.Count(a.buf[:keep], []byte{'\n'})
	if keep < n && a.f != nil {
		before := a.size - int64(len(a.buf)) // size of the file before this write
		if terr := a.f.Truncate(before + int64(keep)); terr != nil {
			s.c.report(terr)
		}
	}
	lost := int64(len(a.buf) - keep)
	a.size -= lost
	s.total -= lost
	s.c.ok(written)
	s.c.fail(a.pending-written, err)
	s.resetBuffer(a)
	s.closeActive(a)
	return err
}

func (s *fileSink) resetBuffer(a *activeFile) {
	a.buf = a.buf[:0]
	a.pending = 0
	if cap(a.buf) > writeBufferSize+MaxRecordSize {
		a.buf = nil
	}
}

// closeActive closes the file of a. Its buffer must be empty.
func (s *fileSink) closeActive(a *activeFile) {
	if a.f != nil {
		if err := a.f.Close(); err != nil {
			s.c.report(err)
		}
		a.f = nil
	}
}

// rotate writes and closes the active file of a and renames it after its oldest
// record. A link put in place of the active file is renamed itself, not followed.
func (s *fileSink) rotate(a *activeFile) error {
	if a.f != nil {
		_ = s.flushFile(a) // lost records are counted; the file can still be rotated
		s.closeActive(a)
	}
	if a.size == 0 {
		a.start = time.Time{}
		return nil
	}
	name := a.base + "-" + a.start.UTC().Format(rotatedLayout) + ".log"
	for i := 1; fileExists(filepath.Join(s.dir, name)); i++ {
		name = a.base + "-" + a.start.UTC().Format(rotatedLayout) + "-" + strconv.Itoa(i) + ".log"
	}
	if err := s.rename(filepath.Join(s.dir, a.base+".log"), filepath.Join(s.dir, name)); err != nil {
		return err
	}
	f := rotatedFile{name: name, base: a.base, size: a.size, start: a.start}
	if info, err := os.Lstat(filepath.Join(s.dir, name)); err == nil && info.Mode()&os.ModeSymlink != 0 {
		// Someone put a link in place of the active file, and the rename moved the link
		// itself. It counts as scan counts it: with its own size and as already expired,
		// so that the next cleanup deletes the link, never its target (D-0053).
		s.total += info.Size() - a.size
		f.size = info.Size()
		f.start = time.Time{}
	}
	s.addRotated(f)
	a.size = 0
	a.start = time.Time{}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// addRotated adds f to the rotated list, which stays sorted by start. The caller
// accounts for its size in total.
func (s *fileSink) addRotated(f rotatedFile) {
	i := sort.Search(len(s.rotated), func(i int) bool { return s.rotated[i].start.After(f.start) })
	s.rotated = append(s.rotated, rotatedFile{})
	copy(s.rotated[i+1:], s.rotated[i:])
	s.rotated[i] = f
}

// prune deletes rotated files whose oldest record is MaxAge old, then rotated files
// while the total passes MaxSize, which only happens when files were left by an
// earlier run or changed by someone else.
func (s *fileSink) prune(now time.Time) {
	s.pruneAge(now)
	s.makeRoom(0, true, now)
}

// pruneAge deletes rotated files whose oldest record is MaxAge old. A file that cannot be
// deleted, such as a folder with content put in place of a rotated file, does not keep the
// next ones from being deleted (specs/004): it is skipped, counted and reported, and tried
// again after rotateRetry.
func (s *fileSink) pruneAge(now time.Time) {
	for i := 0; i < len(s.rotated) && now.Sub(s.rotated[i].start) >= s.maxAge; {
		if !s.deleteRotated(i, now) {
			i++
		}
	}
}

// makeRoom deletes rotated files until n more bytes fit in MaxSize: the oldest query
// and debug files first, then, when service is true, the oldest service files. Query
// and debug records call it with service false, so that they never delete a service
// file (D-0053). A file that cannot be deleted is skipped, as in pruneAge.
func (s *fileSink) makeRoom(n int64, service bool, now time.Time) {
	for _, serviceFiles := range [...]bool{false, true} {
		if serviceFiles && !service {
			return
		}
		for i := 0; i < len(s.rotated) && s.total+n > s.maxSize; {
			if (s.rotated[i].base == fileBases[0]) != serviceFiles || !s.deleteRotated(i, now) {
				i++
			}
		}
	}
}

// deleteRotated deletes the rotated file i. It reports false when the file was not
// deleted: the file stays counted, so that the limits keep holding. A file whose deletion
// failed is tried again only after rotateRetry, so that a file that cannot be deleted
// costs no more than one attempt a second, however many records come.
func (s *fileSink) deleteRotated(i int, now time.Time) bool {
	f := &s.rotated[i]
	if now.Before(f.retryAt) {
		return false
	}
	if err := s.remove(filepath.Join(s.dir, f.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.retryAt = now.Add(rotateRetry)
		s.c.report(err)
		return false
	}
	s.total -= f.size
	s.rotated = append(s.rotated[:i], s.rotated[i+1:]...)
	return true
}

func (s *fileSink) flush() error {
	var errs []error
	for i := range s.files {
		if err := s.flushFile(&s.files[i]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// maintain rotates active files by age, truncates those that reached MaxAge and cannot
// be rotated, and deletes old rotated files, even when no record arrives.
func (s *fileSink) maintain() {
	now := s.now()
	for i := range s.files {
		a := &s.files[i]
		if a.size > 0 && now.Sub(a.start) >= s.segAge && !now.Before(a.retryAt) {
			s.tryRotate(a, now)
		}
		_ = s.expire(a, now) // the error is reported; the next record tries again
	}
	s.prune(now)
}

func (s *fileSink) close() error {
	err := s.flush()
	for i := range s.files {
		s.closeActive(&s.files[i])
	}
	return err
}

func (s *fileSink) abort() {}

// discard closes the files without writing their buffers.
func (s *fileSink) discard() {
	for i := range s.files {
		a := &s.files[i]
		lost := int64(len(a.buf))
		a.size -= lost
		s.total -= lost
		s.resetBuffer(a)
		s.closeActive(a)
	}
}

// start checks that the folder takes new files and opens the active file of each type
// in slots, so that a folder or a file that cannot be written stops the server at
// start, with the key, the path and the reason (D-0053). Later failures are only counted. On
// error, the files opened are closed.
func (s *fileSink) start(slots [len(fileBases)]bool) error {
	if err := checkWritable(s.dir); err != nil {
		return fmt.Errorf("log.file.dir: the log folder %s cannot be written: %w", s.dir, pathReason(err))
	}
	for i := range s.files {
		if !slots[i] {
			continue
		}
		a := &s.files[i]
		path := filepath.Join(s.dir, a.base+".log")
		err := probeAppend(path)
		if errors.Is(err, syscall.ENXIO) && isFIFO(path) {
			// A FIFO whose reader is not there yet can be written once it comes: the
			// destination opens it on the first record, and counts what is lost while
			// it waits, as with any stuck destination.
			continue
		}
		if err == nil {
			err = s.open(a)
		}
		if err != nil {
			for j := range s.files {
				s.closeActive(&s.files[j])
			}
			return fmt.Errorf("log.file.dir: cannot open the log file %s: %w", path, pathReason(err))
		}
	}
	return nil
}

// pathReason returns the reason of a failed file operation without the path, which
// the caller writes once.
func pathReason(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// checkWritable creates and deletes a file in dir, as rotation does with rename. The
// file is created with O_EXCL, which never follows a link, and os.Remove deletes a link
// itself, never its target.
func checkWritable(dir string) error {
	f, err := os.CreateTemp(dir, probePrefix+"*")
	if err != nil {
		return err
	}
	name := f.Name()
	err = f.Close()
	return errors.Join(err, os.Remove(name))
}

// isFIFO reports whether path itself, not followed, is a FIFO.
func isFIFO(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeNamedPipe != 0
}

// probeAppend opens path for appending without blocking, and closes it. A FIFO without
// a reader, which would block a plain open, fails with ENXIO instead.
func probeAppend(path string) error {
	f, err := openLogFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NONBLOCK)
	if err != nil {
		return err
	}
	return f.Close()
}

// openLogFile opens a log file without following a symbolic link in the last part of
// path, and returns errSymlink when it is one. The protection is the open itself, with
// O_NOFOLLOW, so that a link put there between a check and the open is never followed;
// the Lstat after a failed open only chooses the reason. The folders on the way may be
// links.
//
// The package builds only where the system has O_NOFOLLOW: the server runs on Linux
// (D-0027), and a build without it would follow links.
func openLogFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, fileMode) // #nosec G304 -- fixed name in the log folder
	if err != nil {
		if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, &os.PathError{Op: "open", Path: path, Err: errSymlink}
		}
		return nil, err
	}
	return f, nil
}

// truncateFile truncates a log file, as os.Truncate does, but without following a
// symbolic link, and without blocking on a FIFO, which cannot be truncated.
func truncateFile(path string, size int64) error {
	f, err := openLogFile(path, os.O_WRONLY|syscall.O_NONBLOCK)
	if err != nil {
		return err
	}
	return errors.Join(f.Truncate(size), f.Close())
}
